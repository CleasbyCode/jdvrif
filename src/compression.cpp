#include "compression.h"
#include "carrier_common.h"
#include "carrier_parallel.h"
#include "file_utils.h"
#include "signal_utils.h"
#include "worker_team.h"
#include "zlib_wipe_alloc.h"

#include <libdeflate.h>
#include <unistd.h>
#include <zlib.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <format>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
// Two tiers. The "maximum compression" tier that used to sit here is not worth
// paying for on either back end: measured on a 150 MB mixed-binary corpus,
// zlib level 9 took 19.4 s for 58,100,237 bytes against 6.3 s for 58,360,140 at
// level 6 -- 3.1x the time for 0.45% smaller output. libdeflate shows the same
// shape (see LIBDEFLATE_LEVEL). Very large inputs drop to fastest so a
// conceal stays bounded in time.
[[nodiscard]] int selectCompressionLevel(std::size_t input_size) {
    constexpr std::size_t THRESHOLD_BEST_SPEED = 500 * 1024 * 1024;

    return (input_size > THRESHOLD_BEST_SPEED) ? Z_BEST_SPEED : Z_DEFAULT_COMPRESSION;
}

inline constexpr std::size_t
    ZLIB_IN_CHUNK_SIZE  = 2 * 1024 * 1024,
    ZLIB_OUT_CHUNK_SIZE = 2 * 1024 * 1024,
    // OutputFile buffer for the deflated stream: whole chunks bypass it, short
    // tails pass through and are zeroed with it.
    COMPRESSED_OUTPUT_BUFFER_SIZE = 64 * 1024,
    // RFC 1950 framing around the deflate data.
    ZLIB_HEADER_SIZE  = 2,
    ZLIB_TRAILER_SIZE = 4,
    // The smallest zlib stream there is: the framing around one final, empty
    // fixed-Huffman block (10 bits, so 2 bytes). A limit below it is exceeded
    // before any input is read.
    ZLIB_MIN_STREAM_SIZE = ZLIB_HEADER_SIZE + 2 + ZLIB_TRAILER_SIZE;

// A stream that would not fit max_stream_size: `observed` is how much of it
// was already known to exist when compression stopped.
[[nodiscard]] CompressResult overLimit(std::size_t max_stream_size, std::size_t observed = 0) noexcept {
    const std::size_t past_limit =
        max_stream_size == NO_STREAM_LIMIT ? NO_STREAM_LIMIT : max_stream_size + 1U;
    return CompressResult{
        .status = CompressStatus::over_limit,
        .stream_size_at_least = std::max({past_limit, ZLIB_MIN_STREAM_SIZE, observed}),
    };
}

// Files at or below this size are compressed in a single whole-buffer
// libdeflate call. That call is also the one place a conceal cannot react to
// Ctrl+C, because libdeflate has no incremental API to check cancellation from,
// so the cap bounds two things at once: peak RSS (input + compress_bound, ~2x
// input while compressing) and the uninterruptible window (~2 s at 61 MB/s,
// measured). Larger inputs fall back to the zlib streaming deflate below, which
// holds only fixed chunks and checks for cancellation every chunk.
//
// Given enough cores (see parallelDeflatePays), inputs of
// PARALLEL_DEFLATE_MIN_SIZE and up never reach either path: they go to the
// sliced parallel deflate further down. What is left here is small inputs, and
// everything on a single core.
//
// The cost of the cap is real -- libdeflate ran 2.7x faster than streaming zlib
// at the same level on the same corpus -- so it is set where payloads stop
// being plausible for any supported platform (the largest, Flickr, is 200 MB
// total and every other site is 100 MB or less) rather than lower.
inline constexpr std::size_t LIBDEFLATE_WHOLE_BUFFER_LIMIT = 128 * 1024 * 1024;

// --------------------------- libdeflate fast path ---------------------------

// libdeflate level for the whole-buffer path. Measured (bench/compress_levels)
// on real corpora, libdeflate L9 costs ~2.6-2.9x the time of L6 for only ~1-2%
// smaller output; L10-12 are far worse (an "ultra" tier with marginal gains).
// L6 is the ratio/time sweet spot -- compression is the dominant cost in a
// conceal, and a 1-2% larger payload practically never changes platform fit.
// Inputs here are at most LIBDEFLATE_WHOLE_BUFFER_LIMIT, well under the size
// where selectCompressionLevel drops to fastest, so one level covers them all.
// Do NOT raise this back toward 9-12 without re-running the level sweep.
inline constexpr int LIBDEFLATE_LEVEL = 6;

// libdeflate's compressor state is built from the plaintext: its match-finder
// hash tables are indexed by hashes of the input's bytes, and its sequence and
// frequency buffers describe the input. libdeflate_free_compressor would
// release that unwiped through plain free(), so route its allocations through
// the same wiping blocks as zlib's (zlib_wipe_alloc.h). Its aligned allocator
// sits on top of these and needs nothing beyond malloc's alignment. C linkage:
// libdeflate.h declares the option members inside extern "C".
extern "C" inline void* jdvrifLibdeflateWipeAllocate(std::size_t bytes) noexcept {
    return zlib_wipe_alloc::allocateBlock(bytes);
}

extern "C" inline void jdvrifLibdeflateWipeRelease(void* address) noexcept {
    zlib_wipe_alloc::releaseBlock(address);
}

struct CompressorGuard {
    libdeflate_compressor* c{nullptr};
    explicit CompressorGuard(int level) {
        libdeflate_options options{};
        options.sizeof_options = sizeof(options);
        options.malloc_func = jdvrifLibdeflateWipeAllocate;
        options.free_func = jdvrifLibdeflateWipeRelease;
        c = libdeflate_alloc_compressor_ex(level, &options);
    }
    ~CompressorGuard() { if (c) libdeflate_free_compressor(c); }
    CompressorGuard(const CompressorGuard&) = delete;
    CompressorGuard& operator=(const CompressorGuard&) = delete;
};

// An initialized deflate stream, ended on every exit path. Its window and
// pending output hold plaintext, so its allocations are wiped on release.
// Pinned in place: zlib's state points back at the z_stream.
struct DeflateStream {
    z_stream strm{};

    DeflateStream(int level, int window_bits) {
        zlib_wipe_alloc::install(strm);
        throwIf(deflateInit2(&strm, level, Z_DEFLATED, window_bits, 8, Z_DEFAULT_STRATEGY) != Z_OK,
            "zlib: deflateInit failed");
    }
    ~DeflateStream() { deflateEnd(&strm); }
    DeflateStream(const DeflateStream&) = delete;
    DeflateStream& operator=(const DeflateStream&) = delete;
};

[[nodiscard]] vBytes readWholeFile(InputFile& input, std::size_t expected_size) {
    throwIfSignalCancellationRequested();
    input.rewind("Read Error: Failed while reading input file.");
    vBytes buffer(expected_size);
    // A throw between here and the return -- a short read, a file that changed
    // under us, Ctrl+C -- would otherwise free a buffer holding some or all of
    // the plaintext. The success path hands ownership to the caller (which
    // wipes it), so the guard cannot simply cover the whole scope.
    try {
        input.readExact(buffer, "Read Error: Failed while reading input file.");
        input.requireEnd("Read Error: Input file changed while compressing.");
        throwIfSignalCancellationRequested();
    } catch (...) {
        wipeContainerCapacity(buffer);
        throw;
    }
    return buffer;
}

[[nodiscard]] CompressResult libdeflateCompressFileToMemory(
    InputFile& input_file,
    std::size_t expected_input_size,
    std::size_t max_stream_size,
    vBytes& output) {
    wipeContainerCapacity(output);
    std::size_t produced = 0;

    try {
        // Scoped so the plaintext input is released (and its pages returned)
        // as soon as libdeflate finishes producing the compressed buffer.
        vBytes input = readWholeFile(input_file, expected_input_size);
        WipeBytesGuard input_wipe{input};

        CompressorGuard compressor(LIBDEFLATE_LEVEL);
        throwIf(!compressor.c, "libdeflate: failed to allocate compressor");

        // libdeflate_zlib_compress counts its zlib header and Adler-32 trailer
        // against the destination, so a limit tighter than the compression
        // bound becomes the destination size. libdeflate returns 0 at the
        // first block that overruns it. An incompressible input then costs a
        // fraction of a full pass (4.4 ms against 64 ms for 4 MiB of random
        // data under a 175 KiB limit, measured), and output RSS stays at the
        // limit.
        const std::size_t bound = libdeflate_zlib_compress_bound(compressor.c, input.size());
        const bool limited = max_stream_size < bound;
        output.resize(limited ? max_stream_size : bound);

        produced = libdeflate_zlib_compress(compressor.c, input.data(), input.size(), output.data(), output.size());
        throwIfSignalCancellationRequested();
        if (produced == 0) {
            // Only happens unlimited if the bound-sized buffer was somehow
            // insufficient.
            throwIf(!limited, "libdeflate: zlib compression failed");
            wipeContainerCapacity(output);
            return overLimit(max_stream_size);
        }
    } catch (...) {
        wipeContainerCapacity(output);
        throw;
    }
    output.resize(produced);
    return CompressResult{.status = CompressStatus::compressed};
}

// ------------------------- zlib streaming fallback --------------------------

// write_chunk returns false to abandon the stream; the function then returns
// false at once, without reading the rest of the input.
template<typename WriteChunkFn>
[[nodiscard]] bool deflateFromInputFile(InputFile& input, std::size_t expected_input_size, WriteChunkFn&& write_chunk) {
    // Plaintext and plaintext-equivalent windows: zeroed on every exit path,
    // for the same reason as the whole-buffer path above.
    vBytes in_chunk(ZLIB_IN_CHUNK_SIZE);
    WipeBytesGuard in_chunk_wipe{in_chunk};
    vBytes out_chunk(ZLIB_OUT_CHUNK_SIZE);
    WipeBytesGuard out_chunk_wipe{out_chunk};

    DeflateStream deflater(selectCompressionLevel(expected_input_size), MAX_WBITS);
    z_stream& strm = deflater.strm;

    std::size_t input_left = expected_input_size;
    bool finished = false;
    while (!finished) {
        throwIfSignalCancellationRequested();
        const std::size_t to_read = std::min(input_left, in_chunk.size());
        const std::size_t read_count = input.readSome(
            std::span<Byte>(in_chunk).first(to_read),
            "Read Error: Failed while reading input file.");
        throwIf(read_count != to_read, "Read Error: Input file changed while compressing.");
        input_left -= to_read;

        strm.next_in  = in_chunk.data();
        strm.avail_in = static_cast<uInt>(read_count);

        const int flush = (input_left == 0) ? Z_FINISH : Z_NO_FLUSH;
        do {
            strm.next_out  = out_chunk.data();
            strm.avail_out = static_cast<uInt>(out_chunk.size());

            const int ret = deflate(&strm, flush);
            throwIfSignalCancellationRequested();
            if (ret != Z_OK && ret != Z_STREAM_END) {
                throw std::runtime_error(std::format(
                    "zlib deflate error: {}",
                    strm.msg ? strm.msg : std::to_string(ret)));
            }

            const std::size_t produced = out_chunk.size() - strm.avail_out;
            if (produced > 0 && !write_chunk(std::span<const Byte>(out_chunk.data(), produced))) {
                return false;
            }

            if (ret == Z_STREAM_END) {
                finished = true;
                break;
            }
        } while (strm.avail_out == 0);
    }

    input.requireEnd("Read Error: Input file changed while compressing.");
    return true;
}

[[nodiscard]] CompressResult zlibStreamCompressFileToPath(
    InputFile& input,
    const StagingFile& output_stage,
    std::size_t expected_input_size,
    std::size_t max_stream_size) {
    input.rewind("Read Error: Failed while reading input file.");
    OutputFile output(output_stage, COMPRESSED_OUTPUT_BUFFER_SIZE);
    // The stream only grows, and deflate's own output already carries the
    // zlib framing. Once the next chunk would take the total past the limit,
    // the result is decided. That chunk is not written, and the rest of the
    // file is not deflated.
    std::size_t written = 0;
    std::size_t observed = 0;
    const bool completed = deflateFromInputFile(input, expected_input_size, [&](std::span<const Byte> chunk) {
        if (chunk.size() > max_stream_size - written) {
            observed = written + chunk.size();
            return false;
        }
        written += chunk.size();
        output.write(chunk, WRITE_COMPLETE_ERROR);
        return true;
    });
    if (!completed) return overLimit(max_stream_size, observed);
    output.close(WRITE_COMPLETE_ERROR);
    return CompressResult{.status = CompressStatus::compressed};
}

// ------------------------- sliced parallel deflate --------------------------
//
// One deflate stream runs on one core (about 44 MB/s through libdeflate, 32
// MB/s through streaming zlib), and compression is 95% of a default-mode
// conceal. So an input large enough to be worth the threads is cut into fixed
// 1 MiB slices that are deflated in parallel, pigz-style:
// each slice is primed with the 32 KiB before it as its dictionary, so matches
// still reach back across the seam, and ends in a sync flush (an empty stored
// block), so the slices concatenate into one valid deflate stream; their
// Adler-32s are combined. Recovery inflates it like any other zlib stream.
//
// Same level and, to within a few hundredths of a percent, the same size as
// the streaming path. Against the whole-buffer libdeflate call it replaces up
// to LIBDEFLATE_WHOLE_BUFFER_LIMIT it is 3-4x faster on 16 threads for output
// 0.2-2.4% larger on real binaries (measured; zlib level 6 packs a little
// less tightly than libdeflate level 6). The bytes depend only on the slice
// size, never on the thread count. Memory is bounded
// by the slice ring (deflateRingSlots: a slot per thread plus spares, each
// 1 MiB of input plus its output), and every buffer holding payload bytes -- the slot inputs and
// outputs, the dictionary tail, zlib's own state -- is zeroed before it is
// freed. The slot buffers are allocated without being zero-filled first
// (every byte any reader sees has been written by pread or deflate), and
// their whole allocation is wiped on release.
inline constexpr std::size_t
    PARALLEL_SLICE_SIZE     = 1024 * 1024,
    DEFLATE_DICTIONARY_SIZE = 32 * 1024,
    // Below this the whole-buffer libdeflate call takes a third of a second at
    // most, and its slightly smaller output is worth more than the time: the
    // capacity-bound modes (Bluesky, Reddit, X-Twitter) carry payloads that
    // nearly always sit below it, so their output is unchanged.
    PARALLEL_DEFLATE_MIN_SIZE = 16 * PARALLEL_SLICE_SIZE;
inline constexpr unsigned MAX_DEFLATE_THREADS = 32;

// Caps the sliced deflate's team, independently of the carrier stages'
// OMP_NUM_THREADS / OMP_THREAD_LIMIT (carrier_parallel.h): deflate's
// throughput per thread and its memory per thread (a ring slot of input and
// output, and a z_stream) differ from the carriers', so one setting should
// not have to serve both. Read the way those are: a positive decimal integer,
// anything else is no setting. The team is the smallest of this setting, the
// CPUs this process may run on and MAX_DEFLATE_THREADS. A setting of 1 (or 2
// for inputs the whole-buffer call can take, see parallelDeflatePays) takes
// the input off the sliced path altogether.
inline constexpr const char* DEFLATE_THREADS_SETTING = "JDVRIF_DEFLATE_THREADS";

[[nodiscard]] unsigned deflateThreadCount() noexcept {
    const unsigned cpus = std::min(worker_team::availableCpus(), MAX_DEFLATE_THREADS);
    const unsigned requested =
        carrier_parallel::detail::positiveSetting(DEFLATE_THREADS_SETTING, false).value_or(cpus);
    return std::max(1U, std::min(requested, cpus));
}

// Slots in the slice ring for a team of `threads`: one per worker plus a
// spare half-team (at least two). A worker waits for a free slot only while
// the slice at the write head is still being deflated and every spare slot
// already holds a finished slice behind it. Measured on 64 MiB inputs at 4, 8
// and 16 threads, this matched the former two slots per worker in elapsed
// time (within 2%, uneven inputs included) for about a fifth less peak RSS;
// one or two spares in all cost 15-25% elapsed on an input alternating 4 MiB
// of zeros with 4 MiB of mixed data, where slices finish out of order.
[[nodiscard]] std::size_t deflateRingSlots(unsigned threads) noexcept {
    return static_cast<std::size_t>(threads) + std::max<std::size_t>(2U, threads / 2U);
}

// Whether slicing beats the single-stream path this input would otherwise
// take. Against streaming zlib, which the slices match byte for byte in cost,
// two threads already halve the time. Against the whole-buffer libdeflate
// call, which is about 1.7x faster per byte than zlib, two threads only break
// even (measured), so it takes three.
[[nodiscard]] bool parallelDeflatePays(std::size_t input_size, unsigned threads) noexcept {
    if (input_size < PARALLEL_DEFLATE_MIN_SIZE) return false;
    return threads >= (input_size <= LIBDEFLATE_WHOLE_BUFFER_LIMIT ? 3U : 2U);
}

[[nodiscard]] CompressResult parallelDeflateFileToPath(
    InputFile& input,
    const StagingFile& output_stage,
    std::size_t expected_input_size,
    std::size_t max_stream_size,
    unsigned threads) {
    throwIf(expected_input_size == 0, "Internal Error: Empty parallel deflate input.");
    throwIf(max_stream_size < ZLIB_MIN_STREAM_SIZE, "Internal Error: Parallel deflate limit below a zlib stream.");
    threads = std::max(threads, 1U);
    input.rewind("Read Error: Failed while reading input file.");
    const int level = selectCompressionLevel(expected_input_size);
    const std::size_t total_slices =
        (expected_input_size + PARALLEL_SLICE_SIZE - 1U) / PARALLEL_SLICE_SIZE;

    // One team for the whole file, pipelined through a ring of slice slots.
    // A worker claims the next slice and concurrently reads it in via pread(2)
    // along with its preceding 32 KiB dictionary window, deflates it with the
    // z_stream it set up once, then writes out every finished slice at the head
    // of the ring (in stream order, via `drain`). Before emitting a slice,
    // `drain` verifies its 32 KiB dictionary window byte-for-byte against the
    // trailing 32 KiB actually compressed in the preceding slice, aborting on
    // any disagreement caused by concurrent in-place modification. Reads and
    // writes overlap other workers' deflating, and a slow slice only holds up
    // the slots behind it, not a whole window. With spare slots past one per
    // thread (deflateRingSlots), a worker waits for a free slot only when the
    // slice at the head is still being deflated.
    //
    // Each slot holds its slice behind the 32 KiB of input before it, the
    // slice's dictionary (none for the first slice; every later slice follows
    // a whole 1 MiB one).
    struct Slot {
        // Overwrite-only: allocated without zero-filling, wiped in full on
        // release (WipingAllocator).
        carrier_common::DefaultInitWipedVector<Byte> input;
        carrier_common::DefaultInitWipedVector<Byte> output;
        std::size_t length = 0;
        std::size_t primed = 0;
        std::size_t produced = 0;
        uLong adler = 0;
        bool done = false;
    };
    const std::size_t slot_count = std::min<std::size_t>(total_slices, deflateRingSlots(threads));
    // While a tight limit can still be overrun, only a small batch of slices
    // may run ahead of the write head. One incompressible 1 MiB slice can
    // settle the result, and the rest of a full ring (up to 48 slices) would
    // be deflated for nothing. Once that batch has been written within the
    // limit, the ring opens fully, so a large but compressible input still gets
    // every thread. Limits larger than the whole ring, including every
    // default-mode limit, never see the batch.
    const std::size_t initial_window =
        std::min<std::size_t>(slot_count, max_stream_size / PARALLEL_SLICE_SIZE + 2U);
    std::vector<Slot> slots(slot_count);
    struct SlotsWipe {
        std::vector<Slot>& slots;
        ~SlotsWipe() {
            // One slot at a time, each wiped and released before the next is
            // touched, so wiping never holds more than one extra buffer.
            for (Slot& slot : slots) {
                carrier_common::wipeAndRelease(slot.input);
                carrier_common::wipeAndRelease(slot.output);
            }
        }
    } slots_wipe{slots};
    // Slot inputs are allocated by the worker that first claims each slot
    // (claimSlice), not here. A run stopped by its limit after a slice or two
    // never touches the rest of the ring, and the allocation is spread across
    // the team.
    vBytes prev_tail(total_slices > 1U ? DEFLATE_DICTIONARY_SIZE : 0U);
    WipeBytesGuard prev_tail_wipe{prev_tail};

    OutputFile output(output_stage, COMPRESSED_OUTPUT_BUFFER_SIZE);
    // RFC 1950 header: CMF 0x78 (deflate, 32 KiB window), then FLG carrying
    // the level hint and no preset dictionary.
    const std::array<Byte, ZLIB_HEADER_SIZE> header{0x78, static_cast<Byte>(level == Z_BEST_SPEED ? 0x01 : 0x9C)};
    output.write(header, WRITE_COMPLETE_ERROR);
    std::size_t written = header.size();
    // The Adler-32 trailer still follows every slice, so slices may fill the
    // stream only up to this. A whole stream that fits the limit then never
    // fails this check, and one that does not fails at the first slice that
    // proves it.
    const std::size_t slice_limit = max_stream_size - ZLIB_TRAILER_SIZE;
    // Set by the drain that finds the limit exceeded: the stream reached at
    // least this size.
    std::size_t observed = 0;
    uLong adler = 1U;

    std::mutex state_mutex;     // next_written, slot `done` flags, draining
    std::condition_variable slot_freed;
    std::atomic<std::size_t> next_read{0};
    std::size_t next_written = 0;
    bool draining = false;
    std::atomic<bool> failed{false};
    std::atomic<bool> exceeded{false};
    const auto stopping = [&] {
        return failed.load(std::memory_order_relaxed) || exceeded.load(std::memory_order_relaxed) ||
            pendingSignalCancellation() != 0;
    };

    // Raises a stop flag under state_mutex and wakes every worker waiting for
    // a slot. claimSlice checks the flags under the same lock before each
    // wait, so none can miss the wakeup and sleep out its timeout.
    const auto stopAndWake = [&](std::atomic<bool>& flag) {
        {
            const std::lock_guard state_lock(state_mutex);
            flag = true;
        }
        slot_freed.notify_all();
    };

    // How far past the write head a slice may be claimed. Call with
    // state_mutex held.
    const auto claimWindow = [&]() noexcept {
        return next_written >= initial_window ? slot_count : initial_window;
    };

    // Claims and reads the next slice concurrently via pread(2), including its
    // preceding 32 KiB dictionary window; nullopt once there is none or the run
    // is stopping.
    const auto claimSlice = [&]() -> std::optional<std::size_t> {
        if (stopping()) return std::nullopt;
        const std::size_t index = next_read.fetch_add(1U, std::memory_order_relaxed);
        if (index >= total_slices) return std::nullopt;
        {
            // The slot is free once the slice slot_count before has been
            // written. Within a tight limit's initial batch the window is
            // narrower still. The drain wakes waiters after every slice, so
            // they see it widen.
            std::unique_lock state_lock(state_mutex);
            while (index >= next_written + claimWindow()) {
                if (stopping()) return std::nullopt;
                // Woken by the drain, the limit being exceeded or a failure;
                // the timeout notices Ctrl+C, which a signal handler cannot
                // notify.
                slot_freed.wait_for(state_lock, std::chrono::milliseconds(20));
                if (stopping()) return std::nullopt;
            }
        }
        // This worker owns the slot now: the slice that last used it has been
        // written, and no other slice maps to it until this one is.
        Slot& slot = slots[index % slot_count];
        if (slot.input.empty()) slot.input.resize(DEFLATE_DICTIONARY_SIZE + PARALLEL_SLICE_SIZE);
        const std::size_t start = index * PARALLEL_SLICE_SIZE;
        slot.length = std::min(PARALLEL_SLICE_SIZE, expected_input_size - start);
        slot.primed = index == 0 ? 0 : DEFLATE_DICTIONARY_SIZE;
        Byte* const data = slot.input.data() + DEFLATE_DICTIONARY_SIZE;
        preadExactFromFd(
            input.fd(),
            std::span<Byte>(data - slot.primed, slot.primed + slot.length),
            start - slot.primed,
            "Read Error: Input file changed while compressing.");
        return index;
    };

    // Writes every finished slice at the head of the ring, in order. Only one
    // worker runs this at a time (owning `draining` under state_mutex), so
    // peers finishing other slices never block behind disk I/O and go straight
    // back to claimSlice(). Not after a failure or once the limit is exceeded:
    // the output is abandoned, so `draining` stays set and no later slice is
    // written.
    const auto drain = [&] {
        while (!failed.load(std::memory_order_relaxed) && !exceeded.load(std::memory_order_relaxed)) {
            std::size_t index = 0;
            {
                const std::lock_guard state_lock(state_mutex);
                if (next_written == total_slices || !slots[next_written % slot_count].done) {
                    draining = false;
                    return;
                }
                index = next_written;
            }
            Slot& slot = slots[index % slot_count];
            const Byte* const data = slot.input.data() + DEFLATE_DICTIONARY_SIZE;
            if (index > 0U) {
                throwIf(
                    slot.primed != DEFLATE_DICTIONARY_SIZE ||
                        std::memcmp(prev_tail.data(), data - DEFLATE_DICTIONARY_SIZE, DEFLATE_DICTIONARY_SIZE) != 0,
                    "Read Error: Input file changed while compressing.");
            }
            // The stream only grows, so once the slices so far plus the
            // trailer pass the limit, the result is decided. Nothing past the
            // limit is written, and stopAndWake ends the queued work and wakes
            // every worker waiting for a slot.
            if (slot.produced > slice_limit - written) {
                observed = written + slot.produced + ZLIB_TRAILER_SIZE;
                stopAndWake(exceeded);
                return;
            }
            if (index + 1U < total_slices) {
                throwIf(slot.length < DEFLATE_DICTIONARY_SIZE, "Internal Error: Short non-final deflate slice.");
                std::memcpy(
                    prev_tail.data(),
                    data + (slot.length - DEFLATE_DICTIONARY_SIZE),
                    DEFLATE_DICTIONARY_SIZE);
            }
            adler = adler32_combine(adler, slot.adler, static_cast<z_off_t>(slot.length));
            written += slot.produced;
            output.write(std::span<const Byte>(slot.output.data(), slot.produced), WRITE_COMPLETE_ERROR);
            {
                const std::lock_guard state_lock(state_mutex);
                slot.done = false;
                ++next_written;
            }
            slot_freed.notify_all();
        }
    };

    const auto deflateSlices = [&] {
        // Set up on the first slice this worker claims. Workers that never get
        // one, because the run stopped or a tight limit's initial batch kept
        // them waiting, never build zlib's state.
        std::optional<DeflateStream> deflater;

        // Anything here may throw -- SignalCancellation included, from the
        // read in claimSlice or the write in drain; work() handles it.
        while (const std::optional<std::size_t> claimed = claimSlice()) {
            // The run may have been settled while this slice was being read.
            if (stopping()) return;
            if (!deflater) deflater.emplace(level, -MAX_WBITS);  // raw deflate: the caller frames it
            z_stream& strm = deflater->strm;
            const std::size_t index = *claimed;
            Slot& slot = slots[index % slot_count];
            Byte* const data = slot.input.data() + DEFLATE_DICTIONARY_SIZE;
            const bool final_slice = index + 1U == total_slices;
            throwIf(deflateReset(&strm) != Z_OK, "zlib: deflateReset failed");
            throwIf(
                slot.primed != 0 &&
                    deflateSetDictionary(&strm, data - slot.primed, static_cast<uInt>(slot.primed)) != Z_OK,
                "zlib: deflateSetDictionary failed");
            // deflateBound plus the sync flush's empty stored block.
            const std::size_t bound = deflateBound(&strm, static_cast<uLong>(slot.length)) + 16U;
            if (slot.output.size() < bound) {
                carrier_common::wipeAndRelease(slot.output);
                slot.output.resize(bound);
            }
            strm.next_in = data;
            strm.avail_in = static_cast<uInt>(slot.length);
            strm.next_out = slot.output.data();
            strm.avail_out = static_cast<uInt>(slot.output.size());
            const int ret = deflate(&strm, final_slice ? Z_FINISH : Z_SYNC_FLUSH);
            if ((final_slice ? ret != Z_STREAM_END : ret != Z_OK) ||
                strm.avail_in != 0 || strm.avail_out == 0) {
                throw std::runtime_error(std::format(
                    "zlib deflate error: {}", strm.msg ? strm.msg : std::to_string(ret)));
            }
            slot.produced = slot.output.size() - strm.avail_out;
            slot.adler = static_cast<uLong>(libdeflate_adler32(1U, data, slot.length));
            bool should_drain = false;
            {
                const std::lock_guard state_lock(state_mutex);
                slot.done = true;
                if (!draining &&
                    !failed.load(std::memory_order_relaxed) &&
                    !exceeded.load(std::memory_order_relaxed) &&
                    next_written < total_slices &&
                    slots[next_written % slot_count].done) {
                    draining = true;
                    should_drain = true;
                }
            }
            if (should_drain) drain();
        }
    };
    // A failure stops the others at once -- including any waiting for a slot
    // behind a slice that will now never be written -- rather than when
    // worker_team records it.
    const auto work = [&] {
        try {
            deflateSlices();
        } catch (...) {
            stopAndWake(failed);
            throw;
        }
    };
    worker_team::run(std::min<std::size_t>(total_slices, threads), failed, work);
    throwIfSignalCancellationRequested();
    // `observed` was written by the draining worker; the join orders it
    // before this read.
    if (exceeded) return overLimit(max_stream_size, observed);
    throwIf(next_written != total_slices, "zlib: parallel deflate stopped early");
    {
        // pread leaves the fd offset untouched, so probe directly at
        // expected_input_size to detect a file that grew during compression.
        std::array<Byte, 1> probe{};
        WipePodGuard<std::array<Byte, 1>> probe_wipe{probe};
        while (true) {
            throwIfSignalCancellationRequested();
            const ssize_t extra = ::pread(
                input.fd(), probe.data(), probe.size(), static_cast<off_t>(expected_input_size));
            if (extra < 0 && errno == EINTR) continue;
            throwIf(extra != 0, "Read Error: Input file changed while compressing.");
            break;
        }
    }

    const std::array<Byte, ZLIB_TRAILER_SIZE> checksum = storeBe32(static_cast<std::uint32_t>(adler));
    // Every slice reserved room for this.
    throwIf(checksum.size() > max_stream_size - written, "Internal Error: Parallel deflate overran its limit.");
    output.write(checksum, WRITE_COMPLETE_ERROR);
    output.close(WRITE_COMPLETE_ERROR);
    return CompressResult{.status = CompressStatus::compressed};
}

} // namespace

CompressResult tryZlibCompressFileToMemory(
    InputFile& input,
    std::size_t expected_input_size,
    std::size_t max_stream_size,
    vBytes& output) {
    // No zlib stream is that small: settled without reading anything.
    if (max_stream_size < ZLIB_MIN_STREAM_SIZE) return overLimit(max_stream_size);
    if (const unsigned threads = deflateThreadCount(); parallelDeflatePays(expected_input_size, threads)) {
        return CompressResult{.status = CompressStatus::needs_staging};
    }
    if (expected_input_size > LIBDEFLATE_WHOLE_BUFFER_LIMIT) {
        return CompressResult{.status = CompressStatus::needs_staging};
    }
    return libdeflateCompressFileToMemory(input, expected_input_size, max_stream_size, output);
}

CompressResult zlibCompressFileToPath(
    InputFile& input,
    const StagingFile& output_stage,
    std::size_t expected_input_size,
    std::size_t max_stream_size) {
    // Every path emits a standard RFC 1950 zlib stream, so the recover-side
    // zlib inflate decodes any of them. Smaller single-core payloads already
    // ran in memory via tryZlibCompressFileToMemory; staged compression runs
    // in parallel slices when threading pays, otherwise via streaming zlib to
    // keep memory bounded for very large inputs.
    if (max_stream_size < ZLIB_MIN_STREAM_SIZE) return overLimit(max_stream_size);
    if (const unsigned threads = deflateThreadCount(); parallelDeflatePays(expected_input_size, threads)) {
        return parallelDeflateFileToPath(input, output_stage, expected_input_size, max_stream_size, threads);
    }
    return zlibStreamCompressFileToPath(input, output_stage, expected_input_size, max_stream_size);
}

bool sampledDataLooksIncompressible(InputFile& input, std::size_t input_size) {
    // Two-stage stratified interior sampling at the level the full pass would
    // use. A 32 KiB window is deflate's full sliding window, so each sample
    // compresses about as well as it would in place.
    // - Stage 1 deflates 8 interior windows (256 KiB total) using prime
    //   denominator 67 so strides never lock onto power-of-two block grids or
    //   pin disproportionate weight to a leading header or trailing directory.
    // - Any single window shrinking by >= 5%, or cumulative savings already
    //   guaranteeing >= 1% overall reduction, returns false immediately.
    // - Before declaring a file incompressible, Stage 2 deflates 8 staggered
    //   offset windows in the gaps between Stage 1 (512 KiB across 16 disjoint
    //   windows), catching uneven or heterogeneous layouts whose random
    //   regions happened to cover Stage 1.
    constexpr std::size_t WINDOW_SIZE = 32 * 1024;
    constexpr std::size_t STRIDE_DENOM = 67;
    constexpr auto STAGE1_NUMERATORS = std::to_array<std::size_t>({3, 11, 19, 28, 36, 45, 53, 62});
    constexpr auto STAGE2_NUMERATORS = std::to_array<std::size_t>({7, 15, 24, 32, 41, 49, 58, 65});
    constexpr std::size_t TOTAL_WINDOWS = STAGE1_NUMERATORS.size() + STAGE2_NUMERATORS.size();
    constexpr std::size_t TOTAL_SAMPLED_SIZE = WINDOW_SIZE * TOTAL_WINDOWS;
    constexpr std::size_t STAGE1_SAMPLED_SIZE = WINDOW_SIZE * STAGE1_NUMERATORS.size();
    // Sampling a file not much bigger than the combined sample saves nothing:
    // 16 * 32 KiB * 4 = 2 MiB, strictly above Bluesky's 2,000,000-byte
    // default-mode compatibility ceiling, with all 16 windows disjoint.
    static_assert(TOTAL_SAMPLED_SIZE * 4 == 2 * 1024 * 1024);
    if (input_size < TOTAL_SAMPLED_SIZE * 4) return false;

    // Plaintext, and deflate output that is plaintext-equivalent: zeroed.
    // Construct CompressorGuard before the window loop so its wiped allocator
    // path is always exercised even on early exit.
    vBytes window(WINDOW_SIZE);
    WipeBytesGuard window_wipe{window};
    const int sample_level = selectCompressionLevel(input_size) == Z_BEST_SPEED ? 1 : LIBDEFLATE_LEVEL;
    CompressorGuard compressor(sample_level);
    throwIf(!compressor.c, "libdeflate: failed to allocate compressor");
    vBytes deflated(libdeflate_deflate_compress_bound(compressor.c, WINDOW_SIZE));
    WipeBytesGuard deflated_wipe{deflated};

    constexpr std::size_t SINGLE_WINDOW_COMPRESSIBLE_MAX = WINDOW_SIZE - WINDOW_SIZE / 20;
    constexpr std::size_t INCOMPRESSIBLE_TOTAL_FLOOR = TOTAL_SAMPLED_SIZE - TOTAL_SAMPLED_SIZE / 100;
    const std::size_t max_window_produced = deflated.size();
    const std::size_t span = input_size - WINDOW_SIZE;
    std::size_t deflated_size = 0;
    std::size_t windows_completed = 0;

    const auto sample_stage = [&](std::span<const std::size_t> numerators) -> bool {
        for (const std::size_t k : numerators) {
            throwIfSignalCancellationRequested();
            const std::size_t offset =
                (span / STRIDE_DENOM) * k + ((span % STRIDE_DENOM) * k) / STRIDE_DENOM;
            preadExactFromFd(input.fd(), window, offset, "Read Error: Failed while reading input file.");
            const std::size_t produced = libdeflate_deflate_compress(
                compressor.c, window.data(), window.size(), deflated.data(), deflated.size());
            throwIf(produced == 0, "libdeflate: deflate compression failed");
            if (produced <= SINGLE_WINDOW_COMPRESSIBLE_MAX) {
                return false;
            }
            deflated_size += produced;
            ++windows_completed;
            const std::size_t remaining_windows = TOTAL_WINDOWS - windows_completed;
            if (deflated_size + remaining_windows * max_window_produced < INCOMPRESSIBLE_TOTAL_FLOOR) {
                return false;
            }
        }
        return true;
    };

    if (!sample_stage(STAGE1_NUMERATORS)) return false;
    if (deflated_size < STAGE1_SAMPLED_SIZE - STAGE1_SAMPLED_SIZE / 100) return false;
    if (!sample_stage(STAGE2_NUMERATORS)) return false;
    return deflated_size >= INCOMPRESSIBLE_TOTAL_FLOOR;
}
