#include "compression.h"
#include "carrier_common.h"
#include "deflate_slices.h"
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
#include <mutex>
#include <optional>
#include <span>
#include <vector>

namespace {
[[nodiscard]] int selectCompressionLevel(std::size_t input_size) noexcept {
    return input_size > 500uz * 1024 * 1024 ? Z_BEST_SPEED : Z_DEFAULT_COMPRESSION;
}

inline constexpr std::size_t
    ZLIB_IN_CHUNK_SIZE            = 2 * 1024 * 1024,
    ZLIB_OUT_CHUNK_SIZE           = 2 * 1024 * 1024,
    COMPRESSED_OUTPUT_BUFFER_SIZE = 64 * 1024,
    ZLIB_MIN_STREAM_SIZE          = ZLIB_HEADER_SIZE + 2 + ZLIB_TRAILER_SIZE,
    LIBDEFLATE_WHOLE_BUFFER_LIMIT = 128 * 1024 * 1024,
    SEAM_CHECK_SIZE               = 32 * 1024,
    PARALLEL_DEFLATE_MIN_SIZE     = 16 * PARALLEL_SLICE_SIZE,
    PRIMED_SLICES_LIMIT           = PARALLEL_DEFLATE_MIN_SIZE / 2;
inline constexpr int LIBDEFLATE_LEVEL = 6;

[[nodiscard]] CompressResult overLimit(std::size_t max_stream_size, std::size_t observed = 0) noexcept {
    const std::size_t past = max_stream_size == NO_STREAM_LIMIT ? NO_STREAM_LIMIT : max_stream_size + 1U;
    return {.status = CompressStatus::over_limit, .stream_size_at_least = std::max({past, ZLIB_MIN_STREAM_SIZE, observed})};
}

struct CompressorGuard {
    libdeflate_compressor* c{nullptr};
    explicit CompressorGuard(int level) {
        const libdeflate_options options = wipingLibdeflateOptions();
        c = libdeflate_alloc_compressor_ex(level, &options);
    }
    ~CompressorGuard() { if (c) libdeflate_free_compressor(c); }
    CompressorGuard(const CompressorGuard&) = delete;
    CompressorGuard& operator=(const CompressorGuard&) = delete;
};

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
        vBytes input = readWholeFile(input_file, expected_input_size);
        WipeBytesGuard input_wipe{input};

        CompressorGuard compressor(LIBDEFLATE_LEVEL);
        throwIf(!compressor.c, "libdeflate: failed to allocate compressor");
        const std::size_t bound = libdeflate_zlib_compress_bound(compressor.c, input.size());
        const bool limited = max_stream_size < bound;
        output.resize(limited ? max_stream_size : bound);

        produced = libdeflate_zlib_compress(compressor.c, input.data(), input.size(), output.data(), output.size());
        throwIfSignalCancellationRequested();
        if (produced == 0) {
            throwIf(!limited, "libdeflate: zlib compression failed");
            wipeContainerCapacity(output);
            return overLimit(max_stream_size);
        }
    } catch (...) {
        wipeContainerCapacity(output);
        throw;
    }
    output.resize(produced);
    return {.status = CompressStatus::compressed};
}

template<typename WriteChunkFn>
[[nodiscard]] bool deflateFromInputFile(
    InputFile& input, std::size_t expected_input_size, WriteChunkFn&& write_chunk,
    std::size_t chunk_size = ZLIB_IN_CHUNK_SIZE) {
    vBytes in_chunk(chunk_size), out_chunk(ZLIB_OUT_CHUNK_SIZE);
    WipeBytesGuard in_chunk_wipe{in_chunk};
    WipeBytesGuard out_chunk_wipe{out_chunk};

    DeflateStream deflater(selectCompressionLevel(expected_input_size), MAX_WBITS);
    z_stream& strm = deflater.strm;
    std::size_t input_left = expected_input_size;
    bool finished = false;
    while (!finished) {
        throwIfSignalCancellationRequested();
        const std::size_t to_read = std::min(input_left, in_chunk.size());
        const std::size_t read_count = input.readSome(
            std::span<Byte>(in_chunk).first(to_read), "Read Error: Failed while reading input file.");
        throwIf(read_count != to_read, "Read Error: Input file changed while compressing.");
        input_left -= to_read;

        strm.next_in = in_chunk.data();
        strm.avail_in = static_cast<uInt>(read_count);
        const int flush = (input_left == 0) ? Z_FINISH : Z_NO_FLUSH;
        do {
            strm.next_out = out_chunk.data();
            strm.avail_out = static_cast<uInt>(out_chunk.size());
            const int ret = deflate(&strm, flush);
            throwIfSignalCancellationRequested();
            if (ret != Z_OK && ret != Z_STREAM_END) {
                throwError(strm.msg ? strCat("zlib deflate error: ", strm.msg) : strCat("zlib deflate error: ", ret));
            }
            const std::size_t produced = out_chunk.size() - strm.avail_out;
            if (produced > 0 && !write_chunk(std::span<const Byte>(out_chunk.data(), produced))) return false;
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
    std::size_t written = 0, observed = 0;
    const std::size_t chunk_size = max_stream_size < 256 * 1024 ? 256 * 1024 : ZLIB_IN_CHUNK_SIZE;
    const bool completed = deflateFromInputFile(input, expected_input_size, [&](std::span<const Byte> chunk) {
        if (chunk.size() > max_stream_size - written) {
            observed = written + chunk.size();
            return false;
        }
        written += chunk.size();
        output.write(chunk, WRITE_COMPLETE_ERROR);
        return true;
    }, chunk_size);
    if (!completed) return overLimit(max_stream_size, observed);
    output.close(WRITE_COMPLETE_ERROR);
    return {.status = CompressStatus::compressed};
}

[[nodiscard]] bool parallelDeflatePays(std::size_t input_size, unsigned threads) noexcept {
    return input_size >= PARALLEL_DEFLATE_MIN_SIZE &&
           threads >= (input_size <= LIBDEFLATE_WHOLE_BUFFER_LIMIT ? 3U : 2U);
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
    const std::size_t total_slices = (expected_input_size + PARALLEL_SLICE_SIZE - 1U) / PARALLEL_SLICE_SIZE;

    struct Slot {
        carrier_common::DefaultInitWipedVector<Byte> input;
        carrier_common::DefaultInitWipedVector<Byte> output;
        std::size_t length = 0, overlap = 0, produced = 0;
        uLong adler = 0;
        bool done = false;
    };
    const bool prime_slices = max_stream_size < PRIMED_SLICES_LIMIT;
    const std::size_t ring_slots = static_cast<std::size_t>(threads) + std::max<std::size_t>(2U, threads / 2U);
    const std::size_t slot_count = std::min<std::size_t>(total_slices, ring_slots);
    const std::size_t initial_window = std::min<std::size_t>(slot_count, max_stream_size / PARALLEL_SLICE_SIZE + 2U);
    std::vector<Slot> slots(slot_count);
    struct SlotsWipe {
        std::vector<Slot>& slots;
        ~SlotsWipe() {
            for (Slot& s : slots) {
                carrier_common::wipeAndRelease(s.input);
                carrier_common::wipeAndRelease(s.output);
            }
        }
    } slots_wipe{slots};

    vBytes prev_tail(total_slices > 1U ? SEAM_CHECK_SIZE : 0U);
    WipeBytesGuard prev_tail_wipe{prev_tail};

    OutputFile output(output_stage, COMPRESSED_OUTPUT_BUFFER_SIZE);
    const std::array<Byte, ZLIB_HEADER_SIZE> header{0x78, static_cast<Byte>(level == Z_BEST_SPEED ? 0x01 : 0x9C)};
    output.write(header, WRITE_COMPLETE_ERROR);
    std::size_t written = header.size(), observed = 0, next_written = 0;
    const std::size_t slice_limit = max_stream_size - ZLIB_TRAILER_SIZE;
    uLong adler = 1U;

    std::mutex state_mutex;
    std::condition_variable slot_freed;
    std::atomic<std::size_t> next_read{0};
    bool draining = false;
    std::atomic<bool> failed{false}, exceeded{false};
    const auto stopping = [&] {
        return failed.load(std::memory_order_relaxed) || exceeded.load(std::memory_order_relaxed) ||
               pendingSignalCancellation() != 0;
    };
    const auto stopAndWake = [&](std::atomic<bool>& flag) {
        { const std::lock_guard lock(state_mutex); flag = true; }
        slot_freed.notify_all();
    };

    const auto claimSlice = [&]() -> std::optional<std::size_t> {
        if (stopping()) return std::nullopt;
        const std::size_t index = next_read.fetch_add(1U, std::memory_order_relaxed);
        if (index >= total_slices) return std::nullopt;
        {
            std::unique_lock lock(state_mutex);
            while (index >= next_written + (next_written >= initial_window ? slot_count : initial_window)) {
                if (stopping()) return std::nullopt;
                slot_freed.wait_for(lock, std::chrono::milliseconds(20));
                if (stopping()) return std::nullopt;
            }
        }
        Slot& slot = slots[index % slot_count];
        if (slot.input.empty()) slot.input.resize(SEAM_CHECK_SIZE + PARALLEL_SLICE_SIZE);
        const std::size_t start = index * PARALLEL_SLICE_SIZE;
        slot.length = std::min(PARALLEL_SLICE_SIZE, expected_input_size - start);
        slot.overlap = index == 0 ? 0 : SEAM_CHECK_SIZE;
        Byte* const data = slot.input.data() + SEAM_CHECK_SIZE;
        preadExactFromFd(
            input.fd(), std::span<Byte>(data - slot.overlap, slot.overlap + slot.length),
            start - slot.overlap, "Read Error: Input file changed while compressing.");
        return index;
    };

    const auto drain = [&] {
        while (!failed.load(std::memory_order_relaxed) && !exceeded.load(std::memory_order_relaxed)) {
            std::size_t index = 0;
            {
                const std::lock_guard lock(state_mutex);
                if (next_written == total_slices || !slots[next_written % slot_count].done) {
                    draining = false;
                    return;
                }
                index = next_written;
            }
            Slot& slot = slots[index % slot_count];
            const Byte* const data = slot.input.data() + SEAM_CHECK_SIZE;
            if (index > 0U) {
                throwIf(slot.overlap != SEAM_CHECK_SIZE ||
                            std::memcmp(prev_tail.data(), data - SEAM_CHECK_SIZE, SEAM_CHECK_SIZE) != 0,
                        "Read Error: Input file changed while compressing.");
            }
            if (slot.produced > slice_limit - written) {
                observed = written + slot.produced + ZLIB_TRAILER_SIZE;
                stopAndWake(exceeded);
                return;
            }
            if (index + 1U < total_slices) {
                throwIf(slot.length < SEAM_CHECK_SIZE, "Internal Error: Short non-final deflate slice.");
                std::memcpy(prev_tail.data(), data + (slot.length - SEAM_CHECK_SIZE), SEAM_CHECK_SIZE);
            }
            adler = adler32_combine(adler, slot.adler, static_cast<z_off_t>(slot.length));
            written += slot.produced;
            output.write(std::span<const Byte>(slot.output.data(), slot.produced), WRITE_COMPLETE_ERROR);
            {
                const std::lock_guard lock(state_mutex);
                slot.done = false;
                ++next_written;
            }
            slot_freed.notify_all();
        }
    };

    const auto work = [&] {
        try {
            std::optional<DeflateStream> deflater;
            while (const auto claimed = claimSlice()) {
                if (stopping()) return;
                if (!deflater) deflater.emplace(level, -MAX_WBITS);
                z_stream& strm = deflater->strm;
                const std::size_t index = *claimed;
                Slot& slot = slots[index % slot_count];
                Byte* const data = slot.input.data() + SEAM_CHECK_SIZE;
                const bool final_slice = index + 1U == total_slices;
                throwIf(deflateReset(&strm) != Z_OK, "zlib: deflateReset failed");
                throwIf(prime_slices && slot.overlap != 0 &&
                            deflateSetDictionary(&strm, data - slot.overlap, static_cast<uInt>(slot.overlap)) != Z_OK,
                        "zlib: deflateSetDictionary failed");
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
                if ((final_slice ? ret != Z_STREAM_END : ret != Z_OK) || strm.avail_in != 0 || strm.avail_out == 0) {
                    throwError(strm.msg ? strCat("zlib deflate error: ", strm.msg) : strCat("zlib deflate error: ", ret));
                }
                slot.produced = slot.output.size() - strm.avail_out;
                slot.adler = static_cast<uLong>(libdeflate_adler32(1U, data, slot.length));
                bool should_drain = false;
                {
                    const std::lock_guard lock(state_mutex);
                    slot.done = true;
                    if (!draining && !failed.load(std::memory_order_relaxed) &&
                        !exceeded.load(std::memory_order_relaxed) &&
                        next_written < total_slices && slots[next_written % slot_count].done) {
                        draining = true;
                        should_drain = true;
                    }
                }
                if (should_drain) drain();
            }
        } catch (...) {
            stopAndWake(failed);
            throw;
        }
    };
    worker_team::run(std::min<std::size_t>(total_slices, threads), failed, work);
    throwIfSignalCancellationRequested();
    if (exceeded) return overLimit(max_stream_size, observed);
    throwIf(next_written != total_slices, "zlib: parallel deflate stopped early");

    std::array<Byte, 1> probe{};
    WipePodGuard<std::array<Byte, 1>> probe_wipe{probe};
    while (true) {
        throwIfSignalCancellationRequested();
        const ssize_t extra = ::pread(input.fd(), probe.data(), probe.size(), static_cast<off_t>(expected_input_size));
        if (extra < 0 && errno == EINTR) continue;
        throwIf(extra != 0, "Read Error: Input file changed while compressing.");
        break;
    }

    const auto checksum = storeBe32(static_cast<std::uint32_t>(adler));
    throwIf(checksum.size() > max_stream_size - written, "Internal Error: Parallel deflate overran its limit.");
    output.write(checksum, WRITE_COMPLETE_ERROR);
    output.close(WRITE_COMPLETE_ERROR);
    return {.status = CompressStatus::compressed};
}
} // namespace

CompressResult tryZlibCompressFileToMemory(
    InputFile& input,
    std::size_t expected_input_size,
    std::size_t max_stream_size,
    vBytes& output) {
    if (max_stream_size < ZLIB_MIN_STREAM_SIZE) return overLimit(max_stream_size);
    if (parallelDeflatePays(expected_input_size, deflateThreadCount()) ||
        expected_input_size > LIBDEFLATE_WHOLE_BUFFER_LIMIT) {
        return {.status = CompressStatus::needs_staging};
    }
    if (expected_input_size >= PARALLEL_DEFLATE_MIN_SIZE &&
        max_stream_size < PRIMED_SLICES_LIMIT &&
        max_stream_size <= expected_input_size / 8U &&
        sampledDataLooksIncompressible(input, expected_input_size)) {
        return {.status = CompressStatus::needs_staging};
    }
    return libdeflateCompressFileToMemory(input, expected_input_size, max_stream_size, output);
}

CompressResult zlibCompressFileToPath(
    InputFile& input,
    const StagingFile& output_stage,
    std::size_t expected_input_size,
    std::size_t max_stream_size) {
    if (max_stream_size < ZLIB_MIN_STREAM_SIZE) return overLimit(max_stream_size);
    if (const unsigned threads = deflateThreadCount(); parallelDeflatePays(expected_input_size, threads)) {
        return parallelDeflateFileToPath(input, output_stage, expected_input_size, max_stream_size, threads);
    }
    return zlibStreamCompressFileToPath(input, output_stage, expected_input_size, max_stream_size);
}

bool sampledDataLooksIncompressible(InputFile& input, std::size_t input_size) {
    constexpr std::size_t WINDOW_SIZE = 32 * 1024;
    constexpr std::size_t STRIDE_DENOM = 67;
    constexpr auto STAGE1 = std::to_array<std::size_t>({3, 11, 19, 28, 36, 45, 53, 62});
    constexpr auto STAGE2 = std::to_array<std::size_t>({7, 15, 24, 32, 41, 49, 58, 65});
    constexpr std::size_t TOTAL_WINDOWS = STAGE1.size() + STAGE2.size();
    constexpr std::size_t TOTAL_SAMPLED = WINDOW_SIZE * TOTAL_WINDOWS;
    constexpr std::size_t STAGE1_SAMPLED = WINDOW_SIZE * STAGE1.size();
    static_assert(TOTAL_SAMPLED * 4 == 2 * 1024 * 1024);
    if (input_size < TOTAL_SAMPLED * 4) return false;

    vBytes window(WINDOW_SIZE);
    WipeBytesGuard window_wipe{window};
    CompressorGuard compressor(selectCompressionLevel(input_size) == Z_BEST_SPEED ? 1 : LIBDEFLATE_LEVEL);
    throwIf(!compressor.c, "libdeflate: failed to allocate compressor");
    vBytes deflated(libdeflate_deflate_compress_bound(compressor.c, WINDOW_SIZE));
    WipeBytesGuard deflated_wipe{deflated};

    constexpr std::size_t SINGLE_MAX = WINDOW_SIZE - WINDOW_SIZE / 20;
    constexpr std::size_t TOTAL_FLOOR = TOTAL_SAMPLED - TOTAL_SAMPLED / 100;
    const std::size_t span = input_size - WINDOW_SIZE;
    std::size_t deflated_size = 0, completed = 0;

    const auto sample_stage = [&](std::span<const std::size_t> nums) -> bool {
        for (const std::size_t k : nums) {
            throwIfSignalCancellationRequested();
            const std::size_t offset = (span / STRIDE_DENOM) * k + ((span % STRIDE_DENOM) * k) / STRIDE_DENOM;
            preadExactFromFd(input.fd(), window, offset, "Read Error: Failed while reading input file.");
            const std::size_t produced = libdeflate_deflate_compress(
                compressor.c, window.data(), window.size(), deflated.data(), deflated.size());
            throwIf(produced == 0, "libdeflate: deflate compression failed");
            if (produced <= SINGLE_MAX) return false;
            deflated_size += produced;
            ++completed;
            if (deflated_size + (TOTAL_WINDOWS - completed) * deflated.size() < TOTAL_FLOOR) return false;
        }
        return true;
    };

    return sample_stage(STAGE1) &&
           deflated_size >= STAGE1_SAMPLED - STAGE1_SAMPLED / 100 &&
           sample_stage(STAGE2) &&
           deflated_size >= TOTAL_FLOOR;
}
