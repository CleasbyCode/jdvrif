#include "sliced_inflate.h"
#include "deflate_slices.h"
#include "signal_utils.h"

#include <libdeflate.h>
#include <zlib.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <new>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace {
constexpr std::array<Byte, 4> SYNC_MARKER{0x00, 0x00, 0xFF, 0xFF};
// A final, empty fixed-Huffman block. libdeflate inflates only whole deflate
// streams, so this closes a slice that ends in a sync flush.
constexpr std::array<Byte, 2> CLOSING_BLOCK{0x03, 0x00};
constexpr std::size_t
    // Deflate stores what it cannot shrink, for a few bytes per 64 KiB block
    // at most: a slice, with the trailer, stays well inside this.
    MAX_COMPRESSED_SLICE_SIZE = PARALLEL_SLICE_SIZE + 64 * 1024,
    SLICE_BUFFER_SIZE = MAX_COMPRESSED_SLICE_SIZE + CLOSING_BLOCK.size(),
    // Bytes copied ahead of each marker search. Whatever follows a marker is
    // copied again for the next slice, so this stays small.
    SCAN_STEP = 16 * 1024,
    // Every slice is a whole write, so the output needs next to no buffer.
    OUTPUT_BUFFER_SIZE = 4 * 1024;

// Inflating a slice takes about twice as long as decrypting and writing it,
// and those stay on the calling thread, so more workers would sit idle.
constexpr unsigned MAX_INFLATE_WORKERS = 8;

// Bound retries within one slice. Across slices allow one further attempt
// per MiB successfully decoded, so tiny fragments cannot renew the budget.
constexpr unsigned MAX_JOIN_ATTEMPTS = 8;
} // namespace

unsigned slicedInflateWorkers(std::size_t stream_size, std::span<const Byte> first_payload) noexcept {
    if (stream_size < SLICED_INFLATE_MIN_SIZE) return 0;
    const unsigned workers = std::min(deflateThreadCount() - 1U, MAX_INFLATE_WORKERS);
    if (workers == 0 || stream_size >= PARALLEL_SLICE_SIZE) return workers;

    // Small ordinary zlib streams should never pay for a worker team. Two
    // candidate boundaries in the first authenticated chunk suggest at least
    // three slices. The actual decoder still checks every boundary and Adler.
    for (unsigned i = 0; i < 2; ++i) {
        if (first_payload.size() < SYNC_MARKER.size()) return 0;
        const auto* marker = static_cast<const Byte*>(::memmem(
            first_payload.data(), first_payload.size(), SYNC_MARKER.data(), SYNC_MARKER.size()));
        if (!marker) return 0;
        first_payload = first_payload.subspan(
            static_cast<std::size_t>(marker - first_payload.data()) + SYNC_MARKER.size());
    }
    return workers;
}

// libdeflate's decode tables describe the plaintext: wiped on release.
class SlicedInflateToFile::Decompressor {
public:
    Decompressor() {
        const libdeflate_options options = wipingLibdeflateOptions();
        handle_ = libdeflate_alloc_decompressor_ex(&options);
        if (handle_ == nullptr) throw std::bad_alloc();
    }
    ~Decompressor() { libdeflate_free_decompressor(handle_); }
    Decompressor(const Decompressor&) = delete;
    Decompressor& operator=(const Decompressor&) = delete;

    [[nodiscard]] libdeflate_decompressor* get() const noexcept { return handle_; }

private:
    libdeflate_decompressor* handle_{nullptr};
};

SlicedInflateToFile::SlicedInflateToFile(
    const StagingFile& output_stage,
    resource_limits::RecoveredByteLimit limit,
    unsigned workers)
    : output_(output_stage, OUTPUT_BUFFER_SIZE),
      limit_(limit),
      pending_(SLICE_BUFFER_SIZE),
      // One slice per worker plus a spare half-team, as in the sliced deflate.
      slices_(static_cast<std::size_t>(workers) + std::max(2U, workers / 2U)) {
    workers_.reserve(workers);
    for (unsigned index = 0; index < workers; ++index) {
        try {
            workers_.emplace_back([this](const std::stop_token& stop) { runWorker(stop); });
        } catch (const std::system_error&) {
            break;  // Refused: carry on with those already started.
        }
    }
}

void SlicedInflateToFile::inflateSlice(Decompressor& decompressor, Slice& slice) {
    if (slice.output.empty()) slice.output.resize(PARALLEL_SLICE_SIZE);
    std::size_t input_size = slice.input_size;
    if (!slice.last) {
        // Every input buffer has room for this.
        std::ranges::copy(CLOSING_BLOCK, slice.input.begin() + static_cast<std::ptrdiff_t>(input_size));
        input_size += CLOSING_BLOCK.size();
    }
    std::size_t consumed = 0;
    std::size_t produced = 0;
    const libdeflate_result result = libdeflate_deflate_decompress_ex(
        decompressor.get(),
        slice.input.data(), input_size,
        slice.output.data(), slice.output.size(),
        &consumed, &produced);
    slice.inflated = result == LIBDEFLATE_SUCCESS && consumed == input_size;
    slice.output_size = slice.inflated ? produced : 0;
    slice.adler = libdeflate_adler32(1U, slice.output.data(), slice.output_size);
}

void SlicedInflateToFile::runWorker(const std::stop_token& stop) {
    std::optional<Decompressor> decompressor;
    std::unique_lock lock(mutex_);
    while (submitted_changed_.wait(lock, stop, [this] { return next_inflate_ < submitted_; })) {
        if (stop.stop_requested()) return;
        Slice& slice = slices_[next_inflate_++ % slices_.size()];
        lock.unlock();
        try {
            if (!decompressor) decompressor.emplace();
            inflateSlice(*decompressor, slice);
        } catch (...) {
            slice.error = std::current_exception();
        }
        lock.lock();
        slice.done = true;
        slice_done_.notify_one();
    }
}

void SlicedInflateToFile::consumeHeader(std::span<const Byte>& stream_bytes) {
    while (header_size_ < ZLIB_HEADER_SIZE && !stream_bytes.empty()) {
        const Byte value = stream_bytes.front();
        stream_bytes = stream_bytes.subspan(1);
        if (header_size_++ == 0) {
            header_first_ = value;
            continue;
        }
        // RFC 1950: deflate with a 32 KiB window, a valid check value, and no
        // preset dictionary.
        constexpr Byte PRESET_DICTIONARY_FLAG = 0x20;
        if (header_first_ != 0x78 || (value & PRESET_DICTIONARY_FLAG) != 0 ||
            (header_first_ * 256U + value) % 31U != 0) {
            throw NotSlicedStream();
        }
    }
}

void SlicedInflateToFile::consume(std::span<const Byte> stream_bytes) {
    if (workers_.empty()) throw NotSlicedStream();
    consumeHeader(stream_bytes);
    while (!stream_bytes.empty()) {
        const std::size_t step = std::min({
            stream_bytes.size(), SCAN_STEP, MAX_COMPRESSED_SLICE_SIZE - pending_size_});
        // No slice of ours is this long without a boundary.
        if (step == 0) throw NotSlicedStream();
        std::memcpy(pending_.data() + pending_size_, stream_bytes.data(), step);
        // The marker may have begun in bytes already searched.
        const std::size_t search_from = pending_size_ - std::min(pending_size_, SYNC_MARKER.size() - 1U);
        const std::size_t filled = pending_size_ + step;
        const void* const found = ::memmem(
            pending_.data() + search_from, filled - search_from, SYNC_MARKER.data(), SYNC_MARKER.size());
        if (found == nullptr) {
            pending_size_ = filled;
            stream_bytes = stream_bytes.subspan(step);
            continue;
        }
        const std::size_t slice_size =
            static_cast<std::size_t>(static_cast<const Byte*>(found) - pending_.data()) + SYNC_MARKER.size();
        stream_bytes = stream_bytes.subspan(slice_size - pending_size_);
        submit(slice_size, /*last=*/false);
    }
}

void SlicedInflateToFile::submit(std::size_t slice_size, bool last) {
    throwIfSignalCancellationRequested();
    settle(1);
    // Only this thread adds slices, and the slot at the tail is free, so no
    // worker touches it until submitted_ moves.
    Slice& slice = slices_[submitted_ % slices_.size()];
    if (slice.input.empty()) slice.input.resize(SLICE_BUFFER_SIZE);
    std::swap(slice.input, pending_);
    slice.input_size = slice_size;
    slice.last = last;
    pending_size_ = 0;
    {
        const std::lock_guard lock(mutex_);
        slice.done = false;
        ++submitted_;
    }
    submitted_changed_.notify_one();
}

void SlicedInflateToFile::settle(std::size_t free_target) {
    while (head_ < submitted_) {
        Slice& slice = slices_[head_ % slices_.size()];
        {
            std::unique_lock lock(mutex_);
            if (!slice.done) {
                if (slices_.size() - (submitted_ - head_) >= free_target) return;
                slice_done_.wait(lock, [&] { return slice.done; });
            }
        }
        if (slice.error) std::rethrow_exception(slice.error);
        settleHead(slice);
        ++head_;
    }
}

void SlicedInflateToFile::settleHead(Slice& slice) {
    if (joined_.input_size == 0) {
        if (slice.inflated) {
            writeSlice(slice);
            return;
        }
        // Its end may have been a marker inside the compressed data. The rest
        // of the slice is then what follows, so hold on to this part.
        if (joined_.input.empty()) joined_.input.resize(SLICE_BUFFER_SIZE);
    } else if (++consecutive_joins_ > MAX_JOIN_ATTEMPTS ||
               ++total_joins_ > MAX_JOIN_ATTEMPTS + output_size_ / PARALLEL_SLICE_SIZE) {
        throw NotSlicedStream();
    }
    if (slice.input_size > MAX_COMPRESSED_SLICE_SIZE - joined_.input_size) throw NotSlicedStream();
    const bool first_part = joined_.input_size == 0;
    std::memcpy(joined_.input.data() + joined_.input_size, slice.input.data(), slice.input_size);
    joined_.input_size += slice.input_size;
    joined_.last = slice.last;
    if (first_part) return;

    Decompressor decompressor;
    inflateSlice(decompressor, joined_);
    if (!joined_.inflated) return;
    writeSlice(joined_);
    joined_.input_size = 0;
    consecutive_joins_ = 0;
}

void SlicedInflateToFile::writeSlice(const Slice& slice) {
    // Everything before this slice inflated cleanly, so the serial inflater
    // would have reached the limit here too: same errors as there.
    if (slice.output_size > limit_.bytes - output_size_) {
        if (limit_.local) resource_limits::throwRecoveredByteLimit(limit_);
        throw std::runtime_error("zlib inflate error: output exceeds safe size limit");
    }
    output_.write(std::span<const Byte>(slice.output.data(), slice.output_size), WRITE_COMPLETE_ERROR);
    output_size_ += slice.output_size;
    adler_ = static_cast<std::uint32_t>(
        adler32_combine(adler_, slice.adler, static_cast<z_off_t>(slice.output_size)));
}

std::size_t SlicedInflateToFile::finish() {
    // What is left is the last slice, then the big-endian Adler-32.
    if (pending_size_ <= ZLIB_TRAILER_SIZE) throw NotSlicedStream();
    const std::size_t slice_size = pending_size_ - ZLIB_TRAILER_SIZE;
    const std::uint32_t expected_adler =
        loadBe32(std::span<const Byte, ZLIB_TRAILER_SIZE>(pending_.data() + slice_size, ZLIB_TRAILER_SIZE));
    submit(slice_size, /*last=*/true);
    settle(slices_.size());
    if (joined_.input_size != 0 || adler_ != expected_adler || output_size_ == 0) throw NotSlicedStream();
    output_.close(WRITE_COMPLETE_ERROR);
    return output_size_;
}
