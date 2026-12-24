#pragma once

// Parallel inflate for the zlib streams jdvrif's sliced deflate writes
// (compression.cpp).
//
// Those streams are made of slices that share no history, each but the last
// ending in a sync flush. The flush's empty stored block leaves the bytes
// 00 00 FF FF on a byte boundary, so the slices can be found and inflated on
// their own. Nothing in the image says so, and the same four bytes can also
// turn up inside compressed data, so a boundary is only ever a guess. It is
// checked by inflating what precedes it: that must be whole deflate blocks
// that end exactly there, refer back to nothing before their own start, and
// hold at most one slice of data. The stream's Adler-32 then covers the lot.
//
// A stream that fails any of this is not reported as corrupt. It may simply
// come from another version of jdvrif, whose slices do share history. The
// caller starts again with the serial inflater, which reads every zlib stream
// and gives the authoritative answer about damaged ones.

#include "carrier_common.h"
#include "common.h"
#include "file_utils.h"
#include "resource_limits.h"

#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <mutex>
#include <span>
#include <stop_token>
#include <thread>
#include <vector>

// A highly compressible sliced stream can describe many MiB in one frame.
inline constexpr std::size_t SLICED_INFLATE_MIN_SIZE = 32 * 1024;

// Thrown by SlicedInflateToFile for a stream it cannot inflate. The output
// written so far is to be discarded.
class NotSlicedStream final : public std::exception {
public:
    [[nodiscard]] const char* what() const noexcept override {
        return "Internal Error: Stream is not made of independent deflate slices.";
    }
};

// Workers to inflate `stream_size` bytes with, besides the calling thread.
// 0: use the serial inflater.
[[nodiscard]] unsigned slicedInflateWorkers(
    std::size_t stream_size, std::span<const Byte> first_payload) noexcept;

class SlicedInflateToFile {
public:
    // Truncates the staging inode. When no worker thread can be started,
    // consume() throws NotSlicedStream.
    SlicedInflateToFile(const StagingFile& output_stage, resource_limits::RecoveredByteLimit limit, unsigned workers);
    SlicedInflateToFile(const SlicedInflateToFile&) = delete;
    SlicedInflateToFile& operator=(const SlicedInflateToFile&) = delete;

    // The next piece of the zlib stream, of any size. Splits it into slices
    // for the workers, and writes out finished ones in order.
    void consume(std::span<const Byte> stream_bytes);

    // Call once the whole stream has been consumed. Returns the output size.
    [[nodiscard]] std::size_t finish();

private:
    // Slices hold compressed payload and plaintext: wiped on release.
    using Buffer = carrier_common::DefaultInitWipedVector<Byte>;

    struct Slice {
        Buffer input;
        std::size_t input_size{0};
        bool last{false};
        Buffer output;
        std::size_t output_size{0};
        std::uint32_t adler{0};
        bool inflated{false};
        // Set by a worker under mutex_, read by the caller after it.
        bool done{false};
        std::exception_ptr error;
    };

    class Decompressor;

    static void inflateSlice(Decompressor& decompressor, Slice& slice);
    void runWorker(const std::stop_token& stop);
    void consumeHeader(std::span<const Byte>& stream_bytes);
    void submit(std::size_t slice_size, bool last);
    // Writes finished slices from the head of the ring: those ready now, or
    // (wait) until `free_target` slots are free.
    void settle(std::size_t free_target);
    void settleHead(Slice& slice);
    void writeSlice(const Slice& slice);

    OutputFile output_;
    resource_limits::RecoveredByteLimit limit_;
    std::size_t output_size_{0};
    std::uint32_t adler_{1};

    std::size_t header_size_{0};
    Byte header_first_{0};
    // The slice being collected.
    Buffer pending_;
    std::size_t pending_size_{0};
    // Slices whose end turned out not to be one, joined until they inflate.
    Slice joined_;
    unsigned consecutive_joins_{0};
    std::size_t total_joins_{0};

    std::vector<Slice> slices_;     // ring
    std::size_t head_{0};           // next to write; caller only
    std::mutex mutex_;              // next_inflate_, submitted_, Slice::done
    std::condition_variable_any submitted_changed_;
    std::condition_variable slice_done_;
    std::size_t next_inflate_{0};
    std::size_t submitted_{0};
    // Last: stopped and joined before anything they use is destroyed.
    std::vector<std::jthread> workers_;
};
