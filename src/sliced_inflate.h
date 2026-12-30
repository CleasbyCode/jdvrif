#pragma once

// Parallel inflate for independent sync-flushed deflate slices written by compression.cpp.
// Any slice failure throws NotSlicedStream so the caller falls back to serial inflate.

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

inline constexpr std::size_t SLICED_INFLATE_MIN_SIZE = 32 * 1024;

class NotSlicedStream final : public std::exception {
public:
    [[nodiscard]] const char* what() const noexcept override {
        return "Internal Error: Stream is not made of independent deflate slices.";
    }
};

[[nodiscard]] unsigned slicedInflateWorkers(
    std::size_t stream_size, std::span<const Byte> first_payload) noexcept;

class SlicedInflateToFile {
public:
    SlicedInflateToFile(const StagingFile& output_stage, resource_limits::RecoveredByteLimit limit, unsigned workers);
    SlicedInflateToFile(const SlicedInflateToFile&) = delete;
    SlicedInflateToFile& operator=(const SlicedInflateToFile&) = delete;

    void consume(std::span<const Byte> stream_bytes);
    [[nodiscard]] std::size_t finish();

private:
    using Buffer = carrier_common::DefaultInitWipedVector<Byte>;

    struct Slice {
        Buffer input;
        std::size_t input_size{0};
        bool last{false};
        Buffer output;
        std::size_t output_size{0};
        std::uint32_t adler{0};
        bool inflated{false}, done{false};
        std::exception_ptr error;
    };

    class Decompressor;

    static void inflateSlice(Decompressor& decompressor, Slice& slice);
    void runWorker(const std::stop_token& stop);
    void consumeHeader(std::span<const Byte>& stream_bytes);
    void submit(std::size_t slice_size, bool last);
    void settle(std::size_t free_target);
    void settleHead(Slice& slice);
    void writeSlice(const Slice& slice);

    OutputFile output_;
    resource_limits::RecoveredByteLimit limit_;
    std::size_t output_size_{0};
    std::uint32_t adler_{1};

    std::size_t header_size_{0};
    Byte header_first_{0};
    Buffer pending_;
    std::size_t pending_size_{0};
    Slice joined_;
    unsigned consecutive_joins_{0};
    std::size_t total_joins_{0};

    std::vector<Slice> slices_;
    std::size_t head_{0};
    std::mutex mutex_;
    std::condition_variable_any submitted_changed_;
    std::condition_variable slice_done_;
    std::size_t next_inflate_{0}, submitted_{0};
    // Declared last so workers join before shared state is destroyed.
    std::vector<std::jthread> workers_;
};
