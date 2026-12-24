#pragma once

#include "common.h"
#include "encryption_input.h"
#include "file_utils.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace conceal_internal {

inline constexpr std::size_t MAX_BLUESKY_IMAGE_SIZE = 2'000'000;
inline constexpr std::uint64_t MAX_BLUESKY_IMAGE_DIMENSION = 16'384;
inline constexpr std::uint64_t MAX_BLUESKY_IMAGE_PIXELS = 40'000'000;
[[nodiscard]] constexpr bool fitsBluesky(std::size_t bytes, std::uint64_t width, std::uint64_t height) noexcept {
    return bytes <= MAX_BLUESKY_IMAGE_SIZE &&
           width <= MAX_BLUESKY_IMAGE_DIMENSION &&
           height <= MAX_BLUESKY_IMAGE_DIMENSION &&
           width * height <= MAX_BLUESKY_IMAGE_PIXELS;
}

inline constexpr std::string_view BLUESKY_PLATFORM = "Bluesky";

inline constexpr std::size_t
    BYTES_PER_KIBIBYTE       = 1024,
    DATA_FILENAME_MAX_LENGTH = 20,
    LARGE_FILE_SIZE          = 300 * 1024 * 1024,
    OUTPUT_STREAM_BUFFER     = 1 * 1024 * 1024;

inline constexpr std::string_view ENCRYPTION_RESULT =
    "XChaCha20-Poly1305, 256-bit key derived by Argon2id from the 128-bit recovery KEY.";

// Keeps either an in-memory wiped libdeflate stream or a link-free compressed
// payload inode and its read descriptor together so resetting wipes memory or
// releases both fds and frees the inode's disk blocks at once.
struct CompressedStage {
    vBytes memory{};
    WipeBytesGuard memory_wipe{memory};
    std::optional<StagingFile> stage;
    std::optional<InputFile> reader;

    CompressedStage() = default;
    CompressedStage(const CompressedStage&) = delete;
    CompressedStage& operator=(const CompressedStage&) = delete;

    void reset() noexcept {
        wipeContainerCapacity(memory);
        reader.reset();
        stage.reset();
    }
};

inline constexpr std::size_t
    SAMPLE_BYPASS_MIN_SIZE = 2 * 1024 * 1024,
    FORMAT_BYPASS_MIN_SIZE = 10 * 1024 * 1024;

// A stored-payload budget that never binds (used when no explicit cap applies).
inline constexpr std::size_t NO_STORED_SIZE_LIMIT = std::numeric_limits<std::size_t>::max();

// preparePayloadInput's result. `input` is empty when no stored form of the
// payload fits the budget. Compression then stopped as soon as that was
// certain, and nothing was kept.
struct PreparedPayload {
    std::optional<EncryptionInput> input;
    // Without `input`: the smallest stored form is at least this many bytes,
    // always more than the budget. It is exact (the input stored uncompressed)
    // when stored_size_exact is set, and otherwise only as tight as the point
    // where compression stopped.
    std::size_t stored_size_at_least{0};
    bool stored_size_exact{false};
};

// The largest stored payload size in [0, upper] whose encrypted form, behind
// this filename's prefix, satisfies `encrypted_fits`; 0 when not even an empty
// payload's does. `encrypted_fits` must be monotone: once false for a size,
// false for every larger one.
[[nodiscard]] std::size_t maxStoredPayloadSize(
    std::size_t filename_length,
    std::size_t upper,
    const std::function<bool(std::size_t)>& encrypted_fits);

// A fully written, fsynced image on a link-free StagingFile inode. It has no
// directory entry until finalizeConcealOutput gives it one.
struct ConcealFinalizeResult {
    RecoveryKey recovery_key{};
    StagingFile staged;
    std::size_t embedded_jpg_size{0};
    // Platform compatibility report; empty means none known.
    vString platforms;
};

template<typename WriteFn>
[[nodiscard]] StagingFile writeToStagedOutput(WriteFn&& write_fn) {
    StagingFile staged(fs::path{}, "img");
    // OutputFile's internal 1 MiB buffer batches consecutive small appends;
    // spans at least as large as the buffer go straight to write(2). See
    // file_utils OutputFile for which writes that actually coalesces.
    OutputFile out(staged, OUTPUT_STREAM_BUFFER);
    write_fn(out);
    // Durable close: the recovery KEY is printed and then discarded, so the
    // image it unlocks must already be on stable storage before it is named and
    // the KEY shown -- a KEY for an image lost to a crash is unrecoverable.
    out.close(WRITE_COMPLETE_ERROR, /*durable=*/true);
    return staged;
}

[[nodiscard]] std::string compressionBypassReason(
    InputFile& data_input,
    std::size_t source_data_size,
    std::size_t max_raw_stored_size = NO_STORED_SIZE_LIMIT);
[[nodiscard]] std::string percentText(std::size_t part, std::size_t whole);

// Validates the data file's name and prints the conceal header; returns the
// name to embed.
[[nodiscard]] std::string beginConceal(
    const fs::path& image_file_path,
    std::size_t cover_size,
    const fs::path& data_file_path,
    std::size_t data_size);

[[nodiscard]] std::size_t encryptedPayloadSize(std::size_t stored_size, const std::string& data_filename);

// Compresses the payload (unless bypassed) and keeps whichever allowed form is
// smaller, within max_stored_size bytes: the most this mode can store with
// this filename, so compression of a payload that cannot fit stops early.
[[nodiscard]] PreparedPayload preparePayloadInput(
    InputFile& source_input,
    std::size_t source_data_size,
    bool bypass_compression,
    std::size_t max_stored_size,
    std::string_view staging_tag,
    std::string_view compression_error,
    CompressedStage& compressed_stage);

[[nodiscard]] std::string describeCompression(
    std::size_t source_data_size,
    const EncryptionInput& input,
    std::string_view bypass_reason);

void finalizeConcealOutput(ConcealFinalizeResult& result);

void concealCarrierMode(
    vBytes& jpg_vec,
    Option option,
    const fs::path& image_file_path,
    const fs::path& data_file_path,
    InputFile& source_input,
    std::size_t source_data_size);

} // namespace conceal_internal
