#pragma once

#include "common.h"
#include "file_utils.h"

#include <cstddef>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace conceal_internal {

inline constexpr std::size_t MAX_BLUESKY_IMAGE_SIZE = 2'000'000;
inline constexpr std::string_view BLUESKY_POSTING_NOTE =
    "You must use the \"create_bsky_post.py\" script (found in the repo src/bsky folder)\n "
    "to post the image to Bluesky.";

inline constexpr std::size_t
    MAX_PATH_ATTEMPTS        = 1024,
    BYTES_PER_KIBIBYTE       = 1024,
    DATA_FILENAME_MAX_LENGTH = 20,
    LARGE_FILE_SIZE          = 300 * 1024 * 1024,
    OUTPUT_STREAM_BUFFER     = 1 * 1024 * 1024;

inline constexpr std::string_view ENCRYPTION_RESULT =
    "XChaCha20-Poly1305, 256-bit key derived by Argon2id from the 128-bit recovery KEY.";

// Keeps a link-free compressed payload inode and its read descriptor together
// so resetting releases both fds and frees the inode's disk blocks at once.
struct CompressedStage {
    std::optional<StagingFile> stage;
    std::optional<InputFile> reader;

    void reset() noexcept {
        reader.reset();
        stage.reset();
    }
};

struct EncryptionInput {
    InputFile* file{nullptr};
    std::size_t size{0};
    bool is_compressed{true};
};

// Whether the payload may be stored uncompressed when compression does not
// shrink it. Bluesky cannot: its layout has no compression marker, and its
// recovery always inflates.
enum class RawStorage { allowed, forbidden };

// A fully written, fsynced image on a link-free StagingFile inode. It has no
// directory entry until finalizeConcealOutput gives it one.
struct ConcealFinalizeResult {
    RecoveryKey recovery_key{};
    StagingFile staged;
    std::size_t embedded_jpg_size{0};
    // Platform compatibility report; empty means none known.
    vString platforms;
    std::string_view platform_note{};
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

[[nodiscard]] StagingFile saveEmbeddedJpg(std::span<const Byte> segment_vec, std::span<const Byte> jpg_vec);

[[nodiscard]] std::string compressionBypassReason(InputFile& data_input, std::size_t source_data_size);
[[nodiscard]] bool beginCompressStep(std::size_t data_size, bool bypass_compression);
void clearCompressWait(bool wait_shown) noexcept;
void endCompressStep(bool wait_shown, std::string_view result);
[[nodiscard]] std::string percentText(std::size_t part, std::size_t whole);

// Validates the data file's name and prints the conceal header; returns the
// name to embed.
[[nodiscard]] std::string beginConceal(
    const fs::path& image_file_path,
    std::size_t cover_size,
    const fs::path& data_file_path,
    std::size_t data_size);

[[nodiscard]] std::size_t encryptedPayloadSize(std::size_t stored_size, const std::string& data_filename);

[[nodiscard]] EncryptionInput preparePayloadInput(
    InputFile& source_input,
    std::size_t source_data_size,
    bool bypass_compression,
    RawStorage raw_storage,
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
