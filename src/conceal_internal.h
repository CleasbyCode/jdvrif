#pragma once

#include "common.h"
#include "encryption_input.h"
#include "file_utils.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <optional>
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
    OUTPUT_STREAM_BUFFER     = 1 * 1024 * 1024,
    SAMPLE_BYPASS_MIN_SIZE   = 2 * 1024 * 1024,
    FORMAT_BYPASS_MIN_SIZE   = 10 * 1024 * 1024,
    NO_STORED_SIZE_LIMIT     = std::numeric_limits<std::size_t>::max();

inline constexpr std::string_view ENCRYPTION_RESULT =
    "XChaCha20-Poly1305, 256-bit key derived by Argon2id from the 128-bit recovery KEY.";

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

struct PreparedPayload {
    std::optional<EncryptionInput> input;
    std::size_t stored_size_at_least{0};
    bool stored_size_exact{false};
};

[[nodiscard]] std::size_t maxStoredPayloadSize(
    std::size_t filename_length, std::size_t upper, const std::function<bool(std::size_t)>& encrypted_fits);

struct ConcealFinalizeResult {
    RecoveryKey recovery_key{};
    StagingFile staged;
    std::size_t embedded_jpg_size{0};
    vString platforms;
};

template <typename WriteFn>
[[nodiscard]] StagingFile writeToStagedOutput(WriteFn&& write_fn) {
    StagingFile staged(fs::path{}, "img");
    OutputFile out(staged, OUTPUT_STREAM_BUFFER);
    write_fn(out);
    out.close(WRITE_COMPLETE_ERROR, /*durable=*/true);
    return staged;
}

[[nodiscard]] std::string compressionBypassReason(
    InputFile& data_input, std::size_t source_data_size,
    std::size_t max_raw_stored_size = NO_STORED_SIZE_LIMIT);
[[nodiscard]] std::string percentText(std::size_t part, std::size_t whole);
[[nodiscard]] std::string beginConceal(
    const fs::path& image_file_path, std::size_t cover_size,
    const fs::path& data_file_path, std::size_t data_size);
[[nodiscard]] std::size_t encryptedPayloadSize(std::size_t stored_size, const std::string& data_filename);
[[nodiscard]] PreparedPayload preparePayloadInput(
    InputFile& source_input, std::size_t source_data_size, bool bypass_compression,
    std::size_t max_stored_size, std::string_view staging_tag, std::string_view compression_error,
    CompressedStage& compressed_stage);
[[nodiscard]] std::string describeCompression(
    std::size_t source_data_size, const EncryptionInput& input, std::string_view bypass_reason);
void finalizeConcealOutput(ConcealFinalizeResult& result);
void concealCarrierMode(
    vBytes& jpg_vec, Option option, const fs::path& image_file_path, const fs::path& data_file_path,
    InputFile& source_input, std::size_t source_data_size);

} // namespace conceal_internal
