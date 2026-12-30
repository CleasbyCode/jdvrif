#include "conceal_internal.h"

#include "compression.h"
#include "encryption.h"
#include "key_codec.h"
#include "signal_utils.h"
#include "step_output.h"

#include <algorithm>
#include <array>
#include <functional>
#include <span>
#include <string>
#include <string_view>

#include <unistd.h>

namespace conceal_internal {

namespace {

constexpr std::size_t FORMAT_HEADER_SIZE = 16;
constexpr std::size_t MAX_PATH_ATTEMPTS = 1024;
constexpr std::string_view BLUESKY_POSTING_NOTE =
    "You must use the \"create_bsky_post.py\" script (found in the repo src/bsky folder)\n "
    "to post the image to Bluesky.";
constexpr const char* KEY_DELIVERY_ERROR = "Output Error: Failed to deliver recovery KEY.";
constexpr const char* REPORT_ERROR = "Output Error: Failed to report committed output image.";

[[nodiscard]] std::string validateDataFilename(const fs::path& data_file_path) {
    std::string data_filename = data_file_path.filename().string();
    throwIf(!hasSafeEmbeddedFilename(data_file_path.filename()),
            "Data File Error: Embedded filename is unsafe. "
            "Filenames may not begin with '.' or '-', and must be valid UTF-8 "
            "without control or bidirectional-formatting characters.");
    throwIf(data_filename.size() > DATA_FILENAME_MAX_LENGTH,
            "Data File Error: For compatibility requirements, "
            "data filename must not exceed 20 bytes (UTF-8). "
            "Non-ASCII characters use 2-4 bytes each.");
    return data_filename;
}

[[nodiscard]] bool isMpegAudioFrameHeader(std::span<const Byte> header) noexcept {
    if (header.size() < 3 || header[0] != 0xFF || (header[1] & 0xE0) != 0xE0) return false;
    const unsigned layer_bits = (header[1] >> 1) & 0x03;
    if (layer_bits == 0x00) return (header[1] & 0xF0) == 0xF0 && ((header[2] >> 2) & 0x0F) <= 12;
    if (layer_bits == 0x03) return false;
    return ((header[1] >> 3) & 0x03) != 0x01 && (header[2] >> 4) != 0x0F && ((header[2] >> 2) & 0x03) != 0x03;
}

struct DetectedFormat {
    std::string_view name{};
    bool verify_with_samples{false};
};

[[nodiscard]] DetectedFormat detectCompressedFormat(std::span<const Byte> header) noexcept {
    using namespace std::string_view_literals;
    const auto has = [header](std::string_view sig, std::size_t at = 0) noexcept {
        return header.size() >= at + sig.size() &&
               std::equal(sig.begin(), sig.end(), header.begin() + static_cast<std::ptrdiff_t>(at),
                          [](char a, Byte b) static noexcept { return static_cast<Byte>(a) == b; });
    };
    struct SigEntry {
        std::size_t offset;
        std::string_view sig;
        std::string_view name;
        bool verify;
    };
    static constexpr auto TABLE = std::to_array<SigEntry>({
        {0, "PK\x03\x04"sv,                     "ZIP",            true },
        {0, "PK\x05\x06"sv,                     "ZIP",            true },
        {0, "PK\x07\x08"sv,                     "ZIP",            true },
        {0, "Rar!\x1a\x07"sv,                   "RAR",            true },
        {0, "7z\xbc\xaf\x27\x1c"sv,             "7-Zip",          true },
        {0, "\x1f\x8b"sv,                       "gzip",           false},
        {0, "\xfd" "7zXZ\x00"sv,                "xz",             false},
        {0, "LZIP"sv,                           "lzip",           false},
        {0, "\x04\x22\x4d\x18"sv,               "LZ4",            false},
        {0, "\x28\xb5\x2f\xfd"sv,               "Zstandard",      false},
        {0, "MSCF\x00\x00\x00\x00"sv,           "CAB",            true },
        {0, "\xed\xab\xee\xdb"sv,               "RPM",            true },
        {0, "!<arch>\ndebian"sv,                "Debian package", true },
        {0, "\xff\xd8\xff"sv,                   "JPEG",           false},
        {0, "\x89PNG\r\n\x1a\n"sv,              "PNG",            false},
        {0, "GIF87a"sv,                         "GIF",            false},
        {0, "GIF89a"sv,                         "GIF",            false},
        {0, "\xff\x0a"sv,                       "JPEG XL",        false},
        {0, "\x00\x00\x00\x0cJXL \r\n\x87\n"sv, "JPEG XL",        false},
        {4, "ftyp"sv,                           "MP4/ISO media",  true },
        {0, "\x1a\x45\xdf\xa3"sv,               "Matroska/WebM",  true },
        {0, "OggS"sv,                           "Ogg",            true },
        {0, "fLaC"sv,                           "FLAC",           false},
        {0, "ID3"sv,                            "MP3",            true },
    });

    if (has("BZh"sv) && header.size() > 3 && header[3] >= '1' && header[3] <= '9') return {"bzip2", false};
    if (has("RIFF"sv) && has("WEBP"sv, 8)) return {"WebP", false};
    for (const auto& entry : TABLE) {
        if (has(entry.sig, entry.offset)) return {entry.name, entry.verify};
    }
    if (isMpegAudioFrameHeader(header)) return {"MPEG audio", false};
    return {};
}

[[nodiscard]] DetectedFormat alreadyCompressedFormat(InputFile& input) {
    constexpr std::string_view READ_ERROR = "Read Error: Failed while reading input file.";
    input.rewind(READ_ERROR);
    std::array<Byte, FORMAT_HEADER_SIZE> header{};
    WipePodGuard<std::array<Byte, FORMAT_HEADER_SIZE>> header_wipe{header};
    const std::size_t n = input.readSome(header, READ_ERROR);
    return detectCompressedFormat(std::span<const Byte>(header).first(n));
}

// Render KEY directly into a wiped stack array and write straight to fd 1 so
// stdio / heap buffers never retain KEY characters.
void deliverRecoveryKeySecurely(
    const RecoveryKey& recovery_key,
    std::array<char, RECOVERY_KEY_DISPLAY_CHARS>& display) {
    throwIf(!recovery_key.valid, KEY_DELIVERY_ERROR);
    encodeRecoveryKeyDisplay(recovery_key.secret, display);
    writeStdout("\nRecovery KEY: [***");
    flushStdoutOrThrow(KEY_DELIVERY_ERROR);
    writeAllToFd(
        STDOUT_FILENO,
        std::span<const Byte>(reinterpret_cast<const Byte*>(display.data()), display.size()),
        KEY_DELIVERY_ERROR);
}

[[nodiscard]] CommittedOutputFile commitStagedImage(const StagingFile& staged) {
    for (std::size_t attempt = 0; attempt < MAX_PATH_ATTEMPTS; ++attempt) {
        const fs::path candidate = randomCandidatePath({}, "jrif_", ".jpg", 9);
        if (auto committed = tryCommitStagingFileWithRollbackNoReplace(
                staged, candidate, "Write File Error: Failed to commit output image")) {
            return std::move(*committed);
        }
    }
    throwError("Write File Error: Could not create a unique output filename.");
}

} // namespace

std::string compressionBypassReason(
    InputFile& data_input,
    std::size_t source_data_size,
    std::size_t max_raw_stored_size) {
    if (source_data_size > max_raw_stored_size || source_data_size < SAMPLE_BYPASS_MIN_SIZE) return {};
    if (source_data_size > FORMAT_BYPASS_MIN_SIZE) {
        const DetectedFormat detected = alreadyCompressedFormat(data_input);
        if (!detected.name.empty()) {
            if (!detected.verify_with_samples || sampledDataLooksIncompressible(data_input, source_data_size)) {
                return strCat("skipped (file header shows ", detected.name, " data, already compressed).");
            }
            return {};
        }
    }
    if (sampledDataLooksIncompressible(data_input, source_data_size)) {
        return "skipped (samples of the file do not compress).";
    }
    return {};
}

std::string percentText(std::size_t part, std::size_t whole) {
    const std::size_t percent = whole == 0 ? 0 : part * 100 / whole;
    return percent == 0 && part > 0 ? std::string("<1%") : strCat(percent, '%');
}

std::string beginConceal(
    const fs::path& image_file_path,
    std::size_t cover_size,
    const fs::path& data_file_path,
    std::size_t data_size) {
    std::string data_filename = validateDataFilename(data_file_path);
    writeStdoutLn(strCat("\nCover image: ", displaySafeFilename(image_file_path), " (", formatSize(cover_size), ")."));
    writeStdoutLn(strCat("Data file:   ", data_filename, " (", formatSize(data_size), ").\n"));
    return data_filename;
}

std::size_t encryptedPayloadSize(std::size_t stored_size, const std::string& data_filename) {
    return computeStreamEncryptedSizePrefixed(stored_size, 1 + data_filename.size());
}

std::size_t maxStoredPayloadSize(
    std::size_t filename_length,
    std::size_t upper,
    const std::function<bool(std::size_t)>& encrypted_fits) {
    const auto fits = [&](std::size_t stored) {
        return encrypted_fits(computeStreamEncryptedSizePrefixed(stored, 1 + filename_length));
    };
    if (!fits(0)) return 0;
    std::size_t lower = 0;
    while (lower < upper) {
        const std::size_t mid = lower + (upper - lower + 1) / 2;
        if (fits(mid)) lower = mid;
        else upper = mid - 1;
    }
    return lower;
}

PreparedPayload preparePayloadInput(
    InputFile& source_input,
    std::size_t source_data_size,
    bool bypass_compression,
    std::size_t max_stored_size,
    std::string_view staging_tag,
    std::string_view compression_error,
    CompressedStage& compressed_stage) {
    const EncryptionInput raw_input{.file = &source_input, .size = source_data_size, .is_compressed = false};
    const bool raw_fits = source_data_size <= max_stored_size;
    if (bypass_compression) {
        throwIf(!raw_fits, "Internal Error: Compression skipped for a payload that does not fit.");
        return {.input = raw_input};
    }

    const std::size_t stream_limit = raw_fits ? source_data_size - 1U : max_stored_size;
    const auto over_limit = [&](const CompressResult& res) -> PreparedPayload {
        compressed_stage.reset();
        if (raw_fits) return {.input = raw_input};
        if (source_data_size <= res.stream_size_at_least) {
            return {.input = std::nullopt, .stored_size_at_least = source_data_size, .stored_size_exact = true};
        }
        return {.input = std::nullopt, .stored_size_at_least = res.stream_size_at_least};
    };

    const CompressResult mem_res =
        tryZlibCompressFileToMemory(source_input, source_data_size, stream_limit, compressed_stage.memory);
    if (mem_res.status == CompressStatus::over_limit) return over_limit(mem_res);
    if (mem_res.status == CompressStatus::compressed) {
        throwIf(compressed_stage.memory.empty() || compressed_stage.memory.size() > stream_limit, compression_error);
        return {.input = EncryptionInput{
            .file = nullptr,
            .memory = std::span<const Byte>(compressed_stage.memory),
            .size = compressed_stage.memory.size(),
            .is_compressed = true,
        }};
    }

    const StagingFile& staged_file = compressed_stage.stage.emplace(fs::path{}, staging_tag);
    const CompressResult staged_res =
        zlibCompressFileToPath(source_input, staged_file, source_data_size, stream_limit);
    if (staged_res.status == CompressStatus::over_limit) return over_limit(staged_res);
    const std::size_t compressed_size = staged_file.size(compression_error);
    throwIf(compressed_size == 0 || compressed_size > stream_limit, compression_error);
    InputFile& reader = compressed_stage.reader.emplace(staged_file, compression_error);
    return {.input = EncryptionInput{.file = &reader, .size = compressed_size, .is_compressed = true}};
}

std::string describeCompression(
    std::size_t source_data_size,
    const EncryptionInput& input,
    std::string_view bypass_reason) {
    if (!bypass_reason.empty()) return std::string(bypass_reason);
    if (!input.is_compressed) return "no size reduction, stored uncompressed.";
    return strCat(formatSize(source_data_size), " -> ", formatSize(input.size), " (",
                  percentText(source_data_size - input.size, source_data_size), " smaller).");
}

// Commit the durable image before printing the KEY so a post-KEY failure can
// never lose it; roll back the pinned inode if KEY delivery fails before the
// full KEY is written to fd 1.
void finalizeConcealOutput(ConcealFinalizeResult& result) {
    std::array<char, RECOVERY_KEY_DISPLAY_CHARS> display{};
    WipePodGuard<std::array<char, RECOVERY_KEY_DISPLAY_CHARS>> wipe_display{display};
    CommittedOutputFile committed = commitStagedImage(result.staged);

    try {
        writeStdout("\nPlatform compatibility for output image:-\n\n");
        if (result.platforms.empty()) {
            writeStdoutLn("Unknown!\n\n Due to the large file size of the output JPG image, "
                          "I'm unaware of any\n compatible platforms that this image can be "
                          "posted on. Local use only?");
        } else {
            for (const auto& s : result.platforms) {
                writeStdoutLn(strCat(" ✓ ", s));
            }
        }
        if (std::ranges::contains(result.platforms, BLUESKY_PLATFORM)) {
            writeStdoutLn(strCat("\n ", BLUESKY_POSTING_NOTE));
        }

        throwIfSignalCancellationRequested();
        deliverRecoveryKeySecurely(result.recovery_key, display);
        wipeValue(display);
    } catch (...) {
        committed.rollbackNoThrow();
        throw;
    }
    committed.releaseIdentityNoThrow();
    result.recovery_key.wipe();

    writeStdout("***]\n\nImportant: Keep your KEY safe, so that you can extract the hidden file.\n\n");
    writeStdoutLn(strCat("Saved \"file-embedded\" JPG image: ", committed.path().string(),
                         " (", result.embedded_jpg_size, " bytes).\n\nComplete!\n"));
    flushStdoutOrThrow(REPORT_ERROR);
}

} // namespace conceal_internal
