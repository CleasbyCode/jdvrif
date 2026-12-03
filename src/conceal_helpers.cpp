#include "conceal_internal.h"

#include "compression.h"
#include "encryption.h"
#include "key_codec.h"
#include "signal_utils.h"
#include "step_output.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <format>
#include <print>
#include <span>
#include <string>
#include <string_view>

#include <sys/ioctl.h>
#include <unistd.h>

namespace conceal_internal {

namespace {

constexpr std::size_t
    COMPRESS_BYPASS_SIZE = 10 * 1024 * 1024,
    FORMAT_HEADER_SIZE   = 16;

constexpr std::string_view LARGE_FILE_WAIT =
    " Please wait. Larger data files will take longer to complete this process.";

constexpr const char* KEY_DELIVERY_ERROR = "Output Error: Failed to deliver recovery KEY.";
constexpr const char* REPORT_ERROR = "Output Error: Failed to report committed output image.";

[[nodiscard]] std::string validateDataFilename(const fs::path& data_file_path) {
    std::string data_filename = data_file_path.filename().string();
    throwIf(
        !hasSafeEmbeddedFilename(data_file_path.filename()),
        "Data File Error: Embedded filename is unsafe. "
        "Filenames may not begin with '.' or '-', and must be valid UTF-8 "
        "without control or bidirectional-formatting characters.");
    throwIf(
        data_filename.size() > DATA_FILENAME_MAX_LENGTH,
        "Data File Error: For compatibility requirements, "
        "data filename must not exceed 20 bytes (UTF-8). "
        "Non-ASCII characters use 2-4 bytes each.");
    return data_filename;
}

// MPEG audio frame header (MP3, MP2, ADTS AAC). The 11-bit sync alone is not
// enough: a UTF-16LE byte-order mark (FF FE) and 0xFF padding both carry it,
// and both head highly compressible files. Those two decode as Layer I, which
// is not accepted here (it is all but extinct, and merely gets compressed);
// the reserved version, bitrate and sample-rate values are refused as well.
[[nodiscard]] bool isMpegAudioFrameHeader(std::span<const Byte> header) {
    if (header.size() < 3 || header[0] != 0xFF || (header[1] & 0xE0) != 0xE0) return false;
    const unsigned layer_bits = (header[1] >> 1) & 0x03;
    if (layer_bits == 0x00) {
        // ADTS AAC: 12-bit sync and a defined sampling-frequency index.
        return (header[1] & 0xF0) == 0xF0 && ((header[2] >> 2) & 0x0F) <= 12;
    }
    if (layer_bits == 0x03) return false;                // Layer I
    return ((header[1] >> 3) & 0x03) != 0x01             // reserved MPEG version
        && (header[2] >> 4) != 0x0F                      // invalid bitrate index
        && ((header[2] >> 2) & 0x03) != 0x03;            // reserved sample rate
}

// Names the format when the data file's leading bytes show one that is already
// entropy-coded, so a zlib pass gains ~0%; empty otherwise. The header, not the
// extension, decides: a renamed archive is still recognized, and a text file
// named ".zip" is still compressed. Only consulted for large default-mode
// inputs (compressionBypassReason), to save the time of a pointless
// multi-megabyte deflate; everywhere else the payload is compressed and the
// smaller of the two forms is kept. Executables are deliberately absent: they
// typically deflate by 30-50%.
[[nodiscard]] std::string_view detectCompressedFormat(std::span<const Byte> header) {
    const auto has = [header](std::string_view signature, std::size_t at = 0) {
        return header.size() >= at + signature.size()
            && std::equal(signature.begin(), signature.end(), header.begin() + static_cast<std::ptrdiff_t>(at),
                   [](char a, Byte b) { return static_cast<Byte>(a) == b; });
    };
    using namespace std::string_view_literals;

    // Archives and compressed streams (ZIP also covers jar, apk, docx, odt, epub).
    if (has("PK\x03\x04"sv) || has("PK\x05\x06"sv) || has("PK\x07\x08"sv)) return "ZIP";
    if (has("Rar!\x1a\x07"sv)) return "RAR";
    if (has("7z\xbc\xaf\x27\x1c"sv)) return "7-Zip";
    if (has("\x1f\x8b"sv)) return "gzip";
    if (has("BZh"sv) && header.size() > 3 && header[3] >= '1' && header[3] <= '9') return "bzip2";
    if (has("\xfd" "7zXZ\x00"sv)) return "xz";
    if (has("LZIP"sv)) return "lzip";
    if (has("\x04\x22\x4d\x18"sv)) return "LZ4";
    if (has("\x28\xb5\x2f\xfd"sv)) return "Zstandard";
    if (has("MSCF\x00\x00\x00\x00"sv)) return "CAB";
    if (has("\xed\xab\xee\xdb"sv)) return "RPM";
    if (has("!<arch>\ndebian"sv)) return "Debian package";
    // Images.
    if (has("\xff\xd8\xff"sv)) return "JPEG";
    if (has("\x89PNG\r\n\x1a\n"sv)) return "PNG";
    if (has("GIF87a"sv) || has("GIF89a"sv)) return "GIF";
    if (has("RIFF"sv) && has("WEBP"sv, 8)) return "WebP";
    if (has("\xff\x0a"sv) || has("\x00\x00\x00\x0cJXL \r\n\x87\n"sv)) return "JPEG XL";
    // Audio and video. "ftyp" at offset 4 is ISO media: MP4, MOV, M4A, HEIC, AVIF.
    if (has("ftyp"sv, 4)) return "MP4/ISO media";
    if (has("\x1a\x45\xdf\xa3"sv)) return "Matroska/WebM";
    if (has("OggS"sv)) return "Ogg";
    if (has("fLaC"sv)) return "FLAC";
    if (has("ID3"sv)) return "MP3";
    if (isMpegAudioFrameHeader(header)) return "MPEG audio";
    return {};
}

// The format the data file's header names as already compressed; empty when
// it names none.
[[nodiscard]] std::string_view alreadyCompressedFormat(InputFile& input) {
    constexpr std::string_view READ_ERROR = "Read Error: Failed while reading input file.";
    input.rewind(READ_ERROR);
    std::array<Byte, FORMAT_HEADER_SIZE> header{};
    WipePodGuard<std::array<Byte, FORMAT_HEADER_SIZE>> header_wipe{header};
    const std::size_t header_size = input.readSome(header, READ_ERROR);
    return detectCompressedFormat(std::span<const Byte>(header).first(header_size));
}

// stdio cannot be retried after a failed flush (glibc discards what it could
// not write), so only explain the failure: a signal that interrupted the write
// is a cancellation, and anything else is reported as `error_message`.
void flushStdoutOrThrow(const char* error_message) {
    if (std::fflush(stdout) != 0 || std::ferror(stdout) != 0) {
        throwIfSignalCancellationRequested();
        throwError(error_message);
    }
}

// std::print / std::format would stage the KEY's text in a heap buffer that is
// freed without being zeroed, undoing the wiping the rest of the KEY path is
// careful about. Render the grouped Base58 form into a stack array, drain
// stdio so ordering is preserved, then write it straight to fd 1 and zero the
// array (WipePodGuard, on every exit path). Returning means the whole KEY has
// reached fd 1; the closing fragment is the caller's, after the KEY is out.
void deliverRecoveryKeySecurely(const RecoveryKey& recovery_key) {
    // Conceal only ever mints 128-bit KEYs.
    throwIf(!recovery_key.valid, KEY_DELIVERY_ERROR);

    std::array<char, RECOVERY_KEY_DISPLAY_CHARS> display{};
    WipePodGuard<std::array<char, RECOVERY_KEY_DISPLAY_CHARS>> wipe_display{display};
    encodeRecoveryKeyDisplay(recovery_key.secret, display);

    std::print("\nRecovery KEY: [***");
    flushStdoutOrThrow(KEY_DELIVERY_ERROR);
    writeAllToFd(
        STDOUT_FILENO,
        std::span<const Byte>(reinterpret_cast<const Byte*>(display.data()), display.size()),
        KEY_DELIVERY_ERROR);
}

// Give the staged image its final name. Each candidate is linked/published
// atomically without replacement; if a name is already taken, pick another.
[[nodiscard]] fs::path commitStagedImage(const StagingFile& staged) {
    for (std::size_t attempt = 0; attempt < MAX_PATH_ATTEMPTS; ++attempt) {
        const fs::path candidate = randomCandidatePath({}, "jrif_", ".jpg", 9);
        if (tryCommitStagingFileNoReplace(staged, candidate, "Write File Error: Failed to commit output image")) {
            return candidate;
        }
    }
    throwError("Write File Error: Could not create a unique output filename.");
}

} // namespace

StagingFile saveEmbeddedJpg(std::span<const Byte> segment_vec, std::span<const Byte> jpg_vec) {
    return writeToStagedOutput([&](OutputFile& f) {
        if (!segment_vec.empty()) {
            f.write(segment_vec, "Write File Error: Output data too large to write.");
        }
        f.write(jpg_vec, "Write File Error: Output data too large to write.");
    });
}

// Why a large default-mode payload skips compression, as the result text of
// the "Compressing data file" step; empty when it should be compressed. The
// header is asked first. Failing that, a sample of the file is deflated, which
// catches what the header table cannot name: encrypted containers, formats it
// does not list, random data.
std::string compressionBypassReason(InputFile& data_input, std::size_t source_data_size) {
    if (source_data_size <= COMPRESS_BYPASS_SIZE) return {};
    const std::string_view format = alreadyCompressedFormat(data_input);
    if (!format.empty()) {
        return std::format("skipped (file header shows {} data, already compressed).", format);
    }
    if (sampledDataLooksIncompressible(data_input, source_data_size)) {
        return "skipped (samples of the file do not compress).";
    }
    return {};
}

// The compress step for a large data file shows a wait note on its result
// line, on a terminal only (a log gets just the result). When the step ends,
// the cursor goes back to the start of the note, rows included when it
// wrapped, and the note is cleared and replaced by the result.
// No note when compression is skipped: the step then ends at once.
bool beginCompressStep(std::size_t data_size, bool bypass_compression) {
    beginStep("Compressing data file");
    if (bypass_compression || data_size <= LARGE_FILE_SIZE || isatty(STDOUT_FILENO) == 0) return false;
    std::print("{}", LARGE_FILE_WAIT);
    (void)std::fflush(stdout);
    return true;
}

void clearCompressWait(bool wait_shown) noexcept {
    if (!wait_shown) return;
    std::size_t columns = 80;
    winsize window{};
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &window) == 0 && window.ws_col > 0) {
        columns = window.ws_col;
    }
    const std::size_t rows_up = (LARGE_FILE_WAIT.size() - 1) / columns;
    if (rows_up > 0) {
        std::array<char, 32> seq{};
        const int formatted = std::snprintf(seq.data(), seq.size(), "\x1b[%zuA", rows_up);
        if (formatted > 0) {
            const std::size_t count = std::min<std::size_t>(
                static_cast<std::size_t>(formatted), seq.size() - 1);
            (void)std::fwrite(seq.data(), 1, count, stdout);
        }
    }
    constexpr std::string_view CLEAR_TO_END = "\r\x1b[J";
    (void)std::fwrite(CLEAR_TO_END.data(), 1, CLEAR_TO_END.size(), stdout);
    (void)std::fflush(stdout);
}

void endCompressStep(bool wait_shown, std::string_view result) {
    clearCompressWait(wait_shown);
    endStep(result);
}

// Whole percent, rounded down, as "37%"; a nonzero share under 1% is "<1%".
// Sizes here stay far below SIZE_MAX / 100.
std::string percentText(std::size_t part, std::size_t whole) {
    const std::size_t percent = whole == 0 ? 0 : part * 100 / whole;
    return percent == 0 && part > 0 ? std::string("<1%") : std::format("{}%", percent);
}

std::string beginConceal(
    const fs::path& image_file_path,
    std::size_t cover_size,
    const fs::path& data_file_path,
    std::size_t data_size) {

    std::string data_filename = validateDataFilename(data_file_path);
    std::println("\nCover image: {} ({}).", displaySafeFilename(image_file_path), formatSize(cover_size));
    std::println("Data file:   {} ({}).", data_filename, formatSize(data_size));
    std::print("\n");
    return data_filename;
}

// The encrypted payload: the stored data with its filename prefix (a length
// byte, then the name).
std::size_t encryptedPayloadSize(std::size_t stored_size, const std::string& data_filename) {
    return computeStreamEncryptedSizePrefixed(stored_size, 1 + data_filename.size());
}

// Compress the payload (unless bypassed) and keep whichever form is smaller.
// A ratio near 1:1 is common for random or already-compressed data, where the
// zlib framing would otherwise make the stored payload larger than the file.
// Intermediate compressed payloads go to link-free StagingFile inodes rather
// than named temporaries: deflate is not encryption, so the compressed payload
// is plaintext-equivalent and must never appear in a directory listing.
EncryptionInput preparePayloadInput(
    InputFile& source_input,
    std::size_t source_data_size,
    bool bypass_compression,
    RawStorage raw_storage,
    std::string_view staging_tag,
    std::string_view compression_error,
    CompressedStage& compressed_stage) {

    const EncryptionInput raw_input{
        .file = &source_input,
        .size = source_data_size,
        .is_compressed = false,
    };
    if (bypass_compression) return raw_input;

    const StagingFile& compressed_file = compressed_stage.stage.emplace(fs::path{}, staging_tag);
    // With raw storage allowed, a stream that would not be smaller is never
    // written out (nor, when streaming, finished).
    const bool compressed = zlibCompressFileToPath(
        source_input,
        compressed_file,
        source_data_size,
        raw_storage == RawStorage::allowed ? UnshrunkOutput::discard : UnshrunkOutput::keep);
    if (!compressed) {
        compressed_stage.reset();
        return raw_input;
    }
    const std::size_t compressed_size = compressed_file.size(compression_error);
    throwIf(compressed_size == 0, compression_error);
    InputFile& compressed_reader = compressed_stage.reader.emplace(compressed_file, compression_error);
    return EncryptionInput{
        .file = &compressed_reader,
        .size = compressed_size,
        .is_compressed = true,
    };
}

// Result text for the "Compressing data file" step.
std::string describeCompression(
    std::size_t source_data_size,
    const EncryptionInput& input,
    std::string_view bypass_reason) {

    if (!bypass_reason.empty()) return std::string(bypass_reason);
    if (!input.is_compressed) return "no size reduction, stored uncompressed.";
    if (input.size >= source_data_size) {
        // Only Bluesky keeps a compressed form that did not shrink.
        return std::format("{} -> {} (no reduction; Bluesky stores compressed data only).",
            formatSize(source_data_size), formatSize(input.size));
    }
    return std::format("{} -> {} ({} smaller).",
        formatSize(source_data_size),
        formatSize(input.size),
        percentText(source_data_size - input.size, source_data_size));
}

// Name the image first, then hand out its KEY. Interrupted in between, the
// result is at worst an image nobody can open; the reverse order could deliver a
// KEY for an image that never got a name. If the KEY cannot be delivered, the
// just-named image is removed again: without its KEY it is useless.
void finalizeConcealOutput(ConcealFinalizeResult& result) {
    const fs::path output_path = commitStagedImage(result.staged);

    try {
        std::print("\nPlatform compatibility for output image:-\n\n");
        if (result.platforms.empty()) {
            std::println("Unknown!\n\n Due to the large file size of the output JPG image, "
                         "I'm unaware of any\n compatible platforms that this image can be "
                         "posted on. Local use only?");
        } else {
            for (const auto& s : result.platforms) {
                std::println(" ✓ {}", s);
            }
        }

        if (!result.platform_note.empty()) {
            std::println("\n {}", result.platform_note);
        }

        throwIfSignalCancellationRequested();
        deliverRecoveryKeySecurely(result.recovery_key);
    } catch (...) {
        cleanupPathNoThrow(output_path);
        throw;
    }
    result.recovery_key.wipe();

    // The whole KEY has been written out, so the image is kept from here on,
    // whatever becomes of the rest of the report.
    std::print("***]\n\nImportant: Keep your KEY safe, so that you can extract the hidden file.\n\n");
    std::println("Saved \"file-embedded\" JPG image: {} ({} bytes).\n\nComplete!\n",
                 output_path.string(),
                 result.embedded_jpg_size);
    flushStdoutOrThrow(REPORT_ERROR);
}

} // namespace conceal_internal
