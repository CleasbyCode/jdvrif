#include "recover_modes.h"
#include "binary_io.h"
#include "embedded_layout.h"
#include "encryption.h"
#include "encryption_internal.h"
#include "file_utils.h"
#include "recover_output.h"
#include "step_output.h"

#include <algorithm>
#include <memory>
#include <span>

namespace {
constexpr std::string_view KEY_DERIVATION_RESULT = "Argon2id from the 128-bit recovery KEY.";

template<typename OpenCipherFn>
void recoverFromCipherExtractor(
    std::span<const Byte> kdf_metadata,
    std::size_t max_declared_span,
    bool is_data_compressed,
    std::size_t embedded_file_size,
    RecoveryKey* carrier_recovery_key,
    OpenCipherFn&& open_cipher) {

    throwIf(embedded_file_size == 0, "File Extraction Error: Embedded data file is empty.");
    throwIf(embedded_file_size < MIN_EMBEDDED_CIPHERTEXT, CORRUPT_FILE_ERROR);
    throwIf(embedded_file_size > max_declared_span,
            "File Extraction Error: Embedded data size exceeds the maximum allowed for this format.");

    // Stage before KEY entry so unwritable directories fail upfront.
    StagingFile stream_stage({}, "plain");
    SecureBuffer<Key> key;
    StreamHeader stream_header{};
    if (carrier_recovery_key != nullptr) {
        beginStep("Deriving key");
        prepareDecryptKeyWithRecoveryKey(kdf_metadata, *carrier_recovery_key, key.buf, stream_header);
    } else {
        prepareDecryptKeyWithPrompt(kdf_metadata, key.buf, stream_header, [] {
            writeStdoutLn();
            beginStep("Deriving key");
        });
    }
    endStep(KEY_DERIVATION_RESULT);

    const std::unique_ptr<CipherSource> cipher = open_cipher();
    throwIf(cipher->remaining() == 0, "File Extraction Error: Embedded data file is empty.");

    beginStep("Decrypting");
    DecryptResult result = decryptDataFileWithKey(
        key.buf, stream_header, *cipher, stream_stage, is_data_compressed);
    if (result.failed) {
        failStep("authentication failed.");
        throwError("File Decryption Error: Invalid recovery KEY or file is corrupt.");
    }
    endStep("XChaCha20-Poly1305, authenticated.");
    if (is_data_compressed) {
        beginStep("Decompressing");
        endStep(strCat(formatSizePrecise(result.stored_size), " -> ", formatSizePrecise(result.output_size), "."));
    }

    beginStep("Writing output file");
    const std::string_view validated_name = validateRecoveredFilename(result.filename);
    // Catch pre-existing stdout errors (e.g. /dev/full) before publishing a file.
    flushStdoutOrThrow();
    syncStagingFileOrThrow(stream_stage, WRITE_COMPLETE_ERROR);
    const fs::path output_path = commitRecoveredOutput(stream_stage, validated_name);
    const std::string display_path = displaySafePath(output_path);
    endStep(strCat(display_path, " (", formatSizePrecise(result.output_size), ")."));
    writeStdoutLn("\nComplete! Please check your file.\n");
    // Once committed, a reporting failure must still tell the caller where the file landed.
    flushStdoutOrThrow(strCat(
        "Output Error: Recovered file was saved as \"",
        display_path,
        "\", but failed to write standard output."));
}

template<typename Envelope>
void recoverFromCarrierPath(Envelope envelope, RecoveryKey recovery_key, std::size_t max_span) {
    WipeBytesGuard kdf_metadata_wipe{envelope.kdf_metadata};
    WipeBytesGuard encrypted_data_wipe{envelope.encrypted_data};
    recoverFromCipherExtractor(
        envelope.kdf_metadata, max_span, envelope.is_compressed,
        envelope.encrypted_data.size(), &recovery_key,
        [&] { return std::make_unique<MemoryCipherSource>(std::span<const Byte>(envelope.encrypted_data)); });
}
} // namespace

void recoverFromIccPath(
    InputFile image_file,
    std::size_t image_file_size,
    std::size_t icc_profile_sig_index) {
    const std::size_t base_offset = icc_profile_sig_index - ICC_PROFILE_SIGNATURE_OFFSET;
    throwIf(base_offset > image_file_size ||
            icc_layout::EMBEDDED_CIPHERTEXT_INDEX > image_file_size - base_offset,
            CORRUPT_FILE_ERROR);

    vBytes metadata_vec(icc_layout::EMBEDDED_CIPHERTEXT_INDEX);
    WipeBytesGuard metadata_wipe{metadata_vec};
    preadExactFromFd(image_file.fd(), metadata_vec, base_offset, "Read Error: Failed to read expected bytes.");

    static_assert(icc_layout::COMPRESSION_FLAG_INDEX < icc_layout::EMBEDDED_CIPHERTEXT_INDEX &&
        icc_layout::EMBEDDED_TOTAL_SEGMENTS_INDEX + 2 <= icc_layout::EMBEDDED_CIPHERTEXT_INDEX &&
        icc_layout::EMBEDDED_FILE_SIZE_INDEX + 4 <= icc_layout::EMBEDDED_CIPHERTEXT_INDEX &&
        icc_layout::EMBEDDED_KDF_METADATA_INDEX + KDF_METADATA_REGION_BYTES <= icc_layout::EMBEDDED_CIPHERTEXT_INDEX);

    const bool is_data_compressed = (metadata_vec[icc_layout::COMPRESSION_FLAG_INDEX] != NO_ZLIB_COMPRESSION_ID);
    const auto total_segments = static_cast<std::uint16_t>(
        getValue(metadata_vec, icc_layout::EMBEDDED_TOTAL_SEGMENTS_INDEX));
    // 0 means a single ICC segment with no continuations; 1 is never emitted by conceal.
    throwIf(total_segments == 1, CORRUPT_FILE_ERROR);
    const std::size_t embedded_file_size = getValue(metadata_vec, icc_layout::EMBEDDED_FILE_SIZE_INDEX, 4);

    const std::size_t icc_segments = std::max<std::size_t>(total_segments, 1);
    endStep(strCat("Default mode, ", icc_segments, " ICC_PROFILE (APP2) segment",
                   icc_segments == 1 ? "" : "s", "."));

    const auto kdf_metadata = std::span<const Byte>(metadata_vec)
        .subspan(icc_layout::EMBEDDED_KDF_METADATA_INDEX, KDF_METADATA_REGION_BYTES);
    recoverFromCipherExtractor(
        kdf_metadata, MAX_EMBEDDED_SPAN_RECOVERY_DEFAULT, is_data_compressed,
        embedded_file_size, nullptr, [&] {
            auto cipher = openDefaultCiphertext(
                std::move(image_file), base_offset, embedded_file_size, total_segments);
            if (const std::size_t headers = total_segments == 0 ? 0 : static_cast<std::size_t>(total_segments) - 1;
                headers != 0) {
                beginStep("Skipping ICC_PROFILE headers");
                endStep(strCat(headers, " header", headers == 1 ? "" : "s", " (",
                               headers * icc_layout::PROFILE_HEADER_LENGTH,
                               " bytes) left out of the ciphertext read; image unchanged."));
            }
            return cipher;
        });
}

void recoverFromRedditPath(RedditEncryptedEnvelope envelope, RecoveryKey recovery_key) {
    recoverFromCarrierPath(std::move(envelope), std::move(recovery_key), REDDIT_UPLOAD_SIZE_LIMIT);
}

void recoverFromTwitterPath(TwitterEncryptedEnvelope envelope, RecoveryKey recovery_key) {
    recoverFromCarrierPath(std::move(envelope), std::move(recovery_key), TWITTER_UPLOAD_SIZE_LIMIT);
}
