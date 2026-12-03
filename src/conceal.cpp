#include "conceal.h"
#include "conceal_internal.h"

#include "embedded_layout.h"
#include "encryption.h"
#include "file_utils.h"
#include "jpeg_utils.h"
#include "segmentation.h"
#include "signal_utils.h"
#include "step_output.h"
#include "template_assets.h"

#include <algorithm>
#include <format>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace {

using namespace conceal_internal;

constexpr std::size_t
    // Payloads <= 16 KiB encode progressive directly; larger default-mode
    // inputs keep fast baseline Huffman coding unless compression shrinks them
    // into X-Twitter's single-segment budget (handled by the upgrade pass).
    PROGRESSIVE_SOURCE_LIMIT = 16 * 1024,
    MAX_OPTIMIZED_IMAGE_SIZE = 4 * 1024 * 1024;

constexpr std::string_view BLUESKY_PLATFORM_REPORT =
    "Bluesky. (Only share this \"file-embedded\" JPG image on Bluesky).\n\n "
    "You must use the \"create_bsky_post.py\" script (found in the repo src/bsky folder)\n "
    "to post the image to Bluesky.";

constexpr const char* DEFAULT_SIZE_LIMIT_ERROR =
    "File Size Error: Combined size of image and data file "
    "exceeds maximum default size limit for jdvrif.";

[[nodiscard]] OptimizedCover prepareCoverImage(std::span<const Byte> input, std::size_t source_data_size, Option option) {
    const bool has_no_option = option == Option::None;
    const bool is_progressive = (source_data_size < PROGRESSIVE_SOURCE_LIMIT) && has_no_option;
    return optimizeImage(input, is_progressive, has_no_option);
}

void validateCoverImageLimits(std::size_t jpg_size, Option option) {
    throwIf(
        jpg_size > MAX_OPTIMIZED_IMAGE_SIZE,
        "Image File Error: Cover image exceeds default maximum size limit for all conceal modes.");
    throwIf(
        option == Option::Bluesky && jpg_size > MAX_BLUESKY_IMAGE_SIZE,
        "File Size Error: Cover image exceeds the maximum size limit of 2,000,000 bytes for the Bluesky platform. Use a smaller cover image.");
}

// "3024x4032, Progressive YCbCr 4:2:0, Source-derived Q92 quantization, EXIF orientation applied, metadata removed."
// The default and Bluesky transforms are lossless, so the quantization tables
// (and the quality estimated from them) are the source image's own.
[[nodiscard]] std::string describeOptimizedCover(const CoverImageInfo& info) {
    return std::format("{}x{}, {} {}, Source-derived Q{} quantization, {}metadata removed.",
        info.width,
        info.height,
        info.progressive ? "Progressive" : "Baseline",
        info.color_layout,
        info.quality,
        info.orientation_applied ? "EXIF orientation applied, " : "");
}

[[nodiscard]] vBytes makeDefaultSegmentTemplate() {
    std::span<const Byte> template_bytes = defaultIccTemplateBytes();
    throwIf(
        template_bytes.size() != DEFAULT_METADATA_PREFIX_BYTES,
        "Internal Error: Corrupt default ICC segment template.");

    // The template is exactly DEFAULT_METADATA_PREFIX_BYTES (checked above).
    static_assert(DEFAULT_ICC_SIGNATURE_INDEX_ABS + ICC_PROFILE_SIGNATURE.size() <= DEFAULT_METADATA_PREFIX_BYTES &&
        DEFAULT_JDVRIF_SIGNATURE_INDEX_ABS + JDVRIF_SIGNATURE.size() <= DEFAULT_METADATA_PREFIX_BYTES);
    vBytes out = copyTemplateBytes(template_bytes);

    std::copy(ICC_PROFILE_SIGNATURE.begin(), ICC_PROFILE_SIGNATURE.end(),
              out.begin() + static_cast<std::ptrdiff_t>(DEFAULT_ICC_SIGNATURE_INDEX_ABS));
    std::copy(JDVRIF_SIGNATURE.begin(), JDVRIF_SIGNATURE.end(),
              out.begin() + static_cast<std::ptrdiff_t>(DEFAULT_JDVRIF_SIGNATURE_INDEX_ABS));
    return out;
}

[[nodiscard]] vBytes makeBlueskySegmentTemplate() {
    std::span<const Byte> template_bytes = blueskyExifTemplateBytes();
    // Recovery identifies a Bluesky image by the signature at this fixed offset.
    throwIf(
        template_bytes.size() < bluesky_layout::EXIF_SEGMENT_DATA_INSERT_INDEX ||
            !std::ranges::equal(
                template_bytes.subspan(BLUESKY_JDVRIF_SIGNATURE_INDEX_ABS, JDVRIF_SIGNATURE.size()),
                JDVRIF_SIGNATURE),
        "Internal Error: Corrupt Bluesky segment template.");
    return copyTemplateBytes(template_bytes);
}

[[nodiscard]] vBytes makeSegmentTemplate(bool has_bluesky_option) {
    return has_bluesky_option ? makeBlueskySegmentTemplate() : makeDefaultSegmentTemplate();
}

[[nodiscard]] EncryptionInput prepareEncryptionInput(
    InputFile& source_input,
    std::size_t source_data_size,
    bool bypass_compression,
    bool is_bluesky,
    vBytes& segment_vec,
    CompressedStage& compressed_stage) {

    const EncryptionInput input = preparePayloadInput(
        source_input,
        source_data_size,
        bypass_compression,
        is_bluesky ? RawStorage::forbidden : RawStorage::allowed,
        "comp",
        "Zlib Compression Error: Failed to build compressed payload.",
        compressed_stage);
    if (!input.is_compressed) {
        // The marker's offset in the *ICC* template, where recover reads it.
        // concealData never bypasses for Bluesky and Bluesky never falls back to
        // raw storage, so this only ever runs against that layout; keep the
        // two in step if either changes.
        constexpr std::size_t MARKER_INDEX =
            DEFAULT_TEMPLATE_BASE_OFFSET + icc_layout::COMPRESSION_FLAG_INDEX;
        throwIf(
            is_bluesky || MARKER_INDEX >= segment_vec.size(),
            "Internal Error: Compression marker index out of range.");
        segment_vec[MARKER_INDEX] = NO_ZLIB_COMPRESSION_ID;
    }
    return input;
}

void validateCombinedSizeLimits(
    std::size_t encrypted_payload_size,
    std::size_t template_size,
    std::size_t jpg_size,
    Option option) {

    // Check the packer's real ceiling, not just the program cap: the Bluesky
    // segments hold ~171 KiB, well under MAX_EMBEDDED_CIPHERTEXT_BLUESKY, and
    // anything between the two would otherwise be compressed, encrypted and
    // half-packed before failing inside appendXmpPayload. This runs on the
    // *encrypted* size, which is derived from the compressed payload, so a
    // large but well-compressing file is still accepted on its merits.
    if (option == Option::Bluesky) {
        const std::size_t max_bluesky_payload = maxBlueskyEmbeddedCipherCapacity();
        if (encrypted_payload_size > max_bluesky_payload) {
            throw std::runtime_error(std::format(
                "Data File Size Error: Encrypted payload is {} bytes, above the {}-byte "
                "limit for the Bluesky platform.\n"
                "                      Use a smaller data file, or compress it yourself first.",
                encrypted_payload_size, max_bluesky_payload));
        }
        const std::size_t total_bluesky_size = checkedAdd(
            blueskyEmbeddedSegmentsSize(template_size, encrypted_payload_size),
            jpg_size,
            "File Size Error: Bluesky image size overflow.");
        throwIf(
            total_bluesky_size > MAX_BLUESKY_IMAGE_SIZE,
            "File Size Error: Final output image exceeds the 2,000,000-byte limit for the Bluesky platform.\n"
            "                 Use a smaller cover image or reduce the size of the payload (hidden data file).");
    }
    // The cap is on the finished image, so count every byte it will hold --
    // the segment template and the per-segment ICC headers as well as the
    // payload and cover -- before anything is compressed into it.
    throwIf(
        option == Option::None &&
            embeddedJpgSize(template_size, encrypted_payload_size, jpg_size) > MAX_SIZE_CONCEAL,
        DEFAULT_SIZE_LIMIT_ERROR);
}

[[nodiscard]] ConcealFinalizeResult concealDefaultPath(
    vBytes& segment_vec,
    const OptimizedCover& cover,
    const EncryptionInput& encryption_input,
    const std::string& data_filename,
    std::size_t encrypted_payload_size) {

    // The ciphertext goes straight into the staged image's ICC segments as it
    // is produced. It used to be written to a staging file of its own and
    // copied across afterwards: one more full write of the payload to the
    // output filesystem, which at the size cap is 2 GiB of extra dirty data.
    beginStep("Encrypting");
    RecoveryKey recovery_key;
    SegmentedEmbedSummary summary;
    StagingFile staged = writeToStagedOutput([&](OutputFile& output) {
        EmbeddedJpgWriter writer(
            output,
            segment_vec,
            encrypted_payload_size,
            cover.leading_segments(),
            cover.info().progressive);
        recovery_key = encryptDataFileToSink(
            segment_vec,
            *encryption_input.file,
            encryption_input.size,
            data_filename,
            encryption_input.is_compressed,
            [&] { writer.begin(); },
            [&](std::span<const Byte> bytes) { writer.appendEncrypted(bytes); });
        summary = writer.finish(cover.body_view());
    });
    endStep(ENCRYPTION_RESULT);

    // The segments are written during encryption; this step only reports them.
    beginStep("Embedding");
    // A payload that fits the template's own ICC segment reports 0 extra ones.
    const std::size_t icc_segments = std::max<std::size_t>(summary.total_segments, 1);
    endStep(std::format("{} ICC_PROFILE (APP2) segment{}.",
        icc_segments,
        icc_segments == 1 ? "" : "s"));

    beginStep("Writing output image");
    // Still staged and unnamed, and the KEY not yet shown: refuse rather than
    // publish an image over the cap, however the up-front estimate was missed.
    throwIf(summary.embedded_image_size > MAX_SIZE_CONCEAL, DEFAULT_SIZE_LIMIT_ERROR);
    endStep(std::format("{}.", formatSizePrecise(summary.embedded_image_size)));

    vString platforms = compatiblePlatforms(summary);
    const bool bluesky_compatible = summary.embedded_image_size <= MAX_BLUESKY_IMAGE_SIZE;
    if (bluesky_compatible) {
        platforms.emplace_back("Bluesky");
    }

    return ConcealFinalizeResult{
        .recovery_key = std::move(recovery_key),
        .staged = std::move(staged),
        .embedded_jpg_size = summary.embedded_image_size,
        .platforms = std::move(platforms),
        .platform_note = bluesky_compatible ? BLUESKY_POSTING_NOTE : "",
    };
}

// "EXIF (APP1) + Photoshop (APP13) + XMP (APP1), 145603 of 175104 bytes used (83%)."
[[nodiscard]] std::string describeBlueskySegments(std::size_t encrypted_payload_size) {
    const BlueskySegmentSplit split = blueskySegmentSplit(encrypted_payload_size);
    const std::size_t max_payload = maxBlueskyEmbeddedCipherCapacity();
    return std::format("EXIF (APP1){}{}, {} of {} bytes used ({} of the Bluesky payload limit).",
        split.usesPhotoshop() ? " + Photoshop (APP13)" : "",
        split.usesXmp() ? " + XMP (APP1)" : "",
        encrypted_payload_size,
        max_payload,
        percentText(encrypted_payload_size, max_payload));
}

[[nodiscard]] ConcealFinalizeResult concealBlueskyPath(
    vBytes& segment_vec,
    const OptimizedCover& cover,
    const EncryptionInput& encryption_input,
    const std::string& data_filename,
    std::size_t encrypted_payload_size) {

    beginStep("Encrypting");
    RecoveryKey recovery_key = encryptDataFileForBluesky(
        segment_vec,
        *encryption_input.file,
        encryption_input.size,
        data_filename,
        encryption_input.is_compressed);
    endStep(ENCRYPTION_RESULT);
    // The segments are built during encryption; this step only reports them.
    beginStep("Embedding");
    endStep(describeBlueskySegments(encrypted_payload_size));

    beginStep("Writing output image");
    const std::span<const Byte> cover_view = cover.view();
    // The image is the segments then the cover: refuse an oversize one before
    // writing any of it.
    const std::size_t embedded_jpg_size = segment_vec.size() + cover_view.size();
    throwIf(
        embedded_jpg_size > MAX_BLUESKY_IMAGE_SIZE,
        "File Size Error: Final output image exceeds the 2,000,000-byte limit for the Bluesky platform.\n"
        "                 Use a smaller cover image or reduce the size of the payload (hidden data file).");
    StagingFile staged = saveEmbeddedJpg(std::span<const Byte>(segment_vec), cover_view);
    endStep(std::format("{} of {} bytes ({} of the Bluesky image upload limit).",
        embedded_jpg_size,
        MAX_BLUESKY_IMAGE_SIZE,
        percentText(embedded_jpg_size, MAX_BLUESKY_IMAGE_SIZE)));

    return ConcealFinalizeResult{
        .recovery_key = std::move(recovery_key),
        .staged = std::move(staged),
        .embedded_jpg_size = embedded_jpg_size,
        .platforms = {std::string(BLUESKY_PLATFORM_REPORT)},
    };
}

} // namespace

void concealData(Option option, const fs::path& image_file_path, const fs::path& data_file_path) {
    // Validate and pin both input descriptors before allocating and reading a
    // multi-megabyte cover image, preserving cover-before-data diagnostic order.
    OpenedInputFile opened_cover = openValidatedFileForRead(image_file_path, coverCheckFor(option));
    OpenedInputFile opened_data = openValidatedFileForRead(data_file_path);
    vBytes jpg_vec(opened_cover.size);
    opened_cover.file.readExact(jpg_vec, "Failed to read full file: partial read");
    opened_cover.file.requireEnd("Read Error: Input file changed while reading.");

    const std::size_t source_data_size = opened_data.size;

    if (option == Option::Reddit || option == Option::Twitter) {
        concealCarrierMode(jpg_vec, option, image_file_path, data_file_path, opened_data.file, source_data_size);
        return;
    }

    const std::string data_filename =
        beginConceal(image_file_path, jpg_vec.size(), data_file_path, source_data_size);

    beginStep("Preparing cover image");
    OptimizedCover cover = prepareCoverImage(jpg_vec, source_data_size, option);
    // Input cover vector is no longer needed; release its storage so it
    // doesn't sit alongside the OptimizedCover for the rest of the run.
    vBytes{}.swap(jpg_vec);

    std::size_t jpg_size = cover.trimmed_size();
    validateCoverImageLimits(jpg_size, option);
    endStep(describeOptimizedCover(cover.info()));

    const bool is_bluesky = option == Option::Bluesky;

    // Bluesky always deflates and never bypasses: its layout carries no
    // compression marker (recoverFromBlueskyPath hardcodes is_data_compressed),
    // so a stored-uncompressed payload could never be read back. The header
    // test is a guess, so it must not turn a file away either; whether the
    // deflated payload fits is judged by validateCombinedSizeLimits below.
    const std::string bypass_reason = is_bluesky
        ? std::string{}
        : compressionBypassReason(opened_data.file, source_data_size);
    const bool bypass_compression = !bypass_reason.empty();

    vBytes segment_vec = makeSegmentTemplate(is_bluesky);
    WipeBytesGuard segment_wipe{segment_vec};

    CompressedStage compressed_stage;
    const bool compress_wait = beginCompressStep(source_data_size, bypass_compression);
    struct CompressWaitGuard {
        bool active;
        ~CompressWaitGuard() {
            if (active && pendingSignalCancellation() == 0) {
                clearCompressWait(true);
            }
        }
    } compress_wait_guard{compress_wait};
    const EncryptionInput encryption_input = prepareEncryptionInput(
        opened_data.file,
        source_data_size,
        bypass_compression,
        is_bluesky,
        segment_vec,
        compressed_stage);
    compress_wait_guard.active = false;
    endCompressStep(compress_wait, describeCompression(source_data_size, encryption_input, bypass_reason));

    const std::size_t encrypted_payload_size = encryptedPayloadSize(encryption_input.size, data_filename);
    // Cover preparation ran before compression using source_data_size, which
    // keeps covers >= 2 MiB baseline. When a >= 2 MiB file compresses tightly
    // enough that the finished image fits X-Twitter's single-segment budget,
    // losslessly convert the already-normalized cover to progressive so X's
    // transcode exemption (and the X-Twitter compatibility line) actually hold.
    if (option == Option::None &&
        !cover.info().progressive &&
        defaultModeFitsTwitter(segment_vec.size(), encrypted_payload_size, jpg_size)) {
        beginStep("Upgrading cover image");
        OptimizedCover progressive_cover = optimizeImage(
            cover.full_view(),
            /*isProgressive=*/true,
            /*enforceQualityLimit=*/true);
        if (progressive_cover.trimmed_size() <= MAX_OPTIMIZED_IMAGE_SIZE &&
            defaultModeFitsTwitter(
                segment_vec.size(),
                encrypted_payload_size,
                progressive_cover.trimmed_size())) {
            cover = std::move(progressive_cover);
            jpg_size = cover.trimmed_size();
            endStep("Progressive JPEG (compressed payload fits X-Twitter's 10KiB segment limit).");
        } else {
            endStep("kept Baseline JPEG (Progressive re-encode exceeds size limit).");
        }
    }
    validateCombinedSizeLimits(encrypted_payload_size, segment_vec.size(), jpg_size, option);

    ConcealFinalizeResult result = is_bluesky
        ? concealBlueskyPath(segment_vec, cover, encryption_input, data_filename, encrypted_payload_size)
        : concealDefaultPath(segment_vec, cover, encryption_input, data_filename, encrypted_payload_size);
    // The deflated payload (up to ~2 GiB) is encrypted into the output by
    // now: release it before publishing, as concealCarrierPath does, so it
    // does not share the disk with a copy-fallback publish of the output.
    compressed_stage.reset();

    finalizeConcealOutput(result);
}
