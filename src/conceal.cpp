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

constexpr std::size_t MAX_OPTIMIZED_IMAGE_SIZE = 4 * 1024 * 1024;
// A valid default-mode cover (<= 4 MiB) paired with a <= 10 KiB first ICC
// segment always fits X-Twitter's 5 MiB upload limit, so first-segment fit
// alone decides whether progressive encoding can make the output X-Twitter-compatible.
static_assert(MAX_OPTIMIZED_IMAGE_SIZE + TWITTER_FIRST_SEGMENT_LIMIT + 4 <= TWITTER_UPLOAD_SIZE_LIMIT);

constexpr std::string_view BLUESKY_PLATFORM_REPORT =
    "Bluesky. (Only share this \"file-embedded\" JPG image on Bluesky).\n\n "
    "You must use the \"create_bsky_post.py\" script (found in the repo src/bsky folder)\n "
    "to post the image to Bluesky.";

constexpr const char* DEFAULT_SIZE_LIMIT_ERROR =
    "File Size Error: Combined size of image and data file "
    "exceeds maximum default size limit for jdvrif.";

[[nodiscard]] OptimizedCover prepareBlueskyCoverImage(std::span<const Byte> input) {
    return optimizeImage(
        input,
        /*isProgressive=*/false,
        /*enforceQualityLimit=*/false);
}

[[nodiscard]] OptimizedCover prepareDefaultCoverImage(
    std::span<const Byte> input,
    const PrevalidatedDefaultCover& prevalidated,
    bool want_progressive) {
    OptimizedCover cover = transformPrevalidatedDefaultCover(input, prevalidated, want_progressive);
    // If the preferred encoding pushes a near-limit cover past
    // MAX_OPTIMIZED_IMAGE_SIZE (e.g. baseline Huffman bloating a near-4-MiB
    // progressive cover, or vice versa), retry the alternate encoding from the
    // original input before rejecting on size.
    if (cover.trimmed_size() > MAX_OPTIMIZED_IMAGE_SIZE) {
        OptimizedCover alternate_cover =
            transformPrevalidatedDefaultCover(input, prevalidated, !want_progressive);
        if (alternate_cover.trimmed_size() < cover.trimmed_size()) {
            cover = std::move(alternate_cover);
        }
    }
    return cover;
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
//
// The metadata clause says what happened to the source ICC colour profile,
// because the output image is public: a retained profile keeps its own
// description, copyright and device fields, so "metadata removed" alone would
// overstate what was stripped.
[[nodiscard]] std::string_view describeCoverMetadata(CoverIccHandling icc_handling) noexcept {
    switch (icc_handling) {
        case CoverIccHandling::source_retained:
            return "source ICC colour profile retained, other metadata removed.";
        case CoverIccHandling::source_compacted:
            return "source ICC colour data retained in a rebuilt profile, other metadata removed.";
        case CoverIccHandling::converted_to_srgb:
            return "colours converted to sRGB (source ICC profile dropped), metadata removed.";
        case CoverIccHandling::converted_to_sgray:
            return "tones converted to sGray (source ICC profile dropped), metadata removed.";
        case CoverIccHandling::none:
            break;
    }
    return "metadata removed.";
}

[[nodiscard]] std::string describeOptimizedCover(const CoverImageInfo& info) {
    return std::format("{}x{}, {} {}, Source-derived Q{} quantization, {}{}",
        info.width,
        info.height,
        info.progressive ? "Progressive" : "Baseline",
        info.color_layout,
        info.quality,
        info.orientation_applied ? "EXIF orientation applied, " : "",
        describeCoverMetadata(info.icc_handling));
}

[[nodiscard]] Byte decoyScanByte(std::span<const Byte> template_bytes, std::size_t index) noexcept {
    constexpr std::size_t POST_META_OFFSET = 0x2E6;
    constexpr std::size_t POST_META_LEN = 45;
    const unsigned int seed =
        static_cast<unsigned int>(template_bytes[POST_META_OFFSET + (index % POST_META_LEN)]);
    const unsigned int mixed = (seed + static_cast<unsigned int>(index * 0x5DU + 0x17U)) % 0xFEU;
    return static_cast<Byte>(mixed + 1U);
}

void fillDefaultTemplateDecoyTail(std::span<Byte> tail, std::span<const Byte> template_bytes) noexcept {
    constexpr std::size_t DECOY_OFFSET = 0x1F4;
    constexpr std::size_t DECOY_LEN = 236;
    constexpr std::size_t DQT0_LEN = 69;
    constexpr std::size_t DQT1_LEN = 69;
    constexpr std::size_t SOF2_LEN = 19;
    constexpr std::size_t DHT0_LEN = 30;
    constexpr std::size_t DHT1_LEN = 29;
    constexpr std::size_t SOS_LEN = 14;
    constexpr std::size_t SCAN6_LEN = 6;
    static_assert(DQT0_LEN + DQT1_LEN + SOF2_LEN + DHT0_LEN + DHT1_LEN + SOS_LEN + SCAN6_LEN == DECOY_LEN);
    static_assert(DECOY_OFFSET + DECOY_LEN == icc_layout::TEMPLATE_TOTAL_SEGMENTS_INDEX);

    if (tail.empty()) return;

    const std::span<const Byte> decoy = template_bytes.subspan(DECOY_OFFSET, DECOY_LEN);
    if (tail.size() >= DECOY_LEN) {
        std::copy(decoy.begin(), decoy.end(), tail.begin());
        for (std::size_t i = DECOY_LEN; i < tail.size(); ++i) {
            tail[i] = decoyScanByte(template_bytes, i - DECOY_LEN);
        }
        return;
    }

    if (tail.size() < SOF2_LEN + SOS_LEN + 2U) {
        for (std::size_t i = 0; i < tail.size(); ++i) {
            tail[i] = decoyScanByte(template_bytes, i);
        }
        return;
    }

    std::size_t extra_budget = tail.size() - 2U - (SOF2_LEN + SOS_LEN);
    const bool use_dqt0 = extra_budget >= DQT0_LEN;
    if (use_dqt0) extra_budget -= DQT0_LEN;
    const bool use_dht0 = extra_budget >= DHT0_LEN;
    if (use_dht0) extra_budget -= DHT0_LEN;
    const bool use_dqt1 = extra_budget >= DQT1_LEN;
    if (use_dqt1) extra_budget -= DQT1_LEN;
    const bool use_dht1 = extra_budget >= DHT1_LEN;

    std::size_t pos = 0;
    const auto emit = [&](std::size_t off, std::size_t len) noexcept {
        std::copy_n(decoy.data() + off, len, tail.data() + pos);
        pos += len;
    };

    if (use_dqt0) emit(0, DQT0_LEN);
    if (use_dqt1) emit(DQT0_LEN, DQT1_LEN);
    emit(DQT0_LEN + DQT1_LEN, SOF2_LEN);
    if (use_dht0) emit(DQT0_LEN + DQT1_LEN + SOF2_LEN, DHT0_LEN);
    if (use_dht1) emit(DQT0_LEN + DQT1_LEN + SOF2_LEN + DHT0_LEN, DHT1_LEN);
    emit(DQT0_LEN + DQT1_LEN + SOF2_LEN + DHT0_LEN + DHT1_LEN, SOS_LEN);

    const std::size_t scan6_take = std::min(tail.size() - pos, SCAN6_LEN);
    emit(DECOY_LEN - SCAN6_LEN, scan6_take);
    for (std::size_t i = 0; pos < tail.size(); ++i, ++pos) {
        tail[pos] = decoyScanByte(template_bytes, i);
    }
}

[[nodiscard]] vBytes makeDefaultSegmentTemplate(std::span<const Byte> custom_icc) {
    std::span<const Byte> template_bytes = defaultIccTemplateBytes();
    throwIf(
        template_bytes.size() != DEFAULT_METADATA_PREFIX_BYTES,
        "Internal Error: Corrupt default ICC segment template.");

    // The template is exactly DEFAULT_METADATA_PREFIX_BYTES (checked above).
    static_assert(DEFAULT_ICC_SIGNATURE_INDEX_ABS + ICC_PROFILE_SIGNATURE.size() <= DEFAULT_METADATA_PREFIX_BYTES &&
        DEFAULT_JDVRIF_SIGNATURE_INDEX_ABS + JDVRIF_SIGNATURE.size() <= DEFAULT_METADATA_PREFIX_BYTES &&
        icc_layout::INITIAL_HEADER_BYTES + 128 <= icc_layout::TEMPLATE_TOTAL_SEGMENTS_INDEX);
    vBytes out = copyTemplateBytes(template_bytes);

    if (!custom_icc.empty()) {
        throwIf(
            custom_icc.size() < 132 || custom_icc.size() > MAX_DEFAULT_EMBEDDABLE_ICC_BYTES,
            "Internal Error: Resolved cover ICC profile exceeds default container budget.");
        std::copy(
            custom_icc.begin(),
            custom_icc.end(),
            out.begin() + static_cast<std::ptrdiff_t>(icc_layout::INITIAL_HEADER_BYTES));
        const std::size_t tail_start = icc_layout::INITIAL_HEADER_BYTES + custom_icc.size();
        fillDefaultTemplateDecoyTail(
            std::span<Byte>(out).subspan(tail_start, icc_layout::TEMPLATE_TOTAL_SEGMENTS_INDEX - tail_start),
            template_bytes);
        // Restore the initial 32-bit ICC profile size placeholder (65519 = 0x0000FFEF)
        // expected by EmbeddedJpgWriter::begin() in both single- and multi-segment modes.
        out[icc_layout::INITIAL_HEADER_BYTES + 0] = 0x00;
        out[icc_layout::INITIAL_HEADER_BYTES + 1] = 0x00;
        out[icc_layout::INITIAL_HEADER_BYTES + 2] = 0xFF;
        out[icc_layout::INITIAL_HEADER_BYTES + 3] = 0xEF;
        // Clear ProfileID (MD5) and 28 reserved header bytes so COMPRESSION_FLAG_INDEX
        // (template offset 0x80 = icc[108]) starts at 0 and CMS engines never flag a
        // stale MD5 after profile_size / payload framing is written.
        std::fill(
            out.begin() + static_cast<std::ptrdiff_t>(icc_layout::INITIAL_HEADER_BYTES + 84),
            out.begin() + static_cast<std::ptrdiff_t>(icc_layout::INITIAL_HEADER_BYTES + 128),
            Byte{0});
    }

    std::copy(JDVRIF_SIGNATURE.begin(), JDVRIF_SIGNATURE.end(),
              out.begin() + static_cast<std::ptrdiff_t>(DEFAULT_JDVRIF_SIGNATURE_INDEX_ABS));
    throwIf(!findDefaultIccSignatureIndex(out), "Internal Error: Corrupt default ICC segment template.");
    return out;
}

[[nodiscard]] vBytes makeBlueskySegmentTemplate() {
    std::span<const Byte> template_bytes = blueskyExifTemplateBytes();
    // Recovery identifies a Bluesky image by the signature at this fixed offset.
    throwIf(
        template_bytes.size() != bluesky_layout::EXIF_TEMPLATE_BYTES ||
            template_bytes.back() != Byte{0} ||
            !std::ranges::equal(
                template_bytes.subspan(BLUESKY_JDVRIF_SIGNATURE_INDEX_ABS, JDVRIF_SIGNATURE.size()),
                JDVRIF_SIGNATURE),
        "Internal Error: Corrupt Bluesky segment template.");
    return copyTemplateBytes(template_bytes);
}

// The default-mode payload, or for Bluesky the proof that it cannot fit
// max_stored_size (an empty `input`).
[[nodiscard]] PreparedPayload prepareEncryptionInput(
    InputFile& source_input,
    std::size_t source_data_size,
    bool bypass_compression,
    bool is_bluesky,
    std::size_t max_stored_size,
    vBytes& segment_vec,
    CompressedStage& compressed_stage) {

    const PreparedPayload prepared = preparePayloadInput(
        source_input,
        source_data_size,
        bypass_compression,
        is_bluesky ? RawStorage::forbidden : RawStorage::allowed,
        max_stored_size,
        "comp",
        "Zlib Compression Error: Failed to build compressed payload.",
        compressed_stage);
    if (prepared.input && !prepared.input->is_compressed) {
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
    return prepared;
}

// The largest stored (compressed) payload a Bluesky image can carry with this
// filename, segment template and cover. The absolute ciphertext ceiling bounds
// it first; within that, the encrypted framing must fit the segment packer's
// capacity, and the segments plus the cover the 2,000,000-byte image limit.
// validateCombinedSizeLimits applies the same two tests to the actual size.
[[nodiscard]] std::size_t maxBlueskyStoredPayload(
    std::size_t template_size,
    std::size_t jpg_size,
    const std::string& data_filename) {

    const std::size_t cipher_limit = maxBlueskyEmbeddedCipherCapacity();
    if (jpg_size > MAX_BLUESKY_IMAGE_SIZE) return 0;
    const std::size_t segment_room = MAX_BLUESKY_IMAGE_SIZE - jpg_size;
    return maxStoredPayloadSize(data_filename.size(), cipher_limit, [&](std::size_t encrypted_size) {
        return encrypted_size <= cipher_limit &&
            blueskyEmbeddedSegmentsSize(template_size, encrypted_size) <= segment_room;
    });
}

// The largest stored payload a default-mode image can carry within the 2 GiB
// combined output cap for this filename, segment template and cover.
[[nodiscard]] std::size_t maxDefaultStoredPayload(
    std::size_t template_size,
    std::size_t jpg_size,
    const std::string& data_filename) {

    if (jpg_size > MAX_SIZE_CONCEAL) return 0;
    return maxStoredPayloadSize(data_filename.size(), MAX_SIZE_CONCEAL, [&](std::size_t encrypted_size) {
        return embeddedJpgSize(template_size, encrypted_size, jpg_size) <= MAX_SIZE_CONCEAL;
    });
}

// `encrypted_payload_size` is exact, or with SizeFigure::at_least a lower bound
// from compression that stopped early; the errors then say so.
enum class SizeFigure { exact, at_least };

void validateCombinedSizeLimits(
    std::size_t encrypted_payload_size,
    std::size_t template_size,
    std::size_t jpg_size,
    Option option,
    SizeFigure figure = SizeFigure::exact) {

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
                "Data File Size Error: Encrypted payload is {}{} bytes, above the {}-byte "
                "limit for the Bluesky platform.\n"
                "                      Use a smaller data file, or compress it yourself first.",
                figure == SizeFigure::at_least ? "at least " : "",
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
            encryption_input.file,
            encryption_input.memory,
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

// "EXIF (APP1) + Photoshop (APP13) + XMP (APP1), 145603 of 175245 bytes used (83%)."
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

    const CoverImageInfo& cover_info = cover.info();
    throwIf(
        cover_info.width <= 0 || cover_info.height <= 0,
        "Internal Error: Invalid prepared cover image dimensions.");
    const BlueskyCoverExifInfo cover_exif{
        .width = static_cast<std::uint32_t>(cover_info.width),
        .height = static_cast<std::uint32_t>(cover_info.height),
        .components_configuration = blueskyComponentsConfiguration(cover_info.color_layout),
    };

    beginStep("Encrypting");
    RecoveryKey recovery_key = encryptDataFileForBluesky(
        segment_vec,
        encryption_input.file,
        encryption_input.memory,
        encryption_input.size,
        data_filename,
        cover_exif);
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

void concealData(
    Option option,
    const fs::path& image_file_path,
    const fs::path& data_file_path) {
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

    const bool is_bluesky = option == Option::Bluesky;
    OptimizedCover cover;
    std::size_t jpg_size = 0;
    PrevalidatedDefaultCover prevalidated_cover;
    vBytes segment_vec;
    if (is_bluesky) {
        beginStep("Preparing cover image");
        cover = prepareBlueskyCoverImage(jpg_vec);
        // Input cover vector is no longer needed; release its storage so it
        // doesn't sit alongside the OptimizedCover for the rest of the run.
        vBytes{}.swap(jpg_vec);
        jpg_size = cover.trimmed_size();
        validateCoverImageLimits(jpg_size, option);
        endStep(describeOptimizedCover(cover.info()));
        segment_vec = makeBlueskySegmentTemplate();
    } else {
        // Pre-validate the cover and resolve its ICC profile before compressing
        // so cover errors still precede payload work, while deferring the
        // lossless JPEG transform until the stored size decides baseline vs
        // progressive coding.
        prevalidated_cover = prevalidateDefaultCover(jpg_vec, DEFAULT_COVER_IMAGE_LIMITS);
        segment_vec = makeDefaultSegmentTemplate(prevalidated_cover.embedded_icc_profile());
    }
    WipeBytesGuard segment_wipe{segment_vec};

    // For default mode, jpg_size is not known until after compression. Use a
    // conservative 4 MiB cover bound for bypass eligibility (so bypass never
    // causes a 2 GiB rejection for any valid cover) and a sound 0-byte cover
    // bound for compression early-stop (so a payload that could fit with the
    // real cover is never stopped early); validateCombinedSizeLimits enforces
    // the exact combined limit once the cover is transformed.
    const std::size_t max_stored_size = is_bluesky
        ? maxBlueskyStoredPayload(segment_vec.size(), jpg_size, data_filename)
        : maxDefaultStoredPayload(segment_vec.size(), 0, data_filename);
    const std::size_t bypass_raw_limit = is_bluesky
        ? 0
        : maxDefaultStoredPayload(segment_vec.size(), MAX_OPTIMIZED_IMAGE_SIZE, data_filename);

    // Bluesky always deflates and never bypasses: its layout carries no
    // compression marker (recoverFromBlueskyPath hardcodes is_data_compressed),
    // so a stored-uncompressed payload could never be read back. In default
    // mode, bypass is disabled when raw storage would exceed the 2 GiB cap
    // (bypass_raw_limit), so a file is never rejected solely on a header
    // or sampling guess. The deflated stream is capped at max_stored_size
    // so an impossible payload stops early.
    // validateCombinedSizeLimits below judges the size actually produced.
    const std::string bypass_reason = is_bluesky
        ? std::string{}
        : compressionBypassReason(opened_data.file, source_data_size, bypass_raw_limit);
    const bool bypass_compression = !bypass_reason.empty();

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
    const PreparedPayload prepared = prepareEncryptionInput(
        opened_data.file,
        source_data_size,
        bypass_compression,
        is_bluesky,
        max_stored_size,
        segment_vec,
        compressed_stage);
    compress_wait_guard.active = false;
    if (!prepared.input) {
        // The stream passed max_stored_size, so the smallest stored form
        // breaks the platform's output limit.
        clearCompressWait(compress_wait);
        failStep(std::format(
            "stopped: the {} payload cannot fit the {}-byte maximum for this cover and filename.",
            is_bluesky ? "compressed" : "stored",
            max_stored_size));
        if (!is_bluesky) {
            throwError(DEFAULT_SIZE_LIMIT_ERROR);
        }
        validateCombinedSizeLimits(
            encryptedPayloadSize(prepared.stored_size_at_least, data_filename),
            segment_vec.size(),
            jpg_size,
            option,
            prepared.stored_size_exact ? SizeFigure::exact : SizeFigure::at_least);
        throw std::logic_error("Internal Error: Over-budget payload passed the size limits.");
    }
    const EncryptionInput& encryption_input = *prepared.input;
    endCompressStep(compress_wait, describeCompression(source_data_size, encryption_input, bypass_reason));

    const std::size_t encrypted_payload_size = encryptedPayloadSize(encryption_input.size, data_filename);
    if (!is_bluesky) {
        const bool want_progressive =
            defaultModeFirstSegmentFitsTwitter(segment_vec.size(), encrypted_payload_size);
        beginStep("Preparing cover image");
        cover = prepareDefaultCoverImage(jpg_vec, prevalidated_cover, want_progressive);
        // Input cover vector and prevalidation LUT are no longer needed;
        // release their storage before encrypting into the output image.
        vBytes{}.swap(jpg_vec);
        prevalidated_cover = {};
        jpg_size = cover.trimmed_size();
        validateCoverImageLimits(jpg_size, option);
        endStep(describeOptimizedCover(cover.info()));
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
