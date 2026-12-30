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
#include <array>
#include <cstdio>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include <sys/ioctl.h>
#include <unistd.h>

namespace {

using namespace conceal_internal;

constexpr std::string_view LARGE_FILE_WAIT =
    " Please wait. Larger data files will take longer to complete this process.";
constexpr std::size_t MAX_OPTIMIZED_IMAGE_SIZE = 4 * 1024 * 1024;
static_assert(MAX_OPTIMIZED_IMAGE_SIZE + TWITTER_FIRST_SEGMENT_LIMIT + 4 <= TWITTER_UPLOAD_SIZE_LIMIT);
constexpr const char* DEFAULT_SIZE_LIMIT_ERROR =
    "File Size Error: Combined size of image and data file "
    "exceeds maximum default size limit for jdvrif.";

[[nodiscard]] bool beginCompressStep(std::size_t data_size, bool bypass_compression) {
    beginStep("Compressing data file");
    if (bypass_compression || data_size <= LARGE_FILE_SIZE || isatty(STDOUT_FILENO) == 0) return false;
    writeStdout(LARGE_FILE_WAIT);
    (void)std::fflush(stdout);
    return true;
}

void clearCompressWait(bool wait_shown) noexcept {
    if (!wait_shown) return;
    std::size_t columns = 80;
    winsize window{};
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &window) == 0 && window.ws_col > 0) columns = window.ws_col;
    if (const std::size_t rows_up = (LARGE_FILE_WAIT.size() - 1) / columns; rows_up > 0) {
        std::array<char, 32> seq{};
        const int n = std::snprintf(seq.data(), seq.size(), "\x1b[%zuA", rows_up);
        if (n > 0) (void)std::fwrite(seq.data(), 1, std::min<std::size_t>(static_cast<std::size_t>(n), seq.size() - 1), stdout);
    }
    // Use raw fwrite inside noexcept so an interrupted write does not throw
    // SignalCancellation and trigger std::terminate; callers check afterwards.
    constexpr std::string_view clear_to_end = "\r\x1b[J";
    (void)std::fwrite(clear_to_end.data(), 1, clear_to_end.size(), stdout);
    (void)std::fflush(stdout);
}

[[nodiscard]] OptimizedCover prepareDefaultCoverImage(
    std::span<const Byte> input,
    const PrevalidatedDefaultCover& prevalidated,
    bool want_progressive) {
    OptimizedCover cover = transformPrevalidatedDefaultCover(input, prevalidated, want_progressive);
    if (cover.trimmed_size() > MAX_OPTIMIZED_IMAGE_SIZE) {
        OptimizedCover alt = transformPrevalidatedDefaultCover(input, prevalidated, !want_progressive);
        if (alt.trimmed_size() < cover.trimmed_size()) cover = std::move(alt);
    }
    return cover;
}

[[nodiscard]] std::string_view describeCoverMetadata(CoverIccHandling icc_handling) noexcept {
    switch (icc_handling) {
        case CoverIccHandling::source_retained:   return "source ICC colour profile retained, other metadata removed.";
        case CoverIccHandling::source_compacted:  return "source ICC colour data retained in a rebuilt profile, other metadata removed.";
        case CoverIccHandling::converted_to_srgb: return "colours converted to sRGB (source ICC profile dropped), metadata removed.";
        case CoverIccHandling::converted_to_sgray:return "tones converted to sGray (source ICC profile dropped), metadata removed.";
        case CoverIccHandling::none:              return "metadata removed.";
    }
    return "metadata removed.";
}

[[nodiscard]] std::string describeOptimizedCover(const CoverImageInfo& info) {
    return strCat(info.width, 'x', info.height, ", ",
                  info.progressive ? "Progressive" : "Baseline", ' ', info.color_layout,
                  ", Source-derived Q", info.quality, " quantization, ",
                  info.orientation_applied ? "EXIF orientation applied, " : "",
                  describeCoverMetadata(info.icc_handling));
}

[[nodiscard]] Byte decoyScanByte(std::span<const Byte> tpl, std::size_t index) noexcept {
    const unsigned int seed = tpl[0x2E6 + (index % 45U)];
    return static_cast<Byte>((seed + static_cast<unsigned int>(index * 0x5DU + 0x17U)) % 0xFEU + 1U);
}

void fillDefaultTemplateDecoyTail(std::span<Byte> tail, std::span<const Byte> tpl) noexcept {
    constexpr std::size_t DECOY_OFFSET = 0x1F4;
    constexpr std::size_t DECOY_LEN = 236;
    static_assert(DECOY_OFFSET + DECOY_LEN == icc_layout::TEMPLATE_TOTAL_SEGMENTS_INDEX);
    if (tail.empty()) return;

    const auto decoy = tpl.subspan(DECOY_OFFSET, DECOY_LEN);
    if (tail.size() >= DECOY_LEN) {
        std::ranges::copy(decoy, tail.begin());
        for (std::size_t i = DECOY_LEN; i < tail.size(); ++i) tail[i] = decoyScanByte(tpl, i - DECOY_LEN);
        return;
    }
    // Optional chunks: DQT0(0,69), DQT1(69,69), SOF2(138,19), DHT0(157,30), DHT1(187,29), SOS(216,14), SCAN6(230,6)
    constexpr std::size_t SOF2_LEN = 19, SOS_LEN = 14, SCAN6_LEN = 6;
    if (tail.size() < SOF2_LEN + SOS_LEN + 2U) {
        for (std::size_t i = 0; i < tail.size(); ++i) tail[i] = decoyScanByte(tpl, i);
        return;
    }

    constexpr std::array<std::pair<std::size_t, std::size_t>, 6> SEGMENTS{{
        {0, 69}, {69, 69}, {138, SOF2_LEN}, {157, 30}, {187, 29}, {216, SOS_LEN},
    }};
    std::array<bool, 6> use{false, false, true, false, false, true};
    std::size_t budget = tail.size() - 2U - (SOF2_LEN + SOS_LEN);
    for (const std::size_t idx : {0uz, 3uz, 1uz, 4uz}) {
        if (budget >= SEGMENTS[idx].second) {
            use[idx] = true;
            budget -= SEGMENTS[idx].second;
        }
    }

    std::size_t pos = 0;
    for (std::size_t i = 0; i < SEGMENTS.size(); ++i) {
        if (!use[i]) continue;
        std::copy_n(decoy.data() + SEGMENTS[i].first, SEGMENTS[i].second, tail.data() + pos);
        pos += SEGMENTS[i].second;
    }
    const std::size_t scan6_take = std::min(tail.size() - pos, SCAN6_LEN);
    std::copy_n(decoy.data() + (DECOY_LEN - SCAN6_LEN), scan6_take, tail.data() + pos);
    pos += scan6_take;
    for (std::size_t i = 0; pos < tail.size(); ++i, ++pos) tail[pos] = decoyScanByte(tpl, i);
}

[[nodiscard]] vBytes makeDefaultSegmentTemplate(std::span<const Byte> custom_icc) {
    const std::span<const Byte> tpl = defaultIccTemplateBytes();
    throwIf(tpl.size() != DEFAULT_METADATA_PREFIX_BYTES, "Internal Error: Corrupt default ICC segment template.");
    static_assert(DEFAULT_JDVRIF_SIGNATURE_INDEX_ABS + JDVRIF_SIGNATURE.size() <= DEFAULT_METADATA_PREFIX_BYTES &&
                  icc_layout::INITIAL_HEADER_BYTES + 128 <= icc_layout::TEMPLATE_TOTAL_SEGMENTS_INDEX);

    vBytes out(tpl.begin(), tpl.end());
    if (!custom_icc.empty()) {
        throwIf(custom_icc.size() < 132 || custom_icc.size() > MAX_DEFAULT_EMBEDDABLE_ICC_BYTES,
                "Internal Error: Resolved cover ICC profile exceeds default container budget.");
        std::ranges::copy(custom_icc, out.begin() + static_cast<std::ptrdiff_t>(icc_layout::INITIAL_HEADER_BYTES));
        const std::size_t tail_start = icc_layout::INITIAL_HEADER_BYTES + custom_icc.size();
        fillDefaultTemplateDecoyTail(
            std::span<Byte>(out).subspan(tail_start, icc_layout::TEMPLATE_TOTAL_SEGMENTS_INDEX - tail_start), tpl);
        constexpr std::array<Byte, 4> PLACEHOLDER_SIZE{0x00, 0x00, 0xFF, 0xEF};
        std::ranges::copy(PLACEHOLDER_SIZE, out.begin() + static_cast<std::ptrdiff_t>(icc_layout::INITIAL_HEADER_BYTES));
        std::fill(out.begin() + static_cast<std::ptrdiff_t>(icc_layout::INITIAL_HEADER_BYTES + 84),
                  out.begin() + static_cast<std::ptrdiff_t>(icc_layout::INITIAL_HEADER_BYTES + 128), Byte{0});
    }
    std::ranges::copy(JDVRIF_SIGNATURE, out.begin() + static_cast<std::ptrdiff_t>(DEFAULT_JDVRIF_SIGNATURE_INDEX_ABS));
    throwIf(!findDefaultIccSignatureIndex(out), "Internal Error: Corrupt default ICC segment template.");
    return out;
}

[[nodiscard]] std::size_t maxDefaultStoredPayload(
    std::size_t template_size,
    std::size_t jpg_size,
    const std::string& data_filename) {
    if (jpg_size > MAX_SIZE_CONCEAL) return 0;
    return maxStoredPayloadSize(data_filename.size(), MAX_SIZE_CONCEAL, [&](std::size_t enc_size) {
        return embeddedJpgSize(template_size, enc_size, jpg_size) <= MAX_SIZE_CONCEAL;
    });
}

[[nodiscard]] ConcealFinalizeResult concealDefaultPath(
    vBytes& segment_vec,
    const OptimizedCover& cover,
    const EncryptionInput& encryption_input,
    const std::string& data_filename,
    std::size_t encrypted_payload_size,
    ConcealKeys& keys) {

    beginStep("Encrypting");
    RecoveryKey recovery_key;
    SegmentedEmbedSummary summary;
    StagingFile staged = writeToStagedOutput([&](OutputFile& output) {
        EmbeddedJpgWriter writer(
            output, segment_vec, encrypted_payload_size, cover.leading_segments(), cover.info().progressive);
        recovery_key = encryptDataFileToSink(
            keys, segment_vec, encryption_input, data_filename,
            [&] { writer.begin(); },
            [&](std::span<const Byte> bytes) { writer.appendEncrypted(bytes); });
        summary = writer.finish(cover.body_view());
    });
    endStep(ENCRYPTION_RESULT);

    beginStep("Embedding");
    const std::size_t icc_segments = std::max<std::size_t>(summary.total_segments, 1);
    endStep(strCat(icc_segments, " ICC_PROFILE (APP2) segment", icc_segments == 1 ? "" : "s", "."));

    beginStep("Writing output image");
    throwIf(summary.embedded_image_size > MAX_SIZE_CONCEAL, DEFAULT_SIZE_LIMIT_ERROR);
    endStep(strCat(formatSizePrecise(summary.embedded_image_size), "."));

    vString platforms = compatiblePlatforms(summary);
    if (fitsBluesky(summary.embedded_image_size, cover.info().width, cover.info().height)) {
        platforms.emplace_back(BLUESKY_PLATFORM);
    }

    return {
        .recovery_key = std::move(recovery_key),
        .staged = std::move(staged),
        .embedded_jpg_size = summary.embedded_image_size,
        .platforms = std::move(platforms),
    };
}

} // namespace

void concealData(
    Option option,
    const fs::path& image_file_path,
    const fs::path& data_file_path) {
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
    ConcealKeys keys(/*carrier_mode=*/false);

    auto prevalidated_cover = prevalidateDefaultCover(jpg_vec, DEFAULT_COVER_IMAGE_LIMITS);
    auto segment_vec = makeDefaultSegmentTemplate(prevalidated_cover.embedded_icc_profile());
    WipeBytesGuard segment_wipe{segment_vec};

    const auto max_stored_size = maxDefaultStoredPayload(segment_vec.size(), 0, data_filename);
    const auto bypass_raw_limit = maxDefaultStoredPayload(segment_vec.size(), MAX_OPTIMIZED_IMAGE_SIZE, data_filename);
    const auto bypass_reason = compressionBypassReason(opened_data.file, source_data_size, bypass_raw_limit);
    const bool bypass_compression = !bypass_reason.empty();

    CompressedStage compressed_stage;
    const bool compress_wait = beginCompressStep(source_data_size, bypass_compression);
    struct CompressWaitGuard {
        bool active;
        ~CompressWaitGuard() { if (active && pendingSignalCancellation() == 0) clearCompressWait(true); }
    } compress_wait_guard{compress_wait};

    const PreparedPayload prepared = preparePayloadInput(
        opened_data.file, source_data_size, bypass_compression, max_stored_size,
        "comp", "Zlib Compression Error: Failed to build compressed payload.", compressed_stage);
    compress_wait_guard.active = false;
    if (!prepared.input) {
        clearCompressWait(compress_wait);
        failStep(strCat("stopped: the stored payload cannot fit the ", max_stored_size,
                        "-byte maximum for this cover and filename."));
        throwError(DEFAULT_SIZE_LIMIT_ERROR);
    }
    const EncryptionInput& encryption_input = *prepared.input;
    if (!encryption_input.is_compressed) {
        constexpr std::size_t MARKER_INDEX = DEFAULT_TEMPLATE_BASE_OFFSET + icc_layout::COMPRESSION_FLAG_INDEX;
        throwIf(MARKER_INDEX >= segment_vec.size(), "Internal Error: Compression marker index out of range.");
        segment_vec[MARKER_INDEX] = NO_ZLIB_COMPRESSION_ID;
    }
    clearCompressWait(compress_wait);
    throwIfSignalCancellationRequested();
    endStep(describeCompression(source_data_size, encryption_input, bypass_reason));

    const std::size_t encrypted_payload_size = encryptedPayloadSize(encryption_input.size, data_filename);
    const bool want_progressive = defaultModeFirstSegmentFitsTwitter(segment_vec.size(), encrypted_payload_size);

    beginStep("Preparing cover image");
    auto cover = prepareDefaultCoverImage(jpg_vec, prevalidated_cover, want_progressive);
    vBytes{}.swap(jpg_vec);
    prevalidated_cover = {};
    const auto jpg_size = cover.trimmed_size();
    throwIf(jpg_size > MAX_OPTIMIZED_IMAGE_SIZE,
            "Image File Error: Cover image exceeds default maximum size limit.");
    endStep(describeOptimizedCover(cover.info()));
    throwIf(embeddedJpgSize(segment_vec.size(), encrypted_payload_size, jpg_size) > MAX_SIZE_CONCEAL,
            DEFAULT_SIZE_LIMIT_ERROR);

    auto result = concealDefaultPath(segment_vec, cover, encryption_input, data_filename, encrypted_payload_size, keys);
    compressed_stage.reset();
    finalizeConcealOutput(result);
}
