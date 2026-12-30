#include "twitter_jpeg_codec.h"
#include "carrier_common.h"
#include "carrier_parallel.h"
#include "common.h"
#include "jpeg_codec_common.h"

#include <algorithm>
#include <array>
#include <csetjmp>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <utility>

namespace twitter_steg_internal {
namespace {

using carrier_common::fail;
using carrier_common::QuantizationTable;
using carrier_common::scaledQuantTable;

constexpr int kMaxCarrierQuality = 97;
using QuantizationProfile = std::array<QuantizationTable, 3>;

constexpr const char* kErrNoQuant =
    "Image Error: JPEG component has no quantization table (corrupt or non-conformant JPG).";
constexpr const char* kErrZeroQuant =
    "Image Error: JPEG quantization table has a zero entry (corrupt or non-conformant JPG).";
constexpr const char* kErrRedefQuant =
    "Image Error: JPEG redefines a quantization table between scans.";
constexpr const char* kErrCoeffMismatch = "Internal luminance coefficient-count mismatch.";

struct CoverQuantScan {
    std::array<jpeg_codec::QuantValues, NUM_QUANT_TBLS> tables{};
    std::array<bool, NUM_QUANT_TBLS> defined{};
    bool has_zero_entry{false};
    bool missing_table_at_use{false};
    bool redefined_between_scans{false};
};

// Stream-wide DQT/SOF/SOS audit: records each slot's authoritative table while
// flagging zero entries, missing tables at use, and inter-scan redefinitions.
[[nodiscard]] CoverQuantScan scanCoverQuantTables(std::span<const std::uint8_t> jpeg) noexcept {
    CoverQuantScan scan{};
    jpeg_codec::FrameComponents frame{};
    bool saw_sof = false;
    int scans_seen = 0;

    (void)jpeg_codec::walkSegments(jpeg, [&](std::uint8_t marker, std::span<const std::uint8_t> payload) {
        if (marker == 0xDBU) {
            return jpeg_codec::forEachQuantTable(payload,
                [&](std::size_t slot, unsigned int, const jpeg_codec::QuantValues& values) {
                    if (std::ranges::contains(values, UINT16{0})) scan.has_zero_entry = true;
                    if (scans_seen == 0 || !scan.defined[slot]) {
                        scan.tables[slot] = values;
                        scan.defined[slot] = true;
                    } else if (scan.tables[slot] != values) {
                        scan.redefined_between_scans = true;
                    }
                    return true;
                });
        }
        if (marker == 0xDAU) {
            const std::size_t count = jpeg_codec::scanComponentCount(payload);
            if (!saw_sof || count == 0U || ++scans_seen > jpeg_safety::MAX_INPUT_SCANS) return false;
            for (std::size_t j = 0; frame.count != 0U && j < count; ++j) {
                const std::size_t comp = frame.indexOf(payload[1U + 2U * j]);
                if (comp == frame.count) return false;
                const std::size_t slot = frame.table[comp];
                if (slot >= scan.defined.size() || !scan.defined[slot]) scan.missing_table_at_use = true;
            }
            return true;
        }
        if (!jpeg_codec::isSofMarker(marker)) return true;
        return !std::exchange(saw_sof, true) && frame.read(payload);
    });
    return scan;
}

[[nodiscard]] int estimateLuminanceQuality(std::span<const UINT16, DCTSIZE2> quantval) {
    return carrier_common::estimateQualityFromLumaSum(
        std::ranges::fold_left(quantval, std::uint64_t{0}, std::plus{}));
}

[[nodiscard]] int estimateLuminanceQuality(const JQUANT_TBL* table) {
    return table == nullptr ? 0 : estimateLuminanceQuality(std::span<const UINT16, DCTSIZE2>(table->quantval));
}

[[nodiscard]] QuantizationTable copyQuantizationTable(const JQUANT_TBL* table) {
    if (table == nullptr) fail("JPEG component has no quantization table.");
    QuantizationTable values{};
    for (std::size_t i = 0; i < values.size(); ++i) values[i] = table->quantval[i];
    return values;
}

[[nodiscard]] QuantizationProfile sourceQuantizationProfile(const jpeg_decompress_struct& source) {
    const int q = estimateLuminanceQuality(jpeg_codec::componentQuantTable(source, 0));
    if (q == 0) fail("JPEG has no luminance quantization table.");
    QuantizationProfile profile;
    if (q > kMaxCarrierQuality) {
        profile[0] = scaledQuantTable(carrier_common::STD_LUMA_Q50, kMaxCarrierQuality);
        profile[1] = profile[2] = scaledQuantTable(carrier_common::STD_CHROMA_Q50, kMaxCarrierQuality);
        return profile;
    }
    profile[0] = copyQuantizationTable(jpeg_codec::componentQuantTable(source, 0));
    if (source.num_components == 3) {
        profile[1] = copyQuantizationTable(jpeg_codec::componentQuantTable(source, 1));
        profile[2] = copyQuantizationTable(jpeg_codec::componentQuantTable(source, 2));
    } else {
        profile[1] = profile[2] = scaledQuantTable(carrier_common::STD_CHROMA_Q50, q);
    }
    return profile;
}

void installQuantizationTableSlot(jpeg_compress_struct& dst, int slot, const QuantizationTable& table) {
    if (slot < 0 || slot >= NUM_QUANT_TBLS) fail("Internal Error: Out-of-range quantization table slot.");
    if (dst.quant_tbl_ptrs[slot] == nullptr) {
        dst.quant_tbl_ptrs[slot] = jpeg_alloc_quant_table(reinterpret_cast<j_common_ptr>(&dst));
    }
    JQUANT_TBL& qt = *dst.quant_tbl_ptrs[slot];
    for (std::size_t i = 0; i < DCTSIZE2; ++i) qt.quantval[i] = static_cast<UINT16>(std::clamp(table[i], 1U, 65535U));
    qt.sent_table = FALSE;
}

void installQuantizationProfile(jpeg_compress_struct& dst, const QuantizationProfile& profile) {
    // Direct assignment preserves 16-bit entries up to 65,535 (jpeg_add_quant_table clamps at 32,767).
    installQuantizationTableSlot(dst, 0, profile[0]);
    installQuantizationTableSlot(dst, 1, profile[1]);
    dst.comp_info[0].quant_tbl_no = 0;
    dst.comp_info[1].quant_tbl_no = 1;
    if (profile[2] == profile[1]) {
        dst.comp_info[2].quant_tbl_no = 1;
    } else {
        installQuantizationTableSlot(dst, 2, profile[2]);
        dst.comp_info[2].quant_tbl_no = 2;
    }
}

[[nodiscard]] ImageInfo infoFromHeader(
    const jpeg_decompress_struct& source, const CoverQuantScan* quant_scan = nullptr) {
    int quality = estimateLuminanceQuality(jpeg_codec::componentQuantTable(source, 0));
    if (quality == 0 && quant_scan != nullptr && source.num_components >= 1) {
        const int tbl = source.comp_info[0].quant_tbl_no;
        if (tbl >= 0 && tbl < NUM_QUANT_TBLS && quant_scan->defined[static_cast<std::size_t>(tbl)]) {
            quality = estimateLuminanceQuality(
                std::span<const UINT16, DCTSIZE2>(quant_scan->tables[static_cast<std::size_t>(tbl)]));
        }
    }
    return ImageInfo{jpeg_codec::headerInfo(source), quality};
}

void validateDimensions(const ImageInfo& info) {
    if (info.width == 0 || info.height == 0) fail("JPEG has invalid zero dimensions.");
    if (info.width > DEFAULT_COVER_IMAGE_LIMITS.max_dimension ||
        info.height > DEFAULT_COVER_IMAGE_LIMITS.max_dimension) {
        fail("Image File Size Error: Cover image dimensions exceed X-Twitter's 4096x4096-pixel limit.");
    }
}

void validateInitialCoverHeader(const jpeg_decompress_struct& source, const CoverQuantScan& quant_scan) {
    if (source.num_components != 1 && source.num_components != 3) {
        fail("Cover must be a grayscale or three-component JPEG.");
    }
    for (int slot = 0; slot < NUM_QUANT_TBLS; ++slot) {
        const JQUANT_TBL* t = source.quant_tbl_ptrs[slot];
        if (t != nullptr && std::ranges::contains(t->quantval, UINT16_C(0))) fail(kErrZeroQuant);
    }
    for (int c = 0; c < source.num_components; ++c) {
        const int tbl = source.comp_info[c].quant_tbl_no;
        if (tbl < 0 || tbl >= NUM_QUANT_TBLS) fail(kErrNoQuant);
    }
    for (int i = 0; i < source.comps_in_scan; ++i) {
        const jpeg_component_info* comp = source.cur_comp_info[i];
        if (comp == nullptr || comp->quant_tbl_no < 0 || comp->quant_tbl_no >= NUM_QUANT_TBLS ||
            source.quant_tbl_ptrs[comp->quant_tbl_no] == nullptr) {
            fail(kErrNoQuant);
        }
    }
    if (quant_scan.missing_table_at_use) fail(kErrNoQuant);
}

void validatePostScanCoverQuantTables(const jpeg_decompress_struct& source, const CoverQuantScan& quant_scan) {
    if (quant_scan.missing_table_at_use) fail(kErrNoQuant);
    if (quant_scan.has_zero_entry) fail(kErrZeroQuant);
    if (quant_scan.redefined_between_scans) fail(kErrRedefQuant);
    for (int c = 0; c < source.num_components; ++c) {
        const int tbl = source.comp_info[c].quant_tbl_no;
        const JQUANT_TBL* table = jpeg_codec::componentQuantTable(source, c);
        if (table == nullptr || tbl < 0 || tbl >= NUM_QUANT_TBLS ||
            !quant_scan.defined[static_cast<std::size_t>(tbl)]) {
            fail(kErrNoQuant);
        }
        if (std::ranges::contains(table->quantval, UINT16_C(0))) fail(kErrZeroQuant);
        const JQUANT_TBL* latched = source.comp_info[c].quant_table;
        if (!std::ranges::equal(quant_scan.tables[static_cast<std::size_t>(tbl)], table->quantval) ||
            (latched != nullptr && !std::ranges::equal(latched->quantval, table->quantval))) {
            fail(kErrRedefQuant);
        }
    }
}

void configureStandardJfif(jpeg_compress_struct& dst) noexcept {
    dst.write_JFIF_header = TRUE;
    dst.JFIF_major_version = 1;
    dst.JFIF_minor_version = 1;
    dst.density_unit = 0;
    dst.X_density = 1;
    dst.Y_density = 1;
    dst.write_Adobe_marker = FALSE;
}

[[nodiscard]] bool hasQuantEntryAbove(const QuantizationProfile& profile, unsigned int limit) noexcept {
    for (const auto& table : profile) {
        for (const unsigned int v : table) if (v > limit) return true;
    }
    return false;
}

void copyComponentPlane(
    jpeg_decompress_struct& source, jvirt_barray_ptr array,
    const jpeg_component_info& comp, std::vector<std::int16_t>& out) {
    static_assert(sizeof(JCOEF) == sizeof(std::int16_t));
    const std::uint64_t count =
        static_cast<std::uint64_t>(comp.width_in_blocks) * comp.height_in_blocks * DCTSIZE2;
    if (!std::in_range<std::size_t>(count)) fail("JPEG coefficient array is too large.");
    const std::size_t row_count = static_cast<std::size_t>(comp.width_in_blocks) * DCTSIZE2;
    out.clear();
    out.reserve(static_cast<std::size_t>(count));
    for (JDIMENSION br = 0; br < comp.height_in_blocks; ++br) {
        throwIfSignalCancellationRequested();
        JBLOCKARRAY row = (*source.mem->access_virt_barray)(
            reinterpret_cast<j_common_ptr>(&source), array, br, 1, FALSE);
        const auto* coeffs = reinterpret_cast<const std::int16_t*>(row[0]);
        out.insert(out.end(), coeffs, coeffs + row_count);
    }
}

[[nodiscard]] CarrierCandidateCounts countLuminancePlane(
    jpeg_decompress_struct& source, jvirt_barray_ptr array,
    const jpeg_component_info& comp, const ImageInfo& info) {
    static_assert(sizeof(JCOEF) == sizeof(std::int16_t));
    validateCarrierInfo(info);
    const std::uint64_t count =
        static_cast<std::uint64_t>(comp.width_in_blocks) * comp.height_in_blocks * DCTSIZE2;
    if (!std::in_range<std::size_t>(count) ||
        comp.width_in_blocks != info.y_blocks_wide || comp.height_in_blocks != info.y_blocks_high) {
        fail("luminance coefficient array has the wrong size.");
    }
    const std::size_t row_stride = static_cast<std::size_t>(comp.width_in_blocks) * DCTSIZE2;
    CarrierCandidateCounts totals{};
    for (JDIMENSION br = 0; br < comp.height_in_blocks; ++br) {
        throwIfSignalCancellationRequested();
        JBLOCKARRAY row = (*source.mem->access_virt_barray)(
            reinterpret_cast<j_common_ptr>(&source), array, br, 1, FALSE);
        const CarrierCandidateCounts rc = countCarrierCandidateRow(
            info, static_cast<std::uint32_t>(br),
            std::span<const std::int16_t>(reinterpret_cast<const std::int16_t*>(row[0]), row_stride));
        totals.candidate_count += rc.candidate_count;
        totals.nonzero_ac_count += rc.nonzero_ac_count;
    }
    return totals;
}

void storeQuant16(const JQUANT_TBL& tbl, std::array<std::uint16_t, 64>& dst) noexcept {
    for (std::size_t i = 0; i < 64; ++i) dst[i] = static_cast<std::uint16_t>(tbl.quantval[i]);
}

void captureChromaPlanes(
    jpeg_decompress_struct& source, jvirt_barray_ptr* arrays, PreparedChromaPlanes& chroma) {
    if (source.num_components != 3 || source.jpeg_color_space != JCS_YCbCr) {
        chroma = {};
        return;
    }
    chroma.data_precision = source.data_precision;
    chroma.ccir601_sampling = source.CCIR601_sampling != FALSE;
    chroma.has_quant_table.fill(false);
    for (int slot = 0; slot < NUM_QUANT_TBLS && slot < static_cast<int>(chroma.quant_tables.size()); ++slot) {
        if (const JQUANT_TBL* tbl = source.quant_tbl_ptrs[slot]) {
            chroma.has_quant_table[static_cast<std::size_t>(slot)] = true;
            storeQuant16(*tbl, chroma.quant_tables[static_cast<std::size_t>(slot)]);
        }
    }
    for (int c = 0; c < 3; ++c) {
        const jpeg_component_info& comp = source.comp_info[c];
        const int tbl = comp.quant_tbl_no;
        if (tbl < 0 || tbl >= static_cast<int>(chroma.quant_tables.size())) {
            fail("JPEG component references an out-of-range quantization table.");
        }
        const auto s = static_cast<std::size_t>(tbl);
        if (comp.quant_table != nullptr && !chroma.has_quant_table[s]) {
            chroma.has_quant_table[s] = true;
            storeQuant16(*comp.quant_table, chroma.quant_tables[s]);
        }
        chroma.components[static_cast<std::size_t>(c)] = ComponentFrameSpec{
            comp.component_id, comp.h_samp_factor, comp.v_samp_factor, tbl,
            static_cast<std::uint32_t>(comp.width_in_blocks),
            static_cast<std::uint32_t>(comp.height_in_blocks),
        };
    }
    copyComponentPlane(source, arrays[1], source.comp_info[1], chroma.cb);
    copyComponentPlane(source, arrays[2], source.comp_info[2], chroma.cr);
    chroma.valid = true;
}

void readLuminanceCoefficients(
    jpeg_decompress_struct& source, CoefficientImage& coefficients,
    const CoverQuantScan* cover_quant_scan, PreparedChromaPlanes* chroma_out,
    bool retain_luminance, CarrierCandidateCounts* counts_out) {
    if (coefficients.info.components < 1) fail("JPEG has no luminance component.");
    if (coefficients.info.components > 3) fail("JPEG has an unsupported number of components.");

    jvirt_barray_ptr* arrays = jpeg_read_coefficients(&source);
    const jpeg_component_info& y = source.comp_info[0];
    if (cover_quant_scan != nullptr) validatePostScanCoverQuantTables(source, *cover_quant_scan);
    const JQUANT_TBL* slot = jpeg_codec::componentQuantTable(source, 0);
    const JQUANT_TBL* quant = y.quant_table != nullptr ? y.quant_table : slot;
    if (quant == nullptr) fail("JPEG has no luminance quantization table.");
    storeQuant16(*quant, coefficients.luminance_quantization);
    coefficients.info.estimated_quality = estimateLuminanceQuality(quant);

    if (retain_luminance) {
        copyComponentPlane(source, arrays[0], y, coefficients.luminance);
    } else {
        coefficients.luminance.clear();
        if (counts_out != nullptr) *counts_out = countLuminancePlane(source, arrays[0], y, coefficients.info);
    }
    if (chroma_out != nullptr) captureChromaPlanes(source, arrays, *chroma_out);
    jpeg_finish_decompress(&source);
}

// Shared setjmp-safe coefficient reader. When `fast_path_420_only` is true,
// returns false without decoding if the cover needs transcoding.
[[nodiscard]] bool readCoefficientsCore(
    std::span<const std::uint8_t> jpeg,
    bool cover,
    const CoverQuantScan* quant_scan,
    bool fast_path_420_only,
    CoefficientImage* coefficients_out,
    ImageInfo* input_info_out,
    PreparedChromaPlanes* chroma_out,
    bool retain_luminance,
    CarrierCandidateCounts* counts_out) {
    const bool need_luminance = retain_luminance && (coefficients_out != nullptr);
    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();
    auto coefficients = std::make_unique<CoefficientImage>();
    auto chroma = chroma_out != nullptr ? std::make_unique<PreparedChromaPlanes>() : nullptr;
    auto counts = counts_out != nullptr ? std::make_unique<CarrierCandidateCounts>() : nullptr;
    jpeg_codec::install(*error);
    if (cover) jpeg_codec::rejectWarnings(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "JPEG coefficient error: ");
    }

    state->openSource(*error, jpeg);
    jpeg_read_header(&state->source, TRUE);
    const ImageInfo input_info = infoFromHeader(state->source, quant_scan);
    validateDimensions(input_info);
    if (cover) validateInitialCoverHeader(state->source, *quant_scan);
    if (input_info_out != nullptr) *input_info_out = input_info;
    if (fast_path_420_only && !(input_info.components == 3 && input_info.is_ycbcr &&
                                input_info.is_420 && input_info.estimated_quality > 0 &&
                                input_info.estimated_quality <= kMaxCarrierQuality)) {
        return false;
    }

    coefficients->info = input_info;
    readLuminanceCoefficients(
        state->source, *coefficients, quant_scan, chroma.get(), need_luminance, counts.get());
    state->cleanup();
    if (fast_path_420_only) coefficients->info.progressive = true;
    if (coefficients_out != nullptr) *coefficients_out = std::move(*coefficients);
    if (chroma_out != nullptr) *chroma_out = std::move(*chroma);
    if (counts_out != nullptr) *counts_out = *counts;
    return true;
}

[[nodiscard]] Bytes transcodeSourceQuality420(
    std::span<const std::uint8_t> jpeg, const CoverQuantScan& quant_scan, bool progressive) {
    QuantizationProfile profile{};
    return jpeg_codec::transcodeRgb420(jpeg,
        [&](const jpeg_decompress_struct& source) {
            validateInitialCoverHeader(source, quant_scan);
            validateDimensions(infoFromHeader(source, &quant_scan));
        },
        [&](const jpeg_decompress_struct& source, jpeg_compress_struct& dst) {
            validatePostScanCoverQuantTables(source, quant_scan);
            profile = sourceQuantizationProfile(source);
            installQuantizationProfile(dst, profile);
            configureStandardJfif(dst);
            // JDCT_ISLOW overflows/divides-by-zero on quantval > 4095.
            if (hasQuantEntryAbove(profile, 4095U)) dst.dct_method = JDCT_FLOAT;
            if (progressive) {
                dst.optimize_coding = TRUE;
                jpeg_simple_progression(&dst);
            } else {
                dst.optimize_coding = hasQuantEntryAbove(profile, 255U) ? TRUE : FALSE;
            }
        }, "JPEG error while preparing the carrier: ", JDCT_ISLOW);
}

// libjpeg JDCT_ISLOW accurate integer inverse DCT matching libjpeg-turbo SIMD narrowing.
constexpr int kIdctConstBits = 13;
constexpr int kIdctPass1Bits = 2;
constexpr std::int32_t
    kFix0_298631336 = 2446,  kFix0_390180644 = 3196,  kFix0_541196100 = 4433,
    kFix0_765366865 = 6270,  kFix0_899976223 = 7373,  kFix1_175875602 = 9633,
    kFix1_501321110 = 12299, kFix1_847759065 = 15137, kFix1_961570560 = 16069,
    kFix2_053119869 = 16819, kFix2_562915447 = 20995, kFix3_072711026 = 25172;

[[nodiscard]] constexpr std::int32_t wrapMul(std::int32_t a, std::int32_t b) noexcept {
    return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) * static_cast<std::uint32_t>(b));
}
[[nodiscard]] constexpr std::int32_t wrapAdd(std::int32_t a, std::int32_t b) noexcept {
    return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) + static_cast<std::uint32_t>(b));
}
[[nodiscard]] constexpr std::int32_t wrapSub(std::int32_t a, std::int32_t b) noexcept {
    return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) - static_cast<std::uint32_t>(b));
}
[[nodiscard]] constexpr std::int32_t wrapShl(std::int32_t a, int bits) noexcept {
    return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) << bits);
}
[[nodiscard]] constexpr std::int32_t idctDescale(std::int32_t v, int bits) noexcept {
    return static_cast<std::int32_t>(static_cast<std::uint32_t>(v) + (std::uint32_t{1} << (bits - 1))) >> bits;
}

struct IdctPass { std::int32_t even[4], odd[4]; };

[[nodiscard]] inline IdctPass idctPass(
    std::int32_t in0, std::int32_t in1, std::int32_t in2, std::int32_t in3,
    std::int32_t in4, std::int32_t in5, std::int32_t in6, std::int32_t in7) noexcept {
    const auto word = [](std::int32_t a) { return static_cast<std::int32_t>(static_cast<std::int16_t>(a)); };

    std::int32_t z1 = wrapAdd(wrapMul(in2, kFix0_541196100), wrapMul(in6, kFix0_541196100));
    const std::int32_t even2 = wrapAdd(z1, wrapMul(in6, -kFix1_847759065));
    const std::int32_t even3 = wrapAdd(z1, wrapMul(in2, kFix0_765366865));
    const std::int32_t even0 = wrapShl(word(wrapAdd(in0, in4)), kIdctConstBits);
    const std::int32_t even1 = wrapShl(word(wrapSub(in0, in4)), kIdctConstBits);

    std::int32_t t0 = in7, t1 = in5, t2 = in3, t3 = in1;
    z1 = wrapAdd(t0, t3);
    std::int32_t z2 = wrapAdd(t1, t2);
    std::int32_t z3 = word(wrapAdd(t0, t2));
    std::int32_t z4 = word(wrapAdd(t1, t3));
    const std::int32_t z5 = wrapMul(wrapAdd(z3, z4), kFix1_175875602);
    t0 = wrapMul(t0, kFix0_298631336);
    t1 = wrapMul(t1, kFix2_053119869);
    t2 = wrapMul(t2, kFix3_072711026);
    t3 = wrapMul(t3, kFix1_501321110);
    z1 = wrapMul(z1, -kFix0_899976223);
    z2 = wrapMul(z2, -kFix2_562915447);
    z3 = wrapAdd(wrapMul(z3, -kFix1_961570560), z5);
    z4 = wrapAdd(wrapMul(z4, -kFix0_390180644), z5);

    return {
        {wrapAdd(even0, even3), wrapAdd(even1, even2), wrapSub(even1, even2), wrapSub(even0, even3)},
        {wrapAdd(t0, wrapAdd(z1, z3)), wrapAdd(t1, wrapAdd(z2, z4)),
         wrapAdd(t2, wrapAdd(z2, z3)), wrapAdd(t3, wrapAdd(z1, z4))},
    };
}

void idctBlock(const std::int16_t* block, const std::array<std::uint16_t, 64>& quant,
               std::uint8_t* samples) noexcept {
    std::int32_t ws[64];
    for (int col = 0; col < 8; ++col) {
        const auto deq = [&](int r) {
            return static_cast<std::int32_t>(static_cast<std::int16_t>(
                static_cast<std::int32_t>(block[r * 8 + col]) *
                static_cast<std::int32_t>(quant[static_cast<std::size_t>(r * 8 + col)])));
        };
        if ((static_cast<std::uint16_t>(block[8 + col]) | static_cast<std::uint16_t>(block[16 + col]) |
             static_cast<std::uint16_t>(block[24 + col]) | static_cast<std::uint16_t>(block[32 + col]) |
             static_cast<std::uint16_t>(block[40 + col]) | static_cast<std::uint16_t>(block[48 + col]) |
             static_cast<std::uint16_t>(block[56 + col])) == 0U) {
            const std::int32_t dc = std::clamp(wrapShl(deq(0), kIdctPass1Bits), -32768, 32767);
            for (int r = 0; r < 8; ++r) ws[r * 8 + col] = dc;
            continue;
        }
        const IdctPass p = idctPass(deq(0), deq(1), deq(2), deq(3), deq(4), deq(5), deq(6), deq(7));
        constexpr int bits = kIdctConstBits - kIdctPass1Bits;
        for (int k = 0; k < 4; ++k) {
            ws[k * 8 + col] = std::clamp(idctDescale(wrapAdd(p.even[k], p.odd[3 - k]), bits), -32768, 32767);
            ws[(7 - k) * 8 + col] = std::clamp(idctDescale(wrapSub(p.even[k], p.odd[3 - k]), bits), -32768, 32767);
        }
    }
    for (int row = 0; row < 8; ++row) {
        const std::int32_t* const in = ws + row * 8;
        std::uint8_t* const out = samples + row * 8;
        if ((in[1] | in[2] | in[3] | in[4] | in[5] | in[6] | in[7]) == 0) {
            std::fill_n(out, 8, static_cast<std::uint8_t>(
                std::clamp(idctDescale(in[0], kIdctPass1Bits + 3), -128, 127) + 128));
            continue;
        }
        const IdctPass p = idctPass(in[0], in[1], in[2], in[3], in[4], in[5], in[6], in[7]);
        constexpr int bits = kIdctConstBits + kIdctPass1Bits + 3;
        const auto sample = [](std::int32_t v) {
            return static_cast<std::uint8_t>(std::clamp(idctDescale(v, bits), -128, 127) + 128);
        };
        for (int k = 0; k < 4; ++k) {
            out[k] = sample(wrapAdd(p.even[k], p.odd[3 - k]));
            out[7 - k] = sample(wrapSub(p.even[k], p.odd[3 - k]));
        }
    }
}

[[nodiscard]] const JBLOCK* accessLuminanceRowReadOnly(
    jpeg_codec::ErrorManager& error, jpeg_codec::CodecState& state,
    jvirt_barray_ptr array, JDIMENSION br) {
    if (setjmp(error.jump) != 0) jpeg_codec::throwAfterLongjmp(error, state, "JPEG coefficient error: ");
    return (*state.source.mem->access_virt_barray)(
        reinterpret_cast<j_common_ptr>(&state.source), array, br, 1, FALSE)[0];
}

void finishExtractDecompress(jpeg_codec::ErrorManager& error, jpeg_codec::CodecState& state) {
    if (setjmp(error.jump) != 0) jpeg_codec::throwAfterLongjmp(error, state, "JPEG coefficient error: ");
    jpeg_finish_decompress(&state.source);
}

// Heap-owned codec objects for extraction across setjmp/longjmp; state destroyed before error.
struct ExtractContext {
    jpeg_codec::ErrorManager error{};
    jpeg_codec::CodecState state{};
    bool reading_header{false};
};

[[nodiscard]] bool openExtractCoefficients(
    std::span<const std::uint8_t> jpeg, AcceptCarrierFn accept_carrier,
    ExtractContext& ctx, ImageInfo& info_out, jvirt_barray_ptr*& arrays_out) {
    ctx.reading_header = true;
    if (setjmp(ctx.error.jump) != 0) {
        if (ctx.reading_header) {
            ctx.state.cleanup();
            ctx.error.throwIfStopped();
            return false;
        }
        jpeg_codec::throwAfterLongjmp(ctx.error, ctx.state, "JPEG coefficient error: ");
    }

    ctx.state.openSource(ctx.error, jpeg);
    jpeg_read_header(&ctx.state.source, TRUE);
    ctx.reading_header = false;
    const ImageInfo header_info = infoFromHeader(ctx.state.source);
    if (header_info.width == 0 || header_info.height == 0 ||
        header_info.width > DEFAULT_COVER_IMAGE_LIMITS.max_dimension ||
        header_info.height > DEFAULT_COVER_IMAGE_LIMITS.max_dimension ||
        !accept_carrier(header_info) ||
        header_info.components < 1 || header_info.components > 3 ||
        jpeg_codec::componentQuantTable(ctx.state.source, 0) == nullptr) {
        ctx.state.cleanup();
        return false;
    }

    jvirt_barray_ptr* arrays = jpeg_read_coefficients(&ctx.state.source);
    const jpeg_component_info& y = ctx.state.source.comp_info[0];
    const JQUANT_TBL* quant = y.quant_table != nullptr
        ? y.quant_table : jpeg_codec::componentQuantTable(ctx.state.source, 0);
    if (quant == nullptr) fail("JPEG has no luminance quantization table.");
    info_out = header_info;
    info_out.estimated_quality = estimateLuminanceQuality(quant);
    if (!accept_carrier(info_out)) {
        ctx.state.cleanup();
        return false;
    }
    arrays_out = arrays;
    return true;
}

struct CountingDestination;
struct CountingDestinationHeader {
    jpeg_destination_mgr pub{};
    CountingDestination* owner{nullptr};
};
static_assert(std::is_standard_layout_v<CountingDestinationHeader> &&
              offsetof(CountingDestinationHeader, pub) == 0);

struct CountingDestination {
    CountingDestinationHeader header{};
    std::array<std::uint8_t, 65536> scratch{};
    std::size_t size{0};
};

extern "C" {
void initCountingOutput(j_compress_ptr codec) {
    auto* out = reinterpret_cast<CountingDestinationHeader*>(codec->dest)->owner;
    out->size = 0;
    out->header.pub.next_output_byte = out->scratch.data();
    out->header.pub.free_in_buffer = out->scratch.size();
}
boolean flushCountingOutput(j_compress_ptr codec) {
    auto* out = reinterpret_cast<CountingDestinationHeader*>(codec->dest)->owner;
    if (out->size > std::numeric_limits<std::size_t>::max() - out->scratch.size()) {
        ERREXIT1(codec, JERR_OUT_OF_MEMORY, 0);
    }
    out->size += out->scratch.size();
    out->header.pub.next_output_byte = out->scratch.data();
    out->header.pub.free_in_buffer = out->scratch.size();
    return TRUE;
}
void finishCountingOutput(j_compress_ptr codec) {
    auto* out = reinterpret_cast<CountingDestinationHeader*>(codec->dest)->owner;
    const std::size_t written = out->scratch.size() - out->header.pub.free_in_buffer;
    if (out->size > std::numeric_limits<std::size_t>::max() - written) {
        ERREXIT1(codec, JERR_OUT_OF_MEMORY, 0);
    }
    out->size += written;
}
} // extern "C"

void validateProgressivePlanesInput(
    const ImageInfo& info, std::span<const std::int16_t> y_coeffs, const PreparedChromaPlanes& chroma) {
    if (!chroma.valid || info.components != 3 || !info.is_ycbcr || y_coeffs.empty()) fail(kErrCoeffMismatch);
    validateDimensions(info);
    if (chroma.data_precision != BITS_IN_JSAMPLE) fail("JPEG has unsupported sample precision.");
    throwIfSignalCancellationRequested();

    const auto expectedPlaneSize = [&](const ComponentFrameSpec& spec) -> std::size_t {
        if (spec.h_samp_factor <= 0 || spec.h_samp_factor > MAX_SAMP_FACTOR ||
            spec.v_samp_factor <= 0 || spec.v_samp_factor > MAX_SAMP_FACTOR ||
            spec.quant_tbl_no < 0 || spec.quant_tbl_no >= NUM_QUANT_TBLS ||
            static_cast<std::size_t>(spec.quant_tbl_no) >= chroma.quant_tables.size()) {
            fail(kErrCoeffMismatch);
        }
        const auto slot = static_cast<std::size_t>(spec.quant_tbl_no);
        if (!chroma.has_quant_table[slot] || std::ranges::contains(chroma.quant_tables[slot], UINT16_C(0))) {
            fail("Image Error: JPEG quantization table is missing or has a zero entry (corrupt or non-conformant JPG).");
        }
        const std::uint64_t count =
            static_cast<std::uint64_t>(spec.width_in_blocks) * spec.height_in_blocks * DCTSIZE2;
        if (!std::in_range<std::size_t>(count)) fail("JPEG coefficient array is too large.");
        return static_cast<std::size_t>(count);
    };
    if (y_coeffs.size() != expectedPlaneSize(chroma.components[0]) ||
        chroma.cb.size() != expectedPlaneSize(chroma.components[1]) ||
        chroma.cr.size() != expectedPlaneSize(chroma.components[2])) {
        fail(kErrCoeffMismatch);
    }
}

void configureProgressivePlanesEncoder(
    jpeg_compress_struct& dst, const ImageInfo& info,
    const PreparedChromaPlanes& chroma, std::array<jvirt_barray_ptr, 3>& arrays) {
    dst.image_width = static_cast<JDIMENSION>(info.width);
    dst.image_height = static_cast<JDIMENSION>(info.height);
    dst.input_components = 3;
    dst.in_color_space = JCS_YCbCr;
    jpeg_set_defaults(&dst);
    jpeg_set_colorspace(&dst, JCS_YCbCr);
    dst.data_precision = chroma.data_precision;
    dst.CCIR601_sampling = chroma.ccir601_sampling ? TRUE : FALSE;
#if JPEG_LIB_VERSION >= 70
    dst.jpeg_width = dst.image_width;
    dst.jpeg_height = dst.image_height;
    dst.min_DCT_h_scaled_size = DCTSIZE;
    dst.min_DCT_v_scaled_size = DCTSIZE;
#endif
    for (int slot = 0; slot < NUM_QUANT_TBLS && slot < static_cast<int>(chroma.quant_tables.size()); ++slot) {
        const auto s = static_cast<std::size_t>(slot);
        if (chroma.has_quant_table[s]) {
            if (dst.quant_tbl_ptrs[slot] == nullptr) {
                dst.quant_tbl_ptrs[slot] = jpeg_alloc_quant_table(reinterpret_cast<j_common_ptr>(&dst));
            }
            std::ranges::copy(chroma.quant_tables[s], dst.quant_tbl_ptrs[slot]->quantval);
            dst.quant_tbl_ptrs[slot]->sent_table = FALSE;
        } else {
            dst.quant_tbl_ptrs[slot] = nullptr;
        }
    }
    for (std::size_t c = 0; c < 3; ++c) {
        const ComponentFrameSpec& spec = chroma.components[c];
        jpeg_component_info& comp = dst.comp_info[c];
        comp.component_id = static_cast<int>(c + 1);
        comp.h_samp_factor = spec.h_samp_factor;
        comp.v_samp_factor = spec.v_samp_factor;
        comp.quant_tbl_no = spec.quant_tbl_no;
        const auto hs = static_cast<JDIMENSION>(spec.h_samp_factor);
        const auto vs = static_cast<JDIMENSION>(spec.v_samp_factor);
        arrays[c] = (*dst.mem->request_virt_barray)(
            reinterpret_cast<j_common_ptr>(&dst), JPOOL_IMAGE, TRUE,
            ((static_cast<JDIMENSION>(spec.width_in_blocks) + hs - 1U) / hs) * hs,
            ((static_cast<JDIMENSION>(spec.height_in_blocks) + vs - 1U) / vs) * vs, vs);
    }
    dst.optimize_coding = TRUE;
    configureStandardJfif(dst);
    jpeg_simple_progression(&dst);
    jpeg_write_coefficients(&dst, arrays.data());
}

void copyPlaneToVirtualArray(
    jpeg_compress_struct& dst, jvirt_barray_ptr array,
    const ComponentFrameSpec& spec, std::span<const std::int16_t> plane) {
    const auto bw = static_cast<JDIMENSION>(spec.width_in_blocks);
    const auto bh = static_cast<JDIMENSION>(spec.height_in_blocks);
    const std::size_t row_elems = static_cast<std::size_t>(bw) * DCTSIZE2;
    for (JDIMENSION br = 0; br < bh; ++br) {
        throwIfSignalCancellationRequested();
        JBLOCKARRAY row = (*dst.mem->access_virt_barray)(
            reinterpret_cast<j_common_ptr>(&dst), array, br, 1, TRUE);
        std::memcpy(row[0], plane.data() + static_cast<std::size_t>(br) * row_elems,
                    row_elems * sizeof(std::int16_t));
    }
}

} // namespace

ImageInfo inspectJpeg(std::span<const std::uint8_t> jpeg) {
    return jpeg_codec::inspectHeader(jpeg, [](const jpeg_decompress_struct& source) {
        const ImageInfo info = infoFromHeader(source);
        validateDimensions(info);
        return info;
    });
}

std::optional<Bytes> prepareCarrierSourceQuality(
    std::span<const std::uint8_t> jpeg,
    CoefficientImage* coefficients_out, ImageInfo* input_info_out,
    PreparedChromaPlanes* chroma_out, bool progressive_fallback,
    bool retain_luminance, CarrierCandidateCounts* counts_out) {
    throwIfSignalCancellationRequested();
    jpeg_codec::requireMemorySource(jpeg);
    const CoverQuantScan quant_scan = scanCoverQuantTables(jpeg);
    if (readCoefficientsCore(jpeg, /*cover=*/true, &quant_scan, /*fast_path_420_only=*/true,
                             coefficients_out, input_info_out, chroma_out, retain_luminance, counts_out)) {
        return std::nullopt;
    }
    return transcodeSourceQuality420(jpeg, quant_scan, progressive_fallback);
}

Bytes prepareProgressiveSourceQuality(
    std::span<const std::uint8_t> jpeg,
    CoefficientImage* coefficients_out, ImageInfo* input_info_out,
    PreparedChromaPlanes* chroma_out) {
    if (auto rep = prepareCarrierSourceQuality(
            jpeg, coefficients_out, input_info_out, chroma_out, true, true, nullptr)) {
        return std::move(*rep);
    }
    return Bytes(jpeg.begin(), jpeg.end());
}

std::vector<std::uint8_t> luminanceFromCoefficients(const CoefficientImage& coefficients) {
    throwIfSignalCancellationRequested();
    const ImageInfo& info = coefficients.info;
    validateDimensions(info);
    const std::size_t width = info.width, height = info.height;
    const std::size_t bw = info.y_blocks_wide, bh = info.y_blocks_high;
    if (bw != (width + 7U) / 8U || bh != (height + 7U) / 8U ||
        coefficients.luminance.size() != bw * bh * 64U) {
        fail(kErrCoeffMismatch);
    }
    std::vector<std::uint8_t> pixels(width * height);
    carrier_parallel::forEach(0, static_cast<std::int64_t>(bh), 8, [&](std::int64_t sbr) {
        const auto br = static_cast<std::size_t>(sbr);
        const std::size_t rows = std::min<std::size_t>(8, height - br * 8U);
        std::uint8_t samples[64];
        for (std::size_t bc = 0; bc < bw; ++bc) {
            idctBlock(coefficients.luminance.data() + (br * bw + bc) * 64U,
                      coefficients.luminance_quantization, samples);
            const std::size_t cols = std::min<std::size_t>(8, width - bc * 8U);
            for (std::size_t r = 0; r < rows; ++r) {
                std::copy_n(samples + r * 8U, cols, pixels.data() + (br * 8U + r) * width + bc * 8U);
            }
        }
    });
    throwIfSignalCancellationRequested();
    return pixels;
}

CoefficientImage readCoefficients(
    std::span<const std::uint8_t> jpeg, bool cover, PreparedChromaPlanes* chroma_out) {
    throwIfSignalCancellationRequested();
    jpeg_codec::requireMemorySource(jpeg);
    const CoverQuantScan quant_scan = cover ? scanCoverQuantTables(jpeg) : CoverQuantScan{};
    CoefficientImage coeffs;
    (void)readCoefficientsCore(jpeg, cover, cover ? &quant_scan : nullptr, /*fast_path_420_only=*/false,
                               &coeffs, nullptr, chroma_out, /*retain_luminance=*/true, nullptr);
    return coeffs;
}

CarrierCandidateCounts countJpegCarrierCandidates(
    std::span<const std::uint8_t> jpeg, CoefficientImage& coefficients_out) {
    throwIfSignalCancellationRequested();
    jpeg_codec::requireMemorySource(jpeg);
    CarrierCandidateCounts counts{};
    (void)readCoefficientsCore(jpeg, /*cover=*/false, nullptr, /*fast_path_420_only=*/false,
                               &coefficients_out, nullptr, nullptr, /*retain_luminance=*/false, &counts);
    return counts;
}

void validateCarrierInfo(const ImageInfo& info) {
    if (info.y_blocks_wide == 0 || info.y_blocks_high == 0) fail("carrier has no luminance blocks.");
    if (info.width == 0 || info.height == 0) fail("carrier has no pixels.");
    const auto covers = [](std::uint64_t blocks, std::uint32_t pixels) {
        const std::uint64_t needed = (static_cast<std::uint64_t>(pixels) + 7U) / 8U;
        return blocks >= needed && blocks <= needed + 3U;
    };
    if (!covers(info.y_blocks_wide, info.width) || !covers(info.y_blocks_high, info.height)) {
        fail("luminance block grid does not match the image dimensions.");
    }
    if (info.yBlockCount() > (std::uint64_t{std::numeric_limits<std::uint32_t>::max()} + 1U) / 64U) {
        fail("candidate offsets exceed the 32-bit prototype format.");
    }
}

void validateCarrierGeometry(const CoefficientImage& coefficients) {
    validateCarrierInfo(coefficients.info);
    if (coefficients.luminance.size() != coefficients.info.yBlockCount() * 64U) {
        fail("luminance coefficient array has the wrong size.");
    }
}

CarrierCandidateCounts countCarrierCandidateRow(
    const ImageInfo& info, std::uint32_t block_row,
    std::span<const std::int16_t> row_coefficients) {
    const std::uint32_t active_rows = std::min<std::uint32_t>(info.y_blocks_high, (info.height + 7U) / 8U);
    const std::uint32_t active_cols = std::min<std::uint32_t>(info.y_blocks_wide, (info.width + 7U) / 8U);
    if (row_coefficients.size() < static_cast<std::size_t>(active_cols) * 64U) {
        fail("luminance coefficient row has the wrong size.");
    }
    if (block_row >= active_rows) return {};

    const std::int16_t* const row_data = row_coefficients.data();
    CarrierCandidateCounts counts{};
    const auto countPartial = [&](const std::int16_t* block_ptr, std::uint32_t max_r, std::uint32_t max_c) {
        for (std::uint32_t r = 0; r < max_r; ++r) {
            for (std::uint32_t c = 0; c < max_c; ++c) {
                if (r == 0 && c == 0) continue;
                ++counts.candidate_count;
                if (block_ptr[r * 8U + c] != 0) ++counts.nonzero_ac_count;
            }
        }
    };

    const std::uint32_t full_rows = info.height / 8U;
    const std::uint32_t full_cols = std::min<std::uint32_t>(info.width / 8U, active_cols);
    if (block_row < full_rows) {
        counts.candidate_count += static_cast<std::uint64_t>(full_cols) * 63U;
        std::uint64_t row_nz = 0;
        for (std::uint32_t bc = 0; bc < full_cols; ++bc) {
            const std::int16_t* bp = row_data + static_cast<std::size_t>(bc) * 64U;
            std::uint64_t nz = 0;
            for (std::size_t i = 0; i < 64U; ++i) nz += bp[i] != 0 ? 1U : 0U;
            row_nz += nz - (bp[0] != 0 ? 1U : 0U);
        }
        counts.nonzero_ac_count += row_nz;
        for (std::uint32_t bc = full_cols; bc < active_cols; ++bc) {
            countPartial(row_data + static_cast<std::size_t>(bc) * 64U, 8U, info.width - bc * 8U);
        }
        return counts;
    }
    const std::uint32_t max_row = info.height - block_row * 8U;
    for (std::uint32_t bc = 0; bc < active_cols; ++bc) {
        countPartial(row_data + static_cast<std::size_t>(bc) * 64U,
                     max_row, std::min<std::uint32_t>(8U, info.width - bc * 8U));
    }
    return counts;
}

CandidateOffsets::CandidateOffsets(const ImageInfo& info)
    : blocks_wide_(info.y_blocks_wide), full_columns_(info.width / 8U),
      partial_width_(info.width % 8U), full_rows_(info.height / 8U),
      partial_height_(info.height % 8U) {
    validateCarrierInfo(info);
    const std::uint64_t frc = rowCount(8U);
    full_row_count_ = static_cast<std::uint32_t>(frc);
    full_columns_63_ = static_cast<std::uint32_t>(full_columns_ * 63U);
    full_area_ = full_rows_ * frc;
    full_row_divisor_ = carrier_common::FastU32Divisor(full_row_count_);
    size_ = full_area_ + (partial_height_ != 0 ? rowCount(partial_height_) : 0U);
}

CandidateOffsets::CandidateOffsets(const CoefficientImage& coefficients)
    : CandidateOffsets(coefficients.info) {
    validateCarrierGeometry(coefficients);
}

std::uint64_t CandidateOffsets::rowCount(std::uint64_t rows) const noexcept {
    return full_columns_ * (rows * 8U - 1U) + (partial_width_ != 0 ? rows * partial_width_ - 1U : 0U);
}

std::uint32_t CandidateOffsets::operator[](std::uint64_t index) const noexcept {
    std::uint64_t block_row = full_rows_, rows = partial_height_, within_row = index;
    if (full_row_count_ != 0U && index < full_area_) {
        const auto idx32 = static_cast<std::uint32_t>(index);
        const std::uint32_t br32 = full_row_divisor_.divide(idx32);
        const std::uint32_t wr32 = idx32 - br32 * full_row_count_;
        block_row = br32;
        within_row = wr32;
        rows = 8U;
        if (wr32 < full_columns_63_) {
            const std::uint32_t col = wr32 / 63U;
            return static_cast<std::uint32_t>(
                (block_row * blocks_wide_ + col) * 64U + (wr32 - col * 63U + 1U));
        }
    } else {
        within_row -= full_area_;
    }
    const std::uint64_t full_blk = rows * 8U - 1U;
    std::uint64_t bc = full_columns_, cols = partial_width_, within_blk = within_row;
    if (within_row < full_columns_ * full_blk) {
        bc = within_row / full_blk;
        within_blk = within_row % full_blk;
        cols = 8U;
    } else {
        within_blk -= full_columns_ * full_blk;
    }
    const std::uint64_t pos = within_blk + 1U;
    return static_cast<std::uint32_t>(
        (block_row * blocks_wide_ + bc) * 64U + (pos / cols) * 8U + pos % cols);
}

bool withExtractLuminanceParitiesImpl(
    std::span<const std::uint8_t> jpeg, AcceptCarrierFn accept_carrier,
    void* extract_ctx, void (*extract_fn)(void*, const ImageInfo&, ParityReader)) {
    throwIfSignalCancellationRequested();
    if (jpeg.size() < 2 || jpeg[0] != 0xFF || jpeg[1] != 0xD8 || !std::in_range<unsigned long>(jpeg.size())) {
        return false;
    }
    auto ctx = std::make_unique<ExtractContext>();
    jpeg_codec::install(ctx->error);

    ImageInfo info{};
    jvirt_barray_ptr* arrays = nullptr;
    if (!openExtractCoefficients(jpeg, accept_carrier, *ctx, info, arrays)) return false;

    struct ReaderState {
        jpeg_codec::ErrorManager& error;
        jpeg_codec::CodecState& state;
        jvirt_barray_ptr luminance_array;
        std::uint32_t blocks_high;
        std::uint64_t row_coeff_stride, coefficient_count;
        carrier_common::FastU32Divisor blocks_wide_divisor;

        [[nodiscard]] std::vector<std::uint8_t> read(std::span<const std::uint32_t> offsets) const {
            std::vector<std::uint8_t> bits(offsets.size());
            const carrier_common::WipeOnThrow bits_wipe{bits};
            if (offsets.empty()) return bits;
            if (offsets.size() > std::numeric_limits<std::uint32_t>::max()) fail("too many selected coefficients.");

            carrier_common::WipedVector<std::uint32_t> row_cursor(static_cast<std::size_t>(blocks_high) + 1U, 0);
            for (const std::uint32_t off : offsets) {
                if (off >= coefficient_count) fail("selected coefficient offset is out of range.");
                ++row_cursor[static_cast<std::size_t>(blocks_wide_divisor.divide(off >> 6U)) + 1U];
            }
            for (std::size_t r = 1; r < row_cursor.size(); ++r) row_cursor[r] += row_cursor[r - 1U];
            const carrier_common::WipedVector<std::uint32_t> row_bounds = row_cursor;
            carrier_common::WipedVector<std::uint64_t> by_row(offsets.size());
            for (std::size_t slot = 0; slot < offsets.size(); ++slot) {
                const std::uint32_t off = offsets[slot];
                const std::uint32_t r = blocks_wide_divisor.divide(off >> 6U);
                by_row[row_cursor[r]++] =
                    (static_cast<std::uint64_t>(static_cast<std::uint32_t>(off - r * row_coeff_stride)) << 32U) | slot;
            }
            for (std::uint32_t r = 0; r < blocks_high; ++r) {
                const std::uint32_t begin = row_bounds[r], end = row_bounds[r + 1U];
                if (begin == end) continue;
                throwIfSignalCancellationRequested();
                const auto* rc = reinterpret_cast<const std::int16_t*>(
                    accessLuminanceRowReadOnly(error, state, luminance_array, r));
                for (std::uint32_t i = begin; i < end; ++i) {
                    const std::uint64_t p = by_row[i];
                    bits[static_cast<std::size_t>(p & 0xffffffffULL)] =
                        (static_cast<std::uint16_t>(rc[p >> 32U]) & 1U) != 0U ? 1U : 0U;
                }
            }
            return bits;
        }
    };

    const std::uint64_t stride = static_cast<std::uint64_t>(info.y_blocks_wide) * DCTSIZE2;
    ReaderState reader{ctx->error, ctx->state, arrays[0], info.y_blocks_high,
                       stride, stride * info.y_blocks_high,
                       carrier_common::FastU32Divisor(info.y_blocks_wide)};
    extract_fn(extract_ctx, info, ParityReader(&reader, [](void* p, std::span<const std::uint32_t> o) {
        return static_cast<const ReaderState*>(p)->read(o);
    }));
    finishExtractDecompress(ctx->error, ctx->state);
    ctx->state.cleanup();
    return true;
}

Bytes writeProgressiveFromPlanesReleasing(
    const ImageInfo& info, std::vector<std::int16_t>&& luminance_coefficients, PreparedChromaPlanes&& chroma) {
    validateProgressivePlanesInput(info, luminance_coefficients, chroma);
    struct OwnedPlanes { std::vector<std::int16_t> y; PreparedChromaPlanes chroma; };
    auto owned = std::make_unique<OwnedPlanes>(OwnedPlanes{std::move(luminance_coefficients), std::move(chroma)});
    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();
    jpeg_codec::install(*error);
    if (setjmp(error->jump) != 0) jpeg_codec::throwAfterLongjmp(*error, *state, "JPEG coefficient-write error: ");

    state->openDestination(*error);
    jpeg_compress_struct& dst = state->destination;
    std::array<jvirt_barray_ptr, 3> arrays{};
    configureProgressivePlanesEncoder(dst, info, owned->chroma, arrays);
    std::array<std::vector<std::int16_t>*, 3> planes{&owned->y, &owned->chroma.cb, &owned->chroma.cr};
    for (std::size_t c = 0; c < 3; ++c) {
        copyPlaneToVirtualArray(dst, arrays[c], owned->chroma.components[c], *planes[c]);
        std::vector<std::int16_t>{}.swap(*planes[c]);
    }
    jpeg_finish_compress(&dst);
    return state->takeOutput();
}

std::size_t measureProgressiveFromPlanes(
    const ImageInfo& info, std::span<const std::int16_t> luminance_coefficients,
    const PreparedChromaPlanes& chroma) {
    validateProgressivePlanesInput(info, luminance_coefficients, chroma);
    auto counting = std::make_unique<CountingDestination>();
    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();
    jpeg_codec::install(*error);
    if (setjmp(error->jump) != 0) jpeg_codec::throwAfterLongjmp(*error, *state, "JPEG coefficient-write error: ");

    state->openDestination(*error);
    counting->header.owner = counting.get();
    counting->header.pub.init_destination = initCountingOutput;
    counting->header.pub.empty_output_buffer = flushCountingOutput;
    counting->header.pub.term_destination = finishCountingOutput;
    state->destination.dest = &counting->header.pub;

    jpeg_compress_struct& dst = state->destination;
    std::array<jvirt_barray_ptr, 3> arrays{};
    configureProgressivePlanesEncoder(dst, info, chroma, arrays);
    copyPlaneToVirtualArray(dst, arrays[0], chroma.components[0], luminance_coefficients);
    copyPlaneToVirtualArray(dst, arrays[1], chroma.components[1], chroma.cb);
    copyPlaneToVirtualArray(dst, arrays[2], chroma.components[2], chroma.cr);
    jpeg_finish_compress(&dst);
    state->cleanup();
    if (counting->size == 0) fail("Image Error: JPEG encoder produced no output.");
    return counting->size;
}

} // namespace twitter_steg_internal
