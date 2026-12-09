#include "twitter_jpeg_codec.h"
#include "carrier_common.h"
#include "carrier_parallel.h"
#include "common.h"
#include "jpeg_codec_common.h"

#include <algorithm>
#include <array>
#include <csetjmp>
#include <cstring>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>

namespace twitter_steg_internal {
namespace {

using carrier_common::fail;
using carrier_common::QuantizationTable;
using carrier_common::scaledQuantTable;

constexpr int kMaxCarrierQuality = 97;

// The tables the carrier is encoded with, one per component.
using QuantizationProfile = std::array<QuantizationTable, 3>;

[[nodiscard]] int estimateLuminanceQuality(const JQUANT_TBL* table) {
    if (table == nullptr) return 0;

    return carrier_common::estimateQualityFromLumaSum(
        std::ranges::fold_left(table->quantval, std::uint64_t{0}, std::plus{}));
}

[[nodiscard]] QuantizationTable copyQuantizationTable(
    const JQUANT_TBL* table) {

    if (table == nullptr) {
        fail("JPEG component has no quantization table.");
    }
    QuantizationTable values{};
    for (std::size_t index = 0; index < values.size(); ++index) {
        values[index] = table->quantval[index];
    }
    return values;
}

[[nodiscard]] QuantizationProfile sourceQuantizationProfile(
    const jpeg_decompress_struct& source) {

    const int source_quality = estimateLuminanceQuality(
        jpeg_codec::componentQuantTable(source, 0));
    if (source_quality == 0) {
        fail("JPEG has no luminance quantization table.");
    }

    QuantizationProfile profile;
    if (source_quality > kMaxCarrierQuality) {
        profile[0] = scaledQuantTable(
            carrier_common::STD_LUMA_Q50,
            kMaxCarrierQuality);
        profile[1] = scaledQuantTable(
            carrier_common::STD_CHROMA_Q50,
            kMaxCarrierQuality);
        profile[2] = profile[1];
        return profile;
    }

    profile[0] = copyQuantizationTable(
        jpeg_codec::componentQuantTable(source, 0));
    if (source.num_components == 3) {
        profile[1] = copyQuantizationTable(
            jpeg_codec::componentQuantTable(source, 1));
        profile[2] = copyQuantizationTable(
            jpeg_codec::componentQuantTable(source, 2));
    } else {
        profile[1] = scaledQuantTable(
            carrier_common::STD_CHROMA_Q50,
            source_quality);
        profile[2] = profile[1];
    }
    return profile;
}

void installQuantizationProfile(
    jpeg_compress_struct& destination,
    const QuantizationProfile& profile) {

    // Always encoded with jpeg_simple_progression (SOF2), which supports both
    // 8-bit (Pq = 0) and 16-bit (Pq = 1) tables: force_baseline = FALSE keeps
    // normal <= 255 tables identical while preserving > 255 entries so the
    // pixel-transcode path agrees with the 4:2:0 fast path on low-quality
    // 16-bit DQT covers.
    jpeg_add_quant_table(
        &destination,
        0,
        profile[0].data(),
        100,
        FALSE);
    jpeg_add_quant_table(
        &destination,
        1,
        profile[1].data(),
        100,
        FALSE);
    destination.comp_info[0].quant_tbl_no = 0;
    destination.comp_info[1].quant_tbl_no = 1;

    if (profile[2] == profile[1]) {
        destination.comp_info[2].quant_tbl_no = 1;
    } else {
        jpeg_add_quant_table(
            &destination,
            2,
            profile[2].data(),
            100,
            FALSE);
        destination.comp_info[2].quant_tbl_no = 2;
    }
}

[[nodiscard]] ImageInfo infoFromHeader(const jpeg_decompress_struct& source) {
    return ImageInfo{
        jpeg_codec::headerInfo(source),
        estimateLuminanceQuality(jpeg_codec::componentQuantTable(source, 0)),
    };
}

void validateDimensions(const ImageInfo& info) {
    if (info.width == 0 || info.height == 0) {
        fail("JPEG has invalid zero dimensions.");
    }
    if (info.width > DEFAULT_COVER_IMAGE_LIMITS.max_dimension ||
        info.height > DEFAULT_COVER_IMAGE_LIMITS.max_dimension) {
        fail("Image File Size Error: Cover image dimensions exceed X-Twitter's 4096x4096-pixel limit.");
    }
}

void validateDecodableCover(const jpeg_decompress_struct& source) {
    if (source.num_components != 1 && source.num_components != 3) {
        fail("Cover must be a grayscale or three-component JPEG.");
    }
    for (int component = 0; component < source.num_components; ++component) {
        const JQUANT_TBL* table = jpeg_codec::componentQuantTable(source, component);
        if (table == nullptr) {
            fail("Image Error: JPEG component has no quantization table (corrupt or non-conformant JPG).");
        }
        if (std::ranges::contains(table->quantval, UINT16_C(0))) {
            fail("Image Error: JPEG quantization table has a zero entry (corrupt or non-conformant JPG).");
        }
    }
}

void configureStandardJfif(jpeg_compress_struct& destination) {
    destination.write_JFIF_header = TRUE;
    destination.JFIF_major_version = 1;
    destination.JFIF_minor_version = 1;
    destination.density_unit = 0;
    destination.X_density = 1;
    destination.Y_density = 1;
    destination.write_Adobe_marker = FALSE;
}

template <typename VisitRow>
void forEachLuminanceBlockRow(
    jpeg_decompress_struct& source,
    jvirt_barray_ptr* arrays,
    boolean writable,
    VisitRow&& visit_row) {
    const jpeg_component_info& y = source.comp_info[0];
    for (JDIMENSION block_row = 0; block_row < y.height_in_blocks; ++block_row) {
        throwIfSignalCancellationRequested();
        JBLOCKARRAY row = (*source.mem->access_virt_barray)(
            reinterpret_cast<j_common_ptr>(&source),
            arrays[0], block_row, 1, writable);
        const std::size_t row_base =
            static_cast<std::size_t>(block_row) * y.width_in_blocks * DCTSIZE2;
        visit_row(row[0], y.width_in_blocks, row_base);
    }
}

[[nodiscard]] bool has16BitQuantEntry(const QuantizationProfile& profile) noexcept {
    for (const QuantizationTable& table : profile) {
        for (const unsigned int value : table) {
            if (value > 255U) return true;
        }
    }
    return false;
}

void copyComponentPlane(
    jpeg_decompress_struct& source,
    jvirt_barray_ptr array,
    const jpeg_component_info& comp,
    std::vector<std::int16_t>& out) {
    const std::uint64_t count =
        static_cast<std::uint64_t>(comp.width_in_blocks) * comp.height_in_blocks * DCTSIZE2;
    if (count > std::numeric_limits<std::size_t>::max()) {
        fail("JPEG coefficient array is too large.");
    }
    out.resize(static_cast<std::size_t>(count));
    for (JDIMENSION block_row = 0; block_row < comp.height_in_blocks; ++block_row) {
        throwIfSignalCancellationRequested();
        JBLOCKARRAY row = (*source.mem->access_virt_barray)(
            reinterpret_cast<j_common_ptr>(&source), array, block_row, 1, FALSE);
        const std::size_t row_base =
            static_cast<std::size_t>(block_row) * comp.width_in_blocks * DCTSIZE2;
        std::memcpy(
            out.data() + row_base,
            row[0],
            static_cast<std::size_t>(comp.width_in_blocks) * DCTSIZE2 * sizeof(std::int16_t));
    }
}

void captureChromaPlanes(
    jpeg_decompress_struct& source,
    jvirt_barray_ptr* arrays,
    PreparedChromaPlanes& chroma) {
    if (source.num_components != 3 || source.jpeg_color_space != JCS_YCbCr) {
        chroma = {};
        return;
    }
    chroma.data_precision = source.data_precision;
    chroma.ccir601_sampling = source.CCIR601_sampling != FALSE;
    chroma.has_quant_table.fill(false);
    for (int slot = 0; slot < NUM_QUANT_TBLS && slot < static_cast<int>(chroma.quant_tables.size()); ++slot) {
        const JQUANT_TBL* tbl = source.quant_tbl_ptrs[slot];
        if (tbl == nullptr) continue;
        chroma.has_quant_table[static_cast<std::size_t>(slot)] = true;
        for (std::size_t i = 0; i < 64; ++i) {
            chroma.quant_tables[static_cast<std::size_t>(slot)][i] =
                static_cast<std::uint16_t>(tbl->quantval[i]);
        }
    }
    for (int c = 0; c < 3; ++c) {
        const jpeg_component_info& comp = source.comp_info[c];
        const int tbl_no = comp.quant_tbl_no;
        if (tbl_no < 0 || tbl_no >= static_cast<int>(chroma.quant_tables.size())) {
            fail("JPEG component references an out-of-range quantization table.");
        }
        const JQUANT_TBL* latched = comp.quant_table;
        if (latched != nullptr && !chroma.has_quant_table[static_cast<std::size_t>(tbl_no)]) {
            chroma.has_quant_table[static_cast<std::size_t>(tbl_no)] = true;
            for (std::size_t i = 0; i < 64; ++i) {
                chroma.quant_tables[static_cast<std::size_t>(tbl_no)][i] =
                    static_cast<std::uint16_t>(latched->quantval[i]);
            }
        }
        chroma.components[static_cast<std::size_t>(c)] = ComponentFrameSpec{
            .component_id = comp.component_id,
            .h_samp_factor = comp.h_samp_factor,
            .v_samp_factor = comp.v_samp_factor,
            .quant_tbl_no = tbl_no,
            .width_in_blocks = static_cast<std::uint32_t>(comp.width_in_blocks),
            .height_in_blocks = static_cast<std::uint32_t>(comp.height_in_blocks),
        };
    }
    copyComponentPlane(source, arrays[1], source.comp_info[1], chroma.cb);
    copyComponentPlane(source, arrays[2], source.comp_info[2], chroma.cr);
    chroma.valid = true;
}

// Reads luminance coefficients from a decompressor that has already run
// jpeg_read_header() and populated `coefficients.info`. Kept free of
// destructible stack locals across libjpeg calls so it is safe under the
// caller's setjmp frame.
void readLuminanceCoefficients(
    jpeg_decompress_struct& source,
    CoefficientImage& coefficients,
    bool cover,
    PreparedChromaPlanes* chroma_out = nullptr) {
    if (coefficients.info.components < 1) {
        fail("JPEG has no luminance component.");
    }
    // Greyscale or YCbCr; the carriers read component 0 only, but a CMYK or
    // other layout is not an image they make or accept.
    if (coefficients.info.components > 3) {
        fail("JPEG has an unsupported number of components.");
    }
    if (jpeg_codec::componentQuantTable(source, 0) == nullptr) {
        fail("JPEG has no luminance quantization table.");
    }
    // Each component's table as the header left it, before any scan: the one
    // info.estimated_quality was measured from. A DQT later in the stream --
    // even before a component's first scan, so its latched table agrees with
    // the slot -- would otherwise go unseen. Plain arrays, filled after setjmp
    // but never read on the longjmp path.
    std::array<std::array<UINT16, DCTSIZE2>, 3> header_tables{};
    std::array<bool, 3> header_has_table{};
    if (cover) {
        for (int component = 0; component < source.num_components; ++component) {
            const JQUANT_TBL* table = jpeg_codec::componentQuantTable(source, component);
            if (table == nullptr) continue;
            const auto index = static_cast<std::size_t>(component);
            std::ranges::copy(table->quantval, header_tables[index].begin());
            header_has_table[index] = true;
        }
    }

    jvirt_barray_ptr* arrays = jpeg_read_coefficients(&source);
    const jpeg_component_info& y = source.comp_info[0];
    // The table libjpeg latched at the component's first scan is the one its
    // coefficients are quantized by. A DQT between scans can leave the slot
    // holding another, which is what writeProgressiveCoefficients would copy.
    const JQUANT_TBL* slot = jpeg_codec::componentQuantTable(source, 0);
    const JQUANT_TBL* quant = y.quant_table != nullptr ? y.quant_table : slot;
    if (quant == nullptr) {
        fail("JPEG has no luminance quantization table.");
    }
    if (cover) {
        // Every component, not just luminance, and against both the table
        // its first scan latched and the header's: a slot redefined after
        // the header no longer matches what the cover's quality was judged
        // by, nor, after the first scan, the table its coefficients are
        // quantized by. jpeg_copy_critical_parameters refuses the latter too,
        // but only when writing the carrier, after the costs and STC, and
        // with libjpeg's "multiple use of quantization table" message.
        for (int component = 0; component < source.num_components; ++component) {
            const JQUANT_TBL* table = jpeg_codec::componentQuantTable(source, component);
            if (table == nullptr) {
                fail("Image Error: JPEG component has no quantization table (corrupt or non-conformant JPG).");
            }
            const auto index = static_cast<std::size_t>(component);
            const JQUANT_TBL* latched = source.comp_info[component].quant_table;
            if (!header_has_table[index] ||
                !std::ranges::equal(header_tables[index], table->quantval) ||
                (latched != nullptr && !std::ranges::equal(latched->quantval, table->quantval))) {
                fail("Image Error: JPEG redefines a quantization table between scans.");
            }
            if (std::ranges::contains(table->quantval, UINT16_C(0))) {
                fail("Image Error: JPEG quantization table has a zero entry (corrupt or non-conformant JPG).");
            }
        }
    }
    for (std::size_t index = 0; index < 64; ++index) {
        coefficients.luminance_quantization[index] =
            static_cast<std::uint16_t>(quant->quantval[index]);
    }
    // The quality of the table the coefficients actually use. For a cover
    // the checks above make it the header's; an extracted carrier gets it
    // right as well.
    coefficients.info.estimated_quality = estimateLuminanceQuality(quant);
    const std::uint64_t coefficient_count =
        static_cast<std::uint64_t>(y.width_in_blocks) *
        y.height_in_blocks * DCTSIZE2;
    if (coefficient_count > std::numeric_limits<std::size_t>::max()) {
        fail("JPEG coefficient array is too large.");
    }
    static_assert(sizeof(JCOEF) == sizeof(std::int16_t));
    coefficients.luminance.resize(
        static_cast<std::size_t>(coefficient_count));
    forEachLuminanceBlockRow(source, arrays, FALSE,
        [&](const JBLOCK* blocks, JDIMENSION blocks_wide, std::size_t row_base) {
            std::memcpy(
                coefficients.luminance.data() + row_base,
                blocks,
                static_cast<std::size_t>(blocks_wide) * DCTSIZE2 * sizeof(std::int16_t));
        });
    if (chroma_out != nullptr) {
        captureChromaPlanes(source, arrays, *chroma_out);
    }
    jpeg_finish_decompress(&source);
}

} // namespace

ImageInfo inspectJpeg(std::span<const std::uint8_t> jpeg) {
    return jpeg_codec::inspectHeader(jpeg, [](const jpeg_decompress_struct& source) {
        const ImageInfo info = infoFromHeader(source);
        validateDimensions(info);
        return info;
    });
}

namespace {
// Runs the 4:2:0 <= Q97 fast path in its own stack frame so setjmp cannot
// clobber `jpeg` in prepareSourceQuality across the fallback transcode call.
// Returns true when the source JPEG can be retained as-is.
[[nodiscard]] bool tryPrepareFastPath420(
    std::span<const std::uint8_t> jpeg,
    CoefficientImage* coefficients_out,
    ImageInfo* input_info_out,
    PreparedChromaPlanes* chroma_out) {
    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();
    auto coefficients = std::make_unique<CoefficientImage>();
    auto chroma = chroma_out != nullptr ? std::make_unique<PreparedChromaPlanes>() : nullptr;
    jpeg_codec::install(*error);
    jpeg_codec::rejectWarnings(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "JPEG coefficient error: ");
    }

    state->openSource(*error, jpeg);
    jpeg_read_header(&state->source, TRUE);
    const ImageInfo input_info = infoFromHeader(state->source);
    validateDimensions(input_info);
    validateDecodableCover(state->source);
    if (input_info_out != nullptr) *input_info_out = input_info;
    if (input_info.components == 3 &&
        input_info.is_ycbcr &&
        input_info.is_420 &&
        input_info.estimated_quality > 0 &&
        input_info.estimated_quality <= kMaxCarrierQuality) {
        // The normal case needs no re-encode at all. Rewriting the source
        // coefficient arrays with a progressive scan script retains both the
        // quantization tables and the decoded image exactly, so the source
        // can stand in for its own progressive rewrite: the one rewrite the
        // carrier needs happens when the payload is written. Reading the
        // coefficients also fully decodes the input under the scan limits,
        // reusing this open decompressor without a second header parse.
        coefficients->info = input_info;
        readLuminanceCoefficients(state->source, *coefficients, /*cover=*/true, chroma.get());
        state->cleanup();
        coefficients->info.progressive = true;
        if (coefficients_out != nullptr) {
            *coefficients_out = std::move(*coefficients);
        }
        if (chroma_out != nullptr) {
            *chroma_out = std::move(*chroma);
        }
        return true;
    }
    return false;
}

[[nodiscard]] Bytes transcodeSourceQuality420(
    std::span<const std::uint8_t> jpeg,
    bool progressive) {
    // Capture the header tables before progressive decoding can consume later
    // scans. This plain-data object outlives the helper's setjmp frame.
    QuantizationProfile profile;
    return jpeg_codec::transcodeRgb420(jpeg,
        [&](const jpeg_decompress_struct& source) {
            validateDecodableCover(source);
            validateDimensions(infoFromHeader(source));
            profile = sourceQuantizationProfile(source);
        },
        [&](const jpeg_decompress_struct&, jpeg_compress_struct& destination) {
            installQuantizationProfile(destination, profile);
            configureStandardJfif(destination);
            if (progressive) {
                destination.optimize_coding = TRUE;
                jpeg_simple_progression(&destination);
            } else {
                // 16-bit DQT entries (> 255) produce extended-sequential (SOF1)
                // DC categories above static baseline tables, so optimize Huffman
                // tables only when a 16-bit entry is present.
                destination.optimize_coding = has16BitQuantEntry(profile) ? TRUE : FALSE;
            }
        }, "JPEG error while preparing the carrier: ", JDCT_ISLOW);
}

// No replacement means the fully validated input can be retained as-is.
std::optional<Bytes> prepareSourceQuality(
    std::span<const std::uint8_t> jpeg,
    CoefficientImage* coefficients_out,
    ImageInfo* input_info_out,
    PreparedChromaPlanes* chroma_out,
    bool progressive_fallback) {
    throwIfSignalCancellationRequested();
    jpeg_codec::requireMemorySource(jpeg);
    if (tryPrepareFastPath420(jpeg, coefficients_out, input_info_out, chroma_out)) {
        return std::nullopt;
    }
    return transcodeSourceQuality420(jpeg, progressive_fallback);
}
} // namespace

std::optional<Bytes> prepareCarrierSourceQuality(
    std::span<const std::uint8_t> jpeg,
    CoefficientImage* coefficients_out,
    ImageInfo* input_info_out,
    PreparedChromaPlanes* chroma_out,
    bool progressive_fallback) {
    return prepareSourceQuality(
        jpeg, coefficients_out, input_info_out, chroma_out, progressive_fallback);
}

Bytes prepareProgressiveSourceQuality(
    std::span<const std::uint8_t> jpeg,
    CoefficientImage* coefficients_out,
    ImageInfo* input_info_out,
    PreparedChromaPlanes* chroma_out) {
    auto replacement = prepareSourceQuality(
        jpeg, coefficients_out, input_info_out, chroma_out, /*progressive_fallback=*/true);
    if (replacement) return std::move(*replacement);
    return Bytes(jpeg.begin(), jpeg.end());
}

Bytes prepareProgressiveSourceQuality(
    Bytes&& jpeg,
    CoefficientImage* coefficients_out,
    ImageInfo* input_info_out,
    PreparedChromaPlanes* chroma_out) {
    auto replacement = prepareSourceQuality(
        jpeg, coefficients_out, input_info_out, chroma_out, /*progressive_fallback=*/true);
    if (replacement) return std::move(*replacement);
    return std::move(jpeg);
}

namespace {

// libjpeg's accurate integer inverse DCT (jidctint.c, JDCT_ISLOW), as a
// libjpeg decode with that method computes it (the tests check against one):
// the same fixed-point constants, the same two passes and the same rounding,
// so the samples match it exactly.
// Where libjpeg-turbo's SIMD implementation of this transform narrows --
// dequantized values and a few sums held in 16-bit lanes, the first pass
// saturated to 16 bits, the final range limit saturating -- this does too, so
// the match holds even for coefficients far outside anything an encoder emits
// (checked byte for byte against libjpeg-turbo: qualities 3-100, every
// subsampling, odd sizes, and random full-range coefficients). The result
// only feeds the embedding cost model, never recovery.
constexpr int kIdctConstBits = 13;
constexpr int kIdctPass1Bits = 2;
constexpr std::int32_t
    kFix0_298631336 = 2446,  kFix0_390180644 = 3196,  kFix0_541196100 = 4433,
    kFix0_765366865 = 6270,  kFix0_899976223 = 7373,  kFix1_175875602 = 9633,
    kFix1_501321110 = 12299, kFix1_847759065 = 15137, kFix1_961570560 = 16069,
    kFix2_053119869 = 16819, kFix2_562915447 = 20995, kFix3_072711026 = 25172;

// Wrapping add, then an arithmetic shift: defined for any coefficient.
[[nodiscard]] constexpr std::int32_t idctDescale(std::int32_t value, int bits) noexcept {
    return static_cast<std::int32_t>(
        static_cast<std::uint32_t>(value) + (std::uint32_t{1} << (bits - 1))) >> bits;
}

// One-dimensional pass over eight inputs `in`, shared by the column and row
// passes; `out` receives the eight results before descaling.
struct IdctPass {
    std::int32_t even[4];  // tmp10..tmp13
    std::int32_t odd[4];   // tmp0..tmp3
};

[[nodiscard]] inline IdctPass idctPass(
    std::int32_t in0, std::int32_t in1, std::int32_t in2, std::int32_t in3,
    std::int32_t in4, std::int32_t in5, std::int32_t in6, std::int32_t in7) noexcept {
    // Wrapping arithmetic, as in libjpeg: unsigned so overflow on a hostile
    // coefficient is defined.
    const auto mul = [](std::int32_t a, std::int32_t b) {
        return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) * static_cast<std::uint32_t>(b));
    };
    const auto add = [](std::int32_t a, std::int32_t b) {
        return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) + static_cast<std::uint32_t>(b));
    };
    const auto sub = [](std::int32_t a, std::int32_t b) {
        return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) - static_cast<std::uint32_t>(b));
    };
    const auto shl = [](std::int32_t a, int bits) {
        return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) << bits);
    };

    // The SIMD transform keeps these sums in 16-bit lanes.
    const auto word = [](std::int32_t a) { return static_cast<std::int32_t>(static_cast<std::int16_t>(a)); };

    // Even part.
    std::int32_t z1 = add(mul(in2, kFix0_541196100), mul(in6, kFix0_541196100));
    const std::int32_t even2 = add(z1, mul(in6, -kFix1_847759065));
    const std::int32_t even3 = add(z1, mul(in2, kFix0_765366865));
    const std::int32_t even0 = shl(word(add(in0, in4)), kIdctConstBits);
    const std::int32_t even1 = shl(word(sub(in0, in4)), kIdctConstBits);

    // Odd part.
    std::int32_t tmp0 = in7, tmp1 = in5, tmp2 = in3, tmp3 = in1;
    z1 = add(tmp0, tmp3);
    std::int32_t z2 = add(tmp1, tmp2);
    std::int32_t z3 = word(add(tmp0, tmp2));
    std::int32_t z4 = word(add(tmp1, tmp3));
    const std::int32_t z5 = mul(add(z3, z4), kFix1_175875602);
    tmp0 = mul(tmp0, kFix0_298631336);
    tmp1 = mul(tmp1, kFix2_053119869);
    tmp2 = mul(tmp2, kFix3_072711026);
    tmp3 = mul(tmp3, kFix1_501321110);
    z1 = mul(z1, -kFix0_899976223);
    z2 = mul(z2, -kFix2_562915447);
    z3 = add(mul(z3, -kFix1_961570560), z5);
    z4 = add(mul(z4, -kFix0_390180644), z5);

    return IdctPass{
        .even = {add(even0, even3), add(even1, even2), sub(even1, even2), sub(even0, even3)},
        .odd = {add(tmp0, add(z1, z3)), add(tmp1, add(z2, z4)), add(tmp2, add(z2, z3)), add(tmp3, add(z1, z4))},
    };
}

// Inverse DCT of one quantized block into an 8x8 sample block.
void idctBlock(const std::int16_t* block,
               const std::array<std::uint16_t, 64>& quantization,
               std::uint8_t* samples) noexcept {
    const auto wrapAdd = [](std::int32_t a, std::int32_t b) {
        return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) + static_cast<std::uint32_t>(b));
    };
    const auto wrapSub = [](std::int32_t a, std::int32_t b) {
        return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) - static_cast<std::uint32_t>(b));
    };
    std::int32_t workspace[64];
    // Pass 1: columns, results scaled up by 2^kIdctPass1Bits.
    for (int column = 0; column < 8; ++column) {
        const auto dequantized = [&](int row) {
            return static_cast<std::int32_t>(static_cast<std::int16_t>(
                static_cast<std::int32_t>(block[row * 8 + column]) *
                static_cast<std::int32_t>(quantization[static_cast<std::size_t>(row * 8 + column)])));
        };
        if ((static_cast<std::uint16_t>(block[1 * 8 + column]) |
             static_cast<std::uint16_t>(block[2 * 8 + column]) |
             static_cast<std::uint16_t>(block[3 * 8 + column]) |
             static_cast<std::uint16_t>(block[4 * 8 + column]) |
             static_cast<std::uint16_t>(block[5 * 8 + column]) |
             static_cast<std::uint16_t>(block[6 * 8 + column]) |
             static_cast<std::uint16_t>(block[7 * 8 + column])) == 0U) {
            const std::int32_t dc = std::clamp(
                static_cast<std::int32_t>(
                    static_cast<std::uint32_t>(dequantized(0)) << kIdctPass1Bits),
                -32768, 32767);
            workspace[0 * 8 + column] = dc;
            workspace[1 * 8 + column] = dc;
            workspace[2 * 8 + column] = dc;
            workspace[3 * 8 + column] = dc;
            workspace[4 * 8 + column] = dc;
            workspace[5 * 8 + column] = dc;
            workspace[6 * 8 + column] = dc;
            workspace[7 * 8 + column] = dc;
            continue;
        }
        const IdctPass pass = idctPass(
            dequantized(0), dequantized(1), dequantized(2), dequantized(3),
            dequantized(4), dequantized(5), dequantized(6), dequantized(7));
        const int bits = kIdctConstBits - kIdctPass1Bits;
        workspace[0 * 8 + column] = std::clamp(idctDescale(wrapAdd(pass.even[0], pass.odd[3]), bits), -32768, 32767);
        workspace[7 * 8 + column] = std::clamp(idctDescale(wrapSub(pass.even[0], pass.odd[3]), bits), -32768, 32767);
        workspace[1 * 8 + column] = std::clamp(idctDescale(wrapAdd(pass.even[1], pass.odd[2]), bits), -32768, 32767);
        workspace[6 * 8 + column] = std::clamp(idctDescale(wrapSub(pass.even[1], pass.odd[2]), bits), -32768, 32767);
        workspace[2 * 8 + column] = std::clamp(idctDescale(wrapAdd(pass.even[2], pass.odd[1]), bits), -32768, 32767);
        workspace[5 * 8 + column] = std::clamp(idctDescale(wrapSub(pass.even[2], pass.odd[1]), bits), -32768, 32767);
        workspace[3 * 8 + column] = std::clamp(idctDescale(wrapAdd(pass.even[3], pass.odd[0]), bits), -32768, 32767);
        workspace[4 * 8 + column] = std::clamp(idctDescale(wrapSub(pass.even[3], pass.odd[0]), bits), -32768, 32767);
    }
    // Pass 2: rows, descaled by the pass-1 scale and the transform's 1/8,
    // then level-shifted and limited to a sample.
    for (int row = 0; row < 8; ++row) {
        const std::int32_t* const in = workspace + row * 8;
        std::uint8_t* const out = samples + row * 8;
        if ((in[1] | in[2] | in[3] | in[4] | in[5] | in[6] | in[7]) == 0) {
            const std::uint8_t dc_sample = static_cast<std::uint8_t>(
                std::clamp(idctDescale(in[0], kIdctPass1Bits + 3), -128, 127) + 128);
            std::fill_n(out, 8, dc_sample);
            continue;
        }
        const IdctPass pass = idctPass(in[0], in[1], in[2], in[3], in[4], in[5], in[6], in[7]);
        const int bits = kIdctConstBits + kIdctPass1Bits + 3;
        const auto sample = [&](std::int32_t value) {
            return static_cast<std::uint8_t>(std::clamp(idctDescale(value, bits), -128, 127) + 128);
        };
        out[0] = sample(wrapAdd(pass.even[0], pass.odd[3]));
        out[7] = sample(wrapSub(pass.even[0], pass.odd[3]));
        out[1] = sample(wrapAdd(pass.even[1], pass.odd[2]));
        out[6] = sample(wrapSub(pass.even[1], pass.odd[2]));
        out[2] = sample(wrapAdd(pass.even[2], pass.odd[1]));
        out[5] = sample(wrapSub(pass.even[2], pass.odd[1]));
        out[3] = sample(wrapAdd(pass.even[3], pass.odd[0]));
        out[4] = sample(wrapSub(pass.even[3], pass.odd[0]));
    }
}

} // namespace

std::vector<std::uint8_t> luminanceFromCoefficients(const CoefficientImage& coefficients) {
    throwIfSignalCancellationRequested();
    const ImageInfo& info = coefficients.info;
    validateDimensions(info);
    const std::size_t width = info.width;
    const std::size_t height = info.height;
    const std::size_t blocks_wide = info.y_blocks_wide;
    const std::size_t blocks_high = info.y_blocks_high;
    // Full-resolution luminance: its block grid covers the image exactly.
    if (blocks_wide != (width + 7U) / 8U || blocks_high != (height + 7U) / 8U ||
        coefficients.luminance.size() != blocks_wide * blocks_high * 64U) {
        fail("Internal luminance coefficient-count mismatch.");
    }

    std::vector<std::uint8_t> pixels(width * height);
    const auto signed_block_rows = static_cast<std::int64_t>(blocks_high);
    carrier_parallel::forEach(0, signed_block_rows, 8, [&](std::int64_t signed_block_row) {
        const auto block_row = static_cast<std::size_t>(signed_block_row);
        const std::size_t rows = std::min<std::size_t>(8, height - block_row * 8U);
        std::uint8_t samples[64];
        for (std::size_t block_column = 0; block_column < blocks_wide; ++block_column) {
            idctBlock(
                coefficients.luminance.data() + (block_row * blocks_wide + block_column) * 64U,
                coefficients.luminance_quantization,
                samples);
            // The last block in a row or column may overhang the image.
            const std::size_t columns = std::min<std::size_t>(8, width - block_column * 8U);
            for (std::size_t row = 0; row < rows; ++row) {
                std::copy_n(
                    samples + row * 8U, columns,
                    pixels.data() + (block_row * 8U + row) * width + block_column * 8U);
            }
        }
    });
    throwIfSignalCancellationRequested();
    return pixels;
}

CoefficientImage readCoefficients(
    std::span<const std::uint8_t> jpeg,
    bool cover,
    PreparedChromaPlanes* chroma_out) {
    throwIfSignalCancellationRequested();
    jpeg_codec::requireMemorySource(jpeg);
    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();
    // libjpeg reports errors by longjmp'ing back to the setjmp point, and an
    // automatic object modified in between has an indeterminate value
    // afterwards -- yet the image's destructor runs while the exception
    // throwAfterLongjmp raises there unwinds this frame. Holding it, info
    // included, on the heap behind a pointer set before setjmp (and never
    // reassigned) keeps it out of longjmp's reach, as CodecState and
    // ErrorManager already are.
    auto coefficients = std::make_unique<CoefficientImage>();
    auto chroma = chroma_out != nullptr ? std::make_unique<PreparedChromaPlanes>() : nullptr;
    jpeg_codec::install(*error);
    if (cover) jpeg_codec::rejectWarnings(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "JPEG coefficient error: ");
    }

    state->openSource(*error, jpeg);
    jpeg_read_header(&state->source, TRUE);
    coefficients->info = infoFromHeader(state->source);
    validateDimensions(coefficients->info);
    readLuminanceCoefficients(state->source, *coefficients, cover, chroma.get());
    state->cleanup();
    if (chroma_out != nullptr) {
        *chroma_out = std::move(*chroma);
    }
    return std::move(*coefficients);
}

namespace {

[[nodiscard]] const JBLOCK* accessLuminanceRowReadOnly(
    jpeg_codec::ErrorManager& error,
    jpeg_codec::CodecState& state,
    jvirt_barray_ptr array,
    JDIMENSION block_row) {
    if (setjmp(error.jump) != 0) {
        jpeg_codec::throwAfterLongjmp(error, state, "JPEG coefficient error: ");
    }
    JBLOCKARRAY row = (*state.source.mem->access_virt_barray)(
        reinterpret_cast<j_common_ptr>(&state.source),
        array, block_row, 1, FALSE);
    return row[0];
}

void finishExtractDecompress(
    jpeg_codec::ErrorManager& error,
    jpeg_codec::CodecState& state) {
    if (setjmp(error.jump) != 0) {
        jpeg_codec::throwAfterLongjmp(error, state, "JPEG coefficient error: ");
    }
    jpeg_finish_decompress(&state.source);
}

[[nodiscard]] bool openExtractCoefficients(
    std::span<const std::uint8_t> jpeg,
    const std::function<bool(const ImageInfo&)>& accept_carrier,
    jpeg_codec::ErrorManager& error,
    jpeg_codec::CodecState& state,
    ImageInfo& info_out,
    jvirt_barray_ptr*& arrays_out) {
    bool reading_header = true;
    if (setjmp(error.jump) != 0) {
        if (reading_header) {
            state.cleanup();
            error.throwIfStopped();
            return false;
        }
        jpeg_codec::throwAfterLongjmp(error, state, "JPEG coefficient error: ");
    }

    state.openSource(error, jpeg);
    jpeg_read_header(&state.source, TRUE);
    const ImageInfo header_info = infoFromHeader(state.source);
    if (header_info.width == 0 || header_info.height == 0 ||
        header_info.width > DEFAULT_COVER_IMAGE_LIMITS.max_dimension ||
        header_info.height > DEFAULT_COVER_IMAGE_LIMITS.max_dimension ||
        !accept_carrier(header_info)) {
        state.cleanup();
        return false;
    }
    reading_header = false;

    if (header_info.components < 1 || header_info.components > 3 ||
        jpeg_codec::componentQuantTable(state.source, 0) == nullptr) {
        state.cleanup();
        return false;
    }
    jvirt_barray_ptr* arrays = jpeg_read_coefficients(&state.source);
    const jpeg_component_info& y = state.source.comp_info[0];
    const JQUANT_TBL* slot = jpeg_codec::componentQuantTable(state.source, 0);
    const JQUANT_TBL* quant = y.quant_table != nullptr ? y.quant_table : slot;
    if (quant == nullptr) {
        fail("JPEG has no luminance quantization table.");
    }
    info_out = header_info;
    info_out.estimated_quality = estimateLuminanceQuality(quant);
    if (!accept_carrier(info_out)) {
        state.cleanup();
        return false;
    }
    arrays_out = arrays;
    return true;
}

} // namespace

bool withExtractLuminanceParities(
    std::span<const std::uint8_t> jpeg,
    const std::function<bool(const ImageInfo&)>& accept_carrier,
    const std::function<void(
        const ImageInfo&,
        const std::function<std::vector<std::uint8_t>(std::span<const std::uint32_t>)>&)>& extract) {
    throwIfSignalCancellationRequested();
    if (jpeg.size() < 2 || jpeg[0] != 0xFF || jpeg[1] != 0xD8 ||
        jpeg.size() > std::numeric_limits<unsigned long>::max()) {
        return false;
    }

    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();
    jpeg_codec::install(*error);

    ImageInfo info{};
    jvirt_barray_ptr* arrays = nullptr;
    if (!openExtractCoefficients(jpeg, accept_carrier, *error, *state, info, arrays)) {
        return false;
    }

    const std::uint32_t blocks_wide = info.y_blocks_wide;
    const std::uint32_t blocks_high = info.y_blocks_high;
    const std::uint64_t row_coeff_stride = static_cast<std::uint64_t>(blocks_wide) * DCTSIZE2;
    const std::uint64_t coefficient_count = row_coeff_stride * blocks_high;
    const carrier_common::FastU32Divisor blocks_wide_divisor(blocks_wide);

    const auto read_parities = [&](std::span<const std::uint32_t> selected_offsets) {
        std::vector<std::uint8_t> bits(selected_offsets.size());
        const carrier_common::WipeOnThrow bits_wipe{bits};
        if (selected_offsets.empty()) return bits;
        if (selected_offsets.size() > std::numeric_limits<std::uint32_t>::max()) {
            fail("too many selected coefficients.");
        }

        // Bucket-scatter the requested offsets by block_row (<= 515 buckets) so
        // each touched row in libjpeg's virtual coefficient array is accessed
        // once in sequential order without copying the 33.5 MiB luminance plane.
        carrier_common::WipedVector<std::uint32_t> row_cursor(
            static_cast<std::size_t>(blocks_high) + 1U, 0);
        for (const std::uint32_t offset : selected_offsets) {
            if (offset >= coefficient_count) {
                fail("selected coefficient offset is out of range.");
            }
            const std::uint32_t row = blocks_wide_divisor.divide(offset >> 6U);
            ++row_cursor[static_cast<std::size_t>(row) + 1U];
        }
        for (std::size_t row = 1; row < row_cursor.size(); ++row) {
            row_cursor[row] += row_cursor[row - 1U];
        }
        const carrier_common::WipedVector<std::uint32_t> row_bounds = row_cursor;
        carrier_common::WipedVector<std::uint64_t> by_row(selected_offsets.size());
        for (std::size_t slot = 0; slot < selected_offsets.size(); ++slot) {
            const std::uint32_t offset = selected_offsets[slot];
            const std::uint32_t row = blocks_wide_divisor.divide(offset >> 6U);
            const auto within_row = static_cast<std::uint32_t>(offset - row * row_coeff_stride);
            by_row[row_cursor[row]++] =
                (static_cast<std::uint64_t>(within_row) << 32U) | static_cast<std::uint64_t>(slot);
        }

        for (std::uint32_t row = 0; row < blocks_high; ++row) {
            const std::uint32_t begin = row_bounds[row];
            const std::uint32_t end = row_bounds[row + 1U];
            if (begin == end) continue;
            throwIfSignalCancellationRequested();
            const auto* const row_coeffs = reinterpret_cast<const std::int16_t*>(
                accessLuminanceRowReadOnly(*error, *state, arrays[0], row));
            for (std::uint32_t i = begin; i < end; ++i) {
                const std::uint64_t packed = by_row[i];
                const auto within_row = static_cast<std::uint32_t>(packed >> 32U);
                const auto slot = static_cast<std::size_t>(packed & 0xffffffffULL);
                bits[slot] = (static_cast<std::uint16_t>(row_coeffs[within_row]) & 1U) != 0U ? 1U : 0U;
            }
        }
        return bits;
    };

    extract(info, read_parities);
    finishExtractDecompress(*error, *state);
    state->cleanup();
    return true;
}

// Rewrites source_jpeg as progressive JFIF with its Y coefficients replaced,
// releasing luminance_coefficients before Huffman encoding allocates its output.
Bytes writeProgressiveCoefficientsReleasing(
    std::span<const std::uint8_t> source_jpeg,
    std::vector<std::int16_t>&& luminance_coefficients) {
    if (luminance_coefficients.empty()) {
        fail("Internal luminance coefficient-count mismatch.");
    }
    throwIfSignalCancellationRequested();
    jpeg_codec::requireMemorySource(source_jpeg);
    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();
    jpeg_codec::install(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "JPEG coefficient-write error: ");
    }

    state->openSource(*error, source_jpeg);
    jpeg_read_header(&state->source, TRUE);
    const ImageInfo info = infoFromHeader(state->source);
    validateDimensions(info);
    jvirt_barray_ptr* arrays = jpeg_read_coefficients(&state->source);
    const jpeg_component_info& y = state->source.comp_info[0];
    const std::uint64_t expected =
        static_cast<std::uint64_t>(y.width_in_blocks) *
        y.height_in_blocks * DCTSIZE2;
    if (luminance_coefficients.size() != expected) {
        fail("Internal luminance coefficient-count mismatch.");
    }
    static_assert(sizeof(JCOEF) == sizeof(std::int16_t));
    forEachLuminanceBlockRow(state->source, arrays, TRUE,
        [&](JBLOCK* blocks, JDIMENSION blocks_wide, std::size_t row_base) {
            std::memcpy(
                blocks,
                luminance_coefficients.data() + row_base,
                static_cast<std::size_t>(blocks_wide) * DCTSIZE2 * sizeof(std::int16_t));
        });
    std::vector<std::int16_t>{}.swap(luminance_coefficients);

    state->openDestination(*error);
    jpeg_copy_critical_parameters(&state->source, &state->destination);
    state->destination.optimize_coding = TRUE;
    configureStandardJfif(state->destination);
    jpeg_simple_progression(&state->destination);
    jpeg_write_coefficients(&state->destination, arrays);
    jpeg_finish_compress(&state->destination);
    jpeg_finish_decompress(&state->source);
    // libjpeg is done: nothing can longjmp past here, and the state's
    // destructor releases the codecs.
    return state->takeOutput();
}

Bytes writeProgressiveFromPlanesReleasing(
    const ImageInfo& info,
    std::vector<std::int16_t>&& luminance_coefficients,
    PreparedChromaPlanes&& chroma) {
    if (!chroma.valid || info.components != 3 || !info.is_ycbcr || luminance_coefficients.empty()) {
        fail("Internal luminance coefficient-count mismatch.");
    }
    validateDimensions(info);
    throwIfSignalCancellationRequested();

    const auto expectedPlaneSize = [](const ComponentFrameSpec& spec) -> std::size_t {
        if (spec.h_samp_factor <= 0 || spec.v_samp_factor <= 0 ||
            spec.quant_tbl_no < 0 || spec.quant_tbl_no >= NUM_QUANT_TBLS) {
            fail("Internal luminance coefficient-count mismatch.");
        }
        const std::uint64_t count =
            static_cast<std::uint64_t>(spec.width_in_blocks) * spec.height_in_blocks * DCTSIZE2;
        if (count > std::numeric_limits<std::size_t>::max()) {
            fail("JPEG coefficient array is too large.");
        }
        return static_cast<std::size_t>(count);
    };
    if (luminance_coefficients.size() != expectedPlaneSize(chroma.components[0]) ||
        chroma.cb.size() != expectedPlaneSize(chroma.components[1]) ||
        chroma.cr.size() != expectedPlaneSize(chroma.components[2])) {
        fail("Internal luminance coefficient-count mismatch.");
    }

    struct OwnedPlanes {
        std::vector<std::int16_t> y;
        PreparedChromaPlanes chroma;
    };
    auto owned = std::make_unique<OwnedPlanes>(OwnedPlanes{
        .y = std::move(luminance_coefficients),
        .chroma = std::move(chroma),
    });
    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();
    jpeg_codec::install(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "JPEG coefficient-write error: ");
    }

    state->openDestination(*error);
    jpeg_compress_struct& dst = state->destination;
    dst.image_width = static_cast<JDIMENSION>(info.width);
    dst.image_height = static_cast<JDIMENSION>(info.height);
    dst.input_components = 3;
    dst.in_color_space = JCS_YCbCr;
    jpeg_set_defaults(&dst);
    jpeg_set_colorspace(&dst, JCS_YCbCr);
    dst.data_precision = owned->chroma.data_precision;
    dst.CCIR601_sampling = owned->chroma.ccir601_sampling ? TRUE : FALSE;

#if JPEG_LIB_VERSION >= 70
    // Coefficient input bypasses jpeg_start_compress() and we have no source
    // decompressor for jpeg_copy_critical_parameters(). IJG needs these fields
    // initialized explicitly for the ordinary, unscaled 8x8 coefficient planes.
    dst.jpeg_width = dst.image_width;
    dst.jpeg_height = dst.image_height;
    dst.min_DCT_h_scaled_size = DCTSIZE;
    dst.min_DCT_v_scaled_size = DCTSIZE;
#endif

    for (int slot = 0; slot < NUM_QUANT_TBLS && slot < static_cast<int>(owned->chroma.quant_tables.size()); ++slot) {
        if (owned->chroma.has_quant_table[static_cast<std::size_t>(slot)]) {
            if (dst.quant_tbl_ptrs[slot] == nullptr) {
                dst.quant_tbl_ptrs[slot] = jpeg_alloc_quant_table(reinterpret_cast<j_common_ptr>(&dst));
            }
            std::ranges::copy(
                owned->chroma.quant_tables[static_cast<std::size_t>(slot)],
                dst.quant_tbl_ptrs[slot]->quantval);
            dst.quant_tbl_ptrs[slot]->sent_table = FALSE;
        } else {
            dst.quant_tbl_ptrs[slot] = nullptr;
        }
    }

    std::array<jvirt_barray_ptr, 3> arrays{};
    for (std::size_t c = 0; c < 3; ++c) {
        const ComponentFrameSpec& spec = owned->chroma.components[c];
        jpeg_component_info& comp = dst.comp_info[c];
        comp.component_id = spec.component_id;
        comp.h_samp_factor = spec.h_samp_factor;
        comp.v_samp_factor = spec.v_samp_factor;
        comp.quant_tbl_no = spec.quant_tbl_no;
        const auto h_samp = static_cast<JDIMENSION>(spec.h_samp_factor);
        const auto v_samp = static_cast<JDIMENSION>(spec.v_samp_factor);
        const JDIMENSION width_padded =
            ((static_cast<JDIMENSION>(spec.width_in_blocks) + h_samp - 1U) / h_samp) * h_samp;
        const JDIMENSION height_padded =
            ((static_cast<JDIMENSION>(spec.height_in_blocks) + v_samp - 1U) / v_samp) * v_samp;
        arrays[c] = (*dst.mem->request_virt_barray)(
            reinterpret_cast<j_common_ptr>(&dst),
            JPOOL_IMAGE,
            TRUE,
            width_padded,
            height_padded,
            v_samp);
    }

    dst.optimize_coding = TRUE;
    configureStandardJfif(dst);
    jpeg_simple_progression(&dst);
    jpeg_write_coefficients(&dst, arrays.data());

    const auto writePlane = [&](std::size_t c, std::vector<std::int16_t>& plane) {
        const ComponentFrameSpec& spec = owned->chroma.components[c];
        const auto blocks_wide = static_cast<JDIMENSION>(spec.width_in_blocks);
        const auto blocks_high = static_cast<JDIMENSION>(spec.height_in_blocks);
        for (JDIMENSION block_row = 0; block_row < blocks_high; ++block_row) {
            throwIfSignalCancellationRequested();
            JBLOCKARRAY row = (*dst.mem->access_virt_barray)(
                reinterpret_cast<j_common_ptr>(&dst),
                arrays[c], block_row, 1, TRUE);
            const std::size_t row_base =
                static_cast<std::size_t>(block_row) * blocks_wide * DCTSIZE2;
            std::memcpy(
                row[0],
                plane.data() + row_base,
                static_cast<std::size_t>(blocks_wide) * DCTSIZE2 * sizeof(std::int16_t));
        }
        std::vector<std::int16_t>{}.swap(plane);
    };
    writePlane(0, owned->y);
    writePlane(1, owned->chroma.cb);
    writePlane(2, owned->chroma.cr);

    jpeg_finish_compress(&dst);
    return state->takeOutput();
}

} // namespace twitter_steg_internal
