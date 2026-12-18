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
#include <utility>
#include <memory>
#include <optional>

namespace twitter_steg_internal {
namespace {

using carrier_common::fail;
using carrier_common::QuantizationTable;
using carrier_common::scaledQuantTable;

constexpr int kMaxCarrierQuality = 97;

// The tables the carrier is encoded with, one per component.
using QuantizationProfile = std::array<QuantizationTable, 3>;

// Stream-wide DQT / SOF / SOS audit for cover inputs.
//
// ITU-T T.81 B.2.4.1 allows a DQT segment before any SOS scan header, so a
// multi-scan cover may define a component's quantization table immediately
// before the first scan that includes that component rather than before the
// first SOS. libjpeg's jpeg_read_header() stops at the first SOS, leaving
// later-defined slots null until jpeg_read_coefficients() /
// jpeg_start_decompress() reads the remaining scans, and overwrites
// quant_tbl_ptrs[slot] whenever a subsequent DQT reuses the slot.
//
// Walking the marker structure records each slot's authoritative table (the
// last definition before the first SOS, or its first definition between scans
// before any scan uses it) while flagging zero entries, use of an undefined
// slot by a scan, and any inter-scan redefinition to different values --
// including before first use after an initial header definition, or
// oscillating A -> B -> A definitions that leave final slot == latched.
// Structural errors stop the walk quietly so libjpeg reports its own error.
struct CoverQuantScan {
    std::array<std::array<UINT16, DCTSIZE2>, NUM_QUANT_TBLS> tables{};
    std::array<bool, NUM_QUANT_TBLS> defined{};
    bool has_zero_entry{false};
    bool missing_table_at_use{false};
    bool redefined_between_scans{false};
};

[[nodiscard]] constexpr bool isSofMarkerByte(std::uint8_t marker) noexcept {
    return marker >= 0xC0U && marker <= 0xCFU &&
           marker != 0xC4U && marker != 0xC8U && marker != 0xCCU;
}

[[nodiscard]] CoverQuantScan scanCoverQuantTables(std::span<const std::uint8_t> jpeg) noexcept {
    CoverQuantScan scan{};
    const std::uint8_t* const data = jpeg.data();
    const std::size_t size = jpeg.size();
    if (size < 4U || data[0] != 0xFFU || data[1] != 0xD8U) {
        return scan;
    }

    bool saw_sof = false;
    bool saw_any_scan = false;
    std::size_t num_components = 0;
    std::array<std::uint8_t, 4> comp_id{};
    std::array<std::uint8_t, 4> comp_tbl{};
    std::size_t scans_seen = 0;
    std::size_t pos = 2U;

    while (pos + 1U < size) {
        if (data[pos] != 0xFFU) return scan;
        while (pos + 1U < size && data[pos + 1U] == 0xFFU) {
            ++pos;
        }
        if (pos + 1U >= size) return scan;
        const std::uint8_t marker = data[pos + 1U];
        pos += 2U;

        if (marker == 0x00U || marker == 0xD8U) return scan;
        if (marker == 0xD9U) return scan; // EOI
        if (marker == 0x01U || (marker >= 0xD0U && marker <= 0xD7U)) {
            continue;
        }

        if (size - pos < 2U) return scan;
        const std::size_t length =
            (static_cast<std::size_t>(data[pos]) << 8U) | data[pos + 1U];
        if (length < 2U || length > size - pos) return scan;
        const std::span<const std::uint8_t> payload = jpeg.subspan(pos + 2U, length - 2U);
        pos += length;

        if (marker == 0xDBU) { // DQT
            if (payload.empty()) return scan;
            std::size_t cursor = 0;
            while (cursor < payload.size()) {
                const std::uint8_t spec = payload[cursor++];
                const unsigned int precision = spec >> 4U;
                const unsigned int slot = spec & 0x0FU;
                if (precision > 1U || slot >= static_cast<unsigned int>(NUM_QUANT_TBLS)) {
                    return scan;
                }
                const std::size_t table_bytes = precision == 0U ? DCTSIZE2 : (2U * DCTSIZE2);
                if (payload.size() - cursor < table_bytes) return scan;
                std::array<UINT16, DCTSIZE2> values{};
                for (std::size_t i = 0; i < DCTSIZE2; ++i) {
                    const UINT16 entry = precision == 0U
                        ? static_cast<UINT16>(payload[cursor + i])
                        : static_cast<UINT16>(
                              (static_cast<unsigned int>(payload[cursor + 2U * i]) << 8U) |
                              static_cast<unsigned int>(payload[cursor + 2U * i + 1U]));
                    if (entry == 0U) {
                        scan.has_zero_entry = true;
                    }
                    values[jpeg_codec::ZIGZAG_TO_NATURAL[i]] = entry;
                }
                cursor += table_bytes;
                if (!saw_any_scan || !scan.defined[slot]) {
                    scan.tables[slot] = values;
                    scan.defined[slot] = true;
                } else if (!std::ranges::equal(scan.tables[slot], values)) {
                    scan.redefined_between_scans = true;
                }
            }
        } else if (isSofMarkerByte(marker)) {
            if (saw_sof || saw_any_scan || payload.size() < 6U) return scan;
            const std::size_t nf = payload[5];
            if (nf == 0U || payload.size() != 6U + 3U * nf) return scan;
            saw_sof = true;
            if (nf <= comp_id.size()) {
                num_components = nf;
                for (std::size_t c = 0; c < nf; ++c) {
                    comp_id[c] = payload[6U + 3U * c];
                    comp_tbl[c] = payload[6U + 3U * c + 2U];
                    for (std::size_t prev = 0; prev < c; ++prev) {
                        if (comp_id[prev] == comp_id[c]) return scan;
                    }
                }
            }
        } else if (marker == 0xDAU) { // SOS
            if (!saw_sof || payload.empty()) return scan;
            const std::size_t ns = payload[0];
            if (ns == 0U || ns > 4U || payload.size() != 1U + 2U * ns + 3U) return scan;
            ++scans_seen;
            if (scans_seen > static_cast<std::size_t>(jpeg_safety::MAX_INPUT_SCANS)) {
                return scan;
            }
            saw_any_scan = true;
            if (num_components > 0U) {
                for (std::size_t j = 0; j < ns; ++j) {
                    const std::uint8_t cs = payload[1U + 2U * j];
                    std::size_t match = num_components;
                    for (std::size_t c = 0; c < num_components; ++c) {
                        if (comp_id[c] == cs) {
                            match = c;
                            break;
                        }
                    }
                    if (match == num_components) return scan;
                    const std::uint8_t tbl = comp_tbl[match];
                    if (tbl >= static_cast<std::uint8_t>(NUM_QUANT_TBLS) || !scan.defined[tbl]) {
                        scan.missing_table_at_use = true;
                    }
                }
            }
            // Skip entropy-coded scan data up to the terminating marker.
            while (pos < size) {
                if (data[pos] != 0xFFU) {
                    const void* const found = std::memchr(data + pos, 0xFF, size - pos);
                    if (found == nullptr) {
                        pos = size;
                        break;
                    }
                    pos = static_cast<std::size_t>(
                        static_cast<const std::uint8_t*>(found) - data);
                }
                std::size_t ff = pos;
                while (ff + 1U < size && data[ff + 1U] == 0xFFU) {
                    ++ff;
                }
                if (ff + 1U >= size) {
                    pos = size;
                    break;
                }
                const std::uint8_t next = data[ff + 1U];
                if (next == 0x00U || (next >= 0xD0U && next <= 0xD7U)) {
                    pos = ff + 2U;
                    continue;
                }
                pos = ff;
                break;
            }
        }
    }
    return scan;
}

[[nodiscard]] int estimateLuminanceQuality(std::span<const UINT16, DCTSIZE2> quantval) {
    return carrier_common::estimateQualityFromLumaSum(
        std::ranges::fold_left(quantval, std::uint64_t{0}, std::plus{}));
}

[[nodiscard]] int estimateLuminanceQuality(const JQUANT_TBL* table) {
    if (table == nullptr) return 0;

    return estimateLuminanceQuality(std::span<const UINT16, DCTSIZE2>(table->quantval));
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

void installQuantizationTableSlot(
    jpeg_compress_struct& destination,
    int slot,
    const QuantizationTable& table) {

    if (slot < 0 || slot >= NUM_QUANT_TBLS) {
        fail("Internal Error: Out-of-range quantization table slot.");
    }
    if (destination.quant_tbl_ptrs[slot] == nullptr) {
        destination.quant_tbl_ptrs[slot] =
            jpeg_alloc_quant_table(reinterpret_cast<j_common_ptr>(&destination));
    }
    JQUANT_TBL& dst_table = *destination.quant_tbl_ptrs[slot];
    for (std::size_t index = 0; index < DCTSIZE2; ++index) {
        dst_table.quantval[index] =
            static_cast<UINT16>(std::clamp(table[index], 1U, 65535U));
    }
    dst_table.sent_table = FALSE;
}

void installQuantizationProfile(
    jpeg_compress_struct& destination,
    const QuantizationProfile& profile) {

    // Copy directly into JQUANT_TBL::quantval instead of calling
    // jpeg_add_quant_table(), which clamps entries above 32,767 to 32,767:
    // T.81 B.2.4.1 permits 16-bit (Pq = 1) entries up to 65,535, and direct
    // assignment keeps the pixel-transcode fallback consistent with the 4:2:0
    // coefficient path and writeProgressiveFromPlanesReleasing.
    installQuantizationTableSlot(destination, 0, profile[0]);
    installQuantizationTableSlot(destination, 1, profile[1]);
    destination.comp_info[0].quant_tbl_no = 0;
    destination.comp_info[1].quant_tbl_no = 1;

    if (profile[2] == profile[1]) {
        destination.comp_info[2].quant_tbl_no = 1;
    } else {
        installQuantizationTableSlot(destination, 2, profile[2]);
        destination.comp_info[2].quant_tbl_no = 2;
    }
}

[[nodiscard]] ImageInfo infoFromHeader(
    const jpeg_decompress_struct& source,
    const CoverQuantScan* quant_scan = nullptr) {
    int quality = estimateLuminanceQuality(jpeg_codec::componentQuantTable(source, 0));
    if (quality == 0 && quant_scan != nullptr && source.num_components >= 1) {
        const int tbl_no = source.comp_info[0].quant_tbl_no;
        if (tbl_no >= 0 && tbl_no < NUM_QUANT_TBLS &&
            quant_scan->defined[static_cast<std::size_t>(tbl_no)]) {
            quality = estimateLuminanceQuality(
                std::span<const UINT16, DCTSIZE2>(
                    quant_scan->tables[static_cast<std::size_t>(tbl_no)]));
        }
    }
    return ImageInfo{
        jpeg_codec::headerInfo(source),
        quality,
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

// Initial header validation right after jpeg_read_header() (which stops at the
// first SOS). Tables already present in the header must have no zero entries,
// every frame component must name a valid DQT slot, and every component
// participating in the first scan must already have its table defined.
// Components whose first scan comes later may define their DQT immediately
// before that scan (verified by validatePostScanCoverQuantTables).
void validateInitialCoverHeader(
    const jpeg_decompress_struct& source,
    const CoverQuantScan& quant_scan) {
    if (source.num_components != 1 && source.num_components != 3) {
        fail("Cover must be a grayscale or three-component JPEG.");
    }
    for (int slot = 0; slot < NUM_QUANT_TBLS; ++slot) {
        const JQUANT_TBL* table = source.quant_tbl_ptrs[slot];
        if (table != nullptr && std::ranges::contains(table->quantval, UINT16_C(0))) {
            fail("Image Error: JPEG quantization table has a zero entry (corrupt or non-conformant JPG).");
        }
    }
    for (int component = 0; component < source.num_components; ++component) {
        const int tbl_no = source.comp_info[component].quant_tbl_no;
        if (tbl_no < 0 || tbl_no >= NUM_QUANT_TBLS) {
            fail("Image Error: JPEG component has no quantization table (corrupt or non-conformant JPG).");
        }
    }
    for (int i = 0; i < source.comps_in_scan; ++i) {
        const jpeg_component_info* comp = source.cur_comp_info[i];
        if (comp == nullptr ||
            comp->quant_tbl_no < 0 ||
            comp->quant_tbl_no >= NUM_QUANT_TBLS ||
            source.quant_tbl_ptrs[comp->quant_tbl_no] == nullptr) {
            fail("Image Error: JPEG component has no quantization table (corrupt or non-conformant JPG).");
        }
    }
    if (quant_scan.missing_table_at_use) {
        fail("Image Error: JPEG component has no quantization table (corrupt or non-conformant JPG).");
    }
}

// Post-scan validation after libjpeg has consumed all input scans. Accepts a
// table first defined before the first scan that uses it while rejecting
// missing tables, zero entries, and any inter-scan table redefinition.
void validatePostScanCoverQuantTables(
    const jpeg_decompress_struct& source,
    const CoverQuantScan& quant_scan) {
    if (quant_scan.missing_table_at_use) {
        fail("Image Error: JPEG component has no quantization table (corrupt or non-conformant JPG).");
    }
    if (quant_scan.has_zero_entry) {
        fail("Image Error: JPEG quantization table has a zero entry (corrupt or non-conformant JPG).");
    }
    if (quant_scan.redefined_between_scans) {
        fail("Image Error: JPEG redefines a quantization table between scans.");
    }
    for (int component = 0; component < source.num_components; ++component) {
        const int tbl_no = source.comp_info[component].quant_tbl_no;
        const JQUANT_TBL* table = jpeg_codec::componentQuantTable(source, component);
        if (table == nullptr ||
            tbl_no < 0 ||
            tbl_no >= NUM_QUANT_TBLS ||
            !quant_scan.defined[static_cast<std::size_t>(tbl_no)]) {
            fail("Image Error: JPEG component has no quantization table (corrupt or non-conformant JPG).");
        }
        if (std::ranges::contains(table->quantval, UINT16_C(0))) {
            fail("Image Error: JPEG quantization table has a zero entry (corrupt or non-conformant JPG).");
        }
        const JQUANT_TBL* latched = source.comp_info[component].quant_table;
        if (!std::ranges::equal(quant_scan.tables[static_cast<std::size_t>(tbl_no)], table->quantval) ||
            (latched != nullptr && !std::ranges::equal(latched->quantval, table->quantval))) {
            fail("Image Error: JPEG redefines a quantization table between scans.");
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

[[nodiscard]] bool hasQuantEntryAbove(
    const QuantizationProfile& profile,
    unsigned int limit) noexcept {
    for (const QuantizationTable& table : profile) {
        for (const unsigned int value : table) {
            if (value > limit) return true;
        }
    }
    return false;
}

void copyComponentPlane(
    jpeg_decompress_struct& source,
    jvirt_barray_ptr array,
    const jpeg_component_info& comp,
    std::vector<std::int16_t>& out) {
    static_assert(sizeof(JCOEF) == sizeof(std::int16_t));
    const std::uint64_t count =
        static_cast<std::uint64_t>(comp.width_in_blocks) * comp.height_in_blocks * DCTSIZE2;
    if (!std::in_range<std::size_t>(count)) {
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

[[nodiscard]] CarrierCandidateCounts countLuminancePlane(
    jpeg_decompress_struct& source,
    jvirt_barray_ptr array,
    const jpeg_component_info& comp,
    const ImageInfo& info) {
    static_assert(sizeof(JCOEF) == sizeof(std::int16_t));
    validateCarrierInfo(info);
    const std::uint64_t count =
        static_cast<std::uint64_t>(comp.width_in_blocks) * comp.height_in_blocks * DCTSIZE2;
    if (!std::in_range<std::size_t>(count) ||
        comp.width_in_blocks != info.y_blocks_wide ||
        comp.height_in_blocks != info.y_blocks_high) {
        fail("luminance coefficient array has the wrong size.");
    }
    const std::size_t row_stride = static_cast<std::size_t>(comp.width_in_blocks) * DCTSIZE2;
    CarrierCandidateCounts totals{};
    for (JDIMENSION block_row = 0; block_row < comp.height_in_blocks; ++block_row) {
        throwIfSignalCancellationRequested();
        JBLOCKARRAY row = (*source.mem->access_virt_barray)(
            reinterpret_cast<j_common_ptr>(&source), array, block_row, 1, FALSE);
        const CarrierCandidateCounts row_counts = countCarrierCandidateRow(
            info,
            static_cast<std::uint32_t>(block_row),
            std::span<const std::int16_t>(
                reinterpret_cast<const std::int16_t*>(row[0]),
                row_stride));
        totals.candidate_count += row_counts.candidate_count;
        totals.nonzero_ac_count += row_counts.nonzero_ac_count;
    }
    return totals;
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
    const CoverQuantScan* cover_quant_scan,
    PreparedChromaPlanes* chroma_out = nullptr,
    bool retain_luminance = true,
    CarrierCandidateCounts* counts_out = nullptr) {
    if (coefficients.info.components < 1) {
        fail("JPEG has no luminance component.");
    }
    // Greyscale or YCbCr; the carriers read component 0 only, but a CMYK or
    // other layout is not an image they make or accept.
    if (coefficients.info.components > 3) {
        fail("JPEG has an unsupported number of components.");
    }

    jvirt_barray_ptr* arrays = jpeg_read_coefficients(&source);
    const jpeg_component_info& y = source.comp_info[0];
    if (cover_quant_scan != nullptr) {
        validatePostScanCoverQuantTables(source, *cover_quant_scan);
    }
    // The table libjpeg latched at the component's first scan is the one its
    // coefficients are quantized by. A DQT between scans can leave the slot
    // holding another, which is what writeProgressiveFromPlanesReleasing would
    // copy if not rejected for covers above.
    const JQUANT_TBL* slot = jpeg_codec::componentQuantTable(source, 0);
    const JQUANT_TBL* quant = y.quant_table != nullptr ? y.quant_table : slot;
    if (quant == nullptr) {
        fail("JPEG has no luminance quantization table.");
    }
    for (std::size_t index = 0; index < 64; ++index) {
        coefficients.luminance_quantization[index] =
            static_cast<std::uint16_t>(quant->quantval[index]);
    }
    // The quality of the table the coefficients actually use. For a cover the
    // checks above ensure every component uses a single consistent table; an
    // extracted carrier gets the latched luminance table's quality as well.
    coefficients.info.estimated_quality = estimateLuminanceQuality(quant);
    if (retain_luminance) {
        copyComponentPlane(source, arrays[0], y, coefficients.luminance);
        if (counts_out != nullptr) {
            validateCarrierGeometry(coefficients);
            CarrierCandidateCounts totals{};
            const std::size_t row_stride =
                static_cast<std::size_t>(coefficients.info.y_blocks_wide) * DCTSIZE2;
            for (std::uint32_t block_row = 0; block_row < coefficients.info.y_blocks_high; ++block_row) {
                const CarrierCandidateCounts row_counts = countCarrierCandidateRow(
                    coefficients.info,
                    block_row,
                    std::span<const std::int16_t>(
                        coefficients.luminance.data() + static_cast<std::size_t>(block_row) * row_stride,
                        row_stride));
                totals.candidate_count += row_counts.candidate_count;
                totals.nonzero_ac_count += row_counts.nonzero_ac_count;
            }
            *counts_out = totals;
        }
    } else {
        coefficients.luminance.clear();
        if (counts_out != nullptr) {
            *counts_out = countLuminancePlane(source, arrays[0], y, coefficients.info);
        }
    }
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
    const CoverQuantScan& quant_scan,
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
    jpeg_codec::rejectWarnings(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "JPEG coefficient error: ");
    }

    state->openSource(*error, jpeg);
    jpeg_read_header(&state->source, TRUE);
    const ImageInfo input_info = infoFromHeader(state->source, &quant_scan);
    validateDimensions(input_info);
    validateInitialCoverHeader(state->source, quant_scan);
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
        readLuminanceCoefficients(
            state->source, *coefficients, &quant_scan, chroma.get(), need_luminance, counts.get());
        state->cleanup();
        coefficients->info.progressive = true;
        if (coefficients_out != nullptr) {
            *coefficients_out = std::move(*coefficients);
        }
        if (chroma_out != nullptr) {
            *chroma_out = std::move(*chroma);
        }
        if (counts_out != nullptr) {
            *counts_out = *counts;
        }
        return true;
    }
    return false;
}

[[nodiscard]] Bytes transcodeSourceQuality420(
    std::span<const std::uint8_t> jpeg,
    const CoverQuantScan& quant_scan,
    bool progressive) {
    // Plain-data profile filled in configure() once jpeg_start_decompress()
    // has consumed all scans of any multi-scan cover (making late pre-use DQT
    // segments available on `source`). Outlives transcodeRgb420's setjmp frame.
    QuantizationProfile profile{};
    return jpeg_codec::transcodeRgb420(jpeg,
        [&](const jpeg_decompress_struct& source) {
            validateInitialCoverHeader(source, quant_scan);
            validateDimensions(infoFromHeader(source, &quant_scan));
        },
        [&](const jpeg_decompress_struct& source, jpeg_compress_struct& destination) {
            validatePostScanCoverQuantTables(source, quant_scan);
            profile = sourceQuantizationProfile(source);
            installQuantizationProfile(destination, profile);
            configureStandardJfif(destination);
            // libjpeg-turbo's integer forward DCT quantizer (JDCT_ISLOW) shifts
            // quantval[i] << 3 in 16-bit arithmetic, overflowing signed 16-bit
            // above 4,095, wrapping above 8,191, and dividing by zero (SIGFPE)
            // on multiples of 8,192 (such as 8,192 and 32,768). Switch to
            // JDCT_FLOAT whenever any entry exceeds 4,095 while keeping all
            // normal covers on bit-identical JDCT_ISLOW.
            if (hasQuantEntryAbove(profile, 4095U)) {
                destination.dct_method = JDCT_FLOAT;
            }
            if (progressive) {
                destination.optimize_coding = TRUE;
                jpeg_simple_progression(&destination);
            } else {
                // 16-bit DQT entries (> 255) produce extended-sequential (SOF1)
                // DC categories above static baseline tables, so optimize Huffman
                // tables only when a 16-bit entry is present.
                destination.optimize_coding = hasQuantEntryAbove(profile, 255U) ? TRUE : FALSE;
            }
        }, "JPEG error while preparing the carrier: ", JDCT_ISLOW);
}

} // namespace

// No replacement means the fully validated input can be retained as-is.
std::optional<Bytes> prepareCarrierSourceQuality(
    std::span<const std::uint8_t> jpeg,
    CoefficientImage* coefficients_out,
    ImageInfo* input_info_out,
    PreparedChromaPlanes* chroma_out,
    bool progressive_fallback,
    bool retain_luminance,
    CarrierCandidateCounts* counts_out) {
    throwIfSignalCancellationRequested();
    jpeg_codec::requireMemorySource(jpeg);
    const CoverQuantScan quant_scan = scanCoverQuantTables(jpeg);
    if (tryPrepareFastPath420(
            jpeg, quant_scan, coefficients_out, input_info_out, chroma_out,
            retain_luminance, counts_out)) {
        return std::nullopt;
    }
    return transcodeSourceQuality420(jpeg, quant_scan, progressive_fallback);
}

Bytes prepareProgressiveSourceQuality(
    std::span<const std::uint8_t> jpeg,
    CoefficientImage* coefficients_out,
    ImageInfo* input_info_out,
    PreparedChromaPlanes* chroma_out) {
    auto replacement = prepareCarrierSourceQuality(
        jpeg, coefficients_out, input_info_out, chroma_out,
        /*progressive_fallback=*/true, /*retain_luminance=*/true, /*counts_out=*/nullptr);
    if (replacement) return std::move(*replacement);
    return Bytes(jpeg.begin(), jpeg.end());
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

namespace {

[[nodiscard]] CoefficientImage readCoefficientsImpl(
    std::span<const std::uint8_t> jpeg,
    bool cover,
    PreparedChromaPlanes* chroma_out,
    bool retain_luminance,
    CarrierCandidateCounts* counts_out) {
    throwIfSignalCancellationRequested();
    jpeg_codec::requireMemorySource(jpeg);
    const CoverQuantScan quant_scan = cover ? scanCoverQuantTables(jpeg) : CoverQuantScan{};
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
    auto counts = counts_out != nullptr ? std::make_unique<CarrierCandidateCounts>() : nullptr;
    jpeg_codec::install(*error);
    if (cover) jpeg_codec::rejectWarnings(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "JPEG coefficient error: ");
    }

    state->openSource(*error, jpeg);
    jpeg_read_header(&state->source, TRUE);
    coefficients->info = infoFromHeader(state->source, cover ? &quant_scan : nullptr);
    validateDimensions(coefficients->info);
    if (cover) {
        validateInitialCoverHeader(state->source, quant_scan);
    }
    readLuminanceCoefficients(
        state->source,
        *coefficients,
        cover ? &quant_scan : nullptr,
        chroma.get(),
        retain_luminance,
        counts.get());
    state->cleanup();
    if (chroma_out != nullptr) {
        *chroma_out = std::move(*chroma);
    }
    if (counts_out != nullptr) {
        *counts_out = *counts;
    }
    return std::move(*coefficients);
}

} // namespace

CoefficientImage readCoefficients(
    std::span<const std::uint8_t> jpeg,
    bool cover,
    PreparedChromaPlanes* chroma_out) {
    return readCoefficientsImpl(
        jpeg, cover, chroma_out, /*retain_luminance=*/true, /*counts_out=*/nullptr);
}

CarrierCandidateCounts countJpegCarrierCandidates(
    std::span<const std::uint8_t> jpeg,
    CoefficientImage& coefficients_out) {
    CarrierCandidateCounts counts{};
    coefficients_out = readCoefficientsImpl(
        jpeg, /*cover=*/false, /*chroma_out=*/nullptr, /*retain_luminance=*/false, &counts);
    return counts;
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

// Heap-owned codec objects and phase flag for extraction across setjmp/longjmp.
// Member order ensures `state` (~CodecState -> jpeg_destroy_decompress) is
// destroyed before `error` (which `state.source.err` and `progress` point to).
struct ExtractContext {
    jpeg_codec::ErrorManager error{};
    jpeg_codec::CodecState state{};
    bool reading_header{false};
};

[[nodiscard]] bool openExtractCoefficients(
    std::span<const std::uint8_t> jpeg,
    AcceptCarrierFn accept_carrier,
    ExtractContext& ctx,
    ImageInfo& info_out,
    jvirt_barray_ptr*& arrays_out) {
    // Keep the header-phase flag in heap-owned state (not an automatic local)
    // so modifying it after setjmp() stays well-defined across a libjpeg
    // longjmp, matching Reddit's CodecLocals::reading_header.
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
        !accept_carrier(header_info)) {
        ctx.state.cleanup();
        return false;
    }

    if (header_info.components < 1 || header_info.components > 3 ||
        jpeg_codec::componentQuantTable(ctx.state.source, 0) == nullptr) {
        ctx.state.cleanup();
        return false;
    }
    jvirt_barray_ptr* arrays = jpeg_read_coefficients(&ctx.state.source);
    const jpeg_component_info& y = ctx.state.source.comp_info[0];
    const JQUANT_TBL* slot = jpeg_codec::componentQuantTable(ctx.state.source, 0);
    const JQUANT_TBL* quant = y.quant_table != nullptr ? y.quant_table : slot;
    if (quant == nullptr) {
        fail("JPEG has no luminance quantization table.");
    }
    info_out = header_info;
    info_out.estimated_quality = estimateLuminanceQuality(quant);
    if (!accept_carrier(info_out)) {
        ctx.state.cleanup();
        return false;
    }
    arrays_out = arrays;
    return true;
}

} // namespace

void validateCarrierInfo(const ImageInfo& info) {
    if (info.y_blocks_wide == 0 || info.y_blocks_high == 0) {
        fail("carrier has no luminance blocks.");
    }
    // The CLI's decoders refuse empty images first; checked here too for
    // callers that come straight to this API.
    if (info.width == 0 || info.height == 0) {
        fail("carrier has no pixels.");
    }
    // Offsets map to pixels as one 8x8 block per 8x8 pixels, so the grid must
    // cover the whole image. Blocks past the right and bottom edges are MCU
    // padding and hold no candidates; libjpeg's largest sampling factor (4)
    // bounds that padding to 3 blocks.
    const auto coversWithPadding = [](std::uint64_t blocks, std::uint32_t pixels) {
        const std::uint64_t needed = (static_cast<std::uint64_t>(pixels) + 7U) / 8U;
        return blocks >= needed && blocks <= needed + 3U;
    };
    if (!coversWithPadding(info.y_blocks_wide, info.width) ||
        !coversWithPadding(info.y_blocks_high, info.height)) {
        fail("luminance block grid does not match the image dimensions.");
    }
    // Offsets run to yBlockCount() * 64 - 1 and are stored as uint32.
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
    const ImageInfo& info,
    std::uint32_t block_row,
    std::span<const std::int16_t> row_coefficients) {
    const std::uint32_t active_rows =
        std::min<std::uint32_t>(info.y_blocks_high, (info.height + 7U) / 8U);
    const std::uint32_t active_cols =
        std::min<std::uint32_t>(info.y_blocks_wide, (info.width + 7U) / 8U);
    if (row_coefficients.size() < static_cast<std::size_t>(active_cols) * 64U) {
        fail("luminance coefficient row has the wrong size.");
    }
    if (block_row >= active_rows) return {};

    const std::uint32_t full_rows = info.height / 8U;
    const std::uint32_t full_cols = std::min<std::uint32_t>(info.width / 8U, active_cols);
    const std::int16_t* const row_data = row_coefficients.data();
    CarrierCandidateCounts counts{};

    if (block_row < full_rows) {
        counts.candidate_count += static_cast<std::uint64_t>(full_cols) * 63U;
        std::uint64_t row_nonzero = 0;
        for (std::uint32_t block_column = 0; block_column < full_cols; ++block_column) {
            const std::int16_t* const block_ptr =
                row_data + static_cast<std::size_t>(block_column) * 64U;
            std::uint64_t nonzero = 0;
            for (std::size_t i = 0; i < 64U; ++i) {
                nonzero += block_ptr[i] != 0 ? 1U : 0U;
            }
            nonzero -= block_ptr[0] != 0 ? 1U : 0U;
            row_nonzero += nonzero;
        }
        counts.nonzero_ac_count += row_nonzero;

        for (std::uint32_t block_column = full_cols; block_column < active_cols; ++block_column) {
            const std::int16_t* const block_ptr =
                row_data + static_cast<std::size_t>(block_column) * 64U;
            const std::uint32_t max_col = info.width - block_column * 8U;
            for (std::uint32_t row = 0; row < 8U; ++row) {
                for (std::uint32_t column = 0; column < max_col; ++column) {
                    if (row == 0 && column == 0) continue;
                    ++counts.candidate_count;
                    if (block_ptr[row * 8U + column] != 0) ++counts.nonzero_ac_count;
                }
            }
        }
        return counts;
    }

    const std::uint32_t max_row = info.height - block_row * 8U;
    for (std::uint32_t block_column = 0; block_column < active_cols; ++block_column) {
        const std::int16_t* const block_ptr =
            row_data + static_cast<std::size_t>(block_column) * 64U;
        const std::uint32_t max_col =
            std::min<std::uint32_t>(8U, info.width - block_column * 8U);
        for (std::uint32_t row = 0; row < max_row; ++row) {
            for (std::uint32_t column = 0; column < max_col; ++column) {
                if (row == 0 && column == 0) continue;
                ++counts.candidate_count;
                if (block_ptr[row * 8U + column] != 0) ++counts.nonzero_ac_count;
            }
        }
    }
    return counts;
}

// countCarrierCandidates visits block rows, then block columns, then the
// coefficient positions of each block in row-major order, skipping DC, and
// keeps frequency (v, u) only where v < r and u < c for a block that overlaps
// the image by r pixel rows and c pixel columns (see the frequency quirk
// noted in twitter_juniward.cpp). Such a block therefore holds r * c - 1
// candidates, and its k-th is position k + 1 of an r-by-c grid of frequencies.
// Every block row but the last has r = 8 and every block column but the last
// c = 8; blocks past the right or bottom edge hold none.
CandidateOffsets::CandidateOffsets(const ImageInfo& info)
    : blocks_wide_(info.y_blocks_wide),
      full_columns_(info.width / 8U),
      partial_width_(info.width % 8U),
      full_rows_(info.height / 8U),
      partial_height_(info.height % 8U) {
    validateCarrierInfo(info);
    const std::uint64_t full_row_count = rowCount(8U);
    full_row_count_ = static_cast<std::uint32_t>(full_row_count);
    full_columns_63_ = static_cast<std::uint32_t>(full_columns_ * 63U);
    full_area_ = full_rows_ * full_row_count;
    full_row_divisor_ = carrier_common::FastU32Divisor(full_row_count_);
    size_ = full_area_ + (partial_height_ != 0 ? rowCount(partial_height_) : 0U);
}

CandidateOffsets::CandidateOffsets(const CoefficientImage& coefficients)
    : CandidateOffsets(coefficients.info) {
    validateCarrierGeometry(coefficients);
}

std::uint64_t CandidateOffsets::rowCount(std::uint64_t rows) const noexcept {
    return full_columns_ * (rows * 8U - 1U) +
        (partial_width_ != 0 ? rows * partial_width_ - 1U : 0U);
}

std::uint32_t CandidateOffsets::operator[](std::uint64_t index) const noexcept {
    std::uint64_t block_row = full_rows_;
    std::uint64_t rows = partial_height_;
    std::uint64_t within_row = index;
    if (full_row_count_ != 0U && index < full_area_) {
        const auto idx32 = static_cast<std::uint32_t>(index);
        const std::uint32_t br32 = full_row_divisor_.divide(idx32);
        const std::uint32_t wr32 = idx32 - br32 * full_row_count_;
        block_row = br32;
        within_row = wr32;
        rows = 8U;
        // Nearly every candidate is in a whole 8x8 block: 63 AC positions,
        // numbered row-major from 1, so the block's offset plus the position
        // is the coefficient offset. Dividing by the constant 63 is a
        // multiply, and full_row_divisor_ avoids the runtime 64-bit div.
        if (wr32 < full_columns_63_) {
            const std::uint32_t column = wr32 / 63U;
            const std::uint32_t position = wr32 - column * 63U + 1U;
            return static_cast<std::uint32_t>(
                (block_row * blocks_wide_ + column) * 64U + position);
        }
    } else {
        within_row -= full_area_;
    }

    const std::uint64_t full_block_count = rows * 8U - 1U;
    std::uint64_t block_column = full_columns_;
    std::uint64_t columns = partial_width_;
    std::uint64_t within_block = within_row;
    if (within_row < full_columns_ * full_block_count) {
        block_column = within_row / full_block_count;
        within_block = within_row % full_block_count;
        columns = 8U;
    } else {
        within_block -= full_columns_ * full_block_count;
    }

    const std::uint64_t position = within_block + 1U; // DC is position 0
    const std::uint64_t offset =
        (block_row * blocks_wide_ + block_column) * 64U +
        (position / columns) * 8U + position % columns;
    return static_cast<std::uint32_t>(offset);
}

bool withExtractLuminanceParitiesImpl(
    std::span<const std::uint8_t> jpeg,
    AcceptCarrierFn accept_carrier,
    void* extract_ctx,
    void (*extract_fn)(void* ctx, const ImageInfo& info, ParityReader read_parities)) {
    throwIfSignalCancellationRequested();
    if (jpeg.size() < 2 || jpeg[0] != 0xFF || jpeg[1] != 0xD8 ||
        !std::in_range<unsigned long>(jpeg.size())) {
        return false;
    }

    auto ctx = std::make_unique<ExtractContext>();
    jpeg_codec::install(ctx->error);

    ImageInfo info{};
    jvirt_barray_ptr* arrays = nullptr;
    if (!openExtractCoefficients(jpeg, accept_carrier, *ctx, info, arrays)) {
        return false;
    }

    struct ReaderState {
        jpeg_codec::ErrorManager& error;
        jpeg_codec::CodecState& state;
        jvirt_barray_ptr luminance_array;
        std::uint32_t blocks_high;
        std::uint64_t row_coeff_stride;
        std::uint64_t coefficient_count;
        carrier_common::FastU32Divisor blocks_wide_divisor;

        [[nodiscard]] std::vector<std::uint8_t> read(std::span<const std::uint32_t> selected_offsets) const {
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
                    accessLuminanceRowReadOnly(error, state, luminance_array, row));
                for (std::uint32_t i = begin; i < end; ++i) {
                    const std::uint64_t packed = by_row[i];
                    const auto within_row = static_cast<std::uint32_t>(packed >> 32U);
                    const auto slot = static_cast<std::size_t>(packed & 0xffffffffULL);
                    bits[slot] = (static_cast<std::uint16_t>(row_coeffs[within_row]) & 1U) != 0U ? 1U : 0U;
                }
            }
            return bits;
        }
    };

    const std::uint64_t row_coeff_stride = static_cast<std::uint64_t>(info.y_blocks_wide) * DCTSIZE2;
    ReaderState reader{
        .error = ctx->error,
        .state = ctx->state,
        .luminance_array = arrays[0],
        .blocks_high = info.y_blocks_high,
        .row_coeff_stride = row_coeff_stride,
        .coefficient_count = row_coeff_stride * info.y_blocks_high,
        .blocks_wide_divisor = carrier_common::FastU32Divisor(info.y_blocks_wide),
    };
    const ParityReader read_parities(
        &reader,
        [](void* reader_ctx, std::span<const std::uint32_t> selected_offsets) {
            return static_cast<const ReaderState*>(reader_ctx)->read(selected_offsets);
        });

    extract_fn(extract_ctx, info, read_parities);
    finishExtractDecompress(ctx->error, ctx->state);
    ctx->state.cleanup();
    return true;
}

namespace {

// Fixed-size sink destination for measureProgressiveFromPlanes(): counts the
// exact progressive JFIF byte length without allocating an output buffer.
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
    const ImageInfo& info,
    std::span<const std::int16_t> luminance_coefficients,
    const PreparedChromaPlanes& chroma) {
    if (!chroma.valid || info.components != 3 || !info.is_ycbcr || luminance_coefficients.empty()) {
        fail("Internal luminance coefficient-count mismatch.");
    }
    validateDimensions(info);
    if (chroma.data_precision != BITS_IN_JSAMPLE) {
        fail("JPEG has unsupported sample precision.");
    }
    throwIfSignalCancellationRequested();

    const auto expectedPlaneSize = [&](const ComponentFrameSpec& spec) -> std::size_t {
        if (spec.h_samp_factor <= 0 || spec.h_samp_factor > MAX_SAMP_FACTOR ||
            spec.v_samp_factor <= 0 || spec.v_samp_factor > MAX_SAMP_FACTOR ||
            spec.quant_tbl_no < 0 || spec.quant_tbl_no >= NUM_QUANT_TBLS ||
            static_cast<std::size_t>(spec.quant_tbl_no) >= chroma.quant_tables.size()) {
            fail("Internal luminance coefficient-count mismatch.");
        }
        const auto slot = static_cast<std::size_t>(spec.quant_tbl_no);
        if (!chroma.has_quant_table[slot] ||
            std::ranges::contains(chroma.quant_tables[slot], UINT16_C(0))) {
            fail("Image Error: JPEG quantization table is missing or has a zero entry (corrupt or non-conformant JPG).");
        }
        const std::uint64_t count =
            static_cast<std::uint64_t>(spec.width_in_blocks) * spec.height_in_blocks * DCTSIZE2;
        if (!std::in_range<std::size_t>(count)) {
            fail("JPEG coefficient array is too large.");
        }
        return static_cast<std::size_t>(count);
    };
    if (luminance_coefficients.size() != expectedPlaneSize(chroma.components[0]) ||
        chroma.cb.size() != expectedPlaneSize(chroma.components[1]) ||
        chroma.cr.size() != expectedPlaneSize(chroma.components[2])) {
        fail("Internal luminance coefficient-count mismatch.");
    }
}

void configureProgressivePlanesEncoder(
    jpeg_compress_struct& dst,
    const ImageInfo& info,
    const PreparedChromaPlanes& chroma,
    std::array<jvirt_barray_ptr, 3>& arrays) {
    dst.image_width = static_cast<JDIMENSION>(info.width);
    dst.image_height = static_cast<JDIMENSION>(info.height);
    dst.input_components = 3;
    dst.in_color_space = JCS_YCbCr;
    jpeg_set_defaults(&dst);
    jpeg_set_colorspace(&dst, JCS_YCbCr);
    dst.data_precision = chroma.data_precision;
    dst.CCIR601_sampling = chroma.ccir601_sampling ? TRUE : FALSE;

#if JPEG_LIB_VERSION >= 70
    // Coefficient input bypasses jpeg_start_compress() and we have no source
    // decompressor for jpeg_copy_critical_parameters(). IJG needs these fields
    // initialized explicitly for the ordinary, unscaled 8x8 coefficient planes.
    dst.jpeg_width = dst.image_width;
    dst.jpeg_height = dst.image_height;
    dst.min_DCT_h_scaled_size = DCTSIZE;
    dst.min_DCT_v_scaled_size = DCTSIZE;
#endif

    for (int slot = 0; slot < NUM_QUANT_TBLS && slot < static_cast<int>(chroma.quant_tables.size()); ++slot) {
        if (chroma.has_quant_table[static_cast<std::size_t>(slot)]) {
            if (dst.quant_tbl_ptrs[slot] == nullptr) {
                dst.quant_tbl_ptrs[slot] = jpeg_alloc_quant_table(reinterpret_cast<j_common_ptr>(&dst));
            }
            std::ranges::copy(
                chroma.quant_tables[static_cast<std::size_t>(slot)],
                dst.quant_tbl_ptrs[slot]->quantval);
            dst.quant_tbl_ptrs[slot]->sent_table = FALSE;
        } else {
            dst.quant_tbl_ptrs[slot] = nullptr;
        }
    }

    for (std::size_t c = 0; c < 3; ++c) {
        const ComponentFrameSpec& spec = chroma.components[c];
        jpeg_component_info& comp = dst.comp_info[c];
        // Emit JFIF-canonical YCbCr component IDs (1, 2, 3) regardless of
        // any non-standard IDs the cover carried behind JFIF or Adobe APP14.
        comp.component_id = static_cast<int>(c + 1);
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
}

void copyPlaneToVirtualArray(
    jpeg_compress_struct& dst,
    jvirt_barray_ptr array,
    const ComponentFrameSpec& spec,
    std::span<const std::int16_t> plane) {
    const auto blocks_wide = static_cast<JDIMENSION>(spec.width_in_blocks);
    const auto blocks_high = static_cast<JDIMENSION>(spec.height_in_blocks);
    for (JDIMENSION block_row = 0; block_row < blocks_high; ++block_row) {
        throwIfSignalCancellationRequested();
        JBLOCKARRAY row = (*dst.mem->access_virt_barray)(
            reinterpret_cast<j_common_ptr>(&dst),
            array, block_row, 1, TRUE);
        const std::size_t row_base =
            static_cast<std::size_t>(block_row) * blocks_wide * DCTSIZE2;
        std::memcpy(
            row[0],
            plane.data() + row_base,
            static_cast<std::size_t>(blocks_wide) * DCTSIZE2 * sizeof(std::int16_t));
    }
}

} // namespace

Bytes writeProgressiveFromPlanesReleasing(
    const ImageInfo& info,
    std::vector<std::int16_t>&& luminance_coefficients,
    PreparedChromaPlanes&& chroma) {
    validateProgressivePlanesInput(info, luminance_coefficients, chroma);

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
    std::array<jvirt_barray_ptr, 3> arrays{};
    configureProgressivePlanesEncoder(dst, info, owned->chroma, arrays);

    const auto writePlane = [&](std::size_t c, std::vector<std::int16_t>& plane) {
        copyPlaneToVirtualArray(dst, arrays[c], owned->chroma.components[c], plane);
        std::vector<std::int16_t>{}.swap(plane);
    };
    writePlane(0, owned->y);
    writePlane(1, owned->chroma.cb);
    writePlane(2, owned->chroma.cr);

    jpeg_finish_compress(&dst);
    return state->takeOutput();
}

std::size_t measureProgressiveFromPlanes(
    const ImageInfo& info,
    std::span<const std::int16_t> luminance_coefficients,
    const PreparedChromaPlanes& chroma) {
    validateProgressivePlanesInput(info, luminance_coefficients, chroma);

    auto counting = std::make_unique<CountingDestination>();
    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();
    jpeg_codec::install(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "JPEG coefficient-write error: ");
    }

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
    if (counting->size == 0) {
        fail("Image Error: JPEG encoder produced no output.");
    }
    return counting->size;
}

} // namespace twitter_steg_internal
