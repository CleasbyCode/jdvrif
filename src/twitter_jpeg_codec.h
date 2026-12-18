#pragma once

#include "carrier_common.h"
#include "jpeg_header_info.h"

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <type_traits>
#include <vector>

namespace twitter_steg_internal {

using Bytes = std::vector<std::uint8_t>;

struct ImageInfo : jpeg_codec::HeaderInfo {
    int estimated_quality{};
};

struct CoefficientImage {
    ImageInfo info;
    std::vector<std::int16_t> luminance;
    std::array<std::uint16_t, 64> luminance_quantization{};
};

struct ComponentFrameSpec {
    int component_id{};
    int h_samp_factor{};
    int v_samp_factor{};
    int quant_tbl_no{};
    std::uint32_t width_in_blocks{};
    std::uint32_t height_in_blocks{};
};

// Decoded Cb/Cr DCT planes and frame/table parameters captured alongside the
// luminance plane during cover preparation so embedTwitterPayload can encode
// the progressive output directly without entropy-decoding the cover again.
struct PreparedChromaPlanes {
    bool valid{false};
    int data_precision{8};
    bool ccir601_sampling{false};
    std::array<ComponentFrameSpec, 3> components{};
    std::array<bool, 4> has_quant_table{};
    std::array<std::array<std::uint16_t, 64>, 4> quant_tables{};
    std::vector<std::int16_t> cb{};
    std::vector<std::int16_t> cr{};
};

// Candidate tallies needed for capacity calculation. Both are invariant
// under the keyed shuffle, so capacity can be answered directly as block
// rows are read without copying or permuting the luminance plane.
struct CarrierCandidateCounts {
    std::uint64_t candidate_count{};
    std::uint64_t nonzero_ac_count{};
};

[[nodiscard]] CarrierCandidateCounts countCarrierCandidateRow(
    const ImageInfo& info,
    std::uint32_t block_row,
    std::span<const std::int16_t> row_coefficients);

[[nodiscard]] ImageInfo inspectJpeg(std::span<const std::uint8_t> jpeg);
// Returns the JPEG the carrier is written from, keeping source quantization.
// Ordinary YCbCr 4:2:0 inputs (Q97 or below) need no re-encode: the input
// itself is returned, since writeProgressiveFromPlanesReleasing rewrites its
// coefficients losslessly as progressive JFIF. Other supported inputs are
// re-encoded to 4:2:0 with their source-derived tables (above Q97 capped).
// coefficients_out, when given and the input is returned as is, receives its
// coefficients, described as the progressive carrier they will be written as
// (left untouched otherwise). input_info_out, when given, receives the
// input's own header description, so a caller needing it does not parse the
// header again.
[[nodiscard]] Bytes prepareProgressiveSourceQuality(
    std::span<const std::uint8_t> jpeg,
    CoefficientImage* coefficients_out = nullptr,
    ImageInfo* input_info_out = nullptr,
    PreparedChromaPlanes* chroma_out = nullptr);
// Fast intermediate preparation for prepareTwitterCover / measureTwitterCover:
// retains 4:2:0 <= Q97 covers in the coefficient domain as above, and on the
// pixel-transcode fallback uses a single-scan intermediate encode instead of a
// 10-scan progressive encode (unless `progressive_fallback` is requested).
// When `retain_luminance` is false, skips copying the luminance coefficient
// plane on the fast path and (when `counts_out` is given) counts eligible and
// nonzero AC coefficients row by row from libjpeg's virtual block array.
[[nodiscard]] std::optional<Bytes> prepareCarrierSourceQuality(
    std::span<const std::uint8_t> jpeg,
    CoefficientImage* coefficients_out,
    ImageInfo* input_info_out,
    PreparedChromaPlanes* chroma_out,
    bool progressive_fallback,
    bool retain_luminance = true,
    CarrierCandidateCounts* counts_out = nullptr);
// The luminance pixels libjpeg decodes (JDCT_ISLOW) from the JPEG
// `coefficients` was read from, computed from the coefficients already in
// hand instead of entropy-decoding the file a second time. Requires a full-resolution
// luminance component, which every prepared carrier has.
[[nodiscard]] std::vector<std::uint8_t> luminanceFromCoefficients(
    const CoefficientImage& coefficients);
// cover: the image is a cover the carrier is prepared from as it is. Refuse
// it on any libjpeg warning (see jpeg_codec::rejectWarnings) instead of
// decoding on, and on any quantization table writeProgressiveFromPlanesReleasing
// would carry into a non-conformant carrier: a missing table, a zero entry
// (T.81 B.2.4.1 requires Qk >= 1), or a quantization table redefined between
// scans. A table first defined before the first scan that uses it is accepted.
[[nodiscard]] CoefficientImage readCoefficients(
    std::span<const std::uint8_t> jpeg,
    bool cover = false,
    PreparedChromaPlanes* chroma_out = nullptr);

// Populates `coefficients_out.info` and `coefficients_out.luminance_quantization`
// and counts eligible/nonzero AC coefficients row by row from libjpeg's
// virtual block array without allocating `coefficients_out.luminance`.
[[nodiscard]] CarrierCandidateCounts countJpegCarrierCandidates(
    std::span<const std::uint8_t> jpeg,
    CoefficientImage& coefficients_out);

void validateCarrierInfo(const ImageInfo& info);
void validateCarrierGeometry(const CoefficientImage& coefficients);

// The carrier candidates in their unshuffled order -- every luminance AC
// coefficient whose frequency indices, offset by its block's pixel origin,
// fall inside the image (in a partial edge block, only the low-frequency
// corner; a format quirk JXSTEG4 pins), block rows top to bottom, block
// columns left to right, positions row-major within a block -- mapped
// one index at a time instead of listed: the carriers draw a keyed prefix of
// indices (carrier_common::KeyedIndexPrefix) and map only those, so the
// 4-bytes-per-candidate list is never built.
class CandidateOffsets {
public:
    // Checks the carrier geometry first.
    explicit CandidateOffsets(const ImageInfo& info);
    explicit CandidateOffsets(const CoefficientImage& coefficients);

    [[nodiscard]] std::uint64_t size() const noexcept { return size_; }
    // index < size().
    [[nodiscard]] std::uint32_t operator[](std::uint64_t index) const noexcept;

private:
    // Candidates in one block row whose blocks are `rows` pixel rows tall.
    [[nodiscard]] std::uint64_t rowCount(std::uint64_t rows) const noexcept;

    std::uint64_t blocks_wide_{};
    std::uint64_t full_columns_{};
    std::uint64_t partial_width_{};
    std::uint64_t full_rows_{};
    std::uint64_t partial_height_{};
    std::uint64_t size_{};
    std::uint32_t full_row_count_{};
    std::uint32_t full_columns_63_{};
    std::uint64_t full_area_{};
    carrier_common::FastU32Divisor full_row_divisor_{};
};

using AcceptCarrierFn = bool (*)(const ImageInfo&);

class ParityReader {
public:
    using Fn = std::vector<std::uint8_t> (*)(void* ctx, std::span<const std::uint32_t> selected_offsets);
    constexpr ParityReader(void* ctx, Fn fn) noexcept : ctx_(ctx), fn_(fn) {}

    [[nodiscard]] std::vector<std::uint8_t> operator()(std::span<const std::uint32_t> selected_offsets) const {
        return fn_(ctx_, selected_offsets);
    }

private:
    void* ctx_;
    Fn fn_;
};

// Opens `jpeg` once, verifies `accept_carrier` on both the header and the
// scan-latched quantization table, and passes `extract` a parity reader backed
// directly by libjpeg's virtual luminance block array so recovery never copies
// the full-image int16_t coefficient plane. Returns false when `jpeg` is not a
// readable, compatible carrier.
[[nodiscard]] bool withExtractLuminanceParitiesImpl(
    std::span<const std::uint8_t> jpeg,
    AcceptCarrierFn accept_carrier,
    void* extract_ctx,
    void (*extract_fn)(void* ctx, const ImageInfo& info, ParityReader read_parities));

template <typename ExtractFn>
[[nodiscard]] bool withExtractLuminanceParities(
    std::span<const std::uint8_t> jpeg,
    AcceptCarrierFn accept_carrier,
    ExtractFn&& extract) {
    return withExtractLuminanceParitiesImpl(
        jpeg,
        accept_carrier,
        std::addressof(extract),
        [](void* ctx, const ImageInfo& info, ParityReader read_parities) {
            (*static_cast<std::remove_reference_t<ExtractFn>*>(ctx))(info, read_parities);
        });
}

[[nodiscard]] Bytes writeProgressiveFromPlanesReleasing(
    const ImageInfo& info,
    std::vector<std::int16_t>&& luminance_coefficients,
    PreparedChromaPlanes&& chroma);

// Exact encoded byte length writeProgressiveFromPlanesReleasing() would emit
// for these planes, streamed into a fixed-size counting sink without copying
// or releasing the caller's coefficient planes or allocating an output image.
[[nodiscard]] std::size_t measureProgressiveFromPlanes(
    const ImageInfo& info,
    std::span<const std::int16_t> luminance_coefficients,
    const PreparedChromaPlanes& chroma);

} // namespace twitter_steg_internal
