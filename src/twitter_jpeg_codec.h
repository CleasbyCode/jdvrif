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

struct CarrierCandidateCounts {
    std::uint64_t candidate_count{};
    std::uint64_t nonzero_ac_count{};
};

[[nodiscard]] CarrierCandidateCounts countCarrierCandidateRow(
    const ImageInfo& info, std::uint32_t block_row, std::span<const std::int16_t> row_coefficients);
[[nodiscard]] ImageInfo inspectJpeg(std::span<const std::uint8_t> jpeg);
[[nodiscard]] Bytes prepareProgressiveSourceQuality(
    std::span<const std::uint8_t> jpeg,
    CoefficientImage* coefficients_out = nullptr,
    ImageInfo* input_info_out = nullptr,
    PreparedChromaPlanes* chroma_out = nullptr);
[[nodiscard]] std::optional<Bytes> prepareCarrierSourceQuality(
    std::span<const std::uint8_t> jpeg,
    CoefficientImage* coefficients_out,
    ImageInfo* input_info_out,
    PreparedChromaPlanes* chroma_out,
    bool progressive_fallback,
    bool retain_luminance = true,
    CarrierCandidateCounts* counts_out = nullptr);
[[nodiscard]] std::vector<std::uint8_t> luminanceFromCoefficients(const CoefficientImage& coefficients);
[[nodiscard]] CoefficientImage readCoefficients(
    std::span<const std::uint8_t> jpeg, bool cover = false, PreparedChromaPlanes* chroma_out = nullptr);
[[nodiscard]] CarrierCandidateCounts countJpegCarrierCandidates(
    std::span<const std::uint8_t> jpeg, CoefficientImage& coefficients_out);

void validateCarrierInfo(const ImageInfo& info);
void validateCarrierGeometry(const CoefficientImage& coefficients);

// Unshuffled JXSTEG4 candidate offsets mapped lazily by index.
class CandidateOffsets {
public:
    explicit CandidateOffsets(const ImageInfo& info);
    explicit CandidateOffsets(const CoefficientImage& coefficients);

    [[nodiscard]] std::uint64_t size() const noexcept { return size_; }
    [[nodiscard]] std::uint32_t operator[](std::uint64_t index) const noexcept;

private:
    [[nodiscard]] std::uint64_t rowCount(std::uint64_t rows) const noexcept;

    std::uint64_t blocks_wide_{}, full_columns_{}, partial_width_{}, full_rows_{}, partial_height_{};
    std::uint64_t size_{};
    std::uint32_t full_row_count_{}, full_columns_63_{};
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

[[nodiscard]] bool withExtractLuminanceParitiesImpl(
    std::span<const std::uint8_t> jpeg, AcceptCarrierFn accept_carrier,
    void* extract_ctx, void (*extract_fn)(void* ctx, const ImageInfo& info, ParityReader read_parities));

template <typename ExtractFn>
[[nodiscard]] bool withExtractLuminanceParities(
    std::span<const std::uint8_t> jpeg, AcceptCarrierFn accept_carrier, ExtractFn&& extract) {
    return withExtractLuminanceParitiesImpl(
        jpeg, accept_carrier, std::addressof(extract),
        [](void* ctx, const ImageInfo& info, ParityReader read_parities) {
            (*static_cast<std::remove_reference_t<ExtractFn>*>(ctx))(info, read_parities);
        });
}

[[nodiscard]] Bytes writeProgressiveFromPlanesReleasing(
    const ImageInfo& info, std::vector<std::int16_t>&& luminance_coefficients, PreparedChromaPlanes&& chroma);
[[nodiscard]] std::size_t measureProgressiveFromPlanes(
    const ImageInfo& info, std::span<const std::int16_t> luminance_coefficients, const PreparedChromaPlanes& chroma);

} // namespace twitter_steg_internal
