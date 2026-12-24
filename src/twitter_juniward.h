#pragma once

#include "carrier_common.h"
#include "twitter_jpeg_codec.h"

#include <cstdint>
#include <span>
#include <vector>

namespace twitter_steg_internal {

[[nodiscard]] CarrierCandidateCounts countCarrierCandidates(
    const CoefficientImage& coefficients);

[[nodiscard]] std::vector<float> computeJUniwardCosts(
    std::span<const std::uint8_t> luminance,
    const CoefficientImage& coefficients,
    std::span<const std::uint32_t> selected_offsets);

[[nodiscard]] std::vector<std::uint8_t> coefficientParityBits(
    std::span<const std::int16_t> coefficients,
    std::span<const std::uint32_t> selected_offsets);

[[nodiscard]] std::uint64_t applyParityBits(
    std::span<std::int16_t> coefficients,
    std::span<const std::uint32_t> selected_offsets,
    std::span<const std::uint8_t> desired_bits,
    std::uint64_t seed);

} // namespace twitter_steg_internal
