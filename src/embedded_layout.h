#pragma once

#include "common.h"
#include "jpeg_markers.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>

inline constexpr std::size_t DEFAULT_TEMPLATE_BASE_OFFSET = 24;
inline constexpr std::size_t DEFAULT_METADATA_PREFIX_BYTES = 0x353;

namespace icc_layout {
inline constexpr std::size_t
    SEGMENT_HEADER_SIZE_INDEX = 0x04,
    PROFILE_SIZE_INDEX = 0x16,
    COMPRESSION_FLAG_INDEX = 0x68,
    EMBEDDED_TOTAL_SEGMENTS_INDEX = 0x2E0 - DEFAULT_TEMPLATE_BASE_OFFSET,
    TEMPLATE_TOTAL_SEGMENTS_INDEX = 0x2E0,
    ENCRYPTED_FILE_SIZE_INDEX = 0x2E2,
    EMBEDDED_FILE_SIZE_INDEX = ENCRYPTED_FILE_SIZE_INDEX - DEFAULT_TEMPLATE_BASE_OFFSET,
    TEMPLATE_KDF_METADATA_INDEX = 0x313,
    EMBEDDED_KDF_METADATA_INDEX = TEMPLATE_KDF_METADATA_INDEX - DEFAULT_TEMPLATE_BASE_OFFSET,
    EMBEDDED_CIPHERTEXT_INDEX = DEFAULT_METADATA_PREFIX_BYTES - DEFAULT_TEMPLATE_BASE_OFFSET,
    PROFILE_HEADER_INSERT_INDEX = 0xFCB0,
    PROFILE_HEADER_LENGTH = 18,
    PER_SEGMENT_PAYLOAD_SIZE = 65519,
    PER_SEGMENT_STRIDE = 65537,
    PROFILE_DATA_SIZE = 851,
    PROFILE_SIZE_DIFF = 16,
    SEGMENT_HEADER_LENGTH = 16,
    INITIAL_HEADER_BYTES = 20;
} // namespace icc_layout

inline constexpr auto JDVRIF_SIGNATURE = std::to_array<Byte>({0xB4, 0x6A, 0x3E, 0xEA, 0x5E, 0x9D, 0xF9});
inline constexpr std::size_t MAX_DEFAULT_EMBEDDABLE_ICC_BYTES =
    icc_layout::TEMPLATE_TOTAL_SEGMENTS_INDEX - icc_layout::INITIAL_HEADER_BYTES;
inline constexpr auto JPEG_APP2_MARKER = std::to_array<Byte>({0xFF, 0xE2});
inline constexpr std::size_t ICC_PROFILE_SIGNATURE_OFFSET = 8;
inline constexpr std::size_t JDVRIF_TO_ICC_SIGNATURE_OFFSET = 811;
inline constexpr std::size_t DEFAULT_ICC_SIGNATURE_INDEX_ABS =
    DEFAULT_TEMPLATE_BASE_OFFSET + ICC_PROFILE_SIGNATURE_OFFSET;
inline constexpr std::size_t DEFAULT_JDVRIF_SIGNATURE_INDEX_ABS =
    DEFAULT_TEMPLATE_BASE_OFFSET + JDVRIF_TO_ICC_SIGNATURE_OFFSET + ICC_PROFILE_SIGNATURE_OFFSET;

inline constexpr std::size_t MAX_LEADING_SEGMENT_BYTES = 64 * 1024;
inline constexpr std::size_t MAX_LEADING_SEGMENTS = 16;
inline constexpr std::size_t DEFAULT_SIGNATURE_PREFIX_BYTES =
    MAX_LEADING_SEGMENT_BYTES + DEFAULT_JDVRIF_SIGNATURE_INDEX_ABS + JDVRIF_SIGNATURE.size();

[[nodiscard]] inline bool hasBytesAt(
    std::span<const Byte> data, std::size_t at, std::span<const Byte> expected) noexcept {
    return at <= data.size() && expected.size() <= data.size() - at &&
           std::ranges::equal(data.subspan(at, expected.size()), expected);
}

namespace embedded_layout_detail {
template<typename MatchFn>
[[nodiscard]] inline auto findLeadingSegment(std::span<const Byte> prefix, MatchFn&& match) noexcept
    -> decltype(match(JpegMarkerAt{}, std::size_t{})) {
    using Result = decltype(match(JpegMarkerAt{}, std::size_t{}));
    if (!hasJpegSoi(prefix)) return Result{};
    std::size_t pos = 2;
    for (std::size_t skipped = 0; skipped <= MAX_LEADING_SEGMENTS; ++skipped) {
        const auto m = nextJpegMarker(prefix, pos, 2 + MAX_LEADING_SEGMENT_BYTES);
        if (!m || !isAppOrComMarker(m->marker)) return Result{};
        const auto length = jpegSegmentLengthAt(prefix, m->after_marker);
        if (!length) return Result{};
        if (auto found = match(*m, *length)) return found;
        pos = m->after_marker + *length;
    }
    return Result{};
}
} // namespace embedded_layout_detail

[[nodiscard]] inline bool isRetiredBlueskyImage(std::span<const Byte> prefix) noexcept {
    constexpr std::size_t SIGNATURE_OFFSET_FROM_APP1 = 451;
    return embedded_layout_detail::findLeadingSegment(prefix, [&](const JpegMarkerAt& m, std::size_t length) {
        return m.marker == JPEG_MARKER_APP1 &&
               2 + length >= SIGNATURE_OFFSET_FROM_APP1 + JDVRIF_SIGNATURE.size() &&
               hasBytesAt(prefix, m.marker_offset + SIGNATURE_OFFSET_FROM_APP1, JDVRIF_SIGNATURE);
    });
}

[[nodiscard]] inline bool hasSupportedDefaultIccHeaderAt(
    std::span<const Byte> prefix,
    std::size_t icc_index) noexcept {
    constexpr auto SUPPORTED_CLASSES = std::to_array<std::array<Byte, 4>>({
        {'m', 'n', 't', 'r'}, {'s', 'c', 'n', 'r'}, {'s', 'p', 'a', 'c'}, {'p', 'r', 't', 'r'},
    });
    constexpr auto RGB_PREFIX = std::to_array<Byte>({'R', 'G', 'B'});
    constexpr auto GRAY_CS = std::to_array<Byte>({'G', 'R', 'A', 'Y'});

    if (icc_index > prefix.size() || prefix.size() - icc_index < 7) return false;
    const auto cls = prefix.subspan(icc_index, 4);
    if (!std::ranges::any_of(SUPPORTED_CLASSES, [cls](const auto& s) { return std::ranges::equal(cls, s); })) {
        return false;
    }
    return hasBytesAt(prefix, icc_index + 4, RGB_PREFIX) || hasBytesAt(prefix, icc_index + 4, GRAY_CS);
}

[[nodiscard]] inline std::optional<std::size_t> findDefaultIccSignatureIndex(std::span<const Byte> prefix) noexcept {
    return embedded_layout_detail::findLeadingSegment(
        prefix, [&](const JpegMarkerAt& m, std::size_t length) -> std::optional<std::size_t> {
            if (m.marker != JPEG_MARKER_APP2) return std::nullopt;
            const std::size_t base = m.marker_offset - 2 + DEFAULT_TEMPLATE_BASE_OFFSET;
            const std::size_t icc_index = base + ICC_PROFILE_SIGNATURE_OFFSET;
            const std::size_t min_end = icc_index + JDVRIF_TO_ICC_SIGNATURE_OFFSET + JDVRIF_SIGNATURE.size();
            if (2 + length >= min_end - m.marker_offset &&
                hasSupportedDefaultIccHeaderAt(prefix, icc_index) &&
                hasBytesAt(prefix, icc_index + JDVRIF_TO_ICC_SIGNATURE_OFFSET, JDVRIF_SIGNATURE)) {
                return icc_index;
            }
            return std::nullopt;
        });
}

[[nodiscard]] constexpr std::optional<std::size_t> iccTrailingMarkerIndex(std::uint16_t total_segments) noexcept {
    if (total_segments == 0) return std::nullopt;
    const std::size_t segment_count = static_cast<std::size_t>(total_segments) - 1;
    static_assert(std::numeric_limits<std::uint16_t>::max() - 1U <=
                  std::numeric_limits<std::size_t>::max() / icc_layout::PER_SEGMENT_STRIDE);
    constexpr std::size_t MARKER_BACK_OFFSET = 0x16;
    const std::size_t marker_offset = segment_count * icc_layout::PER_SEGMENT_STRIDE;
    return marker_offset < MARKER_BACK_OFFSET ? std::nullopt : std::optional<std::size_t>(marker_offset - MARKER_BACK_OFFSET);
}
