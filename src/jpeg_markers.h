#pragma once

#include "common.h"
#include "jpeg_header_info.h"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>

inline constexpr Byte
    JPEG_MARKER_PREFIX  = 0xFF,
    JPEG_MARKER_STUFFED = 0x00,
    JPEG_MARKER_TEM     = 0x01,
    JPEG_MARKER_RST0    = 0xD0,
    JPEG_MARKER_RST7    = 0xD7,
    JPEG_MARKER_SOI     = 0xD8,
    JPEG_MARKER_EOI     = 0xD9,
    JPEG_MARKER_SOS     = 0xDA,
    JPEG_MARKER_DQT     = 0xDB,
    JPEG_MARKER_APP0    = 0xE0,
    JPEG_MARKER_APP1    = 0xE1,
    JPEG_MARKER_APP2    = 0xE2,
    JPEG_MARKER_APP14   = 0xEE,
    JPEG_MARKER_APP15   = 0xEF,
    JPEG_MARKER_COM     = 0xFE;

[[nodiscard]] constexpr bool hasJpegSoi(std::span<const Byte> data) noexcept {
    return data.size() >= 2 && data[0] == JPEG_MARKER_PREFIX && data[1] == JPEG_MARKER_SOI;
}

[[nodiscard]] constexpr bool isSoiOrEoiMarker(Byte marker) noexcept {
    return marker == JPEG_MARKER_SOI || marker == JPEG_MARKER_EOI;
}

[[nodiscard]] constexpr bool markerHasNoLength(Byte marker) noexcept {
    return marker == JPEG_MARKER_TEM || (marker >= JPEG_MARKER_RST0 && marker <= JPEG_MARKER_RST7);
}

[[nodiscard]] constexpr bool isAppOrComMarker(Byte marker) noexcept {
    return (marker >= JPEG_MARKER_APP0 && marker <= JPEG_MARKER_APP15) || marker == JPEG_MARKER_COM;
}

using jpeg_codec::isSofMarker;

[[nodiscard]] constexpr bool isProgressiveSofMarker(Byte marker) noexcept {
    return marker == 0xC2 || marker == 0xC6 || marker == 0xCA || marker == 0xCE;
}

struct JpegMarkerAt {
    Byte marker{};
    std::size_t marker_offset{};
    std::size_t after_marker{};
};

[[nodiscard]] constexpr std::optional<JpegMarkerAt> nextJpegMarker(
    std::span<const Byte> data,
    std::size_t pos,
    std::size_t max_marker_offset = std::numeric_limits<std::size_t>::max()) noexcept {
    if (pos >= data.size() || data[pos] != JPEG_MARKER_PREFIX || pos > max_marker_offset) return std::nullopt;
    while (pos + 1 < data.size() && data[pos + 1] == JPEG_MARKER_PREFIX) {
        if (++pos > max_marker_offset) return std::nullopt;
    }
    if (pos + 1 >= data.size()) return std::nullopt;
    return JpegMarkerAt{.marker = data[pos + 1], .marker_offset = pos, .after_marker = pos + 2};
}

[[nodiscard]] constexpr std::optional<std::size_t> jpegSegmentLengthAt(
    std::span<const Byte> data,
    std::size_t length_offset) noexcept {
    if (length_offset > data.size() || data.size() - length_offset < 2) return std::nullopt;
    const std::size_t length = loadBe16At(data, length_offset);
    return length < 2 ? std::nullopt : std::optional<std::size_t>(length);
}

[[nodiscard]] constexpr std::optional<std::size_t> jpegSegmentEndAt(
    std::span<const Byte> data,
    std::size_t length_offset) noexcept {
    const auto length = jpegSegmentLengthAt(data, length_offset);
    if (!length || *length > data.size() - length_offset) return std::nullopt;
    return length_offset + *length;
}
