#pragma once

// Raw JPEG marker classification and segment-header parsing shared by
// embedded_layout.h, jpeg_utils.cpp, encryption.cpp, and recover_extract.cpp.

#include "common.h"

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
    JPEG_MARKER_APP13   = 0xED,
    JPEG_MARKER_APP14   = 0xEE,
    JPEG_MARKER_APP15   = 0xEF,
    JPEG_MARKER_COM     = 0xFE;

[[nodiscard]] constexpr bool hasJpegSoi(std::span<const Byte> data) noexcept {
    return data.size() >= 2 && data[0] == JPEG_MARKER_PREFIX && data[1] == JPEG_MARKER_SOI;
}

[[nodiscard]] constexpr bool isSoiOrEoiMarker(Byte marker) noexcept {
    return marker == JPEG_MARKER_SOI || marker == JPEG_MARKER_EOI;
}

// TEM and RST0..7: no length field, and libjpeg skips them between header
// segments. SOI and EOI are excluded because a stray SOI or an EOI before any
// scan makes libjpeg refuse the header.
[[nodiscard]] constexpr bool markerHasNoLength(Byte marker) noexcept {
    return marker == JPEG_MARKER_TEM || (marker >= JPEG_MARKER_RST0 && marker <= JPEG_MARKER_RST7);
}

[[nodiscard]] constexpr bool isAppOrComMarker(Byte marker) noexcept {
    return (marker >= JPEG_MARKER_APP0 && marker <= JPEG_MARKER_APP15) || marker == JPEG_MARKER_COM;
}

[[nodiscard]] constexpr bool isSofMarker(Byte marker) noexcept {
    // SOF0..SOF15 minus DHT(0xC4), JPG(0xC8), DAC(0xCC)
    return marker >= 0xC0 && marker <= 0xCF &&
           marker != 0xC4 && marker != 0xC8 && marker != 0xCC;
}

[[nodiscard]] constexpr bool isProgressiveSofMarker(Byte marker) noexcept {
    // SOF2/6/10/14 are the progressive frame types.
    return marker == 0xC2 || marker == 0xC6 || marker == 0xCA || marker == 0xCE;
}

struct JpegMarkerAt {
    Byte marker{};
    std::size_t marker_offset{};
    std::size_t after_marker{};
};

// Reads the marker beginning at `pos`, requiring a 0xFF prefix and skipping
// arbitrary 0xFF fill bytes while keeping `marker_offset <= max_marker_offset`.
// `marker_offset` points at the last 0xFF before the marker code; `after_marker`
// points at the first byte past the marker code (the length field for segmented
// markers).
[[nodiscard]] constexpr std::optional<JpegMarkerAt> nextJpegMarker(
    std::span<const Byte> data,
    std::size_t pos,
    std::size_t max_marker_offset = std::numeric_limits<std::size_t>::max()) noexcept {
    if (pos >= data.size() || data[pos] != JPEG_MARKER_PREFIX || pos > max_marker_offset) {
        return std::nullopt;
    }
    while (pos + 1 < data.size() && data[pos + 1] == JPEG_MARKER_PREFIX) {
        ++pos;
        if (pos > max_marker_offset) return std::nullopt;
    }
    if (pos + 1 >= data.size()) return std::nullopt;
    return JpegMarkerAt{
        .marker = data[pos + 1],
        .marker_offset = pos,
        .after_marker = pos + 2,
    };
}

// Reads a 16-bit big-endian JPEG segment length at `length_offset` and checks
// the JPEG minimum (>= 2, counting the length field itself), without requiring
// the full segment payload to lie inside `data` (used for prefix probes).
[[nodiscard]] constexpr std::optional<std::size_t> jpegSegmentLengthAt(
    std::span<const Byte> data,
    std::size_t length_offset) noexcept {
    if (length_offset > data.size() || data.size() - length_offset < 2) return std::nullopt;
    const std::size_t length = loadBe16At(data, length_offset);
    if (length < 2) return std::nullopt;
    return length;
}

// Exclusive end offset of a JPEG segment whose 2-byte big-endian length field
// sits at `length_offset`, requiring the full segment to fit inside `data`.
[[nodiscard]] constexpr std::optional<std::size_t> jpegSegmentEndAt(
    std::span<const Byte> data,
    std::size_t length_offset) noexcept {
    const auto length = jpegSegmentLengthAt(data, length_offset);
    if (!length || *length > data.size() - length_offset) return std::nullopt;
    return length_offset + *length;
}

// Exclusive end offset of a framed `FF <expected_marker> LL LL ...` segment
// starting at `marker_offset` and lying wholly inside `data`.
[[nodiscard]] constexpr std::optional<std::size_t> framedJpegSegmentEnd(
    std::span<const Byte> data,
    std::size_t marker_offset,
    Byte expected_marker) noexcept {
    if (marker_offset > data.size() ||
        data.size() - marker_offset < 4 ||
        data[marker_offset] != JPEG_MARKER_PREFIX ||
        data[marker_offset + 1] != expected_marker) {
        return std::nullopt;
    }
    return jpegSegmentEndAt(data, marker_offset + 2);
}
