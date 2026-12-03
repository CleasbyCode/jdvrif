#pragma once

#include "common.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>

struct EmbeddedCipherLayout {
    std::size_t template_kdf_metadata_index{};
    std::size_t embedded_kdf_metadata_index{};
    std::size_t file_size_index{};
    std::size_t encrypted_payload_start_index{};
};

// The default template is DEFAULT_METADATA_PREFIX_BYTES long, ciphertext
// after it. Conceal indexes it from its start (`TEMPLATE_*` offsets); recovery
// indexes from a base DEFAULT_TEMPLATE_BASE_OFFSET bytes later (`EMBEDDED_*`
// and the other read-side offsets), since leading segments may shift it.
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
    PROFILE_HEADER_INSERT_INDEX = 0xFCB0,
    PROFILE_HEADER_LENGTH = 18,
    PER_SEGMENT_PAYLOAD_SIZE = 65519,
    PER_SEGMENT_STRIDE = 65537,
    PROFILE_DATA_SIZE = 851,
    PROFILE_SIZE_DIFF = 16,
    SEGMENT_HEADER_LENGTH = 16,
    INITIAL_HEADER_BYTES = 20;
} // namespace icc_layout

inline constexpr EmbeddedCipherLayout ICC_CIPHER_LAYOUT{
    .template_kdf_metadata_index = 0x313,
    .embedded_kdf_metadata_index = 0x313 - DEFAULT_TEMPLATE_BASE_OFFSET,
    .file_size_index = icc_layout::ENCRYPTED_FILE_SIZE_INDEX - DEFAULT_TEMPLATE_BASE_OFFSET,
    .encrypted_payload_start_index = DEFAULT_METADATA_PREFIX_BYTES - DEFAULT_TEMPLATE_BASE_OFFSET
};

namespace bluesky_layout {
inline constexpr std::size_t
    EXIF_SEGMENT_DATA_SIZE_LIMIT = 65027,
    COMPRESSED_FILE_SIZE_INDEX = 0x1CD,
    EXIF_SEGMENT_DATA_INSERT_INDEX = 0x1D1,
    EXIF_SEGMENT_SIZE_INDEX = 0x04,
    ARTIST_FIELD_SIZE_INDEX = 0x4A,
    ARTIST_FIELD_SIZE_DIFF = 140,
    FIRST_DATASET_SIZE_INDEX = 0x21,
    FIRST_DATASET_SIZE_LIMIT = 32767,
    LAST_DATASET_SIZE_LIMIT = 32730,
    XMP_SEGMENT_SIZE_LIMIT = 60033,
    XMP_FOOTER_SIZE = 92,
    PHOTOSHOP_DEFAULT_SIZE = 35,
    SEGMENT_SIZE_INDEX = 0x02,
    BIM_SECTION_SIZE_INDEX = 0x1C,
    BIM_SECTION_SIZE_DIFF = 28,
    DATASET_MAX_SIZE = 32800,
    PSHOP_SEGMENT_SIZE_INDEX_DIFF = 7,
    FIRST_DATASET_SIZE_INDEX_DIFF = 24,
    DATASET_FILE_INDEX_DIFF = 2,
    SECOND_DATASET_SIZE_INDEX_DIFF = 3;
inline constexpr Byte BASE64_END_SIG = 0x3C;
} // namespace bluesky_layout

// The Bluesky template is read where it is written, at file offset 0.
inline constexpr EmbeddedCipherLayout BLUESKY_CIPHER_LAYOUT{
    .template_kdf_metadata_index = 0x18D,
    .embedded_kdf_metadata_index = 0x18D,
    .file_size_index = bluesky_layout::COMPRESSED_FILE_SIZE_INDEX,
    .encrypted_payload_start_index = bluesky_layout::EXIF_SEGMENT_DATA_INSERT_INDEX
};

inline constexpr auto JDVRIF_SIGNATURE = std::to_array<Byte>({0xB4, 0x6A, 0x3E, 0xEA, 0x5E, 0x9D, 0xF9});
inline constexpr auto ICC_PROFILE_SIGNATURE = std::to_array<Byte>({0x6D, 0x6E, 0x74, 0x72, 0x52, 0x47, 0x42});
inline constexpr auto JPEG_APP2_MARKER = std::to_array<Byte>({0xFF, 0xE2});
inline constexpr auto JPEG_EXIF_MARKER = std::to_array<Byte>({0xFF, 0xE1});
inline constexpr auto BLUESKY_PHOTOSHOP_SIGNATURE = std::to_array<Byte>({0x73, 0x68, 0x6F, 0x70, 0x20, 0x33, 0x2E});
inline constexpr auto BLUESKY_XMP_CREATOR_SIGNATURE = std::to_array<Byte>({0x3C, 0x72, 0x64, 0x66, 0x3A, 0x6C, 0x69});
inline constexpr std::size_t ICC_PROFILE_SIGNATURE_OFFSET = 8;
inline constexpr std::size_t JDVRIF_TO_ICC_SIGNATURE_OFFSET = 811;
inline constexpr std::size_t DEFAULT_ICC_SIGNATURE_INDEX_ABS =
    DEFAULT_TEMPLATE_BASE_OFFSET + ICC_PROFILE_SIGNATURE_OFFSET;
inline constexpr std::size_t DEFAULT_JDVRIF_SIGNATURE_INDEX_ABS =
    DEFAULT_TEMPLATE_BASE_OFFSET + JDVRIF_TO_ICC_SIGNATURE_OFFSET + ICC_PROFILE_SIGNATURE_OFFSET;

// conceal writes the default template at file offset 0, but an upload pipeline
// may put its own segments in front of it (X-Twitter adds a JFIF APP0) while
// keeping the rest of the file byte-for-byte. recover therefore walks leading
// APPn/COM segments, up to these bounds, to the first APP2, which must be
// jdvrif's ICC profile. Every later read is relative to where it was found.
inline constexpr std::size_t MAX_LEADING_SEGMENT_BYTES = 64 * 1024;
inline constexpr std::size_t MAX_LEADING_SEGMENTS = 16;
inline constexpr std::size_t DEFAULT_SIGNATURE_PREFIX_BYTES =
    MAX_LEADING_SEGMENT_BYTES + DEFAULT_JDVRIF_SIGNATURE_INDEX_ABS + JDVRIF_SIGNATURE.size();

// Returns the absolute index of the ICC profile signature of a default-mode
// image, or nullopt. `prefix` holds the file's first bytes from offset 0.
[[nodiscard]] inline std::optional<std::size_t> findDefaultIccSignatureIndex(std::span<const Byte> prefix) noexcept {
    const auto has_at = [prefix](std::size_t at, std::span<const Byte> sig) {
        return at <= prefix.size() && sig.size() <= prefix.size() - at &&
               std::equal(sig.begin(), sig.end(), prefix.begin() + static_cast<std::ptrdiff_t>(at));
    };
    if (prefix.size() < 2 || prefix[0] != 0xFF || prefix[1] != 0xD8) return std::nullopt;

    std::size_t pos = 2;
    for (std::size_t skipped = 0; skipped <= MAX_LEADING_SEGMENTS; ++skipped) {
        if (pos >= prefix.size() || prefix[pos] != 0xFF) return std::nullopt;
        // JPEG permits arbitrary 0xFF fill bytes ahead of any marker code; the
        // segment header starts at the last 0xFF before the code byte.
        while (pos + 1 < prefix.size() && prefix[pos + 1] == 0xFF) {
            ++pos;
            if (pos - 2 > MAX_LEADING_SEGMENT_BYTES) return std::nullopt;
        }
        if (prefix.size() - pos < 4) return std::nullopt;
        if (pos - 2 > MAX_LEADING_SEGMENT_BYTES) return std::nullopt;
        const Byte marker = prefix[pos + 1];
        const bool skippable = (marker >= 0xE0 && marker <= 0xEF) || marker == 0xFE;
        if (!skippable) return std::nullopt;
        const std::size_t length = loadBe16At(prefix, pos + 2);
        if (length < 2) return std::nullopt;
        if (marker == 0xE2) {
            const std::size_t base = pos - 2 + DEFAULT_TEMPLATE_BASE_OFFSET;
            const std::size_t icc_index = base + ICC_PROFILE_SIGNATURE_OFFSET;
            const std::size_t min_template_end =
                icc_index + JDVRIF_TO_ICC_SIGNATURE_OFFSET + JDVRIF_SIGNATURE.size();
            const bool signed_template =
                2 + length >= min_template_end - pos &&
                has_at(icc_index, ICC_PROFILE_SIGNATURE) &&
                has_at(icc_index + JDVRIF_TO_ICC_SIGNATURE_OFFSET, JDVRIF_SIGNATURE);
            if (signed_template) return icc_index;
        }
        pos += 2 + length;
    }
    return std::nullopt;
}
// Where the Bluesky EXIF template (also written at file offset 0) carries the
// jdvrif signature. conceal checks the template against this.
inline constexpr std::size_t BLUESKY_JDVRIF_SIGNATURE_INDEX_ABS = 453;
static_assert(BLUESKY_JDVRIF_SIGNATURE_INDEX_ABS + JDVRIF_SIGNATURE.size() <=
              BLUESKY_CIPHER_LAYOUT.encrypted_payload_start_index);

[[nodiscard]] constexpr const EmbeddedCipherLayout& embeddedCipherLayout(bool is_bluesky_file) noexcept {
    return is_bluesky_file ? BLUESKY_CIPHER_LAYOUT : ICC_CIPHER_LAYOUT;
}

[[nodiscard]] constexpr std::optional<std::size_t> iccTrailingMarkerIndex(std::uint16_t total_profile_header_segments) noexcept {
    if (total_profile_header_segments == 0) return std::nullopt;

    const std::size_t segment_count = static_cast<std::size_t>(total_profile_header_segments) - 1;
    if (segment_count > std::numeric_limits<std::size_t>::max() / icc_layout::PER_SEGMENT_STRIDE) {
        return std::nullopt;
    }

    constexpr std::size_t MARKER_BACK_OFFSET = 0x16;
    const std::size_t marker_offset = segment_count * icc_layout::PER_SEGMENT_STRIDE;
    if (marker_offset < MARKER_BACK_OFFSET) return std::nullopt;
    return marker_offset - MARKER_BACK_OFFSET;
}
