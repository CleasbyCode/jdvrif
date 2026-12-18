#include "encryption.h"
#include "encryption_internal.h"
#include "base64.h"
#include "binary_io.h"
#include "embedded_layout.h"
#include "file_utils.h"
#include "template_assets.h"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <span>

namespace {

constexpr auto XMP_FOOTER = std::to_array<Byte>({
    0x3C, 0x2F, 0x72, 0x64, 0x66, 0x3A, 0x6C, 0x69, 0x3E, 0x3C, 0x2F, 0x72, 0x64, 0x66, 0x3A, 0x53,
    0x65, 0x71, 0x3E, 0x3C, 0x2F, 0x64, 0x63, 0x3A, 0x63, 0x72, 0x65, 0x61, 0x74, 0x6F, 0x72, 0x3E,
    0x3C, 0x2F, 0x72, 0x64, 0x66, 0x3A, 0x44, 0x65, 0x73, 0x63, 0x72, 0x69, 0x70, 0x74, 0x69, 0x6F,
    0x6E, 0x3E, 0x3C, 0x2F, 0x72, 0x64, 0x66, 0x3A, 0x52, 0x44, 0x46, 0x3E, 0x3C, 0x2F, 0x78, 0x3A,
    0x78, 0x6D, 0x70, 0x6D, 0x65, 0x74, 0x61, 0x3E, 0x0A, 0x3C, 0x3F, 0x78, 0x70, 0x61, 0x63, 0x6B,
    0x65, 0x74, 0x20, 0x65, 0x6E, 0x64, 0x3D, 0x22, 0x77, 0x22, 0x3F, 0x3E
});
static_assert(XMP_FOOTER.size() == bluesky_layout::XMP_FOOTER_SIZE);

constexpr std::size_t FIRST_MARKER_BYTES_SIZE = 4;
constexpr std::size_t SEGMENT_MARKER_BYTES_SIZE = 2;
constexpr std::size_t DATASET_MARKER_BYTES_SIZE = bluesky_layout::DATASET_MARKER_BASE.size() + 2;
constexpr std::size_t VALUE_BYTE_LENGTH = 4;

constexpr const char* SIZE_OVERFLOW_ERROR = "File Size Error: Bluesky segment size overflow.";

[[nodiscard]] vBytes makePhotoshopSegmentTemplate() {
    std::span<const Byte> template_bytes = photoshopSegmentTemplateBytes();
    throwIf(
        template_bytes.size() != bluesky_layout::PHOTOSHOP_DEFAULT_SIZE,
        "Internal Error: Corrupt Bluesky Photoshop segment template.");
    return copyTemplateBytes(template_bytes);
}

[[nodiscard]] vBytes makeXmpSegmentTemplate() {
    std::span<const Byte> template_bytes = xmpSegmentTemplateBytes();
    throwIf(
        template_bytes.empty() || template_bytes.size() > bluesky_layout::XMP_SEGMENT_SIZE_LIMIT,
        "Internal Error: Corrupt Bluesky XMP segment template.");
    return copyTemplateBytes(template_bytes);
}

void appendBytes(vBytes& output, std::span<const Byte> bytes) {
    appendBytesChecked(output, bytes, SIZE_OVERFLOW_ERROR);
}

// The Photoshop segment as built: template, first dataset, then a marker and
// the second dataset when there is one.
[[nodiscard]] std::size_t photoshopSegmentSize(const BlueskySegmentSplit& split) {
    std::size_t size = checkedAdd(photoshopSegmentTemplateBytes().size(), split.first_dataset, SIZE_OVERFLOW_ERROR);
    if (split.second_dataset != 0) {
        size = checkedAdd(
            checkedAdd(size, DATASET_MARKER_BYTES_SIZE, SIZE_OVERFLOW_ERROR),
            split.second_dataset,
            SIZE_OVERFLOW_ERROR);
    }
    return size;
}

// The XMP segment as built: template, the overflow in base64, footer.
[[nodiscard]] std::size_t xmpSegmentSize(const BlueskySegmentSplit& split) {
    return checkedAdd(
        checkedAdd(xmpSegmentTemplateBytes().size(), base64EncodedSize(split.xmp), SIZE_OVERFLOW_ERROR),
        XMP_FOOTER.size(),
        SIZE_OVERFLOW_ERROR);
}

[[nodiscard]] std::size_t blueskySegmentOutputSize(std::size_t template_size, const BlueskySegmentSplit& split) {
    std::size_t size = checkedAdd(template_size, split.exif, SIZE_OVERFLOW_ERROR);
    if (split.usesPhotoshop()) size = checkedAdd(size, photoshopSegmentSize(split), SIZE_OVERFLOW_ERROR);
    if (split.usesXmp()) size = checkedAdd(size, xmpSegmentSize(split), SIZE_OVERFLOW_ERROR);
    return size;
}

void insertExifPayload(vBytes& segment_vec, std::span<const Byte> exif_payload) {
    segment_vec.insert(
        segment_vec.begin() + static_cast<std::ptrdiff_t>(bluesky_layout::EXIF_SEGMENT_DATA_INSERT_INDEX),
        exif_payload.begin(),
        exif_payload.end());
}

void appendDatasetMarker(vBytes& pshop_vec, std::size_t dataset_size) {
    throwIf(dataset_size > std::numeric_limits<std::uint16_t>::max(), SIZE_OVERFLOW_ERROR);
    appendBytes(pshop_vec, bluesky_layout::DATASET_MARKER_BASE);
    appendBytes(pshop_vec, storeBe16(static_cast<std::uint16_t>(dataset_size)));
}

// The ciphertext past the EXIF share: the Photoshop datasets, then (when
// there is more) the XMP overflow, appended XMP first, then Photoshop.
// `overflow` is exactly what the split puts in those segments.
void appendOverflowPayloadSegments(
    vBytes& segment_vec,
    std::span<const Byte> overflow,
    const BlueskySegmentSplit& split) {

    if (split.usesXmp()) {
        vBytes xmp_vec = makeXmpSegmentTemplate();
        WipeBytesGuard xmp_wipe{xmp_vec};
        xmp_vec.reserve(xmpSegmentSize(split));
        binaryToBase64(overflow.subspan(split.first_dataset + split.second_dataset), xmp_vec);
        appendBytes(xmp_vec, XMP_FOOTER);
        updateValue(xmp_vec, bluesky_layout::SEGMENT_SIZE_INDEX, xmp_vec.size() - SEGMENT_MARKER_BYTES_SIZE);
        appendBytes(segment_vec, xmp_vec);
    }

    vBytes pshop_vec = makePhotoshopSegmentTemplate();
    WipeBytesGuard pshop_wipe{pshop_vec};
    pshop_vec.reserve(photoshopSegmentSize(split));
    updateValue(pshop_vec, bluesky_layout::FIRST_DATASET_SIZE_INDEX, split.first_dataset);
    appendBytes(pshop_vec, overflow.first(split.first_dataset));
    if (split.second_dataset != 0) {
        appendDatasetMarker(pshop_vec, split.second_dataset);
        appendBytes(pshop_vec, overflow.subspan(split.first_dataset, split.second_dataset));
    }
    const std::size_t pshop_segment_data_size = pshop_vec.size() - SEGMENT_MARKER_BYTES_SIZE;
    updateValue(pshop_vec, bluesky_layout::SEGMENT_SIZE_INDEX, pshop_segment_data_size);
    updateValue(
        pshop_vec,
        bluesky_layout::BIM_SECTION_SIZE_INDEX,
        pshop_segment_data_size - bluesky_layout::BIM_SECTION_SIZE_DIFF);
    appendBytes(segment_vec, pshop_vec);
}

} // namespace

std::size_t blueskyEmbeddedSegmentsSize(std::size_t template_size, std::size_t encrypted_size) {
    return blueskySegmentOutputSize(template_size, blueskySegmentSplit(encrypted_size));
}

void buildBlueskySegments(
    vBytes& segment_vec,
    const vBytes& data_vec,
    const BlueskyCoverExifInfo& cover_exif) {
    static_assert(bluesky_layout::EXIF_SEGMENT_DATA_INSERT_INDEX >= bluesky_layout::TIFF_HEADER_OFFSET);
    static_assert(
        bluesky_layout::EXIF_SEGMENT_DATA_INSERT_INDEX + bluesky_layout::EXIF_TRAILING_ARTIST_BYTES ==
        bluesky_layout::EXIF_TEMPLATE_BYTES);
    throwIf(
        cover_exif.width == 0 || cover_exif.height == 0,
        "Internal Error: Invalid Bluesky cover dimensions.");
    throwIf(segment_vec.size() < FIRST_MARKER_BYTES_SIZE ||
        bluesky_layout::EXIF_SEGMENT_DATA_INSERT_INDEX + bluesky_layout::EXIF_TRAILING_ARTIST_BYTES > segment_vec.size() ||
        segment_vec.back() != Byte{0},
        "Internal Error: Corrupt Bluesky segment template.");
    requireSpanRange(
        segment_vec,
        bluesky_layout::COMPRESSED_FILE_SIZE_INDEX,
        VALUE_BYTE_LENGTH,
        "Internal Error: Corrupt Bluesky metadata index.");
    requireSpanRange(
        segment_vec,
        bluesky_layout::EXIF_SEGMENT_SIZE_INDEX,
        2,
        "Internal Error: Corrupt Bluesky metadata index.");
    requireSpanRange(
        segment_vec,
        bluesky_layout::XRESOLUTION_OFFSET_INDEX,
        VALUE_BYTE_LENGTH,
        "Internal Error: Corrupt Bluesky metadata index.");
    requireSpanRange(
        segment_vec,
        bluesky_layout::YRESOLUTION_OFFSET_INDEX,
        VALUE_BYTE_LENGTH,
        "Internal Error: Corrupt Bluesky metadata index.");
    requireSpanRange(
        segment_vec,
        bluesky_layout::ARTIST_FIELD_SIZE_INDEX,
        VALUE_BYTE_LENGTH,
        "Internal Error: Corrupt Bluesky metadata index.");
    requireSpanRange(
        segment_vec,
        bluesky_layout::EXIF_IFD_OFFSET_INDEX,
        VALUE_BYTE_LENGTH,
        "Internal Error: Corrupt Bluesky metadata index.");
    requireSpanRange(
        segment_vec,
        bluesky_layout::EXIF_COMPONENTS_CONFIG_INDEX,
        cover_exif.components_configuration.size(),
        "Internal Error: Corrupt Bluesky metadata index.");
    requireSpanRange(
        segment_vec,
        bluesky_layout::EXIF_IMAGE_WIDTH_INDEX,
        VALUE_BYTE_LENGTH,
        "Internal Error: Corrupt Bluesky metadata index.");
    requireSpanRange(
        segment_vec,
        bluesky_layout::EXIF_IMAGE_HEIGHT_INDEX,
        VALUE_BYTE_LENGTH,
        "Internal Error: Corrupt Bluesky metadata index.");

    const std::size_t encrypted_vec_size = data_vec.size();
    const BlueskySegmentSplit split = blueskySegmentSplit(encrypted_vec_size);
    // Refuse before touching segment_vec: the XMP segment's final size is
    // known exactly from the split. (conceal checks the cap first; this
    // keeps the packer safe on its own.)
    throwIf(
        split.usesXmp() && xmpSegmentSize(split) > bluesky_layout::XMP_SEGMENT_SIZE_LIMIT,
        "File Size Error: Data file exceeds segment size limit for Bluesky.");
    const std::size_t segment_vec_data_size = segment_vec.size() - FIRST_MARKER_BYTES_SIZE;
    const std::size_t exif_payload_size = split.exif;
    const std::size_t exif_segment_data_size = checkedAdd(
        exif_payload_size,
        segment_vec_data_size,
        SIZE_OVERFLOW_ERROR);
    throwIf(
        exif_segment_data_size < bluesky_layout::ARTIST_FIELD_SIZE_DIFF,
        "Internal Error: Corrupt Bluesky segment size.");
    const std::size_t artist_field_size = exif_segment_data_size - bluesky_layout::ARTIST_FIELD_SIZE_DIFF;
    segment_vec.reserve(blueskySegmentOutputSize(segment_vec.size(), split));

    // XResolution, YResolution, and the 5-entry ExifIFD sit ahead of Artist
    // (and ahead of EXIF_SEGMENT_DATA_INSERT_INDEX), so their TIFF offsets stay
    // fixed while Artist expands to cover the inserted ciphertext plus the
    // NUL-terminated trailing Artist bytes.
    updateValue(segment_vec, bluesky_layout::COMPRESSED_FILE_SIZE_INDEX, encrypted_vec_size, VALUE_BYTE_LENGTH);
    updateValue(segment_vec, bluesky_layout::XRESOLUTION_OFFSET_INDEX, bluesky_layout::XRESOLUTION_TIFF_OFFSET, VALUE_BYTE_LENGTH);
    updateValue(segment_vec, bluesky_layout::YRESOLUTION_OFFSET_INDEX, bluesky_layout::YRESOLUTION_TIFF_OFFSET, VALUE_BYTE_LENGTH);
    updateValue(segment_vec, bluesky_layout::ARTIST_FIELD_SIZE_INDEX, artist_field_size, VALUE_BYTE_LENGTH);
    updateValue(segment_vec, bluesky_layout::EXIF_IFD_OFFSET_INDEX, bluesky_layout::EXIF_IFD_TIFF_OFFSET, VALUE_BYTE_LENGTH);
    std::copy(
        cover_exif.components_configuration.begin(),
        cover_exif.components_configuration.end(),
        segment_vec.begin() + static_cast<std::ptrdiff_t>(bluesky_layout::EXIF_COMPONENTS_CONFIG_INDEX));
    updateValue(segment_vec, bluesky_layout::EXIF_IMAGE_WIDTH_INDEX, cover_exif.width, VALUE_BYTE_LENGTH);
    updateValue(segment_vec, bluesky_layout::EXIF_IMAGE_HEIGHT_INDEX, cover_exif.height, VALUE_BYTE_LENGTH);
    updateValue(segment_vec, bluesky_layout::EXIF_SEGMENT_SIZE_INDEX, exif_segment_data_size);
    const std::span<const Byte> payload(data_vec);
    insertExifPayload(segment_vec, payload.first(exif_payload_size));

    if (!split.usesPhotoshop()) return;
    appendOverflowPayloadSegments(segment_vec, payload.subspan(exif_payload_size), split);
}
