#include "segmentation.h"
#include "binary_io.h"
#include "embedded_layout.h"
#include "file_utils.h"
#include "signal_utils.h"

#include <algorithm>
#include <array>
#include <limits>
#include <string_view>

namespace {
constexpr std::size_t
    SOI_SIG_LENGTH          = 2,
    SEGMENT_SIG_LENGTH      = 2,
    MAX_SINGLE_SEGMENT_SIZE =
        icc_layout::PER_SEGMENT_PAYLOAD_SIZE + SOI_SIG_LENGTH + SEGMENT_SIG_LENGTH + icc_layout::SEGMENT_HEADER_LENGTH;
constexpr const char* SIZE_OVERFLOW_ERROR = "File Size Error: Segment output size overflow.";
constexpr const char* IMAGE_OVERFLOW_ERROR = "File Size Error: Embedded image size overflow.";

constexpr auto ICC_HEADER_TEMPLATE = std::to_array<Byte>({
    0xFF, 0xE2, 0x00, 0x00,
    'I','C','C','_','P','R','O','F','I','L','E',
    0x00, 0x00, 0x01
});

struct IccLayout {
    bool single_segment{false};
    std::size_t payload_size{0};
    std::size_t segments_required{0};
    std::size_t icc_data_size{0};
};

[[nodiscard]] IccLayout iccLayout(std::size_t template_size, std::size_t encrypted_size) {
    throwIf(template_size < std::max(icc_layout::INITIAL_HEADER_BYTES, icc_layout::PROFILE_DATA_SIZE),
            "Internal Error: Corrupt segment header.");

    const std::size_t single_size = checkedAdd(template_size, encrypted_size, SIZE_OVERFLOW_ERROR);
    if (single_size <= MAX_SINGLE_SEGMENT_SIZE) {
        return {.single_segment = true, .icc_data_size = single_size};
    }

    const std::size_t payload_size =
        checkedAdd(template_size - icc_layout::INITIAL_HEADER_BYTES, encrypted_size, SIZE_OVERFLOW_ERROR);
    const std::size_t segments = 1 + ((payload_size - 1) / icc_layout::PER_SEGMENT_PAYLOAD_SIZE);
    throwIf(segments > std::numeric_limits<std::uint16_t>::max(),
            "File Size Error: Segment count exceeds supported limit.");
    const std::size_t headers = checkedMul(
        segments, SEGMENT_SIG_LENGTH + icc_layout::SEGMENT_HEADER_LENGTH, SIZE_OVERFLOW_ERROR);
    return {
        .payload_size = payload_size,
        .segments_required = segments,
        .icc_data_size = checkedAdd(
            SOI_SIG_LENGTH, checkedAdd(payload_size, headers, SIZE_OVERFLOW_ERROR), SIZE_OVERFLOW_ERROR),
    };
}
} // namespace

std::size_t embeddedJpgSize(std::size_t template_size, std::size_t encrypted_size, std::size_t jpg_size) {
    return checkedAdd(iccLayout(template_size, encrypted_size).icc_data_size, jpg_size, IMAGE_OVERFLOW_ERROR);
}

bool defaultModeFirstSegmentFitsTwitter(std::size_t template_size, std::size_t encrypted_size) {
    const IccLayout layout = iccLayout(template_size, encrypted_size);
    const std::size_t first = layout.single_segment
        ? layout.icc_data_size - (SOI_SIG_LENGTH + SEGMENT_SIG_LENGTH)
        : std::min(layout.payload_size, icc_layout::PER_SEGMENT_PAYLOAD_SIZE) + icc_layout::SEGMENT_HEADER_LENGTH;
    return first <= TWITTER_FIRST_SEGMENT_LIMIT;
}

vString compatiblePlatforms(const SegmentedEmbedSummary& summary) {
    struct PlatformLimits {
        std::string_view name;
        std::size_t max_image_size;
        std::size_t max_first_segment;
        std::uint16_t max_segments;
        bool requires_progressive;
    };
    static constexpr auto PLATFORM_LIMITS = std::to_array<PlatformLimits>({
        {"X-Twitter", TWITTER_UPLOAD_SIZE_LIMIT, TWITTER_FIRST_SEGMENT_LIMIT, UINT16_MAX, true },
        {"Tumblr",    SIZE_MAX,                  65534,                       UINT16_MAX, false},
        {"Mastodon",  16  * 1024 * 1024,         SIZE_MAX,                    100,        false},
        {"Pixelfed",  15  * 1024 * 1024,         SIZE_MAX,                    UINT16_MAX, false},
        {"PostImage", 32  * 1024 * 1024,         SIZE_MAX,                    UINT16_MAX, false},
        {"ImgBB",     32  * 1024 * 1024,         SIZE_MAX,                    UINT16_MAX, false},
        {"ImgPile",   100 * 1024 * 1024,         SIZE_MAX,                    UINT16_MAX, false},
        {"Flickr",    200 * 1024 * 1024,         SIZE_MAX,                    UINT16_MAX, false},
    });

    vString platforms;
    for (const auto& p : PLATFORM_LIMITS) {
        if (summary.embedded_image_size <= p.max_image_size &&
            summary.first_segment_size <= p.max_first_segment &&
            summary.total_segments <= p.max_segments &&
            (!p.requires_progressive || summary.progressive)) {
            platforms.emplace_back(p.name);
        }
    }
    return platforms;
}

EmbeddedJpgWriter::EmbeddedJpgWriter(
    OutputFile& output,
    vBytes& segment_vec,
    std::size_t encrypted_size,
    std::span<const Byte> leading_segments,
    bool cover_progressive)
    : output_(output),
      segment_vec_(segment_vec),
      leading_segments_(leading_segments),
      encrypted_size_(encrypted_size),
      encrypted_left_(encrypted_size),
      cover_progressive_(cover_progressive) {}

void EmbeddedJpgWriter::begin() {
    throwIf(begun_, "Internal Error: Embedded image output started twice.");
    begun_ = true;

    const IccLayout layout = iccLayout(segment_vec_.size(), encrypted_size_);
    single_segment_ = layout.single_segment;

    if (single_segment_) {
        const std::size_t segment_size = layout.icc_data_size - (SOI_SIG_LENGTH + SEGMENT_SIG_LENGTH);
        updateValue(segment_vec_, icc_layout::SEGMENT_HEADER_SIZE_INDEX, segment_size);
        updateValue(segment_vec_, icc_layout::PROFILE_SIZE_INDEX, segment_size - icc_layout::PROFILE_SIZE_DIFF);
        updateValue(segment_vec_, icc_layout::ENCRYPTED_FILE_SIZE_INDEX,
                    layout.icc_data_size - icc_layout::PROFILE_DATA_SIZE, 4);
        summary_ = {
            .embedded_image_size = layout.icc_data_size,
            .first_segment_size = static_cast<std::uint16_t>(segment_size),
            .total_segments = 0,
            .progressive = cover_progressive_,
        };
    } else {
        payload_left_ = layout.payload_size;
        segments_required_ = layout.segments_required;
        updateValue(segment_vec_, icc_layout::TEMPLATE_TOTAL_SEGMENTS_INDEX, segments_required_);
        updateValue(segment_vec_, icc_layout::ENCRYPTED_FILE_SIZE_INDEX,
                    layout.icc_data_size - icc_layout::PROFILE_DATA_SIZE, 4);
        summary_ = {
            .embedded_image_size = layout.icc_data_size,
            .first_segment_size = static_cast<std::uint16_t>(
                std::min(payload_left_, icc_layout::PER_SEGMENT_PAYLOAD_SIZE) + icc_layout::SEGMENT_HEADER_LENGTH),
            .total_segments = static_cast<std::uint16_t>(segments_required_),
            .progressive = cover_progressive_,
        };
    }

    const std::span<const Byte> tpl(segment_vec_);
    output_.write(tpl.first(SOI_SIG_LENGTH), WRITE_COMPLETE_ERROR);
    output_.write(leading_segments_, WRITE_COMPLETE_ERROR);
    if (single_segment_) {
        output_.write(tpl.subspan(SOI_SIG_LENGTH), WRITE_COMPLETE_ERROR);
    } else {
        appendPayload(tpl.subspan(icc_layout::INITIAL_HEADER_BYTES));
    }
}

void EmbeddedJpgWriter::appendPayload(std::span<const Byte> bytes) {
    while (!bytes.empty()) {
        if (segment_room_ == 0) {
            throwIf(payload_left_ == 0 || segment_index_ >= segments_required_,
                    "Read Error: Encrypted payload is longer than expected.");
            throwIfSignalCancellationRequested();
            ++segment_index_;
            segment_room_ = std::min(payload_left_, icc_layout::PER_SEGMENT_PAYLOAD_SIZE);
            auto header = ICC_HEADER_TEMPLATE;
            const auto seg_len = static_cast<std::uint16_t>(segment_room_ + icc_layout::SEGMENT_HEADER_LENGTH);
            header[2] = static_cast<Byte>(seg_len >> 8U);
            header[3] = static_cast<Byte>(seg_len & 0xFFU);
            header[15] = static_cast<Byte>(segment_index_ >> 8U);
            header[16] = static_cast<Byte>(segment_index_ & 0xFFU);
            output_.write(header, WRITE_COMPLETE_ERROR);
        }
        const std::size_t take = std::min(bytes.size(), segment_room_);
        output_.write(bytes.first(take), WRITE_COMPLETE_ERROR);
        bytes = bytes.subspan(take);
        segment_room_ -= take;
        payload_left_ -= take;
    }
}

void EmbeddedJpgWriter::appendEncrypted(std::span<const Byte> bytes) {
    throwIf(!begun_, "Internal Error: Embedded image output not started.");
    throwIf(bytes.size() > encrypted_left_, "Read Error: Encrypted payload is longer than expected.");
    encrypted_left_ -= bytes.size();
    if (single_segment_) output_.write(bytes, WRITE_COMPLETE_ERROR);
    else appendPayload(bytes);
}

SegmentedEmbedSummary EmbeddedJpgWriter::finish(std::span<const Byte> jpg_vec) {
    throwIf(!begun_, "Internal Error: Embedded image output not started.");
    throwIf(encrypted_left_ != 0 || payload_left_ != 0 || segment_room_ != 0,
            "Read Error: Encrypted payload size mismatch.");
    output_.write(jpg_vec, WRITE_COMPLETE_ERROR);
    SegmentedEmbedSummary summary = summary_;
    summary.embedded_image_size = checkedAdd(
        summary.embedded_image_size,
        checkedAdd(leading_segments_.size(), jpg_vec.size(), IMAGE_OVERFLOW_ERROR),
        IMAGE_OVERFLOW_ERROR);
    return summary;
}
