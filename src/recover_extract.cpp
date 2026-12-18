#include "recover_modes.h"
#include "base64.h"
#include "embedded_layout.h"
#include "encryption_internal.h"
#include "file_utils.h"
#include "jpeg_markers.h"

#include <algorithm>
#include <array>
#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>


namespace {
constexpr const char* PAYLOAD_READ_ERROR = "Read Error: Failed while extracting encrypted payload.";

[[nodiscard]] std::uint16_t preadU16At(int fd, std::size_t offset, std::string_view error_message) {
    std::array<Byte, 2> bytes{};
    preadExactFromFd(fd, bytes, offset, error_message);
    return loadBe16(bytes);
}

[[nodiscard]] std::optional<std::size_t> findBytes(std::span<const Byte> haystack, std::span<const Byte> needle) {
    if (needle.empty() || haystack.size() < needle.size()) return std::nullopt;
    const auto match = std::ranges::search(haystack, needle);
    if (match.empty()) return std::nullopt;
    return static_cast<std::size_t>(match.begin() - haystack.begin());
}

void requireFileRange(std::size_t file_size, std::size_t offset, std::size_t length, const char* error_message) {
    throwIf(offset > file_size || length > file_size - offset, error_message);
}

// Every signature this file looks for sits in a small window just past the
// EXIF payload (see BlueskyCiphertextExtractor), so read the window [begin, end)
// in one go and search it in memory.
[[nodiscard]] std::optional<std::size_t> findSignatureInRange(
    int fd, std::span<const Byte> sig, std::size_t begin, std::size_t end) {
    if (end <= begin) return std::nullopt;
    vBytes window(end - begin);
    WipeBytesGuard window_wipe{window};
    preadExactFromFd(fd, window, begin, "Read Error: Failed while scanning image file.");
    if (auto pos = findBytes(window, sig)) return begin + *pos;
    return std::nullopt;
}

// Appends exactly expected_decoded_size bytes to output, or throws.
void decodeBase64UntilDelimiterAppending(
    int in_fd,
    std::size_t offset,
    Byte delimiter,
    std::size_t max_bytes,
    std::size_t expected_decoded_size,
    vBytes& output,
    const char* corrupt_error) {

    throwIf(expected_decoded_size == 0 || max_bytes == 0, corrupt_error);

    const std::size_t encoded_size = checkedMul(checkedAdd(expected_decoded_size, 2, corrupt_error) / 3, 4, corrupt_error);
    throwIf(checkedAdd(encoded_size, 1, corrupt_error) > max_bytes, corrupt_error);

    vBytes encoded(encoded_size);
    WipeBytesGuard encoded_wipe{encoded};
    preadExactFromFd(in_fd, std::span<Byte>(encoded), offset,
               "Read Error: Failed while scanning XMP payload.");

    std::array<Byte, 1> delimiter_byte{};
    preadExactFromFd(in_fd, std::span<Byte>(delimiter_byte), offset + encoded_size, corrupt_error);
    throwIf(delimiter_byte[0] != delimiter, corrupt_error);

    const std::size_t before = output.size();
    try {
        appendBase64AsBinary(std::span<const Byte>(encoded), output);
    } catch (const std::exception&) {
        throw std::runtime_error(corrupt_error);
    }

    throwIf(output.size() - before != expected_decoded_size, corrupt_error);
}

void validateDefaultCiphertextRange(std::size_t image_size, std::size_t base_offset, std::size_t embedded_file_size) {
    throwIf(base_offset > image_size ||
        ICC_CIPHER_LAYOUT.encrypted_payload_start_index > image_size - base_offset,
        CORRUPT_FILE_ERROR);

    const std::size_t payload_start = base_offset + ICC_CIPHER_LAYOUT.encrypted_payload_start_index;
    throwIf(embedded_file_size > image_size - payload_start, CORRUPT_FILE_ERROR);
}

void validateIccTrailingMarker(
    int in_fd,
    std::size_t image_size,
    std::size_t base_offset,
    std::uint16_t total_profile_header_segments) {

    if (total_profile_header_segments == 0) return;

    const auto marker_index = iccTrailingMarkerIndex(total_profile_header_segments);
    throwIf(!marker_index, CORRUPT_FILE_ERROR);
    throwIf(
        *marker_index > image_size - base_offset || image_size - base_offset - *marker_index < 2,
        CORRUPT_FILE_ERROR);

    std::array<Byte, 2> marker{};
    preadExactFromFd(in_fd, marker, base_offset + *marker_index,
               "File Extraction Error: Missing segments detected. Embedded data file is corrupt!");
    throwIf(
        !std::equal(JPEG_APP2_MARKER.begin(), JPEG_APP2_MARKER.end(), marker.begin()),
        "File Extraction Error: Missing segments detected. Embedded data file is corrupt!");
}

// Where the ciphertext sits in the image: one run per stretch between ICC
// profile headers, in order.
struct FileRun {
    std::size_t offset;
    std::size_t length;
};

[[nodiscard]] std::vector<FileRun> defaultCiphertextRuns(
    std::size_t payload_start,
    std::size_t embedded_file_size,
    bool has_profile_headers) {

    if (!has_profile_headers) return {{payload_start, embedded_file_size}};

    // Logical cursor into the embedded span (0..embedded_file_size). The same
    // offset on disk is payload_start + cursor.
    std::vector<FileRun> runs;
    std::size_t cursor      = 0;
    std::size_t next_header = icc_layout::PROFILE_HEADER_INSERT_INDEX;

    while (cursor < embedded_file_size) {
        const std::size_t header_end = next_header + icc_layout::PROFILE_HEADER_LENGTH;

        if (cursor >= next_header && cursor < header_end) {
            // Inside a profile-header gap: skip it.
            cursor = std::min(header_end, embedded_file_size);
            if (cursor == header_end) {
                next_header = checkedAdd(
                    next_header,
                    icc_layout::PER_SEGMENT_STRIDE,
                    CORRUPT_FILE_ERROR);
            }
            continue;
        }

        const std::size_t cap_by_header = std::min(embedded_file_size, next_header) - cursor;
        if (cap_by_header == 0) {
            // Unreachable while profile_header_length > 0: cursor == next_header
            // is claimed by the skip branch above, so this run is always
            // non-empty. Throwing rather than continuing means a future layout
            // change cannot turn this into a non-terminating loop driven by
            // attacker-supplied segment counts.
            throw std::runtime_error(CORRUPT_FILE_ERROR);
        }

        runs.push_back({payload_start + cursor, cap_by_header});
        cursor += cap_by_header;
    }
    return runs;
}

[[nodiscard]] std::size_t totalRunLength(std::span<const FileRun> runs) noexcept {
    std::size_t total = 0;
    for (const FileRun& run : runs) total += run.length;
    return total;
}

// Reads the ciphertext straight out of the image, run by run.
class FileRunsCipherSource final : public CipherSource {
public:
    FileRunsCipherSource(InputFile input, std::vector<FileRun> runs)
        : CipherSource(totalRunLength(runs)),
          input_(std::move(input)),
          runs_(std::move(runs)) {}

private:
    void readExact(std::span<Byte> out) override {
        while (!out.empty()) {
            const FileRun& run = runs_[run_index_];
            const std::size_t take = std::min(out.size(), run.length - run_position_);
            preadExactFromFd(input_.fd(), out.first(take), run.offset + run_position_, PAYLOAD_READ_ERROR);
            out = out.subspan(take);
            run_position_ += take;
            if (run_position_ == run.length) {
                ++run_index_;
                run_position_ = 0;
            }
        }
    }

    InputFile input_;
    std::vector<FileRun> runs_;
    std::size_t run_index_{0};
    std::size_t run_position_{0};
};

class BlueskyCiphertextExtractor {
public:
    BlueskyCiphertextExtractor(
        InputFile image_file,
        std::size_t embedded_file_size)
        : input_fd_(std::move(image_file)),
          image_size_(input_fd_.size(PAYLOAD_READ_ERROR)),
          embedded_file_size_(embedded_file_size) {

        validateInitialRange();
        // Bounded by MAX_EMBEDDED_CIPHERTEXT_BLUESKY (2 MiB) before this runs.
        output_.reserve(embedded_file_size_);
    }

    ~BlueskyCiphertextExtractor() noexcept {
        wipeContainerCapacity(output_);
    }

    BlueskyCiphertextExtractor(const BlueskyCiphertextExtractor&) = delete;
    BlueskyCiphertextExtractor& operator=(const BlueskyCiphertextExtractor&) = delete;
    BlueskyCiphertextExtractor(BlueskyCiphertextExtractor&&) = delete;
    BlueskyCiphertextExtractor& operator=(BlueskyCiphertextExtractor&&) = delete;

    [[nodiscard]] vBytes run() {
        appendFromImage(BLUESKY_CIPHER_LAYOUT.encrypted_payload_start_index, exif_chunk_size_);
        if (remaining() == 0) return std::move(output_);

        const std::size_t pshop_sig_index = findPhotoshopSignature();
        throwIf(pshop_sig_index < bluesky_layout::PSHOP_SEGMENT_SIZE_INDEX_DIFF, CORRUPT_FILE_ERROR);

        const std::size_t pshop_segment_size_index =
            pshop_sig_index - bluesky_layout::PSHOP_SEGMENT_SIZE_INDEX_DIFF;
        const std::size_t first_dataset_size_index = checkedAdd(
            pshop_sig_index,
            bluesky_layout::FIRST_DATASET_SIZE_INDEX_DIFF,
            CORRUPT_FILE_ERROR);

        requireFileRange(image_size_, pshop_segment_size_index, 2, CORRUPT_FILE_ERROR);

        const std::uint16_t pshop_segment_size = preadU16At(input_fd_.fd(), pshop_segment_size_index, CORRUPT_FILE_ERROR);
        throwIf(pshop_segment_size < 2, CORRUPT_FILE_ERROR);
        requireFileRange(image_size_, pshop_segment_size_index, pshop_segment_size, CORRUPT_FILE_ERROR);
        const std::size_t pshop_segment_end = pshop_segment_size_index + pshop_segment_size;

        const BlueskySegmentSplit split = blueskySegmentSplit(embedded_file_size_);
        const std::uint16_t first_dataset_size = copyDataset(
            first_dataset_size_index,
            pshop_segment_end,
            split.first_dataset);
        if (remaining() == 0) return std::move(output_);

        throwIf(pshop_segment_size <= bluesky_layout::DATASET_MAX_SIZE, CORRUPT_FILE_ERROR);

        copySecondDataset(
            first_dataset_size_index,
            first_dataset_size,
            pshop_segment_end,
            split.second_dataset);
        if (remaining() == 0) return std::move(output_);

        copyXmpRemainder(pshop_segment_size_index);
        throwIf(output_.size() != embedded_file_size_, CORRUPT_FILE_ERROR);

        return std::move(output_);
    }

private:
    // Ciphertext bytes still to collect. output_ only ever grows by exactly
    // what a step was checked to supply, and no step supplies more than this,
    // so output_ never outgrows embedded_file_size_.
    [[nodiscard]] std::size_t remaining() const noexcept {
        return embedded_file_size_ - output_.size();
    }

    void validateInitialRange() {
        throwIf(embedded_file_size_ == 0 ||
            BLUESKY_CIPHER_LAYOUT.encrypted_payload_start_index > image_size_,
            CORRUPT_FILE_ERROR);

        exif_chunk_size_ = std::min(embedded_file_size_, bluesky_layout::EXIF_SEGMENT_DATA_SIZE_LIMIT);
        throwIf(
            exif_chunk_size_ > image_size_ - BLUESKY_CIPHER_LAYOUT.encrypted_payload_start_index,
            CORRUPT_FILE_ERROR);
    }

    void appendFromImage(std::size_t offset, std::size_t length) {
        const std::size_t start = output_.size();
        output_.resize(start + length);
        preadExactFromFd(input_fd_.fd(), std::span<Byte>(output_).subspan(start), offset, PAYLOAD_READ_ERROR);
    }

    // APP13 ("Photoshop 3.0"): FF ED LL LL | "Photoshop 3.0"…
    // BLUESKY_PHOTOSHOP_SIGNATURE is "shop 3." at offset 5 into that string, so
    // the APP13 marker sits 9 bytes before the signature hit.
    static constexpr std::size_t PHOTOSHOP_SIG_TO_APP13 = 9;

    // After EXIF payload: optional XMP (≤ XMP_SEGMENT_SIZE_LIMIT) then APP13.
    // Bound the scan so we never walk the whole SOS entropy looking for a decoy.
    static constexpr std::size_t PHOTOSHOP_SEARCH_WINDOW =
        bluesky_layout::XMP_SEGMENT_SIZE_LIMIT + 128 * 1024;

    [[nodiscard]] std::size_t findPhotoshopSignature() {
        // Never scan EXIF-held ciphertext for "shop 3." (collision / decoy risk).
        const std::size_t search_start = checkedAdd(
            BLUESKY_CIPHER_LAYOUT.encrypted_payload_start_index,
            exif_chunk_size_,
            CORRUPT_FILE_ERROR);
        throwIf(search_start >= image_size_, CORRUPT_FILE_ERROR);

        const std::size_t search_end = std::min(
            image_size_,
            checkedAdd(search_start, PHOTOSHOP_SEARCH_WINDOW, CORRUPT_FILE_ERROR));

        const auto pshop_sig_opt = findSignatureInRange(
            input_fd_.fd(),
            BLUESKY_PHOTOSHOP_SIGNATURE,
            search_start,
            search_end);
        throwIf(!pshop_sig_opt, CORRUPT_FILE_ERROR);

        const std::size_t sig_index = *pshop_sig_opt;
        // APP13's marker and header precede "shop 3." by PHOTOSHOP_SIG_TO_APP13
        // bytes and must stay at or after search_start (never overlapping EXIF).
        throwIf(sig_index < checkedAdd(search_start, PHOTOSHOP_SIG_TO_APP13, CORRUPT_FILE_ERROR), CORRUPT_FILE_ERROR);

        // Require a real APP13 marker framing "Photoshop 3.0", not a bare sig hit.
        const std::size_t app13_index = sig_index - PHOTOSHOP_SIG_TO_APP13;
        std::array<Byte, 2> marker{};
        preadExactFromFd(input_fd_.fd(), marker, app13_index, CORRUPT_FILE_ERROR);
        throwIf(marker[0] != JPEG_MARKER_PREFIX || marker[1] != JPEG_MARKER_APP13, CORRUPT_FILE_ERROR);

        return sig_index;
    }

    [[nodiscard]] std::uint16_t copyDataset(
        std::size_t dataset_size_index,
        std::size_t pshop_segment_end,
        std::size_t expected_dataset_size) {
        requireFileRange(pshop_segment_end, dataset_size_index, 2, CORRUPT_FILE_ERROR);

        const std::size_t dataset_file_index = checkedAdd(
            dataset_size_index,
            bluesky_layout::DATASET_FILE_INDEX_DIFF,
            CORRUPT_FILE_ERROR);

        const std::uint16_t dataset_size = preadU16At(input_fd_.fd(), dataset_size_index, CORRUPT_FILE_ERROR);
        throwIf(
            dataset_size == 0 ||
                dataset_size != expected_dataset_size ||
                dataset_size > remaining(),
            CORRUPT_FILE_ERROR);

        requireFileRange(pshop_segment_end, dataset_file_index, dataset_size, CORRUPT_FILE_ERROR);
        appendFromImage(dataset_file_index, dataset_size);

        return dataset_size;
    }

    void copySecondDataset(
        std::size_t first_dataset_size_index,
        std::uint16_t first_dataset_size,
        std::size_t pshop_segment_end,
        std::size_t expected_dataset_size) {
        const std::size_t first_dataset_file_index = checkedAdd(
            first_dataset_size_index,
            bluesky_layout::DATASET_FILE_INDEX_DIFF,
            CORRUPT_FILE_ERROR);
        const std::size_t marker_index = checkedAdd(
            first_dataset_file_index,
            first_dataset_size,
            CORRUPT_FILE_ERROR);
        static_assert(bluesky_layout::DATASET_MARKER_BASE.size() == bluesky_layout::SECOND_DATASET_SIZE_INDEX_DIFF);
        requireFileRange(
            pshop_segment_end,
            marker_index,
            bluesky_layout::DATASET_MARKER_BASE.size(),
            CORRUPT_FILE_ERROR);
        std::array<Byte, bluesky_layout::DATASET_MARKER_BASE.size()> dataset_marker{};
        preadExactFromFd(input_fd_.fd(), dataset_marker, marker_index, CORRUPT_FILE_ERROR);
        throwIf(dataset_marker != bluesky_layout::DATASET_MARKER_BASE, CORRUPT_FILE_ERROR);

        const std::size_t second_dataset_size_index = checkedAdd(
            marker_index,
            bluesky_layout::SECOND_DATASET_SIZE_INDEX_DIFF,
            CORRUPT_FILE_ERROR);
        (void)copyDataset(second_dataset_size_index, pshop_segment_end, expected_dataset_size);
    }

    void copyXmpRemainder(std::size_t pshop_segment_size_index) {
        // APP13's FF ED marker sits two bytes before its length field. The XMP
        // segment and its base64 payload + delimiter must stay strictly before it.
        throwIf(pshop_segment_size_index < 2, CORRUPT_FILE_ERROR);
        const std::size_t pshop_app13_index = pshop_segment_size_index - 2;

        const std::size_t xmp_search_start =
            BLUESKY_CIPHER_LAYOUT.encrypted_payload_start_index + exif_chunk_size_;
        throwIf(xmp_search_start >= pshop_app13_index, CORRUPT_FILE_ERROR);

        vBytes window(pshop_app13_index - xmp_search_start);
        WipeBytesGuard window_wipe{window};
        preadExactFromFd(input_fd_.fd(), window, xmp_search_start, "Read Error: Failed while scanning image file.");

        // Require a framed JPEG APP1 XMP segment (FF E1 LL LL "http://ns.adobe.com/xap/1.0/\0")
        // whose declared 16-bit segment length stays within [xmp_search_start, pshop_app13_index].
        constexpr std::string_view XMP_NAMESPACE_ID{"http://ns.adobe.com/xap/1.0/\0", 29};
        const std::span<const Byte> xmp_ns(
            reinterpret_cast<const Byte*>(XMP_NAMESPACE_ID.data()), XMP_NAMESPACE_ID.size());

        std::optional<std::pair<std::size_t, std::size_t>> xmp_body_bounds;
        for (std::size_t scan = 0; scan < window.size();) {
            const auto ns_pos = findBytes(std::span<const Byte>(window).subspan(scan), xmp_ns);
            if (!ns_pos) break;
            const std::size_t ns_rel = scan + *ns_pos;
            if (ns_rel >= 4) {
                if (const auto seg_end = framedJpegSegmentEnd(window, ns_rel - 4, JPEG_MARKER_APP1);
                    seg_end && *seg_end >= ns_rel + xmp_ns.size()) {
                    xmp_body_bounds = {ns_rel + xmp_ns.size(), *seg_end};
                    break;
                }
            }
            scan = ns_rel + 1;
        }
        throwIf(!xmp_body_bounds, CORRUPT_FILE_ERROR);

        const auto [xmp_body_rel, xmp_seg_end_rel] = *xmp_body_bounds;
        const auto creator_rel_opt = findBytes(
            std::span<const Byte>(window).subspan(xmp_body_rel, xmp_seg_end_rel - xmp_body_rel),
            BLUESKY_XMP_CREATOR_SIGNATURE);
        throwIf(!creator_rel_opt, CORRUPT_FILE_ERROR);

        const std::size_t creator_end_rel =
            xmp_body_rel + *creator_rel_opt + BLUESKY_XMP_CREATOR_SIGNATURE.size();
        throwIf(creator_end_rel >= xmp_seg_end_rel || window[creator_end_rel] != '>', CORRUPT_FILE_ERROR);

        const std::size_t base64_begin_rel = creator_end_rel + 1;
        const std::size_t base64_begin_index = checkedAdd(xmp_search_start, base64_begin_rel, CORRUPT_FILE_ERROR);

        // The entire XMP segment cannot exceed XMP_SEGMENT_SIZE_LIMIT, and the
        // base64 payload + delimiter must stay inside the declared XMP APP1 segment.
        const std::size_t max_xmp_bytes = std::min(
            bluesky_layout::XMP_SEGMENT_SIZE_LIMIT,
            xmp_seg_end_rel - base64_begin_rel);
        decodeBase64UntilDelimiterAppending(
            input_fd_.fd(),
            base64_begin_index,
            bluesky_layout::BASE64_END_SIG,
            max_xmp_bytes,
            remaining(),
            output_,
            CORRUPT_FILE_ERROR);
    }

    InputFile input_fd_;
    std::size_t image_size_{0};
    std::size_t embedded_file_size_{0};
    vBytes output_;
    std::size_t exif_chunk_size_{0};
};

} // namespace

[[nodiscard]] std::unique_ptr<CipherSource> openDefaultCiphertext(
    InputFile image_file,
    std::size_t base_offset,
    std::size_t embedded_file_size,
    std::uint16_t total_profile_header_segments) {
    const std::size_t image_size = image_file.size(PAYLOAD_READ_ERROR);
    validateDefaultCiphertextRange(image_size, base_offset, embedded_file_size);
    if (total_profile_header_segments == 0) {
        throwIf(
            embedded_file_size > icc_layout::PROFILE_HEADER_INSERT_INDEX,
            CORRUPT_FILE_ERROR);
    } else {
        throwIf(
            embedded_file_size <= icc_layout::PROFILE_HEADER_INSERT_INDEX,
            CORRUPT_FILE_ERROR);
        const std::size_t tail_after_first =
            embedded_file_size - 1 - icc_layout::PROFILE_HEADER_INSERT_INDEX;
        const std::size_t expected_segments =
            2 + tail_after_first / icc_layout::PER_SEGMENT_STRIDE;
        throwIf(
            expected_segments != total_profile_header_segments ||
                tail_after_first % icc_layout::PER_SEGMENT_STRIDE < icc_layout::PROFILE_HEADER_LENGTH,
            CORRUPT_FILE_ERROR);
    }

    const std::size_t payload_start = base_offset + ICC_CIPHER_LAYOUT.encrypted_payload_start_index;

    validateIccTrailingMarker(image_file.fd(), image_size, base_offset, total_profile_header_segments);

    return std::make_unique<FileRunsCipherSource>(
        std::move(image_file),
        defaultCiphertextRuns(payload_start, embedded_file_size, total_profile_header_segments != 0));
}

[[nodiscard]] std::unique_ptr<CipherSource> openBlueskyCiphertext(
    InputFile image_file,
    std::size_t embedded_file_size) {
    return std::make_unique<MemoryCipherSource>(
        BlueskyCiphertextExtractor(std::move(image_file), embedded_file_size).run());
}
