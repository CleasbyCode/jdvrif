#include "recover_modes.h"
#include "embedded_layout.h"
#include "encryption_internal.h"
#include "file_utils.h"

#include <algorithm>
#include <array>
#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>


namespace {
constexpr const char* PAYLOAD_READ_ERROR = "Read Error: Failed while extracting encrypted payload.";

void validateDefaultCiphertextRange(std::size_t image_size, std::size_t base_offset, std::size_t embedded_file_size) {
    throwIf(base_offset > image_size ||
        icc_layout::EMBEDDED_CIPHERTEXT_INDEX > image_size - base_offset,
        CORRUPT_FILE_ERROR);

    const std::size_t payload_start = base_offset + icc_layout::EMBEDDED_CIPHERTEXT_INDEX;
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

    void restart() noexcept override {
        run_index_ = 0;
        run_position_ = 0;
    }

    InputFile input_;
    std::vector<FileRun> runs_;
    std::size_t run_index_{0};
    std::size_t run_position_{0};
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

    const std::size_t payload_start = base_offset + icc_layout::EMBEDDED_CIPHERTEXT_INDEX;

    validateIccTrailingMarker(image_file.fd(), image_size, base_offset, total_profile_header_segments);

    return std::make_unique<FileRunsCipherSource>(
        std::move(image_file),
        defaultCiphertextRuns(payload_start, embedded_file_size, total_profile_header_segments != 0));
}
