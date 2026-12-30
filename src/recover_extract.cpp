#include "recover_modes.h"
#include "embedded_layout.h"
#include "encryption_internal.h"
#include "file_utils.h"

#include <algorithm>
#include <array>
#include <utility>
#include <vector>

namespace {
constexpr const char* PAYLOAD_READ_ERROR = "Read Error: Failed while extracting encrypted payload.";
constexpr const char* MISSING_SEGMENTS_ERROR =
    "File Extraction Error: Missing segments detected. Embedded data file is corrupt!";

struct FileRun {
    std::size_t offset;
    std::size_t length;
};

[[nodiscard]] std::vector<FileRun> defaultCiphertextRuns(
    std::size_t payload_start,
    std::size_t embedded_file_size,
    bool has_profile_headers) {
    if (!has_profile_headers) return {{payload_start, embedded_file_size}};

    std::vector<FileRun> runs;
    std::size_t cursor = 0;
    std::size_t next_header = icc_layout::PROFILE_HEADER_INSERT_INDEX;
    while (cursor < embedded_file_size) {
        const std::size_t end = std::min(embedded_file_size, next_header);
        if (end > cursor) runs.push_back({payload_start + cursor, end - cursor});
        if (end >= embedded_file_size) break;
        cursor = checkedAdd(next_header, icc_layout::PROFILE_HEADER_LENGTH, CORRUPT_FILE_ERROR);
        next_header = checkedAdd(next_header, icc_layout::PER_SEGMENT_STRIDE, CORRUPT_FILE_ERROR);
    }
    return runs;
}

class FileRunsCipherSource final : public CipherSource {
public:
    FileRunsCipherSource(InputFile input, std::vector<FileRun> runs)
        : CipherSource(std::ranges::fold_left(runs, std::size_t{0},
              [](std::size_t acc, const FileRun& r) static { return acc + r.length; })),
          input_(std::move(input)),
          runs_(std::move(runs)) {}

private:
    void readExact(std::span<Byte> out) override {
        while (!out.empty()) {
            const FileRun& run = runs_[run_index_];
            const std::size_t take = std::min(out.size(), run.length - run_position_);
            preadExactFromFd(input_.fd(), out.first(take), run.offset + run_position_, PAYLOAD_READ_ERROR);
            out = out.subspan(take);
            if ((run_position_ += take) == run.length) {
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

std::unique_ptr<CipherSource> openDefaultCiphertext(
    InputFile image_file,
    std::size_t base_offset,
    std::size_t embedded_file_size,
    std::uint16_t total_profile_header_segments) {
    const std::size_t image_size = image_file.size(PAYLOAD_READ_ERROR);
    throwIf(base_offset > image_size || icc_layout::EMBEDDED_CIPHERTEXT_INDEX > image_size - base_offset,
            CORRUPT_FILE_ERROR);
    const std::size_t payload_start = base_offset + icc_layout::EMBEDDED_CIPHERTEXT_INDEX;
    throwIf(embedded_file_size > image_size - payload_start, CORRUPT_FILE_ERROR);

    if (total_profile_header_segments == 0) {
        throwIf(embedded_file_size > icc_layout::PROFILE_HEADER_INSERT_INDEX, CORRUPT_FILE_ERROR);
    } else {
        throwIf(embedded_file_size <= icc_layout::PROFILE_HEADER_INSERT_INDEX, CORRUPT_FILE_ERROR);
        const std::size_t tail = embedded_file_size - 1 - icc_layout::PROFILE_HEADER_INSERT_INDEX;
        throwIf(
            2 + tail / icc_layout::PER_SEGMENT_STRIDE != total_profile_header_segments ||
                tail % icc_layout::PER_SEGMENT_STRIDE < icc_layout::PROFILE_HEADER_LENGTH,
            CORRUPT_FILE_ERROR);
        const auto marker_index = iccTrailingMarkerIndex(total_profile_header_segments);
        throwIf(!marker_index || *marker_index > image_size - base_offset ||
                    image_size - base_offset - *marker_index < 2,
                CORRUPT_FILE_ERROR);
        std::array<Byte, 2> marker{};
        preadExactFromFd(image_file.fd(), marker, base_offset + *marker_index, MISSING_SEGMENTS_ERROR);
        throwIf(!std::ranges::equal(JPEG_APP2_MARKER, marker), MISSING_SEGMENTS_ERROR);
    }

    return std::make_unique<FileRunsCipherSource>(
        std::move(image_file),
        defaultCiphertextRuns(payload_start, embedded_file_size, total_profile_header_segments != 0));
}
