// buildBlueskySegments refuses a ciphertext whose XMP overflow segment would
// exceed its limit (or invalid dimensions) before it changes segment_vec at
// all, and packs a fitting ciphertext with the caller's prepared EXIF
// dimensions. conceal checks the Bluesky cap first, so this guards the packer
// on its own.
#include "binary_io.h"
#include "embedded_layout.h"
#include "encryption.h"
#include "encryption_internal.h"
#include "template_assets.h"

#include <cstdio>
#include <cstdlib>
#include <stdexcept>

int main() {
    const auto exif_template = blueskyExifTemplateBytes();
    const vBytes pristine(exif_template.begin(), exif_template.end());
    const BlueskyCoverExifInfo cover_640x480{
        .width = 640,
        .height = 480,
        .components_configuration = {1, 2, 3, 0},
    };

    // Fits: the packer's own largest ciphertext, writing actual cover dimensions.
    {
        vBytes segment_vec = pristine;
        const vBytes data(maxBlueskyEmbeddedCipherCapacity(), 0x5A);
        buildBlueskySegments(segment_vec, data, cover_640x480);
        if (segment_vec.size() <= pristine.size()) {
            std::fputs("FAIL: a fitting ciphertext was not packed\n", stderr);
            return EXIT_FAILURE;
        }
        if (getValue(segment_vec, bluesky_layout::EXIF_IMAGE_WIDTH_INDEX, 4) != 640 ||
            getValue(segment_vec, bluesky_layout::EXIF_IMAGE_HEIGHT_INDEX, 4) != 480) {
            std::fputs("FAIL: ExifImageWidth/Height did not match cover dimensions\n", stderr);
            return EXIT_FAILURE;
        }
    }
    // Invalid zero dimensions must be refused before changing segment_vec.
    {
        vBytes segment_vec = pristine;
        const vBytes data(128, 0x5A);
        bool refused = false;
        try {
            buildBlueskySegments(segment_vec, data, BlueskyCoverExifInfo{.width = 0, .height = 480});
        } catch (const std::runtime_error&) {
            refused = true;
        }
        if (!refused || segment_vec != pristine || segment_vec.capacity() != pristine.size()) {
            std::fputs("FAIL: invalid cover dimensions were not refused cleanly\n", stderr);
            return EXIT_FAILURE;
        }
    }
    // Too large: every dataset full, and a whole XMP segment's worth of raw
    // bytes beyond them, which base64 makes larger still.
    {
        vBytes segment_vec = pristine;
        const std::size_t size = bluesky_layout::EXIF_SEGMENT_DATA_SIZE_LIMIT +
            bluesky_layout::FIRST_DATASET_SIZE_LIMIT +
            bluesky_layout::LAST_DATASET_SIZE_LIMIT +
            bluesky_layout::XMP_SEGMENT_SIZE_LIMIT;
        const vBytes data(size, 0x5A);
        bool refused = false;
        try {
            buildBlueskySegments(segment_vec, data, cover_640x480);
        } catch (const std::runtime_error&) {
            refused = true;
        }
        if (!refused) {
            std::fputs("FAIL: an oversized XMP overflow was packed\n", stderr);
            return EXIT_FAILURE;
        }
        if (segment_vec != pristine || segment_vec.capacity() != pristine.size()) {
            std::fputs("FAIL: the refusal changed segment_vec\n", stderr);
            return EXIT_FAILURE;
        }
    }
    std::puts("Bluesky packer refuses an oversized XMP overflow before changing its input.");
    return EXIT_SUCCESS;
}
