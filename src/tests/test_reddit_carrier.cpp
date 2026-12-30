// Unit test for the Reddit (RQSTEG3) coefficient carrier:
// an RQSTEG3 round trip under a 128-bit key and wrong-key rejection, a
// near-capacity carrier that must come out byte-identical whatever the
// thread count (its carrier placement runs in parallel chunks), survival
// across full RGB pixel decode + baseline Q75/4:2:0 re-encoding, and
// measureRedditCover distinguishing tested recompression tolerance from
// raw luminance-block C3 capacity.
//
// Usage: test_reddit_carrier <cover.jpg> <payload>

#include "reddit_steg.h"
#include "carrier_common.h"
#include "encryption_internal.h"
#include "jpeg_codec_common.h"

#include <sodium.h>

#include <array>
#include <atomic>
#include <csetjmp>
#include <cstdlib>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <new>
#include <stdexcept>
#include <string>
#include <string_view>

#if defined(__GLIBC__) && !defined(__SANITIZE_ADDRESS__) && \
    !(defined(__has_feature) && __has_feature(address_sanitizer))
#define JDVRIF_TRACK_REDDIT_HEAP 1
#include <malloc.h>
#else
#define JDVRIF_TRACK_REDDIT_HEAP 0
#endif

#if JDVRIF_TRACK_REDDIT_HEAP
namespace heap_tracker {
std::atomic<bool> active{false};
std::atomic<std::size_t> live_bytes{0};
std::atomic<std::size_t> peak_bytes{0};

void recordAlloc(std::size_t usable) noexcept {
    const std::size_t current =
        live_bytes.fetch_add(usable, std::memory_order_relaxed) + usable;
    if (!active.load(std::memory_order_relaxed)) return;
    std::size_t observed = peak_bytes.load(std::memory_order_relaxed);
    while (current > observed &&
           !peak_bytes.compare_exchange_weak(
               observed, current, std::memory_order_relaxed)) {}
}

void recordFree(std::size_t usable) noexcept {
    live_bytes.fetch_sub(usable, std::memory_order_relaxed);
}
} // namespace heap_tracker

[[gnu::noinline]] void* operator new(std::size_t size) {
    void* const block = std::malloc(size == 0 ? 1U : size);
    if (block == nullptr) throw std::bad_alloc();
    heap_tracker::recordAlloc(malloc_usable_size(block));
    return block;
}

[[gnu::noinline]] void operator delete(void* block) noexcept {
    if (block == nullptr) return;
    heap_tracker::recordFree(malloc_usable_size(block));
    std::free(block);
}

[[gnu::noinline]] void operator delete(void* block, std::size_t) noexcept {
    ::operator delete(block);
}
#endif

namespace {

[[nodiscard]] vBytes readFile(const char* path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("failed to open test input");
    return vBytes(
        std::istreambuf_iterator<char>(input),
        std::istreambuf_iterator<char>());
}

[[nodiscard]] constexpr CarrierKey128 sequentialKey(Byte first) {
    CarrierKey128 key{};
    for (std::size_t index = 0; index < key.size(); ++index) {
        key[index] = static_cast<Byte>(first + index);
    }
    return key;
}

constexpr CarrierKey128 KEY_00_0F = sequentialKey(0x00);
constexpr CarrierKey128 KEY_01_10 = sequentialKey(0x01);

void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

[[nodiscard]] vBytes reencodeBaselineQ75Rgb420(
    std::span<const Byte> input,
    J_DCT_METHOD dct_method) {
    return jpeg_codec::transcodeRgb420(
        input,
        [](const jpeg_decompress_struct&) {},
        [dct_method](const jpeg_decompress_struct&, jpeg_compress_struct& destination) {
            destination.dct_method = dct_method;
            jpeg_add_quant_table(
                &destination,
                0,
                carrier_common::scaledQuantTable(carrier_common::STD_LUMA_Q50, 75).data(),
                100,
                TRUE);
            jpeg_add_quant_table(
                &destination,
                1,
                carrier_common::scaledQuantTable(carrier_common::STD_CHROMA_Q50, 75).data(),
                100,
                TRUE);
            destination.comp_info[0].quant_tbl_no = 0;
            destination.comp_info[1].quant_tbl_no = 1;
            destination.comp_info[2].quant_tbl_no = 1;
            destination.optimize_coding = FALSE;
            destination.write_JFIF_header = FALSE;
            destination.write_Adobe_marker = FALSE;
        },
        "test Q75/4:2:0 re-encode failed: ",
        dct_method);
}

// Synthetic high-contrast 4x4 black/white checkerboard where every 8x8 block
// already spans [0, 255] internally (zero baseline Q75/4:2:0 QIM headroom).
[[nodiscard]] vBytes makeCheckerboardJpeg(
    std::uint32_t width,
    std::uint32_t height,
    std::uint32_t cell) {

    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();
    auto row = std::make_unique<std::vector<JSAMPLE>>(static_cast<std::size_t>(width) * 3U);

    jpeg_codec::install(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "test checkerboard encode failed: ");
    }

    state->openDestination(*error);
    state->destination.image_width = width;
    state->destination.image_height = height;
    state->destination.input_components = 3;
    state->destination.in_color_space = JCS_RGB;
    jpeg_set_defaults(&state->destination);
    jpeg_set_quality(&state->destination, 95, TRUE);
    for (int comp = 0; comp < 3; ++comp) {
        state->destination.comp_info[comp].h_samp_factor = 1;
        state->destination.comp_info[comp].v_samp_factor = 1;
    }
    jpeg_start_compress(&state->destination, TRUE);
    for (std::uint32_t y = 0; y < height; ++y) {
        for (std::uint32_t x = 0; x < width; ++x) {
            const JSAMPLE value = (((x / cell) + (y / cell)) % 2U == 0U) ? 0U : 255U;
            const std::size_t offset = static_cast<std::size_t>(x) * 3U;
            (*row)[offset] = value;
            (*row)[offset + 1U] = value;
            (*row)[offset + 2U] = value;
        }
        JSAMPROW scanline = row->data();
        jpeg_write_scanlines(&state->destination, &scanline, 1);
    }
    jpeg_finish_compress(&state->destination);
    return state->takeOutput();
}

struct DecodedPlanes {
    std::array<std::vector<JCOEF>, 3> comps{};
};

[[nodiscard]] DecodedPlanes readAllCoefficientPlanes(std::span<const Byte> jpeg) {
    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();
    auto planes = std::make_unique<DecodedPlanes>();
    jpeg_codec::install(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "test coefficient decode failed: ");
    }
    state->openSource(*error, jpeg);
    jpeg_read_header(&state->source, TRUE);
    require(state->source.num_components == 3, "expected 3-component test JPEG");
    jvirt_barray_ptr* arrays = jpeg_read_coefficients(&state->source);
    for (int comp = 0; comp < 3; ++comp) {
        const jpeg_component_info& ci = state->source.comp_info[comp];
        const std::size_t row_elems = static_cast<std::size_t>(ci.width_in_blocks) * DCTSIZE2;
        planes->comps[static_cast<std::size_t>(comp)].resize(
            row_elems * static_cast<std::size_t>(ci.height_in_blocks));
        for (JDIMENSION row = 0; row < ci.height_in_blocks; ++row) {
            JBLOCKARRAY barray = (*state->source.mem->access_virt_barray)(
                reinterpret_cast<j_common_ptr>(&state->source), arrays[comp], row, 1, FALSE);
            std::memcpy(
                planes->comps[static_cast<std::size_t>(comp)].data() +
                    static_cast<std::size_t>(row) * row_elems,
                barray[0],
                row_elems * sizeof(JCOEF));
        }
    }
    jpeg_finish_decompress(&state->source);
    state->cleanup();
    return std::move(*planes);
}

[[nodiscard]] vBytes makeMidtoneQ75Cover(std::uint32_t width, std::uint32_t height) {
    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();
    auto row = std::make_unique<std::vector<JSAMPLE>>(static_cast<std::size_t>(width) * 3U);

    jpeg_codec::install(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "test midtone Q75 encode failed: ");
    }

    state->openDestination(*error);
    state->destination.image_width = width;
    state->destination.image_height = height;
    state->destination.input_components = 3;
    state->destination.in_color_space = JCS_RGB;
    jpeg_set_defaults(&state->destination);
    jpeg_add_quant_table(
        &state->destination,
        0,
        carrier_common::scaledQuantTable(carrier_common::STD_LUMA_Q50, 75).data(),
        100,
        TRUE);
    jpeg_add_quant_table(
        &state->destination,
        1,
        carrier_common::scaledQuantTable(carrier_common::STD_CHROMA_Q50, 75).data(),
        100,
        TRUE);
    state->destination.comp_info[0].h_samp_factor = 2;
    state->destination.comp_info[0].v_samp_factor = 2;
    state->destination.comp_info[1].h_samp_factor = 1;
    state->destination.comp_info[1].v_samp_factor = 1;
    state->destination.comp_info[2].h_samp_factor = 1;
    state->destination.comp_info[2].v_samp_factor = 1;
    state->destination.comp_info[0].quant_tbl_no = 0;
    state->destination.comp_info[1].quant_tbl_no = 1;
    state->destination.comp_info[2].quant_tbl_no = 1;
    state->destination.optimize_coding = FALSE;
    state->destination.write_JFIF_header = FALSE;
    state->destination.write_Adobe_marker = FALSE;
    jpeg_start_compress(&state->destination, TRUE);
    for (std::uint32_t y = 0; y < height; ++y) {
        for (std::uint32_t x = 0; x < width; ++x) {
            const std::size_t offset = static_cast<std::size_t>(x) * 3U;
            (*row)[offset] = static_cast<JSAMPLE>(90U + ((x * 5U + y * 3U) % 70U));
            (*row)[offset + 1U] = static_cast<JSAMPLE>(85U + ((x * 3U + y * 7U) % 80U));
            (*row)[offset + 2U] = static_cast<JSAMPLE>(95U + ((x * 7U + y * 2U) % 65U));
        }
        JSAMPROW scanline = row->data();
        jpeg_write_scanlines(&state->destination, &scanline, 1);
    }
    jpeg_finish_compress(&state->destination);
    return state->takeOutput();
}

void assertUntouchedCoefficientsPreserved(
    const DecodedPlanes& before_planes,
    const DecodedPlanes& after_planes) {
    require(before_planes.comps[1] == after_planes.comps[1] &&
                before_planes.comps[2] == after_planes.comps[2],
            "matching baseline Q75 cover modified untouched chrominance DCT coefficients");

    constexpr std::array<Byte, 11> carrier_natural_positions{
        9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4}; // zig-zag 4..14
    std::array<bool, 64> is_carrier_pos{};
    for (const Byte index : carrier_natural_positions) is_carrier_pos[index] = true;
    require(before_planes.comps[0].size() == after_planes.comps[0].size(),
            "luminance plane size changed");
    for (std::size_t i = 0; i < before_planes.comps[0].size(); ++i) {
        if (!is_carrier_pos[i % 64U]) {
            require(before_planes.comps[0][i] == after_planes.comps[0][i],
                    "matching baseline Q75 cover modified untouched luminance DCT coefficient");
        }
    }
}

[[nodiscard]] vBytes makeDecoratedSwappedQ75Cover(std::span<const Byte> clean_q75) {
    vBytes out{0xFFU, 0xD8U};
    const auto pushSeg = [&](Byte marker, std::span<const Byte> body) {
        out.push_back(0xFFU);
        out.push_back(marker);
        const std::size_t len = body.size() + 2U;
        out.push_back(static_cast<Byte>((len >> 8U) & 0xFFU));
        out.push_back(static_cast<Byte>(len & 0xFFU));
        out.insert(out.end(), body.begin(), body.end());
    };

    const std::array<Byte, 14> jfif{
        'J', 'F', 'I', 'F', 0, 1, 1, 0, 0, 1, 0, 1, 0, 0};
    const std::array<Byte, 14> exif{
        'E', 'x', 'i', 'f', 0, 0, 't', 'e', 's', 't', 'm', 'e', 't', 'a'};
    const std::array<Byte, 16> comment{
        'r', 'e', 'd', 'd', 'i', 't', '-', 'f', 'a', 's', 't', '-', 'p', 'a', 't', 'h'};
    vBytes extra_dqt(65U, 16U);
    extra_dqt[0] = 0x02U; // 8-bit unused DQT slot 2
    pushSeg(0xE0U, jfif);
    pushSeg(0xE1U, exif);
    pushSeg(0xFEU, comment);
    pushSeg(0xDBU, extra_dqt);

    std::size_t pos = 2U;
    while (pos + 4U <= clean_q75.size()) {
        require(clean_q75[pos] == 0xFFU, "unexpected clean Q75 marker");
        const Byte marker = clean_q75[pos + 1U];
        if (marker == 0xDAU) {
            out.insert(out.end(), clean_q75.begin() + static_cast<std::ptrdiff_t>(pos), clean_q75.end());
            break;
        }
        const std::size_t len =
            (static_cast<std::size_t>(clean_q75[pos + 2U]) << 8U) | clean_q75[pos + 3U];
        vBytes seg(
            clean_q75.begin() + static_cast<std::ptrdiff_t>(pos),
            clean_q75.begin() + static_cast<std::ptrdiff_t>(pos + 2U + len));
        if (marker == 0xDBU) {
            std::size_t cursor = 4U;
            while (cursor < seg.size()) {
                const Byte spec = seg[cursor];
                const Byte slot = static_cast<Byte>(spec & 0x0FU);
                const Byte swapped = slot == 0U ? 1U : (slot == 1U ? 0U : slot);
                seg[cursor] = static_cast<Byte>((spec & 0xF0U) | swapped);
                cursor += 1U + DCTSIZE2;
            }
        } else if (marker == 0xC0U) {
            for (std::size_t c = 0; c < 3U; ++c) {
                const std::size_t tbl_pos = 4U + 6U + 3U * c + 2U;
                seg[tbl_pos] = seg[tbl_pos] == 0U ? 1U : 0U;
            }
        }
        out.insert(out.end(), seg.begin(), seg.end());
        pos += 2U + len;
    }
    // Append trailing padding after EOI to verify slicing at EOI.
    out.insert(out.end(), 4096U, Byte{0x00U});
    return out;
}

void assertCleanCanonicalCarrierHeader(std::span<const Byte> jpeg) {
    constexpr std::array<Byte, 64> zigzag_to_natural{
         0,  1,  8, 16,  9,  2,  3, 10,
        17, 24, 32, 25, 18, 11,  4,  5,
        12, 19, 26, 33, 40, 48, 41, 34,
        27, 20, 13,  6,  7, 14, 21, 28,
        35, 42, 49, 56, 57, 50, 43, 36,
        29, 22, 15, 23, 30, 37, 44, 51,
        58, 59, 52, 45, 38, 31, 39, 46,
        53, 60, 61, 54, 47, 55, 62, 63,
    };
    const auto expected_luma =
        carrier_common::scaledQuantTable(carrier_common::STD_LUMA_Q50, 75);
    const auto expected_chroma =
        carrier_common::scaledQuantTable(carrier_common::STD_CHROMA_Q50, 75);

    require(jpeg.size() >= 4U && jpeg[0] == 0xFFU && jpeg[1] == 0xD8U,
            "carrier missing SOI");
    require(jpeg[jpeg.size() - 2U] == 0xFFU && jpeg[jpeg.size() - 1U] == 0xD9U,
            "carrier has trailing bytes past EOI");

    std::array<bool, 4> saw_dqt{};
    bool saw_sof0 = false;
    std::size_t pos = 2U;
    while (pos + 4U <= jpeg.size()) {
        require(jpeg[pos] == 0xFFU, "malformed marker in carrier output");
        while (pos + 1U < jpeg.size() && jpeg[pos + 1U] == 0xFFU) ++pos;
        const Byte marker = jpeg[pos + 1U];
        if (marker == 0xDAU) break;
        require(!((marker >= 0xE0U && marker <= 0xEFU) || marker == 0xFEU),
                "carrier output retained APP or COM metadata marker");
        const std::size_t len =
            (static_cast<std::size_t>(jpeg[pos + 2U]) << 8U) | jpeg[pos + 3U];
        require(len >= 2U && pos + 2U + len <= jpeg.size(), "truncated carrier header segment");
        if (marker == 0xDBU) {
            std::size_t cursor = pos + 4U;
            const std::size_t end = pos + 2U + len;
            while (cursor < end) {
                const Byte spec = jpeg[cursor++];
                const Byte precision = static_cast<Byte>(spec >> 4U);
                const Byte slot = static_cast<Byte>(spec & 0x0FU);
                require(precision == 0U && slot < 2U && cursor + 64U <= end,
                        "unexpected DQT slot or precision in carrier output");
                const auto& expected = slot == 0U ? expected_luma : expected_chroma;
                for (std::size_t i = 0; i < 64U; ++i) {
                    require(jpeg[cursor + i] == expected[zigzag_to_natural[i]],
                            "carrier output DQT does not match standard Q75");
                }
                saw_dqt[slot] = true;
                cursor += 64U;
            }
        } else if (marker >= 0xC0U && marker <= 0xCFU &&
                   marker != 0xC4U && marker != 0xC8U && marker != 0xCCU) {
            require(marker == 0xC0U && len == 17U, "carrier output is not baseline SOF0");
            const std::size_t body = pos + 4U;
            require(jpeg[body + 5U] == 3U &&
                        jpeg[body + 6U] == 1U && jpeg[body + 7U] == 0x22U && jpeg[body + 8U] == 0U &&
                        jpeg[body + 9U] == 2U && jpeg[body + 10U] == 0x11U && jpeg[body + 11U] == 1U &&
                        jpeg[body + 12U] == 3U && jpeg[body + 13U] == 0x11U && jpeg[body + 14U] == 1U,
                    "carrier output lacks canonical YCbCr 4:2:0 component/DQT layout");
            saw_sof0 = true;
        }
        pos += 2U + len;
    }
    require(saw_sof0 && saw_dqt[0] && saw_dqt[1] && !saw_dqt[2] && !saw_dqt[3],
            "carrier output missing canonical SOF0 or Q75 DQT tables");
}

void checkMatchingCoverCoefficientFastPath(
    std::span<const Byte> cover_bytes,
    std::span<const Byte> carrier_payload,
    const vBytes& kdf_metadata,
    const vBytes& payload) {

    const vBytes q75_cover = reencodeBaselineQ75Rgb420(cover_bytes, JDCT_ISLOW);
    const vBytes q75_decorated = makeDecoratedSwappedQ75Cover(q75_cover);

    const RedditPreparedCover prep_plain = prepareRedditCover(q75_cover);
    const RedditPreparedCover prep_decorated = prepareRedditCover(q75_decorated);
    require(prep_plain.width == prep_decorated.width &&
                prep_plain.height == prep_decorated.height &&
                prep_plain.payload_capacity == prep_decorated.payload_capacity &&
                prep_plain.jpeg == q75_cover &&
                prep_decorated.jpeg.size() == q75_decorated.size() - 4096U,
            "matching baseline Q75 cover preparation did not retain input or slice trailing padding");
    const DecodedPlanes cover_planes = readAllCoefficientPlanes(q75_cover);
    const DecodedPlanes prep_dec_planes = readAllCoefficientPlanes(prep_decorated.jpeg);
    require(cover_planes.comps == prep_dec_planes.comps,
            "matching baseline Q75 cover preparation altered DCT coefficients");

    const vBytes embedded_plain = embedRedditPayload(prep_plain, KEY_00_0F, carrier_payload);
    const vBytes embedded_decorated = embedRedditPayload(prep_decorated, KEY_00_0F, carrier_payload);
    require(embedded_plain == embedded_decorated,
            "decorated/swapped-slot baseline Q75 cover diverged from clean Q75 cover");
    assertCleanCanonicalCarrierHeader(embedded_decorated);

    const RedditPreparedCover meas_plain = measureRedditCover(q75_cover);
    const RedditPreparedCover meas_decorated = measureRedditCover(q75_decorated);
    require(meas_plain.recompression_capacity == meas_decorated.recompression_capacity &&
                meas_decorated.recompression_capacity == prep_decorated.payload_capacity,
            "measureRedditCover disagreed on decorated matching baseline Q75 cover");

    const auto direct = extractRedditEnvelope(embedded_decorated, KEY_00_0F);
    require(direct && direct->kdf_metadata == kdf_metadata &&
                direct->encrypted_data == payload && direct->is_compressed,
            "matching baseline Q75 carrier direct extraction mismatch");
    for (const J_DCT_METHOD method : {JDCT_ISLOW, JDCT_FLOAT}) {
        const vBytes reenc = reencodeBaselineQ75Rgb420(embedded_decorated, method);
        const auto recovered = extractRedditEnvelope(reenc, KEY_00_0F);
        require(recovered && recovered->kdf_metadata == kdf_metadata &&
                    recovered->encrypted_data == payload && recovered->is_compressed,
                "matching baseline Q75 carrier failed recovery after pixel re-encode");
    }

    // End-to-end untouched coefficient preservation on a non-clipping baseline Q75 cover:
    // preparation skips RGB transcode and single-iteration embedding leaves Cb, Cr,
    // and non-carrier Y coefficients verbatim while stripping markers and trailing bytes.
    const vBytes midtone_q75 = makeMidtoneQ75Cover(512U, 512U);
    const vBytes midtone_decorated = makeDecoratedSwappedQ75Cover(midtone_q75);
    const RedditPreparedCover prep_mid_plain = prepareRedditCover(midtone_q75);
    const RedditPreparedCover prep_mid_dec = prepareRedditCover(midtone_decorated);
    require(prep_mid_plain.jpeg == midtone_q75 &&
                prep_mid_dec.jpeg.size() == midtone_decorated.size() - 4096U,
            "midtone baseline Q75 cover preparation did not follow coefficient fast path");
    const vBytes emb_mid_plain = embedRedditPayload(prep_mid_plain, KEY_00_0F, carrier_payload);
    const vBytes emb_mid_dec = embedRedditPayload(prep_mid_dec, KEY_00_0F, carrier_payload);
    require(emb_mid_plain == emb_mid_dec,
            "midtone decorated baseline Q75 cover diverged from clean cover");
    assertCleanCanonicalCarrierHeader(emb_mid_dec);
    assertUntouchedCoefficientsPreserved(
        readAllCoefficientPlanes(midtone_q75),
        readAllCoefficientPlanes(emb_mid_dec));
    const auto mid_direct = extractRedditEnvelope(emb_mid_dec, KEY_00_0F);
    require(mid_direct && mid_direct->kdf_metadata == kdf_metadata &&
                mid_direct->encrypted_data == payload && mid_direct->is_compressed,
            "midtone baseline Q75 carrier direct extraction mismatch");
    for (const J_DCT_METHOD method : {JDCT_ISLOW, JDCT_FLOAT}) {
        const vBytes reenc = reencodeBaselineQ75Rgb420(emb_mid_dec, method);
        const auto recovered = extractRedditEnvelope(reenc, KEY_00_0F);
        require(recovered && recovered->kdf_metadata == kdf_metadata &&
                    recovered->encrypted_data == payload && recovered->is_compressed,
                "midtone baseline Q75 carrier failed recovery after pixel re-encode");
    }

    // Near-miss 1: altered DQT entry falls back cleanly to transcodeCarrier.
    vBytes altered_dqt = q75_cover;
    bool mutated_dqt = false;
    for (std::size_t pos = 2U; pos + 69U <= altered_dqt.size();) {
        const Byte marker = altered_dqt[pos + 1U];
        if (marker == 0xDAU) break;
        const std::size_t len =
            (static_cast<std::size_t>(altered_dqt[pos + 2U]) << 8U) | altered_dqt[pos + 3U];
        if (marker == 0xDBU) {
            altered_dqt[pos + 5U] = static_cast<Byte>(altered_dqt[pos + 5U] + 1U);
            mutated_dqt = true;
            break;
        }
        pos += 2U + len;
    }
    require(mutated_dqt, "failed to locate DQT in q75_cover");
    const vBytes embedded_altered = embedRedditPayload(
        prepareRedditCover(altered_dqt), KEY_00_0F, carrier_payload);
    assertCleanCanonicalCarrierHeader(embedded_altered);
    const auto rec_altered = extractRedditEnvelope(embedded_altered, KEY_00_0F);
    require(rec_altered && rec_altered->encrypted_data == payload,
            "altered-DQT cover fallback failed round trip");

    // Near-miss 2: SOF1 (extended sequential) falls back cleanly to transcodeCarrier.
    vBytes sof1_cover = q75_cover;
    bool mutated_sof = false;
    for (std::size_t pos = 2U; pos + 4U <= sof1_cover.size();) {
        const Byte marker = sof1_cover[pos + 1U];
        if (marker == 0xDAU) break;
        if (marker == 0xC0U) {
            sof1_cover[pos + 1U] = 0xC1U;
            mutated_sof = true;
            break;
        }
        const std::size_t len =
            (static_cast<std::size_t>(sof1_cover[pos + 2U]) << 8U) | sof1_cover[pos + 3U];
        pos += 2U + len;
    }
    require(mutated_sof, "failed to locate SOF0 in q75_cover");
    const vBytes embedded_sof1 = embedRedditPayload(
        prepareRedditCover(sof1_cover), KEY_00_0F, carrier_payload);
    assertCleanCanonicalCarrierHeader(embedded_sof1);
    const auto rec_sof1 = extractRedditEnvelope(embedded_sof1, KEY_00_0F);
    require(rec_sof1 && rec_sof1->encrypted_data == payload,
            "SOF1 cover fallback failed round trip");

    // Strict validation 1: truncated matching Q75 cover is rejected.
    bool rejected_truncated = false;
    try {
        (void)prepareRedditCover(
            std::span<const Byte>(q75_cover).first(q75_cover.size() - 500U));
    } catch (const std::runtime_error& err) {
        rejected_truncated =
            std::string_view(err.what()).find("Premature end") != std::string_view::npos;
    }
    require(rejected_truncated, "truncated baseline Q75 cover was accepted");

    // Strict validation 2: corrupt entropy stream with intact EOI is rejected.
    vBytes corrupt_entropy = q75_cover;
    const std::size_t mid = corrupt_entropy.size() / 2U;
    corrupt_entropy[mid] = 0xFFU;
    corrupt_entropy[mid + 1U] = 0xC3U;
    bool rejected_corrupt = false;
    try {
        (void)prepareRedditCover(corrupt_entropy);
    } catch (const std::runtime_error& err) {
        rejected_corrupt =
            std::string_view(err.what()).find("JPEG error while preparing Reddit cover:") !=
            std::string_view::npos;
    }
    require(rejected_corrupt, "corrupt baseline Q75 entropy stream was accepted");
}

[[nodiscard]] vBytes makeFastMidtoneQ75Cover(std::uint32_t width, std::uint32_t height) {
    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();
    auto rows = std::make_unique<std::array<std::vector<JSAMPLE>, 16>>();
    for (std::uint32_t ry = 0; ry < 16U; ++ry) {
        auto& row = (*rows)[ry];
        row.resize(static_cast<std::size_t>(width) * 3U);
        for (std::uint32_t x = 0; x < width; ++x) {
            const std::size_t offset = static_cast<std::size_t>(x) * 3U;
            row[offset] = static_cast<JSAMPLE>(90U + ((x * 5U + ry * 3U) % 70U));
            row[offset + 1U] = static_cast<JSAMPLE>(85U + ((x * 3U + ry * 7U) % 80U));
            row[offset + 2U] = static_cast<JSAMPLE>(95U + ((x * 7U + ry * 2U) % 65U));
        }
    }

    jpeg_codec::install(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "test 8k midtone Q75 encode failed: ");
    }

    state->openDestination(*error);
    state->destination.image_width = width;
    state->destination.image_height = height;
    state->destination.input_components = 3;
    state->destination.in_color_space = JCS_RGB;
    jpeg_set_defaults(&state->destination);
    jpeg_add_quant_table(
        &state->destination,
        0,
        carrier_common::scaledQuantTable(carrier_common::STD_LUMA_Q50, 75).data(),
        100,
        TRUE);
    jpeg_add_quant_table(
        &state->destination,
        1,
        carrier_common::scaledQuantTable(carrier_common::STD_CHROMA_Q50, 75).data(),
        100,
        TRUE);
    state->destination.comp_info[0].h_samp_factor = 2;
    state->destination.comp_info[0].v_samp_factor = 2;
    state->destination.comp_info[1].h_samp_factor = 1;
    state->destination.comp_info[1].v_samp_factor = 1;
    state->destination.comp_info[2].h_samp_factor = 1;
    state->destination.comp_info[2].v_samp_factor = 1;
    state->destination.comp_info[0].quant_tbl_no = 0;
    state->destination.comp_info[1].quant_tbl_no = 1;
    state->destination.comp_info[2].quant_tbl_no = 1;
    state->destination.optimize_coding = FALSE;
    state->destination.write_JFIF_header = FALSE;
    state->destination.write_Adobe_marker = FALSE;
    jpeg_start_compress(&state->destination, TRUE);
    for (std::uint32_t y = 0; y < height; ++y) {
        JSAMPROW scanline = (*rows)[y & 15U].data();
        jpeg_write_scanlines(&state->destination, &scanline, 1);
    }
    jpeg_finish_compress(&state->destination);
    return state->takeOutput();
}

// At 8192x8192 with a 434,000-byte envelope (10,416,000 payload carrier slots),
// packing Carrier to 8 bytes with separate row offsets keeps the carrier array
// at ~83.33 MB instead of ~124.99 MB (~40 MiB saved in both embed and extract)
// while producing byte-identical RQSTEG3 output.
void checkNearCapacity8kCompactCarrierMemory(const vBytes& kdf_metadata) {
    vBytes c8k = makeFastMidtoneQ75Cover(8192U, 8192U);
    RedditPreparedCover prep = prepareRedditCover(c8k);
    c8k = vBytes{};
    require(prep.width == 8192U && prep.height == 8192U &&
                prep.payload_capacity == 436'906U,
            "unexpected 8192x8192 Reddit cover geometry or capacity");

    const std::size_t enc_len =
        434'000U - KDF_METADATA_REGION_BYTES - carrier_common::ENVELOPE_PREFIX_BYTES;
    const vBytes pay(enc_len, Byte{0x5CU});
    vBytes env = makeRedditEnvelope(kdf_metadata, pay, /*is_compressed=*/false);
    require(env.size() == 434'000U, "unexpected 8192x8192 test envelope size");

#if JDVRIF_TRACK_REDDIT_HEAP
    struct TrackingGuard {
        ~TrackingGuard() { heap_tracker::active.store(false, std::memory_order_release); }
    };
    const auto measurePeak = [](auto&& action, std::size_t& peak_delta_out) {
        const std::size_t baseline = heap_tracker::live_bytes.load(std::memory_order_relaxed);
        heap_tracker::peak_bytes.store(baseline, std::memory_order_relaxed);
        heap_tracker::active.store(true, std::memory_order_release);
        const TrackingGuard guard{};
        auto result = action();
        heap_tracker::active.store(false, std::memory_order_release);
        const std::size_t peak = heap_tracker::peak_bytes.load(std::memory_order_relaxed);
        peak_delta_out = peak > baseline ? peak - baseline : 0U;
        return result;
    };
    std::size_t peak_embed_delta = 0;
    const vBytes emb = measurePeak(
        [&] { return embedRedditPayload(prep, KEY_00_0F, env); },
        peak_embed_delta);
#else
    const vBytes emb = embedRedditPayload(prep, KEY_00_0F, env);
#endif
    require(carrier_common::crc32(emb) == 0x2a481a1eU,
            "8192x8192 near-capacity RQSTEG3 output diverged from golden CRC32");
#if JDVRIF_TRACK_REDDIT_HEAP
    // Embed peak overlaps payload_carriers (~83.33 MB for 8-byte records vs
    // ~124.99 MB for 12-byte records) with candidate (32 MiB capacity for this
    // ~17.1 MB JPEG) and transcodeCarrier's transient 16 MiB -> 32 MiB output
    // resize (~167.3 MB total vs ~208.9 MB with 12-byte records).
    if (peak_embed_delta < 120'000'000ULL || peak_embed_delta >= 180'000'000ULL) {
        throw std::runtime_error(
            "8192x8192 embed C++ heap peak out of 8-byte Carrier range (" +
            std::to_string(peak_embed_delta) + " bytes)");
    }
#endif

    prep = RedditPreparedCover{};
    env = vBytes{};

#if JDVRIF_TRACK_REDDIT_HEAP
    std::size_t peak_extract_delta = 0;
    const auto rec = measurePeak(
        [&] { return extractRedditEnvelope(emb, KEY_00_0F); },
        peak_extract_delta);
#else
    const auto rec = extractRedditEnvelope(emb, KEY_00_0F);
#endif
    require(rec && !rec->is_compressed && rec->kdf_metadata == kdf_metadata &&
                rec->encrypted_data == pay,
            "8192x8192 near-capacity RQSTEG3 round trip mismatch");
#if JDVRIF_TRACK_REDDIT_HEAP
    // Extract peak occurs inside makeCarriers: 41.94 MB dense shuffle +
    // 1.31 MB cursors + 8.2 KB row_offsets + 83.33 MB 8-byte carriers
    // (~126.6 MB total vs ~168.2 MB with 12-byte records).
    if (peak_extract_delta < 120'000'000ULL || peak_extract_delta >= 140'000'000ULL) {
        throw std::runtime_error(
            "8192x8192 extract C++ heap peak out of 8-byte Carrier range (" +
            std::to_string(peak_extract_delta) + " bytes)");
    }
#endif
}

[[nodiscard]] vBytes makeSaturatedGridQ75Cover(std::uint32_t width, std::uint32_t height) {
    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();
    auto row = std::make_unique<std::vector<JSAMPLE>>(static_cast<std::size_t>(width) * 3U);

    jpeg_codec::install(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "test saturated grid Q75 encode failed: ");
    }

    state->openDestination(*error);
    state->destination.image_width = width;
    state->destination.image_height = height;
    state->destination.input_components = 3;
    state->destination.in_color_space = JCS_RGB;
    jpeg_set_defaults(&state->destination);
    jpeg_add_quant_table(
        &state->destination, 0,
        carrier_common::scaledQuantTable(carrier_common::STD_LUMA_Q50, 75).data(), 100, TRUE);
    jpeg_add_quant_table(
        &state->destination, 1,
        carrier_common::scaledQuantTable(carrier_common::STD_CHROMA_Q50, 75).data(), 100, TRUE);
    state->destination.comp_info[0].h_samp_factor = 2;
    state->destination.comp_info[0].v_samp_factor = 2;
    state->destination.comp_info[1].h_samp_factor = 1;
    state->destination.comp_info[1].v_samp_factor = 1;
    state->destination.comp_info[2].h_samp_factor = 1;
    state->destination.comp_info[2].v_samp_factor = 1;
    state->destination.comp_info[0].quant_tbl_no = 0;
    state->destination.comp_info[1].quant_tbl_no = 1;
    state->destination.comp_info[2].quant_tbl_no = 1;
    jpeg_start_compress(&state->destination, TRUE);
    for (std::uint32_t y = 0; y < height; ++y) {
        for (std::uint32_t x = 0; x < width; ++x) {
            const bool grid = (x % 8U == 0U) || (y % 8U == 0U);
            const std::size_t off = static_cast<std::size_t>(x) * 3U;
            (*row)[off + 0U] = 255;
            (*row)[off + 1U] = grid ? 255 : 0;
            (*row)[off + 2U] = grid ? 255 : 0;
        }
        JSAMPROW scanline = row->data();
        jpeg_write_scanlines(&state->destination, &scanline, 1);
    }
    jpeg_finish_compress(&state->destination);
    return state->takeOutput();
}

void checkDcDeadzoneNudgeOnClippedCovers(const vBytes& kdf_metadata) {
    // White gridlines on pure saturated red (255,0,0) pin R=255 and G/B at 0/255
    // on every block. Without DC_DEADZONE_NUDGE pulling Y/Cb/Cr DC away from the
    // gamut boundary, closed-loop recompression collapses to zero tolerance.
    const vBytes cover_jpeg = makeSaturatedGridQ75Cover(512U, 512U);
    const RedditPreparedCover measured = measureRedditCover(cover_jpeg);
    require(measured.payload_capacity > 0U &&
            measured.recompression_capacity == measured.payload_capacity,
            "DC_DEADZONE_NUDGE failed to recover full recompression tolerance on clipped red/white grid");

    const RedditPreparedCover prepared = prepareRedditCover(cover_jpeg);
    vBytes data(prepared.payload_capacity - KDF_METADATA_REGION_BYTES - 128U);
    for (std::size_t i = 0; i < data.size(); ++i) data[i] = static_cast<Byte>((i * 131U) ^ (i >> 5U));
    const vBytes envelope_payload = makeRedditEnvelope(kdf_metadata, data, false);
    const vBytes embedded = embedRedditPayload(prepared, KEY_00_0F, envelope_payload);

    for (const J_DCT_METHOD method : {JDCT_ISLOW, JDCT_FLOAT}) {
        const vBytes reencoded = reencodeBaselineQ75Rgb420(embedded, method);
        const auto recovered = extractRedditEnvelope(reencoded, KEY_00_0F);
        require(recovered && recovered->encrypted_data == data && !recovered->is_compressed,
                "clipped red/white grid failed recovery after baseline Q75/4:2:0 recompression");
    }
}

} // namespace

int main(int argc, char** argv) {
    try {
        if (argc != 3 || sodium_init() < 0) return 2;
        const vBytes cover_bytes = readFile(argv[1]);
        const vBytes payload = readFile(argv[2]);

        vBytes kdf_metadata(KDF_METADATA_REGION_BYTES);
        for (std::size_t index = 0; index < kdf_metadata.size(); ++index) {
            kdf_metadata[index] = static_cast<Byte>(index ^ 0x5aU);
        }
        const vBytes carrier_payload = makeRedditEnvelope(
            kdf_metadata, payload, /*is_compressed=*/true);

        const RedditPreparedCover cover = prepareRedditCover(cover_bytes);
        require(carrier_payload.size() <= cover.payload_capacity,
                "test payload exceeds carrier capacity");
        const vBytes embedded = embedRedditPayload(cover, KEY_00_0F, carrier_payload);

        // Round trip under the 128-bit key (direct and after Q75/4:2:0 pixel re-encode).
        const auto envelope = extractRedditEnvelope(
            embedded, KEY_00_0F);
        require(envelope &&
                    envelope->kdf_metadata == kdf_metadata &&
                    envelope->encrypted_data == payload &&
                    envelope->is_compressed,
                "RQSTEG3 envelope round trip mismatch");
        for (const J_DCT_METHOD method : {JDCT_ISLOW, JDCT_FLOAT}) {
            const vBytes reencoded = reencodeBaselineQ75Rgb420(embedded, method);
            const auto after_reencode = extractRedditEnvelope(reencoded, KEY_00_0F);
            require(after_reencode &&
                        after_reencode->kdf_metadata == kdf_metadata &&
                        after_reencode->encrypted_data == payload &&
                        after_reencode->is_compressed,
                    "RQSTEG3 payload failed recovery after baseline Q75/4:2:0 pixel re-encode");
        }

        // Wrong 128-bit key.
        require(!extractRedditEnvelope(
                    embedded, KEY_01_10),
                "wrong 128-bit carrier key was accepted");

        // Near capacity: hundreds of thousands of carrier slots, several
        // parallel placement chunks.
        vBytes large(cover.payload_capacity - KDF_METADATA_REGION_BYTES - 256U);
        for (std::size_t index = 0; index < large.size(); ++index) {
            large[index] = static_cast<Byte>((index * 131U) ^ (index >> 7U));
        }
        const vBytes large_payload = makeRedditEnvelope(kdf_metadata, large, false);
        require(large_payload.size() <= cover.payload_capacity, "large test payload exceeds capacity");
        ::setenv("OMP_NUM_THREADS", "1", 1);
        const vBytes serial = embedRedditPayload(cover, KEY_00_0F, large_payload);
        ::setenv("OMP_NUM_THREADS", "4", 1);
        const vBytes parallel = embedRedditPayload(cover, KEY_00_0F, large_payload);
        require(serial == parallel, "Reddit carrier depends on the thread count");
        const auto large_envelope = extractRedditEnvelope(parallel, KEY_00_0F);
        ::unsetenv("OMP_NUM_THREADS");
        require(large_envelope && large_envelope->encrypted_data == large &&
                    !large_envelope->is_compressed,
                "near-capacity RQSTEG3 round trip mismatch");
        for (const J_DCT_METHOD method : {JDCT_ISLOW, JDCT_FLOAT}) {
            const vBytes reencoded = reencodeBaselineQ75Rgb420(parallel, method);
            const auto after_reencode = extractRedditEnvelope(reencoded, KEY_00_0F);
            require(after_reencode &&
                        after_reencode->encrypted_data == large &&
                        !after_reencode->is_compressed,
                    "near-capacity RQSTEG3 failed recovery after baseline Q75/4:2:0 pixel re-encode");
        }

        // measureRedditCover distinguishes tested Q75/4:2:0 recompression
        // tolerance from raw luminance-block C3 capacity, and embedRedditPayload
        // refuses to emit an unrecoverable carrier on an extreme clipping cover.
        const RedditPreparedCover measured_default = measureRedditCover(cover_bytes);
        require(measured_default.payload_capacity == cover.payload_capacity &&
                    measured_default.recompression_capacity == cover.payload_capacity,
                "measureRedditCover did not confirm full recompression tolerance on default cover");

        const vBytes checker_jpeg = makeCheckerboardJpeg(512U, 512U, 4U);
        const RedditPreparedCover measured_checker = measureRedditCover(checker_jpeg);
        require(measured_checker.payload_capacity > 0U &&
                    measured_checker.recompression_capacity == 0U,
                "measureRedditCover did not report zero recompression tolerance on 4x4 checkerboard");

        const RedditPreparedCover prepared_checker = prepareRedditCover(checker_jpeg);
        vBytes checker_data(500U);
        for (std::size_t index = 0; index < checker_data.size(); ++index) {
            checker_data[index] = static_cast<Byte>((index * 73U) ^ 0xa5U);
        }
        const vBytes checker_payload = makeRedditEnvelope(kdf_metadata, checker_data, false);
        bool refused_unrecoverable = false;
        try {
            (void)embedRedditPayload(prepared_checker, KEY_00_0F, checker_payload);
        } catch (const std::runtime_error& err) {
            refused_unrecoverable =
                std::string_view(err.what()).find("recompression tolerance") != std::string_view::npos;
        }
        require(refused_unrecoverable,
                "embedRedditPayload did not reject an unrecoverable 4x4 checkerboard cover");

        checkMatchingCoverCoefficientFastPath(cover_bytes, carrier_payload, kdf_metadata, payload);
        checkDcDeadzoneNudgeOnClippedCovers(kdf_metadata);
        checkNearCapacity8kCompactCarrierMemory(kdf_metadata);

        std::cout << "Reddit carrier unit test passed: "
                  << carrier_payload.size() << " framed bytes, capacity "
                  << cover.payload_capacity << " bytes\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
