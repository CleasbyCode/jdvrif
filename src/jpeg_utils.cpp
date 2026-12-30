#include "jpeg_utils.h"
#include "carrier_common.h"
#include "file_utils.h"
#include "icc_profile.h"
#include "jpeg_codec_common.h"
#include "jpeg_markers.h"
#include "jpeg_safety.h"
#include "signal_utils.h"

#include <turbojpeg.h>

#include <algorithm>
#include <array>
#include <bit>
#include <csetjmp>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <type_traits>
#include <vector>

void TjBufferDeleter::operator()(unsigned char* buffer) noexcept {
    if (buffer) tjFree(buffer);
}

namespace jpeg_utils_detail {
struct JpegPrescan {
    int width = 0, height = 0, components = 0;
    std::optional<std::uint16_t> orientation;
};

struct ValidatedCover {
    JpegPrescan prescan;
    int colorspace{TJCS_YCbCr};
};
} // namespace jpeg_utils_detail

struct PrevalidatedDefaultCoverState {
    jpeg_utils_detail::ValidatedCover validated;
    vBytes embeddable_icc{};
    std::optional<icc_profile::IccToDefaultSrgbConverter> converter{};
    CoverIccHandling icc_handling{CoverIccHandling::none};
};

void PrevalidatedDefaultCoverDeleter::operator()(PrevalidatedDefaultCoverState* state) noexcept {
    delete state;
}

std::span<const Byte> PrevalidatedDefaultCover::embedded_icc_profile() const noexcept {
    return state_ ? std::span<const Byte>(state_->embeddable_icc) : std::span<const Byte>{};
}

namespace {
using jpeg_utils_detail::JpegPrescan;
using jpeg_utils_detail::ValidatedCover;

struct TjHandleDeleter {
    void operator()(tjhandle handle) const noexcept { tjDestroy(handle); }
};
using TjHandle = std::unique_ptr<std::remove_pointer_t<tjhandle>, TjHandleDeleter>;

constexpr std::size_t
    EXIF_HEADER_SIZE    = 6,
    TIFF_HEADER_SIZE    = 8,
    IFD_ENTRY_SIZE      = 12,
    DQT_SEARCH_LIMIT    = 32768;
constexpr int MIN_IMAGE_DIMENSION = static_cast<int>(carrier_common::MIN_COVER_DIMENSION);
constexpr int MAX_ALLOWED_QUALITY = 97;
constexpr auto EXIF_SIG = std::to_array<Byte>({'E', 'x', 'i', 'f', '\0', '\0'});

[[noreturn]] void throwQualityExceedsMax(int quality) {
    throwError(strCat(
        "Image Error: Estimated quality ", quality, " exceeds maximum (", MAX_ALLOWED_QUALITY, ").\n"
        "For platform compatibility, cover image quality must be ", MAX_ALLOWED_QUALITY, " or lower."));
}

[[nodiscard]] std::optional<std::uint16_t> exifOrientationFromTiff(std::span<const Byte> tiff) noexcept {
    if (tiff.size() < TIFF_HEADER_SIZE) return std::nullopt;
    const bool is_le = (tiff[0] == 'I' && tiff[1] == 'I');
    if (!is_le && !(tiff[0] == 'M' && tiff[1] == 'M')) return std::nullopt;

    const auto read = [&]<typename T>(std::size_t off) noexcept -> std::optional<T> {
        if (!spanHasRange(tiff, off, sizeof(T))) return std::nullopt;
        T v;
        std::memcpy(&v, tiff.data() + off, sizeof(v));
        return (is_le != (std::endian::native == std::endian::little)) ? std::byteswap(v) : v;
    };

    if (read.template operator()<std::uint16_t>(2) != 0x002AU) return std::nullopt;
    const auto ifd = read.template operator()<std::uint32_t>(4);
    if (!ifd) return std::nullopt;
    const auto count = read.template operator()<std::uint16_t>(*ifd);
    if (!count) return std::nullopt;

    for (std::size_t i = 0, pos = *ifd + 2; i < *count; ++i, pos += IFD_ENTRY_SIZE) {
        if (!spanHasRange(tiff, pos, IFD_ENTRY_SIZE)) return std::nullopt;
        if (read.template operator()<std::uint16_t>(pos) == 0x0112U) {
            if (read.template operator()<std::uint16_t>(pos + 2) != 3U ||
                read.template operator()<std::uint32_t>(pos + 4) != 1U) {
                return std::nullopt;
            }
            return read.template operator()<std::uint16_t>(pos + 8);
        }
    }
    return std::nullopt;
}

template<typename Visit>
[[nodiscard]] bool walkHeaderSegments(std::span<const Byte> jpg, Visit&& visit) {
    if (jpg.size() < 4 || !hasJpegSoi(jpg)) return false;
    std::size_t pos = 2;
    while (pos + 2 <= jpg.size()) {
        const auto m = nextJpegMarker(jpg, pos);
        if (!m || isSoiOrEoiMarker(m->marker)) return false;
        if (m->marker == JPEG_MARKER_STUFFED || markerHasNoLength(m->marker)) {
            pos = m->after_marker;
            continue;
        }
        if (m->marker == JPEG_MARKER_SOS) return true;
        const auto end_opt = jpegSegmentEndAt(jpg, m->after_marker);
        if (!end_opt) return false;
        const std::size_t payload_off = m->after_marker + 2;
        if (!visit(m->marker, m->marker_offset, jpg.subspan(payload_off, *end_opt - payload_off))) return false;
        pos = *end_opt;
    }
    return false;
}

[[nodiscard]] std::optional<JpegPrescan> jpegPrescan(std::span<const Byte> jpg) {
    JpegPrescan out;
    bool saw_sof = false;
    const bool complete = walkHeaderSegments(jpg, [&](Byte marker, std::size_t, std::span<const Byte> payload) {
        if (isSofMarker(marker)) {
            if (saw_sof || payload.size() < 6) return false;
            saw_sof = true;
            const int components = static_cast<int>(payload[5]);
            if (components == 0 || static_cast<std::size_t>(components) * 3 > payload.size() - 6) return false;
            out.height = loadBe16At(payload, 1);
            out.width = loadBe16At(payload, 3);
            out.components = components;
        } else if (marker == JPEG_MARKER_APP1 && !out.orientation &&
                   payload.size() >= EXIF_HEADER_SIZE &&
                   std::ranges::equal(payload.first(EXIF_HEADER_SIZE), EXIF_SIG)) {
            out.orientation = exifOrientationFromTiff(payload.subspan(EXIF_HEADER_SIZE));
        }
        return true;
    });
    return complete ? std::optional<JpegPrescan>(out) : std::nullopt;
}

struct TransformedJpegInfo {
    std::size_t offset = 0;
    int width = 0, height = 0;
    bool progressive = false;
    std::optional<int> quality;
    std::optional<std::pair<std::size_t, std::size_t>> adobe_segment;
};

[[nodiscard]] std::string_view colorLayoutName(int subsamp, int colorspace) noexcept {
    if (colorspace == TJCS_GRAY || subsamp == TJSAMP_GRAY) return "Grayscale";
    if (colorspace == TJCS_RGB) return "RGB";
    switch (subsamp) {
        case TJSAMP_444: return "YCbCr 4:4:4";
        case TJSAMP_422: return "YCbCr 4:2:2";
        case TJSAMP_420: return "YCbCr 4:2:0";
        case TJSAMP_440: return "YCbCr 4:4:0";
        case TJSAMP_411: return "YCbCr 4:1:1";
        default:         return "YCbCr (non-standard subsampling)";
    }
}

// Keep APP14 Adobe immediately before DQT when other markers are trimmed so
// viewers still honour Adobe RGB/YCbCr colour-transform flags.
[[nodiscard]] std::size_t keepAdobeSegment(std::span<Byte> jpg, const TransformedJpegInfo& info) {
    if (!info.adobe_segment || info.offset > jpg.size()) return info.offset;
    const auto [pos, segment_size] = *info.adobe_segment;
    if (pos > info.offset || segment_size > info.offset - pos) return info.offset;
    const auto first = jpg.begin() + static_cast<std::ptrdiff_t>(pos);
    std::rotate(first, first + static_cast<std::ptrdiff_t>(segment_size),
                jpg.begin() + static_cast<std::ptrdiff_t>(info.offset));
    return info.offset - segment_size;
}

[[nodiscard]] TransformedJpegInfo inspectTransformedJpeg(std::span<const Byte> jpg) {
    constexpr std::array<Byte, 5> ADOBE_SIG{'A', 'd', 'o', 'b', 'e'};
    TransformedJpegInfo out;
    std::array<std::optional<int>, 4> table_qualities{};
    std::optional<Byte> primary_table_id;

    const bool complete = walkHeaderSegments(jpg, [&](Byte marker, std::size_t marker_offset, std::span<const Byte> payload) {
        if (marker == JPEG_MARKER_APP14 && out.offset == 0 && !out.adobe_segment &&
            payload.size() >= ADOBE_SIG.size() &&
            std::ranges::equal(payload.first(ADOBE_SIG.size()), ADOBE_SIG)) {
            out.adobe_segment = {marker_offset, 4 + payload.size()};
        } else if (marker == JPEG_MARKER_DQT) {
            if (out.offset == 0 && marker_offset <= DQT_SEARCH_LIMIT - 2) out.offset = marker_offset;
            return jpeg_codec::forEachQuantTable(
                payload, [&](std::size_t slot, unsigned int, const jpeg_codec::QuantValues& vals) {
                    const std::uint64_t sum = std::ranges::fold_left(vals, std::uint64_t{0}, std::plus{});
                    table_qualities[slot] = carrier_common::estimateQualityFromLumaSum(sum);
                    return true;
                });
        } else if (isSofMarker(marker)) {
            if (payload.size() < 9) return false;
            const std::size_t components = payload[5];
            if (components == 0 || components > (payload.size() - 6) / 3) return false;
            out.height = loadBe16At(payload, 1);
            out.width = loadBe16At(payload, 3);
            primary_table_id = payload[8];
            out.progressive = isProgressiveSofMarker(marker);
        }
        return true;
    });
    if (!complete) return {};
    if (primary_table_id && *primary_table_id < table_qualities.size()) out.quality = table_qualities[*primary_table_id];
    return out;
}

[[nodiscard]] int transformOp(const JpegPrescan& prescan) noexcept {
    if (!prescan.orientation) return TJXOP_NONE;
    static constexpr std::array<int, 9> OPS{
        TJXOP_NONE, TJXOP_NONE, TJXOP_HFLIP, TJXOP_ROT180, TJXOP_VFLIP,
        TJXOP_TRANSPOSE, TJXOP_ROT90, TJXOP_TRANSVERSE, TJXOP_ROT270,
    };
    return *prescan.orientation < OPS.size() ? OPS[*prescan.orientation] : TJXOP_NONE;
}

[[nodiscard]] std::size_t countScans(std::span<const Byte> jpg) noexcept {
    std::size_t count = 0, pos = 2;
    const Byte* const data = jpg.data();
    const std::size_t size = jpg.size();
    while (pos + 1 < size) {
        if (data[pos] != JPEG_MARKER_PREFIX) {
            const void* found = std::memchr(data + pos, JPEG_MARKER_PREFIX, size - pos - 1);
            if (found == nullptr) break;
            pos = static_cast<std::size_t>(static_cast<const Byte*>(found) - data);
        }
        const Byte marker = data[pos + 1];
        if (marker == JPEG_MARKER_PREFIX) { ++pos; continue; }
        if (marker == JPEG_MARKER_STUFFED || markerHasNoLength(marker) || marker == JPEG_MARKER_SOI) {
            pos += 2;
            continue;
        }
        if (marker == JPEG_MARKER_EOI) break;
        const auto length = jpegSegmentLengthAt(jpg, pos + 2);
        if (!length) break;
        if (marker == JPEG_MARKER_SOS) ++count;
        pos += 2 + *length;
    }
    return count;
}

void requireScanLimit(std::span<const Byte> jpg) {
    if (countScans(jpg) > static_cast<std::size_t>(jpeg_safety::MAX_INPUT_SCANS)) {
        throwError(strCat("JPEG error: Progressive scan limit exceeded (maximum ",
                          jpeg_safety::MAX_INPUT_SCANS, " scans)."));
    }
}

// Rewrite SOF/SOS component IDs to canonical {1,2,3} / {'R','G','B'} / {1}:
// stripping JFIF/Adobe headers otherwise causes decoders to treat YCbCr with
// ASCII 'R','G','B' IDs as RGB.
void canonicalizeJpegComponentIds(std::span<Byte> jpg, int colorspace) {
    std::array<Byte, 3> target{};
    std::size_t expected = 0;
    if (colorspace == TJCS_GRAY)       { target = {1, 0, 0}; expected = 1; }
    else if (colorspace == TJCS_YCbCr) { target = {1, 2, 3}; expected = 3; }
    else if (colorspace == TJCS_RGB)   { target = {'R', 'G', 'B'}; expected = 3; }
    else throwError("Image Error: Unsupported JPEG color space.");

    throwIf(jpg.size() < 4 || !hasJpegSoi(jpg), "Image Error: Failed to parse transformed JPEG header.");
    bool saw_sof = false, saw_sos = false;
    std::array<Byte, 3> old_ids{};
    std::size_t pos = 2;

    while (pos < jpg.size()) {
        const auto m = nextJpegMarker(jpg, pos);
        throwIf(!m, "Image Error: Failed to parse transformed JPEG markers.");
        if (m->marker == JPEG_MARKER_EOI) break;
        throwIf(m->marker == JPEG_MARKER_SOI || m->marker == JPEG_MARKER_STUFFED,
                "Image Error: Malformed marker in transformed JPEG.");
        if (markerHasNoLength(m->marker)) { pos = m->after_marker; continue; }

        const auto end_opt = jpegSegmentEndAt(jpg, m->after_marker);
        throwIf(!end_opt, "Image Error: Truncated marker segment in transformed JPEG.");
        const auto payload = jpg.subspan(m->after_marker + 2, *end_opt - (m->after_marker + 2));
        pos = *end_opt;

        if (isSofMarker(m->marker)) {
            throwIf(saw_sof || saw_sos || payload.size() != 6 + 3 * expected || payload[5] != expected,
                    "Image Error: Malformed JPEG frame header.");
            bool already_canonical = true;
            for (std::size_t c = 0; c < expected; ++c) {
                const Byte cid = payload[6 + 3 * c];
                for (std::size_t p = 0; p < c; ++p) {
                    throwIf(old_ids[p] == cid, "Image Error: Duplicate JPEG component identifier.");
                }
                old_ids[c] = cid;
                if (cid != target[c]) already_canonical = false;
            }
            if (already_canonical) return;
            for (std::size_t c = 0; c < expected; ++c) payload[6 + 3 * c] = target[c];
            saw_sof = true;
        } else if (m->marker == JPEG_MARKER_SOS) {
            throwIf(!saw_sof || payload.size() < 4, "Image Error: Malformed JPEG scan header.");
            const std::size_t ns = payload[0];
            throwIf(ns == 0 || ns > expected || payload.size() != 1 + 2 * ns + 3,
                    "Image Error: Malformed JPEG scan header.");
            for (std::size_t j = 0; j < ns; ++j) {
                const auto it = std::find(old_ids.begin(), old_ids.begin() + static_cast<std::ptrdiff_t>(expected),
                                          payload[1 + 2 * j]);
                throwIf(it == old_ids.begin() + static_cast<std::ptrdiff_t>(expected),
                        "Image Error: Malformed JPEG scan component selector.");
                payload[1 + 2 * j] = target[static_cast<std::size_t>(it - old_ids.begin())];
            }
            saw_sos = true;
            while (pos < jpg.size()) {
                const void* found = std::memchr(jpg.data() + pos, JPEG_MARKER_PREFIX, jpg.size() - pos);
                if (!found) { pos = jpg.size(); break; }
                std::size_t ff = static_cast<std::size_t>(static_cast<const Byte*>(found) - jpg.data());
                while (ff + 1 < jpg.size() && jpg[ff + 1] == JPEG_MARKER_PREFIX) ++ff;
                if (ff + 1 >= jpg.size()) { pos = jpg.size(); break; }
                const Byte next = jpg[ff + 1];
                if (next == JPEG_MARKER_STUFFED || (next >= JPEG_MARKER_RST0 && next <= JPEG_MARKER_RST7)) {
                    pos = ff + 2;
                    continue;
                }
                pos = ff;
                break;
            }
        }
    }
    throwIf(!saw_sof || !saw_sos, "Image Error: Incomplete JPEG frame or scan headers.");
}

[[nodiscard]] vBytes convertCoverPixelsToDefaultSrgb(
    std::span<const Byte> input_jpeg,
    const icc_profile::IccToDefaultSrgbConverter& converter,
    bool is_grayscale,
    bool is_progressive,
    int fallback_quality) {
    throwIfSignalCancellationRequested();
    jpeg_codec::requireMemorySource(input_jpeg);

    struct ReencodePlan {
        bool preserve_subsampling{false}, preserve_quant_tables{false};
        std::array<int, 3> h_samp{1, 1, 1}, v_samp{1, 1, 1}, q_slot{0, 1, 1};
        std::array<bool, NUM_QUANT_TBLS> has_q{};
        std::array<std::array<unsigned int, DCTSIZE2>, NUM_QUANT_TBLS> q_tables{};
    };

    const auto error = std::make_unique<jpeg_codec::ErrorManager>();
    const auto state = std::make_unique<jpeg_codec::CodecState>();
    const auto row = std::make_unique<std::vector<JSAMPLE>>();
    const auto plan = std::make_unique<ReencodePlan>();

    jpeg_codec::install(*error);
    jpeg_codec::rejectWarnings(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "Image Error: Failed converting cover ICC profile: ");
    }

    state->openSource(*error, input_jpeg);
    jpeg_read_header(&state->source, TRUE);

    const bool src_matches = is_grayscale
        ? (state->source.num_components == 1)
        : (state->source.num_components == 3 && state->source.jpeg_color_space == JCS_YCbCr);
    if (src_matches) {
        plan->preserve_subsampling = !is_grayscale;
        bool ok = true;
        for (int c = 0; c < state->source.num_components && ok; ++c) {
            const jpeg_component_info& ci = state->source.comp_info[c];
            plan->h_samp[static_cast<std::size_t>(c)] = ci.h_samp_factor;
            plan->v_samp[static_cast<std::size_t>(c)] = ci.v_samp_factor;
            const JQUANT_TBL* tbl = jpeg_codec::componentQuantTable(state->source, c);
            if (!tbl || std::ranges::contains(tbl->quantval, UINT16_C(0))) { ok = false; break; }
            const auto slot = static_cast<std::size_t>(ci.quant_tbl_no);
            plan->q_slot[static_cast<std::size_t>(c)] = ci.quant_tbl_no;
            if (!plan->has_q[slot]) {
                for (std::size_t i = 0; i < DCTSIZE2; ++i) plan->q_tables[slot][i] = tbl->quantval[i];
                plan->has_q[slot] = true;
            }
        }
        plan->preserve_quant_tables = ok;
    }

    state->source.out_color_space = is_grayscale ? JCS_GRAYSCALE : JCS_RGB;
    state->source.dct_method = JDCT_ISLOW;
    jpeg_start_decompress(&state->source);

    state->openDestination(*error);
    state->destination.image_width = state->source.output_width;
    state->destination.image_height = state->source.output_height;
    state->destination.input_components = is_grayscale ? 1 : 3;
    state->destination.in_color_space = is_grayscale ? JCS_GRAYSCALE : JCS_RGB;
    jpeg_set_defaults(&state->destination);
    jpeg_set_colorspace(&state->destination, is_grayscale ? JCS_GRAYSCALE : JCS_YCbCr);

    if (!is_grayscale) {
        for (std::size_t c = 0; c < 3; ++c) {
            state->destination.comp_info[c].h_samp_factor = plan->preserve_subsampling ? plan->h_samp[c] : 1;
            state->destination.comp_info[c].v_samp_factor = plan->preserve_subsampling ? plan->v_samp[c] : 1;
        }
    }
    if (plan->preserve_quant_tables) {
        for (int slot = 0; slot < NUM_QUANT_TBLS; ++slot) {
            if (plan->has_q[static_cast<std::size_t>(slot)]) {
                jpeg_add_quant_table(&state->destination, slot, plan->q_tables[static_cast<std::size_t>(slot)].data(), 100, TRUE);
            }
        }
        for (int c = 0; c < state->destination.num_components; ++c) {
            state->destination.comp_info[c].quant_tbl_no = plan->q_slot[static_cast<std::size_t>(c)];
        }
    } else {
        jpeg_set_quality(&state->destination, std::clamp(fallback_quality, 1, MAX_ALLOWED_QUALITY), TRUE);
    }

    state->destination.optimize_coding = TRUE;
    if (is_progressive) jpeg_simple_progression(&state->destination);
    jpeg_start_compress(&state->destination, TRUE);

    const std::size_t row_bytes =
        static_cast<std::size_t>(state->source.output_width) * static_cast<std::size_t>(state->source.output_components);
    row->resize(row_bytes);
    while (state->source.output_scanline < state->source.output_height) {
        throwIfSignalCancellationRequested();
        JSAMPROW scanline = row->data();
        jpeg_read_scanlines(&state->source, &scanline, 1);
        if (is_grayscale) {
            for (JSAMPLE& s : *row) s = converter.mapGray(static_cast<Byte>(s));
        } else {
            for (std::size_t x = 0; x + 2 < row_bytes; x += 3) {
                const auto mapped = converter.mapRgb(static_cast<Byte>((*row)[x]),
                                                     static_cast<Byte>((*row)[x + 1]),
                                                     static_cast<Byte>((*row)[x + 2]));
                (*row)[x] = mapped[0]; (*row)[x + 1] = mapped[1]; (*row)[x + 2] = mapped[2];
            }
        }
        jpeg_write_scanlines(&state->destination, &scanline, 1);
    }
    jpeg_finish_compress(&state->destination);
    jpeg_finish_decompress(&state->source);
    return state->takeOutput();
}

[[nodiscard]] ValidatedCover validateCoverInput(std::span<const Byte> input, CoverImageLimits limits) {
    throwIfSignalCancellationRequested();
    throwIf(input.empty(), "JPG image is empty!");

    const auto prescan = jpegPrescan(input);
    throwIf(!prescan || prescan->width == 0 || prescan->height == 0, "Image Error: Failed to parse JPEG header.");
    if (prescan->width < MIN_IMAGE_DIMENSION || prescan->height < MIN_IMAGE_DIMENSION) {
        throwError(strCat("Image Error: Dimensions ", prescan->width, 'x', prescan->height,
                          " are too small.\nFor platform compatibility, cover image must be at least ",
                          MIN_IMAGE_DIMENSION, "px for both width and height."));
    }
    const std::uint64_t pixels = static_cast<std::uint64_t>(prescan->width) * static_cast<std::uint64_t>(prescan->height);
    if (static_cast<std::uint64_t>(prescan->width) > limits.max_dimension ||
        static_cast<std::uint64_t>(prescan->height) > limits.max_dimension ||
        pixels > limits.max_pixels) {
        throwError(strCat("Image Error: Dimensions ", prescan->width, 'x', prescan->height,
                          " exceed the safe cover-image limit (", limits.max_dimension,
                          "px per dimension and ", limits.max_pixels, " total pixels)."));
    }
    if (prescan->components != 1 && prescan->components != 3) {
        throwError(strCat("Image Error: Unsupported JPEG color space (", prescan->components,
                          " components). CMYK/YCCK cover images must be converted to RGB before use."));
    }
    requireScanLimit(input);

    const TjHandle decompressor(tjInitDecompress());
    throwIf(!decompressor, "tjInitDecompress() failed");
    int w = 0, h = 0, subsamp = 0, cs = -1;
    const int rc = tjDecompressHeader3(decompressor.get(), input.data(), static_cast<unsigned long>(input.size()),
                                       &w, &h, &subsamp, &cs);
    const bool bad_subsamp = (w == prescan->width && h == prescan->height && subsamp < 0);
    throwIf((rc != 0 && !bad_subsamp) || w != prescan->width || h != prescan->height,
            "Image Error: Failed to parse JPEG header.");
    throwIf(cs != TJCS_GRAY && cs != TJCS_YCbCr && cs != TJCS_RGB, "Image Error: Unsupported JPEG color space.");
    throwIf(bad_subsamp, "Image Error: Unsupported JPEG chroma subsampling.");
    return {.prescan = *prescan, .colorspace = cs};
}

[[nodiscard]] OptimizedCover transformCover(
    std::span<const Byte> input,
    const ValidatedCover& validated,
    bool isProgressive,
    bool defaultMode,
    const icc_profile::IccToDefaultSrgbConverter* converter = nullptr,
    CoverIccHandling icc_handling = CoverIccHandling::none) {
    const TjHandle transformer(tjInitTransform());
    throwIf(!transformer, "tjInitTransform() failed");
    const int xop = transformOp(validated.prescan);
    tjtransform xform{};
    xform.op = xop;
    xform.options = TJXOPT_COPYNONE | TJXOPT_TRIM | (isProgressive ? TJXOPT_PROGRESSIVE : 0);

    std::unique_ptr<unsigned char, TjBufferDeleter> dst_buf;
    unsigned long dst_size = 0;
    const int rc = tjTransform(transformer.get(), input.data(), static_cast<unsigned long>(input.size()),
                               1, std::out_ptr(dst_buf), &dst_size, &xform,
                               TJFLAG_LIMITSCANS | TJFLAG_STOPONWARNING);
    if (rc != 0) throwError(strCat("tjTransform: ", tjGetErrorStr2(transformer.get())));
    throwIfSignalCancellationRequested();
    throwIf(!dst_buf || dst_size == 0, "tjTransform: produced an empty output buffer.");

    auto result = std::span<const Byte>(reinterpret_cast<const Byte*>(dst_buf.get()), static_cast<std::size_t>(dst_size));
    TransformedJpegInfo transformed = inspectTransformedJpeg(result);
    throwIf(transformed.width == 0 || transformed.height == 0, "Image Error: Failed to parse transformed JPEG header.");
    if (transformed.width < MIN_IMAGE_DIMENSION || transformed.height < MIN_IMAGE_DIMENSION) {
        throwError(strCat("Image Error: Lossless orientation/MCU trimming reduced dimensions to ",
                          transformed.width, 'x', transformed.height, ". Cover image must remain at least ",
                          MIN_IMAGE_DIMENSION, "px for both width and height."));
    }
    throwIf(!transformed.quality,
            "Image File Error: Quantization table referenced by JPEG components was not found (corrupt or unsupported JPG).");
    if (defaultMode && *transformed.quality > MAX_ALLOWED_QUALITY) throwQualityExceedsMax(*transformed.quality);
    throwIf(transformed.offset == 0 || transformed.offset >= dst_size,
            "Image File Error: No DQT segment found (corrupt or unsupported JPG).");

    int fallback_cs = validated.colorspace;
    if (converter != nullptr) {
        const vBytes converted = convertCoverPixelsToDefaultSrgb(
            result, *converter, validated.prescan.components == 1, isProgressive, *transformed.quality);
        throwIf(converted.empty() || converted.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()),
                "Image Error: Converted cover image size is invalid.");
        std::unique_ptr<unsigned char, TjBufferDeleter> new_buf(tjAlloc(static_cast<int>(converted.size())));
        throwIf(!new_buf, "tjAlloc() failed");
        std::memcpy(new_buf.get(), converted.data(), converted.size());
        dst_buf = std::move(new_buf);
        dst_size = static_cast<unsigned long>(converted.size());
        result = {reinterpret_cast<const Byte*>(dst_buf.get()), static_cast<std::size_t>(dst_size)};
        transformed = inspectTransformedJpeg(result);
        throwIf(transformed.width == 0 || transformed.height == 0 || !transformed.quality ||
                    transformed.offset == 0 || transformed.offset >= dst_size,
                "Image Error: Failed to parse color-converted JPEG header.");
        fallback_cs = validated.prescan.components == 1 ? TJCS_GRAY : TJCS_YCbCr;
    }

    int out_w = 0, out_h = 0, out_subsamp = -1, out_cs = -1;
    if (tjDecompressHeader3(transformer.get(), dst_buf.get(), dst_size, &out_w, &out_h, &out_subsamp, &out_cs) != 0) {
        out_subsamp = -1;
        out_cs = fallback_cs;
    }
    const std::span<Byte> mutable_result(reinterpret_cast<Byte*>(dst_buf.get()), static_cast<std::size_t>(dst_size));
    canonicalizeJpegComponentIds(mutable_result, out_cs);

    const std::size_t cover_offset = keepAdobeSegment(mutable_result, transformed);
    return OptimizedCover(
        std::move(dst_buf), cover_offset, static_cast<std::size_t>(dst_size) - cover_offset,
        transformed.offset - cover_offset,
        CoverImageInfo{
            .width = static_cast<std::uint32_t>(transformed.width),
            .height = static_cast<std::uint32_t>(transformed.height),
            .quality = *transformed.quality,
            .orientation_applied = xop != static_cast<int>(TJXOP_NONE),
            .progressive = transformed.progressive,
            .color_layout = defaultMode ? colorLayoutName(out_subsamp, out_cs) : std::string_view{},
            .icc_handling = icc_handling,
        });
}

} // namespace

PrevalidatedDefaultCover prevalidateDefaultCover(std::span<const Byte> input, CoverImageLimits limits) {
    ValidatedCover validated = validateCoverInput(input, limits);
    const TransformedJpegInfo input_info = inspectTransformedJpeg(input);
    if (input_info.quality && *input_info.quality > MAX_ALLOWED_QUALITY) throwQualityExceedsMax(*input_info.quality);

    const auto source_icc = icc_profile::extractSourceIccProfile(input, validated.prescan.components);
    auto resolved = icc_profile::resolveCoverIccForDefaultMode(
        validated.prescan.components, source_icc ? std::span<const Byte>(*source_icc) : std::span<const Byte>{});

    std::optional<icc_profile::IccToDefaultSrgbConverter> converter;
    if (resolved.needs_pixel_conversion) {
        throwIf(!source_icc, "Internal Error: Missing source ICC profile for conversion.");
        converter.emplace(validated.prescan.components, *source_icc);
    }

    CoverIccHandling icc_handling = CoverIccHandling::none;
    switch (resolved.source) {
        case icc_profile::ResolvedIccSource::builtin: break;
        case icc_profile::ResolvedIccSource::source_verbatim: icc_handling = CoverIccHandling::source_retained; break;
        case icc_profile::ResolvedIccSource::source_compacted: icc_handling = CoverIccHandling::source_compacted; break;
        case icc_profile::ResolvedIccSource::converted:
            icc_handling = validated.prescan.components == 1
                ? CoverIccHandling::converted_to_sgray : CoverIccHandling::converted_to_srgb;
            break;
    }

    return PrevalidatedDefaultCover(
        std::unique_ptr<PrevalidatedDefaultCoverState, PrevalidatedDefaultCoverDeleter>(
            new PrevalidatedDefaultCoverState{
                std::move(validated), std::move(resolved.embeddable_icc), std::move(converter), icc_handling}));
}

OptimizedCover transformPrevalidatedDefaultCover(
    std::span<const Byte> input, const PrevalidatedDefaultCover& prevalidated, bool isProgressive) {
    const auto* state = prevalidated.state();
    throwIf(!state, "Internal Error: Cover image was not prevalidated.");
    return transformCover(input, state->validated, isProgressive, /*defaultMode=*/true,
                          state->converter ? &*state->converter : nullptr, state->icc_handling);
}

std::optional<OptimizedCover> normalizeCarrierCover(std::span<const Byte> input, CoverImageLimits limits) {
    const ValidatedCover validated = validateCoverInput(input, limits);
    if (transformOp(validated.prescan) == static_cast<int>(TJXOP_NONE)) {
        const TransformedJpegInfo info = inspectTransformedJpeg(input);
        if (info.width == validated.prescan.width && info.height == validated.prescan.height && info.quality) {
            return std::nullopt;
        }
    }
    return transformCover(input, validated, /*isProgressive=*/false, /*defaultMode=*/false);
}
