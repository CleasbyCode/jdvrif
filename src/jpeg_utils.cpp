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
#include <format>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <type_traits>
#include <vector>

void TjBufferDeleter::operator()(unsigned char* buffer) noexcept {
    if (buffer) tjFree(buffer);
}

// External linkage so PrevalidatedDefaultCoverState can hold ValidatedCover
// without triggering -Wsubobject-linkage.
namespace jpeg_utils_detail {

// Single-pass prescan of the *input* JPEG: extract SOF dimensions and EXIF
// orientation in one marker walk. Replaces tjDecompressHeader3 plus the
// separate exifPayload/exifOrientation passes (each of which previously
// re-walked the same bytes).
struct JpegPrescan {
    int                     width      = 0;
    int                     height     = 0;
    int                     components = 0;
    std::optional<uint16_t> orientation;
};

// A cover that passed every check made before its transform: the header
// read, confirmed against the frame libjpeg will actually decode.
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
    if (!state_) return {};
    return state_->embeddable_icc;
}

namespace {
using jpeg_utils_detail::JpegPrescan;
using jpeg_utils_detail::ValidatedCover;
// Owns a TurboJPEG handle. tjhandle is a void*, so the unique_ptr holds void;
// callers use only get() and the null test.
struct TjHandleDeleter {
    void operator()(tjhandle handle) const noexcept { tjDestroy(handle); }
};
using TjHandle = std::unique_ptr<std::remove_pointer_t<tjhandle>, TjHandleDeleter>;

// Null when TurboJPEG cannot allocate a handle; callers check.
[[nodiscard]] TjHandle makeDecompressor() {
    return TjHandle(tjInitDecompress());
}

[[nodiscard]] TjHandle makeTransformer() {
    return TjHandle(tjInitTransform());
}

constexpr std::size_t
    EXIF_HEADER_SIZE         = 6,
    TIFF_HEADER_SIZE         = 8,
    IFD_ENTRY_SIZE           = 12,
    DQT_SEARCH_LIMIT         = 32768,
    DQT_8BIT_TABLE_SIZE      = 64,
    DQT_16BIT_TABLE_SIZE     = 128;

constexpr int MIN_IMAGE_DIMENSION = static_cast<int>(carrier_common::MIN_COVER_DIMENSION);
constexpr int MAX_ALLOWED_QUALITY = 97;

[[noreturn]] void throwQualityExceedsMax(int quality) {
    throw std::runtime_error(std::format(
        "Image Error: Estimated quality {} exceeds maximum ({}).\n"
        "For platform compatibility, cover image quality "
        "must be {} or lower.",
        quality, MAX_ALLOWED_QUALITY, MAX_ALLOWED_QUALITY));
}

constexpr uint16_t TAG_ORIENTATION = 0x0112;
constexpr uint16_t TIFF_TYPE_SHORT = 3;

constexpr auto EXIF_SIG = std::to_array<Byte>({'E', 'x', 'i', 'f', '\0', '\0'});

struct TiffReader {
    std::span<const Byte> tiff{};
    bool is_little_endian{false};

    // TIFF fields are stored in the byte order the header declares, so swap only
    // when that disagrees with the host.
    template<typename T>
    [[nodiscard]] std::optional<T> read(std::size_t offset) const {
        if (!spanHasRange(tiff, offset, sizeof(T))) return std::nullopt;
        T value;
        std::memcpy(&value, tiff.data() + offset, sizeof(value));
        const bool needs_swap = is_little_endian != (std::endian::native == std::endian::little);
        return needs_swap ? std::byteswap(value) : value;
    }

    [[nodiscard]] std::optional<uint16_t> read16(std::size_t offset) const { return read<uint16_t>(offset); }
    [[nodiscard]] std::optional<uint32_t> read32(std::size_t offset) const { return read<uint32_t>(offset); }
};

[[nodiscard]] std::optional<TiffReader> makeTiffReader(std::span<const Byte> tiff) {
    if (tiff.size() < TIFF_HEADER_SIZE) return std::nullopt;

    bool is_le;
    if (tiff[0] == 'I' && tiff[1] == 'I') is_le = true;
    else if (tiff[0] == 'M' && tiff[1] == 'M') is_le = false;
    else return std::nullopt;
    return TiffReader{tiff, is_le};
}

[[nodiscard]] std::optional<uint16_t> exifOrientationFromTiff(std::span<const Byte> tiff) {
    const auto reader_opt = makeTiffReader(tiff);
    if (!reader_opt) return std::nullopt;
    const TiffReader reader = *reader_opt;

    const auto magic = reader.read16(2);
    if (!magic || *magic != 0x002A) return std::nullopt;

    const auto ifd_offset_opt = reader.read32(4);
    if (!ifd_offset_opt || !spanHasRange(tiff, *ifd_offset_opt, 2)) return std::nullopt;

    const std::size_t ifd_offset = *ifd_offset_opt;
    const auto entry_count_opt = reader.read16(ifd_offset);
    if (!entry_count_opt) return std::nullopt;

    std::size_t entry_pos = ifd_offset + 2;
    for (uint16_t i = 0; i < *entry_count_opt; ++i) {
        if (!spanHasRange(tiff, entry_pos, IFD_ENTRY_SIZE)) return std::nullopt;

        const auto tag_id = reader.read16(entry_pos);
        if (!tag_id) return std::nullopt;

        if (*tag_id == TAG_ORIENTATION) {
            // EXIF defines Orientation as one SHORT, and browsers ignore the tag
            // stored any other way, so a cover must not be rotated for one.
            const auto type = reader.read16(entry_pos + 2);
            const auto count = reader.read32(entry_pos + 4);
            if (type != TIFF_TYPE_SHORT || count != 1u) return std::nullopt;
            return reader.read16(entry_pos + 8);
        }
        entry_pos += IFD_ENTRY_SIZE;
    }
    return std::nullopt;
}

// The marker-segment walk both header readers share, from just past SOI up to
// SOS. Each segment must start with 0xFF (fill bytes allowed): a bare byte is
// not a marker to libjpeg, which skips it as junk, so trusting it here would
// let a fake SOF supply the dimensions checked against the size limits while
// the decoder uses the real one. FF00 (junk libjpeg discards) and the
// standalone markers are skipped; SOI or EOI before SOS refuses the image.
// visit(marker, marker_offset, payload) sees every other segment and returns
// false to refuse it. True only once SOS is reached.
template<typename Visit>
[[nodiscard]] bool walkHeaderSegments(std::span<const Byte> jpg, Visit&& visit) {
    if (jpg.size() < 4 || !hasJpegSoi(jpg)) return false;

    std::size_t pos = 2;
    while (pos + 2 <= jpg.size()) {
        const auto m = nextJpegMarker(jpg, pos);
        if (!m) return false;
        if (isSoiOrEoiMarker(m->marker)) return false;
        if (m->marker == JPEG_MARKER_STUFFED || markerHasNoLength(m->marker)) {
            pos = m->after_marker;
            continue;
        }
        if (m->marker == JPEG_MARKER_SOS) return true;  // SOS: scan data follows.

        const auto end_opt = jpegSegmentEndAt(jpg, m->after_marker);
        if (!end_opt) return false;
        const std::size_t payload_off = m->after_marker + 2;
        if (!visit(m->marker, m->marker_offset, jpg.subspan(payload_off, *end_opt - payload_off))) return false;
        pos = *end_opt;
    }
    return false;
}

// SOF dimensions and the EXIF orientation of the *input* JPEG, read from the
// first EXIF APP1 wherever it sits (large COM/APPn segments may come first).
[[nodiscard]] std::optional<JpegPrescan> jpegPrescan(std::span<const Byte> jpg) {
    JpegPrescan out;
    bool saw_sof = false;
    const bool complete = walkHeaderSegments(jpg, [&](Byte marker, std::size_t, std::span<const Byte> payload) {
        if (isSofMarker(marker)) {
            // A second frame header is either hierarchical JPEG (unsupported)
            // or an attempt to make this scan and the decoder disagree.
            if (saw_sof || payload.size() < 6) return false;
            saw_sof = true;
            const int components = static_cast<int>(payload[5]);
            const std::size_t component_bytes = static_cast<std::size_t>(components) * 3;
            if (components == 0 || component_bytes > payload.size() - 6) return false;
            out.height = loadBe16At(payload, 1);
            out.width  = loadBe16At(payload, 3);
            out.components = components;
        } else if (marker == JPEG_MARKER_APP1 && !out.orientation &&
                   payload.size() >= EXIF_HEADER_SIZE &&
                   std::ranges::equal(payload.first(EXIF_HEADER_SIZE), EXIF_SIG)) {
            out.orientation = exifOrientationFromTiff(payload.subspan(EXIF_HEADER_SIZE));
        }
        return true;
    });
    if (!complete) return std::nullopt;
    return out;
}

// Single-pass scan of the *transformed* JPEG: locate the first DQT marker
// (used as the trim offset), read the transformed dimensions, and estimate
// quality from the quantization table actually selected by the first SOF
// component. JPEG quantization table IDs are not required to start at zero.
struct TransformedJpegInfo {
    std::size_t offset  = 0;
    int         width   = 0;
    int         height  = 0;
    bool        progressive = false;
    std::optional<int> quality;
    std::optional<std::pair<std::size_t, std::size_t>> adobe_segment;
};

// Colour space plus chroma subsampling, from TurboJPEG's header values.
[[nodiscard]] std::string_view colorLayoutName(int subsamp, int colorspace) {
    switch (colorspace) {
        case TJCS_GRAY: return "Grayscale";
        case TJCS_RGB:  return "RGB";
        case TJCS_CMYK: return "CMYK";
        default: break;
    }
    const bool ycck = colorspace == TJCS_YCCK;
    switch (subsamp) {
        case TJSAMP_444: return ycck ? "YCCK 4:4:4" : "YCbCr 4:4:4";
        case TJSAMP_422: return ycck ? "YCCK 4:2:2" : "YCbCr 4:2:2";
        case TJSAMP_420: return ycck ? "YCCK 4:2:0" : "YCbCr 4:2:0";
        case TJSAMP_440: return ycck ? "YCCK 4:4:0" : "YCbCr 4:4:0";
        case TJSAMP_411: return ycck ? "YCCK 4:1:1" : "YCbCr 4:1:1";
        case TJSAMP_GRAY: return "Grayscale";
        default: return ycck ? "YCCK (non-standard subsampling)" : "YCbCr (non-standard subsampling)";
    }
}

// libjpeg writes an Adobe APP14 segment for RGB output, and its transform flag
// is what tells a decoder the coefficients are RGB: without it, component IDs
// 1,2,3 are read as YCbCr and the colours come out wrong. The trim to the first
// DQT would drop it, so it is moved to sit just before the DQT (whole segments
// are reordered, so the full JPEG stays valid) and the trim keeps it. Returns
// the new trim offset; anything unexpected leaves the layout untouched.
[[nodiscard]] std::size_t keepAdobeSegment(std::span<Byte> jpg, const TransformedJpegInfo& info) {
    if (!info.adobe_segment || info.offset > jpg.size()) return info.offset;
    const auto [pos, segment_size] = *info.adobe_segment;
    if (pos > info.offset || segment_size > info.offset - pos) return info.offset;
    const auto first = jpg.begin() + static_cast<std::ptrdiff_t>(pos);
    std::rotate(first,
        first + static_cast<std::ptrdiff_t>(segment_size),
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
            if (out.offset == 0 && marker_offset <= DQT_SEARCH_LIMIT - 2) {
                out.offset = marker_offset;
            }
            std::size_t tp = 0;
            while (tp < payload.size()) {
                const Byte header    = payload[tp++];
                const Byte precision = (header >> 4) & 0x0F;
                const Byte table_id  = header & 0x0F;
                if (precision > 1 || table_id >= table_qualities.size()) return false;

                const std::size_t table_size = (precision == 0)
                    ? DQT_8BIT_TABLE_SIZE : DQT_16BIT_TABLE_SIZE;
                if (table_size > payload.size() - tp) return false;
                const std::span<const Byte> table = payload.subspan(tp, table_size);

                int sum = 0;
                if (precision == 0) {
                    sum = std::ranges::fold_left(table, 0,
                        [](int acc, Byte b) static { return acc + static_cast<int>(b); });
                } else {
                    for (std::size_t i = 0; i < 64; ++i) {
                        sum += loadBe16At(table, i * 2);
                    }
                }
                // Same estimator the X-Twitter carrier uses, so the two can never
                // disagree about whether a table is above Q97.
                table_qualities[table_id] =
                    carrier_common::estimateQualityFromLumaSum(static_cast<std::uint64_t>(sum));
                tp += table_size;
            }
        } else if (isSofMarker(marker)) {
            if (payload.size() < 9) return false;
            const std::size_t components = payload[5];
            if (components == 0 || components > (payload.size() - 6) / 3) return false;

            out.height = loadBe16At(payload, 1);
            out.width  = loadBe16At(payload, 3);
            primary_table_id = payload[8];
            out.progressive = isProgressiveSofMarker(marker);
        }
        return true;
    });
    if (!complete) return {};

    if (primary_table_id && *primary_table_id < table_qualities.size()) {
        out.quality = table_qualities[*primary_table_id];
    }
    return out;
}

[[nodiscard]] int getTransformOp(uint16_t orientation) {
    switch (orientation) {
        case 2: return TJXOP_HFLIP;
        case 3: return TJXOP_ROT180;
        case 4: return TJXOP_VFLIP;
        case 5: return TJXOP_TRANSPOSE;
        case 6: return TJXOP_ROT90;
        case 7: return TJXOP_TRANSVERSE;
        case 8: return TJXOP_ROT270;
        default: return TJXOP_NONE;
    }
}

// The scans libjpeg would decode: SOS markers up to EOI. Marker segments are
// skipped by their length, so FF DA bytes inside an APPn or COM payload (an
// EXIF thumbnail, say) are not counted. Entropy-coded data is walked a byte at
// a time: an FF there is followed by 00 or a restart code, and any other
// marker byte ends the scan for libjpeg too. The bitwise twin of the count
// jpeg_safety::ProgressMonitor makes, available before a decode starts.
[[nodiscard]] std::size_t countScans(std::span<const Byte> jpg) noexcept {
    std::size_t count = 0;
    std::size_t pos = 2;  // past SOI
    const Byte* const data = jpg.data();
    const std::size_t size = jpg.size();
    while (pos + 1 < size) {
        if (data[pos] != JPEG_MARKER_PREFIX) {
            // Jump straight to the next 0xFF in entropy-coded scan data.
            const void* const found = std::memchr(data + pos, JPEG_MARKER_PREFIX, size - pos - 1);
            if (found == nullptr) break;
            pos = static_cast<std::size_t>(static_cast<const Byte*>(found) - data);
        }
        const Byte marker = data[pos + 1];
        if (marker == JPEG_MARKER_PREFIX) {  // fill byte
            ++pos;
            continue;
        }
        if (marker == JPEG_MARKER_STUFFED || markerHasNoLength(marker) || marker == JPEG_MARKER_SOI) {
            pos += 2;  // stuffed FF, TEM, RSTn, SOI: no length field
            continue;
        }
        if (marker == JPEG_MARKER_EOI) break;  // EOI
        const auto length = jpegSegmentLengthAt(jpg, pos + 2);
        if (!length) break;  // truncated header or length < 2 (libjpeg refuses the image here)
        if (marker == JPEG_MARKER_SOS) ++count;
        pos += 2 + *length;  // a scan's entropy-coded data follows its header
    }
    return count;
}

// The scan limit the carriers' own decoders enforce, applied before the one
// decode jdvrif cannot monitor. TurboJPEG's own limit (TJFLAG_LIMITSCANS) is
// 500 scans, and its progress monitor ignores Ctrl+C.
void requireScanLimit(std::span<const Byte> jpg) {
    if (countScans(jpg) > static_cast<std::size_t>(jpeg_safety::MAX_INPUT_SCANS)) {
        throw std::runtime_error(std::format(
            "JPEG error: Progressive scan limit exceeded (maximum {} scans).", jpeg_safety::MAX_INPUT_SCANS));
    }
}

// Rewrites frame (SOF) and scan (SOS) component identifiers in place to match
// the cover's actual JPEG colour space. After optimizeImage strips JFIF APP0
// (and tjTransform drops Adobe APP14 transform=1), non-canonical IDs such as
// 'R','G','B' on a YCbCr frame would otherwise cause decoders to reinterpret
// YCbCr coefficients as raw RGB (or warn on unknown IDs like 0,1,2).
void canonicalizeJpegComponentIds(std::span<Byte> jpg, int colorspace) {
    std::array<Byte, 3> target_storage{};
    std::size_t expected_components = 0;
    if (colorspace == TJCS_GRAY) {
        target_storage = {1, 0, 0};
        expected_components = 1;
    } else if (colorspace == TJCS_YCbCr) {
        target_storage = {1, 2, 3};
        expected_components = 3;
    } else if (colorspace == TJCS_RGB) {
        target_storage = {'R', 'G', 'B'};
        expected_components = 3;
    } else {
        throwError("Image Error: Unsupported JPEG color space.");
    }
    const std::span<const Byte> target_ids(target_storage.data(), expected_components);

    throwIf(jpg.size() < 4 || !hasJpegSoi(jpg), "Image Error: Failed to parse transformed JPEG header.");

    bool saw_sof = false;
    bool saw_sos = false;
    std::array<Byte, 3> old_ids{};
    std::size_t pos = 2;

    while (pos < jpg.size()) {
        const auto m = nextJpegMarker(jpg, pos);
        throwIf(!m, "Image Error: Failed to parse transformed JPEG markers.");
        if (m->marker == JPEG_MARKER_EOI) break;
        if (m->marker == JPEG_MARKER_SOI || m->marker == JPEG_MARKER_STUFFED) {
            throwError("Image Error: Malformed marker in transformed JPEG.");
        }
        if (markerHasNoLength(m->marker)) {
            pos = m->after_marker;
            continue;
        }

        const auto end_opt = jpegSegmentEndAt(jpg, m->after_marker);
        throwIf(!end_opt, "Image Error: Truncated marker segment in transformed JPEG.");
        const std::size_t payload_off = m->after_marker + 2;
        const std::span<Byte> payload = jpg.subspan(payload_off, *end_opt - payload_off);
        pos = *end_opt;

        if (isSofMarker(m->marker)) {
            throwIf(
                saw_sof || saw_sos || payload.size() != 6 + 3 * expected_components ||
                    payload[5] != expected_components,
                "Image Error: Malformed JPEG frame header.");
            bool already_canonical = true;
            for (std::size_t c = 0; c < expected_components; ++c) {
                const Byte cid = payload[6 + 3 * c];
                for (std::size_t prev = 0; prev < c; ++prev) {
                    throwIf(old_ids[prev] == cid, "Image Error: Duplicate JPEG component identifier.");
                }
                old_ids[c] = cid;
                if (cid != target_ids[c]) already_canonical = false;
            }
            if (already_canonical) return;
            for (std::size_t c = 0; c < expected_components; ++c) {
                payload[6 + 3 * c] = target_ids[c];
            }
            saw_sof = true;
        } else if (m->marker == JPEG_MARKER_SOS) {
            throwIf(!saw_sof || payload.size() < 4, "Image Error: Malformed JPEG scan header.");
            const std::size_t ns = payload[0];
            throwIf(
                ns == 0 || ns > expected_components || payload.size() != 1 + 2 * ns + 3,
                "Image Error: Malformed JPEG scan header.");
            for (std::size_t j = 0; j < ns; ++j) {
                const Byte cs = payload[1 + 2 * j];
                std::size_t match = expected_components;
                for (std::size_t c = 0; c < expected_components; ++c) {
                    if (old_ids[c] == cs) {
                        match = c;
                        break;
                    }
                }
                throwIf(match == expected_components, "Image Error: Malformed JPEG scan component selector.");
                payload[1 + 2 * j] = target_ids[match];
            }
            saw_sos = true;

            // Fast-skip entropy-coded scan data up to the terminating marker.
            const Byte* const data = jpg.data();
            const std::size_t size = jpg.size();
            while (pos < size) {
                if (data[pos] != JPEG_MARKER_PREFIX) {
                    const void* const found = std::memchr(data + pos, JPEG_MARKER_PREFIX, size - pos);
                    if (found == nullptr) {
                        pos = size;
                        break;
                    }
                    pos = static_cast<std::size_t>(static_cast<const Byte*>(found) - data);
                }
                std::size_t ff = pos;
                while (ff + 1 < size && data[ff + 1] == JPEG_MARKER_PREFIX) {
                    ++ff;
                }
                if (ff + 1 >= size) {
                    pos = size;
                    break;
                }
                const Byte next = data[ff + 1];
                if (next == JPEG_MARKER_STUFFED ||
                    (next >= JPEG_MARKER_RST0 && next <= JPEG_MARKER_RST7)) {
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

// Re-encodes an already-oriented cover whose >716-byte LUT/Lab source ICC
// profile cannot fit in the default ICC container, mapping pixels to sRGB
// (3-component) or sGray (1-component) while preserving subsampling and
// quantization where possible.
[[nodiscard]] vBytes convertCoverPixelsToDefaultSrgb(
    std::span<const Byte> input_jpeg,
    const icc_profile::IccToDefaultSrgbConverter& converter,
    bool is_grayscale,
    bool is_progressive,
    bool enforce_quality_limit,
    int fallback_quality) {

    throwIfSignalCancellationRequested();
    jpeg_codec::requireMemorySource(input_jpeg);

    struct ReencodePlan {
        bool preserve_subsampling{false};
        bool preserve_quant_tables{false};
        std::array<int, 3> h_samp{1, 1, 1};
        std::array<int, 3> v_samp{1, 1, 1};
        std::array<int, 3> q_slot{0, 1, 1};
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

    const bool src_matches_target_cs = is_grayscale
        ? (state->source.num_components == 1)
        : (state->source.num_components == 3 && state->source.jpeg_color_space == JCS_YCbCr);
    if (src_matches_target_cs) {
        plan->preserve_subsampling = !is_grayscale;
        bool all_tables_ok = true;
        for (int c = 0; c < state->source.num_components; ++c) {
            const jpeg_component_info& ci = state->source.comp_info[c];
            plan->h_samp[static_cast<std::size_t>(c)] = ci.h_samp_factor;
            plan->v_samp[static_cast<std::size_t>(c)] = ci.v_samp_factor;
            const int slot = ci.quant_tbl_no;
            const JQUANT_TBL* tbl = jpeg_codec::componentQuantTable(state->source, c);
            if (tbl == nullptr || slot < 0 || slot >= NUM_QUANT_TBLS) {
                all_tables_ok = false;
                break;
            }
            plan->q_slot[static_cast<std::size_t>(c)] = slot;
            if (!plan->has_q[static_cast<std::size_t>(slot)]) {
                for (std::size_t i = 0; i < DCTSIZE2; ++i) {
                    if (tbl->quantval[i] == 0) {
                        all_tables_ok = false;
                        break;
                    }
                    plan->q_tables[static_cast<std::size_t>(slot)][i] = tbl->quantval[i];
                }
                plan->has_q[static_cast<std::size_t>(slot)] = true;
            }
            if (!all_tables_ok) break;
        }
        plan->preserve_quant_tables = all_tables_ok;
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
        if (plan->preserve_subsampling) {
            for (std::size_t c = 0; c < 3; ++c) {
                state->destination.comp_info[c].h_samp_factor = plan->h_samp[c];
                state->destination.comp_info[c].v_samp_factor = plan->v_samp[c];
            }
        } else {
            // Preserve full 4:4:4 chroma resolution when converting an RGB JPEG.
            for (std::size_t c = 0; c < 3; ++c) {
                state->destination.comp_info[c].h_samp_factor = 1;
                state->destination.comp_info[c].v_samp_factor = 1;
            }
        }
    }

    if (plan->preserve_quant_tables) {
        for (int slot = 0; slot < NUM_QUANT_TBLS; ++slot) {
            if (plan->has_q[static_cast<std::size_t>(slot)]) {
                jpeg_add_quant_table(
                    &state->destination,
                    slot,
                    plan->q_tables[static_cast<std::size_t>(slot)].data(),
                    100,
                    TRUE);
            }
        }
        for (int c = 0; c < state->destination.num_components; ++c) {
            state->destination.comp_info[c].quant_tbl_no = plan->q_slot[static_cast<std::size_t>(c)];
        }
    } else {
        const int target_q = std::clamp(fallback_quality, 1, enforce_quality_limit ? MAX_ALLOWED_QUALITY : 100);
        jpeg_set_quality(&state->destination, target_q, TRUE);
    }

    state->destination.optimize_coding = TRUE;
    if (is_progressive) {
        jpeg_simple_progression(&state->destination);
    }

    jpeg_start_compress(&state->destination, TRUE);
    const std::size_t row_bytes =
        static_cast<std::size_t>(state->source.output_width) *
        static_cast<std::size_t>(state->source.output_components);
    row->resize(row_bytes);

    while (state->source.output_scanline < state->source.output_height) {
        throwIfSignalCancellationRequested();
        JSAMPROW scanline = row->data();
        jpeg_read_scanlines(&state->source, &scanline, 1);
        if (is_grayscale) {
            for (JSAMPLE& sample : *row) {
                sample = converter.mapGray(static_cast<Byte>(sample));
            }
        } else {
            for (std::size_t x = 0; x + 2 < row_bytes; x += 3) {
                const auto mapped = converter.mapRgb(
                    static_cast<Byte>((*row)[x]),
                    static_cast<Byte>((*row)[x + 1]),
                    static_cast<Byte>((*row)[x + 2]));
                (*row)[x] = mapped[0];
                (*row)[x + 1] = mapped[1];
                (*row)[x + 2] = mapped[2];
            }
        }
        jpeg_write_scanlines(&state->destination, &scanline, 1);
    }

    jpeg_finish_compress(&state->destination);
    jpeg_finish_decompress(&state->source);
    return state->takeOutput();
}

// The checks optimizeImage makes before its transform, in its order, with its
// errors: a parseable header, dimensions and components within the limits, at
// most MAX_INPUT_SCANS scans, and the frame libjpeg will actually decode.
[[nodiscard]] ValidatedCover validateCoverInput(std::span<const Byte> input, CoverImageLimits limits) {
    throwIfSignalCancellationRequested();
    throwIf(input.empty(), "JPG image is empty!");

    const auto prescan = jpegPrescan(input);
    throwIf(!prescan || prescan->width == 0 || prescan->height == 0, "Image Error: Failed to parse JPEG header.");

    if (prescan->width < MIN_IMAGE_DIMENSION || prescan->height < MIN_IMAGE_DIMENSION) {
        throw std::runtime_error(std::format(
            "Image Error: Dimensions {}x{} are too small.\n"
            "For platform compatibility, cover image must be "
            "at least {}px for both width and height.",
            prescan->width, prescan->height, MIN_IMAGE_DIMENSION));
    }

    const std::uint64_t pixel_count =
        static_cast<std::uint64_t>(prescan->width) *
        static_cast<std::uint64_t>(prescan->height);
    if (static_cast<std::uint64_t>(prescan->width) > limits.max_dimension ||
        static_cast<std::uint64_t>(prescan->height) > limits.max_dimension ||
        pixel_count > limits.max_pixels) {
        throw std::runtime_error(std::format(
            "Image Error: Dimensions {}x{} exceed the safe cover-image limit "
            "({}px per dimension and {} total pixels).",
            prescan->width, prescan->height,
            limits.max_dimension, limits.max_pixels));
    }

    if (prescan->components != 1 && prescan->components != 3) {
        throw std::runtime_error(std::format(
            "Image Error: Unsupported JPEG color space ({} components). "
            "CMYK/YCCK cover images must be converted to RGB before use.",
            prescan->components));
    }

    requireScanLimit(input);

    const TjHandle decompressor = makeDecompressor();
    throwIf(!decompressor, "tjInitDecompress() failed");

    // Confirm the limits above were checked against the frame libjpeg will
    // actually decode. Header parsing allocates nothing image-sized, so this
    // runs before tjTransform commits to the full decode.
    int header_width = 0, header_height = 0, subsamp = 0, colorspace = 0;
    const int header_rc = tjDecompressHeader3(
        decompressor.get(),
        input.data(),
        static_cast<unsigned long>(input.size()),
        &header_width, &header_height, &subsamp, &colorspace);
    throwIf(
        header_rc != 0 ||
            header_width != prescan->width ||
            header_height != prescan->height,
        "Image Error: Failed to parse JPEG header.");
    throwIf(
        colorspace != TJCS_GRAY && colorspace != TJCS_YCbCr && colorspace != TJCS_RGB,
        "Image Error: Unsupported JPEG color space.");

    return ValidatedCover{.prescan = *prescan, .colorspace = colorspace};
}

[[nodiscard]] int transformOp(const JpegPrescan& prescan) {
    return prescan.orientation
        .transform(getTransformOp)
        .value_or(static_cast<int>(TJXOP_NONE));
}

[[nodiscard]] PrevalidatedDefaultCoverState prevalidateCoverWithColor(
    std::span<const Byte> input,
    CoverImageLimits limits) {
    ValidatedCover validated = validateCoverInput(input, limits);
    const TransformedJpegInfo input_info = inspectTransformedJpeg(input);
    if (input_info.quality && *input_info.quality > MAX_ALLOWED_QUALITY) {
        throwQualityExceedsMax(*input_info.quality);
    }

    const std::optional<vBytes> source_icc =
        icc_profile::extractSourceIccProfile(input, validated.prescan.components);
    icc_profile::ResolvedCoverIcc resolved_icc = icc_profile::resolveCoverIccForDefaultMode(
        validated.prescan.components,
        source_icc ? std::span<const Byte>(*source_icc) : std::span<const Byte>{});

    std::optional<icc_profile::IccToDefaultSrgbConverter> converter;
    if (resolved_icc.needs_pixel_conversion) {
        throwIf(!source_icc, "Internal Error: Missing source ICC profile for conversion.");
        converter.emplace(validated.prescan.components, *source_icc);
    }

    CoverIccHandling icc_handling = CoverIccHandling::none;
    switch (resolved_icc.source) {
        case icc_profile::ResolvedIccSource::builtin:
            break;
        case icc_profile::ResolvedIccSource::source_verbatim:
            icc_handling = CoverIccHandling::source_retained;
            break;
        case icc_profile::ResolvedIccSource::source_compacted:
            icc_handling = CoverIccHandling::source_compacted;
            break;
        case icc_profile::ResolvedIccSource::converted:
            icc_handling = validated.prescan.components == 1
                ? CoverIccHandling::converted_to_sgray
                : CoverIccHandling::converted_to_srgb;
            break;
    }

    return PrevalidatedDefaultCoverState{
        .validated = std::move(validated),
        .embeddable_icc = std::move(resolved_icc.embeddable_icc),
        .converter = std::move(converter),
        .icc_handling = icc_handling,
    };
}

// The lossless transform and the checks on its output.
[[nodiscard]] OptimizedCover transformCover(
    std::span<const Byte> input,
    const ValidatedCover& validated,
    bool isProgressive,
    bool enforceQualityLimit,
    bool needColorLayout = true,
    const icc_profile::IccToDefaultSrgbConverter* converter = nullptr,
    CoverIccHandling icc_handling = CoverIccHandling::none) {
    const TjHandle transformer = makeTransformer();
    throwIf(!transformer, "tjInitTransform() failed");
    const int xop = transformOp(validated.prescan);

    tjtransform xform{};
    xform.op      = xop;
    xform.options = TJXOPT_COPYNONE | TJXOPT_TRIM;
    if (isProgressive) xform.options |= TJXOPT_PROGRESSIVE;

    std::unique_ptr<unsigned char, TjBufferDeleter> dst_buf;
    unsigned long dst_size = 0;

    // TurboJPEG owns its libjpeg progress monitor internally, so Ctrl+C is
    // noticed only once this call returns. requireScanLimit has already held
    // the input to MAX_INPUT_SCANS, which bounds that wait: the worst cover
    // within the limits (Reddit's 8192x8192, 4:4:4, 100 scans, rotated) runs
    // about 2 s here. TJFLAG_STOPONWARNING stops at the first corrupt-data
    // warning instead of decoding on to a failure reported at the end.
    const int transform_rc = tjTransform(
        transformer.get(),
        input.data(),
        static_cast<unsigned long>(input.size()),
        1,
        // C++23: std::out_ptr adopts the buffer as the call returns, before the
        // result is checked: a failed transform can still have allocated one,
        // and this frees it on every exit path from here on.
        std::out_ptr(dst_buf),
        &dst_size,
        &xform,
        TJFLAG_LIMITSCANS | TJFLAG_STOPONWARNING);

    if (transform_rc != 0) {
        throw std::runtime_error(std::format("tjTransform: {}", tjGetErrorStr2(transformer.get())));
    }
    throwIfSignalCancellationRequested();
    throwIf(!dst_buf || dst_size == 0, "tjTransform: produced an empty output buffer.");

    std::span<const Byte> result(
        reinterpret_cast<const Byte*>(dst_buf.get()), static_cast<std::size_t>(dst_size));
    TransformedJpegInfo transformed = inspectTransformedJpeg(result);

    throwIf(
        transformed.width == 0 || transformed.height == 0,
        "Image Error: Failed to parse transformed JPEG header.");
    if (transformed.width < MIN_IMAGE_DIMENSION ||
        transformed.height < MIN_IMAGE_DIMENSION) {
        throw std::runtime_error(std::format(
            "Image Error: Lossless orientation/MCU trimming reduced dimensions "
            "to {}x{}. Cover image must remain at least {}px for both width and height.",
            transformed.width, transformed.height, MIN_IMAGE_DIMENSION));
    }

    throwIf(
        !transformed.quality,
        "Image File Error: Quantization table referenced by JPEG components "
        "was not found (corrupt or unsupported JPG).");
    if (enforceQualityLimit && *transformed.quality > MAX_ALLOWED_QUALITY) {
        throwQualityExceedsMax(*transformed.quality);
    }
    throwIf(
        transformed.offset == 0 || transformed.offset >= dst_size,
        "Image File Error: No DQT segment found (corrupt or unsupported JPG).");

    int out_width = 0, out_height = 0, out_subsamp = -1, out_colorspace = validated.colorspace;
    if (tjDecompressHeader3(transformer.get(), dst_buf.get(), dst_size,
            &out_width, &out_height, &out_subsamp, &out_colorspace) != 0) {
        out_subsamp = -1;
        out_colorspace = validated.colorspace;
    }

    if (converter != nullptr) {
        const vBytes converted = convertCoverPixelsToDefaultSrgb(
            result,
            *converter,
            validated.prescan.components == 1,
            isProgressive,
            enforceQualityLimit,
            *transformed.quality);
        throwIf(
            converted.empty() ||
                converted.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()),
            "Image Error: Converted cover image size is invalid.");
        std::unique_ptr<unsigned char, TjBufferDeleter> new_buf(
            tjAlloc(static_cast<int>(converted.size())));
        throwIf(!new_buf, "tjAlloc() failed");
        std::memcpy(new_buf.get(), converted.data(), converted.size());
        dst_buf = std::move(new_buf);
        dst_size = static_cast<unsigned long>(converted.size());
        result = std::span<const Byte>(
            reinterpret_cast<const Byte*>(dst_buf.get()), static_cast<std::size_t>(dst_size));

        transformed = inspectTransformedJpeg(result);
        throwIf(
            transformed.width == 0 || transformed.height == 0 ||
                !transformed.quality ||
                transformed.offset == 0 || transformed.offset >= dst_size,
            "Image Error: Failed to parse color-converted JPEG header.");
        out_subsamp = -1;
        out_colorspace = (validated.prescan.components == 1) ? TJCS_GRAY : TJCS_YCbCr;
        if (tjDecompressHeader3(transformer.get(), dst_buf.get(), dst_size,
                &out_width, &out_height, &out_subsamp, &out_colorspace) != 0) {
            out_subsamp = -1;
            out_colorspace = (validated.prescan.components == 1) ? TJCS_GRAY : TJCS_YCbCr;
        }
    }

    const std::span<Byte> mutable_result(
        reinterpret_cast<Byte*>(dst_buf.get()), static_cast<std::size_t>(dst_size));
    canonicalizeJpegComponentIds(mutable_result, out_colorspace);

    // Report-only: a layout TurboJPEG cannot name (a rotated 4:1:1 cover, say)
    // is described as non-standard rather than refused. normalizeCarrierCover
    // never reads color_layout.
    const std::string_view color_layout =
        needColorLayout ? colorLayoutName(out_subsamp, out_colorspace) : std::string_view{};

    const std::size_t cover_offset = keepAdobeSegment(mutable_result, transformed);

    // Hand over the turbojpeg buffer itself; the leading markers before the
    // first DQT (bar a kept Adobe segment) are skipped by the offset rather
    // than copied away.
    return OptimizedCover(
        std::move(dst_buf),
        cover_offset,
        static_cast<std::size_t>(dst_size) - cover_offset,
        transformed.offset - cover_offset,
        CoverImageInfo{
            .width = transformed.width,
            .height = transformed.height,
            .quality = *transformed.quality,
            .orientation_applied = xop != static_cast<int>(TJXOP_NONE),
            .progressive = transformed.progressive,
            .color_layout = color_layout,
            .icc_handling = icc_handling,
        });
}

} // namespace

PrevalidatedDefaultCover prevalidateDefaultCover(
    std::span<const Byte> input,
    CoverImageLimits limits) {
    auto state = std::unique_ptr<PrevalidatedDefaultCoverState, PrevalidatedDefaultCoverDeleter>(
        new PrevalidatedDefaultCoverState(
            prevalidateCoverWithColor(input, limits)));
    return PrevalidatedDefaultCover(std::move(state));
}

OptimizedCover transformPrevalidatedDefaultCover(
    std::span<const Byte> input,
    const PrevalidatedDefaultCover& prevalidated,
    bool isProgressive) {
    const PrevalidatedDefaultCoverState* const state = prevalidated.state();
    throwIf(!state, "Internal Error: Cover image was not prevalidated.");
    return transformCover(
        input,
        state->validated,
        isProgressive,
        /*enforceQualityLimit=*/true,
        /*needColorLayout=*/true,
        state->converter ? &*state->converter : nullptr,
        state->icc_handling);
}

OptimizedCover optimizeImage(
    std::span<const Byte> input,
    bool isProgressive,
    bool enforceQualityLimit,
    CoverImageLimits limits) {
    return transformCover(
        input,
        validateCoverInput(input, limits),
        isProgressive,
        enforceQualityLimit,
        /*needColorLayout=*/true);
}

std::optional<OptimizedCover> normalizeCarrierCover(std::span<const Byte> input, CoverImageLimits limits) {
    const ValidatedCover validated = validateCoverInput(input, limits);
    // No orientation to apply means no flip, rotation or MCU trim; then the
    // checks optimizeImage makes on its output can be made on the input's
    // own frame and tables, and the cover goes to the carrier as it is.
    if (transformOp(validated.prescan) == static_cast<int>(TJXOP_NONE)) {
        const TransformedJpegInfo info = inspectTransformedJpeg(input);
        if (info.width == validated.prescan.width &&
            info.height == validated.prescan.height &&
            info.quality) {
            return std::nullopt;
        }
    }
    return transformCover(
        input,
        validated,
        /*isProgressive=*/false,
        /*enforceQualityLimit=*/false,
        /*needColorLayout=*/false);
}
