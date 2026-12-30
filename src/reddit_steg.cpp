#include "reddit_steg.h"
#include "carrier_common.h"
#include "carrier_parallel.h"
#include "encryption_internal.h"
#include "jpeg_codec_common.h"
#include "signal_utils.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <csetjmp>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace {

using carrier_common::CarrierPrf;
using carrier_common::crc32;
using carrier_common::fail;
using carrier_common::FastU32Divisor;
using carrier_common::scaledQuantTable;
using carrier_common::STD_CHROMA_Q50;
using carrier_common::STD_LUMA_Q50;

// RQSTEG3: keyed SipHash-2-4 Fisher-Yates positions, whitening, and QIM dither.
constexpr std::array<Byte, 8> CARRIER_MAGIC{'R', 'Q', 'S', 'T', 'E', 'G', '3', 0};
constexpr Byte CARRIER_VERSION = 3;
constexpr carrier_common::EnvelopeFormat REDDIT_ENVELOPE_FORMAT{
    .name = "Reddit",
    .magic = {'J', 'D', 'V', 'R', 'I', 'F', 'R', '1'},
    .kdf_metadata_bytes = KDF_METADATA_REGION_BYTES,
};

constexpr Byte HEADER_COPIES = 17, PAYLOAD_COPIES = 3;
constexpr int
    QIM_STEP = 8, CARRIER_QUALITY = 75, MAX_RECOMPRESSION_ITERS = 6,
    TARGET_FLIP_DISTANCE = 5, MIN_EMBED_FLIP_DISTANCE = 1, MIN_PROBE_FLIP_DISTANCE = 2,
    DC_DEADZONE_NUDGE = 2, SYMBOL_HIST_RADIUS = QIM_STEP / 2 + 1;
constexpr std::size_t SYMBOL_HIST_SIZE = static_cast<std::size_t>(2 * SYMBOL_HIST_RADIUS + 1);
static_assert(SYMBOL_HIST_RADIUS == 5 && SYMBOL_HIST_SIZE == 11U);

constexpr std::size_t MIN_USABLE_ENVELOPE_BYTES =
    carrier_common::ENVELOPE_PREFIX_BYTES + KDF_METADATA_REGION_BYTES + 24U;
static_assert(MIN_USABLE_ENVELOPE_BYTES == 96U);

constexpr std::uint64_t
    HEADER_DOMAIN         = 0x4845414445527631ULL,
    PAYLOAD_DOMAIN        = 0x5041594c4f414431ULL,
    HEADER_LAYOUT_DOMAIN  = 0x5251534c41594831ULL,
    PAYLOAD_LAYOUT_DOMAIN = 0x5251534c41595031ULL;

constexpr std::size_t RQSTEG_HEADER_BITS = carrier_common::CARRIER_HEADER_BYTES * 8;
constexpr std::uint64_t MIN_HEADER_LUMINANCE_BLOCKS =
    static_cast<std::uint64_t>(RQSTEG_HEADER_BITS) * HEADER_COPIES;
constexpr std::uint64_t MIN_SQUARE_COVER_SIDE = [] {
    std::uint64_t s = 1;
    while (s * s < MIN_HEADER_LUMINANCE_BLOCKS) ++s;
    return s * 8;
}();

using jpeg_codec::ZIGZAG_TO_NATURAL;
constexpr std::array<Byte, 1> HEADER_FREQUENCIES{ZIGZAG_TO_NATURAL[4]};
constexpr std::array<Byte, 10> PAYLOAD_FREQUENCIES{
    ZIGZAG_TO_NATURAL[5],  ZIGZAG_TO_NATURAL[6],  ZIGZAG_TO_NATURAL[7],  ZIGZAG_TO_NATURAL[8],
    ZIGZAG_TO_NATURAL[9],  ZIGZAG_TO_NATURAL[10], ZIGZAG_TO_NATURAL[11], ZIGZAG_TO_NATURAL[12],
    ZIGZAG_TO_NATURAL[13], ZIGZAG_TO_NATURAL[14],
};

struct ImageInfo : jpeg_codec::HeaderInfo {
    bool is_q75{false};
};

struct Carrier {
    std::uint32_t bit_index;
    std::uint16_t block_column;
    Byte coefficient_index;
    Byte dither_and_whitening;

    [[nodiscard]] static constexpr Byte packDitherAndWhitening(Byte dither, bool whitening) noexcept {
        return static_cast<Byte>((static_cast<unsigned int>(dither) << 1U) | (whitening ? 1U : 0U));
    }
    [[nodiscard]] constexpr bool whiteningBit() const noexcept { return (dither_and_whitening & 1U) != 0U; }
    [[nodiscard]] constexpr Byte dither() const noexcept {
        return static_cast<Byte>(static_cast<unsigned int>(dither_and_whitening) >> 1U);
    }
};
static_assert(QIM_STEP > 0 && QIM_STEP <= 128 && sizeof(Carrier) == 8);

struct CarrierSet {
    carrier_common::WipedVector<std::size_t> row_offsets;
    carrier_common::DefaultInitWipedVector<Carrier> carriers;
    void wipeAndRelease() noexcept {
        carrier_common::wipeAndRelease(row_offsets);
        carrier_common::wipeAndRelease(carriers);
    }
};

struct DecodedSymbol { bool bit{false}; int confidence{0}; };

using Score = std::int8_t;
static_assert(static_cast<int>(std::max(HEADER_COPIES, PAYLOAD_COPIES)) * (QIM_STEP / 2 + 1) <=
              std::numeric_limits<Score>::max());

// Heap-owned state across libjpeg setjmp/longjmp.
struct CodecLocals {
    CodecLocals() = default;
    CodecLocals(const CodecLocals&) = delete;
    CodecLocals& operator=(const CodecLocals&) = delete;
    ~CodecLocals() {
        carrier_common::wipeAndRelease(header_bytes);
        carrier_common::wipeAndRelease(payload_bytes);
    }

    CarrierSet carriers;
    carrier_common::WipedVector<Score> scores;
    vBytes header_bytes, payload_bytes;
    std::optional<carrier_common::CarrierHeader> header;
    struct KeyedPrf {
        explicit KeyedPrf(const CarrierKey128& k) noexcept : prf(CarrierPrf::keyed(k)) {}
        CarrierPrf prf;
    };
    std::optional<KeyedPrf> keyed;
    bool reading_header{false};
};

constexpr const char* REDDIT_CORRUPT_ERROR = "File Extraction Error: Reddit embedded data is corrupt!";
constexpr const char* NON_Q75_CARRIER_ERROR =
    "Internal Error: Reddit carrier does not use the standard quality-75 quantization tables.";
constexpr carrier_common::CarrierHeaderFormat HEADER_FORMAT{
    .name = "Reddit",
    .magic = CARRIER_MAGIC,
    .parameters = {CARRIER_VERSION, static_cast<Byte>(QIM_STEP), PAYLOAD_COPIES, 0},
};
constexpr auto EXPECTED_LUMA_Q75 = scaledQuantTable(STD_LUMA_Q50, CARRIER_QUALITY);
constexpr auto EXPECTED_CHROMA_Q75 = scaledQuantTable(STD_CHROMA_Q50, CARRIER_QUALITY);

[[nodiscard]] bool getBit(std::span<const Byte> bytes, std::uint64_t bit_index) noexcept {
    return ((bytes[static_cast<std::size_t>(bit_index >> 3U)] >> (bit_index & 7U)) & 1U) != 0U;
}

void setBit(vBytes& bytes, std::uint64_t bit_index, bool value) noexcept {
    const Byte mask = static_cast<Byte>(1U << (bit_index & 7U));
    Byte& b = bytes[static_cast<std::size_t>(bit_index >> 3U)];
    b = value ? static_cast<Byte>(b | mask) : static_cast<Byte>(b & ~mask);
}

[[nodiscard]] CarrierSet makeCarriers(
    const ImageInfo& info,
    std::span<const Byte> frequencies,
    std::uint64_t bit_count,
    Byte copies,
    const CarrierPrf& prf,
    std::uint64_t domain,
    std::uint64_t layout_domain) {

    const std::uint64_t freq_count = frequencies.size();
    const std::uint64_t copy_count = copies;
    if (bit_count != 0 && copy_count > std::numeric_limits<std::uint64_t>::max() / bit_count) {
        fail("Internal Error: Reddit carrier-count overflow.");
    }
    const std::uint64_t slots = bit_count * copy_count;
    const std::uint64_t block_count = info.yBlockCount();
    if (freq_count == 0 || freq_count > 10U ||
        block_count > std::numeric_limits<std::uint64_t>::max() / freq_count) {
        fail("Internal Error: Reddit coefficient-count overflow.");
    }
    const std::uint64_t candidate_count = block_count * freq_count;
    if (slots > candidate_count) {
        fail("Data File Size Error: Encrypted payload exceeds this cover image's C3 coefficient capacity.");
    }
    if (!std::in_range<std::size_t>(slots)) {
        fail("Internal Error: Reddit carrier allocation exceeds addressable memory.");
    }
    if (bit_count > std::numeric_limits<std::uint32_t>::max() ||
        info.y_blocks_wide > std::numeric_limits<std::uint16_t>::max() ||
        info.y_blocks_high > std::numeric_limits<std::uint16_t>::max()) {
        fail("Internal Error: Reddit carrier geometry exceeds its record layout.");
    }
    if (candidate_count == 0) fail("Image Error: Carrier image has no usable coefficient positions.");
    if (candidate_count > std::numeric_limits<std::uint32_t>::max()) {
        fail("Internal Error: Reddit carrier permutation domain is too large.");
    }

    carrier_common::KeyedIndexPrefix shuffle(candidate_count, prf, layout_domain);
    shuffle.extendTo(static_cast<std::size_t>(slots), throwIfSignalCancellationRequested);
    const std::span<const std::uint32_t> shuffled = shuffle.prefix();

    const auto freq_count32 = static_cast<std::uint32_t>(freq_count);
    const std::uint32_t row_stride = freq_count32 * info.y_blocks_wide;
    const FastU32Divisor row_divisor(row_stride);
    const FastU32Divisor freq_divisor(freq_count32);

    const std::size_t rows = info.y_blocks_high;
    const std::uint64_t chunk_slots = std::max<std::uint64_t>(1U << 16U, (slots + 255U) / 256U);
    const std::size_t chunks = static_cast<std::size_t>((slots + chunk_slots - 1U) / chunk_slots);
    carrier_common::WipedVector<std::size_t> cursors(chunks * rows, 0);
    const auto chunkSlots = [&](std::size_t chunk) {
        const std::uint64_t first = chunk * chunk_slots;
        return std::pair{first, std::min<std::uint64_t>(slots, first + chunk_slots)};
    };

    CarrierSet result{
        carrier_common::WipedVector<std::size_t>(rows + 1U, 0U),
        carrier_common::DefaultInitWipedVector<Carrier>(static_cast<std::size_t>(slots)),
    };
    const auto tallyChunk = [&](std::size_t chunk) {
        std::size_t* const tally = cursors.data() + chunk * rows;
        const auto [first, last] = chunkSlots(chunk);
        for (std::uint64_t slot = first; slot < last; ++slot) {
            ++tally[row_divisor.divide(shuffled[static_cast<std::size_t>(slot)])];
        }
    };
    const auto prefixSumCursors = [&] {
        std::size_t next_start = 0;
        for (std::size_t r = 0; r < rows; ++r) {
            result.row_offsets[r] = next_start;
            for (std::size_t c = 0; c < chunks; ++c) {
                std::size_t& entry = cursors[c * rows + r];
                const std::size_t cnt = entry;
                entry = next_start;
                next_start += cnt;
            }
        }
        result.row_offsets[rows] = next_start;
    };
    const auto scatterChunk = [&](std::size_t chunk) {
        std::size_t* const cursor = cursors.data() + chunk * rows;
        const auto [first, last] = chunkSlots(chunk);
        std::uint64_t bit = first / copy_count;
        std::uint64_t copy = first % copy_count;
        for (std::uint64_t slot = first; slot < last; ++slot) {
            const std::uint32_t candidate = shuffled[static_cast<std::size_t>(slot)];
            const std::uint32_t row = row_divisor.divide(candidate);
            const std::uint32_t within = candidate - row * row_stride;
            const std::uint32_t col = freq_divisor.divide(within);
            const std::size_t freq = static_cast<std::size_t>(within - col * freq_count32);
            const std::uint64_t h = prf(domain, candidate);
            result.carriers[cursor[row]++] = Carrier{
                .bit_index = static_cast<std::uint32_t>(bit),
                .block_column = static_cast<std::uint16_t>(col),
                .coefficient_index = frequencies[freq],
                .dither_and_whitening = Carrier::packDitherAndWhitening(
                    static_cast<Byte>((h >> 1U) % QIM_STEP), (h & 1U) != 0U),
            };
            if (++copy == copy_count) { copy = 0; ++bit; }
        }
    };

    throwIfSignalCancellationRequested();
    const std::size_t team_threads = std::min<std::size_t>(carrier_parallel::threadCount(), chunks);
    if (team_threads <= 1U) {
        for (std::size_t c = 0; c < chunks; ++c) { throwIfSignalCancellationRequested(); tallyChunk(c); }
        prefixSumCursors();
        for (std::size_t c = 0; c < chunks; ++c) { throwIfSignalCancellationRequested(); scatterChunk(c); }
    } else {
        std::atomic<std::size_t> next_tally{0}, next_scatter{0};
        std::atomic<bool> failed{false};
        const auto stopped = [&] {
            return failed.load(std::memory_order_relaxed) || pendingSignalCancellation() != 0;
        };
        worker_team::runPhased(team_threads, failed, [&](worker_team::PhaseBarrier& barrier) {
            while (!stopped()) {
                const std::size_t c = next_tally.fetch_add(1U, std::memory_order_relaxed);
                if (c >= chunks) break;
                tallyChunk(c);
            }
            if (!barrier.arriveAndWait([&] { if (!stopped()) prefixSumCursors(); })) return;
            while (!stopped()) {
                const std::size_t c = next_scatter.fetch_add(1U, std::memory_order_relaxed);
                if (c >= chunks) break;
                scatterChunk(c);
            }
        });
        throwIfSignalCancellationRequested();
    }
    return result;
}

[[nodiscard]] JCOEF qimEncode(JCOEF coefficient, bool bit, Byte dither) noexcept {
    constexpr int COEF_MIN = static_cast<int>(std::numeric_limits<JCOEF>::min());
    constexpr int COEF_MAX = static_cast<int>(std::numeric_limits<JCOEF>::max());
    static_assert(2 * QIM_STEP < COEF_MAX - COEF_MIN);

    const int value = coefficient;
    const int target = (bit ? (3 * QIM_STEP) / 4 : QIM_STEP / 4) + dither;
    const int diff = value - target;
    int q = diff / QIM_STEP;
    if (diff % QIM_STEP < 0) --q;
    const int lower = target + q * QIM_STEP;
    const int upper = lower + QIM_STEP;
    const int ld = std::abs(value - lower), ud = std::abs(value - upper);

    int chosen = lower;
    if (ud < ld || (ud == ld && ((value > 0 && upper > 0) ||
                                 (!(value < 0 && lower < 0) && std::abs(upper) < std::abs(lower))))) {
        chosen = upper;
    }
    if (chosen > COEF_MAX) chosen = lower;
    else if (chosen < COEF_MIN) chosen = upper;
    return static_cast<JCOEF>(chosen);
}

[[nodiscard]] DecodedSymbol qimDecode(JCOEF coefficient, Byte dither) noexcept {
    int residue = (coefficient - dither) % QIM_STEP;
    if (residue < 0) residue += QIM_STEP;
    const auto cdist = [](int a, int b) {
        const int d = std::abs(a - b);
        return std::min(d, QIM_STEP - d);
    };
    const int zd = cdist(residue, QIM_STEP / 4);
    const int od = cdist(residue, (3 * QIM_STEP) / 4);
    return {od < zd, std::abs(od - zd) + 1};
}

void installStandardQ75QuantTables(jpeg_compress_struct& dst) {
    jpeg_add_quant_table(&dst, 0, EXPECTED_LUMA_Q75.data(), 100, TRUE);
    jpeg_add_quant_table(&dst, 1, EXPECTED_CHROMA_Q75.data(), 100, TRUE);
    dst.comp_info[0].quant_tbl_no = 0;
    dst.comp_info[1].quant_tbl_no = 1;
    dst.comp_info[2].quant_tbl_no = 1;
}

void configureCleanCarrierWriter(jpeg_compress_struct& dst) {
    installStandardQ75QuantTables(dst);
    for (int slot = 2; slot < NUM_QUANT_TBLS; ++slot) dst.quant_tbl_ptrs[slot] = nullptr;
    for (int c = 0; c < 3; ++c) dst.comp_info[c].component_id = c + 1;
    dst.write_JFIF_header = FALSE;
    dst.write_Adobe_marker = FALSE;
    dst.optimize_coding = FALSE;
}

[[nodiscard]] bool quantTableMatches(
    const JQUANT_TBL* table, const std::array<unsigned int, 64>& expected) noexcept {
    return table != nullptr && std::ranges::equal(expected, table->quantval);
}

[[nodiscard]] bool hasQ75Tables(const jpeg_decompress_struct& source, bool latched) noexcept {
    if (source.num_components != 3) return false;
    const auto tbl = [&](int c) {
        return latched ? source.comp_info[c].quant_table : jpeg_codec::componentQuantTable(source, c);
    };
    return quantTableMatches(tbl(0), EXPECTED_LUMA_Q75) &&
           quantTableMatches(tbl(1), EXPECTED_CHROMA_Q75) &&
           quantTableMatches(tbl(2), EXPECTED_CHROMA_Q75);
}

[[nodiscard]] bool firstScanQuantTablesMatchQ75(const jpeg_decompress_struct& source) noexcept {
    if (source.num_components != 3 || source.comps_in_scan <= 0 || source.comps_in_scan > 3) return false;
    for (int c = 0; c < 3; ++c) {
        const int slot = source.comp_info[c].quant_tbl_no;
        if (slot < 0 || slot >= NUM_QUANT_TBLS) return false;
    }
    for (int i = 0; i < source.comps_in_scan; ++i) {
        const jpeg_component_info* comp = source.cur_comp_info[i];
        if (comp == nullptr || comp->component_index < 0 || comp->component_index >= 3) return false;
        const auto& exp = comp->component_index == 0 ? EXPECTED_LUMA_Q75 : EXPECTED_CHROMA_Q75;
        if (!quantTableMatches(jpeg_codec::componentQuantTable(source, comp->component_index), exp)) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] ImageInfo buildImageInfo(const jpeg_decompress_struct& source, bool latched) noexcept {
    const auto header = jpeg_codec::headerInfo(source);
    ImageInfo info{header, hasQ75Tables(source, latched)};
    if (header.components != 3) info.y_blocks_wide = info.y_blocks_high = 0;
    return info;
}

void validateCoverInput(const jpeg_decompress_struct& source) {
    const std::uint64_t w = source.image_width, h = source.image_height;
    if (source.num_components != 1 && source.num_components != 3) {
        fail("Image Error: Unsupported JPEG color space. CMYK/YCCK cover images must be converted to RGB before use.");
    }
    if (w < carrier_common::MIN_COVER_DIMENSION || h < carrier_common::MIN_COVER_DIMENSION) {
        fail("Image Error: For platform compatibility, cover image dimensions must be at least 400x400 pixels.");
    }
    const std::uint64_t blocks = ((w + 7) / 8) * ((h + 7) / 8);
    if (blocks < MIN_HEADER_LUMINANCE_BLOCKS) {
        fail("Image Error: Cover image is too small for the Reddit carrier. It has " +
             std::to_string(blocks) + " 8x8 pixel blocks and at least " +
             std::to_string(MIN_HEADER_LUMINANCE_BLOCKS) + " are needed: use a cover of " +
             std::to_string(MIN_SQUARE_COVER_SIDE) + "x" + std::to_string(MIN_SQUARE_COVER_SIDE) +
             " pixels or more.");
    }
    if (w > REDDIT_COVER_IMAGE_LIMITS.max_dimension || h > REDDIT_COVER_IMAGE_LIMITS.max_dimension ||
        w * h > REDDIT_COVER_IMAGE_LIMITS.max_pixels) {
        fail("Image Error: Cover image dimensions exceed jdvrif's safe image limit.");
    }
}

[[nodiscard]] const char* carrierIncompatibilityReason(const ImageInfo& info, bool check_q75) noexcept {
    if (check_q75 && info.components == 3 && !info.progressive && info.is_ycbcr && info.is_420 && !info.is_q75) {
        return NON_Q75_CARRIER_ERROR;
    }
    if (info.components != 3) return "Internal Error: Reddit carrier is not a three-component colour JPEG.";
    if (info.progressive) return "Internal Error: Reddit carrier is not a baseline JPEG.";
    if (!info.is_ycbcr) return "Internal Error: Reddit carrier is not a YCbCr JPEG.";
    if (!info.is_420) return "Internal Error: Reddit carrier does not use YCbCr 4:2:0 subsampling.";
    const std::uint64_t pixels = static_cast<std::uint64_t>(info.width) * info.height;
    if (info.width < carrier_common::MIN_COVER_DIMENSION || info.height < carrier_common::MIN_COVER_DIMENSION) {
        return "Internal Error: Reddit carrier is smaller than 400x400 pixels.";
    }
    if (info.width > REDDIT_COVER_IMAGE_LIMITS.max_dimension ||
        info.height > REDDIT_COVER_IMAGE_LIMITS.max_dimension ||
        pixels > REDDIT_COVER_IMAGE_LIMITS.max_pixels) {
        return "Internal Error: Reddit carrier exceeds jdvrif's safe image limit.";
    }
    if (info.yBlockCount() < MIN_HEADER_LUMINANCE_BLOCKS) {
        return "Image Error: Cover image is too small for the robust Reddit carrier header.";
    }
    return nullptr;
}

[[nodiscard]] ImageInfo requireCarrierHeader(const jpeg_decompress_struct& source) {
    const ImageInfo info = buildImageInfo(source, /*latched=*/false);
    if (info.components == 3 && !info.progressive && info.is_ycbcr && info.is_420 &&
        !firstScanQuantTablesMatchQ75(source)) {
        fail(NON_Q75_CARRIER_ERROR);
    }
    if (const char* r = carrierIncompatibilityReason(info, /*check_q75=*/false)) fail(r);
    return info;
}

[[nodiscard]] jvirt_barray_ptr* openValidatedCarrier(
    jpeg_codec::ErrorManager& error, jpeg_codec::CodecState& state, std::span<const Byte> input) {
    state.openSource(error, input);
    jpeg_read_header(&state.source, TRUE);
    (void)requireCarrierHeader(state.source);
    jvirt_barray_ptr* arrays = jpeg_read_coefficients(&state.source);
    if (const char* r = carrierIncompatibilityReason(buildImageInfo(state.source, /*latched=*/true), true)) {
        fail(r);
    }
    return arrays;
}

void writeCarrierCoefficients(
    jpeg_codec::ErrorManager& error, jpeg_codec::CodecState& state, jvirt_barray_ptr* arrays) {
    state.openDestination(error);
    jpeg_copy_critical_parameters(&state.source, &state.destination);
    configureCleanCarrierWriter(state.destination);
    jpeg_write_coefficients(&state.destination, arrays);
    jpeg_finish_compress(&state.destination);
    jpeg_finish_decompress(&state.source);
}

[[nodiscard]] vBytes transcodeCarrier(
    std::span<const Byte> input, std::uint32_t& width_out, std::uint32_t& height_out) {
    return jpeg_codec::transcodeRgb420(input,
        [&](const jpeg_decompress_struct& source) {
            validateCoverInput(source);
            width_out = static_cast<std::uint32_t>(source.image_width);
            height_out = static_cast<std::uint32_t>(source.image_height);
        },
        [](const jpeg_decompress_struct&, jpeg_compress_struct& dst) {
            installStandardQ75QuantTables(dst);
            dst.optimize_coding = FALSE;
            dst.write_JFIF_header = FALSE;
            dst.write_Adobe_marker = FALSE;
        }, "JPEG error while preparing Reddit cover: ");
}

[[nodiscard]] bool hasMatchingBaselineQ75Profile(std::span<const Byte> jpeg) noexcept {
    std::array<std::optional<jpeg_codec::QuantValues>, NUM_QUANT_TBLS> tables{};
    jpeg_codec::FrameComponents frame{};
    std::array<bool, 3> scanned{};
    int scans_seen = 0;

    const bool complete = jpeg_codec::walkSegments(jpeg, [&](Byte marker, std::span<const Byte> payload) {
        if (marker == 0xDBU) {
            return jpeg_codec::forEachQuantTable(payload,
                [&](std::size_t slot, unsigned int prec, const jpeg_codec::QuantValues& v) {
                    if (prec != 0U || std::ranges::contains(v, UINT16{0})) return false;
                    if (scans_seen > 0 && tables[slot] && *tables[slot] != v) return false;
                    tables[slot] = v;
                    return true;
                });
        }
        if (marker == 0xDAU) {
            const std::size_t count = jpeg_codec::scanComponentCount(payload);
            if (frame.count == 0U || count == 0U || count > 3U) return false;
            const auto sp = payload.last(3);
            if (sp[0] != 0U || sp[1] != 63U || sp[2] != 0U || ++scans_seen > jpeg_safety::MAX_INPUT_SCANS) {
                return false;
            }
            for (std::size_t j = 0; j < count; ++j) {
                const std::size_t comp = frame.indexOf(payload[1U + 2U * j]);
                if (comp == frame.count || scanned[comp]) return false;
                scanned[comp] = true;
                const auto& tbl = tables[frame.table[comp]];
                const auto& exp = comp == 0U ? EXPECTED_LUMA_Q75 : EXPECTED_CHROMA_Q75;
                if (!tbl || !std::ranges::equal(*tbl, exp)) return false;
            }
            return true;
        }
        if (!jpeg_codec::isSofMarker(marker)) return true;
        return marker == 0xC0U && frame.count == 0U && payload.size() == 15U &&
               payload[0] == 8U && payload[5] == 3U &&
               (payload[1] | payload[2]) != 0 && (payload[3] | payload[4]) != 0 &&
               payload[7] == 0x22U && payload[10] == 0x11U && payload[13] == 0x11U &&
               frame.read(payload) &&
               std::ranges::all_of(frame.table, [](Byte s) { return s < NUM_QUANT_TBLS; });
    });
    return complete && scanned[0] && scanned[1] && scanned[2];
}

[[nodiscard]] bool coefficientsWithinBaselineRange(
    jpeg_decompress_struct& source, jvirt_barray_ptr* arrays) {
    constexpr JCOEF MAX_SAFE_COEF = 1000;
    for (int comp = 0; comp < 3; ++comp) {
        const auto& ci = source.comp_info[comp];
        const std::size_t row_count = static_cast<std::size_t>(ci.width_in_blocks) * DCTSIZE2;
        for (JDIMENSION row = 0; row < ci.height_in_blocks; ++row) {
            throwIfSignalCancellationRequested();
            JBLOCKARRAY br = (*source.mem->access_virt_barray)(
                reinterpret_cast<j_common_ptr>(&source), arrays[comp], row, 1, FALSE);
            const auto* coeffs = reinterpret_cast<const JCOEF*>(br[0]);
            for (std::size_t i = 0; i < row_count; ++i) {
                if (coeffs[i] < -MAX_SAFE_COEF || coeffs[i] > MAX_SAFE_COEF) return false;
            }
        }
    }
    return true;
}

[[nodiscard]] std::optional<vBytes> tryPrepareCoefficientCover(
    std::span<const Byte> input, std::uint32_t& width_out, std::uint32_t& height_out) {
    if (!hasMatchingBaselineQ75Profile(input)) return std::nullopt;
    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();
    jpeg_codec::install(*error);
    jpeg_codec::rejectWarnings(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "JPEG error while preparing Reddit cover: ");
    }

    state->openSource(*error, input);
    jpeg_read_header(&state->source, TRUE);
    validateCoverInput(state->source);
    const ImageInfo info = buildImageInfo(state->source, /*latched=*/false);
    if (carrierIncompatibilityReason(info, /*check_q75=*/false) != nullptr ||
        !firstScanQuantTablesMatchQ75(state->source) ||
        state->source.data_precision != 8 ||
        state->source.arith_code != FALSE ||
        state->source.CCIR601_sampling != FALSE) {
        state->cleanup();
        return std::nullopt;
    }

    jvirt_barray_ptr* arrays = jpeg_read_coefficients(&state->source);
    if (!hasQ75Tables(state->source, true) || !hasQ75Tables(state->source, false) ||
        !coefficientsWithinBaselineRange(state->source, arrays) ||
        state->source.src == nullptr || state->source.src->bytes_in_buffer > input.size()) {
        state->cleanup();
        return std::nullopt;
    }
    width_out = info.width;
    height_out = info.height;

    if (input.size() - state->source.src->bytes_in_buffer > REDDIT_UPLOAD_SIZE_LIMIT) {
        writeCarrierCoefficients(*error, *state, arrays);
        return state->takeOutput();
    }
    jpeg_finish_decompress(&state->source);
    const std::size_t consumed = input.size() - state->source.src->bytes_in_buffer;
    state->cleanup();
    if (consumed < 2U || consumed > REDDIT_UPLOAD_SIZE_LIMIT) return std::nullopt;
    return vBytes(input.begin(), input.begin() + static_cast<std::ptrdiff_t>(consumed));
}

[[nodiscard]] vBytes prepareCarrierCover(
    std::span<const Byte> input, std::uint32_t& width_out, std::uint32_t& height_out) {
    throwIfSignalCancellationRequested();
    jpeg_codec::requireMemorySource(input);
    if (auto retained = tryPrepareCoefficientCover(input, width_out, height_out)) return std::move(*retained);
    return transcodeCarrier(input, width_out, height_out);
}

struct CarrierRow {
    std::size_t index;
    std::span<const Carrier> carriers;
    JBLOCKROW blocks;
};

class CarrierRows {
public:
    CarrierRows(jpeg_decompress_struct& source, jvirt_barray_ptr* arrays,
                const CarrierSet& set, boolean writable,
                const char* error = "Internal Error: Reddit carrier index exceeded image bounds.")
        : source_(source), arrays_(arrays), set_(set), writable_(writable), error_(error) {
        const auto& off = set_.row_offsets;
        if (off.empty() ? !set_.carriers.empty() : off.front() != 0 || off.back() != set_.carriers.size()) {
            fail(error_);
        }
    }

    [[nodiscard]] std::optional<CarrierRow> next() {
        const auto& off = set_.row_offsets;
        while (next_row_ + 1 < off.size()) {
            const std::size_t row = next_row_++, begin = off[row], end = off[row + 1];
            if (begin > end || end > set_.carriers.size()) fail(error_);
            if (begin == end) continue;
            if (row >= source_.comp_info[0].height_in_blocks) fail(error_);
            throwIfSignalCancellationRequested();
            JBLOCKARRAY blocks = (*source_.mem->access_virt_barray)(
                reinterpret_cast<j_common_ptr>(&source_), arrays_[0],
                static_cast<JDIMENSION>(row), 1, writable_);
            return CarrierRow{row, std::span(set_.carriers).subspan(begin, end - begin), blocks[0]};
        }
        return std::nullopt;
    }

private:
    jpeg_decompress_struct& source_;
    jvirt_barray_ptr* arrays_;
    const CarrierSet& set_;
    boolean writable_;
    const char* error_;
    std::size_t next_row_{0};
};

DecodedSymbol decodeAndScore(const Carrier& c, const JBLOCK* blocks, std::span<Score> scores) noexcept {
    DecodedSymbol sym = qimDecode(blocks[c.block_column][c.coefficient_index], c.dither());
    sym.bit ^= c.whiteningBit();
    Score& s = scores[static_cast<std::size_t>(c.bit_index)];
    s = static_cast<Score>(s + (sym.bit ? sym.confidence : -sym.confidence));
    return sym;
}

void applyCarriers(
    jpeg_decompress_struct& source, jvirt_barray_ptr* arrays,
    const CarrierSet& set, std::span<const Byte> bits) {
    CarrierRows rows(source, arrays, set, TRUE);
    while (const auto row = rows.next()) {
        for (const Carrier& c : row->carriers) {
            JCOEF& coef = row->blocks[c.block_column][c.coefficient_index];
            coef = qimEncode(coef, getBit(bits, c.bit_index) ^ c.whiteningBit(), c.dither());
        }
    }
}

[[nodiscard]] vBytes readCarriers(
    jpeg_decompress_struct& source, jvirt_barray_ptr* arrays,
    const CarrierSet& set, std::uint64_t bit_count, carrier_common::WipedVector<Score>& scores) {
    if (!std::in_range<std::size_t>(bit_count)) fail(REDDIT_CORRUPT_ERROR);
    scores.assign(static_cast<std::size_t>(bit_count), 0);
    CarrierRows rows(source, arrays, set, FALSE, REDDIT_CORRUPT_ERROR);
    while (const auto row = rows.next()) {
        for (const Carrier& c : row->carriers) decodeAndScore(c, row->blocks, scores);
    }
    vBytes decoded(static_cast<std::size_t>((bit_count + 7U) / 8U), 0);
    for (std::uint64_t bit = 0; bit < bit_count; ++bit) {
        setBit(decoded, bit, scores[static_cast<std::size_t>(bit)] >= 0);
    }
    return decoded;
}

[[nodiscard]] vBytes projectCarriers(
    std::span<const Byte> input,
    const CarrierSet& header_carriers, std::span<const Byte> header,
    const CarrierSet& payload_carriers, std::span<const Byte> payload) {
    throwIfSignalCancellationRequested();
    jpeg_codec::requireMemorySource(input);
    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();
    jpeg_codec::install(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "JPEG error while embedding Reddit payload: ");
    }
    jvirt_barray_ptr* arrays = openValidatedCarrier(*error, *state, input);
    applyCarriers(state->source, arrays, header_carriers, header);
    applyCarriers(state->source, arrays, payload_carriers, payload);
    writeCarrierCoefficients(*error, *state, arrays);
    return state->takeOutput();
}

struct RecompressionStep {
    int worst_header_distance{0};
    int worst_flip_distance{0};
    std::array<std::uint64_t, SYMBOL_HIST_SIZE> payload_symbol_hist{};
    vBytes reprojected_jpeg{};
};

struct ScoreLocals {
    carrier_common::WipedVector<Score> scores;
    carrier_common::WipedVector<Byte> clipped_luma, clipped_chroma;
    RecompressionStep result;
};

[[nodiscard]] int scoreCarrierBits(
    jpeg_decompress_struct& source, jvirt_barray_ptr* arrays, const CarrierSet& set,
    std::span<const Byte> expected_bits, std::uint64_t bit_count,
    carrier_common::WipedVector<Score>& scores,
    std::array<std::uint64_t, SYMBOL_HIST_SIZE>* symbol_hist,
    carrier_common::WipedVector<Byte>* clipped_luma, std::uint32_t luma_stride,
    carrier_common::WipedVector<Byte>* clipped_chroma, std::uint32_t chroma_stride,
    std::uint32_t chroma_high) {
    if (!std::in_range<std::size_t>(bit_count)) {
        fail("Internal Error: Reddit carrier bit count exceeds addressable memory.");
    }
    scores.assign(static_cast<std::size_t>(bit_count), 0);
    CarrierRows rows(source, arrays, set, FALSE);
    while (const auto row = rows.next()) {
        const auto cr = static_cast<std::uint32_t>(row->index / 2U);
        const std::size_t luma_off = row->index * luma_stride;
        for (const Carrier& c : row->carriers) {
            const DecodedSymbol sym = decodeAndScore(c, row->blocks, scores);
            const bool exp = getBit(expected_bits, c.bit_index);
            if (symbol_hist != nullptr) {
                const int sc = (sym.bit == exp) ? sym.confidence : -sym.confidence;
                ++(*symbol_hist)[static_cast<std::size_t>(sc + SYMBOL_HIST_RADIUS)];
            }
            if (clipped_luma != nullptr && (sym.bit != exp || sym.confidence < 3)) {
                (*clipped_luma)[luma_off + c.block_column] = 1U;
                const std::uint32_t cc = static_cast<std::uint32_t>(c.block_column) / 2U;
                if (clipped_chroma != nullptr && cr < chroma_high && cc < chroma_stride) {
                    (*clipped_chroma)[static_cast<std::size_t>(cr) * chroma_stride + cc] = 1U;
                }
            }
        }
    }
    int worst = std::numeric_limits<int>::max();
    for (std::uint64_t bit = 0; bit < bit_count; ++bit) {
        const int s = scores[static_cast<std::size_t>(bit)];
        worst = std::min(worst, getBit(expected_bits, bit) ? (s + 1) : -s);
    }
    return worst;
}

// Pull DC slightly toward mid-gray on blocks whose QIM symbols clipped or lost
// margin: pure white/black blocks saturate at 0/255 during RGB recompression,
// halving AC wave amplitude until DC headroom is opened.
void nudgeClippedBlockDc(
    jpeg_decompress_struct& source, jvirt_barray_ptr* arrays, int comp,
    const carrier_common::WipedVector<Byte>& flags, std::uint32_t stride, std::uint32_t high) {
    const std::uint32_t rows = std::min(high, source.comp_info[comp].height_in_blocks);
    const std::uint32_t cols = std::min(stride, source.comp_info[comp].width_in_blocks);
    for (std::uint32_t r = 0; r < rows; ++r) {
        const Byte* rf = flags.data() + static_cast<std::size_t>(r) * stride;
        if (std::ranges::none_of(std::span<const Byte>(rf, cols), [](Byte f) { return f != 0U; })) continue;
        throwIfSignalCancellationRequested();
        JBLOCKARRAY br = (*source.mem->access_virt_barray)(
            reinterpret_cast<j_common_ptr>(&source), arrays[comp], r, 1, TRUE);
        for (std::uint32_t c = 0; c < cols; ++c) {
            if (rf[c] == 0U) continue;
            JCOEF& dc = br[0][c][0];
            if (dc > 0) dc = static_cast<JCOEF>(std::max(0, static_cast<int>(dc) - DC_DEADZONE_NUDGE));
            else if (dc < 0) dc = static_cast<JCOEF>(std::min(0, static_cast<int>(dc) + DC_DEADZONE_NUDGE));
        }
    }
}

[[nodiscard]] RecompressionStep scoreAndProjectCarriers(
    std::span<const Byte> reencoded,
    const CarrierSet& header_carriers, std::span<const Byte> header,
    const CarrierSet& payload_carriers, std::span<const Byte> payload,
    int target_flip_distance, bool reproject_if_below_target, bool record_payload_hist) {

    throwIfSignalCancellationRequested();
    jpeg_codec::requireMemorySource(reencoded);
    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();
    auto locals = std::make_unique<ScoreLocals>();
    jpeg_codec::install(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "JPEG error while verifying Reddit payload: ");
    }

    jvirt_barray_ptr* arrays = openValidatedCarrier(*error, *state, reencoded);
    const std::uint32_t yw = state->source.comp_info[0].width_in_blocks;
    const std::uint32_t yh = state->source.comp_info[0].height_in_blocks;
    const std::uint32_t cw = state->source.comp_info[1].width_in_blocks;
    const std::uint32_t ch = state->source.comp_info[1].height_in_blocks;
    carrier_common::WipedVector<Byte>* cl = nullptr;
    carrier_common::WipedVector<Byte>* cc = nullptr;
    if (reproject_if_below_target) {
        locals->clipped_luma.assign(static_cast<std::size_t>(yw) * yh, 0U);
        locals->clipped_chroma.assign(static_cast<std::size_t>(cw) * ch, 0U);
        cl = &locals->clipped_luma;
        cc = &locals->clipped_chroma;
    }

    const int wh = scoreCarrierBits(
        state->source, arrays, header_carriers, header, RQSTEG_HEADER_BITS,
        locals->scores, nullptr, cl, yw, cc, cw, ch);
    const int wp = scoreCarrierBits(
        state->source, arrays, payload_carriers, payload, static_cast<std::uint64_t>(payload.size()) * 8U,
        locals->scores, record_payload_hist ? &locals->result.payload_symbol_hist : nullptr,
        cl, yw, cc, cw, ch);
    carrier_common::wipeAndRelease(locals->scores);

    locals->result.worst_header_distance = wh;
    locals->result.worst_flip_distance = std::min(wh, wp);

    const bool reproject = reproject_if_below_target && locals->result.worst_flip_distance < target_flip_distance;
    if (reproject) {
        nudgeClippedBlockDc(state->source, arrays, 0, locals->clipped_luma, yw, yh);
        nudgeClippedBlockDc(state->source, arrays, 1, locals->clipped_chroma, cw, ch);
        nudgeClippedBlockDc(state->source, arrays, 2, locals->clipped_chroma, cw, ch);
    }
    carrier_common::wipeAndRelease(locals->clipped_luma);
    carrier_common::wipeAndRelease(locals->clipped_chroma);
    if (reproject) {
        applyCarriers(state->source, arrays, header_carriers, header);
        applyCarriers(state->source, arrays, payload_carriers, payload);
        writeCarrierCoefficients(*error, *state, arrays);
        locals->result.reprojected_jpeg = state->takeOutput();
    } else {
        jpeg_finish_decompress(&state->source);
    }
    return std::move(locals->result);
}

struct ClosedLoopResult {
    vBytes best_jpeg{};
    int best_header_distance{std::numeric_limits<int>::min()};
    int best_flip_distance{std::numeric_limits<int>::min()};
    std::array<std::uint64_t, SYMBOL_HIST_SIZE> best_payload_hist{};
};

[[nodiscard]] ClosedLoopResult embedClosedLoop(
    std::span<const Byte> cover_jpeg, std::span<const Byte> header, std::span<const Byte> payload,
    const CarrierPrf& prf, bool keep_best_jpeg, bool record_payload_hist) {

    const ImageInfo info = jpeg_codec::inspectHeader(cover_jpeg, requireCarrierHeader);
    const auto header_carriers = makeCarriers(
        info, HEADER_FREQUENCIES, RQSTEG_HEADER_BITS, HEADER_COPIES, prf, HEADER_DOMAIN, HEADER_LAYOUT_DOMAIN);
    const auto payload_carriers = makeCarriers(
        info, PAYLOAD_FREQUENCIES, static_cast<std::uint64_t>(payload.size()) * 8U,
        PAYLOAD_COPIES, prf, PAYLOAD_DOMAIN, PAYLOAD_LAYOUT_DOMAIN);

    vBytes candidate = projectCarriers(cover_jpeg, header_carriers, header, payload_carriers, payload);
    ClosedLoopResult best{};
    for (int iter = 0; iter < MAX_RECOMPRESSION_ITERS; ++iter) {
        throwIfSignalCancellationRequested();
        std::uint32_t rw = 0, rh = 0;
        const vBytes reencoded = transcodeCarrier(candidate, rw, rh);
        const bool can_reproject = (iter + 1 < MAX_RECOMPRESSION_ITERS);
        RecompressionStep step = scoreAndProjectCarriers(
            reencoded, header_carriers, header, payload_carriers, payload,
            TARGET_FLIP_DISTANCE, can_reproject, record_payload_hist);
        const bool done = (step.worst_flip_distance >= TARGET_FLIP_DISTANCE) || !can_reproject;
        if (step.worst_flip_distance > best.best_flip_distance) {
            best.best_flip_distance = step.worst_flip_distance;
            best.best_header_distance = step.worst_header_distance;
            best.best_payload_hist = step.payload_symbol_hist;
            if (keep_best_jpeg) best.best_jpeg = std::move(candidate);
        }
        if (done) break;
        candidate = std::move(step.reprojected_jpeg);
    }
    return best;
}

[[nodiscard]] vBytes makeProbePayload(std::size_t size, Byte seed_tag) {
    vBytes payload(size);
    std::uint64_t state = 0x9e3779b97f4a7c15ULL ^ static_cast<std::uint64_t>(size) ^
                          (static_cast<std::uint64_t>(seed_tag) << 8U);
    if (state == 0U) state = 0x9e3779b97f4a7c15ULL;
    for (Byte& b : payload) {
        state ^= state >> 12U;
        state ^= state << 25U;
        state ^= state >> 27U;
        b = static_cast<Byte>((state * 0x2545F4914F6CDD1DULL) >> 56U);
    }
    return payload;
}

[[nodiscard]] ClosedLoopResult runToleranceProbe(
    std::span<const Byte> cover_jpeg, const CarrierKey128& key,
    std::size_t payload_bytes, bool record_payload_hist) {
    if (payload_bytes > std::numeric_limits<std::uint32_t>::max()) {
        fail("Internal Error: Reddit probe payload exceeds format limit.");
    }
    const vBytes payload = makeProbePayload(payload_bytes, key.back());
    const vBytes header = carrier_common::makeCarrierHeader(
        HEADER_FORMAT, static_cast<std::uint32_t>(payload.size()), crc32(payload));
    const CarrierPrf prf = CarrierPrf::keyed(key);
    return embedClosedLoop(cover_jpeg, header, payload, prf, /*keep_best_jpeg=*/false, record_payload_hist);
}

[[nodiscard]] double threeCopyBitFlipProbability(
    const std::array<std::uint64_t, SYMBOL_HIST_SIZE>& hist) noexcept {
    std::uint64_t total = 0;
    for (const std::uint64_t c : hist) total += c;
    if (total == 0U) return 1.0;

    std::array<double, SYMBOL_HIST_SIZE> pmf{};
    const double inv = 1.0 / static_cast<double>(total);
    for (std::size_t i = 0; i < SYMBOL_HIST_SIZE; ++i) pmf[i] = static_cast<double>(hist[i]) * inv;

    double q_fail = 0.0;
    for (std::size_t a = 0; a < SYMBOL_HIST_SIZE; ++a) {
        if (pmf[a] == 0.0) continue;
        const int sa = static_cast<int>(a) - SYMBOL_HIST_RADIUS;
        for (std::size_t b = 0; b < SYMBOL_HIST_SIZE; ++b) {
            if (pmf[b] == 0.0) continue;
            const double pab = pmf[a] * pmf[b];
            const int sab = sa + (static_cast<int>(b) - SYMBOL_HIST_RADIUS);
            for (std::size_t c = 0; c < SYMBOL_HIST_SIZE; ++c) {
                if (pmf[c] == 0.0) continue;
                const int sum = sab + (static_cast<int>(c) - SYMBOL_HIST_RADIUS);
                if (sum < 0) q_fail += pab * pmf[c];
                else if (sum == 0) q_fail += 0.5 * pab * pmf[c];
            }
        }
    }
    return q_fail;
}

[[nodiscard]] std::size_t measureRecompressionTolerance(
    std::span<const Byte> cover_jpeg, std::size_t payload_capacity) {
    if (payload_capacity < MIN_USABLE_ENVELOPE_BYTES) return 0U;
    constexpr CarrierKey128 PROBE_KEY_A{
        0x72, 0x65, 0x64, 0x64, 0x69, 0x74, 0x2d, 0x70, 0x72, 0x6f, 0x62, 0x65, 0x2d, 0x6b, 0x31, 0x01};
    constexpr CarrierKey128 PROBE_KEY_B{
        0x72, 0x65, 0x64, 0x64, 0x69, 0x74, 0x2d, 0x70, 0x72, 0x6f, 0x62, 0x65, 0x2d, 0x6b, 0x32, 0x02};

    const ClosedLoopResult full = runToleranceProbe(cover_jpeg, PROBE_KEY_A, payload_capacity, true);
    const double q_fail = threeCopyBitFlipProbability(full.best_payload_hist);
    if (full.best_flip_distance >= 3 && 8.0 * static_cast<double>(payload_capacity) * q_fail <= 0.05) {
        return payload_capacity;
    }
    if (full.best_header_distance < MIN_PROBE_FLIP_DISTANCE) return 0U;

    std::size_t estimate = 0U;
    if (q_fail > 0.0) {
        const double max_b = std::floor(0.02 / (8.0 * q_fail));
        if (max_b >= static_cast<double>(MIN_USABLE_ENVELOPE_BYTES)) {
            estimate = static_cast<std::size_t>(std::min(max_b, static_cast<double>(payload_capacity - 1U)));
        }
    } else {
        estimate = (payload_capacity * 3U) / 4U;
    }

    while (estimate >= MIN_USABLE_ENVELOPE_BYTES) {
        throwIfSignalCancellationRequested();
        if (runToleranceProbe(cover_jpeg, PROBE_KEY_B, estimate, false).best_flip_distance >= MIN_PROBE_FLIP_DISTANCE) {
            return estimate;
        }
        estimate = (estimate >= MIN_USABLE_ENVELOPE_BYTES * 2U) ? (estimate * 3U) / 4U : 0U;
    }
    return 0U;
}

[[nodiscard]] std::size_t carrierCapacity(std::uint64_t block_count) {
    if (block_count > std::numeric_limits<std::uint64_t>::max() / PAYLOAD_FREQUENCIES.size()) {
        fail("Internal Error: Reddit payload capacity overflow.");
    }
    const std::uint64_t cap = (block_count * PAYLOAD_FREQUENCIES.size()) / PAYLOAD_COPIES / 8U;
    if (!std::in_range<std::size_t>(cap)) fail("Internal Error: Reddit payload capacity exceeds addressable memory.");
    return static_cast<std::size_t>(cap);
}

[[nodiscard]] bool extractWithKey(
    jpeg_decompress_struct& source, jvirt_barray_ptr* arrays,
    const ImageInfo& info, const CarrierPrf& prf, CodecLocals& locals) {
    locals.carriers = makeCarriers(
        info, HEADER_FREQUENCIES, RQSTEG_HEADER_BITS, HEADER_COPIES, prf, HEADER_DOMAIN, HEADER_LAYOUT_DOMAIN);
    locals.header_bytes = readCarriers(source, arrays, locals.carriers, RQSTEG_HEADER_BITS, locals.scores);
    locals.carriers.wipeAndRelease();
    locals.header = carrier_common::parseCarrierHeader(HEADER_FORMAT, locals.header_bytes);
    if (!locals.header) return false;
    if (locals.header->payload_size == 0) fail("File Extraction Error: Reddit carrier declares an empty payload.");
    if (locals.header->payload_size > carrierCapacity(info.yBlockCount())) {
        fail("File Extraction Error: Reddit carrier declares a payload larger than its coefficient capacity.");
    }
    const std::uint64_t payload_bits = static_cast<std::uint64_t>(locals.header->payload_size) * 8U;
    locals.carriers = makeCarriers(
        info, PAYLOAD_FREQUENCIES, payload_bits, PAYLOAD_COPIES, prf, PAYLOAD_DOMAIN, PAYLOAD_LAYOUT_DOMAIN);
    locals.payload_bytes = readCarriers(source, arrays, locals.carriers, payload_bits, locals.scores);
    locals.carriers.wipeAndRelease();
    carrier_common::wipeAndRelease(locals.scores);
    if (crc32(locals.payload_bytes) != locals.header->payload_crc) {
        fail("File Extraction Error: Reddit carrier payload failed its integrity check.");
    }
    return true;
}

[[nodiscard]] std::optional<vBytes> extractCarrierPayload(
    std::span<const Byte> input, const AwaitCarrierKey& await_key) {
    if (input.size() < 2 || input[0] != 0xFF || input[1] != 0xD8) return std::nullopt;
    throwIfSignalCancellationRequested();
    jpeg_codec::requireMemorySource(input);

    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();
    auto locals = std::make_unique<CodecLocals>();
    jpeg_codec::install(*error);
    if (setjmp(error->jump) != 0) {
        if (locals->reading_header) {
            state->cleanup();
            error->throwIfStopped();
            return std::nullopt;
        }
        jpeg_codec::throwAfterLongjmp(*error, *state, "JPEG error while extracting Reddit payload: ");
    }

    state->openSource(*error, input);
    locals->reading_header = true;
    jpeg_read_header(&state->source, TRUE);
    locals->reading_header = false;
    if (carrierIncompatibilityReason(buildImageInfo(state->source, false), false) != nullptr ||
        !firstScanQuantTablesMatchQ75(state->source)) {
        state->cleanup();
        return std::nullopt;
    }

    jvirt_barray_ptr* arrays = jpeg_read_coefficients(&state->source);
    const ImageInfo info = buildImageInfo(state->source, true);
    if (carrierIncompatibilityReason(info, true) != nullptr) {
        state->cleanup();
        return std::nullopt;
    }
    locals->keyed.emplace(await_key());
    const bool found = extractWithKey(state->source, arrays, info, locals->keyed->prf, *locals);
    jpeg_finish_decompress(&state->source);
    state->cleanup();
    if (!found) return std::nullopt;
    return std::move(locals->payload_bytes);
}

} // namespace

RedditPreparedCover prepareRedditCover(std::span<const Byte> input_jpeg) {
    std::uint32_t w = 0, h = 0;
    vBytes prepared = prepareCarrierCover(input_jpeg, w, h);
    const std::uint64_t blocks =
        ((static_cast<std::uint64_t>(w) + 7U) / 8U) * ((static_cast<std::uint64_t>(h) + 7U) / 8U);
    return {.jpeg = std::move(prepared), .width = w, .height = h, .payload_capacity = carrierCapacity(blocks)};
}

std::size_t redditEnvelopeSize(std::size_t encrypted_size) {
    return carrier_common::envelopeSize(REDDIT_ENVELOPE_FORMAT, encrypted_size);
}

vBytes makeRedditEnvelope(
    std::span<const Byte> kdf_metadata, std::span<const Byte> encrypted_data, bool is_compressed) {
    return carrier_common::makeEnvelope(REDDIT_ENVELOPE_FORMAT, kdf_metadata, encrypted_data, is_compressed);
}

vBytes embedRedditPayload(
    const RedditPreparedCover& cover, const CarrierKey128& carrier_key, std::span<const Byte> payload) {
    if (payload.empty()) fail("Internal Error: Reddit payload is empty.");
    if (payload.size() > cover.payload_capacity) {
        fail("Data File Size Error: Encrypted Reddit payload exceeds the cover image's theoretical C3 capacity.");
    }
    if (payload.size() > std::numeric_limits<std::uint32_t>::max()) {
        fail("Data File Size Error: Encrypted Reddit payload exceeds its format limit.");
    }
    vBytes header = carrier_common::makeCarrierHeader(
        HEADER_FORMAT, static_cast<std::uint32_t>(payload.size()), crc32(payload));
    const carrier_common::WipeOnExit header_wipe{header};
    const CarrierPrf prf = CarrierPrf::keyed(carrier_key);
    ClosedLoopResult result = embedClosedLoop(cover.jpeg, header, payload, prf, true, false);
    if (result.best_flip_distance < MIN_EMBED_FLIP_DISTANCE) {
        fail("Data File Size Error: Encrypted Reddit payload exceeds this cover image's baseline Q75/4:2:0 recompression tolerance.\n"
             "                      Use a smaller data file or a less clipped/high-contrast cover image.");
    }
    return std::move(result.best_jpeg);
}

RedditPreparedCover measureRedditCover(std::span<const Byte> input_jpeg) {
    RedditPreparedCover cover = prepareRedditCover(input_jpeg);
    cover.recompression_capacity = measureRecompressionTolerance(cover.jpeg, cover.payload_capacity);
    vBytes{}.swap(cover.jpeg);
    return cover;
}

std::optional<RedditEncryptedEnvelope> extractRedditEnvelope(
    std::span<const Byte> input_jpeg, const CarrierKey128& carrier_key) {
    return extractRedditEnvelope(
        input_jpeg, AwaitCarrierKey([&]() -> const CarrierKey128& { return carrier_key; }));
}

std::optional<RedditEncryptedEnvelope> extractRedditEnvelope(
    std::span<const Byte> input_jpeg, const AwaitCarrierKey& await_carrier_key) {
    std::optional<vBytes> payload = extractCarrierPayload(input_jpeg, await_carrier_key);
    if (!payload) return std::nullopt;
    const carrier_common::WipeOnExit payload_wipe{*payload};
    return carrier_common::parseEnvelope(REDDIT_ENVELOPE_FORMAT, *payload);
}
