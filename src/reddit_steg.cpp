#include "reddit_steg.h"
#include "carrier_common.h"
#include "carrier_parallel.h"
#include "jpeg_codec_common.h"

#include "encryption_internal.h"
#include "signal_utils.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <csetjmp>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <utility>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace {

using carrier_common::CarrierPrf;
using carrier_common::crc32;
using carrier_common::fail;
using carrier_common::scaledQuantTable;
using carrier_common::STD_LUMA_Q50;
using carrier_common::STD_CHROMA_Q50;

// RQSTEG3: positions, whitening and a per-coefficient QIM dither offset all
// derive from the 128-bit carrier key through SipHash-2-4 (CarrierPrf).
// Positions are a keyed Fisher-Yates shuffle of every candidate
// (KeyedIndexPrefix), one SipHash draw per position. The magic sits inside
// the whitened, keyed header, so a header only parses under the key that wrote it.
constexpr std::array<Byte, 8> CARRIER_MAGIC{'R', 'Q', 'S', 'T', 'E', 'G', '3', 0};
constexpr Byte CARRIER_VERSION = 3;

constexpr carrier_common::EnvelopeFormat REDDIT_ENVELOPE_FORMAT{
    .name = "Reddit",
    .magic = {'J', 'D', 'V', 'R', 'I', 'F', 'R', '1'},
    .kdf_metadata_bytes = KDF_METADATA_REGION_BYTES,
};

constexpr Byte
    HEADER_COPIES           = 17,
    PAYLOAD_COPIES          = 3;

constexpr int
    QIM_STEP                = 8,
    CARRIER_QUALITY         = 75,
    MAX_RECOMPRESSION_ITERS = 6,
    TARGET_FLIP_DISTANCE    = 5,
    MIN_EMBED_FLIP_DISTANCE = 1,
    MIN_PROBE_FLIP_DISTANCE = 2,
    DC_DEADZONE_NUDGE       = 2,
    SYMBOL_HIST_RADIUS      = QIM_STEP / 2 + 1;

constexpr std::size_t SYMBOL_HIST_SIZE =
    static_cast<std::size_t>(2 * SYMBOL_HIST_RADIUS + 1);
static_assert(SYMBOL_HIST_RADIUS == 5 && SYMBOL_HIST_SIZE == 11U);

// Smallest usable jdvrif Reddit envelope (16-byte prefix + 56-byte KDF
// metadata + one 24-byte secretstream frame for a 1-byte filename and 1-byte
// payload). Kept self-contained because rust_port's encryption_internal.h only
// defines KDF_METADATA_REGION_BYTES.
constexpr std::size_t MIN_USABLE_ENVELOPE_BYTES =
    carrier_common::ENVELOPE_PREFIX_BYTES + KDF_METADATA_REGION_BYTES + 24U;
static_assert(MIN_USABLE_ENVELOPE_BYTES == 96U);

// Carrier keying.
//
// Every coefficient position, whitening bit and dither offset derives,
// through CarrierPrf, from a 128-bit carrier key that is an Argon2id hash of
// the recovery KEY. Without the KEY the header cannot be located or
// read, and because the key costs a full Argon2id run, the header is no cheaper
// a KEY oracle than the encrypted envelope underneath it.
//
// What keying does NOT buy is undetectability. QIM moves every carrier
// coefficient onto a coarse lattice; the keyed dither spreads the lattice
// offsets uniformly so they do not cluster, but embedding still changes the coefficient statistics (most
// visibly, zero coefficients become rare in the carrier band as the payload
// grows). Statistical steganalysis can therefore still flag a carrier image.
// Positions and dither protect *where* the bits are, not *whether* they exist;
// the contents are secretstream-encrypted under the Argon2id key either way.
//
// HEADER_DOMAIN / PAYLOAD_DOMAIN key each carrier's whitening bit and dither
// (one hash per candidate position: bit 0 whitens, bits 1-3 dither). Position
// shuffles draw from separate domains, so no position draw ever reuses a whitening/dither word.
constexpr std::uint64_t
    HEADER_DOMAIN    = 0x4845414445527631ULL,
    PAYLOAD_DOMAIN   = 0x5041594c4f414431ULL,
    HEADER_LAYOUT_DOMAIN  = 0x5251534c41594831ULL, // "RQSLAYH1"
    PAYLOAD_LAYOUT_DOMAIN = 0x5251534c41595031ULL; // "RQSLAYP1"

constexpr std::size_t
    RQSTEG_HEADER_BITS      = carrier_common::CARRIER_HEADER_BYTES * 8;

// The header alone takes one luminance block per bit copy, so a cover with
// fewer blocks cannot carry it. MIN_SQUARE_COVER_SIDE is the smallest
// whole-block square that reaches that count, quoted in the error message.
constexpr std::uint64_t
    MIN_HEADER_LUMINANCE_BLOCKS = static_cast<std::uint64_t>(RQSTEG_HEADER_BITS) * HEADER_COPIES;

constexpr std::uint64_t MIN_SQUARE_COVER_SIDE = [] {
    std::uint64_t blocks_per_side = 1;
    while (blocks_per_side * blocks_per_side < MIN_HEADER_LUMINANCE_BLOCKS) ++blocks_per_side;
    return blocks_per_side * 8;
}();

using jpeg_codec::ZIGZAG_TO_NATURAL;

constexpr std::array<Byte, 1> HEADER_FREQUENCIES{
    ZIGZAG_TO_NATURAL[4]
};

// Ten disjoint low/mid-frequency luminance AC lattices carry the payload.
constexpr std::array<Byte, 10> PAYLOAD_FREQUENCIES{
    ZIGZAG_TO_NATURAL[5],  ZIGZAG_TO_NATURAL[6],
    ZIGZAG_TO_NATURAL[7],  ZIGZAG_TO_NATURAL[8],
    ZIGZAG_TO_NATURAL[9],  ZIGZAG_TO_NATURAL[10],
    ZIGZAG_TO_NATURAL[11], ZIGZAG_TO_NATURAL[12],
    ZIGZAG_TO_NATURAL[13], ZIGZAG_TO_NATURAL[14]
};

struct ImageInfo : jpeg_codec::HeaderInfo {
    bool is_q75{false};
};

// One payload/header bit copy pinned to one luminance DCT coefficient within
// its block row.
//
// Block rows are already grouped by makeCarriers, so row boundaries live once
// in CarrierSet::row_offsets (y_blocks_high + 1 entries, ~8 KiB at 8192x8192)
// instead of repeating a 2-byte block_row in all ~10.5M records. Packing the
// 1-bit whitening flag and QIM dither offset (0..QIM_STEP-1) into one byte
// shrinks each record from 12 bytes to 8 bytes (~120 MiB -> ~80 MiB at
// capacity).
//
// Widths are checked against these field sizes in makeCarriers: at Reddit's
// 8192-pixel ceiling a block column cannot exceed 1024, and bit_index is
// bounded by carrierCapacity() * 8.
struct Carrier {
    std::uint32_t bit_index;
    std::uint16_t block_column;
    Byte coefficient_index;
    Byte dither_and_whitening;

    [[nodiscard]] static constexpr Byte packDitherAndWhitening(
        Byte dither,
        bool whitening_bit) noexcept {
        return static_cast<Byte>(
            (static_cast<unsigned int>(dither) << 1U) | (whitening_bit ? 1U : 0U));
    }

    [[nodiscard]] constexpr bool whiteningBit() const noexcept {
        return (dither_and_whitening & 1U) != 0U;
    }

    [[nodiscard]] constexpr Byte dither() const noexcept {
        return static_cast<Byte>(static_cast<unsigned int>(dither_and_whitening) >> 1U);
    }
};

static_assert(QIM_STEP > 0 && QIM_STEP <= 128,
              "dither and whitening bit must pack into one byte.");
static_assert(sizeof(Carrier) == 8,
              "Carrier is expected to stay an 8-byte record.");

struct CarrierSet {
    // Prefix-sum boundaries into `carriers`: block row `r` owns
    // `carriers[row_offsets[r] .. row_offsets[r + 1])`. Both vectors use
    // WipingAllocator because per-row counts and positions follow from the
    // keyed layout.
    carrier_common::WipedVector<std::size_t> row_offsets;
    carrier_common::DefaultInitWipedVector<Carrier> carriers;

    void wipeAndRelease() noexcept {
        carrier_common::wipeAndRelease(row_offsets);
        carrier_common::wipeAndRelease(carriers);
    }
};

struct DecodedSymbol {
    bool bit{false};
    int confidence{0};
};

// A bit's vote total: the sum of +-confidence over its copies. Confidence is
// at most QIM_STEP / 2 + 1 (two circular distances on a QIM_STEP lattice
// differ by at most QIM_STEP / 2), so even the header's 17 copies stay within
// a signed byte.
using Score = std::int8_t;
static_assert(static_cast<int>(std::max(HEADER_COPIES, PAYLOAD_COPIES)) * (QIM_STEP / 2 + 1) <=
                  std::numeric_limits<Score>::max(),
              "a bit's vote total must fit in Score");

// The C++ locals each codec entry point needs across a setjmp/longjmp round trip.
//
// libjpeg reports errors by longjmp'ing back to the setjmp point. An automatic
// object modified between setjmp and longjmp has an indeterminate value
// afterwards, and every object here has a non-trivial destructor that runs
// while fail()'s exception unwinds the setjmp frame -- destroying a container
// whose members are indeterminate is precisely what that rule forbids. Holding
// them on the heap behind a pointer established *before* setjmp puts them out
// of longjmp's reach: the pointer is never reassigned, so its value survives,
// and the objects it owns are untouched by the jump.
//
// jpeg_codec::CodecState and ErrorManager are already heap-allocated for the
// same reason; this extends the treatment to the rest. (ImageInfo and the plain
// scalars stay on the stack: they are trivially destructible and are never
// read on the longjmp path, so no indeterminate value is ever observed.)
//
// The carrier sets (keyed positions, whitening bits, dithers) and the vote
// totals use WipingAllocator, so they are zeroed whenever they release memory.
// The decoded bytes keep vBytes for the code they are handed to, and the
// destructor wipes what is left of them.
struct CodecLocals {
    CodecLocals() = default;
    CodecLocals(const CodecLocals&) = delete;
    CodecLocals& operator=(const CodecLocals&) = delete;
    ~CodecLocals() {
        carrier_common::wipeAndRelease(header_bytes);
        carrier_common::wipeAndRelease(payload_bytes);
    }

    // The header's carrier set, then the payload's: never both at once.
    CarrierSet carriers;
    // readCarriers' per-bit vote totals. Kept here, not in that helper, because
    // its access_virt_barray calls can longjmp straight past a local vector.
    // One byte each (see Score): the carriers are row-ordered, so these are
    // read and written in random order, and a quarter of the footprint keeps
    // far more of them in cache.
    carrier_common::WipedVector<Score> scores;
    vBytes header_bytes;
    vBytes payload_bytes;
    std::optional<carrier_common::CarrierHeader> header;
    bool reading_header{false};
};

constexpr const char* REDDIT_CORRUPT_ERROR =
    "File Extraction Error: Reddit embedded data is corrupt!";

// The RQSTEG3 header layout (see carrier_common.h).
constexpr carrier_common::CarrierHeaderFormat HEADER_FORMAT{
        .name = "Reddit",
        .magic = CARRIER_MAGIC,
        .parameters = {CARRIER_VERSION, static_cast<Byte>(QIM_STEP), PAYLOAD_COPIES, 0},
};

[[nodiscard]] bool getBit(std::span<const Byte> bytes, std::uint64_t bit_index) {
    const std::size_t byte_index = static_cast<std::size_t>(bit_index / 8U);
    const unsigned int shift = static_cast<unsigned int>(bit_index % 8U);
    return ((bytes[byte_index] >> shift) & 1U) != 0U;
}

void setBit(vBytes& bytes, std::uint64_t bit_index, bool value) {
    const std::size_t byte_index = static_cast<std::size_t>(bit_index / 8U);
    const unsigned int shift = static_cast<unsigned int>(bit_index % 8U);
    const Byte mask = static_cast<Byte>(1U << shift);
    if (value) {
        bytes[byte_index] |= mask;
    } else {
        bytes[byte_index] &= static_cast<Byte>(~mask);
    }
}

// Candidates are indexed as 32-bit values (KeyedIndexPrefix's domain limit).
constexpr std::uint64_t MAX_CANDIDATE_COUNT = std::numeric_limits<std::uint32_t>::max();

void requirePermutationDomain(std::uint64_t count) {
    if (count == 0) {
        fail("Image Error: Carrier image has no usable coefficient positions.");
    }
    if (count > MAX_CANDIDATE_COUNT) {
        fail("Internal Error: Reddit carrier permutation domain is too large.");
    }
}

using carrier_common::FastU32Divisor;

// Build the carrier set already grouped by block row, ready for the row-walking
// loops below.
//
// A `candidate` in [0, candidate_count) encodes position as
//     candidate = ((row * blocks_wide) + column) * FrequencyCount + frequency
// so row = candidate / (blocks_wide * FrequencyCount) and the remainder splits
// into column and frequency by a compile-time constant divisor.
//
// Placement is a two-pass counting sort on that row, not a comparison sort:
// pass one tallies per-row bucket sizes, pass two recomputes each candidate and
// scatters it straight into its bucket. That is O(slots + blocks_high) into a
// single exact-sized allocation -- no temporary copy of the carrier array, and
// no O(n log n) pass over what is the program's largest allocation. Both passes
// run in parallel over chunks of slots without changing the result.
//
// Each candidate's whitening bit and QIM dither offset come
// from one keyed hash of its position, so they are fixed per coefficient and
// never depend on which bit happens to land there.
template<std::size_t FrequencyCount>
[[nodiscard]] CarrierSet makeCarriers(
    const ImageInfo& info,
    const std::array<Byte, FrequencyCount>& frequencies,
    std::uint64_t bit_count,
    Byte copies,
    const CarrierPrf& prf,
    std::uint64_t domain,
    std::uint64_t layout_domain) {

    const std::uint64_t copy_count = copies;
    if (bit_count != 0 && copy_count > std::numeric_limits<std::uint64_t>::max() / bit_count) {
        fail("Internal Error: Reddit carrier-count overflow.");
    }
    const std::uint64_t slots = bit_count * copy_count;
    const std::uint64_t block_count = info.yBlockCount();
    if (block_count > std::numeric_limits<std::uint64_t>::max() / FrequencyCount) {
        fail("Internal Error: Reddit coefficient-count overflow.");
    }
    const std::uint64_t candidate_count =
        block_count * static_cast<std::uint64_t>(FrequencyCount);
    if (slots > candidate_count) {
        fail("Data File Size Error: Encrypted payload exceeds this cover image's C3 coefficient capacity.");
    }
    if (!std::in_range<std::size_t>(slots)) {
        fail("Internal Error: Reddit carrier allocation exceeds addressable memory.");
    }
    // Carrier's field widths (see its definition). Both hold with a wide margin
    // under REDDIT_COVER_IMAGE_LIMITS / carrierCapacity, so a failure here
    // means a limit elsewhere moved without this record following it.
    if (bit_count > std::numeric_limits<std::uint32_t>::max() ||
        info.y_blocks_wide > std::numeric_limits<std::uint16_t>::max() ||
        info.y_blocks_high > std::numeric_limits<std::uint16_t>::max()) {
        fail("Internal Error: Reddit carrier geometry exceeds its record layout.");
    }

    // requirePermutationDomain caps candidate_count below 2^32, so every candidate
    // fits in 32 bits and the row split below stays 32-bit arithmetic. It also
    // rejects an empty domain, which is the only way y_blocks_wide could be
    // zero -- so row_stride is a safe divisor from here on.
    //
    // Slot s goes to candidate shuffled[s]: the first `slots` entries of a
    // keyed shuffle of every candidate. Only that prefix is held (plus the
    // entries it displaced), unless it covers a large share of the domain.
    requirePermutationDomain(candidate_count);
    carrier_common::KeyedIndexPrefix shuffle(candidate_count, prf, layout_domain);
    shuffle.extendTo(static_cast<std::size_t>(slots), throwIfSignalCancellationRequested);
    const std::span<const std::uint32_t> shuffled = shuffle.prefix();
    const auto candidateAt = [&](std::uint64_t slot) -> std::uint32_t {
        return shuffled[static_cast<std::size_t>(slot)];
    };
    const std::uint32_t row_stride =
        static_cast<std::uint32_t>(FrequencyCount) * info.y_blocks_wide;
    static_assert(FrequencyCount <= 10U &&
                  static_cast<std::uint64_t>(FrequencyCount) *
                      std::numeric_limits<std::uint16_t>::max() <=
                  (std::uint64_t{1} << 31U));
    const FastU32Divisor row_divisor(row_stride);

    // The slots are cut into contiguous chunks that run in parallel. Pass one
    // tallies each chunk's carriers per row; the cursor for (chunk, row) is
    // then the row's start plus the earlier chunks' tallies for that row, so
    // pass two lays the carriers out exactly as one sequential walk would --
    // each row in slot order -- whatever the thread count.
    // At least 64 Ki slots per chunk, and at most 256 chunks.
    const std::size_t rows = info.y_blocks_high;
    const std::uint64_t chunk_slots = std::max<std::uint64_t>(1U << 16U, (slots + 255U) / 256U);
    const std::size_t chunks = static_cast<std::size_t>((slots + chunk_slots - 1U) / chunk_slots);
    // Every chunk's row tallies, then its write cursors: about 1.3 MiB at the
    // size limit (1,024 block rows, 160 chunks).
    // How many carriers each row holds follows from the keyed layout too.
    carrier_common::WipedVector<std::size_t> cursors(chunks * rows, 0);
    const auto chunkSlots = [&](std::size_t chunk) {
        const std::uint64_t first = chunk * chunk_slots;
        return std::pair{first, std::min<std::uint64_t>(slots, first + chunk_slots)};
    };
    CarrierSet result{
        carrier_common::WipedVector<std::size_t>(rows + 1U, 0U),
        carrier_common::DefaultInitWipedVector<Carrier>(static_cast<std::size_t>(slots)),
    };
    const auto scatterChunk = [&](std::size_t chunk) {
        std::size_t* const cursor = cursors.data() + chunk * rows;
        const auto [first, last] = chunkSlots(chunk);
        std::uint64_t bit = first / copy_count;
        std::uint64_t copy = first % copy_count;
        for (std::uint64_t slot = first; slot < last; ++slot) {
            const std::uint32_t candidate = candidateAt(slot);
            const std::uint32_t row = row_divisor.divide(candidate);
            const std::uint32_t within = candidate - (row * row_stride);
            const std::uint32_t column = within / static_cast<std::uint32_t>(FrequencyCount);
            const std::size_t frequency =
                static_cast<std::size_t>(within % FrequencyCount);
            const std::uint64_t position_hash = prf(domain, candidate);
            const bool whitening_bit = (position_hash & 1U) != 0U;
            const auto dither = static_cast<Byte>((position_hash >> 1U) % QIM_STEP);
            result.carriers[cursor[row]++] = Carrier{
                .bit_index = static_cast<std::uint32_t>(bit),
                .block_column = static_cast<std::uint16_t>(column),
                .coefficient_index = frequencies[frequency],
                .dither_and_whitening = Carrier::packDitherAndWhitening(dither, whitening_bit),
            };
            if (++copy == copy_count) {
                copy = 0;
                ++bit;
            }
        }
    };

    const auto tallyChunk = [&](std::size_t chunk) {
        std::size_t* const tally = cursors.data() + chunk * rows;
        const auto [first, last] = chunkSlots(chunk);
        for (std::uint64_t slot = first; slot < last; ++slot) {
            ++tally[row_divisor.divide(candidateAt(slot))];
        }
    };

    const auto prefixSumCursors = [&] {
        std::size_t next_start = 0;
        for (std::size_t row = 0; row < rows; ++row) {
            result.row_offsets[row] = next_start;
            for (std::size_t chunk = 0; chunk < chunks; ++chunk) {
                std::size_t& entry = cursors[chunk * rows + row];
                const std::size_t count = entry;
                entry = next_start;
                next_start += count;
            }
        }
        result.row_offsets[rows] = next_start;
    };

    throwIfSignalCancellationRequested();
    const std::size_t team_threads =
        std::min<std::size_t>(carrier_parallel::threadCount(), chunks);
    if (team_threads <= 1U) {
        for (std::size_t chunk = 0; chunk < chunks; ++chunk) {
            throwIfSignalCancellationRequested();
            tallyChunk(chunk);
        }
        prefixSumCursors();
        for (std::size_t chunk = 0; chunk < chunks; ++chunk) {
            throwIfSignalCancellationRequested();
            scatterChunk(chunk);
        }
    } else {
        // Fuse Pass 1 (tally) and Pass 2 (scatter) into one worker team so a
        // large carrier placement spawns and joins threads once instead of twice.
        std::atomic<std::size_t> next_tally{0};
        std::atomic<std::size_t> next_scatter{0};
        std::atomic<bool> failed{false};
        worker_team::runPhased(team_threads, failed, [&](worker_team::PhaseBarrier& barrier) {
            while (!failed.load(std::memory_order_relaxed) && pendingSignalCancellation() == 0) {
                const std::size_t chunk = next_tally.fetch_add(1U, std::memory_order_relaxed);
                if (chunk >= chunks) break;
                tallyChunk(chunk);
            }
            if (!barrier.arriveAndWait([&] {
                    if (!failed.load(std::memory_order_relaxed) && pendingSignalCancellation() == 0) {
                        prefixSumCursors();
                    }
                })) {
                return;
            }
            while (!failed.load(std::memory_order_relaxed) && pendingSignalCancellation() == 0) {
                const std::size_t chunk = next_scatter.fetch_add(1U, std::memory_order_relaxed);
                if (chunk >= chunks) break;
                scatterChunk(chunk);
            }
        });
        throwIfSignalCancellationRequested();
    }

    // Within a row the carriers stay in slot order. Sorting them by column
    // would change nothing: every carrier names a different coefficient, the
    // decoder's scores are integer sums, and a block row's coefficients fit in
    // the L2 cache whatever the order (measured: the sort took a third of an
    // embed at capacity and made the walks no faster).
    return result;
}

[[nodiscard]] int floorDivide(int numerator, int denominator) noexcept {
    int quotient = numerator / denominator;
    const int remainder = numerator % denominator;
    if (remainder != 0 && ((remainder < 0) != (denominator < 0))) {
        --quotient;
    }
    return quotient;
}

// Bit 0 sits on the lattice QIM_STEP/4 + dither (mod QIM_STEP), bit 1 on
// 3*QIM_STEP/4 + dither. The two lattices stay QIM_STEP/2 apart whatever the
// dither, so robustness to requantization is unchanged; only the absolute
// residues move, and with a uniform keyed dither they no longer cluster.
[[nodiscard]] JCOEF qimEncode(JCOEF coefficient, bool bit, Byte dither) {
    constexpr int COEF_MIN = static_cast<int>(std::numeric_limits<JCOEF>::min());
    constexpr int COEF_MAX = static_cast<int>(std::numeric_limits<JCOEF>::max());

    const int value = coefficient;
    const int target = (bit ? (3 * QIM_STEP) / 4 : QIM_STEP / 4) + dither;
    const int quotient = floorDivide(value - target, QIM_STEP);
    const int lower = target + quotient * QIM_STEP;
    const int upper = lower + QIM_STEP;
    const int lower_distance = std::abs(value - lower);
    const int upper_distance = std::abs(value - upper);

    int chosen = lower;
    if (upper_distance < lower_distance) {
        chosen = upper;
    } else if (upper_distance == lower_distance) {
        if (value > 0 && upper > 0) {
            chosen = upper;
        } else if (value < 0 && lower < 0) {
            chosen = lower;
        } else if (std::abs(upper) < std::abs(lower)) {
            chosen = upper;
        }
    }

    // Never clamp into range: clamping moves the value off the QIM lattice,
    // which silently flips the bit this call was asked to encode. `lower` and
    // `upper` are both on the lattice and straddle `value`, so if one falls
    // outside JCOEF the other is a valid substitute carrying the same bit --
    // lower >= value - QIM_STEP and upper <= value + QIM_STEP, and `value` is
    // itself a JCOEF. Unreachable at Q75 (the AC positions this carrier writes
    // stay under ~600 against a +/-32767 range), but a lattice point is the
    // only correct answer here, so take the fallback rather than a wrong bit.
    // The two are at most 2 * QIM_STEP apart, far less than the JCOEF range, so
    // at most one of them can fall outside it.
    static_assert(2 * QIM_STEP < COEF_MAX - COEF_MIN);
    if (chosen > COEF_MAX) {
        chosen = lower;
    } else if (chosen < COEF_MIN) {
        chosen = upper;
    }
    return static_cast<JCOEF>(chosen);
}

[[nodiscard]] int positiveModulo(int value, int modulus) noexcept {
    const int remainder = value % modulus;
    return remainder < 0 ? remainder + modulus : remainder;
}

[[nodiscard]] int circularDistance(int lhs, int rhs, int modulus) noexcept {
    const int direct = std::abs(lhs - rhs);
    return std::min(direct, modulus - direct);
}

[[nodiscard]] DecodedSymbol qimDecode(JCOEF coefficient, Byte dither) noexcept {
    const int residue = positiveModulo(coefficient - dither, QIM_STEP);
    const int target_zero = QIM_STEP / 4;
    const int target_one = (3 * QIM_STEP) / 4;
    const int zero_distance =
        circularDistance(residue, target_zero, QIM_STEP);
    const int one_distance =
        circularDistance(residue, target_one, QIM_STEP);
    return DecodedSymbol{
        .bit = one_distance < zero_distance,
        .confidence = std::abs(one_distance - zero_distance) + 1,
    };
}

void installStandardQ75QuantTables(
    jpeg_compress_struct& destination) {

    // Scale 100 with baseline forcing stores each value as given: the Q75
    // tables are already scaled and lie within 1..255.
    jpeg_add_quant_table(
        &destination,
        0,
        scaledQuantTable(STD_LUMA_Q50, CARRIER_QUALITY).data(),
        100,
        TRUE);
    jpeg_add_quant_table(
        &destination,
        1,
        scaledQuantTable(STD_CHROMA_Q50, CARRIER_QUALITY).data(),
        100,
        TRUE);

    // Do not inherit component/table choices from an implementation-specific
    // jpeg_set_defaults(). The carrier format requires Y=0, Cb=1, Cr=1.
    destination.comp_info[0].quant_tbl_no = 0;
    destination.comp_info[1].quant_tbl_no = 1;
    destination.comp_info[2].quant_tbl_no = 1;
}

void configureCleanCarrierWriter(jpeg_compress_struct& destination) {
    // Emit canonical marker-free baseline Q75/4:2:0 headers regardless of
    // which DQT slots or JFIF-overridden component IDs the cover used.
    installStandardQ75QuantTables(destination);
    for (int slot = 2; slot < NUM_QUANT_TBLS; ++slot) {
        destination.quant_tbl_ptrs[slot] = nullptr;
    }
    destination.comp_info[0].component_id = 1;
    destination.comp_info[1].component_id = 2;
    destination.comp_info[2].component_id = 3;
    destination.write_JFIF_header = FALSE;
    destination.write_Adobe_marker = FALSE;
    destination.optimize_coding = FALSE;
}

constexpr auto EXPECTED_LUMA_Q75 = scaledQuantTable(STD_LUMA_Q50, CARRIER_QUALITY);
constexpr auto EXPECTED_CHROMA_Q75 = scaledQuantTable(STD_CHROMA_Q50, CARRIER_QUALITY);
constexpr const char* NON_Q75_CARRIER_ERROR =
    "Internal Error: Reddit carrier does not use the standard quality-75 quantization tables.";

[[nodiscard]] bool quantTableMatches(
    const JQUANT_TBL* table,
    const std::array<unsigned int, 64>& expected) noexcept {

    if (table == nullptr) return false;
    for (std::size_t i = 0; i < expected.size(); ++i) {
        if (table->quantval[i] != expected[i]) return false;
    }
    return true;
}

// Check the table each component is currently bound to in quant_tbl_ptrs[]:
// an encoder may use any DQT slots, and tables merely present in slots 0/1 say
// nothing about how Y, Cb and Cr were quantized.
[[nodiscard]] bool hasSlotQ75QuantTables(const jpeg_decompress_struct& source) {
    return source.num_components == 3 &&
        quantTableMatches(jpeg_codec::componentQuantTable(source, 0), EXPECTED_LUMA_Q75) &&
        quantTableMatches(jpeg_codec::componentQuantTable(source, 1), EXPECTED_CHROMA_Q75) &&
        quantTableMatches(jpeg_codec::componentQuantTable(source, 2), EXPECTED_CHROMA_Q75);
}

// Validate the quantization tables libjpeg actually latched for each component
// when decoding its scan(s). Unlike quant_tbl_ptrs[] right after
// jpeg_read_header() (which stops at the first SOS, before any inter-scan DQT
// segments), comp_info[c].quant_table is populated as each component's scan is
// read during jpeg_read_coefficients() and remains null if component c was
// never scanned.
[[nodiscard]] bool hasLatchedQ75QuantTables(const jpeg_decompress_struct& source) noexcept {
    return source.num_components == 3 &&
        quantTableMatches(source.comp_info[0].quant_table, EXPECTED_LUMA_Q75) &&
        quantTableMatches(source.comp_info[1].quant_table, EXPECTED_CHROMA_Q75) &&
        quantTableMatches(source.comp_info[2].quant_table, EXPECTED_CHROMA_Q75);
}

// Early O(1) check right after jpeg_read_header() (at the first SOS): every
// frame component must bind a valid DQT slot index, and every component
// participating in the first scan must already have its standard Q75 table
// defined. Components scanned only in subsequent SOS segments may introduce
// their DQT immediately before their first scan (ITU-T T.81 B.2.4.1).
[[nodiscard]] bool firstScanQuantTablesMatchQ75(const jpeg_decompress_struct& source) {
    if (source.num_components != 3) return false;
    for (int comp = 0; comp < 3; ++comp) {
        const int slot = source.comp_info[comp].quant_tbl_no;
        if (slot < 0 || slot >= NUM_QUANT_TBLS) return false;
    }
    if (source.comps_in_scan <= 0 || source.comps_in_scan > 3) return false;
    for (int i = 0; i < source.comps_in_scan; ++i) {
        const jpeg_component_info* comp = source.cur_comp_info[i];
        if (comp == nullptr) return false;
        const int comp_index = comp->component_index;
        if (comp_index < 0 || comp_index >= 3) return false;
        const auto& expected = comp_index == 0 ? EXPECTED_LUMA_Q75 : EXPECTED_CHROMA_Q75;
        if (!quantTableMatches(jpeg_codec::componentQuantTable(source, comp_index), expected)) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] ImageInfo buildImageInfo(const jpeg_decompress_struct& source, bool is_q75) {
    const auto header = jpeg_codec::headerInfo(source);
    ImageInfo info{header, is_q75};
    if (header.components != 3) {
        info.y_blocks_wide = 0;
        info.y_blocks_high = 0;
    }
    return info;
}

[[nodiscard]] ImageInfo imageInfoFromHeader(const jpeg_decompress_struct& source) {
    return buildImageInfo(source, hasSlotQ75QuantTables(source));
}

[[nodiscard]] ImageInfo imageInfoAfterCoefficients(const jpeg_decompress_struct& source) {
    return buildImageInfo(source, hasLatchedQ75QuantTables(source));
}

void validateCoverInput(const jpeg_decompress_struct& source) {
    const std::uint64_t width = source.image_width;
    const std::uint64_t height = source.image_height;
    if (source.num_components != 1 && source.num_components != 3) {
        fail("Image Error: Unsupported JPEG color space. CMYK/YCCK cover images must be converted to RGB before use.");
    }
    if (width < carrier_common::MIN_COVER_DIMENSION || height < carrier_common::MIN_COVER_DIMENSION) {
        fail("Image Error: For platform compatibility, cover image dimensions must be at least 400x400 pixels.");
    }
    // The carrier keeps the cover's dimensions, so its luminance block count
    // is known here. Say what is needed now, rather than leaving validateCarrier
    // to refuse the transcoded carrier without any guidance.
    const std::uint64_t luminance_blocks = ((width + 7) / 8) * ((height + 7) / 8);
    if (luminance_blocks < MIN_HEADER_LUMINANCE_BLOCKS) {
        fail("Image Error: Cover image is too small for the Reddit carrier. It has " +
             std::to_string(luminance_blocks) + " 8x8 pixel blocks and at least " +
             std::to_string(MIN_HEADER_LUMINANCE_BLOCKS) + " are needed: use a cover of " +
             std::to_string(MIN_SQUARE_COVER_SIDE) + "x" + std::to_string(MIN_SQUARE_COVER_SIDE) +
             " pixels or more.");
    }
    if (width > REDDIT_COVER_IMAGE_LIMITS.max_dimension ||
        height > REDDIT_COVER_IMAGE_LIMITS.max_dimension ||
        width * height > REDDIT_COVER_IMAGE_LIMITS.max_pixels) {
        fail("Image Error: Cover image dimensions exceed jdvrif's safe image limit.");
    }
}

// Frame, colour-space, subsampling, and dimension checks that are known from
// SOF right after jpeg_read_header(), before allocating coefficient arrays.
[[nodiscard]] const char* carrierFrameIncompatibilityReason(const ImageInfo& info) noexcept {
    if (info.components != 3) {
        return "Internal Error: Reddit carrier is not a three-component colour JPEG.";
    }
    if (info.progressive) {
        return "Internal Error: Reddit carrier is not a baseline JPEG.";
    }
    if (!info.is_ycbcr) {
        return "Internal Error: Reddit carrier is not a YCbCr JPEG.";
    }
    if (!info.is_420) {
        return "Internal Error: Reddit carrier does not use YCbCr 4:2:0 subsampling.";
    }
    // The carrier keeps the cover's dimensions, which validateCoverInput
    // already bounded; re-check them here so validateCarrier accepts exactly
    // what isCompatibleCarrier will recover.
    const std::uint64_t pixel_count =
        static_cast<std::uint64_t>(info.width) * info.height;
    if (info.width < carrier_common::MIN_COVER_DIMENSION ||
        info.height < carrier_common::MIN_COVER_DIMENSION) {
        return "Internal Error: Reddit carrier is smaller than 400x400 pixels.";
    }
    if (info.width > REDDIT_COVER_IMAGE_LIMITS.max_dimension ||
        info.height > REDDIT_COVER_IMAGE_LIMITS.max_dimension ||
        pixel_count > REDDIT_COVER_IMAGE_LIMITS.max_pixels) {
        return "Internal Error: Reddit carrier exceeds jdvrif's safe image limit.";
    }
    if (info.yBlockCount() < MIN_HEADER_LUMINANCE_BLOCKS) {
        return "Image Error: Cover image is too small for the robust Reddit carrier header.";
    }
    return nullptr;
}

[[nodiscard]] bool isCompatibleCarrierFrame(const ImageInfo& info) noexcept {
    return carrierFrameIncompatibilityReason(info) == nullptr;
}

void validateCarrierFrame(const ImageInfo& info) {
    if (const char* reason = carrierFrameIncompatibilityReason(info)) {
        fail(reason);
    }
}

// Single source of truth shared by extraction (isCompatibleCarrier) and
// embedding (validateCarrier), so the two cannot drift.
[[nodiscard]] const char* carrierIncompatibilityReason(const ImageInfo& info) noexcept {
    if (info.components == 3 && !info.progressive && info.is_ycbcr && info.is_420 && !info.is_q75) {
        return NON_Q75_CARRIER_ERROR;
    }
    return carrierFrameIncompatibilityReason(info);
}

[[nodiscard]] bool isCompatibleCarrier(const ImageInfo& info) noexcept {
    return carrierIncompatibilityReason(info) == nullptr;
}

void validateCarrier(const ImageInfo& info) {
    if (const char* reason = carrierIncompatibilityReason(info)) {
        fail(reason);
    }
}

[[nodiscard]] vBytes transcodeCarrier(
    std::span<const Byte> input,
    std::uint32_t& width_out,
    std::uint32_t& height_out) {
    return jpeg_codec::transcodeRgb420(input,
        [&](const jpeg_decompress_struct& source) {
            validateCoverInput(source);
            width_out = static_cast<std::uint32_t>(source.image_width);
            height_out = static_cast<std::uint32_t>(source.image_height);
        },
        [](const jpeg_decompress_struct&, jpeg_compress_struct& destination) {
            // The carrier requires exact IJG Q75 tables, baseline coding,
            // and no JFIF or Adobe markers.
            installStandardQ75QuantTables(destination);
            destination.optimize_coding = FALSE;
            destination.write_JFIF_header = FALSE;
            destination.write_Adobe_marker = FALSE;
        }, "JPEG error while preparing Reddit cover: ");
}

// Fast zero-allocation pre-scan verifying that `jpeg` uses a single baseline
// SOF0 8-bit 4:2:0 frame, 8-bit DQT segments matching standard IJG Q75 without
// inter-scan table redefinition, baseline spectral scans within MAX_INPUT_SCANS
// covering all three components, and reaches EOI. Non-matching covers exit
// before libjpeg allocates a decompressor or scans entropy data.
[[nodiscard]] bool hasMatchingBaselineQ75Profile(std::span<const Byte> jpeg) noexcept {
    const Byte* const data = jpeg.data();
    const std::size_t size = jpeg.size();
    if (size < 4U || data[0] != 0xFFU || data[1] != 0xD8U) return false;

    std::array<bool, NUM_QUANT_TBLS> table_defined{};
    std::array<carrier_common::QuantizationTable, NUM_QUANT_TBLS> tables{};
    std::array<Byte, 3> comp_id{};
    std::array<Byte, 3> comp_tbl{};
    std::array<bool, 3> comp_scanned{};
    bool saw_sof = false;
    bool saw_any_scan = false;
    std::size_t scans_seen = 0;

    std::size_t pos = 2U;
    while (pos < size) {
        if (data[pos] != 0xFFU) return false;
        while (pos < size && data[pos] == 0xFFU) ++pos;
        if (pos >= size) return false;
        const Byte marker = data[pos++];

        if (marker == 0xD9U) { // EOI
            return saw_sof && scans_seen >= 1U &&
                   comp_scanned[0] && comp_scanned[1] && comp_scanned[2];
        }
        if (marker == 0x00U || marker == 0xD8U) return false;
        if (marker == 0x01U || (marker >= 0xD0U && marker <= 0xD7U)) continue;

        if (size - pos < 2U) return false;
        const std::size_t length =
            (static_cast<std::size_t>(data[pos]) << 8U) | data[pos + 1U];
        if (length < 2U || length > size - pos) return false;
        const std::span<const Byte> payload = jpeg.subspan(pos + 2U, length - 2U);
        pos += length;

        if (marker == 0xDBU) { // DQT
            if (payload.empty()) return false;
            std::size_t cursor = 0;
            while (cursor < payload.size()) {
                const Byte spec = payload[cursor++];
                const unsigned int precision = spec >> 4U;
                const unsigned int slot = spec & 0x0FU;
                if (precision != 0U ||
                    slot >= static_cast<unsigned int>(NUM_QUANT_TBLS) ||
                    payload.size() - cursor < DCTSIZE2) {
                    return false;
                }
                carrier_common::QuantizationTable values{};
                for (std::size_t i = 0; i < DCTSIZE2; ++i) {
                    const unsigned int entry = payload[cursor + i];
                    if (entry == 0U) return false;
                    values[ZIGZAG_TO_NATURAL[i]] = entry;
                }
                cursor += DCTSIZE2;
                if (saw_any_scan && table_defined[slot] && tables[slot] != values) {
                    return false;
                }
                tables[slot] = values;
                table_defined[slot] = true;
            }
        } else if (marker >= 0xC0U && marker <= 0xCFU &&
                   marker != 0xC4U && marker != 0xC8U && marker != 0xCCU) {
            // Strictly Baseline DCT (SOF0), 8-bit, 3 components, 4:2:0, non-DNL.
            if (marker != 0xC0U || saw_sof || saw_any_scan || payload.size() != 15U) {
                return false;
            }
            if (payload[0] != 8U || payload[5] != 3U) return false;
            const std::uint32_t height =
                (static_cast<std::uint32_t>(payload[1]) << 8U) | payload[2];
            const std::uint32_t width =
                (static_cast<std::uint32_t>(payload[3]) << 8U) | payload[4];
            if (width == 0U || height == 0U) return false;
            if (payload[7] != 0x22U || payload[10] != 0x11U || payload[13] != 0x11U) {
                return false;
            }
            for (std::size_t c = 0; c < 3U; ++c) {
                comp_id[c] = payload[6U + 3U * c];
                comp_tbl[c] = payload[8U + 3U * c];
                if (comp_tbl[c] >= static_cast<Byte>(NUM_QUANT_TBLS)) return false;
                for (std::size_t prev = 0; prev < c; ++prev) {
                    if (comp_id[prev] == comp_id[c]) return false;
                }
            }
            saw_sof = true;
        } else if (marker == 0xDAU) { // SOS
            if (!saw_sof || payload.empty()) return false;
            const std::size_t ns = payload[0];
            if (ns == 0U || ns > 3U || payload.size() != 1U + 2U * ns + 3U) {
                return false;
            }
            if (payload[1U + 2U * ns] != 0U ||
                payload[2U + 2U * ns] != 63U ||
                payload[3U + 2U * ns] != 0U) {
                return false;
            }
            if (++scans_seen > static_cast<std::size_t>(jpeg_safety::MAX_INPUT_SCANS)) {
                return false;
            }
            saw_any_scan = true;
            std::array<bool, 3> seen_in_scan{};
            for (std::size_t j = 0; j < ns; ++j) {
                const Byte cs = payload[1U + 2U * j];
                std::size_t match = 3U;
                for (std::size_t c = 0; c < 3U; ++c) {
                    if (comp_id[c] == cs) {
                        match = c;
                        break;
                    }
                }
                if (match == 3U || seen_in_scan[match] || comp_scanned[match]) return false;
                seen_in_scan[match] = true;
                comp_scanned[match] = true;
                const std::size_t slot = comp_tbl[match];
                const auto& expected = match == 0U ? EXPECTED_LUMA_Q75 : EXPECTED_CHROMA_Q75;
                if (!table_defined[slot] || tables[slot] != expected) return false;
            }
            // Skip entropy-coded scan data up to the terminating marker.
            while (pos < size) {
                if (data[pos] != 0xFFU) {
                    const void* const found = std::memchr(data + pos, 0xFF, size - pos);
                    if (found == nullptr) return false;
                    pos = static_cast<std::size_t>(
                        static_cast<const Byte*>(found) - data);
                }
                std::size_t ff = pos;
                while (ff + 1U < size && data[ff + 1U] == 0xFFU) ++ff;
                if (ff + 1U >= size) return false;
                const Byte next = data[ff + 1U];
                if (next == 0x00U || (next >= 0xD0U && next <= 0xD7U)) {
                    pos = ff + 2U;
                    continue;
                }
                pos = ff;
                break;
            }
        }
    }
    return false;
}

// Guarantees every coefficient fits inside libjpeg's static Annex K baseline
// Huffman tables (`optimize_coding = FALSE` in projectCarriers) even after
// +-QIM_STEP carrier edits, preventing crafted out-of-range SOF0 bitstreams
// from failing later during embedding. Kept free of destructible locals so it
// is safe inside the caller's setjmp frame.
[[nodiscard]] bool coefficientsWithinBaselineRange(
    jpeg_decompress_struct& source,
    jvirt_barray_ptr* arrays) {
    constexpr JCOEF MAX_SAFE_COEF = 1000;
    for (int comp = 0; comp < 3; ++comp) {
        const jpeg_component_info& info_comp = source.comp_info[comp];
        const std::size_t row_count =
            static_cast<std::size_t>(info_comp.width_in_blocks) * DCTSIZE2;
        for (JDIMENSION row = 0; row < info_comp.height_in_blocks; ++row) {
            throwIfSignalCancellationRequested();
            JBLOCKARRAY block_row = (*source.mem->access_virt_barray)(
                reinterpret_cast<j_common_ptr>(&source),
                arrays[comp],
                row,
                1,
                FALSE);
            const auto* const coeffs = reinterpret_cast<const JCOEF*>(block_row[0]);
            for (std::size_t i = 0; i < row_count; ++i) {
                if (coeffs[i] < -MAX_SAFE_COEF || coeffs[i] > MAX_SAFE_COEF) {
                    return false;
                }
            }
        }
    }
    return true;
}

// Strictly validates a cover that already matches the baseline Q75 YCbCr 4:2:0
// carrier profile in the coefficient domain so matching covers skip RGB
// conversion and lossy re-encoding, preserve untouched coefficients, and let
// projectCarriers strip metadata markers when writing the final carrier.
[[nodiscard]] std::optional<vBytes> tryPrepareCoefficientCover(
    std::span<const Byte> input,
    std::uint32_t& width_out,
    std::uint32_t& height_out) {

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
    const ImageInfo info = imageInfoFromHeader(state->source);
    if (!isCompatibleCarrierFrame(info) ||
        !firstScanQuantTablesMatchQ75(state->source) ||
        state->source.data_precision != 8 ||
        state->source.arith_code != FALSE ||
        state->source.CCIR601_sampling != FALSE) {
        state->cleanup();
        return std::nullopt;
    }

    jvirt_barray_ptr* arrays = jpeg_read_coefficients(&state->source);
    if (!hasLatchedQ75QuantTables(state->source) ||
        !hasSlotQ75QuantTables(state->source) ||
        !coefficientsWithinBaselineRange(state->source, arrays)) {
        state->cleanup();
        return std::nullopt;
    }

    if (state->source.src == nullptr ||
        state->source.src->bytes_in_buffer > input.size()) {
        state->cleanup();
        return std::nullopt;
    }
    width_out = info.width;
    height_out = info.height;

    const std::size_t active_bytes = input.size() - state->source.src->bytes_in_buffer;
    if (active_bytes > REDDIT_UPLOAD_SIZE_LIMIT) {
        // Strip oversized metadata segments in the coefficient domain so
        // prepared_jpeg_size reflects the clean carrier rather than APP/COM bloat.
        state->openDestination(*error);
        jpeg_copy_critical_parameters(&state->source, &state->destination);
        configureCleanCarrierWriter(state->destination);
        jpeg_write_coefficients(&state->destination, arrays);
        jpeg_finish_compress(&state->destination);
        jpeg_finish_decompress(&state->source);
        return state->takeOutput();
    }

    jpeg_finish_decompress(&state->source);
    const std::size_t consumed_bytes = input.size() - state->source.src->bytes_in_buffer;
    state->cleanup();
    if (consumed_bytes < 2U || consumed_bytes > REDDIT_UPLOAD_SIZE_LIMIT) {
        return std::nullopt;
    }
    return vBytes(input.begin(), input.begin() + static_cast<std::ptrdiff_t>(consumed_bytes));
}

[[nodiscard]] vBytes prepareCarrierCover(
    std::span<const Byte> input,
    std::uint32_t& width_out,
    std::uint32_t& height_out) {
    throwIfSignalCancellationRequested();
    jpeg_codec::requireMemorySource(input);
    if (auto retained = tryPrepareCoefficientCover(input, width_out, height_out)) {
        return std::move(*retained);
    }
    return transcodeCarrier(input, width_out, height_out);
}

// A row borrows libjpeg storage until the next virtual-array access.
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
        const auto& offsets = set_.row_offsets;
        if (offsets.empty() ? !set_.carriers.empty()
                            : offsets.front() != 0 || offsets.back() != set_.carriers.size()) {
            fail(error_);
        }
    }

    [[nodiscard]] std::optional<CarrierRow> next() {
        const auto& offsets = set_.row_offsets;
        while (next_row_ + 1 < offsets.size()) {
            const std::size_t row = next_row_++;
            const std::size_t begin = offsets[row];
            const std::size_t end = offsets[row + 1];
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

DecodedSymbol decodeAndScore(const Carrier& carrier, const JBLOCK* blocks, std::span<Score> scores) {
    DecodedSymbol symbol = qimDecode(
        blocks[carrier.block_column][carrier.coefficient_index], carrier.dither());
    symbol.bit ^= carrier.whiteningBit();
    Score& score = scores[static_cast<std::size_t>(carrier.bit_index)];
    score = static_cast<Score>(score + (symbol.bit ? symbol.confidence : -symbol.confidence));
    return symbol;
}

void applyCarriers(
    jpeg_decompress_struct& source,
    jvirt_barray_ptr* coefficient_arrays,
    const CarrierSet& carrier_set,
    std::span<const Byte> bits) {

    CarrierRows rows(source, coefficient_arrays, carrier_set, /*writable=*/TRUE);
    while (const auto row = rows.next()) {
        for (const Carrier& carrier : row->carriers) {
            const bool logical_bit = getBit(bits, carrier.bit_index);
            const bool encoded_bit = logical_bit ^ carrier.whiteningBit();
            JCOEF& coefficient =
                row->blocks[carrier.block_column][carrier.coefficient_index];
            coefficient = qimEncode(coefficient, encoded_bit, carrier.dither());
        }
    }
}

[[nodiscard]] vBytes readCarriers(
    jpeg_decompress_struct& source,
    jvirt_barray_ptr* coefficient_arrays,
    const CarrierSet& carrier_set,
    std::uint64_t bit_count,
    carrier_common::WipedVector<Score>& scores) {

    if (!std::in_range<std::size_t>(bit_count)) {
        fail(REDDIT_CORRUPT_ERROR);
    }
    scores.assign(static_cast<std::size_t>(bit_count), 0);
    CarrierRows rows(source, coefficient_arrays, carrier_set, /*writable=*/FALSE, REDDIT_CORRUPT_ERROR);
    while (const auto row = rows.next()) {
        for (const Carrier& carrier : row->carriers) {
            decodeAndScore(carrier, row->blocks, scores);
        }
    }

    vBytes decoded(static_cast<std::size_t>((bit_count + 7U) / 8U), 0);
    for (std::uint64_t bit = 0; bit < bit_count; ++bit) {
        setBit(
            decoded,
            bit,
            scores[static_cast<std::size_t>(bit)] >= 0);
    }
    return decoded;
}

[[nodiscard]] vBytes projectCarriers(
    std::span<const Byte> input,
    const CarrierSet& header_carriers,
    std::span<const Byte> header,
    const CarrierSet& payload_carriers,
    std::span<const Byte> payload) {

    throwIfSignalCancellationRequested();
    jpeg_codec::requireMemorySource(input);
    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();

    jpeg_codec::install(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "JPEG error while embedding Reddit payload: ");
    }

    state->openSource(*error, input);
    jpeg_read_header(&state->source, TRUE);
    const ImageInfo header_info = imageInfoFromHeader(state->source);
    if (header_info.components == 3 && !header_info.progressive &&
        header_info.is_ycbcr && header_info.is_420 &&
        !firstScanQuantTablesMatchQ75(state->source)) {
        fail(NON_Q75_CARRIER_ERROR);
    }
    validateCarrierFrame(header_info);
    jvirt_barray_ptr* arrays = jpeg_read_coefficients(&state->source);
    validateCarrier(imageInfoAfterCoefficients(state->source));

    applyCarriers(state->source, arrays, header_carriers, header);
    applyCarriers(state->source, arrays, payload_carriers, payload);

    state->openDestination(*error);
    jpeg_copy_critical_parameters(&state->source, &state->destination);
    configureCleanCarrierWriter(state->destination);
    jpeg_write_coefficients(&state->destination, arrays);
    jpeg_finish_compress(&state->destination);
    jpeg_finish_decompress(&state->source);
    // libjpeg is done: nothing can longjmp past here, and the state's
    // destructor releases the codecs.
    return state->takeOutput();
}

struct RecompressionStep {
    int worst_header_distance{0};
    int worst_flip_distance{0};
    std::array<std::uint64_t, SYMBOL_HIST_SIZE> payload_symbol_hist{};
    vBytes reprojected_jpeg{};
};

// Heap-owned working buffers for scoreAndProjectCarriers across setjmp/longjmp.
struct ScoreLocals {
    carrier_common::WipedVector<Score> scores;
    carrier_common::WipedVector<Byte> clipped_luma_blocks;
    carrier_common::WipedVector<Byte> clipped_chroma_blocks;
    RecompressionStep result;
};

// Score a re-encoded carrier against its intended bits, returning the minimum
// distance to flipping under readCarriers' decision rule (`score >= 0` -> 1,
// `score < 0` -> 0): `distance >= 1` iff every bit decodes without error.
[[nodiscard]] int scoreCarrierBits(
    jpeg_decompress_struct& source,
    jvirt_barray_ptr* coefficient_arrays,
    const CarrierSet& carrier_set,
    std::span<const Byte> expected_bits,
    std::uint64_t bit_count,
    carrier_common::WipedVector<Score>& scores,
    std::array<std::uint64_t, SYMBOL_HIST_SIZE>* symbol_hist,
    carrier_common::WipedVector<Byte>* clipped_luma,
    std::uint32_t luma_stride,
    carrier_common::WipedVector<Byte>* clipped_chroma,
    std::uint32_t chroma_stride,
    std::uint32_t chroma_high) {

    if (!std::in_range<std::size_t>(bit_count)) {
        fail("Internal Error: Reddit carrier bit count exceeds addressable memory.");
    }
    scores.assign(static_cast<std::size_t>(bit_count), 0);
    CarrierRows rows(source, coefficient_arrays, carrier_set, /*writable=*/FALSE);
    while (const auto row = rows.next()) {
        const auto cr = static_cast<std::uint32_t>(row->index / 2U);
        const std::size_t luma_row_offset = row->index * luma_stride;
        for (const Carrier& carrier : row->carriers) {
            const DecodedSymbol symbol = decodeAndScore(carrier, row->blocks, scores);
            const bool expected = getBit(expected_bits, carrier.bit_index);
            if (symbol_hist != nullptr) {
                const int signed_conf = (symbol.bit == expected)
                    ? symbol.confidence
                    : -symbol.confidence;
                ++(*symbol_hist)[static_cast<std::size_t>(signed_conf + SYMBOL_HIST_RADIUS)];
            }
            if (clipped_luma != nullptr && (symbol.bit != expected || symbol.confidence < 3)) {
                (*clipped_luma)[luma_row_offset + carrier.block_column] = 1U;
                const std::uint32_t cc = static_cast<std::uint32_t>(carrier.block_column) / 2U;
                if (clipped_chroma != nullptr && cr < chroma_high && cc < chroma_stride) {
                    (*clipped_chroma)[static_cast<std::size_t>(cr) * chroma_stride + cc] = 1U;
                }
            }
        }
    }

    int worst_distance = std::numeric_limits<int>::max();
    for (std::uint64_t bit = 0; bit < bit_count; ++bit) {
        const int score = scores[static_cast<std::size_t>(bit)];
        const bool expected = getBit(expected_bits, bit);
        const int distance = expected ? (score + 1) : -score;
        if (distance < worst_distance) worst_distance = distance;
    }
    return worst_distance;
}

// Nudge DC slightly toward mid-gray/neutral ONLY in blocks whose carrier symbol
// clipped on the previous Q75/4:2:0 RGB round trip. For small payloads (where
// only one AC coefficient in a solid saturated block is modified), the natural
// RGB-clamp DC shift can fall below half a Q75 DC quantizer step and stall in
// the quantizer dead-zone without this nudge.
void nudgeClippedBlockDc(
    jpeg_decompress_struct& source,
    jvirt_barray_ptr* coefficient_arrays,
    int component,
    const carrier_common::WipedVector<Byte>& flags,
    std::uint32_t flag_stride,
    std::uint32_t flag_high) {

    const std::uint32_t comp_wide = source.comp_info[component].width_in_blocks;
    const std::uint32_t comp_high = source.comp_info[component].height_in_blocks;
    const std::uint32_t rows = std::min(flag_high, comp_high);
    const std::uint32_t cols = std::min(flag_stride, comp_wide);

    for (std::uint32_t row = 0; row < rows; ++row) {
        const Byte* row_flags = flags.data() + static_cast<std::size_t>(row) * flag_stride;
        bool any = false;
        for (std::uint32_t col = 0; col < cols; ++col) {
            if (row_flags[col] != 0U) {
                any = true;
                break;
            }
        }
        if (!any) continue;

        throwIfSignalCancellationRequested();
        JBLOCKARRAY block_row = (*source.mem->access_virt_barray)(
            reinterpret_cast<j_common_ptr>(&source),
            coefficient_arrays[component],
            row,
            1,
            TRUE);
        for (std::uint32_t col = 0; col < cols; ++col) {
            if (row_flags[col] == 0U) continue;
            JCOEF& dc = block_row[0][col][0];
            if (dc > 0) {
                dc = static_cast<JCOEF>(std::max(0, static_cast<int>(dc) - DC_DEADZONE_NUDGE));
            } else if (dc < 0) {
                dc = static_cast<JCOEF>(std::min(0, static_cast<int>(dc) + DC_DEADZONE_NUDGE));
            }
        }
    }
}

// Single coefficient-read pass over a pixel-reencoded JPEG: measures bit flip
// margins and, when another closed-loop iteration is requested and margin is
// below `target_flip_distance`, nudges clipped blocks out of the DC quantizer
// dead-zone, re-projects QIM in place, and encodes the next candidate without
// entropy-decoding `reencoded` a second time.
[[nodiscard]] RecompressionStep scoreAndProjectCarriers(
    std::span<const Byte> reencoded,
    const CarrierSet& header_carriers,
    std::span<const Byte> header,
    const CarrierSet& payload_carriers,
    std::span<const Byte> payload,
    int target_flip_distance,
    bool reproject_if_below_target,
    bool record_payload_hist) {

    throwIfSignalCancellationRequested();
    jpeg_codec::requireMemorySource(reencoded);
    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();
    auto locals = std::make_unique<ScoreLocals>();

    jpeg_codec::install(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "JPEG error while verifying Reddit payload: ");
    }

    state->openSource(*error, reencoded);
    jpeg_read_header(&state->source, TRUE);
    const ImageInfo header_info = imageInfoFromHeader(state->source);
    if (header_info.components == 3 && !header_info.progressive &&
        header_info.is_ycbcr && header_info.is_420 &&
        !firstScanQuantTablesMatchQ75(state->source)) {
        fail(NON_Q75_CARRIER_ERROR);
    }
    validateCarrierFrame(header_info);
    jvirt_barray_ptr* arrays = jpeg_read_coefficients(&state->source);
    validateCarrier(imageInfoAfterCoefficients(state->source));

    const std::uint32_t y_wide = state->source.comp_info[0].width_in_blocks;
    const std::uint32_t y_high = state->source.comp_info[0].height_in_blocks;
    const std::uint32_t c_wide = state->source.comp_info[1].width_in_blocks;
    const std::uint32_t c_high = state->source.comp_info[1].height_in_blocks;
    carrier_common::WipedVector<Byte>* clipped_luma = nullptr;
    carrier_common::WipedVector<Byte>* clipped_chroma = nullptr;
    if (reproject_if_below_target) {
        locals->clipped_luma_blocks.assign(
            static_cast<std::size_t>(y_wide) * static_cast<std::size_t>(y_high), 0U);
        locals->clipped_chroma_blocks.assign(
            static_cast<std::size_t>(c_wide) * static_cast<std::size_t>(c_high), 0U);
        clipped_luma = &locals->clipped_luma_blocks;
        clipped_chroma = &locals->clipped_chroma_blocks;
    }

    const int worst_header_distance = scoreCarrierBits(
        state->source,
        arrays,
        header_carriers,
        header,
        RQSTEG_HEADER_BITS,
        locals->scores,
        nullptr,
        clipped_luma,
        y_wide,
        clipped_chroma,
        c_wide,
        c_high);
    const std::uint64_t payload_bits =
        static_cast<std::uint64_t>(payload.size()) * 8U;
    const int worst_payload_distance = scoreCarrierBits(
        state->source,
        arrays,
        payload_carriers,
        payload,
        payload_bits,
        locals->scores,
        record_payload_hist ? &locals->result.payload_symbol_hist : nullptr,
        clipped_luma,
        y_wide,
        clipped_chroma,
        c_wide,
        c_high);
    carrier_common::wipeAndRelease(locals->scores);

    locals->result.worst_header_distance = worst_header_distance;
    locals->result.worst_flip_distance =
        std::min(worst_header_distance, worst_payload_distance);

    if (reproject_if_below_target &&
        locals->result.worst_flip_distance < target_flip_distance) {
        nudgeClippedBlockDc(state->source, arrays, 0, locals->clipped_luma_blocks, y_wide, y_high);
        nudgeClippedBlockDc(state->source, arrays, 1, locals->clipped_chroma_blocks, c_wide, c_high);
        nudgeClippedBlockDc(state->source, arrays, 2, locals->clipped_chroma_blocks, c_wide, c_high);
        carrier_common::wipeAndRelease(locals->clipped_luma_blocks);
        carrier_common::wipeAndRelease(locals->clipped_chroma_blocks);

        applyCarriers(state->source, arrays, header_carriers, header);
        applyCarriers(state->source, arrays, payload_carriers, payload);
        state->openDestination(*error);
        jpeg_copy_critical_parameters(&state->source, &state->destination);
        configureCleanCarrierWriter(state->destination);
        jpeg_write_coefficients(&state->destination, arrays);
        jpeg_finish_compress(&state->destination);
        jpeg_finish_decompress(&state->source);
        locals->result.reprojected_jpeg = state->takeOutput();
    } else {
        carrier_common::wipeAndRelease(locals->clipped_luma_blocks);
        carrier_common::wipeAndRelease(locals->clipped_chroma_blocks);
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

// Closed-loop QIM projection across baseline Q75/4:2:0 RGB pixel decode and
// re-encode rounds. Open-loop DCT AC modifications can clip against RGB
// [0, 255] in dark, bright, or saturated blocks; iterating pixel transcode ->
// coefficient re-projection lets DC and chroma settle inward only where needed
// while keeping every carrier coefficient pinned to its QIM lattice center.
[[nodiscard]] ClosedLoopResult embedClosedLoop(
    std::span<const Byte> cover_jpeg,
    std::span<const Byte> header,
    std::span<const Byte> payload,
    const CarrierPrf& prf,
    bool keep_best_jpeg,
    bool record_payload_hist) {

    struct HeaderInspection {
        ImageInfo info{};
        bool first_scan_q75{false};
    };
    const HeaderInspection inspected = jpeg_codec::inspectHeader(
        cover_jpeg,
        [](const jpeg_decompress_struct& source) {
            return HeaderInspection{
                .info = imageInfoFromHeader(source),
                .first_scan_q75 = firstScanQuantTablesMatchQ75(source),
            };
        });
    const ImageInfo& info = inspected.info;
    if (info.components == 3 && !info.progressive && info.is_ycbcr && info.is_420 &&
        !inspected.first_scan_q75) {
        fail(NON_Q75_CARRIER_ERROR);
    }
    validateCarrierFrame(info);

    const auto header_carriers = makeCarriers(
        info,
        HEADER_FREQUENCIES,
        RQSTEG_HEADER_BITS,
        HEADER_COPIES,
        prf,
        HEADER_DOMAIN,
        HEADER_LAYOUT_DOMAIN);
    const std::uint64_t payload_bits =
        static_cast<std::uint64_t>(payload.size()) * 8U;
    const auto payload_carriers = makeCarriers(
        info,
        PAYLOAD_FREQUENCIES,
        payload_bits,
        PAYLOAD_COPIES,
        prf,
        PAYLOAD_DOMAIN,
        PAYLOAD_LAYOUT_DOMAIN);

    vBytes candidate = projectCarriers(
        cover_jpeg, header_carriers, header, payload_carriers, payload);

    ClosedLoopResult best{};
    for (int iter = 0; iter < MAX_RECOMPRESSION_ITERS; ++iter) {
        throwIfSignalCancellationRequested();
        std::uint32_t reenc_width = 0;
        std::uint32_t reenc_height = 0;
        const vBytes reencoded = transcodeCarrier(candidate, reenc_width, reenc_height);
        const bool can_reproject = (iter + 1 < MAX_RECOMPRESSION_ITERS);
        RecompressionStep step = scoreAndProjectCarriers(
            reencoded,
            header_carriers,
            header,
            payload_carriers,
            payload,
            TARGET_FLIP_DISTANCE,
            can_reproject,
            record_payload_hist);
        const bool done = (step.worst_flip_distance >= TARGET_FLIP_DISTANCE) || !can_reproject;
        if (step.worst_flip_distance > best.best_flip_distance) {
            best.best_flip_distance = step.worst_flip_distance;
            best.best_header_distance = step.worst_header_distance;
            best.best_payload_hist = step.payload_symbol_hist;
            if (keep_best_jpeg) {
                // Always move: the next candidate comes from the reprojection
                // below (or the loop ends), so `candidate` is never read again
                // after this point.  Saves one JPEG copy per non-final
                // improvement.
                best.best_jpeg = std::move(candidate);
            }
        }
        if (done) break;
        candidate = std::move(step.reprojected_jpeg);
    }
    return best;
}

[[nodiscard]] vBytes makeProbePayload(std::size_t size, Byte seed_tag) {
    vBytes payload(size);
    std::uint64_t state =
        0x9e3779b97f4a7c15ULL ^
        static_cast<std::uint64_t>(size) ^
        (static_cast<std::uint64_t>(seed_tag) << 8U);
    if (state == 0U) state = 0x9e3779b97f4a7c15ULL;
    for (std::size_t i = 0; i < size; ++i) {
        state ^= state >> 12U;
        state ^= state << 25U;
        state ^= state >> 27U;
        payload[i] = static_cast<Byte>((state * 0x2545F4914F6CDD1DULL) >> 56U);
    }
    return payload;
}

[[nodiscard]] ClosedLoopResult runToleranceProbe(
    std::span<const Byte> cover_jpeg,
    const CarrierKey128& key,
    std::size_t payload_bytes,
    bool record_payload_hist) {

    if (payload_bytes > std::numeric_limits<std::uint32_t>::max()) {
        fail("Internal Error: Reddit probe payload exceeds format limit.");
    }
    const vBytes payload = makeProbePayload(payload_bytes, key.back());
    const vBytes header = carrier_common::makeCarrierHeader(
        HEADER_FORMAT,
        static_cast<std::uint32_t>(payload.size()),
        crc32(payload));
    const CarrierPrf prf = CarrierPrf::keyed(key);
    return embedClosedLoop(
        cover_jpeg,
        header,
        payload,
        prf,
        /*keep_best_jpeg=*/false,
        record_payload_hist);
}

// Empirical probability that three randomly grouped payload carrier symbols
// decode to the wrong bit under readCarriers' confidence-weighted vote.
[[nodiscard]] double threeCopyBitFlipProbability(
    const std::array<std::uint64_t, SYMBOL_HIST_SIZE>& hist) noexcept {

    std::uint64_t total = 0;
    for (const std::uint64_t count : hist) total += count;
    if (total == 0U) return 1.0;

    std::array<double, SYMBOL_HIST_SIZE> pmf{};
    const double inv_total = 1.0 / static_cast<double>(total);
    for (std::size_t i = 0; i < SYMBOL_HIST_SIZE; ++i) {
        pmf[i] = static_cast<double>(hist[i]) * inv_total;
    }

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
                if (sum < 0) {
                    q_fail += pab * pmf[c];
                } else if (sum == 0) {
                    // readCarriers resolves score == 0 toward bit 1, so a zero
                    // vote sum flips half of equiprobable bits.
                    q_fail += 0.5 * pab * pmf[c];
                }
            }
        }
    }
    return q_fail;
}

[[nodiscard]] std::size_t measureRecompressionTolerance(
    std::span<const Byte> cover_jpeg,
    std::size_t payload_capacity) {

    if (payload_capacity < MIN_USABLE_ENVELOPE_BYTES) return 0U;

    constexpr CarrierKey128 PROBE_KEY_A{
        0x72, 0x65, 0x64, 0x64, 0x69, 0x74, 0x2d, 0x70,
        0x72, 0x6f, 0x62, 0x65, 0x2d, 0x6b, 0x31, 0x01};
    constexpr CarrierKey128 PROBE_KEY_B{
        0x72, 0x65, 0x64, 0x64, 0x69, 0x74, 0x2d, 0x70,
        0x72, 0x6f, 0x62, 0x65, 0x2d, 0x6b, 0x32, 0x02};

    const ClosedLoopResult full = runToleranceProbe(
        cover_jpeg, PROBE_KEY_A, payload_capacity, /*record_payload_hist=*/true);
    const double q_fail = threeCopyBitFlipProbability(full.best_payload_hist);
    const double expected_full_flips =
        8.0 * static_cast<double>(payload_capacity) * q_fail;

    if (full.best_flip_distance >= 3 && expected_full_flips <= 0.05) {
        return payload_capacity;
    }
    if (full.best_header_distance < MIN_PROBE_FLIP_DISTANCE) {
        return 0U;
    }

    std::size_t estimate = 0U;
    if (q_fail > 0.0) {
        const double max_bytes = std::floor(0.02 / (8.0 * q_fail));
        if (max_bytes >= static_cast<double>(MIN_USABLE_ENVELOPE_BYTES)) {
            const double capped = std::min(
                max_bytes, static_cast<double>(payload_capacity - 1U));
            estimate = static_cast<std::size_t>(capped);
        }
    } else {
        estimate = (payload_capacity * 3U) / 4U;
    }

    while (estimate >= MIN_USABLE_ENVELOPE_BYTES) {
        throwIfSignalCancellationRequested();
        const ClosedLoopResult check = runToleranceProbe(
            cover_jpeg, PROBE_KEY_B, estimate, /*record_payload_hist=*/false);
        if (check.best_flip_distance >= MIN_PROBE_FLIP_DISTANCE) {
            return estimate;
        }
        estimate = (estimate >= MIN_USABLE_ENVELOPE_BYTES * 2U)
            ? (estimate * 3U) / 4U
            : 0U;
    }
    return 0U;
}

[[nodiscard]] std::size_t carrierCapacity(std::uint64_t block_count) {
    if (block_count >
        std::numeric_limits<std::uint64_t>::max() / PAYLOAD_FREQUENCIES.size()) {
        fail("Internal Error: Reddit payload capacity overflow.");
    }
    const std::uint64_t capacity =
        (block_count * PAYLOAD_FREQUENCIES.size()) / PAYLOAD_COPIES / 8U;
    if (!std::in_range<std::size_t>(capacity)) {
        fail("Internal Error: Reddit payload capacity exceeds addressable memory.");
    }
    return static_cast<std::size_t>(capacity);
}

// Decode the carrier from already-read coefficient arrays, leaving the payload
// in locals.payload_bytes. Returns false when no header parses under this key; anything past a parsed header that does not
// check out is corruption and throws. Kept out of extractCarrierPayload so that
// function's setjmp frame holds no per-attempt locals.
[[nodiscard]] bool extractWithKey(
    jpeg_decompress_struct& source,
    jvirt_barray_ptr* arrays,
    const ImageInfo& info,
    const CarrierPrf& prf,
    CodecLocals& locals) {

    locals.carriers = makeCarriers(
        info,
        HEADER_FREQUENCIES,
        RQSTEG_HEADER_BITS,
        HEADER_COPIES,
        prf,
        HEADER_DOMAIN,
        HEADER_LAYOUT_DOMAIN);
    locals.header_bytes = readCarriers(
        source,
        arrays,
        locals.carriers,
        RQSTEG_HEADER_BITS,
        locals.scores);
    locals.carriers.wipeAndRelease();
    locals.header = carrier_common::parseCarrierHeader(HEADER_FORMAT, locals.header_bytes);
    if (!locals.header) return false;
    if (locals.header->payload_size == 0) {
        fail("File Extraction Error: Reddit carrier declares an empty payload.");
    }

    if (locals.header->payload_size > carrierCapacity(info.yBlockCount())) {
        fail("File Extraction Error: Reddit carrier declares a payload larger than its coefficient capacity.");
    }
    // Everything from here on is sized by an attacker-controlled field that
    // only a CRC has vouched for so far -- see extractRedditEnvelope's caller
    // in recover.cpp for why that ordering is unavoidable for this format, and
    // carrierCapacity() for the ceiling that bounds it.
    const std::uint64_t payload_bits =
        static_cast<std::uint64_t>(locals.header->payload_size) * 8U;
    locals.carriers = makeCarriers(
        info,
        PAYLOAD_FREQUENCIES,
        payload_bits,
        PAYLOAD_COPIES,
        prf,
        PAYLOAD_DOMAIN,
        PAYLOAD_LAYOUT_DOMAIN);
    locals.payload_bytes = readCarriers(
        source,
        arrays,
        locals.carriers,
        payload_bits,
        locals.scores);
    locals.carriers.wipeAndRelease();
    carrier_common::wipeAndRelease(locals.scores);
    if (crc32(locals.payload_bytes) != locals.header->payload_crc) {
        fail("File Extraction Error: Reddit carrier payload failed its integrity check.");
    }
    return true;
}

[[nodiscard]] std::optional<vBytes> extractCarrierPayload(
    std::span<const Byte> input,
    const CarrierKey128& key) {

    if (input.size() < 2 || input[0] != 0xFF || input[1] != 0xD8) {
        return std::nullopt;
    }
    throwIfSignalCancellationRequested();
    jpeg_codec::requireMemorySource(input);

    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();
    auto locals = std::make_unique<CodecLocals>();
    // Built before setjmp: a longjmp out of a decode must land inside their
    // lifetime, never skip a destructor (it wipes its key copy).
    const CarrierPrf prf = CarrierPrf::keyed(key);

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
    // Non-JPEG or truncated-header inputs starting with FF D8 are not Reddit
    // carriers: let recovery report "no hidden data found" (matching
    // extractTwitterPayload) rather than aborting with a Reddit-specific error.
    locals->reading_header = true;
    jpeg_read_header(&state->source, TRUE);
    locals->reading_header = false;
    if (!isCompatibleCarrierFrame(imageInfoFromHeader(state->source)) ||
        !firstScanQuantTablesMatchQ75(state->source)) {
        state->cleanup();
        return std::nullopt;
    }

    jvirt_barray_ptr* arrays = jpeg_read_coefficients(&state->source);
    const ImageInfo info = imageInfoAfterCoefficients(state->source);
    if (!isCompatibleCarrier(info)) {
        state->cleanup();
        return std::nullopt;
    }
    const bool found = extractWithKey(state->source, arrays, info, prf, *locals);

    jpeg_finish_decompress(&state->source);
    state->cleanup();
    if (!found) return std::nullopt;
    return std::move(locals->payload_bytes);
}

} // namespace

RedditPreparedCover prepareRedditCover(std::span<const Byte> input_jpeg) {
    std::uint32_t width = 0;
    std::uint32_t height = 0;
    vBytes prepared = prepareCarrierCover(input_jpeg, width, height);
    const std::uint64_t luminance_blocks =
        ((static_cast<std::uint64_t>(width) + 7U) / 8U) *
        ((static_cast<std::uint64_t>(height) + 7U) / 8U);
    return RedditPreparedCover{
        .jpeg = std::move(prepared),
        .width = width,
        .height = height,
        .payload_capacity = carrierCapacity(luminance_blocks),
    };
}

std::size_t redditEnvelopeSize(std::size_t encrypted_size) {
    return carrier_common::envelopeSize(REDDIT_ENVELOPE_FORMAT, encrypted_size);
}

vBytes makeRedditEnvelope(
    std::span<const Byte> kdf_metadata,
    std::span<const Byte> encrypted_data,
    bool is_compressed) {

    return carrier_common::makeEnvelope(REDDIT_ENVELOPE_FORMAT, kdf_metadata, encrypted_data, is_compressed);
}

vBytes embedRedditPayload(
    const RedditPreparedCover& cover,
    const CarrierKey128& carrier_key,
    std::span<const Byte> payload) {

    if (payload.empty()) {
        fail("Internal Error: Reddit payload is empty.");
    }
    if (payload.size() > cover.payload_capacity) {
        fail("Data File Size Error: Encrypted Reddit payload exceeds the cover image's theoretical C3 capacity.");
    }
    if (payload.size() > std::numeric_limits<std::uint32_t>::max()) {
        fail("Data File Size Error: Encrypted Reddit payload exceeds its format limit.");
    }

    // The plaintext header (length and CRC), wiped like X-Twitter's.
    vBytes header = carrier_common::makeCarrierHeader(
        HEADER_FORMAT,
        static_cast<std::uint32_t>(payload.size()),
        crc32(payload));
    const carrier_common::WipeOnExit header_wipe{header};
    // Outlives all libjpeg setjmp frames, so no longjmp skips its destructor.
    const CarrierPrf prf = CarrierPrf::keyed(carrier_key);
    ClosedLoopResult result = embedClosedLoop(
        cover.jpeg,
        header,
        payload,
        prf,
        /*keep_best_jpeg=*/true,
        /*record_payload_hist=*/false);
    if (result.best_flip_distance < MIN_EMBED_FLIP_DISTANCE) {
        fail("Data File Size Error: Encrypted Reddit payload exceeds this cover image's baseline Q75/4:2:0 recompression tolerance.\n"
             "                      Use a smaller data file or a less clipped/high-contrast cover image.");
    }
    return std::move(result.best_jpeg);
}

RedditPreparedCover measureRedditCover(std::span<const Byte> input_jpeg) {
    std::uint32_t width = 0;
    std::uint32_t height = 0;
    const vBytes prepared = prepareCarrierCover(input_jpeg, width, height);
    const std::uint64_t luminance_blocks =
        ((static_cast<std::uint64_t>(width) + 7U) / 8U) *
        ((static_cast<std::uint64_t>(height) + 7U) / 8U);
    const std::size_t payload_capacity = carrierCapacity(luminance_blocks);
    const std::size_t recompression_capacity =
        measureRecompressionTolerance(prepared, payload_capacity);
    return RedditPreparedCover{
        .jpeg = {},
        .width = width,
        .height = height,
        .payload_capacity = payload_capacity,
        .recompression_capacity = recompression_capacity,
    };
}

std::optional<RedditEncryptedEnvelope> extractRedditEnvelope(
    std::span<const Byte> input_jpeg,
    const CarrierKey128& carrier_key) {

    std::optional<vBytes> carrier_payload = extractCarrierPayload(input_jpeg, carrier_key);
    if (!carrier_payload) return std::nullopt;
    // Its parts are copied into the envelope; this copy goes now.
    const carrier_common::WipeOnExit carrier_payload_wipe{*carrier_payload};
    return carrier_common::parseEnvelope(REDDIT_ENVELOPE_FORMAT, *carrier_payload);
}
