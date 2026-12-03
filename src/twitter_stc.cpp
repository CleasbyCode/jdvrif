#include "twitter_stc.h"
#include "carrier_common.h"
#include "carrier_parallel.h"
#include "signal_utils.h"
#include "worker_team.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <vector>

#if defined(__AVX__) || defined(__SSE2__)
#include <immintrin.h>
#endif

namespace twitter_steg_internal {
namespace {

constexpr std::size_t kStateCount = 1U << kStcConstraintHeight;
constexpr std::size_t kMaxSegmentCover = 65'536;

// Optimized h=7 STC submatrices distributed with the reference J-UNIWARD
// implementation by V. Holub, J. Fridrich, and T. Denemark. The fixed 2/5
// code rate needs only widths two and three.
constexpr std::array<std::uint32_t, 2> kColumnsWidth2{109U, 71U};
constexpr std::array<std::uint32_t, 3> kColumnsWidth3{109U, 79U, 83U};

struct Segment {
    std::size_t cover_offset{};
    std::size_t cover_count{};
    std::size_t message_offset{};
    std::size_t message_count{};
};

struct PathBits {
    std::array<std::uint64_t, 2> words{};
};

[[noreturn]] void fail(std::string_view message) {
    carrier_common::failPrefixed("STC error: ", message);
}

// Calls on_width(width) with the cover columns of each message bit, in
// order, without materialising the schedule. Uses a division-free Bresenham
// recurrence equivalent to ((message + 1) * cover_count + message_count / 2)
// / message_count - prev_boundary.
template<typename OnWidth>
void forEachWidth(std::size_t cover_count,
                  std::size_t message_count,
                  OnWidth&& on_width) {
    if (message_count == 0 || cover_count < message_count) {
        fail("invalid cover/message lengths.");
    }
    if (cover_count > std::numeric_limits<std::uint32_t>::max()) {
        fail("cover is too long for the column schedule.");
    }
    const std::size_t base_width = cover_count / message_count;
    const std::size_t remainder = cover_count % message_count;
    if (base_width < 2 || base_width > 3 || (base_width == 3 && remainder != 0)) {
        fail("this profile requires STC column widths of two or three.");
    }
    std::size_t acc = message_count / 2U;
    for (std::size_t message = 0; message < message_count; ++message) {
        std::size_t width = base_width;
        acc += remainder;
        if (acc >= message_count) {
            acc -= message_count;
            ++width;
        }
        on_width(width);
    }
}

// The schedule of one segment, which embedRaw also walks backwards. Stored as
// uint8_t (values 2 or 3) so a 26k-bit segment's schedule fits in L1 cache.
void fillWidths(std::size_t cover_count,
                std::size_t message_count,
                std::vector<std::uint8_t>& widths) {
    widths.clear();
    if (widths.capacity() < message_count) widths.reserve(message_count);
    forEachWidth(cover_count, message_count,
                 [&](std::size_t width) { widths.push_back(static_cast<std::uint8_t>(width)); });
}

[[nodiscard]] inline std::uint32_t columnFor(std::size_t width,
                                             std::size_t column) noexcept {
    return width == kColumnsWidth2.size() ? kColumnsWidth2[column] : kColumnsWidth3[column];
}

// One trellis step over all kStateCount states, kPriceLanes at a time. For
// state s,
//     zero = prices[s] + zero_add,  one = prices[s ^ column] + one_add,
//     next[s] = one <= zero ? one : zero,  decision bit s = (one <= zero),
// exactly as a scalar loop computes them, so the trellis is unchanged.
// s ^ column keeps s's block structure: the column's low bits (SwapLanes)
// permute lanes within a block and the rest pick the partner block.
//
// GCC/Clang vector types at the CPU's own width: four doubles with AVX, two
// otherwise (SSE2, NEON). Four lanes emulated on SSE2 ran slower than scalar.
#if defined(__AVX__)
constexpr std::size_t kPriceLanes = 4;
#else
constexpr std::size_t kPriceLanes = 2;
#endif
using PriceLanes = double __attribute__((vector_size(kPriceLanes * sizeof(double))));
using DecisionLanes = std::int64_t __attribute__((vector_size(kPriceLanes * sizeof(std::int64_t))));
constexpr std::size_t kBlocksPerWord = 64U / kPriceLanes;
static_assert(kStateCount % 64U == 0, "whole decision words per step");

inline void loadLanes(PriceLanes& lanes, const double* from) { std::memcpy(&lanes, from, sizeof(lanes)); }
inline void storeLanes(double* to, const PriceLanes& lanes) { std::memcpy(to, &lanes, sizeof(lanes)); }

template<unsigned SwapLanes>
void trellisStep(const double* __restrict prices, double* __restrict next,
                 std::uint32_t column, double zero_add, double one_add,
                 std::array<std::uint64_t, 2>& decisions) {
    static_assert(kStateCount / 64U == 2U, "two decision words");
    const std::size_t partner_xor = column / kPriceLanes;
    PriceLanes zero_adds;
    PriceLanes one_adds;
    for (std::size_t lane = 0; lane < kPriceLanes; ++lane) {
        zero_adds[lane] = zero_add;
        one_adds[lane] = one_add;
    }
    // Two 64-state words, kBlocksPerWord vector blocks each (no inner-loop
    // word-boundary branch). On x86_64, movemask extracts all lane decision
    // bits directly into a GPR without cross-domain vector shifts.
    for (std::size_t word_index = 0; word_index < 2U; ++word_index) {
        const std::size_t base_block = word_index * kBlocksPerWord;
#if defined(__AVX__) || defined(__SSE2__)
        std::uint64_t word = 0;
#else
        using UnsignedLanes = std::uint64_t __attribute__((vector_size(kPriceLanes * sizeof(std::uint64_t))));
        UnsignedLanes lane_bits{};
        for (std::size_t lane = 0; lane < kPriceLanes; ++lane) {
            lane_bits[lane] = std::uint64_t{1} << lane;
        }
        UnsignedLanes bit_lanes{};
#endif
        for (std::size_t offset = 0; offset < kBlocksPerWord; ++offset) {
            const std::size_t block = base_block + offset;
            PriceLanes here;
            PriceLanes partner;
            loadLanes(here, prices + block * kPriceLanes);
            loadLanes(partner, prices + (block ^ partner_xor) * kPriceLanes);
#if defined(__AVX__)
            partner = __builtin_shufflevector(partner, partner,
                0U ^ SwapLanes, 1U ^ SwapLanes, 2U ^ SwapLanes, 3U ^ SwapLanes);
#else
            partner = __builtin_shufflevector(partner, partner, 0U ^ SwapLanes, 1U ^ SwapLanes);
#endif
            const PriceLanes zero_price = here + zero_adds;
            const PriceLanes one_price = partner + one_adds;
            const DecisionLanes choose_one = one_price <= zero_price; // all-ones or zero
            // Vector casts reinterpret the bits; the chosen price is copied exactly.
            const DecisionLanes chosen = (choose_one & (DecisionLanes)one_price) |
                (~choose_one & (DecisionLanes)zero_price);
            storeLanes(next + block * kPriceLanes, (PriceLanes)chosen);
#if defined(__AVX__)
            __m256d mask_vec;
            std::memcpy(&mask_vec, &choose_one, sizeof(mask_vec));
            const auto bits = static_cast<std::uint64_t>(
                static_cast<unsigned int>(_mm256_movemask_pd(mask_vec)));
            word |= bits << (offset * kPriceLanes);
#elif defined(__SSE2__)
            __m128d mask_vec;
            std::memcpy(&mask_vec, &choose_one, sizeof(mask_vec));
            const auto bits = static_cast<std::uint64_t>(
                static_cast<unsigned int>(_mm_movemask_pd(mask_vec)));
            word |= bits << (offset * kPriceLanes);
#else
            bit_lanes |= ((UnsignedLanes)choose_one & lane_bits) << (offset * kPriceLanes);
#endif
        }
#if defined(__AVX__) || defined(__SSE2__)
        decisions[word_index] = word;
#else
        std::uint64_t word = 0;
        for (std::size_t lane = 0; lane < kPriceLanes; ++lane) word |= bit_lanes[lane];
        decisions[word_index] = word;
#endif
    }
}

[[nodiscard]] bool getPathBit(const PathBits& path, std::size_t state) {
    return ((path.words[state / 64U] >> (state % 64U)) & 1ULL) != 0ULL;
}

[[nodiscard]] std::vector<Segment> makeSegments(std::size_t cover_count,
                                                std::size_t message_count) {
    std::vector<Segment> segments;
    std::size_t cover_offset = 0;
    std::size_t message_offset = 0;
    std::size_t segment_cover = 0;
    std::size_t segment_messages = 0;

    forEachWidth(cover_count, message_count, [&](std::size_t width) {
        if (segment_messages != 0 &&
            segment_cover + width > kMaxSegmentCover) {
            segments.push_back(Segment{
                .cover_offset = cover_offset,
                .cover_count = segment_cover,
                .message_offset = message_offset,
                .message_count = segment_messages
            });
            cover_offset += segment_cover;
            message_offset += segment_messages;
            segment_cover = 0;
            segment_messages = 0;
        }
        segment_cover += width;
        ++segment_messages;
    });
    if (segment_messages != 0) {
        segments.push_back(Segment{
            .cover_offset = cover_offset,
            .cover_count = segment_cover,
            .message_offset = message_offset,
            .message_count = segment_messages
        });
    }
    if (cover_offset + segment_cover != cover_count ||
        message_offset + segment_messages != message_count) {
        fail("segment schedule did not consume its inputs.");
    }
    return segments;
}

// Embeds one segment, writing its stego bits to `stego` (cover-sized) and
// returning how many differ from the cover. Reuses caller-owned `widths` and
// `path` scratch across segments so a worker avoids repeated 1 MiB path
// allocations and wipes per segment.
[[nodiscard]] std::uint64_t embedRaw(
    std::span<const std::uint8_t> cover,
    std::span<const float> costs,
    std::span<const std::uint8_t> message,
    std::span<std::uint8_t> stego,
    std::vector<std::uint8_t>& widths,
    carrier_common::WipedVector<PathBits>& path) {
    if (cover.size() != costs.size() || stego.size() != cover.size() || message.empty()) {
        fail("invalid raw embedding buffers.");
    }
    fillWidths(cover.size(), message.size(), widths);
    const double infinity = std::numeric_limits<double>::infinity();
    // Two 32-byte-aligned price rows, alternated by pointer swap rather than
    // copied. Every entry of the destination row is written before it is read
    // back, in both the trellis step and the syndrome-pruning step below, so
    // there is no stale state to carry across a swap.
    alignas(32) std::array<double, kStateCount> price_row_a{};
    alignas(32) std::array<double, kStateCount> price_row_b{};
    std::array<std::uint64_t, 2> decisions{};
    // The price rows and per-step decisions depend on the whitened message bits;
    // zero them on every exit path, matching the WipingAllocator on `path`.
    struct TrellisStackWipe {
        std::array<double, kStateCount>& row_a;
        std::array<double, kStateCount>& row_b;
        std::array<std::uint64_t, 2>& step_decisions;
        ~TrellisStackWipe() {
            carrier_common::wipeMemory(row_a.data(), sizeof(row_a));
            carrier_common::wipeMemory(row_b.data(), sizeof(row_b));
            carrier_common::wipeMemory(step_decisions.data(), sizeof(step_decisions));
        }
    } stack_wipe{price_row_a, price_row_b, decisions};
    double* prices = price_row_a.data();
    double* next = price_row_b.data();
    std::fill_n(prices, kStateCount, infinity);
    prices[0] = 0.0;
    // The trellis choices encode the whitened message along the keyed order.
    // Every element [0, cover.size()) is overwritten below; WipingAllocator
    // zeroes the whole allocation once when the worker releases `path`.
    if (path.size() < cover.size()) path.resize(cover.size());
    // For messages shorter than h, start with only the actually reachable
    // syndrome rows. The historical reference routine assumes m >= h; this
    // small-profile adjustment makes one-byte payloads well-defined too.
    const std::size_t initial_height = std::min<std::size_t>(
        kStcConstraintHeight, message.size());
    std::uint32_t column_mask =
        (1U << static_cast<unsigned int>(initial_height)) - 1U;
    std::size_t cover_index = 0;

    for (std::size_t message_index = 0;
         message_index < message.size();
         ++message_index) {
        const std::size_t width = widths[message_index];
        for (std::size_t column_index = 0;
             column_index < width;
             ++column_index, ++cover_index) {
            const std::uint32_t column =
                columnFor(width, column_index) & column_mask;
            const double cost = std::isfinite(costs[cover_index])
                ? std::max(0.0, static_cast<double>(costs[cover_index]))
                : 1.0e13;
            const bool cover_bit = cover[cover_index] != 0;
            // This column's 128 decisions are built in registers and stored
            // once: each state's bit is decided exactly once, so there is no
            // earlier value to merge with.
            const double zero_add = cover_bit ? cost : 0.0;
            const double one_add = cover_bit ? 0.0 : cost;
            // Every submatrix column in kColumnsWidth2 / kColumnsWidth3 is odd
            // and column_mask keeps bit 0 set throughout the forward sweep, so
            // column & 1U is always 1U.
#if defined(__AVX__)
            if ((column & 2U) == 0U) {
                trellisStep<1>(prices, next, column, zero_add, one_add, decisions);
            } else {
                trellisStep<3>(prices, next, column, zero_add, one_add, decisions);
            }
#else
            trellisStep<1>(prices, next, column, zero_add, one_add, decisions);
#endif
            path[cover_index].words = decisions;
            std::swap(prices, next);
        }

        const std::size_t syndrome = message[message_index] != 0 ? 1U : 0U;
        for (std::size_t state = 0; state < kStateCount / 2U; ++state) {
            next[state] = prices[state * 2U + syndrome];
        }
        std::fill_n(next + kStateCount / 2U, kStateCount / 2U, infinity);
        std::swap(prices, next);
        if (message.size() - message_index <= kStcConstraintHeight) {
            column_mask >>= 1U;
        }
    }

    if (!std::isfinite(prices[0])) {
        fail("the requested syndrome has no finite solution.");
    }

    std::uint64_t changes = 0;
    std::size_t reverse_cover = cover.size();
    std::uint32_t reverse_mask = 0;
    std::size_t state = 0;
    for (std::size_t reverse_message = message.size();
         reverse_message-- > 0;) {
        const std::size_t width = widths[reverse_message];
        state = (state << 1U) |
            (message[reverse_message] != 0 ? 1U : 0U);
        if (message.size() - reverse_message <= kStcConstraintHeight) {
            reverse_mask = (reverse_mask << 1U) | 1U;
        }
        for (std::size_t reverse_column = width;
             reverse_column-- > 0;) {
            --reverse_cover;
            const bool stego_bit = getPathBit(path[reverse_cover], state);
            stego[reverse_cover] = stego_bit ? 1U : 0U;
            if (stego_bit != (cover[reverse_cover] != 0)) ++changes;
            if (stego_bit) {
                state ^= static_cast<std::size_t>(
                    columnFor(width, reverse_column) & reverse_mask);
            }
        }
    }
    if (reverse_cover != 0) {
        fail("backtracking did not consume the cover.");
    }
    return changes;
}

// Extracts one segment's message bits into `message`.
void extractRaw(
    std::span<const std::uint8_t> stego,
    std::span<std::uint8_t> message) {
    std::size_t cover_index = 0;
    std::size_t message_index = 0;
    // Bit k of `window` is the pending syndrome of message bit
    // message_index + k: a set stego bit XORs its column into the next
    // kStcConstraintHeight message bits at once. Message bit message_index
    // has all its contributions once its own columns are done; bits a column
    // would add past the last message bit are never emitted.
    std::uint32_t window = 0;
    struct WindowWipe {
        std::uint32_t& value;
        ~WindowWipe() { carrier_common::wipeMemory(&value, sizeof(value)); }
    } window_wipe{window};
    forEachWidth(stego.size(), message.size(), [&](std::size_t width) {
        for (std::size_t column_index = 0;
             column_index < width;
             ++column_index, ++cover_index) {
            if (stego[cover_index] != 0) {
                window ^= columnFor(width, column_index);
            }
        }
        message[message_index++] = static_cast<std::uint8_t>(window & 1U);
        window >>= 1U;
    });
}

} // namespace

std::uint64_t requiredCoverSymbols(std::uint64_t message_bits) {
    if (message_bits >
        (std::numeric_limits<std::uint64_t>::max() - 1U) /
            kRateDenominator) {
        throw std::runtime_error("STC cover-size calculation overflow.");
    }
    return (message_bits * kRateDenominator +
            kRateNumerator - 1U) / kRateNumerator;
}

StcEmbedResult stcEmbed(std::span<const std::uint8_t> cover_bits,
                        std::span<const float> flip_costs,
                        std::span<const std::uint8_t> message_bits) {
    if (cover_bits.size() != flip_costs.size()) {
        fail("cover and cost lengths differ.");
    }
    if (message_bits.empty()) {
        return StcEmbedResult{
            .stego_bits = std::vector<std::uint8_t>(cover_bits.begin(),
                                                    cover_bits.end()),
            .changes = 0,
        };
    }
    if (cover_bits.size() != requiredCoverSymbols(message_bits.size())) {
        fail("cover length does not match the fixed 2/5 code rate.");
    }

    StcEmbedResult result;
    const carrier_common::WipeOnThrow stego_wipe{result.stego_bits};
    result.stego_bits.resize(cover_bits.size());
    // Segments are independent: each reads its own sub-spans and writes its
    // own range of stego_bits, so they run in parallel and the result is the
    // same for any thread count. A segment is at most kMaxSegmentCover
    // symbols, milliseconds of work, hence one per chunk.
    //
    // The helper joins workers before propagating segment errors/cancellation,
    // and completes on the caller if worker creation is refused.
    const std::vector<Segment> segments =
        makeSegments(cover_bits.size(), message_bits.size());
    std::vector<std::uint64_t> segment_changes(segments.size(), 0);
    throwIfSignalCancellationRequested();
    const std::size_t threads = std::min<std::size_t>(
        carrier_parallel::threadCount(), segments.size());
    std::atomic<std::size_t> next_segment{0};
    std::atomic<bool> failed{false};
    worker_team::run(threads, failed, [&] {
        // Reused across all segments this worker takes; WipingAllocator wipes
        // `path` once when the worker exits.
        std::vector<std::uint8_t> widths;
        carrier_common::WipedVector<PathBits> path;
        while (!failed.load(std::memory_order_relaxed) && pendingSignalCancellation() == 0) {
            const std::size_t index = next_segment.fetch_add(1U, std::memory_order_relaxed);
            if (index >= segments.size()) break;
            const Segment& segment = segments[index];
            segment_changes[index] = embedRaw(
                cover_bits.subspan(segment.cover_offset, segment.cover_count),
                flip_costs.subspan(segment.cover_offset, segment.cover_count),
                message_bits.subspan(segment.message_offset, segment.message_count),
                std::span(result.stego_bits).subspan(segment.cover_offset, segment.cover_count),
                widths,
                path);
        }
    });
    throwIfSignalCancellationRequested();
    for (const std::uint64_t changes : segment_changes) result.changes += changes;
    return result;
}

std::vector<std::uint8_t> stcExtract(
    std::span<const std::uint8_t> stego_bits,
    std::size_t message_bit_count) {
    if (message_bit_count == 0) {
        return {};
    }
    if (stego_bits.size() != requiredCoverSymbols(message_bit_count)) {
        fail("stego length does not match the fixed 2/5 code rate.");
    }
    std::vector<std::uint8_t> message(message_bit_count);
    const carrier_common::WipeOnThrow message_wipe{message};
    // Independent segments, each writing its own range of message, as in
    // stcEmbed: the result is the same for any thread count.
    const std::vector<Segment> segments = makeSegments(stego_bits.size(), message_bit_count);
    carrier_parallel::forEach(0, static_cast<std::int64_t>(segments.size()), 1, [&](std::int64_t index) {
        const Segment& segment = segments[static_cast<std::size_t>(index)];
        extractRaw(
            stego_bits.subspan(segment.cover_offset, segment.cover_count),
            std::span(message).subspan(segment.message_offset, segment.message_count));
    });
    return message;
}

} // namespace twitter_steg_internal
