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
constexpr std::array<std::uint32_t, 2> kColumnsWidth2{109U, 71U};
constexpr std::array<std::uint32_t, 3> kColumnsWidth3{109U, 79U, 83U};

struct Segment {
    std::size_t cover_offset{}, cover_count{}, message_offset{}, message_count{};
};

struct PathBits {
    std::array<std::uint64_t, 2> words{};
};

[[noreturn]] void fail(std::string_view message) {
    carrier_common::failPrefixed("STC error: ", message);
}

template<typename OnWidth>
void forEachWidth(std::size_t cover_count, std::size_t message_count, OnWidth&& on_width) {
    if (message_count == 0 || cover_count < message_count) fail("invalid cover/message lengths.");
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
        if ((acc += remainder) >= message_count) {
            acc -= message_count;
            ++width;
        }
        on_width(width);
    }
}

[[nodiscard]] inline std::uint32_t columnFor(std::size_t width, std::size_t column) noexcept {
    return width == kColumnsWidth2.size() ? kColumnsWidth2[column] : kColumnsWidth3[column];
}

#if defined(__AVX__)
constexpr std::size_t kPriceLanes = 4;
#else
constexpr std::size_t kPriceLanes = 2;
#endif
using PriceLanes = double __attribute__((vector_size(kPriceLanes * sizeof(double))));
using DecisionLanes = std::int64_t __attribute__((vector_size(kPriceLanes * sizeof(std::int64_t))));
constexpr std::size_t kBlocksPerWord = 64U / kPriceLanes;
static_assert(kStateCount / 64U == 2U);

inline void loadLanes(PriceLanes& lanes, const double* from) { std::memcpy(&lanes, from, sizeof(lanes)); }
inline void storeLanes(double* to, const PriceLanes& lanes) { std::memcpy(to, &lanes, sizeof(lanes)); }

template<unsigned SwapLanes>
void trellisStep(const double* __restrict prices, double* __restrict next,
                 std::uint32_t column, double zero_add, double one_add,
                 std::array<std::uint64_t, 2>& decisions) {
    const std::size_t partner_xor = column / kPriceLanes;
    PriceLanes zero_adds, one_adds;
    for (std::size_t lane = 0; lane < kPriceLanes; ++lane) {
        zero_adds[lane] = zero_add;
        one_adds[lane] = one_add;
    }
    for (std::size_t word_index = 0; word_index < 2U; ++word_index) {
        const std::size_t base_block = word_index * kBlocksPerWord;
#if defined(__AVX__) || defined(__SSE2__)
        std::uint64_t word = 0;
#else
        using UnsignedLanes = std::uint64_t __attribute__((vector_size(kPriceLanes * sizeof(std::uint64_t))));
        UnsignedLanes lane_bits{}, bit_lanes{};
        for (std::size_t lane = 0; lane < kPriceLanes; ++lane) lane_bits[lane] = std::uint64_t{1} << lane;
#endif
        for (std::size_t offset = 0; offset < kBlocksPerWord; ++offset) {
            const std::size_t block = base_block + offset;
            PriceLanes here, partner;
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
            const DecisionLanes choose_one = one_price <= zero_price;
            const DecisionLanes chosen = (choose_one & (DecisionLanes)one_price) |
                (~choose_one & (DecisionLanes)zero_price);
            storeLanes(next + block * kPriceLanes, (PriceLanes)chosen);
#if defined(__AVX__)
            __m256d mask_vec;
            std::memcpy(&mask_vec, &choose_one, sizeof(mask_vec));
            word |= static_cast<std::uint64_t>(static_cast<unsigned int>(_mm256_movemask_pd(mask_vec)))
                    << (offset * kPriceLanes);
#elif defined(__SSE2__)
            __m128d mask_vec;
            std::memcpy(&mask_vec, &choose_one, sizeof(mask_vec));
            word |= static_cast<std::uint64_t>(static_cast<unsigned int>(_mm_movemask_pd(mask_vec)))
                    << (offset * kPriceLanes);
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

[[nodiscard]] std::vector<Segment> makeSegments(std::size_t cover_count, std::size_t message_count) {
    std::vector<Segment> segments;
    Segment cur{};
    forEachWidth(cover_count, message_count, [&](std::size_t width) {
        if (cur.message_count != 0 && cur.cover_count + width > kMaxSegmentCover) {
            segments.push_back(cur);
            cur = {cur.cover_offset + cur.cover_count, 0, cur.message_offset + cur.message_count, 0};
        }
        cur.cover_count += width;
        ++cur.message_count;
    });
    if (cur.message_count != 0) segments.push_back(cur);
    if (cur.cover_offset + cur.cover_count != cover_count ||
        cur.message_offset + cur.message_count != message_count) {
        fail("segment schedule did not consume its inputs.");
    }
    return segments;
}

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
    widths.clear();
    if (widths.capacity() < message.size()) widths.reserve(message.size());
    forEachWidth(cover.size(), message.size(), [&](std::size_t w) { widths.push_back(static_cast<std::uint8_t>(w)); });

    const double infinity = std::numeric_limits<double>::infinity();
    alignas(32) std::array<double, kStateCount> price_row_a{}, price_row_b{};
    std::array<std::uint64_t, 2> decisions{};
    struct TrellisStackWipe {
        std::array<double, kStateCount>& a;
        std::array<double, kStateCount>& b;
        std::array<std::uint64_t, 2>& d;
        ~TrellisStackWipe() {
            carrier_common::wipeMemory(a.data(), sizeof(a));
            carrier_common::wipeMemory(b.data(), sizeof(b));
            carrier_common::wipeMemory(d.data(), sizeof(d));
        }
    } stack_wipe{price_row_a, price_row_b, decisions};

    double* prices = price_row_a.data();
    double* next = price_row_b.data();
    std::fill_n(prices, kStateCount, infinity);
    prices[0] = 0.0;
    if (path.size() < cover.size()) path.resize(cover.size());

    const std::size_t initial_height = std::min<std::size_t>(kStcConstraintHeight, message.size());
    std::uint32_t column_mask = (1U << static_cast<unsigned int>(initial_height)) - 1U;
    std::size_t cover_index = 0;

    for (std::size_t msg_idx = 0; msg_idx < message.size(); ++msg_idx) {
        const std::size_t width = widths[msg_idx];
        for (std::size_t col_idx = 0; col_idx < width; ++col_idx, ++cover_index) {
            const std::uint32_t column = columnFor(width, col_idx) & column_mask;
            const double cost = std::isfinite(costs[cover_index])
                ? std::max(0.0, static_cast<double>(costs[cover_index])) : 1.0e13;
            const bool cover_bit = cover[cover_index] != 0;
            const double zero_add = cover_bit ? cost : 0.0;
            const double one_add = cover_bit ? 0.0 : cost;
#if defined(__AVX__)
            if ((column & 2U) == 0U) trellisStep<1>(prices, next, column, zero_add, one_add, decisions);
            else trellisStep<3>(prices, next, column, zero_add, one_add, decisions);
#else
            trellisStep<1>(prices, next, column, zero_add, one_add, decisions);
#endif
            path[cover_index].words = decisions;
            std::swap(prices, next);
        }

        const std::size_t syndrome = message[msg_idx] != 0 ? 1U : 0U;
        for (std::size_t state = 0; state < kStateCount / 2U; ++state) {
            next[state] = prices[state * 2U + syndrome];
        }
        std::fill_n(next + kStateCount / 2U, kStateCount / 2U, infinity);
        std::swap(prices, next);
        if (message.size() - msg_idx <= kStcConstraintHeight) column_mask >>= 1U;
    }

    if (!std::isfinite(prices[0])) fail("the requested syndrome has no finite solution.");

    std::uint64_t changes = 0;
    std::size_t rev_cover = cover.size();
    std::uint32_t rev_mask = 0;
    std::size_t state = 0;
    for (std::size_t rev_msg = message.size(); rev_msg-- > 0;) {
        const std::size_t width = widths[rev_msg];
        state = (state << 1U) | (message[rev_msg] != 0 ? 1U : 0U);
        if (message.size() - rev_msg <= kStcConstraintHeight) rev_mask = (rev_mask << 1U) | 1U;
        for (std::size_t rev_col = width; rev_col-- > 0;) {
            --rev_cover;
            const bool stego_bit = ((path[rev_cover].words[state / 64U] >> (state % 64U)) & 1ULL) != 0ULL;
            stego[rev_cover] = stego_bit ? 1U : 0U;
            if (stego_bit != (cover[rev_cover] != 0)) ++changes;
            if (stego_bit) state ^= static_cast<std::size_t>(columnFor(width, rev_col) & rev_mask);
        }
    }
    if (rev_cover != 0) fail("backtracking did not consume the cover.");
    return changes;
}

void extractRaw(std::span<const std::uint8_t> stego, std::span<std::uint8_t> message) {
    std::size_t cover_index = 0, message_index = 0;
    std::uint32_t window = 0;
    struct WindowWipe {
        std::uint32_t& value;
        ~WindowWipe() { carrier_common::wipeMemory(&value, sizeof(value)); }
    } window_wipe{window};
    forEachWidth(stego.size(), message.size(), [&](std::size_t width) {
        for (std::size_t col = 0; col < width; ++col, ++cover_index) {
            if (stego[cover_index] != 0) window ^= columnFor(width, col);
        }
        message[message_index++] = static_cast<std::uint8_t>(window & 1U);
        window >>= 1U;
    });
}

} // namespace

std::uint64_t requiredCoverSymbols(std::uint64_t message_bits) {
    if (message_bits > (std::numeric_limits<std::uint64_t>::max() - 1U) / kRateDenominator) {
        throw std::runtime_error("STC cover-size calculation overflow.");
    }
    return (message_bits * kRateDenominator + kRateNumerator - 1U) / kRateNumerator;
}

StcEmbedResult stcEmbed(std::span<const std::uint8_t> cover_bits,
                        std::span<const float> flip_costs,
                        std::span<const std::uint8_t> message_bits) {
    if (cover_bits.size() != flip_costs.size()) fail("cover and cost lengths differ.");
    if (message_bits.empty()) {
        return {.stego_bits = std::vector<std::uint8_t>(cover_bits.begin(), cover_bits.end()), .changes = 0};
    }
    if (cover_bits.size() != requiredCoverSymbols(message_bits.size())) {
        fail("cover length does not match the fixed 2/5 code rate.");
    }

    StcEmbedResult result;
    const carrier_common::WipeOnThrow stego_wipe{result.stego_bits};
    result.stego_bits.resize(cover_bits.size());
    const std::vector<Segment> segments = makeSegments(cover_bits.size(), message_bits.size());
    std::vector<std::uint64_t> segment_changes(segments.size(), 0);
    throwIfSignalCancellationRequested();
    const std::size_t threads = std::min<std::size_t>(carrier_parallel::threadCount(), segments.size());
    std::atomic<std::size_t> next_segment{0};
    std::atomic<bool> failed{false};
    worker_team::run(threads, failed, [&] {
        std::vector<std::uint8_t> widths;
        carrier_common::WipedVector<PathBits> path;
        while (!failed.load(std::memory_order_relaxed) && pendingSignalCancellation() == 0) {
            const std::size_t idx = next_segment.fetch_add(1U, std::memory_order_relaxed);
            if (idx >= segments.size()) break;
            const Segment& seg = segments[idx];
            segment_changes[idx] = embedRaw(
                cover_bits.subspan(seg.cover_offset, seg.cover_count),
                flip_costs.subspan(seg.cover_offset, seg.cover_count),
                message_bits.subspan(seg.message_offset, seg.message_count),
                std::span(result.stego_bits).subspan(seg.cover_offset, seg.cover_count),
                widths, path);
        }
    });
    throwIfSignalCancellationRequested();
    for (const std::uint64_t c : segment_changes) result.changes += c;
    return result;
}

std::vector<std::uint8_t> stcExtract(
    std::span<const std::uint8_t> stego_bits,
    std::size_t message_bit_count) {
    if (message_bit_count == 0) return {};
    if (stego_bits.size() != requiredCoverSymbols(message_bit_count)) {
        fail("stego length does not match the fixed 2/5 code rate.");
    }
    std::vector<std::uint8_t> message(message_bit_count);
    const carrier_common::WipeOnThrow message_wipe{message};
    const std::vector<Segment> segments = makeSegments(stego_bits.size(), message_bit_count);
    carrier_parallel::forEach(0, static_cast<std::int64_t>(segments.size()), 1, [&](std::int64_t idx) {
        const Segment& seg = segments[static_cast<std::size_t>(idx)];
        extractRaw(
            stego_bits.subspan(seg.cover_offset, seg.cover_count),
            std::span(message).subspan(seg.message_offset, seg.message_count));
    });
    return message;
}

} // namespace twitter_steg_internal
