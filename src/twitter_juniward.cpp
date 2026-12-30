#include "twitter_juniward.h"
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
#include <limits>
#include <ranges>
#include <string_view>
#include <vector>

namespace twitter_steg_internal {
namespace {

constexpr int kDctSize = 8;
constexpr int kFilterSize = 16;
constexpr int kPadding = 16;
constexpr int kImpactSize = 23;
constexpr int kImpactArea = kImpactSize * kImpactSize;
// Padded row stride (col 23 = 0.0F) so every 23-col impact row runs as 6x 4-wide vector ops.
constexpr int kImpactStride = 24;
constexpr int kImpactPaddedArea = kImpactSize * kImpactStride;
constexpr std::size_t kImpactOrigin = static_cast<std::size_t>(kPadding) - 7U;
static_assert(kImpactOrigin + static_cast<std::size_t>(kImpactStride) <=
              2U * static_cast<std::size_t>(kPadding) + 1U);
constexpr std::size_t kCostLanes = 4;
static_assert(kImpactStride % static_cast<int>(kCostLanes) == 0 && kImpactStride == kImpactSize + 1);
constexpr float kSigma = 0.015625F;
constexpr float kWetCost = 1.0e13F;
constexpr std::uint64_t kDirectionDomain = 0x5844535443444952ULL;
constexpr std::size_t kStripBlockRows = 32;

using CostLanes = double __attribute__((vector_size(kCostLanes * sizeof(double))));

[[nodiscard]] inline double widen(float v) noexcept { return static_cast<double>(v); }
inline void loadCostLanes(CostLanes& lanes, const float* v) noexcept {
    lanes = CostLanes{widen(v[0]), widen(v[1]), widen(v[2]), widen(v[3])};
}
inline void accumulateCostLanes(CostLanes& sum, const float* impact, const CostLanes& win) noexcept {
    CostLanes imp;
    loadCostLanes(imp, impact);
    sum += imp * win;
}

// Daubechies-8 analysis filters (Holub, Fridrich, Denemark, 2014).
constexpr std::array<double, kFilterSize> kLowPass{
    -0.00011747678400228192,  0.00067544940599855677, -0.00039174037299597711, -0.0048703529930106603,
     0.0087460940470156547,   0.013981027917015516,   -0.044088253931064719,   -0.017369301002022108,
     0.12874742662018601,     0.00047248457399797254, -0.28401554296242809,    -0.015829105256023893,
     0.58535468365486909,     0.67563073629801285,     0.31287159091446592,     0.054415842243081609,
};
constexpr std::array<double, kFilterSize> kHighPass = [] {
    std::array<double, kFilterSize> h{};
    for (std::size_t i = 0; i < kFilterSize; ++i) {
        const double v = kLowPass[kFilterSize - 1U - i];
        h[i] = (i & 1U) ? v : -v;
    }
    return h;
}();

[[noreturn]] void fail(std::string_view message) {
    carrier_common::failPrefixed("J-UNIWARD error: ", message);
}

using carrier_common::mix64;

[[nodiscard]] int reflectIndex(int index, int length) {
    if (length <= 0) fail("invalid image dimension during mirror padding.");
    while (index < 0 || index >= length) {
        index = index < 0 ? -index - 1 : 2 * length - index - 1;
    }
    return index;
}

struct ResidualStrip {
    std::size_t width{};
    std::size_t first_row{};
    carrier_common::DefaultInitVector<std::uint8_t> padded;
    carrier_common::DefaultInitVector<float> lh, hl, hh;
};

template <typename Source>
void addWeightedRow(double* __restrict sum, const Source* __restrict src, std::size_t count, double w) {
    for (std::size_t i = 0; i < count; ++i) sum[i] += static_cast<double>(src[i]) * w;
}

template <typename Source>
void addTwoWeightedRows(double* __restrict sa, double* __restrict sb,
                        const Source* __restrict src, std::size_t count, double wa, double wb) {
    for (std::size_t i = 0; i < count; ++i) {
        const auto v = static_cast<double>(src[i]);
        sa[i] += v * wa;
        sb[i] += v * wb;
    }
}

void verticalCorrelationBothRows(
    std::span<const std::uint8_t> padded, std::int64_t padded_first, std::size_t width,
    std::int64_t full_height, std::int64_t global_row,
    std::span<double> sums_low, std::span<double> sums_high,
    std::span<float> out_low, std::span<float> out_high) {
    double* __restrict const sl = sums_low.data();
    double* __restrict const sh = sums_high.data();
    std::fill_n(sl, width, 0.0);
    std::fill_n(sh, width, 0.0);
    for (int tap = 0; tap < kFilterSize; ++tap) {
        const std::int64_t sr = global_row + tap - 8;
        if (sr < 0 || sr >= full_height) continue;
        const auto t = static_cast<std::size_t>(tap);
        addTwoWeightedRows(sl, sh, padded.data() + static_cast<std::size_t>(sr - padded_first) * width,
                           width, kLowPass[t], kHighPass[t]);
    }
    float* __restrict const ol = out_low.data();
    float* __restrict const oh = out_high.data();
    for (std::size_t c = 0; c < width; ++c) {
        ol[c] = static_cast<float>(sl[c]);
        oh[c] = static_cast<float>(sh[c]);
    }
}

void horizontalCorrelationReciprocalRow(
    std::span<const float> vertical, const std::array<double, kFilterSize>& filter,
    std::span<double> sums, std::span<float> output) {
    const auto width = static_cast<std::int64_t>(vertical.size());
    double* const sum = sums.data();
    std::fill_n(sum, vertical.size(), 0.0);
    const float* const src = vertical.data();
    for (int tap = 0; tap < kFilterSize; ++tap) {
        const std::int64_t shift = tap - 8;
        const std::int64_t first = std::max<std::int64_t>(0, -shift);
        const std::int64_t last = std::min<std::int64_t>(width, width - shift);
        if (first < last) {
            addWeightedRow(sum + first, src + first + shift, static_cast<std::size_t>(last - first),
                           filter[static_cast<std::size_t>(tap)]);
        }
    }
    float* const out = output.data();
    for (std::int64_t c = 0; c < width; ++c) out[c] = 1.0F / (static_cast<float>(std::abs(sum[c])) + kSigma);
}

void horizontalCorrelationBothReciprocalRows(
    std::span<const float> vertical_high, std::span<double> sums_hl, std::span<double> sums_hh,
    std::span<float> output_hl, std::span<float> output_hh) {
    const auto width = static_cast<std::int64_t>(vertical_high.size());
    double* __restrict const shl = sums_hl.data();
    double* __restrict const shh = sums_hh.data();
    std::fill_n(shl, vertical_high.size(), 0.0);
    std::fill_n(shh, vertical_high.size(), 0.0);
    const float* const src = vertical_high.data();
    for (int tap = 0; tap < kFilterSize; ++tap) {
        const std::int64_t shift = tap - 8;
        const std::int64_t first = std::max<std::int64_t>(0, -shift);
        const std::int64_t last = std::min<std::int64_t>(width, width - shift);
        if (first < last) {
            const auto t = static_cast<std::size_t>(tap);
            addTwoWeightedRows(shl + first, shh + first, src + first + shift,
                               static_cast<std::size_t>(last - first), kLowPass[t], kHighPass[t]);
        }
    }
    float* __restrict const ohl = output_hl.data();
    float* __restrict const ohh = output_hh.data();
    for (std::int64_t c = 0; c < width; ++c) {
        ohl[c] = 1.0F / (static_cast<float>(std::abs(shl[c])) + kSigma);
        ohh[c] = 1.0F / (static_cast<float>(std::abs(shh[c])) + kSigma);
    }
}

[[nodiscard]] std::pair<std::size_t, std::size_t> setupResidualStripGeometry(
    std::uint32_t image_width, std::uint32_t image_height,
    std::size_t first_row, std::size_t rows, ResidualStrip& strip) {
    const std::size_t width = static_cast<std::size_t>(image_width) + 2U * kPadding;
    const std::size_t height = static_cast<std::size_t>(image_height) + 2U * kPadding;
    const std::size_t padded_first = first_row >= 8U ? first_row - 8U : 0U;
    const std::size_t padded_rows = std::min(height, first_row + rows + 7U) - padded_first;
    strip.width = width;
    strip.first_row = first_row;
    if (strip.padded.size() < padded_rows * width) strip.padded.resize(padded_rows * width);
    const std::size_t area = rows * width;
    if (strip.lh.size() < area) strip.lh.resize(area);
    if (strip.hl.size() < area) strip.hl.resize(area);
    if (strip.hh.size() < area) strip.hh.resize(area);
    return {padded_first, padded_rows};
}

void padResidualStripRow(
    std::span<const std::uint8_t> luminance, std::uint32_t image_width, std::uint32_t image_height,
    std::size_t padded_first, std::size_t width, std::size_t row, std::uint8_t* padded_data) noexcept {
    const int w = static_cast<int>(image_width);
    const int orig_row = reflectIndex(
        static_cast<int>(padded_first) + static_cast<int>(row) - kPadding, static_cast<int>(image_height));
    const std::uint8_t* const src = luminance.data() + static_cast<std::size_t>(orig_row) * image_width;
    std::uint8_t* const dst = padded_data + row * width;
    for (int c = 0; c < kPadding; ++c) {
        dst[c] = src[reflectIndex(c - kPadding, w)];
        dst[static_cast<std::size_t>(kPadding) + image_width + static_cast<std::size_t>(c)] =
            src[reflectIndex(w + c, w)];
    }
    std::copy_n(src, image_width, dst + kPadding);
}

using ImpactTable = std::array<float, 64U * 3U * kImpactPaddedArea>;
[[nodiscard]] constexpr std::size_t idx(int v) noexcept { return static_cast<std::size_t>(v); }

[[nodiscard]] std::array<double, kImpactArea> fullCorrelation(
    const std::array<double, 64>& spatial,
    const std::array<double, kFilterSize>& vfilt,
    const std::array<double, kFilterSize>& hfilt) {
    std::array<double, kImpactSize * kDctSize> vert{};
    for (int r = 0; r < kImpactSize; ++r) {
        for (int c = 0; c < kDctSize; ++c) {
            double sum = 0.0;
            for (int tap = 0; tap < kFilterSize; ++tap) {
                const int sr = r + tap - (kFilterSize - 1);
                if (sr >= 0 && sr < kDctSize) sum += spatial[idx(sr * kDctSize + c)] * vfilt[idx(tap)];
            }
            vert[idx(r * kDctSize + c)] = sum;
        }
    }
    std::array<double, kImpactArea> out{};
    for (int r = 0; r < kImpactSize; ++r) {
        for (int c = 0; c < kImpactSize; ++c) {
            double sum = 0.0;
            for (int tap = 0; tap < kFilterSize; ++tap) {
                const int sc = c + tap - (kFilterSize - 1);
                if (sc >= 0 && sc < kDctSize) sum += vert[idx(r * kDctSize + sc)] * hfilt[idx(tap)];
            }
            out[idx(r * kImpactSize + c)] = sum;
        }
    }
    return out;
}

[[nodiscard]] const ImpactTable& impactTable() {
    static const ImpactTable table = [] {
        constexpr double pi = 3.141592653589793238462643383279502884;
        ImpactTable impacts{};
        for (int fr = 0; fr < kDctSize; ++fr) {
            for (int fc = 0; fc < kDctSize; ++fc) {
                const int mode = fr * kDctSize + fc;
                const double ar = fr == 0 ? std::sqrt(1.0 / 8.0) : std::sqrt(2.0 / 8.0);
                const double ac = fc == 0 ? std::sqrt(1.0 / 8.0) : std::sqrt(2.0 / 8.0);
                std::array<double, 64> spatial{};
                for (int r = 0; r < kDctSize; ++r) {
                    for (int c = 0; c < kDctSize; ++c) {
                        spatial[idx(r * kDctSize + c)] = ar * ac *
                            std::cos((pi / 8.0) * (r + 0.5) * fr) *
                            std::cos((pi / 8.0) * (c + 0.5) * fc);
                    }
                }
                const std::array<std::array<double, kImpactArea>, 3> bands{
                    fullCorrelation(spatial, kLowPass, kHighPass),
                    fullCorrelation(spatial, kHighPass, kLowPass),
                    fullCorrelation(spatial, kHighPass, kHighPass),
                };
                for (int b = 0; b < 3; ++b) {
                    for (int r = 0; r < kImpactSize; ++r) {
                        for (int c = 0; c < kImpactSize; ++c) {
                            impacts[idx((mode * 3 + b) * kImpactPaddedArea + r * kImpactStride + c)] =
                                static_cast<float>(std::abs(bands[idx(b)][idx(r * kImpactSize + c)]));
                        }
                    }
                }
            }
        }
        return impacts;
    }();
    return table;
}

[[nodiscard]] bool coefficientParity(std::int16_t c) noexcept {
    return (static_cast<std::uint16_t>(c) & 1U) != 0U;
}

template <int RW>
inline void prefetchCoeff(std::span<const std::int16_t> coeffs,
                          std::span<const std::uint32_t> offsets,
                          std::size_t index, std::size_t end) noexcept {
#if defined(__GNUC__) || defined(__clang__)
    constexpr std::size_t kPrefetchAhead = 32;
    if (index + kPrefetchAhead < end) {
        const std::uint32_t ahead = offsets[index + kPrefetchAhead];
        if (ahead < coeffs.size()) __builtin_prefetch(coeffs.data() + ahead, RW, 1);
    }
#else
    (void)coeffs; (void)offsets; (void)index; (void)end;
#endif
}

} // namespace

CarrierCandidateCounts countCarrierCandidates(const CoefficientImage& coefficients) {
    validateCarrierGeometry(coefficients);
    const ImageInfo& info = coefficients.info;
    const std::uint32_t active_rows = std::min<std::uint32_t>(info.y_blocks_high, (info.height + 7U) / 8U);
    const std::size_t row_stride = static_cast<std::size_t>(info.y_blocks_wide) * 64U;
    std::atomic<std::uint64_t> total_candidates{0}, total_nonzero{0};
    carrier_parallel::forEach(0, static_cast<std::int64_t>(active_rows), 16, [&](std::int64_t signed_row) {
        const auto br = static_cast<std::uint32_t>(signed_row);
        const CarrierCandidateCounts rc = countCarrierCandidateRow(
            info, br, std::span<const std::int16_t>(
                coefficients.luminance.data() + static_cast<std::size_t>(br) * row_stride, row_stride));
        total_candidates.fetch_add(rc.candidate_count, std::memory_order_relaxed);
        total_nonzero.fetch_add(rc.nonzero_ac_count, std::memory_order_relaxed);
    });
    return {total_candidates.load(std::memory_order_relaxed),
            total_nonzero.load(std::memory_order_relaxed)};
}

std::vector<float> computeJUniwardCosts(
    std::span<const std::uint8_t> luminance,
    const CoefficientImage& coefficients,
    std::span<const std::uint32_t> selected_offsets) {
    validateCarrierGeometry(coefficients);
    const ImageInfo& info = coefficients.info;
    if (luminance.size() != static_cast<std::size_t>(info.width) * info.height) {
        fail("decoded luminance size does not match the JPEG dimensions.");
    }
    throwIfSignalCancellationRequested();
    const ImpactTable& impacts = impactTable();
    std::vector<float> costs(selected_offsets.size());
    const carrier_common::WipeOnThrow costs_wipe{costs};

    const std::uint64_t coefficient_count = coefficients.luminance.size();
    const std::uint32_t blocks_wide32 = info.y_blocks_wide;
    const std::uint32_t blocks_high32 = info.y_blocks_high;
    const std::size_t block_width = blocks_wide32;
    const carrier_common::FastU32Divisor block_width_divisor(blocks_wide32);
    const std::size_t residual_height = static_cast<std::size_t>(info.height) + 2U * kPadding;

    if (selected_offsets.size() > std::numeric_limits<std::uint32_t>::max()) {
        fail("too many selected coefficients.");
    }
    const auto key_offset = [](std::uint64_t k) { return static_cast<std::uint32_t>(k >> 32U); };
    const auto key_slot = [](std::uint64_t k) { return static_cast<std::size_t>(k & 0xffffffffULL); };
    const auto key_block = [&](std::uint64_t k) { return static_cast<std::size_t>(key_offset(k) / 64U); };
    const auto key_block_row = [&](std::uint64_t k) -> std::size_t {
        return block_width_divisor.divide(key_offset(k) >> 6U);
    };
    const auto key_bound = [](std::uint64_t off) {
        return off > std::numeric_limits<std::uint32_t>::max()
            ? std::numeric_limits<std::uint64_t>::max() : off << 32U;
    };
    const auto checkedBlockRow = [&](std::uint32_t offset) -> std::uint32_t {
        const std::uint32_t block32 = offset >> 6U;
        const std::uint32_t brow = block_width_divisor.divide(block32);
        const std::uint32_t bcol = block32 - brow * blocks_wide32;
        if (brow * 8U >= info.height || bcol * 8U >= info.width) {
            fail("selected coefficient lies outside the image.");
        }
        return brow;
    };

    const std::size_t total_slots = selected_offsets.size();
    const std::size_t block_count = static_cast<std::size_t>(coefficient_count / 64U);
    carrier_common::DefaultInitWipedVector<std::uint64_t> visit_order(total_slots);
    constexpr std::size_t kParallelScatterMinSlots = std::size_t{1} << 16U;
    const std::size_t team_threads = carrier_parallel::threadCount();
    const bool use_parallel_scatter = total_slots >= kParallelScatterMinSlots && team_threads > 1U;

    const std::size_t chunk_count = use_parallel_scatter
        ? std::min<std::size_t>(team_threads, (total_slots + kParallelScatterMinSlots - 1U) / kParallelScatterMinSlots)
        : 0U;
    const std::size_t chunk_size = use_parallel_scatter ? (total_slots + chunk_count - 1U) / chunk_count : 0U;
    const std::size_t row_buckets = static_cast<std::size_t>(blocks_high32) + 1U;
    carrier_common::WipedVector<std::uint32_t> chunk_row_counts, row_bounds;
    carrier_common::DefaultInitWipedVector<std::uint64_t> by_row;

    if (use_parallel_scatter) {
        chunk_row_counts.assign(chunk_count * row_buckets, 0);
        row_bounds.assign(row_buckets + 1U, 0);
        by_row.resize(total_slots);
    } else {
        carrier_common::WipedVector<std::uint32_t> bucket_cursor(block_count + 2U, 0);
        const auto bucket_of = [&](std::uint32_t off) {
            return off < coefficient_count ? static_cast<std::size_t>(off >> 6U) : block_count;
        };
        for (const std::uint32_t off : selected_offsets) {
            if (off < coefficient_count) (void)checkedBlockRow(off);
            ++bucket_cursor[bucket_of(off) + 1U];
        }
        for (std::size_t b = 1; b < bucket_cursor.size(); ++b) bucket_cursor[b] += bucket_cursor[b - 1U];
        for (std::size_t slot = 0; slot < total_slots; ++slot) {
            const std::uint32_t off = selected_offsets[slot];
            visit_order[bucket_cursor[bucket_of(off)]++] = (static_cast<std::uint64_t>(off) << 32U) | slot;
        }
    }

    auto in_range_end = visit_order.end();
    std::size_t in_range = 0;
    const auto finalizeVisitOrder = [&] {
        in_range_end = std::ranges::lower_bound(visit_order, key_bound(coefficient_count));
        for (auto it = in_range_end; it != visit_order.end(); ++it) costs[key_slot(*it)] = kWetCost;
        in_range = static_cast<std::size_t>(in_range_end - visit_order.begin());
    };

    const std::size_t padded_width = static_cast<std::size_t>(info.width) + 2U * kPadding;
    const auto signed_residual_height = static_cast<std::int64_t>(residual_height);
    ResidualStrip strip;
    std::size_t strip_begin = 0, strip_end = 0, strip_rows = 0, strip_padded_first = 0, strip_padded_rows = 0;
    bool strips_done = false;
    std::atomic<std::size_t> next_scatter_tally{0}, next_scatter_row{0}, next_scatter_col_row{0};
    std::atomic<std::size_t> next_pad_row{0}, next_filter_row{0}, next_cost_visit{0};
    std::atomic<bool> failed{false};
    const auto stopped = [&] {
        return failed.load(std::memory_order_relaxed) || pendingSignalCancellation() != 0;
    };

    const auto prepareNextStrip = [&] {
        if (strip_begin >= in_range || pendingSignalCancellation() != 0) {
            strips_done = true;
            return;
        }
        const std::size_t first_br = key_block_row(visit_order[strip_begin]);
        const std::uint64_t end_off = static_cast<std::uint64_t>(first_br + kStripBlockRows) * block_width * 64U;
        strip_end = static_cast<std::size_t>(
            std::lower_bound(visit_order.begin() + static_cast<std::ptrdiff_t>(strip_begin),
                             in_range_end, key_bound(end_off)) - visit_order.begin());
        const std::size_t last_br = key_block_row(visit_order[strip_end - 1U]);
        const std::size_t first_row = first_br * 8U + kImpactOrigin;
        strip_rows = (last_br - first_br) * 8U + kImpactSize;
        if (first_row + strip_rows > residual_height) fail("impact window exceeds the residual image.");
        std::tie(strip_padded_first, strip_padded_rows) =
            setupResidualStripGeometry(info.width, info.height, first_row, strip_rows, strip);
        next_pad_row.store(0, std::memory_order_relaxed);
        next_filter_row.store(0, std::memory_order_relaxed);
        next_cost_visit.store(strip_begin, std::memory_order_relaxed);
    };

    const auto padStripRows = [&] {
        std::uint8_t* const padded_data = strip.padded.data();
        while (!stopped()) {
            const std::size_t first = next_pad_row.fetch_add(8U, std::memory_order_relaxed);
            if (first >= strip_padded_rows) break;
            const std::size_t last = std::min(strip_padded_rows, first + 8U);
            for (std::size_t r = first; r < last; ++r) {
                padResidualStripRow(luminance, info.width, info.height, strip_padded_first,
                                    padded_width, r, padded_data);
            }
        }
    };

    const auto filterStripRows = [&](std::vector<float>& vlow, std::vector<float>& vhigh,
                                     std::vector<double>& sa, std::vector<double>& sb) {
        const std::span<const std::uint8_t> padded(strip.padded);
        const auto spf = static_cast<std::int64_t>(strip_padded_first);
        const auto sfr = static_cast<std::int64_t>(strip.first_row);
        while (!stopped()) {
            const std::size_t first = next_filter_row.fetch_add(4U, std::memory_order_relaxed);
            if (first >= strip_rows) break;
            const std::size_t last = std::min(strip_rows, first + 4U);
            for (std::size_t r = first; r < last && !stopped(); ++r) {
                const std::size_t rb = r * padded_width;
                verticalCorrelationBothRows(padded, spf, padded_width, signed_residual_height,
                                            sfr + static_cast<std::int64_t>(r), sa, sb, vlow, vhigh);
                horizontalCorrelationReciprocalRow(
                    vlow, kHighPass, sa, std::span<float>(strip.lh.data() + rb, padded_width));
                horizontalCorrelationBothReciprocalRows(
                    vhigh, sa, sb,
                    std::span<float>(strip.hl.data() + rb, padded_width),
                    std::span<float>(strip.hh.data() + rb, padded_width));
            }
        }
    };

    const auto finishModeCost = [&](const CostLanes& slh, const CostLanes& shl,
                                    const CostLanes& shh, std::size_t mode, std::size_t slot) {
        double rho =
            ((slh[0] + slh[1]) + (slh[2] + slh[3])) +
            ((shl[0] + shl[1]) + (shl[2] + shl[3])) +
            ((shh[0] + shh[1]) + (shh[2] + shh[3]));
        rho *= coefficients.luminance_quantization[mode];
        if (!std::isfinite(rho) || rho > kWetCost) rho = kWetCost;
        costs[slot] = static_cast<float>(rho);
    };

    const auto scoreStripVisits = [&] {
        while (!stopped()) {
            const std::size_t raw_first = next_cost_visit.fetch_add(1024U, std::memory_order_relaxed);
            if (raw_first >= strip_end) break;
            const std::size_t raw_last = std::min(strip_end, raw_first + 1024U);
            std::size_t visit = raw_first;
            if (visit > strip_begin) {
                const std::size_t prev = key_block(visit_order[visit - 1U]);
                while (visit < raw_last && key_block(visit_order[visit]) == prev) ++visit;
            }
            while (visit < raw_last && !stopped()) {
                const std::size_t block = key_block(visit_order[visit]);
                std::size_t block_end = visit + 1U;
                while (block_end < strip_end && key_block(visit_order[block_end]) == block) ++block_end;

                const auto block32 = static_cast<std::uint32_t>(block);
                const std::uint32_t brow = block_width_divisor.divide(block32);
                const std::size_t bcol = block32 - brow * blocks_wide32;
                const std::size_t rbase =
                    (static_cast<std::size_t>(brow) * 8U + kImpactOrigin - strip.first_row) * strip.width +
                    bcol * 8U + kImpactOrigin;
                const float* const wlh = strip.lh.data() + rbase;
                const float* const whl = strip.hl.data() + rbase;
                const float* const whh = strip.hh.data() + rbase;

                const auto scoreModes = [&]<std::size_t Modes>() {
                    std::array<std::uint64_t, Modes> keys{};
                    std::array<std::size_t, Modes> modes{};
                    std::array<const float*, Modes> mimp{};
                    for (std::size_t i = 0; i < Modes; ++i) {
                        keys[i] = visit_order[visit + i];
                        modes[i] = key_offset(keys[i]) % 64U;
                        mimp[i] = impacts.data() + modes[i] * 3U * kImpactPaddedArea;
                    }
                    std::array<CostLanes, Modes> lh{}, hl{}, hh{};
                    for (std::size_t r = 0; r < kImpactSize; ++r) {
                        const std::size_t rb = r * strip.width;
                        const std::size_t ib = r * kImpactStride;
                        for (std::size_t c = 0; c < kImpactStride; c += kCostLanes) {
                            CostLanes clh, chl, chh;
                            loadCostLanes(clh, wlh + rb + c);
                            loadCostLanes(chl, whl + rb + c);
                            loadCostLanes(chh, whh + rb + c);
                            for (std::size_t i = 0; i < Modes; ++i) {
                                accumulateCostLanes(lh[i], mimp[i] + 0U * kImpactPaddedArea + ib + c, clh);
                                accumulateCostLanes(hl[i], mimp[i] + 1U * kImpactPaddedArea + ib + c, chl);
                                accumulateCostLanes(hh[i], mimp[i] + 2U * kImpactPaddedArea + ib + c, chh);
                            }
                        }
                    }
                    for (std::size_t i = 0; i < Modes; ++i) {
                        finishModeCost(lh[i], hl[i], hh[i], modes[i], key_slot(keys[i]));
                    }
                    visit += Modes;
                };

                while (visit + 4U <= block_end) scoreModes.template operator()<4>();
                if (visit + 2U <= block_end) scoreModes.template operator()<2>();
                if (visit < block_end) scoreModes.template operator()<1>();
            }
        }
    };

    if (!use_parallel_scatter) {
        finalizeVisitOrder();
        prepareNextStrip();
    }
    if (use_parallel_scatter || !strips_done) {
        worker_team::runPhased(team_threads, failed, [&](worker_team::PhaseBarrier& barrier) {
            if (use_parallel_scatter) {
                while (!stopped()) {
                    const std::size_t chunk = next_scatter_tally.fetch_add(1U, std::memory_order_relaxed);
                    if (chunk >= chunk_count) break;
                    const std::size_t begin = chunk * chunk_size;
                    const std::size_t end = std::min(total_slots, begin + chunk_size);
                    std::uint32_t* const counts = chunk_row_counts.data() + chunk * row_buckets;
                    for (std::size_t slot = begin; slot < end; ++slot) {
                        const std::uint32_t off = selected_offsets[slot];
                        ++counts[off < coefficient_count ? checkedBlockRow(off) : blocks_high32];
                    }
                }
                if (!barrier.arriveAndWait([&] {
                        if (stopped()) return;
                        std::uint32_t running = 0;
                        for (std::size_t r = 0; r < row_buckets; ++r) {
                            row_bounds[r] = running;
                            for (std::size_t c = 0; c < chunk_count; ++c) {
                                std::uint32_t& cell = chunk_row_counts[c * row_buckets + r];
                                const std::uint32_t cnt = cell;
                                cell = running;
                                running += cnt;
                            }
                        }
                        row_bounds[row_buckets] = running;
                    })) {
                    return;
                }
                while (!stopped()) {
                    const std::size_t chunk = next_scatter_row.fetch_add(1U, std::memory_order_relaxed);
                    if (chunk >= chunk_count) break;
                    const std::size_t begin = chunk * chunk_size;
                    const std::size_t end = std::min(total_slots, begin + chunk_size);
                    std::uint32_t* const cursors = chunk_row_counts.data() + chunk * row_buckets;
                    for (std::size_t slot = begin; slot < end; ++slot) {
                        const std::uint32_t off = selected_offsets[slot];
                        const std::size_t r = off < coefficient_count
                            ? static_cast<std::size_t>(block_width_divisor.divide(off >> 6U))
                            : static_cast<std::size_t>(blocks_high32);
                        by_row[cursors[r]++] = (static_cast<std::uint64_t>(off) << 32U) | slot;
                    }
                }
                if (!barrier.arriveAndWait([&] {
                        carrier_common::WipedVector<std::uint32_t>{}.swap(chunk_row_counts);
                        if (stopped()) return;
                        const std::uint32_t ob = row_bounds[blocks_high32];
                        if (ob < total_slots) {
                            std::copy(by_row.begin() + static_cast<std::ptrdiff_t>(ob), by_row.end(),
                                      visit_order.begin() + static_cast<std::ptrdiff_t>(ob));
                        }
                    })) {
                    return;
                }
                carrier_common::WipedVector<std::uint32_t> col_cursor(static_cast<std::size_t>(blocks_wide32) + 1U, 0);
                while (!stopped()) {
                    const std::size_t first_brow = next_scatter_col_row.fetch_add(4U, std::memory_order_relaxed);
                    if (first_brow >= blocks_high32) break;
                    const std::size_t last_brow = std::min<std::size_t>(blocks_high32, first_brow + 4U);
                    for (std::size_t bsz = first_brow; bsz < last_brow; ++bsz) {
                        const auto brow = static_cast<std::uint32_t>(bsz);
                        const std::uint32_t begin = row_bounds[brow], end = row_bounds[brow + 1U];
                        if (begin == end) continue;
                        const std::uint32_t base = brow * blocks_wide32;
                        std::ranges::fill(col_cursor, std::uint32_t{0});
                        for (std::uint32_t i = begin; i < end; ++i) {
                            ++col_cursor[static_cast<std::size_t>((key_offset(by_row[i]) >> 6U) - base) + 1U];
                        }
                        for (std::size_t c = 1; c < col_cursor.size(); ++c) col_cursor[c] += col_cursor[c - 1U];
                        for (std::uint32_t i = begin; i < end; ++i) {
                            const std::uint64_t k = by_row[i];
                            visit_order[begin + col_cursor[(key_offset(k) >> 6U) - base]++] = k;
                        }
                    }
                }
                carrier_common::WipedVector<std::uint32_t>{}.swap(col_cursor);
                if (!barrier.arriveAndWait([&] {
                        carrier_common::wipeAndRelease(by_row);
                        carrier_common::wipeAndRelease(row_bounds);
                        if (stopped()) { strips_done = true; return; }
                        finalizeVisitOrder();
                        prepareNextStrip();
                    })) {
                    return;
                }
            }
            if (strips_done || failed.load(std::memory_order_relaxed)) return;

            std::vector<float> vlow(padded_width), vhigh(padded_width);
            std::vector<double> sa(padded_width), sb(padded_width);
            while (!strips_done && !failed.load(std::memory_order_relaxed)) {
                padStripRows();
                if (!barrier.arriveAndWait([] {})) return;
                filterStripRows(vlow, vhigh, sa, sb);
                if (!barrier.arriveAndWait([] {})) return;
                if (!stopped()) scoreStripVisits();
                if (!barrier.arriveAndWait([&] { strip_begin = strip_end; prepareNextStrip(); })) return;
            }
        });
    }
    throwIfSignalCancellationRequested();
    return costs;
}

std::vector<std::uint8_t> coefficientParityBits(
    std::span<const std::int16_t> coefficients,
    std::span<const std::uint32_t> selected_offsets) {
    std::vector<std::uint8_t> bits(selected_offsets.size());
    const carrier_common::WipeOnThrow bits_wipe{bits};
    const auto fillRange = [&](std::size_t begin, std::size_t end) {
        for (std::size_t i = begin; i < end; ++i) {
            prefetchCoeff<0>(coefficients, selected_offsets, i, end);
            const std::uint32_t off = selected_offsets[i];
            if (off >= coefficients.size()) fail("selected coefficient offset is out of range.");
            bits[i] = coefficientParity(coefficients[off]) ? 1U : 0U;
        }
    };
    constexpr std::size_t kParallelChunk = std::size_t{1} << 16U;
    if (selected_offsets.size() >= kParallelChunk && carrier_parallel::threadCount() > 1U) {
        const std::size_t chunks = (selected_offsets.size() + kParallelChunk - 1U) / kParallelChunk;
        carrier_parallel::forEach(0, static_cast<std::int64_t>(chunks), 1, [&](std::int64_t sc) {
            const std::size_t begin = static_cast<std::size_t>(sc) * kParallelChunk;
            fillRange(begin, std::min(selected_offsets.size(), begin + kParallelChunk));
        });
    } else {
        fillRange(0, selected_offsets.size());
    }
    return bits;
}

std::uint64_t applyParityBits(
    std::span<std::int16_t> coefficients,
    std::span<const std::uint32_t> selected_offsets,
    std::span<const std::uint8_t> desired_bits,
    std::uint64_t seed) {
    if (selected_offsets.size() != desired_bits.size()) {
        fail("selected coefficient and desired-bit lengths differ.");
    }
    std::uint64_t changes = 0;
    for (std::size_t i = 0; i < selected_offsets.size(); ++i) {
        prefetchCoeff<1>(coefficients, selected_offsets, i, selected_offsets.size());
        const std::uint32_t off = selected_offsets[i];
        if (off >= coefficients.size()) fail("selected coefficient offset is out of range.");
        std::int16_t& c = coefficients[off];
        if (coefficientParity(c) == (desired_bits[i] != 0)) continue;
        const bool prefer_pos =
            (mix64(seed ^ kDirectionDomain ^ off ^ (static_cast<std::uint64_t>(i) << 32U)) & 1U) != 0U;
        if (c <= -1023) ++c;
        else if (c >= 1023) --c;
        else if (prefer_pos) ++c;
        else --c;
        ++changes;
    }
    return changes;
}

} // namespace twitter_steg_internal
