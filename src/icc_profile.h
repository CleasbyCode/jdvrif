#pragma once

// Header-only ICC profile extraction, compaction, and fallback LUT conversion
// for default-mode JPEG cover preservation.

#include "common.h"
#include "embedded_layout.h"
#include "jpeg_markers.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace icc_profile {

namespace detail {

inline constexpr std::size_t
    ICC_HEADER_BYTES = 128,
    MAX_SOURCE_ICC_PROFILE_BYTES = 1024uz * 1024uz,
    MAX_ICC_TAGS = 256;

using Tag4 = std::array<Byte, 4>;

inline constexpr Tag4
    TAG_ACSP{'a', 'c', 's', 'p'}, TAG_RGB {'R', 'G', 'B', ' '}, TAG_GRAY{'G', 'R', 'A', 'Y'},
    TAG_XYZ {'X', 'Y', 'Z', ' '}, TAG_LAB {'L', 'a', 'b', ' '}, TAG_MNTR{'m', 'n', 't', 'r'},
    TAG_SCNR{'s', 'c', 'n', 'r'}, TAG_SPAC{'s', 'p', 'a', 'c'}, TAG_PRTR{'p', 'r', 't', 'r'},
    TAG_DESC{'d', 'e', 's', 'c'}, TAG_CPRT{'c', 'p', 'r', 't'}, TAG_WTPT{'w', 't', 'p', 't'},
    TAG_CHAD{'c', 'h', 'a', 'd'}, TAG_RXYZ{'r', 'X', 'Y', 'Z'}, TAG_GXYZ{'g', 'X', 'Y', 'Z'},
    TAG_BXYZ{'b', 'X', 'Y', 'Z'}, TAG_RTRC{'r', 'T', 'R', 'C'}, TAG_GTRC{'g', 'T', 'R', 'C'},
    TAG_BTRC{'b', 'T', 'R', 'C'}, TAG_KTRC{'k', 'T', 'R', 'C'}, TAG_A2B0{'A', '2', 'B', '0'},
    TAG_A2B1{'A', '2', 'B', '1'}, TAG_A2B2{'A', '2', 'B', '2'}, TAG_CURV{'c', 'u', 'r', 'v'},
    TAG_PARA{'p', 'a', 'r', 'a'}, TAG_SF32{'s', 'f', '3', '2'}, TAG_MFT1{'m', 'f', 't', '1'},
    TAG_MFT2{'m', 'f', 't', '2'}, TAG_MAB {'m', 'A', 'B', ' '}, TAG_MLUC{'m', 'l', 'u', 'c'};

inline constexpr std::array<Byte, 20> WTPT_D50_BYTES{
    0x58, 0x59, 0x5A, 0x20, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xF6, 0xD6, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0xD3, 0x2D
};

inline constexpr std::array<Byte, 32> SRGB_PARA_BYTES{
    0x70, 0x61, 0x72, 0x61, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x03, 0x00, 0x00, 0x00, 0x02, 0x66, 0x66,
    0x00, 0x00, 0xF2, 0xA7, 0x00, 0x00, 0x0D, 0x59,
    0x00, 0x00, 0x13, 0xD0, 0x00, 0x00, 0x0A, 0x5B
};

[[nodiscard]] constexpr bool hasRange(std::span<const Byte> data, std::size_t off, std::size_t count) noexcept {
    return off <= data.size() && count <= data.size() - off;
}
[[nodiscard]] constexpr std::uint32_t loadBe32At(std::span<const Byte> data, std::size_t off) noexcept {
    return loadBe32(std::span<const Byte, 4>(data.data() + off, 4));
}
[[nodiscard]] constexpr double loadS15Fixed16At(std::span<const Byte> data, std::size_t off) noexcept {
    return static_cast<double>(static_cast<std::int32_t>(loadBe32At(data, off))) / 65536.0;
}
[[nodiscard]] constexpr Tag4 loadTag4At(std::span<const Byte> data, std::size_t off) noexcept {
    return {data[off], data[off + 1], data[off + 2], data[off + 3]};
}
[[nodiscard]] constexpr std::size_t align4(std::size_t n) noexcept { return (n + 3U) & ~std::size_t{3U}; }
[[nodiscard]] inline double clampUnit(double v) noexcept { return v <= 0.0 ? 0.0 : (v >= 1.0 ? 1.0 : v); }
[[nodiscard]] inline Byte unitToByte(double v) noexcept {
    return static_cast<Byte>(std::clamp(static_cast<int>(std::round(clampUnit(v) * 255.0)), 0, 255));
}

inline void appendBe16(vBytes& out, std::uint16_t v) {
    const auto b = storeBe16(v);
    out.insert(out.end(), b.begin(), b.end());
}
inline void appendBe32(vBytes& out, std::uint32_t v) {
    const auto b = storeBe32(v);
    out.insert(out.end(), b.begin(), b.end());
}

[[nodiscard]] inline vBytes makeMlucAsciiTag(std::string_view ascii) {
    vBytes tag;
    tag.reserve(28 + ascii.size() * 2);
    tag.insert(tag.end(), TAG_MLUC.begin(), TAG_MLUC.end());
    appendBe32(tag, 0);
    appendBe32(tag, 1);
    appendBe32(tag, 12);
    tag.insert(tag.end(), {'e', 'n', 'U', 'S'});
    appendBe32(tag, static_cast<std::uint32_t>(ascii.size() * 2));
    appendBe32(tag, 28);
    for (const char ch : ascii) {
        tag.push_back(0);
        tag.push_back(static_cast<Byte>(ch));
    }
    return tag;
}

struct ParsedTag { Tag4 sig{}; std::size_t offset{0}, size{0}; };

struct ParsedIcc {
    std::span<const Byte> raw{};
    Tag4 pcs{};
    std::uint32_t rendering_intent{0};
    std::vector<ParsedTag> tags{};

    [[nodiscard]] std::optional<std::span<const Byte>> findTag(Tag4 sig) const noexcept {
        for (const ParsedTag& e : tags) {
            if (e.sig == sig) return raw.subspan(e.offset, e.size);
        }
        return std::nullopt;
    }
};

[[nodiscard]] inline std::optional<ParsedIcc> parseValidatedIcc(std::span<const Byte> raw, int components) {
    if ((components != 1 && components != 3) || raw.size() < ICC_HEADER_BYTES + 4) return std::nullopt;
    const std::size_t declared_size = loadBe32At(raw, 0);
    if (declared_size < ICC_HEADER_BYTES + 4 || declared_size > raw.size()) return std::nullopt;
    raw = raw.first(declared_size);

    const Tag4 cls = loadTag4At(raw, 12);
    const Tag4 pcs = loadTag4At(raw, 20);
    if (loadTag4At(raw, 36) != TAG_ACSP ||
        (cls != TAG_MNTR && cls != TAG_SCNR && cls != TAG_SPAC && cls != TAG_PRTR) ||
        loadTag4At(raw, 16) != (components == 1 ? TAG_GRAY : TAG_RGB) ||
        (pcs != TAG_XYZ && pcs != TAG_LAB)) {
        return std::nullopt;
    }

    const std::size_t tag_count = loadBe32At(raw, ICC_HEADER_BYTES);
    if (tag_count == 0 || tag_count > MAX_ICC_TAGS) return std::nullopt;
    const std::size_t table_end = ICC_HEADER_BYTES + 4 + tag_count * 12;
    if (table_end > declared_size) return std::nullopt;

    ParsedIcc parsed{.raw = raw, .pcs = pcs, .rendering_intent = loadBe32At(raw, 64) & 0xFFFFU};
    parsed.tags.reserve(tag_count);
    for (std::size_t i = 0; i < tag_count; ++i) {
        const std::size_t off = ICC_HEADER_BYTES + 4 + i * 12;
        const Tag4 sig = loadTag4At(raw, off);
        const std::size_t tag_off = loadBe32At(raw, off + 4);
        const std::size_t tag_sz = loadBe32At(raw, off + 8);
        if (tag_off < table_end || tag_sz < 8 || !hasRange(raw, tag_off, tag_sz)) return std::nullopt;
        if (std::ranges::any_of(parsed.tags, [sig](const ParsedTag& p) { return p.sig == sig; })) return std::nullopt;
        parsed.tags.push_back({sig, tag_off, tag_sz});
    }
    return parsed;
}

[[nodiscard]] inline double srgbEotf(double v) noexcept {
    v = clampUnit(v);
    return v <= 0.04045 ? (v / 12.92) : std::pow((v + 0.055) / 1.055, 2.4);
}
[[nodiscard]] inline double srgbOetf(double linear) noexcept {
    linear = clampUnit(linear);
    return linear <= 0.0031308 ? (12.92 * linear) : (1.055 * std::pow(linear, 1.0 / 2.4) - 0.055);
}
[[nodiscard]] inline bool isValidXyzTag(std::span<const Byte> t) noexcept { return t.size() >= 20 && loadTag4At(t, 0) == TAG_XYZ; }
[[nodiscard]] inline bool isValidChadTag(std::span<const Byte> t) noexcept { return t.size() >= 44 && loadTag4At(t, 0) == TAG_SF32; }

[[nodiscard]] inline double sampleTable1D(std::span<const Byte> table, std::size_t entries, bool is_16bit, double x) noexcept {
    const double pos = clampUnit(x) * static_cast<double>(entries - 1);
    const std::size_t i0 = static_cast<std::size_t>(pos);
    const std::size_t i1 = std::min(i0 + 1, entries - 1);
    const double t = pos - static_cast<double>(i0);
    const auto read = [&](std::size_t i) noexcept {
        return is_16bit ? static_cast<double>(loadBe16At(table, i * 2)) / 65535.0
                        : static_cast<double>(table[i]) / 255.0;
    };
    return clampUnit(read(i0) + (read(i1) - read(i0)) * t);
}

[[nodiscard]] inline std::optional<std::size_t> trcTagExactSize(std::span<const Byte> tag) noexcept {
    if (tag.size() < 12) return std::nullopt;
    const Tag4 type = loadTag4At(tag, 0);
    if (type == TAG_CURV) {
        const std::size_t count = loadBe32At(tag, 8);
        return count <= (tag.size() - 12) / 2 ? std::optional<std::size_t>(12 + count * 2) : std::nullopt;
    }
    if (type == TAG_PARA) {
        static constexpr std::array<std::size_t, 5> COUNTS{1, 3, 4, 5, 7};
        const std::uint16_t ft = loadBe16At(tag, 8);
        if (ft >= COUNTS.size()) return std::nullopt;
        const std::size_t needed = 12 + COUNTS[ft] * 4;
        return tag.size() >= needed ? std::optional<std::size_t>(needed) : std::nullopt;
    }
    return std::nullopt;
}

[[nodiscard]] inline double evalTrcTag(std::span<const Byte> tag, double x) noexcept {
    x = clampUnit(x);
    const Tag4 type = loadTag4At(tag, 0);
    if (type == TAG_CURV) {
        const std::size_t count = loadBe32At(tag, 8);
        if (count == 0) return x;
        if (count == 1) return std::pow(x, static_cast<double>(loadBe16At(tag, 12)) / 256.0);
        return sampleTable1D(tag.subspan(12, count * 2), count, true, x);
    }
    if (type == TAG_PARA) {
        // ICC v4 parametricCurveType (types 0..4); type 4 adds offsets e (power branch) and f (linear branch).
        static constexpr std::array<std::size_t, 5> COUNTS{1, 3, 4, 5, 7};
        const std::uint16_t ft = loadBe16At(tag, 8);
        if (ft >= COUNTS.size()) return x;
        std::array<double, 7> p{};
        for (std::size_t i = 0; i < COUNTS[ft]; ++i) p[i] = loadS15Fixed16At(tag, 12 + i * 4);
        const double g = p[0], a = p[1], b = p[2], c = p[3], d = p[4], e = p[5], f = p[6];
        if (ft == 0) return clampUnit(std::pow(x, g));
        if (ft >= 3 && x < d) return clampUnit(c * x + (ft == 4 ? f : 0.0));
        const double base = a * x + b;
        const double offset = (ft == 2) ? c : (ft == 4 ? e : 0.0);
        return clampUnit(base <= 0.0 ? offset : std::pow(base, g) + offset);
    }
    return x;
}

[[nodiscard]] inline bool curvMatchesSrgb(std::span<const Byte> tag) noexcept {
    if (tag.size() < 12 || loadTag4At(tag, 0) != TAG_CURV) return false;
    const std::size_t count = loadBe32At(tag, 8);
    if (count < 16 || count > (tag.size() - 12) / 2) return false;
    for (std::size_t i = 0; i < count; ++i) {
        const double x = static_cast<double>(i) / static_cast<double>(count - 1);
        const int expected = static_cast<int>(std::round(srgbEotf(x) * 65535.0));
        if (std::abs(static_cast<int>(loadBe16At(tag, 12 + i * 2)) - expected) > 4) return false;
    }
    return true;
}

[[nodiscard]] inline vBytes resampleCurvTag(std::span<const Byte> tag, std::size_t points) {
    vBytes out;
    out.reserve(12 + points * 2);
    out.insert(out.end(), TAG_CURV.begin(), TAG_CURV.end());
    appendBe32(out, 0);
    appendBe32(out, static_cast<std::uint32_t>(points));
    for (std::size_t i = 0; i < points; ++i) {
        const double y = evalTrcTag(tag, static_cast<double>(i) / static_cast<double>(points - 1));
        appendBe16(out, static_cast<std::uint16_t>(std::clamp(static_cast<int>(std::round(y * 65535.0)), 0, 65535)));
    }
    return out;
}

[[nodiscard]] inline vBytes buildIccV4Profile(
    Tag4 color_space,
    std::uint32_t rendering_intent,
    std::span<const Byte, 12> pcs_illuminant,
    const std::vector<std::pair<Tag4, vBytes>>& tags_ordered) {
    const std::size_t tag_count = tags_ordered.size();
    const std::size_t body_start = ICC_HEADER_BYTES + 4 + tag_count * 12;

    vBytes entries, bodies;
    entries.reserve(tag_count * 12);
    std::vector<std::pair<std::size_t, std::size_t>> written_spans;
    written_spans.reserve(tag_count);

    for (const auto& [sig, payload] : tags_ordered) {
        std::size_t off = 0;
        bool reused = false;
        for (const auto& [prev_off, prev_sz] : written_spans) {
            if (prev_sz == payload.size() &&
                std::equal(payload.begin(), payload.end(),
                           bodies.begin() + static_cast<std::ptrdiff_t>(prev_off - body_start))) {
                off = prev_off;
                reused = true;
                break;
            }
        }
        if (!reused) {
            bodies.resize(align4(bodies.size()), 0);
            off = body_start + bodies.size();
            bodies.insert(bodies.end(), payload.begin(), payload.end());
            written_spans.emplace_back(off, payload.size());
        }
        entries.insert(entries.end(), sig.begin(), sig.end());
        appendBe32(entries, static_cast<std::uint32_t>(off));
        appendBe32(entries, static_cast<std::uint32_t>(payload.size()));
    }
    bodies.resize(align4(bodies.size()), 0);

    vBytes out(ICC_HEADER_BYTES, 0);
    std::ranges::copy(storeBe32(static_cast<std::uint32_t>(body_start + bodies.size())), out.begin());
    std::copy_n("lcms", 4, out.begin() + 4);
    out[8] = 0x04; out[9] = 0x20;
    std::ranges::copy(TAG_MNTR, out.begin() + 12);
    std::ranges::copy(color_space, out.begin() + 16);
    std::ranges::copy(TAG_XYZ, out.begin() + 20);
    out[24] = 0x07; out[25] = 0xE8; out[27] = 0x01; out[29] = 0x01;
    std::ranges::copy(TAG_ACSP, out.begin() + 36);
    std::copy_n("APPL", 4, out.begin() + 40);
    std::ranges::copy(storeBe32(rendering_intent & 0x3U), out.begin() + 64);
    std::ranges::copy(pcs_illuminant, out.begin() + 68);
    std::copy_n("lcms", 4, out.begin() + 80);

    appendBe32(out, static_cast<std::uint32_t>(tag_count));
    out.insert(out.end(), entries.begin(), entries.end());
    out.insert(out.end(), bodies.begin(), bodies.end());
    return out;
}

[[nodiscard]] inline std::optional<vBytes> tryCompactMatrixOrGrayIcc(int components, const ParsedIcc& parsed) {
    if (parsed.pcs != TAG_XYZ || parsed.findTag(TAG_A2B0) || parsed.findTag(TAG_A2B1) || parsed.findTag(TAG_A2B2)) {
        return std::nullopt;
    }

    std::array<Byte, 12> pcs_illum{};
    std::copy_n(parsed.raw.data() + 68, 12, pcs_illum.begin());

    vBytes wtpt(WTPT_D50_BYTES.begin(), WTPT_D50_BYTES.end());
    if (const auto w = parsed.findTag(TAG_WTPT)) {
        if (!isValidXyzTag(*w)) return std::nullopt;
        wtpt.assign(w->begin(), w->begin() + 20);
    }
    // Preserve chromatic adaptation ('chad') alongside primaries and TRCs, and
    // deduplicate rTRC/gTRC/bTRC only when their curve bytes match exactly.
    std::optional<vBytes> chad;
    if (const auto ch = parsed.findTag(TAG_CHAD); ch && isValidChadTag(*ch)) {
        chad.emplace(ch->begin(), ch->begin() + 44);
    }

    const auto prepare_trc = [](std::span<const Byte> raw_trc, std::size_t budget) -> std::optional<vBytes> {
        const auto exact = trcTagExactSize(raw_trc);
        if (!exact) return std::nullopt;
        const auto trimmed = raw_trc.first(*exact);
        if (align4(trimmed.size()) <= budget) return vBytes(trimmed.begin(), trimmed.end());
        if (loadTag4At(trimmed, 0) != TAG_CURV) return std::nullopt;
        if (curvMatchesSrgb(trimmed) && align4(SRGB_PARA_BYTES.size()) <= budget) {
            return vBytes(SRGB_PARA_BYTES.begin(), SRGB_PARA_BYTES.end());
        }
        if (budget < 16) return std::nullopt;
        const std::size_t points = std::min<std::size_t>((budget - 12) / 2, 129);
        return points >= 2 ? std::optional<vBytes>(resampleCurvTag(trimmed, points)) : std::nullopt;
    };

    const vBytes desc = makeMlucAsciiTag("ICC");
    const vBytes cprt = makeMlucAsciiTag("CC0");
    std::vector<std::pair<Tag4, vBytes>> tags;
    tags.reserve(10);
    tags.emplace_back(TAG_DESC, desc);
    tags.emplace_back(TAG_CPRT, cprt);
    tags.emplace_back(TAG_WTPT, wtpt);
    if (chad) tags.emplace_back(TAG_CHAD, *chad);

    const std::size_t extra_tags = (components == 1) ? 1U : 6U;
    const std::size_t fixed_bytes =
        ICC_HEADER_BYTES + 4 + (tags.size() + extra_tags) * 12 +
        align4(desc.size()) + align4(cprt.size()) + align4(wtpt.size()) +
        (chad ? align4(chad->size()) : 0U) + (components == 1 ? 0U : 60U);
    if (fixed_bytes >= MAX_DEFAULT_EMBEDDABLE_ICC_BYTES) return std::nullopt;
    const std::size_t trc_budget = MAX_DEFAULT_EMBEDDABLE_ICC_BYTES - fixed_bytes;

    if (components == 1) {
        const auto ktrc_opt = parsed.findTag(TAG_KTRC);
        if (!ktrc_opt) return std::nullopt;
        const auto ktrc = prepare_trc(*ktrc_opt, trc_budget);
        if (!ktrc) return std::nullopt;
        tags.emplace_back(TAG_KTRC, *ktrc);
    } else {
        const std::array<Tag4, 3> xyz_tags{TAG_RXYZ, TAG_GXYZ, TAG_BXYZ};
        const std::array<Tag4, 3> trc_tags{TAG_RTRC, TAG_GTRC, TAG_BTRC};
        std::array<std::span<const Byte>, 3> trc_spans{};
        for (std::size_t c = 0; c < 3; ++c) {
            const auto xyz = parsed.findTag(xyz_tags[c]);
            const auto trc = parsed.findTag(trc_tags[c]);
            if (!xyz || !trc || !isValidXyzTag(*xyz)) return std::nullopt;
            const auto exact = trcTagExactSize(*trc);
            if (!exact) return std::nullopt;
            tags.emplace_back(xyz_tags[c], vBytes(xyz->begin(), xyz->begin() + 20));
            trc_spans[c] = trc->first(*exact);
        }

        std::array<std::size_t, 3> uniq_idx{0, 0, 0};
        std::vector<std::span<const Byte>> unique_trcs;
        std::size_t verbatim_total = 0;
        for (std::size_t c = 0; c < 3; ++c) {
            std::size_t found = unique_trcs.size();
            for (std::size_t u = 0; u < unique_trcs.size(); ++u) {
                if (std::ranges::equal(trc_spans[c], unique_trcs[u])) { found = u; break; }
            }
            if (found == unique_trcs.size()) {
                unique_trcs.push_back(trc_spans[c]);
                verbatim_total += align4(trc_spans[c].size());
            }
            uniq_idx[c] = found;
        }

        std::vector<vBytes> compacted_trcs;
        compacted_trcs.reserve(unique_trcs.size());
        const std::size_t per_budget = (trc_budget / unique_trcs.size()) & ~std::size_t{3U};
        for (const auto& u : unique_trcs) {
            if (verbatim_total <= trc_budget) {
                compacted_trcs.emplace_back(u.begin(), u.end());
            } else {
                const auto c = prepare_trc(u, per_budget);
                if (!c) return std::nullopt;
                compacted_trcs.push_back(*c);
            }
        }
        for (std::size_t c = 0; c < 3; ++c) tags.emplace_back(trc_tags[c], compacted_trcs[uniq_idx[c]]);
    }

    vBytes built = buildIccV4Profile(components == 1 ? TAG_GRAY : TAG_RGB, parsed.rendering_intent, pcs_illum, tags);
    return built.size() <= MAX_DEFAULT_EMBEDDABLE_ICC_BYTES ? std::optional<vBytes>(std::move(built)) : std::nullopt;
}

[[nodiscard]] inline std::array<double, 3> labD50ToXyzD50(double L, double a, double b) noexcept {
    constexpr double XN = 0.964202880859375, YN = 1.0, ZN = 0.8249053955078125;
    constexpr double DELTA = 6.0 / 29.0, FACTOR = 3.0 * DELTA * DELTA;
    const auto finv = [](double t) noexcept { return t > DELTA ? t * t * t : FACTOR * (t - 4.0 / 29.0); };
    const double fy = (L + 16.0) / 116.0;
    return {XN * finv(fy + a / 500.0), YN * finv(fy), ZN * finv(fy - b / 200.0)};
}

[[nodiscard]] inline std::array<double, 3> xyzD50ToLinearSrgb(const std::array<double, 3>& xyz) noexcept {
    return {
         3.1342743065 * xyz[0] - 1.6172740170 * xyz[1] - 0.4907348030 * xyz[2],
        -0.9787955743 * xyz[0] + 1.9161615965 * xyz[1] + 0.0334540502 * xyz[2],
         0.0719785513 * xyz[0] - 0.2289898906 * xyz[1] + 1.4057483687 * xyz[2],
    };
}

template<typename Scalar, typename FetchFn>
[[nodiscard]] inline std::array<Scalar, 3> trilinear3(
    const std::array<Scalar, 3>& pos,
    const std::array<std::size_t, 3>& grid,
    FetchFn&& at) noexcept {
    const std::size_t r0 = static_cast<std::size_t>(pos[0]), r1 = std::min(r0 + 1, grid[0] - 1);
    const std::size_t g0 = static_cast<std::size_t>(pos[1]), g1 = std::min(g0 + 1, grid[1] - 1);
    const std::size_t b0 = static_cast<std::size_t>(pos[2]), b1 = std::min(b0 + 1, grid[2] - 1);
    const Scalar fr = pos[0] - static_cast<Scalar>(r0);
    const Scalar fg = pos[1] - static_cast<Scalar>(g0);
    const Scalar fb = pos[2] - static_cast<Scalar>(b0);
    const auto lerp3 = [](const std::array<Scalar, 3>& a, const std::array<Scalar, 3>& b, Scalar t) noexcept {
        return std::array<Scalar, 3>{a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t};
    };
    const auto c00 = lerp3(at(r0, g0, b0), at(r0, g0, b1), fb);
    const auto c01 = lerp3(at(r0, g1, b0), at(r0, g1, b1), fb);
    const auto c10 = lerp3(at(r1, g0, b0), at(r1, g0, b1), fb);
    const auto c11 = lerp3(at(r1, g1, b0), at(r1, g1, b1), fb);
    return lerp3(lerp3(c00, c01, fg), lerp3(c10, c11, fg), fr);
}

[[nodiscard]] inline std::array<double, 3> sampleClut(
    std::span<const Byte> clut_data,
    std::size_t in_channels,
    const std::array<std::size_t, 3>& grid,
    bool is_16bit,
    const std::array<double, 3>& in) noexcept {
    const auto read_node = [&](std::size_t idx) noexcept -> std::array<double, 3> {
        std::array<double, 3> out{};
        for (std::size_t c = 0; c < 3; ++c) {
            out[c] = is_16bit ? static_cast<double>(loadBe16At(clut_data, idx * 6 + c * 2)) / 65535.0
                              : static_cast<double>(clut_data[idx * 3 + c]) / 255.0;
        }
        return out;
    };
    if (in_channels == 1) {
        const double pos = clampUnit(in[0]) * static_cast<double>(grid[0] - 1);
        const std::size_t i0 = static_cast<std::size_t>(pos), i1 = std::min(i0 + 1, grid[0] - 1);
        const double t = pos - static_cast<double>(i0);
        const auto v0 = read_node(i0), v1 = read_node(i1);
        return {v0[0] + (v1[0] - v0[0]) * t, v0[1] + (v1[1] - v0[1]) * t, v0[2] + (v1[2] - v0[2]) * t};
    }
    const std::array<double, 3> pos{
        clampUnit(in[0]) * static_cast<double>(grid[0] - 1),
        clampUnit(in[1]) * static_cast<double>(grid[1] - 1),
        clampUnit(in[2]) * static_cast<double>(grid[2] - 1),
    };
    return trilinear3<double>(pos, grid, [&](std::size_t ri, std::size_t gi, std::size_t bi) noexcept {
        return read_node((ri * grid[1] + gi) * grid[2] + bi);
    });
}

[[nodiscard]] inline std::array<double, 3> pcsToXyzD50(
    const std::array<double, 3>& vals, Tag4 pcs, bool lab_v2_16bit) noexcept {
    if (pcs == TAG_XYZ) {
        constexpr double XYZ_SCALE = 65535.0 / 32768.0;
        return {vals[0] * XYZ_SCALE, vals[1] * XYZ_SCALE, vals[2] * XYZ_SCALE};
    }
    const double s = lab_v2_16bit ? (65535.0 / 65280.0) : 1.0;
    return labD50ToXyzD50(vals[0] * s * 100.0, vals[1] * s * 255.0 - 128.0, vals[2] * s * 255.0 - 128.0);
}

[[nodiscard]] inline bool tryParseMft(
    std::span<const Byte> tag,
    std::size_t expected_in,
    Tag4 pcs,
    std::array<double, 3>& out_xyz,
    const std::array<double, 3>& in_unit,
    bool validate_only) noexcept {
    if (tag.size() < 48) return false;
    const Tag4 type = loadTag4At(tag, 0);
    const bool is_16bit = (type == TAG_MFT2);
    if (!is_16bit && type != TAG_MFT1) return false;

    const std::size_t in_ch = tag[8], out_ch = tag[9], grid_n = tag[10];
    if (in_ch != expected_in || out_ch != 3 || grid_n < 2 || grid_n > 65) return false;

    std::size_t in_entries = 256, out_entries = 256, cursor = 48;
    if (is_16bit) {
        if (tag.size() < 52) return false;
        in_entries = loadBe16At(tag, 48);
        out_entries = loadBe16At(tag, 50);
        if (in_entries < 2 || in_entries > 4096 || out_entries < 2 || out_entries > 4096) return false;
        cursor = 52;
    }

    const std::size_t elem = is_16bit ? 2U : 1U;
    const std::size_t in_bytes = in_ch * in_entries * elem;
    const std::size_t clut_bytes = (in_ch == 1 ? grid_n : grid_n * grid_n * grid_n) * out_ch * elem;
    const std::size_t out_bytes = out_ch * out_entries * elem;
    if (!hasRange(tag, cursor, in_bytes) ||
        !hasRange(tag, cursor + in_bytes, clut_bytes) ||
        !hasRange(tag, cursor + in_bytes + clut_bytes, out_bytes)) {
        return false;
    }
    if (validate_only) return true;

    const auto in_tables = tag.subspan(cursor, in_bytes);
    const auto clut_data = tag.subspan(cursor + in_bytes, clut_bytes);
    const auto out_tables = tag.subspan(cursor + in_bytes + clut_bytes, out_bytes);

    std::array<double, 3> mapped{};
    for (std::size_t c = 0; c < in_ch; ++c) {
        mapped[c] = sampleTable1D(in_tables.subspan(c * in_entries * elem, in_entries * elem), in_entries, is_16bit, in_unit[c]);
    }
    auto vals = sampleClut(clut_data, in_ch, {grid_n, grid_n, grid_n}, is_16bit, mapped);
    for (std::size_t c = 0; c < 3; ++c) {
        vals[c] = sampleTable1D(out_tables.subspan(c * out_entries * elem, out_entries * elem), out_entries, is_16bit, vals[c]);
    }
    out_xyz = pcsToXyzD50(vals, pcs, is_16bit);
    return true;
}

struct ParsedMab {
    std::size_t in_ch{0};
    Tag4 pcs{};
    std::array<std::span<const Byte>, 3> a_curves{}, m_curves{}, b_curves{};
    bool has_a_clut{false}, clut_16bit{false}, has_m_matrix{false};
    std::span<const Byte> clut_data{};
    std::array<std::size_t, 3> clut_grid{};
    std::array<double, 12> matrix{};

    [[nodiscard]] std::array<double, 3> eval(const std::array<double, 3>& in_unit) const noexcept {
        std::array<double, 3> v = in_unit;
        if (has_a_clut) {
            for (std::size_t c = 0; c < in_ch; ++c) v[c] = evalTrcTag(a_curves[c], v[c]);
            v = sampleClut(clut_data, in_ch, clut_grid, clut_16bit, v);
        } else if (in_ch == 1) {
            v = {v[0], v[0], v[0]};
        }
        if (has_m_matrix) {
            for (std::size_t c = 0; c < 3; ++c) v[c] = evalTrcTag(m_curves[c], v[c]);
            const auto p = v;
            for (std::size_t r = 0; r < 3; ++r) {
                v[r] = clampUnit(matrix[r * 3] * p[0] + matrix[r * 3 + 1] * p[1] + matrix[r * 3 + 2] * p[2] + matrix[9 + r]);
            }
        }
        for (std::size_t c = 0; c < 3; ++c) v[c] = evalTrcTag(b_curves[c], v[c]);
        return pcsToXyzD50(v, pcs, false);
    }
};

[[nodiscard]] inline std::optional<ParsedMab> tryParseMab(std::span<const Byte> tag, std::size_t expected_in, Tag4 pcs) noexcept {
    if (tag.size() < 32 || loadTag4At(tag, 0) != TAG_MAB || tag[8] != expected_in || tag[9] != 3) return std::nullopt;
    const std::size_t b_off = loadBe32At(tag, 12), mat_off = loadBe32At(tag, 16), m_off = loadBe32At(tag, 20);
    const std::size_t clut_off = loadBe32At(tag, 24), a_off = loadBe32At(tag, 28);
    if (b_off == 0 || (a_off != 0) != (clut_off != 0) || (m_off != 0) != (mat_off != 0)) return std::nullopt;

    const auto parse_curves = [&](std::size_t cur, std::size_t count, std::array<std::span<const Byte>, 3>& dst) noexcept {
        for (std::size_t c = 0; c < count; ++c) {
            if (cur >= tag.size()) return false;
            const auto sz = trcTagExactSize(tag.subspan(cur));
            if (!sz) return false;
            dst[c] = tag.subspan(cur, *sz);
            const std::size_t step = align4(*sz);
            if (step > tag.size() - cur && c + 1 < count) return false;
            cur += step;
        }
        return true;
    };

    ParsedMab out{.in_ch = expected_in, .pcs = pcs};
    if (!parse_curves(b_off, 3, out.b_curves)) return std::nullopt;
    if (a_off != 0) {
        if (!parse_curves(a_off, expected_in, out.a_curves) || !hasRange(tag, clut_off, 20)) return std::nullopt;
        std::size_t nodes = 1;
        for (std::size_t c = 0; c < expected_in; ++c) {
            const std::size_t g = tag[clut_off + c];
            if (g < 2 || g > 65) return std::nullopt;
            out.clut_grid[c] = g;
            nodes *= g;
        }
        const Byte prec = tag[clut_off + 16];
        if (prec != 1 && prec != 2) return std::nullopt;
        out.clut_16bit = (prec == 2);
        const std::size_t clut_bytes = nodes * 3U * prec;
        if (!hasRange(tag, clut_off + 20, clut_bytes)) return std::nullopt;
        out.clut_data = tag.subspan(clut_off + 20, clut_bytes);
        out.has_a_clut = true;
    }
    if (m_off != 0) {
        if (!parse_curves(m_off, 3, out.m_curves) || !hasRange(tag, mat_off, 48)) return std::nullopt;
        for (std::size_t i = 0; i < 12; ++i) out.matrix[i] = loadS15Fixed16At(tag, mat_off + i * 4);
        out.has_m_matrix = true;
    }
    return out;
}

} // namespace detail

enum class ResolvedIccSource : std::uint8_t { builtin, source_verbatim, source_compacted, converted };

struct ResolvedCoverIcc {
    vBytes embeddable_icc{};
    bool needs_pixel_conversion{false};
    ResolvedIccSource source{ResolvedIccSource::builtin};
};

[[nodiscard]] inline vBytes makeDefaultGrayIccProfile() {
    using namespace detail;
    std::array<Byte, 12> d50{};
    std::copy_n(WTPT_D50_BYTES.data() + 8, 12, d50.begin());
    return buildIccV4Profile(TAG_GRAY, 0, d50, {
        {TAG_DESC, makeMlucAsciiTag("sGray")},
        {TAG_CPRT, makeMlucAsciiTag("CC0")},
        {TAG_WTPT, vBytes(WTPT_D50_BYTES.begin(), WTPT_D50_BYTES.end())},
        {TAG_KTRC, vBytes(SRGB_PARA_BYTES.begin(), SRGB_PARA_BYTES.end())},
    });
}

[[nodiscard]] inline std::optional<vBytes> extractSourceIccProfile(std::span<const Byte> jpg, int components) {
    using namespace detail;
    constexpr std::array<Byte, 12> ICC_APP2_ID{'I', 'C', 'C', '_', 'P', 'R', 'O', 'F', 'I', 'L', 'E', '\0'};
    if ((components != 1 && components != 3) || jpg.size() < 4 || !hasJpegSoi(jpg)) return std::nullopt;

    std::size_t expected_total = 0, total_bytes = 0, pos = 2;
    std::vector<std::span<const Byte>> chunks;
    std::vector<bool> seen;
    bool chunk_error = false;

    while (pos + 2 <= jpg.size()) {
        const auto m = nextJpegMarker(jpg, pos);
        if (!m || isSoiOrEoiMarker(m->marker)) return std::nullopt;
        if (m->marker == JPEG_MARKER_STUFFED || markerHasNoLength(m->marker)) { pos = m->after_marker; continue; }
        if (m->marker == JPEG_MARKER_SOS) break;
        const auto end_opt = jpegSegmentEndAt(jpg, m->after_marker);
        if (!end_opt) return std::nullopt;
        const auto payload = jpg.subspan(m->after_marker + 2, *end_opt - (m->after_marker + 2));
        pos = *end_opt;

        if (m->marker == JPEG_MARKER_APP2 && payload.size() >= 14 &&
            std::ranges::equal(payload.first(ICC_APP2_ID.size()), ICC_APP2_ID)) {
            const std::size_t seq = payload[12], total = payload[13];
            if (seq == 0 || total == 0 || seq > total || (expected_total != 0 && total != expected_total)) {
                chunk_error = true;
                continue;
            }
            if (expected_total == 0) {
                expected_total = total;
                chunks.resize(expected_total);
                seen.assign(expected_total, false);
            }
            const auto chunk = payload.subspan(14);
            if (seen[seq - 1] || chunk.size() > MAX_SOURCE_ICC_PROFILE_BYTES - total_bytes) {
                chunk_error = true;
                continue;
            }
            seen[seq - 1] = true;
            chunks[seq - 1] = chunk;
            total_bytes += chunk.size();
        }
    }

    if (chunk_error || expected_total == 0 || total_bytes < ICC_HEADER_BYTES + 4 ||
        std::ranges::any_of(seen, [](bool p) { return !p; })) {
        return std::nullopt;
    }
    vBytes reassembled;
    reassembled.reserve(total_bytes);
    for (const auto& c : chunks) reassembled.insert(reassembled.end(), c.begin(), c.end());
    const auto parsed = parseValidatedIcc(reassembled, components);
    if (!parsed) return std::nullopt;
    reassembled.resize(parsed->raw.size());
    return reassembled;
}

[[nodiscard]] inline ResolvedCoverIcc resolveCoverIccForDefaultMode(int components, std::span<const Byte> source_icc) {
    using namespace detail;
    const auto fallback = [&]() -> ResolvedCoverIcc {
        return {.embeddable_icc = components == 1 ? makeDefaultGrayIccProfile() : vBytes{}};
    };
    if (source_icc.empty()) return fallback();
    const auto parsed = parseValidatedIcc(source_icc, components);
    if (!parsed) return fallback();
    if (parsed->raw.size() <= MAX_DEFAULT_EMBEDDABLE_ICC_BYTES) {
        return {.embeddable_icc = vBytes(parsed->raw.begin(), parsed->raw.end()),
                .source = ResolvedIccSource::source_verbatim};
    }
    if (auto compacted = tryCompactMatrixOrGrayIcc(components, *parsed)) {
        return {.embeddable_icc = std::move(*compacted), .source = ResolvedIccSource::source_compacted};
    }
    return {.embeddable_icc = components == 1 ? makeDefaultGrayIccProfile() : vBytes{},
            .needs_pixel_conversion = true, .source = ResolvedIccSource::converted};
}

class IccToDefaultSrgbConverter {
public:
    IccToDefaultSrgbConverter(int components, std::span<const Byte> source_icc) : components_(components) {
        using namespace detail;
        constexpr const char* UNSUPPORTED =
            "Image Error: Cover image uses an unsupported ICC color profile; convert it to sRGB before concealing.";
        const auto parsed_opt = parseValidatedIcc(source_icc, components);
        throwIf(!parsed_opt, UNSUPPORTED);
        const ParsedIcc& parsed = *parsed_opt;

        std::optional<std::span<const Byte>> a2b_tag;
        if (parsed.rendering_intent == 1) a2b_tag = parsed.findTag(TAG_A2B1);
        else if (parsed.rendering_intent == 2) a2b_tag = parsed.findTag(TAG_A2B2);
        for (const Tag4 t : {TAG_A2B0, TAG_A2B1, TAG_A2B2}) {
            if (!a2b_tag) a2b_tag = parsed.findTag(t);
        }

        enum class Mode { mft, mab, matrix_rgb, gray_trc };
        Mode mode = Mode::mft;
        std::span<const Byte> mft_tag{};
        std::optional<ParsedMab> mab;
        std::array<std::span<const Byte>, 3> trcs{};
        std::array<std::array<double, 3>, 3> mat{};

        if (a2b_tag) {
            const Tag4 t = loadTag4At(*a2b_tag, 0);
            if (t == TAG_MFT1 || t == TAG_MFT2) {
                std::array<double, 3> dummy{};
                throwIf(!tryParseMft(*a2b_tag, static_cast<std::size_t>(components), parsed.pcs, dummy, {0, 0, 0}, true), UNSUPPORTED);
                mode = Mode::mft;
                mft_tag = *a2b_tag;
            } else if (t == TAG_MAB) {
                mab = tryParseMab(*a2b_tag, static_cast<std::size_t>(components), parsed.pcs);
                throwIf(!mab, UNSUPPORTED);
                mode = Mode::mab;
            } else {
                throwError(UNSUPPORTED);
            }
        } else if (components == 1) {
            const auto ktrc = parsed.findTag(TAG_KTRC);
            const auto sz = ktrc ? trcTagExactSize(*ktrc) : std::nullopt;
            throwIf(!sz, UNSUPPORTED);
            trcs[0] = ktrc->first(*sz);
            mode = Mode::gray_trc;
        } else if (parsed.pcs == TAG_XYZ && components == 3) {
            const std::array<Tag4, 3> xyz_tags{TAG_RXYZ, TAG_GXYZ, TAG_BXYZ};
            const std::array<Tag4, 3> trc_tags{TAG_RTRC, TAG_GTRC, TAG_BTRC};
            for (std::size_t col = 0; col < 3; ++col) {
                const auto xyz = parsed.findTag(xyz_tags[col]);
                const auto trc = parsed.findTag(trc_tags[col]);
                const auto sz = trc ? trcTagExactSize(*trc) : std::nullopt;
                throwIf(!xyz || !isValidXyzTag(*xyz) || !sz, UNSUPPORTED);
                trcs[col] = trc->first(*sz);
                for (std::size_t row = 0; row < 3; ++row) mat[row][col] = loadS15Fixed16At(*xyz, 8 + row * 4);
            }
            mode = Mode::matrix_rgb;
        } else {
            throwError(UNSUPPORTED);
        }

        const auto eval_to_xyz = [&](const std::array<double, 3>& in_unit) noexcept -> std::array<double, 3> {
            switch (mode) {
                case Mode::mft: {
                    std::array<double, 3> xyz{};
                    (void)tryParseMft(mft_tag, static_cast<std::size_t>(components_), parsed.pcs, xyz, in_unit, false);
                    return xyz;
                }
                case Mode::mab:
                    return mab->eval(in_unit);
                case Mode::gray_trc: {
                    const double v = evalTrcTag(trcs[0], in_unit[0]);
                    return parsed.pcs == TAG_LAB ? labD50ToXyzD50(v * 100.0, 0.0, 0.0)
                                                 : std::array<double, 3>{0.964202880859375 * v, v, 0.8249053955078125 * v};
                }
                case Mode::matrix_rgb: {
                    const double r = evalTrcTag(trcs[0], in_unit[0]);
                    const double g = evalTrcTag(trcs[1], in_unit[1]);
                    const double b = evalTrcTag(trcs[2], in_unit[2]);
                    return {
                        mat[0][0] * r + mat[0][1] * g + mat[0][2] * b,
                        mat[1][0] * r + mat[1][1] * g + mat[1][2] * b,
                        mat[2][0] * r + mat[2][1] * g + mat[2][2] * b,
                    };
                }
            }
            return {};
        };

        if (components_ == 1) {
            for (std::size_t i = 0; i < 256; ++i) {
                const auto xyz = eval_to_xyz({static_cast<double>(i) / 255.0, 0.0, 0.0});
                gray_lut_[i] = unitToByte(srgbOetf(xyz[1]));
            }
        } else {
            rgb_lut_.resize(LUT_GRID * LUT_GRID * LUT_GRID);
            constexpr double INV_STEP = 1.0 / static_cast<double>(LUT_GRID - 1);
            for (std::size_t ir = 0; ir < LUT_GRID; ++ir) {
                for (std::size_t ig = 0; ig < LUT_GRID; ++ig) {
                    for (std::size_t ib = 0; ib < LUT_GRID; ++ib) {
                        const auto lin = xyzD50ToLinearSrgb(eval_to_xyz({
                            static_cast<double>(ir) * INV_STEP,
                            static_cast<double>(ig) * INV_STEP,
                            static_cast<double>(ib) * INV_STEP,
                        }));
                        rgb_lut_[(ir * LUT_GRID + ig) * LUT_GRID + ib] = {
                            static_cast<float>(srgbOetf(lin[0]) * 255.0),
                            static_cast<float>(srgbOetf(lin[1]) * 255.0),
                            static_cast<float>(srgbOetf(lin[2]) * 255.0),
                        };
                    }
                }
            }
        }
    }

    [[nodiscard]] Byte mapGray(Byte gray) const noexcept { return gray_lut_[gray]; }

    [[nodiscard]] std::array<Byte, 3> mapRgb(Byte r, Byte g, Byte b) const noexcept {
        constexpr float SCALE = static_cast<float>(LUT_GRID - 1) / 255.0f;
        const auto res = detail::trilinear3<float>(
            {static_cast<float>(r) * SCALE, static_cast<float>(g) * SCALE, static_cast<float>(b) * SCALE},
            {LUT_GRID, LUT_GRID, LUT_GRID},
            [&](std::size_t ri, std::size_t gi, std::size_t bi) noexcept -> const std::array<float, 3>& {
                return rgb_lut_[(ri * LUT_GRID + gi) * LUT_GRID + bi];
            });
        return {
            static_cast<Byte>(std::clamp(static_cast<int>(std::lround(res[0])), 0, 255)),
            static_cast<Byte>(std::clamp(static_cast<int>(std::lround(res[1])), 0, 255)),
            static_cast<Byte>(std::clamp(static_cast<int>(std::lround(res[2])), 0, 255)),
        };
    }

private:
    static constexpr std::size_t LUT_GRID = 33;
    int components_{3};
    std::array<Byte, 256> gray_lut_{};
    std::vector<std::array<float, 3>> rgb_lut_{};
};

} // namespace icc_profile
