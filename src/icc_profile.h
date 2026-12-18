#pragma once

// Header-only ICC profile extraction, compaction/selection, and fallback LUT
// colour conversion for default-mode JPEG cover preservation.
// Kept header-only so standalone jpeg_utils.cpp tests link with no extra .cpp.

#include "common.h"
#include "embedded_layout.h"
#include "jpeg_markers.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <stdexcept>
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
    TAG_ACSP{'a', 'c', 's', 'p'},
    TAG_RGB {'R', 'G', 'B', ' '},
    TAG_GRAY{'G', 'R', 'A', 'Y'},
    TAG_XYZ {'X', 'Y', 'Z', ' '},
    TAG_LAB {'L', 'a', 'b', ' '},
    TAG_MNTR{'m', 'n', 't', 'r'},
    TAG_SCNR{'s', 'c', 'n', 'r'},
    TAG_SPAC{'s', 'p', 'a', 'c'},
    TAG_PRTR{'p', 'r', 't', 'r'},
    TAG_DESC{'d', 'e', 's', 'c'},
    TAG_CPRT{'c', 'p', 'r', 't'},
    TAG_WTPT{'w', 't', 'p', 't'},
    TAG_CHAD{'c', 'h', 'a', 'd'},
    TAG_RXYZ{'r', 'X', 'Y', 'Z'},
    TAG_GXYZ{'g', 'X', 'Y', 'Z'},
    TAG_BXYZ{'b', 'X', 'Y', 'Z'},
    TAG_RTRC{'r', 'T', 'R', 'C'},
    TAG_GTRC{'g', 'T', 'R', 'C'},
    TAG_BTRC{'b', 'T', 'R', 'C'},
    TAG_KTRC{'k', 'T', 'R', 'C'},
    TAG_A2B0{'A', '2', 'B', '0'},
    TAG_A2B1{'A', '2', 'B', '1'},
    TAG_A2B2{'A', '2', 'B', '2'},
    TAG_CURV{'c', 'u', 'r', 'v'},
    TAG_PARA{'p', 'a', 'r', 'a'},
    TAG_SF32{'s', 'f', '3', '2'},
    TAG_MFT1{'m', 'f', 't', '1'},
    TAG_MFT2{'m', 'f', 't', '2'},
    TAG_MAB {'m', 'A', 'B', ' '},
    TAG_MLUC{'m', 'l', 'u', 'c'};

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

[[nodiscard]] constexpr bool hasRange(
    std::span<const Byte> data,
    std::size_t offset,
    std::size_t count) noexcept {
    return offset <= data.size() && count <= data.size() - offset;
}

[[nodiscard]] constexpr std::uint32_t loadBe32At(
    std::span<const Byte> data,
    std::size_t offset) noexcept {
    return loadBe32(std::span<const Byte, 4>(data.data() + offset, 4));
}

[[nodiscard]] constexpr std::int32_t loadBeS32At(
    std::span<const Byte> data,
    std::size_t offset) noexcept {
    return static_cast<std::int32_t>(loadBe32At(data, offset));
}

[[nodiscard]] constexpr double loadS15Fixed16At(
    std::span<const Byte> data,
    std::size_t offset) noexcept {
    return static_cast<double>(loadBeS32At(data, offset)) / 65536.0;
}

[[nodiscard]] constexpr Tag4 loadTag4At(
    std::span<const Byte> data,
    std::size_t offset) noexcept {
    return {data[offset], data[offset + 1], data[offset + 2], data[offset + 3]};
}

[[nodiscard]] constexpr bool isSupportedClass(Tag4 cls) noexcept {
    return cls == TAG_MNTR || cls == TAG_SCNR || cls == TAG_SPAC || cls == TAG_PRTR;
}

inline void appendBe16(vBytes& out, std::uint16_t value) {
    const auto b = storeBe16(value);
    out.insert(out.end(), b.begin(), b.end());
}

inline void appendBe32(vBytes& out, std::uint32_t value) {
    const auto b = storeBe32(value);
    out.insert(out.end(), b.begin(), b.end());
}

inline void writeBe32At(vBytes& out, std::size_t offset, std::uint32_t value) noexcept {
    const auto b = storeBe32(value);
    for (std::size_t i = 0; i < 4; ++i) {
        out[offset + i] = b[i];
    }
}

[[nodiscard]] inline vBytes makeMlucAsciiTag(std::string_view ascii) {
    vBytes tag;
    tag.reserve(28 + ascii.size() * 2);
    tag.insert(tag.end(), TAG_MLUC.begin(), TAG_MLUC.end());
    appendBe32(tag, 0);                                             // reserved
    appendBe32(tag, 1);                                             // 1 record
    appendBe32(tag, 12);                                            // record size
    tag.insert(tag.end(), {'e', 'n', 'U', 'S'});                    // en-US
    appendBe32(tag, static_cast<std::uint32_t>(ascii.size() * 2));  // UTF-16BE byte length
    appendBe32(tag, 28);                                            // string offset
    for (const char ch : ascii) {
        tag.push_back(0);
        tag.push_back(static_cast<Byte>(ch));
    }
    return tag;
}

struct ParsedTag {
    Tag4 sig{};
    std::size_t offset{0};
    std::size_t size{0};
};

struct ParsedIcc {
    std::span<const Byte> raw{};
    Tag4 device_class{};
    Tag4 color_space{};
    Tag4 pcs{};
    std::uint32_t rendering_intent{0};
    std::vector<ParsedTag> tags{};

    [[nodiscard]] std::optional<std::span<const Byte>> findTag(Tag4 sig) const noexcept {
        for (const ParsedTag& entry : tags) {
            if (entry.sig == sig) {
                return raw.subspan(entry.offset, entry.size);
            }
        }
        return std::nullopt;
    }
};

[[nodiscard]] inline std::optional<ParsedIcc> parseValidatedIcc(
    std::span<const Byte> raw,
    int components) {
    if (components != 1 && components != 3) return std::nullopt;
    if (raw.size() < ICC_HEADER_BYTES + 4) return std::nullopt;

    const std::size_t declared_size = static_cast<std::size_t>(loadBe32At(raw, 0));
    if (declared_size < ICC_HEADER_BYTES + 4 || declared_size > raw.size()) {
        return std::nullopt;
    }
    raw = raw.first(declared_size);

    if (loadTag4At(raw, 36) != TAG_ACSP) return std::nullopt;
    const Tag4 cls = loadTag4At(raw, 12);
    if (!isSupportedClass(cls)) return std::nullopt;

    const Tag4 cs = loadTag4At(raw, 16);
    const Tag4 expected_cs = (components == 1) ? TAG_GRAY : TAG_RGB;
    if (cs != expected_cs) return std::nullopt;

    const Tag4 pcs = loadTag4At(raw, 20);
    if (pcs != TAG_XYZ && pcs != TAG_LAB) return std::nullopt;

    const std::size_t tag_count = static_cast<std::size_t>(loadBe32At(raw, ICC_HEADER_BYTES));
    if (tag_count == 0 || tag_count > MAX_ICC_TAGS) return std::nullopt;
    const std::size_t table_end = ICC_HEADER_BYTES + 4 + tag_count * 12;
    if (table_end > declared_size) return std::nullopt;

    ParsedIcc parsed{};
    parsed.raw = raw;
    parsed.device_class = cls;
    parsed.color_space = cs;
    parsed.pcs = pcs;
    parsed.rendering_intent = loadBe32At(raw, 64) & 0xFFFFU;
    parsed.tags.reserve(tag_count);

    for (std::size_t i = 0; i < tag_count; ++i) {
        const std::size_t entry_off = ICC_HEADER_BYTES + 4 + i * 12;
        const Tag4 sig = loadTag4At(raw, entry_off);
        const std::size_t tag_off = static_cast<std::size_t>(loadBe32At(raw, entry_off + 4));
        const std::size_t tag_sz = static_cast<std::size_t>(loadBe32At(raw, entry_off + 8));
        if (tag_off < table_end || tag_sz < 8 || !hasRange(raw, tag_off, tag_sz)) {
            return std::nullopt;
        }
        for (const ParsedTag& prev : parsed.tags) {
            if (prev.sig == sig) return std::nullopt;
        }
        parsed.tags.push_back(ParsedTag{.sig = sig, .offset = tag_off, .size = tag_sz});
    }
    return parsed;
}

[[nodiscard]] inline double clampUnit(double v) noexcept {
    if (v <= 0.0) return 0.0;
    if (v >= 1.0) return 1.0;
    return v;
}

[[nodiscard]] inline double srgbEotf(double v) noexcept {
    v = clampUnit(v);
    return v <= 0.04045 ? (v / 12.92) : std::pow((v + 0.055) / 1.055, 2.4);
}

[[nodiscard]] inline double srgbOetf(double linear) noexcept {
    linear = clampUnit(linear);
    return linear <= 0.0031308
        ? (12.92 * linear)
        : (1.055 * std::pow(linear, 1.0 / 2.4) - 0.055);
}

[[nodiscard]] inline Byte unitToByte(double v) noexcept {
    const double scaled = std::round(clampUnit(v) * 255.0);
    return static_cast<Byte>(std::clamp(static_cast<int>(scaled), 0, 255));
}

[[nodiscard]] inline bool isValidXyzTag(std::span<const Byte> tag) noexcept {
    return tag.size() >= 20 && loadTag4At(tag, 0) == TAG_XYZ;
}

[[nodiscard]] inline bool isValidChadTag(std::span<const Byte> tag) noexcept {
    return tag.size() >= 44 && loadTag4At(tag, 0) == TAG_SF32;
}

[[nodiscard]] inline std::optional<std::size_t> trcTagExactSize(std::span<const Byte> tag) noexcept {
    if (tag.size() < 12) return std::nullopt;
    const Tag4 type = loadTag4At(tag, 0);
    if (type == TAG_CURV) {
        const std::size_t count = static_cast<std::size_t>(loadBe32At(tag, 8));
        if (count > (tag.size() - 12) / 2) return std::nullopt;
        return 12 + count * 2;
    }
    if (type == TAG_PARA) {
        const std::uint16_t func_type = loadBe16At(tag, 8);
        std::size_t param_count = 0;
        switch (func_type) {
            case 0: param_count = 1; break;
            case 1: param_count = 3; break;
            case 2: param_count = 4; break;
            case 3: param_count = 5; break;
            case 4: param_count = 7; break;
            default: return std::nullopt;
        }
        const std::size_t needed = 12 + param_count * 4;
        if (tag.size() < needed) return std::nullopt;
        return needed;
    }
    return std::nullopt;
}

[[nodiscard]] inline double evalTrcTag(std::span<const Byte> tag, double x) noexcept {
    x = clampUnit(x);
    const Tag4 type = loadTag4At(tag, 0);
    if (type == TAG_CURV) {
        const std::size_t count = static_cast<std::size_t>(loadBe32At(tag, 8));
        if (count == 0) return x;
        if (count == 1) {
            const double gamma = static_cast<double>(loadBe16At(tag, 12)) / 256.0;
            return std::pow(x, gamma);
        }
        const double pos = x * static_cast<double>(count - 1);
        const std::size_t lo = static_cast<std::size_t>(pos);
        const std::size_t hi = std::min(lo + 1, count - 1);
        const double frac = pos - static_cast<double>(lo);
        const double v0 = static_cast<double>(loadBe16At(tag, 12 + lo * 2)) / 65535.0;
        const double v1 = static_cast<double>(loadBe16At(tag, 12 + hi * 2)) / 65535.0;
        return clampUnit(v0 + (v1 - v0) * frac);
    }
    if (type == TAG_PARA) {
        const std::uint16_t func_type = loadBe16At(tag, 8);
        const double g = loadS15Fixed16At(tag, 12);
        if (func_type == 0) {
            return clampUnit(std::pow(x, g));
        }
        const double a = loadS15Fixed16At(tag, 16);
        const double b = loadS15Fixed16At(tag, 20);
        if (func_type == 1) {
            const double base = a * x + b;
            return base <= 0.0 ? 0.0 : clampUnit(std::pow(base, g));
        }
        const double c = loadS15Fixed16At(tag, 24);
        if (func_type == 2) {
            const double base = a * x + b;
            return base <= 0.0 ? clampUnit(c) : clampUnit(std::pow(base, g) + c);
        }
        const double d = loadS15Fixed16At(tag, 28);
        if (func_type == 3) {
            if (x < d) return clampUnit(c * x);
            const double base = a * x + b;
            return base <= 0.0 ? 0.0 : clampUnit(std::pow(base, g));
        }
        const double e = loadS15Fixed16At(tag, 32);
        const double f = loadS15Fixed16At(tag, 36);
        if (x < d) return clampUnit(c * x + f);
        const double base = a * x + b;
        return base <= 0.0 ? clampUnit(e) : clampUnit(std::pow(base, g) + e);
    }
    return x;
}

[[nodiscard]] inline bool curvMatchesSrgb(std::span<const Byte> tag) noexcept {
    if (tag.size() < 12 || loadTag4At(tag, 0) != TAG_CURV) return false;
    const std::size_t count = static_cast<std::size_t>(loadBe32At(tag, 8));
    if (count < 16 || count > (tag.size() - 12) / 2) return false;
    for (std::size_t i = 0; i < count; ++i) {
        const double x = static_cast<double>(i) / static_cast<double>(count - 1);
        const int expected = static_cast<int>(std::round(srgbEotf(x) * 65535.0));
        const int actual = static_cast<int>(loadBe16At(tag, 12 + i * 2));
        if (std::abs(actual - expected) > 4) return false;
    }
    return true;
}

[[nodiscard]] inline vBytes resampleCurvTag(std::span<const Byte> tag, std::size_t target_points) {
    vBytes out;
    out.reserve(12 + target_points * 2);
    out.insert(out.end(), TAG_CURV.begin(), TAG_CURV.end());
    appendBe32(out, 0);
    appendBe32(out, static_cast<std::uint32_t>(target_points));
    for (std::size_t i = 0; i < target_points; ++i) {
        const double x = static_cast<double>(i) / static_cast<double>(target_points - 1);
        const double y = evalTrcTag(tag, x);
        const int q = std::clamp(static_cast<int>(std::round(y * 65535.0)), 0, 65535);
        appendBe16(out, static_cast<std::uint16_t>(q));
    }
    return out;
}

[[nodiscard]] inline std::size_t align4(std::size_t n) noexcept {
    return (n + 3U) & ~std::size_t{3U};
}

[[nodiscard]] inline vBytes buildIccV4Profile(
    Tag4 color_space,
    std::uint32_t rendering_intent,
    std::span<const Byte, 12> pcs_illuminant,
    const std::vector<std::pair<Tag4, vBytes>>& tags_ordered) {

    const std::size_t tag_count = tags_ordered.size();
    const std::size_t body_start = ICC_HEADER_BYTES + 4 + tag_count * 12;

    vBytes entries;
    entries.reserve(tag_count * 12);
    vBytes bodies;

    std::vector<std::pair<std::size_t, std::size_t>> written_spans;
    written_spans.reserve(tag_count);

    for (const auto& [sig, payload] : tags_ordered) {
        std::optional<std::pair<std::size_t, std::size_t>> reused;
        for (const auto& [prev_off, prev_sz] : written_spans) {
            if (prev_sz == payload.size() &&
                std::equal(
                    payload.begin(),
                    payload.end(),
                    bodies.begin() + static_cast<std::ptrdiff_t>(prev_off - body_start))) {
                reused = {prev_off, prev_sz};
                break;
            }
        }
        std::size_t off = 0;
        if (reused) {
            off = reused->first;
        } else {
            while (bodies.size() % 4 != 0) bodies.push_back(0);
            off = body_start + bodies.size();
            bodies.insert(bodies.end(), payload.begin(), payload.end());
            written_spans.emplace_back(off, payload.size());
        }
        entries.insert(entries.end(), sig.begin(), sig.end());
        appendBe32(entries, static_cast<std::uint32_t>(off));
        appendBe32(entries, static_cast<std::uint32_t>(payload.size()));
    }
    while (bodies.size() % 4 != 0) bodies.push_back(0);

    const std::size_t total_size = body_start + bodies.size();
    vBytes out(ICC_HEADER_BYTES, 0);
    writeBe32At(out, 0, static_cast<std::uint32_t>(total_size));
    out[4] = 'l'; out[5] = 'c'; out[6] = 'm'; out[7] = 's';
    out[8] = 0x04; out[9] = 0x20; out[10] = 0x00; out[11] = 0x00;
    std::copy(TAG_MNTR.begin(), TAG_MNTR.end(), out.begin() + 12);
    std::copy(color_space.begin(), color_space.end(), out.begin() + 16);
    std::copy(TAG_XYZ.begin(), TAG_XYZ.end(), out.begin() + 20);
    // Date/time: 2024-01-01 00:00:00
    out[24] = 0x07; out[25] = 0xE8;
    out[26] = 0x00; out[27] = 0x01;
    out[28] = 0x00; out[29] = 0x01;
    std::copy(TAG_ACSP.begin(), TAG_ACSP.end(), out.begin() + 36);
    out[40] = 'A'; out[41] = 'P'; out[42] = 'P'; out[43] = 'L';
    writeBe32At(out, 64, rendering_intent & 0x3U);
    std::copy(pcs_illuminant.begin(), pcs_illuminant.end(), out.begin() + 68);
    out[80] = 'l'; out[81] = 'c'; out[82] = 'm'; out[83] = 's';
    // Bytes 84..128 stay 0 (ProfileID = 0, Reserved = 0 including icc[108]).

    appendBe32(out, static_cast<std::uint32_t>(tag_count));
    out.insert(out.end(), entries.begin(), entries.end());
    out.insert(out.end(), bodies.begin(), bodies.end());
    return out;
}

[[nodiscard]] inline std::optional<vBytes> tryCompactMatrixOrGrayIcc(
    int components,
    const ParsedIcc& parsed) {
    // Only pure Matrix+TRC or Monochrome Gray+TRC profiles with XYZ PCS can be
    // represented losslessly without evaluating CLUT tags.
    if (parsed.pcs != TAG_XYZ) return std::nullopt;
    if (parsed.findTag(TAG_A2B0) || parsed.findTag(TAG_A2B1) || parsed.findTag(TAG_A2B2)) {
        return std::nullopt;
    }

    std::array<Byte, 12> pcs_illum{};
    std::copy_n(parsed.raw.data() + 68, 12, pcs_illum.begin());

    vBytes wtpt(WTPT_D50_BYTES.begin(), WTPT_D50_BYTES.end());
    if (const auto wtpt_opt = parsed.findTag(TAG_WTPT)) {
        if (!isValidXyzTag(*wtpt_opt)) return std::nullopt;
        wtpt.assign(wtpt_opt->begin(), wtpt_opt->begin() + 20);
    }

    std::optional<vBytes> chad;
    if (const auto chad_opt = parsed.findTag(TAG_CHAD)) {
        if (isValidChadTag(*chad_opt)) {
            chad.emplace(chad_opt->begin(), chad_opt->begin() + 44);
        }
    }

    const auto prepare_trc_compact = [](std::span<const Byte> trc_raw, std::size_t budget_bytes) -> std::optional<vBytes> {
        const auto exact = trcTagExactSize(trc_raw);
        if (!exact) return std::nullopt;
        const std::span<const Byte> trimmed = trc_raw.first(*exact);
        if (align4(trimmed.size()) <= budget_bytes) {
            return vBytes(trimmed.begin(), trimmed.end());
        }
        if (loadTag4At(trimmed, 0) == TAG_CURV) {
            if (curvMatchesSrgb(trimmed) && align4(SRGB_PARA_BYTES.size()) <= budget_bytes) {
                return vBytes(SRGB_PARA_BYTES.begin(), SRGB_PARA_BYTES.end());
            }
            if (budget_bytes < 16) return std::nullopt;
            const std::size_t max_points = (budget_bytes - 12) / 2;
            const std::size_t target_points = std::min<std::size_t>(max_points, 129);
            if (target_points < 2) return std::nullopt;
            return resampleCurvTag(trimmed, target_points);
        }
        return std::nullopt;
    };

    const vBytes desc = makeMlucAsciiTag("ICC");
    const vBytes cprt = makeMlucAsciiTag("CC0");

    if (components == 1) {
        const auto ktrc_opt = parsed.findTag(TAG_KTRC);
        if (!ktrc_opt) return std::nullopt;
        const std::size_t tag_count = chad ? 5U : 4U;
        const std::size_t fixed_bytes =
            ICC_HEADER_BYTES + 4 + tag_count * 12 +
            align4(desc.size()) + align4(cprt.size()) +
            align4(wtpt.size()) + (chad ? align4(chad->size()) : 0U);
        if (fixed_bytes >= MAX_DEFAULT_EMBEDDABLE_ICC_BYTES) return std::nullopt;
        const std::size_t remaining = MAX_DEFAULT_EMBEDDABLE_ICC_BYTES - fixed_bytes;
        const auto ktrc = prepare_trc_compact(*ktrc_opt, remaining);
        if (!ktrc) return std::nullopt;

        std::vector<std::pair<Tag4, vBytes>> tags;
        tags.reserve(tag_count);
        tags.emplace_back(TAG_DESC, desc);
        tags.emplace_back(TAG_CPRT, cprt);
        tags.emplace_back(TAG_WTPT, wtpt);
        if (chad) tags.emplace_back(TAG_CHAD, *chad);
        tags.emplace_back(TAG_KTRC, *ktrc);

        vBytes built = buildIccV4Profile(TAG_GRAY, parsed.rendering_intent, pcs_illum, tags);
        if (built.size() > MAX_DEFAULT_EMBEDDABLE_ICC_BYTES) return std::nullopt;
        return built;
    }

    // 3-component Matrix+TRC RGB profile
    const auto rxyz_opt = parsed.findTag(TAG_RXYZ);
    const auto gxyz_opt = parsed.findTag(TAG_GXYZ);
    const auto bxyz_opt = parsed.findTag(TAG_BXYZ);
    const auto rtrc_opt = parsed.findTag(TAG_RTRC);
    const auto gtrc_opt = parsed.findTag(TAG_GTRC);
    const auto btrc_opt = parsed.findTag(TAG_BTRC);
    if (!rxyz_opt || !gxyz_opt || !bxyz_opt || !rtrc_opt || !gtrc_opt || !btrc_opt) {
        return std::nullopt;
    }
    if (!isValidXyzTag(*rxyz_opt) || !isValidXyzTag(*gxyz_opt) || !isValidXyzTag(*bxyz_opt)) {
        return std::nullopt;
    }

    const auto r_exact = trcTagExactSize(*rtrc_opt);
    const auto g_exact = trcTagExactSize(*gtrc_opt);
    const auto b_exact = trcTagExactSize(*btrc_opt);
    if (!r_exact || !g_exact || !b_exact) return std::nullopt;

    const std::array<std::span<const Byte>, 3> trc_spans{
        rtrc_opt->first(*r_exact),
        gtrc_opt->first(*g_exact),
        btrc_opt->first(*b_exact),
    };

    // Deduplicate identical source TRC channels to maximize per-channel budget.
    std::array<std::size_t, 3> unique_index{0, 0, 0};
    std::vector<std::span<const Byte>> unique_trcs;
    for (std::size_t c = 0; c < 3; ++c) {
        std::size_t found = unique_trcs.size();
        for (std::size_t u = 0; u < unique_trcs.size(); ++u) {
            if (std::ranges::equal(trc_spans[c], unique_trcs[u])) {
                found = u;
                break;
            }
        }
        if (found == unique_trcs.size()) {
            unique_trcs.push_back(trc_spans[c]);
        }
        unique_index[c] = found;
    }

    const std::size_t tag_count = chad ? 10U : 9U;
    const std::size_t fixed_bytes =
        ICC_HEADER_BYTES + 4 + tag_count * 12 +
        align4(desc.size()) + align4(cprt.size()) +
        align4(wtpt.size()) + (chad ? align4(chad->size()) : 0U) +
        60U;  // rXYZ + gXYZ + bXYZ (3 * 20 bytes)
    if (fixed_bytes >= MAX_DEFAULT_EMBEDDABLE_ICC_BYTES) return std::nullopt;
    const std::size_t total_trc_budget = MAX_DEFAULT_EMBEDDABLE_ICC_BYTES - fixed_bytes;

    // Check if all unique TRCs already fit verbatim; otherwise split budget.
    std::size_t verbatim_total = 0;
    for (const auto& u : unique_trcs) {
        verbatim_total += align4(u.size());
    }

    std::vector<vBytes> compacted_trcs;
    compacted_trcs.reserve(unique_trcs.size());
    if (verbatim_total <= total_trc_budget) {
        for (const auto& u : unique_trcs) {
            compacted_trcs.emplace_back(u.begin(), u.end());
        }
    } else {
        const std::size_t per_unique_budget = (total_trc_budget / unique_trcs.size()) & ~std::size_t{3U};
        for (const auto& u : unique_trcs) {
            const auto compacted = prepare_trc_compact(u, per_unique_budget);
            if (!compacted) return std::nullopt;
            compacted_trcs.push_back(*compacted);
        }
    }

    std::vector<std::pair<Tag4, vBytes>> tags;
    tags.reserve(tag_count);
    tags.emplace_back(TAG_DESC, desc);
    tags.emplace_back(TAG_CPRT, cprt);
    tags.emplace_back(TAG_WTPT, wtpt);
    if (chad) tags.emplace_back(TAG_CHAD, *chad);
    tags.emplace_back(TAG_RXYZ, vBytes(rxyz_opt->begin(), rxyz_opt->begin() + 20));
    tags.emplace_back(TAG_GXYZ, vBytes(gxyz_opt->begin(), gxyz_opt->begin() + 20));
    tags.emplace_back(TAG_BXYZ, vBytes(bxyz_opt->begin(), bxyz_opt->begin() + 20));
    tags.emplace_back(TAG_RTRC, compacted_trcs[unique_index[0]]);
    tags.emplace_back(TAG_GTRC, compacted_trcs[unique_index[1]]);
    tags.emplace_back(TAG_BTRC, compacted_trcs[unique_index[2]]);

    vBytes built = buildIccV4Profile(TAG_RGB, parsed.rendering_intent, pcs_illum, tags);
    if (built.size() > MAX_DEFAULT_EMBEDDABLE_ICC_BYTES) return std::nullopt;
    return built;
}

// Convert D50 Lab to D50 XYZ.
[[nodiscard]] inline std::array<double, 3> labD50ToXyzD50(double L, double a, double b) noexcept {
    constexpr double XN = 0.964202880859375;
    constexpr double YN = 1.0;
    constexpr double ZN = 0.8249053955078125;
    constexpr double DELTA = 6.0 / 29.0;
    constexpr double FACTOR = 3.0 * DELTA * DELTA;
    const auto finv = [](double t) noexcept {
        return t > DELTA ? (t * t * t) : (FACTOR * (t - 4.0 / 29.0));
    };
    const double fy = (L + 16.0) / 116.0;
    const double fx = fy + a / 500.0;
    const double fz = fy - b / 200.0;
    return {XN * finv(fx), YN * finv(fy), ZN * finv(fz)};
}

// Exact inverse of LittleCMS D50-adapted sRGB [rXYZ, gXYZ, bXYZ] matrix.
[[nodiscard]] inline std::array<double, 3> xyzD50ToLinearSrgb(const std::array<double, 3>& xyz) noexcept {
    return {
         3.1342743065 * xyz[0] - 1.6172740170 * xyz[1] - 0.4907348030 * xyz[2],
        -0.9787955743 * xyz[0] + 1.9161615965 * xyz[1] + 0.0334540502 * xyz[2],
         0.0719785513 * xyz[0] - 0.2289898906 * xyz[1] + 1.4057483687 * xyz[2],
    };
}

// Trilinear (3D) or linear (1D) interpolation over an ICC CLUT array.
[[nodiscard]] inline std::array<double, 3> sampleClut(
    std::span<const Byte> clut_data,
    std::size_t in_channels,
    const std::array<std::size_t, 3>& grid,
    bool is_16bit,
    const std::array<double, 3>& in) noexcept {

    const auto read_node = [&](std::size_t idx) noexcept -> std::array<double, 3> {
        std::array<double, 3> out{0.0, 0.0, 0.0};
        if (is_16bit) {
            const std::size_t byte_off = idx * 6;
            for (std::size_t c = 0; c < 3; ++c) {
                out[c] = static_cast<double>(loadBe16At(clut_data, byte_off + c * 2)) / 65535.0;
            }
        } else {
            const std::size_t byte_off = idx * 3;
            for (std::size_t c = 0; c < 3; ++c) {
                out[c] = static_cast<double>(clut_data[byte_off + c]) / 255.0;
            }
        }
        return out;
    };

    if (in_channels == 1) {
        const double pos = clampUnit(in[0]) * static_cast<double>(grid[0] - 1);
        const std::size_t i0 = static_cast<std::size_t>(pos);
        const std::size_t i1 = std::min(i0 + 1, grid[0] - 1);
        const double t = pos - static_cast<double>(i0);
        const auto v0 = read_node(i0);
        const auto v1 = read_node(i1);
        return {
            v0[0] + (v1[0] - v0[0]) * t,
            v0[1] + (v1[1] - v0[1]) * t,
            v0[2] + (v1[2] - v0[2]) * t,
        };
    }

    const double pr = clampUnit(in[0]) * static_cast<double>(grid[0] - 1);
    const double pg = clampUnit(in[1]) * static_cast<double>(grid[1] - 1);
    const double pb = clampUnit(in[2]) * static_cast<double>(grid[2] - 1);
    const std::size_t r0 = static_cast<std::size_t>(pr);
    const std::size_t g0 = static_cast<std::size_t>(pg);
    const std::size_t b0 = static_cast<std::size_t>(pb);
    const std::size_t r1 = std::min(r0 + 1, grid[0] - 1);
    const std::size_t g1 = std::min(g0 + 1, grid[1] - 1);
    const std::size_t b1 = std::min(b0 + 1, grid[2] - 1);
    const double fr = pr - static_cast<double>(r0);
    const double fg = pg - static_cast<double>(g0);
    const double fb = pb - static_cast<double>(b0);

    const std::size_t stride_g = grid[2];
    const std::size_t stride_r = grid[1] * grid[2];
    const auto at = [&](std::size_t ri, std::size_t gi, std::size_t bi) noexcept {
        return read_node(ri * stride_r + gi * stride_g + bi);
    };
    const auto lerp3 = [](const std::array<double, 3>& a, const std::array<double, 3>& b, double t) noexcept {
        return std::array<double, 3>{
            a[0] + (b[0] - a[0]) * t,
            a[1] + (b[1] - a[1]) * t,
            a[2] + (b[2] - a[2]) * t,
        };
    };

    const auto c00 = lerp3(at(r0, g0, b0), at(r0, g0, b1), fb);
    const auto c01 = lerp3(at(r0, g1, b0), at(r0, g1, b1), fb);
    const auto c10 = lerp3(at(r1, g0, b0), at(r1, g0, b1), fb);
    const auto c11 = lerp3(at(r1, g1, b0), at(r1, g1, b1), fb);
    return lerp3(lerp3(c00, c01, fg), lerp3(c10, c11, fg), fr);
}

[[nodiscard]] inline double sampleTable1D(
    std::span<const Byte> table,
    std::size_t entries,
    bool is_16bit,
    double x) noexcept {
    x = clampUnit(x);
    const double pos = x * static_cast<double>(entries - 1);
    const std::size_t i0 = static_cast<std::size_t>(pos);
    const std::size_t i1 = std::min(i0 + 1, entries - 1);
    const double t = pos - static_cast<double>(i0);
    const double v0 = is_16bit
        ? static_cast<double>(loadBe16At(table, i0 * 2)) / 65535.0
        : static_cast<double>(table[i0]) / 255.0;
    const double v1 = is_16bit
        ? static_cast<double>(loadBe16At(table, i1 * 2)) / 65535.0
        : static_cast<double>(table[i1]) / 255.0;
    return clampUnit(v0 + (v1 - v0) * t);
}

// Evaluate mft1 (lut8Type) or mft2 (lut16Type) to D50 XYZ.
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

    const std::size_t in_ch = tag[8];
    const std::size_t out_ch = tag[9];
    const std::size_t grid_n = tag[10];
    if (in_ch != expected_in || out_ch != 3 || grid_n < 2 || grid_n > 65) return false;

    std::size_t in_entries = 256;
    std::size_t out_entries = 256;
    std::size_t cursor = 48;
    if (is_16bit) {
        if (tag.size() < 52) return false;
        in_entries = loadBe16At(tag, 48);
        out_entries = loadBe16At(tag, 50);
        if (in_entries < 2 || in_entries > 4096 || out_entries < 2 || out_entries > 4096) {
            return false;
        }
        cursor = 52;
    }

    const std::size_t elem_bytes = is_16bit ? 2U : 1U;
    const std::size_t in_table_bytes = in_ch * in_entries * elem_bytes;
    const std::size_t clut_nodes = (in_ch == 1) ? grid_n : (grid_n * grid_n * grid_n);
    if (clut_nodes > 256U * 256U * 256U) return false;
    const std::size_t clut_bytes = clut_nodes * out_ch * elem_bytes;
    const std::size_t out_table_bytes = out_ch * out_entries * elem_bytes;
    if (!hasRange(tag, cursor, in_table_bytes) ||
        !hasRange(tag, cursor + in_table_bytes, clut_bytes) ||
        !hasRange(tag, cursor + in_table_bytes + clut_bytes, out_table_bytes)) {
        return false;
    }
    if (validate_only) return true;

    const std::span<const Byte> in_tables = tag.subspan(cursor, in_table_bytes);
    const std::span<const Byte> clut_data = tag.subspan(cursor + in_table_bytes, clut_bytes);
    const std::span<const Byte> out_tables = tag.subspan(cursor + in_table_bytes + clut_bytes, out_table_bytes);

    std::array<double, 3> mapped{0.0, 0.0, 0.0};
    for (std::size_t c = 0; c < in_ch; ++c) {
        mapped[c] = sampleTable1D(
            in_tables.subspan(c * in_entries * elem_bytes, in_entries * elem_bytes),
            in_entries,
            is_16bit,
            in_unit[c]);
    }
    const std::array<std::size_t, 3> grid_dims{grid_n, grid_n, grid_n};
    std::array<double, 3> vals = sampleClut(clut_data, in_ch, grid_dims, is_16bit, mapped);
    for (std::size_t c = 0; c < 3; ++c) {
        vals[c] = sampleTable1D(
            out_tables.subspan(c * out_entries * elem_bytes, out_entries * elem_bytes),
            out_entries,
            is_16bit,
            vals[c]);
    }

    if (pcs == TAG_XYZ) {
        constexpr double XYZ_SCALE = 65535.0 / 32768.0;
        out_xyz = {vals[0] * XYZ_SCALE, vals[1] * XYZ_SCALE, vals[2] * XYZ_SCALE};
    } else if (is_16bit) {
        // ICC v2 lut16Type Lab encoding: 0xFF00 (65280) maps to L*=100, a*/b*=+127.
        constexpr double LAB_V2_SCALE = 65535.0 / 65280.0;
        const double L = vals[0] * LAB_V2_SCALE * 100.0;
        const double a = vals[1] * LAB_V2_SCALE * 255.0 - 128.0;
        const double b = vals[2] * LAB_V2_SCALE * 255.0 - 128.0;
        out_xyz = labD50ToXyzD50(L, a, b);
    } else {
        const double L = vals[0] * 100.0;
        const double a = vals[1] * 255.0 - 128.0;
        const double b = vals[2] * 255.0 - 128.0;
        out_xyz = labD50ToXyzD50(L, a, b);
    }
    return true;
}

struct ParsedMab {
    std::span<const Byte> tag{};
    std::size_t in_ch{0};
    Tag4 pcs{};
    std::array<std::span<const Byte>, 3> a_curves{};
    bool has_a_clut{false};
    std::span<const Byte> clut_data{};
    std::array<std::size_t, 3> clut_grid{0, 0, 0};
    bool clut_16bit{false};
    std::array<std::span<const Byte>, 3> m_curves{};
    bool has_m_matrix{false};
    std::array<double, 12> matrix{};
    std::array<std::span<const Byte>, 3> b_curves{};

    [[nodiscard]] std::array<double, 3> eval(const std::array<double, 3>& in_unit) const noexcept {
        std::array<double, 3> v = in_unit;
        if (has_a_clut) {
            for (std::size_t c = 0; c < in_ch; ++c) {
                v[c] = evalTrcTag(a_curves[c], v[c]);
            }
            v = sampleClut(clut_data, in_ch, clut_grid, clut_16bit, v);
        } else if (in_ch == 1) {
            v = {v[0], v[0], v[0]};
        }
        if (has_m_matrix) {
            for (std::size_t c = 0; c < 3; ++c) {
                v[c] = evalTrcTag(m_curves[c], v[c]);
            }
            const std::array<double, 3> prev = v;
            v[0] = clampUnit(matrix[0] * prev[0] + matrix[1] * prev[1] + matrix[2] * prev[2] + matrix[9]);
            v[1] = clampUnit(matrix[3] * prev[0] + matrix[4] * prev[1] + matrix[5] * prev[2] + matrix[10]);
            v[2] = clampUnit(matrix[6] * prev[0] + matrix[7] * prev[1] + matrix[8] * prev[2] + matrix[11]);
        }
        for (std::size_t c = 0; c < 3; ++c) {
            v[c] = evalTrcTag(b_curves[c], v[c]);
        }
        if (pcs == TAG_XYZ) {
            constexpr double XYZ_SCALE = 65535.0 / 32768.0;
            return {v[0] * XYZ_SCALE, v[1] * XYZ_SCALE, v[2] * XYZ_SCALE};
        }
        return labD50ToXyzD50(v[0] * 100.0, v[1] * 255.0 - 128.0, v[2] * 255.0 - 128.0);
    }
};

[[nodiscard]] inline std::optional<ParsedMab> tryParseMab(
    std::span<const Byte> tag,
    std::size_t expected_in,
    Tag4 pcs) noexcept {

    if (tag.size() < 32 || loadTag4At(tag, 0) != TAG_MAB) return std::nullopt;
    const std::size_t in_ch = tag[8];
    const std::size_t out_ch = tag[9];
    if (in_ch != expected_in || out_ch != 3) return std::nullopt;

    const std::size_t b_off = static_cast<std::size_t>(loadBe32At(tag, 12));
    const std::size_t mat_off = static_cast<std::size_t>(loadBe32At(tag, 16));
    const std::size_t m_off = static_cast<std::size_t>(loadBe32At(tag, 20));
    const std::size_t clut_off = static_cast<std::size_t>(loadBe32At(tag, 24));
    const std::size_t a_off = static_cast<std::size_t>(loadBe32At(tag, 28));

    if (b_off == 0) return std::nullopt;
    if ((a_off != 0) != (clut_off != 0)) return std::nullopt;
    if ((m_off != 0) != (mat_off != 0)) return std::nullopt;

    const auto parse_curves = [&](std::size_t offset, std::size_t count, std::array<std::span<const Byte>, 3>& dst) noexcept -> bool {
        std::size_t cur = offset;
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

    ParsedMab out{};
    out.tag = tag;
    out.in_ch = in_ch;
    out.pcs = pcs;

    if (!parse_curves(b_off, 3, out.b_curves)) return std::nullopt;
    if (a_off != 0) {
        if (!parse_curves(a_off, in_ch, out.a_curves)) return std::nullopt;
        if (!hasRange(tag, clut_off, 20)) return std::nullopt;
        std::size_t total_nodes = 1;
        for (std::size_t c = 0; c < in_ch; ++c) {
            const std::size_t g = tag[clut_off + c];
            if (g < 2 || g > 65) return std::nullopt;
            out.clut_grid[c] = g;
            total_nodes *= g;
        }
        const Byte prec = tag[clut_off + 16];
        if (prec != 1 && prec != 2) return std::nullopt;
        out.clut_16bit = (prec == 2);
        const std::size_t clut_bytes = total_nodes * 3U * prec;
        if (!hasRange(tag, clut_off + 20, clut_bytes)) return std::nullopt;
        out.clut_data = tag.subspan(clut_off + 20, clut_bytes);
        out.has_a_clut = true;
    }
    if (m_off != 0) {
        if (!parse_curves(m_off, 3, out.m_curves)) return std::nullopt;
        if (!hasRange(tag, mat_off, 48)) return std::nullopt;
        for (std::size_t i = 0; i < 12; ++i) {
            out.matrix[i] = loadS15Fixed16At(tag, mat_off + i * 4);
        }
        out.has_m_matrix = true;
    }
    return out;
}

} // namespace detail

// What the output's ICC profile is made of, for the conceal status line. The
// output image is public, so anything kept from the source profile is too.
enum class ResolvedIccSource : std::uint8_t {
    // No usable source profile: the built-in sRGB template (or a fresh sGray
    // profile on a grayscale cover). Nothing from a source profile is kept.
    builtin,
    // The source profile's own bytes (<= 716), descriptive tags included.
    source_verbatim,
    // A fresh compact profile rebuilt from the source profile's colorimetry
    // (matrix/TRC or gray TRC); the source's descriptive tags are replaced.
    source_compacted,
    // Pixels converted to sRGB / sGray and the source profile dropped.
    converted,
};

struct ResolvedCoverIcc {
    // Empty on a 3-component cover means use templates/default_icc_template.bin (sRGB).
    // Otherwise holds a valid 132..716-byte ICC profile to copy into template[0x14..].
    vBytes embeddable_icc{};
    // True when a valid >716-byte LUT / Lab source ICC profile requires pixel conversion
    // to sRGB (3-component) or sGray (1-component).
    bool needs_pixel_conversion{false};
    ResolvedIccSource source{ResolvedIccSource::builtin};
};

[[nodiscard]] inline vBytes makeDefaultGrayIccProfile() {
    using namespace detail;
    std::array<Byte, 12> d50{};
    std::copy_n(WTPT_D50_BYTES.data() + 8, 12, d50.begin());
    std::vector<std::pair<Tag4, vBytes>> tags;
    tags.reserve(4);
    tags.emplace_back(TAG_DESC, makeMlucAsciiTag("sGray"));
    tags.emplace_back(TAG_CPRT, makeMlucAsciiTag("CC0"));
    tags.emplace_back(TAG_WTPT, vBytes(WTPT_D50_BYTES.begin(), WTPT_D50_BYTES.end()));
    tags.emplace_back(TAG_KTRC, vBytes(SRGB_PARA_BYTES.begin(), SRGB_PARA_BYTES.end()));
    return buildIccV4Profile(TAG_GRAY, 0, d50, tags);
}

// Reassembles and validates a JPEG cover's embedded APP2 ICC_PROFILE segments.
// Returns nullopt if absent, incomplete, malformed, oversized (> 1 MiB), or
// mismatched against the JPEG's component count.
[[nodiscard]] inline std::optional<vBytes> extractSourceIccProfile(
    std::span<const Byte> jpg,
    int components) {
    using namespace detail;
    constexpr std::array<Byte, 12> ICC_APP2_ID{
        'I', 'C', 'C', '_', 'P', 'R', 'O', 'F', 'I', 'L', 'E', '\0'
    };

    if ((components != 1 && components != 3) || jpg.size() < 4 || !hasJpegSoi(jpg)) {
        return std::nullopt;
    }

    std::size_t expected_total = 0;
    std::size_t total_bytes = 0;
    std::vector<std::span<const Byte>> chunks;
    std::vector<bool> seen;
    bool chunk_error = false;

    std::size_t pos = 2;
    while (pos + 2 <= jpg.size()) {
        const auto m = nextJpegMarker(jpg, pos);
        if (!m) return std::nullopt;
        if (isSoiOrEoiMarker(m->marker)) return std::nullopt;
        if (m->marker == JPEG_MARKER_STUFFED || markerHasNoLength(m->marker)) {
            pos = m->after_marker;
            continue;
        }
        if (m->marker == JPEG_MARKER_SOS) break;

        const auto end_opt = jpegSegmentEndAt(jpg, m->after_marker);
        if (!end_opt) return std::nullopt;
        const std::size_t payload_off = m->after_marker + 2;
        const std::span<const Byte> payload = jpg.subspan(payload_off, *end_opt - payload_off);
        pos = *end_opt;

        if (m->marker == JPEG_MARKER_APP2 &&
            payload.size() >= 14 &&
            std::ranges::equal(payload.first(ICC_APP2_ID.size()), ICC_APP2_ID)) {
            const std::size_t seq = payload[12];
            const std::size_t total = payload[13];
            if (seq == 0 || total == 0 || seq > total) {
                chunk_error = true;
                continue;
            }
            if (expected_total == 0) {
                expected_total = total;
                chunks.resize(expected_total);
                seen.assign(expected_total, false);
            } else if (total != expected_total) {
                chunk_error = true;
                continue;
            }
            if (seen[seq - 1]) {
                chunk_error = true;
                continue;
            }
            const std::span<const Byte> chunk = payload.subspan(14);
            if (chunk.size() > MAX_SOURCE_ICC_PROFILE_BYTES - total_bytes) {
                chunk_error = true;
                continue;
            }
            seen[seq - 1] = true;
            chunks[seq - 1] = chunk;
            total_bytes += chunk.size();
        }
    }

    if (chunk_error || expected_total == 0 || total_bytes < ICC_HEADER_BYTES + 4) {
        return std::nullopt;
    }
    for (const bool present : seen) {
        if (!present) return std::nullopt;
    }

    vBytes reassembled;
    reassembled.reserve(total_bytes);
    for (const auto& chunk : chunks) {
        reassembled.insert(reassembled.end(), chunk.begin(), chunk.end());
    }

    const auto parsed = parseValidatedIcc(reassembled, components);
    if (!parsed) return std::nullopt;
    reassembled.resize(parsed->raw.size());
    return reassembled;
}

[[nodiscard]] inline ResolvedCoverIcc resolveCoverIccForDefaultMode(
    int components,
    std::span<const Byte> source_icc) {
    using namespace detail;

    if (source_icc.empty()) {
        if (components == 1) {
            return ResolvedCoverIcc{.embeddable_icc = makeDefaultGrayIccProfile(), .needs_pixel_conversion = false};
        }
        return ResolvedCoverIcc{};
    }

    const auto parsed = parseValidatedIcc(source_icc, components);
    if (!parsed) {
        if (components == 1) {
            return ResolvedCoverIcc{.embeddable_icc = makeDefaultGrayIccProfile(), .needs_pixel_conversion = false};
        }
        return ResolvedCoverIcc{};
    }

    // Tier 1: Direct verbatim fit within the 716-byte default container budget.
    if (parsed->raw.size() <= MAX_DEFAULT_EMBEDDABLE_ICC_BYTES) {
        return ResolvedCoverIcc{
            .embeddable_icc = vBytes(parsed->raw.begin(), parsed->raw.end()),
            .needs_pixel_conversion = false,
            .source = ResolvedIccSource::source_verbatim,
        };
    }

    // Tier 2: Compact pure Matrix+TRC or Monochrome Gray+TRC profiles losslessly.
    if (auto compacted = tryCompactMatrixOrGrayIcc(components, *parsed)) {
        return ResolvedCoverIcc{
            .embeddable_icc = std::move(*compacted),
            .needs_pixel_conversion = false,
            .source = ResolvedIccSource::source_compacted,
        };
    }

    // Tier 3: Oversized LUT / Lab profile requires converting cover pixels to
    // sRGB (or sGray) and attaching the default sRGB / sGray ICC profile.
    return ResolvedCoverIcc{
        .embeddable_icc = (components == 1) ? makeDefaultGrayIccProfile() : vBytes{},
        .needs_pixel_conversion = true,
        .source = ResolvedIccSource::converted,
    };
}

// Evaluates a validated >716-byte ICC profile (A2B0/A2B1/A2B2 mft1/mft2/mAB or
// Matrix/Gray TRC) into sRGB (3-component) or sGray (1-component) via a fast
// precomputed LUT.
class IccToDefaultSrgbConverter {
public:
    IccToDefaultSrgbConverter(int components, std::span<const Byte> source_icc)
        : components_(components) {
        using namespace detail;
        const auto parsed_opt = parseValidatedIcc(source_icc, components);
        if (!parsed_opt) {
            throwError("Image Error: Cover image uses an unsupported ICC color profile; convert it to sRGB before concealing.");
        }
        const ParsedIcc& parsed = *parsed_opt;

        // Select A2B tag matching header rendering intent, falling back to A2B0.
        std::optional<std::span<const Byte>> a2b_tag;
        if (parsed.rendering_intent == 1) a2b_tag = parsed.findTag(TAG_A2B1);
        else if (parsed.rendering_intent == 2) a2b_tag = parsed.findTag(TAG_A2B2);
        if (!a2b_tag) a2b_tag = parsed.findTag(TAG_A2B0);
        if (!a2b_tag) a2b_tag = parsed.findTag(TAG_A2B1);
        if (!a2b_tag) a2b_tag = parsed.findTag(TAG_A2B2);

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
                if (!tryParseMft(*a2b_tag, static_cast<std::size_t>(components), parsed.pcs, dummy, {0, 0, 0}, true)) {
                    throwError("Image Error: Cover image uses an unsupported ICC color profile; convert it to sRGB before concealing.");
                }
                mode = Mode::mft;
                mft_tag = *a2b_tag;
            } else if (t == TAG_MAB) {
                mab = tryParseMab(*a2b_tag, static_cast<std::size_t>(components), parsed.pcs);
                if (!mab) {
                    throwError("Image Error: Cover image uses an unsupported ICC color profile; convert it to sRGB before concealing.");
                }
                mode = Mode::mab;
            } else {
                throwError("Image Error: Cover image uses an unsupported ICC color profile; convert it to sRGB before concealing.");
            }
        } else if (parsed.pcs == TAG_XYZ && components == 1) {
            const auto ktrc = parsed.findTag(TAG_KTRC);
            if (!ktrc || !trcTagExactSize(*ktrc)) {
                throwError("Image Error: Cover image uses an unsupported ICC color profile; convert it to sRGB before concealing.");
            }
            trcs[0] = ktrc->first(*trcTagExactSize(*ktrc));
            mode = Mode::gray_trc;
        } else if (parsed.pcs == TAG_XYZ && components == 3) {
            const auto rxyz = parsed.findTag(TAG_RXYZ);
            const auto gxyz = parsed.findTag(TAG_GXYZ);
            const auto bxyz = parsed.findTag(TAG_BXYZ);
            const auto rtrc = parsed.findTag(TAG_RTRC);
            const auto gtrc = parsed.findTag(TAG_GTRC);
            const auto btrc = parsed.findTag(TAG_BTRC);
            if (!rxyz || !gxyz || !bxyz || !rtrc || !gtrc || !btrc ||
                !isValidXyzTag(*rxyz) || !isValidXyzTag(*gxyz) || !isValidXyzTag(*bxyz) ||
                !trcTagExactSize(*rtrc) || !trcTagExactSize(*gtrc) || !trcTagExactSize(*btrc)) {
                throwError("Image Error: Cover image uses an unsupported ICC color profile; convert it to sRGB before concealing.");
            }
            trcs[0] = rtrc->first(*trcTagExactSize(*rtrc));
            trcs[1] = gtrc->first(*trcTagExactSize(*gtrc));
            trcs[2] = btrc->first(*trcTagExactSize(*btrc));
            const std::array<std::span<const Byte>, 3> cols{*rxyz, *gxyz, *bxyz};
            for (std::size_t col = 0; col < 3; ++col) {
                mat[0][col] = loadS15Fixed16At(cols[col], 8);
                mat[1][col] = loadS15Fixed16At(cols[col], 12);
                mat[2][col] = loadS15Fixed16At(cols[col], 16);
            }
            mode = Mode::matrix_rgb;
        } else {
            throwError("Image Error: Cover image uses an unsupported ICC color profile; convert it to sRGB before concealing.");
        }

        const auto eval_to_xyz = [&](const std::array<double, 3>& in_unit) noexcept -> std::array<double, 3> {
            switch (mode) {
                case Mode::mft: {
                    std::array<double, 3> xyz{0.0, 0.0, 0.0};
                    (void)tryParseMft(mft_tag, static_cast<std::size_t>(components_), parsed.pcs, xyz, in_unit, false);
                    return xyz;
                }
                case Mode::mab:
                    return mab->eval(in_unit);
                case Mode::gray_trc: {
                    const double y = evalTrcTag(trcs[0], in_unit[0]);
                    return {0.964202880859375 * y, y, 0.8249053955078125 * y};
                }
                case Mode::matrix_rgb: {
                    const double lr = evalTrcTag(trcs[0], in_unit[0]);
                    const double lg = evalTrcTag(trcs[1], in_unit[1]);
                    const double lb = evalTrcTag(trcs[2], in_unit[2]);
                    return {
                        mat[0][0] * lr + mat[0][1] * lg + mat[0][2] * lb,
                        mat[1][0] * lr + mat[1][1] * lg + mat[1][2] * lb,
                        mat[2][0] * lr + mat[2][1] * lg + mat[2][2] * lb,
                    };
                }
            }
            return {0.0, 0.0, 0.0};
        };

        if (components_ == 1) {
            for (std::size_t i = 0; i < 256; ++i) {
                const auto xyz = eval_to_xyz({static_cast<double>(i) / 255.0, 0.0, 0.0});
                gray_lut_[i] = unitToByte(srgbOetf(xyz[1]));
            }
        } else {
            rgb_lut_.resize(LUT_GRID * LUT_GRID * LUT_GRID);
            for (std::size_t ir = 0; ir < LUT_GRID; ++ir) {
                const double r = static_cast<double>(ir) / static_cast<double>(LUT_GRID - 1);
                for (std::size_t ig = 0; ig < LUT_GRID; ++ig) {
                    const double g = static_cast<double>(ig) / static_cast<double>(LUT_GRID - 1);
                    for (std::size_t ib = 0; ib < LUT_GRID; ++ib) {
                        const double b = static_cast<double>(ib) / static_cast<double>(LUT_GRID - 1);
                        const auto xyz = eval_to_xyz({r, g, b});
                        const auto lin = xyzD50ToLinearSrgb(xyz);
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

    [[nodiscard]] Byte mapGray(Byte gray) const noexcept {
        return gray_lut_[gray];
    }

    [[nodiscard]] std::array<Byte, 3> mapRgb(Byte r, Byte g, Byte b) const noexcept {
        constexpr float SCALE = static_cast<float>(LUT_GRID - 1) / 255.0f;
        const float pr = static_cast<float>(r) * SCALE;
        const float pg = static_cast<float>(g) * SCALE;
        const float pb = static_cast<float>(b) * SCALE;
        const std::size_t r0 = static_cast<std::size_t>(pr);
        const std::size_t g0 = static_cast<std::size_t>(pg);
        const std::size_t b0 = static_cast<std::size_t>(pb);
        const std::size_t r1 = std::min(r0 + 1, LUT_GRID - 1);
        const std::size_t g1 = std::min(g0 + 1, LUT_GRID - 1);
        const std::size_t b1 = std::min(b0 + 1, LUT_GRID - 1);
        const float fr = pr - static_cast<float>(r0);
        const float fg = pg - static_cast<float>(g0);
        const float fb = pb - static_cast<float>(b0);

        const auto at = [&](std::size_t ri, std::size_t gi, std::size_t bi) noexcept -> const std::array<float, 3>& {
            return rgb_lut_[(ri * LUT_GRID + gi) * LUT_GRID + bi];
        };
        const auto lerp = [](const std::array<float, 3>& a, const std::array<float, 3>& b_val, float t) noexcept {
            return std::array<float, 3>{
                a[0] + (b_val[0] - a[0]) * t,
                a[1] + (b_val[1] - a[1]) * t,
                a[2] + (b_val[2] - a[2]) * t,
            };
        };

        const auto c00 = lerp(at(r0, g0, b0), at(r0, g0, b1), fb);
        const auto c01 = lerp(at(r0, g1, b0), at(r0, g1, b1), fb);
        const auto c10 = lerp(at(r1, g0, b0), at(r1, g0, b1), fb);
        const auto c11 = lerp(at(r1, g1, b0), at(r1, g1, b1), fb);
        const auto res = lerp(lerp(c00, c01, fg), lerp(c10, c11, fg), fr);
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
