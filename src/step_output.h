#pragma once

#include "common.h"

#include <cstddef>
#include <cstdio>
#include <string>
#include <string_view>

inline constexpr std::string_view STEP_DONE = " ✓";
inline constexpr std::string_view STEP_FAILED = " ✗";

inline void beginStep(std::string_view label) {
    writeStdout(label);
    writeStdout("...\n");
    (void)std::fflush(stdout);
}

inline void endStep(std::string_view result) {
    writeStdout(STEP_DONE);
    writeStdout(" ");
    writeStdoutLn(result);
}

inline void failStep(std::string_view result) {
    writeStdout(STEP_FAILED);
    writeStdout(" ");
    writeStdoutLn(result);
    (void)std::fflush(stdout);
}

namespace step_output_detail {
inline constexpr std::size_t KIB = 1024;
inline constexpr std::size_t MIB = KIB * KIB;

[[nodiscard]] constexpr std::size_t roundedTenths(std::size_t bytes, std::size_t unit) noexcept {
    return (bytes / unit) * 10 + ((bytes % unit) * 10 + unit / 2) / unit;
}

[[nodiscard]] inline std::string tenthsText(std::size_t tenths, std::string_view unit) {
    return tenths % 10 == 0
        ? strCat(tenths / 10, unit)
        : strCat(tenths / 10, '.', tenths % 10, unit);
}
} // namespace step_output_detail

[[nodiscard]] inline std::string formatSize(std::size_t bytes) {
    using namespace step_output_detail;
    if (bytes < KIB) return strCat(bytes, bytes == 1 ? " byte" : " bytes");
    if (bytes < MIB) return strCat(bytes / KIB, "KiB");
    return tenthsText(roundedTenths(bytes, MIB), "MiB");
}

[[nodiscard]] inline std::string formatSizePrecise(std::size_t bytes) {
    using namespace step_output_detail;
    if (bytes < KIB) return formatSize(bytes);
    if (bytes < MIB) {
        if (const std::size_t kib_tenths = roundedTenths(bytes, KIB); kib_tenths < KIB * 10) {
            return tenthsText(kib_tenths, "KiB");
        }
    }
    return tenthsText(roundedTenths(bytes, MIB), "MiB");
}
