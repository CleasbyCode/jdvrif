#pragma once

// Optional local resource ceilings: JDVRIF_MAX_KDF_MEMORY_MIB (Argon2id MiB)
// and JDVRIF_MAX_RECOVERED_BYTES (recovered output bytes). Positive decimal
// integers only; malformed values fail at startup.

#include "common.h"

#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <string>
#include <string_view>

namespace resource_limits {

inline constexpr const char* KDF_MEMORY_SETTING = "JDVRIF_MAX_KDF_MEMORY_MIB";
inline constexpr const char* RECOVERED_BYTES_SETTING = "JDVRIF_MAX_RECOVERED_BYTES";
inline constexpr std::uint64_t MIB = 1024ULL * 1024ULL;

[[nodiscard]] inline std::optional<std::uint64_t> parsePositiveDecimal(std::string_view text) noexcept {
    if (text.empty()) return std::nullopt;
    for (const char c : text) {
        if (c < '0' || c > '9') return std::nullopt;
    }
    std::uint64_t value = 0;
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (ec != std::errc{} || end != text.data() + text.size() || value == 0) return std::nullopt;
    return value;
}

[[nodiscard]] inline std::optional<std::uint64_t> readPositiveSetting(const char* name, std::string_view unit) {
    const char* raw = std::getenv(name);
    if (raw == nullptr || *raw == '\0') return std::nullopt;
    const std::string_view text(raw);
    if (const auto value = parsePositiveDecimal(text)) return value;
    throwError(strCat(
        "Setting Error: ", name, " must be a positive whole number of ", unit, " (got \"",
        text.substr(0, 64), text.size() > 64 ? "..." : "", "\")."));
}

[[nodiscard]] inline std::optional<std::uint64_t> kdfMemoryCeilingBytes() {
    const auto mib = readPositiveSetting(KDF_MEMORY_SETTING, "MiB");
    if (!mib) return std::nullopt;
    return *mib > UINT64_MAX / MIB ? UINT64_MAX : *mib * MIB;
}

struct RecoveredByteLimit {
    std::size_t bytes{MAX_FILE_SIZE};
    bool local{false};
};

[[nodiscard]] inline RecoveredByteLimit recoveredByteLimit() {
    const auto setting = readPositiveSetting(RECOVERED_BYTES_SETTING, "bytes");
    if (!setting || *setting >= MAX_FILE_SIZE) return {};
    return {.bytes = static_cast<std::size_t>(*setting), .local = true};
}

[[noreturn]] inline void throwRecoveredByteLimit(const RecoveredByteLimit& limit) {
    if (limit.local) {
        throwError(strCat(
            "Resource Limit Error: Recovered data exceeds the local limit of ",
            limit.bytes, " bytes set by ", RECOVERED_BYTES_SETTING, ". No output file was created."));
    }
    throwError("File Size Error: Recovered data exceeds the 3 GiB safety limit. No output file was created.");
}

[[nodiscard]] inline std::string describeMemory(std::uint64_t bytes) {
    return bytes % MIB == 0 ? strCat(bytes / MIB, " MiB") : strCat(bytes, " bytes");
}

inline void requireKdfMemoryWithinLocalLimit(std::uint64_t memlimit, std::string_view what) {
    const auto ceiling = kdfMemoryCeilingBytes();
    if (!ceiling || memlimit <= *ceiling) return;
    throwError(strCat(
        "Resource Limit Error: ", what, " needs ", describeMemory(memlimit),
        " of memory, above the local limit of ", describeMemory(*ceiling),
        " set by ", KDF_MEMORY_SETTING, "."));
}

inline void validateEnvironment() {
    (void)kdfMemoryCeilingBytes();
    (void)recoveredByteLimit();
}

} // namespace resource_limits
