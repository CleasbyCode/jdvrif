#pragma once

// Optional local resource ceilings for unattended / batch use.
//
// jdvrif already bounds what an image may demand: recorded Argon2id costs are
// range-checked (at most 512 MiB and 16 passes) before any derivation, and
// recovery stops writing at 3 GiB. Those are format limits, sized for the
// largest file jdvrif itself can make. A batch host may want tighter ones, so
// two environment settings lower them for this process:
//
//   JDVRIF_MAX_KDF_MEMORY_MIB   Argon2id memory ceiling, in MiB, for every key
//                               derivation this run performs (the recorded
//                               stream key costs on recovery, the pinned
//                               64 MiB carrier key, and the costs conceal
//                               records). An image whose recorded memory cost
//                               is higher is refused before the KEY prompt.
//   JDVRIF_MAX_RECOVERED_BYTES  Recovered-output ceiling, in bytes, applied
//                               to the running output total of raw and
//                               compressed payloads alike. Crossing it stops
//                               recovery; nothing is published.
//
// Both accept a positive decimal integer. Unset or empty means no local
// ceiling (the format limits still apply); values above the format limits
// change nothing. Anything else -- zero, a sign, a suffix, trailing text,
// overflow -- is refused at startup rather than ignored, so a typo cannot
// silently remove a limit a deployment relies on.
//
// These are separate per-stage limits, not a measured peak: Argon2id memory,
// codec buffers and staging files add up differently on each path. Run
// concurrent jobs under an external cap (xargs -P, a job queue, a cgroup
// memory limit) sized for the number of jobs times the per-job ceiling.

#include "common.h"

#include <cerrno>
#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <format>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace resource_limits {

inline constexpr const char* KDF_MEMORY_SETTING = "JDVRIF_MAX_KDF_MEMORY_MIB";
inline constexpr const char* RECOVERED_BYTES_SETTING = "JDVRIF_MAX_RECOVERED_BYTES";

inline constexpr std::uint64_t MIB = 1024ULL * 1024ULL;

// A positive decimal integer and nothing else; nullopt otherwise (including
// zero and values that do not fit 64 bits).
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

// Unset or empty: nullopt. Malformed: throws, naming the setting.
[[nodiscard]] inline std::optional<std::uint64_t> readPositiveSetting(const char* name, std::string_view unit) {
    const char* raw = std::getenv(name);
    if (raw == nullptr || *raw == '\0') return std::nullopt;
    const std::string_view text(raw);
    const auto value = parsePositiveDecimal(text);
    if (!value) {
        throw std::runtime_error(std::format(
            "Setting Error: {} must be a positive whole number of {} (got \"{}\").",
            name, unit, text.size() > 64 ? std::string(text.substr(0, 64)) + "..." : std::string(text)));
    }
    return value;
}

// Local Argon2id memory ceiling in bytes, if one is set.
[[nodiscard]] inline std::optional<std::uint64_t> kdfMemoryCeilingBytes() {
    const auto mib = readPositiveSetting(KDF_MEMORY_SETTING, "MiB");
    if (!mib) return std::nullopt;
    return *mib > UINT64_MAX / MIB ? UINT64_MAX : *mib * MIB;
}

struct RecoveredByteLimit {
    std::size_t bytes{MAX_FILE_SIZE};
    // True when JDVRIF_MAX_RECOVERED_BYTES lowered the format limit.
    bool local{false};
};

[[nodiscard]] inline RecoveredByteLimit recoveredByteLimit() {
    const auto setting = readPositiveSetting(RECOVERED_BYTES_SETTING, "bytes");
    if (!setting || *setting >= MAX_FILE_SIZE) return {};
    return RecoveredByteLimit{.bytes = static_cast<std::size_t>(*setting), .local = true};
}

[[noreturn]] inline void throwRecoveredByteLimit(const RecoveredByteLimit& limit) {
    if (limit.local) {
        throw std::runtime_error(std::format(
            "Resource Limit Error: Recovered data exceeds the local limit of {} bytes set by {}. "
            "No output file was created.",
            limit.bytes, RECOVERED_BYTES_SETTING));
    }
    throw std::runtime_error("File Size Error: Recovered data exceeds the 3 GiB safety limit. No output file was created.");
}

// "64 MiB", or the exact byte count when it is not a whole number of MiB.
[[nodiscard]] inline std::string describeMemory(std::uint64_t bytes) {
    if (bytes % MIB == 0) return std::format("{} MiB", bytes / MIB);
    return std::format("{} bytes", bytes);
}

// Throws when `memlimit` exceeds the local ceiling. `what` names the
// derivation ("This image's key derivation", ...).
inline void requireKdfMemoryWithinLocalLimit(std::uint64_t memlimit, std::string_view what) {
    const auto ceiling = kdfMemoryCeilingBytes();
    if (!ceiling || memlimit <= *ceiling) return;
    throw std::runtime_error(std::format(
        "Resource Limit Error: {} needs {} of memory, above the local limit of {} set by {}.",
        what, describeMemory(memlimit), describeMemory(*ceiling), KDF_MEMORY_SETTING));
}

// Reads every setting once so a malformed value stops the run before any work.
inline void validateEnvironment() {
    (void)kdfMemoryCeilingBytes();
    (void)recoveredByteLimit();
}

} // namespace resource_limits
