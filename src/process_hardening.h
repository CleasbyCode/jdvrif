#pragma once

#include "carrier_common.h"
#include "common.h"

#include <cstdio>
#include <cstdlib>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/prctl.h>
#include <sys/resource.h>

// Keeps the process's memory -- the KEY, derived keys and decrypted data --
// out of core dumps, and stops other processes running as the same user from
// attaching to it with ptrace or reading /proc/<pid>/mem. Both settings are
// per-process and end when it exits. RLIMIT_CORE alone is not enough, because
// a core_pattern pipe handler (systemd-coredump, apport) ignores it;
// PR_SET_DUMPABLE 0 suppresses those as well. The process can still reach its
// own /proc/self/fd entries, which the staging files rely on.
//
// Best effort by default: if either call is refused (a seccomp filter, say),
// a warning goes to stderr and the program carries on rather than refusing to
// run. With JDVRIF_STRICT_HARDENING=1 the run stops instead (see main.cpp).
// This does not keep memory out of swap, nor out of reach of root.
//
// Returns false when either call was refused; `strict` only changes the
// wording (the caller decides whether to stop).
inline bool disableCoreDumps(bool strict) noexcept {
    const rlimit no_core{0, 0};
    const bool core_ok = setrlimit(RLIMIT_CORE, &no_core) == 0;
    const bool dumpable_ok = prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0;
    if (core_ok && dumpable_ok) return true;

    const char* refused = !core_ok && !dumpable_ok ? "RLIMIT_CORE 0 and PR_SET_DUMPABLE 0"
                        : !core_ok                 ? "RLIMIT_CORE 0"
                                                   : "PR_SET_DUMPABLE 0";
    // fprintf, not std::print: this must not throw.
    if (strict) {
        (void)std::fprintf(stderr,
            "\nHardening Error: The system refused %s, so core dumps or other processes may "
            "expose this run's memory, and JDVRIF_STRICT_HARDENING=1 requires both. Stopping.\n\n",
            refused);
    } else {
        (void)std::fprintf(stderr,
            "Warning: The system refused %s, so core dumps or other processes may "
            "expose this run's memory. Continuing anyway.\n", refused);
    }
    return false;
}

namespace process_hardening {

inline constexpr const char* STRICT_SETTING = "JDVRIF_STRICT_HARDENING";

// JDVRIF_STRICT_HARDENING: unset, empty or "0" = best effort (warn once and
// continue); "1" = stop when core dumps cannot be disabled or a key page
// cannot be locked. Anything else is refused rather than read as either, so a
// typo cannot quietly turn strict mode off.
[[nodiscard]] inline bool strictRequested() {
    const char* raw = std::getenv(STRICT_SETTING);
    if (raw == nullptr) return false;
    const std::string_view text(raw);
    if (text.empty() || text == "0") return false;
    if (text == "1") return true;
    throw std::runtime_error(std::string("Setting Error: ") + STRICT_SETTING +
        " must be 0 or 1 (got \"" + std::string(text.substr(0, 64)) + "\").");
}

// Routes refused key-page locks (common.h and carrier_common.h) to the shared
// one-time warning, or to a stop under strict mode. Under strict mode, also
// locks one page up front, so a host that refuses mlock outright stops here,
// before any input is read or a KEY is asked for.
inline void installSecretMemoryLockReporting(bool strict) noexcept {
    secret_memory_detail::strict_lock_failures.store(strict, std::memory_order_release);
    carrier_common::setSecretMemoryLockFailureHandler(&secret_memory_detail::noteLockFailure);
    if (strict) {
        static std::array<Byte, 1> probe{};
        secret_memory_detail::lockSecretRange(probe.data(), probe.size());
    }
}

} // namespace process_hardening
