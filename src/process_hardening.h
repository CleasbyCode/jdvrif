#pragma once

#include "carrier_common.h"
#include "common.h"

#include <cstdio>
#include <cstdlib>
#include <string_view>
#include <sys/prctl.h>
#include <sys/resource.h>

// Suppresses core dumps and ptrace attachment (best-effort unless strict).
inline bool disableCoreDumps(bool strict) noexcept {
    const rlimit no_core{0, 0};
    const bool core_ok = setrlimit(RLIMIT_CORE, &no_core) == 0;
    const bool dumpable_ok = prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0;
    if (core_ok && dumpable_ok) return true;

    const char* refused = !core_ok && !dumpable_ok ? "RLIMIT_CORE 0 and PR_SET_DUMPABLE 0"
                        : !core_ok                 ? "RLIMIT_CORE 0"
                                                   : "PR_SET_DUMPABLE 0";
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

[[nodiscard]] inline bool strictRequested() {
    const char* raw = std::getenv(STRICT_SETTING);
    if (raw == nullptr) return false;
    const std::string_view text(raw);
    if (text.empty() || text == "0") return false;
    if (text == "1") return true;
    throwError(strCat("Setting Error: ", STRICT_SETTING, " must be 0 or 1 (got \"", text.substr(0, 64), "\")."));
}

inline void installSecretMemoryLockReporting(bool strict) noexcept {
    secret_memory_detail::strict_lock_failures.store(strict, std::memory_order_release);
    carrier_common::setSecretMemoryLockFailureHandler(&secret_memory_detail::noteLockFailure);
    if (strict) {
        static std::array<Byte, 1> probe{};
        secret_memory_detail::lockSecretRange(probe.data(), probe.size());
    }
}

} // namespace process_hardening
