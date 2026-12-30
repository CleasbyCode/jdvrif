#pragma once

#include "signal_utils.h"
#include "worker_team.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <optional>
#include <stdexcept>

namespace carrier_parallel {

namespace detail {

[[nodiscard]] inline std::optional<unsigned> positiveSetting(const char* name, bool list) noexcept {
    const char* text = std::getenv(name);
    if (text == nullptr) return std::nullopt;
    struct ErrnoRestore {
        int saved = errno;
        ~ErrnoRestore() { errno = saved; }
    } const errno_restore;
    std::optional<unsigned> first;
    for (const char* at = text;;) {
        while (std::isspace(static_cast<unsigned char>(*at))) ++at;
        if (*at == '+') ++at;
        if (!std::isdigit(static_cast<unsigned char>(*at))) return std::nullopt;
        char* end = nullptr;
        const unsigned long value = std::strtoul(at, &end, 10);
        if (value == 0) return std::nullopt;
        if (!first) first = static_cast<unsigned>(std::min<unsigned long>(value, UINT_MAX));
        at = end;
        while (std::isspace(static_cast<unsigned char>(*at))) ++at;
        if (*at == '\0') return first;
        if (!list || *at != ',') return std::nullopt;
        ++at;
    }
}

} // namespace detail

[[nodiscard]] inline unsigned threadCount() noexcept {
#ifdef JDVRIF_SERIAL_CARRIERS
    return 1;
#else
    const unsigned cpus = worker_team::availableCpus();
    const unsigned requested = detail::positiveSetting("OMP_NUM_THREADS", true).value_or(cpus);
    const unsigned limit = detail::positiveSetting("OMP_THREAD_LIMIT", false).value_or(UINT_MAX);
    return std::max(1U, std::min({requested, limit, cpus}));
#endif
}

template<class Work>
void forEach(std::int64_t begin, std::int64_t end, std::int64_t chunk, Work&& work) {
    throwIfSignalCancellationRequested();
    if (begin < 0 || chunk <= 0) throw std::logic_error("Internal Error: Invalid parallel loop bounds.");
    if (begin >= end) return;
    const auto chunks = 1 + (end - begin - 1) / chunk;
    const auto threads = std::min<std::int64_t>(static_cast<std::int64_t>(threadCount()), chunks);
    if ((std::numeric_limits<std::int64_t>::max() - end) / chunk < threads) {
        throw std::logic_error("Internal Error: Invalid parallel loop bounds.");
    }
    std::atomic<std::int64_t> next{begin};
    std::atomic<bool> failed{false};
    worker_team::run(static_cast<std::size_t>(threads), failed, [&] {
        while (!failed.load(std::memory_order_relaxed) && pendingSignalCancellation() == 0) {
            const auto first = next.fetch_add(chunk, std::memory_order_relaxed);
            if (first >= end) break;
            const auto last = first + std::min(chunk, end - first);
            for (auto index = first; index < last; ++index) {
                if (failed.load(std::memory_order_relaxed) || pendingSignalCancellation() != 0) break;
                work(index);
            }
        }
    });
    throwIfSignalCancellationRequested();
}

} // namespace carrier_parallel
