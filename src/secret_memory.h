#pragma once

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <limits>

#if defined(__unix__) || defined(__APPLE__)
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace secret_memory_detail {

// Pages stay locked for the mapping's lifetime. Unlocking an individual
// stack object could unpin another secret sharing the same page.
// Return errno to let the CLI and standalone carriers apply their own policy.
[[nodiscard]] inline int lockSecretPages(const void* address, std::size_t length) noexcept {
#if defined(__unix__) || defined(__APPLE__)
    if (address == nullptr || length == 0) return 0;
    static const std::size_t page_size = []() noexcept -> std::size_t {
        const long queried = ::sysconf(_SC_PAGESIZE);
        return queried > 0 ? static_cast<std::size_t>(queried) : std::size_t{4096};
    }();
    const auto start = reinterpret_cast<std::uintptr_t>(address);
    const std::uintptr_t page_base = start - (start % page_size);
    const std::size_t offset_in_page = static_cast<std::size_t>(start - page_base);
    if (length > std::numeric_limits<std::size_t>::max() - offset_in_page) return EOVERFLOW;
    const std::size_t span = offset_in_page + length;
    const std::size_t remainder = span % page_size;
    const std::size_t padding = remainder == 0 ? 0 : page_size - remainder;
    if (span > std::numeric_limits<std::size_t>::max() - padding) return EOVERFLOW;
    const std::size_t lock_bytes = span + padding;

    thread_local std::array<std::uintptr_t, 4> cached_pages{};
    thread_local std::size_t next_slot = 0;
    if (lock_bytes == page_size) {
        for (const std::uintptr_t cached : cached_pages) {
            if (cached == page_base) return 0;
        }
    }
    if (::mlock(reinterpret_cast<const void*>(page_base), lock_bytes) != 0) {
        return errno;
    }
    if (lock_bytes == page_size) {
        cached_pages[next_slot] = page_base;
        next_slot = (next_slot + 1U) % cached_pages.size();
    }
#else
    (void)address;
    (void)length;
#endif
    return 0;
}

} // namespace secret_memory_detail
