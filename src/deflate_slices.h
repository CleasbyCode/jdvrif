#pragma once

#include "carrier_parallel.h"
#include "worker_team.h"
#include "zlib_wipe_alloc.h"

#include <libdeflate.h>

#include <algorithm>
#include <cstddef>

inline constexpr std::size_t PARALLEL_SLICE_SIZE = 1024 * 1024;
inline constexpr std::size_t ZLIB_HEADER_SIZE = 2;
inline constexpr std::size_t ZLIB_TRAILER_SIZE = 4;
inline constexpr unsigned MAX_DEFLATE_THREADS = 32;
inline constexpr const char* DEFLATE_THREADS_SETTING = "JDVRIF_DEFLATE_THREADS";

extern "C" inline void* jdvrifLibdeflateWipeAllocate(std::size_t bytes) noexcept {
    return zlib_wipe_alloc::allocateBlock(bytes);
}

extern "C" inline void jdvrifLibdeflateWipeRelease(void* address) noexcept {
    zlib_wipe_alloc::releaseBlock(address);
}

[[nodiscard]] inline libdeflate_options wipingLibdeflateOptions() noexcept {
    libdeflate_options options{};
    options.sizeof_options = sizeof(options);
    options.malloc_func = jdvrifLibdeflateWipeAllocate;
    options.free_func = jdvrifLibdeflateWipeRelease;
    return options;
}

[[nodiscard]] inline unsigned deflateThreadCount() noexcept {
    const unsigned cpus = std::min(worker_team::availableCpus(), MAX_DEFLATE_THREADS);
    const unsigned requested =
        carrier_parallel::detail::positiveSetting(DEFLATE_THREADS_SETTING, false).value_or(cpus);
    return std::max(1U, std::min(requested, cpus));
}
