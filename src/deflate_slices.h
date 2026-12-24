#pragma once

// What the sliced parallel deflate (compression.cpp) and its counterpart on
// recovery (sliced_inflate.cpp) share: the slice size, the zlib framing,
// the thread setting and libdeflate's wiping allocator.

#include "carrier_parallel.h"
#include "worker_team.h"
#include "zlib_wipe_alloc.h"

#include <libdeflate.h>

#include <algorithm>
#include <cstddef>

// Input bytes per independently deflated slice.
inline constexpr std::size_t PARALLEL_SLICE_SIZE = 1024 * 1024;

// RFC 1950 framing around the deflate data.
inline constexpr std::size_t
    ZLIB_HEADER_SIZE  = 2,
    ZLIB_TRAILER_SIZE = 4;

// libdeflate_free_* would release its state, which describes the plaintext,
// unwiped through plain free(), so its allocations go through the same wiping
// blocks as zlib's (zlib_wipe_alloc.h). Its aligned allocator sits on top of
// these and needs nothing beyond malloc's alignment. C linkage: libdeflate.h
// declares the option members inside extern "C".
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

inline constexpr unsigned MAX_DEFLATE_THREADS = 32;

// Caps the sliced deflate's and the sliced inflate's teams, independently of
// the carrier stages' OMP_NUM_THREADS / OMP_THREAD_LIMIT (carrier_parallel.h):
// their throughput per thread and memory per thread (a ring slot of input and
// output, and codec state) differ from the carriers', so one setting should
// not have to serve both. Read the way those are: a positive decimal integer,
// anything else is no setting. The team is the smallest of this setting, the
// CPUs this process may run on and MAX_DEFLATE_THREADS. A setting of 1 takes
// the data off both sliced paths altogether (so does 2, when compressing
// inputs the whole-buffer call can take; see parallelDeflatePays).
inline constexpr const char* DEFLATE_THREADS_SETTING = "JDVRIF_DEFLATE_THREADS";

[[nodiscard]] inline unsigned deflateThreadCount() noexcept {
    const unsigned cpus = std::min(worker_team::availableCpus(), MAX_DEFLATE_THREADS);
    const unsigned requested =
        carrier_parallel::detail::positiveSetting(DEFLATE_THREADS_SETTING, false).value_or(cpus);
    return std::max(1U, std::min(requested, cpus));
}
