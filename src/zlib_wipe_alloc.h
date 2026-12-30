#pragma once

#include <sodium.h>
#include <zlib.h>

#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <limits>

namespace zlib_wipe_alloc {

inline constexpr std::size_t kHeaderSize = alignof(std::max_align_t) > sizeof(std::size_t)
    ? alignof(std::max_align_t) : sizeof(std::size_t);

[[nodiscard]] inline void* allocateBlock(std::size_t bytes) noexcept {
    if (bytes > std::numeric_limits<std::size_t>::max() - kHeaderSize) return nullptr;
    auto* block = static_cast<unsigned char*>(std::malloc(kHeaderSize + bytes));
    if (block == nullptr) return nullptr;
    std::memcpy(block, &bytes, sizeof(bytes));
    return block + kHeaderSize;
}

inline void releaseBlock(void* address) noexcept {
    if (address == nullptr) return;
    auto* block = static_cast<unsigned char*>(address) - kHeaderSize;
    std::size_t bytes = 0;
    std::memcpy(&bytes, block, sizeof(bytes));
    sodium_memzero(block, kHeaderSize + bytes);
    std::free(block);
}

extern "C" inline voidpf jdvrifZlibWipeAllocate(voidpf, uInt items, uInt size) noexcept {
    const std::size_t a = items, b = size;
    if (b != 0 && a > (std::numeric_limits<std::size_t>::max() - kHeaderSize) / b) return Z_NULL;
    return allocateBlock(a * b);
}

extern "C" inline void jdvrifZlibWipeRelease(voidpf, voidpf address) noexcept {
    releaseBlock(address);
}

inline void install(z_stream& stream) noexcept {
    stream.zalloc = &jdvrifZlibWipeAllocate;
    stream.zfree = &jdvrifZlibWipeRelease;
    stream.opaque = Z_NULL;
}

} // namespace zlib_wipe_alloc
