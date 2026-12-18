#pragma once

// ---------------------------------------------------------------------------
// Require C++23 support including std::print, std::out_ptr and
// std::ranges::fold_left. Clang builds use libstdc++ 14+.
#if defined(__GNUC__) && !defined(__clang__) && __GNUC__ < 14
#  error "jdvrif requires GCC >= 14 (for std::print, std::ranges::fold_left). Please upgrade your compiler."
#elif defined(__clang__) && __clang_major__ < 18
#  error "jdvrif requires Clang >= 18 with libstdc++ 14+. Please upgrade your compiler."
#endif

#include <version>
#if !defined(_GLIBCXX_RELEASE) || _GLIBCXX_RELEASE < 14
#  error "jdvrif requires libstdc++ 14 or newer (libc++ is not supported)."
#endif

#include <sodium.h>

#include <array>
#include <atomic>
#include <cerrno>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <memory>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#include "secret_memory.h"

namespace fs = std::filesystem;

using Byte = std::uint8_t;
using vBytes = std::vector<Byte>;
using vString = std::vector<std::string>;

using Key = std::array<Byte,  crypto_secretstream_xchacha20poly1305_KEYBYTES>;
using Salt = std::array<Byte, crypto_pwhash_SALTBYTES>;
using StreamHeader = std::array<Byte, crypto_secretstream_xchacha20poly1305_HEADERBYTES>;
using CarrierKey128 = std::array<Byte, 16>;

[[nodiscard]] constexpr std::array<Byte, 2> storeBe16(std::uint16_t value) noexcept {
    return {
        static_cast<Byte>((value >> 8U) & 0xFFU),
        static_cast<Byte>(value & 0xFFU),
    };
}

[[nodiscard]] constexpr std::array<Byte, 4> storeBe32(std::uint32_t value) noexcept {
    return {
        static_cast<Byte>((value >> 24U) & 0xFFU),
        static_cast<Byte>((value >> 16U) & 0xFFU),
        static_cast<Byte>((value >> 8U) & 0xFFU),
        static_cast<Byte>(value & 0xFFU),
    };
}

[[nodiscard]] constexpr std::uint16_t loadBe16(std::span<const Byte, 2> bytes) noexcept {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(bytes[0]) << 8U) |
        static_cast<std::uint16_t>(bytes[1]));
}

[[nodiscard]] constexpr std::uint16_t loadBe16At(std::span<const Byte> bytes, std::size_t index) noexcept {
    return loadBe16(std::span<const Byte, 2>(bytes.data() + index, 2));
}

[[nodiscard]] constexpr std::uint32_t loadBe32(std::span<const Byte, 4> bytes) noexcept {
    return (static_cast<std::uint32_t>(bytes[0]) << 24U) |
           (static_cast<std::uint32_t>(bytes[1]) << 16U) |
           (static_cast<std::uint32_t>(bytes[2]) << 8U) |
           static_cast<std::uint32_t>(bytes[3]);
}

// Validation-failure throw helpers, used in place of `if (bad) { throw ...; }`
// blocks throughout. `message` is a constant at every call site, so nothing is
// built unless the failure actually fires. Never pass a std::format() call:
// throwIf's argument is evaluated eagerly, on the success path too.
[[noreturn]] inline void throwError(std::string_view message) {
    throw std::runtime_error(std::string(message));
}

inline void throwIf(bool condition, std::string_view message) {
    if (condition) throwError(message);
}

// Size caps shared by conceal and recover. Recover uses these to refuse staged
// extraction of absurd declared sizes before KEY entry / decrypt.
// Maximum input file size accepted by file_utils and maximum inflated output
// size accepted during recovery.
inline constexpr std::size_t MAX_FILE_SIZE = 3uz * 1024 * 1024 * 1024;
// The finished default-mode image: template, ICC headers, encrypted payload
// and cover.
inline constexpr std::size_t MAX_SIZE_CONCEAL = 2uz * 1024 * 1024 * 1024;
inline constexpr std::size_t MAX_EMBEDDED_CIPHERTEXT_BLUESKY = 2 * 1024 * 1024;
inline constexpr std::size_t REDDIT_UPLOAD_SIZE_LIMIT = 20uz * 1024 * 1024;
inline constexpr std::size_t TWITTER_UPLOAD_SIZE_LIMIT = 5uz * 1024 * 1024;

struct CoverImageLimits {
    std::uint32_t max_dimension;
    std::uint64_t max_pixels;
};

// Default and Bluesky cover preparation is capped at 4096px per side.
// X-Twitter applies the same platform ceiling independently. Reddit accepts
// larger square images, so its explicitly selected conceal/recover carrier may
// use the platform's 8192x8192 limit.
inline constexpr CoverImageLimits DEFAULT_COVER_IMAGE_LIMITS{
    4'096,
    4'096ULL * 4'096ULL,
};
inline constexpr CoverImageLimits REDDIT_COVER_IMAGE_LIMITS{
    8'192,
    8'192ULL * 8'192ULL,
};

// Recovery accepts a bounded amount of transport overhead beyond conceal's
// advertised limits: multi-ICC files include an 18-byte header per segment.
inline constexpr std::size_t MAX_EMBEDDED_SPAN_RECOVERY_DEFAULT =
    MAX_SIZE_CONCEAL + 50uz * 1024 * 1024;

// ---- Wiping secrets ---------------------------------------------------------
//
// Two shapes, both sized by sizeof(T) so an element count can never be mistaken
// for a byte count: SecureBuffer owns a value and zeroes it on destruction;
// WipePodGuard zeroes a value the caller owns, on every exit path. Containers
// whose heap capacity can outgrow their size use wipeContainerCapacity instead.

// A value whose bytes are the whole secret: trivially copyable, and not a
// pointer (zeroing a pointer would leave what it points at intact).
template<typename T>
concept WipeableValue = std::is_trivially_copyable_v<T> && !std::is_pointer_v<T>;

template<WipeableValue T>
inline void wipeValue(T& value) noexcept {
    sodium_memzero(std::addressof(value), sizeof(T));
}

namespace secret_memory_detail {
// What a refused mlock does. Locking keeps a key page out of swap; it is not
// what wipes the key (the guards below zero it on every exit path either way),
// so by default a refusal is reported once and the run goes on. A deployment
// that requires swap protection for key pages sets JDVRIF_STRICT_HARDENING=1
// (see process_hardening.h), and a refusal then stops the process.
inline std::atomic<bool> strict_lock_failures{false};
inline std::atomic<bool> lock_failure_reported{false};

// Reports a refused mlock: a one-time warning, or (strict) an error and an
// immediate exit. The strict exit is std::_Exit because this runs inside
// noexcept constructors of secret holders: nothing has been published at that
// point (staging files have no name, and the KEY and plaintext disappear with
// the process, whose core dumps strict mode has already confirmed are off).
inline void noteLockFailure(int error_number) noexcept {
    if (lock_failure_reported.exchange(true, std::memory_order_acq_rel)) return;
    if (strict_lock_failures.load(std::memory_order_acquire)) {
        (void)std::fprintf(stderr,
            "\nHardening Error: The system refused to lock key memory against swapping "
            "(mlock: %s), and JDVRIF_STRICT_HARDENING=1 requires it. Stopping; nothing was written.\n"
            "Raise RLIMIT_MEMLOCK (ulimit -l) or unset JDVRIF_STRICT_HARDENING.\n\n",
            std::strerror(error_number));
        (void)std::fflush(stderr);
        std::_Exit(EXIT_FAILURE);
    }
    (void)std::fprintf(stderr,
        "Warning: The system refused to lock key memory against swapping (mlock: %s). "
        "Keys are still wiped after use. Set JDVRIF_STRICT_HARDENING=1 to stop instead.\n",
        std::strerror(error_number));
}

inline void lockSecretRange(const void* address, std::size_t length) noexcept {
    if (const int error = lockSecretPages(address, length)) noteLockFailure(error);
}
} // namespace secret_memory_detail

template<WipeableValue T>
struct SecureBuffer {
    T buf{};

    SecureBuffer() noexcept {
        secret_memory_detail::lockSecretRange(std::addressof(buf), sizeof(T));
    }
    ~SecureBuffer() { wipeValue(buf); }

    SecureBuffer(const SecureBuffer&) = delete;
    SecureBuffer& operator=(const SecureBuffer&) = delete;
    SecureBuffer(SecureBuffer&&) = delete;
    SecureBuffer& operator=(SecureBuffer&&) = delete;
};

template<WipeableValue T>
struct WipePodGuard {
    T* p{nullptr};

    explicit WipePodGuard(T& v) noexcept : p(std::addressof(v)) {
        secret_memory_detail::lockSecretRange(p, sizeof(T));
    }
    WipePodGuard(const WipePodGuard&) = delete;
    WipePodGuard& operator=(const WipePodGuard&) = delete;

    ~WipePodGuard() {
        if (p) wipeValue(*p);
    }
};

// Move-only recovery KEY holder. Zeros its storage on wipe/move-from/destruction
// so intermediate stack copies do not outlive the KEY's intended lifetime.
struct RecoveryKey {
    // Holds a KEY (false: default-constructed, moved-from or wiped).
    bool valid{false};
    std::array<Byte, 16> secret{};

    RecoveryKey() = default;

    [[nodiscard]] static RecoveryKey fromSecret(const std::array<Byte, 16>& s) noexcept {
        RecoveryKey recovery_key;
        secret_memory_detail::lockSecretRange(std::addressof(recovery_key), sizeof(recovery_key));
        recovery_key.valid = true;
        recovery_key.secret = s;
        return recovery_key;
    }

    ~RecoveryKey() { wipe(); }

    RecoveryKey(const RecoveryKey&) = delete;
    RecoveryKey& operator=(const RecoveryKey&) = delete;

    RecoveryKey(RecoveryKey&& other) noexcept {
        if (other.valid) {
            secret_memory_detail::lockSecretRange(this, sizeof(*this));
        }
        valid = other.valid;
        secret = other.secret;
        other.wipe();
    }

    RecoveryKey& operator=(RecoveryKey&& other) noexcept {
        if (this != &other) {
            wipe();
            if (other.valid) {
                secret_memory_detail::lockSecretRange(this, sizeof(*this));
            }
            valid = other.valid;
            secret = other.secret;
            other.wipe();
        }
        return *this;
    }

    void wipe() noexcept {
        wipeValue(valid);
        wipeValue(secret);
    }
};

// A resizable contiguous container of wipeable elements (vBytes, std::string).
template<typename Container>
concept WipeableContainer =
    std::ranges::contiguous_range<Container> &&
    WipeableValue<std::ranges::range_value_t<Container>> &&
    requires(Container& c, std::size_t n) {
        { c.capacity() } -> std::convertible_to<std::size_t>;
        c.resize(n);
        c.clear();
        c.shrink_to_fit();
    };

// Zero the full allocation (capacity, not only size) then release. clear()
// alone leaves backspaced KEY characters / residual ciphertext in the heap freelist.
template<WipeableContainer Container>
inline void wipeContainerCapacity(Container& container) noexcept {
    constexpr std::size_t element_size = sizeof(std::ranges::range_value_t<Container>);
    if (const std::size_t cap = container.capacity(); cap > 0) {
#if defined(__SANITIZE_ADDRESS__) || (defined(__has_feature) && __has_feature(address_sanitizer))
        try {
            // Bring capacity into size so ASan container-overflow checks allow wiping [0, cap).
            container.resize(cap);
        } catch (...) {
            if (!container.empty()) sodium_memzero(container.data(), container.size() * element_size);
            container.clear();
            return;
        }
#endif
        sodium_memzero(container.data(), cap * element_size);
    }
    container.clear();
    try {
        // shrink_to_fit is a non-binding request that is permitted to
        // reallocate, and therefore to throw. The wipe above has already run,
        // so failing here only means the (now zeroed) allocation is released
        // later by the destructor -- never a reason to terminate the process.
        container.shrink_to_fit();
    } catch (...) {
    }
    // A std::string that once fit its inline (small-string) buffer and then
    // grew onto the heap still holds those early characters inline: the heap
    // pointer and capacity overwrite only the first bytes. shrink_to_fit has
    // just moved the empty string back into that buffer, so wipe whatever
    // capacity it now reports -- the inline buffer for a string, nothing left
    // for a vector. Within capacity, resize does not allocate.
    if constexpr (!std::is_same_v<Container, vBytes>) {
        if (const std::size_t cap = container.capacity(); cap > 0) {
            try {
                container.resize(cap);
                sodium_memzero(container.data(), cap * element_size);
            } catch (...) {
            }
            container.clear();
        }
    }
}

template<WipeableContainer Container>
struct WipeContainerGuard {
    Container* container{nullptr};

    explicit WipeContainerGuard(Container& c) noexcept : container(&c) {}
    WipeContainerGuard(const WipeContainerGuard&) = delete;
    WipeContainerGuard& operator=(const WipeContainerGuard&) = delete;

    ~WipeContainerGuard() {
        if (container) wipeContainerCapacity(*container);
    }
};

using WipeStringGuard = WipeContainerGuard<std::string>;
using WipeBytesGuard = WipeContainerGuard<vBytes>;

inline constexpr Byte NO_ZLIB_COMPRESSION_ID = 0x58;

enum class Mode : Byte {
    conceal,
    recover,
    capsize
};

enum class Option : Byte {
    None,
    Bluesky,
    Reddit,
    Twitter
};

enum class FileTypeCheck : Byte {
    cover_image = 1,
    embedded_image = 2,
    data_file = 3,
    reddit_cover_image = 4,
    twitter_cover_image = 5
};

