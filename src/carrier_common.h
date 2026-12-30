#pragma once

// Shared carrier helpers (Reddit C3, X-Twitter J-UNIWARD/STC, JPEG quality gate).
// Standard-library-only header; keep byte-identical across C++, web, and Rust FFI.

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <vector>

using CarrierKey128 = std::array<std::uint8_t, 16>;
using AwaitCarrierKey = std::function<const CarrierKey128&()>;

namespace carrier_common {

inline constexpr std::uint32_t MIN_COVER_DIMENSION = 400;

inline void wipeMemory(void* data, std::size_t size) noexcept {
    if (data == nullptr || size == 0) return;
#if defined(__GNUC__) || defined(__clang__)
    std::memset(data, 0, size);
    __asm__ __volatile__("" : : "r"(data) : "memory");
#else
    static void* (*const volatile memset_function)(void*, int, std::size_t) = std::memset;
    memset_function(data, 0, size);
#endif
}

void lockSecretMemory(const void* address, std::size_t length) noexcept;
using SecretMemoryLockFailureHandler = void (*)(int error_number) noexcept;
void setSecretMemoryLockFailureHandler(SecretMemoryLockFailureHandler handler) noexcept;

template <typename T>
struct WipingAllocator {
    using value_type = T;
    WipingAllocator() noexcept = default;
    template <typename U>
    WipingAllocator(const WipingAllocator<U>&) noexcept {}

    [[nodiscard]] T* allocate(std::size_t count) { return std::allocator<T>{}.allocate(count); }
    void deallocate(T* pointer, std::size_t count) noexcept {
        wipeMemory(pointer, count * sizeof(T));
        std::allocator<T>{}.deallocate(pointer, count);
    }
    template <typename U>
    bool operator==(const WipingAllocator<U>&) const noexcept { return true; }
};

template <typename T>
using WipedVector = std::vector<T, WipingAllocator<T>>;

template <typename T, typename BaseAlloc = std::allocator<T>>
struct DefaultInitAllocator : BaseAlloc {
    using value_type = T;
    using BaseAlloc::BaseAlloc;

    template <typename U>
    struct rebind {
        using other = DefaultInitAllocator<U, typename std::allocator_traits<BaseAlloc>::template rebind_alloc<U>>;
    };

    template <typename U>
    void construct(U* pointer) noexcept(std::is_nothrow_default_constructible_v<U>) {
        ::new (static_cast<void*>(pointer)) U;
    }
};

template <typename T>
using DefaultInitVector = std::vector<T, DefaultInitAllocator<T>>;

template <typename T>
using DefaultInitWipedVector = std::vector<T, DefaultInitAllocator<T, WipingAllocator<T>>>;

template <typename T, typename Allocator>
void wipeAndRelease(std::vector<T, Allocator>& vector) noexcept {
    static_assert(std::is_trivially_copyable_v<T> && std::is_nothrow_default_constructible_v<T>);
    if constexpr (std::is_same_v<Allocator, WipingAllocator<T>> ||
                  std::is_same_v<Allocator, DefaultInitAllocator<T, WipingAllocator<T>>>) {
        std::vector<T, Allocator>{}.swap(vector);
    } else {
#if defined(__SANITIZE_ADDRESS__) || (defined(__has_feature) && __has_feature(address_sanitizer))
        vector.resize(vector.capacity());
        wipeMemory(vector.data(), vector.size() * sizeof(T));
#else
        if (const std::size_t cap = vector.capacity(); cap > 0) wipeMemory(vector.data(), cap * sizeof(T));
#endif
        vector.clear();
        std::vector<T, Allocator>{}.swap(vector);
    }
}

template <typename Vector>
class WipeOnExit {
public:
    explicit WipeOnExit(Vector& vector) noexcept : vector_(vector) {}
    WipeOnExit(const WipeOnExit&) = delete;
    WipeOnExit& operator=(const WipeOnExit&) = delete;
    ~WipeOnExit() { wipeAndRelease(vector_); }
private:
    Vector& vector_;
};

template <typename Vector>
class WipeOnThrow {
public:
    explicit WipeOnThrow(Vector& vector) noexcept
        : vector_(vector), exceptions_(std::uncaught_exceptions()) {}
    WipeOnThrow(const WipeOnThrow&) = delete;
    WipeOnThrow& operator=(const WipeOnThrow&) = delete;
    ~WipeOnThrow() { if (std::uncaught_exceptions() > exceptions_) wipeAndRelease(vector_); }
private:
    Vector& vector_;
    int exceptions_;
};

[[nodiscard]] constexpr std::uint64_t mix64(std::uint64_t value) noexcept {
    value += 0x9e3779b97f4a7c15ULL;
    value = (value ^ (value >> 30U)) * 0xbf58476d1ce4e5b9ULL;
    value = (value ^ (value >> 27U)) * 0x94d049bb133111ebULL;
    return value ^ (value >> 31U);
}

// Granlund-Montgomery exact unsigned 32-bit division for divisors in [1, 2^31].
struct FastU32Divisor {
    std::uint64_t multiplier_low{0};
    unsigned int shift{0};

    constexpr FastU32Divisor() noexcept = default;
    explicit constexpr FastU32Divisor(std::uint32_t divisor) noexcept {
        if (divisor <= 1U) return;
        shift = static_cast<unsigned int>(std::bit_width(divisor - 1U));
        if ((divisor & (divisor - 1U)) != 0U) {
            multiplier_low = ((std::uint64_t{1} << (32U + shift)) / divisor) + 1U - (std::uint64_t{1} << 32U);
        }
    }

    [[nodiscard]] constexpr std::uint32_t divide(std::uint32_t value) const noexcept {
        const std::uint64_t n = value;
        return static_cast<std::uint32_t>((n + ((n * multiplier_low) >> 32U)) >> shift);
    }
};

namespace detail {

[[nodiscard]] constexpr std::uint64_t loadLe64(const std::uint8_t* bytes, std::size_t count) noexcept {
    std::uint64_t value = 0;
    for (std::size_t byte = 0; byte < count; ++byte) {
        value |= static_cast<std::uint64_t>(bytes[byte]) << (byte * 8U);
    }
    return value;
}

struct SipState {
    std::uint64_t v0, v1, v2, v3;
    constexpr SipState(std::uint64_t k0, std::uint64_t k1) noexcept
        : v0(k0 ^ 0x736f6d6570736575ULL), v1(k1 ^ 0x646f72616e646f6dULL),
          v2(k0 ^ 0x6c7967656e657261ULL), v3(k1 ^ 0x7465646279746573ULL) {}

    constexpr void round() noexcept {
        v0 += v1; v1 = std::rotl(v1, 13); v1 ^= v0; v0 = std::rotl(v0, 32);
        v2 += v3; v3 = std::rotl(v3, 16); v3 ^= v2;
        v0 += v3; v3 = std::rotl(v3, 21); v3 ^= v0;
        v2 += v1; v1 = std::rotl(v1, 17); v1 ^= v2; v2 = std::rotl(v2, 32);
    }
    constexpr void compress(std::uint64_t word) noexcept {
        v3 ^= word; round(); round(); v0 ^= word;
    }
    [[nodiscard]] constexpr std::uint64_t finish() noexcept {
        v2 ^= 0xffU; round(); round(); round(); round();
        return v0 ^ v1 ^ v2 ^ v3;
    }
};

[[nodiscard]] constexpr std::uint64_t siphash24Words(
    std::uint64_t k0, std::uint64_t k1, std::uint64_t m0, std::uint64_t m1) noexcept {
    SipState state(k0, k1);
    state.compress(m0);
    state.compress(m1);
    state.compress(std::uint64_t{16} << 56U);
    return state.finish();
}

} // namespace detail

class CarrierPrf {
public:
    [[nodiscard]] static CarrierPrf keyed(const CarrierKey128& key) noexcept { return CarrierPrf(key); }
    CarrierPrf(const CarrierPrf&) = delete;
    CarrierPrf& operator=(const CarrierPrf&) = delete;
    CarrierPrf(CarrierPrf&&) = delete;
    CarrierPrf& operator=(CarrierPrf&&) = delete;
    ~CarrierPrf() {
        wipeMemory(&k0_, sizeof(k0_));
        wipeMemory(&k1_, sizeof(k1_));
    }

    [[nodiscard]] std::uint64_t operator()(std::uint64_t domain, std::uint64_t x) const noexcept {
        return detail::siphash24Words(k0_, k1_, domain, x);
    }

private:
    explicit CarrierPrf(const CarrierKey128& key) noexcept {
        lockSecretMemory(this, sizeof(*this));
        k0_ = detail::loadLe64(key.data(), 8);
        k1_ = detail::loadLe64(key.data() + 8, 8);
    }
    std::uint64_t k0_{0}, k1_{0};
};

class KeyedIndexStream {
public:
    KeyedIndexStream(const CarrierPrf& prf, std::uint64_t domain) noexcept : prf_(prf), domain_(domain) {}
    KeyedIndexStream(const KeyedIndexStream&) = delete;
    KeyedIndexStream& operator=(const KeyedIndexStream&) = delete;

    [[nodiscard]] std::uint64_t below(std::uint64_t bound) noexcept {
        for (;;) {
            const std::uint64_t word = prf_(domain_, counter_++);
            if (word >= bound || word >= (0U - bound) % bound) return word % bound;
        }
    }

private:
    const CarrierPrf& prf_;
    std::uint64_t domain_;
    std::uint64_t counter_{0};
};

// Lazy keyed Fisher-Yates prefix: sparse open-addressed table while short,
// dense prefetched swap array past size / kSparseDivisor.
class KeyedIndexPrefix {
public:
    KeyedIndexPrefix(std::uint64_t size, const CarrierPrf& prf, std::uint64_t domain);
    KeyedIndexPrefix(const KeyedIndexPrefix&) = delete;
    KeyedIndexPrefix& operator=(const KeyedIndexPrefix&) = delete;

    template <typename Poll>
    void extendTo(std::size_t count, Poll&& poll) {
        const std::size_t target = static_cast<std::size_t>(std::min<std::uint64_t>(count, size_));
        if (target <= visible_) return;
        if (!dense_ && target > size_ / kSparseDivisor) materialise();
        const std::size_t swaps = std::min<std::size_t>(target, static_cast<std::size_t>(size_ == 0 ? 0 : size_ - 1));
        constexpr std::size_t kPollMask = (std::size_t{1} << 20U) - 1U;
        if (dense_) {
            std::array<std::size_t, kDrawBatch> others;
            const struct WipeBatch {
                std::array<std::size_t, kDrawBatch>& batch;
                ~WipeBatch() { wipeMemory(batch.data(), sizeof(batch)); }
            } others_wipe{others};
            while (fixed_ < swaps) {
                if ((fixed_ & kPollMask) == 0) poll();
                const std::size_t batch = std::min({kDrawBatch, swaps - fixed_, kPollMask + 1U - (fixed_ & kPollMask)});
                for (std::size_t ahead = 0; ahead < batch; ++ahead) {
                    const std::size_t position = fixed_ + ahead;
                    others[ahead] = position + static_cast<std::size_t>(draws_.below(size_ - position));
                    __builtin_prefetch(&items_[others[ahead]], 1);
                }
                for (std::size_t ahead = 0; ahead < batch; ++ahead) std::swap(items_[fixed_ + ahead], items_[others[ahead]]);
                fixed_ += batch;
            }
        } else {
            for (; fixed_ < swaps; ++fixed_) {
                if ((fixed_ & kPollMask) == 0) poll();
                const std::size_t other = fixed_ + static_cast<std::size_t>(draws_.below(size_ - fixed_));
                const std::uint32_t here = valueAt(fixed_);
                items_.push_back(valueAt(other));
                if (other != fixed_) store(static_cast<std::uint32_t>(other), here);
            }
        }
        visible_ = target;
    }

    [[nodiscard]] std::span<const std::uint32_t> prefix() const noexcept {
        return std::span<const std::uint32_t>(items_).first(visible_);
    }

private:
    static constexpr std::uint64_t kSparseDivisor = 16;
    static constexpr std::size_t kDrawBatch = 32;
    static constexpr std::uint32_t kEmpty = std::numeric_limits<std::uint32_t>::max();
    struct Slot { std::uint32_t index, value; };

    [[nodiscard]] std::size_t home(std::uint32_t index) const noexcept {
        return static_cast<std::size_t>((static_cast<std::uint64_t>(index) * 0x9e3779b97f4a7c15ULL) >> shift_);
    }
    [[nodiscard]] std::uint32_t valueAt(std::size_t position) const noexcept {
        const auto index = static_cast<std::uint32_t>(position);
        if (table_.empty()) return index;
        const std::size_t mask = table_.size() - 1U;
        for (std::size_t slot = home(index);; slot = (slot + 1U) & mask) {
            if (table_[slot].index == index) return table_[slot].value;
            if (table_[slot].index == kEmpty) return index;
        }
    }

    void store(std::uint32_t index, std::uint32_t value);
    void grow();
    void materialise();

    std::uint64_t size_;
    KeyedIndexStream draws_;
    DefaultInitWipedVector<std::uint32_t> items_;
    WipedVector<Slot> table_;
    std::size_t used_{0};
    unsigned int shift_{64};
    std::size_t fixed_{0}, visible_{0};
    bool dense_{false};
};

[[nodiscard]] constexpr std::uint32_t loadLe32(const std::uint8_t* bytes) noexcept {
    return static_cast<std::uint32_t>(bytes[0]) |
           (static_cast<std::uint32_t>(bytes[1]) << 8U) |
           (static_cast<std::uint32_t>(bytes[2]) << 16U) |
           (static_cast<std::uint32_t>(bytes[3]) << 24U);
}

[[nodiscard]] constexpr std::array<std::uint8_t, 4> storeLe32(std::uint32_t value) noexcept {
    return {
        static_cast<std::uint8_t>(value & 0xffU),
        static_cast<std::uint8_t>((value >> 8U) & 0xffU),
        static_cast<std::uint8_t>((value >> 16U) & 0xffU),
        static_cast<std::uint8_t>((value >> 24U) & 0xffU),
    };
}

[[nodiscard]] std::uint32_t crc32(std::span<const std::uint8_t> data) noexcept;

inline void appendU32Le(std::vector<std::uint8_t>& output, std::uint32_t value) {
    const auto bytes = storeLe32(value);
    output.insert(output.end(), bytes.begin(), bytes.end());
}

[[nodiscard]] inline std::uint32_t readU32Le(std::span<const std::uint8_t> input, std::size_t offset) {
    return loadLe32(input.subspan(offset, 4).data());
}

using QuantizationTable = std::array<unsigned int, 64>;

inline constexpr QuantizationTable STD_LUMA_Q50{
    16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55,
    14, 13, 16, 24, 40, 57, 69, 56, 14, 17, 22, 29, 51, 87, 80, 62,
    18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113, 92,
    49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99
};

inline constexpr QuantizationTable STD_CHROMA_Q50{
    17, 18, 24, 47, 99, 99, 99, 99, 18, 21, 26, 66, 99, 99, 99, 99,
    24, 26, 56, 99, 99, 99, 99, 99, 47, 66, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99
};

[[nodiscard]] constexpr QuantizationTable scaledQuantTable(const QuantizationTable& base, int quality) noexcept {
    quality = std::clamp(quality, 1, 100);
    const int scale = quality < 50 ? 5000 / quality : 200 - quality * 2;
    QuantizationTable result{};
    for (std::size_t i = 0; i < base.size(); ++i) {
        result[i] = static_cast<unsigned int>(std::clamp((static_cast<int>(base[i]) * scale + 50) / 100, 1, 255));
    }
    return result;
}

inline constexpr auto STD_LUMA_QUALITY_SUMS = [] {
    std::array<std::uint64_t, 101> sums{};
    for (int q = 1; q <= 100; ++q) {
        sums[static_cast<std::size_t>(q)] = std::ranges::fold_left(
            scaledQuantTable(STD_LUMA_Q50, q), std::uint64_t{0}, std::plus{});
    }
    return sums;
}();

[[nodiscard]] constexpr int estimateQualityFromLumaSum(std::uint64_t table_sum) noexcept {
    int best_quality = 1;
    std::uint64_t best_distance = std::numeric_limits<std::uint64_t>::max();
    for (int q = 1; q <= 100; ++q) {
        const std::uint64_t expected = STD_LUMA_QUALITY_SUMS[static_cast<std::size_t>(q)];
        const std::uint64_t dist = table_sum > expected ? table_sum - expected : expected - table_sum;
        if (dist < best_distance) {
            best_distance = dist;
            best_quality = q;
        }
    }
    return best_quality;
}

[[noreturn]] void fail(std::string_view message);
[[noreturn]] void failPrefixed(std::string_view prefix, std::string_view message);
[[noreturn]] void failNamed(std::string_view prefix, std::string_view name, std::string_view suffix);

inline constexpr std::size_t CARRIER_HEADER_BYTES = 24;

struct CarrierHeaderFormat {
    std::string_view name;
    std::array<std::uint8_t, 8> magic;
    std::array<std::uint8_t, 4> parameters;
};

struct CarrierHeader {
    std::uint32_t payload_size{0};
    std::uint32_t payload_crc{0};
};

[[nodiscard]] std::vector<std::uint8_t> makeCarrierHeader(
    const CarrierHeaderFormat& format, std::uint32_t payload_size, std::uint32_t payload_crc);
[[nodiscard]] std::optional<CarrierHeader> parseCarrierHeader(
    const CarrierHeaderFormat& format, std::span<const std::uint8_t> header);

inline constexpr std::size_t ENVELOPE_PREFIX_BYTES = 16;
inline constexpr std::uint8_t ENVELOPE_FLAG_COMPRESSED = 1;

struct EnvelopeFormat {
    std::string_view name;
    std::array<std::uint8_t, 8> magic;
    std::size_t kdf_metadata_bytes;
};

struct EncryptedEnvelope {
    std::vector<std::uint8_t> kdf_metadata{};
    std::vector<std::uint8_t> encrypted_data{};
    bool is_compressed{true};
};

[[nodiscard]] std::size_t envelopeSize(const EnvelopeFormat& format, std::size_t encrypted_size);
[[nodiscard]] std::vector<std::uint8_t> makeEnvelope(
    const EnvelopeFormat& format, std::span<const std::uint8_t> kdf_metadata,
    std::span<const std::uint8_t> encrypted_data, bool is_compressed);
[[nodiscard]] std::optional<EncryptedEnvelope> parseEnvelope(
    const EnvelopeFormat& format, std::span<const std::uint8_t> payload);

static_assert(estimateQualityFromLumaSum(186) == 97 && estimateQualityFromLumaSum(221) == 97 &&
              estimateQualityFromLumaSum(64) == 100 && estimateQualityFromLumaSum(16320) == 1);

} // namespace carrier_common
