#pragma once

#include "common.h"

#include <memory>
#include <optional>
#include <span>

struct TjBufferDeleter {
    static void operator()(unsigned char* buffer) noexcept;
};

enum class CoverIccHandling : std::uint8_t {
    none,
    source_retained,
    source_compacted,
    converted_to_srgb,
    converted_to_sgray,
};

struct CoverImageInfo {
    std::uint32_t width{0}, height{0};
    int quality{0};
    bool orientation_applied{false}, progressive{false};
    std::string_view color_layout{};
    CoverIccHandling icc_handling{CoverIccHandling::none};
};

// Owns the transformed JPEG from turbojpeg; `offset` trims leading markers without copying.
class OptimizedCover {
public:
    OptimizedCover() = default;
    OptimizedCover(std::unique_ptr<unsigned char, TjBufferDeleter> buffer,
                   std::size_t offset, std::size_t size, std::size_t leading_size,
                   CoverImageInfo info = {}) noexcept
        : buffer_(std::move(buffer)), offset_(offset), size_(size), leading_size_(leading_size), info_(info) {}

    [[nodiscard]] std::span<const Byte> view() const noexcept {
        return buffer_ ? std::span<const Byte>(reinterpret_cast<const Byte*>(buffer_.get()) + offset_, size_)
                       : std::span<const Byte>{};
    }
    [[nodiscard]] std::span<const Byte> leading_segments() const noexcept { return view().first(leading_size_); }
    [[nodiscard]] std::span<const Byte> body_view() const noexcept { return view().subspan(leading_size_); }
    [[nodiscard]] std::span<const Byte> full_view() const noexcept {
        return buffer_ ? std::span<const Byte>(reinterpret_cast<const Byte*>(buffer_.get()), offset_ + size_)
                       : std::span<const Byte>{};
    }
    [[nodiscard]] std::size_t trimmed_size() const noexcept { return size_; }
    [[nodiscard]] const CoverImageInfo& info() const noexcept { return info_; }

private:
    std::unique_ptr<unsigned char, TjBufferDeleter> buffer_{};
    std::size_t offset_{0}, size_{0}, leading_size_{0};
    CoverImageInfo info_{};
};

struct PrevalidatedDefaultCoverState;
struct PrevalidatedDefaultCoverDeleter {
    static void operator()(PrevalidatedDefaultCoverState* state) noexcept;
};

class PrevalidatedDefaultCover {
public:
    PrevalidatedDefaultCover() = default;
    explicit PrevalidatedDefaultCover(
        std::unique_ptr<PrevalidatedDefaultCoverState, PrevalidatedDefaultCoverDeleter> state) noexcept
        : state_(std::move(state)) {}

    [[nodiscard]] std::span<const Byte> embedded_icc_profile() const noexcept;
    [[nodiscard]] const PrevalidatedDefaultCoverState* state() const noexcept { return state_.get(); }

private:
    std::unique_ptr<PrevalidatedDefaultCoverState, PrevalidatedDefaultCoverDeleter> state_{};
};

[[nodiscard]] PrevalidatedDefaultCover prevalidateDefaultCover(
    std::span<const Byte> input, CoverImageLimits limits = DEFAULT_COVER_IMAGE_LIMITS);
[[nodiscard]] OptimizedCover transformPrevalidatedDefaultCover(
    std::span<const Byte> input, const PrevalidatedDefaultCover& prevalidated, bool isProgressive);
[[nodiscard]] std::optional<OptimizedCover> normalizeCarrierCover(
    std::span<const Byte> input, CoverImageLimits limits = DEFAULT_COVER_IMAGE_LIMITS);
