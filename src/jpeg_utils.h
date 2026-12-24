#pragma once

#include "common.h"

#include <memory>
#include <optional>
#include <span>

// Releases a turbojpeg-allocated buffer (tjFree). Defined in jpeg_utils.cpp so
// <turbojpeg.h> stays out of this header.
struct TjBufferDeleter {
    static void operator()(unsigned char* buffer) noexcept;
};

// What happened to the source image's ICC colour profile (default mode only;
// the other modes never carry a source profile into the output). The output
// image is public, and so is anything kept from the source profile.
enum class CoverIccHandling : std::uint8_t {
    // No source profile kept: none was present or usable, or the mode drops it.
    none,
    // The source profile's own bytes, descriptive tags (description,
    // copyright, device and creator fields) included.
    source_retained,
    // A fresh compact profile carrying only the source profile's colorimetry.
    source_compacted,
    // Pixels converted to sRGB (or sGray); the source profile was dropped.
    converted_to_srgb,
    converted_to_sgray,
};

// Cover preparation details, for the conceal progress report.
struct CoverImageInfo {
    std::uint32_t width{0};
    std::uint32_t height{0};
    int quality{0};
    bool orientation_applied{false};
    // Read from the output image's own frame header.
    bool progressive{false};
    // "YCbCr 4:2:0", "Grayscale", ... (after any rotation, which can swap
    // 4:2:2 and 4:4:0).
    std::string_view color_layout{};
    CoverIccHandling icc_handling{CoverIccHandling::none};
};

// Owns the transformed JPEG exactly as turbojpeg produced it. `offset` drops the
// leading markers that conceal replaces with its own segment template, so the
// trim is a view rather than a second full-image allocation and copy.
class OptimizedCover {
public:
    OptimizedCover() = default;

    OptimizedCover(
        std::unique_ptr<unsigned char, TjBufferDeleter> buffer,
        std::size_t offset,
        std::size_t size,
        std::size_t leading_size,
        CoverImageInfo info = {}) noexcept
        : buffer_(std::move(buffer)),
          offset_(offset),
          size_(size),
          leading_size_(leading_size),
          info_(info) {}

    [[nodiscard]] std::span<const Byte> view() const noexcept {
        if (!buffer_) return {};
        return std::span<const Byte>(reinterpret_cast<const Byte*>(buffer_.get()) + offset_, size_);
    }

    // view() split in two: the kept Adobe APP14 segment (empty when there is
    // none), then everything from the first DQT on. Default mode writes the
    // Adobe segment straight after SOI, ahead of its ICC segments, which is
    // where X-Twitter puts it when it re-serializes the header.
    [[nodiscard]] std::span<const Byte> leading_segments() const noexcept {
        return view().first(leading_size_);
    }
    [[nodiscard]] std::span<const Byte> body_view() const noexcept {
        return view().subspan(leading_size_);
    }

    // Complete transformed JPEG, including SOI and the leading marker region.
    // Reddit's pixel transcode needs a standalone JPEG rather than the
    // DQT-onward view used by metadata concealment.
    [[nodiscard]] std::span<const Byte> full_view() const noexcept {
        if (!buffer_) return {};
        return std::span<const Byte>(
            reinterpret_cast<const Byte*>(buffer_.get()),
            offset_ + size_);
    }

    [[nodiscard]] std::size_t trimmed_size() const noexcept { return size_; }
    [[nodiscard]] const CoverImageInfo& info() const noexcept { return info_; }

private:
    std::unique_ptr<unsigned char, TjBufferDeleter> buffer_{};
    std::size_t offset_{0};
    std::size_t size_{0};
    std::size_t leading_size_{0};
    CoverImageInfo info_{};
};

// Opaque prevalidated default-mode cover state (defined in jpeg_utils.cpp so
// <turbojpeg.h> and "icc_profile.h" stay out of this header).
struct PrevalidatedDefaultCoverState;

struct PrevalidatedDefaultCoverDeleter {
    static void operator()(PrevalidatedDefaultCoverState* state) noexcept;
};

// Holds the result of cheap up-front validation and ICC resolution for a
// default-mode cover so payload compression can run before choosing baseline
// vs progressive JPEG encoding.
class PrevalidatedDefaultCover {
public:
    PrevalidatedDefaultCover() = default;
    explicit PrevalidatedDefaultCover(
        std::unique_ptr<PrevalidatedDefaultCoverState, PrevalidatedDefaultCoverDeleter> state) noexcept
        : state_(std::move(state)) {}

    // Optional resolved ICC profile bytes (132..716 bytes) to embed into
    // default mode's APP2 container. Empty means use the built-in sRGB template.
    [[nodiscard]] std::span<const Byte> embedded_icc_profile() const noexcept;
    [[nodiscard]] const PrevalidatedDefaultCoverState* state() const noexcept { return state_.get(); }

private:
    std::unique_ptr<PrevalidatedDefaultCoverState, PrevalidatedDefaultCoverDeleter> state_{};
};

// Runs cheap up-front cover checks for default mode (header parse, dimensions,
// components, scan limit, TurboJPEG header check, main-header DQT quality <= 97,
// ICC profile resolution and Tier-3 converter construction) without running
// tjTransform yet.
[[nodiscard]] PrevalidatedDefaultCover prevalidateDefaultCover(
    std::span<const Byte> input,
    CoverImageLimits limits = DEFAULT_COVER_IMAGE_LIMITS);

// Runs the deferred lossless JPEG transform (and optional Tier-3 ICC pixel
// conversion) on a cover previously validated by prevalidateDefaultCover.
// Reusable across encoding retries (e.g. near MAX_OPTIMIZED_IMAGE_SIZE).
[[nodiscard]] OptimizedCover transformPrevalidatedDefaultCover(
    std::span<const Byte> input,
    const PrevalidatedDefaultCover& prevalidated,
    bool isProgressive);

// Validate a coefficient carrier cover. Return nullopt when the original
// JPEG can be used directly, or a standalone JPEG after normalization.
[[nodiscard]] std::optional<OptimizedCover> normalizeCarrierCover(
    std::span<const Byte> input,
    CoverImageLimits limits = DEFAULT_COVER_IMAGE_LIMITS);
