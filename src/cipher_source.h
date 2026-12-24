#pragma once

#include "common.h"

#include <algorithm>
#include <cstddef>
#include <span>

// Sequential reader over a recovery ciphertext of known length, read straight
// from wherever it already lives (the cover image, or a decoded carrier) so it
// is never copied to a staging file first. The decryptor pulls frames from it
// as it authenticates them, so a wrong KEY is rejected after the first frame.
class CipherSource {
public:
    CipherSource(const CipherSource&) = delete;
    CipherSource& operator=(const CipherSource&) = delete;
    virtual ~CipherSource() = default;

    [[nodiscard]] std::size_t remaining() const noexcept { return remaining_; }

    // Fills `out` and returns true, or returns false (reading nothing) when
    // fewer than out.size() bytes remain. I/O failures throw.
    [[nodiscard]] bool tryRead(std::span<Byte> out) {
        if (out.size() > remaining_) return false;
        readExact(out);
        remaining_ -= out.size();
        return true;
    }

    // Starts again from the first byte.
    void rewind() noexcept {
        restart();
        remaining_ = size_;
    }

protected:
    explicit CipherSource(std::size_t size) noexcept : size_(size), remaining_(size) {}

    // Called only with out.size() <= remaining().
    virtual void readExact(std::span<Byte> out) = 0;
    virtual void restart() noexcept = 0;

private:
    std::size_t size_{0};
    std::size_t remaining_{0};
};

class MemoryCipherSource final : public CipherSource {
public:
    // The carrier envelope keeps this buffer alive and wipes it after recovery.
    explicit MemoryCipherSource(std::span<const Byte> data) noexcept
        : CipherSource(data.size()), data_(data) {}

private:
    void readExact(std::span<Byte> out) override {
        std::ranges::copy(data_.subspan(position_, out.size()), out.begin());
        position_ += out.size();
    }

    void restart() noexcept override { position_ = 0; }

    std::span<const Byte> data_;
    std::size_t position_{0};
};
