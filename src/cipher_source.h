#pragma once

#include "common.h"

#include <algorithm>
#include <cstddef>
#include <span>

class CipherSource {
public:
    CipherSource(const CipherSource&) = delete;
    CipherSource& operator=(const CipherSource&) = delete;
    virtual ~CipherSource() = default;

    [[nodiscard]] std::size_t remaining() const noexcept { return remaining_; }

    [[nodiscard]] bool tryRead(std::span<Byte> out) {
        if (out.size() > remaining_) return false;
        readExact(out);
        remaining_ -= out.size();
        return true;
    }

    void rewind() noexcept {
        restart();
        remaining_ = size_;
    }

protected:
    explicit CipherSource(std::size_t size) noexcept : size_(size), remaining_(size) {}
    virtual void readExact(std::span<Byte> out) = 0;
    virtual void restart() noexcept = 0;

private:
    std::size_t size_{0};
    std::size_t remaining_{0};
};

class MemoryCipherSource final : public CipherSource {
public:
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
