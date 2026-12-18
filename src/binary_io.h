#pragma once

#include "common.h"

#include <limits>
#include <span>

inline void appendBytesChecked(vBytes& output, std::span<const Byte> bytes, const char* overflow_error) {
    if (bytes.empty()) return;
    const std::size_t base = output.size();
    if (bytes.size() > std::numeric_limits<std::size_t>::max() - base) {
        throw std::overflow_error(overflow_error);
    }
    output.insert(output.end(), bytes.begin(), bytes.end());
}

void updateValue(std::span<Byte> data, std::size_t index, std::size_t value, std::size_t length = 2);
[[nodiscard]] std::size_t getValue(std::span<const Byte> data, std::size_t index, std::size_t length = 2);
