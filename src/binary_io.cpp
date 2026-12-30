#include "binary_io.h"
#include "file_utils.h"

#include <cstring>
#include <limits>
#include <stdexcept>

void updateValue(std::span<Byte> data, std::size_t index, std::size_t value, std::size_t length) {
    if (!spanHasRange(data, index, length)) {
        throw std::out_of_range("updateValue: index out of bounds");
    }
    if (length == 2) {
        if (value > std::numeric_limits<std::uint16_t>::max()) {
            throw std::out_of_range(strCat("updateValue: value ", value, " exceeds 2-byte field capacity"));
        }
        const auto encoded = storeBe16(static_cast<std::uint16_t>(value));
        std::memcpy(data.data() + index, encoded.data(), 2);
    } else if (length == 4) {
        if (value > std::numeric_limits<std::uint32_t>::max()) {
            throw std::out_of_range(strCat("updateValue: value ", value, " exceeds 4-byte field capacity"));
        }
        const auto encoded = storeBe32(static_cast<std::uint32_t>(value));
        std::memcpy(data.data() + index, encoded.data(), 4);
    } else {
        throw std::invalid_argument(strCat("updateValue: unsupported length ", length));
    }
}

std::size_t getValue(std::span<const Byte> data, std::size_t index, std::size_t length) {
    if (!spanHasRange(data, index, length)) {
        throw std::out_of_range("getValue: index out of bounds");
    }
    if (length == 2) return loadBe16At(data, index);
    if (length == 4) return loadBe32(std::span<const Byte, 4>(data.data() + index, 4));
    throw std::invalid_argument(strCat("getValue: unsupported length ", length));
}
