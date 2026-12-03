#include "binary_io.h"
#include "file_utils.h"

#include <cstring>
#include <format>
#include <limits>
#include <stdexcept>

namespace {
template <typename T>
[[nodiscard]] T checkedNarrow(std::size_t value, std::size_t length) {
    if (value > static_cast<std::size_t>(std::numeric_limits<T>::max())) {
        throw std::out_of_range(std::format(
            "updateValue: value {} exceeds {}-byte field capacity",
            value,
            length));
    }
    return static_cast<T>(value);
}
} // namespace

void updateValue(std::span<Byte> data, std::size_t index, std::size_t value, std::size_t length) {
    if (!spanHasRange(data, index, length)) {
        throw std::out_of_range("updateValue: index out of bounds");
    }

    switch (length) {
        case 2: {
            const auto encoded = storeBe16(checkedNarrow<std::uint16_t>(value, length));
            std::memcpy(data.data() + index, encoded.data(), encoded.size());
            return;
        }
        case 4: {
            const auto encoded = storeBe32(checkedNarrow<std::uint32_t>(value, length));
            std::memcpy(data.data() + index, encoded.data(), encoded.size());
            return;
        }
        default:
            throw std::invalid_argument(std::format("updateValue: unsupported length {}", length));
    }
}

std::size_t getValue(std::span<const Byte> data, std::size_t index, std::size_t length) {
    if (!spanHasRange(data, index, length)) {
        throw std::out_of_range("getValue: index out of bounds");
    }

    switch (length) {
        case 2:
            return loadBe16At(data, index);
        case 4:
            return loadBe32(std::span<const Byte, 4>(data.data() + index, 4));
        default:
            throw std::invalid_argument(std::format("getValue: unsupported length {}", length));
    }
}
