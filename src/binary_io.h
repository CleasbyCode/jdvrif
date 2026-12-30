#pragma once

#include "common.h"

#include <span>

void updateValue(std::span<Byte> data, std::size_t index, std::size_t value, std::size_t length = 2);
[[nodiscard]] std::size_t getValue(std::span<const Byte> data, std::size_t index, std::size_t length = 2);
