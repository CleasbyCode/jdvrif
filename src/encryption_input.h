#pragma once

#include "common.h"

#include <cstddef>
#include <span>

class InputFile;

// Borrowed until encryption completes. A null file selects the memory span.
struct EncryptionInput {
    InputFile* file{nullptr};
    std::span<const Byte> memory{};
    std::size_t size{0};
    bool is_compressed{true};
};
