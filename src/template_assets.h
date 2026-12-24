#pragma once

#include "common.h"

#include <span>

// The built-in template lives in read-only .rodata (template_assets.cpp).
[[nodiscard]] std::span<const Byte> defaultIccTemplateBytes() noexcept;
