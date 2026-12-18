#pragma once

#include "file_utils.h"

#include <string_view>

[[nodiscard]] std::string_view validateRecoveredFilename(std::string_view decrypted_filename);
[[nodiscard]] fs::path commitRecoveredOutput(const StagingFile& staged_file, std::string_view base_filename);
