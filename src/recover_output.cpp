#include "recover_output.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>

namespace {
constexpr std::size_t NAME_MAX_BYTES = 255;

void fillRecoveryCandidate(std::string_view base_name, std::size_t attempt, std::string& candidate) {
    if (attempt == 0) {
        candidate.assign(base_name);
        return;
    }

    const std::size_t dot = base_name.rfind('.');
    const bool has_ext = dot != std::string_view::npos && dot != 0;
    std::string_view stem = has_ext ? base_name.substr(0, dot) : base_name;
    if (stem.empty()) stem = "recovered";
    std::string_view tail = has_ext ? base_name.substr(dot) : std::string_view{};

    std::array<char, 32> attempt_buf{};
    const auto [ptr, ec] = std::to_chars(attempt_buf.data(), attempt_buf.data() + attempt_buf.size(), attempt);
    throwIf(ec != std::errc{}, "Write Error: Unable to create a unique output filename.");

    const std::string_view number(attempt_buf.data(), static_cast<std::size_t>(ptr - attempt_buf.data()));

    // A recovered name may be up to 255 bytes (its length field is one byte),
    // which is also Linux's NAME_MAX, so "_N" can push it past what the
    // filesystem accepts. Cut the stem back to fit, never inside a UTF-8
    // character. An extension too long to leave the stem its first character
    // is treated as part of the stem.
    const auto utf8LeadBytes = [](std::string_view text) noexcept -> std::size_t {
        if (text.empty()) return 1;
        const auto lead = static_cast<unsigned char>(text[0]);
        std::size_t len = 1;
        if ((lead & 0x80U) == 0U) len = 1;
        else if ((lead & 0xE0U) == 0xC0U) len = 2;
        else if ((lead & 0xF0U) == 0xE0U) len = 3;
        else if ((lead & 0xF8U) == 0xF0U) len = 4;
        return std::min(len, text.size());
    };
    const std::size_t suffix_bytes = 1 + number.size();
    if (suffix_bytes + tail.size() + utf8LeadBytes(stem) > NAME_MAX_BYTES) {
        stem = base_name.empty() ? stem : base_name;
        tail = {};
    }
    const std::size_t stem_budget = NAME_MAX_BYTES - suffix_bytes - tail.size();
    if (stem.size() > stem_budget) {
        std::size_t cut = stem_budget;
        while (cut > 0 && (static_cast<unsigned char>(stem[cut]) & 0xC0U) == 0x80U) --cut;
        stem = stem.substr(0, cut);
    }

    candidate.clear();
    candidate.append(stem);
    candidate.push_back('_');
    candidate.append(number);
    candidate.append(tail);
}
} // namespace

std::string_view validateRecoveredFilename(std::string_view decrypted_filename) {
    // Checked where it lies, so a refused name is never copied: the only copy
    // is DecryptResult's, which its destructor wipes. No '/' means no root or
    // parent: the name is its own filename component.
    throwIf(!isSafeEmbeddedFilename(decrypted_filename),
        "File Extraction Error: Recovered filename is unsafe.");
    return decrypted_filename;
}

fs::path commitRecoveredOutput(const StagingFile& staged_file, std::string_view base_filename) {
    constexpr std::size_t MAX_ATTEMPTS = 10000;
    const std::string_view validated = validateRecoveredFilename(base_filename);

    // Keep every candidate inside one wiped heap allocation until commit
    // succeeds: reserving NAME_MAX_BYTES upfront avoids SSO-to-heap transitions
    // and reallocations across attempts, and no unwiped fs::path is built until
    // the file is already published in the directory.
    std::string candidate;
    WipeStringGuard candidate_wipe{candidate};
    candidate.reserve(NAME_MAX_BYTES);

    for (std::size_t attempt = 0; attempt <= MAX_ATTEMPTS; ++attempt) {
        fillRecoveryCandidate(validated, attempt, candidate);
        if (tryCommitStagingFileNoReplaceBareName(
                staged_file, candidate.c_str(), "Write Error: Failed to commit recovered file")) {
            return fs::path(candidate);
        }
    }

    throw std::runtime_error("Write Error: Unable to create a unique output filename.");
}
