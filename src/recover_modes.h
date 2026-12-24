#pragma once

#include "cipher_source.h"
#include "common.h"
#include "file_utils.h"
#include "reddit_steg.h"
#include "twitter_steg.h"

#include <cstddef>
#include <cstdint>
#include <memory>

// Opened after the KEY is taken, reusing the InputFile pinned at
// recovery start and reading the ciphertext where it sits rather than staging
// a copy of it.
[[nodiscard]] std::unique_ptr<CipherSource> openDefaultCiphertext(
    InputFile image_file,
    std::size_t base_offset,
    std::size_t embedded_file_size,
    std::uint16_t total_profile_header_segments);

void recoverFromIccPath(
    InputFile image_file,
    std::size_t image_file_size,
    std::size_t icc_profile_sig_index);

void recoverFromRedditPath(RedditEncryptedEnvelope envelope, RecoveryKey recovery_key);
void recoverFromTwitterPath(TwitterEncryptedEnvelope envelope, RecoveryKey recovery_key);
