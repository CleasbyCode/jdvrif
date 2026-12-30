#pragma once

#include "common.h"
#include "encryption_input.h"

#include <array>
#include <cstdint>
#include <functional>
#include <limits>
#include <span>
#include <string>

class CipherSource;
class StagingFile;

// 56-byte KDF metadata layout:
// 0..3 "KDF5" | 4 alg | 5 sentinel | 6..7 filler | 8..23 salt | 24..47 header | 48..51 ops | 52..55 mem
inline constexpr std::size_t
    KDF_METADATA_REGION_BYTES = 56,
    KDF_MAGIC_OFFSET          = 0,
    KDF_ALG_OFFSET            = 4,
    KDF_SENTINEL_OFFSET       = 5,
    KDF_SALT_OFFSET           = 8,
    KDF_NONCE_OFFSET          = 24,
    KDF_OPSLIMIT_OFFSET       = 48,
    KDF_MEMLIMIT_OFFSET       = 52,
    KDF_COST_FIELD_BYTES      = 4;

inline constexpr Byte KDF_ALG_ARGON2ID13 = 1;
inline constexpr Byte KDF_SENTINEL = 0xA5;
inline constexpr auto KDF_METADATA_MAGIC_V5 = std::to_array<Byte>({'K', 'D', 'F', '5'});

inline constexpr Byte STREAM_MODE_ZLIB = 1;
inline constexpr Byte STREAM_MODE_RAW  = 2;

inline constexpr std::size_t STREAM_CHUNK_SIZE = 1 * 1024 * 1024;
inline constexpr std::size_t MAX_FILENAME_PREFIX_BYTES =
    static_cast<std::size_t>(std::numeric_limits<Byte>::max());
static_assert(MAX_FILENAME_PREFIX_BYTES < STREAM_CHUNK_SIZE);
inline constexpr std::size_t STREAM_FRAME_LEN_BYTES = 4;
inline constexpr std::size_t STREAM_ABYTES = crypto_secretstream_xchacha20poly1305_ABYTES;
inline constexpr std::size_t MIN_EMBEDDED_CIPHERTEXT = STREAM_FRAME_LEN_BYTES + STREAM_ABYTES;

using CipherChunk = std::array<Byte, STREAM_CHUNK_SIZE + STREAM_ABYTES>;
using SecretStreamState = SecureBuffer<crypto_secretstream_xchacha20poly1305_state>;

struct KdfParams {
    std::uint64_t opslimit{crypto_pwhash_OPSLIMIT_INTERACTIVE};
    std::size_t   memlimit{crypto_pwhash_MEMLIMIT_INTERACTIVE};
};

inline constexpr KdfParams KDF_PARAMS_CURRENT{
    .opslimit = crypto_pwhash_OPSLIMIT_INTERACTIVE,
    .memlimit = crypto_pwhash_MEMLIMIT_INTERACTIVE,
};

inline constexpr std::uint64_t KDF_OPSLIMIT_MIN_ACCEPTED = crypto_pwhash_OPSLIMIT_MIN;
inline constexpr std::uint64_t KDF_OPSLIMIT_MAX_ACCEPTED = 16;
inline constexpr std::size_t   KDF_MEMLIMIT_MIN_ACCEPTED = crypto_pwhash_MEMLIMIT_MIN;
inline constexpr std::size_t   KDF_MEMLIMIT_MAX_ACCEPTED = 512uz * 1024 * 1024;

static_assert(KDF_PARAMS_CURRENT.opslimit >= KDF_OPSLIMIT_MIN_ACCEPTED &&
              KDF_PARAMS_CURRENT.opslimit <= KDF_OPSLIMIT_MAX_ACCEPTED &&
              KDF_PARAMS_CURRENT.memlimit >= KDF_MEMLIMIT_MIN_ACCEPTED &&
              KDF_PARAMS_CURRENT.memlimit <= KDF_MEMLIMIT_MAX_ACCEPTED &&
              KDF_PARAMS_CURRENT.memlimit <= 0xFFFFFFFFULL);

[[nodiscard]] constexpr Byte streamModeByte(bool is_compressed_payload) noexcept {
    return is_compressed_payload ? STREAM_MODE_ZLIB : STREAM_MODE_RAW;
}

inline constexpr const char* CORRUPT_FILE_ERROR = "File Extraction Error: Embedded data file is corrupt!";

void deriveKeyFromRecoveryKey(Key& out_key, const RecoveryKey& recovery_key, const Salt& salt, const KdfParams& params);
[[nodiscard]] bool hasKdfMetadataV5(std::span<const Byte> region);
[[nodiscard]] KdfParams readKdfParams(std::span<const Byte> region);
[[nodiscard]] RecoveryKey generateRecoveryKey();

// Pinned Argon2id parameters & salt for RQSTEG3 / JXSTEG4 carrier keys.
inline constexpr KdfParams CARRIER_KDF_PARAMS{.opslimit = 2, .memlimit = 64uz * 1024 * 1024};
inline constexpr Salt CARRIER_V3_KDF_SALT{
    'j', 'd', 'v', 'r', 'i', 'f', '-', 'c', 'a', 'r', 'r', 'i', 'e', 'r', 'v', '3'
};

void deriveCarrierKey128FromRecoveryKey(const RecoveryKey& recovery_key, CarrierKey128& carrier_key);

void encryptFileWithSecretStreamPrefixed(
    const EncryptionInput& input,
    std::span<const Byte> prefix_plaintext,
    const Key& key,
    StreamHeader& header,
    vBytes& output_vec);

void encryptFileWithSecretStreamPrefixedToSink(
    const EncryptionInput& input,
    std::span<const Byte> prefix_plaintext,
    const Key& key,
    StreamHeader& header,
    const std::function<void(std::span<const Byte>)>& emit);

[[nodiscard]] bool decryptSecretStreamToFileExtractingFilename(
    CipherSource& encrypted_input,
    const Key& key,
    const StreamHeader& header,
    bool is_compressed_payload,
    const StagingFile& output_stage,
    std::size_t& output_size,
    std::size_t& stored_size,
    std::string& decrypted_filename);
