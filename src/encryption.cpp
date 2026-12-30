#include "encryption.h"
#include "encryption_internal.h"
#include "binary_io.h"
#include "embedded_layout.h"
#include "file_utils.h"
#include "key_input.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <span>
#include <string>
#include <utility>

namespace {
void storeKdfMetadata(std::span<Byte> region, const Salt& salt, const StreamHeader& stream_header) {
    randombytes_buf(region.data(), region.size());
    std::ranges::copy(KDF_METADATA_MAGIC_V5, region.begin() + KDF_MAGIC_OFFSET);
    region[KDF_ALG_OFFSET] = KDF_ALG_ARGON2ID13;
    region[KDF_SENTINEL_OFFSET] = KDF_SENTINEL;
    std::ranges::copy(salt, region.begin() + KDF_SALT_OFFSET);
    std::ranges::copy(stream_header, region.begin() + KDF_NONCE_OFFSET);
    updateValue(region, KDF_OPSLIMIT_OFFSET, static_cast<std::size_t>(KDF_PARAMS_CURRENT.opslimit), KDF_COST_FIELD_BYTES);
    updateValue(region, KDF_MEMLIMIT_OFFSET, KDF_PARAMS_CURRENT.memlimit, KDF_COST_FIELD_BYTES);
}

[[nodiscard]] KdfParams requireSupportedKdfMetadata(std::span<const Byte> region, const char* unsupported_error) {
    throwIf(region.size() != KDF_METADATA_REGION_BYTES, CORRUPT_FILE_ERROR);
    throwIf(!hasKdfMetadataV5(region), unsupported_error);
    return readKdfParams(region);
}

void deriveStreamKeyMaterial(
    std::span<const Byte> region,
    const KdfParams& params,
    RecoveryKey& recovery_key,
    Key& key,
    StreamHeader& stream_header) {
    Salt salt{};
    std::ranges::copy(region.subspan(KDF_SALT_OFFSET, salt.size()), salt.begin());
    deriveKeyFromRecoveryKey(key, recovery_key, salt, params);
    recovery_key.wipe();
    std::ranges::copy(region.subspan(KDF_NONCE_OFFSET, stream_header.size()), stream_header.begin());
}

template<typename EncryptFn>
[[nodiscard]] RecoveryKey encryptWithFreshRecoveryKey(
    ConcealKeys& keys,
    std::span<Byte> kdf_region,
    const std::string& data_filename,
    EncryptFn&& encrypt) {
    throwIf(kdf_region.size() != KDF_METADATA_REGION_BYTES, "Internal Error: Corrupt key metadata.");
    throwIf(data_filename.empty() || data_filename.size() >= MAX_FILENAME_PREFIX_BYTES,
            "Data File Error: Invalid data filename length.");

    std::array<Byte, MAX_FILENAME_PREFIX_BYTES> prefix_bytes{};
    WipePodGuard<std::array<Byte, MAX_FILENAME_PREFIX_BYTES>> prefix_wipe{prefix_bytes};
    prefix_bytes[0] = static_cast<Byte>(data_filename.size());
    std::memcpy(prefix_bytes.data() + 1, data_filename.data(), data_filename.size());

    keys.finish();
    RecoveryKey recovery_key = keys.takeRecoveryKey();
    const struct StreamKeyWipe {
        ConcealKeys& keys;
        ~StreamKeyWipe() { keys.wipeStreamKey(); }
    } stream_key_wipe{keys};

    StreamHeader stream_header{};
    std::size_t commits = 0;
    const auto commit_metadata = [&] {
        throwIf(commits != 0, "Internal Error: Key metadata committed twice.");
        storeKdfMetadata(kdf_region, keys.salt(), stream_header);
        ++commits;
    };
    encrypt(std::span<const Byte>(prefix_bytes.data(), 1 + data_filename.size()),
            keys.streamKey(), stream_header, commit_metadata);
    throwIf(commits != 1, "Internal Error: Key metadata was not committed.");
    return recovery_key;
}
} // namespace

ConcealKeys::ConcealKeys(bool carrier_mode)
    : recovery_key_(generateRecoveryKey()), carrier_mode_(carrier_mode) {
    do {
        randombytes_buf(salt_.data(), salt_.size());
    } while (salt_ == CARRIER_V3_KDF_SALT);
    stream_derivation_.start([this] {
        deriveKeyFromRecoveryKey(stream_key_.buf, recovery_key_, salt_, KDF_PARAMS_CURRENT);
    });
    if (carrier_mode_) {
        carrier_derivation_.start([this] {
            deriveCarrierKey128FromRecoveryKey(recovery_key_, carrier_key_.buf);
        });
    }
}

void ConcealKeys::finish() {
    stream_derivation_.finish();
    if (carrier_mode_) carrier_derivation_.finish();
}

RecoveryKey ConcealKeys::takeRecoveryKey() {
    throwIf(!recovery_key_.valid, "Internal Error: Recovery KEY already used.");
    return std::move(recovery_key_);
}

RecoveryKey encryptDataFileToSink(
    ConcealKeys& keys,
    vBytes& segment_vec,
    const EncryptionInput& input,
    const std::string& data_filename,
    const std::function<void()>& begin_output,
    const std::function<void(std::span<const Byte>)>& append_encrypted) {
    requireSpanRange(segment_vec, icc_layout::TEMPLATE_KDF_METADATA_INDEX,
                     KDF_METADATA_REGION_BYTES, "Internal Error: Corrupt key metadata.");
    return encryptWithFreshRecoveryKey(
        keys,
        std::span<Byte>(segment_vec).subspan(icc_layout::TEMPLATE_KDF_METADATA_INDEX, KDF_METADATA_REGION_BYTES),
        data_filename,
        [&](std::span<const Byte> prefix, const Key& key, StreamHeader& stream_header, const auto& commit_metadata) {
            bool output_begun = false;
            encryptFileWithSecretStreamPrefixedToSink(input, prefix, key, stream_header, [&](std::span<const Byte> bytes) {
                if (!output_begun) {
                    commit_metadata();
                    begin_output();
                    output_begun = true;
                }
                append_encrypted(bytes);
            });
            throwIf(!output_begun, "Internal Error: Encryption produced no output.");
        });
}

RecoveryKey encryptDataFileForCarrier(
    ConcealKeys& keys,
    vBytes& kdf_metadata,
    vBytes& encrypted_vec,
    const EncryptionInput& input,
    const std::string& data_filename) {
    kdf_metadata.assign(KDF_METADATA_REGION_BYTES, 0);
    return encryptWithFreshRecoveryKey(
        keys, kdf_metadata, data_filename,
        [&](std::span<const Byte> prefix, const Key& key, StreamHeader& stream_header, const auto& commit_metadata) {
            encryptFileWithSecretStreamPrefixed(input, prefix, key, stream_header, encrypted_vec);
            commit_metadata();
        });
}

void prepareDecryptKeyWithRecoveryKey(
    std::span<const Byte> kdf_metadata,
    RecoveryKey& recovery_key,
    Key& out_key,
    StreamHeader& out_stream_header) {
    const KdfParams params = requireSupportedKdfMetadata(
        kdf_metadata, "File Extraction Error: Carrier encryption metadata is corrupt or unsupported.");
    deriveStreamKeyMaterial(kdf_metadata, params, recovery_key, out_key, out_stream_header);
}

void prepareDecryptKeyWithPrompt(
    std::span<const Byte> kdf_metadata,
    Key& out_key,
    StreamHeader& out_stream_header,
    const std::function<void()>& on_key_entered) {
    const KdfParams params = requireSupportedKdfMetadata(
        kdf_metadata,
        "File Decryption Error: Unsupported encrypted file format. Images made before jdvrif v10 need the legacy jdvrif release.");
    RecoveryKey recovery_key = getRecoveryKey();
    if (on_key_entered) on_key_entered();
    deriveStreamKeyMaterial(kdf_metadata, params, recovery_key, out_key, out_stream_header);
}

DecryptResult decryptDataFileWithKey(
    const Key& key,
    const StreamHeader& stream_header,
    CipherSource& encrypted_input,
    const StagingFile& stream_stage,
    bool is_data_compressed) {
    DecryptResult result;
    if (encrypted_input.remaining() < MIN_EMBEDDED_CIPHERTEXT) {
        result.failed = true;
        return result;
    }
    std::string decrypted_filename;
    WipeStringGuard decrypted_filename_wipe{decrypted_filename};
    if (!decryptSecretStreamToFileExtractingFilename(
            encrypted_input, key, stream_header, is_data_compressed, stream_stage,
            result.output_size, result.stored_size, decrypted_filename)) {
        result.failed = true;
        return result;
    }
    result.filename = std::move(decrypted_filename);
    return result;
}
