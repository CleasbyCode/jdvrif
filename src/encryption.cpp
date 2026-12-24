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
#include <stdexcept>
#include <string>
#include <utility>

namespace {
struct FilenamePrefix {
    std::array<Byte, MAX_FILENAME_PREFIX_BYTES> bytes{};
    std::size_t size{0};

    [[nodiscard]] std::span<const Byte> view() const noexcept {
        return std::span<const Byte>(bytes.data(), size);
    }
};

[[nodiscard]] FilenamePrefix makeFilenamePrefix(const std::string& data_filename) {
    throwIf(data_filename.empty() ||
        data_filename.size() >= MAX_FILENAME_PREFIX_BYTES,
        "Data File Error: Invalid data filename length.");

    FilenamePrefix filename_prefix;
    filename_prefix.size = 1 + data_filename.size();
    filename_prefix.bytes[0] = static_cast<Byte>(data_filename.size());
    std::memcpy(filename_prefix.bytes.data() + 1, data_filename.data(), data_filename.size());
    return filename_prefix;
}

void storeKdfMetadata(std::span<Byte> region, const Salt& salt, const StreamHeader& stream_header) {
    const auto put = [region](std::size_t offset, std::span<const Byte> bytes) {
        std::ranges::copy(bytes, region.subspan(offset, bytes.size()).begin());
    };

    randombytes_buf(region.data(), region.size());

    // KDF5: V4's layout, keyed by the 128-bit KEY generateRecoveryKey mints.
    put(KDF_MAGIC_OFFSET, KDF_METADATA_MAGIC_V5);
    region[KDF_ALG_OFFSET] = KDF_ALG_ARGON2ID13;
    region[KDF_SENTINEL_OFFSET] = KDF_SENTINEL;
    put(KDF_SALT_OFFSET, salt);
    put(KDF_NONCE_OFFSET, stream_header);
    // Record what the key was actually derived with, so these costs can be
    // retuned later without stranding images written today.
    updateValue(
        region,
        KDF_OPSLIMIT_OFFSET,
        static_cast<std::size_t>(KDF_PARAMS_CURRENT.opslimit),
        KDF_COST_FIELD_BYTES);
    updateValue(region, KDF_MEMLIMIT_OFFSET, KDF_PARAMS_CURRENT.memlimit, KDF_COST_FIELD_BYTES);
}

// The recorded costs of a region this version can decrypt. Resolved before any
// KEY prompt or Argon2id run: an image we cannot or will not open is refused
// outright.
[[nodiscard]] KdfParams requireSupportedKdfMetadata(
    std::span<const Byte> region, const char* unsupported_error) {
    throwIf(region.size() != KDF_METADATA_REGION_BYTES, CORRUPT_FILE_ERROR);
    throwIf(!hasKdfMetadataV5(region), unsupported_error);
    return readKdfParams(region);
}

// `region` has passed requireSupportedKdfMetadata. Wipes `recovery_key`: the
// recover path has no further use for it.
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

// Shared conceal-side key schedule: validate the output KDF region, wait
// for this conceal's fresh KEY and stream key, then run `encrypt`. Keeping the
// sequence in one place means no embedding path can drift from it.
//
// `encrypt(filename_prefix, key, stream_header, commit_metadata)` fills the
// stream header and must call commit_metadata exactly once, after the header
// is filled and before anything reads or writes out the metadata region. The
// path decides when: the streaming default path commits before its first
// output byte, the buffered carrier path once encryption is done. Each commit draws
// fresh random filler for the region, so a second one would leave the
// in-memory metadata different from what was already written; the count is
// checked rather than trusted.
template<typename EncryptFn>
[[nodiscard]] RecoveryKey encryptWithFreshRecoveryKey(
    ConcealKeys& keys,
    std::span<Byte> kdf_region,
    const std::string& data_filename,
    EncryptFn&& encrypt) {

    throwIf(kdf_region.size() != KDF_METADATA_REGION_BYTES, "Internal Error: Corrupt key metadata.");
    FilenamePrefix filename_prefix = makeFilenamePrefix(data_filename);
    WipePodGuard<FilenamePrefix> filename_prefix_wipe{filename_prefix};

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
    encrypt(filename_prefix.view(), keys.streamKey(), stream_header, commit_metadata);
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

    requireSpanRange(
        segment_vec,
        icc_layout::TEMPLATE_KDF_METADATA_INDEX,
        KDF_METADATA_REGION_BYTES,
        "Internal Error: Corrupt key metadata.");
    return encryptWithFreshRecoveryKey(
        keys,
        std::span<Byte>(segment_vec).subspan(
            icc_layout::TEMPLATE_KDF_METADATA_INDEX, KDF_METADATA_REGION_BYTES),
        data_filename,
        [&](std::span<const Byte> filename_prefix, const Key& key, StreamHeader& stream_header,
            const auto& commit_metadata) {
            bool output_begun = false;
            encryptFileWithSecretStreamPrefixedToSink(
                input,
                filename_prefix,
                key,
                stream_header,
                [&](std::span<const Byte> bytes) {
                    // The stream header was filled before this first piece, so
                    // the template is complete and can go out ahead of it.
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
        keys,
        kdf_metadata,
        data_filename,
        [&](std::span<const Byte> filename_prefix, const Key& key, StreamHeader& stream_header,
            const auto& commit_metadata) {
            encryptFileWithSecretStreamPrefixed(
                input,
                filename_prefix,
                key,
                stream_header,
                encrypted_vec);
            commit_metadata();
        });
}

void prepareDecryptKeyWithRecoveryKey(
    std::span<const Byte> kdf_metadata,
    RecoveryKey& recovery_key,
    Key& out_key,
    StreamHeader& out_stream_header) {

    const KdfParams kdf_params = requireSupportedKdfMetadata(
        kdf_metadata,
        "File Extraction Error: Carrier encryption metadata is corrupt or unsupported.");
    deriveStreamKeyMaterial(kdf_metadata, kdf_params, recovery_key, out_key, out_stream_header);
}

void prepareDecryptKeyWithPrompt(
    std::span<const Byte> kdf_metadata,
    Key& out_key,
    StreamHeader& out_stream_header,
    const std::function<void()>& on_key_entered) {

    const KdfParams kdf_params = requireSupportedKdfMetadata(
        kdf_metadata,
        "File Decryption Error: Unsupported encrypted file format. Images made before jdvrif v10 need the legacy jdvrif release.");

    RecoveryKey recovery_key = getRecoveryKey();
    if (on_key_entered) on_key_entered();
    deriveStreamKeyMaterial(kdf_metadata, kdf_params, recovery_key, out_key, out_stream_header);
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

    std::size_t output_size = 0;
    std::size_t stored_size = 0;
    std::string decrypted_filename;
    WipeStringGuard decrypted_filename_wipe{decrypted_filename};
    if (!decryptSecretStreamToFileExtractingFilename(
            encrypted_input,
            key,
            stream_header,
            is_data_compressed,
            stream_stage,
            output_size,
            stored_size,
            decrypted_filename)) {
        result.failed = true;
        return result;
    }

    result.filename = std::move(decrypted_filename);
    result.output_size = output_size;
    result.stored_size = stored_size;
    return result;
}
