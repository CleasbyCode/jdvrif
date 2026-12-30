#pragma once

#include "cipher_source.h"
#include "common.h"
#include "encryption_input.h"
#include "worker_team.h"

#include <functional>
#include <span>
#include <string>

class StagingFile;

[[nodiscard]] std::size_t computeStreamEncryptedSizePrefixed(
    std::size_t input_plaintext_size, std::size_t prefix_plaintext_size);

// Per-conceal recovery KEY, salt, and background Argon2id key derivations.
class ConcealKeys {
public:
    explicit ConcealKeys(bool carrier_mode);
    ConcealKeys(const ConcealKeys&) = delete;
    ConcealKeys& operator=(const ConcealKeys&) = delete;

    void finish();
    [[nodiscard]] const Key& streamKey() const noexcept { return stream_key_.buf; }
    [[nodiscard]] const Salt& salt() const noexcept { return salt_; }
    [[nodiscard]] const CarrierKey128& carrierKey() const noexcept { return carrier_key_.buf; }
    void wipeStreamKey() noexcept { wipeValue(stream_key_.buf); }
    void wipeCarrierKey() noexcept { wipeValue(carrier_key_.buf); }
    [[nodiscard]] RecoveryKey takeRecoveryKey();

private:
    RecoveryKey recovery_key_;
    Salt salt_{};
    SecureBuffer<Key> stream_key_;
    SecureBuffer<CarrierKey128> carrier_key_;
    bool carrier_mode_;
    // Declared last so threads join before their target buffers are destroyed.
    worker_team::BackgroundTask stream_derivation_;
    worker_team::BackgroundTask carrier_derivation_;
};

[[nodiscard]] RecoveryKey encryptDataFileToSink(
    ConcealKeys& keys, vBytes& segment_vec, const EncryptionInput& input,
    const std::string& data_filename, const std::function<void()>& begin_output,
    const std::function<void(std::span<const Byte>)>& append_encrypted);

[[nodiscard]] RecoveryKey encryptDataFileForCarrier(
    ConcealKeys& keys, vBytes& kdf_metadata, vBytes& encrypted_vec,
    const EncryptionInput& input, const std::string& data_filename);

// Wipes recovered filename on destruction; non-move-assignable so old names are never freed unwiped.
struct DecryptResult {
    DecryptResult() = default;
    ~DecryptResult() { wipeContainerCapacity(filename); }
    DecryptResult(DecryptResult&&) = default;
    DecryptResult& operator=(DecryptResult&&) = delete;
    DecryptResult(const DecryptResult&) = delete;
    DecryptResult& operator=(const DecryptResult&) = delete;

    std::string filename{};
    std::size_t output_size{0}, stored_size{0};
    bool failed{false};
};

void prepareDecryptKeyWithPrompt(
    std::span<const Byte> kdf_metadata, Key& out_key, StreamHeader& out_stream_header,
    const std::function<void()>& on_key_entered = {});
void prepareDecryptKeyWithRecoveryKey(
    std::span<const Byte> kdf_metadata, RecoveryKey& recovery_key,
    Key& out_key, StreamHeader& out_stream_header);
[[nodiscard]] DecryptResult decryptDataFileWithKey(
    const Key& key, const StreamHeader& stream_header, CipherSource& encrypted_input,
    const StagingFile& stream_stage, bool is_data_compressed);

void requireCarrierKdfWithinLocalLimit();
void requireConcealKdfWithinLocalLimit(bool carrier_mode);
