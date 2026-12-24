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
    std::size_t input_plaintext_size,
    std::size_t prefix_plaintext_size);

// The secrets of one conceal: a fresh recovery KEY and salt, the stream key
// Argon2id derives from them and, for -r / -x, the carrier key.
//
// None of it depends on the cover or the payload, and each derivation costs
// about as much time as a small conceal's other work together. So it is
// created as soon as the inputs have been accepted, and the derivations run in
// the background (worker_team::BackgroundTask) while the cover is prepared and
// the payload compressed. Encryption then waits for whatever is left.
//
// A conceal that fails first waits for a derivation already running, then
// wipes everything here.
class ConcealKeys {
public:
    explicit ConcealKeys(bool carrier_mode);
    ConcealKeys(const ConcealKeys&) = delete;
    ConcealKeys& operator=(const ConcealKeys&) = delete;

    // Waits for the derivations and rethrows a failure of either. The keys may
    // be read once this has returned.
    void finish();

    [[nodiscard]] const Key& streamKey() const noexcept { return stream_key_.buf; }
    [[nodiscard]] const Salt& salt() const noexcept { return salt_; }
    [[nodiscard]] const CarrierKey128& carrierKey() const noexcept { return carrier_key_.buf; }

    void wipeStreamKey() noexcept { wipeValue(stream_key_.buf); }
    void wipeCarrierKey() noexcept { wipeValue(carrier_key_.buf); }

    // Hands the KEY over, once: one KEY and salt encrypt one payload.
    [[nodiscard]] RecoveryKey takeRecoveryKey();

private:
    RecoveryKey recovery_key_;
    Salt salt_{};
    SecureBuffer<Key> stream_key_;
    SecureBuffer<CarrierKey128> carrier_key_;
    bool carrier_mode_;
    // After the values their threads use, so they are joined first.
    worker_team::BackgroundTask stream_derivation_;
    worker_team::BackgroundTask carrier_derivation_;
};

// The two encryptors below take the conceal's keys, wait for them, and
// return its recovery KEY. The stream key is wiped before they return.
// Default mode. The ciphertext is not collected: once the KDF metadata is in
// segment_vec, `begin_output` is called (the template can now be written),
// and the framed ciphertext then goes to `append_encrypted` piece by piece.
// Its total is exactly computeStreamEncryptedSizePrefixed(input.size,
// 1 + data_filename.size()).
[[nodiscard]] RecoveryKey encryptDataFileToSink(
    ConcealKeys& keys,
    vBytes& segment_vec,
    const EncryptionInput& input,
    const std::string& data_filename,
    const std::function<void()>& begin_output,
    const std::function<void(std::span<const Byte>)>& append_encrypted);

// Metadata-stripping carriers (Reddit, X-Twitter) cannot preserve APP/ICC
// metadata, so the 56-byte KDF block comes back separately for their
// DCT-carried envelope. Their small carrier capacity bounds the ciphertext, so
// it is returned in memory rather than staged on disk.
[[nodiscard]] RecoveryKey encryptDataFileForCarrier(
    ConcealKeys& keys,
    vBytes& kdf_metadata,
    vBytes& encrypted_vec,
    const EncryptionInput& input,
    const std::string& data_filename);

// Wipes the recovered filename on destruction, so it is cleared on every
// path -- including the refusals (unsafe filename, empty output) that come
// after decryption succeeds. Callers read it in place rather than move it
// out. Not move-assignable: assignment would free the old name unwiped.
struct DecryptResult {
    DecryptResult() = default;
    ~DecryptResult() { wipeContainerCapacity(filename); }
    DecryptResult(DecryptResult&&) = default;
    DecryptResult& operator=(DecryptResult&&) = delete;
    DecryptResult(const DecryptResult&) = delete;
    DecryptResult& operator=(const DecryptResult&) = delete;

    std::string filename{};
    std::size_t output_size{0};
    // Payload bytes as stored in the image: the zlib stream when compressed,
    // otherwise output_size.
    std::size_t stored_size{0};
    bool failed{false};
};

// Validates a KDF metadata region, prompts for the recovery
// KEY, and derives the secretstream key + header. Intended to run *before*
// extracting ciphertext from the cover image so corrupt/oversized embeddings
// fail without multi-gigabyte staging I/O. on_key_entered runs between the
// prompt and the key derivation (recover starts its progress step there).
void prepareDecryptKeyWithPrompt(
    std::span<const Byte> kdf_metadata,
    Key& out_key,
    StreamHeader& out_stream_header,
    const std::function<void()>& on_key_entered = {});

// Metadata-stripping coefficient carriers carry only the compact KDF block
// rather than an ICC template. Validates it and derives the existing
// secretstream key/header pair from a KEY the caller already collected. Carrier
// positions derive from that KEY, so recovery must obtain it before it can
// locate anything and must not prompt a second time here.
void prepareDecryptKeyWithRecoveryKey(
    std::span<const Byte> kdf_metadata,
    RecoveryKey& recovery_key,
    Key& out_key,
    StreamHeader& out_stream_header);

// Streams encrypted_input through secretstream decrypt (and inflate when
// is_data_compressed) into stream_stage using a key prepared above.
[[nodiscard]] DecryptResult decryptDataFileWithKey(
    const Key& key,
    const StreamHeader& stream_header,
    CipherSource& encrypted_input,
    const StagingFile& stream_stage,
    bool is_data_compressed);

// Local Argon2id memory ceiling (JDVRIF_MAX_KDF_MEMORY_MIB; see
// resource_limits.h), checked before any KEY prompt or payload work.
// Throws when the pinned 64 MiB Reddit / X-Twitter carrier key cost is above it.
void requireCarrierKdfWithinLocalLimit();
// The costs conceal records for the stream key, plus the carrier key cost
// for -r / -x.
void requireConcealKdfWithinLocalLimit(bool carrier_mode);
