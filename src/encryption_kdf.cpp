#include "encryption_internal.h"
#include "binary_io.h"
#include "encryption.h"
#include "resource_limits.h"
#include "signal_utils.h"

#include <algorithm>
#include <array>

namespace {
constexpr std::size_t KDF_STACK_WIPE_BYTES = 16 * 1024;
}

void deriveKeyFromRecoveryKey(Key& out_key, const RecoveryKey& recovery_key, const Salt& salt, const KdfParams& params) {
    throwIfSignalCancellationRequested();
    throwIf(!recovery_key.valid, "KDF Error: Failed to encode recovery KEY.");
    resource_limits::requireKdfMemoryWithinLocalLimit(params.memlimit, "Key derivation");

    const int rc = crypto_pwhash(
        out_key.data(), out_key.size(),
        reinterpret_cast<const char*>(recovery_key.secret.data()),
        static_cast<unsigned long long>(recovery_key.secret.size()),
        salt.data(),
        static_cast<unsigned long long>(params.opslimit),
        params.memlimit,
        crypto_pwhash_ALG_ARGON2ID13);
    sodium_stackzero(KDF_STACK_WIPE_BYTES);
    throwIfSignalCancellationRequested();
    throwIf(rc != 0, "KDF Error: Unable to derive encryption key.");
}

bool hasKdfMetadataV5(std::span<const Byte> region) {
    return region.size() == KDF_METADATA_REGION_BYTES &&
           region[KDF_ALG_OFFSET] == KDF_ALG_ARGON2ID13 &&
           region[KDF_SENTINEL_OFFSET] == KDF_SENTINEL &&
           std::ranges::equal(region.subspan(KDF_MAGIC_OFFSET, KDF_METADATA_MAGIC_V5.size()), KDF_METADATA_MAGIC_V5);
}

KdfParams readKdfParams(std::span<const Byte> region) {
    throwIf(region.size() != KDF_METADATA_REGION_BYTES, CORRUPT_FILE_ERROR);
    const KdfParams params{
        .opslimit = getValue(region, KDF_OPSLIMIT_OFFSET, KDF_COST_FIELD_BYTES),
        .memlimit = getValue(region, KDF_MEMLIMIT_OFFSET, KDF_COST_FIELD_BYTES),
    };
    throwIf(
        params.opslimit < KDF_OPSLIMIT_MIN_ACCEPTED || params.opslimit > KDF_OPSLIMIT_MAX_ACCEPTED ||
            params.memlimit < KDF_MEMLIMIT_MIN_ACCEPTED || params.memlimit > KDF_MEMLIMIT_MAX_ACCEPTED,
        "File Extraction Error: Encrypted file declares unsupported key-derivation parameters.");
    resource_limits::requireKdfMemoryWithinLocalLimit(params.memlimit, "This image's key derivation");
    throwIf(
        std::ranges::equal(region.subspan(KDF_SALT_OFFSET, CARRIER_V3_KDF_SALT.size()), CARRIER_V3_KDF_SALT),
        "File Extraction Error: Encrypted file declares a reserved key-derivation salt.");
    return params;
}

void deriveCarrierKey128FromRecoveryKey(const RecoveryKey& recovery_key, CarrierKey128& carrier_key) {
    throwIf(!recovery_key.valid, "Internal Error: Carrier key requested without a KEY.");
    requireCarrierKdfWithinLocalLimit();
    Key derived{};
    WipePodGuard<Key> derived_wipe{derived};
    deriveKeyFromRecoveryKey(derived, recovery_key, CARRIER_V3_KDF_SALT, CARRIER_KDF_PARAMS);
    std::ranges::copy_n(derived.begin(), static_cast<std::ptrdiff_t>(carrier_key.size()), carrier_key.begin());
}

void requireCarrierKdfWithinLocalLimit() {
    resource_limits::requireKdfMemoryWithinLocalLimit(
        CARRIER_KDF_PARAMS.memlimit, "The Reddit / X-Twitter carrier key derivation");
}

void requireConcealKdfWithinLocalLimit(bool carrier_mode) {
    resource_limits::requireKdfMemoryWithinLocalLimit(KDF_PARAMS_CURRENT.memlimit, "Key derivation");
    if (carrier_mode) requireCarrierKdfWithinLocalLimit();
}

RecoveryKey generateRecoveryKey() {
    std::array<Byte, 16> secret{};
    WipePodGuard<std::array<Byte, 16>> secret_wipe{secret};
    while (std::ranges::all_of(secret, [](Byte b) static { return b == 0; })) {
        randombytes_buf(secret.data(), secret.size());
    }
    return RecoveryKey::fromSecret(secret);
}
