#include "encryption.h"
#include "encryption_internal.h"
#include "binary_io.h"
#include "embedded_layout.h"
#include "file_utils.h"
#include "key_input.h"
#include "template_assets.h"
#include "worker_team.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <limits>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>

namespace {
inline constexpr std::size_t MAX_FILENAME_PREFIX_BYTES =
    static_cast<std::size_t>(std::numeric_limits<Byte>::max());

struct FilenamePrefix {
    std::array<Byte, MAX_FILENAME_PREFIX_BYTES> bytes{};
    std::size_t size{0};

    [[nodiscard]] std::span<const Byte> view() const noexcept {
        return std::span<const Byte>(bytes.data(), size);
    }
};

[[nodiscard]] FilenamePrefix makeFilenamePrefix(const std::string& data_filename) {
    throwIf(data_filename.empty() ||
        data_filename.size() > static_cast<std::size_t>(std::numeric_limits<Byte>::max() - 1),
        "Data File Error: Invalid data filename length.");

    FilenamePrefix filename_prefix;
    filename_prefix.size = 1 + data_filename.size();
    filename_prefix.bytes[0] = static_cast<Byte>(data_filename.size());
    std::memcpy(filename_prefix.bytes.data() + 1, data_filename.data(), data_filename.size());
    return filename_prefix;
}

void storeKdfMetadata(
    vBytes& segment_vec,
    std::size_t kdf_metadata_index,
    const Salt& salt,
    const StreamHeader& stream_header) {

    randombytes_buf(segment_vec.data() + kdf_metadata_index, KDF_METADATA_REGION_BYTES);

    // KDF5: V4's layout, keyed by the 128-bit KEY generateRecoveryKey mints.
    std::ranges::copy(
        KDF_METADATA_MAGIC_V5,
        segment_vec.begin() + static_cast<std::ptrdiff_t>(kdf_metadata_index + KDF_MAGIC_OFFSET));
    segment_vec[kdf_metadata_index + KDF_ALG_OFFSET] = KDF_ALG_ARGON2ID13;
    segment_vec[kdf_metadata_index + KDF_SENTINEL_OFFSET] = KDF_SENTINEL;
    std::ranges::copy(salt, segment_vec.begin() + static_cast<std::ptrdiff_t>(kdf_metadata_index + KDF_SALT_OFFSET));
    std::ranges::copy(
        stream_header,
        segment_vec.begin() + static_cast<std::ptrdiff_t>(kdf_metadata_index + KDF_NONCE_OFFSET));
    // Record what the key was actually derived with, so these costs can be
    // retuned later without stranding images written today.
    updateValue(
        segment_vec,
        kdf_metadata_index + KDF_OPSLIMIT_OFFSET,
        static_cast<std::size_t>(KDF_PARAMS_CURRENT.opslimit),
        KDF_COST_FIELD_BYTES);
    updateValue(
        segment_vec,
        kdf_metadata_index + KDF_MEMLIMIT_OFFSET,
        KDF_PARAMS_CURRENT.memlimit,
        KDF_COST_FIELD_BYTES);
}

void deriveStreamKeyMaterial(
    std::span<const Byte> metadata,
    std::size_t kdf_metadata_index,
    const KdfParams& params,
    RecoveryKey& recovery_key,
    Key& key,
    StreamHeader& stream_header) {

    requireSpanRange(metadata, kdf_metadata_index, KDF_METADATA_REGION_BYTES, CORRUPT_FILE_ERROR);
    requireSpanRange(metadata, kdf_metadata_index + KDF_SALT_OFFSET, Salt{}.size(), CORRUPT_FILE_ERROR);
    requireSpanRange(metadata, kdf_metadata_index + KDF_NONCE_OFFSET, stream_header.size(), CORRUPT_FILE_ERROR);

    Salt salt{};
    std::ranges::copy_n(
        metadata.begin() + static_cast<std::ptrdiff_t>(kdf_metadata_index + KDF_SALT_OFFSET),
        static_cast<std::ptrdiff_t>(salt.size()),
        salt.begin());
    deriveKeyFromRecoveryKey(key, recovery_key, salt, params);
    // KEY is no longer needed after key derivation on the recover path.
    recovery_key.wipe();

    std::ranges::copy_n(
        metadata.begin() + static_cast<std::ptrdiff_t>(kdf_metadata_index + KDF_NONCE_OFFSET),
        static_cast<std::ptrdiff_t>(stream_header.size()),
        stream_header.begin());
}

} // namespace

// Max ciphertext reconstructable from EXIF + two Photoshop datasets + XMP
// base64 overflow — matches buildBlueskySegments packing limits — and never
// above the program's Bluesky cap.
// Not constexpr: the XMP template is a generated array defined in another
// translation unit (template_assets.cpp), so its size is not known here.
// Its inputs are process-lifetime constants, so the value is computed once.
std::size_t maxBlueskyEmbeddedCipherCapacity() {
    static const std::size_t capacity = [] {
        const std::size_t xmp_overhead = checkedAdd(
            xmpSegmentTemplateBytes().size(),
            bluesky_layout::XMP_FOOTER_SIZE,
            "Internal Error: Bluesky XMP layout overflow.");
        throwIf(
            xmp_overhead >= bluesky_layout::XMP_SEGMENT_SIZE_LIMIT,
            "Internal Error: Corrupt Bluesky XMP segment template.");
        const std::size_t max_xmp_b64 =
            bluesky_layout::XMP_SEGMENT_SIZE_LIMIT - xmp_overhead;
        // Floor to a whole base64 quartet, then decoded binary length.
        const std::size_t max_xmp_binary = (max_xmp_b64 / 4) * 3;

        const std::size_t packer_capacity = checkedAdd(
            checkedAdd(
                bluesky_layout::EXIF_SEGMENT_DATA_SIZE_LIMIT,
                bluesky_layout::FIRST_DATASET_SIZE_LIMIT,
                "Internal Error: Bluesky capacity overflow."),
            checkedAdd(
                bluesky_layout::LAST_DATASET_SIZE_LIMIT,
                max_xmp_binary,
                "Internal Error: Bluesky capacity overflow."),
            "Internal Error: Bluesky capacity overflow.");
        return std::min(packer_capacity, MAX_EMBEDDED_CIPHERTEXT_BLUESKY);
    }();
    return capacity;
}

BlueskySegmentSplit blueskySegmentSplit(std::size_t encrypted_size) {
    std::size_t rest = encrypted_size;
    const auto take = [&rest](std::size_t limit) {
        const std::size_t share = std::min(rest, limit);
        rest -= share;
        return share;
    };
    BlueskySegmentSplit split;
    split.exif = take(bluesky_layout::EXIF_SEGMENT_DATA_SIZE_LIMIT);
    split.first_dataset = take(bluesky_layout::FIRST_DATASET_SIZE_LIMIT);
    split.second_dataset = take(bluesky_layout::LAST_DATASET_SIZE_LIMIT);
    split.xmp = rest;
    return split;
}

namespace {

void validateBlueskyExifCapacity(
    std::span<const Byte> image,
    std::size_t embedded_file_size) {

    // The Bluesky template sits at file offset 0: SOI (FF D8), APP1 (FF E1),
    // then the 2-byte big-endian EXIF segment length at offset 4.
    constexpr std::size_t EXIF_MARKER_INDEX = 2;
    static_assert(bluesky_layout::EXIF_SEGMENT_SIZE_INDEX == EXIF_MARKER_INDEX + 2);
    requireSpanRange(image, 0, EXIF_MARKER_INDEX + 4, CORRUPT_FILE_ERROR);
    throwIf(
        image[0] != 0xFF || image[1] != 0xD8 ||
        image[EXIF_MARKER_INDEX] != JPEG_EXIF_MARKER[0] ||
        image[EXIF_MARKER_INDEX + 1] != JPEG_EXIF_MARKER[1],
        CORRUPT_FILE_ERROR);

    const std::size_t exif_segment_size = getValue(image, bluesky_layout::EXIF_SEGMENT_SIZE_INDEX, 2);
    // JPEG segment length includes the 2-byte length field itself; minimum is 2.
    throwIf(exif_segment_size < 2, CORRUPT_FILE_ERROR);

    // Exclusive end index of the APP1 segment: marker (2) + length value.
    const std::size_t exif_end = checkedAdd(
        EXIF_MARKER_INDEX,
        checkedAdd(2uz, exif_segment_size, CORRUPT_FILE_ERROR),
        CORRUPT_FILE_ERROR);

    const std::size_t payload_start = BLUESKY_CIPHER_LAYOUT.encrypted_payload_start_index;
    throwIf(payload_start >= exif_end, CORRUPT_FILE_ERROR);
    const std::size_t available_exif_payload = exif_end - payload_start;

    // Hard ceiling from the multi-segment packer (and the program Bluesky cap).
    const std::size_t max_capacity = maxBlueskyEmbeddedCipherCapacity();
    throwIf(embedded_file_size > max_capacity, CORRUPT_FILE_ERROR);

    if (embedded_file_size <= bluesky_layout::EXIF_SEGMENT_DATA_SIZE_LIMIT) {
        // Single-segment: the entire ciphertext must live inside this APP1.
        throwIf(embedded_file_size > available_exif_payload, CORRUPT_FILE_ERROR);
    } else {
        // Overflow path: first chunk is always the full EXIF payload limit;
        // APP1 must provide at least that many bytes after payload_start.
        throwIf(available_exif_payload < bluesky_layout::EXIF_SEGMENT_DATA_SIZE_LIMIT, CORRUPT_FILE_ERROR);
    }
}

// Shared conceal-side key schedule: validate the template's KDF region, mint a
// fresh KEY, derive the stream key from it, then run `encrypt`. Keeping the
// sequence in one place means no embedding path can drift from it.
//
// `encrypt(filename_prefix, key, stream_header, commit_metadata)` fills the
// stream header and must call commit_metadata exactly once, after the header
// is filled and before anything reads or writes out the metadata region. The
// path decides when: the streaming default path commits before its first
// output byte, the buffered paths once encryption is done. Each commit draws
// fresh random filler for the region, so a second one would leave the
// in-memory metadata different from what was already written; the count is
// checked rather than trusted.
template<typename EncryptFn>
[[nodiscard]] RecoveryKey encryptWithFreshRecoveryKey(
    vBytes& segment_vec,
    std::size_t kdf_metadata_index,
    const std::string& data_filename,
    EncryptFn&& encrypt,
    CarrierKey128* out_carrier_key = nullptr) {

    requireSpanRange(segment_vec, kdf_metadata_index, KDF_METADATA_REGION_BYTES, "Internal Error: Corrupt key metadata.");
    FilenamePrefix filename_prefix = makeFilenamePrefix(data_filename);
    WipePodGuard<FilenamePrefix> filename_prefix_wipe{filename_prefix};

    SecureBuffer<Key> key;
    Salt salt{};
    StreamHeader stream_header{};

    RecoveryKey recovery_key = generateRecoveryKey();
    do {
        randombytes_buf(salt.data(), salt.size());
    } while (salt == CARRIER_V3_KDF_SALT);
    if (out_carrier_key != nullptr && worker_team::availableCpus() >= 2U) {
        std::atomic<unsigned> next_task{0};
        std::atomic<bool> failed{false};
        worker_team::run(2, failed, [&] {
            while (!failed.load(std::memory_order_relaxed)) {
                const unsigned task = next_task.fetch_add(1U, std::memory_order_relaxed);
                if (task == 0U) {
                    deriveKeyFromRecoveryKey(key.buf, recovery_key, salt, KDF_PARAMS_CURRENT);
                } else if (task == 1U) {
                    deriveCarrierKey128FromRecoveryKey(recovery_key, *out_carrier_key);
                } else {
                    break;
                }
            }
        });
    } else {
        deriveKeyFromRecoveryKey(key.buf, recovery_key, salt, KDF_PARAMS_CURRENT);
        if (out_carrier_key != nullptr) {
            deriveCarrierKey128FromRecoveryKey(recovery_key, *out_carrier_key);
        }
    }
    std::size_t commits = 0;
    const auto commit_metadata = [&] {
        throwIf(commits != 0, "Internal Error: Key metadata committed twice.");
        storeKdfMetadata(segment_vec, kdf_metadata_index, salt, stream_header);
        ++commits;
    };
    encrypt(filename_prefix.view(), key.buf, stream_header, commit_metadata);
    throwIf(commits != 1, "Internal Error: Key metadata was not committed.");
    return recovery_key;
}

} // namespace

RecoveryKey encryptDataFileForBluesky(
    vBytes& segment_vec,
    InputFile& data_input,
    std::size_t input_size,
    const std::string& data_filename,
    bool is_data_compressed) {

    return encryptWithFreshRecoveryKey(
        segment_vec,
        BLUESKY_CIPHER_LAYOUT.template_kdf_metadata_index,
        data_filename,
        [&](std::span<const Byte> filename_prefix, const Key& key, StreamHeader& stream_header,
            const auto& commit_metadata) {
            vBytes encrypted_vec;
            // Guard must outlive the encrypt call: a throw partway through (e.g. signal
            // cancellation) still leaves partial ciphertext in the buffer to wipe.
            WipeBytesGuard encrypted_wipe{encrypted_vec};

            encryptFileWithSecretStreamPrefixed(
                data_input,
                input_size,
                filename_prefix,
                streamModeByte(is_data_compressed),
                key,
                stream_header,
                encrypted_vec);
            buildBlueskySegments(segment_vec, encrypted_vec);
            // The metadata region sits ahead of where the segments insert the
            // payload, so it is unaffected by building them.
            commit_metadata();
        });
}

RecoveryKey encryptDataFileToSink(
    vBytes& segment_vec,
    InputFile& data_input,
    std::size_t input_size,
    const std::string& data_filename,
    bool is_data_compressed,
    const std::function<void()>& begin_output,
    const std::function<void(std::span<const Byte>)>& append_encrypted) {

    return encryptWithFreshRecoveryKey(
        segment_vec,
        ICC_CIPHER_LAYOUT.template_kdf_metadata_index,
        data_filename,
        [&](std::span<const Byte> filename_prefix, const Key& key, StreamHeader& stream_header,
            const auto& commit_metadata) {
            bool output_begun = false;
            encryptFileWithSecretStreamPrefixedToSink(
                data_input,
                input_size,
                filename_prefix,
                streamModeByte(is_data_compressed),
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
    vBytes& kdf_metadata,
    vBytes& encrypted_vec,
    InputFile& data_input,
    std::size_t input_size,
    const std::string& data_filename,
    bool is_data_compressed,
    CarrierKey128* out_carrier_key) {

    kdf_metadata.assign(KDF_METADATA_REGION_BYTES, 0);
    return encryptWithFreshRecoveryKey(
        kdf_metadata,
        0,
        data_filename,
        [&](std::span<const Byte> filename_prefix, const Key& key, StreamHeader& stream_header,
            const auto& commit_metadata) {
            encryptFileWithSecretStreamPrefixed(
                data_input,
                input_size,
                filename_prefix,
                streamModeByte(is_data_compressed),
                key,
                stream_header,
                encrypted_vec);
            commit_metadata();
        },
        out_carrier_key);
}

void prepareDecryptKeyFromKdfMetadata(
    std::span<const Byte> kdf_metadata,
    RecoveryKey& recovery_key,
    Key& out_key,
    StreamHeader& out_stream_header) {

    throwIf(
        kdf_metadata.size() != KDF_METADATA_REGION_BYTES,
        CORRUPT_FILE_ERROR);
    throwIf(
        !hasKdfMetadataV5(kdf_metadata, 0),
        "File Extraction Error: Carrier encryption metadata is corrupt or unsupported.");

    // Resolved before Argon2id runs: an image declaring costs we will not
    // run is rejected outright.
    const KdfParams kdf_params = readKdfParams(kdf_metadata, 0);

    deriveStreamKeyMaterial(
        kdf_metadata,
        0,
        kdf_params,
        recovery_key,
        out_key,
        out_stream_header);
}

void prepareDecryptKeyFromMetadata(
    std::span<const Byte> metadata_vec,
    bool isBlueskyFile,
    Key& out_key,
    StreamHeader& out_stream_header,
    const std::function<void()>& on_key_entered) {

    const EmbeddedCipherLayout& cipher_layout = embeddedCipherLayout(isBlueskyFile);
    const std::size_t kdf_metadata_index = cipher_layout.embedded_kdf_metadata_index;

    requireSpanRange(metadata_vec, kdf_metadata_index, KDF_METADATA_REGION_BYTES, CORRUPT_FILE_ERROR);

    // Reject unsupported metadata before prompting: there is no point asking
    // for a KEY we cannot use.
    throwIf(!hasKdfMetadataV5(metadata_vec, kdf_metadata_index),
        "File Decryption Error: Unsupported encrypted file format. Images made before jdvrif v10 need the legacy jdvrif release.");

    if (isBlueskyFile) {
        requireSpanRange(metadata_vec, cipher_layout.file_size_index, 4, CORRUPT_FILE_ERROR);
        validateBlueskyExifCapacity(
            metadata_vec,
            getValue(metadata_vec, cipher_layout.file_size_index, 4));
    }

    // Same pre-prompt resolution as the coefficient-carrier path above.
    const KdfParams kdf_params =
        readKdfParams(metadata_vec, kdf_metadata_index);

    RecoveryKey recovery_key = getRecoveryKey();
    if (on_key_entered) on_key_entered();
    deriveStreamKeyMaterial(
        metadata_vec,
        kdf_metadata_index,
        kdf_params,
        recovery_key,
        out_key,
        out_stream_header);
    // recovery_key already wiped inside deriveStreamKeyMaterial.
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
    throwIf(!is_data_compressed && output_size == 0, "File Extraction Error: Output file is empty.");

    result.filename = std::move(decrypted_filename);
    result.output_size = output_size;
    result.stored_size = stored_size;
    return result;
}
