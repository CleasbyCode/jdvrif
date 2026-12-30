#include "encryption_internal.h"
#include "file_utils.h"
#include "signal_utils.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <span>

namespace {
constexpr const char* ENCRYPT_OVERFLOW_ERROR = "File Size Error: Encrypted output overflow.";
constexpr const char* CHUNK_LIMIT_ERROR = "File Size Error: Stream chunk exceeds size limit.";
static_assert(std::tuple_size_v<CipherChunk> <= std::numeric_limits<std::uint32_t>::max());

[[nodiscard]] std::size_t computeStreamEncryptedSize(std::size_t plaintext_size) {
    if (plaintext_size == 0) return 0;
    const std::size_t chunk_count = 1 + ((plaintext_size - 1) / STREAM_CHUNK_SIZE);
    constexpr std::size_t per_chunk_overhead = STREAM_ABYTES + STREAM_FRAME_LEN_BYTES;
    throwIf(chunk_count > (std::numeric_limits<std::size_t>::max() - plaintext_size) / per_chunk_overhead,
            ENCRYPT_OVERFLOW_ERROR);
    return plaintext_size + chunk_count * per_chunk_overhead;
}

[[nodiscard]] std::span<const Byte> pushSecretStreamFrameSpan(
    crypto_secretstream_xchacha20poly1305_state& state,
    std::span<const Byte> plain,
    std::span<const Byte> ad,
    bool is_final,
    std::span<Byte> dst) {
    throwIf(dst.size() < STREAM_ABYTES || plain.size() > dst.size() - STREAM_ABYTES, CHUNK_LIMIT_ERROR);
    const std::size_t cipher_size = plain.size() + STREAM_ABYTES;
    unsigned long long written = 0;
    const unsigned char tag = is_final ? crypto_secretstream_xchacha20poly1305_TAG_FINAL : 0;
    const int rc = crypto_secretstream_xchacha20poly1305_push(
        &state, dst.data(), &written,
        plain.data(), static_cast<unsigned long long>(plain.size()),
        ad.data(), static_cast<unsigned long long>(ad.size()), tag);
    throwIf(rc != 0, "crypto_secretstream push failed");
    throwIf(written != cipher_size, "crypto_secretstream push produced unexpected size");
    return std::span<const Byte>(dst.data(), cipher_size);
}

[[nodiscard]] std::size_t firstChunkSize(std::size_t input_size, std::size_t prefix_size) {
    throwIf(input_size == 0, "Data File Error: File is empty.");
    throwIf(prefix_size > MAX_FILENAME_PREFIX_BYTES, "Internal Error: Filename prefix too large.");
    return std::min(STREAM_CHUNK_SIZE, checkedAdd(input_size, prefix_size, ENCRYPT_OVERFLOW_ERROR));
}

template<typename ChunkFn>
void forEachPrefixedPlainChunkFromFile(
    InputFile& file,
    std::size_t input_size,
    std::span<const Byte> prefix,
    ChunkFn&& chunk_fn) {
    const std::size_t first_size = firstChunkSize(input_size, prefix.size());
    file.rewind("Read Error: Failed while reading input file.");
    vBytes in_chunk(first_size);
    WipeBytesGuard in_chunk_guard{in_chunk};
    std::size_t offset = prefix.size();
    if (offset != 0) std::memcpy(in_chunk.data(), prefix.data(), offset);

    std::size_t left = input_size;
    while (left > 0) {
        throwIfSignalCancellationRequested();
        const std::size_t take = std::min(first_size - offset, left);
        const std::size_t got = file.readSome(
            std::span<Byte>(in_chunk).subspan(offset, take),
            "Read Error: Failed while reading input file.");
        throwIf(got != take, "Read Error: Failed to read full input while encrypting.");
        left -= take;
        chunk_fn(std::span<const Byte>(in_chunk.data(), offset + take), left == 0);
        offset = 0;
    }
    file.requireEnd("Read Error: Input file changed while encrypting.");
    throwIfSignalCancellationRequested();
}

template<typename ChunkFn>
void forEachPrefixedPlainChunk(
    const EncryptionInput& input,
    std::span<const Byte> prefix,
    ChunkFn&& chunk_fn) {
    if (input.file != nullptr) {
        forEachPrefixedPlainChunkFromFile(*input.file, input.size, prefix, std::forward<ChunkFn>(chunk_fn));
        return;
    }
    const std::size_t first_size = firstChunkSize(input.size, prefix.size());
    throwIf(input.memory.size() != input.size, "Internal Error: Plaintext size accounting mismatch.");
    throwIfSignalCancellationRequested();
    std::size_t pos = 0;
    if (!prefix.empty()) {
        vBytes first_chunk(first_size);
        WipeBytesGuard first_chunk_guard{first_chunk};
        pos = first_size - prefix.size();
        std::memcpy(first_chunk.data(), prefix.data(), prefix.size());
        std::memcpy(first_chunk.data() + prefix.size(), input.memory.data(), pos);
        chunk_fn(std::span<const Byte>(first_chunk), pos == input.size);
    }
    while (pos < input.size) {
        throwIfSignalCancellationRequested();
        const std::size_t take = std::min(STREAM_CHUNK_SIZE, input.size - pos);
        chunk_fn(input.memory.subspan(pos, take), pos + take == input.size);
        pos += take;
    }
    throwIfSignalCancellationRequested();
}

template<typename PrepareFn, typename CommitFn>
void encryptPrefixedSecretStream(
    const EncryptionInput& input,
    std::span<const Byte> prefix,
    const Key& key,
    StreamHeader& header,
    PrepareFn&& prepare,
    CommitFn&& commit) {
    SecretStreamState stream_state;
    throwIf(crypto_secretstream_xchacha20poly1305_init_push(&stream_state.buf, header.data(), key.data()) != 0,
            "crypto_secretstream init_push failed");
    const std::array<Byte, 1> ad{streamModeByte(input.is_compressed)};

    forEachPrefixedPlainChunk(input, prefix, [&](std::span<const Byte> plain, bool is_final) {
        throwIfSignalCancellationRequested();
        const std::size_t cipher_size = checkedAdd(plain.size(), STREAM_ABYTES, ENCRYPT_OVERFLOW_ERROR);
        throwIf(cipher_size > std::numeric_limits<std::uint32_t>::max(), CHUNK_LIMIT_ERROR);
        const auto frame_len = storeBe32(static_cast<std::uint32_t>(cipher_size));
        const std::span<Byte> dst = prepare(cipher_size, frame_len);
        const std::span<const Byte> frame = pushSecretStreamFrameSpan(stream_state.buf, plain, ad, is_final, dst);
        commit(frame_len, frame);
    });
}
} // namespace

std::size_t computeStreamEncryptedSizePrefixed(
    std::size_t input_plaintext_size,
    std::size_t prefix_plaintext_size) {
    return computeStreamEncryptedSize(
        checkedAdd(input_plaintext_size, prefix_plaintext_size, ENCRYPT_OVERFLOW_ERROR));
}

void encryptFileWithSecretStreamPrefixed(
    const EncryptionInput& input,
    std::span<const Byte> prefix_plaintext,
    const Key& key,
    StreamHeader& header,
    vBytes& output_vec) {
    const std::size_t total_plain_size = checkedAdd(input.size, prefix_plaintext.size(), ENCRYPT_OVERFLOW_ERROR);
    output_vec.clear();
    output_vec.reserve(computeStreamEncryptedSize(total_plain_size));

    encryptPrefixedSecretStream(
        input, prefix_plaintext, key, header,
        [&](std::size_t cipher_size, const std::array<Byte, STREAM_FRAME_LEN_BYTES>& frame_len) {
            const std::size_t old_size = output_vec.size();
            const std::size_t next_size = checkedAdd(
                checkedAdd(old_size, frame_len.size(), ENCRYPT_OVERFLOW_ERROR),
                cipher_size, ENCRYPT_OVERFLOW_ERROR);
            output_vec.resize(next_size);
            std::memcpy(output_vec.data() + old_size, frame_len.data(), frame_len.size());
            return std::span<Byte>(output_vec.data() + old_size + frame_len.size(), cipher_size);
        },
        [](const auto&, std::span<const Byte>) noexcept {});
}

void encryptFileWithSecretStreamPrefixedToSink(
    const EncryptionInput& input,
    std::span<const Byte> prefix_plaintext,
    const Key& key,
    StreamHeader& header,
    const std::function<void(std::span<const Byte>)>& emit) {
    const std::size_t total_plain_size = checkedAdd(input.size, prefix_plaintext.size(), ENCRYPT_OVERFLOW_ERROR);
    vBytes cipher_chunk(std::min(STREAM_CHUNK_SIZE, std::max<std::size_t>(total_plain_size, 1U)) + STREAM_ABYTES);
    WipeBytesGuard cipher_chunk_guard{cipher_chunk};

    encryptPrefixedSecretStream(
        input, prefix_plaintext, key, header,
        [&](std::size_t, const auto&) noexcept { return std::span<Byte>(cipher_chunk); },
        [&](const std::array<Byte, STREAM_FRAME_LEN_BYTES>& frame_len, std::span<const Byte> frame) {
            emit(frame_len);
            emit(frame);
        });
}
