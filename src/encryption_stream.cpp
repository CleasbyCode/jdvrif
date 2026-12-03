#include "encryption_internal.h"
#include "binary_io.h"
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

[[nodiscard]] std::array<Byte, STREAM_FRAME_LEN_BYTES> encodeFrameLength(std::size_t frame_len) {
    throwIf(frame_len > static_cast<std::size_t>(std::numeric_limits<uint32_t>::max()), CHUNK_LIMIT_ERROR);
    return storeBe32(static_cast<std::uint32_t>(frame_len));
}

constexpr std::size_t STREAM_ABYTES = crypto_secretstream_xchacha20poly1305_ABYTES;
// A frame length is written as 32 bits; the chunk buffer bounds every frame.
static_assert(std::tuple_size_v<CipherChunk> <= std::numeric_limits<uint32_t>::max());

template<typename EmitFrameFn>
void pushSecretStreamFrameSpan(
    crypto_secretstream_xchacha20poly1305_state& state,
    std::span<const Byte> plain_chunk,
    std::span<const Byte> associated_data,
    bool is_final,
    std::span<Byte> cipher_buf,
    EmitFrameFn&& emit_frame) {

    throwIf(cipher_buf.size() < STREAM_ABYTES ||
                plain_chunk.size() > cipher_buf.size() - STREAM_ABYTES,
            CHUNK_LIMIT_ERROR);
    const std::size_t cipher_size = plain_chunk.size() + STREAM_ABYTES;
    unsigned long long written = 0;
    const unsigned char tag = is_final ? crypto_secretstream_xchacha20poly1305_TAG_FINAL : 0;

    const int push_rc = crypto_secretstream_xchacha20poly1305_push(
        &state, cipher_buf.data(), &written,
        plain_chunk.data(), static_cast<unsigned long long>(plain_chunk.size()),
        associated_data.data(), static_cast<unsigned long long>(associated_data.size()),
        tag);
    throwIf(push_rc != 0, "crypto_secretstream push failed");
    throwIf(written != cipher_size, "crypto_secretstream push produced unexpected size");

    emit_frame(std::span<const Byte>(cipher_buf.data(), cipher_size));
}

template<typename ChunkFn>
void forEachPrefixedPlainChunkFromFile(
    InputFile& input,
    std::size_t input_size,
    std::span<const Byte> prefix_plaintext,
    ChunkFn&& chunk_fn) {

    throwIf(input_size == 0, "Data File Error: File is empty.");
    const std::size_t total_plain = checkedAdd(input_size, prefix_plaintext.size(), ENCRYPT_OVERFLOW_ERROR);

    input.rewind("Read Error: Failed while reading input file.");

    vBytes in_chunk(std::min(STREAM_CHUNK_SIZE, total_plain));
    WipeBytesGuard in_chunk_guard{in_chunk};

    std::size_t prefix_offset = 0;
    std::size_t input_left = input_size;

    while (prefix_offset < prefix_plaintext.size() || input_left > 0) {
        throwIfSignalCancellationRequested();
        std::size_t filled = 0;

        if (prefix_offset < prefix_plaintext.size()) {
            const std::size_t prefix_bytes = std::min(in_chunk.size(), prefix_plaintext.size() - prefix_offset);
            std::memcpy(
                in_chunk.data(),
                prefix_plaintext.data() + static_cast<std::ptrdiff_t>(prefix_offset),
                prefix_bytes);
            prefix_offset += prefix_bytes;
            filled = prefix_bytes;
        }

        if (filled < in_chunk.size() && input_left > 0) {
            const std::size_t file_bytes = std::min(in_chunk.size() - filled, input_left);
            const std::size_t read_count = input.readSome(
                std::span<Byte>(in_chunk).subspan(filled, file_bytes),
                "Read Error: Failed while reading input file.");
            throwIf(read_count != file_bytes, "Read Error: Failed to read full input while encrypting.");

            filled += file_bytes;
            input_left -= file_bytes;
        }

        throwIf(filled == 0, "Internal Error: Plaintext size accounting mismatch.");

        const bool is_final = (prefix_offset == prefix_plaintext.size() && input_left == 0);
        chunk_fn(std::span<const Byte>(in_chunk.data(), filled), is_final);
    }

    input.requireEnd("Read Error: Input file changed while encrypting.");
    throwIfSignalCancellationRequested();
}

[[nodiscard]] std::size_t computeStreamEncryptedSize(std::size_t plaintext_size) {
    if (plaintext_size == 0) return 0;
    const std::size_t chunk_count = 1 + ((plaintext_size - 1) / STREAM_CHUNK_SIZE);
    const std::size_t per_chunk_overhead = STREAM_ABYTES + STREAM_FRAME_LEN_BYTES;

    throwIf(
        chunk_count > (std::numeric_limits<std::size_t>::max() - plaintext_size) / per_chunk_overhead,
        ENCRYPT_OVERFLOW_ERROR);
    return plaintext_size + chunk_count * per_chunk_overhead;
}
} // namespace

[[nodiscard]] std::size_t computeStreamEncryptedSizePrefixed(
    std::size_t input_plaintext_size,
    std::size_t prefix_plaintext_size) {
    throwIf(
        prefix_plaintext_size > std::numeric_limits<std::size_t>::max() - input_plaintext_size,
        ENCRYPT_OVERFLOW_ERROR);
    return computeStreamEncryptedSize(input_plaintext_size + prefix_plaintext_size);
}

void encryptFileWithSecretStreamPrefixed(
    InputFile& data_input,
    std::size_t input_size,
    std::span<const Byte> prefix_plaintext,
    Byte authenticated_mode,
    const Key& key,
    StreamHeader& header,
    vBytes& output_vec) {

    const std::size_t total_plain_size = checkedAdd(input_size, prefix_plaintext.size(), ENCRYPT_OVERFLOW_ERROR);

    output_vec.clear();
    output_vec.reserve(computeStreamEncryptedSize(total_plain_size));

    SecretStreamState stream_state;
    throwIf(
        crypto_secretstream_xchacha20poly1305_init_push(&stream_state.buf, header.data(), key.data()) != 0,
        "crypto_secretstream init_push failed");
    const std::array<Byte, 1> associated_data{authenticated_mode};

    forEachPrefixedPlainChunkFromFile(
        data_input,
        input_size,
        prefix_plaintext,
        [&](std::span<const Byte> plain_chunk, bool is_final) {
            throwIfSignalCancellationRequested();
            const std::size_t cipher_size = checkedAdd(plain_chunk.size(), STREAM_ABYTES, ENCRYPT_OVERFLOW_ERROR);
            const auto frame_len = encodeFrameLength(cipher_size);
            const std::size_t old_size = output_vec.size();
            const std::size_t next_size = checkedAdd(
                checkedAdd(old_size, frame_len.size(), ENCRYPT_OVERFLOW_ERROR),
                cipher_size,
                ENCRYPT_OVERFLOW_ERROR);
            output_vec.resize(next_size);
            std::memcpy(output_vec.data() + old_size, frame_len.data(), frame_len.size());
            Byte* const dst = output_vec.data() + old_size + frame_len.size();
            pushSecretStreamFrameSpan(
                stream_state.buf, plain_chunk, associated_data, is_final,
                std::span<Byte>(dst, cipher_size),
                [](std::span<const Byte>) {});
        });
}

void encryptFileWithSecretStreamPrefixedToSink(
    InputFile& data_input,
    std::size_t input_size,
    std::span<const Byte> prefix_plaintext,
    Byte authenticated_mode,
    const Key& key,
    StreamHeader& header,
    const std::function<void(std::span<const Byte>)>& emit) {

    const std::size_t total_plain_size = checkedAdd(input_size, prefix_plaintext.size(), ENCRYPT_OVERFLOW_ERROR);

    SecretStreamState stream_state;
    throwIf(
        crypto_secretstream_xchacha20poly1305_init_push(&stream_state.buf, header.data(), key.data()) != 0,
        "crypto_secretstream init_push failed");

    vBytes cipher_chunk(std::min(STREAM_CHUNK_SIZE, std::max<std::size_t>(total_plain_size, 1U)) + STREAM_ABYTES);
    WipeBytesGuard cipher_chunk_guard{cipher_chunk};
    const std::array<Byte, 1> associated_data{authenticated_mode};

    forEachPrefixedPlainChunkFromFile(
        data_input,
        input_size,
        prefix_plaintext,
        [&](std::span<const Byte> plain_chunk, bool is_final) {
            throwIfSignalCancellationRequested();
            pushSecretStreamFrameSpan(
                stream_state.buf, plain_chunk, associated_data, is_final,
                std::span<Byte>(cipher_chunk),
                [&](std::span<const Byte> cipher_frame) {
                    const auto frame_len = encodeFrameLength(cipher_frame.size());
                    emit(frame_len);
                    emit(cipher_frame);
                });
        });
}
