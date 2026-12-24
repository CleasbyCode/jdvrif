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

[[nodiscard]] std::array<Byte, STREAM_FRAME_LEN_BYTES> encodeFrameLength(std::size_t frame_len) {
    throwIf(frame_len > static_cast<std::size_t>(std::numeric_limits<uint32_t>::max()), CHUNK_LIMIT_ERROR);
    return storeBe32(static_cast<std::uint32_t>(frame_len));
}

// A frame length is written as 32 bits; the chunk buffer bounds every frame.
static_assert(std::tuple_size_v<CipherChunk> <= std::numeric_limits<uint32_t>::max());

[[nodiscard]] std::span<const Byte> pushSecretStreamFrameSpan(
    crypto_secretstream_xchacha20poly1305_state& state,
    std::span<const Byte> plain_chunk,
    std::span<const Byte> associated_data,
    bool is_final,
    std::span<Byte> cipher_buf) {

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

    return std::span<const Byte>(cipher_buf.data(), cipher_size);
}

[[nodiscard]] std::size_t firstChunkSize(std::size_t input_size, std::size_t prefix_size) {
    throwIf(input_size == 0, "Data File Error: File is empty.");
    throwIf(prefix_size > MAX_FILENAME_PREFIX_BYTES, "Internal Error: Filename prefix too large.");
    return std::min(STREAM_CHUNK_SIZE, checkedAdd(input_size, prefix_size, ENCRYPT_OVERFLOW_ERROR));
}

template<typename ChunkFn>
void forEachPrefixedPlainChunkFromFile(
    InputFile& input,
    std::size_t input_size,
    std::span<const Byte> prefix_plaintext,
    ChunkFn&& chunk_fn) {

    const std::size_t chunk_size = firstChunkSize(input_size, prefix_plaintext.size());
    input.rewind("Read Error: Failed while reading input file.");

    vBytes in_chunk(chunk_size);
    WipeBytesGuard in_chunk_guard{in_chunk};
    std::size_t offset = prefix_plaintext.size();
    if (offset != 0) std::memcpy(in_chunk.data(), prefix_plaintext.data(), offset);

    std::size_t input_left = input_size;
    while (input_left > 0) {
        throwIfSignalCancellationRequested();
        const std::size_t take = std::min(chunk_size - offset, input_left);
        const std::size_t read_count = input.readSome(
            std::span<Byte>(in_chunk).subspan(offset, take),
            "Read Error: Failed while reading input file.");
        throwIf(read_count != take, "Read Error: Failed to read full input while encrypting.");
        input_left -= take;
        chunk_fn(std::span<const Byte>(in_chunk.data(), offset + take), input_left == 0);
        offset = 0;
    }

    input.requireEnd("Read Error: Input file changed while encrypting.");
    throwIfSignalCancellationRequested();
}

template<typename ChunkFn>
void forEachPrefixedPlainChunkFromMemory(
    std::span<const Byte> input,
    std::size_t input_size,
    std::span<const Byte> prefix_plaintext,
    ChunkFn&& chunk_fn) {

    const std::size_t first_size = firstChunkSize(input_size, prefix_plaintext.size());
    throwIf(input.size() != input_size, "Internal Error: Plaintext size accounting mismatch.");
    throwIfSignalCancellationRequested();

    std::size_t input_offset = 0;
    if (!prefix_plaintext.empty()) {
        vBytes first_chunk(first_size);
        WipeBytesGuard first_chunk_guard{first_chunk};
        input_offset = first_size - prefix_plaintext.size();
        std::memcpy(first_chunk.data(), prefix_plaintext.data(), prefix_plaintext.size());
        std::memcpy(first_chunk.data() + prefix_plaintext.size(), input.data(), input_offset);
        chunk_fn(std::span<const Byte>(first_chunk), input_offset == input_size);
    }

    while (input_offset < input_size) {
        throwIfSignalCancellationRequested();
        const std::size_t take = std::min(STREAM_CHUNK_SIZE, input_size - input_offset);
        const bool is_final = (input_offset + take == input_size);
        chunk_fn(input.subspan(input_offset, take), is_final);
        input_offset += take;
    }
    throwIfSignalCancellationRequested();
}

template<typename ChunkFn>
void forEachPrefixedPlainChunk(
    const EncryptionInput& input,
    std::span<const Byte> prefix_plaintext,
    ChunkFn&& chunk_fn) {
    if (input.file != nullptr) {
        forEachPrefixedPlainChunkFromFile(*input.file, input.size, prefix_plaintext, std::forward<ChunkFn>(chunk_fn));
    } else {
        forEachPrefixedPlainChunkFromMemory(input.memory, input.size, prefix_plaintext, std::forward<ChunkFn>(chunk_fn));
    }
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
template<typename FrameDestination>
void encryptPrefixedSecretStream(
    const EncryptionInput& input,
    std::span<const Byte> prefix_plaintext,
    const Key& key,
    StreamHeader& header,
    FrameDestination&& destination) {

    SecretStreamState stream_state;
    throwIf(
        crypto_secretstream_xchacha20poly1305_init_push(&stream_state.buf, header.data(), key.data()) != 0,
        "crypto_secretstream init_push failed");
    const std::array<Byte, 1> associated_data{streamModeByte(input.is_compressed)};

    forEachPrefixedPlainChunk(
        input,
        prefix_plaintext,
        [&](std::span<const Byte> plain_chunk, bool is_final) {
            throwIfSignalCancellationRequested();
            const std::size_t cipher_size =
                checkedAdd(plain_chunk.size(), STREAM_ABYTES, ENCRYPT_OVERFLOW_ERROR);
            const auto frame_len = encodeFrameLength(cipher_size);
            const std::span<Byte> dst = destination.prepare(cipher_size, frame_len);
            const std::span<const Byte> cipher_frame = pushSecretStreamFrameSpan(
                stream_state.buf, plain_chunk, associated_data, is_final, dst);
            destination.commit(frame_len, cipher_frame);
        });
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
    const EncryptionInput& input,
    std::span<const Byte> prefix_plaintext,
    const Key& key,
    StreamHeader& header,
    vBytes& output_vec) {

    const std::size_t total_plain_size = checkedAdd(input.size, prefix_plaintext.size(), ENCRYPT_OVERFLOW_ERROR);

    output_vec.clear();
    output_vec.reserve(computeStreamEncryptedSize(total_plain_size));

    struct VectorFrameDestination {
        vBytes& out;

        [[nodiscard]] std::span<Byte> prepare(
            std::size_t cipher_size,
            const std::array<Byte, STREAM_FRAME_LEN_BYTES>& frame_len) {
            const std::size_t old_size = out.size();
            const std::size_t next_size = checkedAdd(
                checkedAdd(old_size, frame_len.size(), ENCRYPT_OVERFLOW_ERROR),
                cipher_size,
                ENCRYPT_OVERFLOW_ERROR);
            out.resize(next_size);
            std::memcpy(out.data() + old_size, frame_len.data(), frame_len.size());
            return std::span<Byte>(out.data() + old_size + frame_len.size(), cipher_size);
        }

        void commit(const std::array<Byte, STREAM_FRAME_LEN_BYTES>&, std::span<const Byte>) const noexcept {}
    };

    encryptPrefixedSecretStream(
        input, prefix_plaintext, key, header, VectorFrameDestination{output_vec});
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

    struct SinkFrameDestination {
        std::span<Byte> buf;
        const std::function<void(std::span<const Byte>)>& emit;

        [[nodiscard]] std::span<Byte> prepare(
            std::size_t,
            const std::array<Byte, STREAM_FRAME_LEN_BYTES>&) const noexcept {
            return buf;
        }

        void commit(
            const std::array<Byte, STREAM_FRAME_LEN_BYTES>& frame_len,
            std::span<const Byte> cipher_frame) const {
            emit(frame_len);
            emit(cipher_frame);
        }
    };

    encryptPrefixedSecretStream(
        input, prefix_plaintext, key, header, SinkFrameDestination{cipher_chunk, emit});
}
