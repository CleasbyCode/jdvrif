#include "encryption_internal.h"
#include "cipher_source.h"
#include "file_utils.h"
#include "resource_limits.h"
#include "signal_utils.h"
#include "sliced_inflate.h"
#include "zlib_wipe_alloc.h"

#include <zlib.h>

#include <algorithm>
#include <format>
#include <limits>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>

namespace {
constexpr std::size_t STREAM_INFLATE_OUT_CHUNK_SIZE = 256 * 1024;
// OutputFile buffer for recovered plaintext. Full decrypt frames and inflate
// chunks are larger and bypass it; only short tails pass through, and
// OutputFile zeroes the buffer when it is destroyed.
constexpr std::size_t PLAINTEXT_OUTPUT_BUFFER_SIZE = 64 * 1024;
constexpr const char* CORRUPT_FILENAME_ERROR = "File Extraction Error: Corrupt encrypted filename metadata.";

template<typename ConsumeFn>
[[nodiscard]] bool pullSecretStreamFrame(
    crypto_secretstream_xchacha20poly1305_state& state,
    std::span<const Byte> cipher_frame,
    std::span<const Byte> associated_data,
    Byte* plain_dst,
    std::size_t plain_capacity,
    bool& has_final_tag,
    ConsumeFn&& consume) {

    if (cipher_frame.size() < STREAM_ABYTES || cipher_frame.size() > plain_capacity + STREAM_ABYTES) return false;

    const std::size_t max_plain_chunk = cipher_frame.size() - STREAM_ABYTES;
    unsigned long long plain_size = 0;
    unsigned char tag = 0;

    const int pull_rc = crypto_secretstream_xchacha20poly1305_pull(
        &state, plain_dst, &plain_size, &tag,
        cipher_frame.data(), cipher_frame.size(),
        associated_data.data(), static_cast<unsigned long long>(associated_data.size()));
    if (pull_rc != 0 || plain_size > max_plain_chunk) return false;
    // Conceal only ever emits TAG_MESSAGE and TAG_FINAL; refuse TAG_PUSH /
    // TAG_REKEY before passing any bytes to the consumer.
    if (tag != crypto_secretstream_xchacha20poly1305_TAG_MESSAGE &&
        tag != crypto_secretstream_xchacha20poly1305_TAG_FINAL) {
        return false;
    }
    if (plain_size > 0) {
        consume(std::span<const Byte>(plain_dst, static_cast<std::size_t>(plain_size)));
    }

    has_final_tag = (tag == crypto_secretstream_xchacha20poly1305_TAG_FINAL);
    return true;
}

template<typename ConsumeFn>
[[nodiscard]] bool decryptSecretStreamChunks(
    CipherSource& input,
    const Key& key,
    const StreamHeader& header,
    std::span<const Byte> associated_data,
    ConsumeFn&& consume) {

    SecretStreamState stream_state;
    if (crypto_secretstream_xchacha20poly1305_init_pull(&stream_state.buf, header.data(), key.data()) != 0) {
        return false;
    }

    constexpr std::size_t MAX_CIPHER_FRAME = std::tuple_size_v<CipherChunk>;
    const std::size_t remaining_payload = input.remaining() > STREAM_FRAME_LEN_BYTES
        ? input.remaining() - STREAM_FRAME_LEN_BYTES
        : 0;
    const std::size_t cipher_cap = std::min(MAX_CIPHER_FRAME, std::max(remaining_payload, STREAM_ABYTES));
    const std::size_t plain_cap = cipher_cap - STREAM_ABYTES;
    vBytes cipher_chunk(cipher_cap);
    vBytes plain_chunk(plain_cap);
    WipeBytesGuard cipher_guard{cipher_chunk};
    WipeBytesGuard plain_guard{plain_chunk};

    bool has_final_tag = false;
    while (true) {
        throwIfSignalCancellationRequested();
        std::array<Byte, STREAM_FRAME_LEN_BYTES> frame_len_bytes{};
        if (!input.tryRead(frame_len_bytes)) return false;

        const std::uint32_t frame_len = loadBe32(frame_len_bytes);
        if (frame_len > cipher_chunk.size() ||
            !input.tryRead(std::span<Byte>(cipher_chunk.data(), frame_len))) {
            return false;
        }
        if (!pullSecretStreamFrame(
                stream_state.buf,
                std::span<const Byte>(cipher_chunk.data(), frame_len),
                associated_data,
                plain_chunk.data(),
                plain_chunk.size(),
                has_final_tag,
                consume)) {
            return false;
        }
        if (has_final_tag) break;
    }

    // The final frame must end the ciphertext exactly.
    return input.remaining() == 0;
}

class StreamInflateToFile {
public:
    // output_stage is a StagingFile (link-free inode reached through
    // /proc/self/fd): the inode already exists, so this truncates rather than
    // exclusively creating a new named file.
    explicit StreamInflateToFile(const StagingFile& output_stage, resource_limits::RecoveredByteLimit limit)
        : output_(output_stage, PLAINTEXT_OUTPUT_BUFFER_SIZE), limit_(limit) {
        // zlib's history window holds recovered plaintext; wipe it on release.
        zlib_wipe_alloc::install(stream_);
        throwIf(inflateInit(&stream_) != Z_OK, "zlib: inflateInit failed");
    }

    StreamInflateToFile(const StreamInflateToFile&) = delete;
    StreamInflateToFile& operator=(const StreamInflateToFile&) = delete;

    // Only a fully constructed stream is destroyed, and construction ends
    // with a successful inflateInit.
    ~StreamInflateToFile() {
        inflateEnd(&stream_);
    }

    void consume(std::span<const Byte> compressed_chunk) {
        throwIfSignalCancellationRequested();
        if (compressed_chunk.empty()) return;
        throwIf(finished_, "zlib inflate error: trailing compressed data");
        throwIf(
            compressed_chunk.size() > static_cast<std::size_t>(std::numeric_limits<uInt>::max()),
            "zlib inflate error: compressed chunk exceeds supported size");

        stream_.next_in = const_cast<Byte*>(compressed_chunk.data());
        stream_.avail_in = static_cast<uInt>(compressed_chunk.size());

        while (stream_.avail_in > 0 && !finished_) {
            do {
                throwIfSignalCancellationRequested();
                stream_.next_out = out_chunk_.data();
                stream_.avail_out = static_cast<uInt>(out_chunk_.size());

                const int ret = inflate(&stream_, Z_NO_FLUSH);
                writeProduced(out_chunk_.size() - stream_.avail_out);

                if (ret == Z_STREAM_END) {
                    finished_ = true;
                    throwIf(stream_.avail_in != 0, "zlib inflate error: trailing compressed data");
                    break;
                }
                if (ret == Z_BUF_ERROR) {
                    throwIf(
                        stream_.avail_in > 0 && stream_.avail_out > 0,
                        "zlib inflate error: truncated or corrupt input");
                    break;
                }
                if (ret != Z_OK) throwInflateError(ret);
            } while (stream_.avail_out == 0);
        }
    }

    [[nodiscard]] std::size_t finish() {
        Byte empty_in = 0;
        while (!finished_) {
            throwIfSignalCancellationRequested();
            stream_.next_in = &empty_in;
            stream_.avail_in = 0;
            stream_.next_out = out_chunk_.data();
            stream_.avail_out = static_cast<uInt>(out_chunk_.size());

            const int ret = inflate(&stream_, Z_FINISH);
            writeProduced(out_chunk_.size() - stream_.avail_out);

            if (ret == Z_STREAM_END) {
                finished_ = true;
                break;
            }
            if (ret == Z_BUF_ERROR) {
                if (stream_.avail_out == 0) continue;
                throw std::runtime_error("zlib inflate error: truncated or corrupt input");
            }
            if (ret != Z_OK) throwInflateError(ret);
        }

        output_.close(WRITE_COMPLETE_ERROR);
        throwIf(output_size_ == 0, "Zlib Compression Error: Output file is empty. Inflating file failed.");
        return output_size_;
    }

private:
    [[noreturn]] void throwInflateError(int ret) const {
        throw std::runtime_error(std::format(
            "zlib inflate error: {}",
            stream_.msg ? stream_.msg : std::to_string(ret)));
    }

    void writeProduced(std::size_t produced) {
        if (produced == 0) return;
        // The running total is checked before each write, so output past the
        // ceiling never reaches the staging file.
        if (produced > limit_.bytes || output_size_ > limit_.bytes - produced) {
            if (limit_.local) resource_limits::throwRecoveredByteLimit(limit_);
            throw std::runtime_error("zlib inflate error: output exceeds safe size limit");
        }
        output_.write(std::span<const Byte>(out_chunk_.data(), produced), WRITE_COMPLETE_ERROR);
        output_size_ += produced;
    }

    z_stream stream_{};
    bool finished_{false};
    OutputFile output_;
    resource_limits::RecoveredByteLimit limit_;
    vBytes out_chunk_ = vBytes(STREAM_INFLATE_OUT_CHUNK_SIZE);
    // Recovered plaintext survives here even when a later frame fails to
    // authenticate. Wipe the entire allocation on every exit path.
    WipeBytesGuard out_chunk_wipe_{out_chunk_};
    std::size_t output_size_{0};
};

class FilenamePrefixExtractor {
public:
    FilenamePrefixExtractor() = default;
    FilenamePrefixExtractor(const FilenamePrefixExtractor&) = delete;
    FilenamePrefixExtractor& operator=(const FilenamePrefixExtractor&) = delete;

    // The whole allocation, not just the bytes read so far.
    ~FilenamePrefixExtractor() { wipeContainerCapacity(filename_); }

    template<typename PayloadFn>
    void consume(std::span<const Byte> chunk, PayloadFn&& payload_consume) {
        std::size_t pos = 0;

        if (!has_length_) {
            if (chunk.empty()) return;
            expected_len_ = chunk[pos++];
            has_length_ = true;
            throwIf(expected_len_ == 0, CORRUPT_FILENAME_ERROR);
            filename_.reserve(expected_len_);
        }

        if (filename_.size() < expected_len_) {
            const std::size_t need = expected_len_ - filename_.size();
            const std::size_t take = std::min(need, chunk.size() - pos);
            if (take > 0) {
                filename_.append(
                    reinterpret_cast<const char*>(chunk.data() + static_cast<std::ptrdiff_t>(pos)),
                    take);
                pos += take;
            }
        }

        if (pos < chunk.size()) {
            payload_consume(chunk.subspan(pos));
        }
    }

    [[nodiscard]] bool isComplete() const noexcept { return has_length_ && filename_.size() == expected_len_; }
    [[nodiscard]] const std::string& filename() const noexcept { return filename_; }

private:
    bool has_length_{false};
    std::size_t expected_len_{0};
    std::string filename_{};
};

void appendOutputChunkToFile(
    OutputFile& output,
    std::span<const Byte> chunk,
    std::size_t& output_size,
    const resource_limits::RecoveredByteLimit& limit) {
    if (chunk.size() > limit.bytes || output_size > limit.bytes - chunk.size()) {
        resource_limits::throwRecoveredByteLimit(limit);
    }
    output.write(chunk, WRITE_COMPLETE_ERROR);
    output_size += chunk.size();
}

} // namespace

[[nodiscard]] bool decryptSecretStreamToFileExtractingFilename(
    CipherSource& encrypted_input,
    const Key& key,
    const StreamHeader& header,
    bool is_compressed_payload,
    const StagingFile& output_stage,
    std::size_t& output_size,
    std::size_t& stored_size,
    std::string& decrypted_filename) {

    output_size = 0;
    stored_size = 0;
    decrypted_filename.clear();

    const std::array<Byte, 1> associated_data{streamModeByte(is_compressed_payload)};
    // One ceiling for raw and compressed payloads alike: the format's 3 GiB,
    // or JDVRIF_MAX_RECOVERED_BYTES when that is lower.
    const resource_limits::RecoveredByteLimit limit = resource_limits::recoveredByteLimit();
    std::optional<FilenamePrefixExtractor> prefix_extractor(std::in_place);
    // Decrypts the whole stream, splitting the filename prefix off the
    // plaintext and passing the rest to consume_payload. False when
    // authentication fails or the stream ends inside the filename.
    const auto decrypt_payload = [&](auto&& consume_payload) {
        const bool authenticated = decryptSecretStreamChunks(
            encrypted_input,
            key,
            header,
            associated_data,
            [&](std::span<const Byte> chunk) { prefix_extractor->consume(chunk, consume_payload); });
        return authenticated && prefix_extractor->isComplete();
    };

    if (is_compressed_payload) {
        const std::size_t stream_size = encrypted_input.remaining();
        const auto inflate_payload = [&](bool allow_slices) {
            std::optional<StreamInflateToFile> serial;
            std::optional<SlicedInflateToFile> sliced;
            if (!decrypt_payload([&](std::span<const Byte> payload) {
                    // Decide once, after authentication and filename removal.
                    if (!serial && !sliced) {
                        const unsigned workers = allow_slices ? slicedInflateWorkers(stream_size, payload) : 0;
                        if (workers) sliced.emplace(output_stage, limit, workers);
                        else serial.emplace(output_stage, limit);
                    }
                    stored_size += payload.size();
                    if (sliced) sliced->consume(payload);
                    else serial->consume(payload);
                })) {
                return false;
            }
            if (!serial && !sliced) throw std::runtime_error("zlib inflate error: truncated or corrupt input");
            output_size = sliced ? sliced->finish() : serial->finish();
            return true;
        };
        try {
            if (!inflate_payload(true)) return false;
        } catch (const NotSlicedStream&) {
            // All workers and their writer have been destroyed. The serial
            // writer truncates the stage and zlib gives the final verdict.
            encrypted_input.rewind();
            prefix_extractor.emplace();
            stored_size = 0;
            if (!inflate_payload(false)) return false;
        }
    } else {
        // Same StagingFile inode as the compressed path above.
        OutputFile output(output_stage, PLAINTEXT_OUTPUT_BUFFER_SIZE);
        if (!decrypt_payload([&](std::span<const Byte> payload) {
                appendOutputChunkToFile(output, payload, output_size, limit);
            })) {
            return false;
        }
        output.close(WRITE_COMPLETE_ERROR);
        throwIf(output_size == 0, "File Extraction Error: Output file is empty.");
        stored_size = output_size;
    }

    decrypted_filename = prefix_extractor->filename();
    return true;
}
