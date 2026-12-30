#include "encryption_internal.h"
#include "cipher_source.h"
#include "file_utils.h"
#include "resource_limits.h"
#include "signal_utils.h"
#include "sliced_inflate.h"
#include "zlib_wipe_alloc.h"

#include <zlib.h>

#include <algorithm>
#include <limits>
#include <optional>
#include <span>
#include <string>

namespace {
constexpr std::size_t STREAM_INFLATE_OUT_CHUNK_SIZE = 256 * 1024;
constexpr std::size_t PLAINTEXT_OUTPUT_BUFFER_SIZE = 64 * 1024;
constexpr const char* CORRUPT_FILENAME_ERROR = "File Extraction Error: Corrupt encrypted filename metadata.";

template<typename ConsumeFn>
[[nodiscard]] bool decryptSecretStreamChunks(
    CipherSource& input,
    const Key& key,
    const StreamHeader& header,
    std::span<const Byte> ad,
    ConsumeFn&& consume) {
    SecretStreamState stream_state;
    if (crypto_secretstream_xchacha20poly1305_init_pull(&stream_state.buf, header.data(), key.data()) != 0) {
        return false;
    }

    constexpr std::size_t MAX_CIPHER_FRAME = std::tuple_size_v<CipherChunk>;
    const std::size_t remaining = input.remaining() > STREAM_FRAME_LEN_BYTES
        ? input.remaining() - STREAM_FRAME_LEN_BYTES : 0;
    const std::size_t cipher_cap = std::min(MAX_CIPHER_FRAME, std::max(remaining, STREAM_ABYTES));
    vBytes cipher_chunk(cipher_cap);
    vBytes plain_chunk(cipher_cap - STREAM_ABYTES);
    WipeBytesGuard cipher_guard{cipher_chunk};
    WipeBytesGuard plain_guard{plain_chunk};

    while (true) {
        throwIfSignalCancellationRequested();
        std::array<Byte, STREAM_FRAME_LEN_BYTES> len_bytes{};
        if (!input.tryRead(len_bytes)) return false;

        const std::uint32_t frame_len = loadBe32(len_bytes);
        if (frame_len < STREAM_ABYTES || frame_len > cipher_chunk.size() ||
            !input.tryRead(std::span<Byte>(cipher_chunk.data(), frame_len))) {
            return false;
        }
        unsigned long long plain_size = 0;
        unsigned char tag = 0;
        const int rc = crypto_secretstream_xchacha20poly1305_pull(
            &stream_state.buf, plain_chunk.data(), &plain_size, &tag,
            cipher_chunk.data(), frame_len, ad.data(), static_cast<unsigned long long>(ad.size()));
        if (rc != 0 || plain_size > frame_len - STREAM_ABYTES ||
            (tag != crypto_secretstream_xchacha20poly1305_TAG_MESSAGE &&
             tag != crypto_secretstream_xchacha20poly1305_TAG_FINAL)) {
            return false;
        }
        if (plain_size > 0) consume(std::span<const Byte>(plain_chunk.data(), static_cast<std::size_t>(plain_size)));
        if (tag == crypto_secretstream_xchacha20poly1305_TAG_FINAL) break;
    }
    // Refuse unauthenticated trailing bytes appended after the final frame.
    return input.remaining() == 0;
}

class StreamInflateToFile {
public:
    explicit StreamInflateToFile(const StagingFile& output_stage, resource_limits::RecoveredByteLimit limit)
        : output_(output_stage, PLAINTEXT_OUTPUT_BUFFER_SIZE), limit_(limit) {
        zlib_wipe_alloc::install(stream_);
        throwIf(inflateInit(&stream_) != Z_OK, "zlib: inflateInit failed");
    }
    StreamInflateToFile(const StreamInflateToFile&) = delete;
    StreamInflateToFile& operator=(const StreamInflateToFile&) = delete;
    ~StreamInflateToFile() { inflateEnd(&stream_); }

    void consume(std::span<const Byte> chunk) {
        throwIfSignalCancellationRequested();
        if (chunk.empty()) return;
        throwIf(finished_, "zlib inflate error: trailing compressed data");
        throwIf(chunk.size() > static_cast<std::size_t>(std::numeric_limits<uInt>::max()),
                "zlib inflate error: compressed chunk exceeds supported size");
        stream_.next_in = const_cast<Byte*>(chunk.data());
        stream_.avail_in = static_cast<uInt>(chunk.size());
        pump(Z_NO_FLUSH);
    }

    [[nodiscard]] std::size_t finish() {
        Byte empty_in = 0;
        if (!finished_) {
            stream_.next_in = &empty_in;
            stream_.avail_in = 0;
            pump(Z_FINISH);
        }
        output_.close(WRITE_COMPLETE_ERROR);
        throwIf(output_size_ == 0, "Zlib Compression Error: Output file is empty. Inflating file failed.");
        return output_size_;
    }

private:
    void pump(int flush) {
        do {
            throwIfSignalCancellationRequested();
            stream_.next_out = out_chunk_.data();
            stream_.avail_out = static_cast<uInt>(out_chunk_.size());
            const int ret = inflate(&stream_, flush);
            if (const std::size_t produced = out_chunk_.size() - stream_.avail_out; produced > 0) {
                if (produced > limit_.bytes || output_size_ > limit_.bytes - produced) {
                    if (limit_.local) resource_limits::throwRecoveredByteLimit(limit_);
                    throwError("zlib inflate error: output exceeds safe size limit");
                }
                output_.write(std::span<const Byte>(out_chunk_.data(), produced), WRITE_COMPLETE_ERROR);
                output_size_ += produced;
            }
            if (ret == Z_STREAM_END) {
                finished_ = true;
                throwIf(flush == Z_NO_FLUSH && stream_.avail_in != 0,
                        "zlib inflate error: trailing compressed data");
                return;
            }
            if (ret == Z_BUF_ERROR) {
                if (flush == Z_FINISH) {
                    if (stream_.avail_out == 0) continue;
                    throwError("zlib inflate error: truncated or corrupt input");
                }
                throwIf(stream_.avail_in > 0 && stream_.avail_out > 0,
                        "zlib inflate error: truncated or corrupt input");
                return;
            }
            if (ret != Z_OK) {
                throwError(stream_.msg ? strCat("zlib inflate error: ", stream_.msg)
                                       : strCat("zlib inflate error: ", ret));
            }
        } while (flush == Z_FINISH ? !finished_ : (stream_.avail_out == 0 || stream_.avail_in > 0));
    }

    z_stream stream_{};
    bool finished_{false};
    OutputFile output_;
    resource_limits::RecoveredByteLimit limit_;
    vBytes out_chunk_ = vBytes(STREAM_INFLATE_OUT_CHUNK_SIZE);
    WipeBytesGuard out_chunk_wipe_{out_chunk_};
    std::size_t output_size_{0};
};

class FilenamePrefixExtractor {
public:
    FilenamePrefixExtractor() = default;
    FilenamePrefixExtractor(const FilenamePrefixExtractor&) = delete;
    FilenamePrefixExtractor& operator=(const FilenamePrefixExtractor&) = delete;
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
            const std::size_t take = std::min(expected_len_ - filename_.size(), chunk.size() - pos);
            if (take > 0) {
                filename_.append(reinterpret_cast<const char*>(chunk.data() + static_cast<std::ptrdiff_t>(pos)), take);
                pos += take;
            }
        }
        if (pos < chunk.size()) payload_consume(chunk.subspan(pos));
    }

    [[nodiscard]] bool isComplete() const noexcept { return has_length_ && filename_.size() == expected_len_; }
    [[nodiscard]] const std::string& filename() const noexcept { return filename_; }

private:
    bool has_length_{false};
    std::size_t expected_len_{0};
    std::string filename_{};
};
} // namespace

bool decryptSecretStreamToFileExtractingFilename(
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

    // Bind the compression flag as AEAD associated data so it cannot be tampered with.
    const std::array<Byte, 1> ad{streamModeByte(is_compressed_payload)};
    const resource_limits::RecoveredByteLimit limit = resource_limits::recoveredByteLimit();
    std::optional<FilenamePrefixExtractor> prefix_extractor(std::in_place);
    const auto decrypt_payload = [&](auto&& consume_payload) {
        const bool ok = decryptSecretStreamChunks(
            encrypted_input, key, header, ad,
            [&](std::span<const Byte> chunk) { prefix_extractor->consume(chunk, consume_payload); });
        return ok && prefix_extractor->isComplete();
    };

    if (is_compressed_payload) {
        const std::size_t stream_size = encrypted_input.remaining();
        const auto inflate_payload = [&](bool allow_slices) {
            std::optional<StreamInflateToFile> serial;
            std::optional<SlicedInflateToFile> sliced;
            if (!decrypt_payload([&](std::span<const Byte> payload) {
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
            if (!serial && !sliced) throwError("zlib inflate error: truncated or corrupt input");
            output_size = sliced ? sliced->finish() : serial->finish();
            return true;
        };
        try {
            if (!inflate_payload(true)) return false;
        } catch (const NotSlicedStream&) {
            encrypted_input.rewind();
            prefix_extractor.emplace();
            stored_size = 0;
            if (!inflate_payload(false)) return false;
        }
    } else {
        OutputFile output(output_stage, PLAINTEXT_OUTPUT_BUFFER_SIZE);
        if (!decrypt_payload([&](std::span<const Byte> payload) {
                if (payload.size() > limit.bytes || output_size > limit.bytes - payload.size()) {
                    resource_limits::throwRecoveredByteLimit(limit);
                }
                output.write(payload, WRITE_COMPLETE_ERROR);
                output_size += payload.size();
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
