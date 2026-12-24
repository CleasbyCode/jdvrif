// Exercise the internal readers without deriving keys or encrypting test data.
// Built and run by run_encryption_chunk_tests.sh.
#include "../encryption_stream.cpp"

#include <cstdio>
#include <stdexcept>

namespace {
void checkChunks(std::size_t prefix_size, std::size_t body_size) {
    vBytes prefix(prefix_size, 0xfe);
    vBytes body(body_size);
    for (std::size_t i = 0; i < body.size(); ++i) body[i] = static_cast<Byte>(i % 251);
    vBytes expected = prefix;
    expected.insert(expected.end(), body.begin(), body.end());

    StagingFile stage({}, "chunks");
    writeAllToFd(stage.fd(), body, "Failed to stage test data");
    InputFile file(stage, "Failed to open test data");
    for (const auto& input : {EncryptionInput{.file = &file, .size = body_size},
                              EncryptionInput{.memory = body, .size = body_size}}) {
        std::span<const Byte> left(expected);
        forEachPrefixedPlainChunk(input, prefix, [&](std::span<const Byte> chunk, bool final) {
            const auto take = std::min(left.size(), STREAM_CHUNK_SIZE);
            if (take == 0 || !std::ranges::equal(chunk, left.first(take)) || final != (take == left.size())) {
                throw std::runtime_error("Incorrect plaintext frame or final flag");
            }
            left = left.subspan(take);
        });
        if (!left.empty()) throw std::runtime_error("Incomplete plaintext stream");
    }
}
} // namespace

int main() {
    if (sodium_init() < 0) return 1;
    for (auto prefix : {0uz, 21uz, MAX_FILENAME_PREFIX_BYTES}) {
        const auto room = STREAM_CHUNK_SIZE - prefix;
        for (auto body : {1uz, room - 1, room, room + 1, room + STREAM_CHUNK_SIZE + 1}) {
            checkChunks(prefix, body);
        }
    }
    try {
        (void)firstChunkSize(1, MAX_FILENAME_PREFIX_BYTES + 1);
        return 1;
    } catch (const std::runtime_error&) {
        std::puts("Encryption chunk boundary tests passed");
    }
}
