// SlicedInflateToFile (parallel inflate of independently deflated slices)
// against zlib. For any input at all it must either produce exactly what zlib
// does, or decline (NotSlicedStream) so the serial inflater decides.
#include "compression.h"
#include "deflate_slices.h"
#include "file_utils.h"
#include "signal_utils.h"
#include "sliced_inflate.h"

#include <unistd.h>
#include <zlib.h>

#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <new>
#include <random>
#include <string>
#include <string_view>
#include <vector>

// Every sizeable block is checked for plaintext as it is freed.
namespace {
constexpr std::string_view SECRET = "SLICED-INFLATE-SECRET-TEXT";
constexpr std::size_t HEADER = 32;
std::atomic<bool> watching{false};
std::atomic<int> observed{0}, leaked{0};
}
void* operator new(std::size_t size) {
    auto* block = static_cast<unsigned char*>(std::malloc(size + HEADER));
    if (block == nullptr) throw std::bad_alloc();
    *reinterpret_cast<std::size_t*>(block) = size;
    return block + HEADER;
}
void operator delete(void* pointer) noexcept {
    if (pointer == nullptr) return;
    auto* block = static_cast<unsigned char*>(pointer) - HEADER;
    const std::size_t size = *reinterpret_cast<std::size_t*>(block);
    if (watching && size >= 1024 * 1024) {
        ++observed;
        if (std::string_view(static_cast<char*>(pointer), size).contains(SECRET)) ++leaked;
    }
    std::free(block);
}
void operator delete(void* pointer, std::size_t) noexcept { operator delete(pointer); }

namespace {
using Bytes = std::vector<Byte>;
constexpr std::size_t MIB = 1024 * 1024;
std::mt19937_64 rng{20261223};

void require(bool condition, const std::string& message) {
    if (!condition) throw std::logic_error("FAIL: " + message);
}

Bytes text(std::size_t size) {
    std::string out;
    out.reserve(size + 80);
    while (out.size() < size) {
        out += SECRET;
        out += std::to_string(rng() % 100000);
        out += '\n';
    }
    return Bytes(out.begin(), out.begin() + static_cast<std::ptrdiff_t>(size));
}

Bytes noise(std::size_t size) {
    Bytes out(size);
    for (Byte& byte : out) byte = static_cast<Byte>(rng());
    return out;
}

void append(Bytes& to, const Bytes& from) { to.insert(to.end(), from.begin(), from.end()); }

// A zlib stream of `slices`, each ended by a sync flush. `primed` keeps the
// history across them, as jdvrif's slices did before.
Bytes slicedStream(const std::vector<Bytes>& slices, bool primed, int level = 6) {
    Bytes out{0x78, 0x9C};
    uLong adler = 1;
    z_stream strm{};
    require(deflateInit2(&strm, level, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) == Z_OK, "deflateInit2");
    for (std::size_t index = 0; index < slices.size(); ++index) {
        const Bytes& slice = slices[index];
        if (!primed) deflateReset(&strm);
        Bytes piece(deflateBound(&strm, static_cast<uLong>(slice.size())) + 64);
        strm.next_in = const_cast<Byte*>(slice.data());
        strm.avail_in = static_cast<uInt>(slice.size());
        strm.next_out = piece.data();
        strm.avail_out = static_cast<uInt>(piece.size());
        deflate(&strm, index + 1 == slices.size() ? Z_FINISH : Z_SYNC_FLUSH);
        piece.resize(piece.size() - strm.avail_out);
        append(out, piece);
        adler = adler32(adler, slice.data(), static_cast<uInt>(slice.size()));
    }
    deflateEnd(&strm);
    for (int shift = 24; shift >= 0; shift -= 8) out.push_back(static_cast<Byte>(adler >> shift));
    return out;
}

// zlib's answer; empty when it rejects the stream.
Bytes reference(const Bytes& stream, std::size_t size_hint) {
    Bytes out(size_hint + 2 * MIB);
    z_stream strm{};
    require(inflateInit(&strm) == Z_OK, "inflateInit");
    strm.next_in = const_cast<Byte*>(stream.data());
    strm.avail_in = static_cast<uInt>(stream.size());
    strm.next_out = out.data();
    strm.avail_out = static_cast<uInt>(out.size());
    const int ret = inflate(&strm, Z_FINISH);
    const bool whole = ret == Z_STREAM_END && strm.avail_in == 0;
    out.resize(whole ? out.size() - strm.avail_out : 0);
    inflateEnd(&strm);
    return out;
}

Bytes readAll(const fs::path& path) {
    std::ifstream file(path, std::ios::binary);
    return Bytes(std::istreambuf_iterator<char>(file), {});
}

enum class Outcome { inflated, declined };

Outcome run(const Bytes& stream, std::size_t size_hint, unsigned workers, std::size_t max_piece,
            const std::string& what) {
    StagingFile stage({}, "sliced");
    Outcome outcome = Outcome::inflated;
    std::size_t reported = 0;
    try {
        SlicedInflateToFile inflater(stage, resource_limits::RecoveredByteLimit{}, workers);
        for (std::size_t at = 0; at < stream.size();) {
            const std::size_t piece = std::min<std::size_t>(1 + rng() % max_piece, stream.size() - at);
            inflater.consume(std::span<const Byte>(stream).subspan(at, piece));
            at += piece;
        }
        reported = inflater.finish();
    } catch (const NotSlicedStream&) {
        outcome = Outcome::declined;
    }
    if (outcome == Outcome::inflated) {
        const Bytes got = readAll(stage.path());
        require(got.size() == reported && got == reference(stream, size_hint), what + ": differs from zlib");
    }
    return outcome;
}

void expect(const Bytes& stream, std::size_t size_hint, Outcome wanted, const std::string& what) {
    for (const unsigned workers : {1U, 3U, 8U}) {
        for (const std::size_t max_piece : {std::size_t{3 * MIB}, std::size_t{5000}}) {
            require(run(stream, size_hint, workers, max_piece, what) == wanted, what + ": unexpected outcome");
        }
    }
    std::printf("[PASS] %s\n", what.c_str());
}

void inflatesItsOwnFormat() {
    const fs::path path = "sliced_input.bin";
    Bytes data = text(9 * MIB);
    append(data, noise(5 * MIB));
    append(data, Bytes(4 * MIB));
    append(data, text(12345));
    std::ofstream(path, std::ios::binary)
        .write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    OpenedInputFile input = openValidatedFileForRead(path);
    fs::remove(path);
    StagingFile compressed({}, "z");
    require(zlibCompressFileToPath(input.file, compressed, input.size, NO_STREAM_LIMIT).status ==
                CompressStatus::compressed, "compression");
    const Bytes stream = readAll(compressed.path());
    require(reference(stream, data.size()) == data, "zlib reads the sliced stream");
    expect(stream, data.size(), Outcome::inflated, "jdvrif's own sliced stream");
}

void choosesSmallStreams() {
    Bytes probe(32 * 1024, 0x42);
    require(slicedInflateWorkers(probe.size(), probe) == 0, "no marker");
    for (const std::size_t at : {1000U, 2000U}) {
        probe[at] = probe[at + 1] = 0;
        probe[at + 2] = probe[at + 3] = 0xFF;
        const bool eligible = at == 2000 && deflateThreadCount() > 1;
        require((slicedInflateWorkers(probe.size(), probe) != 0) == eligible, "small stream selection");
    }
    require(slicedInflateWorkers(probe.size() - 1, std::span(probe).first(probe.size() - 1)) == 0,
            "below small stream threshold");
    std::puts("[PASS] small stream selection");
}

void checksTightBudget() {
    // Simulate the two less parallel configurations even on larger hosts.
    const char* setting = std::getenv(DEFLATE_THREADS_SETTING);
    const bool had_setting = setting != nullptr;
    const std::string old = setting ? setting : "";
    const fs::path path = "tight_input.bin";
    const Bytes random = noise(16 * MIB);
    const Bytes zeros(random.size(), 0);
    for (const char* threads : {"1", "2"}) {
        require(::setenv(DEFLATE_THREADS_SETTING, threads, 1) == 0, "set threads");
        for (bool incompressible : {true, false}) {
            const Bytes& data = incompressible ? random : zeros;
            std::ofstream(path, std::ios::binary).write(reinterpret_cast<const char*>(data.data()),
                                                       static_cast<std::streamsize>(data.size()));
            OpenedInputFile input = openValidatedFileForRead(path);
            fs::remove(path);
            constexpr std::size_t limit = 175218;
            Bytes out;
            const auto result = tryZlibCompressFileToMemory(input.file, input.size, limit, out);
            if (incompressible) {
                require(result.status == CompressStatus::needs_staging && out.empty(), "bounded stream selected");
                StagingFile stage({}, "tight");
                const auto actual = zlibCompressFileToPath(input.file, stage, input.size, limit);
                require(actual.status == CompressStatus::over_limit && stage.size("stat") <= limit,
                        "over-limit input stopped by actual compression");
            } else {
                require(result.status == CompressStatus::compressed && reference(out, data.size()) == data,
                        "compressible input kept on libdeflate");
            }
        }
    }
    if (had_setting) ::setenv(DEFLATE_THREADS_SETTING, old.c_str(), 1);
    else ::unsetenv(DEFLATE_THREADS_SETTING);
    std::puts("[PASS] tight budget selects bounded compression for noise and libdeflate for zeros");
}

void joinsFalseBoundaries() {
    // Stored (level 0) slices carry their data as it is, so these markers show
    // up in the stream where no slice ends.
    const auto with_markers = [](std::size_t count) {
        std::vector<Bytes> slices{text(MIB), noise(MIB), text(MIB), noise(5000)};
        for (std::size_t index = 0; index < count; ++index) {
            constexpr Byte MARKER[]{0, 0, 0xFF, 0xFF};
            std::copy(std::begin(MARKER), std::end(MARKER),
                slices[1].begin() + static_cast<std::ptrdiff_t>(1000 + index * 90'000));
        }
        return slices;
    };
    expect(slicedStream(with_markers(1), false, 0), 4 * MIB, Outcome::inflated, "one false boundary joined");
    expect(slicedStream(with_markers(6), false, 0), 4 * MIB, Outcome::inflated, "six false boundaries joined");
    expect(slicedStream(with_markers(11), false, 0), 4 * MIB, Outcome::declined, "too many false boundaries declined");
    // A single false marker in each successive slice must not exhaust the
    // consecutive retry limit. Tiny slices cannot renew the global budget.
    for (const std::size_t size : {MIB, std::size_t{4096}}) {
        Bytes piece(size, 0x42);
        piece[100] = piece[101] = 0;
        piece[102] = piece[103] = 0xFF;
        const auto stream = slicedStream(std::vector<Bytes>(12, piece), false, 0);
        expect(stream, 12 * size, size == MIB ? Outcome::inflated : Outcome::declined,
               size == MIB ? "distributed false markers joined" : "aggregate join budget enforced");
    }
    std::vector<Bytes> last{text(MIB), noise(5000)};
    last[1][2500] = last[1][2501] = 0;
    last[1][2502] = last[1][2503] = 0xFF;
    expect(slicedStream(last, false, 0), 2 * MIB, Outcome::inflated, "false boundary in the last slice joined");
}

void declinesOthers() {
    const std::vector<Bytes> slices{text(MIB), text(MIB), text(MIB), text(5000)};
    expect(slicedStream(slices, true), 4 * MIB, Outcome::declined, "slices sharing history declined");
    expect(slicedStream({text(3 * MIB)}, false), 3 * MIB, Outcome::declined, "one long stream declined");
    expect(slicedStream({text(2 * MIB), text(MIB)}, false), 3 * MIB, Outcome::declined, "oversized slice declined");
    Bytes stream = slicedStream(slices, false);
    expect(stream, 4 * MIB, Outcome::inflated, "independent slices");
    Bytes bad = stream;
    bad.back() ^= 1;
    expect(bad, 4 * MIB, Outcome::declined, "wrong Adler-32 declined");
    bad = stream;
    bad[1] ^= 1;
    expect(bad, 4 * MIB, Outcome::declined, "bad header declined");
    bad = stream;
    bad.push_back(0);
    expect(bad, 4 * MIB, Outcome::declined, "trailing byte declined");
    for (const std::size_t keep : {std::size_t{0}, std::size_t{1}, std::size_t{2}, std::size_t{5}, stream.size() / 2}) {
        expect(Bytes(stream.begin(), stream.begin() + static_cast<std::ptrdiff_t>(keep)), 4 * MIB,
               Outcome::declined, "cut to " + std::to_string(keep) + " bytes declined");
    }
}

// Whatever is done to a stream, an answer other than "declined" is zlib's.
void fuzz(int rounds) {
    int inflated = 0;
    for (int round = 0; round < rounds; ++round) {
        std::vector<Bytes> slices;
        for (std::size_t count = 1 + rng() % 6; count > 0; --count) {
            const std::size_t size = 1 + rng() % (rng() % 4 == 0 ? MIB : 20000);
            slices.push_back(rng() % 2 ? text(size) : noise(size));
        }
        Bytes stream = slicedStream(slices, rng() % 3 == 0, static_cast<int>(rng() % 7));
        const auto mutation = rng() % 6;
        for (std::size_t edits = mutation < 3 ? mutation : 0; edits > 0; --edits) {
            stream[rng() % stream.size()] ^= static_cast<Byte>(1U << (rng() % 8));
        }
        if (mutation == 3) {
            const auto at = static_cast<std::ptrdiff_t>(rng() % stream.size());
            constexpr Byte MARKER[]{0, 0, 0xFF, 0xFF};
            stream.insert(stream.begin() + at, std::begin(MARKER), std::end(MARKER));
        }
        if (run(stream, 6 * MIB, 1 + static_cast<unsigned>(rng() % 4), 1 + rng() % MIB, "fuzz") ==
            Outcome::inflated) ++inflated;
    }
    require(inflated > rounds / 10 && inflated < rounds, "fuzz covers both outcomes");
    std::printf("[PASS] fuzz: %d streams, %d inflated, the rest declined\n", rounds, inflated);
}

void holdsTheOutputLimit() {
    const Bytes stream = slicedStream({text(MIB), text(MIB), text(1000)}, false);
    const std::size_t total = 2 * MIB + 1000;
    for (const std::size_t limit : {total, total - 1, MIB, MIB - 1}) {
        StagingFile stage({}, "limit");
        bool refused = false;
        try {
            SlicedInflateToFile inflater(stage, {.bytes = limit, .local = true}, 2);
            inflater.consume(stream);
            require(inflater.finish() == total, "limit: size");
        } catch (const NotSlicedStream&) {
            require(false, "limit: declined");
        } catch (const std::runtime_error&) {
            refused = true;
        }
        require(refused == (limit < total), "limit: wrong verdict");
        require(fs::file_size(stage.path()) <= limit, "limit: wrote past it");
    }
    std::puts("[PASS] output limit exact, nothing written past it");
}

void wipesItsBuffers() {
    const Bytes stream = slicedStream({text(MIB), text(MIB), text(MIB), text(1000)}, false, 0);
    for (const bool finish : {true, false}) {
        observed = 0;
        {
            StagingFile stage({}, "wipe");
            SlicedInflateToFile inflater(stage, {}, 2);
            watching = true;
            inflater.consume(stream);
            if (finish) (void)inflater.finish();
        }
        watching = false;
        require(observed > 0 && leaked == 0, "a freed buffer held plaintext");
    }
    std::puts("[PASS] slice buffers wiped, finished or abandoned");
}

void stopsOnCancellation() {
    const Bytes stream = slicedStream({text(MIB), text(MIB), text(MIB), text(1000)}, false);
    installProcessSignalHandlers();
    (void)std::raise(SIGTERM);
    StagingFile stage({}, "cancel");
    bool cancelled = false;
    try {
        SlicedInflateToFile inflater(stage, {}, 3);
        inflater.consume(stream);
    } catch (const SignalCancellation& signal) {
        cancelled = signal.signalNumber() == SIGTERM;
    }
    require(cancelled, "cancellation ignored");
    std::puts("[PASS] cancellation stops the workers");
}
} // namespace

int main(int argc, char** argv) {
    try {
        if (sodium_init() < 0) return 1;
        if (argc == 2 && std::string_view(argv[1]) == "refused") {
            // Run with every thread refused: it must decline, not hang.
            require(run(slicedStream({text(MIB), text(1000)}, false), 2 * MIB, 4, MIB, "refused") ==
                        Outcome::declined, "refused threads");
            std::puts("[PASS] declines when no thread can be started");
            return 0;
        }
        choosesSmallStreams();
        checksTightBudget();
        inflatesItsOwnFormat();
        joinsFalseBoundaries();
        declinesOthers();
        fuzz(argc == 2 ? std::atoi(argv[1]) : 400);
        holdsTheOutputLimit();
        wipesItsBuffers();
        stopsOnCancellation();
        return 0;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
}
