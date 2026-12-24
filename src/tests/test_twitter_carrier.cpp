#include "twitter_steg.h"
#include "twitter_juniward.h"
#include "twitter_stc.h"
#include "twitter_jpeg_codec.h"
#include "signal_utils.h"
#include "encryption_internal.h"
#include "carrier_layout_reference.h"
#include "luminance_reference.h"
#include "carrier_prf_reference.h"

#include <jpeglib.h>
#include <sodium.h>

#include <array>
#include <atomic>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <limits>
#include <memory>
#include <new>
#include <stdexcept>
#include <string_view>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

#if defined(__GLIBC__) && !defined(__SANITIZE_ADDRESS__) && \
    !(defined(__has_feature) && __has_feature(address_sanitizer))
#define JDVRIF_TRACK_TWITTER_HEAP 1
#include <malloc.h>
#else
#define JDVRIF_TRACK_TWITTER_HEAP 0
#endif

#if JDVRIF_TRACK_TWITTER_HEAP
namespace heap_tracker {
std::atomic<bool> active{false};
std::atomic<std::size_t> live_bytes{0};
std::atomic<std::size_t> peak_bytes{0};

void recordAlloc(std::size_t usable) noexcept {
    const std::size_t current =
        live_bytes.fetch_add(usable, std::memory_order_relaxed) + usable;
    if (!active.load(std::memory_order_relaxed)) return;
    std::size_t observed = peak_bytes.load(std::memory_order_relaxed);
    while (current > observed &&
           !peak_bytes.compare_exchange_weak(
               observed, current, std::memory_order_relaxed)) {}
}

void recordFree(std::size_t usable) noexcept {
    live_bytes.fetch_sub(usable, std::memory_order_relaxed);
}
} // namespace heap_tracker

[[gnu::noinline]] void* operator new(std::size_t size) {
    void* const block = std::malloc(size == 0 ? 1U : size);
    if (block == nullptr) throw std::bad_alloc();
    heap_tracker::recordAlloc(malloc_usable_size(block));
    return block;
}

[[gnu::noinline]] void operator delete(void* block) noexcept {
    if (block == nullptr) return;
    heap_tracker::recordFree(malloc_usable_size(block));
    std::free(block);
}

[[gnu::noinline]] void operator delete(void* block, std::size_t) noexcept {
    ::operator delete(block);
}
#endif

namespace {

[[nodiscard]] vBytes readFile(const char* path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("failed to open test input");
    return vBytes(
        std::istreambuf_iterator<char>(input),
        std::istreambuf_iterator<char>());
}

[[nodiscard]] vBytes makeSmallCover(JDIMENSION width = 400, JDIMENSION height = 400) {
    jpeg_compress_struct encoder{};
    jpeg_error_mgr errors{};
    encoder.err = jpeg_std_error(&errors);
    jpeg_create_compress(&encoder);
    unsigned char* output = nullptr;
    unsigned long output_size = 0;
    jpeg_mem_dest(&encoder, &output, &output_size);
    encoder.image_width = width;
    encoder.image_height = height;
    encoder.input_components = 3;
    encoder.in_color_space = JCS_RGB;
    jpeg_set_defaults(&encoder);
    jpeg_set_quality(&encoder, 90, TRUE);
    jpeg_start_compress(&encoder, TRUE);
    std::vector<JSAMPLE> row(static_cast<std::size_t>(width) * 3U, 128);
    while (encoder.next_scanline < encoder.image_height) {
        JSAMPROW scanline = row.data();
        jpeg_write_scanlines(&encoder, &scanline, 1);
    }
    jpeg_finish_compress(&encoder);
    jpeg_destroy_compress(&encoder);
    const std::unique_ptr<unsigned char, decltype(&std::free)> guard(
        output, &std::free);
    return vBytes(output, output + output_size);
}

// Independent format helpers let this test write a valid keyed header whose
// declared length is impossible, without the embedding API rejecting it first.
[[nodiscard]] std::uint32_t crc32(std::span<const Byte> bytes) {
    std::uint32_t crc = 0xffffffffU;
    for (const Byte byte : bytes) {
        crc ^= byte;
        for (int bit = 0; bit < 8; ++bit) {
            crc = (crc >> 1U) ^ (0xedb88320U & (0U - (crc & 1U)));
        }
    }
    return ~crc;
}

// LE64(domain) || LE64(x) under SipHash-2-4, computed with libsodium so the
// JXSTEG4 keying is checked against an implementation independent of
// carrier_common::siphash24.
[[nodiscard]] std::uint64_t sodiumSipHash(
    const CarrierKey128& key, std::uint64_t domain, std::uint64_t x) {
    std::array<Byte, 16> message{};
    for (unsigned int byte = 0; byte < 8; ++byte) {
        message[byte] = static_cast<Byte>(domain >> (byte * 8U));
        message[8U + byte] = static_cast<Byte>(x >> (byte * 8U));
    }
    std::array<Byte, crypto_shorthash_siphash24_BYTES> out{};
    crypto_shorthash_siphash24(out.data(), message.data(), message.size(), key.data());
    std::uint64_t value = 0;
    for (unsigned int byte = 0; byte < 8; ++byte) {
        value |= static_cast<std::uint64_t>(out[byte]) << (byte * 8U);
    }
    return value;
}

// JXSTEG4's position order, written out from its definition (carrier_common.h,
// KeyedIndexPrefix) on top of libsodium: front-to-back Fisher-Yates whose
// i-th swap partner is i + (w mod (n - i)), w the next SipHash(domain, counter)
// word not below (2^64 - (n - i)) mod (n - i).
void referenceKeyedShuffle(
    std::vector<std::uint32_t>& items,
    std::size_t count,
    const CarrierKey128& key,
    std::uint64_t domain) {
    std::uint64_t counter = 0;
    for (std::size_t i = 0; i < count && i + 1 < items.size(); ++i) {
        const std::uint64_t bound = items.size() - i;
        const std::uint64_t threshold = (0U - bound) % bound;
        std::uint64_t word = 0;
        do {
            word = sodiumSipHash(key, domain, counter++);
        } while (word < threshold);
        std::swap(items[i], items[i + static_cast<std::size_t>(word % bound)]);
    }
}

void checkOversizedHeader(
    const TwitterPreparedCover& cover,
    const CarrierKey128& key,
    std::uint32_t declared_size) {

    using namespace twitter_steg_internal;
    const auto prf = [&](std::uint64_t domain, std::uint64_t x) {
        return sodiumSipHash(key, domain, x);
    };
    auto coefficients = cover.coefficients;
    constexpr std::uint64_t layout_domain = 0x4a58535445474c31ULL;
    const std::size_t header_symbols =
        static_cast<std::size_t>(requiredCoverSymbols(24U * 8U));
    ReferenceCarrierLayout layout = referenceCarrierLayout(coefficients);
    referenceKeyedShuffle(layout.coefficient_offsets, header_symbols, key, layout_domain);
    std::array<Byte, 24> header{
        'J', 'X', 'S', 'T', 'E', 'G', '4', 0,
        4, 7, 2, 5};
    for (unsigned int byte = 0; byte < 4; ++byte) {
        header[12 + byte] = static_cast<Byte>(declared_size >> (byte * 8U));
    }
    const auto checksum = crc32(std::span<const Byte>(header).first(20));
    for (unsigned int byte = 0; byte < 4; ++byte) {
        header[20 + byte] = static_cast<Byte>(checksum >> (byte * 8U));
    }
    vBytes header_bits(header.size() * 8U);
    for (std::size_t bit = 0; bit < header_bits.size(); ++bit) {
        const auto stream = prf(0x4a58535445474831ULL, bit / 64U);
        header_bits[bit] = static_cast<Byte>(
            ((header[bit / 8U] >> (bit % 8U)) ^
             (stream >> (bit % 64U))) & 1U);
    }
    const auto offsets = std::span<const std::uint32_t>(layout.coefficient_offsets)
        .first(header_symbols);
    const auto parity = coefficientParityBits(coefficients.luminance, offsets);
    const auto embedded = stcEmbed(
        parity, std::vector<float>(offsets.size(), 1), header_bits);
    (void)applyParityBits(coefficients.luminance, offsets, embedded.stego_bits, 0);
    const auto malformed = writeProgressiveFromPlanesReleasing(
        coefficients.info, std::move(coefficients.luminance), PreparedChromaPlanes(cover.chroma));
    try {
        (void)extractTwitterPayload(malformed, key);
    } catch (const std::runtime_error& error) {
        if (std::string_view(error.what()).find("larger than its coefficient capacity") !=
            std::string_view::npos) {
            return;
        }
        throw;
    }
    throw std::runtime_error("oversized carrier header was accepted");
}

// Extraction refuses carriers under 400x400 pixels, so the API must refuse
// to prepare one from such a cover rather than embed what it cannot recover.
void checkUndersizedCoverRefused() {
    for (const auto& [width, height] : {std::pair{399U, 400U}, std::pair{400U, 399U}}) {
        try {
            (void)prepareTwitterCover(makeSmallCover(width, height));
        } catch (const std::runtime_error& error) {
            if (std::string_view(error.what()).find("at least 400x400") !=
                std::string_view::npos) {
                continue;
            }
            throw;
        }
        throw std::runtime_error("undersized X-Twitter cover was prepared");
    }
}

// Guards that no current caller trips: an empty payload, and a coefficient
// image whose luminance block grid does not match its pixel dimensions.
void checkCarrierPreconditions() {
    const auto expectRefused = [](auto&& action, std::string_view reason, const char* what) {
        try {
            action();
        } catch (const std::runtime_error& error) {
            if (std::string_view(error.what()).find(reason) != std::string_view::npos) return;
            throw;
        }
        throw std::runtime_error(what);
    };

    const TwitterPreparedCover prepared = prepareTwitterCover(makeSmallCover());
    expectRefused([&] {
        TwitterPreparedCover cover = prepareTwitterCover(makeSmallCover());
        (void)embedTwitterPayload(std::move(cover), CarrierKey128{}, std::span<const Byte>{});
    }, "empty", "empty X-Twitter payload was embedded");

    // One block column too few: the grid no longer covers the image, so
    // offsets would map to the wrong pixels.
    twitter_steg_internal::CoefficientImage narrowed = prepared.coefficients;
    narrowed.info.y_blocks_wide -= 1;
    narrowed.luminance.resize(static_cast<std::size_t>(narrowed.info.yBlockCount() * 64U));
    const vBytes luminance(static_cast<std::size_t>(std::uint64_t{narrowed.info.width} * narrowed.info.height), 128);
    const std::array<std::uint32_t, 1> offsets{1};
    expectRefused([&] {
        (void)twitter_steg_internal::computeJUniwardCosts(luminance, narrowed, offsets);
    }, "block grid", "luminance block grid narrower than the image was accepted");
}

[[nodiscard]] constexpr CarrierKey128 sequentialKey(Byte first) {
    CarrierKey128 key{};
    for (std::size_t index = 0; index < key.size(); ++index) {
        key[index] = static_cast<Byte>(first + index);
    }
    return key;
}

constexpr CarrierKey128 KEY_00_0F = sequentialKey(0x00);
constexpr CarrierKey128 KEY_01_10 = sequentialKey(0x01);

void checkLowAmplitudeCapacity() {
    using namespace twitter_steg_internal;
    const vBytes base = makeSmallCover();
    PreparedChromaPlanes base_chroma{};
    auto coefficients = readCoefficients(base, false, &base_chroma);
    for (std::size_t offset = 0; offset < coefficients.luminance.size(); ++offset) {
        if (offset % 64U != 0) coefficients.luminance[offset] = 1;
    }
    const auto cover = prepareTwitterCover(
        writeProgressiveFromPlanesReleasing(
            coefficients.info, std::move(coefficients.luminance), std::move(base_chroma)));
    constexpr CarrierKey128 carrier_key = sequentialKey(0x42);
    const vBytes payload(cover.payload_capacity, 0x42);
    const auto embedded = embedTwitterPayload(TwitterPreparedCover(cover), carrier_key, payload);
    const auto before = countCarrierCandidates(cover.coefficients);
    const auto after = countCarrierCandidates(readCoefficients(embedded));
    if (payload.empty() || after.candidate_count != before.candidate_count ||
        after.nonzero_ac_count >= before.nonzero_ac_count) {
        throw std::runtime_error("low-amplitude fixture did not reduce the nonzero AC count");
    }
    const auto recovered = extractTwitterPayload(
        embedded, carrier_key);
    if (!recovered || *recovered != payload) {
        throw std::runtime_error("full-capacity low-amplitude carrier round trip mismatch");
    }
    // All eligible AC coefficients were nonzero before embedding, so the
    // advertised limit here is also the invariant coefficient-position limit.
    checkOversizedHeader(cover, carrier_key,
        static_cast<std::uint32_t>(cover.payload_capacity + 1U));
    checkOversizedHeader(cover, carrier_key,
        std::numeric_limits<std::uint32_t>::max());
}

// With SIGINT already pending, each expensive carrier stage must stop with
// SignalCancellation instead of computing to completion. Runs in a child so
// the pending signal and its handlers never touch the rest of the test.
void checkStagesHonourCancellation(const TwitterPreparedCover& cover) {
    using namespace twitter_steg_internal;
    const pid_t child = fork();
    if (child < 0) throw std::runtime_error("fork failed");
    if (child == 0) {
        const auto luminance = luminanceFromCoefficients(cover.coefficients);
        auto layout = referenceCarrierLayout(cover.coefficients);
        const carrier_common::CarrierPrf prf = carrier_common::CarrierPrf::keyed(KEY_00_0F);
        const std::vector<std::uint8_t> message(4096, 1);
        const auto cover_size = static_cast<std::size_t>(requiredCoverSymbols(message.size()));
        const std::vector<std::uint8_t> cover_bits(cover_size, 0);
        const std::vector<float> costs(cover_size, 1);

        installProcessSignalHandlers();
        std::raise(SIGINT);
        int stopped = 0;
        const auto expect_stop = [&](auto&& stage) {
            try {
                stage();
            } catch (const SignalCancellation&) {
                ++stopped;
            }
        };
        expect_stop([&] { (void)stcEmbed(cover_bits, costs, message); });
        expect_stop([&] {
            carrier_reference::KeyedPrefixShuffle<std::uint32_t> shuffle(
                layout.coefficient_offsets, prf, 7);
            shuffle.extendTo(layout.coefficient_offsets.size(), [] { throwIfSignalCancellationRequested(); });
        });
        expect_stop([&] {
            carrier_common::KeyedIndexPrefix order(layout.coefficient_offsets.size(), prf, 7);
            order.extendTo(layout.coefficient_offsets.size(), [] { throwIfSignalCancellationRequested(); });
        });
        expect_stop([&] {
            (void)computeJUniwardCosts(luminance, cover.coefficients, layout.coefficient_offsets);
        });
        std::_Exit(stopped == 4 ? 0 : 1);
    }
    int status = 0;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        throw std::runtime_error("an X-Twitter carrier stage ignored a pending cancellation");
    }
}

// CandidateOffsets maps the reference candidate order one index at a time;
// every index must agree, for any size and either block padding.
void checkCandidateOffsets() {
    using namespace twitter_steg_internal;
    std::uint64_t state = 0x43414e4449444154ULL;
    const auto next = [&] {
        state ^= state << 13U; state ^= state >> 7U; state ^= state << 17U;
        return state;
    };
    for (int trial = 0; trial < 200; ++trial) {
        CoefficientImage coefficients;
        auto& info = coefficients.info;
        info.width = static_cast<std::uint32_t>(1U + next() % 300U);
        info.height = static_cast<std::uint32_t>(1U + next() % 300U);
        const std::uint32_t block_pixels = (next() & 1U) != 0 ? 16U : 8U;
        info.y_blocks_wide = (info.width + block_pixels - 1U) / block_pixels * (block_pixels / 8U);
        info.y_blocks_high = (info.height + block_pixels - 1U) / block_pixels * (block_pixels / 8U);
        coefficients.luminance.assign(static_cast<std::size_t>(info.yBlockCount()) * 64U, 0);
        const ReferenceCarrierLayout layout = referenceCarrierLayout(coefficients);
        const CandidateOffsets candidates(coefficients);
        bool equal = candidates.size() == layout.coefficient_offsets.size();
        for (std::size_t index = 0; equal && index < layout.coefficient_offsets.size(); ++index) {
            equal = candidates[index] == layout.coefficient_offsets[index];
        }
        if (!equal) {
            throw std::runtime_error(
                "CandidateOffsets disagrees with the candidate list at " +
                std::to_string(info.width) + "x" + std::to_string(info.height));
        }
    }
}

[[nodiscard]] vBytes decodeRgb(std::span<const Byte> jpeg) {
    jpeg_decompress_struct decoder{};
    jpeg_error_mgr errors{};
    decoder.err = jpeg_std_error(&errors);
    jpeg_create_decompress(&decoder);
    jpeg_mem_src(&decoder, const_cast<unsigned char*>(jpeg.data()), static_cast<unsigned long>(jpeg.size()));
    jpeg_read_header(&decoder, TRUE);
    decoder.out_color_space = JCS_RGB;
    decoder.dct_method = JDCT_ISLOW;
    jpeg_start_decompress(&decoder);
    const std::size_t row_bytes = static_cast<std::size_t>(decoder.output_width) * 3U;
    vBytes pixels(row_bytes * decoder.output_height);
    while (decoder.output_scanline < decoder.output_height) {
        JSAMPROW row = pixels.data() + static_cast<std::size_t>(decoder.output_scanline) * row_bytes;
        jpeg_read_scanlines(&decoder, &row, 1);
    }
    jpeg_finish_decompress(&decoder);
    jpeg_destroy_decompress(&decoder);
    return pixels;
}

void checkLateChromaQuantTableCover() {
    for (const bool subsampling_444 : {false, true}) {
        jpeg_compress_struct encoder{};
        jpeg_error_mgr errors{};
        encoder.err = jpeg_std_error(&errors);
        jpeg_create_compress(&encoder);
        unsigned char* output = nullptr;
        unsigned long output_size = 0;
        jpeg_mem_dest(&encoder, &output, &output_size);
        encoder.image_width = 512;
        encoder.image_height = 512;
        encoder.input_components = 3;
        encoder.in_color_space = JCS_RGB;
        jpeg_set_defaults(&encoder);
        if (subsampling_444) {
            encoder.comp_info[0].h_samp_factor = 1;
            encoder.comp_info[0].v_samp_factor = 1;
        }
        jpeg_set_quality(&encoder, 75, TRUE);

        std::array<jpeg_scan_info, 5> scans{};
        scans[0].comps_in_scan = 1; scans[0].component_index[0] = 0; scans[0].Ss = 0; scans[0].Se = 0;
        scans[1].comps_in_scan = 1; scans[1].component_index[0] = 0; scans[1].Ss = 1; scans[1].Se = 63;
        scans[2].comps_in_scan = 2; scans[2].component_index[0] = 1; scans[2].component_index[1] = 2;
        scans[2].Ss = 0; scans[2].Se = 0;
        scans[3].comps_in_scan = 1; scans[3].component_index[0] = 1; scans[3].Ss = 1; scans[3].Se = 63;
        scans[4].comps_in_scan = 1; scans[4].component_index[0] = 2; scans[4].Ss = 1; scans[4].Se = 63;
        encoder.scan_info = scans.data();
        encoder.num_scans = static_cast<int>(scans.size());
        jpeg_start_compress(&encoder, TRUE);
        std::vector<JSAMPLE> row(512U * 3U);
        std::uint32_t seed = subsampling_444 ? 17U : 11U;
        while (encoder.next_scanline < encoder.image_height) {
            for (JSAMPLE& sample : row) {
                seed = seed * 1664525U + 1013904223U;
                sample = static_cast<JSAMPLE>(seed >> 24U);
            }
            JSAMPROW scanline = row.data();
            jpeg_write_scanlines(&encoder, &scanline, 1);
        }
        jpeg_finish_compress(&encoder);
        jpeg_destroy_compress(&encoder);
        const std::unique_ptr<unsigned char, decltype(&std::free)> guard(output, &std::free);
        const vBytes orig(output, output + output_size);

        std::size_t pos = 2, dqt1_start = 0, dqt1_end = 0;
        std::vector<std::size_t> sos_offsets;
        while (pos + 1 < orig.size()) {
            if (orig[pos] != 0xff) { ++pos; continue; }
            while (pos + 1 < orig.size() && orig[pos + 1] == 0xff) ++pos;
            const Byte marker = orig[pos + 1];
            if (marker == 0x00 || marker == 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
                pos += 2;
                continue;
            }
            if (marker == 0xd9) break;
            const std::size_t len = (static_cast<std::size_t>(orig[pos + 2]) << 8U) | orig[pos + 3];
            if (marker == 0xdb && (orig[pos + 4] & 0x0fU) == 1U) {
                dqt1_start = pos;
                dqt1_end = pos + 2 + len;
            } else if (marker == 0xda) {
                sos_offsets.push_back(pos);
            }
            pos += 2 + len;
        }
        if (dqt1_end <= dqt1_start || sos_offsets.size() != 5U) {
            throw std::runtime_error("failed to construct multi-scan test JPEG");
        }

        const std::size_t first_chroma_sos = sos_offsets[2];
        vBytes moved;
        moved.insert(moved.end(), orig.begin(), orig.begin() + static_cast<std::ptrdiff_t>(dqt1_start));
        moved.insert(moved.end(), orig.begin() + static_cast<std::ptrdiff_t>(dqt1_end),
                     orig.begin() + static_cast<std::ptrdiff_t>(first_chroma_sos));
        moved.insert(moved.end(), orig.begin() + static_cast<std::ptrdiff_t>(dqt1_start),
                     orig.begin() + static_cast<std::ptrdiff_t>(dqt1_end));
        moved.insert(moved.end(), orig.begin() + static_cast<std::ptrdiff_t>(first_chroma_sos),
                     orig.end());

        if (decodeRgb(orig) != decodeRgb(moved)) {
            throw std::runtime_error("late chroma DQT cover decoded to different RGB pixels");
        }
        const TwitterPreparedCover orig_measure = measureTwitterCover(orig);
        const TwitterPreparedCover moved_measure = measureTwitterCover(moved);
        if (moved_measure.width != orig_measure.width ||
            moved_measure.height != orig_measure.height ||
            moved_measure.source_quality != orig_measure.source_quality ||
            moved_measure.carrier_quality != orig_measure.carrier_quality ||
            moved_measure.payload_capacity != orig_measure.payload_capacity) {
            throw std::runtime_error("late chroma DQT measureTwitterCover disagreed with original");
        }
        TwitterPreparedCover prepared = prepareTwitterCover(moved);
        if (prepared.payload_capacity != orig_measure.payload_capacity) {
            throw std::runtime_error("late chroma DQT prepareTwitterCover capacity mismatch");
        }
        const vBytes payload(std::min<std::size_t>(256U, prepared.payload_capacity), 0x3c);
        const vBytes embedded = embedTwitterPayload(std::move(prepared), KEY_00_0F, payload);
        const auto recovered = extractTwitterPayload(embedded, KEY_00_0F);
        if (!recovered || *recovered != payload) {
            throw std::runtime_error("late chroma DQT carrier round trip mismatch");
        }

        // Redefining the late chroma table after its first scan must be refused.
        vBytes redefined = moved;
        vBytes alt_dqt{0xff, 0xdb, 0x00, 0x43, 0x01};
        alt_dqt.insert(alt_dqt.end(), DCTSIZE2, Byte{2});
        redefined.insert(redefined.begin() + static_cast<std::ptrdiff_t>(sos_offsets[3]),
                         alt_dqt.begin(), alt_dqt.end());
        bool refused = false;
        try {
            (void)measureTwitterCover(redefined);
        } catch (const std::runtime_error& error) {
            refused = std::string_view(error.what()).find("redefines a quantization table") !=
                std::string_view::npos;
            if (!refused) throw;
        }
        if (!refused) {
            throw std::runtime_error("post-use chroma DQT redefinition was accepted");
        }
    }
}

void checkExtractPropagatesFatalDecodeError(
    std::span<const Byte> embedded,
    const CarrierKey128& key) {
    // Mutate the second SOS header to invalid progressive spectral selection
    // (Ss=50, Se=10) so jpeg_read_header succeeds on Scan 0 while
    // jpeg_read_coefficients hits fatal JERR_BAD_PROGRESSION via longjmp.
    vBytes corrupt_scan(embedded.begin(), embedded.end());
    std::size_t sos_seen = 0;
    std::size_t second_sos = 0;
    for (std::size_t pos = 2; pos + 1 < corrupt_scan.size();) {
        if (corrupt_scan[pos] != 0xffU) { ++pos; continue; }
        while (pos + 1 < corrupt_scan.size() && corrupt_scan[pos + 1] == 0xffU) ++pos;
        const Byte marker = corrupt_scan[pos + 1];
        if (marker == 0x00U || marker == 0x01U || (marker >= 0xd0U && marker <= 0xd7U)) {
            pos += 2;
            continue;
        }
        if (marker == 0xd9U) break;
        const std::size_t len =
            (static_cast<std::size_t>(corrupt_scan[pos + 2]) << 8U) | corrupt_scan[pos + 3];
        if (marker == 0xdaU && ++sos_seen == 2U) {
            second_sos = pos;
            break;
        }
        pos += 2 + len;
    }
    if (second_sos == 0) {
        throw std::runtime_error("failed to locate second SOS in progressive carrier");
    }
    const std::size_t ns = corrupt_scan[second_sos + 4];
    corrupt_scan[second_sos + 5 + 2U * ns] = 50U;
    corrupt_scan[second_sos + 6 + 2U * ns] = 10U;

    bool threw_jpeg_error = false;
    try {
        (void)extractTwitterEnvelope(corrupt_scan, key);
    } catch (const std::runtime_error& error) {
        threw_jpeg_error = std::string_view(error.what()).find("JPEG coefficient error:") !=
            std::string_view::npos;
        if (!threw_jpeg_error) throw;
    }
    if (!threw_jpeg_error) {
        throw std::runtime_error(
            "fatal coefficient-decode error during Twitter extraction returned nullopt");
    }

    // A truncated header failing inside jpeg_read_header must still return
    // nullopt so non-JPEG inputs starting with FF D8 do not abort recovery.
    if (extractTwitterEnvelope(embedded.first(12), key).has_value()) {
        throw std::runtime_error("truncated header unexpectedly returned a Twitter envelope");
    }
}

void checkLarge16BitQuantTablePreserved() {
    for (const bool subsampling_444 : {false, true}) {
        jpeg_compress_struct encoder{};
        jpeg_error_mgr errors{};
        encoder.err = jpeg_std_error(&errors);
        jpeg_create_compress(&encoder);
        unsigned char* output = nullptr;
        unsigned long output_size = 0;
        jpeg_mem_dest(&encoder, &output, &output_size);
        encoder.image_width = 512;
        encoder.image_height = 512;
        encoder.input_components = 3;
        encoder.in_color_space = JCS_RGB;
        jpeg_set_defaults(&encoder);
        if (subsampling_444) {
            encoder.comp_info[0].h_samp_factor = 1;
            encoder.comp_info[0].v_samp_factor = 1;
        }
        jpeg_set_quality(&encoder, 75, TRUE);
        // Set large 16-bit (> 32,767) entries including 40,000, a multiple of
        // 8,192 (32,768), and 65,535; use JDCT_FLOAT on the test encoder so
        // libjpeg-turbo's integer quantizer does not overflow (quantval << 3).
        encoder.quant_tbl_ptrs[0]->quantval[63] = 40000U;
        encoder.quant_tbl_ptrs[0]->sent_table = FALSE;
        encoder.quant_tbl_ptrs[1]->quantval[61] = 32768U;
        encoder.quant_tbl_ptrs[1]->quantval[62] = 40000U;
        encoder.quant_tbl_ptrs[1]->quantval[63] = 65535U;
        encoder.quant_tbl_ptrs[1]->sent_table = FALSE;
        encoder.dct_method = JDCT_FLOAT;
        encoder.optimize_coding = TRUE;
        jpeg_start_compress(&encoder, TRUE);
        std::vector<JSAMPLE> row(512U * 3U);
        std::uint32_t seed = subsampling_444 ? 29U : 23U;
        while (encoder.next_scanline < encoder.image_height) {
            for (JSAMPLE& sample : row) {
                seed = seed * 1664525U + 1013904223U;
                sample = static_cast<JSAMPLE>(seed >> 24U);
            }
            JSAMPROW scanline = row.data();
            jpeg_write_scanlines(&encoder, &scanline, 1);
        }
        jpeg_finish_compress(&encoder);
        jpeg_destroy_compress(&encoder);
        const std::unique_ptr<unsigned char, decltype(&std::free)> guard(output, &std::free);
        const vBytes cover_jpg(output, output + output_size);

        const TwitterPreparedCover measured = measureTwitterCover(cover_jpg);
        TwitterPreparedCover prepared = prepareTwitterCover(cover_jpg);
        if (measured.payload_capacity != prepared.payload_capacity ||
            prepared.coefficients.luminance_quantization[63] != 40000U) {
            throw std::runtime_error("large 16-bit luminance quantization entry was not preserved");
        }
        const int chroma_slot = prepared.chroma.components[1].quant_tbl_no;
        if (chroma_slot < 0 || chroma_slot >= 4 ||
            !prepared.chroma.has_quant_table[static_cast<std::size_t>(chroma_slot)] ||
            prepared.chroma.quant_tables[static_cast<std::size_t>(chroma_slot)][61] != 32768U ||
            prepared.chroma.quant_tables[static_cast<std::size_t>(chroma_slot)][62] != 40000U ||
            prepared.chroma.quant_tables[static_cast<std::size_t>(chroma_slot)][63] != 65535U) {
            throw std::runtime_error("large 16-bit chroma quantization entries were clamped or lost");
        }

        const vBytes payload(std::min<std::size_t>(256U, prepared.payload_capacity), 0x55);
        const vBytes embedded = embedTwitterPayload(std::move(prepared), KEY_00_0F, payload);
        const auto recovered = extractTwitterPayload(embedded, KEY_00_0F);
        if (!recovered || *recovered != payload) {
            throw std::runtime_error("large 16-bit quant table carrier round trip mismatch");
        }

        // Confirm the final carrier JPEG's DQT headers preserved every entry verbatim.
        jpeg_decompress_struct decoder{};
        decoder.err = jpeg_std_error(&errors);
        jpeg_create_decompress(&decoder);
        jpeg_mem_src(&decoder, embedded.data(), static_cast<unsigned long>(embedded.size()));
        jpeg_read_header(&decoder, TRUE);
        const JQUANT_TBL* luma_tbl = decoder.quant_tbl_ptrs[decoder.comp_info[0].quant_tbl_no];
        const JQUANT_TBL* chroma_tbl = decoder.quant_tbl_ptrs[decoder.comp_info[1].quant_tbl_no];
        const bool ok = luma_tbl != nullptr && chroma_tbl != nullptr &&
            luma_tbl->quantval[63] == 40000U &&
            chroma_tbl->quantval[61] == 32768U &&
            chroma_tbl->quantval[62] == 40000U &&
            chroma_tbl->quantval[63] == 65535U;
        jpeg_destroy_decompress(&decoder);
        if (!ok) {
            throw std::runtime_error("embedded carrier DQT did not preserve 16-bit entries > 32767");
        }
    }
}

// At 4096x4096 with a dense payload (> candidate_count / 16), KeyedCandidateOrder
// materialises a 63 MiB dense shuffle. Ending its lifetime before read_parities
// ensures that 63 MiB buffer does not overlap ReaderState::read's row-scatter
// allocation (by_row + bits).
void checkDenseShuffleReleasedBeforeParityRead() {
    using namespace twitter_steg_internal;
    constexpr std::size_t payload_size = 350'000U;
    constexpr std::uint64_t layout_domain = 0x4a58535445474c31ULL;
    constexpr std::uint64_t header_domain = 0x4a58535445474831ULL;
    constexpr std::uint64_t payload_domain = 0x4a58535445475031ULL;
    constexpr CarrierKey128 key = KEY_00_0F;

    vBytes expected_payload(payload_size);
    std::uint32_t seed = 0x13579bdfU;
    for (Byte& byte : expected_payload) {
        seed = seed * 1664525U + 1013904223U;
        byte = static_cast<Byte>(seed >> 24U);
    }

    vBytes dense_carrier;
    {
        const TwitterPreparedCover base = prepareTwitterCover(makeSmallCover());
        ImageInfo info = base.coefficients.info;
        info.width = 4096U;
        info.height = 4096U;
        info.y_blocks_wide = 512U;
        info.y_blocks_high = 512U;

        PreparedChromaPlanes chroma = base.chroma;
        chroma.components[0].width_in_blocks = 512U;
        chroma.components[0].height_in_blocks = 512U;
        chroma.components[1].width_in_blocks = 256U;
        chroma.components[1].height_in_blocks = 256U;
        chroma.components[2].width_in_blocks = 256U;
        chroma.components[2].height_in_blocks = 256U;
        chroma.cb.assign(256U * 256U * 64U, 0);
        chroma.cr.assign(256U * 256U * 64U, 0);

        std::vector<std::int16_t> luminance(512U * 512U * 64U, 0);

        constexpr carrier_common::CarrierHeaderFormat header_format{
            .name = "X-Twitter",
            .magic = {'J', 'X', 'S', 'T', 'E', 'G', '4', 0},
            .parameters = {
                4U,
                static_cast<Byte>(kStcConstraintHeight),
                static_cast<Byte>(kRateNumerator),
                static_cast<Byte>(kRateDenominator),
            },
        };
        const vBytes header_bytes = carrier_common::makeCarrierHeader(
            header_format,
            static_cast<std::uint32_t>(expected_payload.size()),
            crc32(expected_payload));
        const auto prf = carrier_common::CarrierPrf::keyed(key);

        const auto toWhitenedBits = [&](std::span<const Byte> bytes, std::uint64_t domain) {
            vBytes bits(bytes.size() * 8U);
            for (std::size_t offset = 0, block = 0; offset < bytes.size(); offset += 8U, ++block) {
                const std::uint64_t stream = prf(domain, static_cast<std::uint64_t>(block));
                const std::size_t count = std::min<std::size_t>(8U, bytes.size() - offset);
                for (std::size_t i = 0; i < count; ++i) {
                    const Byte whitened = static_cast<Byte>(
                        bytes[offset + i] ^ static_cast<Byte>(stream >> (i * 8U)));
                    for (unsigned int bit = 0; bit < 8U; ++bit) {
                        bits[(offset + i) * 8U + bit] = static_cast<Byte>((whitened >> bit) & 1U);
                    }
                }
            }
            return bits;
        };

        const vBytes header_bits = toWhitenedBits(header_bytes, header_domain);
        const vBytes payload_bits = toWhitenedBits(expected_payload, payload_domain);
        const auto header_symbols =
            static_cast<std::size_t>(requiredCoverSymbols(header_bits.size()));
        const auto payload_symbols =
            static_cast<std::size_t>(requiredCoverSymbols(payload_bits.size()));
        const std::size_t selected_count = header_symbols + payload_symbols;

        const CandidateOffsets candidates(info);
        std::vector<std::uint32_t> selected_offsets(selected_count);
        {
            carrier_common::KeyedIndexPrefix order(candidates.size(), prf, layout_domain);
            order.extendTo(selected_count, [] {});
            const std::span<const std::uint32_t> indices = order.prefix();
            for (std::size_t i = 0; i < selected_count; ++i) {
                selected_offsets[i] = candidates[indices[i]];
            }
        }

        const vBytes cover_header(header_symbols, 0);
        const std::vector<float> costs_header(header_symbols, 1.0F);
        const auto embedded_header = stcEmbed(cover_header, costs_header, header_bits);
        (void)applyParityBits(
            luminance,
            std::span<const std::uint32_t>(selected_offsets).first(header_symbols),
            embedded_header.stego_bits,
            0);

        const vBytes cover_payload(payload_symbols, 0);
        const std::vector<float> costs_payload(payload_symbols, 1.0F);
        const auto embedded_payload = stcEmbed(cover_payload, costs_payload, payload_bits);
        (void)applyParityBits(
            luminance,
            std::span<const std::uint32_t>(selected_offsets).subspan(header_symbols),
            embedded_payload.stego_bits,
            0);

        dense_carrier = writeProgressiveFromPlanesReleasing(
            info, std::move(luminance), std::move(chroma));
    }

#if JDVRIF_TRACK_TWITTER_HEAP
    struct TrackingGuard {
        ~TrackingGuard() { heap_tracker::active.store(false, std::memory_order_release); }
    };
    const std::size_t baseline = heap_tracker::live_bytes.load(std::memory_order_relaxed);
    heap_tracker::peak_bytes.store(baseline, std::memory_order_relaxed);
    std::optional<vBytes> recovered;
    {
        heap_tracker::active.store(true, std::memory_order_release);
        const TrackingGuard guard{};
        recovered = extractTwitterPayload(dense_carrier, key);
    }
    const std::size_t peak = heap_tracker::peak_bytes.load(std::memory_order_relaxed);
    const std::size_t peak_delta = peak > baseline ? peak - baseline : 0U;
#else
    const auto recovered = extractTwitterPayload(dense_carrier, key);
#endif
    if (!recovered || *recovered != expected_payload) {
        throw std::runtime_error("4096x4096 dense-shuffle carrier round trip mismatch");
    }
#if JDVRIF_TRACK_TWITTER_HEAP
    // At 4096x4096 with 7,000,000 payload symbols (> 16,515,072 / 16):
    //   dense KeyedIndexPrefix::items_ = 66,060,288 bytes (63.00 MiB)
    //   payload_offsets                = 28,000,000 bytes (26.70 MiB)
    //   ReaderState::read by_row+bits  = 63,000,000 bytes (60.08 MiB)
    // Ending order before read_parities keeps peak_delta near ~94 MB
    // (order + payload_offsets), whereas retaining order across read_parities
    // pushes peak_delta past 157 MB.
    if (peak_delta < 94'000'000ULL) {
        throw std::runtime_error(
            "dense-shuffle heap tracker missed expected 4096x4096 shuffle allocation (" +
            std::to_string(peak_delta) + " bytes)");
    }
    if (peak_delta >= 115'000'000ULL) {
        throw std::runtime_error(
            "Twitter recovery retained dense keyed shuffle across read_parities (" +
            std::to_string(peak_delta) + " peak bytes)");
    }
#endif
}

[[nodiscard]] vBytes encodeNoisyRgbCover(
    JDIMENSION width,
    JDIMENSION height,
    bool subsampling_444,
    int quality,
    bool repeat_row) {
    jpeg_compress_struct encoder{};
    jpeg_error_mgr errors{};
    encoder.err = jpeg_std_error(&errors);
    jpeg_create_compress(&encoder);
    unsigned char* output = nullptr;
    unsigned long output_size = 0;
    jpeg_mem_dest(&encoder, &output, &output_size);
    encoder.image_width = width;
    encoder.image_height = height;
    encoder.input_components = 3;
    encoder.in_color_space = JCS_RGB;
    jpeg_set_defaults(&encoder);
    if (subsampling_444) {
        encoder.comp_info[0].h_samp_factor = 1;
        encoder.comp_info[0].v_samp_factor = 1;
    }
    jpeg_set_quality(&encoder, quality, TRUE);
    jpeg_start_compress(&encoder, TRUE);

    std::vector<JSAMPLE> row(static_cast<std::size_t>(width) * 3U);
    if (repeat_row) {
        for (std::size_t x = 0; x < width; ++x) {
            const auto v = static_cast<JSAMPLE>(112U + ((x & 7U) < 4U ? 32U : 0U));
            row[x * 3U + 0U] = v;
            row[x * 3U + 1U] = 128U;
            row[x * 3U + 2U] = static_cast<JSAMPLE>(256U - v);
        }
        while (encoder.next_scanline < encoder.image_height) {
            JSAMPROW scanline = row.data();
            jpeg_write_scanlines(&encoder, &scanline, 1);
        }
    } else {
        std::uint32_t seed = subsampling_444 ? 0x9e3779b9U : 0x517cc1b7U;
        while (encoder.next_scanline < encoder.image_height) {
            for (JSAMPLE& sample : row) {
                seed = seed * 1664525U + 1013904223U;
                sample = static_cast<JSAMPLE>(seed >> 24U);
            }
            JSAMPROW scanline = row.data();
            jpeg_write_scanlines(&encoder, &scanline, 1);
        }
    }
    jpeg_finish_compress(&encoder);
    jpeg_destroy_compress(&encoder);
    const std::unique_ptr<unsigned char, decltype(&std::free)> guard(output, &std::free);
    return vBytes(output, output + output_size);
}

// measureTwitterCover (capsize -x) must match prepareTwitterCover across odd
// edge-padded geometries and both preparation paths without allocating or
// copying the full luminance coefficient plane (32 MiB at 4096x4096).
void checkMeasureCoverSkipsLuminancePlaneCopy() {
    using namespace twitter_steg_internal;

    for (const bool subsampling_444 : {false, true}) {
        // 403x405 has partial right (3 px) and bottom (5 px) edge blocks plus
        // MCU padding blocks in 4:2:0 (52x52 luminance blocks for 51x51 active).
        const vBytes odd_cover = encodeNoisyRgbCover(
            403U, 405U, subsampling_444, 85, /*repeat_row=*/false);
        const TwitterPreparedCover measured = measureTwitterCover(odd_cover);
        const TwitterPreparedCover prepared = prepareTwitterCover(odd_cover);
        if (measured.width != prepared.width ||
            measured.height != prepared.height ||
            measured.source_quality != prepared.source_quality ||
            measured.carrier_quality != prepared.carrier_quality ||
            measured.payload_capacity != prepared.payload_capacity ||
            measured.payload_capacity == 0 ||
            measured.coefficients.luminance_quantization !=
                prepared.coefficients.luminance_quantization ||
            !measured.coefficients.luminance.empty() ||
            measured.coefficients.luminance.capacity() != 0 ||
            measured.chroma.valid ||
            !measured.chroma.cb.empty() ||
            !measured.chroma.cr.empty()) {
            throw std::runtime_error(
                "measureTwitterCover disagreed with prepareTwitterCover on 403x405 cover");
        }
    }

    vBytes cover_4096_420;
    {
        const TwitterPreparedCover base = prepareTwitterCover(makeSmallCover());
        ImageInfo info = base.coefficients.info;
        info.width = 4096U;
        info.height = 4096U;
        info.y_blocks_wide = 512U;
        info.y_blocks_high = 512U;
        PreparedChromaPlanes chroma = base.chroma;
        chroma.components[0].width_in_blocks = 512U;
        chroma.components[0].height_in_blocks = 512U;
        chroma.components[1].width_in_blocks = 256U;
        chroma.components[1].height_in_blocks = 256U;
        chroma.components[2].width_in_blocks = 256U;
        chroma.components[2].height_in_blocks = 256U;
        chroma.cb.assign(256U * 256U * 64U, 0);
        chroma.cr.assign(256U * 256U * 64U, 0);
        std::vector<std::int16_t> luminance(512U * 512U * 64U, 0);
        for (std::size_t block = 0; block < 512U * 512U; ++block) {
            luminance[block * 64U + 1U] = 1;
            if ((block & 3U) == 0U) luminance[block * 64U + 8U] = -1;
        }
        cover_4096_420 = writeProgressiveFromPlanesReleasing(
            info, std::move(luminance), std::move(chroma));
    }
    const vBytes cover_4096_444 = encodeNoisyRgbCover(
        4096U, 4096U, /*subsampling_444=*/true, 75, /*repeat_row=*/true);

    const auto measureWithPeak = [](std::span<const Byte> jpeg, std::size_t& peak_delta_out) {
#if JDVRIF_TRACK_TWITTER_HEAP
        struct TrackingGuard {
            ~TrackingGuard() { heap_tracker::active.store(false, std::memory_order_release); }
        };
        const std::size_t baseline = heap_tracker::live_bytes.load(std::memory_order_relaxed);
        heap_tracker::peak_bytes.store(baseline, std::memory_order_relaxed);
        TwitterPreparedCover result;
        {
            heap_tracker::active.store(true, std::memory_order_release);
            const TrackingGuard guard{};
            result = measureTwitterCover(jpeg);
        }
        const std::size_t peak = heap_tracker::peak_bytes.load(std::memory_order_relaxed);
        peak_delta_out = peak > baseline ? peak - baseline : 0U;
        return result;
#else
        peak_delta_out = 0U;
        return measureTwitterCover(jpeg);
#endif
    };

    std::size_t peak_delta_420 = 0;
    const TwitterPreparedCover measured_420 = measureWithPeak(cover_4096_420, peak_delta_420);
    const TwitterPreparedCover prepared_420 = prepareTwitterCover(cover_4096_420);
    if (measured_420.payload_capacity == 0 ||
        measured_420.payload_capacity != prepared_420.payload_capacity ||
        measured_420.coefficients.luminance.capacity() != 0) {
        throw std::runtime_error("4096x4096 4:2:0 measureTwitterCover capacity mismatch");
    }
#if JDVRIF_TRACK_TWITTER_HEAP
    // Copying the 4096x4096 luminance plane allocates 33,554,432 bytes (32 MiB).
    if (peak_delta_420 >= 1'048'576ULL) {
        throw std::runtime_error(
            "4096x4096 4:2:0 measureTwitterCover allocated luminance plane (" +
            std::to_string(peak_delta_420) + " peak bytes)");
    }
#endif

    std::size_t peak_delta_444 = 0;
    const TwitterPreparedCover measured_444 = measureWithPeak(cover_4096_444, peak_delta_444);
    const TwitterPreparedCover prepared_444 = prepareTwitterCover(cover_4096_444);
    if (measured_444.payload_capacity == 0 ||
        measured_444.payload_capacity != prepared_444.payload_capacity ||
        measured_444.coefficients.luminance.capacity() != 0) {
        throw std::runtime_error("4096x4096 4:4:4 measureTwitterCover capacity mismatch");
    }
#if JDVRIF_TRACK_TWITTER_HEAP
    // Even with the intermediate single-scan JPEG buffer, skipping the 32 MiB
    // luminance plane copy keeps peak C++ heap well below 8 MiB.
    if (peak_delta_444 >= 8'388'608ULL) {
        throw std::runtime_error(
            "4096x4096 4:4:4 measureTwitterCover allocated luminance plane (" +
            std::to_string(peak_delta_444) + " peak bytes)");
    }
#endif
}

} // namespace

int main(int argc, char** argv) {
    try {
        if (argc != 3 || sodium_init() < 0) return 2;
        const vBytes cover_bytes = readFile(argv[1]);
        const vBytes payload = readFile(argv[2]);
        constexpr CarrierKey128 carrier_key = KEY_00_0F;
        constexpr std::size_t kdf_metadata_size = 56;

        vBytes kdf_metadata(kdf_metadata_size);
        for (std::size_t index = 0; index < kdf_metadata.size(); ++index) {
            kdf_metadata[index] = static_cast<Byte>(index ^ 0x5aU);
        }
        const vBytes carrier_payload = makeTwitterEnvelope(
            kdf_metadata,
            payload,
            /*is_compressed=*/true);

        const TwitterPreparedCover cover = prepareTwitterCover(cover_bytes);
        {
            // The coefficient-domain fast path hands back its coefficients and
            // chroma planes instead of decoding the prepared image again;
            // writing them with the production planes encoder must decode back
            // to the exact same coefficients and luminance pixels.
            const vBytes prepared_jpeg = twitter_steg_internal::writeProgressiveFromPlanesReleasing(
                cover.coefficients.info,
                std::vector<std::int16_t>(cover.coefficients.luminance),
                twitter_steg_internal::PreparedChromaPlanes(cover.chroma));
            const auto fresh = twitter_steg_internal::readCoefficients(prepared_jpeg);
            const auto& reused = cover.coefficients;
            if (reused.luminance != fresh.luminance ||
                reused.luminance_quantization != fresh.luminance_quantization ||
                reused.info.width != fresh.info.width ||
                reused.info.height != fresh.info.height ||
                reused.info.y_blocks_wide != fresh.info.y_blocks_wide ||
                reused.info.y_blocks_high != fresh.info.y_blocks_high ||
                reused.info.components != fresh.info.components ||
                !reused.info.progressive ||
                reused.info.is_420 != fresh.info.is_420 ||
                reused.info.is_ycbcr != fresh.info.is_ycbcr ||
                reused.info.estimated_quality != fresh.info.estimated_quality) {
                throw std::runtime_error("prepared cover coefficients differ from its decode");
            }
            // The embed step computes its luminance pixels from those
            // coefficients; they must be the pixels libjpeg decodes.
            if (twitter_steg_internal::luminanceFromCoefficients(reused) !=
                twitter_steg_internal::decodeLuminance(prepared_jpeg)) {
                throw std::runtime_error("luminance from coefficients differs from the decoded luminance");
            }
        }
        if (carrier_payload.size() > cover.payload_capacity) {
            throw std::runtime_error("test payload exceeds carrier capacity");
        }
        // A copy: embedding spends the cover, and the checks below reuse it.
        const vBytes embedded = embedTwitterPayload(
            TwitterPreparedCover(cover),
            carrier_key,
            carrier_payload);
        if (!twitter_steg_internal::inspectJpeg(embedded).progressive) {
            throw std::runtime_error("carrier output is not progressive");
        }
        const auto recovered = extractTwitterPayload(embedded, carrier_key);
        if (!recovered || *recovered != carrier_payload) {
            throw std::runtime_error("carrier round trip mismatch");
        }
        const auto envelope = extractTwitterEnvelope(embedded, carrier_key);
        if (!envelope ||
            envelope->kdf_metadata != kdf_metadata ||
            envelope->encrypted_data != payload ||
            !envelope->is_compressed) {
            throw std::runtime_error("carrier envelope round trip mismatch");
        }
        if (extractTwitterPayload(
                embedded, KEY_01_10)) {
            throw std::runtime_error("wrong carrier key was accepted");
        }
        checkLowAmplitudeCapacity();
        checkUndersizedCoverRefused();
        checkCarrierPreconditions();
        checkCandidateOffsets();
        checkLateChromaQuantTableCover();
        checkLarge16BitQuantTablePreserved();
        checkExtractPropagatesFatalDecodeError(embedded, carrier_key);
        checkDenseShuffleReleasedBeforeParityRead();
        checkMeasureCoverSkipsLuminancePlaneCopy();
        checkStagesHonourCancellation(cover);

        std::cout << "Twitter carrier unit test passed: "
                  << carrier_payload.size() << " framed bytes, capacity "
                  << cover.payload_capacity << " bytes\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
