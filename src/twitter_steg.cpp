#include "twitter_steg.h"

#include "carrier_common.h"
#include "carrier_parallel.h"
#include "encryption_internal.h"
#include "signal_utils.h"
#include "twitter_jpeg_codec.h"
#include "twitter_juniward.h"
#include "twitter_stc.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <span>
#include <utility>
#include <vector>

namespace {

using twitter_steg_internal::CoefficientImage;
using twitter_steg_internal::ImageInfo;
using carrier_common::crc32;
using carrier_common::CarrierPrf;
using carrier_common::fail;

// JXSTEG4: keyed by the 128-bit carrier key through SipHash-2-4 (CarrierPrf).
// Positions are a keyed Fisher-Yates shuffle of the candidates
// (KeyedIndexPrefix, domain LAYOUT_DOMAIN), one SipHash draw per position.
// The magic sits inside the whitened, keyed header, so a header only parses
// under the key that wrote it.
constexpr std::array<Byte, 8> CARRIER_MAGIC{'J', 'X', 'S', 'T', 'E', 'G', '4', 0};
constexpr Byte CARRIER_VERSION = 4;

constexpr carrier_common::EnvelopeFormat TWITTER_ENVELOPE_FORMAT{
    .name = "X-Twitter",
    .magic = {'J', 'D', 'V', 'R', 'I', 'F', 'X', '2'},
    .kdf_metadata_bytes = KDF_METADATA_REGION_BYTES,
};

constexpr std::size_t
    CARRIER_HEADER_BITS = carrier_common::CARRIER_HEADER_BYTES * 8U,
    CARRIER_HEADER_SYMBOLS =
        (CARRIER_HEADER_BITS * twitter_steg_internal::kRateDenominator +
         twitter_steg_internal::kRateNumerator - 1U) /
        twitter_steg_internal::kRateNumerator;

constexpr std::uint64_t
    LAYOUT_DOMAIN = 0x4a58535445474c31ULL,
    HEADER_DOMAIN = 0x4a58535445474831ULL,
    PAYLOAD_DOMAIN = 0x4a58535445475031ULL,
    HEADER_DIRECTION_DOMAIN = 0x4a58535445474448ULL,
    PAYLOAD_DIRECTION_DOMAIN = 0x4a58535445474450ULL;

// What extraction accepts: progressive YCbCr 4:2:0 with source-derived tables
// no finer than Q97, at least MIN_COVER_DIMENSION on each side.
[[nodiscard]] bool isCompatibleExtractCarrier(const ImageInfo& info) noexcept {
    return info.components == 3 &&
        info.is_ycbcr &&
        info.progressive &&
        info.is_420 &&
        info.estimated_quality >= 1 &&
        info.estimated_quality <= 97 &&
        info.width >= carrier_common::MIN_COVER_DIMENSION &&
        info.height >= carrier_common::MIN_COVER_DIMENSION;
}

// Extraction refuses anything else (isCompatibleExtractCarrier), so never
// produce it: a caller of this API that skipped the CLI's own cover checks
// would otherwise embed into an image it can never recover.
void validatePreparedCarrier(const ImageInfo& info) {
    if (isCompatibleExtractCarrier(info)) return;
    if (info.width < carrier_common::MIN_COVER_DIMENSION ||
        info.height < carrier_common::MIN_COVER_DIMENSION) {
        fail(
            "Image Error: For platform compatibility, cover image dimensions "
            "must be at least 400x400 pixels.");
    }
    fail(
        "Internal Error: X-Twitter carrier preparation did not produce "
        "progressive YCbCr 4:2:0 with valid source-derived quantization "
        "tables no finer than Q97.");
}

// Embedding's rate budget uses the cover's nonzero AC count. The keyed shuffle
// preserves both tallies, so preparation and embedding agree on this capacity.
// Embedding can turn +/-1 into zero, however, so extraction must not reuse it.
[[nodiscard]] std::uint64_t calculateEmbeddingCapacity(
    const twitter_steg_internal::CarrierCandidateCounts& counts) {
    if (counts.candidate_count < CARRIER_HEADER_SYMBOLS) return 0;

    const std::uint64_t rate_budget =
        counts.nonzero_ac_count * twitter_steg_internal::kRateNumerator /
        twitter_steg_internal::kRateDenominator;
    if (rate_budget <= CARRIER_HEADER_BITS) return 0;

    const std::uint64_t remaining_candidates =
        counts.candidate_count - CARRIER_HEADER_SYMBOLS;
    const std::uint64_t candidate_bit_limit =
        remaining_candidates * twitter_steg_internal::kRateNumerator /
        twitter_steg_internal::kRateDenominator;
    const std::uint64_t payload_bits = std::min(
        rate_budget - CARRIER_HEADER_BITS,
        candidate_bit_limit);
    return payload_bits / 8U;
}

// The JXSTEG4 header layout (see carrier_common.h).
constexpr carrier_common::CarrierHeaderFormat HEADER_FORMAT{
        .name = "X-Twitter",
        .magic = CARRIER_MAGIC,
        .parameters = {
            CARRIER_VERSION,
            static_cast<Byte>(twitter_steg_internal::kStcConstraintHeight),
            static_cast<Byte>(twitter_steg_internal::kRateNumerator),
            static_cast<Byte>(twitter_steg_internal::kRateDenominator),
        },
};

[[nodiscard]] vBytes bytesToBits(std::span<const Byte> bytes) {
    if (bytes.size() > std::numeric_limits<std::size_t>::max() / 8U) {
        fail("File Size Error: X-Twitter carrier bit-vector size overflow.");
    }
    vBytes bits(bytes.size() * 8U);
    Byte* out = bits.data();
    for (const Byte value : bytes) {
        out[0] = static_cast<Byte>((value >> 0U) & 1U);
        out[1] = static_cast<Byte>((value >> 1U) & 1U);
        out[2] = static_cast<Byte>((value >> 2U) & 1U);
        out[3] = static_cast<Byte>((value >> 3U) & 1U);
        out[4] = static_cast<Byte>((value >> 4U) & 1U);
        out[5] = static_cast<Byte>((value >> 5U) & 1U);
        out[6] = static_cast<Byte>((value >> 6U) & 1U);
        out[7] = static_cast<Byte>((value >> 7U) & 1U);
        out += 8;
    }
    return bits;
}

[[nodiscard]] vBytes bitsToBytes(std::span<const Byte> bits) {
    if (bits.size() % 8U != 0) {
        fail("File Extraction Error: X-Twitter carrier bit count is invalid.");
    }
    vBytes bytes(bits.size() / 8U, 0);
    const Byte* in = bits.data();
    for (Byte& out : bytes) {
        out = static_cast<Byte>(
            ((in[0] != 0 ? 1U : 0U) << 0U) |
            ((in[1] != 0 ? 1U : 0U) << 1U) |
            ((in[2] != 0 ? 1U : 0U) << 2U) |
            ((in[3] != 0 ? 1U : 0U) << 3U) |
            ((in[4] != 0 ? 1U : 0U) << 4U) |
            ((in[5] != 0 ? 1U : 0U) << 5U) |
            ((in[6] != 0 ? 1U : 0U) << 6U) |
            ((in[7] != 0 ? 1U : 0U) << 7U));
        in += 8;
    }
    return bytes;
}

void whitenBytes(
    std::span<Byte> bytes,
    const CarrierPrf& prf,
    std::uint64_t domain) noexcept {

    // One 64-bit keystream word per 8 bytes (64 bits); little-endian byte k
    // holds bits [8*k .. 8*k+7], bit-identical to bit-by-bit whitening.
    for (std::size_t offset = 0, block = 0; offset < bytes.size(); offset += 8U, ++block) {
        const std::uint64_t stream = prf(domain, static_cast<std::uint64_t>(block));
        const std::size_t count = std::min<std::size_t>(8U, bytes.size() - offset);
        for (std::size_t i = 0; i < count; ++i) {
            bytes[offset + i] ^= static_cast<Byte>(stream >> (i * 8U));
        }
    }
}

// The keyed carrier order over the candidates, drawn only as far as it is
// read. Only those entries are mapped to coefficient offsets, so neither the
// candidate list nor its permutation is ever built for the whole image.
class KeyedCandidateOrder {
public:
    KeyedCandidateOrder(const ImageInfo& info, const CarrierPrf& prf)
        : candidates_(info), order_(candidates_.size(), prf, LAYOUT_DOMAIN) {}

    KeyedCandidateOrder(const CoefficientImage& coefficients, const CarrierPrf& prf)
        : candidates_(coefficients), order_(candidates_.size(), prf, LAYOUT_DOMAIN) {}

    [[nodiscard]] std::uint64_t size() const noexcept { return candidates_.size(); }

    // Offsets of the order's entries [first, first + count): the carrier's
    // layout, so wiped wherever it is released.
    [[nodiscard]] carrier_common::WipedVector<std::uint32_t> offsets(std::size_t first, std::size_t count) {
        if (first > size() || count > size() - first) {
            fail(
                "Data File Size Error: X-Twitter carrier selection exceeds "
                "the cover image's coefficient capacity.");
        }
        order_.extendTo(first + count, throwIfSignalCancellationRequested);
        const std::span<const std::uint32_t> indices = order_.prefix().subspan(first, count);
        carrier_common::WipedVector<std::uint32_t> result(count);
        // Each entry is mapped on its own, so the threads cannot change it.
        carrier_parallel::forEach(0, static_cast<std::int64_t>(count), 1 << 16, [&](std::int64_t entry) {
            const auto at = static_cast<std::size_t>(entry);
            result[at] = candidates_[indices[at]];
        });
        return result;
    }

private:
    twitter_steg_internal::CandidateOffsets candidates_;
    carrier_common::KeyedIndexPrefix order_;
};

} // namespace

void inspectTwitterCover(std::span<const Byte> input_jpeg) {
    (void)twitter_steg_internal::inspectJpeg(input_jpeg);
}

static TwitterPreparedCover prepareTwitterCoverImpl(std::span<const Byte> input_jpeg, bool capacity_only) {
    throwIfSignalCancellationRequested();
    ImageInfo source_info;
    // The coefficient-domain fast path hands back the prepared coefficients
    // (and chroma planes when concealing); when measuring capacity only, it
    // counts eligible and nonzero AC terms directly from libjpeg's virtual
    // block rows without copying the luminance plane.
    CoefficientImage coefficients;
    twitter_steg_internal::PreparedChromaPlanes chroma;
    twitter_steg_internal::PreparedChromaPlanes* const chroma_target =
        capacity_only ? nullptr : &chroma;
    twitter_steg_internal::CarrierCandidateCounts counts{};
    twitter_steg_internal::CarrierCandidateCounts* const counts_target =
        capacity_only ? &counts : nullptr;
    std::optional<vBytes> replacement = twitter_steg_internal::prepareCarrierSourceQuality(
        input_jpeg,
        &coefficients,
        &source_info,
        chroma_target,
        /*progressive_fallback=*/false,
        /*retain_luminance=*/!capacity_only,
        counts_target);
    throwIfSignalCancellationRequested();

    std::size_t prepared_jpeg_size = 0;
    if (replacement) {
        vBytes prepared = std::move(*replacement);
        // A single-scan intermediate JPEG is slightly larger than progressive;
        // only re-run progressive if it crossed the 5 MiB upload ceiling so a
        // near-limit cover whose progressive form fits is never refused early.
        if (!capacity_only && prepared.size() > TWITTER_UPLOAD_SIZE_LIMIT) {
            prepared = twitter_steg_internal::prepareProgressiveSourceQuality(
                input_jpeg, nullptr, nullptr, nullptr);
        }
        prepared_jpeg_size = capacity_only ? 0 : prepared.size();
        if (capacity_only) {
            counts = twitter_steg_internal::countJpegCarrierCandidates(prepared, coefficients);
        } else {
            coefficients = twitter_steg_internal::readCoefficients(prepared, /*cover=*/false, chroma_target);
        }
        coefficients.info.progressive = true;
    } else if (!capacity_only) {
        // Orientation-normalized covers (and baseline 4:2:0 inputs with large
        // metadata/padding) arrive here as a single-scan intermediate whose
        // byte length can exceed 5 MiB even when the progressive JFIF carrier
        // written from these exact planes fits within TWITTER_UPLOAD_SIZE_LIMIT.
        prepared_jpeg_size = input_jpeg.size() <= TWITTER_UPLOAD_SIZE_LIMIT
            ? input_jpeg.size()
            : twitter_steg_internal::measureProgressiveFromPlanes(
                  coefficients.info, coefficients.luminance, chroma);
    }

    validatePreparedCarrier(coefficients.info);
    // Capacity needs only the two tallies, which do not depend on the keyed
    // order, so skip building and permuting the offset array here.
    // embedTwitterPayload checks the payload against this capacity and builds
    // the keyed order it actually uses, which bounds every selection it draws.
    if (!capacity_only) {
        counts = twitter_steg_internal::countCarrierCandidates(coefficients);
    }
    const std::uint64_t capacity = calculateEmbeddingCapacity(counts);
    if (!std::in_range<std::size_t>(capacity)) {
        fail("File Size Error: X-Twitter carrier capacity is too large.");
    }

    const std::uint32_t width = coefficients.info.width;
    const std::uint32_t height = coefficients.info.height;
    const int carrier_quality = coefficients.info.estimated_quality;
    return TwitterPreparedCover{
        .prepared_jpeg_size = prepared_jpeg_size,
        .coefficients = std::move(coefficients),
        .chroma = std::move(chroma),
        .width = width,
        .height = height,
        .payload_capacity = static_cast<std::size_t>(capacity),
        .source_quality = source_info.estimated_quality,
        .carrier_quality = carrier_quality,
    };
}

TwitterPreparedCover prepareTwitterCover(std::span<const Byte> input_jpeg) {
    return prepareTwitterCoverImpl(input_jpeg, /*capacity_only=*/false);
}

TwitterPreparedCover measureTwitterCover(std::span<const Byte> input_jpeg) {
    return prepareTwitterCoverImpl(input_jpeg, /*capacity_only=*/true);
}

std::size_t twitterEnvelopeSize(std::size_t encrypted_size) {
    return carrier_common::envelopeSize(TWITTER_ENVELOPE_FORMAT, encrypted_size);
}

vBytes makeTwitterEnvelope(
    std::span<const Byte> kdf_metadata,
    std::span<const Byte> encrypted_data,
    bool is_compressed) {

    return carrier_common::makeEnvelope(TWITTER_ENVELOPE_FORMAT, kdf_metadata, encrypted_data, is_compressed);
}

vBytes embedTwitterPayload(
    TwitterPreparedCover&& cover,
    const CarrierKey128& carrier_key,
    std::span<const Byte> payload) {

    if (payload.empty()) {
        fail("Internal Error: X-Twitter payload is empty.");
    }
    if (payload.size() > cover.payload_capacity) {
        fail(
            "Data File Size Error: Encrypted X-Twitter payload exceeds the "
            "cover image's theoretical J-UNIWARD/STC capacity.");
    }
    if (payload.size() > std::numeric_limits<std::uint32_t>::max()) {
        fail("Data File Size Error: Encrypted X-Twitter payload exceeds its format limit.");
    }

    throwIfSignalCancellationRequested();
    // Taken over, not re-decoded: prepareTwitterCover already read these out
    // of the same JPEG, and applyParityBits mutates them below.
    CoefficientImage coefficients = std::move(cover.coefficients);
    twitter_steg_internal::PreparedChromaPlanes chroma = std::move(cover.chroma);
    validatePreparedCarrier(coefficients.info);
    if (!chroma.valid) {
        fail("Internal Error: X-Twitter prepared cover is missing chrominance planes.");
    }
    const CarrierPrf prf = CarrierPrf::keyed(carrier_key);

    {
        vBytes header = carrier_common::makeCarrierHeader(
            HEADER_FORMAT,
            static_cast<std::uint32_t>(payload.size()),
            crc32(payload));
        const carrier_common::WipeOnExit header_wipe{header};
        whitenBytes(header, prf, HEADER_DOMAIN);
        vBytes header_bits = bytesToBits(header);
        const carrier_common::WipeOnExit header_bits_wipe{header_bits};
        carrier_common::wipeAndRelease(header);

        vBytes payload_bits = [&] {
            vBytes whitened_payload(payload.begin(), payload.end());
            const carrier_common::WipeOnExit whitened_wipe{whitened_payload};
            whitenBytes(whitened_payload, prf, PAYLOAD_DOMAIN);
            return bytesToBits(whitened_payload);
        }();
        const carrier_common::WipeOnExit payload_bits_wipe{payload_bits};

        const std::size_t header_symbols = CARRIER_HEADER_SYMBOLS;
        const std::size_t payload_symbols = static_cast<std::size_t>(
            twitter_steg_internal::requiredCoverSymbols(payload_bits.size()));
        if (payload_symbols > std::numeric_limits<std::size_t>::max() - header_symbols) {
            fail("File Size Error: X-Twitter carrier selection size overflow.");
        }
        const std::size_t selected_count = header_symbols + payload_symbols;
        // The order is a temporary: once the selected offsets are copied out, its
        // index array (4 bytes per candidate, 66 MiB at 4096x4096 when the payload
        // is large enough to make it dense) is released before the cost and
        // trellis stages allocate theirs.
        const carrier_common::WipedVector<std::uint32_t> selected_offset_list =
            KeyedCandidateOrder(coefficients, prf).offsets(0, selected_count);
        const std::span<const std::uint32_t> selected_offsets(selected_offset_list);

        // From the coefficients in hand, before they are embedded into: the same
        // pixels as decoding cover.jpeg again, without the second entropy decode.
        // Scoped so the decoded luminance plane (up to 16 MiB) is released before
        // the STC stage allocates its buffers.
        std::vector<float> costs = [&] {
            const vBytes luminance = twitter_steg_internal::luminanceFromCoefficients(coefficients);
            return twitter_steg_internal::computeJUniwardCosts(
                luminance,
                coefficients,
                selected_offsets);
        }();
        const carrier_common::WipeOnExit costs_wipe{costs};
        throwIfSignalCancellationRequested();

        vBytes cover_bits = twitter_steg_internal::coefficientParityBits(
            coefficients.luminance,
            selected_offsets);
        const carrier_common::WipeOnExit cover_bits_wipe{cover_bits};
        twitter_steg_internal::StcEmbedResult header_result =
            twitter_steg_internal::stcEmbed(
                std::span<const Byte>(cover_bits).first(header_symbols),
                std::span<const float>(costs).first(header_symbols),
                header_bits);
        const carrier_common::WipeOnExit header_stego_wipe{header_result.stego_bits};
        twitter_steg_internal::StcEmbedResult payload_result =
            twitter_steg_internal::stcEmbed(
                std::span<const Byte>(cover_bits).subspan(header_symbols),
                std::span<const float>(costs).subspan(header_symbols),
                payload_bits);
        const carrier_common::WipeOnExit payload_stego_wipe{payload_result.stego_bits};

        // Release STC inputs before applying parities and writing the JPEG.
        carrier_common::wipeAndRelease(costs);
        carrier_common::wipeAndRelease(cover_bits);
        carrier_common::wipeAndRelease(header_bits);
        carrier_common::wipeAndRelease(payload_bits);

        const std::uint64_t header_changes =
            twitter_steg_internal::applyParityBits(
                coefficients.luminance,
                selected_offsets.first(header_symbols),
                header_result.stego_bits,
                prf(HEADER_DIRECTION_DOMAIN, 0));
        const std::uint64_t payload_changes =
            twitter_steg_internal::applyParityBits(
                coefficients.luminance,
                selected_offsets.subspan(header_symbols),
                payload_result.stego_bits,
                prf(PAYLOAD_DIRECTION_DOMAIN, 0));
        if (header_changes != header_result.changes ||
            payload_changes != payload_result.changes) {
            fail(
                "Internal Error: X-Twitter STC/coefficient change count mismatch.");
        }
    }

    // Selected offsets and stego bit buffers have now been wiped and released,
    // and the writer releases luminance/chroma planes as soon as it copies
    // them into libjpeg's virtual arrays (before progressive Huffman encoding
    // allocates the output buffer).
    vBytes output = twitter_steg_internal::writeProgressiveFromPlanesReleasing(
        coefficients.info,
        std::move(coefficients.luminance),
        std::move(chroma));
    throwIfSignalCancellationRequested();
    return output;
}

namespace {

// Decode the carrier using a lazy parity reader over libjpeg's virtual array.
// nullopt means "no header under this key"; anything past a parsed header that
// does not check out is corruption and throws.
template<typename ReadParitiesFn>
[[nodiscard]] std::optional<vBytes> extractWithKey(
    const ImageInfo& info,
    const CarrierPrf& prf,
    ReadParitiesFn&& read_parities) {

    constexpr std::size_t header_symbols = CARRIER_HEADER_SYMBOLS;
    carrier_common::CarrierHeader header{};
    std::uint64_t payload_bit_count = 0;
    carrier_common::WipedVector<std::uint32_t> payload_offsets;
    {
        // The keyed order is fixed lazily: the header's positions first, the
        // payload's only once the header has declared its length. Scoped here so
        // its shuffle state (up to 63 MiB at 4096x4096 when dense) and the
        // header scratch buffers are wiped and released before read_parities
        // allocates its row-scatter buffers.
        KeyedCandidateOrder order(info, prf);
        if (order.size() < header_symbols) return std::nullopt;

        std::optional<carrier_common::CarrierHeader> parsed_header;
        {
            const carrier_common::WipedVector<std::uint32_t> header_offsets =
                order.offsets(0, header_symbols);
            vBytes header_stego = read_parities(header_offsets);
            const carrier_common::WipeOnExit header_stego_wipe{header_stego};
            vBytes header_bits = twitter_steg_internal::stcExtract(
                header_stego,
                CARRIER_HEADER_BITS);
            const carrier_common::WipeOnExit header_bits_wipe{header_bits};
            vBytes header_bytes = bitsToBytes(header_bits);
            const carrier_common::WipeOnExit header_bytes_wipe{header_bytes};
            whitenBytes(header_bytes, prf, HEADER_DOMAIN);
            parsed_header = carrier_common::parseCarrierHeader(HEADER_FORMAT, header_bytes);
        }
        if (!parsed_header) return std::nullopt;
        header = *parsed_header;
        if (header.payload_size == 0) {
            fail("File Extraction Error: X-Twitter carrier declares an empty payload.");
        }

        payload_bit_count = static_cast<std::uint64_t>(header.payload_size) * 8U;
        const std::uint64_t payload_symbol_count =
            twitter_steg_internal::requiredCoverSymbols(payload_bit_count);
        // Candidate positions are invariant under parity changes, unlike the
        // nonzero AC count used to budget concealment. Bound the declared length
        // against available STC symbols before allocating payload-sized buffers.
        if (payload_symbol_count > order.size() - header_symbols) {
            fail(
                "File Extraction Error: X-Twitter carrier declares a payload "
                "larger than its coefficient capacity.");
        }
        if (!std::in_range<std::size_t>(payload_bit_count) ||
            !std::in_range<std::size_t>(payload_symbol_count)) {
            fail("File Extraction Error: X-Twitter carrier payload is too large.");
        }

        payload_offsets = order.offsets(
            header_symbols,
            static_cast<std::size_t>(payload_symbol_count));
    }

    vBytes payload_stego = read_parities(payload_offsets);
    const carrier_common::WipeOnExit payload_stego_wipe{payload_stego};
    carrier_common::wipeAndRelease(payload_offsets);

    vBytes payload_bits = twitter_steg_internal::stcExtract(
        payload_stego,
        static_cast<std::size_t>(payload_bit_count));
    const carrier_common::WipeOnExit payload_bits_wipe{payload_bits};
    carrier_common::wipeAndRelease(payload_stego);

    vBytes payload = bitsToBytes(payload_bits);
    carrier_common::wipeAndRelease(payload_bits);
    whitenBytes(payload, prf, PAYLOAD_DOMAIN);
    if (crc32(payload) != header.payload_crc) {
        carrier_common::wipeAndRelease(payload);
        fail("File Extraction Error: X-Twitter carrier payload failed its integrity check.");
    }
    return payload;
}

} // namespace

std::optional<vBytes> extractTwitterPayload(
    std::span<const Byte> input_jpeg,
    const CarrierKey128& carrier_key) {

    return extractTwitterPayload(
        input_jpeg, AwaitCarrierKey([&]() -> const CarrierKey128& { return carrier_key; }));
}

std::optional<vBytes> extractTwitterPayload(
    std::span<const Byte> input_jpeg,
    const AwaitCarrierKey& await_carrier_key) {

    std::optional<vBytes> payload;
    try {
        const bool compatible = twitter_steg_internal::withExtractLuminanceParities(
            input_jpeg,
            isCompatibleExtractCarrier,
            [&](const ImageInfo& info, twitter_steg_internal::ParityReader read_parities) {
                // The coefficients are in memory: only now is the key needed.
                const CarrierPrf prf = CarrierPrf::keyed(await_carrier_key());
                payload = extractWithKey(info, prf, read_parities);
            });
        if (!compatible) return std::nullopt;
    } catch (...) {
        if (payload) carrier_common::wipeAndRelease(*payload);
        throw;
    }
    // A cancellation now must not drop the payload unwiped: the caller's
    // guard is not attached until it returns. One load decides both the wipe
    // and the throw, so a signal landing in between cannot split them.
    if (const int signal_number = pendingSignalCancellation(); signal_number != 0) {
        if (payload) carrier_common::wipeAndRelease(*payload);
        throw SignalCancellation(signal_number);
    }
    return payload;
}

std::optional<TwitterEncryptedEnvelope> extractTwitterEnvelope(
    std::span<const Byte> input_jpeg,
    const CarrierKey128& carrier_key) {

    return extractTwitterEnvelope(
        input_jpeg, AwaitCarrierKey([&]() -> const CarrierKey128& { return carrier_key; }));
}

std::optional<TwitterEncryptedEnvelope> extractTwitterEnvelope(
    std::span<const Byte> input_jpeg,
    const AwaitCarrierKey& await_carrier_key) {

    std::optional<vBytes> carrier_payload = extractTwitterPayload(input_jpeg, await_carrier_key);
    if (!carrier_payload) return std::nullopt;
    // Its parts are copied into the envelope; this copy goes now.
    const carrier_common::WipeOnExit carrier_payload_wipe{*carrier_payload};
    return carrier_common::parseEnvelope(TWITTER_ENVELOPE_FORMAT, *carrier_payload);
}
