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
    LAYOUT_DOMAIN            = 0x4a58535445474c31ULL,
    HEADER_DOMAIN            = 0x4a58535445474831ULL,
    PAYLOAD_DOMAIN           = 0x4a58535445475031ULL,
    HEADER_DIRECTION_DOMAIN  = 0x4a58535445474448ULL,
    PAYLOAD_DIRECTION_DOMAIN = 0x4a58535445474450ULL;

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

[[nodiscard]] bool isCompatibleExtractCarrier(const ImageInfo& info) noexcept {
    return info.components == 3 && info.is_ycbcr && info.progressive && info.is_420 &&
           info.estimated_quality >= 1 && info.estimated_quality <= 97 &&
           info.width >= carrier_common::MIN_COVER_DIMENSION &&
           info.height >= carrier_common::MIN_COVER_DIMENSION;
}

void validatePreparedCarrier(const ImageInfo& info) {
    if (isCompatibleExtractCarrier(info)) return;
    if (info.width < carrier_common::MIN_COVER_DIMENSION ||
        info.height < carrier_common::MIN_COVER_DIMENSION) {
        fail("Image Error: For platform compatibility, cover image dimensions must be at least 400x400 pixels.");
    }
    fail("Internal Error: X-Twitter carrier preparation did not produce "
         "progressive YCbCr 4:2:0 with valid source-derived quantization tables no finer than Q97.");
}

[[nodiscard]] std::uint64_t calculateEmbeddingCapacity(
    const twitter_steg_internal::CarrierCandidateCounts& counts) noexcept {
    if (counts.candidate_count < CARRIER_HEADER_SYMBOLS) return 0;
    const std::uint64_t rate_budget =
        counts.nonzero_ac_count * twitter_steg_internal::kRateNumerator / twitter_steg_internal::kRateDenominator;
    if (rate_budget <= CARRIER_HEADER_BITS) return 0;
    const std::uint64_t candidate_bit_limit =
        (counts.candidate_count - CARRIER_HEADER_SYMBOLS) *
        twitter_steg_internal::kRateNumerator / twitter_steg_internal::kRateDenominator;
    return std::min(rate_budget - CARRIER_HEADER_BITS, candidate_bit_limit) / 8U;
}

[[nodiscard]] vBytes bytesToBits(std::span<const Byte> bytes) {
    if (bytes.size() > std::numeric_limits<std::size_t>::max() / 8U) {
        fail("File Size Error: X-Twitter carrier bit-vector size overflow.");
    }
    vBytes bits(bytes.size() * 8U);
    Byte* out = bits.data();
    for (const Byte value : bytes) {
        for (unsigned bit = 0; bit < 8U; ++bit) *out++ = static_cast<Byte>((value >> bit) & 1U);
    }
    return bits;
}

[[nodiscard]] vBytes bitsToBytes(std::span<const Byte> bits) {
    if (bits.size() % 8U != 0) fail("File Extraction Error: X-Twitter carrier bit count is invalid.");
    vBytes bytes(bits.size() / 8U, 0);
    const Byte* in = bits.data();
    for (Byte& out : bytes) {
        unsigned acc = 0;
        for (unsigned bit = 0; bit < 8U; ++bit) acc |= (in[bit] != 0 ? 1U : 0U) << bit;
        out = static_cast<Byte>(acc);
        in += 8;
    }
    return bytes;
}

void whitenBytes(std::span<Byte> bytes, const CarrierPrf& prf, std::uint64_t domain) noexcept {
    for (std::size_t offset = 0, block = 0; offset < bytes.size(); offset += 8U, ++block) {
        const std::uint64_t stream = prf(domain, static_cast<std::uint64_t>(block));
        const std::size_t count = std::min<std::size_t>(8U, bytes.size() - offset);
        for (std::size_t i = 0; i < count; ++i) bytes[offset + i] ^= static_cast<Byte>(stream >> (i * 8U));
    }
}

class KeyedCandidateOrder {
public:
    KeyedCandidateOrder(const ImageInfo& info, const CarrierPrf& prf)
        : candidates_(info), order_(candidates_.size(), prf, LAYOUT_DOMAIN) {}
    KeyedCandidateOrder(const CoefficientImage& coefficients, const CarrierPrf& prf)
        : candidates_(coefficients), order_(candidates_.size(), prf, LAYOUT_DOMAIN) {}

    [[nodiscard]] std::uint64_t size() const noexcept { return candidates_.size(); }

    [[nodiscard]] carrier_common::WipedVector<std::uint32_t> offsets(std::size_t first, std::size_t count) {
        if (first > size() || count > size() - first) {
            fail("Data File Size Error: X-Twitter carrier selection exceeds the cover image's coefficient capacity.");
        }
        order_.extendTo(first + count, throwIfSignalCancellationRequested);
        const std::span<const std::uint32_t> indices = order_.prefix().subspan(first, count);
        carrier_common::WipedVector<std::uint32_t> result(count);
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

[[nodiscard]] TwitterPreparedCover prepareTwitterCoverImpl(std::span<const Byte> input_jpeg, bool capacity_only) {
    throwIfSignalCancellationRequested();
    ImageInfo source_info;
    CoefficientImage coefficients;
    twitter_steg_internal::PreparedChromaPlanes chroma;
    twitter_steg_internal::CarrierCandidateCounts counts{};

    std::optional<vBytes> replacement = twitter_steg_internal::prepareCarrierSourceQuality(
        input_jpeg, &coefficients, &source_info,
        capacity_only ? nullptr : &chroma,
        /*progressive_fallback=*/false,
        /*retain_luminance=*/!capacity_only,
        capacity_only ? &counts : nullptr);
    throwIfSignalCancellationRequested();

    std::size_t prepared_jpeg_size = 0;
    if (replacement) {
        vBytes prepared = std::move(*replacement);
        if (!capacity_only && prepared.size() > TWITTER_UPLOAD_SIZE_LIMIT) {
            prepared = twitter_steg_internal::prepareProgressiveSourceQuality(input_jpeg, nullptr, nullptr, nullptr);
        }
        prepared_jpeg_size = capacity_only ? 0 : prepared.size();
        if (capacity_only) {
            counts = twitter_steg_internal::countJpegCarrierCandidates(prepared, coefficients);
        } else {
            coefficients = twitter_steg_internal::readCoefficients(prepared, /*cover=*/false, &chroma);
        }
        coefficients.info.progressive = true;
    } else if (!capacity_only) {
        prepared_jpeg_size = input_jpeg.size() <= TWITTER_UPLOAD_SIZE_LIMIT
            ? input_jpeg.size()
            : twitter_steg_internal::measureProgressiveFromPlanes(coefficients.info, coefficients.luminance, chroma);
    }

    validatePreparedCarrier(coefficients.info);
    if (!capacity_only) counts = twitter_steg_internal::countCarrierCandidates(coefficients);
    const std::uint64_t capacity = calculateEmbeddingCapacity(counts);
    if (!std::in_range<std::size_t>(capacity)) fail("File Size Error: X-Twitter carrier capacity is too large.");

    const std::uint32_t width = coefficients.info.width;
    const std::uint32_t height = coefficients.info.height;
    const int carrier_quality = coefficients.info.estimated_quality;
    return {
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

template<typename ReadParitiesFn>
[[nodiscard]] std::optional<vBytes> extractWithKey(
    const ImageInfo& info,
    const CarrierPrf& prf,
    ReadParitiesFn&& read_parities) {
    carrier_common::CarrierHeader header{};
    std::uint64_t payload_bit_count = 0;
    carrier_common::WipedVector<std::uint32_t> payload_offsets;
    {
        KeyedCandidateOrder order(info, prf);
        if (order.size() < CARRIER_HEADER_SYMBOLS) return std::nullopt;

        std::optional<carrier_common::CarrierHeader> parsed_header;
        {
            const auto header_offsets = order.offsets(0, CARRIER_HEADER_SYMBOLS);
            vBytes header_stego = read_parities(header_offsets);
            const carrier_common::WipeOnExit header_stego_wipe{header_stego};
            vBytes header_bits = twitter_steg_internal::stcExtract(header_stego, CARRIER_HEADER_BITS);
            const carrier_common::WipeOnExit header_bits_wipe{header_bits};
            vBytes header_bytes = bitsToBytes(header_bits);
            const carrier_common::WipeOnExit header_bytes_wipe{header_bytes};
            whitenBytes(header_bytes, prf, HEADER_DOMAIN);
            parsed_header = carrier_common::parseCarrierHeader(HEADER_FORMAT, header_bytes);
        }
        if (!parsed_header) return std::nullopt;
        header = *parsed_header;
        if (header.payload_size == 0) fail("File Extraction Error: X-Twitter carrier declares an empty payload.");

        payload_bit_count = static_cast<std::uint64_t>(header.payload_size) * 8U;
        const std::uint64_t payload_symbol_count = twitter_steg_internal::requiredCoverSymbols(payload_bit_count);
        if (payload_symbol_count > order.size() - CARRIER_HEADER_SYMBOLS) {
            fail("File Extraction Error: X-Twitter carrier declares a payload larger than its coefficient capacity.");
        }
        if (!std::in_range<std::size_t>(payload_bit_count) || !std::in_range<std::size_t>(payload_symbol_count)) {
            fail("File Extraction Error: X-Twitter carrier payload is too large.");
        }
        payload_offsets = order.offsets(CARRIER_HEADER_SYMBOLS, static_cast<std::size_t>(payload_symbol_count));
    }

    vBytes payload_stego = read_parities(payload_offsets);
    const carrier_common::WipeOnExit payload_stego_wipe{payload_stego};
    carrier_common::wipeAndRelease(payload_offsets);

    vBytes payload_bits = twitter_steg_internal::stcExtract(payload_stego, static_cast<std::size_t>(payload_bit_count));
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

void inspectTwitterCover(std::span<const Byte> input_jpeg) {
    (void)twitter_steg_internal::inspectJpeg(input_jpeg);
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
    if (payload.empty()) fail("Internal Error: X-Twitter payload is empty.");
    if (payload.size() > cover.payload_capacity) {
        fail("Data File Size Error: Encrypted X-Twitter payload exceeds the cover image's theoretical J-UNIWARD/STC capacity.");
    }
    if (payload.size() > std::numeric_limits<std::uint32_t>::max()) {
        fail("Data File Size Error: Encrypted X-Twitter payload exceeds its format limit.");
    }

    throwIfSignalCancellationRequested();
    CoefficientImage coefficients = std::move(cover.coefficients);
    twitter_steg_internal::PreparedChromaPlanes chroma = std::move(cover.chroma);
    validatePreparedCarrier(coefficients.info);
    if (!chroma.valid) fail("Internal Error: X-Twitter prepared cover is missing chrominance planes.");
    const CarrierPrf prf = CarrierPrf::keyed(carrier_key);

    {
        auto whitenToBits = [&](vBytes bytes, std::uint64_t domain) {
            const carrier_common::WipeOnExit wipe{bytes};
            whitenBytes(bytes, prf, domain);
            return bytesToBits(bytes);
        };
        vBytes header_bits = whitenToBits(
            carrier_common::makeCarrierHeader(HEADER_FORMAT, static_cast<std::uint32_t>(payload.size()), crc32(payload)),
            HEADER_DOMAIN);
        const carrier_common::WipeOnExit header_bits_wipe{header_bits};
        vBytes payload_bits = whitenToBits(vBytes(payload.begin(), payload.end()), PAYLOAD_DOMAIN);
        const carrier_common::WipeOnExit payload_bits_wipe{payload_bits};

        const std::size_t payload_symbols =
            static_cast<std::size_t>(twitter_steg_internal::requiredCoverSymbols(payload_bits.size()));
        if (payload_symbols > std::numeric_limits<std::size_t>::max() - CARRIER_HEADER_SYMBOLS) {
            fail("File Size Error: X-Twitter carrier selection size overflow.");
        }
        const auto selected_offset_list =
            KeyedCandidateOrder(coefficients, prf).offsets(0, CARRIER_HEADER_SYMBOLS + payload_symbols);
        const std::span<const std::uint32_t> selected_offsets(selected_offset_list);

        std::vector<float> costs = [&] {
            const vBytes luminance = twitter_steg_internal::luminanceFromCoefficients(coefficients);
            return twitter_steg_internal::computeJUniwardCosts(luminance, coefficients, selected_offsets);
        }();
        const carrier_common::WipeOnExit costs_wipe{costs};
        throwIfSignalCancellationRequested();

        vBytes cover_bits = twitter_steg_internal::coefficientParityBits(coefficients.luminance, selected_offsets);
        const carrier_common::WipeOnExit cover_bits_wipe{cover_bits};

        auto header_res = twitter_steg_internal::stcEmbed(
            std::span<const Byte>(cover_bits).first(CARRIER_HEADER_SYMBOLS),
            std::span<const float>(costs).first(CARRIER_HEADER_SYMBOLS),
            header_bits);
        const carrier_common::WipeOnExit header_stego_wipe{header_res.stego_bits};
        auto payload_res = twitter_steg_internal::stcEmbed(
            std::span<const Byte>(cover_bits).subspan(CARRIER_HEADER_SYMBOLS),
            std::span<const float>(costs).subspan(CARRIER_HEADER_SYMBOLS),
            payload_bits);
        const carrier_common::WipeOnExit payload_stego_wipe{payload_res.stego_bits};

        carrier_common::wipeAndRelease(costs);
        carrier_common::wipeAndRelease(cover_bits);
        carrier_common::wipeAndRelease(header_bits);
        carrier_common::wipeAndRelease(payload_bits);

        const std::uint64_t header_changes = twitter_steg_internal::applyParityBits(
            coefficients.luminance, selected_offsets.first(CARRIER_HEADER_SYMBOLS),
            header_res.stego_bits, prf(HEADER_DIRECTION_DOMAIN, 0));
        const std::uint64_t payload_changes = twitter_steg_internal::applyParityBits(
            coefficients.luminance, selected_offsets.subspan(CARRIER_HEADER_SYMBOLS),
            payload_res.stego_bits, prf(PAYLOAD_DIRECTION_DOMAIN, 0));
        if (header_changes != header_res.changes || payload_changes != payload_res.changes) {
            fail("Internal Error: X-Twitter STC/coefficient change count mismatch.");
        }
    }

    vBytes output = twitter_steg_internal::writeProgressiveFromPlanesReleasing(
        coefficients.info, std::move(coefficients.luminance), std::move(chroma));
    throwIfSignalCancellationRequested();
    return output;
}

std::optional<vBytes> extractTwitterPayload(
    std::span<const Byte> input_jpeg,
    const CarrierKey128& carrier_key) {
    return extractTwitterPayload(input_jpeg, AwaitCarrierKey([&]() -> const CarrierKey128& { return carrier_key; }));
}

std::optional<vBytes> extractTwitterPayload(
    std::span<const Byte> input_jpeg,
    const AwaitCarrierKey& await_carrier_key) {
    std::optional<vBytes> payload;
    try {
        const bool compatible = twitter_steg_internal::withExtractLuminanceParities(
            input_jpeg, isCompatibleExtractCarrier,
            [&](const ImageInfo& info, twitter_steg_internal::ParityReader read_parities) {
                const CarrierPrf prf = CarrierPrf::keyed(await_carrier_key());
                payload = extractWithKey(info, prf, read_parities);
            });
        if (!compatible) return std::nullopt;
    } catch (...) {
        if (payload) carrier_common::wipeAndRelease(*payload);
        throw;
    }
    if (const int sig = pendingSignalCancellation(); sig != 0) {
        if (payload) carrier_common::wipeAndRelease(*payload);
        throw SignalCancellation(sig);
    }
    return payload;
}

std::optional<TwitterEncryptedEnvelope> extractTwitterEnvelope(
    std::span<const Byte> input_jpeg,
    const CarrierKey128& carrier_key) {
    return extractTwitterEnvelope(input_jpeg, AwaitCarrierKey([&]() -> const CarrierKey128& { return carrier_key; }));
}

std::optional<TwitterEncryptedEnvelope> extractTwitterEnvelope(
    std::span<const Byte> input_jpeg,
    const AwaitCarrierKey& await_carrier_key) {
    std::optional<vBytes> carrier_payload = extractTwitterPayload(input_jpeg, await_carrier_key);
    if (!carrier_payload) return std::nullopt;
    const carrier_common::WipeOnExit carrier_payload_wipe{*carrier_payload};
    return carrier_common::parseEnvelope(TWITTER_ENVELOPE_FORMAT, *carrier_payload);
}
