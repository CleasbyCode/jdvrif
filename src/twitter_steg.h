#pragma once

#include "carrier_common.h"
#include "common.h"
#include "twitter_jpeg_codec.h"

#include <cstdint>
#include <optional>
#include <span>

// X-Twitter preserves progressive JPEG coefficients in the tested upload
// path. This carrier uses source-derived JPEG quantization, content-adaptive
// J-UNIWARD costs, and a fixed-rate syndrome-trellis code (h=7, rate 2/5)
// over luminance AC coefficients.
struct TwitterPreparedCover {
    // Byte length of the prepared JPEG cover (for X-Twitter's upload ceiling
    // check); the raw cover bytes are not retained because embedTwitterPayload
    // encodes directly from the decoded luminance and chroma coefficient planes.
    std::size_t prepared_jpeg_size{0};
    // Luminance DCT coefficients captured during preparation so
    // embedTwitterPayload does not decode the cover a second time and embeds
    // into them in place.
    twitter_steg_internal::CoefficientImage coefficients{};
    // Chrominance DCT planes and frame/table metadata captured alongside
    // `coefficients` so embedTwitterPayload encodes progressive JFIF directly.
    twitter_steg_internal::PreparedChromaPlanes chroma{};
    std::uint32_t width{0};
    std::uint32_t height{0};
    std::size_t payload_capacity{0};
    int source_quality{0};
    int carrier_quality{0};
};

using TwitterEncryptedEnvelope = carrier_common::EncryptedEnvelope;

// Header-only validation used before normalization/transcoding, including
// X-Twitter's 4096x4096 dimension ceiling.
void inspectTwitterCover(
    std::span<const Byte> input_jpeg);

[[nodiscard]] TwitterPreparedCover prepareTwitterCover(
    std::span<const Byte> input_jpeg);
// capsize -x: counts the carrier's J-UNIWARD/STC capacity without copying
// chroma planes, retaining coefficients, or running a 10-scan progressive encode.
[[nodiscard]] TwitterPreparedCover measureTwitterCover(
    std::span<const Byte> input_jpeg);

// Size of the compact jdvrif envelope carried by J-UNIWARD/STC. The carrier
// adds its own keyed 24-byte STC header, so that header is not counted here.
[[nodiscard]] std::size_t twitterEnvelopeSize(std::size_t encrypted_size);

[[nodiscard]] vBytes makeTwitterEnvelope(
    std::span<const Byte> kdf_metadata,
    std::span<const Byte> encrypted_data,
    bool is_compressed);

// The 128-bit `carrier_key` (Argon2id-derived from the
// recovery KEY) controls coefficient order, header/payload whitening, and
// parity-change direction through SipHash-2-4. Always writes the current
// JXSTEG4 format. Embeds into the cover's own coefficients (one fewer
// luminance-sized array), so the cover is spent; pass a copy to keep it.
[[nodiscard]] vBytes embedTwitterPayload(
    TwitterPreparedCover&& cover,
    const CarrierKey128& carrier_key,
    std::span<const Byte> payload);

// The JXSTEG4 carrier decoder: locates the keyed header, checks it and returns
// the payload bytes it frames. Recovery reaches it through
// extractTwitterEnvelope, which parses those bytes as a jdvrif envelope; the
// format tests call it directly. A wrong key or non-carrier returns nullopt;
// authenticated jdvrif decryption is a separate layer.
[[nodiscard]] std::optional<vBytes> extractTwitterPayload(
    std::span<const Byte> input_jpeg,
    const CarrierKey128& carrier_key);

// The same, asking for the key only once the JPEG's coefficients have been
// read (and not at all when it is no compatible carrier), so the key can be
// derived meanwhile.
[[nodiscard]] std::optional<vBytes> extractTwitterPayload(
    std::span<const Byte> input_jpeg,
    const AwaitCarrierKey& await_carrier_key);

// Returns nullopt for a wrong KEY/non-carrier or for non-jdvrif data carried by
// the same low-level format. Once both keyed carrier and JDVRIFX2 markers are
// present, malformed lengths/flags are reported as corruption.
[[nodiscard]] std::optional<TwitterEncryptedEnvelope> extractTwitterEnvelope(
    std::span<const Byte> input_jpeg,
    const CarrierKey128& carrier_key);
[[nodiscard]] std::optional<TwitterEncryptedEnvelope> extractTwitterEnvelope(
    std::span<const Byte> input_jpeg,
    const AwaitCarrierKey& await_carrier_key);
