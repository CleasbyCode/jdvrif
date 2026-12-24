#pragma once

#include "carrier_common.h"
#include "common.h"

#include <cstdint>
#include <optional>
#include <span>

// Reddit currently recompresses uploaded JPEGs.  This carrier ensures the cover
// is in baseline Q75/4:2:0 form -- strictly validating and keeping DCT
// coefficients directly for covers that already match, and transcoding other
// covers via RGB -- then stores every payload bit in three independently
// permuted luminance DCT coefficients using keyed-dither QIM (format RQSTEG3)
// and strips metadata markers in the final coefficient writer. Keying hides
// where the bits are; it does not make the image statistically undetectable.
struct RedditPreparedCover {
    vBytes jpeg{};
    std::uint32_t width{0};
    std::uint32_t height{0};
    // Theoretical C3 envelope limit derived from luminance 8x8 block count.
    std::size_t payload_capacity{0};
    // Tested local baseline Q75/4:2:0 pixel-recompression envelope tolerance
    // (0..payload_capacity), populated by measureRedditCover for capsize -r.
    // prepareRedditCover leaves this 0 because embedRedditPayload verifies the
    // actual keyed payload directly.
    std::size_t recompression_capacity{0};
};

using RedditEncryptedEnvelope = carrier_common::EncryptedEnvelope;

[[nodiscard]] RedditPreparedCover prepareRedditCover(std::span<const Byte> input_jpeg);

// What prepareRedditCover would report for this cover -- dimensions and
// theoretical C3 capacity -- plus the cover's tested local baseline Q75/4:2:0
// pixel-recompression tolerance, for capsize -r. The cover is prepared under
// the same baseline Q75/4:2:0 rules as prepareRedditCover, probed via
// closed-loop QIM embedding and RGB pixel re-encoding, and then discarded
// (`jpeg` is left empty: the carrier's final byte size is not known without
// embedding the real payload).
[[nodiscard]] RedditPreparedCover measureRedditCover(std::span<const Byte> input_jpeg);

// Size of the compact jdvrif envelope that carries KDF metadata alongside the
// encrypted stream.  The rqsteg carrier adds its own robust length/CRC header,
// so that header is not counted here.
[[nodiscard]] std::size_t redditEnvelopeSize(std::size_t encrypted_size);

[[nodiscard]] vBytes makeRedditEnvelope(
    std::span<const Byte> kdf_metadata,
    std::span<const Byte> encrypted_data,
    bool is_compressed);

// The 128-bit `carrier_key` fixes every coefficient
// position, whitening bit and dither offset through SipHash-2-4. Always writes
// the current RQSTEG3 format, using closed-loop baseline Q75/4:2:0 pixel
// recompression projection and verifying zero bit errors after re-encoding
// before returning.
[[nodiscard]] vBytes embedRedditPayload(
    const RedditPreparedCover& cover,
    const CarrierKey128& carrier_key,
    std::span<const Byte> payload);

// Decodes RQSTEG3 under `carrier_key`. Returns nullopt when the JPEG is not a
// compatible Reddit carrier, when no carrier decodes under the key (a
// wrong KEY and an image with no carrier give the same answer), or when it
// carries rqsteg data that is not a jdvrif Reddit envelope. Once a carrier
// header parses under a key, structural/CRC failures are reported as
// corruption.
[[nodiscard]] std::optional<RedditEncryptedEnvelope> extractRedditEnvelope(
    std::span<const Byte> input_jpeg,
    const CarrierKey128& carrier_key);

// The same, asking for the key only once the JPEG's coefficients have been
// read (and not at all when it is no compatible carrier), so the key can be
// derived meanwhile.
[[nodiscard]] std::optional<RedditEncryptedEnvelope> extractRedditEnvelope(
    std::span<const Byte> input_jpeg,
    const AwaitCarrierKey& await_carrier_key);
