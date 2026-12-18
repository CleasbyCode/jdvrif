#include "conceal.h"
#include "conceal_internal.h"

#include "encryption.h"
#include "encryption_internal.h"
#include "jpeg_utils.h"
#include "reddit_steg.h"
#include "step_output.h"
#include "twitter_steg.h"

#include <cstdio>
#include <format>
#include <optional>
#include <print>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace {

using namespace conceal_internal;

// ---------------------------------------------------------------------------
// Metadata-stripping DCT carriers (-r Reddit, -x X-Twitter). Both run the same
// conceal and capsize steps; these traits hold everything that differs.
// ---------------------------------------------------------------------------

struct CarrierCapacityLimits {
    std::size_t conservative_compressed{0};
    std::size_t recommended_compressed{0};
};

using CarrierEnvelopeSizeFunction = std::size_t (*)(std::size_t);

[[nodiscard]] std::size_t maxCarrierStoredPayload(
    std::size_t carrier_capacity,
    std::size_t filename_length,
    CarrierEnvelopeSizeFunction envelope_size) {

    return maxStoredPayloadSize(filename_length, carrier_capacity, [&](std::size_t encrypted_size) {
        return envelope_size(encrypted_size) <= carrier_capacity;
    });
}

[[nodiscard]] CarrierCapacityLimits carrierCapacityLimits(
    std::size_t carrier_capacity,
    CarrierEnvelopeSizeFunction envelope_size) {

    const std::size_t conservative_compressed = maxCarrierStoredPayload(
        carrier_capacity,
        DATA_FILENAME_MAX_LENGTH,
        envelope_size);
    return CarrierCapacityLimits{
        .conservative_compressed = conservative_compressed,
        .recommended_compressed = conservative_compressed > BYTES_PER_KIBIBYTE
            ? conservative_compressed - BYTES_PER_KIBIBYTE
            : 0,
    };
}

constexpr int CAPACITY_LABEL_WIDTH = 71;

void printCapacityLine(std::string_view label, std::size_t bytes) {
    std::println(
        "{:<{}}{} bytes (~{}KiB).",
        label,
        CAPACITY_LABEL_WIDTH,
        bytes,
        bytes / BYTES_PER_KIBIBYTE);
}

void printStoredPayloadLimits(const CarrierCapacityLimits& limits) {
    printCapacityLine(
        "Conservative maximum stored payload capacity with a 20-byte filename:",
        limits.conservative_compressed);
    printCapacityLine(
        "Recommended  maximum stored payload capacity with a 20-byte filename:",
        limits.recommended_compressed);
}

// The platform line for an image that only one platform accepts.
[[nodiscard]] std::string onlySharedOnText(std::string_view platform) {
    return std::format("{0}. (Only share this \"file-embedded\" JPG image on {0}).", platform);
}

struct RedditCarrier {
    using Cover = RedditPreparedCover;
    static constexpr std::string_view NAME = "Reddit";
    static constexpr std::string_view OPTION = "-r";
    static constexpr std::string_view STAGING_TAG = "reddit";
    static constexpr std::string_view CAPACITY_KIND = "C3";
    static constexpr std::string_view EMBED_RESULT =
        "Quantization Index Modulation (QIM) --> "
        "luminance Discrete Cosine Transform coefficients, three copies per bit (DCT/C3).";
    static constexpr std::size_t UPLOAD_LIMIT = REDDIT_UPLOAD_SIZE_LIMIT;
    // Reddit accepts larger square images than the other platforms.
    static constexpr CoverImageLimits COVER_LIMITS = REDDIT_COVER_IMAGE_LIMITS;
    static constexpr auto envelopeSize = redditEnvelopeSize;
    static constexpr auto makeEnvelope = makeRedditEnvelope;
    static constexpr auto embedPayload = embedRedditPayload;

    static void inspectSource(std::span<const Byte>) {}

    // The carrier performs the required pixel transcode to baseline YCbCr
    // 4:2:0 with standard Q75 tables.
    static Cover prepareCover(std::span<const Byte> normalized) {
        return prepareRedditCover(normalized);
    }

    // capsize: transcodes and probes local Q75/4:2:0 pixel-recompression
    // tolerance alongside theoretical luminance-block C3 capacity.
    static Cover measureCover(std::span<const Byte> normalized) {
        return measureRedditCover(normalized);
    }

    static constexpr std::string_view CAPSIZE_NOTE =
        "Theoretical C3 capacity comes from luminance 8x8 block count alone; the conservative and recommended\n"
        "stored-payload figures above follow this cover's tested local baseline Q75/4:2:0 pixel-recompression\n"
        "tolerance. Live Reddit upload processing remains unverified and can change.\n\n";

    [[nodiscard]] static std::size_t capsizeEnvelopeLimit(const Cover& cover) noexcept {
        return cover.recompression_capacity;
    }

    static void printCapacityLimits(const Cover& cover, const CarrierCapacityLimits& limits) {
        printCapacityLine(
            "Theoretical C3 capacity limit for this cover image:",
            cover.payload_capacity);
        printCapacityLine(
            "Tested Q75/4:2:0 recompression tolerance for this cover image:",
            cover.recompression_capacity);
        printStoredPayloadLimits(limits);
    }

    [[nodiscard]] static std::size_t preparedJpegSize(const Cover& cover) noexcept {
        return cover.jpeg.size();
    }

    // Conceal's "Preparing cover image" result.
    [[nodiscard]] static std::string describeCover(const Cover& cover, bool orientation_applied) {
        return std::format(
            "{}x{}, Baseline YCbCr 4:2:0, Standard Q75 quantization, {}metadata removed.",
            cover.width,
            cover.height,
            orientation_applied ? "EXIF orientation applied, " : "");
    }

    // A Reddit image also posts to Mastodon when it is within Mastodon's 16 MiB
    // upload size limit and 8.3 megapixels (3840x2160 worth of pixels).
    static constexpr std::size_t MASTODON_UPLOAD_LIMIT = 16 * 1024 * 1024;
    static constexpr std::uint64_t MASTODON_MAX_PIXELS = 3840ULL * 2160;

    [[nodiscard]] static vString platformReport(
        std::uint64_t width, std::uint64_t height, std::size_t output_size) {
        vString platforms{"Reddit"};
        if (output_size <= MASTODON_UPLOAD_LIMIT && width * height <= MASTODON_MAX_PIXELS) {
            platforms.emplace_back("Mastodon");
        }
        if (output_size <= MAX_BLUESKY_IMAGE_SIZE) {
            platforms.emplace_back("Bluesky");
        }
        if (platforms.size() == 1) {
            platforms.front() = onlySharedOnText(NAME);
        }
        return platforms;
    }

    static void printCoverSummary(const Cover& cover, std::size_t source_cover_size) {
        std::println(
            "Cover Image: {}KiB, {}x{}, Baseline YCbCr 4:2:0, Standard Q75 quantization (C3).\n",
            source_cover_size / BYTES_PER_KIBIBYTE,
            cover.width,
            cover.height);
    }
};

struct TwitterCarrier {
    using Cover = TwitterPreparedCover;
    static constexpr std::string_view NAME = "X-Twitter";
    static constexpr std::string_view OPTION = "-x";
    static constexpr std::string_view STAGING_TAG = "twitter";
    static constexpr std::string_view CAPACITY_KIND = "J-UNIWARD/STC";
    static constexpr std::string_view EMBED_RESULT =
        "Syndrome-Trellis Codes (STC) and J-UNIWARD --> "
        "Discrete Cosine Transform coefficients (DCT).";
    static constexpr std::size_t UPLOAD_LIMIT = TWITTER_UPLOAD_SIZE_LIMIT;
    static constexpr CoverImageLimits COVER_LIMITS = DEFAULT_COVER_IMAGE_LIMITS;
    static constexpr auto envelopeSize = twitterEnvelopeSize;
    static constexpr auto makeEnvelope = makeTwitterEnvelope;
    // Embeds into the cover's own coefficients: the cover is spent.
    static vBytes embedPayload(Cover&& cover, const CarrierKey128& carrier_key, std::span<const Byte> payload) {
        return embedTwitterPayload(std::move(cover), carrier_key, payload);
    }

    // Reject X-Twitter-incompatible dimensions from the input header before
    // doing the lossless orientation transform or pixel transcode.
    static void inspectSource(std::span<const Byte> jpg) {
        inspectTwitterCover(jpg);
    }

    // The adaptive carrier prepares progressive YCbCr 4:2:0 JFIF while
    // retaining source quantization. Existing 4:2:0 covers remain in the
    // coefficient domain; only other layouts require a pixel transcode. Source
    // quality finer than Q97 is capped at Q97.
    static Cover prepareCover(std::span<const Byte> normalized) {
        return prepareTwitterCover(normalized);
    }

    // capsize: counts the carrier's capacity without copying chroma planes,
    // retaining coefficients, or encoding a 10-scan progressive JPEG.
    static Cover measureCover(std::span<const Byte> normalized) {
        return measureTwitterCover(normalized);
    }

    static constexpr std::string_view CAPSIZE_NOTE{};

    [[nodiscard]] static std::size_t capsizeEnvelopeLimit(const Cover& cover) noexcept {
        return cover.payload_capacity;
    }

    static void printCapacityLimits(const Cover& cover, const CarrierCapacityLimits& limits) {
        printCapacityLine(
            "Theoretical J-UNIWARD/STC capacity limit for this cover image:",
            cover.payload_capacity);
        printStoredPayloadLimits(limits);
    }

    [[nodiscard]] static std::size_t preparedJpegSize(const Cover& cover) noexcept {
        return cover.prepared_jpeg_size;
    }

    [[nodiscard]] static vString platformReport(std::uint64_t, std::uint64_t, std::size_t output_size) {
        if (output_size <= MAX_BLUESKY_IMAGE_SIZE) {
            return {std::string(NAME), "Bluesky"};
        }
        return {onlySharedOnText(NAME)};
    }

    // "Source Q99 capped to Q97" / "Source-derived Q92 quantization".
    [[nodiscard]] static std::string qualityText(const Cover& cover) {
        return cover.source_quality > cover.carrier_quality
            ? std::format("Source Q{} capped to Q{}", cover.source_quality, cover.carrier_quality)
            : std::format("Source-derived Q{} quantization", cover.carrier_quality);
    }

    // Conceal's "Preparing cover image" result.
    [[nodiscard]] static std::string describeCover(const Cover& cover, bool orientation_applied) {
        return std::format(
            "{}x{}, Progressive YCbCr 4:2:0, {}, {}metadata removed.",
            cover.width,
            cover.height,
            qualityText(cover),
            orientation_applied ? "EXIF orientation applied, " : "");
    }

    static void printCoverSummary(const Cover& cover, std::size_t source_cover_size) {
        std::println(
            "Cover Image: {}KiB, {}x{}, Progressive YCbCr 4:2:0, {} (J-UNIWARD/STC).\n",
            source_cover_size / BYTES_PER_KIBIBYTE,
            cover.width,
            cover.height,
            qualityText(cover));
    }
};

// "Reddit's 20 MiB upload size limit" / "X-Twitter's 5 MiB upload size limit".
template<typename Carrier>
[[nodiscard]] std::string uploadLimitText() {
    return std::format("{}'s {} MiB upload size limit", Carrier::NAME, Carrier::UPLOAD_LIMIT / (1024 * 1024));
}

// The cover's own size was already held to this limit when it was read
// (validateSizeAgainstType), so only the payload is left to check.
template<typename Carrier>
void validateCarrierPayloadLimit(std::size_t payload_size) {
    if (payload_size > Carrier::UPLOAD_LIMIT) {
        throw std::runtime_error(std::format(
            "Data File Size Error: Payload file exceeds {}.", uploadLimitText<Carrier>()));
    }
}

// What the cover is prepared for: a conceal needs the carrier itself, capsize
// only its dimensions and capacity.
enum class CarrierUse { conceal, capacity_only };

template<typename Carrier>
[[nodiscard]] typename Carrier::Cover prepareCarrier(
    vBytes& jpg_vec,
    bool* orientation_applied = nullptr,
    CarrierUse use = CarrierUse::conceal) {
    const auto prepare = [use](std::span<const Byte> normalized) {
        return use == CarrierUse::capacity_only
            ? Carrier::measureCover(normalized)
            : Carrier::prepareCover(normalized);
    };

    // The carrier decodes the cover itself and writes none of its markers, so
    // a cover with no EXIF orientation to apply goes to it as it is: the
    // lossless rewrite below would change nothing the carrier reads.
    // Otherwise apply jdvrif's lossless EXIF-orientation transform (which also
    // strips the metadata) first, and prepare the carrier from that.
    // normalizeCarrierCover validates every valid cover's header and bounds up
    // front; Carrier::inspectSource runs only when normalization rejects the
    // input, preserving X-Twitter's platform-specific dimension/header error
    // without parsing every valid cover's JPEG header twice.
    typename Carrier::Cover cover = [&] {
        std::optional<OptimizedCover> normalized;
        try {
            normalized = normalizeCarrierCover(jpg_vec, Carrier::COVER_LIMITS);
        } catch (const std::runtime_error&) {
            Carrier::inspectSource(jpg_vec);
            throw;
        }
        if (!normalized) {
            if (orientation_applied != nullptr) *orientation_applied = false;
            typename Carrier::Cover prepared = prepare(jpg_vec);
            vBytes{}.swap(jpg_vec);
            return prepared;
        }
        vBytes{}.swap(jpg_vec);
        if (orientation_applied != nullptr) *orientation_applied = normalized->info().orientation_applied;
        return prepare(normalized->full_view());
    }();
    // A capacity-only cover reports prepared size 0, so this holds trivially;
    // conceal's own check is the authoritative one, as capsize says.
    if (Carrier::preparedJpegSize(cover) > Carrier::UPLOAD_LIMIT) {
        throw std::runtime_error(std::format(
            "Image File Size Error: Transcoded cover image exceeds {}.", uploadLimitText<Carrier>()));
    }
    return cover;
}

// What is known about the stored payload that did not fit.
struct StoredPayloadFigure {
    // Exact, or a lower bound when compression stopped early.
    std::size_t size{0};
    bool exact{true};
    // Exact figures only: whether the stored form is the zlib stream.
    bool compressed{false};
};

// The payload does not fit this cover with this filename: a hard limit, so
// report the real figures for the supplied filename rather than the generic
// 20-byte-filename guidance that capsize prints. When compression stopped
// early, the stored size, the envelope and the overage are lower bounds, and
// are reported as such.
template<typename Carrier>
[[noreturn]] void failCarrierPayloadCapacity(
    const typename Carrier::Cover& cover,
    std::size_t source_data_size,
    const StoredPayloadFigure& stored,
    std::size_t filename_size) {

    constexpr int LABEL_WIDTH = 57;
    const std::size_t stored_payload_size = stored.size;
    const std::size_t envelope_size = Carrier::envelopeSize(
        computeStreamEncryptedSizePrefixed(stored_payload_size, 1 + filename_size));
    const std::size_t overhead_size = envelope_size - stored_payload_size;
    const std::string_view at_least = stored.exact ? "" : "at least ";
    const std::size_t max_stored_payload = maxCarrierStoredPayload(
        cover.payload_capacity, filename_size, Carrier::envelopeSize);
    const std::size_t bytes_over = stored_payload_size > max_stored_payload
        ? stored_payload_size - max_stored_payload
        : 1;
    const std::size_t recommended_payload = max_stored_payload > BYTES_PER_KIBIBYTE
        ? max_stored_payload - BYTES_PER_KIBIBYTE
        : 0;
    const std::string storage_note = !stored.exact
        ? std::format("compression stopped once its output passed the maximum below; "
                      "the file is {} bytes uncompressed", source_data_size)
        : stored.compressed
        ? std::format("compressed by jdvrif from {} bytes", source_data_size)
        : std::string("stored uncompressed; compression did not reduce it");

    // The prepare step has already printed the cover summary.
    std::print("\n");
    std::println("{:<{}}{}{} bytes ({}).", "Stored payload size:", LABEL_WIDTH,
                 at_least, stored_payload_size, storage_note);
    std::println("{:<{}}{} bytes ({}-byte filename).", "Encryption and carrier overhead:", LABEL_WIDTH,
                 overhead_size, filename_size);
    std::println("{:<{}}{}{} bytes.", "Total carrier envelope size:", LABEL_WIDTH, at_least, envelope_size);
    std::println("{:<{}}{} bytes.",
                 std::format("Theoretical {} capacity of this cover image:", Carrier::CAPACITY_KIND),
                 LABEL_WIDTH, cover.payload_capacity);
    std::println("{:<{}}{} bytes (~{}KiB).", "Maximum stored payload size for this filename:", LABEL_WIDTH,
                 max_stored_payload, max_stored_payload / BYTES_PER_KIBIBYTE);
    if (recommended_payload > 0) {
        std::println("{:<{}}{} bytes (~{}KiB, keeps 1KiB headroom).", "Recommended stored payload size:", LABEL_WIDTH,
                     recommended_payload, recommended_payload / BYTES_PER_KIBIBYTE);
    }
    (void)std::fflush(stdout);

    if (max_stored_payload == 0) {
        const std::size_t max_stored_with_min_filename = maxCarrierStoredPayload(
            cover.payload_capacity, /*filename_length=*/1, Carrier::envelopeSize);
        if (max_stored_with_min_filename == 0) {
            const std::size_t min_any_file_envelope = Carrier::envelopeSize(
                computeStreamEncryptedSizePrefixed(
                    /*stored_payload_size=*/1,
                    /*one-byte filename plus its length byte=*/2));
            throw std::runtime_error(std::format(
                "Data File Size Error: This cover image does not have enough usable capacity to conceal any file "
                "(theoretical {} capacity is {} byte{}; at least {} bytes are required for a 1-byte file with a 1-byte filename).\n"
                "                      Use a larger or more detailed cover image.",
                Carrier::CAPACITY_KIND,
                cover.payload_capacity,
                cover.payload_capacity == 1 ? "" : "s",
                min_any_file_envelope));
        }
        const std::size_t envelope_over = envelope_size > cover.payload_capacity
            ? envelope_size - cover.payload_capacity
            : 1;
        throw std::runtime_error(std::format(
            "Data File Size Error: This cover image cannot conceal any file with a {}-byte filename "
            "(theoretical {} capacity is {} bytes; encryption and carrier overhead with this filename require {} bytes, "
            "exceeding capacity by {}{} byte{} for this payload; up to {} byte{} can be stored with a 1-byte filename).\n"
            "                      Use a shorter filename, a smaller data file, or a larger cover image.",
            filename_size,
            Carrier::CAPACITY_KIND,
            cover.payload_capacity,
            overhead_size,
            at_least,
            envelope_over,
            envelope_over == 1 ? "" : "s",
            max_stored_with_min_filename,
            max_stored_with_min_filename == 1 ? "" : "s"));
    }

    if (!stored.exact) {
        throw std::runtime_error(std::format(
            "Data File Size Error: Stored payload exceeds this cover image's capacity "
            "(at least {} bytes, against a maximum of {} byte{} for this filename).\n"
            "                      Use a smaller data file or a larger cover image.",
            stored_payload_size,
            max_stored_payload,
            max_stored_payload == 1 ? "" : "s"));
    }
    throw std::runtime_error(std::format(
        "Data File Size Error: Stored payload of {} byte{} exceeds this cover image's capacity "
        "by {} byte{}.\n"
        "                      Use a smaller data file or a larger cover image.",
        stored_payload_size,
        stored_payload_size == 1 ? "" : "s",
        bytes_over,
        bytes_over == 1 ? "" : "s"));
}

template<typename Carrier>
[[nodiscard]] ConcealFinalizeResult concealCarrierPath(
    vBytes& jpg_vec,
    InputFile& source_input,
    std::size_t source_data_size,
    const std::string& data_filename) {

    beginStep("Preparing cover image");
    bool orientation_applied = false;
    typename Carrier::Cover cover = prepareCarrier<Carrier>(jpg_vec, &orientation_applied);
    endStep(Carrier::describeCover(cover, orientation_applied));

    // The carrier budget is small and every byte matters, so always try
    // compression and keep whichever form is smaller (the envelope flag
    // records which). Inputs are capped at the upload limit, so the trial
    // deflate is cheap -- too quick for the large-file wait note. The most
    // this cover can store with this filename bounds it: compression of a
    // payload that cannot fit stops as soon as that is certain.
    static_assert(Carrier::UPLOAD_LIMIT <= LARGE_FILE_SIZE);
    const std::size_t max_stored_payload = maxCarrierStoredPayload(
        cover.payload_capacity, data_filename.size(), Carrier::envelopeSize);
    CompressedStage compressed_stage;
    beginStep("Compressing data file");
    const PreparedPayload prepared = preparePayloadInput(
        source_input,
        source_data_size,
        /*bypass_compression=*/false,
        RawStorage::allowed,
        max_stored_payload,
        std::format("{}_comp", Carrier::STAGING_TAG),
        std::format("Zlib Compression Error: Failed to build {} compressed payload.", Carrier::NAME),
        compressed_stage);
    if (!prepared.input) {
        endStep(prepared.stored_size_exact
            ? std::string("no size reduction, stored uncompressed.")
            : std::format("stopped: the stored payload cannot fit the {}-byte maximum for this cover and filename.",
                  max_stored_payload));
        beginStep("Checking cover capacity");
        failStep("does not fit.");
        failCarrierPayloadCapacity<Carrier>(
            cover,
            source_data_size,
            StoredPayloadFigure{
                .size = prepared.stored_size_at_least,
                .exact = prepared.stored_size_exact,
                .compressed = false,
            },
            data_filename.size());
    }
    const EncryptionInput& encryption_input = *prepared.input;
    endStep(describeCompression(source_data_size, encryption_input, {}));
    const std::size_t stored_payload_size = encryption_input.size;

    // Holds by construction of the budget above; kept as the authoritative
    // check on the size actually produced.
    beginStep("Checking cover capacity");
    const std::size_t encrypted_size = encryptedPayloadSize(stored_payload_size, data_filename);
    const std::size_t envelope_size = Carrier::envelopeSize(encrypted_size);
    if (envelope_size > cover.payload_capacity) {
        failStep("does not fit.");
        failCarrierPayloadCapacity<Carrier>(
            cover,
            source_data_size,
            StoredPayloadFigure{
                .size = stored_payload_size,
                .exact = true,
                .compressed = encryption_input.is_compressed,
            },
            data_filename.size());
    }
    endStep(std::format("{} of {} bytes ({}).",
        envelope_size, cover.payload_capacity, percentText(envelope_size, cover.payload_capacity)));

    vBytes kdf_metadata;
    WipeBytesGuard kdf_metadata_wipe{kdf_metadata};
    vBytes encrypted_data;
    WipeBytesGuard encrypted_wipe{encrypted_data};
    SecureBuffer<CarrierKey128> carrier_key;
    beginStep("Encrypting");
    RecoveryKey recovery_key = encryptDataFileForCarrier(
        kdf_metadata,
        encrypted_data,
        encryption_input.file,
        encryption_input.memory,
        stored_payload_size,
        data_filename,
        encryption_input.is_compressed,
        &carrier_key.buf);
    compressed_stage.reset();
    if (encrypted_data.size() != encrypted_size) {
        throw std::runtime_error(std::format(
            "Encryption Error: {} encrypted payload has an unexpected size.", Carrier::NAME));
    }

    vBytes envelope = Carrier::makeEnvelope(
        kdf_metadata,
        encrypted_data,
        encryption_input.is_compressed);
    WipeBytesGuard envelope_wipe{envelope};
    wipeContainerCapacity(kdf_metadata);
    wipeContainerCapacity(encrypted_data);
    endStep(ENCRYPTION_RESULT);

    beginStep("Embedding");
    // The carrier's coefficient positions, whitening and dither are keyed by
    // an Argon2id hash of the 128-bit KEY that was just minted, so only the
    // KEY holder can locate or read the payload. (Keying hides where it is,
    // not that it exists.)
    // The output keeps the prepared cover's dimensions; read them before the
    // cover is handed to the embedder.
    const std::uint64_t output_width = cover.width;
    const std::uint64_t output_height = cover.height;
    vBytes embedded_jpeg;
    try {
        embedded_jpeg = Carrier::embedPayload(std::move(cover), carrier_key.buf, envelope);
    } catch (const std::runtime_error& err) {
        if (std::string_view(err.what()).starts_with("Data File Size Error:")) {
            failStep("exceeds cover recompression tolerance.");
        }
        throw;
    }
    sodium_memzero(carrier_key.buf.data(), carrier_key.buf.size());
    wipeContainerCapacity(envelope);
    endStep(Carrier::EMBED_RESULT);

    beginStep("Writing output image");
    const std::size_t embedded_jpg_size = embedded_jpeg.size();
    if (embedded_jpg_size > Carrier::UPLOAD_LIMIT) {
        throw std::runtime_error(std::format(
            "File Size Error: Final output image exceeds {}.\n"
            "                 Use a smaller cover image or reduce the size of the payload.",
            uploadLimitText<Carrier>()));
    }
    StagingFile staged = saveEmbeddedJpg({}, embedded_jpeg);
    endStep(std::format("{} ({} of {}).",
        formatSizePrecise(embedded_jpg_size),
        percentText(embedded_jpg_size, Carrier::UPLOAD_LIMIT),
        uploadLimitText<Carrier>()));

    return ConcealFinalizeResult{
        .recovery_key = std::move(recovery_key),
        .staged = std::move(staged),
        .embedded_jpg_size = embedded_jpg_size,
        .platforms = Carrier::platformReport(output_width, output_height, embedded_jpg_size),
        .platform_note = embedded_jpg_size <= MAX_BLUESKY_IMAGE_SIZE
            ? BLUESKY_POSTING_NOTE : "",
    };
}

template<typename Carrier>
void displayCarrierCapacity(vBytes& jpg_vec) {
    const std::size_t source_cover_size = jpg_vec.size();
    const typename Carrier::Cover cover = prepareCarrier<Carrier>(jpg_vec, nullptr, CarrierUse::capacity_only);
    const CarrierCapacityLimits capacity_limits =
        carrierCapacityLimits(Carrier::capsizeEnvelopeLimit(cover), Carrier::envelopeSize);
    const std::size_t minimum_single_frame_overhead = Carrier::envelopeSize(
        computeStreamEncryptedSizePrefixed(
            0,
            /*one-byte filename plus its length byte=*/2));
    const std::size_t maximum_single_frame_overhead = Carrier::envelopeSize(
        computeStreamEncryptedSizePrefixed(
            0,
            /*maximum filename plus its length byte=*/
                1 + DATA_FILENAME_MAX_LENGTH));

    std::println("\n{} capacity check for conceal {} mode only.\n", Carrier::NAME, Carrier::OPTION);
    Carrier::printCoverSummary(cover, source_cover_size);
    Carrier::printCapacityLimits(cover, capacity_limits);

    std::println(
        "\nImportant:\n\n"
        "This is total encrypted carrier-envelope capacity, not a raw secret-file limit.\n\n"
        "{}"
        "JDVRIF compresses the input and stores whichever of the compressed or original form is smaller.\n\n"
        "For a payload contained in one encryption frame, filename, encryption and recovery metadata\n"
        "consume {} to {} bytes; larger payloads add framing overhead.\n\n"
        "Do not target the theoretical exact limit. When capacity permits, keep the stored payload at least\n"
        "1KiB below the conservative maximum shown above. The final conceal {} size check is authoritative.\n"
        "The final embedded JPEG size can differ from the cover image and must remain within {}MiB.\n",
        Carrier::CAPSIZE_NOTE,
        minimum_single_frame_overhead,
        maximum_single_frame_overhead,
        Carrier::OPTION,
        Carrier::UPLOAD_LIMIT / (1024 * 1024));
}

} // namespace

namespace conceal_internal {

void concealCarrierMode(
    vBytes& jpg_vec,
    Option option,
    const fs::path& image_file_path,
    const fs::path& data_file_path,
    InputFile& source_input,
    std::size_t source_data_size) {

    const auto conceal_with = [&]<typename Carrier>() {
        validateCarrierPayloadLimit<Carrier>(source_data_size);
        const std::string data_filename =
            beginConceal(image_file_path, jpg_vec.size(), data_file_path, source_data_size);
        ConcealFinalizeResult result = concealCarrierPath<Carrier>(
            jpg_vec,
            source_input,
            source_data_size,
            data_filename);
        finalizeConcealOutput(result);
    };
    if (option == Option::Reddit) {
        conceal_with.operator()<RedditCarrier>();
    } else if (option == Option::Twitter) {
        conceal_with.operator()<TwitterCarrier>();
    } else {
        throw std::logic_error("Internal Error: Unsupported carrier option.");
    }
}

} // namespace conceal_internal

void displayCapacity(vBytes& jpg_vec, Option option) {
    if (option == Option::Reddit) {
        displayCarrierCapacity<RedditCarrier>(jpg_vec);
    } else if (option == Option::Twitter) {
        displayCarrierCapacity<TwitterCarrier>(jpg_vec);
    } else {
        throw std::logic_error("Internal Error: Unsupported carrier option.");
    }
}
