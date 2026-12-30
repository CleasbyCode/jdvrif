#include "conceal.h"
#include "conceal_internal.h"

#include "encryption.h"
#include "jpeg_utils.h"
#include "reddit_steg.h"
#include "step_output.h"
#include "twitter_steg.h"

#include <cstdio>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>

namespace {

using namespace conceal_internal;

[[nodiscard]] std::string padRight(std::string_view label, std::size_t width) {
    std::string out(label);
    if (out.size() < width) out.append(width - out.size(), ' ');
    return out;
}

[[nodiscard]] std::string_view pluralS(std::size_t n) noexcept { return n == 1 ? "" : "s"; }

[[nodiscard]] std::string onlySharedOnText(std::string_view platform) {
    return strCat(platform, ". (Only share this \"file-embedded\" JPG image on ", platform, ").");
}

struct CarrierSpec {
    bool is_reddit;
    std::string_view name;
    std::string_view option;
    std::string_view staging_tag;
    std::string_view capacity_kind;
    std::string_view embed_result;
    std::string_view capsize_note;
    std::size_t upload_limit;
    CoverImageLimits cover_limits;
    std::size_t (*envelope_size)(std::size_t);
    vBytes (*make_envelope)(std::span<const Byte>, std::span<const Byte>, bool);
};

constexpr CarrierSpec REDDIT_SPEC{
    .is_reddit = true,
    .name = "Reddit",
    .option = "-r",
    .staging_tag = "reddit",
    .capacity_kind = "C3",
    .embed_result = "Quantization Index Modulation (QIM) --> "
                    "luminance Discrete Cosine Transform coefficients, three copies per bit (DCT/C3).",
    .capsize_note =
        "Theoretical C3 capacity comes from luminance 8x8 block count alone; the conservative and recommended\n"
        "stored-payload figures above follow this cover's tested local baseline Q75/4:2:0 pixel-recompression\n"
        "tolerance. Live Reddit upload processing remains unverified and can change.\n\n",
    .upload_limit = REDDIT_UPLOAD_SIZE_LIMIT,
    .cover_limits = REDDIT_COVER_IMAGE_LIMITS,
    .envelope_size = redditEnvelopeSize,
    .make_envelope = makeRedditEnvelope,
};

constexpr CarrierSpec TWITTER_SPEC{
    .is_reddit = false,
    .name = "X-Twitter",
    .option = "-x",
    .staging_tag = "twitter",
    .capacity_kind = "J-UNIWARD/STC",
    .embed_result = "Syndrome-Trellis Codes (STC) and J-UNIWARD --> "
                    "Discrete Cosine Transform coefficients (DCT).",
    .capsize_note = {},
    .upload_limit = TWITTER_UPLOAD_SIZE_LIMIT,
    .cover_limits = DEFAULT_COVER_IMAGE_LIMITS,
    .envelope_size = twitterEnvelopeSize,
    .make_envelope = makeTwitterEnvelope,
};

static_assert(REDDIT_SPEC.upload_limit <= LARGE_FILE_SIZE && TWITTER_SPEC.upload_limit <= LARGE_FILE_SIZE);

[[nodiscard]] const CarrierSpec& specFor(Option option) {
    if (option == Option::Reddit) return REDDIT_SPEC;
    if (option == Option::Twitter) return TWITTER_SPEC;
    throw std::logic_error("Internal Error: Unsupported carrier option.");
}

[[nodiscard]] std::string uploadLimitText(const CarrierSpec& spec) {
    return strCat(spec.name, "'s ", spec.upload_limit / (1024 * 1024), " MiB upload size limit");
}

[[nodiscard]] std::size_t maxCarrierStoredPayload(
    std::size_t capacity, std::size_t filename_len, std::size_t (*env_size)(std::size_t)) {
    return maxStoredPayloadSize(filename_len, capacity, [&](std::size_t enc) { return env_size(enc) <= capacity; });
}

void printCapacityLine(std::string_view label, std::size_t bytes) {
    writeStdoutLn(strCat(padRight(label, 71), bytes, " bytes (~", bytes / BYTES_PER_KIBIBYTE, "KiB)."));
}

struct PreparedCarrierCover {
    std::variant<RedditPreparedCover, TwitterPreparedCover> cover;
    std::uint32_t width{0};
    std::uint32_t height{0};
    std::size_t payload_capacity{0};
    std::size_t capsize_envelope_limit{0};
    std::size_t prepared_jpeg_size{0};
    int source_quality{0};
    int carrier_quality{0};
};

[[nodiscard]] std::string twitterQualityText(const PreparedCarrierCover& c) {
    return c.source_quality > c.carrier_quality
        ? strCat("Source Q", c.source_quality, " capped to Q", c.carrier_quality)
        : strCat("Source-derived Q", c.carrier_quality, " quantization");
}

[[nodiscard]] PreparedCarrierCover prepareCarrier(
    const CarrierSpec& spec,
    vBytes& jpg_vec,
    bool* orientation_applied = nullptr,
    bool capacity_only = false) {
    const auto build = [&](std::span<const Byte> norm) -> PreparedCarrierCover {
        if (spec.is_reddit) {
            RedditPreparedCover c = capacity_only ? measureRedditCover(norm) : prepareRedditCover(norm);
            const auto w = c.width, h = c.height;
            const auto cap = c.payload_capacity, rec = c.recompression_capacity, sz = c.jpeg.size();
            return {std::move(c), w, h, cap, rec, sz, 0, 0};
        }
        TwitterPreparedCover c = capacity_only ? measureTwitterCover(norm) : prepareTwitterCover(norm);
        const auto w = c.width, h = c.height;
        const auto cap = c.payload_capacity, sz = c.prepared_jpeg_size;
        const auto sq = c.source_quality, cq = c.carrier_quality;
        return {std::move(c), w, h, cap, cap, sz, sq, cq};
    };

    std::optional<OptimizedCover> normalized;
    try {
        normalized = normalizeCarrierCover(jpg_vec, spec.cover_limits);
    } catch (const std::runtime_error&) {
        if (!spec.is_reddit) inspectTwitterCover(jpg_vec);
        throw;
    }

    PreparedCarrierCover out = [&] {
        if (!normalized) {
            if (orientation_applied != nullptr) *orientation_applied = false;
            PreparedCarrierCover prepared = build(jpg_vec);
            vBytes{}.swap(jpg_vec);
            return prepared;
        }
        vBytes{}.swap(jpg_vec);
        if (orientation_applied != nullptr) *orientation_applied = normalized->info().orientation_applied;
        return build(normalized->full_view());
    }();
    if (out.prepared_jpeg_size > spec.upload_limit) {
        throwError(strCat("Image File Size Error: Transcoded cover image exceeds ", uploadLimitText(spec), "."));
    }
    return out;
}

[[noreturn]] void failCarrierPayloadCapacity(
    const CarrierSpec& spec,
    std::size_t payload_capacity,
    std::size_t source_data_size,
    std::size_t stored_size,
    bool stored_exact,
    std::size_t filename_size) {
    constexpr std::size_t W = 57;
    const std::size_t envelope_size =
        spec.envelope_size(computeStreamEncryptedSizePrefixed(stored_size, 1 + filename_size));
    const std::size_t overhead = envelope_size - stored_size;
    const std::string_view at_least = stored_exact ? "" : "at least ";
    const std::size_t max_stored = maxCarrierStoredPayload(payload_capacity, filename_size, spec.envelope_size);
    const std::size_t bytes_over = stored_size > max_stored ? stored_size - max_stored : 1;
    const std::size_t recommended = max_stored > BYTES_PER_KIBIBYTE ? max_stored - BYTES_PER_KIBIBYTE : 0;
    const std::string storage_note = stored_exact
        ? std::string("stored uncompressed; compression did not reduce it")
        : strCat("compression stopped once its output passed the maximum below; the file is ",
                 source_data_size, " bytes uncompressed");

    writeStdout("\n");
    writeStdoutLn(strCat(padRight("Stored payload size:", W), at_least, stored_size, " bytes (", storage_note, ")."));
    writeStdoutLn(strCat(padRight("Encryption and carrier overhead:", W), overhead, " bytes (", filename_size, "-byte filename)."));
    writeStdoutLn(strCat(padRight("Total carrier envelope size:", W), at_least, envelope_size, " bytes."));
    writeStdoutLn(strCat(padRight(strCat("Theoretical ", spec.capacity_kind, " capacity of this cover image:"), W),
                         payload_capacity, " bytes."));
    writeStdoutLn(strCat(padRight("Maximum stored payload size for this filename:", W),
                         max_stored, " bytes (~", max_stored / BYTES_PER_KIBIBYTE, "KiB)."));
    if (recommended > 0) {
        writeStdoutLn(strCat(padRight("Recommended stored payload size:", W),
                             recommended, " bytes (~", recommended / BYTES_PER_KIBIBYTE, "KiB, keeps 1KiB headroom)."));
    }
    (void)std::fflush(stdout);

    if (max_stored == 0) {
        const std::size_t max_min_name = maxCarrierStoredPayload(payload_capacity, 1, spec.envelope_size);
        if (max_min_name == 0) {
            const std::size_t min_env = spec.envelope_size(computeStreamEncryptedSizePrefixed(1, 2));
            throwError(strCat(
                "Data File Size Error: This cover image does not have enough usable capacity to conceal any file "
                "(theoretical ", spec.capacity_kind, " capacity is ", payload_capacity, " byte", pluralS(payload_capacity),
                "; at least ", min_env, " bytes are required for a 1-byte file with a 1-byte filename).\n"
                "                      Use a larger or more detailed cover image."));
        }
        const std::size_t env_over = envelope_size > payload_capacity ? envelope_size - payload_capacity : 1;
        throwError(strCat(
            "Data File Size Error: This cover image cannot conceal any file with a ", filename_size, "-byte filename "
            "(theoretical ", spec.capacity_kind, " capacity is ", payload_capacity,
            " bytes; encryption and carrier overhead with this filename require ", overhead,
            " bytes, exceeding capacity by ", at_least, env_over, " byte", pluralS(env_over),
            " for this payload; up to ", max_min_name, " byte", pluralS(max_min_name),
            " can be stored with a 1-byte filename).\n"
            "                      Use a shorter filename, a smaller data file, or a larger cover image."));
    }
    if (!stored_exact) {
        throwError(strCat(
            "Data File Size Error: Stored payload exceeds this cover image's capacity "
            "(at least ", stored_size, " bytes, against a maximum of ", max_stored, " byte", pluralS(max_stored),
            " for this filename).\n                      Use a smaller data file or a larger cover image."));
    }
    throwError(strCat(
        "Data File Size Error: Stored payload of ", stored_size, " byte", pluralS(stored_size),
        " exceeds this cover image's capacity by ", bytes_over, " byte", pluralS(bytes_over), ".\n"
        "                      Use a smaller data file or a larger cover image."));
}

[[nodiscard]] vString carrierPlatformReport(
    const CarrierSpec& spec, std::uint64_t width, std::uint64_t height, std::size_t output_size) {
    vString platforms{std::string(spec.name)};
    if (spec.is_reddit && output_size <= 16uz * 1024 * 1024 && width * height <= 3840ULL * 2160) {
        platforms.emplace_back("Mastodon");
    }
    if (fitsBluesky(output_size, width, height)) platforms.emplace_back(BLUESKY_PLATFORM);
    if (platforms.size() == 1) platforms.front() = onlySharedOnText(spec.name);
    return platforms;
}

[[nodiscard]] ConcealFinalizeResult concealCarrierPath(
    const CarrierSpec& spec,
    vBytes& jpg_vec,
    InputFile& source_input,
    std::size_t source_data_size,
    const std::string& data_filename) {
    ConcealKeys keys(/*carrier_mode=*/true);

    beginStep("Preparing cover image");
    bool orientation_applied = false;
    PreparedCarrierCover prepared_cover = prepareCarrier(spec, jpg_vec, &orientation_applied);
    endStep(strCat(
        prepared_cover.width, 'x', prepared_cover.height, ", ",
        spec.is_reddit ? "Baseline YCbCr 4:2:0, Standard Q75 quantization, "
                       : strCat("Progressive YCbCr 4:2:0, ", twitterQualityText(prepared_cover), ", "),
        orientation_applied ? "EXIF orientation applied, " : "", "metadata removed."));

    const std::size_t max_stored =
        maxCarrierStoredPayload(prepared_cover.payload_capacity, data_filename.size(), spec.envelope_size);
    CompressedStage compressed_stage;
    beginStep("Compressing data file");
    const PreparedPayload prepared = preparePayloadInput(
        source_input, source_data_size, /*bypass_compression=*/false, max_stored,
        strCat(spec.staging_tag, "_comp"),
        strCat("Zlib Compression Error: Failed to build ", spec.name, " compressed payload."),
        compressed_stage);
    if (!prepared.input) {
        endStep(prepared.stored_size_exact
            ? std::string("no size reduction, stored uncompressed.")
            : strCat("stopped: the stored payload cannot fit the ", max_stored,
                     "-byte maximum for this cover and filename."));
        beginStep("Checking cover capacity");
        failStep("does not fit.");
        failCarrierPayloadCapacity(
            spec, prepared_cover.payload_capacity, source_data_size,
            prepared.stored_size_at_least, prepared.stored_size_exact, data_filename.size());
    }
    const EncryptionInput& encryption_input = *prepared.input;
    endStep(describeCompression(source_data_size, encryption_input, {}));

    beginStep("Checking cover capacity");
    const std::size_t encrypted_size = encryptedPayloadSize(encryption_input.size, data_filename);
    const std::size_t envelope_size = spec.envelope_size(encrypted_size);
    throwIf(envelope_size > prepared_cover.payload_capacity, "Internal Error: Stored payload exceeds the carrier budget.");
    endStep(strCat(envelope_size, " of ", prepared_cover.payload_capacity, " bytes (",
                   percentText(envelope_size, prepared_cover.payload_capacity), ")."));

    vBytes kdf_metadata, encrypted_data;
    WipeBytesGuard kdf_metadata_wipe{kdf_metadata};
    WipeBytesGuard encrypted_wipe{encrypted_data};
    beginStep("Encrypting");
    RecoveryKey recovery_key = encryptDataFileForCarrier(
        keys, kdf_metadata, encrypted_data, encryption_input, data_filename);
    compressed_stage.reset();
    if (encrypted_data.size() != encrypted_size) {
        throwError(strCat("Encryption Error: ", spec.name, " encrypted payload has an unexpected size."));
    }

    vBytes envelope = spec.make_envelope(kdf_metadata, encrypted_data, encryption_input.is_compressed);
    WipeBytesGuard envelope_wipe{envelope};
    wipeContainerCapacity(kdf_metadata);
    wipeContainerCapacity(encrypted_data);
    endStep(ENCRYPTION_RESULT);

    beginStep("Embedding");
    vBytes embedded_jpeg;
    try {
        if (spec.is_reddit) {
            embedded_jpeg = embedRedditPayload(
                std::get<RedditPreparedCover>(prepared_cover.cover), keys.carrierKey(), envelope);
        } else {
            embedded_jpeg = embedTwitterPayload(
                std::move(std::get<TwitterPreparedCover>(prepared_cover.cover)), keys.carrierKey(), envelope);
        }
    } catch (const std::runtime_error& err) {
        if (spec.is_reddit && std::string_view(err.what()).starts_with("Data File Size Error:")) {
            failStep("exceeds cover recompression tolerance.");
        }
        throw;
    }
    keys.wipeCarrierKey();
    wipeContainerCapacity(envelope);
    endStep(spec.embed_result);

    beginStep("Writing output image");
    const std::size_t embedded_jpg_size = embedded_jpeg.size();
    if (embedded_jpg_size > spec.upload_limit) {
        throwError(strCat("File Size Error: Final output image exceeds ", uploadLimitText(spec),
                          ".\n                 Use a smaller cover image or reduce the size of the payload."));
    }
    StagingFile staged = writeToStagedOutput([&](OutputFile& f) {
        f.write(embedded_jpeg, "Write File Error: Output data too large to write.");
    });
    endStep(strCat(formatSizePrecise(embedded_jpg_size), " (",
                   percentText(embedded_jpg_size, spec.upload_limit), " of ", uploadLimitText(spec), ")."));

    return {
        .recovery_key = std::move(recovery_key),
        .staged = std::move(staged),
        .embedded_jpg_size = embedded_jpg_size,
        .platforms = carrierPlatformReport(spec, prepared_cover.width, prepared_cover.height, embedded_jpg_size),
    };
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
    const CarrierSpec& spec = specFor(option);
    if (source_data_size > spec.upload_limit) {
        throwError(strCat("Data File Size Error: Payload file exceeds ", uploadLimitText(spec), "."));
    }
    const std::string data_filename =
        beginConceal(image_file_path, jpg_vec.size(), data_file_path, source_data_size);
    ConcealFinalizeResult result =
        concealCarrierPath(spec, jpg_vec, source_input, source_data_size, data_filename);
    finalizeConcealOutput(result);
}

} // namespace conceal_internal

void displayCapacity(vBytes& jpg_vec, Option option) {
    const CarrierSpec& spec = specFor(option);
    const std::size_t source_cover_size = jpg_vec.size();
    const PreparedCarrierCover cover = prepareCarrier(spec, jpg_vec, nullptr, /*capacity_only=*/true);
    const std::size_t conservative =
        maxCarrierStoredPayload(cover.capsize_envelope_limit, DATA_FILENAME_MAX_LENGTH, spec.envelope_size);
    const std::size_t recommended = conservative > BYTES_PER_KIBIBYTE ? conservative - BYTES_PER_KIBIBYTE : 0;
    const std::size_t min_overhead = spec.envelope_size(computeStreamEncryptedSizePrefixed(0, 2));
    const std::size_t max_overhead =
        spec.envelope_size(computeStreamEncryptedSizePrefixed(0, 1 + DATA_FILENAME_MAX_LENGTH));

    writeStdoutLn(strCat("\n", spec.name, " capacity check for conceal ", spec.option, " mode only.\n"));
    writeStdoutLn(strCat(
        "Cover Image: ", source_cover_size / BYTES_PER_KIBIBYTE, "KiB, ", cover.width, 'x', cover.height, ", ",
        spec.is_reddit ? "Baseline YCbCr 4:2:0, Standard Q75 quantization (C3).\n"
                       : strCat("Progressive YCbCr 4:2:0, ", twitterQualityText(cover), " (J-UNIWARD/STC).\n")));

    printCapacityLine(strCat("Theoretical ", spec.capacity_kind, " capacity limit for this cover image:"),
                      cover.payload_capacity);
    if (spec.is_reddit) {
        printCapacityLine("Tested Q75/4:2:0 recompression tolerance for this cover image:",
                          cover.capsize_envelope_limit);
    }
    printCapacityLine("Conservative maximum stored payload capacity with a 20-byte filename:", conservative);
    printCapacityLine("Recommended  maximum stored payload capacity with a 20-byte filename:", recommended);

    writeStdoutLn(strCat(
        "\nImportant:\n\n"
        "This is total encrypted carrier-envelope capacity, not a raw secret-file limit.\n\n",
        spec.capsize_note,
        "JDVRIF compresses the input and stores whichever of the compressed or original form is smaller.\n\n"
        "For a payload contained in one encryption frame, filename, encryption and recovery metadata\n"
        "consume ", min_overhead, " to ", max_overhead, " bytes; larger payloads add framing overhead.\n\n"
        "Do not target the theoretical exact limit. When capacity permits, keep the stored payload at least\n"
        "1KiB below the conservative maximum shown above. The final conceal ", spec.option, " size check is authoritative.\n"
        "The final embedded JPEG size can differ from the cover image and must remain within ",
        spec.upload_limit / (1024 * 1024), "MiB.\n"));
}
