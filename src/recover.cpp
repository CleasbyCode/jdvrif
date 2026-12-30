#include "recover.h"
#include "embedded_layout.h"
#include "encryption.h"
#include "encryption_internal.h"
#include "file_utils.h"
#include "key_input.h"
#include "recover_modes.h"
#include "reddit_steg.h"
#include "step_output.h"
#include "twitter_steg.h"
#include "worker_team.h"

#include <algorithm>
#include <span>
#include <utility>

namespace {
constexpr const char* SIGNATURE_CHECK_ERROR =
    "Image File Error: Signature check failure. This is not a valid jdvrif \"file-embedded\" image.";
}

void recoverData(const fs::path& image_file_path) {
    OpenedInputFile opened = openValidatedFileForRead(image_file_path, FileTypeCheck::embedded_image);
    InputFile image_file = std::move(opened.file);
    const std::size_t image_file_size = opened.size;
    writeStdoutLn(strCat("\nImage file: ", displaySafeFilename(image_file_path), " (", formatSizePrecise(image_file_size), ")."));

    vBytes prefix_buffer(std::min(image_file_size, DEFAULT_SIGNATURE_PREFIX_BYTES));
    WipeBytesGuard prefix_wipe{prefix_buffer};
    const std::span<Byte> prefix(prefix_buffer);
    preadExactFromFd(image_file.fd(), prefix, 0, "Read Error: Failed to read expected bytes.");

    throwIf(!hasJpegSoi(prefix), SIGNATURE_CHECK_ERROR);

    if (const auto icc_index = findDefaultIccSignatureIndex(prefix)) {
        writeStdoutLn();
        beginStep("Locating hidden data");
        recoverFromIccPath(std::move(image_file), image_file_size, *icc_index);
        return;
    }

    throwIf(isRetiredBlueskyImage(prefix),
        "File Extraction Error: This image was made with the removed Bluesky (-b) option. "
        "Recover it with the jdvrif release that made it (v10.0 or earlier).");

    throwIf(image_file_size > REDDIT_UPLOAD_SIZE_LIMIT, SIGNATURE_CHECK_ERROR);

    requireCarrierKdfWithinLocalLimit();
    RecoveryKey recovery_key = getRecoveryKey();
    writeStdoutLn();
    beginStep("Locating hidden data");

    const std::size_t current_size = image_file.size("Read Error: Failed to measure image file size.");
    throwIf(current_size == 0, "Error: File is empty.");
    throwIf(current_size > REDDIT_UPLOAD_SIZE_LIMIT, "Read Error: Input file exceeds the permitted size limit.");
    vBytes image(current_size);
    image_file.readExact(image, "Failed to read full file: partial read");
    image_file.requireEnd("Read Error: Input file changed while reading.");

    std::optional<TwitterEncryptedEnvelope> twitter_envelope;
    std::optional<RedditEncryptedEnvelope> reddit_envelope;
    {
        SecureBuffer<CarrierKey128> carrier_key;
        worker_team::BackgroundTask derivation;
        derivation.start([&] { deriveCarrierKey128FromRecoveryKey(recovery_key, carrier_key.buf); });
        const AwaitCarrierKey await_carrier_key = [&]() -> const CarrierKey128& {
            derivation.finish();
            return carrier_key.buf;
        };
        if (image.size() <= TWITTER_UPLOAD_SIZE_LIMIT) {
            twitter_envelope = extractTwitterEnvelope(image, await_carrier_key);
        }
        if (!twitter_envelope) reddit_envelope = extractRedditEnvelope(image, await_carrier_key);
        derivation.finishIfStarted();
    }

    if (twitter_envelope) {
        endStep("X-Twitter mode, STC/J-UNIWARD carrier in DCT coefficients.");
        recoverFromTwitterPath(std::move(*twitter_envelope), std::move(recovery_key));
        return;
    }
    if (reddit_envelope) {
        endStep("Reddit mode, QIM carrier in DCT/C3 coefficients.");
        recoverFromRedditPath(std::move(*reddit_envelope), std::move(recovery_key));
        return;
    }
    failStep("no hidden data found for this KEY.");
    throwError("File Extraction Error: Invalid KEY, or this is not a valid jdvrif \"file-embedded\" image.");
}
