#include "recover.h"
#include "embedded_layout.h"
#include "file_utils.h"
#include "encryption.h"
#include "encryption_internal.h"
#include "key_input.h"
#include "recover_modes.h"
#include "reddit_steg.h"
#include "step_output.h"
#include "twitter_steg.h"
#include "worker_team.h"

#include <algorithm>
#include <print>
#include <span>
#include <stdexcept>
#include <utility>


void recoverData(const fs::path& image_file_path) {
    OpenedInputFile opened = openValidatedFileForRead(image_file_path, FileTypeCheck::embedded_image);
    InputFile image_file = std::move(opened.file);
    const std::size_t image_file_size = opened.size;
    std::println("\nImage file: {} ({}).", displaySafeFilename(image_file_path), formatSizePrecise(image_file_size));

    vBytes prefix_buffer(std::min(image_file_size, DEFAULT_SIGNATURE_PREFIX_BYTES));
    WipeBytesGuard prefix_wipe{prefix_buffer};
    const std::span<Byte> prefix(prefix_buffer);
    preadExactFromFd(image_file.fd(), prefix, 0, "Read Error: Failed to read expected bytes.");

    // Accept .png extensions (some mobile apps save a JPEG with a .png suffix),
    // but verify JPEG magic bytes before prompting for a KEY or running Argon2id
    // so genuine PNGs or other non-JPEG files fail immediately.
    throwIf(!hasJpegSoi(prefix),
        "Image File Error: Signature check failure. This is not a valid jdvrif \"file-embedded\" image.");

    if (const auto icc_index = findDefaultIccSignatureIndex(prefix)) {
        std::println("");
        beginStep("Locating hidden data");
        recoverFromIccPath(std::move(image_file), image_file_size, *icc_index);
        return;
    }

    throwIf(isRetiredBlueskyImage(prefix),
        "File Extraction Error: This image was made with the removed Bluesky (-b) option. "
        "Recover it with the jdvrif release that made it (v10.0 or earlier).");

    // Reddit and X-Twitter strip APP metadata, so their jdvrif identities live
    // in keyed DCT-carried headers plus inner JDVRIFR1/JDVRIFX2 encrypted
    // envelopes. Keep this last so the default format is recognised first, and
    // bound the whole-image read to Reddit's larger upload limit.
    //
    // The carrier's coefficient positions derive from the recovery KEY, so the
    // KEY has to come first: without it there is nothing to locate. A wrong KEY
    // and an image with no carrier therefore share one message. That hides
    // where a payload is, not whether one exists -- see reddit_steg.cpp on what
    // statistical steganalysis can still see.
    //
    // The carrier key costs one Argon2id run, so testing a KEY guess against
    // the carrier costs as much as testing it against the envelope.
    //
    // Asking first also means a hostile image cannot make this process decode a
    // carrier at all until a KEY has been entered. The work is still bounded
    // once it starts: each codec caps dimensions/coefficient counts, each
    // carrier caps its declared payload against coefficient capacity, and the
    // platform upload limits cap the read below. Keep those caps in mind before
    // raising any of them.
    if (image_file_size <= REDDIT_UPLOAD_SIZE_LIMIT) {
        // A local Argon2id memory ceiling below the pinned carrier key cost
        // can never be met: refuse before asking for the KEY.
        requireCarrierKdfWithinLocalLimit();
        RecoveryKey recovery_key = getRecoveryKey();
        std::println("");
        beginStep("Locating hidden data");
        // Read from the already-pinned inode (pread above left its offset at 0),
        // re-checking its current size in case it changed in place during KEY entry.
        const std::size_t current_size = image_file.size("Read Error: Failed to measure image file size.");
        throwIf(current_size == 0, "Error: File is empty.");
        throwIf(current_size > REDDIT_UPLOAD_SIZE_LIMIT,
                "Read Error: Input file exceeds the permitted size limit.");
        vBytes image(current_size);
        image_file.readExact(image, "Failed to read full file: partial read");
        image_file.requireEnd("Read Error: Input file changed while reading.");
        // The carrier key is needed only to find and read the carrier: it is
        // wiped before decryption, staging and commit.
        std::optional<TwitterEncryptedEnvelope> twitter_envelope;
        std::optional<RedditEncryptedEnvelope> reddit_envelope;
        {
            SecureBuffer<CarrierKey128> carrier_key;
            // Locating the carrier needs the key; reading the JPEG's
            // coefficients first does not, so the two overlap.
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
            // If derivation already started on a background thread (or ran via
            // await_carrier_key), surface any failure rather than passing it
            // off as "no hidden data", without starting deferred 1-CPU work
            // when neither extractor needed the key.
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
        throw std::runtime_error(
            "File Extraction Error: Invalid KEY, or this is not a valid jdvrif \"file-embedded\" image.");
    }

    throw std::runtime_error("Image File Error: Signature check failure. This is not a valid jdvrif \"file-embedded\" image.");
}
