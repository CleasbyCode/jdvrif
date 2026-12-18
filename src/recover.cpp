#include "recover.h"
#include "embedded_layout.h"
#include "file_utils.h"
#include "encryption_internal.h"
#include "key_input.h"
#include "recover_modes.h"
#include "reddit_steg.h"
#include "step_output.h"
#include "twitter_steg.h"

#include <algorithm>
#include <print>
#include <span>
#include <stdexcept>
#include <utility>

namespace {
// jdvrif writes both metadata templates at file offset 0. Bluesky keeps that
// layout, so its signature is checked in place. The default ICC template may
// sit behind segments an upload pipeline prepended (see
// findDefaultIccSignatureIndex), so the prefix read covers that bounded walk.
// Scanning the whole input instead would cost a pass over a file that may be
// gigabytes and could never accept a hit anywhere else.
constexpr std::size_t SIGNATURE_PREFIX_BYTES = DEFAULT_SIGNATURE_PREFIX_BYTES;
static_assert(BLUESKY_JDVRIF_SIGNATURE_INDEX_ABS + JDVRIF_SIGNATURE.size() <= SIGNATURE_PREFIX_BYTES);
constexpr auto BLUESKY_JPEG_EXIF_PREFIX = std::to_array<Byte>({0xFF, 0xD8, 0xFF, 0xE1});

[[nodiscard]] bool hasSignatureAt(std::span<const Byte> prefix, std::size_t offset, std::span<const Byte> sig) {
    return spanHasRange(prefix, offset, sig.size()) &&
           std::ranges::equal(prefix.subspan(offset, sig.size()), sig);
}
} // namespace

void recoverData(const fs::path& image_file_path) {
    OpenedInputFile opened = openValidatedFileForRead(image_file_path, FileTypeCheck::embedded_image);
    InputFile image_file = std::move(opened.file);
    const std::size_t image_file_size = opened.size;
    std::println("\nImage file: {} ({}).", displaySafeFilename(image_file_path), formatSizePrecise(image_file_size));

    vBytes prefix_buffer(std::min(image_file_size, SIGNATURE_PREFIX_BYTES));
    WipeBytesGuard prefix_wipe{prefix_buffer};
    const std::span<Byte> prefix(prefix_buffer);
    preadExactFromFd(image_file.fd(), prefix, 0, "Read Error: Failed to read expected bytes.");

    if (const auto icc_index = findDefaultIccSignatureIndex(prefix)) {
        std::println("");
        beginStep("Locating hidden data");
        recoverFromIccPath(std::move(image_file), image_file_size, *icc_index);
        return;
    }

    if (hasSignatureAt(prefix, 0, BLUESKY_JPEG_EXIF_PREFIX) &&
        hasSignatureAt(prefix, BLUESKY_JDVRIF_SIGNATURE_INDEX_ABS, JDVRIF_SIGNATURE)) {
        std::println("");
        beginStep("Locating hidden data");
        recoverFromBlueskyPath(std::move(image_file), image_file_size);
        return;
    }

    // Reddit and X-Twitter strip APP metadata, so their jdvrif identities live
    // in keyed DCT-carried headers plus inner JDVRIFR1/JDVRIFX2 encrypted
    // envelopes. Keep this last so metadata formats retain their established
    // routing, and bound the whole-image read to Reddit's larger upload limit.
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
            deriveCarrierKey128FromRecoveryKey(recovery_key, carrier_key.buf);
            if (image.size() <= TWITTER_UPLOAD_SIZE_LIMIT) {
                twitter_envelope = extractTwitterEnvelope(image, carrier_key.buf);
            }
            if (!twitter_envelope) reddit_envelope = extractRedditEnvelope(image, carrier_key.buf);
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
