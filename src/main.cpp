#include "common.h"
#include "conceal.h"
#include "encryption.h"
#include "file_utils.h"
#include "program_args.h"
#include "recover.h"
#include "process_hardening.h"
#include "resource_limits.h"
#include "signal_utils.h"

#include <cstdio>
#include <stdexcept>
#include <string_view>

namespace {
void writeStderrNoThrow(std::string_view text) noexcept {
    if (!text.empty()) (void)std::fwrite(text.data(), 1, text.size(), stderr);
}

void reportErrorNoThrow(const char* what) noexcept {
    try {
        const std::string safe = terminalSafeMessage(what ? what : "Fatal error.");
        writeStderrNoThrow("\n");
        writeStderrNoThrow(safe);
        writeStderrNoThrow("\n\n");
    } catch (...) {
        writeStderrNoThrow("\nFatal error.\n\n");
    }
    (void)std::fflush(stderr);
}

[[nodiscard]] int run(int argc, char** argv) {
    throwIf(sodium_init() < 0, "Libsodium initialization failed!");

    auto args_opt = ProgramArgs::parse(argc, argv);
    if (!args_opt) {
        flushStdoutOrThrow();
        return 0;
    }

    const auto& args = *args_opt;
    switch (args.mode) {
        case Mode::conceal:
            // A local Argon2id memory ceiling below the costs conceal uses
            // stops the run before any cover or payload work.
            requireConcealKdfWithinLocalLimit(
                args.option == Option::Reddit || args.option == Option::Twitter);
            concealData(args.option, args.image_file_path, args.data_file_path);
            flushStdoutOrThrow();
            return 0;
        case Mode::recover:
            recoverData(args.image_file_path);
            flushStdoutOrThrow();
            return 0;
        case Mode::capsize: {
            vBytes jpg_vec = readFile(args.image_file_path, coverCheckFor(args.option));
            displayCapacity(jpg_vec, args.option);
            flushStdoutOrThrow();
            return 0;
        }
        default:
            throw std::runtime_error("Internal Error: Unsupported mode.");
    }
}
} // namespace

int main(int argc, char** argv) {
    // Read before anything else: a malformed setting must not quietly select
    // the best-effort path.
    bool strict_hardening = false;
    try {
        strict_hardening = process_hardening::strictRequested();
    } catch (const std::exception& e) {
        (void)disableCoreDumps(false);
        reportErrorNoThrow(e.what());
        return 1;
    }
    if (!disableCoreDumps(strict_hardening) && strict_hardening) {
        (void)std::fflush(stderr);
        return 1;
    }
    process_hardening::installSecretMemoryLockReporting(strict_hardening);
    try {
        installProcessSignalHandlers();
        // Malformed resource ceilings stop the run before any work.
        resource_limits::validateEnvironment();
        return run(argc, argv);
    } catch (const SignalCancellation& interruption) {
        reraiseSignalAfterCleanup(interruption.signalNumber());
    } catch (const std::exception& e) {
        // A write the signal interrupted fails as an ordinary error (std::print
        // throws on a short write): still end by the signal, writing nothing
        // more. Under `stty tostop` a message from a background job would stop
        // it on SIGTTOU with the signal already spent.
        if (const int signal_number = pendingSignalCancellation(); signal_number != 0)
            reraiseSignalAfterCleanup(signal_number);
        reportErrorNoThrow(e.what());
        return 1;
    } catch (...) {
        if (const int signal_number = pendingSignalCancellation(); signal_number != 0)
            reraiseSignalAfterCleanup(signal_number);
        writeStderrNoThrow("\nUnknown fatal error.\n\n");
        (void)std::fflush(stderr);
        return 1;
    }
}
