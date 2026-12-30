#include "common.h"
#include "conceal.h"
#include "encryption.h"
#include "file_utils.h"
#include "process_hardening.h"
#include "program_args.h"
#include "recover.h"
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

    const auto args_opt = ProgramArgs::parse(argc, argv);
    if (args_opt) {
        const auto& args = *args_opt;
        switch (args.mode) {
            case Mode::conceal:
                requireConcealKdfWithinLocalLimit(args.option == Option::Reddit || args.option == Option::Twitter);
                concealData(args.option, args.image_file_path, args.data_file_path);
                break;
            case Mode::recover:
                recoverData(args.image_file_path);
                break;
            case Mode::capsize: {
                vBytes jpg_vec = readFile(args.image_file_path, coverCheckFor(args.option));
                displayCapacity(jpg_vec, args.option);
                break;
            }
            default:
                throwError("Internal Error: Unsupported mode.");
        }
    }
    flushStdoutOrThrow();
    return 0;
}
} // namespace

int main(int argc, char** argv) {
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
        resource_limits::validateEnvironment();
        return run(argc, argv);
    } catch (const SignalCancellation& interruption) {
        reraiseSignalAfterCleanup(interruption.signalNumber());
    } catch (const std::exception& e) {
        if (const int sig = pendingSignalCancellation(); sig != 0) reraiseSignalAfterCleanup(sig);
        reportErrorNoThrow(e.what());
        return 1;
    } catch (...) {
        if (const int sig = pendingSignalCancellation(); sig != 0) reraiseSignalAfterCleanup(sig);
        writeStderrNoThrow("\nUnknown fatal error.\n\n");
        (void)std::fflush(stderr);
        return 1;
    }
}
