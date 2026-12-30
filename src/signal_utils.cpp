#include "signal_utils.h"

#include <array>
#include <atomic>
#include <csignal>
#include <cstdlib>
#include <pthread.h>
#include <stdexcept>

namespace {
static_assert(std::atomic<int>::is_always_lock_free,
              "Signal cancellation requires lock-free atomic<int>.");
constinit std::atomic<int> pending_signal{0};

extern "C" void requestCancellation(int signal_number) noexcept {
    int expected = 0;
    (void)pending_signal.compare_exchange_strong(
        expected, signal_number, std::memory_order_relaxed, std::memory_order_relaxed);
}

void installHandler(int signal_number, void (*handler)(int)) {
    // Preserve inherited SIG_IGN (e.g. nohup or background shell jobs).
    struct sigaction inherited {};
    if (sigaction(signal_number, nullptr, &inherited) == 0 && inherited.sa_handler == SIG_IGN) return;
    struct sigaction action {};
    action.sa_handler = handler;
    sigemptyset(&action.sa_mask);
    if (sigaction(signal_number, &action, nullptr) != 0) {
        throw std::runtime_error("Signal Error: Failed to install process signal handler.");
    }
}
} // namespace

void installProcessSignalHandlers() {
    installHandler(SIGPIPE, SIG_IGN);
    for (const int signal_number : std::to_array({SIGHUP, SIGINT, SIGQUIT, SIGTERM})) {
        installHandler(signal_number, requestCancellation);
    }
}

int pendingSignalCancellation() noexcept {
    return pending_signal.load(std::memory_order_relaxed);
}

void throwIfSignalCancellationRequested() {
    if (const int signal_number = pendingSignalCancellation(); signal_number != 0) {
        throw SignalCancellation(signal_number);
    }
}

// Reset to SIG_DFL and unblock before raising so wait status reflects the real
// signal even if the caller or signal mask had blocked it.
[[noreturn]] void reraiseSignalAfterCleanup(int signal_number) noexcept {
    struct sigaction action {};
    action.sa_handler = SIG_DFL;
    sigemptyset(&action.sa_mask);
    (void)sigaction(signal_number, &action, nullptr);
    sigset_t unblock;
    sigemptyset(&unblock);
    sigaddset(&unblock, signal_number);
    (void)pthread_sigmask(SIG_UNBLOCK, &unblock, nullptr);
    (void)std::raise(signal_number);
    std::_Exit(128 + signal_number);
}
