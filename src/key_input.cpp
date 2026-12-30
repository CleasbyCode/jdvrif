#include "key_input.h"
#include "common.h"
#include "key_codec.h"
#include "signal_utils.h"

#include <array>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <fcntl.h>
#include <pthread.h>
#include <string_view>
#include <sys/select.h>
#include <termios.h>
#include <unistd.h>
#include <utility>

namespace {
constexpr const char* FORMAT_ERROR =
    "KEY Entry Error: That is not a well-formed recovery KEY.\n\n"
    "A jdvrif KEY is 24 letters and digits, printed in groups of four "
    "(XXXX-XXXX-XXXX-XXXX-XXXX-XXXX).\n\n"
    "Enter it exactly as it was printed when the file was concealed.";
constexpr const char* CHECK_ERROR =
    "KEY Entry Error: That KEY has a typo: its last two characters do not "
    "match the rest. Check each character, including upper and lower case.";

[[noreturn]] void throwTerminalModeError() {
    throwError("Terminal Error: Unable to disable terminal echo for KEY entry. "
               "Refusing to read the recovery KEY in the clear.");
}

static_assert(std::atomic<int>::is_always_lock_free, "SIGCONT handling requires lock-free atomic<int>.");
constinit std::atomic<int> continue_received{0};

extern "C" void noteTerminalContinue(int) noexcept {
    continue_received.store(1, std::memory_order_relaxed);
}

[[nodiscard]] int setTerminal(const termios& settings, int when, bool stop_on_cancel) noexcept {
    int rc = -1;
    for (int attempt = 0; attempt < 8; ++attempt) {
        rc = tcsetattr(STDIN_FILENO, when, &settings);
        if (rc == 0 || errno != EINTR) break;
        if (stop_on_cancel && pendingSignalCancellation() != 0) break;
    }
    return rc;
}

[[nodiscard]] bool inTerminalForeground() noexcept {
    const pid_t foreground = tcgetpgrp(STDIN_FILENO);
    return foreground < 0 || foreground == getpgrp();
}

void restoreTerminal(const termios& old) noexcept {
    // Block SIGTTOU so a backgrounded job does not stop during cleanup, and use
    // TCSANOW rather than TCSAFLUSH (draining output can hang after Ctrl+S/XOFF).
    sigset_t ttou, previous;
    sigemptyset(&ttou);
    sigaddset(&ttou, SIGTTOU);
    const bool blocked = pthread_sigmask(SIG_BLOCK, &ttou, &previous) == 0;
    if (inTerminalForeground()) {
        (void)setTerminal(old, TCSANOW, /*stop_on_cancel=*/false);
        (void)tcflush(STDIN_FILENO, TCIFLUSH);
    }
    if (blocked) (void)pthread_sigmask(SIG_SETMASK, &previous, nullptr);
}

void waitForTerminalForeground() {
    throwIfSignalCancellationRequested();
    while (!inTerminalForeground()) {
        if (tcflush(STDIN_FILENO, TCIFLUSH) == 0 || errno != EINTR) return;
        throwIfSignalCancellationRequested();
    }
}

class CancellationWindow {
public:
    explicit CancellationWindow(const sigset_t& caller_mask) noexcept {
        sigset_t cancellation;
        sigemptyset(&cancellation);
        for (const int sig : {SIGHUP, SIGINT, SIGQUIT, SIGTERM}) {
            if (sigismember(&caller_mask, sig) == 0) sigaddset(&cancellation, sig);
        }
        opened_ = pthread_sigmask(SIG_UNBLOCK, &cancellation, &saved_) == 0;
    }
    ~CancellationWindow() { if (opened_) (void)pthread_sigmask(SIG_SETMASK, &saved_, nullptr); }
    CancellationWindow(const CancellationWindow&) = delete;
    CancellationWindow& operator=(const CancellationWindow&) = delete;

private:
    sigset_t saved_{};
    bool opened_{false};
};

struct TermiosGuard {
    termios old{};
    termios raw{};
    struct sigaction old_continue_action{};
    bool active{false};

    TermiosGuard(const TermiosGuard&) = delete;
    TermiosGuard& operator=(const TermiosGuard&) = delete;

    TermiosGuard() {
        if (!isatty(STDIN_FILENO)) return;
        continue_received.store(0, std::memory_order_relaxed);
        struct sigaction action {};
        action.sa_handler = noteTerminalContinue;
        sigemptyset(&action.sa_mask);
        if (sigaction(SIGCONT, &action, &old_continue_action) != 0) throwTerminalModeError();
        try {
            waitForTerminalForeground();
            if (tcgetattr(STDIN_FILENO, &old) != 0) throwTerminalModeError();
        } catch (...) {
            (void)sigaction(SIGCONT, &old_continue_action, nullptr);
            throw;
        }
        continue_received.store(0, std::memory_order_relaxed);
        raw = old;
        raw.c_lflag &= static_cast<tcflag_t>(~(ICANON | ECHO));
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        try {
            applyRaw();
        } catch (...) {
            restoreTerminal(old);
            (void)sigaction(SIGCONT, &old_continue_action, nullptr);
            throw;
        }
        active = true;
    }

    ~TermiosGuard() {
        if (!active) return;
        (void)sigaction(SIGCONT, &old_continue_action, nullptr);
        restoreTerminal(old);
    }

    void applyRaw() const {
        throwIfSignalCancellationRequested();
        for (int attempt = 0; attempt < 4; ++attempt) {
            if (setTerminal(raw, TCSAFLUSH, /*stop_on_cancel=*/true) != 0) {
                if (errno == EINTR) throwIfSignalCancellationRequested();
                throwTerminalModeError();
            }
            termios applied{};
            if (tcgetattr(STDIN_FILENO, &applied) != 0) throwTerminalModeError();
            if ((applied.c_lflag & static_cast<tcflag_t>(ICANON | ECHO)) == 0 &&
                applied.c_cc[VMIN] == 1 && applied.c_cc[VTIME] == 0) {
                return;
            }
        }
        throwTerminalModeError();
    }

    [[nodiscard]] bool reapplyAfterContinue(const sigset_t& caller_mask) {
        if (!active || continue_received.load(std::memory_order_relaxed) == 0 || !inTerminalForeground()) return false;
        continue_received.store(0, std::memory_order_relaxed);
        const CancellationWindow window(caller_mask);
        throwIfSignalCancellationRequested();
        applyRaw();
        return true;
    }

    void noteResume() noexcept { if (active) continue_received.store(1, std::memory_order_relaxed); }

    [[nodiscard]] bool awaitingForeground() noexcept {
        if (!active) return false;
        if (!inTerminalForeground()) continue_received.store(1, std::memory_order_relaxed);
        return continue_received.load(std::memory_order_relaxed) != 0;
    }
};

// Block cancellation and job-control signals outside pselect() so they are
// unblocked atomically only while waiting, never racing into a blocking read.
struct KeyEntrySignalBlock {
    sigset_t previous_mask{};

    KeyEntrySignalBlock() {
        sigset_t blocked;
        sigemptyset(&blocked);
        for (const int sig : {SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGCONT, SIGTSTP, SIGTTIN}) sigaddset(&blocked, sig);
        throwIf(pthread_sigmask(SIG_BLOCK, &blocked, &previous_mask) != 0,
                "Signal Error: Failed to protect KEY input wait.");
    }
    ~KeyEntrySignalBlock() { (void)pthread_sigmask(SIG_SETMASK, &previous_mask, nullptr); }
    KeyEntrySignalBlock(const KeyEntrySignalBlock&) = delete;
    KeyEntrySignalBlock& operator=(const KeyEntrySignalBlock&) = delete;
};

struct NonblockingStdinGuard {
    int previous_flags;
    bool changed{false};

    NonblockingStdinGuard() : previous_flags(fcntl(STDIN_FILENO, F_GETFL)) {
        throwIf(previous_flags < 0, "Read Error: Failed to inspect KEY input mode.");
        if ((previous_flags & O_NONBLOCK) == 0) {
            throwIf(fcntl(STDIN_FILENO, F_SETFL, previous_flags | O_NONBLOCK) != 0,
                    "Read Error: Failed to prepare KEY input mode.");
            changed = true;
        }
    }
    ~NonblockingStdinGuard() { if (changed) (void)fcntl(STDIN_FILENO, F_SETFL, previous_flags); }
    NonblockingStdinGuard(const NonblockingStdinGuard&) = delete;
    NonblockingStdinGuard& operator=(const NonblockingStdinGuard&) = delete;
};

// Route interactive prompts and '*' masks to /dev/tty (or stderr) when stdout
// is redirected so redirected stdout stays free of prompt/echo bytes.
struct PromptOutput {
    int fd{-1};
    bool owned{false};

    explicit PromptOutput(bool stdin_is_tty) noexcept {
        (void)std::fflush(stdout);
        if (!stdin_is_tty || isatty(STDOUT_FILENO)) {
            fd = STDOUT_FILENO;
        } else if (const int tty_fd = ::open("/dev/tty", O_WRONLY | O_CLOEXEC | O_NOCTTY); tty_fd >= 0) {
            fd = tty_fd;
            owned = true;
        } else if (isatty(STDERR_FILENO)) {
            fd = STDERR_FILENO;
        }
    }
    ~PromptOutput() { if (owned && fd >= 0) (void)::close(fd); }
    PromptOutput(const PromptOutput&) = delete;
    PromptOutput& operator=(const PromptOutput&) = delete;

    void write(std::string_view text) const noexcept {
        if (fd < 0) return;
        while (!text.empty()) {
            const ssize_t n = ::write(fd, text.data(), text.size());
            if (n <= 0) return;
            text.remove_prefix(static_cast<std::size_t>(n));
        }
    }
};

[[nodiscard]] ssize_t readKeyByte(char& ch, TermiosGuard& termios_guard) {
    KeyEntrySignalBlock signal_block;
    bool eio_retried = false;
    while (true) {
        throwIfSignalCancellationRequested();
        (void)termios_guard.reapplyAfterContinue(signal_block.previous_mask);
        const bool background = termios_guard.awaitingForeground();

        fd_set readable;
        FD_ZERO(&readable);
        if (!background) FD_SET(STDIN_FILENO, &readable);
        constexpr timespec WAIT_INTERVAL{0, 100'000'000};
        const int ready = pselect(background ? 0 : STDIN_FILENO + 1,
                                  background ? nullptr : &readable, nullptr, nullptr,
                                  &WAIT_INTERVAL, &signal_block.previous_mask);
        const int wait_errno = errno;
        throwIfSignalCancellationRequested();
        if (termios_guard.reapplyAfterContinue(signal_block.previous_mask)) continue;
        if (background || termios_guard.awaitingForeground()) continue;
        if (ready < 0) {
            if (wait_errno == EINTR) continue;
            throwError("Read Error: Failed to wait for KEY input.");
        }
        if (ready == 0) continue;

        const NonblockingStdinGuard nonblocking_guard;
        const ssize_t bytes_read = read(STDIN_FILENO, &ch, 1);
        if (bytes_read < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            if (errno == EIO) {
                // Retry EIO once after a SIGSTOP/SIGCONT job-control race.
                if (termios_guard.awaitingForeground()) continue;
                if (!eio_retried) {
                    eio_retried = true;
                    termios_guard.noteResume();
                    continue;
                }
            }
            throwError("Read Error: Failed to read KEY input.");
        }
        return bytes_read;
    }
}
} // namespace

RecoveryKey getRecoveryKey() {
    constexpr std::size_t MAX_KEY_KEYSTROKES = 32;
    constexpr std::size_t MAX_NON_TTY_KEY_BYTES = 4096;
    throwIfSignalCancellationRequested();

    std::array<char, MAX_KEY_KEYSTROKES> input{};
    std::size_t input_len = 0, dropped_keys = 0, non_tty_bytes = 0;
    char ch{};
    WipePodGuard<std::array<char, MAX_KEY_KEYSTROKES>> wipe_input{input};
    WipePodGuard<std::size_t> wipe_input_len{input_len};
    WipePodGuard<char> wipe_ch{ch};
    {
        TermiosGuard termios_guard;
        const PromptOutput prompt_output(termios_guard.active);
        prompt_output.write("\nKEY: ");
        throwIfSignalCancellationRequested();
        while (true) {
            const ssize_t bytes_read = readKeyByte(ch, termios_guard);
            throwIfSignalCancellationRequested();
            if (bytes_read == 0 || ch == '\n' || ch == '\r') break;
            if (!termios_guard.active && ++non_tty_bytes > MAX_NON_TTY_KEY_BYTES) {
                dropped_keys = 1;
                break;
            }
            if (ch == ' ' || ch == '\t') continue;
            if (ch == '\b' || ch == 127) {
                if (dropped_keys > 0) {
                    --dropped_keys;
                } else if (input_len > 0) {
                    if (termios_guard.active) prompt_output.write("\b \b");
                    input[--input_len] = 0;
                }
                continue;
            }
            if (input_len >= input.size()) {
                ++dropped_keys;
                continue;
            }
            input[input_len++] = ch;
            if (termios_guard.active) prompt_output.write(ch == '-' ? "-" : "*");
        }
        prompt_output.write("\n");
        throwIfSignalCancellationRequested();
    }

    throwIf(dropped_keys > 0, FORMAT_ERROR);
    auto parsed = parseRecoveryKeyText(std::string_view(input.data(), input_len));
    if (!parsed) throwError(parsed.error() == KeyParseError::checksum ? CHECK_ERROR : FORMAT_ERROR);
    return std::move(*parsed);
}
