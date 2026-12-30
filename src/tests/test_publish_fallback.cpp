// Exercises the copy fallback of tryCommitStagingFileNoReplaceBareName -- the path taken
// when a staging inode cannot be linkat(2)-ed into place. linkat is forced to
// fail, and renameat2 / link are wrapped so each publish primitive (and their
// absence) can be simulated. Checks that the final name never holds a partial
// file, that existing names are never replaced, and that no hidden temporary
// is left behind.
#include "file_utils.h"
#include "recover_output.h"
#include "signal_utils.h"

#include <sodium.h>

#include <cerrno>
#include <csignal>
#include <cstdarg>
#include <cstring>
#include <sys/stat.h>
#include <sys/wait.h>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <fcntl.h>
#include <unistd.h>

namespace {
enum class FakeMode { real, unsupported, race, race_eperm, eintr_once, fail_rofs };
FakeMode linkat_mode = FakeMode::unsupported;
FakeMode rename_mode = FakeMode::real;
FakeMode link_mode = FakeMode::real;
std::size_t expected_size = 0;
bool checked_before_publish = false;
bool bad_state_before_publish = false;
int failures = 0;

constexpr std::string_view kSecretNameTag = "SECRET_RECOVER_TAG";
bool watch_secret_name = false;
bool observed_secret_candidate_release = false;
bool found_unwiped_secret_name = false;

void expect(bool ok, const char* what) {
    if (!ok) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ++failures;
    }
}

std::string slurp(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), {}};
}

bool hasPublishTemp() {
    for (const auto& entry : fs::directory_iterator(".")) {
        if (entry.path().filename().string().starts_with(".jdvrif_publish_")) return true;
    }
    return false;
}

// The temporary must be complete and the final name still absent at the moment
// of publication.
void checkBeforePublish(const char* from, const char* to) {
    checked_before_publish = true;
    std::error_code ec;
    const bool racing = rename_mode == FakeMode::race || rename_mode == FakeMode::race_eperm;
    struct stat to_st {};
    const bool to_exists = (::lstat(to, &to_st) == 0);
    if (to_exists && !racing) bad_state_before_publish = true;
    if (fs::file_size(from, ec) != expected_size || ec) bad_state_before_publish = true;
}
} // namespace

extern "C" void __real__ZdlPvm(void* pointer, std::size_t size) noexcept;
extern "C" void __wrap__ZdlPvm(void* pointer, std::size_t size) noexcept {
    if (watch_secret_name && pointer != nullptr && size >= kSecretNameTag.size()) {
        if (size >= 255) observed_secret_candidate_release = true;
        const std::string_view view(static_cast<const char*>(pointer), size);
        if (view.find(kSecretNameTag) != std::string_view::npos) {
            found_unwiped_secret_name = true;
        }
    }
    __real__ZdlPvm(pointer, size);
}

extern "C" int __real_linkat(int, const char*, int, const char*, int);
extern "C" int __wrap_linkat(int olddirfd, const char* from, int newdirfd, const char* to, int flags) {
    if (linkat_mode == FakeMode::eintr_once) {
        linkat_mode = FakeMode::real;
        errno = EINTR;
        return -1;
    }
    if (linkat_mode == FakeMode::real) {
        return __real_linkat(olddirfd, from, newdirfd, to, flags);
    }
    errno = EPERM;  // e.g. a filesystem without hard links
    return -1;
}

extern "C" int __real_renameat2(int, const char*, int, const char*, unsigned);
extern "C" int __wrap_renameat2(int olddirfd, const char* from, int newdirfd, const char* to, unsigned flags) {
    checkBeforePublish(from, to);
    if (rename_mode == FakeMode::eintr_once) {
        rename_mode = FakeMode::real;
        errno = EINTR;
        return -1;
    }
    if (rename_mode == FakeMode::unsupported) {
        errno = EINVAL;
        return -1;
    }
    if (rename_mode == FakeMode::fail_rofs) {
        errno = EROFS;
        return -1;
    }
    if (rename_mode == FakeMode::race) {
        // Another process takes the name between the existence check and publish.
        std::ofstream(to, std::ios::binary) << "intruder";
    }
    if (rename_mode == FakeMode::race_eperm) {
        // As above, but the filesystem (FUSE, an LSM) reports the taken name
        // as EPERM rather than EEXIST.
        std::ofstream(to, std::ios::binary) << "intruder";
        errno = EPERM;
        return -1;
    }
    return __real_renameat2(olddirfd, from, newdirfd, to, flags);
}

// Interrupt the exclusive create of the final name, with SIGINT pending, as a
// Ctrl+C during a slow open(2) would.
bool interrupt_final_open = false;

const char* tracked_excl_path = nullptr;
int tracked_excl_fd = -1;
bool fail_fsync_on_tracked_fd = false;
bool replace_before_fsync_fail = false;
bool fail_close_on_tracked_fd = false;
bool fail_opath_pin_emfile = false;
bool fail_all_opath_pin_emfile = false;
bool observed_opath_emfile = false;
bool observed_fsync_fault = false;
bool observed_close_fault = false;

extern "C" int __real_open(const char*, int, ...);
extern "C" int __wrap_open(const char* path, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT) != 0 || (flags & O_TMPFILE) == O_TMPFILE) {
        va_list args;
        va_start(args, flags);
        mode = static_cast<mode_t>(va_arg(args, int));
        va_end(args);
    }
    if ((fail_all_opath_pin_emfile || (fail_opath_pin_emfile && tracked_excl_fd >= 0)) &&
        (flags & O_PATH) != 0 && (flags & O_DIRECTORY) == 0) {
        observed_opath_emfile = true;
        errno = EMFILE;
        return -1;
    }
    if (interrupt_final_open && (flags & O_EXCL) != 0 && std::strcmp(path, "interrupted") == 0) {
        std::raise(SIGINT);
        errno = EINTR;
        return -1;
    }
    const int fd = __real_open(path, flags, mode);
    if (fd >= 0 && tracked_excl_path != nullptr && (flags & O_EXCL) != 0 &&
        std::strcmp(path, tracked_excl_path) == 0) {
        tracked_excl_fd = fd;
    }
    return fd;
}

extern "C" int __real_openat(int, const char*, int, ...);
extern "C" int __wrap_openat(int dirfd, const char* path, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT) != 0 || (flags & O_TMPFILE) == O_TMPFILE) {
        va_list args;
        va_start(args, flags);
        mode = static_cast<mode_t>(va_arg(args, int));
        va_end(args);
    }
    if ((fail_all_opath_pin_emfile || (fail_opath_pin_emfile && tracked_excl_fd >= 0)) &&
        (flags & O_PATH) != 0 && (flags & O_DIRECTORY) == 0) {
        observed_opath_emfile = true;
        errno = EMFILE;
        return -1;
    }
    return __real_openat(dirfd, path, flags, mode);
}

extern "C" int __real_fsync(int);
extern "C" int __wrap_fsync(int fd) {
    if (tracked_excl_fd >= 0 && fd == tracked_excl_fd && fail_fsync_on_tracked_fd) {
        fail_fsync_on_tracked_fd = false;
        observed_fsync_fault = true;
        if (replace_before_fsync_fail && tracked_excl_path != nullptr) {
            replace_before_fsync_fail = false;
            const std::string moved = std::string(tracked_excl_path) + ".moved";
            std::error_code ec;
            fs::rename(tracked_excl_path, moved, ec);
            std::ofstream(tracked_excl_path, std::ios::binary) << "UNRELATED_BYSTANDER";
        }
        errno = EIO;
        return -1;
    }
    return __real_fsync(fd);
}

extern "C" int __real_close(int);
extern "C" int __wrap_close(int fd) {
    if (tracked_excl_fd >= 0 && fd == tracked_excl_fd) {
        tracked_excl_fd = -1;
        const int rc = __real_close(fd);
        if (fail_close_on_tracked_fd) {
            fail_close_on_tracked_fd = false;
            observed_close_fault = true;
            errno = EIO;
            return -1;
        }
        return rc;
    }
    return __real_close(fd);
}

extern "C" int __real_link(const char*, const char*);
extern "C" int __wrap_link(const char* from, const char* to) {
    if (link_mode == FakeMode::eintr_once) {
        link_mode = FakeMode::real;
        errno = EINTR;
        return -1;
    }
    if (link_mode == FakeMode::unsupported) {
        errno = EPERM;
        return -1;
    }
    return __real_link(from, to);
}

namespace {
void stage(StagingFile& staged, const std::string& content) {
    OutputFile out(staged, 4096);
    out.write(std::span<const Byte>(reinterpret_cast<const Byte*>(content.data()), content.size()), "write");
    out.close("close", true);
    expected_size = content.size();
}

void runPublish(const char* label, FakeMode rename, FakeMode link, bool expect_checked) {
    rename_mode = rename;
    link_mode = link;
    checked_before_publish = false;
    bad_state_before_publish = false;
    const fs::path out = std::string("out_") + label;
    const std::string content(70'000, label[0]);

    StagingFile staged({}, "test");
    stage(staged, content);
    const bool ok = tryCommitStagingFileNoReplaceBareName(staged, out.c_str(), "commit");
    expect(ok, label);
    expect(slurp(out) == content, label);
    expect(!hasPublishTemp(), label);
    expect(checked_before_publish == expect_checked && !bad_state_before_publish, label);
}
} // namespace

int main() {
    if (sodium_init() < 0) return 1;

    runPublish("rename_noreplace", FakeMode::real, FakeMode::real, true);
    runPublish("rename_eintr_retry", FakeMode::eintr_once, FakeMode::real, true);
    runPublish("link_fallback", FakeMode::unsupported, FakeMode::real, true);
    runPublish("link_eintr_retry", FakeMode::unsupported, FakeMode::eintr_once, true);
    runPublish("direct_last_resort", FakeMode::unsupported, FakeMode::unsupported, true);

    // Primary linkat(2) path retries a non-cancelling EINTR too.
    {
        StagingFile staged({}, "test");
        stage(staged, std::string(5000, 'l'));
        linkat_mode = FakeMode::eintr_once;
        checked_before_publish = false;
        const bool ok = tryCommitStagingFileNoReplaceBareName(staged, "out_linkat_eintr", "commit");
        linkat_mode = FakeMode::unsupported;
        expect(ok, "linkat EINTR retry: commits");
        expect(slurp("out_linkat_eintr") == std::string(5000, 'l'), "linkat EINTR retry: content");
        expect(!hasPublishTemp(), "linkat EINTR retry: no temp");
    }

    // An existing destination is never touched, and nothing is copied.
    {
        rename_mode = FakeMode::real;
        checked_before_publish = false;
        std::ofstream("taken", std::ios::binary) << "keep";
        StagingFile staged({}, "test");
        stage(staged, std::string(5000, 'x'));
        expect(!tryCommitStagingFileNoReplaceBareName(staged, "taken", "commit"), "taken: returns false");
        expect(slurp("taken") == "keep", "taken: unchanged");
        expect(!checked_before_publish, "taken: no copy attempted");
        expect(!hasPublishTemp(), "taken: no temp left");
    }

    // The name is taken after the check but before the rename.
    {
        rename_mode = FakeMode::race;
        StagingFile staged({}, "test");
        stage(staged, std::string(5000, 'y'));
        expect(!tryCommitStagingFileNoReplaceBareName(staged, "raced", "commit"), "race: returns false");
        expect(slurp("raced") == "intruder", "race: intruder not replaced");
        expect(!hasPublishTemp(), "race: no temp left");
    }

    // Same race, reported as EPERM: still "name taken", not a write error.
    {
        rename_mode = FakeMode::race_eperm;
        StagingFile staged({}, "test");
        stage(staged, std::string(5000, 'z'));
        bool taken = false;
        try {
            taken = !tryCommitStagingFileNoReplaceBareName(staged, "raced_eperm", "commit");
        } catch (const std::exception&) {
        }
        expect(taken, "EPERM race: returns false instead of throwing");
        expect(slurp("raced_eperm") == "intruder", "EPERM race: intruder not replaced");
        expect(!hasPublishTemp(), "EPERM race: no temp left");
    }

    // Cancelled while creating the final name on the last-resort path: the
    // cancellation must come out as itself, not as a create error or "taken".
    {
        const pid_t child = fork();
        if (child == 0) {
            installProcessSignalHandlers();
            rename_mode = FakeMode::unsupported;
            link_mode = FakeMode::unsupported;
            StagingFile staged({}, "test");
            stage(staged, std::string(5000, 'c'));
            interrupt_final_open = true;
            try {
                (void)tryCommitStagingFileNoReplaceBareName(staged, "interrupted", "commit");
            } catch (const SignalCancellation& cancellation) {
                std::_Exit(cancellation.signalNumber() == SIGINT ? 0 : 3);
            } catch (...) {
                std::_Exit(4);
            }
            std::_Exit(5);
        }
        int status = 0;
        waitpid(child, &status, 0);
        expect(WIFEXITED(status) && WEXITSTATUS(status) == 0,
               "cancelled final create: SignalCancellation propagates");
        expect(!fs::exists("interrupted"), "cancelled final create: nothing published");
        expect(!hasPublishTemp(), "cancelled final create: no temp left");
    }

    // commitRecoveredOutput: multi-dot disambiguation, 255-byte truncation, and
    // zeroing of candidate filename buffers when commit fails before publishing.
    {
        rename_mode = FakeMode::real;
        link_mode = FakeMode::real;
        linkat_mode = FakeMode::real;
        std::ofstream("archive.tar.gz", std::ios::binary) << "existing";
        StagingFile staged({}, "test");
        stage(staged, "recovered-body");
        const fs::path committed = commitRecoveredOutput(staged, "archive.tar.gz");
        expect(committed == fs::path("archive.tar_1.gz"), "recover commit: multi-dot collision");
        expect(slurp(committed) == "recovered-body", "recover commit: multi-dot content");

        const std::string max_name = std::string(251, 'a') + ".txt";
        std::ofstream(max_name, std::ios::binary) << "existing";
        StagingFile staged_long({}, "test");
        stage(staged_long, "long-body");
        const fs::path long_committed = commitRecoveredOutput(staged_long, max_name);
        const std::string long_str = long_committed.string();
        expect(long_str.size() <= 255 && long_str.ends_with("_1.txt"), "recover commit: 255-byte cap");
        expect(slurp(long_committed) == "long-body", "recover commit: 255-byte content");

        const std::string secret_name = std::string(kSecretNameTag) + ".txt";
        std::ofstream(secret_name, std::ios::binary) << "existing";
        StagingFile staged_fail({}, "test");
        stage(staged_fail, "secret-body");
        linkat_mode = FakeMode::unsupported;
        rename_mode = FakeMode::fail_rofs;
        observed_secret_candidate_release = false;
        found_unwiped_secret_name = false;
        bool threw = false;
        watch_secret_name = true;
        try {
            (void)commitRecoveredOutput(staged_fail, secret_name);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        watch_secret_name = false;
        expect(threw, "recover commit failure: propagates error");
        expect(observed_secret_candidate_release, "recover commit failure: observed candidate buffer release");
        expect(!found_unwiped_secret_name, "recover commit failure: wiped secret filename bytes before free");
        expect(!hasPublishTemp(), "recover commit failure: no temp left");
    }

    // Direct-copy fallback (retain_identity = false): fsync(2) and close(2)
    // failures must unlink the newly created plaintext file, while never
    // deleting an unrelated file placed at the pathname before cleanup.
    {
        linkat_mode = FakeMode::unsupported;
        rename_mode = FakeMode::unsupported;
        link_mode = FakeMode::unsupported;

        // 1. commitRecoveredOutput (tryCommitStagingFileNoReplaceBareName) + fsync EIO.
        {
            StagingFile staged({}, "test");
            stage(staged, "SENSITIVE_RECOVERED_PLAINTEXT_FSYNC");
            tracked_excl_path = "direct_recover_fsync_fail.txt";
            tracked_excl_fd = -1;
            fail_fsync_on_tracked_fd = true;
            observed_fsync_fault = false;
            bool threw = false;
            try {
                (void)commitRecoveredOutput(staged, tracked_excl_path);
            } catch (const std::runtime_error&) {
                threw = true;
            }
            tracked_excl_path = nullptr;
            tracked_excl_fd = -1;
            expect(threw && observed_fsync_fault, "direct-copy recover fsync EIO: throws");
            expect(!fs::exists("direct_recover_fsync_fail.txt"),
                   "direct-copy recover fsync EIO: plaintext file removed");
            expect(!hasPublishTemp(), "direct-copy recover fsync EIO: no temp left");
        }

        // 2. tryCommitStagingFileNoReplaceBareName + fsync EIO.
        {
            StagingFile staged({}, "test");
            stage(staged, "SENSITIVE_COMMIT_PLAINTEXT_FSYNC");
            tracked_excl_path = "direct_commit_fsync_fail.txt";
            tracked_excl_fd = -1;
            fail_fsync_on_tracked_fd = true;
            observed_fsync_fault = false;
            bool threw = false;
            try {
                (void)tryCommitStagingFileNoReplaceBareName(staged, tracked_excl_path, "commit");
            } catch (const std::runtime_error&) {
                threw = true;
            }
            tracked_excl_path = nullptr;
            tracked_excl_fd = -1;
            expect(threw && observed_fsync_fault, "direct-copy commit fsync EIO: throws");
            expect(!fs::exists("direct_commit_fsync_fail.txt"),
                   "direct-copy commit fsync EIO: plaintext file removed");
            expect(!hasPublishTemp(), "direct-copy commit fsync EIO: no temp left");
        }

        // 3. commitRecoveredOutput + close(2) EIO after fsync succeeds (relies
        //    on the temporary pinned O_PATH inode descriptor).
        {
            StagingFile staged({}, "test");
            stage(staged, "SENSITIVE_RECOVERED_PLAINTEXT_CLOSE");
            tracked_excl_path = "direct_recover_close_fail.txt";
            tracked_excl_fd = -1;
            fail_close_on_tracked_fd = true;
            observed_close_fault = false;
            bool threw = false;
            try {
                (void)commitRecoveredOutput(staged, tracked_excl_path);
            } catch (const std::runtime_error&) {
                threw = true;
            }
            tracked_excl_path = nullptr;
            tracked_excl_fd = -1;
            expect(threw && observed_close_fault, "direct-copy recover close EIO: throws");
            expect(!fs::exists("direct_recover_close_fail.txt"),
                   "direct-copy recover close EIO: plaintext file removed via pinned inode");
            expect(!hasPublishTemp(), "direct-copy recover close EIO: no temp left");
        }

        // 4. commitRecoveredOutput + fsync EIO while O_PATH pinning fails with EMFILE.
        {
            StagingFile staged({}, "test");
            stage(staged, "SENSITIVE_RECOVERED_PLAINTEXT_EMFILE");
            tracked_excl_path = "direct_recover_emfile_fsync_fail.txt";
            tracked_excl_fd = -1;
            fail_opath_pin_emfile = true;
            observed_opath_emfile = false;
            fail_fsync_on_tracked_fd = true;
            observed_fsync_fault = false;
            bool threw = false;
            try {
                (void)commitRecoveredOutput(staged, tracked_excl_path);
            } catch (const std::runtime_error&) {
                threw = true;
            }
            fail_opath_pin_emfile = false;
            tracked_excl_path = nullptr;
            tracked_excl_fd = -1;
            expect(threw && observed_opath_emfile && observed_fsync_fault,
                   "direct-copy EMFILE fsync EIO: throws after EMFILE pin refusal");
            expect(!fs::exists("direct_recover_emfile_fsync_fail.txt"),
                   "direct-copy EMFILE fsync EIO: plaintext file still removed via open fd");
            expect(!hasPublishTemp(), "direct-copy EMFILE fsync EIO: no temp left");
        }

        // 5. Replacement bystander at destination pathname before fsync EIO is preserved.
        {
            StagingFile staged({}, "test");
            stage(staged, "SENSITIVE_MOVED_PLAINTEXT");
            tracked_excl_path = "direct_recover_replaced.txt";
            tracked_excl_fd = -1;
            fail_fsync_on_tracked_fd = true;
            replace_before_fsync_fail = true;
            observed_fsync_fault = false;
            bool threw = false;
            try {
                (void)commitRecoveredOutput(staged, tracked_excl_path);
            } catch (const std::runtime_error&) {
                threw = true;
            }
            replace_before_fsync_fail = false;
            tracked_excl_path = nullptr;
            tracked_excl_fd = -1;
            expect(threw && observed_fsync_fault, "direct-copy replaced fsync EIO: throws");
            expect(slurp("direct_recover_replaced.txt") == "UNRELATED_BYSTANDER",
                   "direct-copy replaced fsync EIO: unrelated bystander preserved");
            expect(slurp("direct_recover_replaced.txt.moved") == "SENSITIVE_MOVED_PLAINTEXT",
                   "direct-copy replaced fsync EIO: moved file untouched");
            expect(!hasPublishTemp(), "direct-copy replaced fsync EIO: no temp left");
        }
    }

    // Temp-copy fallback under link(2) when O_PATH pinning fails (EMFILE):
    // copyStagingFileToNewEntryInDir must throw while fd is still open so the
    // hidden .jdvrif_publish_*.tmp plaintext file is removed rather than leaked.
    {
        linkat_mode = FakeMode::unsupported;
        rename_mode = FakeMode::unsupported;
        link_mode = FakeMode::real;
        StagingFile staged({}, "test");
        stage(staged, "SENSITIVE_TEMP_PIN_EMFILE_PLAINTEXT");
        fail_all_opath_pin_emfile = true;
        observed_opath_emfile = false;
        bool threw = false;
        try {
            (void)commitRecoveredOutput(staged, "temp_pin_emfile_out.txt");
        } catch (const std::runtime_error&) {
            threw = true;
        }
        fail_all_opath_pin_emfile = false;
        expect(threw && observed_opath_emfile,
               "temp-copy pin EMFILE under link fallback: throws");
        expect(!fs::exists("temp_pin_emfile_out.txt"),
               "temp-copy pin EMFILE under link fallback: destination not published");
        expect(!hasPublishTemp(),
               "temp-copy pin EMFILE under link fallback: no hidden .jdvrif_publish_*.tmp left behind");
    }

    if (failures != 0) return 1;
    std::puts("staging copy fallback publishes atomically without replacement");
    return 0;
}
