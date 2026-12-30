#include "file_utils.h"
#include "signal_utils.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <limits>
#include <optional>
#include <ranges>
#include <stdexcept>
#include <system_error>
#include <utility>

#include <fcntl.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <unistd.h>

static_assert(sizeof(void*) == 8 && sizeof(std::size_t) == 8 && sizeof(off_t) >= 8,
              "jdvrif supports 64-bit targets only.");

namespace {
constexpr std::size_t MINIMUM_IMAGE_SIZE = 134;
constexpr std::size_t MAX_IMAGE_SIZE = 8 * 1024 * 1024;
constexpr const char* OUTPUT_CREATE_ERROR =
    "Write Error: Unable to create output file. Make sure you have WRITE permissions for this location.";
constexpr const char* STAGING_CREATE_ERROR =
    "Write Error: Unable to create a private staging file. Make sure you have WRITE permissions for this location.";

[[nodiscard]] bool isValidFilenameChar(unsigned char c) noexcept {
    constexpr std::string_view REJECTED = R"(/\:*?"<>|)";
    return c >= 0x20 && c != 0x7F && !REJECTED.contains(static_cast<char>(c));
}

// Unicode 17.0.0 Default_Ignorable_Code_Point + non-ASCII White_Space + C1 controls.
[[nodiscard]] bool isUnsafeCodePoint(char32_t cp) noexcept {
    return (cp >= 0x80 && cp <= 0x9F) || cp == 0x00A0 || cp == 0x00AD || cp == 0x034F || cp == 0x061C ||
           (cp >= 0x115F && cp <= 0x1160) || cp == 0x1680 || (cp >= 0x17B4 && cp <= 0x17B5) ||
           (cp >= 0x180B && cp <= 0x180F) || (cp >= 0x2000 && cp <= 0x200F) ||
           (cp >= 0x2028 && cp <= 0x202F) || (cp >= 0x205F && cp <= 0x206F) ||
           cp == 0x3000 || cp == 0x3164 || (cp >= 0xFE00 && cp <= 0xFE0F) || cp == 0xFEFF || cp == 0xFFA0 ||
           (cp >= 0xFFF0 && cp <= 0xFFF8) || (cp >= 0x1BCA0 && cp <= 0x1BCA3) ||
           (cp >= 0x1D173 && cp <= 0x1D17A) || (cp >= 0xE0000 && cp <= 0xE0FFF);
}

[[nodiscard]] bool hasSafeUnicode(std::string_view name) noexcept {
    for (std::size_t i = 0; i < name.size();) {
        const auto lead = static_cast<unsigned char>(name[i]);
        if (lead < 0x80) { ++i; continue; }
        std::size_t len = 0;
        char32_t cp = 0, min_cp = 0;
        if ((lead & 0xE0) == 0xC0)      { len = 2; cp = lead & 0x1Fu; min_cp = 0x80; }
        else if ((lead & 0xF0) == 0xE0) { len = 3; cp = lead & 0x0Fu; min_cp = 0x800; }
        else if ((lead & 0xF8) == 0xF0) { len = 4; cp = lead & 0x07u; min_cp = 0x10000; }
        else return false;

        if (name.size() - i < len) return false;
        for (std::size_t k = 1; k < len; ++k) {
            const auto next = static_cast<unsigned char>(name[i + k]);
            if ((next & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (next & 0x3Fu);
        }
        if (cp < min_cp || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF) || isUnsafeCodePoint(cp)) return false;
        i += len;
    }
    return true;
}

[[nodiscard]] std::string escapeForDisplay(std::string_view text) {
    const bool printable = std::ranges::all_of(text, [](char ch) static noexcept {
        const auto c = static_cast<unsigned char>(ch);
        return c >= 0x20 && c != 0x7F;
    });
    if (printable && hasSafeUnicode(text)) return std::string(text);

    static constexpr char HEX[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(text.size() * 4);
    for (const char ch : text) {
        const auto c = static_cast<unsigned char>(ch);
        if (c >= 0x20 && c < 0x7F) {
            out.push_back(ch);
        } else {
            const char esc[4]{'\\', 'x', HEX[c >> 4], HEX[c & 0x0F]};
            out.append(esc, 4);
        }
    }
    return out;
}

[[nodiscard]] std::string randomPathToken(std::size_t token_hex_chars) {
    static constexpr char HEX[] = "0123456789abcdef";
    constexpr std::size_t MAX_TOKEN_BYTES = 32;
    const std::size_t byte_count = (token_hex_chars + 1) / 2;
    if (byte_count > MAX_TOKEN_BYTES) {
        throw std::out_of_range(strCat("randomPathToken: token exceeds maximum of ", MAX_TOKEN_BYTES * 2, " hex characters"));
    }
    std::array<Byte, MAX_TOKEN_BYTES> raw;
    randombytes_buf(raw.data(), byte_count);
    std::string token(token_hex_chars, '\0');
    for (std::size_t i = 0; i < token_hex_chars; ++i) {
        token[i] = HEX[(i & 1U) == 0 ? (raw[i >> 1U] >> 4) : (raw[i >> 1U] & 0x0F)];
    }
    return token;
}

class UniqueFd {
public:
    UniqueFd() = default;
    explicit UniqueFd(int fd) noexcept : fd_(fd) {}
    ~UniqueFd() noexcept { reset(); }
    UniqueFd(UniqueFd&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
    UniqueFd& operator=(UniqueFd&& other) noexcept {
        if (this != &other) { reset(); fd_ = std::exchange(other.fd_, -1); }
        return *this;
    }
    UniqueFd(const UniqueFd&) = delete;
    UniqueFd& operator=(const UniqueFd&) = delete;

    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] explicit operator bool() const noexcept { return fd_ >= 0; }
    [[nodiscard]] int release() noexcept { return std::exchange(fd_, -1); }
    void reset(int next_fd = -1) noexcept {
        if (fd_ >= 0) (void)::close(fd_);
        fd_ = next_fd;
    }

private:
    int fd_ = -1;
};

template<class Call>
[[nodiscard]] int retryOnInterrupt(Call call) {
    while (true) {
        const int result = call();
        if (result >= 0 || errno != EINTR) return result;
        throwIfSignalCancellationRequested();
    }
}

template<class Call>
[[nodiscard]] int boundedRetryNoThrow(Call call) noexcept {
    int rc = -1;
    for (int attempt = 0; attempt < 4; ++attempt) {
        rc = call();
        if (rc >= 0 || errno != EINTR) return rc;
    }
    return rc;
}

void unlinkIfSameRegularInodeNoThrow(int dir_fd, const char* entry_name, dev_t dev, ino_t ino) noexcept {
    if (dir_fd < 0 || entry_name == nullptr || entry_name[0] == '\0') return;
    struct stat st {};
    if (boundedRetryNoThrow([&] { return ::fstatat(dir_fd, entry_name, &st, AT_SYMLINK_NOFOLLOW); }) != 0) return;
    if (!S_ISREG(st.st_mode) || st.st_dev != dev || st.st_ino != ino) return;
    (void)boundedRetryNoThrow([&] { return ::unlinkat(dir_fd, entry_name, 0); });
}

[[nodiscard]] bool pathEntryExistsInDir(int dir_fd, const char* entry_name, std::string_view error_message) {
    struct stat st {};
    if (::fstatat(dir_fd, entry_name, &st, AT_SYMLINK_NOFOLLOW) == 0) return true;
    if (errno == ENOENT || errno == ENOTDIR) return false;
    throwError(strCat(error_message, ": ", std::error_code(errno, std::generic_category()).message()));
}

[[nodiscard]] bool isNameTaken(int err, int dir_fd, const char* entry_name, std::string_view error_message) {
    if (err == EEXIST) return true;
    return (err == EACCES || err == EPERM) && pathEntryExistsInDir(dir_fd, entry_name, error_message);
}

[[nodiscard]] bool isProcfsUnavailableErrno(int err) noexcept {
    return err == ENOENT || err == ENOTDIR || err == EACCES;
}

[[nodiscard]] bool finishValidatedRegularFd(int fd) noexcept {
    struct stat st {};
    const int flags = ::fcntl(fd, F_GETFL);
    return ::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && flags >= 0 &&
           ::fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) == 0;
}

// Open with O_NONBLOCK | O_NOCTTY before fstat() so FIFOs never block and tty
// paths never become the controlling terminal, then clear O_NONBLOCK.
[[nodiscard]] int openRegularFileFdForValidatedRead(const fs::path& path) {
    const auto throwNotRegular = [&] {
        throwError(strCat("Error: File \"", displaySafePath(path), "\" not found or not a regular file."));
    };
    const auto throwOpenFail = [&] {
        throwError(strCat("Failed to open file: ", displaySafePath(path)));
    };
    const int fd = retryOnInterrupt([&] {
        return ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
    });
    if (fd < 0) {
        if (errno == ENOENT || errno == ENOTDIR || errno == ELOOP ||
            errno == EISDIR || errno == ENXIO || errno == EOPNOTSUPP) {
            throwNotRegular();
        }
        throwOpenFail();
    }
    struct stat st {};
    if (::fstat(fd, &st) != 0) { ::close(fd); throwOpenFail(); }
    if (!S_ISREG(st.st_mode))  { ::close(fd); throwNotRegular(); }
    const int flags = ::fcntl(fd, F_GETFL);
    if (flags < 0 || ::fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) != 0) { ::close(fd); throwOpenFail(); }
    return fd;
}

[[nodiscard]] int openStagedReadFdOrThrow(const StagingFile& staged, std::string_view error_message) {
    const int fd = retryOnInterrupt([&] {
        return ::open(staged.path().c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
    });
    if (fd >= 0) {
        if (!finishValidatedRegularFd(fd)) { ::close(fd); throwError(error_message); }
        return fd;
    }
    if (!isProcfsUnavailableErrno(errno)) throwError(error_message);

    const int dup_fd = ::fcntl(staged.fd(), F_DUPFD_CLOEXEC, 0);
    throwIf(dup_fd < 0, error_message);
    struct stat st {};
    if (::fstat(dup_fd, &st) != 0 || !S_ISREG(st.st_mode) || ::lseek(dup_fd, 0, SEEK_SET) != 0) {
        ::close(dup_fd);
        throwError(error_message);
    }
    return dup_fd;
}

[[nodiscard]] std::size_t fdSize(int fd, std::string_view error_message) {
    struct stat st {};
    throwIf(::fstat(fd, &st) != 0 || st.st_size < 0, error_message);
    return static_cast<std::size_t>(st.st_size);
}

void requireOffTRange(std::size_t offset, std::size_t length, std::string_view error_message) {
    constexpr auto MAX_OFF = static_cast<std::size_t>(std::numeric_limits<off_t>::max());
    throwIf(offset > MAX_OFF || length > MAX_OFF - offset, error_message);
}

template<class WriteOp>
void writeLoop(std::span<const Byte> bytes, std::string_view error_message, WriteOp&& op) {
    const Byte* data = bytes.data();
    std::size_t left = bytes.size();
    while (left > 0) {
        throwIfSignalCancellationRequested();
        const ssize_t got = op(data, left);
        if (got < 0) {
            if (errno == EINTR) continue;
            throwError(error_message);
        }
        throwIf(got == 0, error_message);
        data += got;
        left -= static_cast<std::size_t>(got);
    }
}

void closeFdOrThrow(int& fd, std::string_view error_message, bool durable) {
    if (durable) {
        int rc = -1;
        try { rc = retryOnInterrupt([&] { return ::fsync(fd); }); }
        catch (...) { ::close(std::exchange(fd, -1)); throw; }
        if (rc != 0) { ::close(std::exchange(fd, -1)); throwError(error_message); }
    }
    if (::close(std::exchange(fd, -1)) != 0) {
        if (errno == EINTR) {
            throwIfSignalCancellationRequested();
            return;
        }
        throwError(error_message);
    }
}

[[nodiscard]] int openUnlinkedNamedStagingFdOrThrow(const fs::path& parent_dir, std::string_view tag) {
    const std::string prefix = strCat(".jdvrif_", tag, "_");
    UniqueFd dir_fd(retryOnInterrupt([&] {
        return ::open(parent_dir.empty() ? "." : parent_dir.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
    }));
    throwIf(!dir_fd, STAGING_CREATE_ERROR);

    for (std::size_t attempt = 0; attempt < 1024; ++attempt) {
        const std::string name = randomCandidatePath({}, prefix, ".tmp").native();
        const int fd = retryOnInterrupt([&] {
            return ::openat(dir_fd.get(), name.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        });
        if (fd < 0) {
            if (errno == EEXIST) continue;
            throwError(STAGING_CREATE_ERROR);
        }
        struct stat created_st {}, cur_st {};
        const bool detached =
            ::fstat(fd, &created_st) == 0 && S_ISREG(created_st.st_mode) &&
            boundedRetryNoThrow([&] { return ::fstatat(dir_fd.get(), name.c_str(), &cur_st, AT_SYMLINK_NOFOLLOW); }) == 0 &&
            S_ISREG(cur_st.st_mode) && cur_st.st_dev == created_st.st_dev && cur_st.st_ino == created_st.st_ino &&
            ::unlinkat(dir_fd.get(), name.c_str(), 0) == 0;
        if (!detached) { (void)::close(fd); throwError(STAGING_CREATE_ERROR); }
        return fd;
    }
    throwError(STAGING_CREATE_ERROR);
}

void syncParentDirectoryCstrNoThrow(const char* dir_cstr) noexcept {
    const int fd = ::open(dir_cstr, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return;
    while (::fsync(fd) != 0 && errno == EINTR && pendingSignalCancellation() == 0) {}
    (void)::close(fd);
}

struct PinnedInode {
    UniqueFd fd;
    dev_t dev{};
    ino_t ino{};
    explicit operator bool() const noexcept { return static_cast<bool>(fd); }
};

[[nodiscard]] PinnedInode makePinnedInodeNoThrow(UniqueFd candidate) noexcept {
    struct stat st {};
    if (!candidate || ::fstat(candidate.get(), &st) != 0 || !S_ISREG(st.st_mode)) return {};
    return {std::move(candidate), st.st_dev, st.st_ino};
}

[[nodiscard]] UniqueFd tryPinOpenFdViaProcNoThrow(int source_fd) noexcept {
    if (source_fd < 0) return {};
    std::array<char, 64> proc_path{};
    const int n = std::snprintf(proc_path.data(), proc_path.size(), "/proc/self/fd/%d", source_fd);
    if (n <= 0 || static_cast<std::size_t>(n) >= proc_path.size()) return {};
    const int fd = boundedRetryNoThrow([&] { return ::open(proc_path.data(), O_PATH | O_CLOEXEC); });
    return fd >= 0 ? UniqueFd(fd) : UniqueFd{};
}

[[nodiscard]] UniqueFd tryPinCreatedFileNoThrow(
    int open_fd, int dir_fd, const char* entry_name, const struct stat& created_st) noexcept {
    if (UniqueFd via_proc = tryPinOpenFdViaProcNoThrow(open_fd)) return via_proc;
    if (dir_fd < 0 || entry_name == nullptr || entry_name[0] == '\0') return {};
    const int fd = boundedRetryNoThrow([&] {
        return ::openat(dir_fd, entry_name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    });
    if (fd < 0) return {};
    UniqueFd candidate(fd);
    struct stat pin_st {};
    if (::fstat(candidate.get(), &pin_st) == 0 && S_ISREG(pin_st.st_mode) &&
        pin_st.st_dev == created_st.st_dev && pin_st.st_ino == created_st.st_ino) {
        return candidate;
    }
    return {};
}

struct CreatedEntry { bool created = false; PinnedInode pinned{}; };

[[nodiscard]] CreatedEntry copyStagingFileToNewEntryInDir(
    const StagingFile& staged,
    const char* create_path_cstr,
    int dir_fd,
    const char* entry_name_cstr,
    bool retain_identity,
    std::string_view error_message) {
    const std::size_t staged_size = staged.size(error_message);
    int fd = retryOnInterrupt([&] {
        return ::open(create_path_cstr, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    });
    if (fd < 0) {
        if (isNameTaken(errno, dir_fd, entry_name_cstr, error_message)) return {.created = false};
        throwError(strCat(error_message, ": unable to create output file"));
    }

    struct stat created_st {};
    const bool have_st = (::fstat(fd, &created_st) == 0 && S_ISREG(created_st.st_mode));
    PinnedInode pinned{};
    try {
        throwIf(!have_st, error_message);
        throwIfSignalCancellationRequested();
        sendFileRangeToFd(fd, staged.fd(), 0, staged_size, error_message);
        pinned = makePinnedInodeNoThrow(tryPinCreatedFileNoThrow(fd, dir_fd, entry_name_cstr, created_st));
        if (pinned && (pinned.dev != created_st.st_dev || pinned.ino != created_st.st_ino)) pinned = {};
        throwIf(retain_identity && !pinned, error_message);
        throwIf(retryOnInterrupt([&] { return ::fsync(fd); }) != 0, error_message);
        closeFdOrThrow(fd, error_message, /*durable=*/false);
    } catch (...) {
        if (have_st && (fd >= 0 || pinned)) {
            unlinkIfSameRegularInodeNoThrow(dir_fd, entry_name_cstr, created_st.st_dev, created_st.st_ino);
        }
        if (fd >= 0) (void)::close(fd);
        throw;
    }
    if (!retain_identity) pinned = {};
    return {.created = true, .pinned = std::move(pinned)};
}

struct TempCopy { fs::path full_path; std::string entry_name; PinnedInode pinned{}; };

void cleanupTempNoThrow(int dir_fd, const TempCopy& temp) noexcept {
    if (temp.pinned) unlinkIfSameRegularInodeNoThrow(dir_fd, temp.entry_name.c_str(), temp.pinned.dev, temp.pinned.ino);
}

enum class PublishOutcome { published, name_taken, unsupported };

[[nodiscard]] PublishOutcome publishTempInDirNoReplace(
    int dir_fd, const TempCopy& temp, const char* output_path_cstr, const char* output_entry_cstr,
    std::string_view error_message) {
    if (retryOnInterrupt([&] {
            return ::renameat2(dir_fd, temp.entry_name.c_str(), dir_fd, output_entry_cstr, RENAME_NOREPLACE);
        }) == 0) {
        return PublishOutcome::published;
    }
    const int r_err = errno;
    if (isNameTaken(r_err, dir_fd, output_entry_cstr, error_message)) return PublishOutcome::name_taken;
    if (r_err != EINVAL && r_err != ENOSYS && r_err != EOPNOTSUPP) throwError(error_message);

    if (retryOnInterrupt([&] { return ::link(temp.full_path.c_str(), output_path_cstr); }) == 0) {
        cleanupTempNoThrow(dir_fd, temp);
        return PublishOutcome::published;
    }
    const int l_err = errno;
    if (isNameTaken(l_err, dir_fd, output_entry_cstr, error_message)) return PublishOutcome::name_taken;
    if (l_err == EPERM || l_err == EOPNOTSUPP || l_err == ENOSYS || l_err == EMLINK) {
        return PublishOutcome::unsupported;
    }
    throwError(error_message);
}

[[nodiscard]] std::optional<PinnedInode> copyStagingFileInDirNoReplace(
    const StagingFile& staged, const fs::path& parent_dir, int dir_fd,
    const char* output_path_cstr, const char* output_entry_cstr,
    bool retain_identity, std::string_view error_message) {
    if (pathEntryExistsInDir(dir_fd, output_entry_cstr, error_message)) return std::nullopt;
    {
        TempCopy temp;
        bool created_temp = false;
        for (std::size_t attempt = 0; attempt < 1024; ++attempt) {
            fs::path temp_path = randomCandidatePath(parent_dir, ".jdvrif_publish_", ".tmp");
            std::string entry_name = temp_path.filename().native();
            CreatedEntry entry = copyStagingFileToNewEntryInDir(
                staged, temp_path.c_str(), dir_fd, entry_name.c_str(), /*retain_identity=*/true, error_message);
            if (entry.created) {
                temp = {std::move(temp_path), std::move(entry_name), std::move(entry.pinned)};
                created_temp = true;
                break;
            }
        }
        if (!created_temp) throwError(strCat(error_message, ": unable to create temporary output file"));

        PublishOutcome outcome{};
        try {
            throwIfSignalCancellationRequested();
            struct stat now {};
            if (boundedRetryNoThrow([&] {
                    return ::fstatat(dir_fd, temp.entry_name.c_str(), &now, AT_SYMLINK_NOFOLLOW);
                }) != 0 || !S_ISREG(now.st_mode) || now.st_dev != temp.pinned.dev || now.st_ino != temp.pinned.ino) {
                throwError(error_message);
            }
            outcome = publishTempInDirNoReplace(dir_fd, temp, output_path_cstr, output_entry_cstr, error_message);
        } catch (...) {
            cleanupTempNoThrow(dir_fd, temp);
            throw;
        }
        if (outcome == PublishOutcome::published) return retain_identity ? std::move(temp.pinned) : PinnedInode{};
        cleanupTempNoThrow(dir_fd, temp);
        if (outcome == PublishOutcome::name_taken) return std::nullopt;
    }

    CreatedEntry direct = copyStagingFileToNewEntryInDir(
        staged, output_path_cstr, dir_fd, output_entry_cstr, retain_identity, error_message);
    return direct.created ? std::optional<PinnedInode>(std::move(direct.pinned)) : std::nullopt;
}

struct PinnedCommitResult { UniqueFd dir_fd; PinnedInode inode; };

[[nodiscard]] std::optional<PinnedCommitResult> commitStagingFileInDirImpl(
    const StagingFile& staged, bool can_link, const fs::path& parent_dir, const char* dir_cstr,
    const char* output_path_cstr, const char* output_entry_cstr,
    std::string_view error_message, bool retain_identity) {
    throwIfSignalCancellationRequested();
    UniqueFd dir_fd(retryOnInterrupt([&] { return ::open(dir_cstr, O_PATH | O_DIRECTORY | O_CLOEXEC); }));
    if (!dir_fd) throwError(strCat(error_message, ": unable to open output directory"));

    if (can_link) {
        PinnedInode pinned{};
        if (retain_identity) {
            UniqueFd pin_fd = tryPinOpenFdViaProcNoThrow(staged.fd());
            if (!pin_fd) {
                const int dup_fd = ::fcntl(staged.fd(), F_DUPFD_CLOEXEC, 0);
                if (dup_fd >= 0) pin_fd = UniqueFd(dup_fd);
            }
            pinned = makePinnedInodeNoThrow(std::move(pin_fd));
            if (!pinned) {
                if (pathEntryExistsInDir(dir_fd.get(), output_entry_cstr, error_message)) return std::nullopt;
                throwError(error_message);
            }
        }
        if (retryOnInterrupt([&] {
                return ::linkat(AT_FDCWD, staged.path().c_str(), dir_fd.get(), output_entry_cstr, AT_SYMLINK_FOLLOW);
            }) == 0) {
            syncParentDirectoryCstrNoThrow(dir_cstr);
            return PinnedCommitResult{std::move(dir_fd), std::move(pinned)};
        }
        if (isNameTaken(errno, dir_fd.get(), output_entry_cstr, error_message)) return std::nullopt;
    }

    auto copied = copyStagingFileInDirNoReplace(
        staged, parent_dir, dir_fd.get(), output_path_cstr, output_entry_cstr, retain_identity, error_message);
    if (!copied) return std::nullopt;
    syncParentDirectoryCstrNoThrow(dir_cstr);
    return PinnedCommitResult{std::move(dir_fd), std::move(*copied)};
}

[[nodiscard]] bool hasFileExtension(const fs::path& p, std::initializer_list<std::string_view> exts) {
    auto e = p.extension().string();
    std::ranges::transform(e, e.begin(), [](unsigned char c) static { return static_cast<char>(std::tolower(c)); });
    return std::ranges::any_of(exts, [&e](std::string_view ext) { return e == ext; });
}

void validateFilenameProperties(const fs::path& path, FileTypeCheck file_type) {
    const std::string name = path.empty() ? std::string{} : path.filename().string();
    throwIf(name.empty() || !std::ranges::all_of(name, isValidFilenameChar),
            "Invalid Input Error: Unsupported control or path-separator characters in filename arguments.");
    if (file_type == FileTypeCheck::cover_image ||
        file_type == FileTypeCheck::reddit_cover_image ||
        file_type == FileTypeCheck::twitter_cover_image) {
        throwIf(!hasFileExtension(path, {".jpg", ".jpeg", ".jfif"}),
                "File Type Error: Invalid image extension. Only expecting \".jpg\", \".jpeg\", \".jfif\".");
    } else if (file_type == FileTypeCheck::embedded_image) {
        throwIf(path.has_extension() && !hasFileExtension(path, {".jpg", ".jpeg", ".jfif", ".png"}),
                "File Type Error: Invalid image extension. Only expecting \".jpg\", \".jpeg\", \".jfif\", \".png\" or no extension.");
    }
}

void validateSizeAgainstType(std::size_t file_size, FileTypeCheck file_type) {
    throwIf(!file_size, "Error: File is empty.");
    std::size_t max_cover = 0;
    const char* cover_err = nullptr;
    switch (file_type) {
        case FileTypeCheck::cover_image:
            max_cover = MAX_IMAGE_SIZE;
            cover_err = "Image File Error: Cover image file exceeds maximum size limit.";
            break;
        case FileTypeCheck::reddit_cover_image:
            max_cover = REDDIT_UPLOAD_SIZE_LIMIT;
            cover_err = "Image File Size Error: Cover image exceeds Reddit's 20 MiB upload size limit.";
            break;
        case FileTypeCheck::twitter_cover_image:
            max_cover = TWITTER_UPLOAD_SIZE_LIMIT;
            cover_err = "Image File Size Error: Cover image exceeds X-Twitter's 5 MiB upload size limit.";
            break;
        default: break;
    }
    if (cover_err != nullptr) {
        throwIf(file_size < MINIMUM_IMAGE_SIZE, "File Error: Invalid image file size.");
        throwIf(file_size > max_cover, cover_err);
    }
    throwIf(file_size > MAX_FILE_SIZE, "Error: File exceeds program size limit.");
}
} // namespace

bool isSafeEmbeddedFilename(std::string_view name) noexcept {
    return !name.empty() &&
           std::ranges::all_of(name, isValidFilenameChar) &&
           name != "." && name != ".." &&
           name.front() != '.' && name.front() != '-' &&
           name.back() != ' ' && name.back() != '.' &&
           hasSafeUnicode(name);
}

bool hasSafeEmbeddedFilename(const fs::path& p) {
    return !p.empty() && isSafeEmbeddedFilename(p.filename().native());
}

std::string terminalSafeMessage(std::string_view message) {
    std::string out;
    out.reserve(message.size());
    for (std::size_t start = 0;;) {
        const std::size_t end = message.find('\n', start);
        out += escapeForDisplay(message.substr(start, end == std::string_view::npos ? end : end - start));
        if (end == std::string_view::npos) break;
        out.push_back('\n');
        start = end + 1;
    }
    return out;
}

std::string displaySafeFilename(const fs::path& p) { return escapeForDisplay(p.filename().string()); }
std::string displaySafePath(const fs::path& p) { return escapeForDisplay(p.string()); }

fs::path randomCandidatePath(
    const fs::path& parent_dir, std::string_view prefix, std::string_view suffix, std::size_t token_hex_chars) {
    return parent_dir / strCat(prefix, randomPathToken(token_hex_chars), suffix);
}

InputFile::InputFile(int fd) noexcept : fd_(fd) {
    if (fd_ >= 0) (void)::posix_fadvise(fd_, 0, 0, POSIX_FADV_SEQUENTIAL);
}
InputFile::InputFile(const StagingFile& staged, std::string_view error_message)
    : InputFile(openStagedReadFdOrThrow(staged, error_message)) {}
InputFile::~InputFile() noexcept { if (fd_ >= 0) ::close(fd_); }
std::size_t InputFile::size(std::string_view error_message) const { return fdSize(fd_, error_message); }
void InputFile::rewind(std::string_view error_message) { throwIf(::lseek(fd_, 0, SEEK_SET) != 0, error_message); }

std::size_t InputFile::readSome(std::span<Byte> out, std::string_view error_message) {
    std::size_t filled = 0;
    while (filled < out.size()) {
        throwIfSignalCancellationRequested();
        const ssize_t got = ::read(fd_, out.data() + filled, out.size() - filled);
        if (got < 0) {
            if (errno == EINTR) continue;
            throwError(error_message);
        }
        if (got == 0) break;
        filled += static_cast<std::size_t>(got);
    }
    throwIfSignalCancellationRequested();
    return filled;
}

void InputFile::readExact(std::span<Byte> out, std::string_view error_message) {
    throwIf(readSome(out, error_message) != out.size(), error_message);
}

void InputFile::requireEnd(std::string_view error_message) {
    std::array<Byte, 1> probe{};
    WipePodGuard<std::array<Byte, 1>> probe_wipe{probe};
    throwIf(readSome(probe, error_message) != 0, error_message);
}

StagingFile::StagingFile(const fs::path& parent_dir, std::string_view tag) {
    const fs::path dir = parent_dir.empty() ? fs::path(".") : parent_dir;
    fd_ = retryOnInterrupt([&] { return ::open(dir.c_str(), O_RDWR | O_TMPFILE | O_CLOEXEC, 0600); });
    can_link_ = (fd_ >= 0);
    if (fd_ < 0) fd_ = openUnlinkedNamedStagingFdOrThrow(dir, tag);
    try { path_ = strCat("/proc/self/fd/", fd_); }
    catch (...) { ::close(fd_); throw; }
}
std::size_t StagingFile::size(std::string_view error_message) const { return fdSize(fd_, error_message); }
StagingFile::~StagingFile() noexcept { if (fd_ >= 0) ::close(fd_); }

void preadExactFromFd(int fd, std::span<Byte> dst, std::size_t offset, std::string_view error_message) {
    requireOffTRange(offset, dst.size(), error_message);
    Byte* p = dst.data();
    std::size_t left = dst.size();
    off_t off = static_cast<off_t>(offset);
    while (left > 0) {
        throwIfSignalCancellationRequested();
        const ssize_t got = ::pread(fd, p, left, off);
        if (got < 0) {
            if (errno == EINTR) continue;
            throwError(error_message);
        }
        throwIf(got == 0, error_message);
        p += got;
        left -= static_cast<std::size_t>(got);
        off += got;
    }
}

void writeAllToFd(int fd, std::span<const Byte> bytes, std::string_view error_message) {
    writeLoop(bytes, error_message, [fd](const Byte* d, std::size_t n) { return ::write(fd, d, n); });
}

void sendFileRangeToFd(int out_fd, int in_fd, std::size_t in_offset, std::size_t length, std::string_view error_message) {
    requireOffTRange(in_offset, length, error_message);
    off_t offset = static_cast<off_t>(in_offset);
    std::size_t left = length;
    while (left > 0) {
        throwIfSignalCancellationRequested();
        const std::size_t want = std::min<std::size_t>(left, 0x7ffff000);
        const ssize_t n = ::sendfile(out_fd, in_fd, &offset, want);
        if (n < 0) {
            if (errno == EINTR) continue;
            if ((errno == EINVAL || errno == ENOSYS) && left == length) {
                vBytes buf(std::min<std::size_t>(length, 1024 * 1024));
                WipeBytesGuard buf_wipe{buf};
                for (std::size_t off = in_offset, rem = length; rem > 0;) {
                    const std::size_t chunk = std::min(rem, buf.size());
                    preadExactFromFd(in_fd, std::span<Byte>(buf.data(), chunk), off, error_message);
                    writeAllToFd(out_fd, std::span<const Byte>(buf.data(), chunk), error_message);
                    off += chunk;
                    rem -= chunk;
                }
                return;
            }
            throwError(error_message);
        }
        throwIf(n == 0, error_message);
        left -= static_cast<std::size_t>(n);
    }
}

OutputFile::OutputFile(const StagingFile& staged, std::size_t buffer_capacity) : buffer_(buffer_capacity) {
    fd_ = retryOnInterrupt([&] { return ::open(staged.path().c_str(), O_WRONLY | O_TRUNC | O_CLOEXEC | O_NOCTTY); });
    if (fd_ < 0 && isProcfsUnavailableErrno(errno)) {
        const int dup_fd = ::fcntl(staged.fd(), F_DUPFD_CLOEXEC, 0);
        if (dup_fd >= 0) {
            int rc = -1;
            try { rc = retryOnInterrupt([&] { return ::ftruncate(dup_fd, 0); }); }
            catch (...) { ::close(dup_fd); throw; }
            if (rc != 0) ::close(dup_fd);
            else { fd_ = dup_fd; use_pwrite_ = true; }
        }
    }
    throwIf(fd_ < 0, OUTPUT_CREATE_ERROR);
}

// Unclosed destruction is an error/cancellation path: wipe and discard any
// remaining buffered bytes without draining rather than writing them out.
OutputFile::~OutputFile() noexcept {
    const WipeBytesGuard buffer_wipe{buffer_};
    if (fd_ >= 0) ::close(fd_);
}

void OutputFile::writeSpan(std::span<const Byte> bytes, std::string_view error_message) {
    if (!use_pwrite_) {
        writeAllToFd(fd_, bytes, error_message);
        return;
    }
    requireOffTRange(write_offset_, bytes.size(), error_message);
    writeLoop(bytes, error_message, [&](const Byte* d, std::size_t n) {
        const ssize_t got = ::pwrite(fd_, d, n, static_cast<off_t>(write_offset_));
        if (got > 0) write_offset_ += static_cast<std::size_t>(got);
        return got;
    });
}

void OutputFile::drain(std::string_view error_message) {
    if (fill_ == 0) return;
    const std::size_t pending = std::exchange(fill_, 0);
    writeSpan(std::span<const Byte>(buffer_.data(), pending), error_message);
}

void OutputFile::write(std::span<const Byte> bytes, std::string_view error_message) {
    if (bytes.empty()) return;
    throwIfSignalCancellationRequested();
    if (bytes.size() >= buffer_.size()) {
        drain(error_message);
        writeSpan(bytes, error_message);
        return;
    }
    if (fill_ + bytes.size() > buffer_.size()) drain(error_message);
    std::memcpy(buffer_.data() + fill_, bytes.data(), bytes.size());
    fill_ += bytes.size();
}

void OutputFile::close(std::string_view error_message, bool durable) {
    if (fd_ < 0) return;
    throwIfSignalCancellationRequested();
    drain(error_message);
    closeFdOrThrow(fd_, error_message, durable);
}

CommittedOutputFile::~CommittedOutputFile() noexcept { releaseIdentityNoThrow(); }

CommittedOutputFile::CommittedOutputFile(CommittedOutputFile&& other) noexcept
    : path_(std::move(other.path_)),
      entry_name_(std::move(other.entry_name_)),
      dir_fd_(std::exchange(other.dir_fd_, -1)),
      inode_fd_(std::exchange(other.inode_fd_, -1)),
      dev_(std::exchange(other.dev_, dev_t{})),
      ino_(std::exchange(other.ino_, ino_t{})) {}

void CommittedOutputFile::releaseIdentityNoThrow() noexcept {
    if (inode_fd_ >= 0) (void)::close(std::exchange(inode_fd_, -1));
    if (dir_fd_ >= 0) (void)::close(std::exchange(dir_fd_, -1));
    dev_ = {};
    ino_ = {};
    entry_name_.clear();
}

// Verify pinned (dev, ino) before unlinking so rollback can never remove an
// unrelated bystander file if another process replaced the directory entry.
void CommittedOutputFile::rollbackNoThrow() noexcept {
    if (hasPinnedIdentity() && !entry_name_.empty()) {
        struct stat st {};
        if (::fstat(inode_fd_, &st) == 0 && S_ISREG(st.st_mode) && st.st_dev == dev_ && st.st_ino == ino_) {
            unlinkIfSameRegularInodeNoThrow(dir_fd_, entry_name_.c_str(), dev_, ino_);
        }
    }
    releaseIdentityNoThrow();
}

void syncStagingFileOrThrow(const StagingFile& staged, std::string_view error_message) {
    throwIfSignalCancellationRequested();
    throwIf(retryOnInterrupt([&] { return ::fsync(staged.fd()); }) != 0, error_message);
}

std::optional<CommittedOutputFile> tryCommitStagingFileWithRollbackNoReplace(
    const StagingFile& staged, const fs::path& output_path, std::string_view error_message) {
    const fs::path parent_dir = output_path.parent_path();
    std::string entry_name = output_path.filename().native();
    if (entry_name.empty() || entry_name == "." || entry_name == ".." || entry_name.find('/') != std::string::npos) {
        if (!output_path.empty() && pathEntryExistsInDir(AT_FDCWD, output_path.c_str(), error_message)) {
            return std::nullopt;
        }
        throwError(error_message);
    }

    CommittedOutputFile committed;
    committed.path_ = output_path;
    committed.entry_name_ = std::move(entry_name);
    const char* const dir_cstr = parent_dir.empty() ? "." : parent_dir.c_str();
    auto result = commitStagingFileInDirImpl(
        staged, staged.can_link_, parent_dir, dir_cstr,
        output_path.c_str(), committed.entry_name_.c_str(), error_message, /*retain_identity=*/true);
    if (!result) return std::nullopt;

    committed.dir_fd_ = result->dir_fd.release();
    committed.inode_fd_ = result->inode.fd.release();
    committed.dev_ = result->inode.dev;
    committed.ino_ = result->inode.ino;
    return committed;
}

bool tryCommitStagingFileNoReplaceBareName(
    const StagingFile& staged, const char* bare_filename, std::string_view error_message) {
    throwIf(bare_filename == nullptr || bare_filename[0] == '\0' ||
            std::strcmp(bare_filename, ".") == 0 || std::strcmp(bare_filename, "..") == 0 ||
            std::strchr(bare_filename, '/') != nullptr,
            "Internal Error: Bare output filename is invalid.");
    return commitStagingFileInDirImpl(
               staged, staged.can_link_, fs::path{}, ".",
               bare_filename, bare_filename, error_message, /*retain_identity=*/false)
        .has_value();
}

OpenedInputFile openValidatedFileForRead(const fs::path& path, FileTypeCheck file_type) {
    validateFilenameProperties(path, file_type);
    InputFile file(openRegularFileFdForValidatedRead(path));
    const std::size_t file_size = file.size(strCat("Error: Failed to measure size of \"", displaySafePath(path), "\"."));
    validateSizeAgainstType(file_size, file_type);
    return {.file = std::move(file), .size = file_size};
}

vBytes readFile(const fs::path& path, FileTypeCheck file_type) {
    OpenedInputFile opened = openValidatedFileForRead(path, file_type);
    vBytes vec(opened.size);
    opened.file.readExact(vec, "Failed to read full file: partial read");
    opened.file.requireEnd("Read Error: Input file changed while reading.");
    return vec;
}

void flushStdoutOrThrow(std::string_view error_message) {
    if (std::fflush(stdout) != 0 || std::ferror(stdout) != 0) {
        throwIfSignalCancellationRequested();
        throwError(error_message);
    }
}
