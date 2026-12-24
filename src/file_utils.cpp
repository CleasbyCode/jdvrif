#include "file_utils.h"
#include "signal_utils.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <format>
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

// Rejects path separators, the Windows-reserved punctuation, C0 controls and DEL.
[[nodiscard]] bool isValidFilenameChar(unsigned char c) {
    constexpr std::string_view REJECTED = R"(/\:*?"<>|)";
    return c >= 0x20 && c != 0x7F && !REJECTED.contains(static_cast<char>(c));
}

[[nodiscard]] bool isReservedEmbeddedFilename(std::string_view filename) {
    return filename == "." || filename == ".." ||
           (!filename.empty() && (filename.front() == '.' || filename.front() == '-' ||
                                  filename.back() == ' ' || filename.back() == '.'));
}

// Embedded filenames must be well-formed UTF-8 (no overlongs, surrogates or
// code points past U+10FFFF) and free of C1 controls, default-ignorable code
// points (including bidi controls, joiners, variation selectors and tags), and
// non-ASCII whitespace. These can hide filename differences or rewrite a
// terminal display. Reject them rather than stripping or normalizing names.
// Ranges: Unicode 17.0.0 DerivedCoreProperties.txt (Default_Ignorable_Code_Point)
// and PropList.txt (White_Space), https://www.unicode.org/Public/17.0.0/ucd/.
// C0 controls and DEL are already refused byte-wise by isValidFilenameChar.
[[nodiscard]] bool isUnsafeCodePoint(char32_t cp) {
    return (cp >= 0x80 && cp <= 0x9F) ||
           cp == 0x00A0 || cp == 0x00AD || cp == 0x034F || cp == 0x061C ||
           (cp >= 0x115F && cp <= 0x1160) || cp == 0x1680 ||
           (cp >= 0x17B4 && cp <= 0x17B5) ||
           (cp >= 0x180B && cp <= 0x180F) ||
           (cp >= 0x2000 && cp <= 0x200F) ||
           (cp >= 0x2028 && cp <= 0x202F) ||
           (cp >= 0x205F && cp <= 0x206F) ||
           cp == 0x3000 || cp == 0x3164 ||
           (cp >= 0xFE00 && cp <= 0xFE0F) || cp == 0xFEFF || cp == 0xFFA0 ||
           (cp >= 0xFFF0 && cp <= 0xFFF8) ||
           (cp >= 0x1BCA0 && cp <= 0x1BCA3) ||
           (cp >= 0x1D173 && cp <= 0x1D17A) ||
           (cp >= 0xE0000 && cp <= 0xE0FFF);
}

[[nodiscard]] bool hasSafeUnicode(std::string_view name) {
    std::size_t i = 0;
    while (i < name.size()) {
        const auto lead = static_cast<unsigned char>(name[i]);
        std::size_t length = 0;
        char32_t cp = 0;
        char32_t minimum = 0;
        if (lead < 0x80)                { i += 1; continue; }
        else if ((lead & 0xE0) == 0xC0) { length = 2; cp = lead & 0x1Fu; minimum = 0x80; }
        else if ((lead & 0xF0) == 0xE0) { length = 3; cp = lead & 0x0Fu; minimum = 0x800; }
        else if ((lead & 0xF8) == 0xF0) { length = 4; cp = lead & 0x07u; minimum = 0x10000; }
        else return false;

        if (name.size() - i < length) return false;
        for (std::size_t k = 1; k < length; ++k) {
            const auto next = static_cast<unsigned char>(name[i + k]);
            if ((next & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (next & 0x3Fu);
        }
        if (cp < minimum || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
        if (isUnsafeCodePoint(cp)) return false;
        i += length;
    }
    return true;
}

// Text for a terminal: unchanged when it is well-formed UTF-8 free of control
// characters, default-ignorables and non-ASCII whitespace; otherwise every byte
// outside printable ASCII is shown as \xNN, exposing hidden filename differences
// and preventing a crafted name from rewriting the terminal display.
[[nodiscard]] std::string escapeForDisplay(std::string_view text) {
    const bool printable = std::ranges::all_of(text, [](char ch) {
        const auto c = static_cast<unsigned char>(ch);
        return c >= 0x20 && c != 0x7F;
    });
    if (printable && hasSafeUnicode(text)) return std::string(text);

    std::string out;
    out.reserve(text.size() * 4);
    for (const char ch : text) {
        const auto c = static_cast<unsigned char>(ch);
        if (c >= 0x20 && c < 0x7F) {
            out.push_back(ch);
        } else {
            out += std::format("\\x{:02X}", c);
        }
    }
    return out;
}

[[nodiscard]] bool hasValidFilename(const fs::path& p) {
    if (p.empty()) return false;
    const std::string filename = p.filename().string();
    if (filename.empty()) return false;
    return std::ranges::all_of(filename, isValidFilenameChar);
}

[[nodiscard]] std::string randomPathToken(std::size_t token_hex_chars) {
    constexpr auto HEX_DIGITS = std::to_array<char>({
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'
    });

    constexpr std::size_t MAX_TOKEN_BYTES = 32;
    const std::size_t byte_count = (token_hex_chars + 1) / 2;
    if (byte_count > MAX_TOKEN_BYTES) {
        throw std::out_of_range(std::format("randomPathToken: token exceeds maximum of {} hex characters", MAX_TOKEN_BYTES * 2));
    }

    std::array<Byte, MAX_TOKEN_BYTES> random_bytes;
    randombytes_buf(random_bytes.data(), byte_count);

    std::string token(token_hex_chars, '\0');
    std::size_t token_index = 0;
    for (std::size_t i = 0; i < byte_count; ++i) {
        token[token_index++] = HEX_DIGITS[random_bytes[i] >> 4];
        if (token_index == token_hex_chars) break;
        token[token_index++] = HEX_DIGITS[random_bytes[i] & 0x0F];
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
        if (this != &other) {
            reset();
            fd_ = std::exchange(other.fd_, -1);
        }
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

[[nodiscard]] int fstatatNoFollowBoundedRetry(int dir_fd, const char* entry_name, struct stat& st) noexcept {
    for (int attempt = 0; attempt < 4; ++attempt) {
        if (::fstatat(dir_fd, entry_name, &st, AT_SYMLINK_NOFOLLOW) == 0) return 0;
        if (errno != EINTR) return -1;
    }
    return -1;
}

void unlinkatBoundedRetryNoThrow(int dir_fd, const char* entry_name) noexcept {
    for (int attempt = 0; attempt < 4; ++attempt) {
        if (::unlinkat(dir_fd, entry_name, 0) == 0 || errno != EINTR) return;
    }
}

// Unlinks (dir_fd, entry_name) only if it is currently a regular file with
// (st_dev, st_ino) == (expected_dev, expected_ino). Callers MUST hold an open
// descriptor to that inode across this call so the kernel cannot recycle the
// inode number for a newly created unrelated file.
void unlinkIfSameRegularInodeNoThrow(
    int dir_fd,
    const char* entry_name,
    dev_t expected_dev,
    ino_t expected_ino) noexcept {
    if (dir_fd < 0 || entry_name == nullptr || entry_name[0] == '\0') return;
    struct stat current_st {};
    if (fstatatNoFollowBoundedRetry(dir_fd, entry_name, current_st) != 0) return;
    if (!S_ISREG(current_st.st_mode) ||
        current_st.st_dev != expected_dev ||
        current_st.st_ino != expected_ino) {
        return;
    }
    unlinkatBoundedRetryNoThrow(dir_fd, entry_name);
}

[[nodiscard]] bool pathEntryExistsCstr(const char* path_cstr, std::string_view error_message) {
    struct stat st {};
    if (::lstat(path_cstr, &st) == 0) return true;
    if (errno == ENOENT || errno == ENOTDIR) return false;
    const std::error_code ec(errno, std::generic_category());
    throw std::runtime_error(std::format("{}: {}", error_message, ec.message()));
}

[[nodiscard]] bool pathEntryExistsInDir(int dir_fd, const char* entry_name, std::string_view error_message) {
    struct stat st {};
    if (::fstatat(dir_fd, entry_name, &st, AT_SYMLINK_NOFOLLOW) == 0) return true;
    if (errno == ENOENT || errno == ENOTDIR) return false;
    const std::error_code ec(errno, std::generic_category());
    throw std::runtime_error(std::format("{}: {}", error_message, ec.message()));
}

// True when `ec` may hide the destination path already being taken. Callers
// handle EEXIST, which says so outright, first. EACCES/EPERM are included
// because a filesystem can refuse link(2) for reasons unrelated to the name
// (protected_hardlinks, a no-hardlink filesystem), and those must not be
// mistaken for "the name is free". Callers therefore treat this as "worth
// checking" and must confirm with pathEntryExists() before concluding the
// output already exists.
[[nodiscard]] bool mayIndicateExistingPath(const std::error_code& ec) {
    return ec == std::make_error_code(std::errc::permission_denied) ||
           ec == std::make_error_code(std::errc::operation_not_permitted);
}

// The process signal handlers are installed without SA_RESTART, so a signal
// can fail a slow call -- open(2) or fsync(2) on FUSE/NFS, for one -- with
// EINTR. Let a cancellation through as SignalCancellation, and otherwise just
// make the call again. errno is left as the final attempt set it. Not for
// close(2): on Linux the descriptor is gone even when close reports EINTR.
template<class Call>
[[nodiscard]] int retryOnInterrupt(Call call) {
    while (true) {
        const int result = call();
        if (result >= 0 || errno != EINTR) return result;
        throwIfSignalCancellationRequested();
    }
}

constexpr const char* OUTPUT_CREATE_ERROR =
    "Write Error: Unable to create output file. Make sure you have WRITE permissions for this location.";
} // namespace

bool isSafeEmbeddedFilename(std::string_view name) noexcept {
    return !name.empty() &&
           std::ranges::all_of(name, isValidFilenameChar) &&
           !isReservedEmbeddedFilename(name) &&
           hasSafeUnicode(name);
}

bool hasSafeEmbeddedFilename(const fs::path& p) {
    return !p.empty() && isSafeEmbeddedFilename(p.filename().native());
}

std::string terminalSafeMessage(std::string_view message) {
    std::string out;
    out.reserve(message.size());
    std::size_t start = 0;
    while (true) {
        const std::size_t end = message.find('\n', start);
        out += escapeForDisplay(message.substr(start, end == std::string_view::npos ? std::string_view::npos : end - start));
        if (end == std::string_view::npos) break;
        out.push_back('\n');
        start = end + 1;
    }
    return out;
}

std::string displaySafeFilename(const fs::path& p) {
    return escapeForDisplay(p.filename().string());
}

std::string displaySafePath(const fs::path& p) {
    return escapeForDisplay(p.string());
}

namespace {
[[nodiscard]] bool hasFileExtension(const fs::path& p, std::initializer_list<std::string_view> exts) {
    auto e = p.extension().string();
    std::ranges::transform(e, e.begin(), [](unsigned char c) static {
        return static_cast<char>(std::tolower(c));
    });
    return std::ranges::any_of(exts, [&e](std::string_view ext) { return e == ext; });
}
} // namespace

fs::path randomCandidatePath(
    const fs::path& parent_dir,
    std::string_view prefix,
    std::string_view suffix,
    std::size_t token_hex_chars) {
    // An empty parent_dir contributes no separator, leaving a bare filename.
    return parent_dir / std::format("{}{}{}", prefix, randomPathToken(token_hex_chars), suffix);
}


namespace {
[[nodiscard]] bool isMissingOrNonRegularOpenErrno(int err) noexcept {
    return err == ENOENT || err == ENOTDIR || err == ELOOP ||
           err == EISDIR || err == ENXIO || err == EOPNOTSUPP;
}

[[nodiscard]] bool isProcfsUnavailableErrno(int err) noexcept {
    return err == ENOENT || err == ENOTDIR || err == EACCES;
}

// Read-only open that refuses anything but a regular file, checked with fstat
// on the descriptor actually opened (so there is no pre-open stat TOCTOU window,
// and a FIFO or device neither blocks the open nor gets read). Returns an
// O_CLOEXEC fd the caller owns.
[[nodiscard]] int openRegularFileFdForValidatedRead(const fs::path& path) {
    const auto makeNotRegularError = [&] {
        return std::runtime_error(
            std::format("Error: File \"{}\" not found or not a regular file.", displaySafePath(path)));
    };
    const auto makeOpenFailureError = [&] {
        return std::runtime_error(std::format("Failed to open file: {}", displaySafePath(path)));
    };
    // O_NONBLOCK so that a FIFO or device cannot park us inside open(2); the
    // fstat below then rejects anything that is not a regular file, on the
    // inode actually opened. O_NOCTTY because that rejection comes after the
    // open: a terminal must not become a session leader's controlling terminal.
    const int fd = retryOnInterrupt([&] {
        return ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
    });
    if (fd < 0) {
        if (isMissingOrNonRegularOpenErrno(errno)) throw makeNotRegularError();
        throw makeOpenFailureError();
    }

    struct stat status {};
    if (::fstat(fd, &status) != 0) {
        ::close(fd);
        throw makeOpenFailureError();
    }
    if (!S_ISREG(status.st_mode)) {
        ::close(fd);
        throw makeNotRegularError();
    }
    const int flags = ::fcntl(fd, F_GETFL);
    if (flags < 0 || ::fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) != 0) {
        ::close(fd);
        throw makeOpenFailureError();
    }
    return fd;
}

[[nodiscard]] int openStagedReadFdOrThrow(const StagingFile& staged, std::string_view error_message) {
    const int fd = retryOnInterrupt([&] {
        return ::open(staged.path().c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
    });
    if (fd >= 0) {
        struct stat status {};
        const int flags = ::fcntl(fd, F_GETFL);
        if (::fstat(fd, &status) != 0 || !S_ISREG(status.st_mode) || flags < 0 ||
            ::fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) != 0) {
            ::close(fd);
            throwError(error_message);
        }
        return fd;
    }
    if (!isProcfsUnavailableErrno(errno)) throwError(error_message);

    // Fallback for sandboxes/chroots without /proc mounted: duplicate the
    // StagingFile descriptor and rewind to the start of the staged payload.
    const int dup_fd = ::fcntl(staged.fd(), F_DUPFD_CLOEXEC, 0);
    throwIf(dup_fd < 0, error_message);
    struct stat status {};
    if (::fstat(dup_fd, &status) != 0 || !S_ISREG(status.st_mode) || ::lseek(dup_fd, 0, SEEK_SET) != 0) {
        ::close(dup_fd);
        throwError(error_message);
    }
    return dup_fd;
}
[[nodiscard]] std::size_t fdSize(int fd, std::string_view error_message) {
    struct stat status {};
    throwIf(::fstat(fd, &status) != 0 || status.st_size < 0, error_message);
    return static_cast<std::size_t>(status.st_size);
}
} // namespace

InputFile::InputFile(int fd) noexcept : fd_(fd) {
    // Every reader goes front to back. Best-effort hint: prefetch ahead and
    // drop pages behind.
    if (fd_ >= 0) (void)::posix_fadvise(fd_, 0, 0, POSIX_FADV_SEQUENTIAL);
}

InputFile::InputFile(const StagingFile& staged, std::string_view error_message)
    : InputFile(openStagedReadFdOrThrow(staged, error_message)) {}

InputFile::~InputFile() noexcept {
    if (fd_ >= 0) ::close(fd_);
}

std::size_t InputFile::size(std::string_view error_message) const {
    return fdSize(fd_, error_message);
}

void InputFile::rewind(std::string_view error_message) {
    throwIf(::lseek(fd_, 0, SEEK_SET) != 0, error_message);
}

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

namespace {
constexpr const char* STAGING_CREATE_ERROR =
    "Write Error: Unable to create a private staging file. Make sure you have WRITE permissions for this location.";

// Named-and-immediately-unlinked fallback for filesystems that reject
// O_TMPFILE. The name exists only between open(2) and unlink(2); after that the
// inode is link-free, exactly as in the O_TMPFILE case.
[[nodiscard]] int openUnlinkedNamedStagingFdOrThrow(const fs::path& parent_dir, std::string_view tag) {
    constexpr std::size_t MAX_ATTEMPTS = 1024;
    const std::string prefix = std::format(".jdvrif_{}_", tag);
    const char* const dir_cstr = parent_dir.empty() ? "." : parent_dir.c_str();

    UniqueFd dir_fd(retryOnInterrupt([&] {
        return ::open(dir_cstr, O_PATH | O_DIRECTORY | O_CLOEXEC);
    }));
    if (!dir_fd) throw std::runtime_error(STAGING_CREATE_ERROR);

    for (std::size_t attempt = 0; attempt < MAX_ATTEMPTS; ++attempt) {
        const std::string candidate_name = randomCandidatePath({}, prefix, ".tmp").native();

        // O_RDWR to match the O_TMPFILE case: StagingFile::fd() must be readable
        // either way, because the commit path may have to copy the inode out
        // through it (a link-free file created this way can never be re-linked).
        const int fd = retryOnInterrupt([&] {
            return ::openat(dir_fd.get(), candidate_name.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        });
        if (fd < 0) {
            if (errno == EEXIST) continue;
            throw std::runtime_error(STAGING_CREATE_ERROR);
        }

        struct stat created_st {};
        struct stat current_st {};
        const bool detached =
            ::fstat(fd, &created_st) == 0 &&
            S_ISREG(created_st.st_mode) &&
            fstatatNoFollowBoundedRetry(dir_fd.get(), candidate_name.c_str(), current_st) == 0 &&
            S_ISREG(current_st.st_mode) &&
            current_st.st_dev == created_st.st_dev &&
            current_st.st_ino == created_st.st_ino &&
            ::unlinkat(dir_fd.get(), candidate_name.c_str(), 0) == 0;
        if (!detached) {
            // Refuse to proceed with a file we cannot safely detach: leaving a
            // named plaintext temporary behind is the exact exposure this class
            // exists to remove. Never unlink an unverified pathname.
            (void)::close(fd);
            throw std::runtime_error(STAGING_CREATE_ERROR);
        }
        return fd;
    }
    throw std::runtime_error(STAGING_CREATE_ERROR);
}
} // namespace

StagingFile::StagingFile(const fs::path& parent_dir, std::string_view tag) {
    const fs::path dir = parent_dir.empty() ? fs::path(".") : parent_dir;

    // O_RDWR so the /proc/self/fd reopen is permitted in either direction.
    fd_ = retryOnInterrupt([&] { return ::open(dir.c_str(), O_RDWR | O_TMPFILE | O_CLOEXEC, 0600); });
    // Only an O_TMPFILE inode still has a link to spend (see can_link_).
    can_link_ = (fd_ >= 0);
    if (fd_ < 0) {
        fd_ = openUnlinkedNamedStagingFdOrThrow(dir, tag);
    }
    // The destructor does not run for a constructor that throws, so a failed
    // allocation here must close the descriptor itself.
    try {
        path_ = std::format("/proc/self/fd/{}", fd_);
    } catch (...) {
        ::close(fd_);
        throw;
    }
}

std::size_t StagingFile::size(std::string_view error_message) const {
    return fdSize(fd_, error_message);
}

StagingFile::~StagingFile() noexcept {
    // Last reference to a link-free inode: closing it releases the blocks.
    if (fd_ >= 0) ::close(fd_);
}

namespace {
void requireOffTRange(std::size_t offset, std::size_t length, std::string_view error_message) {
    constexpr auto MAX_OFF = static_cast<std::size_t>(std::numeric_limits<off_t>::max());
    throwIf(offset > MAX_OFF || length > MAX_OFF - offset, error_message);
}
} // namespace

void preadExactFromFd(int fd, std::span<Byte> dst, std::size_t offset, std::string_view error_message) {
    requireOffTRange(offset, dst.size(), error_message);
    Byte*       p    = dst.data();
    std::size_t left = dst.size();
    off_t       off  = static_cast<off_t>(offset);
    while (left > 0) {
        throwIfSignalCancellationRequested();
        const ssize_t got = ::pread(fd, p, left, off);
        if (got < 0) {
            if (errno == EINTR) continue;  // the loop head checks cancellation
            throwError(error_message);
        }
        throwIf(got == 0, error_message);   // unexpected EOF
        p    += got;
        left -= static_cast<std::size_t>(got);
        off  += got;
    }
}

void writeAllToFd(int fd, std::span<const Byte> bytes, std::string_view error_message) {
    const Byte* data = bytes.data();
    std::size_t left = bytes.size();
    while (left > 0) {
        throwIfSignalCancellationRequested();
        const ssize_t got = ::write(fd, data, left);
        if (got < 0) {
            if (errno == EINTR) continue;  // the loop head checks cancellation
            throwError(error_message);
        }
        throwIf(got == 0, error_message);
        data += got;
        left -= static_cast<std::size_t>(got);
    }
}

namespace {
void sendRangeFallbackFdToFd(int out_fd, int in_fd, std::size_t in_offset, std::size_t length, std::string_view error_message) {
    constexpr std::size_t FALLBACK_CHUNK_SIZE = 1 * 1024 * 1024;
    vBytes buffer(std::min(length, FALLBACK_CHUNK_SIZE));
    // The range can be recovered plaintext (staging-file publication).
    WipeBytesGuard buffer_wipe{buffer};

    std::size_t off = in_offset;
    std::size_t left = length;
    while (left > 0) {
        const std::size_t want = std::min(left, buffer.size());
        preadExactFromFd(in_fd, std::span<Byte>(buffer.data(), want), off, error_message);
        writeAllToFd(out_fd, std::span<const Byte>(buffer.data(), want), error_message);
        off  += want;
        left -= want;
    }
}
} // namespace

void sendFileRangeToFd(int out_fd, int in_fd, std::size_t in_offset, std::size_t length, std::string_view error_message) {
    requireOffTRange(in_offset, length, error_message);
    off_t offset = static_cast<off_t>(in_offset);
    std::size_t left = length;
    while (left > 0) {
        throwIfSignalCancellationRequested();
        constexpr std::size_t SENDFILE_MAX = 0x7ffff000;  // Linux per-call cap (~2 GiB)
        const std::size_t want = std::min(left, SENDFILE_MAX);
        const ssize_t n = ::sendfile(out_fd, in_fd, &offset, want);
        if (n < 0) {
            if (errno == EINTR) continue;  // the loop head checks cancellation
            if ((errno == EINVAL || errno == ENOSYS) && left == length) {
                // sendfile unsupported here (e.g. some virtual filesystems):
                // copy the whole region the slow way instead.
                sendRangeFallbackFdToFd(out_fd, in_fd, in_offset, length, error_message);
                return;
            }
            throwError(error_message);
        }
        if (n == 0) throwError(error_message);  // unexpected EOF
        left -= static_cast<std::size_t>(n);
    }
}

namespace {
// Closes `fd` (and sets it to -1), surfacing any write error -- including one
// the kernel only reports at close(2) (NFS, delayed-allocation ENOSPC/EDQUOT).
// With `durable`, fsync first so the bytes have reached stable storage.
void closeFdOrThrow(int& fd, std::string_view error_message, bool durable) {
    if (durable) {
        int rc = -1;
        try {
            rc = retryOnInterrupt([&] { return ::fsync(fd); });
        } catch (...) {
            ::close(std::exchange(fd, -1));
            throw;
        }
        if (rc != 0) {
            ::close(std::exchange(fd, -1));
            throwError(error_message);
        }
    }
    if (::close(std::exchange(fd, -1)) != 0) {
        if (errno == EINTR) {
            throwIfSignalCancellationRequested();
            // On Linux, close(2) always releases the descriptor before
            // returning EINTR and must never be retried on the same fd number.
            // A non-cancelling signal (e.g. SIGCONT) after writes and any
            // requested fsync succeeded is not an output fault.
            return;
        }
        throwError(error_message);
    }
}
} // namespace

OutputFile::OutputFile(const StagingFile& staged, std::size_t buffer_capacity)
    : buffer_(buffer_capacity) {
    // The staging inode reached through /proc/self/fd: it already exists, so
    // exclusive create is neither possible nor needed. A fresh open (not a
    // dup) gives this writer its own file offset. (No O_NOFOLLOW: that path is
    // a magic link and only opens by being followed.)
    fd_ = retryOnInterrupt([&] { return ::open(staged.path().c_str(), O_WRONLY | O_TRUNC | O_CLOEXEC | O_NOCTTY); });
    if (fd_ < 0 && isProcfsUnavailableErrno(errno)) {
        // Fallback when /proc is unmounted or restricted: duplicate the staging
        // descriptor, truncate it, and write via pwrite(2) with a private
        // offset so staged.fd()'s shared file offset is never disturbed.
        const int dup_fd = ::fcntl(staged.fd(), F_DUPFD_CLOEXEC, 0);
        if (dup_fd >= 0) {
            int trunc_rc = -1;
            try {
                trunc_rc = retryOnInterrupt([&] { return ::ftruncate(dup_fd, 0); });
            } catch (...) {
                ::close(dup_fd);
                throw;
            }
            if (trunc_rc != 0) {
                ::close(dup_fd);
            } else {
                fd_ = dup_fd;
                use_pwrite_ = true;
            }
        }
    }
    throwIf(fd_ < 0, OUTPUT_CREATE_ERROR);
}

OutputFile::~OutputFile() noexcept {
    // The buffer may have held plaintext (see file_utils.h); clear it before
    // the vector releases it, whatever state the descriptor is in.
    const WipeBytesGuard buffer_wipe{buffer_};
    if (fd_ < 0) return;
    // Every success path calls close(), the only one that can report a write
    // failure. Reaching here with the descriptor open is therefore an error
    // path -- a failed authentication or inflate, a cancellation -- whose file
    // is discarded straight after, so whatever is still buffered is dropped,
    // not written: flushing it would only put more recovered plaintext on disk
    // for nothing.
    ::close(fd_);
}

void OutputFile::writeSpan(std::span<const Byte> bytes, std::string_view error_message) {
    if (!use_pwrite_) {
        writeAllToFd(fd_, bytes, error_message);
        return;
    }
    requireOffTRange(write_offset_, bytes.size(), error_message);
    const Byte* data = bytes.data();
    std::size_t left = bytes.size();
    while (left > 0) {
        throwIfSignalCancellationRequested();
        const ssize_t got = ::pwrite(fd_, data, left, static_cast<off_t>(write_offset_));
        if (got < 0) {
            if (errno == EINTR) continue;
            throwError(error_message);
        }
        throwIf(got == 0, error_message);
        data += got;
        left -= static_cast<std::size_t>(got);
        write_offset_ += static_cast<std::size_t>(got);
    }
}

void OutputFile::drain(std::string_view error_message) {
    if (fill_ == 0) return;
    // Empty the buffer before writing: a write that fails partway has already
    // landed part of it, so a later close() must not write it again from the
    // start (the destructor writes nothing).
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
    if (fill_ + bytes.size() > buffer_.size()) {
        drain(error_message);
    }
    std::memcpy(buffer_.data() + fill_, bytes.data(), bytes.size());
    fill_ += bytes.size();
}

void OutputFile::close(std::string_view error_message, bool durable) {
    if (fd_ < 0) return;
    throwIfSignalCancellationRequested();
    drain(error_message);
    closeFdOrThrow(fd_, error_message, durable);
}

namespace {
// Best-effort fsync of `dir_cstr`, so a freshly created link survives a crash.
// Failure is not fatal: some filesystems refuse directory fsync (or the
// directory may be search-only without read permission), and the file's data
// itself is already durable by this point.
void syncParentDirectoryCstrNoThrow(const char* dir_cstr) noexcept {
    const int fd = ::open(dir_cstr, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return;
    // Best effort and noexcept: retry an interrupted sync, unless cancelling.
    while (::fsync(fd) != 0 && errno == EINTR && pendingSignalCancellation() == 0) {
    }
    (void)::close(fd);
}

struct PinnedInode {
    UniqueFd fd;
    dev_t    dev{};
    ino_t    ino{};

    explicit operator bool() const noexcept { return static_cast<bool>(fd); }
};

[[nodiscard]] PinnedInode makePinnedInodeNoThrow(UniqueFd candidate) noexcept {
    if (!candidate) return {};
    struct stat st {};
    if (::fstat(candidate.get(), &st) != 0 || !S_ISREG(st.st_mode)) {
        return {};
    }
    PinnedInode out;
    out.dev = st.st_dev;
    out.ino = st.st_ino;
    out.fd = std::move(candidate);
    return out;
}

// Opens an independent O_PATH open file description referring to the same inode
// as `source_fd` via /proc/self/fd, so closing a writable `source_fd` still
// performs its final close while the inode remains pinned against reuse.
[[nodiscard]] UniqueFd tryPinOpenFdViaProcNoThrow(int source_fd) noexcept {
    if (source_fd < 0) return {};
    std::array<char, 64> proc_path{};
    const int written = std::snprintf(proc_path.data(), proc_path.size(), "/proc/self/fd/%d", source_fd);
    if (written <= 0 || static_cast<std::size_t>(written) >= proc_path.size()) return {};
    for (int attempt = 0; attempt < 4; ++attempt) {
        const int fd = ::open(proc_path.data(), O_PATH | O_CLOEXEC);
        if (fd >= 0) return UniqueFd(fd);
        if (errno != EINTR) break;
    }
    return {};
}

[[nodiscard]] UniqueFd tryPinStagingInodeNoThrow(const StagingFile& staged) noexcept {
    if (UniqueFd via_proc = tryPinOpenFdViaProcNoThrow(staged.fd())) return via_proc;
    const int dup_fd = ::fcntl(staged.fd(), F_DUPFD_CLOEXEC, 0);
    return dup_fd >= 0 ? UniqueFd(dup_fd) : UniqueFd{};
}

// Pins a newly created file while `open_fd` is still open. Tries /proc/self/fd
// first; in /proc-less environments falls back to openat(O_PATH | O_NOFOLLOW)
// verified against `created_st` (safe because `open_fd` keeps the inode alive).
[[nodiscard]] UniqueFd tryPinCreatedFileNoThrow(
    int open_fd,
    int dir_fd,
    const char* entry_name,
    const struct stat& created_st) noexcept {
    if (UniqueFd via_proc = tryPinOpenFdViaProcNoThrow(open_fd)) return via_proc;
    if (dir_fd < 0 || entry_name == nullptr || entry_name[0] == '\0') return {};
    for (int attempt = 0; attempt < 4; ++attempt) {
        const int fd = ::openat(dir_fd, entry_name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
        if (fd >= 0) {
            UniqueFd candidate(fd);
            struct stat pin_st {};
            if (::fstat(candidate.get(), &pin_st) == 0 &&
                S_ISREG(pin_st.st_mode) &&
                pin_st.st_dev == created_st.st_dev &&
                pin_st.st_ino == created_st.st_ino) {
                return candidate;
            }
            return {};
        }
        if (errno != EINTR) break;
    }
    return {};
}

struct CreatedEntry {
    bool        created = false;
    PinnedInode pinned{};
};

// Copy the whole staging inode into `create_path_cstr` (corresponding to
// `(dir_fd, entry_name_cstr)`), a brand new 0600 file, and fsync it. Returns
// created=false, creating nothing, when the path is already taken. On any later
// failure the partial file is removed only if its inode identity still matches
// before the exception propagates.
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
        if (errno == EEXIST) return CreatedEntry{.created = false};
        const std::error_code open_ec(errno, std::generic_category());
        if (mayIndicateExistingPath(open_ec) && pathEntryExistsInDir(dir_fd, entry_name_cstr, error_message)) {
            return CreatedEntry{.created = false};
        }
        throw std::runtime_error(std::format("{}: unable to create output file", error_message));
    }

    struct stat created_st {};
    const bool have_created_st = (::fstat(fd, &created_st) == 0 && S_ISREG(created_st.st_mode));
    PinnedInode pinned{};
    try {
        // Without the original identity we cannot safely clean up a partial
        // copy. Never put payload bytes in such an entry.
        throwIf(!have_created_st, error_message);
        throwIfSignalCancellationRequested();
        sendFileRangeToFd(fd, staged.fd(), 0, staged_size, error_message);
        // Pin the inode before durable close even when the caller does not need
        // post-commit rollback identity: closeFdOrThrow() invalidates `fd` on
        // failure, so the temporary O_PATH descriptor keeps `(dev, ino)` pinned
        // for verified unlink if close(2) fails.
        pinned = makePinnedInodeNoThrow(
            tryPinCreatedFileNoThrow(fd, dir_fd, entry_name_cstr, created_st));
        if (pinned && (pinned.dev != created_st.st_dev || pinned.ino != created_st.st_ino)) {
            pinned = {};
        }
        // When the caller needs the pinned inode (e.g. to unlink a temporary
        // publish entry after link(2) or on error/name-taken, or for post-commit
        // rollback), fail while `fd` is still open so the catch block can still
        // remove the file safely without risking inode reuse.
        if (retain_identity && !pinned) {
            throwError(error_message);
        }
        // Sync while `fd` is still open so an fsync failure (or cancellation)
        // can still safely unlink via `fd` even if EMFILE prevented pinning.
        throwIf(retryOnInterrupt([&] { return ::fsync(fd); }) != 0, error_message);
        closeFdOrThrow(fd, error_message, /*durable=*/false);
    } catch (...) {
        if (have_created_st && (fd >= 0 || pinned)) {
            unlinkIfSameRegularInodeNoThrow(dir_fd, entry_name_cstr, created_st.st_dev, created_st.st_ino);
        }
        if (fd >= 0) (void)::close(fd);
        throw;
    }
    if (!retain_identity) {
        pinned = {};
    }
    return CreatedEntry{.created = true, .pinned = std::move(pinned)};
}

struct TempCopy {
    fs::path    full_path;
    std::string entry_name;
    PinnedInode pinned{};
};

void cleanupTempEntryOnlyNoThrow(int dir_fd, const TempCopy& temp) noexcept {
    if (temp.pinned) {
        unlinkIfSameRegularInodeNoThrow(dir_fd, temp.entry_name.c_str(), temp.pinned.dev, temp.pinned.ino);
    }
}

// Copy the staged contents into a hidden private file inside `parent_dir` /
// `dir_fd` -- the same filesystem, so it can be renamed into place.
[[nodiscard]] TempCopy copyStagingFileToPublishTempInDir(
    const StagingFile& staged,
    const fs::path& parent_dir,
    int dir_fd,
    std::string_view error_message) {
    constexpr std::size_t MAX_ATTEMPTS = 1024;
    const std::string create_error = std::format("{}: unable to create temporary output file", error_message);
    for (std::size_t attempt = 0; attempt < MAX_ATTEMPTS; ++attempt) {
        fs::path temp_path = randomCandidatePath(parent_dir, ".jdvrif_publish_", ".tmp");
        std::string entry_name = temp_path.filename().native();
        // created=false: the candidate name was already taken at open(O_CREAT | O_EXCL).
        CreatedEntry entry = copyStagingFileToNewEntryInDir(
            staged, temp_path.c_str(), dir_fd, entry_name.c_str(), /*retain_identity=*/true, error_message);
        if (entry.created) {
            return TempCopy{
                .full_path = std::move(temp_path),
                .entry_name = std::move(entry_name),
                .pinned = std::move(entry.pinned),
            };
        }
    }
    throwError(create_error);
}

enum class PublishOutcome { published, name_taken, unsupported };

// Give the finished temporary file the final name without ever replacing an
// existing entry: renameat2(RENAME_NOREPLACE), or link(2) + verified unlinkat(2)
// where the filesystem lacks that flag. `unsupported` means neither primitive works here.
[[nodiscard]] PublishOutcome publishTempInDirNoReplace(
    int dir_fd,
    const TempCopy& temp,
    const char* output_path_cstr,
    const char* output_entry_cstr,
    std::string_view error_message) {
    if (retryOnInterrupt([&] {
            return ::renameat2(dir_fd, temp.entry_name.c_str(), dir_fd, output_entry_cstr, RENAME_NOREPLACE);
        }) == 0) {
        return PublishOutcome::published;
    }
    const std::error_code rename_ec(errno, std::generic_category());
    if (rename_ec == std::errc::file_exists) return PublishOutcome::name_taken;
    if (mayIndicateExistingPath(rename_ec) && pathEntryExistsInDir(dir_fd, output_entry_cstr, error_message)) {
        return PublishOutcome::name_taken;
    }
    if (rename_ec != std::errc::invalid_argument &&
        rename_ec != std::errc::function_not_supported &&
        rename_ec != std::errc::operation_not_supported) {
        throwError(error_message);
    }

    if (retryOnInterrupt([&] {
            return ::link(temp.full_path.c_str(), output_path_cstr);
        }) == 0) {
        // Published; drop only the temporary link while keeping temp.pinned open
        // to retain identity for the published entry.
        cleanupTempEntryOnlyNoThrow(dir_fd, temp);
        return PublishOutcome::published;
    }
    const std::error_code link_ec(errno, std::generic_category());
    if (link_ec == std::errc::file_exists) return PublishOutcome::name_taken;
    if (mayIndicateExistingPath(link_ec) && pathEntryExistsInDir(dir_fd, output_entry_cstr, error_message)) {
        return PublishOutcome::name_taken;
    }
    if (link_ec == std::errc::operation_not_permitted ||
        link_ec == std::errc::operation_not_supported ||
        link_ec == std::errc::function_not_supported ||
        link_ec == std::errc::too_many_links) {
        return PublishOutcome::unsupported;
    }
    throwError(error_message);
}

// Publish a staging inode that linkat(2) cannot name: it came from the
// create-and-unlink fallback, or linkat was refused for a reason that says
// nothing about the destination name (a filesystem without hard links).
//
// The copy goes to a hidden ".jdvrif_publish_*.tmp" file beside the output,
// is fsynced, and only then renamed into place without replacement, so no
// process ever sees a partial file under the final name. The tradeoff,
// whenever this path runs (no O_TMPFILE support, or an O_TMPFILE inode that
// linkat refused): a SIGKILL, crash or power loss mid-copy can leave that
// hidden 0600 temporary behind (ordinary errors and Ctrl+C remove it). It
// holds the same bytes the output would have held.
//
// Where the filesystem has neither RENAME_NOREPLACE nor hard links, there is no
// atomic no-replace primitive at all; the copy then goes straight to the final
// name with O_EXCL, as the only remaining way to publish.
[[nodiscard]] std::optional<PinnedInode> copyStagingFileInDirNoReplace(
    const StagingFile& staged,
    const fs::path& parent_dir,
    int dir_fd,
    const char* output_path_cstr,
    const char* output_entry_cstr,
    bool retain_identity,
    std::string_view error_message) {
    // Cheap early out: no point copying for a name that is already taken.
    if (pathEntryExistsInDir(dir_fd, output_entry_cstr, error_message)) return std::nullopt;

    {
        TempCopy temp = copyStagingFileToPublishTempInDir(staged, parent_dir, dir_fd, error_message);
        PublishOutcome outcome{};
        try {
            throwIfSignalCancellationRequested();
            struct stat temp_now {};
            if (fstatatNoFollowBoundedRetry(dir_fd, temp.entry_name.c_str(), temp_now) != 0 ||
                !S_ISREG(temp_now.st_mode) ||
                temp_now.st_dev != temp.pinned.dev ||
                temp_now.st_ino != temp.pinned.ino) {
                // Keep the pin so cleanup can independently recheck the name
                // after a transient stat failure and preserve any replacement.
                throwError(error_message);
            }
            outcome = publishTempInDirNoReplace(dir_fd, temp, output_path_cstr, output_entry_cstr, error_message);
        } catch (...) {
            cleanupTempEntryOnlyNoThrow(dir_fd, temp);
            throw;
        }
        if (outcome == PublishOutcome::published) {
            return retain_identity ? std::move(temp.pinned) : PinnedInode{};
        }

        cleanupTempEntryOnlyNoThrow(dir_fd, temp);
        if (outcome == PublishOutcome::name_taken) return std::nullopt;
    }

    CreatedEntry direct = copyStagingFileToNewEntryInDir(
        staged, output_path_cstr, dir_fd, output_entry_cstr, retain_identity, error_message);
    if (!direct.created) return std::nullopt;
    return std::move(direct.pinned);
}

// A published output: its directory and, when identity was retained, its inode.
struct PinnedCommitResult {
    UniqueFd    dir_fd;
    PinnedInode inode;
};

[[nodiscard]] std::optional<PinnedCommitResult> commitStagingFileInDirImpl(
    const StagingFile& staged,
    bool can_link,
    const fs::path& parent_dir,
    const char* dir_cstr,
    const char* output_path_cstr,
    const char* output_entry_cstr,
    std::string_view error_message,
    bool retain_identity) {
    throwIfSignalCancellationRequested();

    UniqueFd dir_fd(retryOnInterrupt([&] {
        return ::open(dir_cstr, O_PATH | O_DIRECTORY | O_CLOEXEC);
    }));
    if (!dir_fd) {
        throw std::runtime_error(std::format("{}: unable to open output directory", error_message));
    }

    if (can_link) {
        // Conceal must be able to roll back if KEY delivery fails. Acquire
        // both descriptors while the staging inode is still anonymous.
        PinnedInode pinned{};
        if (retain_identity) {
            pinned = makePinnedInodeNoThrow(tryPinStagingInodeNoThrow(staged));
            if (!pinned) {
                if (pathEntryExistsInDir(dir_fd.get(), output_entry_cstr, error_message)) return std::nullopt;
                throwError(error_message);
            }
        }
        // AT_SYMLINK_FOLLOW resolves the /proc/self/fd magic link, which is the
        // supported way to give an O_TMPFILE inode its first name. link(2) --
        // and therefore fs::create_hard_link -- cannot do this, which is why
        // the decrypted payload used to need a named temporary instead.
        if (retryOnInterrupt([&] {
                return ::linkat(AT_FDCWD, staged.path().c_str(), dir_fd.get(), output_entry_cstr, AT_SYMLINK_FOLLOW);
            }) == 0) {
            // Contents are already fsynced; persist the directory entry naming them.
            syncParentDirectoryCstrNoThrow(dir_cstr);
            return PinnedCommitResult{std::move(dir_fd), std::move(pinned)};
        }
        const std::error_code link_ec(errno, std::generic_category());
        if (link_ec == std::errc::file_exists) return std::nullopt;
        if (mayIndicateExistingPath(link_ec) && pathEntryExistsInDir(dir_fd.get(), output_entry_cstr, error_message)) {
            return std::nullopt;
        }
        // Anything else says nothing about the name: fall through and copy.
    }

    std::optional<PinnedInode> copied = copyStagingFileInDirNoReplace(
        staged, parent_dir, dir_fd.get(), output_path_cstr, output_entry_cstr, retain_identity, error_message);
    if (!copied) return std::nullopt;
    syncParentDirectoryCstrNoThrow(dir_cstr);
    return PinnedCommitResult{std::move(dir_fd), std::move(*copied)};
}
} // namespace

CommittedOutputFile::~CommittedOutputFile() noexcept {
    releaseIdentityNoThrow();
}

CommittedOutputFile::CommittedOutputFile(CommittedOutputFile&& other) noexcept
    : path_(std::move(other.path_)),
      entry_name_(std::move(other.entry_name_)),
      dir_fd_(std::exchange(other.dir_fd_, -1)),
      inode_fd_(std::exchange(other.inode_fd_, -1)),
      dev_(std::exchange(other.dev_, dev_t{})),
      ino_(std::exchange(other.ino_, ino_t{})) {}

void CommittedOutputFile::releaseIdentityNoThrow() noexcept {
    if (inode_fd_ >= 0) {
        (void)::close(std::exchange(inode_fd_, -1));
    }
    if (dir_fd_ >= 0) {
        (void)::close(std::exchange(dir_fd_, -1));
    }
    dev_ = dev_t{};
    ino_ = ino_t{};
    entry_name_.clear();
}

void CommittedOutputFile::rollbackNoThrow() noexcept {
    if (hasPinnedIdentity() && !entry_name_.empty()) {
        struct stat pinned_st {};
        if (::fstat(inode_fd_, &pinned_st) == 0 &&
            S_ISREG(pinned_st.st_mode) &&
            pinned_st.st_dev == dev_ &&
            pinned_st.st_ino == ino_) {
            // Keep inode_fd_ open across fstatat + unlinkat so the kernel
            // cannot recycle (dev_, ino_) before the entry is verified and unlinked.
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
    const StagingFile& staged,
    const fs::path& output_path,
    std::string_view error_message) {
    const fs::path parent_dir = output_path.parent_path();
    std::string entry_name = output_path.filename().native();
    if (entry_name.empty() || entry_name == "." || entry_name == ".." ||
        entry_name.find('/') != std::string::npos) {
        if (!output_path.empty() && pathEntryExistsCstr(output_path.c_str(), error_message)) {
            return std::nullopt;
        }
        throwError(error_message);
    }

    // Prepare all allocating return state before publication. Only descriptor
    // transfers and noexcept moves may follow a successful commit.
    CommittedOutputFile committed;
    committed.path_ = output_path;
    committed.entry_name_ = std::move(entry_name);
    const char* const dir_cstr = parent_dir.empty() ? "." : parent_dir.c_str();
    std::optional<PinnedCommitResult> result = commitStagingFileInDirImpl(
        staged,
        staged.can_link_,
        parent_dir,
        dir_cstr,
        output_path.c_str(),
        committed.entry_name_.c_str(),
        error_message,
        /*retain_identity=*/true);
    if (!result) return std::nullopt;

    committed.dir_fd_ = result->dir_fd.release();
    committed.inode_fd_ = result->inode.fd.release();
    committed.dev_ = result->inode.dev;
    committed.ino_ = result->inode.ino;
    return committed;
}

bool tryCommitStagingFileNoReplaceBareName(
    const StagingFile& staged,
    const char* bare_filename,
    std::string_view error_message) {
    throwIf(
        bare_filename == nullptr || bare_filename[0] == '\0' ||
            std::strcmp(bare_filename, ".") == 0 ||
            std::strcmp(bare_filename, "..") == 0 ||
            std::strchr(bare_filename, '/') != nullptr,
        "Internal Error: Bare output filename is invalid.");
    return commitStagingFileInDirImpl(
               staged,
               staged.can_link_,
               fs::path{},
               ".",
               bare_filename,
               bare_filename,
               error_message,
               /*retain_identity=*/false)
        .has_value();
}

namespace {
void validateFilenameProperties(const fs::path& path, FileTypeCheck file_type) {
    throwIf(
        !hasValidFilename(path),
        "Invalid Input Error: Unsupported control or path-separator characters in filename arguments.");
    if (file_type == FileTypeCheck::cover_image ||
        file_type == FileTypeCheck::reddit_cover_image ||
        file_type == FileTypeCheck::twitter_cover_image) {
        // Conceal cover image: JPEG variants only.
        throwIf(
            !hasFileExtension(path, {".jpg", ".jpeg", ".jfif"}),
            "File Type Error: Invalid image extension. Only expecting \".jpg\", \".jpeg\", \".jfif\".");
    } else if (file_type == FileTypeCheck::embedded_image) {
        // Recovery identifies the embedded format from the file's bytes. Accept
        // extensionless blob downloads as well as the existing image suffixes.
        throwIf(
            path.has_extension() && !hasFileExtension(path, {".jpg", ".jpeg", ".jfif", ".png"}),
            "File Type Error: Invalid image extension. Only expecting \".jpg\", \".jpeg\", \".jfif\", \".png\" or no extension.");
    }
}

void validateSizeAgainstType(std::size_t file_size, FileTypeCheck file_type) {
    if (!file_size) throw std::runtime_error("Error: File is empty.");
    // A cover image has a floor, and each mode its own ceiling.
    std::size_t max_cover_size = 0;
    const char* cover_too_large = nullptr;
    switch (file_type) {
        case FileTypeCheck::cover_image:
            max_cover_size = MAX_IMAGE_SIZE;
            cover_too_large = "Image File Error: Cover image file exceeds maximum size limit.";
            break;
        case FileTypeCheck::reddit_cover_image:
            max_cover_size = REDDIT_UPLOAD_SIZE_LIMIT;
            cover_too_large = "Image File Size Error: Cover image exceeds Reddit's 20 MiB upload size limit.";
            break;
        case FileTypeCheck::twitter_cover_image:
            max_cover_size = TWITTER_UPLOAD_SIZE_LIMIT;
            cover_too_large = "Image File Size Error: Cover image exceeds X-Twitter's 5 MiB upload size limit.";
            break;
        default:
            break;
    }
    if (cover_too_large != nullptr) {
        if (MINIMUM_IMAGE_SIZE > file_size) throw std::runtime_error("File Error: Invalid image file size.");
        if (file_size > max_cover_size) throw std::runtime_error(cover_too_large);
    }
    if (file_size > MAX_FILE_SIZE) throw std::runtime_error("Error: File exceeds program size limit.");
}

} // namespace

OpenedInputFile openValidatedFileForRead(
    const fs::path& path,
    FileTypeCheck file_type) {
    validateFilenameProperties(path, file_type);

    InputFile file(openRegularFileFdForValidatedRead(path));
    const std::size_t file_size = file.size(std::format("Error: Failed to measure size of \"{}\".", displaySafePath(path)));
    validateSizeAgainstType(file_size, file_type);
    return OpenedInputFile{.file = std::move(file), .size = file_size};
}

vBytes readFile(const fs::path& path, FileTypeCheck file_type) {
    OpenedInputFile opened = openValidatedFileForRead(path, file_type);

    vBytes vec(opened.size);
    opened.file.readExact(vec, "Failed to read full file: partial read");
    opened.file.requireEnd("Read Error: Input file changed while reading.");
    return vec;
}

// stdio cannot be retried after a failed flush (glibc discards what it could
// not write), so only explain the failure: a signal that interrupted the write
// is a cancellation, and anything else is reported as `error_message`.
void flushStdoutOrThrow(std::string_view error_message) {
    if (std::fflush(stdout) != 0 || std::ferror(stdout) != 0) {
        throwIfSignalCancellationRequested();
        throwError(error_message);
    }
}
