#pragma once

#include "common.h"

#include <limits>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>

#include <sys/types.h>

[[nodiscard]] constexpr bool spanHasRange(std::span<const Byte> data, std::size_t index, std::size_t length) {
    return index <= data.size() && length <= (data.size() - index);
}

inline void requireSpanRange(std::span<const Byte> data, std::size_t index, std::size_t length, const char* error_message) {
    throwIf(!spanHasRange(data, index, length), error_message);
}

[[nodiscard]] inline std::size_t checkedAdd(std::size_t a, std::size_t b, const char* error_message) {
    if (a > std::numeric_limits<std::size_t>::max() - b) throw std::overflow_error(error_message);
    return a + b;
}

[[nodiscard]] inline std::size_t checkedMul(std::size_t a, std::size_t b, const char* error_message) {
    if (a != 0 && b > std::numeric_limits<std::size_t>::max() / a) throw std::overflow_error(error_message);
    return a * b;
}

inline constexpr const char* WRITE_COMPLETE_ERROR = "Write Error: Failed to write complete output file.";

[[nodiscard]] bool isSafeEmbeddedFilename(std::string_view name) noexcept;
[[nodiscard]] bool hasSafeEmbeddedFilename(const fs::path& p);
[[nodiscard]] std::string displaySafeFilename(const fs::path& p);
[[nodiscard]] std::string displaySafePath(const fs::path& p);
[[nodiscard]] std::string terminalSafeMessage(std::string_view message);
[[nodiscard]] fs::path randomCandidatePath(
    const fs::path& parent_dir, std::string_view prefix, std::string_view suffix,
    std::size_t token_hex_chars = 16);

class StagingFile;
struct OpenedInputFile;

// Vetted regular file read directly via read(2) into caller buffers (avoids unwiped ifstream buffers).
class InputFile {
public:
    InputFile(const StagingFile& staged, std::string_view error_message);
    ~InputFile() noexcept;

    InputFile(InputFile&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
    InputFile(const InputFile&) = delete;
    InputFile& operator=(const InputFile&) = delete;
    InputFile& operator=(InputFile&&) = delete;

    [[nodiscard]] int fd() const noexcept { return fd_; }
    [[nodiscard]] std::size_t size(std::string_view error_message) const;
    void rewind(std::string_view error_message);
    [[nodiscard]] std::size_t readSome(std::span<Byte> out, std::string_view error_message);
    void readExact(std::span<Byte> out, std::string_view error_message);
    void requireEnd(std::string_view error_message);

private:
    explicit InputFile(int fd) noexcept;
    friend OpenedInputFile openValidatedFileForRead(const fs::path&, FileTypeCheck);
    int fd_ = -1;
};

void flushStdoutOrThrow(std::string_view error_message = "Output Error: Failed to write standard output.");
void writeAllToFd(int fd, std::span<const Byte> bytes, std::string_view error_message);
void preadExactFromFd(int fd, std::span<Byte> dst, std::size_t offset, std::string_view error_message);
void sendFileRangeToFd(int out_fd, int in_fd, std::size_t in_offset, std::size_t length, std::string_view error_message);

// Published file with pinned parent dir_fd and inode_fd for identity-verified rollback.
class CommittedOutputFile {
public:
    CommittedOutputFile() = default;
    ~CommittedOutputFile() noexcept;

    CommittedOutputFile(CommittedOutputFile&& other) noexcept;
    CommittedOutputFile& operator=(CommittedOutputFile&& other) noexcept = delete;
    CommittedOutputFile(const CommittedOutputFile&) = delete;
    CommittedOutputFile& operator=(const CommittedOutputFile&) = delete;

    [[nodiscard]] const fs::path& path() const noexcept { return path_; }
    [[nodiscard]] bool hasPinnedIdentity() const noexcept { return dir_fd_ >= 0 && inode_fd_ >= 0; }
    void releaseIdentityNoThrow() noexcept;
    void rollbackNoThrow() noexcept;

private:
    friend std::optional<CommittedOutputFile> tryCommitStagingFileWithRollbackNoReplace(
        const StagingFile&, const fs::path&, std::string_view);

    fs::path path_;
    std::string entry_name_;
    int dir_fd_ = -1;
    int inode_fd_ = -1;
    dev_t dev_{};
    ino_t ino_{};
};

[[nodiscard]] std::optional<CommittedOutputFile> tryCommitStagingFileWithRollbackNoReplace(
    const StagingFile& staged, const fs::path& output_path, std::string_view error_message);
[[nodiscard]] bool tryCommitStagingFileNoReplaceBareName(
    const StagingFile& staged, const char* bare_filename, std::string_view error_message);
void syncStagingFileOrThrow(const StagingFile& staged, std::string_view error_message);

[[nodiscard]] constexpr FileTypeCheck coverCheckFor(Option option) noexcept {
    switch (option) {
        case Option::Reddit:  return FileTypeCheck::reddit_cover_image;
        case Option::Twitter: return FileTypeCheck::twitter_cover_image;
        default:              return FileTypeCheck::cover_image;
    }
}

struct OpenedInputFile {
    InputFile file;
    std::size_t size{0};
};

[[nodiscard]] OpenedInputFile openValidatedFileForRead(
    const fs::path& path, FileTypeCheck file_type = FileTypeCheck::data_file);
[[nodiscard]] vBytes readFile(
    const fs::path& path, FileTypeCheck file_type = FileTypeCheck::data_file);

// Buffered fd-backed sink over a StagingFile inode; zeroes its buffer on destruction.
class OutputFile {
public:
    OutputFile(const StagingFile& staged, std::size_t buffer_capacity);
    ~OutputFile() noexcept;
    OutputFile(const OutputFile&) = delete;
    OutputFile& operator=(const OutputFile&) = delete;

    void write(std::span<const Byte> bytes, std::string_view error_message);
    void close(std::string_view error_message, bool durable = false);

private:
    void drain(std::string_view error_message);
    void writeSpan(std::span<const Byte> bytes, std::string_view error_message);

    int fd_ = -1;
    vBytes buffer_;
    std::size_t fill_ = 0;
    std::size_t write_offset_ = 0;
    bool use_pwrite_ = false;
};

// Link-free scratch inode (O_TMPFILE or create-and-unlink), gone on last close.
class StagingFile {
public:
    StagingFile(const fs::path& parent_dir, std::string_view tag);
    ~StagingFile() noexcept;

    StagingFile(StagingFile&& other) noexcept
        : fd_(std::exchange(other.fd_, -1)),
          can_link_(std::exchange(other.can_link_, false)),
          path_(std::move(other.path_)) {}
    StagingFile(const StagingFile&) = delete;
    StagingFile& operator=(const StagingFile&) = delete;
    StagingFile& operator=(StagingFile&&) = delete;

    [[nodiscard]] const fs::path& path() const noexcept { return path_; }
    [[nodiscard]] int fd() const noexcept { return fd_; }
    [[nodiscard]] std::size_t size(std::string_view error_message) const;

private:
    friend std::optional<CommittedOutputFile> tryCommitStagingFileWithRollbackNoReplace(
        const StagingFile&, const fs::path&, std::string_view);
    friend bool tryCommitStagingFileNoReplaceBareName(const StagingFile&, const char*, std::string_view);

    int fd_ = -1;
    bool can_link_ = false;
    fs::path path_;
};
