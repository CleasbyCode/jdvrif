#include "common.h"
#include "compression.h"
#include "conceal_internal.h"
#include "embedded_layout.h"
#include "encryption_internal.h"
#include "file_utils.h"
#include "icc_profile.h"
#include "jpeg_codec_common.h"
#include "jpeg_markers.h"
#include "jpeg_utils.h"
#include "reddit_steg.h"
#include "resource_limits.h"
#include "segmentation.h"
#include "twitter_jpeg_codec.h"
#include "twitter_steg.h"
#include "worker_team.h"

#include <fcntl.h>
#include <sched.h>
#include <sodium.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zlib.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cmath>
#include <csetjmp>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>

static_assert(conceal_internal::fitsBluesky(2'000'000, 8000, 5000));
static_assert(!conceal_internal::fitsBluesky(2'000'001, 8000, 5000));
static_assert(!conceal_internal::fitsBluesky(2'000'000, 8000, 5001));
static_assert(conceal_internal::fitsBluesky(2'000'000, 16'384, 2441));
static_assert(!conceal_internal::fitsBluesky(2'000'000, 16'385, 1000));
static_assert(!conceal_internal::fitsBluesky(2'000'000, 1000, 16'385));

namespace {

inline constexpr auto ICC_GRAY_PROFILE_SIGNATURE = std::to_array<Byte>({'m', 'n', 't', 'r', 'G', 'R', 'A', 'Y'});

inline constexpr std::array<Byte, 44> CHAD_D65_D50_BYTES{
    0x73, 0x66, 0x33, 0x32, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x0C, 0x42, 0x00, 0x00, 0x05, 0xDE,
    0xFF, 0xFF, 0xF3, 0x25, 0x00, 0x00, 0x07, 0x93,
    0x00, 0x00, 0xFD, 0x90, 0xFF, 0xFF, 0xFB, 0xA1,
    0xFF, 0xFF, 0xFD, 0xA2, 0x00, 0x00, 0x03, 0xDC,
    0x00, 0x00, 0xC0, 0x6E
};

inline constexpr std::array<Byte, 20> SRGB_RXYZ_BYTES{
    0x58, 0x59, 0x5A, 0x20, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x6F, 0xA0, 0x00, 0x00, 0x38, 0xF5,
    0x00, 0x00, 0x03, 0x90
};

inline constexpr std::array<Byte, 20> SRGB_GXYZ_BYTES{
    0x58, 0x59, 0x5A, 0x20, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x62, 0x97, 0x00, 0x00, 0xB7, 0x87,
    0x00, 0x00, 0x18, 0xD9
};

inline constexpr std::array<Byte, 20> SRGB_BXYZ_BYTES{
    0x58, 0x59, 0x5A, 0x20, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x24, 0x9F, 0x00, 0x00, 0x0F, 0x84,
    0x00, 0x00, 0xB6, 0xC3
};

[[nodiscard]] inline vBytes makeDefaultSrgbIccProfile() {
    using namespace icc_profile::detail;
    std::array<Byte, 12> d50{};
    std::copy_n(WTPT_D50_BYTES.data() + 8, 12, d50.begin());
    std::vector<std::pair<Tag4, vBytes>> tags;
    tags.reserve(10);
    tags.emplace_back(TAG_DESC, makeMlucAsciiTag("sRGB"));
    tags.emplace_back(TAG_CPRT, makeMlucAsciiTag("CC0"));
    tags.emplace_back(TAG_WTPT, vBytes(WTPT_D50_BYTES.begin(), WTPT_D50_BYTES.end()));
    tags.emplace_back(TAG_CHAD, vBytes(CHAD_D65_D50_BYTES.begin(), CHAD_D65_D50_BYTES.end()));
    tags.emplace_back(TAG_RXYZ, vBytes(SRGB_RXYZ_BYTES.begin(), SRGB_RXYZ_BYTES.end()));
    tags.emplace_back(TAG_GXYZ, vBytes(SRGB_GXYZ_BYTES.begin(), SRGB_GXYZ_BYTES.end()));
    tags.emplace_back(TAG_BXYZ, vBytes(SRGB_BXYZ_BYTES.begin(), SRGB_BXYZ_BYTES.end()));
    tags.emplace_back(TAG_RTRC, vBytes(SRGB_PARA_BYTES.begin(), SRGB_PARA_BYTES.end()));
    tags.emplace_back(TAG_GTRC, vBytes(SRGB_PARA_BYTES.begin(), SRGB_PARA_BYTES.end()));
    tags.emplace_back(TAG_BTRC, vBytes(SRGB_PARA_BYTES.begin(), SRGB_PARA_BYTES.end()));
    return buildIccV4Profile(TAG_RGB, 0, d50, tags);
}


void require(bool condition, std::string_view message) {
    if (!condition) {
        throw std::runtime_error(std::string("Test assertion failed: ") + std::string(message));
    }
}

struct TempDir {
    fs::path path;

    TempDir() {
        std::string tmpl = "/tmp/jdvrif_rev_unit_XXXXXX";
        char* const created = ::mkdtemp(tmpl.data());
        require(created != nullptr, "mkdtemp failed");
        path = created;
    }

    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }

    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
};

[[nodiscard]] StagingFile writeStagedBytes(const fs::path& dir, std::string_view text) {
    StagingFile staged(dir, "unit");
    OutputFile out(staged, 4096);
    out.write(
        std::span<const Byte>(reinterpret_cast<const Byte*>(text.data()), text.size()),
        "writeStagedBytes failed");
    out.close("writeStagedBytes close failed", /*durable=*/true);
    return staged;
}

void writeFileBytes(const fs::path& path, std::string_view text) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    require(out.good(), "failed to open file for writing");
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
    out.flush();
    require(out.good(), "failed to write file");
}

[[nodiscard]] std::string readFileString(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    require(in.good(), "failed to open file for reading");
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

[[nodiscard]] vBytes inflateZlibBytes(std::span<const Byte> compressed) {
    z_stream strm{};
    require(inflateInit(&strm) == Z_OK, "inflateInit failed");
    struct InflateGuard {
        z_stream& s;
        ~InflateGuard() { inflateEnd(&s); }
    } guard{strm};

    strm.next_in = const_cast<Byte*>(compressed.data());
    strm.avail_in = static_cast<uInt>(compressed.size());

    vBytes output;
    vBytes chunk(256 * 1024);
    while (true) {
        strm.next_out = chunk.data();
        strm.avail_out = static_cast<uInt>(chunk.size());
        const int ret = inflate(&strm, Z_NO_FLUSH);
        const std::size_t produced = chunk.size() - strm.avail_out;
        if (produced > 0) {
            output.insert(output.end(), chunk.begin(), chunk.begin() + static_cast<std::ptrdiff_t>(produced));
        }
        if (ret == Z_STREAM_END) {
            require(strm.avail_in == 0, "trailing compressed bytes after Z_STREAM_END");
            break;
        }
        require(ret == Z_OK, std::string("zlib inflate failed: ") + (strm.msg ? strm.msg : std::to_string(ret)));
    }
    return output;
}

[[nodiscard]] vBytes readStagedBytes(const StagingFile& staged) {
    const std::size_t size = staged.size("measure staged bytes failed");
    vBytes bytes(size);
    if (size == 0) return bytes;
    InputFile reader(staged, "reopen staged bytes failed");
    reader.readExact(bytes, "read staged bytes failed");
    return bytes;
}

[[nodiscard]] vBytes inflateZlibStaged(const StagingFile& staged) {
    return inflateZlibBytes(readStagedBytes(staged));
}

void testParallelDeflateUnchangedRoundTrip(const fs::path& dir) {
    constexpr std::size_t SLICE_SIZE = 1024 * 1024;
    // 24 MiB + 12,345 bytes: triggers parallel deflate (>= 16 MiB) and tests a
    // short final slice (< 32 KiB) following full 1 MiB slices.
    constexpr std::size_t TOTAL_SIZE = 24U * SLICE_SIZE + 12345U;
    const fs::path input_path = dir / "unchanged_24m.bin";

    vBytes expected(TOTAL_SIZE);
    constexpr std::string_view PATTERN = "JDVRIF_CROSS_SEAM_REPEATABLE_TEXT_BLOCK_0123456789_";
    for (std::size_t i = 0; i < TOTAL_SIZE; ++i) {
        expected[i] = static_cast<Byte>(PATTERN[i % PATTERN.size()]);
    }
    // Add distinct markers near slice boundaries so cross-seam matches are non-trivial.
    for (std::size_t k = 1; k <= 24; ++k) {
        const std::size_t seam = k * SLICE_SIZE;
        for (std::size_t j = 0; j < 256; ++j) {
            expected[seam - 128 + j] = static_cast<Byte>('A' + ((k + j) % 26));
        }
    }

    {
        std::ofstream out(input_path, std::ios::binary | std::ios::trunc);
        require(out.good(), "failed to create unchanged 24 MiB file");
        out.write(reinterpret_cast<const char*>(expected.data()), static_cast<std::streamsize>(expected.size()));
        require(out.good(), "failed to write unchanged 24 MiB file");
    }

    OpenedInputFile opened = openValidatedFileForRead(input_path);
    require(opened.size == TOTAL_SIZE, "unexpected opened size for 24 MiB input");

    StagingFile out_stage(dir, "deflate_ok");
    const CompressResult compressed =
        zlibCompressFileToPath(opened.file, out_stage, opened.size, opened.size - 1U);
    require(compressed.status == CompressStatus::compressed, "expected 24 MiB compressible file to shrink");

    const vBytes inflated = inflateZlibStaged(out_stage);
    require(inflated == expected, "inflated bytes mismatch original 24 MiB input");
}

void testParallelDeflateConcurrentSeamModification(const fs::path& dir) {
    constexpr std::size_t SLICE_SIZE = 1024 * 1024;
    constexpr std::size_t DICT_SIZE = 32 * 1024;
    constexpr std::size_t NUM_SLICES = 32;
    constexpr std::size_t TOTAL_SIZE = NUM_SLICES * SLICE_SIZE;
    const fs::path input_path = dir / "concurrent_32m.bin";

    vBytes block_a(DICT_SIZE);
    vBytes block_b(DICT_SIZE);
    constexpr std::string_view PAT_A = "ABCD_COMPRESSIBLE_PATTERN_123456";
    constexpr std::string_view PAT_B = "WXYZ_DIFFERENT_PATTERN_987654321";
    for (std::size_t i = 0; i < DICT_SIZE; ++i) {
        block_a[i] = static_cast<Byte>(PAT_A[i % PAT_A.size()]);
        block_b[i] = static_cast<Byte>(PAT_B[i % PAT_B.size()]);
    }

    {
        std::ofstream out(input_path, std::ios::binary | std::ios::trunc);
        require(out.good(), "failed to create concurrent 32 MiB file");
        for (std::size_t i = 0; i < TOTAL_SIZE / DICT_SIZE; ++i) {
            out.write(reinterpret_cast<const char*>(block_a.data()), static_cast<std::streamsize>(block_a.size()));
        }
        require(out.good(), "failed to write concurrent 32 MiB file");
    }

    std::atomic<bool> stop_mod{false};
    std::jthread modifier([&] {
        const int fd = ::open(input_path.c_str(), O_RDWR | O_CLOEXEC);
        if (fd < 0) return;
        bool toggle = false;
        while (!stop_mod.load(std::memory_order_relaxed)) {
            const vBytes& blk = toggle ? block_b : block_a;
            toggle = !toggle;
            for (std::size_t k = 1; k < NUM_SLICES; ++k) {
                if (stop_mod.load(std::memory_order_relaxed)) break;
                const off_t off = static_cast<off_t>(k * SLICE_SIZE - DICT_SIZE);
                (void)::pwrite(fd, blk.data(), blk.size(), off);
            }
        }
        (void)::close(fd);
    });

    std::size_t detected_changes = 0;
    std::size_t completed_runs = 0;
    try {
        for (int iter = 0; iter < 15; ++iter) {
            OpenedInputFile opened = openValidatedFileForRead(input_path);
            StagingFile out_stage(dir, "deflate_race");
            try {
                const CompressResult compressed = zlibCompressFileToPath(
                    opened.file, out_stage, opened.size, opened.size - 1U);
                if (compressed.status == CompressStatus::compressed) {
                    const vBytes inflated = inflateZlibStaged(out_stage);
                    require(inflated.size() == TOTAL_SIZE, "inflated output had unexpected length");
                }
                ++completed_runs;
            } catch (const std::runtime_error& err) {
                const std::string_view msg(err.what());
                require(
                    msg.find("Input file changed while compressing.") != std::string_view::npos,
                    std::string("unexpected error message: ") + std::string(msg));
                ++detected_changes;
            }
        }
    } catch (...) {
        stop_mod.store(true, std::memory_order_relaxed);
        throw;
    }
    stop_mod.store(true, std::memory_order_relaxed);
    modifier.join();

    if (worker_team::availableCpus() >= 3U) {
        require(
            detected_changes > 0U,
            "expected parallel deflate seam check to detect concurrent modification at least once");
    }
    std::cout << "  [1.1 unit] concurrent 32 MiB seam test: detected=" << detected_changes
              << ", clean_recoverable=" << completed_runs << "\n";
}

enum class StagingCommitMode : Byte {
    automatic,
    force_temp_copy,
    force_direct_copy,
};

// Simulate filesystems that lack particular publication primitives.
// Exercise the production fallback decisions as well as rollback.
thread_local StagingCommitMode commit_mode = StagingCommitMode::automatic;
thread_local bool tried_temp_publish = false;
thread_local bool refused_temp_link = false;

extern "C" int __real_linkat(int, const char*, int, const char*, int);
extern "C" int __wrap_linkat(int src, const char* from, int dst, const char* to, int flags) {
    if (commit_mode == StagingCommitMode::automatic) return __real_linkat(src, from, dst, to, flags);
    errno = EOPNOTSUPP;
    return -1;
}

extern "C" int __real_renameat2(int, const char*, int, const char*, unsigned);
extern "C" int __wrap_renameat2(int src, const char* from, int dst, const char* to, unsigned flags) {
    tried_temp_publish = true;
    if (commit_mode != StagingCommitMode::force_direct_copy) return __real_renameat2(src, from, dst, to, flags);
    errno = EOPNOTSUPP;
    return -1;
}

extern "C" int __real_link(const char*, const char*);
extern "C" int __wrap_link(const char* from, const char* to) {
    if (commit_mode != StagingCommitMode::force_direct_copy) return __real_link(from, to);
    refused_temp_link = true;
    errno = EOPNOTSUPP;
    return -1;
}

[[nodiscard]] const char* modeLabel(StagingCommitMode mode) {
    switch (mode) {
        case StagingCommitMode::automatic: return "automatic(direct-link)";
        case StagingCommitMode::force_temp_copy: return "force_temp_copy";
        case StagingCommitMode::force_direct_copy: return "force_direct_copy";
    }
    return "unknown";
}

void testVerifiedRollbackForMode(const fs::path& base_dir, StagingCommitMode mode) {
    commit_mode = mode;
    tried_temp_publish = refused_temp_link = false;
    const fs::path dir = base_dir / modeLabel(mode);
    fs::create_directories(dir);

    // 1. Unmodified committed file is removed on rollback.
    {
        const StagingFile staged = writeStagedBytes(dir, "committed-image-bytes");
        const fs::path target = dir / "unmodified.jpg";
        std::optional<CommittedOutputFile> committed = tryCommitStagingFileWithRollbackNoReplace(
            staged, target, "commit failed");
        require(committed.has_value(), "unmodified commit failed");
        require(committed->hasPinnedIdentity(), "expected pinned identity on unmodified commit");
        require(committed->path() == target, "committed path mismatch");
        require(readFileString(target) == "committed-image-bytes", "committed content mismatch");

        committed->rollbackNoThrow();
        require(!fs::exists(target), "unmodified committed file should be removed by rollback");
        require(!committed->hasPinnedIdentity(), "identity should be cleared after rollback");
    }

    // 2. Moved committed file + replacement regular file at original path: preserve both.
    {
        const StagingFile staged = writeStagedBytes(dir, "committed-image-bytes");
        const fs::path target = dir / "replaced.jpg";
        const fs::path moved = dir / "moved.jpg";
        std::optional<CommittedOutputFile> committed = tryCommitStagingFileWithRollbackNoReplace(
            staged, target, "commit failed");
        require(committed.has_value() && committed->hasPinnedIdentity(), "replaced commit failed");

        fs::rename(target, moved);
        writeFileBytes(target, "unrelated-replacement");

        committed->rollbackNoThrow();
        require(fs::exists(target), "replacement file must survive rollback");
        require(readFileString(target) == "unrelated-replacement", "replacement contents corrupted");
        require(readFileString(moved) == "committed-image-bytes", "moved original image corrupted");
    }

    // 3. Deleted committed file + newly created file at same path (inode-reuse check).
    {
        const StagingFile staged = writeStagedBytes(dir, "committed-image-bytes");
        const fs::path target = dir / "reused.jpg";
        std::optional<CommittedOutputFile> committed = tryCommitStagingFileWithRollbackNoReplace(
            staged, target, "commit failed");
        require(committed.has_value() && committed->hasPinnedIdentity(), "reused commit failed");

        struct stat orig_st {};
        require(::lstat(target.c_str(), &orig_st) == 0, "lstat orig failed");

        fs::remove(target);
        writeFileBytes(target, "fresh-inode-file");

        struct stat new_st {};
        require(::lstat(target.c_str(), &new_st) == 0, "lstat new failed");
        require(
            new_st.st_dev != orig_st.st_dev || new_st.st_ino != orig_st.st_ino,
            "pinned inode fd must prevent inode number recycling");

        committed->rollbackNoThrow();
        require(fs::exists(target), "newly created file after unlink must survive rollback");
        require(readFileString(target) == "fresh-inode-file", "newly created file contents corrupted");
    }

    // 4. Deleted committed file + symlink to victim placed at original path: preserve both.
    {
        const StagingFile staged = writeStagedBytes(dir, "committed-image-bytes");
        const fs::path target = dir / "symlinked.jpg";
        const fs::path victim = dir / "victim.txt";
        writeFileBytes(victim, "victim-bytes");

        std::optional<CommittedOutputFile> committed = tryCommitStagingFileWithRollbackNoReplace(
            staged, target, "commit failed");
        require(committed.has_value() && committed->hasPinnedIdentity(), "symlinked commit failed");

        fs::remove(target);
        fs::create_symlink(victim, target);

        committed->rollbackNoThrow();
        require(fs::is_symlink(target), "replacement symlink must survive rollback");
        require(readFileString(victim) == "victim-bytes", "symlink victim must survive rollback");
    }

    // 5. Parent directory renamed and replaced by another directory with same filename.
    {
        const fs::path sub_a = dir / "sub_a";
        const fs::path sub_moved = dir / "sub_moved";
        fs::create_directories(sub_a);

        const StagingFile staged = writeStagedBytes(sub_a, "committed-in-sub-a");
        const fs::path target = sub_a / "out.jpg";
        std::optional<CommittedOutputFile> committed = tryCommitStagingFileWithRollbackNoReplace(
            staged, target, "commit failed");
        require(committed.has_value() && committed->hasPinnedIdentity(), "sub_a commit failed");

        fs::rename(sub_a, sub_moved);
        fs::create_directories(sub_a);
        writeFileBytes(target, "other-dir-file");

        committed->rollbackNoThrow();
        require(!fs::exists(sub_moved / "out.jpg"), "committed file in moved original dir should be rolled back");
        require(fs::exists(target), "unrelated file in replacement dir must survive rollback");
        require(readFileString(target) == "other-dir-file", "unrelated dir file contents corrupted");
    }

    commit_mode = StagingCommitMode::automatic;
    if (mode != StagingCommitMode::automatic) require(tried_temp_publish, "temporary copy path skipped");
    if (mode == StagingCommitMode::force_direct_copy) require(refused_temp_link, "direct copy path skipped");
    std::cout << "  [1.2 unit] verified rollback passed for mode: " << modeLabel(mode) << "\n";
}

void testRollbackIdentityLifetime(const fs::path& base_dir) {
    const fs::path dir = base_dir / "unpinned";
    fs::create_directories(dir);

    // 1. After releaseIdentityNoThrow(), path() stays intact and rollbackNoThrow() preserves the file.
    {
        const StagingFile staged = writeStagedBytes(dir, "released-identity-bytes");
        const fs::path target = dir / "released.jpg";
        std::optional<CommittedOutputFile> committed = tryCommitStagingFileWithRollbackNoReplace(
            staged, target, "commit failed");
        require(committed.has_value() && committed->hasPinnedIdentity(), "release test commit failed");

        committed->releaseIdentityNoThrow();
        require(!committed->hasPinnedIdentity(), "identity should be false after releaseIdentityNoThrow");
        require(committed->path() == target, "path() must stay intact after releaseIdentityNoThrow");

        committed->rollbackNoThrow();
        require(fs::exists(target), "file must be preserved after identity was released");
        require(readFileString(target) == "released-identity-bytes", "file contents corrupted");
    }

    // 2. Leave room for the parent directory but no rollback descriptor.
    // The direct link would still succeed, so publication must stop before it.
    {
        const StagingFile staged = writeStagedBytes(dir, "emfile-payload");
        const fs::path target = dir / "emfile.jpg";

        struct rlimit orig_limit {};
        require(::getrlimit(RLIMIT_NOFILE, &orig_limit) == 0, "getrlimit failed");

        const int probe_fd = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
        require(probe_fd >= 0, "probe open failed");
        (void)::close(probe_fd);

        struct RlimitRestore {
            struct rlimit saved;
            ~RlimitRestore() { (void)::setrlimit(RLIMIT_NOFILE, &saved); }
        } restore{orig_limit};

        struct rlimit tight_limit = orig_limit;
        tight_limit.rlim_cur = static_cast<rlim_t>(probe_fd + 1);
        require(::setrlimit(RLIMIT_NOFILE, &tight_limit) == 0, "setrlimit tight failed");

        bool refused = false;
        try {
            (void)tryCommitStagingFileWithRollbackNoReplace(staged, target, "commit failed under EMFILE");
        } catch (const std::runtime_error&) {
            refused = true;
        }

        require(::setrlimit(RLIMIT_NOFILE, &orig_limit) == 0, "setrlimit restore failed");
        require(refused, "commit must refuse publication without rollback identity");
        require(!fs::exists(target), "unrecoverable image published under EMFILE");
        auto retried = tryCommitStagingFileWithRollbackNoReplace(staged, target, "retry failed");
        require(retried && retried->hasPinnedIdentity(), "retry must retain identity");
        require(readFileString(target) == "emfile-payload", "retry changed staged bytes");
        retried->rollbackNoThrow();
        require(!fs::exists(target), "retry rollback failed");
    }

    std::cout << "  [1.2 unit] rollback identity release and refusal under EMFILE passed\n";
}

[[nodiscard]] vBytes makeSolidJpeg(
    unsigned int width,
    unsigned int height,
    std::array<Byte, 3> color,
    bool grayscale,
    bool progressive,
    bool raw_rgb = false,
    int quality = 90) {

    jpeg_compress_struct cinfo{};
    jpeg_error_mgr jerr{};
    cinfo.err = jpeg_std_error(&jerr);
    jpeg_create_compress(&cinfo);
    unsigned char* buf = nullptr;
    unsigned long size = 0;
    jpeg_mem_dest(&cinfo, &buf, &size);

    cinfo.image_width = width;
    cinfo.image_height = height;
    cinfo.input_components = grayscale ? 1 : 3;
    cinfo.in_color_space = grayscale ? JCS_GRAYSCALE : JCS_RGB;
    jpeg_set_defaults(&cinfo);
    if (raw_rgb && !grayscale) {
        jpeg_set_colorspace(&cinfo, JCS_RGB);
    } else if (!grayscale) {
        cinfo.comp_info[0].h_samp_factor = 1;
        cinfo.comp_info[0].v_samp_factor = 1;
    }
    jpeg_set_quality(&cinfo, quality, TRUE);
    if (progressive) jpeg_simple_progression(&cinfo);
    jpeg_start_compress(&cinfo, TRUE);

    std::vector<JSAMPLE> row(static_cast<std::size_t>(width) * static_cast<std::size_t>(cinfo.input_components));
    if (grayscale) {
        std::fill(row.begin(), row.end(), color[0]);
    } else {
        for (std::size_t x = 0; x < width; ++x) {
            row[x * 3 + 0] = color[0];
            row[x * 3 + 1] = color[1];
            row[x * 3 + 2] = color[2];
        }
    }
    while (cinfo.next_scanline < cinfo.image_height) {
        JSAMPROW ptr = row.data();
        jpeg_write_scanlines(&cinfo, &ptr, 1);
    }
    jpeg_finish_compress(&cinfo);
    vBytes out(buf, buf + size);
    std::free(buf);
    jpeg_destroy_compress(&cinfo);
    return out;
}

[[nodiscard]] vBytes insertAfterSoi(std::span<const Byte> jpeg, std::span<const Byte> seg) {
    require(hasJpegSoi(jpeg), "missing SOI");
    vBytes out;
    out.reserve(jpeg.size() + seg.size());
    out.insert(out.end(), jpeg.begin(), jpeg.begin() + 2);
    out.insert(out.end(), seg.begin(), seg.end());
    out.insert(out.end(), jpeg.begin() + 2, jpeg.end());
    return out;
}

[[nodiscard]] vBytes wrapIccApp2Chunk(std::span<const Byte> chunk, Byte seq, Byte total) {
    const std::size_t seg_len = 2 + 14 + chunk.size();
    vBytes seg;
    seg.reserve(2 + seg_len);
    seg.push_back(0xFF);
    seg.push_back(JPEG_MARKER_APP2);
    const auto len_be = storeBe16(static_cast<std::uint16_t>(seg_len));
    seg.insert(seg.end(), len_be.begin(), len_be.end());
    constexpr std::array<Byte, 12> ID{'I', 'C', 'C', '_', 'P', 'R', 'O', 'F', 'I', 'L', 'E', '\0'};
    seg.insert(seg.end(), ID.begin(), ID.end());
    seg.push_back(seq);
    seg.push_back(total);
    seg.insert(seg.end(), chunk.begin(), chunk.end());
    return seg;
}

// Rewrites SOF and every SOS component ID in `jpeg` from `from_ids` to `to_ids`.
[[nodiscard]] vBytes rewriteAllComponentIds(
    vBytes jpeg,
    std::span<const Byte> from_ids,
    std::span<const Byte> to_ids) {
    require(from_ids.size() == to_ids.size(), "id map size mismatch");
    std::size_t pos = 2;
    while (pos < jpeg.size()) {
        const auto m = nextJpegMarker(jpeg, pos);
        require(m.has_value(), "bad marker while rewriting IDs");
        if (m->marker == JPEG_MARKER_EOI) break;
        if (markerHasNoLength(m->marker)) {
            pos = m->after_marker;
            continue;
        }
        const auto end = jpegSegmentEndAt(jpeg, m->after_marker);
        require(end.has_value(), "truncated segment");
        const std::size_t pay = m->after_marker + 2;
        if (isSofMarker(m->marker)) {
            const std::size_t nf = jpeg[pay + 5];
            require(nf == from_ids.size(), "unexpected SOF component count");
            for (std::size_t c = 0; c < nf; ++c) {
                require(jpeg[pay + 6 + 3 * c] == from_ids[c], "unexpected SOF id");
                jpeg[pay + 6 + 3 * c] = to_ids[c];
            }
            pos = *end;
        } else if (m->marker == JPEG_MARKER_SOS) {
            const std::size_t ns = jpeg[pay];
            for (std::size_t j = 0; j < ns; ++j) {
                const Byte cs = jpeg[pay + 1 + 2 * j];
                bool mapped = false;
                for (std::size_t c = 0; c < from_ids.size(); ++c) {
                    if (from_ids[c] == cs) {
                        jpeg[pay + 1 + 2 * j] = to_ids[c];
                        mapped = true;
                        break;
                    }
                }
                require(mapped, "unmatched SOS selector");
            }
            pos = *end;
            while (pos < jpeg.size()) {
                if (jpeg[pos] != 0xFF) {
                    ++pos;
                    continue;
                }
                std::size_t ff = pos;
                while (ff + 1 < jpeg.size() && jpeg[ff + 1] == 0xFF) ++ff;
                if (ff + 1 >= jpeg.size()) {
                    pos = jpeg.size();
                    break;
                }
                const Byte next = jpeg[ff + 1];
                if (next == 0x00 || (next >= 0xD0 && next <= 0xD7)) {
                    pos = ff + 2;
                    continue;
                }
                pos = ff;
                break;
            }
        } else {
            pos = *end;
        }
    }
    return jpeg;
}

// Replaces leading JFIF APP0 segment with `replacement` (empty to strip).
[[nodiscard]] vBytes replaceLeadingApp0(std::span<const Byte> jpeg, std::span<const Byte> replacement) {
    require(jpeg.size() >= 6 && jpeg[0] == 0xFF && jpeg[1] == 0xD8 &&
            jpeg[2] == 0xFF && (jpeg[3] == JPEG_MARKER_APP0 || jpeg[3] == JPEG_MARKER_APP14),
            "expected leading APP0/APP14");
    const std::size_t seg_len = loadBe16At(jpeg, 4);
    const std::size_t after = 4 + seg_len;
    vBytes out;
    out.insert(out.end(), jpeg.begin(), jpeg.begin() + 2);
    out.insert(out.end(), replacement.begin(), replacement.end());
    out.insert(out.end(), jpeg.begin() + static_cast<std::ptrdiff_t>(after), jpeg.end());
    return out;
}

[[nodiscard]] std::array<Byte, 3> decodeCenterPixelStrict(std::span<const Byte> jpeg, bool grayscale) {
    const auto error = std::make_unique<jpeg_codec::ErrorManager>();
    const auto state = std::make_unique<jpeg_codec::CodecState>();
    const auto row = std::make_unique<std::vector<JSAMPLE>>();
    jpeg_codec::install(*error);
    jpeg_codec::rejectWarnings(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "strict decode failed: ");
    }
    state->openSource(*error, jpeg);
    jpeg_read_header(&state->source, TRUE);
    state->source.out_color_space = grayscale ? JCS_GRAYSCALE : JCS_RGB;
    state->source.dct_method = JDCT_ISLOW;
    jpeg_start_decompress(&state->source);
    const std::size_t stride =
        static_cast<std::size_t>(state->source.output_width) *
        static_cast<std::size_t>(state->source.output_components);
    row->resize(stride);
    std::array<Byte, 3> pixel{0, 0, 0};
    const JDIMENSION target_y = state->source.output_height / 2;
    const std::size_t target_x = state->source.output_width / 2;
    while (state->source.output_scanline < state->source.output_height) {
        const JDIMENSION y = state->source.output_scanline;
        JSAMPROW ptr = row->data();
        jpeg_read_scanlines(&state->source, &ptr, 1);
        if (y == target_y) {
            if (grayscale) {
                pixel = {(*row)[target_x], (*row)[target_x], (*row)[target_x]};
            } else {
                pixel = {(*row)[target_x * 3 + 0], (*row)[target_x * 3 + 1], (*row)[target_x * 3 + 2]};
            }
        }
    }
    jpeg_finish_decompress(&state->source);
    return pixel;
}

[[nodiscard]] vBytes makeCurvTag(std::size_t points, double gamma, bool srgb_curve) {
    vBytes tag{'c', 'u', 'r', 'v', 0, 0, 0, 0};
    const auto cnt = storeBe32(static_cast<std::uint32_t>(points));
    tag.insert(tag.end(), cnt.begin(), cnt.end());
    for (std::size_t i = 0; i < points; ++i) {
        const double x = static_cast<double>(i) / static_cast<double>(points - 1);
        const double y = srgb_curve
            ? (x <= 0.04045 ? x / 12.92 : std::pow((x + 0.055) / 1.055, 2.4))
            : std::pow(x, gamma);
        const auto q = static_cast<std::uint16_t>(std::clamp(static_cast<int>(std::lround(y * 65535.0)), 0, 65535));
        const auto qbe = storeBe16(q);
        tag.insert(tag.end(), qbe.begin(), qbe.end());
    }
    return tag;
}

[[nodiscard]] vBytes makeSyntheticClutIcc(bool use_lab, bool use_mab, bool unsupported_mpet = false) {
    using namespace icc_profile::detail;
    // Display P3 D50-adapted matrix
    constexpr double P3[3][3] = {
        { 0.51512146, 0.29197693, 0.15710449},
        { 0.24119568, 0.69224548, 0.06657410},
        {-0.00105286, 0.04188538, 0.78407288},
    };
    const auto xyz_to_lab = [](double X, double Y, double Z) {
        constexpr double Xn = 0.964202880859375, Yn = 1.0, Zn = 0.8249053955078125;
        constexpr double d = 6.0 / 29.0;
        const auto f = [](double t) { return t > d * d * d ? std::cbrt(t) : (t / (3.0 * d * d) + 4.0 / 29.0); };
        const double fx = f(X / Xn), fy = f(Y / Yn), fz = f(Z / Zn);
        return std::array<double, 3>{116.0 * fy - 16.0, 500.0 * (fx - fy), 200.0 * (fy - fz)};
    };

    vBytes a2b;
    if (unsupported_mpet) {
        a2b = {'m', 'p', 'e', 't', 0, 0, 0, 0, 0, 3, 0, 3, 0, 0, 0, 0};
        a2b.resize(800, 0);
    } else if (!use_mab) {
        constexpr std::size_t G = 9;
        a2b = {'m', 'f', 't', '2', 0, 0, 0, 0, 3, 3, static_cast<Byte>(G), 0};
        const std::array<std::int32_t, 9> ident{65536, 0, 0, 0, 65536, 0, 0, 0, 65536};
        for (const std::int32_t v : ident) appendBe32(a2b, static_cast<std::uint32_t>(v));
        appendBe16(a2b, 256);
        appendBe16(a2b, 256);
        for (int c = 0; c < 3; ++c) {
            for (int i = 0; i < 256; ++i) {
                const double y = srgbEotf(static_cast<double>(i) / 255.0);
                appendBe16(a2b, static_cast<std::uint16_t>(std::clamp(static_cast<int>(std::lround(y * 65535.0)), 0, 65535)));
            }
        }
        for (std::size_t ir = 0; ir < G; ++ir) {
            const double lr = static_cast<double>(ir) / static_cast<double>(G - 1);
            for (std::size_t ig = 0; ig < G; ++ig) {
                const double lg = static_cast<double>(ig) / static_cast<double>(G - 1);
                for (std::size_t ib = 0; ib < G; ++ib) {
                    const double lb = static_cast<double>(ib) / static_cast<double>(G - 1);
                    const double X = P3[0][0] * lr + P3[0][1] * lg + P3[0][2] * lb;
                    const double Y = P3[1][0] * lr + P3[1][1] * lg + P3[1][2] * lb;
                    const double Z = P3[2][0] * lr + P3[2][1] * lg + P3[2][2] * lb;
                    if (!use_lab) {
                        for (const double v : {X, Y, Z}) {
                            appendBe16(a2b, static_cast<std::uint16_t>(std::clamp(static_cast<int>(std::lround(v * 32768.0)), 0, 65535)));
                        }
                    } else {
                        const auto lab = xyz_to_lab(X, Y, Z);
                        appendBe16(a2b, static_cast<std::uint16_t>(std::clamp(static_cast<int>(std::lround(lab[0] * 65280.0 / 100.0)), 0, 65535)));
                        appendBe16(a2b, static_cast<std::uint16_t>(std::clamp(static_cast<int>(std::lround((lab[1] + 128.0) * 65280.0 / 255.0)), 0, 65535)));
                        appendBe16(a2b, static_cast<std::uint16_t>(std::clamp(static_cast<int>(std::lround((lab[2] + 128.0) * 65280.0 / 255.0)), 0, 65535)));
                    }
                }
            }
        }
        for (int c = 0; c < 3; ++c) {
            for (int i = 0; i < 256; ++i) {
                appendBe16(a2b, static_cast<std::uint16_t>(std::lround(static_cast<double>(i) * 65535.0 / 255.0)));
            }
        }
    } else {
        // ICC v4 mAB with A curves (sRGB para), 9x9x9 16-bit CLUT, and identity B curves
        constexpr std::size_t G = 9;
        const vBytes id_curv{'c', 'u', 'r', 'v', 0, 0, 0, 0, 0, 0, 0, 0};  // 12 bytes
        const std::size_t b_off = 32;
        const std::size_t a_off = b_off + 3 * 12;      // 68
        const std::size_t clut_off = a_off + 3 * 32;   // 164
        a2b = {'m', 'A', 'B', ' ', 0, 0, 0, 0, 3, 3, 0, 0};
        appendBe32(a2b, static_cast<std::uint32_t>(b_off));
        appendBe32(a2b, 0);
        appendBe32(a2b, 0);
        appendBe32(a2b, static_cast<std::uint32_t>(clut_off));
        appendBe32(a2b, static_cast<std::uint32_t>(a_off));
        for (int c = 0; c < 3; ++c) a2b.insert(a2b.end(), id_curv.begin(), id_curv.end());
        for (int c = 0; c < 3; ++c) a2b.insert(a2b.end(), SRGB_PARA_BYTES.begin(), SRGB_PARA_BYTES.end());
        std::array<Byte, 20> clut_hdr{};
        clut_hdr[0] = static_cast<Byte>(G);
        clut_hdr[1] = static_cast<Byte>(G);
        clut_hdr[2] = static_cast<Byte>(G);
        clut_hdr[16] = 2;  // 16-bit precision
        a2b.insert(a2b.end(), clut_hdr.begin(), clut_hdr.end());
        for (std::size_t ir = 0; ir < G; ++ir) {
            const double lr = static_cast<double>(ir) / static_cast<double>(G - 1);
            for (std::size_t ig = 0; ig < G; ++ig) {
                const double lg = static_cast<double>(ig) / static_cast<double>(G - 1);
                for (std::size_t ib = 0; ib < G; ++ib) {
                    const double lb = static_cast<double>(ib) / static_cast<double>(G - 1);
                    const double X = P3[0][0] * lr + P3[0][1] * lg + P3[0][2] * lb;
                    const double Y = P3[1][0] * lr + P3[1][1] * lg + P3[1][2] * lb;
                    const double Z = P3[2][0] * lr + P3[2][1] * lg + P3[2][2] * lb;
                    if (!use_lab) {
                        for (const double v : {X, Y, Z}) {
                            appendBe16(a2b, static_cast<std::uint16_t>(std::clamp(static_cast<int>(std::lround(v * 32768.0)), 0, 65535)));
                        }
                    } else {
                        const auto lab = xyz_to_lab(X, Y, Z);
                        appendBe16(a2b, static_cast<std::uint16_t>(std::clamp(static_cast<int>(std::lround(lab[0] * 65535.0 / 100.0)), 0, 65535)));
                        appendBe16(a2b, static_cast<std::uint16_t>(std::clamp(static_cast<int>(std::lround((lab[1] + 128.0) * 65535.0 / 255.0)), 0, 65535)));
                        appendBe16(a2b, static_cast<std::uint16_t>(std::clamp(static_cast<int>(std::lround((lab[2] + 128.0) * 65535.0 / 255.0)), 0, 65535)));
                    }
                }
            }
        }
    }

    std::array<Byte, 12> d50{};
    std::copy_n(WTPT_D50_BYTES.data() + 8, 12, d50.begin());
    std::vector<std::pair<Tag4, vBytes>> tags{
        {TAG_DESC, makeMlucAsciiTag("CLUT")},
        {TAG_CPRT, makeMlucAsciiTag("CC0")},
        {TAG_WTPT, vBytes(WTPT_D50_BYTES.begin(), WTPT_D50_BYTES.end())},
        {TAG_A2B0, a2b},
    };
    vBytes prof = buildIccV4Profile(TAG_RGB, 0, d50, tags);
    if (use_lab) {
        std::copy(TAG_LAB.begin(), TAG_LAB.end(), prof.begin() + 20);
    }
    return prof;
}

void testIccProfileExtractionAndResolution() {
    using namespace icc_profile;
    using namespace icc_profile::detail;

    const vBytes srgb = makeDefaultSrgbIccProfile();
    const vBytes sgray = makeDefaultGrayIccProfile();
    require(srgb.size() == 480 && sgray.size() == 308, "unexpected default sRGB/sGray ICC sizes");

    // Multi-chunk out-of-order APP2 extraction (3/3, 1/3, 2/3)
    const vBytes base_rgb = makeSolidJpeg(512, 512, {128, 189, 119}, false, false);
    const std::span<const Byte> c1(srgb.data(), 160);
    const std::span<const Byte> c2(srgb.data() + 160, 160);
    const std::span<const Byte> c3(srgb.data() + 320, 160);
    vBytes multi_app2 = insertAfterSoi(base_rgb, wrapIccApp2Chunk(c2, 2, 3));
    multi_app2 = insertAfterSoi(multi_app2, wrapIccApp2Chunk(c1, 1, 3));
    multi_app2 = insertAfterSoi(multi_app2, wrapIccApp2Chunk(c3, 3, 3));
    const auto extracted = extractSourceIccProfile(multi_app2, 3);
    require(extracted.has_value() && *extracted == srgb, "multi-chunk ICC extraction failed");

    // Reject mismatched RGB profile on 1-component grayscale JPEG, and duplicate/incomplete chunks.
    require(!extractSourceIccProfile(multi_app2, 1).has_value(), "RGB ICC must be rejected on grayscale cover");
    vBytes missing_chunk = insertAfterSoi(base_rgb, wrapIccApp2Chunk(c1, 1, 3));
    missing_chunk = insertAfterSoi(missing_chunk, wrapIccApp2Chunk(c3, 3, 3));
    require(!extractSourceIccProfile(missing_chunk, 3).has_value(), "incomplete multi-chunk ICC must be rejected");
    vBytes dup_chunk = insertAfterSoi(multi_app2, wrapIccApp2Chunk(c1, 1, 3));
    require(!extractSourceIccProfile(dup_chunk, 3).has_value(), "duplicate chunk ICC must be rejected");

    // Untagged resolution: RGB uses default template (empty), Grayscale builds mntrGRAY.
    const auto res_untagged_rgb = resolveCoverIccForDefaultMode(3, {});
    require(res_untagged_rgb.embeddable_icc.empty() && !res_untagged_rgb.needs_pixel_conversion,
            "untagged RGB resolution mismatch");
    require(res_untagged_rgb.source == ResolvedIccSource::builtin, "untagged RGB must report the built-in profile");
    const auto res_untagged_gray = resolveCoverIccForDefaultMode(1, {});
    require(res_untagged_gray.source == ResolvedIccSource::builtin, "untagged gray must report a fresh profile");
    require(!res_untagged_gray.embeddable_icc.empty() && !res_untagged_gray.needs_pixel_conversion &&
            res_untagged_gray.embeddable_icc.size() <= MAX_DEFAULT_EMBEDDABLE_ICC_BYTES,
            "untagged gray resolution mismatch");
    require(std::ranges::equal(std::span(res_untagged_gray.embeddable_icc).subspan(12, 8), ICC_GRAY_PROFILE_SIGNATURE),
            "untagged gray ICC does not carry mntrGRAY");

    // Verify findDefaultIccSignatureIndex accepts mntrGRAY template as well as mntrRGB.
    vBytes gray_tmpl(DEFAULT_METADATA_PREFIX_BYTES, 0);
    gray_tmpl[0] = 0xFF; gray_tmpl[1] = 0xD8; gray_tmpl[2] = 0xFF; gray_tmpl[3] = 0xE2;
    gray_tmpl[4] = 0xFF; gray_tmpl[5] = 0xFF;
    std::copy(res_untagged_gray.embeddable_icc.begin(), res_untagged_gray.embeddable_icc.end(),
              gray_tmpl.begin() + static_cast<std::ptrdiff_t>(icc_layout::INITIAL_HEADER_BYTES));
    std::copy(JDVRIF_SIGNATURE.begin(), JDVRIF_SIGNATURE.end(),
              gray_tmpl.begin() + static_cast<std::ptrdiff_t>(DEFAULT_JDVRIF_SIGNATURE_INDEX_ABS));
    const auto found_gray = findDefaultIccSignatureIndex(gray_tmpl);
    require(found_gray.has_value() && *found_gray == DEFAULT_ICC_SIGNATURE_INDEX_ABS,
            "findDefaultIccSignatureIndex did not recognize mntrGRAY template");

    // Verify isRetiredBlueskyImage matches both raw and JFIF-prepended retired -b images,
    // while rejecting truncated APP1 lengths and non-JPEG headers.
    {
        vBytes bsky(1024, 0);
        bsky[0] = 0xFF; bsky[1] = 0xD8; bsky[2] = 0xFF; bsky[3] = 0xE1;
        bsky[4] = 0x03; bsky[5] = 0xFA;
        std::copy(JDVRIF_SIGNATURE.begin(), JDVRIF_SIGNATURE.end(), bsky.begin() + 453);
        require(isRetiredBlueskyImage(bsky), "isRetiredBlueskyImage missed offset-0 APP1");

        constexpr std::array<Byte, 18> JFIF_APP0{
            0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00,
            0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00
        };
        vBytes bsky_jfif;
        bsky_jfif.insert(bsky_jfif.end(), bsky.begin(), bsky.begin() + 2);
        bsky_jfif.insert(bsky_jfif.end(), JFIF_APP0.begin(), JFIF_APP0.end());
        bsky_jfif.insert(bsky_jfif.end(), bsky.begin() + 2, bsky.end());
        require(isRetiredBlueskyImage(bsky_jfif),
                "isRetiredBlueskyImage missed APP1 behind prepended JFIF APP0");

        vBytes short_app1 = bsky;
        short_app1[4] = 0x00; short_app1[5] = 0x20;
        require(!isRetiredBlueskyImage(short_app1),
                "isRetiredBlueskyImage matched APP1 shorter than signature offset");
    }

    // Tier 1: <= 716B preserved verbatim
    const auto res_tier1 = resolveCoverIccForDefaultMode(3, srgb);
    require(res_tier1.embeddable_icc == srgb && !res_tier1.needs_pixel_conversion, "Tier 1 preservation failed");
    require(res_tier1.source == ResolvedIccSource::source_verbatim, "Tier 1 must report the source profile kept verbatim");

    // Tier 2a: > 716B 1024-point sRGB curv compacts cleanly to <= 716B using sRGB para
    std::array<Byte, 12> d50{};
    std::copy_n(WTPT_D50_BYTES.data() + 8, 12, d50.begin());
    const vBytes curv_srgb_1024 = makeCurvTag(1024, 2.2, true);
    const vBytes large_srgb = buildIccV4Profile(TAG_RGB, 0, d50, {
        {TAG_DESC, makeMlucAsciiTag("Large sRGB IEC61966-2.1")},
        {TAG_CPRT, makeMlucAsciiTag("CC0")},
        {TAG_WTPT, vBytes(WTPT_D50_BYTES.begin(), WTPT_D50_BYTES.end())},
        {TAG_CHAD, vBytes(CHAD_D65_D50_BYTES.begin(), CHAD_D65_D50_BYTES.end())},
        {TAG_RXYZ, vBytes(SRGB_RXYZ_BYTES.begin(), SRGB_RXYZ_BYTES.end())},
        {TAG_GXYZ, vBytes(SRGB_GXYZ_BYTES.begin(), SRGB_GXYZ_BYTES.end())},
        {TAG_BXYZ, vBytes(SRGB_BXYZ_BYTES.begin(), SRGB_BXYZ_BYTES.end())},
        {TAG_RTRC, curv_srgb_1024},
        {TAG_GTRC, curv_srgb_1024},
        {TAG_BTRC, curv_srgb_1024},
    });
    require(large_srgb.size() > MAX_DEFAULT_EMBEDDABLE_ICC_BYTES, "expected >716B large sRGB fixture");
    const auto res_t2_srgb = resolveCoverIccForDefaultMode(3, large_srgb);
    require(!res_t2_srgb.needs_pixel_conversion &&
            res_t2_srgb.embeddable_icc.size() <= MAX_DEFAULT_EMBEDDABLE_ICC_BYTES &&
            !res_t2_srgb.embeddable_icc.empty(),
            "Tier 2 sRGB compaction failed");
    require(res_t2_srgb.source == ResolvedIccSource::source_compacted, "Tier 2 must report a rebuilt profile");
    {
        // The rebuilt profile keeps colorimetry only: the source description is gone,
        // while chromatic adaptation ('chad') is preserved byte-for-byte.
        const vBytes source_desc = makeMlucAsciiTag("Large sRGB IEC61966-2.1");
        const std::span<const Byte> needle(source_desc.data() + 28, source_desc.size() - 28);
        require(std::ranges::search(res_t2_srgb.embeddable_icc, needle.first(16)).empty(),
                "Tier 2 rebuilt profile still carries the source description");
        const auto parsed_t2_srgb = parseValidatedIcc(res_t2_srgb.embeddable_icc, 3);
        require(parsed_t2_srgb.has_value(), "Tier 2 rebuilt profile failed validation");
        const auto rebuilt_chad = parsed_t2_srgb->findTag(TAG_CHAD);
        require(rebuilt_chad.has_value() && std::ranges::equal(*rebuilt_chad, CHAD_D65_D50_BYTES),
                "Tier 2 rebuilt profile dropped or altered the chad tag");
    }

    // Tier 2b: > 716B 3 distinct RGB 512-entry curves compact cleanly to <= 716B
    const vBytes distinct_rgb = buildIccV4Profile(TAG_RGB, 0, d50, {
        {TAG_DESC, makeMlucAsciiTag("DistinctTRCs")},
        {TAG_CPRT, makeMlucAsciiTag("CC0")},
        {TAG_WTPT, vBytes(WTPT_D50_BYTES.begin(), WTPT_D50_BYTES.end())},
        {TAG_RXYZ, vBytes(SRGB_RXYZ_BYTES.begin(), SRGB_RXYZ_BYTES.end())},
        {TAG_GXYZ, vBytes(SRGB_GXYZ_BYTES.begin(), SRGB_GXYZ_BYTES.end())},
        {TAG_BXYZ, vBytes(SRGB_BXYZ_BYTES.begin(), SRGB_BXYZ_BYTES.end())},
        {TAG_RTRC, makeCurvTag(512, 1.8, false)},
        {TAG_GTRC, makeCurvTag(512, 2.0, false)},
        {TAG_BTRC, makeCurvTag(512, 2.4, false)},
    });
    require(distinct_rgb.size() > MAX_DEFAULT_EMBEDDABLE_ICC_BYTES, "expected >716B distinct TRC fixture");
    const auto res_t2_distinct = resolveCoverIccForDefaultMode(3, distinct_rgb);
    require(!res_t2_distinct.needs_pixel_conversion &&
            res_t2_distinct.embeddable_icc.size() <= MAX_DEFAULT_EMBEDDABLE_ICC_BYTES,
            "Tier 2 distinct 3-channel compaction failed");
    {
        // Each channel must retain its own distinct curve (never collapse gTRC/bTRC onto rTRC).
        const auto parsed_distinct = parseValidatedIcc(res_t2_distinct.embeddable_icc, 3);
        require(parsed_distinct.has_value(), "Tier 2 distinct rebuilt profile failed validation");
        const auto rtrc = parsed_distinct->findTag(TAG_RTRC);
        const auto gtrc = parsed_distinct->findTag(TAG_GTRC);
        const auto btrc = parsed_distinct->findTag(TAG_BTRC);
        require(rtrc && gtrc && btrc, "Tier 2 distinct rebuilt profile missing TRC tag");
        require(std::abs(evalTrcTag(*rtrc, 0.5) - std::pow(0.5, 1.8)) < 0.01 &&
                std::abs(evalTrcTag(*gtrc, 0.5) - std::pow(0.5, 2.0)) < 0.01 &&
                std::abs(evalTrcTag(*btrc, 0.5) - std::pow(0.5, 2.4)) < 0.01,
                "Tier 2 distinct rebuilt profile altered or reused per-channel TRCs");
        const IccToDefaultSrgbConverter src_conv(3, distinct_rgb);
        const IccToDefaultSrgbConverter rebuilt_conv(3, res_t2_distinct.embeddable_icc);
        const auto expected_mid = src_conv.mapRgb(128, 128, 128);
        const auto actual_mid = rebuilt_conv.mapRgb(128, 128, 128);
        for (std::size_t ch = 0; ch < 3; ++ch) {
            require(std::abs(static_cast<int>(actual_mid[ch]) - static_cast<int>(expected_mid[ch])) <= 2,
                    "Tier 2 distinct rebuilt profile midtone color diverged from source");
        }
    }

    // Parametric curve type 4 offsets (e on power branch, f on linear branch) and type 2 offset c.
    {
        const auto make_para = [](std::uint16_t ft, std::initializer_list<double> params) {
            vBytes tag{'p', 'a', 'r', 'a', 0, 0, 0, 0};
            appendBe16(tag, ft);
            appendBe16(tag, 0);
            for (const double v : params) {
                const auto fixed = static_cast<std::int32_t>(std::llround(v * 65536.0));
                appendBe32(tag, static_cast<std::uint32_t>(fixed));
            }
            return tag;
        };

        const vBytes para2 = make_para(2, {2.0, 0.8, 0.0, 0.2});
        require(std::abs(evalTrcTag(para2, 0.5) - 0.36) < 1e-3, "para type 2 offset c ignored");

        // Type 4: y = c*x + f for x < d, else (a*x + b)^g + e.
        const vBytes para4 = make_para(4, {2.0, 0.8, 0.0, 0.2, 0.4, 0.25, 0.15});
        require(std::abs(evalTrcTag(para4, 0.2) - 0.19) < 1e-3, "para type 4 linear offset f ignored");
        require(std::abs(evalTrcTag(para4, 0.7) - 0.5636) < 1e-3, "para type 4 power offset e ignored");

        const vBytes gray_para4 = buildIccV4Profile(TAG_GRAY, 0, d50, {
            {TAG_DESC, makeMlucAsciiTag("Para4Gray")},
            {TAG_CPRT, makeMlucAsciiTag("CC0")},
            {TAG_WTPT, vBytes(WTPT_D50_BYTES.begin(), WTPT_D50_BYTES.end())},
            {TAG_KTRC, para4},
        });
        const IccToDefaultSrgbConverter gray_conv(1, gray_para4);
        const Byte exp_low = unitToByte(srgbOetf(0.2 * (51.0 / 255.0) + 0.15));
        const Byte exp_high = unitToByte(srgbOetf(std::pow(0.8 * (178.0 / 255.0), 2.0) + 0.25));
        require(std::abs(static_cast<int>(gray_conv.mapGray(51)) - static_cast<int>(exp_low)) <= 1 &&
                std::abs(static_cast<int>(gray_conv.mapGray(178)) - static_cast<int>(exp_high)) <= 1,
                "ICC converter ignored para type 4 offset e or f on grayscale profile");

        const vBytes rgb_para4 = buildIccV4Profile(TAG_RGB, 0, d50, {
            {TAG_DESC, makeMlucAsciiTag("Para4RGB")},
            {TAG_CPRT, makeMlucAsciiTag("CC0")},
            {TAG_WTPT, vBytes(WTPT_D50_BYTES.begin(), WTPT_D50_BYTES.end())},
            {TAG_RXYZ, vBytes(SRGB_RXYZ_BYTES.begin(), SRGB_RXYZ_BYTES.end())},
            {TAG_GXYZ, vBytes(SRGB_GXYZ_BYTES.begin(), SRGB_GXYZ_BYTES.end())},
            {TAG_BXYZ, vBytes(SRGB_BXYZ_BYTES.begin(), SRGB_BXYZ_BYTES.end())},
            {TAG_RTRC, para4},
            {TAG_GTRC, para4},
            {TAG_BTRC, para4},
        });
        const IccToDefaultSrgbConverter rgb_conv(3, rgb_para4);
        const auto mapped_p4 = rgb_conv.mapRgb(51, 178, 51);
        require(std::abs(static_cast<int>(mapped_p4[0]) - static_cast<int>(exp_low)) <= 2 &&
                std::abs(static_cast<int>(mapped_p4[1]) - static_cast<int>(exp_high)) <= 2 &&
                std::abs(static_cast<int>(mapped_p4[2]) - static_cast<int>(exp_low)) <= 2,
                "ICC converter ignored para type 4 offset e or f on RGB profile");
    }

    // Tier 2c: > 716B 1024-entry grayscale gamma-1.8 curv compacts cleanly
    const vBytes large_gray = buildIccV4Profile(TAG_GRAY, 0, d50, {
        {TAG_DESC, makeMlucAsciiTag("Gamma 1.8 Gray")},
        {TAG_CPRT, makeMlucAsciiTag("CC0")},
        {TAG_WTPT, vBytes(WTPT_D50_BYTES.begin(), WTPT_D50_BYTES.end())},
        {TAG_KTRC, makeCurvTag(1024, 1.8, false)},
    });
    require(large_gray.size() > MAX_DEFAULT_EMBEDDABLE_ICC_BYTES, "expected >716B gray fixture");
    const auto res_t2_gray = resolveCoverIccForDefaultMode(1, large_gray);
    require(!res_t2_gray.needs_pixel_conversion &&
            res_t2_gray.embeddable_icc.size() <= MAX_DEFAULT_EMBEDDABLE_ICC_BYTES,
            "Tier 2 gray compaction failed");

    // Tier 3: mft2 XYZ, mft2 Lab, mAB XYZ, mAB Lab conversion accuracy & unsupported mpet rejection
    for (const auto& [use_lab, use_mab] : std::array<std::pair<bool, bool>, 4>{{
             {false, false}, {true, false}, {false, true}, {true, true}}}) {
        const vBytes clut_prof = makeSyntheticClutIcc(use_lab, use_mab);
        require(clut_prof.size() > MAX_DEFAULT_EMBEDDABLE_ICC_BYTES, "CLUT fixture must exceed 716B");
        const auto res_t3 = resolveCoverIccForDefaultMode(3, clut_prof);
        require(res_t3.needs_pixel_conversion && res_t3.embeddable_icc.empty(),
                "expected Tier 3 pixel conversion for CLUT ICC");
        require(res_t3.source == ResolvedIccSource::converted, "Tier 3 must report conversion");
        const IccToDefaultSrgbConverter conv(3, clut_prof);
        const auto mapped = conv.mapRgb(210, 80, 160);
        require(std::abs(static_cast<int>(mapped[0]) - 227) <= 3 &&
                std::abs(static_cast<int>(mapped[1]) - 67) <= 4 &&
                std::abs(static_cast<int>(mapped[2]) - 163) <= 3,
                "Tier 3 CLUT conversion accuracy out of tolerance");
    }
    // Tier 3b: > 716B grayscale kTRC profile with Lab PCS is accepted and maps kTRC as L* (matching LittleCMS).
    {
        vBytes gray_lab_ktrc = buildIccV4Profile(TAG_GRAY, 0, d50, {
            {TAG_DESC, makeMlucAsciiTag("Large Gray Lab kTRC Gamma 2.2")},
            {TAG_CPRT, makeMlucAsciiTag("CC0")},
            {TAG_WTPT, vBytes(WTPT_D50_BYTES.begin(), WTPT_D50_BYTES.end())},
            {TAG_KTRC, makeCurvTag(1024, 2.2, false)},
        });
        // Switch header PCS from 'XYZ ' to 'Lab '.
        std::copy(TAG_LAB.begin(), TAG_LAB.end(), gray_lab_ktrc.begin() + 20);
        require(gray_lab_ktrc.size() > MAX_DEFAULT_EMBEDDABLE_ICC_BYTES, "expected >716B gray Lab fixture");
        const auto res_gray_lab = resolveCoverIccForDefaultMode(1, gray_lab_ktrc);
        require(res_gray_lab.needs_pixel_conversion &&
                res_gray_lab.source == ResolvedIccSource::converted &&
                !res_gray_lab.embeddable_icc.empty() &&
                std::ranges::equal(std::span<const Byte>(res_gray_lab.embeddable_icc).subspan(12, 8),
                                   ICC_GRAY_PROFILE_SIGNATURE),
                "expected Tier 3 conversion to sGray for >716B Gray Lab kTRC profile");
        const IccToDefaultSrgbConverter conv(1, gray_lab_ktrc);
        require(conv.mapGray(0) == 0 && conv.mapGray(255) == 255, "Gray Lab kTRC endpoints mismatch");
        // LittleCMS maps gamma=2.2 Lab kTRC(128/255) -> L* ~= 22.02 -> Y ~= 0.0351 -> sRGB ~= 53.
        const auto expected_xyz = labD50ToXyzD50(std::pow(128.0 / 255.0, 2.2) * 100.0, 0.0, 0.0);
        const Byte expected_mid = unitToByte(srgbOetf(expected_xyz[1]));
        require(std::abs(static_cast<int>(conv.mapGray(128)) - static_cast<int>(expected_mid)) <= 1 &&
                std::abs(static_cast<int>(conv.mapGray(128)) - 53) <= 1,
                "Gray Lab kTRC midtone mismatch");
    }

    const vBytes bad_mpet = makeSyntheticClutIcc(false, false, true);
    bool mpet_threw = false;
    try {
        (void)IccToDefaultSrgbConverter(3, bad_mpet);
    } catch (const std::runtime_error& err) {
        mpet_threw = std::string_view(err.what()).find("unsupported ICC color profile") != std::string_view::npos;
    }
    require(mpet_threw, "unsupported mpet LUT profile must throw a clear Image Error");

    std::cout << "  [2.1 unit] ICC extraction, Tier 1/2 compaction, and Tier 3 CLUT conversion passed\n";
}

void testComponentIdCanonicalization() {
    const std::array<Byte, 3> target_color{130, 0, 247};
    const std::array<Byte, 3> canonical_ycbcr{1, 2, 3};
    const std::array<Byte, 3> rgb_ids{'R', 'G', 'B'};
    const std::array<Byte, 3> zero_based{0, 1, 2};
    const std::array<Byte, 16> adobe_ycbcr{
        0xFF, 0xEE, 0x00, 0x0E, 'A', 'd', 'o', 'b', 'e', 0x00, 0x64, 0x00, 0x00, 0x00, 0x00, 0x01
    };

    const auto rebuild_trimmed = [](const OptimizedCover& cover) {
        vBytes jpg{0xFF, 0xD8};
        const auto v = cover.view();
        jpg.insert(jpg.end(), v.begin(), v.end());
        return jpg;
    };

    const auto check_color_close = [&](const std::array<Byte, 3>& got, const std::array<Byte, 3>& exp, std::string_view label) {
        for (std::size_t c = 0; c < 3; ++c) {
            if (std::abs(static_cast<int>(got[c]) - static_cast<int>(exp[c])) > 3) {
                throw std::runtime_error(std::string(label) + ": color mismatch");
            }
        }
    };

    // 1. Baseline & progressive YCbCr with 'R','G','B' component IDs + JFIF APP0
    for (const bool in_prog : {false, true}) {
        const vBytes base = makeSolidJpeg(512, 512, target_color, false, in_prog);
        const vBytes rgb_id_jfif = rewriteAllComponentIds(base, canonical_ycbcr, rgb_ids);
        check_color_close(decodeCenterPixelStrict(rgb_id_jfif, false), target_color, "input JFIF RGB-IDs");
        for (const bool out_prog : {false, true}) {
            const OptimizedCover opt = transformPrevalidatedDefaultCover(rgb_id_jfif, prevalidateDefaultCover(rgb_id_jfif), out_prog);
            const vBytes trimmed = rebuild_trimmed(opt);
            check_color_close(decodeCenterPixelStrict(trimmed, false), target_color, "output JFIF RGB-IDs");
        }
    }

    // 2. YCbCr with 'R','G','B' component IDs + Adobe APP14 (transform=1), no JFIF
    {
        const vBytes base = makeSolidJpeg(512, 512, target_color, false, false);
        const vBytes with_adobe1 = replaceLeadingApp0(base, adobe_ycbcr);
        const vBytes rgb_id_adobe1 = rewriteAllComponentIds(with_adobe1, canonical_ycbcr, rgb_ids);
        check_color_close(decodeCenterPixelStrict(rgb_id_adobe1, false), target_color, "input Adobe1 RGB-IDs");
        for (const bool out_prog : {false, true}) {
            const OptimizedCover opt = transformPrevalidatedDefaultCover(rgb_id_adobe1, prevalidateDefaultCover(rgb_id_adobe1), out_prog);
            const vBytes trimmed = rebuild_trimmed(opt);
            check_color_close(decodeCenterPixelStrict(trimmed, false), target_color, "output Adobe1 RGB-IDs");
        }
    }

    // 3. YCbCr with (0, 1, 2) component IDs + JFIF APP0 -> zero libjpeg warnings after trim!
    {
        const vBytes base = makeSolidJpeg(512, 512, target_color, false, false);
        const vBytes zero_id_jfif = rewriteAllComponentIds(base, canonical_ycbcr, zero_based);
        const OptimizedCover opt = transformPrevalidatedDefaultCover(zero_id_jfif, prevalidateDefaultCover(zero_id_jfif), false);
        const vBytes trimmed = rebuild_trimmed(opt);
        check_color_close(decodeCenterPixelStrict(trimmed, false), target_color, "output JFIF 0,1,2 IDs");
    }

    // 4. Grayscale with ID 0 -> canonicalized to 1 and gets mntrGRAY ICC profile
    {
        const vBytes base = makeSolidJpeg(512, 512, {128, 128, 128}, true, false);
        const std::array<Byte, 1> id1{1};
        const std::array<Byte, 1> id0{0};
        const vBytes gray_id0 = rewriteAllComponentIds(base, id1, id0);
        const auto pre = prevalidateDefaultCover(gray_id0);
        const OptimizedCover opt = transformPrevalidatedDefaultCover(gray_id0, pre, false);
        require(!pre.embedded_icc_profile().empty() &&
                std::ranges::equal(pre.embedded_icc_profile().subspan(12, 8), ICC_GRAY_PROFILE_SIGNATURE),
                "grayscale prevalidation did not produce mntrGRAY ICC");
        const vBytes trimmed = rebuild_trimmed(opt);
        const auto px = decodeCenterPixelStrict(trimmed, true);
        require(std::abs(static_cast<int>(px[0]) - 128) <= 1, "grayscale canonicalized pixel mismatch");
    }

    // 5. True TJCS_RGB JPEG (both Adobe APP14 transform=0 and raw no-marker 'R','G','B')
    {
        const vBytes raw_rgb_adobe0 = makeSolidJpeg(512, 512, target_color, false, false, true);
        const OptimizedCover opt_adobe0 = transformPrevalidatedDefaultCover(raw_rgb_adobe0, prevalidateDefaultCover(raw_rgb_adobe0), false);
        require(!opt_adobe0.leading_segments().empty(), "expected Adobe APP14 to be preserved for TJCS_RGB");
        check_color_close(decodeCenterPixelStrict(rebuild_trimmed(opt_adobe0), false), target_color, "TJCS_RGB Adobe0");

        const vBytes raw_rgb_nomarker = replaceLeadingApp0(raw_rgb_adobe0, {});
        const OptimizedCover opt_nomarker = transformPrevalidatedDefaultCover(raw_rgb_nomarker, prevalidateDefaultCover(raw_rgb_nomarker), true);
        check_color_close(decodeCenterPixelStrict(rebuild_trimmed(opt_nomarker), false), target_color, "TJCS_RGB raw");
    }

    std::cout << "  [2.2 unit] JPEG component-ID canonicalization passed\n";
}

[[nodiscard]] vBytes decodeFullRgbStrict(std::span<const Byte> jpeg) {
    const auto error = std::make_unique<jpeg_codec::ErrorManager>();
    const auto state = std::make_unique<jpeg_codec::CodecState>();
    const auto pixels = std::make_unique<vBytes>();
    jpeg_codec::install(*error);
    jpeg_codec::rejectWarnings(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "strict full RGB decode failed: ");
    }
    state->openSource(*error, jpeg);
    jpeg_read_header(&state->source, TRUE);
    state->source.out_color_space = JCS_RGB;
    state->source.dct_method = JDCT_ISLOW;
    jpeg_start_decompress(&state->source);
    const std::size_t row_bytes =
        static_cast<std::size_t>(state->source.output_width) *
        static_cast<std::size_t>(state->source.output_components);
    pixels->resize(row_bytes * static_cast<std::size_t>(state->source.output_height));
    while (state->source.output_scanline < state->source.output_height) {
        JSAMPROW ptr = pixels->data() +
            static_cast<std::size_t>(state->source.output_scanline) * row_bytes;
        jpeg_read_scanlines(&state->source, &ptr, 1);
    }
    jpeg_finish_decompress(&state->source);
    return std::move(*pixels);
}

[[nodiscard]] vBytes makeTexturedMidtoneQ75Cover(unsigned int width, unsigned int height) {
    const auto error = std::make_unique<jpeg_codec::ErrorManager>();
    const auto state = std::make_unique<jpeg_codec::CodecState>();
    const auto row = std::make_unique<std::vector<JSAMPLE>>(static_cast<std::size_t>(width) * 3U);
    jpeg_codec::install(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "makeTexturedMidtoneQ75Cover failed: ");
    }
    state->openDestination(*error);
    state->destination.image_width = width;
    state->destination.image_height = height;
    state->destination.input_components = 3;
    state->destination.in_color_space = JCS_RGB;
    jpeg_set_defaults(&state->destination);
    jpeg_set_quality(&state->destination, 75, TRUE);
    state->destination.comp_info[0].h_samp_factor = 2;
    state->destination.comp_info[0].v_samp_factor = 2;
    state->destination.comp_info[1].h_samp_factor = 1;
    state->destination.comp_info[1].v_samp_factor = 1;
    state->destination.comp_info[2].h_samp_factor = 1;
    state->destination.comp_info[2].v_samp_factor = 1;
    state->destination.optimize_coding = FALSE;
    state->destination.write_JFIF_header = FALSE;
    state->destination.write_Adobe_marker = FALSE;
    jpeg_start_compress(&state->destination, TRUE);
    for (unsigned int y = 0; y < height; ++y) {
        for (unsigned int x = 0; x < width; ++x) {
            const std::size_t off = static_cast<std::size_t>(x) * 3U;
            (*row)[off + 0] = static_cast<JSAMPLE>(90U + ((x * 5U + y * 3U) % 70U));
            (*row)[off + 1] = static_cast<JSAMPLE>(85U + ((x * 3U + y * 7U) % 80U));
            (*row)[off + 2] = static_cast<JSAMPLE>(95U + ((x * 7U + y * 2U) % 65U));
        }
        JSAMPROW ptr = row->data();
        jpeg_write_scanlines(&state->destination, &ptr, 1);
    }
    jpeg_finish_compress(&state->destination);
    return state->takeOutput();
}

// Losslessly repacks a JPEG's quantized DCT coefficients into custom sequential
// scans and component DQT slot bindings.
[[nodiscard]] vBytes repackSequentialScans(
    std::span<const Byte> input_jpeg,
    std::span<const jpeg_scan_info> scans,
    std::array<int, 3> comp_slots) {

    const auto error = std::make_unique<jpeg_codec::ErrorManager>();
    const auto state = std::make_unique<jpeg_codec::CodecState>();
    jpeg_codec::install(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "repackSequentialScans failed: ");
    }
    state->openSource(*error, input_jpeg);
    jpeg_read_header(&state->source, TRUE);
    jvirt_barray_ptr* arrays = jpeg_read_coefficients(&state->source);

    state->openDestination(*error);
    jpeg_copy_critical_parameters(&state->source, &state->destination);
    std::array<std::array<UINT16, DCTSIZE2>, 3> saved_tables{};
    for (int c = 0; c < 3; ++c) {
        const JQUANT_TBL* src_tbl = state->source.comp_info[c].quant_table != nullptr
            ? state->source.comp_info[c].quant_table
            : jpeg_codec::componentQuantTable(state->source, c);
        require(src_tbl != nullptr, "repackSequentialScans: missing source quant table");
        std::copy_n(src_tbl->quantval, DCTSIZE2, saved_tables[static_cast<std::size_t>(c)].begin());
    }
    for (int slot = 0; slot < NUM_QUANT_TBLS; ++slot) {
        state->destination.quant_tbl_ptrs[slot] = nullptr;
    }
    for (int c = 0; c < 3; ++c) {
        const int slot = comp_slots[static_cast<std::size_t>(c)];
        require(slot >= 0 && slot < NUM_QUANT_TBLS, "repackSequentialScans: bad slot");
        if (state->destination.quant_tbl_ptrs[slot] == nullptr) {
            state->destination.quant_tbl_ptrs[slot] =
                jpeg_alloc_quant_table(reinterpret_cast<j_common_ptr>(&state->destination));
        }
        std::copy_n(
            saved_tables[static_cast<std::size_t>(c)].data(),
            DCTSIZE2,
            state->destination.quant_tbl_ptrs[slot]->quantval);
        state->destination.quant_tbl_ptrs[slot]->sent_table = FALSE;
        state->destination.comp_info[c].quant_tbl_no = slot;
    }
    state->destination.scan_info = scans.data();
    state->destination.num_scans = static_cast<int>(scans.size());
    state->destination.write_JFIF_header = FALSE;
    state->destination.write_Adobe_marker = FALSE;
    state->destination.optimize_coding = FALSE;
    jpeg_write_coefficients(&state->destination, arrays);
    jpeg_finish_compress(&state->destination);
    jpeg_finish_decompress(&state->source);
    return state->takeOutput();
}

struct DqtMoveRule {
    Byte slot{0};
    std::size_t target_scan{0};
    bool drop{false};
    std::optional<Byte> rename_slot{};
    bool mutate_dc{false};
};

// Relocates (or drops/renames/mutates) specified header DQT tables so they appear
// immediately before their designated SOS scan index (0-based).
[[nodiscard]] vBytes rewriteMultiScanDqts(
    std::span<const Byte> jpeg,
    std::span<const DqtMoveRule> rules,
    std::optional<std::size_t> truncate_before_scan = std::nullopt) {

    require(hasJpegSoi(jpeg), "rewriteMultiScanDqts: missing SOI");
    struct PendingInsert {
        std::size_t target_scan{0};
        vBytes segment{};
    };
    std::vector<PendingInsert> inserts;
    vBytes out{0xFF, 0xD8};

    std::size_t pos = 2;
    std::size_t scan_index = 0;
    while (pos < jpeg.size()) {
        const auto m = nextJpegMarker(jpeg, pos);
        require(m.has_value(), "rewriteMultiScanDqts: bad marker");
        if (m->marker == JPEG_MARKER_EOI) {
            out.push_back(0xFF);
            out.push_back(JPEG_MARKER_EOI);
            break;
        }
        if (markerHasNoLength(m->marker)) {
            out.insert(out.end(),
                jpeg.begin() + static_cast<std::ptrdiff_t>(pos),
                jpeg.begin() + static_cast<std::ptrdiff_t>(m->after_marker));
            pos = m->after_marker;
            continue;
        }
        const auto end = jpegSegmentEndAt(jpeg, m->after_marker);
        require(end.has_value(), "rewriteMultiScanDqts: truncated segment");
        const std::size_t pay = m->after_marker + 2;

        if (m->marker == JPEG_MARKER_DQT && scan_index == 0) {
            std::size_t cur = pay;
            while (cur < *end) {
                const Byte spec = jpeg[cur++];
                const unsigned int prec = spec >> 4U;
                const Byte slot = static_cast<Byte>(spec & 0x0FU);
                require(prec == 0U && cur + DCTSIZE2 <= *end, "rewriteMultiScanDqts: expected 8-bit DQT");
                vBytes seg{0xFF, JPEG_MARKER_DQT, 0x00, 0x43, spec};
                seg.insert(seg.end(),
                    jpeg.begin() + static_cast<std::ptrdiff_t>(cur),
                    jpeg.begin() + static_cast<std::ptrdiff_t>(cur + DCTSIZE2));
                cur += DCTSIZE2;

                const DqtMoveRule* matched = nullptr;
                for (const auto& rule : rules) {
                    if (rule.slot == slot) {
                        matched = &rule;
                        break;
                    }
                }
                if (matched == nullptr) {
                    out.insert(out.end(), seg.begin(), seg.end());
                } else if (!matched->drop) {
                    if (matched->rename_slot.has_value()) {
                        seg[4] = *matched->rename_slot;
                    }
                    if (matched->mutate_dc) {
                        seg[5] = static_cast<Byte>(seg[5] == 255U ? 254U : seg[5] + 1U);
                    }
                    inserts.push_back(PendingInsert{matched->target_scan, std::move(seg)});
                }
            }
            pos = *end;
        } else if (isSofMarker(m->marker)) {
            vBytes seg(
                jpeg.begin() + static_cast<std::ptrdiff_t>(pos),
                jpeg.begin() + static_cast<std::ptrdiff_t>(*end));
            const std::size_t seg_pay = (m->after_marker - pos) + 2;
            const std::size_t nf = seg[seg_pay + 5];
            for (std::size_t c = 0; c < nf; ++c) {
                Byte& tbl = seg[seg_pay + 6 + 3 * c + 2];
                for (const auto& rule : rules) {
                    if (rule.rename_slot.has_value() && tbl == rule.slot) {
                        tbl = *rule.rename_slot;
                        break;
                    }
                }
            }
            out.insert(out.end(), seg.begin(), seg.end());
            pos = *end;
        } else if (m->marker == JPEG_MARKER_SOS) {
            if (truncate_before_scan.has_value() && scan_index == *truncate_before_scan) {
                out.push_back(0xFF);
                out.push_back(JPEG_MARKER_EOI);
                break;
            }
            for (const auto& ins : inserts) {
                if (ins.target_scan == scan_index) {
                    out.insert(out.end(), ins.segment.begin(), ins.segment.end());
                }
            }
            ++scan_index;
            std::size_t scan_end = *end;
            while (scan_end < jpeg.size()) {
                if (jpeg[scan_end] != 0xFF) {
                    ++scan_end;
                    continue;
                }
                std::size_t ff = scan_end;
                while (ff + 1 < jpeg.size() && jpeg[ff + 1] == 0xFF) ++ff;
                if (ff + 1 >= jpeg.size()) {
                    scan_end = jpeg.size();
                    break;
                }
                const Byte next = jpeg[ff + 1];
                if (next == 0x00 || (next >= 0xD0 && next <= 0xD7)) {
                    scan_end = ff + 2;
                    continue;
                }
                scan_end = ff;
                break;
            }
            out.insert(out.end(),
                jpeg.begin() + static_cast<std::ptrdiff_t>(pos),
                jpeg.begin() + static_cast<std::ptrdiff_t>(scan_end));
            pos = scan_end;
        } else {
            out.insert(out.end(),
                jpeg.begin() + static_cast<std::ptrdiff_t>(pos),
                jpeg.begin() + static_cast<std::ptrdiff_t>(*end));
            pos = *end;
        }
    }
    return out;
}

void testRedditMultiScanQuantLayouts() {
    constexpr CarrierKey128 KEY{
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
        0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f};
    constexpr CarrierKey128 WRONG_KEY{
        0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78,
        0x89, 0x9a, 0xab, 0xbc, 0xcd, 0xde, 0xef, 0xf0};

    const vBytes q75_cover = makeTexturedMidtoneQ75Cover(512, 512);
    const RedditPreparedCover prep_single = prepareRedditCover(q75_cover);
    require(prep_single.jpeg == q75_cover, "single-scan Q75 cover did not take fast path");

    vBytes kdf_metadata(KDF_METADATA_REGION_BYTES);
    for (std::size_t i = 0; i < kdf_metadata.size(); ++i) {
        kdf_metadata[i] = static_cast<Byte>((i * 29U + 7U) & 0xFFU);
    }
    vBytes secret(1024);
    for (std::size_t i = 0; i < secret.size(); ++i) {
        secret[i] = static_cast<Byte>((i * 73U + 13U) & 0xFFU);
    }
    const vBytes envelope = makeRedditEnvelope(kdf_metadata, secret, true);
    const vBytes embedded_single = embedRedditPayload(prep_single, KEY, envelope);
    const vBytes expected_rgb = decodeFullRgbStrict(embedded_single);

    const auto assert_recovers = [&](std::span<const Byte> carrier, std::string_view label) {
        require(decodeFullRgbStrict(carrier) == expected_rgb,
                std::string(label) + ": decoded RGB pixels differ from single-scan carrier");
        const auto rec = extractRedditEnvelope(carrier, KEY);
        require(rec.has_value() &&
                rec->kdf_metadata == kdf_metadata &&
                rec->encrypted_data == secret &&
                rec->is_compressed,
                std::string(label) + ": Reddit recovery failed");
        require(!extractRedditEnvelope(carrier, WRONG_KEY).has_value(),
                std::string(label) + ": wrong key unexpectedly recovered");
    };
    assert_recovers(embedded_single, "single-scan baseline");

    // 1. Exact Finding 2.3 layout: 2-scan sequential [Y] then [Cb, Cr], chroma DQT before Scan 2.
    std::array<jpeg_scan_info, 2> scans_y_then_c{};
    scans_y_then_c[0].comps_in_scan = 1;
    scans_y_then_c[0].component_index[0] = 0;
    scans_y_then_c[0].Ss = 0;
    scans_y_then_c[0].Se = 63;
    scans_y_then_c[1].comps_in_scan = 2;
    scans_y_then_c[1].component_index[0] = 1;
    scans_y_then_c[1].component_index[1] = 2;
    scans_y_then_c[1].Ss = 0;
    scans_y_then_c[1].Se = 63;

    const vBytes two_scan_header = repackSequentialScans(embedded_single, scans_y_then_c, {0, 1, 1});
    assert_recovers(two_scan_header, "2-scan header DQTs");
    const std::array<DqtMoveRule, 1> move_chroma{{{1, 1, false, std::nullopt, false}}};
    const vBytes late_chroma = rewriteMultiScanDqts(two_scan_header, move_chroma);
    assert_recovers(late_chroma, "2-scan late chroma DQT");

    // 2. 3-scan sequential [Y], [Cb], [Cr] with non-default DQT slots (2, 0, 3) placed before each scan.
    std::array<jpeg_scan_info, 3> scans_three{};
    for (int c = 0; c < 3; ++c) {
        scans_three[static_cast<std::size_t>(c)].comps_in_scan = 1;
        scans_three[static_cast<std::size_t>(c)].component_index[0] = c;
        scans_three[static_cast<std::size_t>(c)].Ss = 0;
        scans_three[static_cast<std::size_t>(c)].Se = 63;
    }
    const vBytes three_scan_hdr = repackSequentialScans(embedded_single, scans_three, {2, 0, 3});
    const std::array<DqtMoveRule, 2> move_cb_cr{{
        {0, 1, false, std::nullopt, false},
        {3, 2, false, std::nullopt, false},
    }};
    const vBytes three_scan_late = rewriteMultiScanDqts(three_scan_hdr, move_cb_cr);
    assert_recovers(three_scan_late, "3-scan non-default late DQT slots (2,0,3)");

    // 3. Chroma-first 2-scan [Cb, Cr] then [Y] with late luma DQT before Scan 2.
    std::array<jpeg_scan_info, 2> scans_c_then_y{};
    scans_c_then_y[0].comps_in_scan = 2;
    scans_c_then_y[0].component_index[0] = 1;
    scans_c_then_y[0].component_index[1] = 2;
    scans_c_then_y[0].Ss = 0;
    scans_c_then_y[0].Se = 63;
    scans_c_then_y[1].comps_in_scan = 1;
    scans_c_then_y[1].component_index[0] = 0;
    scans_c_then_y[1].Ss = 0;
    scans_c_then_y[1].Se = 63;
    const vBytes c_then_y_hdr = repackSequentialScans(embedded_single, scans_c_then_y, {0, 1, 1});
    const std::array<DqtMoveRule, 1> move_luma{{{0, 1, false, std::nullopt, false}}};
    const vBytes late_luma = rewriteMultiScanDqts(c_then_y_hdr, move_luma);
    assert_recovers(late_luma, "chroma-first late luma DQT");

    // 4. ITU-T T.81 B.2.4.1 sequential slot-0 reuse: DQT 0 = luma before Scan 1 [Y],
    //    then DQT 0 = chroma before Scan 2 [Cb, Cr].
    const std::array<DqtMoveRule, 1> reuse_slot0{{{1, 1, false, Byte{0}, false}}};
    const vBytes slot0_reused = rewriteMultiScanDqts(two_scan_header, reuse_slot0);
    assert_recovers(slot0_reused, "sequential slot-0 reuse");

    // 5. Cover preparation & embedding on a 2-scan late-chroma Q75 cover stays on
    //    the lossless coefficient fast path and emits byte-identical output.
    const vBytes cover_two_scan_hdr = repackSequentialScans(q75_cover, scans_y_then_c, {0, 1, 1});
    const vBytes cover_late_chroma = rewriteMultiScanDqts(cover_two_scan_hdr, move_chroma);
    require(decodeFullRgbStrict(cover_late_chroma) == decodeFullRgbStrict(q75_cover),
            "late-chroma cover RGB mismatch");
    const RedditPreparedCover prep_late = prepareRedditCover(cover_late_chroma);
    require(prep_late.jpeg == cover_late_chroma,
            "late-chroma baseline Q75 cover did not stay on lossless coefficient fast path");
    const vBytes emb_from_late = embedRedditPayload(prep_late, KEY, envelope);
    require(emb_from_late == embedded_single,
            "embedding into late-chroma Q75 cover diverged from single-scan cover");
    const RedditPreparedCover meas_late = measureRedditCover(cover_late_chroma);
    require(meas_late.recompression_capacity == prep_late.payload_capacity,
            "measureRedditCover failed on late-chroma Q75 cover");

    // 6. Negative tests:
    // 6a. Non-Q75 late chroma DQT rejected cleanly (returns nullopt).
    const std::array<DqtMoveRule, 1> bad_chroma_rule{{{1, 1, false, std::nullopt, true}}};
    const vBytes bad_late_chroma = rewriteMultiScanDqts(two_scan_header, bad_chroma_rule);
    require(!extractRedditEnvelope(bad_late_chroma, KEY).has_value(),
            "non-Q75 late chroma DQT must be rejected");

    // 6b. Non-Q75 late luma DQT rejected cleanly (returns nullopt).
    const std::array<DqtMoveRule, 1> bad_luma_rule{{{0, 1, false, std::nullopt, true}}};
    const vBytes bad_late_luma = rewriteMultiScanDqts(c_then_y_hdr, bad_luma_rule);
    require(!extractRedditEnvelope(bad_late_luma, KEY).has_value(),
            "non-Q75 late luma DQT must be rejected");

    // 6c. Incomplete 1-scan Y-only file with 3-component SOF0 hitting EOI before Cb/Cr
    //     are scanned must be rejected even when DQT 1 was present in the main header.
    const vBytes y_only_with_hdr_dqt1 = rewriteMultiScanDqts(two_scan_header, {}, std::size_t{1});
    require(!extractRedditEnvelope(y_only_with_hdr_dqt1, KEY).has_value(),
            "incomplete Y-only multi-scan JPEG (with header DQT1) must be rejected");
    const std::array<DqtMoveRule, 1> drop_chroma{{{1, 1, true, std::nullopt, false}}};
    const vBytes y_only_no_dqt1 = rewriteMultiScanDqts(two_scan_header, drop_chroma, std::size_t{1});
    require(!extractRedditEnvelope(y_only_no_dqt1, KEY).has_value(),
            "incomplete Y-only multi-scan JPEG (without DQT1) must be rejected");

    // 6d. Missing late chroma DQT (Scan 2 references undefined slot 1) fails cleanly.
    const vBytes missing_chroma_dqt = rewriteMultiScanDqts(two_scan_header, drop_chroma);
    bool missing_threw = false;
    try {
        (void)extractRedditEnvelope(missing_chroma_dqt, KEY);
    } catch (const std::runtime_error& err) {
        missing_threw = std::string_view(err.what()).find("not defined") != std::string_view::npos;
    }
    require(missing_threw, "missing late chroma DQT must throw libjpeg undefined-table error");

    std::cout << "  [2.3 unit] Reddit multi-scan sequential DQT layouts & negative checks passed\n";
}

[[nodiscard]] vBytes makeNoisyProgressive420Jpeg(
    unsigned int width,
    unsigned int height,
    int quality,
    std::uint32_t seed) {

    const auto error = std::make_unique<jpeg_codec::ErrorManager>();
    const auto state = std::make_unique<jpeg_codec::CodecState>();
    const auto row = std::make_unique<std::vector<JSAMPLE>>(static_cast<std::size_t>(width) * 3U);
    jpeg_codec::install(*error);
    if (setjmp(error->jump) != 0) {
        jpeg_codec::throwAfterLongjmp(*error, *state, "makeNoisyProgressive420Jpeg failed: ");
    }
    state->openDestination(*error);
    state->destination.image_width = width;
    state->destination.image_height = height;
    state->destination.input_components = 3;
    state->destination.in_color_space = JCS_RGB;
    jpeg_set_defaults(&state->destination);
    jpeg_set_quality(&state->destination, quality, TRUE);
    state->destination.optimize_coding = TRUE;
    jpeg_simple_progression(&state->destination);
    jpeg_start_compress(&state->destination, TRUE);
    std::uint32_t rng = seed;
    while (state->destination.next_scanline < state->destination.image_height) {
        for (JSAMPLE& sample : *row) {
            rng = rng * 1664525U + 1013904223U;
            sample = static_cast<JSAMPLE>(rng >> 24U);
        }
        JSAMPROW ptr = row->data();
        jpeg_write_scanlines(&state->destination, &ptr, 1);
    }
    jpeg_finish_compress(&state->destination);
    return state->takeOutput();
}

[[nodiscard]] vBytes withExifOrientation(std::span<const Byte> jpeg, Byte orientation) {
    require(hasJpegSoi(jpeg), "withExifOrientation: missing SOI");
    const std::array<Byte, 38> exif{
        0xFF, 0xE1, 0x00, 0x22,
        'E', 'x', 'i', 'f', 0x00, 0x00,
        'M', 'M', 0x00, 0x2A, 0x00, 0x00, 0x00, 0x08,
        0x00, 0x01,
        0x01, 0x12, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, orientation, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    };
    return insertAfterSoi(jpeg, std::span<const Byte>(exif).first(36));
}

void testTwitterProgressiveSizeMeasurementAndRotatedCover() {
    namespace tw = twitter_steg_internal;

    // 1. Exact byte-length parity between measureProgressiveFromPlanes() and
    //    writeProgressiveFromPlanesReleasing() across MCU-aligned and odd sizes.
    for (const auto& [w, h] : std::array<std::pair<unsigned int, unsigned int>, 2>{{
             {403U, 405U}, {512U, 512U}}}) {
        const vBytes sample = makeNoisyProgressive420Jpeg(w, h, 80, 100U + w);
        tw::PreparedChromaPlanes chroma{};
        const tw::CoefficientImage coeffs = tw::readCoefficients(sample, /*cover=*/true, &chroma);
        const std::size_t measured = tw::measureProgressiveFromPlanes(coeffs.info, coeffs.luminance, chroma);
        const vBytes written = tw::writeProgressiveFromPlanesReleasing(
            coeffs.info,
            std::vector<std::int16_t>(coeffs.luminance),
            tw::PreparedChromaPlanes(chroma));
        require(measured == written.size(), "measureProgressiveFromPlanes size mismatch");
    }

    // 2. Exact Finding 2.5 scenario: 2848x2848 progressive Q80 4:2:0 cover with
    //    EXIF orientation 6 (< 5 MiB input, > 5 MiB baseline normalized intermediate,
    //    < 5 MiB progressive carrier).
    const vBytes raw_prog = makeNoisyProgressive420Jpeg(2848U, 2848U, 80, 2525U);
    const vBytes rotated_cover = withExifOrientation(raw_prog, 6);
    require(rotated_cover.size() <= TWITTER_UPLOAD_SIZE_LIMIT,
            "2.5 test cover unexpectedly exceeded 5 MiB input limit");

    const std::optional<OptimizedCover> normalized =
        normalizeCarrierCover(rotated_cover, DEFAULT_COVER_IMAGE_LIMITS);
    require(normalized.has_value() && normalized->info().orientation_applied,
            "2.5 rotated cover did not run orientation normalization");
    require(normalized->full_view().size() > TWITTER_UPLOAD_SIZE_LIMIT,
            "2.5 baseline intermediate did not cross 5 MiB (fixture did not exercise bug)");

    TwitterPreparedCover prepared = prepareTwitterCover(normalized->full_view());
    const std::size_t expected_prog_size = tw::measureProgressiveFromPlanes(
        prepared.coefficients.info, prepared.coefficients.luminance, prepared.chroma);
    require(prepared.prepared_jpeg_size == expected_prog_size &&
            prepared.prepared_jpeg_size <= TWITTER_UPLOAD_SIZE_LIMIT,
            "2.5 prepareTwitterCover did not measure progressive size within 5 MiB");

    constexpr CarrierKey128 KEY{
        0x25, 0x24, 0x23, 0x22, 0x21, 0x20, 0x1F, 0x1E,
        0x1D, 0x1C, 0x1B, 0x1A, 0x19, 0x18, 0x17, 0x16};
    vBytes kdf_metadata(KDF_METADATA_REGION_BYTES, Byte{0x5A});
    vBytes payload(256, Byte{0x42});
    const vBytes envelope = makeTwitterEnvelope(kdf_metadata, payload, true);
    const vBytes embedded = embedTwitterPayload(std::move(prepared), KEY, envelope);
    require(embedded.size() <= TWITTER_UPLOAD_SIZE_LIMIT,
            "2.5 final embedded progressive JPEG exceeded 5 MiB");
    const auto recovered = extractTwitterEnvelope(embedded, KEY);
    require(recovered.has_value() &&
            recovered->kdf_metadata == kdf_metadata &&
            recovered->encrypted_data == payload &&
            recovered->is_compressed,
            "2.5 rotated progressive X-Twitter carrier failed recovery");

    // 3. Negative check: a cover whose progressive encoding itself exceeds 5 MiB
    //    must still report prepared_jpeg_size > TWITTER_UPLOAD_SIZE_LIMIT.
    const vBytes genuinely_oversize = makeNoisyProgressive420Jpeg(3072U, 3072U, 85, 9999U);
    require(genuinely_oversize.size() > TWITTER_UPLOAD_SIZE_LIMIT,
            "2.5 negative fixture progressive size did not exceed 5 MiB");
    const TwitterPreparedCover oversize_prepared = prepareTwitterCover(genuinely_oversize);
    require(oversize_prepared.prepared_jpeg_size > TWITTER_UPLOAD_SIZE_LIMIT,
            "2.5 genuinely >5 MiB progressive cover was not reported as oversized");

    std::cout << "  [2.5 unit] X-Twitter progressive plane measurement & rotated cover passed\n";
}

// ---------------------------------------------------------------------------
// Stream-size limits on every compression path (performance review item 1).
// ---------------------------------------------------------------------------

[[nodiscard]] vBytes randomBytes(std::size_t size, std::uint64_t seed) {
    vBytes out(size);
    std::uint64_t state = seed | 1U;
    for (Byte& b : out) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        b = static_cast<Byte>(state >> 24);
    }
    return out;
}

// About half compressible: text runs broken up by short random stretches, so
// every slice and chunk produces output and the stream grows steadily.
[[nodiscard]] vBytes mixedBytes(std::size_t size, std::uint64_t seed) {
    constexpr std::string_view TEXT =
        "jdvrif stream limit test: the quick brown fox jumps over the lazy dog 0123456789. ";
    const vBytes noise = randomBytes(size, seed);
    vBytes out(size);
    for (std::size_t i = 0; i < size; ++i) {
        out[i] = (i / 64) % 2 == 0 ? static_cast<Byte>(TEXT[(i * 7 + i / 4096) % TEXT.size()]) : noise[i];
    }
    return out;
}

void writeBinaryFile(const fs::path& path, std::span<const Byte> bytes) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    require(out.good(), "failed to create binary fixture");
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    out.flush();
    require(out.good(), "failed to write binary fixture");
}

[[nodiscard]] double processCpuMs() {
    rusage usage{};
    require(::getrusage(RUSAGE_SELF, &usage) == 0, "getrusage failed");
    const auto ms = [](const timeval& tv) {
        return static_cast<double>(tv.tv_sec) * 1000.0 + static_cast<double>(tv.tv_usec) / 1000.0;
    };
    return ms(usage.ru_utime) + ms(usage.ru_stime);
}

// Exact fit, one byte over and a mid-stream limit for the staged path that
// this process takes for `data` (parallel or streaming, by CPU count). Returns
// the unlimited stream size.
std::size_t checkStagedStreamLimits(const fs::path& dir, const fs::path& input_path, const vBytes& data,
                                    std::string_view label) {
    OpenedInputFile opened = openValidatedFileForRead(input_path);
    require(opened.size == data.size(), std::string(label) + ": unexpected fixture size");

    StagingFile unlimited_stage(dir, "limit_ref");
    const CompressResult unlimited = zlibCompressFileToPath(opened.file, unlimited_stage, opened.size, NO_STREAM_LIMIT);
    require(unlimited.status == CompressStatus::compressed, std::string(label) + ": unlimited stream failed");
    const vBytes reference = readStagedBytes(unlimited_stage);
    const std::size_t full = reference.size();
    require(inflateZlibBytes(reference) == data, std::string(label) + ": unlimited stream does not round-trip");

    // Exact fit: the same stream, byte for byte (the slices' and chunks' bytes
    // never depend on the limit).
    StagingFile exact_stage(dir, "limit_exact");
    const CompressResult exact = zlibCompressFileToPath(opened.file, exact_stage, opened.size, full);
    require(exact.status == CompressStatus::compressed, std::string(label) + ": exact-fit limit refused");
    require(readStagedBytes(exact_stage) == reference, std::string(label) + ": exact-fit stream differs");

    // One byte over: found only at the very end (the trailer is reserved), the
    // lower bound is then the exact size, and nothing past the limit is
    // written.
    StagingFile over_stage(dir, "limit_over");
    const CompressResult over = zlibCompressFileToPath(opened.file, over_stage, opened.size, full - 1U);
    require(over.status == CompressStatus::over_limit, std::string(label) + ": one-byte-over limit accepted");
    require(over.stream_size_at_least == full, std::string(label) + ": one-byte-over lower bound is not exact");
    require(over_stage.size("measure over stage") <= full - 1U, std::string(label) + ": wrote past the limit");

    // Mid-stream: stops at the first write that crosses the limit, with a
    // valid lower bound on the final size.
    const std::size_t half = full / 2U;
    StagingFile half_stage(dir, "limit_half");
    const CompressResult partial = zlibCompressFileToPath(opened.file, half_stage, opened.size, half);
    require(partial.status == CompressStatus::over_limit, std::string(label) + ": half limit accepted");
    require(partial.stream_size_at_least > half && partial.stream_size_at_least <= full,
            std::string(label) + ": half-limit lower bound out of range");
    require(half_stage.size("measure half stage") <= half, std::string(label) + ": wrote past the half limit");

    // Below the smallest zlib stream: settled before anything is written.
    StagingFile tiny_stage(dir, "limit_tiny");
    const CompressResult tiny = zlibCompressFileToPath(opened.file, tiny_stage, opened.size, 7U);
    require(tiny.status == CompressStatus::over_limit && tiny.stream_size_at_least == 8U,
            std::string(label) + ": sub-minimum limit not refused up front");
    require(tiny_stage.size("measure tiny stage") == 0U, std::string(label) + ": sub-minimum limit wrote output");
    return full;
}

void testInMemoryStreamLimit(const fs::path& dir) {
    // Below the parallel threshold: the whole-buffer libdeflate path.
    const vBytes data = mixedBytes(3U * 1024U * 1024U + 321U, 0xA11CE);
    const fs::path input_path = dir / "limit_mem.bin";
    writeBinaryFile(input_path, data);
    OpenedInputFile opened = openValidatedFileForRead(input_path);

    vBytes reference;
    const CompressResult unlimited = tryZlibCompressFileToMemory(opened.file, opened.size, NO_STREAM_LIMIT, reference);
    require(unlimited.status == CompressStatus::compressed, "in-memory: unlimited stream failed");
    require(inflateZlibBytes(reference) == data, "in-memory: unlimited stream does not round-trip");
    const std::size_t full = reference.size();

    vBytes exact;
    const CompressResult exact_result = tryZlibCompressFileToMemory(opened.file, opened.size, full, exact);
    require(exact_result.status == CompressStatus::compressed && exact == reference,
            "in-memory: exact-fit limit (wrapper included) refused or changed the stream");

    vBytes over;
    const CompressResult over_result = tryZlibCompressFileToMemory(opened.file, opened.size, full - 1U, over);
    require(over_result.status == CompressStatus::over_limit, "in-memory: one-byte-over limit accepted");
    require(over_result.stream_size_at_least == full, "in-memory: lower bound is not just past the limit");
    require(over.empty(), "in-memory: over-limit output kept");

    vBytes tiny;
    const CompressResult tiny_result = tryZlibCompressFileToMemory(opened.file, opened.size, 7U, tiny);
    require(tiny_result.status == CompressStatus::over_limit && tiny_result.stream_size_at_least == 8U && tiny.empty(),
            "in-memory: sub-minimum limit not refused up front");

    // Incompressible input against the keep-the-smaller limit (input size - 1).
    const vBytes noise = randomBytes(2U * 1024U * 1024U, 0xBEEF);
    const fs::path noise_path = dir / "limit_mem_noise.bin";
    writeBinaryFile(noise_path, noise);
    OpenedInputFile noise_opened = openValidatedFileForRead(noise_path);
    vBytes noise_out;
    const CompressResult noise_result =
        tryZlibCompressFileToMemory(noise_opened.file, noise_opened.size, noise_opened.size - 1U, noise_out);
    require(noise_result.status == CompressStatus::over_limit && noise_out.empty(),
            "in-memory: incompressible input not refused under the smaller-of-two limit");
    std::cout << "  [perf 1 unit] whole-buffer libdeflate limit: exact fit, one over, sub-minimum passed\n";
}

void testParallelStreamLimit(const fs::path& dir) {
    if (worker_team::availableCpus() < 3U) {
        std::cout << "  [perf 1 unit] parallel limit test skipped (fewer than 3 CPUs)\n";
        return;
    }
    // 21 slices, the last one short: multiple frames, each a separate check.
    const vBytes data = mixedBytes(20U * 1024U * 1024U + 777U, 0xC0FFEE);
    const fs::path input_path = dir / "limit_parallel.bin";
    writeBinaryFile(input_path, data);
    {
        OpenedInputFile opened = openValidatedFileForRead(input_path);
        vBytes memory;
        require(tryZlibCompressFileToMemory(opened.file, opened.size, NO_STREAM_LIMIT, memory).status ==
                    CompressStatus::needs_staging && memory.empty(),
                "parallel: fixture did not take the staged path");
    }
    const std::size_t full = checkStagedStreamLimits(dir, input_path, data, "parallel");
    std::cout << "  [perf 1 unit] parallel deflate limit: 21 slices, exact fit and one over at " << full
              << " bytes passed\n";
}

// The streaming path runs only when slicing does not pay. availableCpus() is
// cached per process, so it is exercised in a child pinned to one CPU before
// anything in this process has asked.
void testStreamingStreamLimitInChild(const fs::path& dir) {
    const pid_t child = ::fork();
    require(child >= 0, "fork failed");
    if (child == 0) {
        int code = 0;
        try {
            cpu_set_t one{};
            CPU_ZERO(&one);
            cpu_set_t allowed{};
            CPU_ZERO(&allowed);
            require(::sched_getaffinity(0, sizeof(allowed), &allowed) == 0, "sched_getaffinity failed");
            for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
                if (CPU_ISSET(cpu, &allowed)) {
                    CPU_SET(cpu, &one);
                    break;
                }
            }
            require(::sched_setaffinity(0, sizeof(one), &one) == 0, "sched_setaffinity failed");
            require(worker_team::availableCpus() == 1U, "child is not pinned to one CPU");
            // Several 2 MiB input chunks, so the stream is written in pieces.
            const vBytes data = mixedBytes(6U * 1024U * 1024U + 123U, 0x5EED);
            const fs::path input_path = dir / "limit_stream.bin";
            writeBinaryFile(input_path, data);
            (void)checkStagedStreamLimits(dir, input_path, data, "streaming");
        } catch (const std::exception& err) {
            std::cerr << "streaming child: " << err.what() << "\n";
            code = 1;
        }
        std::cout.flush();
        ::_exit(code);
    }
    int status = 0;
    while (::waitpid(child, &status, 0) < 0) {
        require(errno == EINTR, "waitpid failed");
    }
    require(WIFEXITED(status) && WEXITSTATUS(status) == 0, "streaming limit child failed");
    std::cout << "  [perf 1 unit] streaming zlib limit (single CPU): exact fit, one over, mid-stream passed\n";
}

// A tight limit on an incompressible input ends the queued work: one slice
// settles it, so it costs a small fraction of the full pass. A large but
// compressible input under the same limit is still accepted.
void testTightLimitStopsQueuedWork(const fs::path& dir) {
    constexpr std::size_t TIGHT_LIMIT = 175'245;
    constexpr std::size_t SIZE = 32U * 1024U * 1024U;
    const fs::path noise_path = dir / "limit_tight_noise.bin";
    writeBinaryFile(noise_path, randomBytes(SIZE, 0xD1CE));
    OpenedInputFile noise = openValidatedFileForRead(noise_path);

    const double full_start = processCpuMs();
    StagingFile full_stage(dir, "tight_full");
    const CompressResult full = zlibCompressFileToPath(noise.file, full_stage, noise.size, NO_STREAM_LIMIT);
    const double full_cpu = processCpuMs() - full_start;
    require(full.status == CompressStatus::compressed, "tight: unlimited pass failed");
    const std::size_t full_size = full_stage.size("measure tight full stage");

    const double tight_start = processCpuMs();
    StagingFile tight_stage(dir, "tight_limited");
    const CompressResult tight = zlibCompressFileToPath(noise.file, tight_stage, noise.size, TIGHT_LIMIT);
    const double tight_cpu = processCpuMs() - tight_start;
    require(tight.status == CompressStatus::over_limit, "tight: incompressible input accepted");
    require(tight.stream_size_at_least > TIGHT_LIMIT && tight.stream_size_at_least <= full_size,
            "tight: lower bound out of range");
    require(tight_stage.size("measure tight stage") <= TIGHT_LIMIT, "tight: wrote past the limit");
    require(tight_cpu * 4.0 < full_cpu, "tight: limited run did not stop the queued work early");
    std::cout << "  [perf 1 unit] tight limit on 32 MiB random: " << static_cast<long>(tight_cpu) << " ms CPU vs "
              << static_cast<long>(full_cpu) << " ms unlimited; lower bound " << tight.stream_size_at_least << "\n";

    const vBytes zeros(SIZE, Byte{0});
    const fs::path zeros_path = dir / "limit_tight_zeros.bin";
    writeBinaryFile(zeros_path, zeros);
    OpenedInputFile zeros_opened = openValidatedFileForRead(zeros_path);
    StagingFile zeros_stage(dir, "tight_zeros");
    const CompressResult zeros_result =
        zlibCompressFileToPath(zeros_opened.file, zeros_stage, zeros_opened.size, TIGHT_LIMIT);
    require(zeros_result.status == CompressStatus::compressed, "tight: large compressible input refused");
    require(zeros_stage.size("measure zeros stage") <= TIGHT_LIMIT, "tight: compressible stream over the limit");
    require(inflateZlibStaged(zeros_stage) == zeros, "tight: compressible stream does not round-trip");
}

// Refused thread creation only shrinks the team: the limit logic, the bytes
// and the lower bound are unchanged with the caller deflating alone.
void testStreamLimitUnderThreadRefusal(const fs::path& dir) {
    if (worker_team::availableCpus() < 3U || ::geteuid() == 0) {
        std::cout << "  [perf 1 unit] thread-refusal limit test skipped (needs 3+ CPUs, non-root)\n";
        return;
    }
    const vBytes data = mixedBytes(18U * 1024U * 1024U + 5U, 0xFACE);
    const fs::path input_path = dir / "limit_refusal.bin";
    writeBinaryFile(input_path, data);
    OpenedInputFile opened = openValidatedFileForRead(input_path);
    StagingFile reference_stage(dir, "refusal_ref");
    require(zlibCompressFileToPath(opened.file, reference_stage, opened.size, NO_STREAM_LIMIT).status ==
                CompressStatus::compressed,
            "refusal: reference pass failed");
    const vBytes reference = readStagedBytes(reference_stage);
    const std::size_t full = reference.size();

    rlimit saved{};
    require(::getrlimit(RLIMIT_NPROC, &saved) == 0, "getrlimit(RLIMIT_NPROC) failed");
    struct Restore {
        rlimit saved;
        ~Restore() { (void)::setrlimit(RLIMIT_NPROC, &saved); }
    } restore{saved};
    rlimit tight = saved;
    tight.rlim_cur = 1;
    require(::setrlimit(RLIMIT_NPROC, &tight) == 0, "setrlimit(RLIMIT_NPROC) failed");
    bool refused = false;
    try {
        std::thread probe([] {});
        probe.join();
    } catch (const std::system_error&) {
        refused = true;
    }
    if (!refused) {
        std::cout << "  [perf 1 unit] thread-refusal limit test skipped (thread creation not refused)\n";
        return;
    }

    StagingFile same_stage(dir, "refusal_same");
    require(zlibCompressFileToPath(opened.file, same_stage, opened.size, NO_STREAM_LIMIT).status ==
                    CompressStatus::compressed &&
                readStagedBytes(same_stage) == reference,
            "refusal: stream changed with the team refused");
    StagingFile exact_stage(dir, "refusal_exact");
    require(zlibCompressFileToPath(opened.file, exact_stage, opened.size, full).status == CompressStatus::compressed,
            "refusal: exact-fit limit refused");
    StagingFile over_stage(dir, "refusal_over");
    const CompressResult over = zlibCompressFileToPath(opened.file, over_stage, opened.size, full - 1U);
    require(over.status == CompressStatus::over_limit && over.stream_size_at_least == full,
            "refusal: one-byte-over limit not detected exactly");
    StagingFile tight_stage(dir, "refusal_tight");
    const CompressResult tight_result = zlibCompressFileToPath(opened.file, tight_stage, opened.size, 175'245U);
    require(tight_result.status == CompressStatus::over_limit &&
                tight_stage.size("measure refusal tight stage") <= 175'245U,
            "refusal: tight limit not enforced");
    std::cout << "  [perf 1 unit] stream limits with thread creation refused passed\n";
}

// JDVRIF_DEFLATE_THREADS caps the sliced deflate's team independently of the
// carriers' OMP_* settings (performance review item 4). The stream's bytes
// depend only on the slice size, so every team size (and the smaller ring a
// small team gets) produces the same stream, with the same limit behaviour.
void testDeflateWorkerLimit(const fs::path& dir) {
    struct EnvRestore {
        std::vector<std::pair<std::string, std::optional<std::string>>> saved;
        explicit EnvRestore(std::initializer_list<const char*> names) {
            for (const char* name : names) {
                const char* value = std::getenv(name);
                saved.emplace_back(name, value ? std::optional<std::string>(value) : std::nullopt);
            }
        }
        ~EnvRestore() {
            for (const auto& [name, value] : saved) {
                if (value) ::setenv(name.c_str(), value->c_str(), 1);
                else ::unsetenv(name.c_str());
            }
        }
    } env_restore{{"JDVRIF_DEFLATE_THREADS", "OMP_NUM_THREADS", "OMP_THREAD_LIMIT"}};
    ::unsetenv("OMP_NUM_THREADS");
    ::unsetenv("OMP_THREAD_LIMIT");

    // 21 slices: above the parallel threshold, below the whole-buffer cap.
    const vBytes data = mixedBytes(20U * 1024U * 1024U + 4321U, 0xD00D);
    const fs::path input_path = dir / "deflate_workers.bin";
    writeBinaryFile(input_path, data);
    OpenedInputFile opened = openValidatedFileForRead(input_path);

    const auto memory_status = [&] {
        vBytes memory;
        WipeBytesGuard memory_wipe{memory};
        const CompressResult result = tryZlibCompressFileToMemory(opened.file, opened.size, NO_STREAM_LIMIT, memory);
        if (result.status == CompressStatus::compressed) {
            require(inflateZlibBytes(memory) == data, "deflate workers: whole-buffer stream does not round-trip");
        }
        return result.status;
    };
    const auto staged_stream = [&](std::string_view label) {
        StagingFile stage(dir, "deflate_workers");
        require(zlibCompressFileToPath(opened.file, stage, opened.size, NO_STREAM_LIMIT).status ==
                    CompressStatus::compressed,
                std::string("deflate workers: staged pass failed: ") + std::string(label));
        vBytes stream = readStagedBytes(stage);
        require(inflateZlibBytes(stream) == data,
                std::string("deflate workers: staged stream does not round-trip: ") + std::string(label));
        return stream;
    };

    // One worker: whole-buffer libdeflate in memory, streaming zlib staged.
    // Two: still the whole-buffer call, which two threads only match.
    for (const char* setting : {"1", "2"}) {
        ::setenv("JDVRIF_DEFLATE_THREADS", setting, 1);
        require(memory_status() == CompressStatus::compressed,
                std::string("deflate workers: setting ") + setting + " did not take the whole-buffer path");
    }
    ::setenv("JDVRIF_DEFLATE_THREADS", "1", 1);
    (void)staged_stream("one worker");

    if (worker_team::availableCpus() < 3U) {
        std::cout << "  [perf 4 unit] deflate worker limit: sliced-path checks skipped (fewer than 3 CPUs)\n";
        return;
    }
    ::unsetenv("JDVRIF_DEFLATE_THREADS");
    require(memory_status() == CompressStatus::needs_staging, "deflate workers: default team did not slice");
    const vBytes reference = staged_stream("default team");

    // Valid settings (whitespace and a leading '+' allowed; values past the
    // CPU count clamp to it): sliced, byte-identical to the default team.
    for (const char* setting : {"3", "4", " 3 ", "+3", "1000"}) {
        ::setenv("JDVRIF_DEFLATE_THREADS", setting, 1);
        require(memory_status() == CompressStatus::needs_staging,
                std::string("deflate workers: setting '") + setting + "' left the sliced path");
        require(staged_stream(setting) == reference,
                std::string("deflate workers: stream depends on the team size (setting '") + setting + "')");
    }
    // Malformed settings are no setting: the default team.
    for (const char* setting : {"0", "-4", "abc", "", "3x", "2,3"}) {
        ::setenv("JDVRIF_DEFLATE_THREADS", setting, 1);
        require(memory_status() == CompressStatus::needs_staging,
                std::string("deflate workers: malformed setting '") + setting + "' was honoured");
    }
    // The carriers' settings do not reach deflate.
    ::unsetenv("JDVRIF_DEFLATE_THREADS");
    ::setenv("OMP_NUM_THREADS", "1", 1);
    ::setenv("OMP_THREAD_LIMIT", "1", 1);
    require(memory_status() == CompressStatus::needs_staging,
            "deflate workers: OMP_NUM_THREADS / OMP_THREAD_LIMIT limited deflate");
    ::unsetenv("OMP_NUM_THREADS");
    ::unsetenv("OMP_THREAD_LIMIT");

    // A three-worker team gets the smallest ring (five slots): exact fit, one
    // byte over and a mid-stream limit behave as with the full team.
    ::setenv("JDVRIF_DEFLATE_THREADS", "3", 1);
    require(checkStagedStreamLimits(dir, input_path, data, "three workers") == reference.size(),
            "deflate workers: three-worker stream size differs");
    std::cout << "  [perf 4 unit] deflate worker limit: whole-buffer/streaming at 1-2, identical sliced streams "
                 "at 3/4/default, malformed and OMP settings ignored, limits with the small ring passed\n";
}

// ---------------------------------------------------------------------------
// Default compression bypass thresholds, container verification, and
// two-stage stratified sampling (performance review item 2).
// ---------------------------------------------------------------------------

void testCompressionBypassThresholdsAndSampling(const fs::path& dir) {
    using conceal_internal::FORMAT_BYPASS_MIN_SIZE;
    using conceal_internal::SAMPLE_BYPASS_MIN_SIZE;
    using conceal_internal::compressionBypassReason;

    constexpr std::size_t WIN = 32U * 1024U;
    constexpr std::size_t DENOM = 67U;
    constexpr auto STAGE1 = std::to_array<std::size_t>({3, 11, 19, 28, 36, 45, 53, 62});

    const auto write_and_open = [&](const char* name, std::span<const Byte> data) {
        const fs::path p = dir / name;
        writeBinaryFile(p, data);
        return openValidatedFileForRead(p);
    };

    // 1. Below SAMPLE_BYPASS_MIN_SIZE (2 MiB - 1): never bypassed or sampled.
    {
        const vBytes below = randomBytes(SAMPLE_BYPASS_MIN_SIZE - 1U, 0x201);
        OpenedInputFile opened = write_and_open("bypass_below_2m.bin", below);
        require(!sampledDataLooksIncompressible(opened.file, opened.size),
                "perf2: <2 MiB random should not be sampled");
        require(compressionBypassReason(opened.file, opened.size).empty(),
                "perf2: <2 MiB random should not bypass");
    }

    // 2. At SAMPLE_BYPASS_MIN_SIZE (2 MiB) and FORMAT_BYPASS_MIN_SIZE (10 MiB):
    //    random inputs bypass via sampling.
    {
        const vBytes at_2m = randomBytes(SAMPLE_BYPASS_MIN_SIZE, 0x202);
        OpenedInputFile opened = write_and_open("bypass_2m_rand.bin", at_2m);
        require(compressionBypassReason(opened.file, opened.size) ==
                    "skipped (samples of the file do not compress).",
                "perf2: 2 MiB random did not bypass via sampling");
    }
    {
        const vBytes at_10m = randomBytes(FORMAT_BYPASS_MIN_SIZE, 0x203);
        OpenedInputFile opened = write_and_open("bypass_10m_rand.bin", at_10m);
        require(compressionBypassReason(opened.file, opened.size) ==
                    "skipped (samples of the file do not compress).",
                "perf2: 10 MiB random did not bypass via sampling");
    }

    // 3. Between 2 MiB and 10 MiB (8 MiB): even unambiguous headers (JPEG, gzip)
    //    are NOT trusted blindly -- sampling sees compressible zero body and
    //    keeps compression enabled.
    for (const auto& [name, sig] : std::array<std::pair<const char*, std::string_view>, 2>{{
             {"bypass_8m_jpg_zeros.bin", std::string_view("\xff\xd8\xff\xe0", 4)},
             {"bypass_8m_gz_zeros.bin", std::string_view("\x1f\x8b\x08\x00", 4)},
         }}) {
        vBytes buf(8U * 1024U * 1024U, Byte{0});
        std::memcpy(buf.data(), sig.data(), sig.size());
        OpenedInputFile opened = write_and_open(name, buf);
        require(compressionBypassReason(opened.file, opened.size).empty(),
                std::string("perf2: 8 MiB header+zeros bypassed unexpectedly: ") + name);
    }

    // 4. Above FORMAT_BYPASS_MIN_SIZE (11 MiB):
    //    - Unambiguous headers bypass directly without sampling.
    //    - Ambiguous containers verify with samples (compressible body -> no bypass;
    //      random body -> bypass with format header message).
    constexpr std::size_t SIZE_11M = 11U * 1024U * 1024U;
    {
        vBytes jpg_zeros(SIZE_11M, Byte{0});
        const std::array<Byte, 4> jpg_sig{0xFF, 0xD8, 0xFF, 0xE0};
        std::memcpy(jpg_zeros.data(), jpg_sig.data(), jpg_sig.size());
        OpenedInputFile opened = write_and_open("bypass_11m_jpg_zeros.bin", jpg_zeros);
        require(compressionBypassReason(opened.file, opened.size) ==
                    "skipped (file header shows JPEG data, already compressed).",
                "perf2: >10 MiB unambiguous JPEG header did not bypass directly");
        // Raw exceeding max_raw_stored_size disables bypass even on >10 MiB unambiguous header.
        require(compressionBypassReason(
                    opened.file, opened.size, 8U * 1024U * 1024U)
                    .empty(),
                "perf2: >max_raw_stored_size did not disable unambiguous header bypass");
    }
    {
        vBytes gz_zeros(SIZE_11M, Byte{0});
        const std::array<Byte, 4> gz_sig{0x1F, 0x8B, 0x08, 0x00};
        std::memcpy(gz_zeros.data(), gz_sig.data(), gz_sig.size());
        OpenedInputFile opened = write_and_open("bypass_11m_gz_zeros.bin", gz_zeros);
        require(compressionBypassReason(opened.file, opened.size) ==
                    "skipped (file header shows gzip data, already compressed).",
                "perf2: >10 MiB unambiguous gzip header did not bypass directly");
    }

    struct ContainerCase {
        const char* tag;
        std::string_view header;
        std::size_t offset;
        std::string_view expected_label;
    };
    const std::array<ContainerCase, 4> containers{{
        {"zip", std::string_view("PK\x03\x04", 4), 0, "ZIP"},
        {"7z", std::string_view("7z\xbc\xaf\x27\x1c", 6), 0, "7-Zip"},
        {"mp4", std::string_view("ftypisom", 8), 4, "MP4/ISO media"},
        {"id3", std::string_view("ID3\x04\x00", 5), 0, "MP3"},
    }};
    const vBytes rand_11m = randomBytes(SIZE_11M, 0x204);
    for (const ContainerCase& c : containers) {
        vBytes compressible(SIZE_11M, Byte{0});
        std::memcpy(compressible.data() + c.offset, c.header.data(), c.header.size());
        OpenedInputFile comp_open = write_and_open(
            (std::string("bypass_11m_comp_") + c.tag + ".bin").c_str(), compressible);
        require(compressionBypassReason(comp_open.file, comp_open.size).empty(),
                std::string("perf2: compressible container bypassed: ") + c.tag);

        vBytes incomp = rand_11m;
        std::memcpy(incomp.data() + c.offset, c.header.data(), c.header.size());
        OpenedInputFile inc_open = write_and_open(
            (std::string("bypass_11m_inc_") + c.tag + ".bin").c_str(), incomp);
        const std::string expected =
            std::string("skipped (file header shows ") + std::string(c.expected_label) + " data, already compressed).";
        require(compressionBypassReason(inc_open.file, inc_open.size) == expected,
                std::string("perf2: incompressible container did not report expected format bypass: ") + c.tag);
        require(compressionBypassReason(
                    inc_open.file, inc_open.size, 8U * 1024U * 1024U)
                    .empty(),
                std::string("perf2: >max_raw_stored_size did not override container bypass: ") + c.tag);
    }

    // 5. Two-stage sampler blind-spot resistance & trailer resilience:
    //    (a) Review's 32-window uneven 8 MiB fixture -> NOT incompressible.
    {
        constexpr std::size_t SIZE_8M = 8U * 1024U * 1024U;
        vBytes uneven(SIZE_8M, Byte{0});
        const vBytes block = randomBytes(WIN, 0x205);
        const std::size_t stride31 = (SIZE_8M - WIN) / 31U;
        for (std::size_t i = 0; i < 32U; ++i) {
            std::memcpy(uneven.data() + i * stride31, block.data(), WIN);
        }
        OpenedInputFile opened = write_and_open("bypass_8m_uneven32.bin", uneven);
        require(!sampledDataLooksIncompressible(opened.file, opened.size),
                "perf2: 32-window uneven 8 MiB file was misclassified as incompressible");
        require(compressionBypassReason(opened.file, opened.size).empty(),
                "perf2: 32-window uneven 8 MiB file bypassed compression");
    }

    //    (b) Adversarial Stage-1-aligned 8 MiB uneven file (random data at ALL 8
    //        Stage-1 windows, zeros elsewhere) -> Stage 2 offset windows catch it.
    {
        constexpr std::size_t SIZE_8M = 8U * 1024U * 1024U;
        vBytes uneven_s1(SIZE_8M, Byte{0});
        const std::size_t span = SIZE_8M - WIN;
        for (std::size_t i = 0; i < STAGE1.size(); ++i) {
            const std::size_t k = STAGE1[i];
            const std::size_t off = (span / DENOM) * k + ((span % DENOM) * k) / DENOM;
            const vBytes block = randomBytes(WIN, 0x300 + i);
            std::memcpy(uneven_s1.data() + off, block.data(), WIN);
        }
        OpenedInputFile opened = write_and_open("bypass_8m_uneven_s1.bin", uneven_s1);
        require(!sampledDataLooksIncompressible(opened.file, opened.size),
                "perf2: Stage-1-aligned uneven 8 MiB file escaped Stage 2 offset sampling");
    }

    //    (c) Multi-file compressed ZIP layout: 11 MiB of incompressible entries
    //        with a leading PK\x03\x04 header and a ~36 KiB uncompressed ASCII
    //        central directory trailer at EOF -> NOT fooled by EOF trailer.
    {
        vBytes zip_like = rand_11m;
        const std::array<Byte, 4> pk_local{'P', 'K', 0x03, 0x04};
        std::memcpy(zip_like.data(), pk_local.data(), pk_local.size());
        constexpr std::string_view CD_ENTRY =
            "PK\x01\x02\x14\x00\x14\x00\x00\x00\x08\x00photos/vacation_2026/IMG_0001.bin";
        constexpr std::size_t TRAILER_BYTES = 36U * 1024U;
        const std::size_t trailer_start = zip_like.size() - TRAILER_BYTES;
        for (std::size_t i = 0; i < TRAILER_BYTES; ++i) {
            zip_like[trailer_start + i] = static_cast<Byte>(CD_ENTRY[i % CD_ENTRY.size()]);
        }
        OpenedInputFile opened = write_and_open("bypass_11m_zip_trailer.bin", zip_like);
        require(sampledDataLooksIncompressible(opened.file, opened.size),
                "perf2: compressed ZIP with uncompressed EOF central directory was misclassified");
        require(compressionBypassReason(opened.file, opened.size) ==
                    "skipped (file header shows ZIP data, already compressed).",
                "perf2: compressed ZIP with EOF trailer did not bypass via verified ZIP header");
    }

    //    (d) Borderline / localized heterogeneity: 11 MiB random except one
    //        32 KiB window in Stage 2 contains compressible text -> returns false.
    {
        vBytes het = rand_11m;
        const std::size_t span = het.size() - WIN;
        constexpr std::size_t K_S2 = 41U;
        const std::size_t off = (span / DENOM) * K_S2 + ((span % DENOM) * K_S2) / DENOM;
        constexpr std::string_view LINE = "localized compressible text block 0123456789\n";
        for (std::size_t i = 0; i < WIN; ++i) {
            het[off + i] = static_cast<Byte>(LINE[i % LINE.size()]);
        }
        OpenedInputFile opened = write_and_open("bypass_11m_localized_het.bin", het);
        require(!sampledDataLooksIncompressible(opened.file, opened.size),
                "perf2: localized compressible window in random file was missed");
    }

    // 6. Over-cap suppression on plain random data as well.
    {
        OpenedInputFile opened = write_and_open("bypass_11m_rand_plain.bin", rand_11m);
        require(compressionBypassReason(opened.file, opened.size) ==
                    "skipped (samples of the file do not compress).",
                "perf2: 11 MiB plain random did not bypass");
        require(compressionBypassReason(
                    opened.file, opened.size, 8U * 1024U * 1024U)
                    .empty(),
                "perf2: >max_raw_stored_size did not override plain random bypass");
    }

    std::cout << "  [perf 2 unit] separated thresholds, container verification, two-stage sampler, "
                 "over-cap override passed\n";
}

void testDeferredDefaultCoverEncodingAndValidation() {
    using conceal_internal::encryptedPayloadSize;
    using namespace icc_profile;
    using namespace icc_profile::detail;

    // 1. Exact 10 KiB first-segment boundaries (independent of cover size) and
    //    actual filename prefix lengths.
    require(defaultModeFirstSegmentFitsTwitter(DEFAULT_METADATA_PREFIX_BYTES, 9393U),
            "perf3: 9393B encrypted payload (10240B first segment) must fit X-Twitter");
    require(!defaultModeFirstSegmentFitsTwitter(DEFAULT_METADATA_PREFIX_BYTES, 9394U),
            "perf3: 9394B encrypted payload (10241B first segment) must exceed X-Twitter");
    require(!defaultModeFirstSegmentFitsTwitter(DEFAULT_METADATA_PREFIX_BYTES, 70000U),
            "perf3: multi-segment encrypted payload must exceed X-Twitter");

    const std::string short_name = "a.bin";                 // 5 bytes
    const std::string long_name = "1234567890123456.bin";   // 20 bytes
    require(encryptedPayloadSize(9366U, short_name) == 9393U, "perf3: unexpected short-name encrypted size");
    require(defaultModeFirstSegmentFitsTwitter(
                DEFAULT_METADATA_PREFIX_BYTES, encryptedPayloadSize(9366U, short_name)),
            "perf3: 9366B + 5B filename must fit 10 KiB first segment");
    require(!defaultModeFirstSegmentFitsTwitter(
                DEFAULT_METADATA_PREFIX_BYTES, encryptedPayloadSize(9367U, short_name)),
            "perf3: 9367B + 5B filename must overflow 10 KiB first segment");
    require(encryptedPayloadSize(9351U, long_name) == 9393U, "perf3: unexpected long-name encrypted size");
    require(defaultModeFirstSegmentFitsTwitter(
                DEFAULT_METADATA_PREFIX_BYTES, encryptedPayloadSize(9351U, long_name)),
            "perf3: 9351B + 20B filename must fit 10 KiB first segment");
    require(!defaultModeFirstSegmentFitsTwitter(
                DEFAULT_METADATA_PREFIX_BYTES, encryptedPayloadSize(9352U, long_name)),
            "perf3: 9352B + 20B filename must overflow 10 KiB first segment");
    require(!defaultModeFirstSegmentFitsTwitter(
                DEFAULT_METADATA_PREFIX_BYTES, encryptedPayloadSize(9366U, long_name)),
            "perf3: 9366B + 20B filename must overflow 10 KiB first segment");
    require(defaultModeFirstSegmentFitsTwitter(DEFAULT_METADATA_PREFIX_BYTES, 9393U),
            "10,240-byte first segment must fit X-Twitter");
    require(!defaultModeFirstSegmentFitsTwitter(DEFAULT_METADATA_PREFIX_BYTES, 9394U),
            "10,241-byte first segment must exceed X-Twitter limit");
    const auto fitsTwitter = [](std::size_t size, bool progressive) {
        const auto platforms = compatiblePlatforms({size, 10240, 1, progressive});
        return std::ranges::find(platforms, "X-Twitter") != platforms.end();
    };
    constexpr std::size_t limit = 5U * 1024U * 1024U;
    require(fitsTwitter(limit, true), "5 MiB progressive image must fit X-Twitter");
    require(!fitsTwitter(limit + 1, true), "X-Twitter must reject images above 5 MiB");
    require(!fitsTwitter(limit, false), "X-Twitter must reject baseline images");

    // 2. Up-front prevalidateDefaultCover rejections (before any transform or compression).
    const auto expect_prevalidate_error = [](std::span<const Byte> jpg, std::string_view needle, std::string_view label) {
        bool caught = false;
        std::string got;
        try {
            (void)prevalidateDefaultCover(jpg, DEFAULT_COVER_IMAGE_LIMITS);
        } catch (const std::runtime_error& err) {
            caught = true;
            got = err.what();
        }
        require(caught && got.find(needle) != std::string::npos,
                std::string("perf3: ") + std::string(label) + " unexpected error: " + got);
    };

    expect_prevalidate_error(
        makeSolidJpeg(320U, 512U, {100, 120, 140}, false, false),
        "too small",
        "dimension < 400");
    expect_prevalidate_error(
        makeSolidJpeg(4097U, 512U, {100, 120, 140}, false, false),
        "exceed the safe cover-image limit",
        "dimension > 4096");

    {
        vBytes many_scans = makeSolidJpeg(512U, 512U, {100, 120, 140}, false, false);
        require(many_scans.size() >= 4 &&
                    many_scans[many_scans.size() - 2] == 0xFF &&
                    many_scans[many_scans.size() - 1] == 0xD9,
                "perf3: expected EOI on solid JPEG");
        many_scans.resize(many_scans.size() - 2);
        for (int i = 0; i < 101; ++i) {
            many_scans.insert(many_scans.end(), {0xFF, 0xDA, 0x00, 0x02});
        }
        many_scans.insert(many_scans.end(), {0xFF, 0xD9});
        expect_prevalidate_error(many_scans, "Progressive scan limit exceeded", ">100 scans");
    }

    // 1b. Non-standard chroma subsampling (4x2, 1x4, 3x1, mixed) is refused with an
    //     unsupported-subsampling error rather than "Failed to parse JPEG header".
    {
        const auto make_subsampled_jpg = [](std::array<int, 3> hs, std::array<int, 3> vs) {
            jpeg_compress_struct cinfo{};
            jpeg_error_mgr jerr{};
            cinfo.err = jpeg_std_error(&jerr);
            jpeg_create_compress(&cinfo);
            unsigned char* buf = nullptr;
            unsigned long size = 0;
            jpeg_mem_dest(&cinfo, &buf, &size);
            cinfo.image_width = 400;
            cinfo.image_height = 400;
            cinfo.input_components = 3;
            cinfo.in_color_space = JCS_RGB;
            jpeg_set_defaults(&cinfo);
            for (int c = 0; c < 3; ++c) {
                cinfo.comp_info[c].h_samp_factor = hs[static_cast<std::size_t>(c)];
                cinfo.comp_info[c].v_samp_factor = vs[static_cast<std::size_t>(c)];
            }
            jpeg_start_compress(&cinfo, TRUE);
            std::vector<JSAMPLE> row(400U * 3U, 128);
            JSAMPROW rp = row.data();
            while (cinfo.next_scanline < cinfo.image_height) {
                jpeg_write_scanlines(&cinfo, &rp, 1);
            }
            jpeg_finish_compress(&cinfo);
            jpeg_destroy_compress(&cinfo);
            vBytes out(reinterpret_cast<const Byte*>(buf), reinterpret_cast<const Byte*>(buf) + size);
            std::free(buf);
            return out;
        };

        struct SubsampCase {
            const char* name;
            std::array<int, 3> hs;
            std::array<int, 3> vs;
        };
        for (const SubsampCase& tc : std::array<SubsampCase, 4>{{
                 {"4x2", {4, 1, 1}, {2, 1, 1}},
                 {"1x4", {1, 1, 1}, {4, 1, 1}},
                 {"3x1", {3, 1, 1}, {1, 1, 1}},
                 {"mixed", {2, 2, 1}, {2, 1, 2}},
             }}) {
            const vBytes jpg = make_subsampled_jpg(tc.hs, tc.vs);
            expect_prevalidate_error(jpg, "Unsupported JPEG chroma subsampling", tc.name);
            bool carrier_ok = false;
            try {
                (void)normalizeCarrierCover(jpg, DEFAULT_COVER_IMAGE_LIMITS);
            } catch (const std::runtime_error& err) {
                const std::string_view msg(err.what());
                carrier_ok = msg.find("Unsupported JPEG chroma subsampling") != std::string_view::npos &&
                    msg.find("Failed to parse JPEG header") == std::string_view::npos;
            }
            require(carrier_ok, std::string("carrier normalize wrong error for ") + tc.name);
        }
    }

    const vBytes q100_base = makeSolidJpeg(512U, 512U, {100, 120, 140}, false, false, false, 100);
    expect_prevalidate_error(q100_base, "exceeds maximum (97)", "Q100 slot 0");
    {
        std::array<jpeg_scan_info, 1> single_scan{};
        single_scan[0].comps_in_scan = 3;
        single_scan[0].component_index[0] = 0;
        single_scan[0].component_index[1] = 1;
        single_scan[0].component_index[2] = 2;
        single_scan[0].Ss = 0;
        single_scan[0].Se = 63;
        const vBytes q100_slot1 = repackSequentialScans(q100_base, single_scan, {1, 2, 2});
        expect_prevalidate_error(q100_slot1, "exceeds maximum (97)", "Q100 slot 1");
    }

    {
        const vBytes base_rgb = makeSolidJpeg(512U, 512U, {128, 189, 119}, false, false);
        const vBytes bad_mpet = makeSyntheticClutIcc(false, false, true);
        const vBytes bad_icc_jpg = insertAfterSoi(base_rgb, wrapIccApp2Chunk(bad_mpet, 1, 1));
        expect_prevalidate_error(bad_icc_jpg, "unsupported ICC color profile", "unsupported mpet ICC");
    }

    const auto rebuild_trimmed = [](const OptimizedCover& cover) {
        vBytes jpg{0xFF, 0xD8};
        const auto v = cover.view();
        jpg.insert(jpg.end(), v.begin(), v.end());
        return jpg;
    };

    // 3. Reusable PrevalidatedDefaultCover across both baseline and progressive transforms:
    //    (a) Grayscale cover
    {
        const vBytes gray_jpg = makeSolidJpeg(512U, 512U, {128, 128, 128}, true, false);
        const PrevalidatedDefaultCover pre = prevalidateDefaultCover(gray_jpg, DEFAULT_COVER_IMAGE_LIMITS);
        require(!pre.embedded_icc_profile().empty() &&
                    std::ranges::equal(pre.embedded_icc_profile().subspan(12, 8), ICC_GRAY_PROFILE_SIGNATURE),
                "perf3: prevalidated grayscale cover missing mntrGRAY ICC");
        for (const bool want_prog : {false, true}) {
            const OptimizedCover opt = transformPrevalidatedDefaultCover(gray_jpg, pre, want_prog);
            require(opt.info().progressive == want_prog, "perf3: grayscale progressive flag mismatch");
            require(opt.info().color_layout == "Grayscale", "perf3: grayscale layout mismatch");
            require(opt.info().icc_handling == CoverIccHandling::none &&
                        std::ranges::equal(pre.embedded_icc_profile().subspan(12, 8), ICC_GRAY_PROFILE_SIGNATURE),
                    "perf3: grayscale transform lost mntrGRAY ICC");
            const auto px = decodeCenterPixelStrict(rebuild_trimmed(opt), true);
            require(std::abs(static_cast<int>(px[0]) - 128) <= 1, "perf3: grayscale pixel mismatch");
        }
    }

    //    (b) Custom Tier-1 compact ICC (<= 716B)
    {
        const vBytes srgb_t1 = makeDefaultSrgbIccProfile();
        const vBytes base_rgb = makeSolidJpeg(512U, 512U, {128, 189, 119}, false, false);
        const vBytes tagged_rgb = insertAfterSoi(base_rgb, wrapIccApp2Chunk(srgb_t1, 1, 1));
        const PrevalidatedDefaultCover pre = prevalidateDefaultCover(tagged_rgb, DEFAULT_COVER_IMAGE_LIMITS);
        require(std::ranges::equal(pre.embedded_icc_profile(), srgb_t1),
                "perf3: Tier-1 prevalidation did not preserve ICC bytes");
        for (const bool want_prog : {false, true}) {
            const OptimizedCover opt = transformPrevalidatedDefaultCover(tagged_rgb, pre, want_prog);
            require(opt.info().progressive == want_prog, "perf3: Tier-1 progressive flag mismatch");
            require(opt.info().icc_handling == CoverIccHandling::source_retained &&
                        std::ranges::equal(pre.embedded_icc_profile(), srgb_t1),
                    "perf3: Tier-1 transform did not preserve ICC bytes on reuse");
        }
    }

    //    (c) Tier-3 oversized 3D CLUT ICC (> 716B) pixel conversion on both baseline & progressive
    {
        const vBytes clut_prof = makeSyntheticClutIcc(false, false);
        const vBytes base_rgb = makeSolidJpeg(512U, 512U, {210, 80, 160}, false, false);
        const vBytes clut_jpg = insertAfterSoi(base_rgb, wrapIccApp2Chunk(clut_prof, 1, 1));
        const PrevalidatedDefaultCover pre = prevalidateDefaultCover(clut_jpg, DEFAULT_COVER_IMAGE_LIMITS);
        require(pre.embedded_icc_profile().empty(),
                "perf3: Tier-3 RGB cover should resolve to built-in sRGB template");
        for (const bool want_prog : {false, true}) {
            const OptimizedCover opt = transformPrevalidatedDefaultCover(clut_jpg, pre, want_prog);
            require(opt.info().progressive == want_prog, "perf3: Tier-3 progressive flag mismatch");
            require(opt.info().icc_handling == CoverIccHandling::converted_to_srgb,
                    "perf3: Tier-3 RGB conversion status missing");
            const auto px = decodeCenterPixelStrict(rebuild_trimmed(opt), false);
            require(std::abs(static_cast<int>(px[0]) - 227) <= 5 &&
                        std::abs(static_cast<int>(px[1]) - 67) <= 5 &&
                        std::abs(static_cast<int>(px[2]) - 163) <= 5,
                    "perf3: Tier-3 converted pixel out of tolerance");
        }
    }

    //    (d) EXIF orientation pixel verification across all non-identity orientations (2..8),
    //        catching swapped 90/270 rotations as well as flips and transposes.
    {
        constexpr std::array<Byte, 3> RED{235, 30, 30};
        constexpr std::array<Byte, 3> GREEN{30, 220, 40};
        constexpr std::array<Byte, 3> BLUE{30, 60, 235};
        constexpr std::array<Byte, 3> YELLOW{235, 225, 30};

        const auto make_quadrant_jpeg = [&](std::uint32_t w, std::uint32_t h) {
            jpeg_compress_struct cinfo{};
            jpeg_error_mgr jerr{};
            cinfo.err = jpeg_std_error(&jerr);
            jpeg_create_compress(&cinfo);
            unsigned char* buf = nullptr;
            unsigned long sz = 0;
            jpeg_mem_dest(&cinfo, &buf, &sz);
            cinfo.image_width = w;
            cinfo.image_height = h;
            cinfo.input_components = 3;
            cinfo.in_color_space = JCS_RGB;
            jpeg_set_defaults(&cinfo);
            cinfo.comp_info[0].h_samp_factor = 1;
            cinfo.comp_info[0].v_samp_factor = 1;
            jpeg_set_quality(&cinfo, 95, TRUE);
            jpeg_start_compress(&cinfo, TRUE);
            std::vector<JSAMPLE> row(static_cast<std::size_t>(w) * 3U);
            for (std::uint32_t y = 0; y < h; ++y) {
                const bool top = y < h / 2;
                for (std::uint32_t x = 0; x < w; ++x) {
                    const auto& c = top ? (x < w / 2 ? RED : GREEN) : (x < w / 2 ? BLUE : YELLOW);
                    row[static_cast<std::size_t>(x) * 3U + 0U] = c[0];
                    row[static_cast<std::size_t>(x) * 3U + 1U] = c[1];
                    row[static_cast<std::size_t>(x) * 3U + 2U] = c[2];
                }
                JSAMPROW ptr = row.data();
                jpeg_write_scanlines(&cinfo, &ptr, 1);
            }
            jpeg_finish_compress(&cinfo);
            vBytes out(buf, buf + sz);
            std::free(buf);
            jpeg_destroy_compress(&cinfo);
            return out;
        };

        const auto decode_quadrants = [](std::span<const Byte> jpeg) {
            const auto error = std::make_unique<jpeg_codec::ErrorManager>();
            const auto state = std::make_unique<jpeg_codec::CodecState>();
            const auto row = std::make_unique<std::vector<JSAMPLE>>();
            jpeg_codec::install(*error);
            jpeg_codec::rejectWarnings(*error);
            if (setjmp(error->jump) != 0) {
                jpeg_codec::throwAfterLongjmp(*error, *state, "quadrant decode failed: ");
            }
            state->openSource(*error, jpeg);
            jpeg_read_header(&state->source, TRUE);
            state->source.out_color_space = JCS_RGB;
            state->source.dct_method = JDCT_ISLOW;
            jpeg_start_decompress(&state->source);
            const std::size_t w = state->source.output_width;
            const std::size_t h = state->source.output_height;
            row->resize(w * 3U);
            std::array<std::array<Byte, 3>, 4> quads{};
            const std::size_t y_top = h / 4, y_bot = (3 * h) / 4;
            const std::size_t x_left = w / 4, x_right = (3 * w) / 4;
            while (state->source.output_scanline < state->source.output_height) {
                const std::size_t y = state->source.output_scanline;
                JSAMPROW ptr = row->data();
                jpeg_read_scanlines(&state->source, &ptr, 1);
                if (y == y_top || y == y_bot) {
                    const std::size_t base = (y == y_top) ? 0U : 2U;
                    quads[base + 0U] = {(*row)[x_left * 3U], (*row)[x_left * 3U + 1U], (*row)[x_left * 3U + 2U]};
                    quads[base + 1U] = {(*row)[x_right * 3U], (*row)[x_right * 3U + 1U], (*row)[x_right * 3U + 2U]};
                }
            }
            jpeg_finish_decompress(&state->source);
            return quads;
        };

        const auto near_color = [](std::array<Byte, 3> a, std::array<Byte, 3> b) {
            return std::abs(static_cast<int>(a[0]) - static_cast<int>(b[0])) <= 20 &&
                   std::abs(static_cast<int>(a[1]) - static_cast<int>(b[1])) <= 20 &&
                   std::abs(static_cast<int>(a[2]) - static_cast<int>(b[2])) <= 20;
        };

        struct OrientationExpect {
            Byte tag;
            std::uint32_t w, h;
            std::array<std::array<Byte, 3>, 4> quads;  // TL, TR, BL, BR
        };
        const std::array<OrientationExpect, 7> CASES{{
            {2, 640, 480, {GREEN, RED, YELLOW, BLUE}},   // HFLIP
            {3, 640, 480, {YELLOW, BLUE, GREEN, RED}},   // ROT180
            {4, 640, 480, {BLUE, YELLOW, RED, GREEN}},   // VFLIP
            {5, 480, 640, {RED, BLUE, GREEN, YELLOW}},   // TRANSPOSE
            {6, 480, 640, {BLUE, RED, YELLOW, GREEN}},   // ROT90 (CW)
            {7, 480, 640, {YELLOW, GREEN, BLUE, RED}},   // TRANSVERSE
            {8, 480, 640, {GREEN, YELLOW, RED, BLUE}},   // ROT270 (CCW)
        }};

        const vBytes raw_640x480 = make_quadrant_jpeg(640U, 480U);
        for (const auto& tc : CASES) {
            const vBytes oriented = withExifOrientation(raw_640x480, tc.tag);
            const PrevalidatedDefaultCover pre = prevalidateDefaultCover(oriented, DEFAULT_COVER_IMAGE_LIMITS);
            for (const bool want_prog : {false, true}) {
                const OptimizedCover opt = transformPrevalidatedDefaultCover(oriented, pre, want_prog);
                require(opt.info().progressive == want_prog, "perf3: rotated progressive flag mismatch");
                require(opt.info().orientation_applied, "perf3: EXIF orientation flag not set");
                require(opt.info().width == tc.w && opt.info().height == tc.h,
                        "perf3: rotated cover dimensions mismatch");
                const auto got = decode_quadrants(rebuild_trimmed(opt));
                for (std::size_t q = 0; q < 4; ++q) {
                    require(near_color(got[q], tc.quads[q]),
                            "perf3: rotated cover quadrant pixels mismatch (wrong orientation op)");
                }
            }
            const auto carrier = normalizeCarrierCover(oriented, DEFAULT_COVER_IMAGE_LIMITS);
            require(carrier && carrier->info().orientation_applied &&
                    carrier->info().width == tc.w && carrier->info().height == tc.h,
                    "perf3: carrier orientation metadata mismatch");
            const auto got_carrier = decode_quadrants(rebuild_trimmed(*carrier));
            for (std::size_t q = 0; q < 4; ++q) {
                require(near_color(got_carrier[q], tc.quads[q]),
                        "perf3: carrier rotated quadrant pixels mismatch (wrong orientation op)");
            }
        }
    }

    std::cout << "  [perf 3 unit] deferred default cover prevalidation, first-segment fit & encoding passed\n";
}

} // namespace

void testResourceLimitParsing() {
    using resource_limits::parsePositiveDecimal;
    require(parsePositiveDecimal("1") == 1U, "parse 1");
    require(parsePositiveDecimal("4096") == 4096U, "parse 4096");
    require(parsePositiveDecimal("18446744073709551615") == UINT64_MAX, "parse UINT64_MAX");
    for (const char* bad : {"", "0", "00", "-1", "+1", " 1", "1 ", "1k", "0x10", "1.5",
                            "18446744073709551616", "99999999999999999999999"}) {
        require(!parsePositiveDecimal(bad).has_value(), std::string("accepted malformed ceiling: ") + bad);
    }
    require(resource_limits::describeMemory(64ULL << 20) == "64 MiB", "describeMemory MiB");
    require(resource_limits::describeMemory((64ULL << 20) + 1) == "67108865 bytes", "describeMemory bytes");

    // Settings read from the environment: unset / empty = none, malformed throws.
    ::unsetenv(resource_limits::RECOVERED_BYTES_SETTING);
    require(!resource_limits::recoveredByteLimit().local, "unset recovered limit is local");
    require(resource_limits::recoveredByteLimit().bytes == MAX_FILE_SIZE, "default recovered limit");
    ::setenv(resource_limits::RECOVERED_BYTES_SETTING, "", 1);
    require(!resource_limits::recoveredByteLimit().local, "empty recovered limit is local");
    ::setenv(resource_limits::RECOVERED_BYTES_SETTING, "12345", 1);
    require(resource_limits::recoveredByteLimit().local && resource_limits::recoveredByteLimit().bytes == 12345U,
            "recovered limit not read");
    ::setenv(resource_limits::RECOVERED_BYTES_SETTING, "99999999999", 1);
    require(!resource_limits::recoveredByteLimit().local, "a limit above the format cap must change nothing");
    ::setenv(resource_limits::RECOVERED_BYTES_SETTING, "12k", 1);
    bool threw = false;
    try { (void)resource_limits::recoveredByteLimit(); } catch (const std::runtime_error&) { threw = true; }
    require(threw, "malformed recovered limit accepted");
    ::unsetenv(resource_limits::RECOVERED_BYTES_SETTING);

    ::setenv(resource_limits::KDF_MEMORY_SETTING, "64", 1);
    resource_limits::requireKdfMemoryWithinLocalLimit(64ULL << 20, "x");
    threw = false;
    try { resource_limits::requireKdfMemoryWithinLocalLimit((64ULL << 20) + 1, "x"); }
    catch (const std::runtime_error&) { threw = true; }
    require(threw, "KDF memory one byte over the ceiling accepted");
    ::unsetenv(resource_limits::KDF_MEMORY_SETTING);
    resource_limits::requireKdfMemoryWithinLocalLimit(512ULL << 20, "x");
    std::cout << "  [unit] resource ceiling parsing and boundaries passed\n";
}

int main() {
    require(sodium_init() >= 0, "sodium_init failed");
    TempDir tmp;

    testResourceLimitParsing();
    // First: the child must be the first to ask how many CPUs there are.
    testStreamingStreamLimitInChild(tmp.path);
    testParallelDeflateUnchangedRoundTrip(tmp.path);
    testParallelDeflateConcurrentSeamModification(tmp.path);
    testInMemoryStreamLimit(tmp.path);
    testParallelStreamLimit(tmp.path);
    testTightLimitStopsQueuedWork(tmp.path);
    testStreamLimitUnderThreadRefusal(tmp.path);
    testDeflateWorkerLimit(tmp.path);
    testCompressionBypassThresholdsAndSampling(tmp.path);
    testDeferredDefaultCoverEncodingAndValidation();
    testVerifiedRollbackForMode(tmp.path, StagingCommitMode::automatic);
    testVerifiedRollbackForMode(tmp.path, StagingCommitMode::force_temp_copy);
    testVerifiedRollbackForMode(tmp.path, StagingCommitMode::force_direct_copy);
    testRollbackIdentityLifetime(tmp.path);
    testIccProfileExtractionAndResolution();
    testComponentIdCanonicalization();
    testRedditMultiScanQuantLayouts();
    testTwitterProgressiveSizeMeasurementAndRotatedCover();

    std::cout << "All review regression unit tests passed.\n";
    return 0;
}
