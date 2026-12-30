// Run through run_publication_tests.sh in a private scratch directory.
#include "file_utils.h"

#include <cerrno>
#include <cstdio>
#include <new>
#include <stdexcept>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>

namespace {
bool force_copy = false;
bool fail_temp_stat = false;
bool watch_publication = false;
bool published = false;

void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}
} // namespace

extern "C" void* __real__Znwm(std::size_t);
extern "C" void* __wrap__Znwm(std::size_t size) {
    if (watch_publication && published) throw std::bad_alloc();
    return __real__Znwm(size);
}

extern "C" int __real_linkat(int, const char*, int, const char*, int);
extern "C" int __wrap_linkat(int src, const char* from, int dst, const char* to, int flags) {
    if (force_copy) {
        errno = EOPNOTSUPP;
        return -1;
    }
    const int rc = __real_linkat(src, from, dst, to, flags);
    if (rc == 0) published = true;
    return rc;
}

extern "C" int __real_renameat2(int, const char*, int, const char*, unsigned);
extern "C" int __wrap_renameat2(int src, const char* from, int dst, const char* to, unsigned flags) {
    const int rc = __real_renameat2(src, from, dst, to, flags);
    if (rc == 0) published = true;
    return rc;
}

extern "C" int __real_fstatat(int, const char*, struct stat*, int);
extern "C" int __wrap_fstatat(int dir, const char* name, struct stat* st, int flags) {
    if (fail_temp_stat && std::string_view(name).starts_with(".jdvrif_publish_")) {
        fail_temp_stat = false;
        errno = EIO;
        return -1;
    }
    return __real_fstatat(dir, name, st, flags);
}

int main() try {
    require(sodium_init() >= 0, "sodium_init failed");
    const StagingFile plain({}, "plain");
    require(::write(plain.fd(), "sample", 6) == 6, "write failed");
    force_copy = true;
    fail_temp_stat = true;
    bool refused = false;
    try {
        (void)tryCommitStagingFileNoReplaceBareName(plain, "sample.txt", "commit failed");
    } catch (const std::runtime_error&) {
        refused = true;
    }
    require(refused && !fail_temp_stat, "temporary verification failure was not exercised");
    require(fs::is_empty("."), "failed recovery left a plaintext file");
    std::puts("PASS temporary verification failure cleans up plaintext");

    for (bool copy : {false, true}) {
        const StagingFile image({}, "image");
        require(::write(image.fd(), "image", 5) == 5, "write failed");
        const fs::path target("jrif_123456789.jpg");
        force_copy = copy;
        published = false;
        watch_publication = true;
        auto result = tryCommitStagingFileWithRollbackNoReplace(image, target, "commit failed");
        watch_publication = false;
        require(published && result && result->hasPinnedIdentity(), "missing publication or identity");
        require(result->path() == target && fs::exists(target), "wrong published name");
        result->rollbackNoThrow();
        require(fs::is_empty("."), "rollback left an image");
    }
    std::puts("PASS publication returns a rollback handle without allocating");
} catch (const std::exception& error) {
    std::fprintf(stderr, "FAIL %s\n", error.what());
    return 1;
}
