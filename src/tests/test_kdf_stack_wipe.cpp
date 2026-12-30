// libsodium's Argon2id leaves a copy of the key it derives in its own dead
// stack frames. Each derivation runs here on a thread whose stack the test
// owns, so the stack can be searched for the key once the thread is done.

#include "common.h"
#include "encryption_internal.h"

#include <pthread.h>
#include <sodium.h>
#include <sys/mman.h>

#include <array>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <span>

namespace {

constexpr std::size_t STACK_BYTES = 1024 * 1024;
// Any 16 bytes of the key count: that is a whole carrier key.
constexpr std::size_t MATCH_BYTES = 16;

[[noreturn]] void fail(const char* what) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    std::exit(1);
}

struct Job {
    void (*run)(Job&);
    RecoveryKey recovery_key;
    // Static storage below, so the results themselves are never on the stack.
    Key* key;
    CarrierKey128* carrier_key;
};

void* threadMain(void* arg) {
    Job& job = *static_cast<Job*>(arg);
    job.run(job);
    return nullptr;
}

void deriveStreamKey(Job& job) {
    Salt salt{};
    salt.fill(0x5a);
    deriveKeyFromRecoveryKey(*job.key, job.recovery_key, salt, KDF_PARAMS_CURRENT);
}

void deriveCarrierKey(Job& job) {
    deriveCarrierKey128FromRecoveryKey(job.recovery_key, *job.carrier_key);
}

// Leaves a copy of a known key behind, as an unwiped callee would: a few KiB
// down, below what the thread's own exit overwrites.
[[gnu::noinline]] void plantKey(Job& job) {
    randombytes_buf(job.key->data(), job.key->size());
    std::array<Byte, 8192> frame;
    std::memcpy(frame.data(), job.key->data(), job.key->size());
    __asm__ volatile("" : : "r"(frame.data()) : "memory");
}

// Runs the job on a fresh stack, then counts the places in that stack holding
// the first or second 16 bytes of `secret`.
std::size_t copiesLeft(Job& job, std::span<const Byte> secret) {
    void* const stack = mmap(nullptr, STACK_BYTES, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
    if (stack == MAP_FAILED) fail("mmap");
    pthread_attr_t attributes;
    pthread_t thread;
    if (pthread_attr_init(&attributes) != 0 ||
        pthread_attr_setstack(&attributes, stack, STACK_BYTES) != 0 ||
        pthread_create(&thread, &attributes, threadMain, &job) != 0 ||
        pthread_join(thread, nullptr) != 0) {
        fail("thread on a caller-supplied stack");
    }
    pthread_attr_destroy(&attributes);

    if (sodium_is_zero(secret.data(), secret.size())) fail("nothing was derived");
    const auto* const bytes = static_cast<const Byte*>(stack);
    std::size_t copies = 0;
    for (std::size_t part = 0; part + MATCH_BYTES <= secret.size(); part += MATCH_BYTES) {
        for (std::size_t at = 0; at + MATCH_BYTES <= STACK_BYTES; ++at) {
            if (std::memcmp(bytes + at, secret.data() + part, MATCH_BYTES) == 0) ++copies;
        }
    }
    munmap(stack, STACK_BYTES);
    return copies;
}

}  // namespace

int main() {
    if (sodium_init() < 0) fail("sodium_init");
    std::array<Byte, 16> secret{};
    for (std::size_t i = 0; i < secret.size(); ++i) secret[i] = static_cast<Byte>(i + 1);

    static Key key{};
    static CarrierKey128 carrier_key{};
    Job job{plantKey, RecoveryKey::fromSecret(secret), &key, &carrier_key};

    if (copiesLeft(job, key) == 0) fail("the search missed a planted key");

    int status = 0;
    const auto check = [&](const char* name, void (*run)(Job&), std::span<const Byte> derived) {
        job.run = run;
        if (const std::size_t copies = copiesLeft(job, derived); copies != 0) {
            std::fprintf(stderr, "FAIL: %s left on the stack (%zu matches)\n", name, copies);
            status = 1;
        }
    };
    check("stream key", deriveStreamKey, key);
    check("carrier key", deriveCarrierKey, carrier_key);
    if (status == 0) std::puts("derived keys leave no stack copy OK");
    return status;
}
