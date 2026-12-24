// worker_team failure handling: a std::bad_alloc while starting a worker must
// stop the workers already running, and availableCpus() must read affinity
// masks larger than cpu_set_t. Link with -Wl,--wrap=sched_getaffinity.
// The replacement operator new below allocates with malloc; GCC cannot see
// that and flags the matching free.
#pragma GCC diagnostic ignored "-Wmismatched-new-delete"

#include "worker_team.h"

#include <sched.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <stdexcept>
#include <thread>

namespace {

int failures = 0;

void expect(bool condition, const char* what) {
    if (!condition) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ++failures;
    }
}

// Allocation control for the main thread only. Once `main_allocations_left`
// runs out, the next main-thread allocation waits (up to 5 s) for a worker to
// be running, so there is one to stop, and then throws std::bad_alloc.
std::thread::id main_thread;
std::atomic<bool> allocation_armed{false};
std::atomic<long> main_allocations_left{0};
std::atomic<long> main_allocations_seen{0};
std::atomic<int> workers_running{0};
std::atomic<bool> caller_ran_work{false};

// Affinity emulation for a host with more CPUs than cpu_set_t can hold.
bool emulate_large_host = false;
constexpr std::size_t LARGE_HOST_CPUS = 1500;

} // namespace

void* operator new(std::size_t size) {
    if (std::this_thread::get_id() == main_thread) {
        main_allocations_seen.fetch_add(1, std::memory_order_relaxed);
        if (allocation_armed.load() && main_allocations_left.fetch_sub(1) <= 0) {
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            while (workers_running.load() == 0 && std::chrono::steady_clock::now() < deadline) {
                std::this_thread::yield();
            }
            throw std::bad_alloc();
        }
    }
    if (void* block = std::malloc(size == 0 ? 1 : size)) return block;
    throw std::bad_alloc();
}
void operator delete(void* block) noexcept { std::free(block); }
void operator delete(void* block, std::size_t) noexcept { std::free(block); }

extern "C" int __real_sched_getaffinity(pid_t, std::size_t, cpu_set_t*);
extern "C" int __wrap_sched_getaffinity(pid_t pid, std::size_t size, cpu_set_t* mask) {
    if (!emulate_large_host) return __real_sched_getaffinity(pid, size, mask);
    // The kernel's rule: a mask too small for its CPU count is EINVAL.
    if (size * 8 < LARGE_HOST_CPUS) {
        errno = EINVAL;
        return -1;
    }
    std::memset(mask, 0, size);
    for (std::size_t cpu = 0; cpu < LARGE_HOST_CPUS; ++cpu) CPU_SET_S(cpu, size, mask);
    return 0;
}

namespace {

// How many main-thread allocations starting one std::jthread takes.
long allocationsPerThreadStart() {
    const long before = main_allocations_seen.load();
    std::jthread probe([] {});
    return main_allocations_seen.load() - before;
}

void checkBadAllocStopsStartedWorkers() {
    constexpr int ITEMS = 400;
    std::atomic<int> next{0};
    std::atomic<bool> failed{false};
    const auto work = [&] {
        if (std::this_thread::get_id() == main_thread) caller_ran_work = true;
        workers_running.fetch_add(1);
        while (!failed.load(std::memory_order_relaxed)) {
            if (next.fetch_add(1) >= ITEMS) return;
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    };

    // run() reserves the team (one allocation) and starts the first worker
    // normally; starting the second runs out of memory.
    main_allocations_left = 1 + allocationsPerThreadStart();
    allocation_armed = true;
    bool saw_bad_alloc = false;
    try {
        worker_team::run(3, failed, work);
    } catch (const std::bad_alloc&) {
        saw_bad_alloc = true;
    }
    allocation_armed = false;

    expect(saw_bad_alloc, "bad_alloc starting a worker is reported");
    expect(failed.load(), "bad_alloc starting a worker sets failed");
    expect(next.load() < ITEMS, "started worker stops instead of draining the queue");
    expect(!caller_ran_work.load(), "caller does not start its own share after a failed spawn");
}

void checkWorkerErrorStillReported() {
    std::atomic<bool> failed{false};
    bool saw_error = false;
    try {
        worker_team::run(3, failed, [] { throw std::runtime_error("worker"); });
    } catch (const std::runtime_error&) {
        saw_error = true;
    }
    expect(saw_error && failed.load(), "worker exception is rethrown");
}

void checkLargeAffinityMask() {
    emulate_large_host = true;
    const unsigned cpus = worker_team::availableCpus();
    emulate_large_host = false;
    expect(cpus == LARGE_HOST_CPUS, "CPUs beyond cpu_set_t are counted");
    expect(worker_team::availableCpus() >= 1, "ordinary host reports at least one CPU");
}

void checkPhasedMultiStage() {
    for (std::size_t threads : {std::size_t{1}, std::size_t{4}}) {
        std::atomic<bool> failed{false};
        std::atomic<int> phase_work{0};
        int stage = 0;
        int stage_transitions = 0;
        worker_team::runPhased(threads, failed, [&](worker_team::PhaseBarrier& barrier) {
            while (stage < 3) {
                phase_work.fetch_add(1, std::memory_order_relaxed);
                if (!barrier.arriveAndWait([&] {
                        ++stage;
                        ++stage_transitions;
                    })) {
                    return;
                }
            }
        });
        expect(!failed.load() && stage == 3 && stage_transitions == 3 &&
                   phase_work.load() == static_cast<int>(threads) * 3,
               "runPhased synchronizes all phases cleanly");
    }
}

void checkPhasedWorkerErrorAbortsBarrier() {
    std::atomic<bool> failed{false};
    std::atomic<int> entered{0};
    bool saw_error = false;
    try {
        worker_team::runPhased(4, failed, [&](worker_team::PhaseBarrier& barrier) {
            if (entered.fetch_add(1) == 0) {
                throw std::runtime_error("phased worker");
            }
            (void)barrier.arriveAndWait([] {});
        });
    } catch (const std::runtime_error&) {
        saw_error = true;
    }
    expect(saw_error && failed.load(), "runPhased worker error aborts barrier without deadlock");
}

void checkPhasedBadAllocAbortsBarrier() {
    std::atomic<bool> failed{false};
    std::atomic<bool> any_work_ran{false};
    // runPhased() reserves the team (1 allocation) and starts the first worker,
    // which blocks in waitReady(); starting the second throws bad_alloc.
    workers_running = 1; // prevent operator new from waiting for work() entry
    main_allocations_left = 1 + allocationsPerThreadStart();
    allocation_armed = true;
    bool saw_bad_alloc = false;
    try {
        worker_team::runPhased(3, failed, [&](worker_team::PhaseBarrier&) {
            any_work_ran.store(true);
        });
    } catch (const std::bad_alloc&) {
        saw_bad_alloc = true;
    }
    allocation_armed = false;
    workers_running = 0;

    expect(saw_bad_alloc && failed.load(), "runPhased bad_alloc is reported and sets failed");
    expect(!any_work_ran.load(), "runPhased bad_alloc aborts waitReady before entering work");
}

void checkBackgroundTask() {
    // Runs beside the caller: each waits for the other.
    {
        std::atomic<int> stage{0};
        worker_team::BackgroundTask task;
        task.start([&] {
            stage = 1;
            while (stage != 2) std::this_thread::yield();
            stage = 3;
        });
        if (worker_team::availableCpus() >= 2U) {
            while (stage != 1) std::this_thread::yield();
        }
        stage = 2;
        if (worker_team::availableCpus() >= 2U) {
            task.finish();
            task.finish();
            expect(stage == 3, "BackgroundTask overlaps the caller and finishes once");
        }
    }
    // An error is rethrown by every finish(), and dropped without one.
    {
        worker_team::BackgroundTask task;
        task.start([] { throw std::runtime_error("background"); });
        int errors = 0;
        for (int attempt = 0; attempt < 2; ++attempt) {
            try {
                task.finish();
            } catch (const std::runtime_error&) {
                ++errors;
            }
        }
        expect(errors == 2, "BackgroundTask reports its error each time");
        worker_team::BackgroundTask dropped;
        dropped.start([] { throw std::runtime_error("dropped"); });
    }
    // Destruction waits for the work.
    {
        std::atomic<bool> done{false};
        {
            worker_team::BackgroundTask task;
            task.start([&] {
                std::this_thread::sleep_for(std::chrono::milliseconds(30));
                done = true;
            });
        }
        expect(done || worker_team::availableCpus() < 2U, "BackgroundTask is joined on destruction");
    }
}

} // namespace

int main() {
    main_thread = std::this_thread::get_id();
    checkBadAllocStopsStartedWorkers();
    checkWorkerErrorStillReported();
    checkLargeAffinityMask();
    checkPhasedMultiStage();
    checkPhasedWorkerErrorAbortsBarrier();
    checkPhasedBadAllocAbortsBarrier();
    checkBackgroundTask();
    if (failures != 0) return EXIT_FAILURE;
    std::puts("worker_team tests passed.");
    return EXIT_SUCCESS;
}
