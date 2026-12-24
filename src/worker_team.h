#pragma once

#include <sched.h>

#include <atomic>
#include <cerrno>
#include <condition_variable>
#include <cstddef>
#include <exception>
#include <functional>
#include <mutex>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace worker_team {

namespace detail {
[[nodiscard]] inline unsigned queryAvailableCpus() noexcept {
    for (std::size_t cpus = CPU_SETSIZE; cpus <= std::size_t{1} << 20; cpus *= 2) {
        cpu_set_t* allowed = CPU_ALLOC(cpus);
        if (allowed == nullptr) return 1U;
        const std::size_t size = CPU_ALLOC_SIZE(cpus);
        CPU_ZERO_S(size, allowed);
        const bool read = sched_getaffinity(0, size, allowed) == 0;
        const int error = errno;
        const int count = read ? CPU_COUNT_S(size, allowed) : 0;
        CPU_FREE(allowed);
        if (read) return count > 0 ? static_cast<unsigned>(count) : 1U;
        if (error != EINVAL) break;
    }
    return 1U;
}
} // namespace detail

// CPUs this process may run on: its affinity mask, so taskset and cpusets are
// respected, unlike std::thread::hardware_concurrency(), which counts the
// machine's. At least 1. Queried once per process so parallel stages do not
// repeatedly allocate/free CPU masks and invoke sched_getaffinity(2).
[[nodiscard]] inline unsigned availableCpus() noexcept {
    static const unsigned cached = detail::queryAvailableCpus();
    return cached;
}

// Reusable phase barrier with abort support for persistent worker teams:
// handles refused thread creation (participant count fixed only after
// spawning completes) and never deadlocks if any thread throws.
class PhaseBarrier {
public:
    void start(std::size_t count) {
        {
            const std::lock_guard lock(mutex_);
            participants_ = count;
            ready_ = true;
        }
        cv_.notify_all();
    }

    void abort() noexcept {
        {
            const std::lock_guard lock(mutex_);
            aborted_ = true;
            ready_ = true;
        }
        cv_.notify_all();
    }

    [[nodiscard]] bool waitReady() {
        std::unique_lock lock(mutex_);
        cv_.wait(lock, [&] { return ready_; });
        return !aborted_;
    }

    template<typename OnComplete>
    [[nodiscard]] bool arriveAndWait(OnComplete&& on_complete) {
        std::unique_lock lock(mutex_);
        if (aborted_) return false;
        const std::size_t my_phase = phase_;
        if (++arrived_ == participants_) {
            arrived_ = 0;
            try {
                on_complete();
            } catch (...) {
                aborted_ = true;
                lock.unlock();
                cv_.notify_all();
                throw;
            }
            ++phase_;
            lock.unlock();
            cv_.notify_all();
            return true;
        }
        cv_.wait(lock, [&] { return phase_ != my_phase || aborted_; });
        return !aborted_;
    }

private:
    std::mutex mutex_;
    std::condition_variable cv_;
    std::size_t participants_{0};
    std::size_t arrived_{0};
    std::size_t phase_{0};
    bool ready_{false};
    bool aborted_{false};
};

namespace detail {
template<typename OnFailure, typename OnStarted, typename Work>
void runTeam(
    std::size_t threads,
    std::atomic<bool>& failed,
    OnFailure&& on_failure,
    OnStarted&& on_started,
    Work&& work) {
    std::exception_ptr first_error;
    std::mutex error_mutex;
    const auto record_failure = [&]() noexcept {
        {
            const std::lock_guard lock(error_mutex);
            if (!first_error) first_error = std::current_exception();
            failed.store(true, std::memory_order_relaxed);
        }
        on_failure();
    };
    const auto guarded = [&] {
        try {
            work();
        } catch (...) {
            record_failure();
        }
    };
    {
        std::vector<std::jthread> team;
        team.reserve(threads - 1U);
        for (std::size_t index = 1; index < threads; ++index) {
            try {
                team.emplace_back(guarded);
            } catch (const std::system_error&) {
                break;
            } catch (...) {
                record_failure();
                break;
            }
        }
        // After a failed start the team is already stopping: don't set up the
        // caller's own share of the work (a z_stream, say) just to drop it.
        if (!failed.load(std::memory_order_relaxed)) {
            on_started(1U + team.size());
            guarded();
        }
    }
    if (first_error) std::rethrow_exception(first_error);
}
} // namespace detail

// Runs `work` on up to `threads` threads, the caller's own included, and
// returns once every one has finished. Thread creation, error capture and the
// join live here so each parallel stage gets the same failure handling; the
// stage keeps its own scheduling inside `work` (a shared queue it drains, and
// whatever per-thread state it sets up once, such as a z_stream).
//
// - Refused thread creation (a process or cgroup limit) only reduces the team:
//   the caller and any workers already started drain the same queue, so the
//   work is done with fewer threads rather than abandoned. Standard threads
//   report the refusal by exception; OpenMP's runtime would exit the process.
// - Any other failure to start a thread (std::bad_alloc for its state) is
//   treated like a worker's exception: started workers are stopped, not left
//   to drain the queue under memory pressure.
// - The first exception any thread raises sets `failed` and is rethrown after
//   every thread has joined, so no worker outlives the caller's stack frame.
//   `work` must check `failed` and stop taking items once it is set.
template<typename Work>
void run(std::size_t threads, std::atomic<bool>& failed, Work&& work) {
    if (threads <= 1) {
        work();
        return;
    }
    detail::runTeam(
        threads,
        failed,
        []() noexcept {},
        [](std::size_t) noexcept {},
        work);
}

// Like run(), for a persistent worker team that synchronizes across phases
// through a shared PhaseBarrier. Workers wait for spawning to settle before
// entering `work(barrier)`, so the barrier's participant count matches the
// team actually started, and any failure (spawn or worker) aborts the barrier
// so no peer blocks waiting on a dead thread.
template<typename Work>
void runPhased(std::size_t threads, std::atomic<bool>& failed, Work&& work) {
    PhaseBarrier barrier;
    if (threads <= 1) {
        barrier.start(1U);
        work(barrier);
        return;
    }
    detail::runTeam(
        threads,
        failed,
        [&]() noexcept { barrier.abort(); },
        [&](std::size_t participants) { barrier.start(participants); },
        [&] {
            if (!barrier.waitReady()) return;
            work(barrier);
        });
}

// One piece of work that runs on a thread of its own, when there is a CPU to
// spare for it, while the caller gets on with something else.
//
// - finish() returns once the work has been done, and rethrows what it threw.
//   It may be called again; it then only repeats that outcome.
// - With a single CPU available, or when the thread is refused, start() does
//   nothing and finish() runs the work on the calling thread: the work is
//   late then, never lost.
// - Destruction waits for a running thread and drops its error, so whatever
//   the work refers to must be declared before the task.
class BackgroundTask {
public:
    BackgroundTask() = default;
    BackgroundTask(const BackgroundTask&) = delete;
    BackgroundTask& operator=(const BackgroundTask&) = delete;

    // Call once.
    void start(std::function<void()> work) {
        work_ = std::move(work);
        if (availableCpus() < 2U) return;
        try {
            thread_ = std::jthread([this] { runWork(); });
        } catch (const std::system_error&) {
            // finish() does the work instead.
        }
    }

    void finish() {
        if (!finished_) {
            if (thread_.joinable()) {
                thread_.join();
            } else {
                runWork();
            }
            finished_ = true;
        }
        if (error_) std::rethrow_exception(error_);
    }

    // Joins and rethrows if the work ran on a worker thread (or already ran via
    // finish()), without starting deferred inline work on 1-CPU hosts when no
    // caller ever needed the result.
    void finishIfStarted() {
        if (finished_ || thread_.joinable()) finish();
    }

private:
    void runWork() noexcept {
        try {
            work_();
        } catch (...) {
            error_ = std::current_exception();
        }
    }

    std::function<void()> work_;
    std::exception_ptr error_;
    bool finished_{false};
    // Last, so it is joined before anything its thread uses is destroyed.
    std::jthread thread_;
};

} // namespace worker_team
