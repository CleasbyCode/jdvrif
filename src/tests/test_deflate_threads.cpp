// The replacement operator new allocates with malloc; GCC cannot see that.
#pragma GCC diagnostic ignored "-Wmismatched-new-delete"

#include "compression.h"
#include "file_utils.h"
#include "signal_utils.h"

#include <signal.h>
#include <sys/resource.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <new>
#include <thread>

// head-oom: the first slice-output allocation (just over 1 MiB) stalls, so the
// other workers fill every slot and wait behind it, then fails.
std::atomic<bool> stall_first_output{false};

void* operator new(std::size_t size) {
    constexpr std::size_t slice = 1024 * 1024;
    if (size > slice && size < slice + 32 * 1024 && stall_first_output.exchange(false)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        throw std::bad_alloc();
    }
    if (void* block = std::malloc(size == 0 ? 1 : size)) return block;
    throw std::bad_alloc();
}
void operator delete(void* block) noexcept { std::free(block); }
void operator delete(void* block, std::size_t) noexcept { std::free(block); }

// argv: input output expected_size policy, where policy is keep (no stream
// limit), discard (the stream must be smaller than the input), tight (the
// stream must fit 175,245 bytes, a small carrier budget), or one of the fault
// modes that must end the run promptly, not hang workers waiting for a free
// slot:
//   cancel       SIGINT arrives mid-run; SignalCancellation must come out;
//   write-limit  RLIMIT_FSIZE fails an output write mid-run;
//   head-oom     the first slice's output buffer cannot be allocated, after
//                the other workers are already waiting behind that slice.
int main(int argc, char** argv) {
    try {
        if (argc != 5) return 2;
        const std::string_view policy = argv[4];
        std::jthread interrupter;
        if (policy == "cancel") {
            installProcessSignalHandlers();
            interrupter = std::jthread([] {
                std::this_thread::sleep_for(std::chrono::milliseconds(40));
                ::kill(::getpid(), SIGINT);
            });
        } else if (policy == "write-limit") {
            ::signal(SIGXFSZ, SIG_IGN);
            const rlimit limit{4U * 1024U * 1024U, RLIM_INFINITY};
            ::setrlimit(RLIMIT_FSIZE, &limit);
        }
        StagingFile stage({}, "deflate-thread-test");
        if (policy == "head-oom") stall_first_output = true;
        const auto started = std::chrono::steady_clock::now();
        try {
            OpenedInputFile opened = openValidatedFileForRead(argv[1]);
            const std::size_t expected = std::stoull(argv[3]);
            const std::size_t limit = policy == "discard" ? expected - 1U
                : policy == "tight"                       ? std::size_t{175'245}
                                                          : NO_STREAM_LIMIT;
            const CompressResult result = zlibCompressFileToPath(opened.file, stage, expected, limit);
            const bool kept = result.status == CompressStatus::compressed;
            if (kept) {
                fs::copy_file(stage.path(), argv[2]);
                std::cout << "kept\n";
            } else {
                // Nothing past the limit may have been written.
                const std::size_t staged = stage.size("measure stage");
                if (staged > limit || result.stream_size_at_least <= limit) {
                    std::cerr << "over-limit run wrote " << staged << " bytes / bound "
                              << result.stream_size_at_least << " for limit " << limit << '\n';
                    return 1;
                }
                std::cout << "discarded at least " << result.stream_size_at_least << '\n';
            }
        } catch (const std::bad_alloc&) {
            std::cout << "out of memory\n";
        } catch (const SignalCancellation&) {
            const auto elapsed = std::chrono::steady_clock::now() - started;
            std::cout << "cancelled in "
                      << std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count() << " ms\n";
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
