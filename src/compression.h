#pragma once

#include "common.h"

#include <cstddef>
#include <limits>

class InputFile;
class StagingFile;

// A stream-size limit that never binds.
inline constexpr std::size_t NO_STREAM_LIMIT = std::numeric_limits<std::size_t>::max();

enum class CompressStatus {
    // The whole zlib stream fits max_stream_size.
    compressed,
    // The zlib stream would be larger than max_stream_size. Compression stopped
    // as soon as that was certain; nothing usable was produced.
    over_limit,
    // tryZlibCompressFileToMemory only: the input takes the staged path.
    needs_staging,
};

struct CompressResult {
    CompressStatus status{CompressStatus::compressed};
    // over_limit only: a proven lower bound on the size the complete zlib
    // stream would have had. Always greater than max_stream_size. It is only
    // as tight as the point at which compression stopped (just past the limit
    // on the whole-buffer path), so it cannot report the exact final size.
    std::size_t stream_size_at_least{0};
};

// Every function here emits a standard RFC 1950 zlib stream and holds it to
// max_stream_size bytes, header and Adler-32 trailer included. A stream that
// would exceed the limit is abandoned as soon as that is certain. The
// whole-buffer path gives libdeflate a destination no larger than the limit,
// and libdeflate stops at the first block that overruns it. The staged paths
// check the running total before every write, reserving the trailer, and never
// write past the limit. Callers that would store the input uncompressed when
// compression does not shrink it pass expected_input_size - 1.

// Compresses `input` directly into `output` when `expected_input_size` takes
// the single-call libdeflate path, avoiding a StagingFile write + reopen + read
// round-trip. Returns `needs_staging` without touching `output` when the input
// is large enough for parallel or streaming deflate. Tight budgets also select
// streaming for large inputs whose samples look incompressible.
[[nodiscard]] CompressResult tryZlibCompressFileToMemory(
    InputFile& input,
    std::size_t expected_input_size,
    std::size_t max_stream_size,
    vBytes& output);

// Writes the zlib stream of input to output_stage. On over_limit, output_stage
// holds no usable stream, and at most max_stream_size bytes were written to it.
[[nodiscard]] CompressResult zlibCompressFileToPath(
    InputFile& input,
    const StagingFile& output_stage,
    std::size_t expected_input_size,
    std::size_t max_stream_size);

// True when two-stage stratified interior sampling (8 initial 32 KiB windows
// plus 8 staggered offset windows on prime denominator 67, for inputs >= 2 MiB)
// saves under 1% overall with no window shrinking by >= 5%, i.e. the file is
// already compressed or encrypted whatever its header says. Lets a large
// payload skip a full deflate pass that would be thrown away. A guess:
// compressible data lying wholly between all 16 sampled windows is missed.
[[nodiscard]] bool sampledDataLooksIncompressible(InputFile& input, std::size_t input_size);
