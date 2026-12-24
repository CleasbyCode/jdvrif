#!/usr/bin/env bash
# Parallel recovery inflate: matches zlib or declines. Set JDVRIF_TEST_SANITIZE
# to 1 for AddressSanitizer + UBSan, or to "thread" for ThreadSanitizer.
set -euo pipefail
TESTS="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd -- "$TESTS/.." && pwd -P)"
[[ -f "$ROOT/compile_jdvrif.sh" ]] || ROOT="$ROOT/src"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/jdvrif-sliced-inflate.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
FLAGS=(-std=c++23 -O2 -Wall -Wextra -Wpedantic -pthread)
ROUNDS=400
case "${JDVRIF_TEST_SANITIZE:-0}" in
    0) ;;
    1) FLAGS+=(-g -fsanitize=address,undefined -fno-sanitize-recover=all); ROUNDS=100 ;;
    thread) FLAGS+=(-g -fsanitize=thread); ROUNDS=100 ;;
    *) echo "Unknown JDVRIF_TEST_SANITIZE" >&2; exit 2 ;;
esac
"${CXX:-g++}" "${FLAGS[@]}" -I"$ROOT" "$TESTS/test_sliced_inflate.cpp" \
    "$ROOT/sliced_inflate.cpp" "$ROOT/compression.cpp" "$ROOT/file_utils.cpp" "$ROOT/signal_utils.cpp" \
    -lz -ldeflate -lsodium -o "$WORK/test_sliced_inflate"
cd "$WORK"
timeout 300 ./test_sliced_inflate "$ROUNDS"
if [[ "${JDVRIF_TEST_SANITIZE:-0}" == 0 ]]; then
    "${CXX:-g++}" -std=c++23 -shared -fPIC -pthread \
        "$TESTS/refuse_carrier_threads.cpp" -ldl -o refuse_threads.so
    LD_PRELOAD="$WORK/refuse_threads.so" JDVRIF_TEST_THREADS_ALLOWED=0 timeout 60 ./test_sliced_inflate refused
fi
