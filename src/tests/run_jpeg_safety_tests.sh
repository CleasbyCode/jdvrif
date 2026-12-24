#!/bin/bash
set -euo pipefail

TESTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# ROOT is the C++ source tree. This directory may sit inside it (src/tests)
# or beside it at the repository root (tests/).
ROOT="$(cd "$TESTS/.." && pwd -P)"
[[ -f "$ROOT/compile_jdvrif.sh" ]] || ROOT="$ROOT/src"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/jdvrif-jpeg-safety.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

FLAGS=(-std=c++23 -O2 -Wall -Wextra -Wpedantic -Wshadow -Wconversion)
if [[ "${JDVRIF_TEST_SANITIZE:-0}" == 1 ]]; then
    FLAGS+=(-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all)
fi

"${CXX:-g++}" "${FLAGS[@]}" -I"$ROOT" \
    "$TESTS/test_jpeg_safety.cpp" \
    "$ROOT/carrier_common.cpp" \
    "$ROOT/twitter_jpeg_codec.cpp" "$ROOT/reddit_steg.cpp" \
    "$ROOT/jpeg_utils.cpp" "$ROOT/signal_utils.cpp" \
    -Wl,--wrap=jpeg_CreateDecompress,--wrap=jpeg_CreateCompress \
    -Wl,--wrap=jpeg_destroy_decompress,--wrap=jpeg_destroy_compress \
    -Wl,--wrap=jpeg_read_coefficients,--wrap=jpeg_start_decompress \
    -Wl,--wrap=jpeg_start_compress,--wrap=jpeg_write_coefficients,--wrap=_Z25pendingSignalCancellationv \
    -ljpeg -lturbojpeg -lsodium -o "$WORK/test_jpeg_safety"

"$WORK/test_jpeg_safety"

"${CXX:-g++}" "${FLAGS[@]}" -I"$ROOT" \
    "$TESTS/test_jpeg_walkers.cpp" "$ROOT/signal_utils.cpp" \
    -lturbojpeg -ljpeg -lsodium -o "$WORK/test_jpeg_walkers"

"$WORK/test_jpeg_walkers"
