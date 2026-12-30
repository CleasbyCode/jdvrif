#!/usr/bin/env bash
set -euo pipefail
TESTS="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd -- "$TESTS/.." && pwd -P)"
[[ -f "$ROOT/compile_jdvrif.sh" ]] || ROOT="$ROOT/src"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/jdvrif-codec-preparation.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
FLAGS=(-std=c++23 -O2 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -pthread)
if [[ "${JDVRIF_TEST_SANITIZE:-0}" == 1 ]]; then
    FLAGS+=(-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all)
fi
"${CXX:-g++}" "${FLAGS[@]}" -I"$ROOT" \
    "$TESTS/test_codec_preparation.cpp" "$ROOT/carrier_common.cpp" \
    "$ROOT/reddit_steg.cpp" "$ROOT/twitter_steg.cpp" \
    "$ROOT/twitter_jpeg_codec.cpp" "$ROOT/twitter_juniward.cpp" \
    "$ROOT/twitter_stc.cpp" "$ROOT/signal_utils.cpp" \
    -ljpeg -lsodium -o "$WORK/test_codec_preparation"
"$WORK/test_codec_preparation" "$@"
