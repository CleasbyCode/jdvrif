#!/usr/bin/env bash
set -euo pipefail
TESTS="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd -- "$TESTS/.." && pwd -P)"
[[ -f "$ROOT/compile_jdvrif.sh" ]] || ROOT="$ROOT/src"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/jdvrif-filename-safety.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
"${CXX:-g++}" -std=c++23 -O2 -Wall -Wextra -Wpedantic \
    -I"$ROOT" "$TESTS/test_filename_safety.cpp" "$ROOT/file_utils.cpp" \
    "$ROOT/recover_output.cpp" "$ROOT/signal_utils.cpp" -lsodium \
    -o "$WORK/test_filename_safety"
"$WORK/test_filename_safety"
