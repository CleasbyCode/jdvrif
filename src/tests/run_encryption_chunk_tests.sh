#!/usr/bin/env bash
# Plaintext chunking of the encryption readers; needs no built jdvrif.
set -euo pipefail
tests="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
src="$(cd -- "$tests/.." && pwd -P)"
[[ -f "$src/file_utils.cpp" ]] || src="$src/src"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
"${CXX:-g++}" -std=c++23 -O2 -Wall -Wextra -Wpedantic -I"$src" \
    "$tests/test_encryption_chunks.cpp" "$src/file_utils.cpp" "$src/signal_utils.cpp" \
    -lsodium -o "$work/test"
cd "$work"
"$work/test"
echo "[PASS] encryption chunk readers"
