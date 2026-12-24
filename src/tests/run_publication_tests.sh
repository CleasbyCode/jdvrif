#!/usr/bin/env bash
set -euo pipefail
tests="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
src="$(cd -- "$tests/.." && pwd -P)"
[[ -f "$src/file_utils.cpp" ]] || src="$src/src"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
"${CXX:-g++}" -std=c++23 -O2 -Wall -Wextra -Wpedantic -I"$src" \
    "$tests/test_publication.cpp" "$src/file_utils.cpp" "$src/signal_utils.cpp" \
    -Wl,--wrap=_Znwm,--wrap=linkat,--wrap=renameat2,--wrap=fstatat -lsodium -o "$work/test"
mkdir "$work/run"
cd "$work/run"
"$work/test"
