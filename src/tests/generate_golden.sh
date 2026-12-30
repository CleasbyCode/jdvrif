#!/bin/bash
# Build jdvrif and regenerate committed golden embedded JPG fixtures + manifest.
#
# Re-run after intentional format or crypto layout changes. Review diffs to
# golden/*.jpg and golden/manifest.tsv before committing.
set -euo pipefail

TESTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# ROOT is the C++ source tree. This directory may sit inside it (src/tests)
# or beside it at the repository root (tests/).
ROOT="$(cd "$TESTS/.." && pwd -P)"
[[ -f "$ROOT/compile_jdvrif.sh" ]] || ROOT="$ROOT/src"
GOLDEN="$TESTS/golden"
MANIFEST="$GOLDEN/manifest.tsv"
BIN="${JDVRIF_BIN:-$ROOT/jdvrif}"
NO_BUILD=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-build)
            NO_BUILD=1
            shift
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

bash "$TESTS/create_testdata.sh"

if [[ "$NO_BUILD" -eq 0 ]]; then
    (cd "$ROOT" && bash ./compile_jdvrif.sh)
fi

if [[ ! -x "$BIN" ]]; then
    echo "Binary not found: $BIN" >&2
    exit 1
fi

extract_embedded_image() {
    sed -n 's/.*Saved "file-embedded" JPG image: \(.*\) ([0-9][0-9]* bytes)\..*/\1/p' "$1" | tail -n 1
}

extract_key() {
    sed -nE 's/.*Recovery KEY: \[\*\*\*([1-9A-HJ-NP-Za-km-z-]+)\*\*\*\].*/\1/p' "$1" | tail -n 1
}

if [[ "$BIN" != /* ]]; then BIN="$PWD/$BIN"; fi

# Build beside the live fixtures so publication can exchange directories atomically.
WORK="$(mktemp -d "$TESTS/.golden.XXXXXXXX")"
trap 'rm -rf "$WORK"' EXIT
next="$WORK/golden"
mkdir "$next"
cover_rel=testdata/covers/cover_default.jpg

generate_case() {
    local case_id="$1" payload_rel="$2" min_icc="$3"
    local work="$WORK/$case_id" embedded key
    mkdir "$work" "$next/$case_id"
    (cd "$work" && "$BIN" conceal "$TESTS/$cover_rel" "$TESTS/$payload_rel" > conceal.log 2>&1) || {
        cat "$work/conceal.log" >&2
        return 1
    }
    embedded="$(extract_embedded_image "$work/conceal.log")"
    key="$(extract_key "$work/conceal.log")"
    if [[ -z "$embedded" || -z "$key" || ! -f "$work/$embedded" ]]; then
        echo "Conceal failed for $case_id" >&2
        return 1
    fi
    mv "$work/$embedded" "$next/$case_id/embedded.jpg"
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$case_id" "$cover_rel" "$payload_rel" "golden/$case_id/embedded.jpg" "$key" "$min_icc"
}

{
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' case_id cover_rel payload_rel golden_rel key min_icc_segments
    generate_case default_single testdata/payloads/payload_text.txt 0
    generate_case default_multiseg testdata/payloads/payload_multi.bin 2
} > "$next/manifest.tsv"

JDVRIF_GOLDEN_DIR="$next" bash "$TESTS/run_golden_tests.sh" --bin "$BIN"

# Linux renameat2 keeps the previous collection intact until the swap succeeds.
python3 - "$next" "$GOLDEN" <<'PY'
import ctypes
import os
import sys

source, target = sys.argv[1:]
if not os.path.lexists(target):
    os.rename(source, target)
else:
    libc = ctypes.CDLL(None, use_errno=True)
    AT_FDCWD, RENAME_EXCHANGE = -100, 2
    if libc.renameat2(AT_FDCWD, os.fsencode(source), AT_FDCWD, os.fsencode(target), RENAME_EXCHANGE):
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
PY
echo "Golden fixtures written to: $GOLDEN"
echo "Manifest: $MANIFEST"
