#!/bin/bash
# Recover-only golden-file regression tests for jdvrif.
#
# Each golden/ case ships a pre-built embedded JPG, recovery KEY, and expected
# payload bytes. This catches regressions in recover, layout parsing, and
# format-specific extract paths without relying on fresh conceal RNG.
set -euo pipefail

TESTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# ROOT is the C++ source tree. This directory may sit inside it (src/tests)
# or beside it at the repository root (tests/).
ROOT="$(cd "$TESTS/.." && pwd -P)"
[[ -f "$ROOT/compile_jdvrif.sh" ]] || ROOT="$ROOT/src"
GOLDEN="${JDVRIF_GOLDEN_DIR:-$TESTS/golden}"
MANIFEST="$GOLDEN/manifest.tsv"
BIN="${JDVRIF_BIN:-$ROOT/jdvrif}"
NO_BUILD=0

usage() {
    cat <<'EOF'
Usage: tests/run_golden_tests.sh [options]

Options:
  --no-build   Reuse existing jdvrif binary.
  --bin <path> Use an explicit binary path.
  -h, --help   Show this help.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-build)
            NO_BUILD=1
            shift
            ;;
        --bin)
            BIN="$2"
            NO_BUILD=1
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage
            exit 2
            ;;
    esac
done

need_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "Missing required command: $1" >&2
        exit 1
    fi
}

need_cmd python3
need_cmd cmp
need_cmd stat

if [[ "$BIN" != /* ]]; then
    BIN="$(pwd -P)/${BIN#./}"
fi

if [[ "$NO_BUILD" -eq 0 ]]; then
    (cd "$ROOT" && bash ./compile_jdvrif.sh)
fi

if [[ ! -x "$BIN" ]]; then
    echo "Binary not found or not executable: $BIN" >&2
    exit 1
fi

if [[ ! -f "$MANIFEST" ]]; then
    echo "Missing golden manifest: $MANIFEST" >&2
    echo "Generate fixtures with: bash tests/generate_golden.sh" >&2
    exit 1
fi

extract_recovered_file() {
    sed -n '/^Writing output file\.\.\.$/{n;s/^ ✓ \(.*\) ([^()]*)\.$/\1/p;}' "$1" | tail -n 1
}

assert_owner_only_permissions() {
    local path="$1"
    local tag="$2"
    local perms
    perms="$(stat -c '%a' "$path" 2>/dev/null || true)"
    if [[ "$perms" != "600" ]]; then
        echo "[FAIL] $tag: expected owner-only permissions (600), got ${perms:-unknown}" >&2
        return 1
    fi
    return 0
}

assert_icc_profile_signatures() {
    local image="$1"
    local tag="$2"
    if ! python3 - "$image" <<'PY'
import sys
from pathlib import Path

data = Path(sys.argv[1]).read_bytes()
mntr = data.find(b"mntrRGB")
if mntr < 0:
    raise SystemExit("mntrRGB signature not found")
acsp = mntr + 24
if acsp + 4 > len(data):
    raise SystemExit("acsp range out of bounds")
if data[acsp:acsp + 4] != b"acsp":
    raise SystemExit(f"acsp signature mismatch at offset {acsp}: got={data[acsp:acsp+4]!r}")
PY
    then
        echo "[FAIL] $tag: ICC profile signature integrity check failed" >&2
        return 1
    fi
    return 0
}

assert_icc_segment_count() {
    local image="$1"
    local min_segments="$2"
    local tag="$3"
    local segment_total
    segment_total="$(python3 - "$image" <<'PY'
import sys
from pathlib import Path

data = Path(sys.argv[1]).read_bytes()
sig = b"mntrRGB"
idx = data.find(sig)
if idx < 8:
    raise SystemExit("")
start = idx - 8
off = start + 0x2C8
if off + 2 > len(data):
    raise SystemExit("")
print(int.from_bytes(data[off:off + 2], "big"))
PY
)"
    if [[ -z "$segment_total" ]] || (( segment_total < min_segments || (min_segments == 0 && segment_total != 0) )); then
        echo "[FAIL] $tag: unexpected ICC segment count ${segment_total:-?}" >&2
        return 1
    fi
    return 0
}


assert_jdvrif_signature() {
    local image="$1"
    local tag="$2"
    if ! python3 - "$image" <<'PY'
import sys
from pathlib import Path

data = Path(sys.argv[1]).read_bytes()
sig = bytes([0xB4, 0x6A, 0x3E, 0xEA, 0x5E, 0x9D, 0xF9])
if data.find(sig) < 0:
    raise SystemExit("jdvrif signature not found")
PY
    then
        echo "[FAIL] $tag: jdvrif signature missing" >&2
        return 1
    fi
    return 0
}

PASS=0
FAIL=0

run_case() {
    local case_id="$1"
    local payload_rel="$2"
    local golden_rel="$3"
    local key="$4"
    local min_icc="$5"
    local payload="$TESTS/$payload_rel"
    local golden="$GOLDEN/${golden_rel#golden/}"
    local work="$WORK/$case_id"

    if [[ ! -f "$payload" ]]; then
        echo "[FAIL] $case_id: missing payload $payload_rel" >&2
        return 1
    fi
    if [[ ! -f "$golden" ]]; then
        echo "[FAIL] $case_id: missing golden image $golden_rel (run generate_golden.sh)" >&2
        return 1
    fi

    mkdir "$work" || return 1
    cp "$golden" "$work/input.jpg" || return 1

    assert_jdvrif_signature "$golden" "$case_id" || return 1

    assert_icc_profile_signatures "$golden" "$case_id" || return 1
    assert_icc_segment_count "$golden" "$min_icc" "$case_id" || return 1

    pushd "$work" >/dev/null
    if ! printf '%s\n' "$key" | "$BIN" recover input.jpg > recover.log 2>&1; then
        popd >/dev/null
        echo "[FAIL] $case_id: recover command failed" >&2
        cat "$work/recover.log" >&2
        return 1
    fi

    local recovered
    recovered="$(extract_recovered_file recover.log)"
    if [[ -z "$recovered" || ! -f "$recovered" ]]; then
        popd >/dev/null
        echo "[FAIL] $case_id: failed to parse recovered filename" >&2
        cat "$work/recover.log" >&2
        return 1
    fi

    if ! assert_owner_only_permissions "$recovered" "$case_id"; then
        popd >/dev/null
        return 1
    fi

    if ! cmp -s "$recovered" "$payload"; then
        popd >/dev/null
        echo "[FAIL] $case_id: recovered bytes differ from golden payload" >&2
        return 1
    fi

    popd >/dev/null
    echo "[PASS] $case_id"
    return 0
}

WORK="$(mktemp -d "${TMPDIR:-/tmp}/jdvrif-golden.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# Both layouts must be present exactly once, even after interrupted generation.
mapfile -t rows < "$MANIFEST"
if [[ ${#rows[@]} != 3 || ${rows[0]:-} != $'case_id\tcover_rel\tpayload_rel\tgolden_rel\tkey\tmin_icc_segments' ]]; then
    echo "Expected a header and two golden cases in $MANIFEST" >&2
    exit 1
fi
declare -A expected=([default_single]=0 [default_multiseg]=2)
for row in "${rows[@]:1}"; do
    IFS=$'\t' read -r case_id _cover_rel payload_rel golden_rel key min_icc extra <<< "$row"
    if [[ -z "$case_id" || -z "${expected[$case_id]+set}" || "$min_icc" != "${expected[$case_id]}" ||
          "$golden_rel" != "golden/$case_id/embedded.jpg" || -n "$extra" ]]; then
        echo "Invalid or duplicate golden case in $MANIFEST" >&2
        exit 1
    fi
    unset 'expected[$case_id]'
    if run_case "$case_id" "$payload_rel" "$golden_rel" "$key" "$min_icc"; then
        PASS=$((PASS + 1))
    else
        FAIL=$((FAIL + 1))
    fi
done

echo
echo "Golden test summary: PASS=$PASS FAIL=$FAIL"
echo "Binary: $BIN"

if [[ "$FAIL" -ne 0 ]]; then
    exit 1
fi
