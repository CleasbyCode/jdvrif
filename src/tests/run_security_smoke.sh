#!/bin/bash
# Focused negative-path and boundary regression tests for jdvrif.
set -euo pipefail

TESTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# ROOT is the C++ source tree. This directory may sit inside it (src/tests)
# or beside it at the repository root (tests/).
ROOT="$(cd "$TESTS/.." && pwd -P)"
[[ -f "$ROOT/compile_jdvrif.sh" ]] || ROOT="$ROOT/src"
BIN="${JDVRIF_BIN:-$ROOT/jdvrif}"
NO_BUILD=0

usage() {
    cat <<'EOF'
Usage: tests/run_security_smoke.sh [options]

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
            if [[ $# -lt 2 ]]; then
                echo "--bin requires a path" >&2
                exit 2
            fi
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

need_cmd cmp
need_cmd find
need_cmd "${CXX:-g++}"
need_cmd python3
need_cmd sed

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

COVER="$TESTS/testdata/covers/cover_default.jpg"
PAYLOAD="$TESTS/testdata/payloads/payload_text.txt"

if [[ ! -f "$COVER" || ! -f "$PAYLOAD" ]]; then
    bash "$TESTS/create_testdata.sh" >/dev/null
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/jdvrif-security.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

extract_embedded_image() {
    sed -n 's/.*Saved "file-embedded" JPG image: \(.*\) ([0-9][0-9]* bytes)\..*/\1/p' "$1" | tail -n 1
}

extract_key() {
    sed -nE 's/.*Recovery KEY: \[\*\*\*([1-9A-HJ-NP-Za-km-z-]+)\*\*\*\].*/\1/p' "$1" | tail -n 1
}

extract_recovered_file() {
    sed -n '/^Writing output file\.\.\.$/{n;s/^ ✓ \(.*\) ([^()]*)\.$/\1/p;}' "$1" | tail -n 1
}

# AddressSanitizer reserves a multi-terabyte shadow mapping at startup, so an
# instrumented binary aborts under `ulimit -v` before reaching any jdvrif code.
# Tests that use an address-space cap must drop it for such a build. Detect this
# from the binary itself: ASAN_OPTIONS is only set if the caller exported it,
# which makes it an unreliable signal when running the suite directly.
binary_is_sanitized() {
    [[ -n "${ASAN_OPTIONS:-}" ]] && return 0
    ldd "$BIN" 2>/dev/null | grep -q 'libasan' && return 0
    grep -qa '__asan_init' "$BIN" 2>/dev/null && return 0
    return 1
}

assert_no_stage_files() {
    local dir="$1"
    local found
    found="$(find "$dir" -maxdepth 1 -type f \
        \( -name '.jdvrif_*' -o -name '.*.jdvrif_tmp_*' \) -print -quit)"
    if [[ -n "$found" ]]; then
        echo "unexpected staging file remains: $found" >&2
        return 1
    fi
}

assert_no_recovered_payload() {
    local dir="$1"
    local found
    found="$(find "$dir" -maxdepth 1 \
        \( -type f -o -type l \) -name 'payload_text*' -print -quit)"
    if [[ -n "$found" ]]; then
        echo "unexpected recovered payload remains: $found" >&2
        return 1
    fi
    assert_no_stage_files "$dir"
}

PASS=0
FAIL=0
SKIP=0

# Well-formed 128-bit KEYs (design test vectors) that conceal never mints in
# practice: wrong-KEY cases use these so they reach key derivation.
WRONG_KEY="1111-1111-1111-1111-1111-126X"
WRONG_KEY_ALT="112d-rXXU-ifSr-RnXL-GbXg-8Egs"
KEY128_RE='^[1-9A-HJ-NP-Za-km-z]{4}(-[1-9A-HJ-NP-Za-km-z]{4}){5}$'
# error_text drops blank lines, so the expected text has none.
# The messages a v10 image gives ($EMBEDDED).
KEY_FORMAT_ERROR=$'KEY Entry Error: That is not a well-formed recovery KEY.\nA jdvrif KEY is 24 letters and digits, printed in groups of four (XXXX-XXXX-XXXX-XXXX-XXXX-XXXX).\nEnter it exactly as it was printed when the file was concealed.'
KEY_CHECK_ERROR='KEY Entry Error: That KEY has a typo: its last two characters do not match the rest. Check each character, including upper and lower case.'

run_test() {
    local name="$1"
    shift
    local rc
    # The test body runs in a subshell that is NOT itself a condition, so its
    # errexit stays armed: a bare assertion (grep -q, cmp -s, [[ ... ]]) that
    # fails aborts the test instead of being silently ignored. `if (set -e;
    # "$@")` would put the function in a condition context, where bash disables
    # errexit for the whole call -- which made every such assertion a no-op.
    set +e
    ( set -euo pipefail; "$@" )
    rc=$?
    set -e
    if [[ "$rc" -eq 0 ]]; then
        echo "[PASS] $name"
        PASS=$((PASS + 1))
    else
        if [[ "$rc" -eq 77 ]]; then
            echo "[SKIP] $name"
            SKIP=$((SKIP + 1))
        else
            echo "[FAIL] $name" >&2
            FAIL=$((FAIL + 1))
        fi
    fi
}

prepare_fresh_fixture() {
    local dir="$WORK/fresh"
    mkdir -p "$dir"
    (
        cd "$dir"
        "$BIN" conceal "$COVER" "$PAYLOAD" > conceal.log 2>&1
    )

    local embedded_name
    embedded_name="$(extract_embedded_image "$dir/conceal.log")"
    KEY="$(extract_key "$dir/conceal.log")"
    if [[ -z "$embedded_name" || -z "$KEY" || ! -f "$dir/$embedded_name" ]]; then
        echo "Failed to create fresh default fixture:" >&2
        cat "$dir/conceal.log" >&2
        exit 1
    fi
    EMBEDDED="$dir/$embedded_name"
}

prepare_fresh_fixture

test_build_script_from_other_directory() {
    local dir="$WORK/build_cwd"
    mkdir -p "$dir"
    (
        cd "$dir"
        TARGET="$dir/mock-jdvrif" \
            bash "$ROOT/compile_jdvrif.sh" > build.log 2>&1
    )
    grep -q 'Compilation successful' "$dir/build.log"
    [[ -x "$dir/mock-jdvrif" ]]
}

test_info_documentation() {
    local info="$WORK/info.txt"
    "$BIN" --info > "$info"
    grep -q 'cmake' "$info"
    grep -q 'ninja-build' "$info"
    grep -q 'util-linux' "$info"
    grep -q 'zlib1g-dev' "$info"
    grep -q 'libdeflate-dev' "$info"
    grep -q 'bsky/create_bsky_post.py' "$info"
    grep -q 'ATP_AUTH_PASSWORD' "$info"
    grep -q 'alt text for image 1' "$info"
    grep -q 'alt text for image 2' "$info"
    grep -Fq 'python3 bsky/create_bsky_post.py \' "$info"
    grep -Fq 'jdvrif capsize [-r|-x] <cover_image>' "$info"
    grep -Fq 'only to conceal -r (Reddit) and conceal -x (X-Twitter)' "$info"
    grep -Fq 'leave at least 1 KiB of margin' "$info"
    grep -Fq 'dedicated steganalysis may reveal' "$info"
    if grep -q -- '--password xxxx' "$info"; then
        echo "info text still recommends exposing an app password on the command line" >&2
        return 1
    fi
}

# Diagnostics name the whole user-supplied path, but filename validation only
# checks the basename, so a directory component (or the program name) carrying
# terminal escapes, bidi controls or malformed UTF-8 must be shown escaped.
test_diagnostics_escape_paths() {
    local dir out link
    for dir in $'d\e[2J\e[Hx' $'d\u202Eevil' $'d\xff\xfe'; do
        out="$("$BIN" recover "$dir/missing.jpg" 2>&1 </dev/null || true)"
        out+="$("$BIN" conceal "$dir/missing.jpg" "$dir/missing.txt" 2>&1 </dev/null || true)"
        # Anything left after deleting tab, newline and printable ASCII leaked.
        if [[ "$(printf '%s' "$out" | LC_ALL=C tr -d '\t\n\040-\176' | wc -c)" -ne 0 ]]; then
            echo "raw control or non-ASCII bytes reached the terminal for $(printf '%q' "$dir")" >&2
            return 1
        fi
        grep -Fq 'not found or not a regular file' <<<"$out"
    done
    link="$WORK/p"$'\e[2J'
    ln -s "$BIN" "$link"
    out="$("$link" 2>&1 || true)"
    rm -f "$link"
    if [[ "$(printf '%s' "$out" | LC_ALL=C tr -d '\t\n\040-\176' | wc -c)" -ne 0 ]]; then
        echo "program name escape reached the usage text" >&2
        return 1
    fi
    grep -Fq 'Usage: p\x1B[2J ' <<<"$out"
}

# X-Twitter prepends a JFIF APP0 to default-mode uploads and keeps the rest
# byte-for-byte; recover must walk past it. A shift with no segment to account
# for it, or a non-APP segment in front, must still not be recognised.
test_leading_segments_before_icc() {
    local dir="$WORK/leading_segments_icc"
    local recovered case
    mkdir -p "$dir/jfif" "$dir/shifted" "$dir/dqt"
    python3 - "$EMBEDDED" "$dir" <<'PY'
import sys
from pathlib import Path

data = Path(sys.argv[1]).read_bytes()
out = Path(sys.argv[2])
jfif = bytes.fromhex("ffe000104a46494600010100000100010000")
(out / "jfif" / "input.jpg").write_bytes(data[:2] + jfif + data[2:])
(out / "shifted" / "input.jpg").write_bytes(data[:2] + b"\0" * 18 + data[2:])
(out / "dqt" / "input.jpg").write_bytes(data[:2] + b"\xff\xdb\x00\x04AB" + data[2:])
PY
    (cd "$dir/jfif" && printf '%s\n' "$KEY" | "$BIN" recover input.jpg > recover.log 2>&1)
    recovered="$(extract_recovered_file "$dir/jfif/recover.log")"
    [[ -n "$recovered" ]] || { cat "$dir/jfif/recover.log" >&2; return 1; }
    cmp -s "$dir/jfif/$recovered" "$PAYLOAD"

    for case in shifted dqt; do
        if (cd "$dir/$case" && printf '%s\n' "$KEY" | "$BIN" recover input.jpg > recover.log 2>&1); then
            echo "recover accepted an unsupported ICC layout ($case)" >&2
            return 1
        fi
        if [[ "$case" == shifted ]]; then
            grep -Fq 'Invalid KEY, or this is not a valid jdvrif "file-embedded" image' "$dir/$case/recover.log"
        fi
        assert_no_recovered_payload "$dir/$case"
    done
}

test_wrong_key() {
    local dir="$WORK/wrong_key"
    local wrong_key="$WRONG_KEY"
    if [[ "$KEY" == "$wrong_key" ]]; then wrong_key="$WRONG_KEY_ALT"; fi
    mkdir -p "$dir"
    cp "$EMBEDDED" "$dir/input.jpg"
    if (
        cd "$dir"
        printf '%s\n' "$wrong_key" | "$BIN" recover input.jpg > recover.log 2>&1
    ); then
        echo "recovery unexpectedly accepted a wrong KEY" >&2
        return 1
    fi
    assert_no_recovered_payload "$dir"
}

# A wrong KEY must be rejected from the first frame, read where the
# ciphertext sits, without copying it anywhere first. RLIMIT_FSIZE makes that
# filesystem-independent: recovery under an 8 MiB cap can only report the bad
# KEY if it never writes the 32 MiB ciphertext out.
test_wrong_key_stages_no_ciphertext() {
    local dir="$WORK/wrong_key_no_staging"
    mkdir -p "$dir"
    cp "$COVER" "$dir/cover.jpg"
    head -c $((32 * 1024 * 1024)) /dev/urandom > "$dir/payload.bin"
    (
        cd "$dir"
        "$BIN" conceal cover.jpg payload.bin > conceal.log 2>&1
    )
    local image key wrong_key="$WRONG_KEY"
    image="$(extract_embedded_image "$dir/conceal.log")"
    key="$(extract_key "$dir/conceal.log")"
    [[ -n "$image" && -n "$key" ]] || { echo "conceal of the large payload failed" >&2; return 1; }
    if [[ "$key" == "$wrong_key" ]]; then wrong_key="$WRONG_KEY_ALT"; fi
    rm -f "$dir/payload.bin"
    if (
        cd "$dir"
        ulimit -f 8192
        printf '%s\n' "$wrong_key" | "$BIN" recover "$image" > recover.log 2>&1
    ); then
        echo "recovery unexpectedly accepted a wrong KEY" >&2
        return 1
    fi
    if ! grep -Fq 'Invalid recovery KEY or file is corrupt.' "$dir/recover.log"; then
        echo "wrong KEY was not rejected before staging I/O:" >&2
        cat "$dir/recover.log" >&2
        return 1
    fi
    [[ ! -e "$dir/payload.bin" ]] || { echo "wrong KEY recovered a payload" >&2; return 1; }
    assert_no_recovered_payload "$dir"
}

test_key_entry_rejects_non_digits() {
    local dir="$WORK/key_non_digit"
    local entered
    mkdir -p "$dir"
    cp "$EMBEDDED" "$dir/input.jpg"
    # A stray or mistyped keystroke must reject the KEY, not be dropped from it.
    for entered in "${KEY:0:3}x${KEY:3}" "${KEY:0:5}O${KEY:5}" "***${KEY}***"; do
        if (
            cd "$dir"
            printf '%s\n' "$entered" | "$BIN" recover input.jpg > recover.log 2>&1
        ); then
            echo "recovery accepted a KEY containing a stray keystroke: $entered" >&2
            return 1
        fi
        if ! grep -Fq 'not a well-formed recovery KEY.' "$dir/recover.log"; then
            echo "KEY with a stray keystroke was not reported as malformed: $entered" >&2
            return 1
        fi
        assert_no_recovered_payload "$dir"
    done
    # Whitespace is ignored, and a backspaced stray keystroke no longer counts.
    (
        cd "$dir"
        printf ' %s %s\tx\b\n' "${KEY:0:4}" "${KEY:4}" | "$BIN" recover input.jpg > recover.log 2>&1
    )
    grep -q 'Complete! Please check your file.' "$dir/recover.log"
}

test_authenticated_compression_mode() {
    local dir="$WORK/compression_tamper"
    mkdir -p "$dir"
    python3 - "$EMBEDDED" "$dir/input.jpg" "$dir/downgrade.jpg" <<'PY'
import sys
from pathlib import Path

data = bytearray(Path(sys.argv[1]).read_bytes())
mntr = data.find(b"mntrRGB")
if mntr < 8:
    raise SystemExit("ICC signature not found")
base = mntr - 8
flag = base + 0x68
if flag >= len(data):
    raise SystemExit("compression marker out of bounds")
if data[flag] == 0x58:
    raise SystemExit("fresh small payload unexpectedly bypassed compression")
data[flag] = 0x58
Path(sys.argv[2]).write_bytes(data)

# The version marker is mutable metadata too. Downgrading an authenticated
# framing to legacy KDF2 must not remove the associated-data check and
# resurrect the old ambiguity. Accept any framing that authenticates the mode
# (KDF3, KDF4, KDF5, ...) so retiring a mint version stays a one-line change here.
kdf = base + 0x2FB
authenticated = (b"KDF3", b"KDF4", b"KDF5")
if bytes(data[kdf:kdf + 4]) not in authenticated:
    raise SystemExit(
        f"fresh fixture did not use an authenticated KDF framing: {bytes(data[kdf:kdf+4])!r}")
data[kdf:kdf + 4] = b"KDF2"
Path(sys.argv[3]).write_bytes(data)
PY
    for image in input.jpg downgrade.jpg; do
        if (
            cd "$dir"
            printf '%s\n' "$KEY" | "$BIN" recover "$image" > "recover-$image.log" 2>&1
        ); then
            echo "recovery accepted tampered compression semantics from $image" >&2
            return 1
        fi
    done
    assert_no_recovered_payload "$dir"
}

# KDF4/KDF5 record the Argon2id cost parameters in the image. Out-of-range costs
# drive an allocation and a work loop that both run before a wrong KEY can be
# detected, so they must be refused outright -- and refused without asking the
# user for a KEY first, like every other unusable-metadata rejection.
test_kdf_cost_bounds() {
    local dir="$WORK/kdf_costs"
    mkdir -p "$dir"
    python3 - "$EMBEDDED" "$dir" <<'KDFPY'
import sys
from pathlib import Path

data = bytearray(Path(sys.argv[1]).read_bytes())
out = Path(sys.argv[2])
mntr = data.find(b"mntrRGB")
if mntr < 8:
    raise SystemExit("ICC signature not found")
base = mntr - 8
kdf = base + 0x2FB
if bytes(data[kdf:kdf + 4]) != b"KDF5":
    raise SystemExit(f"fixture is not KDF5: {bytes(data[kdf:kdf + 4])!r}")

ops = kdf + 48
mem = kdf + 52
if int.from_bytes(data[ops:ops + 4], "big") != 2:
    raise SystemExit("unexpected recorded opslimit")
if int.from_bytes(data[mem:mem + 4], "big") != 64 * 1024 * 1024:
    raise SystemExit("unexpected recorded memlimit")

cases = {
    "huge_mem.jpg": (mem, 0xFFFFFFFF),
    "zero_mem.jpg": (mem, 0),
    "huge_ops.jpg": (ops, 0xFFFFFFFF),
    "zero_ops.jpg": (ops, 0),
}
for name, (offset, value) in cases.items():
    patched = bytearray(data)
    patched[offset:offset + 4] = value.to_bytes(4, "big")
    (out / name).write_bytes(patched)

# The carrier key's fixed Argon2id salt, recorded as this file's salt: with
# the default costs the stream key would begin with the carrier key.
patched = bytearray(data)
patched[kdf + 8:kdf + 24] = b"jdvrif-carrierv3"
(out / "carrier_salt.jpg").write_bytes(patched)
KDFPY

    local image
    for image in huge_mem.jpg zero_mem.jpg huge_ops.jpg zero_ops.jpg carrier_salt.jpg; do
        local reason='unsupported key-derivation parameters'
        [[ "$image" == carrier_salt.jpg ]] && reason='reserved key-derivation salt'
        if (
            cd "$dir"
            printf '%s\n' "$KEY" | "$BIN" recover "$image" > "recover-$image.log" 2>&1
        ); then
            echo "recovery accepted out-of-range KDF costs from $image" >&2
            return 1
        fi
        if ! grep -Fq "$reason" "$dir/recover-$image.log"; then
            echo "wrong rejection reason for $image:" >&2
            cat "$dir/recover-$image.log" >&2
            return 1
        fi
        if grep -Eq 'KEY: ' "$dir/recover-$image.log"; then
            echo "KEY was requested before rejecting bad KDF costs in $image" >&2
            return 1
        fi
    done
    assert_no_recovered_payload "$dir"
}

test_truncated_ciphertext() {
    local dir="$WORK/truncated"
    mkdir -p "$dir"
    python3 - "$EMBEDDED" "$dir/input.jpg" <<'PY'
import sys
from pathlib import Path

data = Path(sys.argv[1]).read_bytes()
mntr = data.find(b"mntrRGB")
if mntr < 8:
    raise SystemExit("ICC signature not found")
base = mntr - 8
size = int.from_bytes(data[base + 0x2CA:base + 0x2CE], "big")
payload = base + 0x33B
if size < 2 or payload + size > len(data):
    raise SystemExit("unexpected embedded layout")
Path(sys.argv[2]).write_bytes(data[:payload + size - 1])
PY
    if (
        cd "$dir"
        printf '%s\n' "$KEY" | "$BIN" recover input.jpg > recover.log 2>&1
    ); then
        echo "recovery accepted truncated ciphertext" >&2
        return 1
    fi
    assert_no_recovered_payload "$dir"
}

test_trailing_ciphertext_after_final_frame() {
    local dir="$WORK/trailing_ciphertext"
    mkdir -p "$dir/one_byte" "$dir/extra_frame"
    python3 - "$EMBEDDED" "$dir" <<'PY'
import sys
from pathlib import Path

data = Path(sys.argv[1]).read_bytes()
out = Path(sys.argv[2])
mntr = data.find(b"mntrRGB")
if mntr < 28:
    raise SystemExit("ICC signature not found")
base = mntr - 8
total_segs = int.from_bytes(data[base + 0x2C8:base + 0x2CA], "big")
if total_segs != 0:
    raise SystemExit(f"expected single-segment embedded fixture, got total_segs={total_segs}")
size = int.from_bytes(data[base + 0x2CA:base + 0x2CE], "big")
seg_len_pos = base - 20
seg_len = int.from_bytes(data[seg_len_pos:seg_len_pos + 2], "big")
payload_end = base + 0x33B + size
if payload_end > len(data):
    raise SystemExit("unexpected embedded layout")

for name, extra in (("one_byte", b"\x00"), ("extra_frame", b"\x00\x00\x00\x11" + b"\xaa" * 17)):
    mut = bytearray(data[:payload_end]) + bytearray(extra) + bytearray(data[payload_end:])
    mut[base + 0x2CA:base + 0x2CE] = (size + len(extra)).to_bytes(4, "big")
    mut[seg_len_pos:seg_len_pos + 2] = (seg_len + len(extra)).to_bytes(2, "big")
    (out / name / "input.jpg").write_bytes(mut)
PY
    local case
    for case in one_byte extra_frame; do
        if (
            cd "$dir/$case"
            printf '%s\n' "$KEY" | "$BIN" recover input.jpg > recover.log 2>&1
        ); then
            echo "recovery accepted trailing ciphertext after TAG_FINAL ($case)" >&2
            return 1
        fi
        assert_no_recovered_payload "$dir/$case"
    done
}

patch_declared_size() {
    local input="$1"
    local output="$2"
    local value="$3"
    python3 - "$input" "$output" "$value" <<'PY'
import sys
from pathlib import Path

data = bytearray(Path(sys.argv[1]).read_bytes())
value = int(sys.argv[3])
mntr = data.find(b"mntrRGB")
if mntr < 8:
    raise SystemExit("ICC signature not found")
base = mntr - 8
data[base + 0x2CA:base + 0x2CE] = value.to_bytes(4, "big")
Path(sys.argv[2]).write_bytes(data)
PY
}

assert_size_boundary_behavior() {
    local image="$1"
    local key="$2"
    local max_size="$3"
    local tag="$4"
    local dir="$WORK/$tag"
    mkdir -p "$dir/accepted" "$dir/rejected"

    patch_declared_size "$image" "$dir/accepted/input.jpg" "$max_size"
    if (
        cd "$dir/accepted"
        printf '%s\n' "$key" | "$BIN" recover input.jpg > recover.log 2>&1
    ); then
        echo "synthetic oversized fixture unexpectedly recovered" >&2
        return 1
    fi
    if ! grep -Eq 'KEY: ' "$dir/accepted/recover.log"; then
        echo "recovery rejected the documented wiggle-room boundary before KEY entry" >&2
        cat "$dir/accepted/recover.log" >&2
        return 1
    fi
    assert_no_recovered_payload "$dir/accepted"

    patch_declared_size "$image" "$dir/rejected/input.jpg" "$((max_size + 1))"
    if (
        cd "$dir/rejected"
        printf '%s\n' "$key" | "$BIN" recover input.jpg > recover.log 2>&1
    ); then
        echo "recovery accepted a declaration beyond its wiggle-room cap" >&2
        return 1
    fi
    if grep -Eq 'KEY: ' "$dir/rejected/recover.log"; then
        echo "recovery prompted for a KEY before rejecting an over-cap declaration" >&2
        return 1
    fi
    grep -q 'exceeds the maximum allowed' "$dir/rejected/recover.log"
    assert_no_recovered_payload "$dir/rejected"
}

test_default_recovery_wiggle_room() {
    assert_size_boundary_behavior \
        "$EMBEDDED" "$KEY" "$((2 * 1024 * 1024 * 1024 + 50 * 1024 * 1024))" \
        default_size_boundary
}

test_dangling_symlink_collision() {
    local dir="$WORK/dangling_symlink"
    local recovered
    mkdir -p "$dir"
    cp "$EMBEDDED" "$dir/input.jpg"
    ln -s missing-target "$dir/payload_text.txt"
    (
        cd "$dir"
        printf '%s\n' "$KEY" | "$BIN" recover input.jpg > recover.log 2>&1
    )
    recovered="$(extract_recovered_file "$dir/recover.log")"
    if [[ "$recovered" != "payload_text_1.txt" ]]; then
        echo "expected payload_text_1.txt, got ${recovered:-<none>}" >&2
        return 1
    fi
    [[ -L "$dir/payload_text.txt" ]]
    [[ "$(readlink "$dir/payload_text.txt")" == "missing-target" ]]
    cmp -s "$dir/$recovered" "$PAYLOAD"
    assert_no_stage_files "$dir"
}

test_key_delivery_failure_is_transactional() {
    local dir="$WORK/full_stdout"
    local found
    mkdir -p "$dir"
    if (
        cd "$dir"
        "$BIN" conceal "$COVER" "$PAYLOAD" > /dev/full 2> conceal.err
    ); then
        echo "conceal reported success even though the KEY could not be delivered" >&2
        return 1
    fi
    found="$(find "$dir" -maxdepth 1 \
        \( -name 'jrif_*.jpg' -o -name '.jdvrif_*' -o -name '.*.jdvrif_tmp_*' \) \
        -print -quit)"
    if [[ -n "$found" ]]; then
        echo "conceal committed or leaked an output after KEY delivery failed: $found" >&2
        return 1
    fi
}


test_oversized_jpeg_dimensions() {
    local dir="$WORK/huge_dimensions"
    local rc
    mkdir -p "$dir"
    python3 - "$COVER" "$dir/huge.jpg" <<'PY'
import sys
from pathlib import Path

data = bytearray(Path(sys.argv[1]).read_bytes())
pos = 2
sof = None
while pos + 4 <= len(data):
    if data[pos] != 0xFF:
        pos += 1
        continue
    while pos < len(data) and data[pos] == 0xFF:
        pos += 1
    marker = data[pos]
    pos += 1
    if marker in (0x01, 0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
        continue
    if marker == 0xDA:
        break
    length = int.from_bytes(data[pos:pos + 2], "big")
    if marker in {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
                  0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}:
        sof = pos + 2
        break
    pos += length
if sof is None:
    raise SystemExit("SOF marker not found")
data[sof + 1:sof + 3] = (65000).to_bytes(2, "big")
data[sof + 3:sof + 5] = (65000).to_bytes(2, "big")
Path(sys.argv[2]).write_bytes(data)
PY
    local capped=1
    if binary_is_sanitized; then
        capped=0
    fi

    if command -v timeout >/dev/null 2>&1; then
        set +e
        (
            cd "$dir"
            if [[ "$capped" -eq 1 ]]; then ulimit -v 524288; fi
            timeout 10 "$BIN" conceal huge.jpg "$PAYLOAD" > conceal.log 2>&1
        )
        rc=$?
        set -e
        if [[ "$rc" -eq 0 || "$rc" -eq 124 || "$rc" -eq 137 ]]; then
            echo "oversized-dimension rejection returned unsafe status $rc" >&2
            return 1
        fi
    else
        if (
            cd "$dir"
            if [[ "$capped" -eq 1 ]]; then ulimit -v 524288; fi
            "$BIN" conceal huge.jpg "$PAYLOAD" > conceal.log 2>&1
        ); then
            echo "oversized JPEG dimensions were accepted" >&2
            return 1
        fi
    fi
    grep -Eiq 'dimension|pixel|too large|maximum' "$dir/conceal.log"
}

test_default_dimension_limit() {
    local dir="$WORK/default_dimension_limit"
    mkdir -p "$dir"
    python3 - "$COVER" "$dir/over_width.jpg" <<'PY'
import sys
from pathlib import Path

data = bytearray(Path(sys.argv[1]).read_bytes())
pos = 2
sof = None
while pos + 4 <= len(data):
    if data[pos] != 0xFF:
        pos += 1
        continue
    while pos < len(data) and data[pos] == 0xFF:
        pos += 1
    marker = data[pos]
    pos += 1
    if marker in (0x01, 0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
        continue
    if marker == 0xDA:
        break
    length = int.from_bytes(data[pos:pos + 2], "big")
    if marker in {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
                  0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}:
        sof = pos + 2
        break
    pos += length
if sof is None:
    raise SystemExit("SOF marker not found")
data[sof + 3:sof + 5] = (4097).to_bytes(2, "big")
Path(sys.argv[2]).write_bytes(data)
PY

    if (
        cd "$dir"
        "$BIN" conceal over_width.jpg "$PAYLOAD" > conceal.log 2>&1
    ); then
        echo "4097-pixel-wide default cover was unexpectedly accepted" >&2
        return 1
    fi
    grep -Fq 'exceed the safe cover-image limit (4096px per dimension and 16777216 total pixels)' "$dir/conceal.log"
    assert_no_stage_files "$dir"
}

test_cmyk_cover_rejected() {
    local dir="$WORK/cmyk"
    if ! python3 -c 'import PIL' >/dev/null 2>&1; then
        echo "Pillow is unavailable; CMYK fixture not generated" >&2
        return 77
    fi
    mkdir -p "$dir"
    python3 - "$dir/cmyk.jpg" <<'PY'
import sys
from PIL import Image

Image.new("CMYK", (500, 500), (0, 255, 255, 0)).save(
    sys.argv[1], format="JPEG", quality=90
)
PY
    if (
        cd "$dir"
        "$BIN" conceal cmyk.jpg "$PAYLOAD" > conceal.log 2>&1
    ); then
        echo "CMYK cover was accepted" >&2
        return 1
    fi
    grep -Eiq 'CMYK|YCCK|color space|unsupported' "$dir/conceal.log"
}

test_post_transform_dimensions() {
    local dir="$WORK/trimmed_dimensions"
    local magick_bin
    magick_bin="$(command -v magick || command -v convert || true)"
    if [[ -z "$magick_bin" ]]; then
        echo "ImageMagick is unavailable; 4:1:1 fixture not generated" >&2
        return 77
    fi
    mkdir -p "$dir"
    "$magick_bin" -size 400x401 gradient:red-blue -colorspace sRGB \
        -sampling-factor 4:1:1 -quality 90 "$dir/base.jpg"
    python3 - "$dir/base.jpg" "$dir/oriented.jpg" <<'PY'
import struct
import sys
from pathlib import Path

data = Path(sys.argv[1]).read_bytes()
if not data.startswith(b"\xff\xd8"):
    raise SystemExit("not a JPEG")
tiff = (
    b"II\x2a\x00" + struct.pack("<I", 8) + struct.pack("<H", 1) +
    struct.pack("<HHI", 0x0112, 3, 1) + struct.pack("<H", 2) + b"\x00\x00" +
    struct.pack("<I", 0)
)
payload = b"Exif\x00\x00" + tiff
app1 = b"\xff\xe1" + struct.pack(">H", len(payload) + 2) + payload
Path(sys.argv[2]).write_bytes(data[:2] + app1 + data[2:])
PY
    if (
        cd "$dir"
        "$BIN" conceal oriented.jpg "$PAYLOAD" > conceal.log 2>&1
    ); then
        echo "cover trimmed below 400px was accepted" >&2
        return 1
    fi
    grep -Eiq 'dimension|too small|at least 400' "$dir/conceal.log"
}

test_referenced_nonzero_dqt_quality() {
    local dir="$WORK/nonzero_dqt"
    local mode option embedded
    if ! python3 -c 'import PIL' >/dev/null 2>&1; then
        echo "Pillow is unavailable; DQT fixture not generated" >&2
        return 77
    fi
    mkdir -p "$dir"
    python3 - "$dir/dqt1.jpg" <<'PY'
import io
import sys
from pathlib import Path
from PIL import Image

buf = io.BytesIO()
Image.new("L", (500, 500), 128).save(buf, format="JPEG", quality=100)
data = bytearray(buf.getvalue())
pos = 2
changed_dqt = False
changed_sof = False
while pos + 4 <= len(data):
    if data[pos] != 0xFF:
        pos += 1
        continue
    marker_start = pos
    while pos < len(data) and data[pos] == 0xFF:
        pos += 1
    marker = data[pos]
    pos += 1
    if marker in (0x01, 0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
        continue
    if marker == 0xDA:
        break
    length = int.from_bytes(data[pos:pos + 2], "big")
    payload = pos + 2
    end = pos + length
    if marker == 0xDB:
        cursor = payload
        while cursor < end:
            header = data[cursor]
            precision = header >> 4
            table_size = 128 if precision else 64
            if (header & 0x0F) == 0:
                data[cursor] = (header & 0xF0) | 1
                changed_dqt = True
            cursor += 1 + table_size
    elif marker in {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
                    0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}:
        components = data[payload + 5]
        for index in range(components):
            qsel = payload + 6 + index * 3 + 2
            if data[qsel] == 0:
                data[qsel] = 1
                changed_sof = True
    pos = end
if not (changed_dqt and changed_sof):
    raise SystemExit("failed to build nonzero-DQT fixture")
Path(sys.argv[1]).write_bytes(data)
PY
    if (
        cd "$dir"
        "$BIN" conceal dqt1.jpg "$PAYLOAD" > conceal.log 2>&1
    ); then
        echo "quality-100 cover using DQT table 1 was accepted" >&2
        return 1
    fi
    grep -Eiq 'quality.*exceeds|quality.*maximum' "$dir/conceal.log"
    assert_no_stage_files "$dir"

}

test_terminal_restored_after_interrupt() {
    local dir="$WORK/terminal_interrupt"
    mkdir -p "$dir"
    python3 - "$BIN" "$EMBEDDED" "$dir" <<'PY'
import os
import pty
import select
import signal
import subprocess
import sys
import termios
import time

binary, image, work = sys.argv[1:]
master, slave = pty.openpty()
before = termios.tcgetattr(slave)
proc = subprocess.Popen(
    [binary, "recover", image],
    cwd=work,
    stdin=slave,
    stdout=slave,
    stderr=slave,
    close_fds=True,
    start_new_session=True,
)
output = bytearray()
deadline = time.monotonic() + 10
try:
    while not (b"KEY: " in output) and time.monotonic() < deadline:
        ready, _, _ = select.select([master], [], [], 0.1)
        if ready:
            try:
                output.extend(os.read(master, 4096))
            except OSError:
                break
        if proc.poll() is not None:
            break
    if not (b"KEY: " in output):
        raise RuntimeError(f"KEY prompt not observed: {bytes(output)!r}")

    during = termios.tcgetattr(slave)
    mask = termios.ECHO | termios.ICANON
    if during[3] & mask:
        raise RuntimeError("KEY input did not disable echo and canonical input")

    os.killpg(proc.pid, signal.SIGINT)
    try:
        status = proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
        raise RuntimeError("process did not exit after SIGINT")
    if status == 0:
        raise RuntimeError("interrupted recovery returned success")

    after = termios.tcgetattr(slave)
    if (after[3] & mask) != (before[3] & mask):
        raise RuntimeError("terminal echo/canonical flags were not restored")
finally:
    if proc.poll() is None:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
    os.close(master)
    os.close(slave)
PY
    assert_no_recovered_payload "$dir"
}

# The compression stage holds the deflated payload, which is plaintext-
# equivalent. It must live on a link-free inode (StagingFile): never present as
# a directory entry, so it cannot be listed, backed up or sync-uploaded, and
# cannot outlive a SIGKILL. Detect it through /proc/<pid>/fd, where such an
# inode appears as "<dir>/... (deleted)", and assert it never appears by name.
staging_inode_open() {
    local pid="$1" dir="$2" fd target
    for fd in /proc/"$pid"/fd/*; do
        target="$(readlink "$fd" 2>/dev/null)" || continue
        case "$target" in
            "$dir"/*" (deleted)") return 0 ;;
        esac
    done
    return 1
}

# jdvrif marks itself non-dumpable (PR_SET_DUMPABLE 0), which makes its
# /proc/PID entries unreadable to other processes of the same user -- these
# tests included. Tests that must look inside the running process start it in
# a user namespace they own (mapped to root there), which gives them ptrace
# rights over it again; an ordinary process still has none. Returns 77 (skip)
# where unprivileged user namespaces are disabled.
require_inspectable_launch() {
    if ! command -v unshare >/dev/null 2>&1 ||
        ! unshare --user --map-root-user true >/dev/null 2>&1; then
        echo "unprivileged user namespaces unavailable; cannot inspect the hardened process" >&2
        return 77
    fi
}

# The hardening itself: a same-user process cannot read the running process's
# memory or open-file list, and core dumps are off.
check_process_not_inspectable() {
    local dir="$1" launch="$2" pid seen=0
    shift 2
    mkdir -p "$dir"
    truncate -s $((512 * 1024 * 1024)) "$dir/source.bin"
    (
        cd "$dir"
        exec "$launch" "$@" source.bin > run.log 2>&1
    ) &
    pid=$!
    # The launching subshell is inspectable until it execs the binary, whose
    # first act is to harden itself, so wait for the fd list to close.
    for ((attempt = 0; attempt < 500; ++attempt)); do
        kill -0 "$pid" 2>/dev/null || break
        if ! ls /proc/"$pid"/fd >/dev/null 2>&1; then
            seen=1
            break
        fi
        sleep 0.01
    done
    local rc=0
    if ! kill -0 "$pid" 2>/dev/null; then
        echo "process exited before it could be inspected" >&2
        rc=1
    elif [[ "$seen" -ne 1 ]]; then
        echo "a same-user process could still list /proc/PID/fd after 5 seconds" >&2
        rc=1
    elif python3 -c 'import os,sys; os.open(f"/proc/{sys.argv[1]}/mem", os.O_RDONLY)' "$pid" 2>/dev/null; then
        echo "a same-user process could open /proc/PID/mem" >&2
        rc=1
    elif ! awk '/^Max core file size/ { exit !($5 == "0" && $6 == "0") }' /proc/"$pid"/limits; then
        echo "core dumps are not disabled (RLIMIT_CORE)" >&2
        rc=1
    fi
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    return "$rc"
}

test_process_not_inspectable() {
    command -v truncate >/dev/null 2>&1 || return 77
    check_process_not_inspectable "$WORK/not_inspectable" "$BIN" conceal "$COVER"
}

# Builds an LD_PRELOAD library whose setrlimit(RLIMIT_CORE) and
# prctl(PR_SET_DUMPABLE) fail with EPERM when $REFUSE names them ("core",
# "dump"); every other call goes to the kernel. Prints the library path.
build_hardening_refusal_shim() {
    local dir="$1"
    command -v cc >/dev/null 2>&1 || return 77
    mkdir -p "$dir"
    cat > "$dir/refuse.c" <<'SHIM'
#define _GNU_SOURCE
#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
static int refused(const char* what) {
    const char* r = getenv("REFUSE");
    return r && strstr(r, what);
}
int setrlimit(__rlimit_resource_t res, const struct rlimit* lim) {
    if (res == RLIMIT_CORE && refused("core")) { errno = EPERM; return -1; }
    return (int)syscall(SYS_setrlimit, res, lim);
}
int prctl(int op, ...) {
    va_list ap;
    unsigned long a[4];
    va_start(ap, op);
    for (int i = 0; i < 4; ++i) a[i] = va_arg(ap, unsigned long);
    va_end(ap);
    if (op == PR_SET_DUMPABLE && refused("dump")) { errno = EPERM; return -1; }
    return (int)syscall(SYS_prctl, op, a[0], a[1], a[2], a[3]);
}
SHIM
    cc -shared -fPIC -O2 -o "$dir/refuse.so" "$dir/refuse.c" || return 77
    printf '%s\n' "$dir/refuse.so"
}

# check_hardening_refusal_warns <dir> <shim> <expected-image-glob> <cmd...>:
# with both settings refused, <cmd> must warn naming them and still finish;
# with each refused alone, the warning names only that one; unrefused, no warning.
check_hardening_refusal_warns() {
    local dir="$1" shim="$2" glob="$3"
    shift 3
    local refuse expect
    for refuse in "core,dump" core dump none; do
        case "$refuse" in
            core,dump) expect="RLIMIT_CORE 0 and PR_SET_DUMPABLE 0" ;;
            core) expect="RLIMIT_CORE 0," ;;
            dump) expect="PR_SET_DUMPABLE 0," ;;
            none) expect="" ;;
        esac
        rm -rf "$dir/$refuse"
        mkdir -p "$dir/$refuse"
        if ! (cd "$dir/$refuse" && REFUSE="$refuse" LD_PRELOAD="$shim" "$@" > out.log 2> err.log); then
            echo "[$refuse] command failed:" >&2
            cat "$dir/$refuse/out.log" "$dir/$refuse/err.log" >&2
            return 1
        fi
        if [[ -n "$glob" ]] && ! compgen -G "$dir/$refuse/$glob" > /dev/null; then
            echo "[$refuse] no $glob written after the warning" >&2
            return 1
        fi
        if [[ -z "$expect" ]]; then
            if grep -q 'Warning' "$dir/$refuse/err.log"; then
                echo "[none] warned although nothing was refused:" >&2
                cat "$dir/$refuse/err.log" >&2
                return 1
            fi
        elif ! grep -Fq "Warning: The system refused $expect" "$dir/$refuse/err.log" \
            || ! grep -Fq "Continuing anyway." "$dir/$refuse/err.log"; then
            echo "[$refuse] missing or wrong warning (wanted: $expect):" >&2
            cat "$dir/$refuse/err.log" >&2
            return 1
        fi
    done
}

test_hardening_refusal_warns() {
    local shim
    shim="$(build_hardening_refusal_shim "$WORK/refusal_shim")" || return 77
    check_hardening_refusal_warns "$WORK/refusal" "$shim" 'jrif_*.jpg' \
        "$BIN" conceal "$COVER" "$PAYLOAD"
}

test_signal_cleans_compression_stage() {
    local dir="$WORK/signal_cleanup"
    local pid status seen=0
    require_inspectable_launch || return $?
    if ! command -v truncate >/dev/null 2>&1; then
        echo "truncate is unavailable; sparse interrupt fixture not generated" >&2
        return 77
    fi
    mkdir -p "$dir"
    truncate -s $((512 * 1024 * 1024)) "$dir/source.bin"
    (
        cd "$dir"
        exec unshare --user --map-root-user "$BIN" conceal "$COVER" source.bin > conceal.log 2>&1
    ) &
    pid=$!

    for ((attempt = 0; attempt < 1000; ++attempt)); do
        # A named staging file at any point is the failure this test exists for.
        if find "$dir" -maxdepth 1 -type f \
            \( -name '.jdvrif_*' -o -name '.*.jdvrif_tmp_*' \) -print -quit | grep -q .; then
            kill -TERM "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
            echo "compression stage appeared as a named file in the working directory" >&2
            return 1
        fi
        if staging_inode_open "$pid" "$dir"; then
            seen=1
            kill -TERM "$pid"
            break
        fi
        if ! kill -0 "$pid" 2>/dev/null; then
            break
        fi
        sleep 0.01
    done

    if [[ "$seen" -eq 0 ]]; then
        if kill -0 "$pid" 2>/dev/null; then kill -TERM "$pid"; fi
        wait "$pid" 2>/dev/null || true
        echo "did not observe the anonymous compression staging inode before process exit" >&2
        return 1
    fi

    set +e
    wait "$pid"
    status=$?
    set -e
    if [[ "$status" -eq 0 ]]; then
        echo "signal-interrupted conceal returned success" >&2
        return 1
    fi
    assert_no_stage_files "$dir"
    if find "$dir" -maxdepth 1 -type f -name 'jrif_*.jpg' -print -quit | grep -q .; then
        echo "signal-interrupted conceal committed an output image" >&2
        return 1
    fi
}

test_wipe_guards_unwind() {
    local dir="$WORK/wipe_guards"
    mkdir -p "$dir"
    "${CXX:-g++}" -std=c++23 -I"$ROOT" "$TESTS/test_wipe_guards.cpp" -lsodium -o "$dir/test_wipe_guards"
    "$dir/test_wipe_guards"
}

test_zlib_callbacks_have_c_linkage() {
    # zlib's alloc_func/free_func have C language linkage; no compiler flags a
    # C++-linkage callback, but its symbol is mangled, which nm shows. Only the
    # two callbacks are checked: the size-header helpers they share with the
    # libdeflate callbacks are ordinary C++ functions.
    local dir="$WORK/zlib_linkage"
    mkdir -p "$dir"
    printf '#include "zlib_wipe_alloc.h"\nvoid probe(z_stream& s) { zlib_wipe_alloc::install(s); }\n' > "$dir/probe.cpp"
    "${CXX:-g++}" -std=c++23 -O0 -I"$ROOT" -c "$dir/probe.cpp" -o "$dir/probe.o"
    local symbols
    symbols="$(nm "$dir/probe.o")"
    if grep -Eq '_ZN15zlib_wipe_alloc[0-9]+jdvrifZlibWipe(Allocate|Release)' <<<"$symbols"; then
        echo "zlib callbacks have C++ linkage:" >&2
        grep -E '_ZN15zlib_wipe_alloc[0-9]+jdvrifZlibWipe(Allocate|Release)' <<<"$symbols" >&2
        return 1
    fi
    grep -Eq ' [TW] jdvrifZlibWipeAllocate$' <<<"$symbols" \
        && grep -Eq ' [TW] jdvrifZlibWipeRelease$' <<<"$symbols"
}

test_internal_preconditions() {
    local dir="$WORK/internal_preconditions"
    mkdir -p "$dir"
    "${CXX:-g++}" -std=c++23 -O2 -Wall -Wextra -Wpedantic -pthread -I"$ROOT" \
        "$TESTS/test_internal_preconditions.cpp" "$ROOT/segmentation.cpp" "$ROOT/binary_io.cpp" \
        "$ROOT/file_utils.cpp" "$ROOT/signal_utils.cpp" -lsodium -o "$dir/test_internal_preconditions"
    "$dir/test_internal_preconditions"
}


test_twitter_extract_race() {
    local dir="$WORK/twitter_extract_race"
    mkdir -p "$dir"
    "${CXX:-g++}" -std=c++23 -O2 -I"$ROOT" \
        "$TESTS/test_twitter_extract_race.cpp" \
        "$ROOT/carrier_common.cpp" \
        "$ROOT/twitter_steg.cpp" \
        "$ROOT/twitter_jpeg_codec.cpp" \
        "$ROOT/twitter_juniward.cpp" \
        "$ROOT/twitter_stc.cpp" \
        "$ROOT/signal_utils.cpp" \
        "$ROOT/encryption_kdf.cpp" \
        "$ROOT/binary_io.cpp" \
        "$ROOT/file_utils.cpp" \
        -Wl,--wrap=_Z25pendingSignalCancellationv \
        -ljpeg -lsodium -o "$dir/test_twitter_extract_race"
    OMP_NUM_THREADS=1 "$dir/test_twitter_extract_race" "$COVER" "$PAYLOAD"
}

test_inflater_wipes_plaintext() {
    local dir="$WORK/inflate_wipe"
    mkdir -p "$dir"
    "${CXX:-g++}" -std=c++23 -O1 -fsized-deallocation -I"$ROOT" -I"$TESTS/.." \
        "$TESTS/test_inflate_wipe.cpp" "$ROOT/sliced_inflate.cpp" "$ROOT/file_utils.cpp" "$ROOT/signal_utils.cpp" \
        -Wl,--wrap=_ZdlPvm,--wrap=malloc,--wrap=free -lsodium -lz -ldeflate -o "$dir/test_inflate_wipe"
    (cd "$dir" && ./test_inflate_wipe)
}

test_key_codec_vectors() {
    local dir="$WORK/key_codec"
    mkdir -p "$dir"
    "${CXX:-g++}" -std=c++23 -Wall -Wextra -I"$ROOT" \
        "$TESTS/test_key_codec.cpp" "$ROOT/key_codec.cpp" -lsodium -o "$dir/test_key_codec"
    "$dir/test_key_codec"
}

test_carrier_prf() {
    local dir="$WORK/carrier_prf"
    mkdir -p "$dir"
    "${CXX:-g++}" -std=c++23 -Wall -Wextra -Wconversion -I"$ROOT" \
        "$TESTS/test_carrier_prf.cpp" "$ROOT/carrier_common.cpp" -lsodium -o "$dir/test_carrier_prf"
    "$dir/test_carrier_prf"
}

test_carrier_key128() {
    local dir="$WORK/carrier_key128"
    mkdir -p "$dir"
    "${CXX:-g++}" -std=c++23 -O2 -Wall -Wextra -I"$ROOT" \
        "$TESTS/test_carrier_key128.cpp" \
        "$ROOT/encryption_kdf.cpp" \
        "$ROOT/binary_io.cpp" \
        "$ROOT/file_utils.cpp" \
        "$ROOT/signal_utils.cpp" \
        -lsodium -o "$dir/test_carrier_key128"
    "$dir/test_carrier_key128"
}

test_kdf_stack_wipe() {
    local dir="$WORK/kdf_stack_wipe" opt
    mkdir -p "$dir"
    # Unoptimised and release-style: frame layout differs between them.
    # -z now as in every release build: a lazily bound call saves the vector
    # registers, key bytes included, on the stack while it is resolved.
    for opt in "-O0" "-O3 -march=native"; do
        # shellcheck disable=SC2086
        "${CXX:-g++}" -std=c++23 $opt -Wall -Wextra -pthread -I"$ROOT" \
            "$TESTS/test_kdf_stack_wipe.cpp" \
            "$ROOT/encryption_kdf.cpp" \
            "$ROOT/binary_io.cpp" \
            "$ROOT/file_utils.cpp" \
            "$ROOT/signal_utils.cpp" \
            -lsodium -Wl,-z,now -o "$dir/test_kdf_stack_wipe"
        "$dir/test_kdf_stack_wipe" || return 1
    done
}

test_reddit_carrier() {
    local dir="$WORK/reddit_carrier"
    mkdir -p "$dir"
    "${CXX:-g++}" -std=c++23 -O2 -DNDEBUG \
        -Wall -Wextra -Wpedantic -Wshadow -Wconversion \
        -I"$ROOT" \
        "$TESTS/test_reddit_carrier.cpp" \
        "$ROOT/carrier_common.cpp" \
        "$ROOT/reddit_steg.cpp" \
        "$ROOT/signal_utils.cpp" \
        "$ROOT/encryption_kdf.cpp" \
        "$ROOT/binary_io.cpp" \
        "$ROOT/file_utils.cpp" \
        -ljpeg -lsodium -o "$dir/test_reddit_carrier"
    "$dir/test_reddit_carrier" "$COVER" "$PAYLOAD"
}


test_deflater_wipes_plaintext() {
    local dir="$WORK/deflate_wipe"
    mkdir -p "$dir"
    "${CXX:-g++}" -std=c++23 -O1 -I"$ROOT" -I"$TESTS/.." \
        "$TESTS/test_deflate_wipe.cpp" "$ROOT/file_utils.cpp" "$ROOT/signal_utils.cpp" \
        -Wl,--wrap=malloc,--wrap=free -lsodium -lz -ldeflate -o "$dir/test_deflate_wipe"
    (cd "$dir" && ./test_deflate_wipe)
}

test_input_readers_leave_no_plaintext() {
    local dir="$WORK/input_wipe"
    mkdir -p "$dir"
    "${CXX:-g++}" -std=c++23 -O1 -I"$ROOT" \
        "$TESTS/test_plaintext_input_wipe.cpp" "$ROOT/file_utils.cpp" "$ROOT/signal_utils.cpp" \
        -lsodium -lz -ldeflate -o "$dir/test_plaintext_input_wipe"
    (cd "$dir" && ./test_plaintext_input_wipe)
}

test_copy_fallback_wipes_plaintext() {
    local dir="$WORK/copy_fallback_wipe"
    mkdir -p "$dir"
    "${CXX:-g++}" -std=c++23 -O1 -fsized-deallocation -I"$ROOT" \
        "$TESTS/test_copy_fallback_wipe.cpp" "$ROOT/file_utils.cpp" "$ROOT/signal_utils.cpp" \
        -Wl,--wrap=_ZdlPvm,--wrap=sendfile -lsodium -o "$dir/test_copy_fallback_wipe"
    (cd "$dir" && ./test_copy_fallback_wipe)
}

test_publish_fallback_is_atomic() {
    local dir="$WORK/publish_fallback"
    mkdir -p "$dir"
    "${CXX:-g++}" -std=c++23 -O1 -fsized-deallocation -I"$ROOT" \
        "$TESTS/test_publish_fallback.cpp" "$ROOT/recover_output.cpp" "$ROOT/file_utils.cpp" "$ROOT/signal_utils.cpp" \
        -Wl,--wrap=_ZdlPvm,--wrap=linkat,--wrap=renameat2,--wrap=link,--wrap=open,--wrap=openat,--wrap=fsync,--wrap=close -lsodium -o "$dir/test_publish_fallback"
    (cd "$dir" && ./test_publish_fallback)
}

test_jpeg_safety() {
    bash "$TESTS/run_jpeg_safety_tests.sh"
}

test_io_security() {
    bash "$TESTS/run_io_security_tests.sh" --bin "$BIN"
}

# After the recovery KEY has been printed, the fsynced temp image is the only
# durable copy that KEY can open. A later commit failure (here: colliding the
# chosen output name) must leave that image in place and name it in the error.
test_image_committed_before_key() {
    local dir="$WORK/commit_before_key"
    require_inspectable_launch || return $?
    mkdir -p "$dir"
    python3 - unshare$'\x1f'--user$'\x1f'--map-root-user$'\x1f'"$BIN"$'\x1f'conceal "$COVER" "$PAYLOAD" "$dir" <<'PY'
import ctypes
import fcntl
import os
import re
import struct
import subprocess
import sys
import time
from pathlib import Path

*command, cover, payload, work = sys.argv[1:]
command = command[0].split("\x1f")
if os.uname().machine != "x86_64":
    sys.exit(77)  # the /proc/PID/syscall check below uses x86-64 numbering
work = Path(work)

libc = ctypes.CDLL("libc.so.6", use_errno=True)
IN_CREATE = 0x00000100
IN_MOVED_TO = 0x00000080
EVENT = struct.Struct("iIII")

fd = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
if fd < 0:
    raise OSError(ctypes.get_errno(), "inotify_init1")
if libc.inotify_add_watch(fd, os.fsencode(work), IN_CREATE | IN_MOVED_TO) < 0:
    os.close(fd)
    raise OSError(ctypes.get_errno(), "inotify_add_watch")

def drain_names():
    names = []
    while True:
        try:
            chunk = os.read(fd, 65536)
        except BlockingIOError:
            return names
        pos = 0
        while pos + EVENT.size <= len(chunk):
            _, _, _, length = EVENT.unpack_from(chunk, pos)
            pos += EVENT.size
            names.append(chunk[pos:pos + length].split(b"\x00", 1)[0].decode())
            pos += length

# Keep a minimal stdout pipe full of NUL filler so every write the child makes
# to stdout blocks. Conceal flushes a progress line before each step, so only
# the blocked write whose buffer holds the "Recovery KEY" prefix is the KEY
# delivery: while it is blocked there, the image must already be complete
# under its final name. Earlier writes are let through one at a time, and the
# pipe refilled behind them. (Conceal output never contains NUL bytes.)
MARKER = b"Recovery KEY: [***"
F_SETPIPE_SZ = 1031
read_end, child_end = os.pipe()
fcntl.fcntl(child_end, F_SETPIPE_SZ, 4096)
os.set_blocking(read_end, False)
# O_NONBLOCK belongs to the open file description, so the filler gets its own
# (reopened through /proc) and the child's stdout stays blocking.
write_end = os.open(f"/proc/self/fd/{child_end}", os.O_WRONLY | os.O_NONBLOCK)

def fill_pipe():
    try:
        while True:
            os.write(write_end, b"\0" * 4096)
    except BlockingIOError:
        pass
    try:
        while True:
            os.write(write_end, b"\0")
    except BlockingIOError:
        pass

def drain_pipe():
    data = b""
    while True:
        try:
            chunk = os.read(read_end, 65536)
        except BlockingIOError:
            return data
        if not chunk:
            return data
        data += chunk

fill_pipe()
proc = subprocess.Popen(command + [cover, payload], cwd=work,
                        stdout=child_end, stderr=subprocess.PIPE)
os.close(child_end)
committed_at_key = None
stdout = b""
try:
    deadline = time.monotonic() + 120
    while committed_at_key is None:
        if proc.poll() is not None:
            raise RuntimeError("conceal exited before delivering the KEY")
        if time.monotonic() > deadline:
            raise RuntimeError("conceal never blocked on its KEY write")
        try:
            call = Path(f"/proc/{proc.pid}/syscall").read_text().split()
        except OSError:
            call = []
        # Blocked in write(2) (syscall 1 on x86-64) on fd 1.
        if len(call) > 3 and call[0] == "1" and int(call[1], 16) == 1:
            try:
                # Opened per read: the launcher execs the binary, and a mem
                # handle stays bound to the address space it was opened on.
                mem_fd = os.open(f"/proc/{proc.pid}/mem", os.O_RDONLY)
                try:
                    pending = os.pread(mem_fd, min(int(call[3], 16), 65536), int(call[2], 16))
                finally:
                    os.close(mem_fd)
            except OSError:
                pending = b""
            # A KEY-prefix write that slipped through while the pipe was being
            # refilled still leaves the next blocked write after it.
            if MARKER in pending or MARKER in stdout.replace(b"\0", b""):
                committed_at_key = [p for p in work.glob("jrif_*.jpg") if p.stat().st_size > 0]
                break
            stdout += drain_pipe()
            fill_pipe()
        else:
            time.sleep(0.005)
    os.close(write_end)
    write_end = -1
    os.set_blocking(read_end, True)
    while True:
        data = os.read(read_end, 65536)
        if not data:
            break
        stdout += data
    _, stderr = proc.communicate(timeout=60)
finally:
    if proc.poll() is None:
        proc.kill()
        proc.wait()
    if write_end != -1:
        os.close(write_end)
    os.close(read_end)
stdout = stdout.replace(b"\0", b"")
created = drain_names()
os.close(fd)

log = (stdout + b"\n" + stderr).decode(errors="replace")
if proc.returncode != 0:
    raise RuntimeError(f"conceal failed:\n{log}")
if not committed_at_key or len(committed_at_key) != 1:
    raise RuntimeError(f"image was not committed before the KEY was shown: {committed_at_key}\n{log}")
saved = re.search(r'Saved "file-embedded" JPG image: (\S+) ', log)
if saved is None or saved.group(1) != committed_at_key[0].name:
    raise RuntimeError(f"reported output does not match the committed image:\n{log}")
# The only directory entries ever created: the final image, and (on a filesystem
# without O_TMPFILE) the momentary, still-empty name of a staging inode.
for name in created:
    if name == committed_at_key[0].name or re.fullmatch(r"\.jdvrif_\w+_[0-9a-f]+\.tmp", name):
        continue
    raise RuntimeError(f"conceal exposed an unexpected directory entry: {name}")
PY
}

# --- 128-bit recovery KEYs (jdvrif v10) -----------------------------------

# Stderr of a failed run, without the blank lines main() frames it with.
error_text() {
    sed '/^$/d' "$1"
}

# roundtrip_key128 <tag> <conceal option or "."> <cover> <payload>
# Conceal, check the printed KEY is grouped Base58, recover with it, cmp.
roundtrip_key128() {
    local tag="$1" option="$2" cover="$3" payload="$4"
    local dir="$WORK/rt128_$tag" embedded key recovered
    local -a opt=()
    [[ "$option" == "." ]] || opt=("$option")
    mkdir -p "$dir/recover"
    (
        cd "$dir"
        "$BIN" conceal "${opt[@]}" "$cover" "$payload" > conceal.log 2>&1
    )
    embedded="$(extract_embedded_image "$dir/conceal.log")"
    key="$(extract_key "$dir/conceal.log")"
    if [[ -z "$embedded" || -z "$key" || ! -f "$dir/$embedded" ]]; then
        echo "conceal $option did not produce an image and KEY:" >&2
        cat "$dir/conceal.log" >&2
        return 1
    fi
    if [[ ! "$key" =~ $KEY128_RE ]]; then
        echo "printed KEY is not six groups of four Base58 characters: $key" >&2
        return 1
    fi
    cp "$dir/$embedded" "$dir/recover/embedded.jpg"
    (
        cd "$dir/recover"
        printf '%s\n' "$key" | "$BIN" recover embedded.jpg > recover.log 2>&1
    )
    recovered="$(extract_recovered_file "$dir/recover/recover.log")"
    [[ -n "$recovered" && -f "$dir/recover/$recovered" ]] || {
        echo "recovery with the printed KEY failed:" >&2
        cat "$dir/recover/recover.log" >&2
        return 1
    }
    cmp "$payload" "$dir/recover/$recovered"
    RT128_IMAGE="$dir/$embedded"
}

test_roundtrip_default() { roundtrip_key128 default . "$COVER" "$PAYLOAD"; }

# Carrier round trip, plus: a pre-v10 numeric PIN is refused as a malformed KEY.
roundtrip_carrier_key128() {
    local tag="$1" option="$2"
    roundtrip_key128 "$tag" "$option" "$COVER" "$PAYLOAD"
    local dir="$WORK/rt128_${tag}_legacy_pin"
    mkdir -p "$dir"
    cp "$RT128_IMAGE" "$dir/embedded.jpg"
    if (
        cd "$dir"
        printf '%s\n' 15753985819510608748 | "$BIN" recover embedded.jpg > recover.log 2>&1
    ); then
        echo "a numeric PIN recovered a v10 $tag carrier" >&2
        return 1
    fi
    grep -Fq 'KEY Entry Error: That is not a well-formed recovery KEY.' "$dir/recover.log"
    assert_no_recovered_payload "$dir"
}

test_roundtrip_reddit() { roundtrip_carrier_key128 reddit -r; }
test_roundtrip_twitter() { roundtrip_carrier_key128 twitter -x; }

# recover_default_with <tag> <entered text>: recover $EMBEDDED, expect success.
recover_default_with() {
    local dir="$WORK/key_io_$1"
    mkdir -p "$dir"
    cp "$EMBEDDED" "$dir/input.jpg"
    (
        cd "$dir"
        printf '%s\n' "$2" | "$BIN" recover input.jpg > recover.log 2>&1
    ) || { cat "$dir/recover.log" >&2; return 1; }
    cmp -s "$dir/$(extract_recovered_file "$dir/recover.log")" "$PAYLOAD"
}

# reject_default_with <tag> <entered text> <expected stderr>
reject_default_with() {
    local dir="$WORK/key_io_$1"
    mkdir -p "$dir"
    cp "$EMBEDDED" "$dir/input.jpg"
    if (
        cd "$dir"
        printf '%s\n' "$2" | "$BIN" recover input.jpg > recover.out 2> recover.err
    ); then
        echo "recovery accepted $1 input: $2" >&2
        return 1
    fi
    if [[ "$(error_text "$dir/recover.err")" != "$3" ]]; then
        echo "unexpected error for $1 input:" >&2
        cat "$dir/recover.err" >&2
        return 1
    fi
    assert_no_recovered_payload "$dir"
}

test_key_io_nodash() { recover_default_with nodash "${KEY//-/}"; }
test_key_io_spaced() { recover_default_with spaced "${KEY//-/ }"; }

test_key_io_typo() {
    local last="${KEY: -1}" swap=A
    [[ "$last" != A ]] || swap=B
    reject_default_with typo "${KEY:0:28}$swap" "$KEY_CHECK_ERROR"
}

test_key_io_malformed() {
    reject_default_with malformed "${KEY:0:28}" "$KEY_FORMAT_ERROR"
}

# Terminal entry: the dash is a stored, echoed keystroke, so typing
# "XXXX-" and one backspace removes the dash, not the fourth character.
test_key_io_backspace() {
    local dir="$WORK/key_io_backspace"
    mkdir -p "$dir"
    cp "$EMBEDDED" "$dir/input.jpg"
    python3 - "$BIN" "$dir" "$KEY" <<'PY'
import os
import pty
import select
import subprocess
import sys
import termios
import time

binary, work, key = sys.argv[1:]
master, slave = pty.openpty()
proc = subprocess.Popen([binary, "recover", "input.jpg"], cwd=work, stdin=slave,
                        stdout=slave, stderr=slave, close_fds=True, start_new_session=True)
os.close(slave)
output = bytearray()

def pump(until, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if until():
            return
        ready, _, _ = select.select([master], [], [], 0.05)
        if ready:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                return
            if not chunk:
                return
            output.extend(chunk)
        elif proc.poll() is not None:
            return

def raw_mode():
    try:
        return not (termios.tcgetattr(master)[3] & (termios.ECHO | termios.ICANON))
    except termios.error:
        return False

try:
    pump(lambda: (b"KEY: " in output) and raw_mode(), timeout=10)
    if not (b"KEY: " in output):
        raise SystemExit(f"KEY prompt not observed: {bytes(output)!r}")
    keys = key[:4] + "-" + "\x7f" + "-" + key[5:] + "\r"
    for keystroke in keys:
        os.write(master, keystroke.encode())
        time.sleep(0.005)
    pump(lambda: proc.poll() is not None)
    status = proc.wait(timeout=60)
finally:
    if proc.poll() is None:
        proc.kill()
        proc.wait()
    os.close(master)

text = bytes(output)
echo = text[text.find(b"KEY: ") + 5:]
expected_echo = b"****-\b \b-****-****-****-****-****"
if not echo.startswith(expected_echo):
    raise SystemExit(f"unexpected KEY echo: {echo[:60]!r}")
if key.encode() in text:
    raise SystemExit("KEY was echoed in the clear")
if status != 0 or b"Complete! Please check your file." not in text:
    raise SystemExit(f"backspaced dash did not recover (status {status}): {text!r}")
PY
    cmp -s "$dir/payload_text.txt" "$PAYLOAD"
}

test_mismatch_legacy_on_v10() {
    local dir="$WORK/mismatch_legacy_on_v10"
    mkdir -p "$dir"
    cp "$EMBEDDED" "$dir/input.jpg"
    if (
        cd "$dir"
        printf '%s\n' 15753985819510608748 | "$BIN" recover input.jpg > recover.out 2> recover.err
    ); then
        echo "a numeric PIN was accepted for a v10 image" >&2
        return 1
    fi
    [[ "$(error_text "$dir/recover.err")" == "$KEY_FORMAT_ERROR" ]] || {
        cat "$dir/recover.err" >&2
        return 1
    }
    assert_no_recovered_payload "$dir"
}

# Images from the removed -b option are named as such, before a KEY is used,
# whether APP1 sits directly after SOI or behind a prepended JFIF APP0 segment.
test_retired_bluesky_image() {
    local dir="$WORK/retired_bluesky"
    mkdir -p "$dir"
    python3 - "$dir/input.jpg" "$dir/input_jfif.jpg" <<'PY'
import sys
# SOI, an APP1 segment with jdvrif's signature at offset 453, EOI.
image = bytearray(1024)
image[:6] = bytes.fromhex("ffd8ffe103fa")
image[453:460] = bytes.fromhex("b46a3eea5e9df9")
image[-2:] = bytes.fromhex("ffd9")
open(sys.argv[1], "wb").write(image)

jfif = bytes.fromhex("ffe000104a46494600010100000100010000")
open(sys.argv[2], "wb").write(image[:2] + jfif + image[2:])
PY
    local sample
    for sample in input.jpg input_jfif.jpg; do
        if (cd "$dir" && "$BIN" recover "$sample" < /dev/null > recover.out 2> recover.err); then
            echo "a retired -b image ($sample) was accepted" >&2
            return 1
        fi
        [[ "$(error_text "$dir/recover.err")" == "File Extraction Error: This image was made with the removed Bluesky (-b) option. Recover it with the jdvrif release that made it (v10.0 or earlier)." ]] || {
            cat "$dir/recover.err" >&2
            return 1
        }
        ! grep -q "KEY: " "$dir/recover.out" || { echo "asked for a KEY for $sample" >&2; return 1; }
    done
    assert_no_recovered_payload "$dir"
}

# Real PNG files (and other non-JPEG files) fail magic-byte validation before
# prompting for a KEY, while a JPEG saved with a .png extension still recovers.
test_png_magic_check_and_jpeg_as_png_recovers() {
    local dir="$WORK/png_magic"
    mkdir -p "$dir/real" "$dir/misnamed"
    python3 - "$dir/real/real.png" <<'PY'
import sys
open(sys.argv[1], "wb").write(b"\x89PNG\r\n\x1a\n" + b"\x00" * 256)
PY
    if (cd "$dir/real" && "$BIN" recover real.png < /dev/null > recover.out 2> recover.err); then
        echo "a real PNG file was accepted" >&2
        return 1
    fi
    [[ "$(error_text "$dir/real/recover.err")" == 'Image File Error: Signature check failure. This is not a valid jdvrif "file-embedded" image.' ]] || {
        cat "$dir/real/recover.err" >&2
        return 1
    }
    ! grep -q "KEY: " "$dir/real/recover.out" || { echo "asked for a KEY on a real PNG" >&2; return 1; }

    cp "$EMBEDDED" "$dir/misnamed/saved_as_png.png"
    (
        cd "$dir/misnamed"
        printf '%s\n' "$KEY" | "$BIN" recover saved_as_png.png > recover.out 2> recover.err
    )
    local recovered
    recovered="$(extract_recovered_file "$dir/misnamed/recover.out")"
    [[ -n "$recovered" && -f "$dir/misnamed/$recovered" ]] || {
        cat "$dir/misnamed/recover.out" "$dir/misnamed/recover.err" >&2
        return 1
    }
    cmp -s "$PAYLOAD" "$dir/misnamed/$recovered"
    assert_no_stage_files "$dir/misnamed"
}

# total_profile_header_segments == 1 is never produced by conceal and must be
# rejected before prompting for a KEY.
test_single_segment_header_rejected_before_key() {
    local dir="$WORK/single_seg_header"
    mkdir -p "$dir"
    python3 - "$EMBEDDED" "$dir/corrupt.jpg" <<'PY'
import sys
from pathlib import Path
data = bytearray(Path(sys.argv[1]).read_bytes())
base = data.index(b"mntr") - 8
off = base + 0x2C8
data[off:off + 2] = (1).to_bytes(2, "big")
Path(sys.argv[2]).write_bytes(data)
PY
    if (cd "$dir" && "$BIN" recover corrupt.jpg < /dev/null > recover.out 2> recover.err); then
        echo "total_profile_header_segments == 1 was accepted" >&2
        return 1
    fi
    [[ "$(error_text "$dir/recover.err")" == "File Extraction Error: Embedded data file is corrupt!" ]] || {
        cat "$dir/recover.err" >&2
        return 1
    }
    ! grep -q "KEY: " "$dir/recover.out" || { echo "asked for a KEY on corrupt segment count 1" >&2; return 1; }
    assert_no_recovered_payload "$dir"
}

test_prompt_word_matches_image() {
    # Every image, including a would-be coefficient carrier, prompts for a KEY,
    # and the entry error uses the same word.
    local dir="$WORK/prompt_word" spec name image expected prompt word heading
    for spec in "v10_default|$EMBEDDED|KEY: " \
                "carrier|$COVER|KEY: "; do
        IFS='|' read -r name image expected <<< "$spec"
        mkdir -p "$dir/$name"
        cp "$image" "$dir/$name/input.jpg"
        # Empty input: the prompt is printed, then entry is rejected at once.
        ( cd "$dir/$name" && printf '\n' | "$BIN" recover input.jpg > recover.out 2> recover.err ) || true
        prompt="$(grep -aoE 'KEY: ' "$dir/$name/recover.out" | head -n 1)"
        [[ "$prompt" == "$expected" ]] || {
            echo "$name: expected prompt '$expected', got '$prompt'" >&2
            return 1
        }
        word="${expected%: }"
        heading="$(error_text "$dir/$name/recover.err" | head -n 1)"
        [[ "$heading" == "$word Entry Error: That is not a well-formed recovery $word." ]] || {
            echo "$name: expected a $word entry error, got '$heading'" >&2
            return 1
        }
    done
}

test_twitter_carrier() {
    local dir="$WORK/twitter_carrier"
    mkdir -p "$dir"
    "${CXX:-g++}" -std=c++23 -O2 -DNDEBUG \
        -Wall -Wextra -Wpedantic -Wshadow -Wconversion \
        -I"$ROOT" \
        "$TESTS/test_twitter_carrier.cpp" \
        "$ROOT/carrier_common.cpp" \
        "$ROOT/twitter_steg.cpp" \
        "$ROOT/twitter_jpeg_codec.cpp" \
        "$ROOT/twitter_juniward.cpp" \
        "$ROOT/twitter_stc.cpp" \
        "$ROOT/signal_utils.cpp" \
        "$ROOT/encryption_kdf.cpp" \
        "$ROOT/binary_io.cpp" \
        "$ROOT/file_utils.cpp" \
        -ljpeg -lsodium -o "$dir/test_twitter_carrier"
    "$dir/test_twitter_carrier" "$COVER" "$PAYLOAD"
}

run_test "build script works outside source directory" test_build_script_from_other_directory
run_test "--info build and Bluesky examples" test_info_documentation
run_test "wrong KEY leaves no plaintext or stages" test_wrong_key
run_test "default image recovers behind a prepended JFIF segment" test_leading_segments_before_icc
run_test "wrong KEY is rejected without staging the ciphertext" test_wrong_key_stages_no_ciphertext
run_test "KEY entry rejects stray keystrokes" test_key_entry_rejects_non_digits
run_test "compression mode is authenticated" test_authenticated_compression_mode
run_test "recorded KDF costs are range-checked and the carrier salt refused" test_kdf_cost_bounds
run_test "truncated ciphertext is rejected" test_truncated_ciphertext
run_test "trailing ciphertext after final frame is rejected" test_trailing_ciphertext_after_final_frame
run_test "default recovery 50 MiB wiggle room" test_default_recovery_wiggle_room
run_test "dangling output symlink is a collision" test_dangling_symlink_collision
run_test "KEY delivery failure does not commit output" test_key_delivery_failure_is_transactional
run_test "image is committed under its final name before the KEY is shown" test_image_committed_before_key
run_test "KEY buffers wipe on unwind" test_wipe_guards_unwind
run_test "inflater plaintext buffers wipe on success and failure" test_inflater_wipes_plaintext
run_test "zlib wipe callbacks have C linkage" test_zlib_callbacks_have_c_linkage
run_test "internal helpers refuse bad preconditions" test_internal_preconditions
run_test "zlib deflate state wipes on release" test_deflater_wipes_plaintext
run_test "input-file readers leave no plaintext in freed heap" test_input_readers_leave_no_plaintext
run_test "KEY codec encodes, parses and rejects the shared vectors" test_key_codec_vectors
run_test "carrier PRF matches SipHash-2-4 and libsodium" test_carrier_prf
run_test "carrier key128 matches the shared Argon2id vector" test_carrier_key128
run_test "Argon2id leaves no derived key on the stack" test_kdf_stack_wipe
run_test "Reddit carrier keys RQSTEG3" test_reddit_carrier
run_test "X-Twitter carrier keys JXSTEG4" test_twitter_carrier
run_test "X-Twitter payload and parity prefix are wiped on a racing cancellation or a bad offset" test_twitter_extract_race
run_test "sendfile fallback buffer wipes on release" test_copy_fallback_wipes_plaintext
run_test "staging copy fallback publishes atomically" test_publish_fallback_is_atomic
run_test "JPEG scan limits, cancellation, and exception cleanup" test_jpeg_safety
run_test "carrier read bounds and KEY input signal races" test_io_security
run_test "oversized JPEG dimensions are bounded" test_oversized_jpeg_dimensions
run_test "default cover dimensions are capped at 4096x4096" test_default_dimension_limit
run_test "CMYK covers are rejected" test_cmyk_cover_rejected
run_test "post-transform dimensions are revalidated" test_post_transform_dimensions
run_test "quality limit applies only to default conceal" test_referenced_nonzero_dqt_quality
run_test "terminal state is restored after SIGINT" test_terminal_restored_after_interrupt
run_test "compression stage is anonymous and cleaned on signal" test_signal_cleans_compression_stage
run_test "running process memory is not inspectable and core dumps are off" test_process_not_inspectable
run_test "refused core-dump hardening warns and carries on" test_hardening_refusal_warns
run_test "roundtrip_default: 128-bit KEY printed grouped and recovers" test_roundtrip_default
run_test "roundtrip_reddit: RQSTEG3 recovers; numeric PIN is refused" test_roundtrip_reddit
run_test "roundtrip_twitter: JXSTEG4 recovers; numeric PIN is refused" test_roundtrip_twitter
run_test "key_io_nodash: KEY without dashes recovers" test_key_io_nodash
run_test "key_io_spaced: KEY with spaces for dashes recovers" test_key_io_spaced
run_test "key_io_typo: changed last character is a checksum error" test_key_io_typo
run_test "key_io_malformed: 23 characters is a format error" test_key_io_malformed
run_test "key_io_backspace: backspace after a dash removes the dash" test_key_io_backspace
run_test "numeric pre-v10 PIN is refused as a malformed KEY" test_mismatch_legacy_on_v10
run_test "retired Bluesky (-b) image is refused before the KEY prompt" test_retired_bluesky_image
run_test "real PNG fails magic check before KEY prompt while JPEG saved as .png recovers" test_png_magic_check_and_jpeg_as_png_recovers
run_test "corrupt total_profile_header_segments == 1 is rejected before KEY prompt" test_single_segment_header_rejected_before_key
run_test "prompt and entry errors say KEY" test_prompt_word_matches_image
run_test "diagnostics escape control bytes in paths and program name" test_diagnostics_escape_paths

echo
echo "Security smoke summary: PASS=$PASS FAIL=$FAIL SKIP=$SKIP"
echo "Binary: $BIN"

if [[ "$FAIL" -ne 0 ]]; then
    exit 1
fi
