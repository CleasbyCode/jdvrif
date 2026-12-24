#!/bin/bash
# Reddit conceal-path format, boundary, and failure-path tests.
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
Usage: tests/run_reddit_tests.sh [options]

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

need_cmd find
need_cmd grep
need_cmd cmp
need_cmd python3
need_cmd sed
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

COVER="$TESTS/testdata/covers/cover_default.jpg"
PAYLOAD="$TESTS/testdata/payloads/payload_text.txt"
LARGE_PAYLOAD="$TESTS/testdata/payloads/bsingle.bin"
if [[ ! -f "$COVER" || ! -f "$PAYLOAD" || ! -f "$LARGE_PAYLOAD" ]]; then
    bash "$TESTS/create_testdata.sh" >/dev/null
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/jdvrif-reddit.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
PASS=0

extract_embedded_image() {
    sed -n 's/.*Saved "file-embedded" JPG image: \(.*\) ([0-9][0-9]* bytes)\..*/\1/p' "$1" | tail -n 1
}

extract_key() {
    sed -nE 's/.*Recovery KEY: \[\*\*\*([1-9A-HJ-NP-Za-km-z-]+)\*\*\*\].*/\1/p' "$1" | tail -n 1
}

extract_recovered_file() {
    sed -n '/^Writing output file\.\.\.$/{n;s/^ ✓ \(.*\) ([^()]*)\.$/\1/p;}' "$1" | tail -n 1
}

assert_no_output_image() {
    local dir="$1"
    if find "$dir" -maxdepth 1 -type f -name 'jrif_*.jpg' -print -quit | grep -q .; then
        echo "unexpected Reddit output image" >&2
        return 1
    fi
}

# `capsize -r` must run the exact Reddit normalization/Q75 carrier preparation,
# account for the encrypted envelope and a 20-byte filename, and save no
# image.
mkdir "$WORK/capsize"
cp "$COVER" "$WORK/capsize/cover.jpg"
(
    cd "$WORK/capsize"
    "$BIN" capsize -r cover.jpg > capsize.log 2>&1
)
CAPSIZE_COVER_BYTES="$(stat -c '%s' "$WORK/capsize/cover.jpg")"
CAPSIZE_COVER_KIB="$((CAPSIZE_COVER_BYTES / 1024))"
grep -Fq 'Reddit capacity check for conceal -r mode only.' "$WORK/capsize/capsize.log"
grep -Fq "Cover Image: ${CAPSIZE_COVER_KIB}KiB, 1280x960, Baseline YCbCr 4:2:0, Standard Q75 quantization (C3)." "$WORK/capsize/capsize.log"
grep -Eq '^Theoretical C3 capacity limit for this cover image: +8000 bytes \(~7KiB\)\.$' "$WORK/capsize/capsize.log"
grep -Eq '^Tested Q75/4:2:0 recompression tolerance for this cover image: +8000 bytes \(~7KiB\)\.$' "$WORK/capsize/capsize.log"
grep -Eq '^Conservative maximum stored payload capacity with a 20-byte filename: +7886 bytes \(~7KiB\)\.$' "$WORK/capsize/capsize.log"
grep -Eq '^Recommended  maximum stored payload capacity with a 20-byte filename: +6862 bytes \(~6KiB\)\.$' "$WORK/capsize/capsize.log"
grep -Fq 'consume 95 to 114 bytes' "$WORK/capsize/capsize.log"
grep -Fq 'final conceal -r size check is authoritative' "$WORK/capsize/capsize.log"
grep -Fq 'must remain within 20MiB.' "$WORK/capsize/capsize.log"
assert_no_output_image "$WORK/capsize"
PASS=$((PASS + 1))

# Successful conceal and exact carrier-format validation.
mkdir "$WORK/success"
cp "$COVER" "$WORK/success/cover.jpg"
cp "$PAYLOAD" "$WORK/success/payload.txt"
(
    cd "$WORK/success"
    "$BIN" conceal -r cover.jpg payload.txt > conceal.log 2>&1
)
OUTPUT_NAME="$(extract_embedded_image "$WORK/success/conceal.log")"
if [[ -z "$OUTPUT_NAME" || ! -f "$WORK/success/$OUTPUT_NAME" ]]; then
    echo "Reddit conceal did not report/create its output image" >&2
    exit 1
fi
# A 1280x960 output well under 16 MiB also posts to Mastodon.
grep -Fxq ' ✓ Reddit' "$WORK/success/conceal.log"
grep -Fxq ' ✓ Mastodon' "$WORK/success/conceal.log"
grep -Fxq ' ✓ Bluesky' "$WORK/success/conceal.log"
grep -Fq 'You must use the "create_bsky_post.py" script' "$WORK/success/conceal.log"
grep -Eq 'Recovery KEY: \[\*\*\*[1-9A-HJ-NP-Za-km-z]{4}(-[1-9A-HJ-NP-Za-km-z]{4}){5}\*\*\*\]' "$WORK/success/conceal.log"
if grep -Fq 'Reddit carrier:' "$WORK/success/conceal.log"; then
    echo "successful Reddit conceal unexpectedly displayed capacity diagnostics" >&2
    exit 1
fi

python3 - "$WORK/success/$OUTPUT_NAME" <<'PY'
import sys
from pathlib import Path

data = Path(sys.argv[1]).read_bytes()
if not data.startswith(b"\xff\xd8"):
    raise SystemExit("Reddit output lacks JPEG SOI")

zigzag_to_natural = [
     0,  1,  8, 16,  9,  2,  3, 10,
    17, 24, 32, 25, 18, 11,  4,  5,
    12, 19, 26, 33, 40, 48, 41, 34,
    27, 20, 13,  6,  7, 14, 21, 28,
    35, 42, 49, 56, 57, 50, 43, 36,
    29, 22, 15, 23, 30, 37, 44, 51,
    58, 59, 52, 45, 38, 31, 39, 46,
    53, 60, 61, 54, 47, 55, 62, 63,
]
luma = [
    16,11,10,16,24,40,51,61, 12,12,14,19,26,58,60,55,
    14,13,16,24,40,57,69,56, 14,17,22,29,51,87,80,62,
    18,22,37,56,68,109,103,77, 24,35,55,64,81,104,113,92,
    49,64,78,87,103,121,120,101, 72,92,95,98,112,100,103,99,
]
chroma = [
    17,18,24,47,99,99,99,99, 18,21,26,66,99,99,99,99,
    24,26,56,99,99,99,99,99, 47,66,99,99,99,99,99,99,
    99,99,99,99,99,99,99,99, 99,99,99,99,99,99,99,99,
    99,99,99,99,99,99,99,99, 99,99,99,99,99,99,99,99,
]

def q75(base):
    natural = [max(1, min(255, (value * 50 + 50) // 100)) for value in base]
    return bytes(natural[index] for index in zigzag_to_natural)

tables = {}
frame = None
app_markers = []
pos = 2
while pos < len(data):
    if data[pos] != 0xFF:
        raise SystemExit(f"bad JPEG marker at {pos}")
    while pos < len(data) and data[pos] == 0xFF:
        pos += 1
    marker = data[pos]
    pos += 1
    if marker in (0x01, 0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
        continue
    if pos + 2 > len(data):
        raise SystemExit("truncated JPEG segment")
    length = int.from_bytes(data[pos:pos + 2], "big")
    end = pos + length
    if length < 2 or end > len(data):
        raise SystemExit("invalid JPEG segment length")
    payload = data[pos + 2:end]
    if 0xE0 <= marker <= 0xEF:
        app_markers.append(marker)
    if marker == 0xDB:
        cursor = 0
        while cursor < len(payload):
            spec = payload[cursor]
            cursor += 1
            precision, table_id = spec >> 4, spec & 0x0F
            if precision != 0 or cursor + 64 > len(payload):
                raise SystemExit("unexpected Reddit DQT encoding")
            tables[table_id] = payload[cursor:cursor + 64]
            cursor += 64
    elif marker in range(0xC0, 0xD0) and marker not in (0xC4, 0xC8, 0xCC):
        if marker != 0xC0:
            raise SystemExit(f"Reddit output is not baseline SOF0 (marker ff{marker:02x})")
        components = payload[5]
        values = []
        cursor = 6
        for _ in range(components):
            values.append((payload[cursor], payload[cursor + 1], payload[cursor + 2]))
            cursor += 3
        frame = values
    if marker == 0xDA:
        break
    pos = end

if app_markers:
    raise SystemExit(f"Reddit output contains metadata APP markers: {app_markers}")
if frame != [(1, 0x22, 0), (2, 0x11, 1), (3, 0x11, 1)]:
    raise SystemExit(f"unexpected Reddit component/subsampling layout: {frame}")
if tables.get(0) != q75(luma) or tables.get(1) != q75(chroma):
    raise SystemExit("Reddit output does not contain the standard Q75 tables")
PY

# Recover through the DCT route, existing KEY/KDF/secretstream decryptor, and
# streaming zlib inflater, then compare the final plaintext byte-for-byte.
KEY="$(extract_key "$WORK/success/conceal.log")"
if [[ -z "$KEY" ]]; then
    echo "Reddit conceal did not report a recovery KEY" >&2
    exit 1
fi
mkdir "$WORK/recover"
cp "$WORK/success/$OUTPUT_NAME" "$WORK/recover/embedded.jpg"
(
    cd "$WORK/recover"
    printf '%s\n' "$KEY" | "$BIN" recover embedded.jpg > recover.log 2>&1
)
RECOVERED_NAME="$(extract_recovered_file "$WORK/recover/recover.log")"
if [[ -z "$RECOVERED_NAME" || ! -f "$WORK/recover/$RECOVERED_NAME" ]]; then
    echo "Reddit recovery did not report/create its decrypted output" >&2
    exit 1
fi
cmp "$PAYLOAD" "$WORK/recover/$RECOVERED_NAME"
grep -Fq 'Complete! Please check your file.' "$WORK/recover/recover.log"
PASS=$((PASS + 1))

# Quantization tables are found through each component's DQT binding, not by
# slot number, and only a YCbCr frame is a carrier. Rewrite the real carrier's
# headers losslessly: swapped slots (bindings follow) must still recover; a
# luma component bound to the chroma table, or R/G/B component IDs (which
# libjpeg reads as RGB), must be refused.
python3 - "$WORK/recover/embedded.jpg" "$WORK/variants" <<'PY'
import pathlib
import sys

source = pathlib.Path(sys.argv[1]).read_bytes()
out = pathlib.Path(sys.argv[2])
out.mkdir()


def rewrite(dqt_slot=None, sof_slot=None, sof_ids=None):
    data = bytearray(source)
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            raise SystemExit("unexpected Reddit marker layout")
        marker = data[pos + 1]
        length = int.from_bytes(data[pos + 2:pos + 4], "big")
        body = pos + 4
        end = pos + 2 + length
        if marker == 0xDB and dqt_slot:
            table = body
            while table < end:
                precision, slot = data[table] >> 4, data[table] & 0x0F
                data[table] = (precision << 4) | dqt_slot[slot]
                table += 1 + 64 * (precision + 1)
        elif marker == 0xC0:
            for index in range(data[body + 5]):
                spec = body + 6 + 3 * index
                if sof_ids:
                    data[spec] = sof_ids[index]
                if sof_slot:
                    data[spec + 2] = sof_slot[data[spec + 2]]
        elif marker == 0xDA:
            # The scan names its components by ID too.
            if sof_ids:
                for index in range(data[body]):
                    data[body + 1 + 2 * index] = sof_ids[index]
            break
        pos = end
    return bytes(data)


swap = {0: 1, 1: 0}
(out / "swapped.jpg").write_bytes(rewrite(dqt_slot=swap, sof_slot=swap))
(out / "misbound.jpg").write_bytes(rewrite(sof_slot=swap))
(out / "rgb.jpg").write_bytes(rewrite(sof_ids=b"RGB"))
PY
for variant in swapped misbound rgb; do
    mkdir "$WORK/variants/$variant"
    cp "$WORK/variants/$variant.jpg" "$WORK/variants/$variant/embedded.jpg"
    status=0
    (
        cd "$WORK/variants/$variant"
        printf '%s\n' "$KEY" | "$BIN" recover embedded.jpg > recover.log 2>&1
    ) || status=$?
    RECOVERED_NAME="$(extract_recovered_file "$WORK/variants/$variant/recover.log")"
    if [[ $variant == swapped ]]; then
        if [[ $status != 0 || -z "$RECOVERED_NAME" ]]; then
            echo "Reddit carrier with renumbered DQT slots was not recovered" >&2
            cat "$WORK/variants/$variant/recover.log" >&2
            exit 1
        fi
        cmp "$PAYLOAD" "$WORK/variants/$variant/$RECOVERED_NAME"
    elif [[ $status == 0 || -n "$RECOVERED_NAME" ]]; then
        echo "Reddit carrier variant '$variant' was accepted" >&2
        cat "$WORK/variants/$variant/recover.log" >&2
        exit 1
    fi
done
PASS=$((PASS + 1))

# Recognized already-compressed formats bypass zlib in -r mode regardless of
# size. This 7,890-byte fixture fits the C3 carrier raw, while wrapping it in
# zlib would exceed the same carrier after encryption/envelope overhead.
mkdir "$WORK/compressed_bypass"
cp "$COVER" "$WORK/compressed_bypass/cover.jpg"
python3 - "$WORK/compressed_bypass/payload.zip" <<'PY'
import hashlib
import sys
import zlib
from pathlib import Path

payload = b"".join(hashlib.sha256(i.to_bytes(4, "big")).digest() for i in range(247))[:7890]
if len(zlib.compress(payload, 6)) <= 7895:
    raise SystemExit("compressed-bypass fixture unexpectedly shrank enough to fit")
Path(sys.argv[1]).write_bytes(payload)
PY
(
    cd "$WORK/compressed_bypass"
    "$BIN" conceal -r cover.jpg payload.zip > conceal.log 2>&1
)
BYPASS_OUTPUT="$(extract_embedded_image "$WORK/compressed_bypass/conceal.log")"
BYPASS_KEY="$(extract_key "$WORK/compressed_bypass/conceal.log")"
if [[ -z "$BYPASS_OUTPUT" || -z "$BYPASS_KEY" || ! -f "$WORK/compressed_bypass/$BYPASS_OUTPUT" ]]; then
    echo "Reddit did not accept the below-10-MiB already-compressed payload without recompression" >&2
    exit 1
fi
mkdir "$WORK/compressed_bypass_recover"
cp "$WORK/compressed_bypass/$BYPASS_OUTPUT" "$WORK/compressed_bypass_recover/embedded.jpg"
(
    cd "$WORK/compressed_bypass_recover"
    printf '%s\n' "$BYPASS_KEY" | "$BIN" recover embedded.jpg > recover.log 2>&1
)
BYPASS_RECOVERED="$(extract_recovered_file "$WORK/compressed_bypass_recover/recover.log")"
if [[ -z "$BYPASS_RECOVERED" || ! -f "$WORK/compressed_bypass_recover/$BYPASS_RECOVERED" ]]; then
    echo "Reddit did not recover the uncompressed carrier payload" >&2
    exit 1
fi
cmp "$WORK/compressed_bypass/payload.zip" "$WORK/compressed_bypass_recover/$BYPASS_RECOVERED"
PASS=$((PASS + 1))

# A wrong KEY must not create plaintext or leave anonymous-stage fallbacks.
mkdir "$WORK/wrong_key"
cp "$WORK/success/$OUTPUT_NAME" "$WORK/wrong_key/embedded.jpg"
# A well-formed 128-bit KEY that conceal never mints in practice.
WRONG_KEY=1111-1111-1111-1111-1111-126X
if [[ "$KEY" == "$WRONG_KEY" ]]; then
    WRONG_KEY=112d-rXXU-ifSr-RnXL-GbXg-8Egs
fi
if (
    cd "$WORK/wrong_key"
    printf '%s\n' "$WRONG_KEY" | "$BIN" recover embedded.jpg > recover.log 2>&1
); then
    echo "Reddit recovery unexpectedly accepted a wrong KEY" >&2
    exit 1
fi
# The carrier's coefficient positions come from the KEY, so a wrong one fails at
# carrier location rather than at decryption -- and reports the same thing an
# ordinary JPEG does. That indistinguishability is the point of keying it.
grep -Fq 'Invalid KEY, or this is not a valid jdvrif "file-embedded" image' "$WORK/wrong_key/recover.log"
if find "$WORK/wrong_key" -maxdepth 1 -type f -name 'payload*.txt' -print -quit | grep -q .; then
    echo "wrong-KEY Reddit recovery wrote plaintext" >&2
    exit 1
fi
PASS=$((PASS + 1))

# A normal JPEG with no APP/EXIF jdvrif signature is rejected as non-jdvrif.
#
# It now reaches the KEY prompt first, and must give the *same* message a wrong
# KEY on a real carrier gives: without the KEY there is no way to tell the two
# apart, and the tool must not leak the difference.
mkdir "$WORK/not_embedded"
cp "$COVER" "$WORK/not_embedded/image.jpg"
if (
    cd "$WORK/not_embedded"
    printf '%s\n' "$WRONG_KEY" | "$BIN" recover image.jpg > recover.log 2>&1
); then
    echo "ordinary JPEG was unexpectedly accepted as a jdvrif image" >&2
    exit 1
fi
grep -Fq 'Invalid KEY, or this is not a valid jdvrif "file-embedded" image' "$WORK/not_embedded/recover.log"
# Same wording for both, byte for byte.
if ! diff -q \
    <(grep -F 'Invalid KEY, or this is not' "$WORK/wrong_key/recover.log") \
    <(grep -F 'Invalid KEY, or this is not' "$WORK/not_embedded/recover.log") >/dev/null; then
    echo "wrong-KEY and ordinary-JPEG rejections differ; the carrier is distinguishable" >&2
    exit 1
fi
PASS=$((PASS + 1))

# Reddit's input ceiling replaces (rather than inheriting) the normal 8 MiB
# cover-read ceiling.  Trailing JPEG padding is discarded by the transcode.
mkdir "$WORK/cover_over_default"
cp "$COVER" "$WORK/cover_over_default/cover.jpg"
cp "$PAYLOAD" "$WORK/cover_over_default/payload.txt"
python3 - "$WORK/cover_over_default/cover.jpg" <<'PY'
import sys
with open(sys.argv[1], "r+b") as stream:
    stream.truncate(8 * 1024 * 1024 + 1)
PY
(
    cd "$WORK/cover_over_default"
    "$BIN" conceal -r cover.jpg payload.txt > conceal.log 2>&1
)
PADDED_OUTPUT="$(extract_embedded_image "$WORK/cover_over_default/conceal.log")"
if [[ -z "$PADDED_OUTPUT" || ! -f "$WORK/cover_over_default/$PADDED_OUTPUT" ]]; then
    echo "Reddit conceal incorrectly retained the default 8 MiB cover limit" >&2
    exit 1
fi
PASS=$((PASS + 1))

# A payload that cannot fit must report the cover, the stored payload size
# (a lower bound when compression stops early at the carrier budget), the
# overhead and the capacity for the supplied filename, and must name the
# filename's maximum rather than the recommended limit.
mkdir "$WORK/capacity"
cp "$COVER" "$WORK/capacity/cover.jpg"
cp "$LARGE_PAYLOAD" "$WORK/capacity/large.bin"
if (cd "$WORK/capacity" && "$BIN" conceal -r cover.jpg large.bin > conceal.log 2>&1); then
    echo "oversized Reddit payload was unexpectedly accepted" >&2
    exit 1
fi
CAPACITY_COVER_BYTES="$(stat -c '%s' "$WORK/capacity/cover.jpg")"
CAPACITY_COVER_KIB="$((CAPACITY_COVER_BYTES / 1024))"
grep -Fq "Cover image: cover.jpg (${CAPACITY_COVER_KIB}KiB)." "$WORK/capacity/conceal.log"
grep -Fxq " ✓ 1280x960, Baseline YCbCr 4:2:0, Standard Q75 quantization, metadata removed." "$WORK/capacity/conceal.log"
# Compression is held to the 7897-byte maximum, so it stops just past it: the
# stored size and envelope size are lower bounds, and say so.
grep -Fxq ' ✓ stopped: the stored payload cannot fit the 7897-byte maximum for this cover and filename.' "$WORK/capacity/conceal.log"
grep -Eq '^Stored payload size: +at least 7898 bytes \(compression stopped once its output passed the maximum below; the file is 62000 bytes uncompressed\)\.$' "$WORK/capacity/conceal.log"
grep -Eq '^Encryption and carrier overhead: +103 bytes \(9-byte filename\)\.$' "$WORK/capacity/conceal.log"
grep -Eq '^Total carrier envelope size: +at least 8001 bytes\.$' "$WORK/capacity/conceal.log"
grep -Eq '^Theoretical C3 capacity of this cover image: +8000 bytes\.$' "$WORK/capacity/conceal.log"
grep -Eq '^Maximum stored payload size for this filename: +7897 bytes \(~7KiB\)\.$' "$WORK/capacity/conceal.log"
grep -Eq '^Recommended stored payload size: +6873 bytes \(~6KiB, keeps 1KiB headroom\)\.$' "$WORK/capacity/conceal.log"
grep -Fq 'Data File Size Error:' "$WORK/capacity/conceal.log"
grep -Fxq "Data File Size Error: Stored payload exceeds this cover image's capacity (at least 7898 bytes, against a maximum of 7897 bytes for this filename)." "$WORK/capacity/conceal.log"
if grep -Fq 'recommended maximum' "$WORK/capacity/conceal.log"; then
    echo "Reddit capacity failure still blames the recommended limit" >&2
    exit 1
fi
assert_no_output_image "$WORK/capacity"
PASS=$((PASS + 1))

# Both raw inputs have an independent 20 MiB preliminary ceiling.
mkdir "$WORK/raw_payload"
cp "$COVER" "$WORK/raw_payload/cover.jpg"
cp "$PAYLOAD" "$WORK/raw_payload/payload.bin"
python3 - "$WORK/raw_payload/payload.bin" <<'PY'
import sys
with open(sys.argv[1], "r+b") as stream:
    stream.truncate(20 * 1024 * 1024 + 1)
PY
if (cd "$WORK/raw_payload" && "$BIN" conceal -r cover.jpg payload.bin > conceal.log 2>&1); then
    echo "over-20-MiB Reddit payload was unexpectedly accepted" >&2
    exit 1
fi
grep -Fq "Payload file exceeds Reddit's 20 MiB upload size limit" "$WORK/raw_payload/conceal.log"
assert_no_output_image "$WORK/raw_payload"
PASS=$((PASS + 1))

mkdir "$WORK/raw_cover"
cp "$COVER" "$WORK/raw_cover/cover.jpg"
cp "$PAYLOAD" "$WORK/raw_cover/payload.txt"
python3 - "$WORK/raw_cover/cover.jpg" <<'PY'
import sys
with open(sys.argv[1], "r+b") as stream:
    stream.truncate(20 * 1024 * 1024 + 1)
PY
if (cd "$WORK/raw_cover" && "$BIN" conceal -r cover.jpg payload.txt > conceal.log 2>&1); then
    echo "over-20-MiB Reddit cover was unexpectedly accepted" >&2
    exit 1
fi
grep -Fq "Cover image exceeds Reddit's 20 MiB upload size limit" "$WORK/raw_cover/conceal.log"
assert_no_output_image "$WORK/raw_cover"
PASS=$((PASS + 1))

# Mastodon also takes a Reddit image within 16 MiB and 8.3 megapixels
# (3840x2160 worth of pixels): exactly at the pixel limit it is reported, one
# column over it is omitted; these small outputs also support Bluesky.
if python3 -c 'import PIL' >/dev/null 2>&1; then
    for dims in 3840x2160 3841x2160; do
        mkdir "$WORK/mastodon_$dims"
        cp "$PAYLOAD" "$WORK/mastodon_$dims/payload.txt"
        python3 - "$WORK/mastodon_$dims/cover.jpg" "${dims%x*}" "${dims#*x}" <<'PY'
import sys
from PIL import Image
width, height = int(sys.argv[2]), int(sys.argv[3])
Image.linear_gradient("L").resize((width, height)).convert("RGB").save(sys.argv[1], quality=90)
PY
        (
            cd "$WORK/mastodon_$dims"
            "$BIN" conceal -r cover.jpg payload.txt > conceal.log 2>&1
        )
        grep -Fxq ' ✓ Reddit' "$WORK/mastodon_$dims/conceal.log"
        grep -Fxq ' ✓ Bluesky' "$WORK/mastodon_$dims/conceal.log"
        if [[ "$dims" == 3840x2160 ]]; then
            grep -Fxq ' ✓ Mastodon' "$WORK/mastodon_$dims/conceal.log"
        elif grep -Fq 'Mastodon' "$WORK/mastodon_$dims/conceal.log"; then
            echo "Reddit conceal above Mastodon's pixel limit reported Mastodon" >&2
            exit 1
        fi
    done
    PASS=$((PASS + 1))
else
    echo "[SKIP] Reddit/Mastodon pixel limit (Python Pillow unavailable)"
fi

# Pixel decode + baseline Q75/4:2:0 re-save survival and capsize -r tolerance
# distinction across diverse covers:
#   - 3 distinct 3,200-byte incompressible payloads on cover_default.jpg
#   - 1280x960 flat_black, flat_white, and mid_gray covers
#   - 1280x960 4x4 black/white checkerboard (0 tested recompression tolerance
#     despite 8,000-byte theoretical luminance-block C3 capacity, and refused
#     during conceal -r before committing any image or KEY).
if python3 -c 'import PIL' >/dev/null 2>&1; then
    mkdir -p "$WORK/recomp"
    python3 - "$WORK/recomp" <<'PY'
import hashlib
import sys
from pathlib import Path
from PIL import Image

out = Path(sys.argv[1])
for trial in range(3):
    data = b"".join(
        hashlib.sha256(f"reddit-recomp-{trial}-{i}".encode()).digest()
        for i in range(100)
    )[:3200]
    (out / f"payload_{trial}.bin").write_bytes(data)

Image.new("RGB", (1280, 960), (0, 0, 0)).save(out / "flat_black.jpg", format="JPEG", quality=90)
Image.new("RGB", (1280, 960), (255, 255, 255)).save(out / "flat_white.jpg", format="JPEG", quality=90)
Image.new("RGB", (1280, 960), (128, 128, 128)).save(out / "mid_gray.jpg", format="JPEG", quality=90)

w, h, cell = 1280, 960, 4
row0 = (b"\x00\x00\x00" * cell + b"\xff\xff\xff" * cell) * (w // (2 * cell))
row1 = (b"\xff\xff\xff" * cell + b"\x00\x00\x00" * cell) * (w // (2 * cell))
rows = [row0 if ((y // cell) % 2 == 0) else row1 for y in range(h)]
Image.frombytes("RGB", (w, h), b"".join(rows)).save(
    out / "checker_4px.jpg", format="JPEG", quality=95, subsampling=0
)
PY

    reencode_and_recover() {
        local tag="$1" cover_path="$2" payload_path="$3"
        local dir="$WORK/recomp/$tag" embedded key recovered
        mkdir -p "$dir/recover"
        (
            cd "$dir"
            "$BIN" conceal -r "$cover_path" "$payload_path" > conceal.log 2>&1
        )
        embedded="$(extract_embedded_image "$dir/conceal.log")"
        key="$(extract_key "$dir/conceal.log")"
        if [[ -z "$embedded" || -z "$key" || ! -f "$dir/$embedded" ]]; then
            echo "Reddit recompression test ($tag): conceal -r failed" >&2
            cat "$dir/conceal.log" >&2
            exit 1
        fi
        python3 - "$dir/$embedded" "$dir/recover/reencoded.jpg" <<'PY'
import sys
from PIL import Image

with Image.open(sys.argv[1]) as im:
    im.load()
    if im.size != (1280, 960):
        raise SystemExit(f"unexpected cover dimensions: {im.size}")
    im.save(sys.argv[2], format="JPEG", quality=75, subsampling=2, progressive=False)
PY
        (
            cd "$dir/recover"
            printf '%s\n' "$key" | "$BIN" recover reencoded.jpg > recover.log 2>&1
        )
        recovered="$(extract_recovered_file "$dir/recover/recover.log")"
        if [[ -z "$recovered" || ! -f "$dir/recover/$recovered" ]]; then
            echo "Reddit recompression test ($tag): recovery after Pillow Q75/4:2:0 re-save failed" >&2
            cat "$dir/recover/recover.log" >&2
            exit 1
        fi
        cmp "$payload_path" "$dir/recover/$recovered"
    }

    for trial in 0 1 2; do
        reencode_and_recover "default_t${trial}" "$COVER" "$WORK/recomp/payload_${trial}.bin"
    done
    for solid in flat_black flat_white mid_gray; do
        mkdir -p "$WORK/recomp/capsize_${solid}"
        (
            cd "$WORK/recomp/capsize_${solid}"
            "$BIN" capsize -r "$WORK/recomp/${solid}.jpg" > capsize.log 2>&1
        )
        grep -Eq '^Theoretical C3 capacity limit for this cover image: +8000 bytes \(~7KiB\)\.$' "$WORK/recomp/capsize_${solid}/capsize.log"
        grep -Eq '^Tested Q75/4:2:0 recompression tolerance for this cover image: +8000 bytes \(~7KiB\)\.$' "$WORK/recomp/capsize_${solid}/capsize.log"
        reencode_and_recover "${solid}" "$WORK/recomp/${solid}.jpg" "$WORK/recomp/payload_0.bin"
    done

    mkdir -p "$WORK/recomp/checker_capsize" "$WORK/recomp/checker_conceal"
    (
        cd "$WORK/recomp/checker_capsize"
        "$BIN" capsize -r "$WORK/recomp/checker_4px.jpg" > capsize.log 2>&1
    )
    grep -Eq '^Theoretical C3 capacity limit for this cover image: +8000 bytes \(~7KiB\)\.$' "$WORK/recomp/checker_capsize/capsize.log"
    grep -Eq '^Tested Q75/4:2:0 recompression tolerance for this cover image: +0 bytes \(~0KiB\)\.$' "$WORK/recomp/checker_capsize/capsize.log"
    grep -Eq '^Conservative maximum stored payload capacity with a 20-byte filename: +0 bytes \(~0KiB\)\.$' "$WORK/recomp/checker_capsize/capsize.log"
    grep -Eq '^Recommended  maximum stored payload capacity with a 20-byte filename: +0 bytes \(~0KiB\)\.$' "$WORK/recomp/checker_capsize/capsize.log"
    assert_no_output_image "$WORK/recomp/checker_capsize"

    if (
        cd "$WORK/recomp/checker_conceal"
        "$BIN" conceal -r "$WORK/recomp/checker_4px.jpg" "$WORK/recomp/payload_0.bin" > conceal.log 2>&1
    ); then
        echo "Reddit conceal unexpectedly accepted a 4x4 checkerboard cover that fails Q75/4:2:0 recompression" >&2
        exit 1
    fi
    grep -Fq 'Data File Size Error:' "$WORK/recomp/checker_conceal/conceal.log"
    grep -Fq 'recompression tolerance' "$WORK/recomp/checker_conceal/conceal.log"
    if grep -Fq 'Recovery KEY:' "$WORK/recomp/checker_conceal/conceal.log"; then
        echo "Reddit conceal disclosed a KEY after failing Q75/4:2:0 recompression verification" >&2
        exit 1
    fi
    assert_no_output_image "$WORK/recomp/checker_conceal"
    PASS=$((PASS + 1))
else
    echo "[SKIP] Reddit Pillow Q75/4:2:0 pixel re-encode regressions (Python Pillow unavailable)"
fi

# Cover scan limit. Every mode refuses a cover with more scans than the
# carriers' decoders allow (MAX_INPUT_SCANS, 100) before the one decode jdvrif
# cannot interrupt, TurboJPEG's transform, which would allow 500. FF DA bytes
# inside a marker payload are not scans and must not count.
mkdir "$WORK/scan_limit"
python3 - "$COVER" "$WORK/scan_limit" <<'PY'
import pathlib, sys
cover = pathlib.Path(sys.argv[1]).read_bytes()
out = pathlib.Path(sys.argv[2])
assert cover[:2] == b'\xff\xd8' and cover[-2:] == b'\xff\xd9'
# The cover's own scans, then empty ones up to 101 in all. Only the count
# matters: the limit is checked before any scan is decoded.
own = 0
pos = 2
while pos + 4 <= len(cover):
    assert cover[pos] == 0xFF
    marker = cover[pos + 1]
    length = int.from_bytes(cover[pos + 2:pos + 4], 'big')
    if marker == 0xDA:
        own = 1
        break
    pos += 2 + length
assert own == 1, 'expected a cover with one scan header before its entropy data'
extra = b''.join(b'\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00' + b'\x00' for _ in range(100))
(out / 'scans_101.jpg').write_bytes(cover[:-2] + extra + b'\xff\xd9')
# 150 FF DA pairs in a comment: a naive byte count sees 151 scans.
comment = b'\xff\xda' * 150
com = b'\xff\xfe' + (len(comment) + 2).to_bytes(2, 'big') + comment
(out / 'ffda_comment.jpg').write_bytes(cover[:2] + com + cover[2:])
PY
cp "$PAYLOAD" "$WORK/scan_limit/payload.txt"
for mode in default -r -x; do
    args=(conceal)
    [[ "$mode" != default ]] && args+=("$mode")
    if (cd "$WORK/scan_limit" && "$BIN" "${args[@]}" scans_101.jpg payload.txt > "conceal_101$mode.log" 2>&1); then
        echo "conceal ($mode) accepted a 101-scan cover" >&2
        exit 1
    fi
    if ! grep -Fq "JPEG error: Progressive scan limit exceeded (maximum 100 scans)." "$WORK/scan_limit/conceal_101$mode.log"; then
        echo "conceal ($mode) refused a 101-scan cover without the scan-limit error:" >&2
        cat "$WORK/scan_limit/conceal_101$mode.log" >&2
        exit 1
    fi
done
for mode in default -r; do
    args=(conceal)
    [[ "$mode" != default ]] && args+=("$mode")
    if ! (cd "$WORK/scan_limit" && "$BIN" "${args[@]}" ffda_comment.jpg payload.txt > "conceal_com$mode.log" 2>&1); then
        echo "conceal ($mode) refused a cover whose comment holds FF DA bytes:" >&2
        cat "$WORK/scan_limit/conceal_com$mode.log" >&2
        exit 1
    fi
done
PASS=$((PASS + 1))

echo "Reddit conceal/recovery tests passed: $PASS"
