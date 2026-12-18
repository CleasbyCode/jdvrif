#!/bin/bash
# X-Twitter adaptive conceal-path format, carrier, and boundary tests.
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
Usage: tests/run_twitter_tests.sh [options]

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

need_cmd cmp
need_cmd find
need_cmd grep
need_cmd python3
need_cmd sed
need_cmd stat
need_cmd "${CXX:-g++}"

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
ALT_COVER="$TESTS/testdata/covers/cover_tables.jpg"
PAYLOAD="$TESTS/testdata/payloads/payload_text.txt"
LARGE_PAYLOAD="$TESTS/testdata/payloads/bsingle.bin"
if [[ ! -f "$COVER" || ! -f "$ALT_COVER" || ! -f "$PAYLOAD" || ! -f "$LARGE_PAYLOAD" ]]; then
    bash "$TESTS/create_testdata.sh" >/dev/null
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/jdvrif-twitter.XXXXXX")"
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
        echo "unexpected X-Twitter output image after failed conceal" >&2
        return 1
    fi
}

# The low-level carrier must round-trip arbitrary bytes under the same key and
# must not be locatable with another key. This validates the format primitive
# shared by the conceal and recovery routes.
"${CXX:-g++}" \
    -std=c++23 -O2 -DNDEBUG \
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
    -ljpeg -lsodium \
    -o "$WORK/test_twitter_carrier"
"$WORK/test_twitter_carrier" "$COVER" "$PAYLOAD"
PASS=$((PASS + 1))

# `capsize` must run the same source-quality carrier preparation as conceal -x,
# report both envelope and conservative compressed-data limits, and save no
# image. The Q65 fixture has a deliberately small but deterministic capacity.
mkdir "$WORK/capsize"
cp "$COVER" "$WORK/capsize/cover.jpg"
(
    cd "$WORK/capsize"
    "$BIN" capsize -x cover.jpg > capsize.log 2>&1
)
grep -Fq 'X-Twitter capacity check for conceal -x mode only.' "$WORK/capsize/capsize.log"
grep -Eq '^Cover Image: [0-9]+KiB, 1280x960, Progressive YCbCr 4:2:0, Source-derived Q65 quantization \(J-UNIWARD/STC\)\.$' "$WORK/capsize/capsize.log"
grep -Eq '^Theoretical J-UNIWARD/STC capacity limit for this cover image: +739 bytes \(~0KiB\)\.$' "$WORK/capsize/capsize.log"
grep -Eq '^Conservative maximum stored payload capacity with a 20-byte filename: +625 bytes \(~0KiB\)\.$' "$WORK/capsize/capsize.log"
grep -Eq '^Recommended  maximum stored payload capacity with a 20-byte filename: +0 bytes \(~0KiB\)\.$' "$WORK/capsize/capsize.log"
grep -Fq 'consume 95 to 114 bytes' "$WORK/capsize/capsize.log"
grep -Fq 'at least' "$WORK/capsize/capsize.log"
grep -Fq '1KiB below' "$WORK/capsize/capsize.log"
grep -Fq 'must remain within 5MiB.' "$WORK/capsize/capsize.log"
assert_no_output_image "$WORK/capsize"
PASS=$((PASS + 1))

# Successful CLI conceal and exact transport-format validation.
mkdir "$WORK/success"
cp "$COVER" "$WORK/success/cover.jpg"
cp "$PAYLOAD" "$WORK/success/payload.txt"
(
    cd "$WORK/success"
    "$BIN" conceal -x cover.jpg payload.txt > conceal.log 2>&1
)
OUTPUT_NAME="$(extract_embedded_image "$WORK/success/conceal.log")"
if [[ -z "$OUTPUT_NAME" || ! -f "$WORK/success/$OUTPUT_NAME" ]]; then
    echo "X-Twitter conceal did not report/create its output image" >&2
    exit 1
fi
grep -Fxq ' ✓ X-Twitter' "$WORK/success/conceal.log"
grep -Fxq ' ✓ Bluesky' "$WORK/success/conceal.log"
grep -Fq 'You must use the "create_bsky_post.py" script' "$WORK/success/conceal.log"
grep -Eq 'Recovery KEY: \[\*\*\*[1-9A-HJ-NP-Za-km-z]{4}(-[1-9A-HJ-NP-Za-km-z]{4}){5}\*\*\*\]' "$WORK/success/conceal.log"
if grep -Fq 'X-Twitter carrier:' "$WORK/success/conceal.log"; then
    echo "successful X-Twitter conceal unexpectedly displayed capacity diagnostics" >&2
    exit 1
fi

python3 - "$WORK/success/$OUTPUT_NAME" "$WORK/success/cover.jpg" <<'PY'
import sys
from pathlib import Path

data = Path(sys.argv[1]).read_bytes()
source_data = Path(sys.argv[2]).read_bytes()
jfif = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
if not data.startswith(jfif):
    raise SystemExit("X-Twitter output lacks the standard JFIF 1.01 header")
if len(data) > 5 * 1024 * 1024:
    raise SystemExit("X-Twitter output exceeds 5 MiB")

def parse_header(jpeg):
    tables = {}
    frame = None
    frame_marker = None
    apps = []
    comments = 0
    pos = 2
    while pos < len(jpeg):
        if jpeg[pos] != 0xFF:
            raise SystemExit(f"bad JPEG marker at {pos}")
        while pos < len(jpeg) and jpeg[pos] == 0xFF:
            pos += 1
        marker = jpeg[pos]
        pos += 1
        if marker in (0x01, 0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
            continue
        length = int.from_bytes(jpeg[pos:pos + 2], "big")
        end = pos + length
        if length < 2 or end > len(jpeg):
            raise SystemExit("invalid JPEG segment length")
        payload = jpeg[pos + 2:end]
        if 0xE0 <= marker <= 0xEF:
            apps.append(marker)
        elif marker == 0xFE:
            comments += 1
        elif marker == 0xDB:
            cursor = 0
            while cursor < len(payload):
                spec = payload[cursor]
                cursor += 1
                precision, table_id = spec >> 4, spec & 0x0F
                table_bytes = 64 if precision == 0 else 128
                if precision > 1 or cursor + table_bytes > len(payload):
                    raise SystemExit("unexpected X-Twitter DQT encoding")
                tables[table_id] = (precision, payload[cursor:cursor + table_bytes])
                cursor += table_bytes
        elif marker in range(0xC0, 0xD0) and marker not in (0xC4, 0xC8, 0xCC):
            frame_marker = marker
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
    return tables, frame, frame_marker, apps, comments

tables, frame, frame_marker, apps, comments = parse_header(data)
source_tables, source_frame, _, _, _ = parse_header(source_data)

if apps != [0xE0]:
    raise SystemExit(f"unexpected X-Twitter APP markers: {apps}")
if comments:
    raise SystemExit("X-Twitter output retained JPEG comments")
if frame_marker != 0xC2:
    raise SystemExit(f"X-Twitter output is not progressive SOF2 (ff{frame_marker:02x})")
if frame is None or [(entry[0], entry[1]) for entry in frame] != [
    (1, 0x22), (2, 0x11), (3, 0x11)
]:
    raise SystemExit(f"unexpected component/subsampling layout: {frame}")
if source_frame is None or len(source_frame) != 3:
    raise SystemExit("test source has an unexpected component layout")
for component in range(3):
    output_table = tables.get(frame[component][2])
    source_table = source_tables.get(source_frame[component][2])
    if output_table is None or output_table != source_table:
        raise SystemExit("X-Twitter output did not preserve source quantization tables")
PY
PASS=$((PASS + 1))

# Recover through the keyed progressive carrier, compact KDF envelope,
# authenticated secretstream decryptor, and streaming zlib inflater.
KEY="$(extract_key "$WORK/success/conceal.log")"
if [[ -z "$KEY" ]]; then
    echo "X-Twitter conceal did not report a recovery KEY" >&2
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
    echo "X-Twitter recovery did not report/create its decrypted output" >&2
    exit 1
fi
cmp "$PAYLOAD" "$WORK/recover/$RECOVERED_NAME"
grep -Fq 'Complete! Please check your file.' "$WORK/recover/recover.log"
PASS=$((PASS + 1))

# Compression is kept only when it actually shrinks the payload, whatever the
# file extension. This 630-byte fixture fits the carrier raw, while wrapping it
# in zlib would exceed the same carrier after encryption/envelope overhead, so
# it must be accepted (stored raw) under both an archive and a generic name.
for EXT in zip bin; do
    DIR="$WORK/raw_fallback_$EXT"
    mkdir "$DIR" "${DIR}_recover"
    cp "$COVER" "$DIR/cover.jpg"
    python3 - "$DIR/payload.$EXT" <<'PY'
import hashlib
import sys
import zlib
from pathlib import Path

payload = b"".join(hashlib.sha256(i.to_bytes(4, "big")).digest() for i in range(20))[:630]
if len(zlib.compress(payload, 6)) <= 634:
    raise SystemExit("raw-fallback fixture unexpectedly shrank enough to fit")
Path(sys.argv[1]).write_bytes(payload)
PY
    (
        cd "$DIR"
        "$BIN" conceal -x cover.jpg "payload.$EXT" > conceal.log 2>&1
    )
    RAW_OUTPUT="$(extract_embedded_image "$DIR/conceal.log")"
    RAW_KEY="$(extract_key "$DIR/conceal.log")"
    if [[ -z "$RAW_OUTPUT" || -z "$RAW_KEY" || ! -f "$DIR/$RAW_OUTPUT" ]]; then
        echo "X-Twitter did not store the incompressible .$EXT payload raw" >&2
        exit 1
    fi
    cp "$DIR/$RAW_OUTPUT" "${DIR}_recover/embedded.jpg"
    (
        cd "${DIR}_recover"
        printf '%s\n' "$RAW_KEY" | "$BIN" recover embedded.jpg > recover.log 2>&1
    )
    RAW_RECOVERED="$(extract_recovered_file "${DIR}_recover/recover.log")"
    if [[ -z "$RAW_RECOVERED" || ! -f "${DIR}_recover/$RAW_RECOVERED" ]]; then
        echo "X-Twitter did not recover the uncompressed .$EXT carrier payload" >&2
        exit 1
    fi
    cmp "$DIR/payload.$EXT" "${DIR}_recover/$RAW_RECOVERED"
done
PASS=$((PASS + 1))

# Carrier position/key failure must not create plaintext, and must remain
# indistinguishable from a normal non-jdvrif progressive JPEG.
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
    echo "X-Twitter recovery unexpectedly accepted a wrong KEY" >&2
    exit 1
fi
grep -Fq 'Invalid KEY, or this is not a valid jdvrif "file-embedded" image' "$WORK/wrong_key/recover.log"
if find "$WORK/wrong_key" -maxdepth 1 -type f -name 'payload*.txt' -print -quit | grep -q .; then
    echo "wrong-KEY X-Twitter recovery wrote plaintext" >&2
    exit 1
fi
PASS=$((PASS + 1))

# A fatal libjpeg error during coefficient decoding (after jpeg_read_header
# succeeds on Scan 0) must surface as a JPEG decoding error rather than falling
# through to the generic invalid-KEY message.
mkdir "$WORK/corrupt_scan"
python3 - "$WORK/success/$OUTPUT_NAME" "$WORK/corrupt_scan/corrupt.jpg" <<'PY'
import sys
from pathlib import Path

data = bytearray(Path(sys.argv[1]).read_bytes())
pos = 2
sos_seen = 0
second_sos = None
while pos + 1 < len(data):
    if data[pos] != 0xFF:
        pos += 1
        continue
    while pos + 1 < len(data) and data[pos + 1] == 0xFF:
        pos += 1
    marker = data[pos + 1]
    if marker in (0x00, 0x01) or 0xD0 <= marker <= 0xD7:
        pos += 2
        continue
    if marker == 0xD9:
        break
    length = int.from_bytes(data[pos + 2:pos + 4], "big")
    if marker == 0xDA:
        sos_seen += 1
        if sos_seen == 2:
            second_sos = pos
            break
    pos += 2 + length
if second_sos is None:
    raise SystemExit("second SOS marker not found")
ns = data[second_sos + 4]
data[second_sos + 5 + 2 * ns] = 50
data[second_sos + 6 + 2 * ns] = 10
Path(sys.argv[2]).write_bytes(data)
PY
if (
    cd "$WORK/corrupt_scan"
    printf '%s\n' "$KEY" | "$BIN" recover corrupt.jpg > recover.log 2>&1
); then
    echo "X-Twitter recovery unexpectedly succeeded on a corrupt progressive scan" >&2
    exit 1
fi
grep -Fq 'JPEG coefficient error:' "$WORK/corrupt_scan/recover.log"
if grep -Fq 'Invalid KEY' "$WORK/corrupt_scan/recover.log"; then
    echo "X-Twitter recovery misreported a fatal JPEG decoding failure as an invalid KEY:" >&2
    cat "$WORK/corrupt_scan/recover.log" >&2
    exit 1
fi
if find "$WORK/corrupt_scan" -maxdepth 1 -type f -name 'payload*.txt' -print -quit | grep -q .; then
    echo "corrupt-scan X-Twitter recovery wrote plaintext" >&2
    exit 1
fi
PASS=$((PASS + 1))

# A payload beyond the content-dependent capacity must fail before encryption
# and print the measured carrier diagnostics for the supplied filename.
mkdir "$WORK/capacity"
cp "$COVER" "$WORK/capacity/cover.jpg"
cp "$LARGE_PAYLOAD" "$WORK/capacity/large.bin"
if (cd "$WORK/capacity" && "$BIN" conceal -x cover.jpg large.bin > conceal.log 2>&1); then
    echo "oversized X-Twitter payload was unexpectedly accepted" >&2
    exit 1
fi
CAPACITY_COVER_BYTES="$(stat -c '%s' "$WORK/capacity/cover.jpg")"
CAPACITY_COVER_KIB="$((CAPACITY_COVER_BYTES / 1024))"
grep -Fq "Cover image: cover.jpg (${CAPACITY_COVER_KIB}KiB)." "$WORK/capacity/conceal.log"
grep -Fxq " ✓ 1280x960, Progressive YCbCr 4:2:0, Source-derived Q65 quantization, metadata removed." "$WORK/capacity/conceal.log"
grep -Eq '^Theoretical J-UNIWARD/STC capacity of this cover image: +739 bytes\.$' "$WORK/capacity/conceal.log"
grep -Eq '^Maximum stored payload size for this filename: +636 bytes \(~0KiB\)\.$' "$WORK/capacity/conceal.log"
grep -Fq 'Data File Size Error:' "$WORK/capacity/conceal.log"
# libdeflate stops at the budget. Rust's streaming compressor can finish
# this small input in one chunk and establish the exact uncompressed size.
if grep -Eq "^Stored payload size: +at least 637 bytes " "$WORK/capacity/conceal.log"; then
    grep -Fq "capacity (at least 637 bytes, against a maximum of 636 bytes for this filename)." "$WORK/capacity/conceal.log"
else
    grep -Eq '^Stored payload size: +62000 bytes \(stored uncompressed; compression did not reduce it\)\.$' "$WORK/capacity/conceal.log"
    grep -Fq "Stored payload of 62000 bytes exceeds this cover image's capacity by 61364 bytes." "$WORK/capacity/conceal.log"
fi
assert_no_output_image "$WORK/capacity"
PASS=$((PASS + 1))

# A second failure with a differently sized cover must report that source
# file's own binary-KiB size, rather than a cached or transcoded size.
mkdir "$WORK/capacity_alt_cover"
cp "$ALT_COVER" "$WORK/capacity_alt_cover/cover.jpg"
cp "$LARGE_PAYLOAD" "$WORK/capacity_alt_cover/large.bin"
if (cd "$WORK/capacity_alt_cover" && "$BIN" conceal -x cover.jpg large.bin > conceal.log 2>&1); then
    echo "oversized payload was unexpectedly accepted by alternate X-Twitter cover" >&2
    exit 1
fi
ALT_COVER_BYTES="$(stat -c '%s' "$WORK/capacity_alt_cover/cover.jpg")"
ALT_COVER_KIB="$((ALT_COVER_BYTES / 1024))"
if [[ "$ALT_COVER_KIB" == "$CAPACITY_COVER_KIB" ]]; then
    echo "X-Twitter cover-size fixtures do not exercise different displayed sizes" >&2
    exit 1
fi
grep -Fq "Cover image: cover.jpg (${ALT_COVER_KIB}KiB)." "$WORK/capacity_alt_cover/conceal.log"
grep -Fxq " ✓ 1600x1200, Progressive YCbCr 4:2:0, Source-derived Q71 quantization, metadata removed." "$WORK/capacity_alt_cover/conceal.log"
assert_no_output_image "$WORK/capacity_alt_cover"
PASS=$((PASS + 1))

# Cover and payload files each have an independent raw 5 MiB ceiling.
mkdir "$WORK/raw_payload"
cp "$COVER" "$WORK/raw_payload/cover.jpg"
cp "$PAYLOAD" "$WORK/raw_payload/payload.bin"
python3 - "$WORK/raw_payload/payload.bin" <<'PY'
import sys
with open(sys.argv[1], "r+b") as stream:
    stream.truncate(5 * 1024 * 1024 + 1)
PY
if (cd "$WORK/raw_payload" && "$BIN" conceal -x cover.jpg payload.bin > conceal.log 2>&1); then
    echo "over-5-MiB X-Twitter payload was unexpectedly accepted" >&2
    exit 1
fi
grep -Fq "Payload file exceeds X-Twitter's 5 MiB upload size limit" "$WORK/raw_payload/conceal.log"
assert_no_output_image "$WORK/raw_payload"
PASS=$((PASS + 1))

mkdir "$WORK/raw_cover"
cp "$COVER" "$WORK/raw_cover/cover.jpg"
cp "$PAYLOAD" "$WORK/raw_cover/payload.txt"
python3 - "$WORK/raw_cover/cover.jpg" <<'PY'
import sys
with open(sys.argv[1], "r+b") as stream:
    stream.truncate(5 * 1024 * 1024 + 1)
PY
if (cd "$WORK/raw_cover" && "$BIN" conceal -x cover.jpg payload.txt > conceal.log 2>&1); then
    echo "over-5-MiB X-Twitter cover was unexpectedly accepted" >&2
    exit 1
fi
grep -Fq "Cover image exceeds X-Twitter's 5 MiB upload size limit" "$WORK/raw_cover/conceal.log"
assert_no_output_image "$WORK/raw_cover"
PASS=$((PASS + 1))

# The 4096-pixel dimension check runs from the JPEG header before transcoding.
mkdir "$WORK/dimensions"
cp "$COVER" "$WORK/dimensions/cover.jpg"
cp "$PAYLOAD" "$WORK/dimensions/payload.txt"
python3 - "$WORK/dimensions/cover.jpg" <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])
data = bytearray(path.read_bytes())
pos = 2
while pos < len(data):
    if data[pos] != 0xFF:
        raise SystemExit("invalid JPEG while locating SOF")
    while pos < len(data) and data[pos] == 0xFF:
        pos += 1
    marker = data[pos]
    pos += 1
    if marker in (0x01, 0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
        continue
    length = int.from_bytes(data[pos:pos + 2], "big")
    if marker in range(0xC0, 0xD0) and marker not in (0xC4, 0xC8, 0xCC):
        data[pos + 5:pos + 7] = (4097).to_bytes(2, "big")
        path.write_bytes(data)
        break
    pos += length
else:
    raise SystemExit("SOF marker not found")
PY
if (cd "$WORK/dimensions" && "$BIN" conceal -x cover.jpg payload.txt > conceal.log 2>&1); then
    echo "over-4096-pixel X-Twitter cover was unexpectedly accepted" >&2
    exit 1
fi
grep -Fq "dimensions exceed X-Twitter's 4096x4096-pixel limit" "$WORK/dimensions/conceal.log"
assert_no_output_image "$WORK/dimensions"
PASS=$((PASS + 1))

# Quantization tables on the coefficient fast path. A 4:2:0 cover at Q97 or
# below becomes the carrier with its own tables, so jdvrif refuses one that
# would make a non-conformant carrier: a zero entry (T.81 B.2.4.1 requires
# Qk >= 1; costs scaled by it also collapse to zero), or a luminance or
# chrominance table redefined after the scans began: the carrier would pair
# the new table with coefficients quantized by the old one.
mkdir "$WORK/quant_tables"
python3 - "$COVER" "$WORK/quant_tables" <<'PY'
import pathlib, sys
cover = bytearray(pathlib.Path(sys.argv[1]).read_bytes())
out = pathlib.Path(sys.argv[2])
pos, luma, sof, sos = 2, None, None, None
while sos is None:
    assert cover[pos] == 0xFF
    marker, length = cover[pos + 1], int.from_bytes(cover[pos + 2:pos + 4], 'big')
    if marker == 0xDB:
        q = pos + 4
        while q < pos + 2 + length:
            precision, slot = cover[q] >> 4, cover[q] & 15
            if slot == 0:
                luma = q
            q += 1 + 64 * (2 if precision else 1)
    if marker == 0xC0:
        sof = pos
    if marker == 0xDA:
        sos = pos
    pos += 2 + length
assert luma is not None and cover[luma] >> 4 == 0, 'expected an 8-bit luminance table'
assert sof is not None and cover[sof + 9] == 3, 'expected a baseline 3-component cover'
zeroed = bytearray(cover)
zeroed[luma + 1 + 63] = 0  # the last zigzag entry
(out / 'zero_entry.jpg').write_bytes(zeroed)
assert cover[-2:] == b'\xff\xd9'
def dqt(slot, values):
    return b'\xff\xdb' + (67).to_bytes(2, 'big') + bytes([slot]) + bytes(values)
bumped = [min(255, v + 1) for v in cover[luma + 1:luma + 65]]
(out / 'redefined.jpg').write_bytes(bytes(cover[:-2]) + dqt(0, bumped) + b'\xff\xd9')
# The test covers share one table across components. Give Cb and Cr a slot-1
# copy of it (the same values, so the same coefficients), then redefine only
# slot 1 after the scans: luminance alone cannot catch that.
split = bytearray(cover)
for component in (1, 2):
    split[sof + 10 + 3 * component + 2] = 1
split[sof:sof] = dqt(1, cover[luma + 1:luma + 65])
(out / 'split_tables.jpg').write_bytes(split)
(out / 'redefined_chroma.jpg').write_bytes(bytes(split[:-2]) + dqt(1, bumped) + b'\xff\xd9')
PY
cp "$PAYLOAD" "$WORK/quant_tables/payload.txt"
for case in zero_entry:"has a zero entry" redefined:"redefines a quantization table" \
            redefined_chroma:"redefines a quantization table"; do
    name="${case%%:*}"
    if (cd "$WORK/quant_tables" && "$BIN" conceal -x "$name.jpg" payload.txt > "$name.log" 2>&1); then
        echo "X-Twitter conceal accepted the $name cover" >&2
        exit 1
    fi
    if ! grep -Fq "${case#*:}" "$WORK/quant_tables/$name.log"; then
        echo "X-Twitter conceal refused the $name cover without the expected error:" >&2
        cat "$WORK/quant_tables/$name.log" >&2
        exit 1
    fi
done
assert_no_output_image "$WORK/quant_tables"
# Control: the split-table cover itself is accepted.
mkdir "$WORK/quant_tables/split"
mv "$WORK/quant_tables/split_tables.jpg" "$WORK/quant_tables/split/"
cp "$PAYLOAD" "$WORK/quant_tables/split/payload.txt"
if ! (cd "$WORK/quant_tables/split" && "$BIN" conceal -x split_tables.jpg payload.txt > conceal.log 2>&1); then
    echo "X-Twitter conceal refused a cover with a separate chrominance table:" >&2
    cat "$WORK/quant_tables/split/conceal.log" >&2
    exit 1
fi

# Valid multi-scan JPEG whose chrominance DQT is placed immediately before the
# first chrominance scan: RGB pixels match the original, capsize -x reports the
# same capacity, conceal -x + recover round-trips, and redefining that late
# chrominance table after first use is refused.
mkdir -p "$WORK/quant_tables/late_dqt/conceal" "$WORK/quant_tables/late_dqt/recover"
cat <<'CPP' > "$WORK/quant_tables/late_dqt/make_late_dqt.cpp"
#include <array>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>
#include <jpeglib.h>

static std::vector<unsigned char> decodeRgb(const std::vector<unsigned char>& jpg) {
    jpeg_decompress_struct d{};
    jpeg_error_mgr e{};
    d.err = jpeg_std_error(&e);
    jpeg_create_decompress(&d);
    jpeg_mem_src(&d, jpg.data(), static_cast<unsigned long>(jpg.size()));
    jpeg_read_header(&d, TRUE);
    d.out_color_space = JCS_RGB;
    d.dct_method = JDCT_ISLOW;
    jpeg_start_decompress(&d);
    std::vector<unsigned char> rgb(static_cast<std::size_t>(d.output_width) * d.output_height * 3U);
    while (d.output_scanline < d.output_height) {
        JSAMPROW row = rgb.data() + static_cast<std::size_t>(d.output_scanline) * d.output_width * 3U;
        jpeg_read_scanlines(&d, &row, 1);
    }
    jpeg_finish_decompress(&d);
    jpeg_destroy_decompress(&d);
    return rgb;
}

static void writeFile(const std::string& path, const std::vector<unsigned char>& data) {
    std::ofstream out(path, std::ios::binary);
    out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    if (!out) throw std::runtime_error("failed to write " + path);
}

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    const std::string dir = argv[1];
    jpeg_compress_struct c{};
    jpeg_error_mgr e{};
    c.err = jpeg_std_error(&e);
    jpeg_create_compress(&c);
    unsigned char* buf = nullptr;
    unsigned long sz = 0;
    jpeg_mem_dest(&c, &buf, &sz);
    c.image_width = 512;
    c.image_height = 512;
    c.input_components = 3;
    c.in_color_space = JCS_RGB;
    jpeg_set_defaults(&c);
    jpeg_set_quality(&c, 75, TRUE);
    std::array<jpeg_scan_info, 5> scans{};
    scans[0].comps_in_scan = 1; scans[0].component_index[0] = 0; scans[0].Ss = 0; scans[0].Se = 0;
    scans[1].comps_in_scan = 1; scans[1].component_index[0] = 0; scans[1].Ss = 1; scans[1].Se = 63;
    scans[2].comps_in_scan = 2; scans[2].component_index[0] = 1; scans[2].component_index[1] = 2;
    scans[2].Ss = 0; scans[2].Se = 0;
    scans[3].comps_in_scan = 1; scans[3].component_index[0] = 1; scans[3].Ss = 1; scans[3].Se = 63;
    scans[4].comps_in_scan = 1; scans[4].component_index[0] = 2; scans[4].Ss = 1; scans[4].Se = 63;
    c.scan_info = scans.data();
    c.num_scans = static_cast<int>(scans.size());
    jpeg_start_compress(&c, TRUE);
    std::vector<JSAMPLE> row(512U * 3U);
    std::uint32_t seed = 42U;
    while (c.next_scanline < c.image_height) {
        for (JSAMPLE& sample : row) {
            seed = seed * 1664525U + 1013904223U;
            sample = static_cast<JSAMPLE>(seed >> 24U);
        }
        JSAMPROW p = row.data();
        jpeg_write_scanlines(&c, &p, 1);
    }
    jpeg_finish_compress(&c);
    std::vector<unsigned char> orig(buf, buf + sz);
    std::free(buf);
    jpeg_destroy_compress(&c);

    std::size_t pos = 2, dqt1_s = 0, dqt1_e = 0;
    std::vector<std::size_t> sos;
    while (pos + 1 < orig.size()) {
        if (orig[pos] != 0xFF) { ++pos; continue; }
        while (pos + 1 < orig.size() && orig[pos + 1] == 0xFF) ++pos;
        const unsigned char m = orig[pos + 1];
        if (m == 0x00 || m == 0x01 || (m >= 0xD0 && m <= 0xD7)) { pos += 2; continue; }
        if (m == 0xD9) break;
        const std::size_t len = (static_cast<std::size_t>(orig[pos + 2]) << 8U) | orig[pos + 3];
        if (m == 0xDB && (orig[pos + 4] & 0x0FU) == 1U) { dqt1_s = pos; dqt1_e = pos + 2 + len; }
        else if (m == 0xDA) { sos.push_back(pos); }
        pos += 2 + len;
    }
    if (dqt1_e <= dqt1_s || sos.size() != 5U) return 3;

    std::vector<unsigned char> moved;
    moved.insert(moved.end(), orig.begin(), orig.begin() + static_cast<std::ptrdiff_t>(dqt1_s));
    moved.insert(moved.end(), orig.begin() + static_cast<std::ptrdiff_t>(dqt1_e),
                 orig.begin() + static_cast<std::ptrdiff_t>(sos[2]));
    moved.insert(moved.end(), orig.begin() + static_cast<std::ptrdiff_t>(dqt1_s),
                 orig.begin() + static_cast<std::ptrdiff_t>(dqt1_e));
    moved.insert(moved.end(), orig.begin() + static_cast<std::ptrdiff_t>(sos[2]), orig.end());

    if (decodeRgb(orig) != decodeRgb(moved)) return 4;

    std::vector<unsigned char> redefined = moved;
    std::vector<unsigned char> alt_dqt{0xFF, 0xDB, 0x00, 0x43, 0x01};
    alt_dqt.insert(alt_dqt.end(), DCTSIZE2, static_cast<unsigned char>(2));
    redefined.insert(redefined.begin() + static_cast<std::ptrdiff_t>(sos[3]),
                     alt_dqt.begin(), alt_dqt.end());

    writeFile(dir + "/multiscan_orig.jpg", orig);
    writeFile(dir + "/late_chroma_dqt.jpg", moved);
    writeFile(dir + "/late_chroma_redefined.jpg", redefined);
    return 0;
}
CPP
"${CXX:-g++}" -std=c++23 -O2 "$WORK/quant_tables/late_dqt/make_late_dqt.cpp" -ljpeg \
    -o "$WORK/quant_tables/late_dqt/make_late_dqt"
"$WORK/quant_tables/late_dqt/make_late_dqt" "$WORK/quant_tables/late_dqt"
(
    cd "$WORK/quant_tables/late_dqt"
    "$BIN" capsize -x multiscan_orig.jpg > capsize_orig.log 2>&1
    "$BIN" capsize -x late_chroma_dqt.jpg > capsize_moved.log 2>&1
)
cmp "$WORK/quant_tables/late_dqt/capsize_orig.log" "$WORK/quant_tables/late_dqt/capsize_moved.log"
if (
    cd "$WORK/quant_tables/late_dqt"
    "$BIN" capsize -x late_chroma_redefined.jpg > capsize_redef.log 2>&1
); then
    echo "X-Twitter capsize accepted a late chroma DQT redefined after use" >&2
    exit 1
fi
grep -Fq "redefines a quantization table" "$WORK/quant_tables/late_dqt/capsize_redef.log"

cp "$WORK/quant_tables/late_dqt/late_chroma_dqt.jpg" "$WORK/quant_tables/late_dqt/conceal/cover.jpg"
cp "$PAYLOAD" "$WORK/quant_tables/late_dqt/conceal/payload.txt"
(
    cd "$WORK/quant_tables/late_dqt/conceal"
    "$BIN" conceal -x cover.jpg payload.txt > conceal.log 2>&1
)
LATE_OUT="$(extract_embedded_image "$WORK/quant_tables/late_dqt/conceal/conceal.log")"
LATE_KEY="$(extract_key "$WORK/quant_tables/late_dqt/conceal/conceal.log")"
if [[ -z "$LATE_OUT" || -z "$LATE_KEY" || ! -f "$WORK/quant_tables/late_dqt/conceal/$LATE_OUT" ]]; then
    echo "X-Twitter conceal failed on multi-scan cover with late chroma DQT" >&2
    cat "$WORK/quant_tables/late_dqt/conceal/conceal.log" >&2
    exit 1
fi
cp "$WORK/quant_tables/late_dqt/conceal/$LATE_OUT" "$WORK/quant_tables/late_dqt/recover/embedded.jpg"
(
    cd "$WORK/quant_tables/late_dqt/recover"
    printf '%s\n' "$LATE_KEY" | "$BIN" recover embedded.jpg > recover.log 2>&1
)
LATE_RECOVERED="$(extract_recovered_file "$WORK/quant_tables/late_dqt/recover/recover.log")"
if [[ -z "$LATE_RECOVERED" || ! -f "$WORK/quant_tables/late_dqt/recover/$LATE_RECOVERED" ]]; then
    echo "X-Twitter recover failed on late chroma DQT carrier" >&2
    cat "$WORK/quant_tables/late_dqt/recover/recover.log" >&2
    exit 1
fi
cmp "$PAYLOAD" "$WORK/quant_tables/late_dqt/recover/$LATE_RECOVERED"

# A 4:4:4 cover on the pixel-transcode fallback with 16-bit DQT entries above
# 32,767 (40,000 and 32,768) must preserve them verbatim instead of clamping to
# 32,767 or crashing libjpeg-turbo's integer forward quantizer.
mkdir -p "$WORK/quant_tables/q16_444/conceal" "$WORK/quant_tables/q16_444/recover"
cat <<'CPP' > "$WORK/quant_tables/q16_444/make_q16_444.cpp"
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <vector>
#include <jpeglib.h>

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    jpeg_compress_struct c{};
    jpeg_error_mgr e{};
    c.err = jpeg_std_error(&e);
    jpeg_create_compress(&c);
    unsigned char* buf = nullptr;
    unsigned long sz = 0;
    jpeg_mem_dest(&c, &buf, &sz);
    c.image_width = 512;
    c.image_height = 512;
    c.input_components = 3;
    c.in_color_space = JCS_RGB;
    jpeg_set_defaults(&c);
    c.comp_info[0].h_samp_factor = 1;
    c.comp_info[0].v_samp_factor = 1;
    jpeg_set_quality(&c, 75, TRUE);
    c.quant_tbl_ptrs[1]->quantval[62] = 32768U;
    c.quant_tbl_ptrs[1]->quantval[63] = 40000U;
    c.quant_tbl_ptrs[1]->sent_table = FALSE;
    c.dct_method = JDCT_FLOAT;
    c.optimize_coding = TRUE;
    jpeg_start_compress(&c, TRUE);
    std::vector<JSAMPLE> row(512U * 3U);
    std::uint32_t seed = 99U;
    while (c.next_scanline < c.image_height) {
        for (JSAMPLE& sample : row) {
            seed = seed * 1664525U + 1013904223U;
            sample = static_cast<JSAMPLE>(seed >> 24U);
        }
        JSAMPROW p = row.data();
        jpeg_write_scanlines(&c, &p, 1);
    }
    jpeg_finish_compress(&c);
    std::ofstream out(argv[1], std::ios::binary);
    out.write(reinterpret_cast<const char*>(buf), static_cast<std::streamsize>(sz));
    std::free(buf);
    jpeg_destroy_compress(&c);
    return out ? 0 : 1;
}
CPP
"${CXX:-g++}" -std=c++23 -O2 "$WORK/quant_tables/q16_444/make_q16_444.cpp" -ljpeg \
    -o "$WORK/quant_tables/q16_444/make_q16_444"
"$WORK/quant_tables/q16_444/make_q16_444" "$WORK/quant_tables/q16_444/conceal/cover.jpg"
cp "$PAYLOAD" "$WORK/quant_tables/q16_444/conceal/payload.txt"
(
    cd "$WORK/quant_tables/q16_444/conceal"
    "$BIN" conceal -x cover.jpg payload.txt > conceal.log 2>&1
)
Q16_OUT="$(extract_embedded_image "$WORK/quant_tables/q16_444/conceal/conceal.log")"
Q16_KEY="$(extract_key "$WORK/quant_tables/q16_444/conceal/conceal.log")"
if [[ -z "$Q16_OUT" || -z "$Q16_KEY" || ! -f "$WORK/quant_tables/q16_444/conceal/$Q16_OUT" ]]; then
    echo "X-Twitter conceal failed on 4:4:4 16-bit DQT (>32767) cover" >&2
    cat "$WORK/quant_tables/q16_444/conceal/conceal.log" >&2
    exit 1
fi
python3 - "$WORK/quant_tables/q16_444/conceal/$Q16_OUT" <<'PY'
import sys
from pathlib import Path

data = Path(sys.argv[1]).read_bytes()
pos = 2
tables = {}
while pos + 1 < len(data):
    assert data[pos] == 0xFF
    while pos + 1 < len(data) and data[pos + 1] == 0xFF:
        pos += 1
    marker = data[pos + 1]
    pos += 2
    if marker == 0xDA or marker == 0xD9:
        break
    if marker in (0x01, 0xD8) or 0xD0 <= marker <= 0xD7:
        continue
    length = int.from_bytes(data[pos:pos + 2], "big")
    payload = data[pos + 2:pos + length]
    pos += length
    if marker == 0xDB:
        cur = 0
        while cur < len(payload):
            spec = payload[cur]
            cur += 1
            prec, slot = spec >> 4, spec & 0x0F
            if prec == 0:
                vals = list(payload[cur:cur + 64])
                cur += 64
            else:
                vals = [int.from_bytes(payload[cur + 2 * i:cur + 2 * i + 2], "big") for i in range(64)]
                cur += 128
            tables[slot] = (prec, vals)
if 1 not in tables or tables[1][0] != 1 or 40000 not in tables[1][1] or 32768 not in tables[1][1]:
    raise SystemExit(f"4:4:4 fallback did not preserve 40000 and 32768 in chroma DQT: {tables.get(1)}")
PY
cp "$WORK/quant_tables/q16_444/conceal/$Q16_OUT" "$WORK/quant_tables/q16_444/recover/embedded.jpg"
(
    cd "$WORK/quant_tables/q16_444/recover"
    printf '%s\n' "$Q16_KEY" | "$BIN" recover embedded.jpg > recover.log 2>&1
)
Q16_RECOVERED="$(extract_recovered_file "$WORK/quant_tables/q16_444/recover/recover.log")"
if [[ -z "$Q16_RECOVERED" || ! -f "$WORK/quant_tables/q16_444/recover/$Q16_RECOVERED" ]]; then
    echo "X-Twitter recover failed on 4:4:4 16-bit DQT carrier" >&2
    cat "$WORK/quant_tables/q16_444/recover/recover.log" >&2
    exit 1
fi
cmp "$PAYLOAD" "$WORK/quant_tables/q16_444/recover/$Q16_RECOVERED"
PASS=$((PASS + 1))

echo "X-Twitter adaptive conceal tests passed: $PASS"
