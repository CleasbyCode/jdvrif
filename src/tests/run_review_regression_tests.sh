#!/usr/bin/env bash
set -euo pipefail

SRCDIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
BIN="$SRCDIR/jdvrif"
CXX="${CXX:-g++}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --bin)
            [[ $# -ge 2 ]] || { echo "Missing argument for --bin" >&2; exit 2; }
            BIN="$2"
            shift 2
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [[ ! -x "$BIN" ]]; then
    echo "Binary not executable: $BIN" >&2
    exit 1
fi
BIN="$(cd -- "$(dirname -- "$BIN")" && pwd -P)/$(basename -- "$BIN")"

TMPDIR="$(mktemp -d)"
trap 'rm -rf -- "$TMPDIR"' EXIT

UNIT_SOURCES=(
    "$SRCDIR/tests/review_regression_unit.cpp"
    "$SRCDIR/file_utils.cpp"
    "$SRCDIR/compression.cpp"
    "$SRCDIR/conceal_helpers.cpp"
    "$SRCDIR/encryption_stream.cpp"
    "$SRCDIR/key_codec.cpp"
    "$SRCDIR/jpeg_utils.cpp"
    "$SRCDIR/segmentation.cpp"
    "$SRCDIR/carrier_common.cpp"
    "$SRCDIR/reddit_steg.cpp"
    "$SRCDIR/twitter_jpeg_codec.cpp"
    "$SRCDIR/twitter_juniward.cpp"
    "$SRCDIR/twitter_stc.cpp"
    "$SRCDIR/twitter_steg.cpp"
    "$SRCDIR/signal_utils.cpp"
    "$SRCDIR/binary_io.cpp"
)
COMMON_FLAGS=(
    -std=c++23
    -I"$SRCDIR"
    -Wall
    -Wextra
    -Wpedantic
    -Wshadow
    -Wconversion
    -Werror
)
LIBS=(-Wl,--wrap=linkat,--wrap=renameat2,--wrap=link -lturbojpeg -ljpeg -ldeflate -lz -lsodium -pthread)

echo "==> Building & running whitebox unit tests (release -O2)..."
"$CXX" "${COMMON_FLAGS[@]}" -O2 "${UNIT_SOURCES[@]}" -o "$TMPDIR/unit_release" "${LIBS[@]}"
"$TMPDIR/unit_release"

echo "==> Building & running whitebox unit tests (ASan + UBSan)..."
"$CXX" "${COMMON_FLAGS[@]}" -O1 -g -fno-omit-frame-pointer \
    -fsanitize=address,undefined -fno-sanitize-recover=all -D_GLIBCXX_ASSERTIONS \
    "${UNIT_SOURCES[@]}" -o "$TMPDIR/unit_sanitize" "${LIBS[@]}"
"$TMPDIR/unit_sanitize"

echo "==> Building & running jpeg_codec_common exception-cleanup test (release -O2)..."
cat >"$TMPDIR/test_jpeg_oom_cleanup.cpp" <<'CPP'
#include "jpeg_codec_common.h"
#include "signal_utils.h"

#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <memory>
#include <new>
#include <stdexcept>
#include <vector>

namespace {
bool g_fail_next_alloc = false;
}

__attribute__((noinline)) void* operator new(std::size_t size) {
    if (g_fail_next_alloc) {
        g_fail_next_alloc = false;
        throw std::bad_alloc();
    }
    if (void* block = std::malloc(size == 0 ? 1 : size)) return block;
    throw std::bad_alloc();
}
__attribute__((noinline)) void operator delete(void* block) noexcept { std::free(block); }
__attribute__((noinline)) void operator delete(void* block, std::size_t) noexcept { std::free(block); }

namespace {

void require(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "FAIL: " << msg << "\n";
        std::exit(1);
    }
}

void runOomTest(bool fail_on_grow) {
    auto error = std::make_unique<jpeg_codec::ErrorManager>();
    auto state = std::make_unique<jpeg_codec::CodecState>();
    auto row = std::make_unique<std::vector<JSAMPLE>>(512U * 3U);
    auto seed = std::make_unique<std::uint32_t>(0x12345678U);
    jpeg_codec::install(*error);

    bool caught = false;
    try {
        if (setjmp(error->jump) != 0) {
            jpeg_codec::throwAfterLongjmp(*error, *state, "enc: ");
        }
        state->openDestination(*error);
        state->destination.image_width = 512;
        state->destination.image_height = 512;
        state->destination.input_components = 3;
        state->destination.in_color_space = JCS_RGB;
        jpeg_set_defaults(&state->destination);
        jpeg_set_quality(&state->destination, 95, TRUE);

        if (!fail_on_grow) {
            g_fail_next_alloc = true;
        }
        jpeg_start_compress(&state->destination, TRUE);

        if (fail_on_grow) {
            // Buffer starts at 64 KiB; writing noisy 512x512 Q95 rows triggers growOutput.
            g_fail_next_alloc = true;
            while (state->destination.next_scanline < state->destination.image_height) {
                for (JSAMPLE& sample : *row) {
                    *seed = (*seed) * 1664525U + 1013904223U;
                    sample = static_cast<JSAMPLE>((*seed) >> 24);
                }
                JSAMPROW ptr = row->data();
                jpeg_write_scanlines(&state->destination, &ptr, 1);
            }
            jpeg_finish_compress(&state->destination);
        }
    } catch (const std::runtime_error&) {
        caught = true;
    }
    g_fail_next_alloc = false;

    require(caught, fail_on_grow ? "growOutput OOM did not throw" : "initOutput OOM did not throw");
    require(std::current_exception() == nullptr,
            fail_on_grow ? "growOutput OOM left stale std::current_exception()" : "initOutput OOM left stale std::current_exception()");
    require(std::uncaught_exceptions() == 0,
            fail_on_grow ? "growOutput OOM left uncaught_exceptions != 0" : "initOutput OOM left uncaught_exceptions != 0");
}

} // namespace

int main() {
    runOomTest(false);
    runOomTest(true);
    std::cout << "  [2.7 unit] jpeg_codec_common initOutput/growOutput OOM leaves clean exception state\n";
    return 0;
}
CPP
"$CXX" "${COMMON_FLAGS[@]}" -O2 "$TMPDIR/test_jpeg_oom_cleanup.cpp" "$SRCDIR/signal_utils.cpp" -ljpeg -o "$TMPDIR/test_jpeg_oom_cleanup"
"$TMPDIR/test_jpeg_oom_cleanup"

cat >"$TMPDIR/make_multiscan.cpp" <<'CPP'
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

extern "C" {
#include <jpeglib.h>
}

namespace {

using Byte = std::uint8_t;
using Bytes = std::vector<Byte>;

Bytes readFile(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("open read failed: " + path);
    return Bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void writeFile(const std::string& path, const Bytes& data) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("open write failed: " + path);
    out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    if (!out) throw std::runtime_error("write failed: " + path);
}

Bytes repackScans(const Bytes& input, const std::vector<jpeg_scan_info>& scans, std::array<int, 3> slots) {
    jpeg_decompress_struct src{};
    jpeg_error_mgr serr{};
    src.err = jpeg_std_error(&serr);
    jpeg_create_decompress(&src);
    jpeg_mem_src(&src, const_cast<unsigned char*>(input.data()), static_cast<unsigned long>(input.size()));
    jpeg_read_header(&src, TRUE);
    jvirt_barray_ptr* arrays = jpeg_read_coefficients(&src);

    jpeg_compress_struct dst{};
    jpeg_error_mgr derr{};
    dst.err = jpeg_std_error(&derr);
    jpeg_create_compress(&dst);
    unsigned char* out_buf = nullptr;
    unsigned long out_sz = 0;
    jpeg_mem_dest(&dst, &out_buf, &out_sz);
    jpeg_copy_critical_parameters(&src, &dst);

    std::array<std::array<UINT16, DCTSIZE2>, 3> saved{};
    for (int c = 0; c < 3; ++c) {
        const JQUANT_TBL* qt = src.comp_info[c].quant_table != nullptr
            ? src.comp_info[c].quant_table
            : src.quant_tbl_ptrs[src.comp_info[c].quant_tbl_no];
        std::copy_n(qt->quantval, DCTSIZE2, saved[static_cast<std::size_t>(c)].begin());
    }
    for (int s = 0; s < NUM_QUANT_TBLS; ++s) dst.quant_tbl_ptrs[s] = nullptr;
    for (int c = 0; c < 3; ++c) {
        const int s = slots[static_cast<std::size_t>(c)];
        if (dst.quant_tbl_ptrs[s] == nullptr) {
            dst.quant_tbl_ptrs[s] = jpeg_alloc_quant_table(reinterpret_cast<j_common_ptr>(&dst));
        }
        std::copy_n(saved[static_cast<std::size_t>(c)].data(), DCTSIZE2, dst.quant_tbl_ptrs[s]->quantval);
        dst.quant_tbl_ptrs[s]->sent_table = FALSE;
        dst.comp_info[c].quant_tbl_no = s;
    }
    dst.scan_info = scans.data();
    dst.num_scans = static_cast<int>(scans.size());
    dst.write_JFIF_header = FALSE;
    dst.write_Adobe_marker = FALSE;
    dst.optimize_coding = FALSE;
    jpeg_write_coefficients(&dst, arrays);
    jpeg_finish_compress(&dst);
    jpeg_finish_decompress(&src);
    Bytes out(out_buf, out_buf + out_sz);
    std::free(out_buf);
    jpeg_destroy_compress(&dst);
    jpeg_destroy_decompress(&src);
    return out;
}

struct MoveRule {
    Byte slot;
    std::size_t target_scan;
    bool mutate_dc;
};

Bytes rewriteDqts(const Bytes& jpg, const std::vector<MoveRule>& rules, std::optional<std::size_t> trunc_scan) {
    struct Ins { std::size_t scan; Bytes seg; };
    std::vector<Ins> ins;
    Bytes out{0xFF, 0xD8};
    std::size_t pos = 2, scan_idx = 0;
    while (pos + 1 < jpg.size()) {
        std::size_t p = pos;
        while (p < jpg.size() && jpg[p] == 0xFF) ++p;
        const Byte m = jpg[p++];
        if (m == 0xD9) { out.push_back(0xFF); out.push_back(0xD9); break; }
        if (m == 0x01 || (m >= 0xD0 && m <= 0xD7)) {
            out.insert(out.end(), jpg.begin() + static_cast<std::ptrdiff_t>(pos), jpg.begin() + static_cast<std::ptrdiff_t>(p));
            pos = p; continue;
        }
        const std::size_t len = (static_cast<std::size_t>(jpg[p]) << 8U) | jpg[p + 1];
        const std::size_t end = p + len;
        if (m == 0xDB && scan_idx == 0) {
            std::size_t cur = p + 2;
            while (cur < end) {
                const Byte spec = jpg[cur++];
                const Byte slot = static_cast<Byte>(spec & 0x0FU);
                Bytes seg{0xFF, 0xDB, 0x00, 0x43, spec};
                seg.insert(seg.end(), jpg.begin() + static_cast<std::ptrdiff_t>(cur), jpg.begin() + static_cast<std::ptrdiff_t>(cur + 64));
                cur += 64;
                const MoveRule* hit = nullptr;
                for (const auto& r : rules) if (r.slot == slot) { hit = &r; break; }
                if (hit == nullptr) {
                    out.insert(out.end(), seg.begin(), seg.end());
                } else {
                    if (hit->mutate_dc) seg[5] = static_cast<Byte>(seg[5] == 255 ? 254 : seg[5] + 1);
                    ins.push_back(Ins{hit->target_scan, std::move(seg)});
                }
            }
            pos = end;
        } else if (m == 0xDA) {
            if (trunc_scan.has_value() && scan_idx == *trunc_scan) {
                out.push_back(0xFF); out.push_back(0xD9); break;
            }
            for (const auto& x : ins) if (x.scan == scan_idx) out.insert(out.end(), x.seg.begin(), x.seg.end());
            ++scan_idx;
            std::size_t s = end;
            while (s < jpg.size()) {
                if (jpg[s] != 0xFF) { ++s; continue; }
                std::size_t ff = s;
                while (ff + 1 < jpg.size() && jpg[ff + 1] == 0xFF) ++ff;
                if (ff + 1 >= jpg.size()) { s = jpg.size(); break; }
                const Byte nx = jpg[ff + 1];
                if (nx == 0x00 || (nx >= 0xD0 && nx <= 0xD7)) { s = ff + 2; continue; }
                s = ff; break;
            }
            out.insert(out.end(), jpg.begin() + static_cast<std::ptrdiff_t>(pos), jpg.begin() + static_cast<std::ptrdiff_t>(s));
            pos = s;
        } else {
            out.insert(out.end(), jpg.begin() + static_cast<std::ptrdiff_t>(pos), jpg.begin() + static_cast<std::ptrdiff_t>(end));
            pos = end;
        }
    }
    return out;
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 4) return 2;
    const std::string_view mode = argv[1];
    const Bytes src = readFile(argv[2]);
    std::vector<jpeg_scan_info> y_c(2);
    y_c[0].comps_in_scan = 1; y_c[0].component_index[0] = 0; y_c[0].Ss = 0; y_c[0].Se = 63;
    y_c[1].comps_in_scan = 2; y_c[1].component_index[0] = 1; y_c[1].component_index[1] = 2; y_c[1].Ss = 0; y_c[1].Se = 63;

    if (mode == "late_chroma") {
        writeFile(argv[3], rewriteDqts(repackScans(src, y_c, {0, 1, 1}), {{1, 1, false}}, std::nullopt));
    } else if (mode == "late_luma") {
        std::vector<jpeg_scan_info> c_y(2);
        c_y[0].comps_in_scan = 2; c_y[0].component_index[0] = 1; c_y[0].component_index[1] = 2; c_y[0].Ss = 0; c_y[0].Se = 63;
        c_y[1].comps_in_scan = 1; c_y[1].component_index[0] = 0; c_y[1].Ss = 0; c_y[1].Se = 63;
        writeFile(argv[3], rewriteDqts(repackScans(src, c_y, {0, 1, 1}), {{0, 1, false}}, std::nullopt));
    } else if (mode == "three_scan_slots") {
        std::vector<jpeg_scan_info> three(3);
        for (int c = 0; c < 3; ++c) {
            three[static_cast<std::size_t>(c)].comps_in_scan = 1;
            three[static_cast<std::size_t>(c)].component_index[0] = c;
            three[static_cast<std::size_t>(c)].Ss = 0;
            three[static_cast<std::size_t>(c)].Se = 63;
        }
        writeFile(argv[3], rewriteDqts(repackScans(src, three, {2, 0, 3}), {{0, 1, false}, {3, 2, false}}, std::nullopt));
    } else if (mode == "bad_late_chroma") {
        writeFile(argv[3], rewriteDqts(repackScans(src, y_c, {0, 1, 1}), {{1, 1, true}}, std::nullopt));
    } else if (mode == "incomplete_y_only") {
        writeFile(argv[3], rewriteDqts(repackScans(src, y_c, {0, 1, 1}), {}, std::size_t{1}));
    } else {
        return 3;
    }
    return 0;
}
CPP
"$CXX" "${COMMON_FLAGS[@]}" -O2 "$TMPDIR/make_multiscan.cpp" -ljpeg -o "$TMPDIR/make_multiscan"

echo "==> Running end-to-end CLI regression tests against: $BIN"
python3 - "$BIN" "$TMPDIR/make_multiscan" <<'PY'
import fcntl
import hashlib
import io
import math
import os
import random
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from PIL import Image, ImageCms, ImageFile

ImageFile.MAXBLOCK = 16 * 1024 * 1024

BIN = sys.argv[1]
MAKE_MULTISCAN = sys.argv[2]
F_SETPIPE_SZ = 1031


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def run_interrupted_key_delivery(cover: str, secret: str, workdir: str, replace_output: bool) -> None:
    r_fd, w_fd = os.pipe()
    pipe_sz = fcntl.fcntl(w_fd, F_SETPIPE_SZ, 4096)
    # Leave ~450 bytes free so steps before commitStagedImage complete, commit
    # publishes jrif_*.jpg, and key delivery blocks on stdout before completing.
    os.write(w_fd, b"X" * (pipe_sz - 450))

    proc = subprocess.Popen(
        [BIN, "conceal", cover, secret],
        cwd=workdir,
        stdout=w_fd,
        stderr=subprocess.PIPE,
        close_fds=True,
    )
    os.close(w_fd)

    published = None
    try:
        for _ in range(1000):
            files = [x for x in os.listdir(workdir) if x.startswith("jrif_") and x.endswith(".jpg")]
            if files:
                published = os.path.join(workdir, files[0])
                break
            if proc.poll() is not None:
                break
            time.sleep(0.005)
        assert published is not None, "jrif_*.jpg was not published before interruption"

        moved = os.path.join(workdir, "moved_copy.jpg")
        if replace_output:
            os.rename(published, moved)
            with open(published, "wb") as f:
                f.write(b"UNRELATED_IMPORTANT_USER_FILE")

        proc.send_signal(signal.SIGINT)
        os.close(r_fd)
        r_fd = -1
        proc.wait(timeout=15)
        assert proc.returncode == -signal.SIGINT, f"expected -SIGINT, got {proc.returncode}"

        if replace_output:
            assert os.path.exists(published), "FAIL 1.2: replacement file at published pathname was deleted!"
            with open(published, "rb") as f:
                assert f.read() == b"UNRELATED_IMPORTANT_USER_FILE", "FAIL 1.2: replacement file contents altered!"
            assert os.path.exists(moved), "moved original image should survive"
        else:
            assert not os.path.exists(published), "FAIL 1.2: unmodified published image was not rolled back!"
    finally:
        if r_fd >= 0:
            os.close(r_fd)
        if proc.poll() is None:
            proc.kill()
            proc.wait()


with tempfile.TemporaryDirectory() as tmp:
    cover = os.path.join(tmp, "cover.jpg")
    Image.new("RGB", (512, 512), (100, 150, 200)).save(cover, "JPEG", quality=85)

    # --- CLI Test 1.2a: Unmodified published file rolls back on interrupted key delivery ---
    w12a = os.path.join(tmp, "w12a")
    os.mkdir(w12a)
    secret12 = os.path.join(tmp, "secret.txt")
    with open(secret12, "wb") as f:
        f.write(b"hello world\n" * 100)
    run_interrupted_key_delivery(cover, secret12, w12a, replace_output=False)
    print("  [1.2 CLI] unmodified rollback on interrupted key delivery passed")

    # --- CLI Test 1.2b: Moved + replaced file at published pathname survives rollback ---
    w12b = os.path.join(tmp, "w12b")
    os.mkdir(w12b)
    run_interrupted_key_delivery(cover, secret12, w12b, replace_output=True)
    print("  [1.2 CLI] replaced file preservation on interrupted key delivery passed")

    # --- CLI Test 1.1a: Unchanged 64 MiB compressible file conceal + recover ---
    data64 = os.path.join(tmp, "payload64.bin")
    block_a = b"ABCD_COMPRESSIBLE_PATTERN_123456" * 1024  # 32 KiB
    block_b = b"WXYZ_DIFFERENT_PATTERN_987654321" * 1024  # 32 KiB
    total_size = 64 * 1024 * 1024
    with open(data64, "wb") as f:
        for _ in range(total_size // len(block_a)):
            f.write(block_a)
    expected_hash = sha256_file(data64)

    w11a = os.path.join(tmp, "w11a")
    os.mkdir(w11a)
    res = subprocess.run([BIN, "conceal", cover, data64], cwd=w11a, capture_output=True, text=True)
    assert res.returncode == 0, f"unchanged 64 MiB conceal failed: {res.stderr}"
    m = re.search(r"Recovery KEY: \[\*\*\*([^*]+)\*\*\*\]", res.stdout)
    assert m, f"missing recovery key in stdout:\n{res.stdout}"
    imgs = [x for x in os.listdir(w11a) if x.startswith("jrif_") and x.endswith(".jpg")]
    assert len(imgs) == 1, f"expected 1 output image, found {imgs}"

    rec_dir = os.path.join(tmp, "rec11a")
    os.mkdir(rec_dir)
    rec = subprocess.run(
        [BIN, "recover", os.path.join(w11a, imgs[0])],
        cwd=rec_dir,
        input=m.group(1) + "\n",
        capture_output=True,
        text=True,
    )
    assert rec.returncode == 0, f"unchanged 64 MiB recover failed: {rec.stderr}"
    rec_file = os.path.join(rec_dir, "payload64.bin")
    assert sha256_file(rec_file) == expected_hash, "unchanged 64 MiB recovered file hash mismatch"
    print("  [1.1 CLI] unchanged 64 MiB round-trip passed")

    # --- CLI Test 1.1b: Concurrent in-place modifications on 64 MiB input ---
    w11b = os.path.join(tmp, "w11b")
    os.mkdir(w11b)
    stop_mod = False

    def modifier() -> None:
        fd = os.open(data64, os.O_RDWR)
        rng = random.Random(12345)
        try:
            toggle = False
            while not stop_mod:
                blk = block_b if toggle else block_a
                toggle = not toggle
                # Modify seam windows and occasional interior offsets in place (same file size).
                for k in range(1, 64):
                    if stop_mod:
                        break
                    os.pwrite(fd, blk, k * 1024 * 1024 - 32 * 1024)
                    if (k & 7) == 0:
                        interior = (k - 1) * 1024 * 1024 + rng.randrange(0, 512 * 1024, 4096)
                        os.pwrite(fd, blk[:4096], interior)
        finally:
            os.close(fd)

    t = threading.Thread(target=modifier)
    t.start()
    aborted = 0
    recovered_ok = 0
    try:
        for iteration in range(8):
            for fn in os.listdir(w11b):
                os.unlink(os.path.join(w11b, fn))
            c = subprocess.run([BIN, "conceal", cover, data64], cwd=w11b, capture_output=True, text=True)
            imgs = [x for x in os.listdir(w11b) if x.startswith("jrif_") and x.endswith(".jpg")]
            if c.returncode != 0:
                assert "Input file changed while compressing." in c.stderr, (
                    f"iteration {iteration}: unexpected conceal error: {c.stderr}"
                )
                assert len(imgs) == 0, f"iteration {iteration}: failed conceal left output image {imgs}"
                aborted += 1
            else:
                km = re.search(r"Recovery KEY: \[\*\*\*([^*]+)\*\*\*\]", c.stdout)
                assert km, f"iteration {iteration}: missing recovery key"
                assert len(imgs) == 1, f"iteration {iteration}: expected 1 image, got {imgs}"
                rd = os.path.join(tmp, f"rec11b_{iteration}")
                os.mkdir(rd)
                r = subprocess.run(
                    [BIN, "recover", os.path.join(w11b, imgs[0])],
                    cwd=rd,
                    input=km.group(1) + "\n",
                    capture_output=True,
                    text=True,
                )
                assert r.returncode == 0, (
                    f"FAIL 1.1: iteration {iteration}: concealed image failed recovery: {r.stderr}"
                )
                assert os.path.getsize(os.path.join(rd, "payload64.bin")) == total_size
                recovered_ok += 1
    finally:
        stop_mod = True
        t.join()

    assert aborted + recovered_ok == 8
    if (os.cpu_count() or 1) >= 3 and "jdvrif-rs" not in os.path.basename(BIN):
        assert aborted > 0, "expected concurrent seam modifications to be rejected at least once"
    print(f"  [1.1 CLI] concurrent 64 MiB test passed (rejected={aborted}, recoverable={recovered_ok})")

    # --- Helpers for Findings 2.1 & 2.2 ---
    srgb_ref = ImageCms.createProfile("sRGB")
    srgb_ref_bytes = ImageCms.ImageCmsProfile(srgb_ref).tobytes()

    def make_mluc(text: str) -> bytes:
        u16 = text.encode("utf-16-be")
        b = struct.pack(">4sIII4sII", b"mluc", 0, 1, 12, b"enUS", len(u16), 28) + u16
        return b + b"\x00" * ((4 - len(b) % 4) % 4)

    def build_icc_v4(cs: bytes, tags: list[tuple[bytes, bytes]], pcs: bytes = b"XYZ ") -> bytes:
        wtpt_d50 = bytes.fromhex("00 00 f6 d6 00 01 00 00 00 00 d3 2d")
        hdr = bytearray(128)
        hdr[4:8] = b"lcms"
        hdr[8:12] = bytes.fromhex("04200000")
        hdr[12:16] = b"mntr"
        hdr[16:20] = cs
        hdr[20:24] = pcs
        struct.pack_into(">6H", hdr, 24, 2024, 1, 1, 0, 0, 0)
        hdr[36:40] = b"acsp"
        hdr[68:80] = wtpt_d50
        body_start = 128 + 4 + 12 * len(tags)
        entries = bytearray()
        bodies = bytearray()
        seen = {}
        for sig, pay in tags:
            if pay in seen:
                off, sz = seen[pay]
            else:
                if len(bodies) % 4:
                    bodies += b"\x00" * (4 - len(bodies) % 4)
                off = body_start + len(bodies)
                sz = len(pay)
                bodies += pay
                seen[pay] = (off, sz)
            entries += struct.pack(">4sII", sig, off, sz)
        if len(bodies) % 4:
            bodies += b"\x00" * (4 - len(bodies) % 4)
        struct.pack_into(">I", hdr, 0, body_start + len(bodies))
        return bytes(hdr) + struct.pack(">I", len(tags)) + bytes(entries) + bytes(bodies)

    def srgb_eotf(v: float) -> float:
        return v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4

    def make_curv(n: int, gamma: float, srgb_curve: bool = False) -> bytes:
        vals = []
        for i in range(n):
            x = i / (n - 1)
            y = srgb_eotf(x) if srgb_curve else (x ** gamma)
            vals.append(max(0, min(65535, round(y * 65535))))
        return struct.pack(">4sII", b"curv", 0, n) + b"".join(struct.pack(">H", v) for v in vals)

    wtpt_tag = bytes.fromhex("58 59 5a 20 00 00 00 00 00 00 f6 d6 00 01 00 00 00 00 d3 2d")
    chad_tag = bytes.fromhex(
        "73 66 33 32 00 00 00 00 "
        "00 01 0c 42 00 00 05 de ff ff f3 25 "
        "00 00 07 93 00 00 fd 90 ff ff fb a1 "
        "ff ff fd a2 00 00 03 dc 00 00 c0 6e"
    )
    srgb_para = bytes.fromhex(
        "70 61 72 61 00 00 00 00 00 03 00 00 "
        "00 02 66 66 00 00 f2 a7 00 00 0d 59 00 00 13 d0 00 00 0a 5b"
    )

    def xyz_tag(x: float, y: float, z: float) -> bytes:
        return struct.pack(">4sI3i", b"XYZ ", 0, round(x * 65536), round(y * 65536), round(z * 65536))

    # Profiles:
    # 1) Large (>716B) 1024-entry curv sRGB v2-style
    curv_srgb_1024 = make_curv(1024, 2.2, srgb_curve=True)
    large_srgb_icc = build_icc_v4(b"RGB ", [
        (b"desc", make_mluc("sRGB IEC61966-2.1 Large")),
        (b"cprt", make_mluc("CC0")),
        (b"wtpt", wtpt_tag),
        (b"chad", chad_tag),
        (b"rXYZ", bytes.fromhex("58 59 5a 20 00 00 00 00 00 00 6f a0 00 00 38 f5 00 00 03 90")),
        (b"gXYZ", bytes.fromhex("58 59 5a 20 00 00 00 00 00 00 62 97 00 00 b7 87 00 00 18 d9")),
        (b"bXYZ", bytes.fromhex("58 59 5a 20 00 00 00 00 00 00 24 9f 00 00 0f 84 00 00 b6 c3")),
        (b"rTRC", curv_srgb_1024),
        (b"gTRC", curv_srgb_1024),
        (b"bTRC", curv_srgb_1024),
    ])
    assert len(large_srgb_icc) > 716

    # 2) Compact Display P3 (<= 716B)
    p3_icc = build_icc_v4(b"RGB ", [
        (b"desc", make_mluc("Display P3")),
        (b"cprt", make_mluc("CC0")),
        (b"wtpt", wtpt_tag),
        (b"chad", chad_tag),
        (b"rXYZ", xyz_tag(0.51512146, 0.24119568, -0.00105286)),
        (b"gXYZ", xyz_tag(0.29197693, 0.69224548, 0.04188538)),
        (b"bXYZ", xyz_tag(0.15710449, 0.06657410, 0.78407288)),
        (b"rTRC", srgb_para),
        (b"gTRC", srgb_para),
        (b"bTRC", srgb_para),
    ])
    assert len(p3_icc) <= 716

    # 3) Large (>716B) Adobe RGB 1998 with 1024-entry gamma-2.19921875 curv
    a98_curv = make_curv(1024, 563.0 / 256.0, srgb_curve=False)
    a98_large_icc = build_icc_v4(b"RGB ", [
        (b"desc", make_mluc("Adobe RGB 1998 Large")),
        (b"cprt", make_mluc("CC0")),
        (b"wtpt", wtpt_tag),
        (b"chad", chad_tag),
        (b"rXYZ", bytes.fromhex("58 59 5a 20 00 00 00 00 00 00 9c 18 00 00 4f a5 00 00 04 fc")),
        (b"gXYZ", bytes.fromhex("58 59 5a 20 00 00 00 00 00 00 34 8d 00 00 a0 2c 00 00 0f 95")),
        (b"bXYZ", bytes.fromhex("58 59 5a 20 00 00 00 00 00 00 26 31 00 00 10 2f 00 00 be 9c")),
        (b"rTRC", a98_curv),
        (b"gTRC", a98_curv),
        (b"bTRC", a98_curv),
    ])
    assert len(a98_large_icc) > 716

    # 4) Large (>716B) 3D CLUT mft2 (Display P3 -> D50 XYZ or D50 Lab)
    def make_clut_p3_icc(use_lab: bool) -> bytes:
        p3_m = [
            [0.51512146, 0.29197693, 0.15710449],
            [0.24119568, 0.69224548, 0.06657410],
            [-0.00105286, 0.04188538, 0.78407288],
        ]
        def xyz_to_lab(X, Y, Z):
            d = 6.0 / 29.0
            def f(t): return t ** (1.0 / 3.0) if t > d ** 3 else t / (3 * d * d) + 4.0 / 29.0
            fx, fy, fz = f(X / 0.96420288), f(Y / 1.0), f(Z / 0.82490540)
            return 116.0 * fy - 16.0, 500.0 * (fx - fy), 200.0 * (fy - fz)
        G = 9
        in_tbl = b"".join(struct.pack(">H", round(srgb_eotf(i / 255.0) * 65535)) for _ in range(3) for i in range(256))
        clut = bytearray()
        for ir in range(G):
            lr = ir / (G - 1)
            for ig in range(G):
                lg = ig / (G - 1)
                for ib in range(G):
                    lb = ib / (G - 1)
                    X = p3_m[0][0] * lr + p3_m[0][1] * lg + p3_m[0][2] * lb
                    Y = p3_m[1][0] * lr + p3_m[1][1] * lg + p3_m[1][2] * lb
                    Z = p3_m[2][0] * lr + p3_m[2][1] * lg + p3_m[2][2] * lb
                    if not use_lab:
                        for c in (X, Y, Z):
                            clut += struct.pack(">H", max(0, min(65535, round(c * 32768.0))))
                    else:
                        L, a, b = xyz_to_lab(X, Y, Z)
                        clut += struct.pack(
                            ">3H",
                            max(0, min(65535, round(L * 65280.0 / 100.0))),
                            max(0, min(65535, round((a + 128.0) * 65280.0 / 255.0))),
                            max(0, min(65535, round((b + 128.0) * 65280.0 / 255.0))),
                        )
        out_tbl = b"".join(struct.pack(">H", round(i / 255.0 * 65535)) for _ in range(3) for i in range(256))
        ident = struct.pack(">9i", 65536, 0, 0, 0, 65536, 0, 0, 0, 65536)
        mft2 = struct.pack(">4sIBBBx", b"mft2", 0, 3, 3, G) + ident + struct.pack(">HH", 256, 256) + in_tbl + bytes(clut) + out_tbl
        return build_icc_v4(b"RGB ", [
            (b"desc", make_mluc("CLUT P3")),
            (b"cprt", make_mluc("CC0")),
            (b"wtpt", wtpt_tag),
            (b"A2B0", mft2),
        ], pcs=b"Lab " if use_lab else b"XYZ ")

    # 5) Compact and large Grayscale Gamma-1.8 profiles
    gray_g18_compact = build_icc_v4(b"GRAY", [
        (b"desc", make_mluc("Gray Gamma 1.8")),
        (b"cprt", make_mluc("CC0")),
        (b"wtpt", wtpt_tag),
        (b"kTRC", struct.pack(">4sIIH", b"curv", 0, 1, round(1.8 * 256))),
    ])
    gray_g18_large = build_icc_v4(b"GRAY", [
        (b"desc", make_mluc("Gray Gamma 1.8 Large")),
        (b"cprt", make_mluc("CC0")),
        (b"wtpt", wtpt_tag),
        (b"kTRC", make_curv(1024, 1.8, srgb_curve=False)),
    ])
    assert len(gray_g18_compact) <= 716 and len(gray_g18_large) > 716

    def conceal_and_recover(cover_p: str, payload_p: str, mode_args: list[str], tag: str) -> str:
        wd = os.path.join(tmp, f"wd_{tag}")
        os.mkdir(wd)
        c = subprocess.run([BIN, "conceal", *mode_args, cover_p, payload_p], cwd=wd, capture_output=True, text=True)
        assert c.returncode == 0, f"[{tag}] conceal failed:\n{c.stdout}\n{c.stderr}"
        km = re.search(r"Recovery KEY: \[\*\*\*([^*]+)\*\*\*\]", c.stdout)
        assert km, f"[{tag}] missing key"
        outs = [x for x in os.listdir(wd) if x.startswith("jrif_") and x.endswith(".jpg")]
        assert len(outs) == 1, f"[{tag}] unexpected outputs: {outs}"
        emb = os.path.join(wd, outs[0])
        rd = os.path.join(tmp, f"rd_{tag}")
        os.mkdir(rd)
        r = subprocess.run([BIN, "recover", emb], cwd=rd, input=km.group(1) + "\n", capture_output=True, text=True)
        assert r.returncode == 0, f"[{tag}] recover failed:\n{r.stdout}\n{r.stderr}"
        rec = os.path.join(rd, os.path.basename(payload_p))
        assert sha256_file(rec) == sha256_file(payload_p), f"[{tag}] recovered payload mismatch"
        return emb

    def color_managed_srgb_pixel(img_path: str, xy: tuple[int, int]) -> tuple[int, int, int]:
        im = Image.open(img_path)
        icc = im.info.get("icc_profile")
        if im.mode == "L":
            if icc:
                prof = ImageCms.ImageCmsProfile(io.BytesIO(icc))
                return ImageCms.profileToProfile(im, prof, srgb_ref, outputMode="RGB").getpixel(xy)
            v = im.getpixel(xy)
            return (v, v, v)
        if icc:
            prof = ImageCms.ImageCmsProfile(io.BytesIO(icc))
            return ImageCms.profileToProfile(im, prof, srgb_ref, outputMode="RGB").getpixel(xy)
        return im.getpixel(xy)

    def assert_rgb_close(got: tuple[int, int, int], exp: tuple[int, int, int], tol: int, label: str) -> None:
        for ch in range(3):
            assert abs(got[ch] - exp[ch]) <= tol, f"FAIL {label}: got={got}, expected={exp} (tol={tol})"

    pay_small = os.path.join(tmp, "small_2x.txt")
    with open(pay_small, "wb") as f:
        f.write(b"jdvrif color regression test payload\n" * 4)
    # >16 KiB compressible payload triggers conceal.cpp's progressive upgrade pass.
    pay_prog_upgrade = os.path.join(tmp, "upgrade_24k.txt")
    with open(pay_prog_upgrade, "wb") as f:
        f.write(b"PROGRESSIVE_UPGRADE_COLOR_TEST_" * 800)
    # Incompressible payload sets COMPRESSION_FLAG_INDEX (icc[108] = 0x58).
    pay_incomp = os.path.join(tmp, "incomp_4k.bin")
    with open(pay_incomp, "wb") as f:
        f.write(random.Random(999).randbytes(4096))

    # --- CLI Test 2.1a: Review exact sRGB repro (128, 189, 119) + untagged + >716B curv sRGB ---
    for tag, icc_bytes in [
        ("21a_untagged", None),
        ("21a_srgb_compact", srgb_ref_bytes),
        ("21a_srgb_large_curv", large_srgb_icc),
    ]:
        cov = os.path.join(tmp, f"{tag}.jpg")
        im = Image.new("RGB", (512, 512), (128, 189, 119))
        save_kw = {"format": "JPEG", "quality": 90, "subsampling": 0}
        if icc_bytes is not None:
            save_kw["icc_profile"] = icc_bytes
        im.save(cov, **save_kw)
        orig_cm = color_managed_srgb_pixel(cov, (100, 100))
        emb = conceal_and_recover(cov, pay_small, [], tag)
        emb_raw = Image.open(emb).getpixel((100, 100))
        emb_cm = color_managed_srgb_pixel(emb, (100, 100))
        assert_rgb_close(emb_raw, (128, 189, 119), 1, f"{tag} raw")
        assert_rgb_close(emb_cm, orig_cm, 1, f"{tag} colour-managed")
    print("  [2.1a CLI] untagged, compact sRGB, and >716B curv sRGB colour-managed tests passed")

    # --- CLI Test 2.1b: Display P3, >716B Adobe RGB, and >716B 3D CLUT (XYZ & Lab) + upgrade pass ---
    def make_patch_image() -> Image.Image:
        im = Image.new("RGB", (512, 512), (128, 189, 119))
        # Second saturated patch in right half
        im.paste((210, 80, 160), (256, 0, 512, 512))
        return im

    for tag, icc_bytes, payload_p, tol in [
        ("21b_p3", p3_icc, pay_small, 1),
        ("21b_p3_upgrade", p3_icc, pay_prog_upgrade, 1),
        ("21b_a98_large", a98_large_icc, pay_small, 1),
        ("21b_clut_xyz", make_clut_p3_icc(False), pay_small, 4),
        ("21b_clut_lab", make_clut_p3_icc(True), pay_small, 4),
        ("21b_clut_upgrade", make_clut_p3_icc(False), pay_prog_upgrade, 4),
    ]:
        cov = os.path.join(tmp, f"{tag}.jpg")
        make_patch_image().save(cov, format="JPEG", quality=90, subsampling=0, icc_profile=icc_bytes)
        orig_l = color_managed_srgb_pixel(cov, (100, 256))
        orig_r = color_managed_srgb_pixel(cov, (384, 256))
        emb = conceal_and_recover(cov, payload_p, [], tag)
        emb_l = color_managed_srgb_pixel(emb, (100, 256))
        emb_r = color_managed_srgb_pixel(emb, (384, 256))
        assert_rgb_close(emb_l, orig_l, tol, f"{tag} left patch")
        assert_rgb_close(emb_r, orig_r, tol, f"{tag} right patch")
    print("  [2.1b CLI] Display P3, >716B Adobe RGB, and >716B CLUT (XYZ/Lab + upgrade) passed")

    # --- CLI Test 2.1c: Grayscale covers (untagged, compact, >716B curv; compressed & uncompressed) ---
    for tag, icc_bytes, payload_p in [
        ("21c_gray_untagged_comp", None, pay_small),
        ("21c_gray_untagged_raw", None, pay_incomp),
        ("21c_gray_g18_compact", gray_g18_compact, pay_small),
        ("21c_gray_g18_large", gray_g18_large, pay_small),
    ]:
        cov = os.path.join(tmp, f"{tag}.jpg")
        im = Image.new("L", (512, 512), 128)
        save_kw = {"format": "JPEG", "quality": 90}
        if icc_bytes is not None:
            save_kw["icc_profile"] = icc_bytes
        im.save(cov, **save_kw)
        orig_cm = color_managed_srgb_pixel(cov, (100, 100))
        emb = conceal_and_recover(cov, payload_p, [], tag)
        emb_im = Image.open(emb)
        assert emb_im.mode == "L", f"{tag}: expected grayscale output"
        emb_icc = emb_im.info.get("icc_profile")
        assert emb_icc is not None and emb_icc[12:20] == b"mntrGRAY", f"{tag}: missing mntrGRAY ICC"
        emb_cm = color_managed_srgb_pixel(emb, (100, 100))
        assert_rgb_close(emb_cm, orig_cm, 1, f"{tag} grayscale colour-managed")
    print("  [2.1c CLI] Grayscale mntrGRAY ICC preservation & recovery passed")

    # --- CLI Test 2.2: YCbCr with 'R','G','B' component IDs (JFIF & Adobe APP14 transform=1) + true RGB ---
    def patch_ycbcr_ids_to_rgb(data: bytearray) -> bytes:
        p = 2
        while p + 4 <= len(data):
            assert data[p] == 0xFF
            while data[p] == 0xFF:
                p += 1
            m = data[p]
            p += 1
            if m in (0x01, 0xD8, 0xD9) or 0xD0 <= m <= 0xD7:
                continue
            ln = struct.unpack(">H", data[p:p + 2])[0]
            end = p + ln
            if m in (0xC0, 0xC1, 0xC2):
                nf = data[p + 7]
                assert nf == 3
                for c, cid in enumerate(b"RGB"):
                    data[p + 8 + 3 * c] = cid
            elif m == 0xDA:
                ns = data[p + 2]
                cmap = {1: ord("R"), 2: ord("G"), 3: ord("B")}
                for c in range(ns):
                    data[p + 3 + 2 * c] = cmap[data[p + 3 + 2 * c]]
                p = end
                # Skip entropy-coded scan data for progressive multi-scan inputs
                while p < len(data):
                    if data[p] != 0xFF:
                        p += 1
                        continue
                    ff = p
                    while ff + 1 < len(data) and data[ff + 1] == 0xFF:
                        ff += 1
                    if ff + 1 >= len(data):
                        p = len(data)
                        break
                    nxt = data[ff + 1]
                    if nxt == 0x00 or 0xD0 <= nxt <= 0xD7:
                        p = ff + 2
                        continue
                    p = ff
                    break
                continue
            p = end
        return bytes(data)

    # 2.2a: JFIF APP0 + 'R','G','B' IDs (baseline and progressive) across default, -b, -r, -x
    # Keep left half solid (130, 0, 247) for clean pixel verification and add texture in right
    # half so -x (J-UNIWARD/STC) has non-zero AC coefficient capacity.
    def make_22a_image() -> Image.Image:
        im = Image.new("RGB", (512, 512), (130, 0, 247))
        rng = random.Random(2026)
        tex = Image.frombytes("RGB", (256, 512), rng.randbytes(256 * 512 * 3))
        im.paste(tex, (256, 0))
        return im

    for kind, prog_flag, sub in [("baseline", False, 2), ("progressive", True, 2)]:
        raw_p = os.path.join(tmp, f"22a_raw_{kind}.jpg")
        make_22a_image().save(
            raw_p, format="JPEG", quality=75, subsampling=sub, progressive=prog_flag
        )
        cov = os.path.join(tmp, f"22a_jfif_{kind}.jpg")
        with open(cov, "wb") as f:
            f.write(patch_ycbcr_ids_to_rgb(bytearray(open(raw_p, "rb").read())))
        assert_rgb_close(Image.open(cov).getpixel((100, 100)), (130, 0, 247), 3, f"22a input {kind}")
        modes = [("default", []), ("bluesky", ["-b"])]
        if kind == "baseline":
            modes += [("reddit", ["-r"]), ("twitter", ["-x"])]
        for mname, margs in modes:
            emb = conceal_and_recover(cov, pay_small, margs, f"22a_{kind}_{mname}")
            got = Image.open(emb).getpixel((100, 100))
            tol = 12 if mname == "reddit" else 4
            assert_rgb_close(got, (130, 0, 247), tol, f"22a {kind} {mname}")

    # 2.2b: Adobe APP14 transform=1 (YCbCr, no JFIF) + 'R','G','B' IDs in default and -b
    raw_a1 = os.path.join(tmp, "22b_raw.jpg")
    Image.new("RGB", (512, 512), (130, 0, 247)).save(raw_a1, format="JPEG", quality=90, subsampling=0)
    jb = bytearray(open(raw_a1, "rb").read())
    assert jb[2:4] == b"\xff\xe0"
    jfif_len = struct.unpack(">H", jb[4:6])[0]
    jb[2:4 + jfif_len] = b"\xff\xee\x00\x0eAdobe\x00\x64\x00\x00\x00\x00\x01"
    cov_a1 = os.path.join(tmp, "22b_adobe1.jpg")
    with open(cov_a1, "wb") as f:
        f.write(patch_ycbcr_ids_to_rgb(jb))
    assert_rgb_close(Image.open(cov_a1).getpixel((100, 100)), (130, 0, 247), 3, "22b input")
    for mname, margs in [("default", []), ("bluesky", ["-b"])]:
        emb = conceal_and_recover(cov_a1, pay_small, margs, f"22b_{mname}")
        assert_rgb_close(Image.open(emb).getpixel((100, 100)), (130, 0, 247), 3, f"22b {mname}")

    # 2.2c: True RGB JPEG (Adobe APP14 transform=0 / raw RGB DCT) in default and -b
    cov_true_rgb = os.path.join(tmp, "22c_true_rgb.jpg")
    subprocess.run(
        ["python3", "-c", f"""
import ctypes, os
from PIL import Image
# Use cjpeg or Pillow keep_rgb=True!
Image.new("RGB", (512, 512), (130, 0, 247)).save({cov_true_rgb!r}, format="JPEG", quality=90, keep_rgb=True)
"""],
        check=True,
    )
    assert_rgb_close(Image.open(cov_true_rgb).getpixel((100, 100)), (130, 0, 247), 3, "22c input")
    for mname, margs in [("default", []), ("bluesky", ["-b"])]:
        emb = conceal_and_recover(cov_true_rgb, pay_small, margs, f"22c_{mname}")
        assert_rgb_close(Image.open(emb).getpixel((100, 100)), (130, 0, 247), 3, f"22c {mname}")

    print("  [2.2 CLI] YCbCr 'R','G','B' IDs (JFIF & Adobe1) and true RGB tests passed")

    # --- CLI Test 2.3: Reddit recovery & cover prep on sequential multi-scan late-DQT JPEGs ---
    cov_23 = os.path.join(tmp, "23_cover.jpg")
    # Textured midtone 512x512 RGB cover so -r embeds cleanly without RGB clipping
    rng23 = random.Random(2323)
    buf23 = bytes(90 + (b % 75) for b in rng23.randbytes(512 * 512 * 3))
    Image.frombytes("RGB", (512, 512), buf23).save(cov_23, format="JPEG", quality=75, subsampling=2)

    wd_23 = os.path.join(tmp, "wd_23")
    os.mkdir(wd_23)
    c23 = subprocess.run([BIN, "conceal", "-r", cov_23, pay_small], cwd=wd_23, capture_output=True, text=True)
    assert c23.returncode == 0, f"[2.3] conceal -r failed:\n{c23.stdout}\n{c23.stderr}"
    km23 = re.search(r"Recovery KEY: \[\*\*\*([^*]+)\*\*\*\]", c23.stdout)
    assert km23, "[2.3] missing recovery key"
    key23 = km23.group(1)
    outs23 = [x for x in os.listdir(wd_23) if x.startswith("jrif_") and x.endswith(".jpg")]
    assert len(outs23) == 1, f"[2.3] unexpected outputs: {outs23}"
    emb23_single = os.path.join(wd_23, outs23[0])
    ref23_rgb = Image.open(emb23_single).convert("RGB").tobytes()
    pay23_sha = sha256_file(pay_small)

    for variant in ("late_chroma", "late_luma", "three_scan_slots"):
        vpath = os.path.join(tmp, f"23_{variant}.jpg")
        subprocess.run([MAKE_MULTISCAN, variant, emb23_single, vpath], check=True)
        assert Image.open(vpath).convert("RGB").tobytes() == ref23_rgb, (
            f"[2.3] {variant} decoded to different RGB pixels than single-scan carrier"
        )
        rd = os.path.join(tmp, f"rd_23_{variant}")
        os.mkdir(rd)
        r = subprocess.run([BIN, "recover", vpath], cwd=rd, input=key23 + "\n", capture_output=True, text=True)
        assert r.returncode == 0, f"[2.3] recover failed on {variant}:\n{r.stdout}\n{r.stderr}"
        assert sha256_file(os.path.join(rd, os.path.basename(pay_small))) == pay23_sha, (
            f"[2.3] recovered payload mismatch on {variant}"
        )

    # Also verify conceal -r + recover using a late-chroma multi-scan Q75 cover input.
    cov_23_late = os.path.join(tmp, "23_cover_late_chroma.jpg")
    subprocess.run([MAKE_MULTISCAN, "late_chroma", cov_23, cov_23_late], check=True)
    conceal_and_recover(cov_23_late, pay_small, ["-r"], "23_cover_late_chroma")

    # Negative CLI tests: non-Q75 late chroma DQT and incomplete Y-only scan must be rejected.
    for bad_variant in ("bad_late_chroma", "incomplete_y_only"):
        bpath = os.path.join(tmp, f"23_{bad_variant}.jpg")
        subprocess.run([MAKE_MULTISCAN, bad_variant, emb23_single, bpath], check=True)
        rd = os.path.join(tmp, f"rd_23_{bad_variant}")
        os.mkdir(rd)
        r = subprocess.run([BIN, "recover", bpath], cwd=rd, input=key23 + "\n", capture_output=True, text=True)
        assert r.returncode != 0, f"[2.3] {bad_variant} was unexpectedly recovered!"
        assert not os.path.exists(os.path.join(rd, os.path.basename(pay_small))), (
            f"[2.3] {bad_variant} wrote plaintext!"
        )

    print("  [2.3 CLI] Reddit multi-scan late-DQT recovery, cover prep, and negative checks passed")

    def add_exif_orientation(jpg_bytes: bytes, orient: int) -> bytes:
        exif = (
            b"\xff\xe1\x00\x22Exif\x00\x00MM\x00\x2a\x00\x00\x00\x08"
            b"\x00\x01\x01\x12\x00\x03\x00\x00\x00\x01"
            + struct.pack(">H", orient)
            + b"\x00\x00\x00\x00\x00\x00"
        )
        return jpg_bytes[:2] + exif + jpg_bytes[2:]

    # --- CLI Test 2.4: Default mode progressive retry when baseline intermediate > 4 MiB ---
    rng24 = random.Random(2424)
    im24 = Image.frombytes("RGB", (2528, 2528), rng24.randbytes(2528 * 2528 * 3))
    cov_24 = os.path.join(tmp, "24_cover.jpg")
    im24.save(cov_24, format="JPEG", quality=80, subsampling=2, progressive=True, optimize=True)
    assert os.path.getsize(cov_24) <= 4 * 1024 * 1024, "2.4 cover must fit within 4 MiB progressive"

    pay_z16k = os.path.join(tmp, "zeros_16384.bin")
    pay_z16k1 = os.path.join(tmp, "zeros_16385.bin")
    pay_rand24k = os.path.join(tmp, "rand_24576.bin")
    open(pay_z16k, "wb").write(b"\x00" * 16384)
    open(pay_z16k1, "wb").write(b"\x00" * 16385)
    open(pay_rand24k, "wb").write(random.Random(2401).randbytes(24576))

    conceal_and_recover(cov_24, pay_z16k, [], "24_z16384")
    emb_24_z16k1 = conceal_and_recover(cov_24, pay_z16k1, [], "24_z16385")
    assert b"\xff\xc2" in open(emb_24_z16k1, "rb").read(), "[2.4] expected progressive SOF2 output for 16385B zeros"
    # Incompressible >16 KiB payload does not trigger X-Twitter's 10 KiB upgrade pass,
    # so this specifically verifies prepareCoverImage's progressive retry.
    emb_24_rand = conceal_and_recover(cov_24, pay_rand24k, [], "24_rand24k")
    assert b"\xff\xc2" in open(emb_24_rand, "rb").read(), "[2.4] expected progressive SOF2 output for 24 KiB random"

    # Also verify EXIF orientation + Display P3 ICC profile survive the >16 KiB progressive retry.
    cov_24_p3_rot_raw = os.path.join(tmp, "24_cover_p3_raw.jpg")
    im24.save(
        cov_24_p3_rot_raw,
        format="JPEG",
        quality=80,
        subsampling=2,
        progressive=True,
        optimize=True,
        icc_profile=p3_icc,
    )
    cov_24_p3_rot = os.path.join(tmp, "24_cover_p3_rot.jpg")
    open(cov_24_p3_rot, "wb").write(add_exif_orientation(open(cov_24_p3_rot_raw, "rb").read(), 6))
    wd_24_p3 = os.path.join(tmp, "wd_24_p3")
    os.mkdir(wd_24_p3)
    c24_p3 = subprocess.run([BIN, "conceal", cov_24_p3_rot, pay_z16k1], cwd=wd_24_p3, capture_output=True, text=True)
    assert c24_p3.returncode == 0, f"[2.4 P3+EXIF] conceal failed:\n{c24_p3.stdout}\n{c24_p3.stderr}"
    assert "EXIF orientation applied" in c24_p3.stdout, f"[2.4 P3+EXIF] lost orientation note:\n{c24_p3.stdout}"
    outs24_p3 = [x for x in os.listdir(wd_24_p3) if x.startswith("jrif_") and x.endswith(".jpg")]
    assert len(outs24_p3) == 1
    emb24_p3_icc = Image.open(os.path.join(wd_24_p3, outs24_p3[0])).info.get("icc_profile")
    assert emb24_p3_icc is not None and "Display P3".encode("utf-16-be") in emb24_p3_icc, (
        "[2.4 P3+EXIF] Display P3 ICC lost on retry"
    )

    # Negative 2.4 check: cover whose progressive form itself exceeds 4 MiB (< 8 MiB raw) is still rejected.
    rng24_big = random.Random(2499)
    im24_big = Image.frombytes("RGB", (2800, 2800), rng24_big.randbytes(2800 * 2800 * 3))
    cov_24_big = os.path.join(tmp, "24_cover_over4m.jpg")
    im24_big.save(cov_24_big, format="JPEG", quality=85, subsampling=2, progressive=True, optimize=True)
    assert 4 * 1024 * 1024 < os.path.getsize(cov_24_big) < 8 * 1024 * 1024
    wd_24_big = os.path.join(tmp, "wd_24_big")
    os.mkdir(wd_24_big)
    c24_big = subprocess.run([BIN, "conceal", cov_24_big, pay_z16k1], cwd=wd_24_big, capture_output=True, text=True)
    assert c24_big.returncode != 0, "[2.4] genuinely >4 MiB progressive cover was accepted"
    assert "Cover image exceeds default maximum size limit" in c24_big.stderr, c24_big.stderr
    assert not [x for x in os.listdir(wd_24_big) if x.startswith("jrif_")]
    print("  [2.4 CLI] Default mode progressive retry (>16 KiB baseline bloat), ICC/EXIF preservation, and >4 MiB rejection passed")

    # --- CLI Test 2.5: X-Twitter rotated progressive cover whose baseline intermediate > 5 MiB ---
    rng25 = random.Random(2525)
    im25 = Image.frombytes("RGB", (2848, 2848), rng25.randbytes(2848 * 2848 * 3))
    cov_25_raw = os.path.join(tmp, "25_cover_raw.jpg")
    im25.save(cov_25_raw, format="JPEG", quality=80, subsampling=2, progressive=True, optimize=True)
    cov_25 = os.path.join(tmp, "25_cover_orient6.jpg")
    open(cov_25, "wb").write(add_exif_orientation(open(cov_25_raw, "rb").read(), 6))
    assert os.path.getsize(cov_25) <= 5 * 1024 * 1024

    cap25 = subprocess.run([BIN, "capsize", "-x", cov_25], cwd=tmp, capture_output=True, text=True)
    assert cap25.returncode == 0, f"[2.5] capsize -x failed:\n{cap25.stdout}\n{cap25.stderr}"

    pay_1b = os.path.join(tmp, "one_byte.bin")
    open(pay_1b, "wb").write(b"A")
    for tag25, pay25 in [("25_1b", pay_1b), ("25_4k", pay_incomp)]:
        wd25 = os.path.join(tmp, f"wd_{tag25}")
        os.mkdir(wd25)
        c25 = subprocess.run([BIN, "conceal", "-x", cov_25, pay25], cwd=wd25, capture_output=True, text=True)
        assert c25.returncode == 0, f"[{tag25}] conceal -x failed:\n{c25.stdout}\n{c25.stderr}"
        assert "EXIF orientation applied" in c25.stdout, f"[{tag25}] missing orientation note:\n{c25.stdout}"
        km25 = re.search(r"Recovery KEY: \[\*\*\*([^*]+)\*\*\*\]", c25.stdout)
        assert km25, f"[{tag25}] missing key"
        outs25 = [x for x in os.listdir(wd25) if x.startswith("jrif_") and x.endswith(".jpg")]
        assert len(outs25) == 1
        emb25 = os.path.join(wd25, outs25[0])
        assert os.path.getsize(emb25) <= 5 * 1024 * 1024, f"[{tag25}] output exceeded 5 MiB"
        rd25 = os.path.join(tmp, f"rd_{tag25}")
        os.mkdir(rd25)
        r25 = subprocess.run([BIN, "recover", emb25], cwd=rd25, input=km25.group(1) + "\n", capture_output=True, text=True)
        assert r25.returncode == 0, f"[{tag25}] recover failed:\n{r25.stdout}\n{r25.stderr}"
        assert sha256_file(os.path.join(rd25, os.path.basename(pay25))) == sha256_file(pay25)
    print("  [2.5 CLI] X-Twitter rotated progressive cover (>5 MiB baseline intermediate) conceal & recover passed")

    # --- CLI Test 2.6: Bluesky EXIF TIFF offsets, prepared dimensions, and ExifTool -validate ---
    cov_bsky = os.path.join(tmp, "26_bsky_cover_640x480.jpg")
    Image.new("RGB", (640, 480), (40, 90, 160)).save(cov_bsky, "JPEG", quality=80)

    # 640x480 cover tagged with EXIF Orientation 6 (90 CW) -> prepared cover is 480x640.
    cov_bsky_rot = os.path.join(tmp, "26_bsky_cover_rot6.jpg")
    raw_640x480 = open(cov_bsky, "rb").read()
    exif_rot6_app1 = (
        b"\xff\xe1\x00\x22Exif\x00\x00MM\x00\x2a\x00\x00\x00\x08"
        b"\x00\x01\x01\x12\x00\x03\x00\x00\x00\x01\x00\x06\x00\x00\x00\x00\x00\x00"
    )
    open(cov_bsky_rot, "wb").write(raw_640x480[:2] + exif_rot6_app1 + raw_640x480[2:])

    cov_bsky_gray = os.path.join(tmp, "26_bsky_cover_gray_640x480.jpg")
    Image.new("L", (640, 480), 128).save(cov_bsky_gray, "JPEG", quality=80)

    rng26 = random.Random(2626)
    has_exiftool = shutil.which("exiftool") is not None
    for bsky_tag, bsky_sz, bsky_cov, exp_w, exp_h, exp_comp in [
        ("26_bsky_exif", 1024, cov_bsky, 640, 480, b"\x01\x02\x03\x00"),
        ("26_bsky_pshop", 80 * 1024, cov_bsky, 640, 480, b"\x01\x02\x03\x00"),
        ("26_bsky_xmp", 145 * 1024, cov_bsky, 640, 480, b"\x01\x02\x03\x00"),
        ("26_bsky_rot6", 1024, cov_bsky_rot, 480, 640, b"\x01\x02\x03\x00"),
        ("26_bsky_gray", 1024, cov_bsky_gray, 640, 480, b"\x01\x00\x00\x00"),
    ]:
        pay_bsky = os.path.join(tmp, f"{bsky_tag}.bin")
        open(pay_bsky, "wb").write(rng26.randbytes(bsky_sz))
        emb_bsky = conceal_and_recover(bsky_cov, pay_bsky, ["-b"], bsky_tag)
        raw_bsky = open(emb_bsky, "rb").read()
        tiff_base = 0x0C
        assert raw_bsky[tiff_base:tiff_base + 4] == b"MM\x00\x2a", f"[{bsky_tag}] bad TIFF header"
        app1_len = struct.unpack(">H", raw_bsky[4:6])[0]
        app1_end = 4 + app1_len
        enc_sz = struct.unpack(">I", raw_bsky[0x1CD:0x1D1])[0]
        exif_pay_sz = min(enc_sz, 65027)
        assert app1_end == 511 + exif_pay_sz, f"[{bsky_tag}] unexpected APP1 end {app1_end}"

        ifd0_off = struct.unpack(">I", raw_bsky[tiff_base + 4:tiff_base + 8])[0]
        ifd0_pos = tiff_base + ifd0_off
        ifd0_cnt = struct.unpack(">H", raw_bsky[ifd0_pos:ifd0_pos + 2])[0]
        ifd0_tags = {}
        prev_tag = -1
        for i in range(ifd0_cnt):
            e = ifd0_pos + 2 + i * 12
            tag, typ, cnt, val = struct.unpack(">HHII", raw_bsky[e:e + 12])
            assert tag > prev_tag, f"[{bsky_tag}] IFD0 tags out of order"
            prev_tag = tag
            ifd0_tags[tag] = (typ, cnt, val)
        assert list(ifd0_tags.keys()) == [0x0112, 0x011A, 0x011B, 0x0128, 0x013B, 0x0213, 0x8769], (
            f"[{bsky_tag}] unexpected IFD0 tags: {list(ifd0_tags.keys())}"
        )
        xres_off = ifd0_tags[0x011A][2]
        yres_off = ifd0_tags[0x011B][2]
        artist_cnt, artist_off = ifd0_tags[0x013B][1], ifd0_tags[0x013B][2]
        exif_ifd_off = ifd0_tags[0x8769][2]
        assert struct.unpack(">II", raw_bsky[tiff_base + xres_off:tiff_base + xres_off + 8]) == (72, 1)
        assert struct.unpack(">II", raw_bsky[tiff_base + yres_off:tiff_base + yres_off + 8]) == (72, 1)
        assert tiff_base + artist_off + artist_cnt == app1_end, f"[{bsky_tag}] Artist range mismatch"
        assert raw_bsky[app1_end - 1] == 0, f"[{bsky_tag}] Artist missing trailing NUL"

        ifd_pos = tiff_base + exif_ifd_off
        ifd_count = struct.unpack(">H", raw_bsky[ifd_pos:ifd_pos + 2])[0]
        assert ifd_count == 5, f"[{bsky_tag}] bad ExifIFD count {ifd_count}"
        exif_tags = {}
        prev_tag = -1
        for i in range(ifd_count):
            e = ifd_pos + 2 + i * 12
            tag, typ, cnt, val = struct.unpack(">HHII", raw_bsky[e:e + 12])
            assert tag > prev_tag, f"[{bsky_tag}] ExifIFD tags out of order"
            prev_tag = tag
            exif_tags[tag] = (typ, cnt, val, raw_bsky[e + 8:e + 12])
        nxt = struct.unpack(">I", raw_bsky[ifd_pos + 2 + ifd_count * 12:ifd_pos + 6 + ifd_count * 12])[0]
        assert nxt == 0, f"[{bsky_tag}] non-zero ExifIFD next pointer"
        assert exif_tags[0x9000][3] == b"0232", f"[{bsky_tag}] bad ExifVersion"
        assert exif_tags[0x9101][3] == exp_comp, f"[{bsky_tag}] bad ComponentsConfiguration"
        assert exif_tags[0xA001][2] == (1 << 16), f"[{bsky_tag}] bad ColorSpace"
        assert exif_tags[0xA002][2] == exp_w, f"[{bsky_tag}] ExifImageWidth {exif_tags[0xA002][2]} != {exp_w}"
        assert exif_tags[0xA003][2] == exp_h, f"[{bsky_tag}] ExifImageHeight {exif_tags[0xA003][2]} != {exp_h}"

        with Image.open(emb_bsky) as im_out:
            assert im_out.size == (exp_w, exp_h), f"[{bsky_tag}] JPEG size {im_out.size} != {(exp_w, exp_h)}"

        if has_exiftool:
            et = subprocess.run(
                [
                    "exiftool", "-validate", "-warning", "-error", "-a",
                    "-ImageWidth", "-ImageHeight",
                    "-XResolution", "-YResolution",
                    "-ExifImageWidth", "-ExifImageHeight",
                    "-ComponentsConfiguration",
                    emb_bsky,
                ],
                capture_output=True,
                text=True,
            )
            assert et.returncode == 0, f"[{bsky_tag}] exiftool failed: {et.stderr}"
            assert "Warning" not in et.stdout and "Error" not in et.stdout, (
                f"[{bsky_tag}] exiftool -validate warnings/errors:\n{et.stdout}"
            )
            assert re.search(r"^Validate\s*:\s*OK$", et.stdout, re.MULTILINE), (
                f"[{bsky_tag}] exiftool -validate did not report OK:\n{et.stdout}"
            )
            assert re.search(rf"^Image Width\s*:\s*{exp_w}$", et.stdout, re.MULTILINE), et.stdout
            assert re.search(rf"^Image Height\s*:\s*{exp_h}$", et.stdout, re.MULTILINE), et.stdout
            assert re.search(rf"^Exif Image Width\s*:\s*{exp_w}$", et.stdout, re.MULTILINE), et.stdout
            assert re.search(rf"^Exif Image Height\s*:\s*{exp_h}$", et.stdout, re.MULTILINE), et.stdout
            assert re.search(r"^X Resolution\s*:\s*72$", et.stdout, re.MULTILINE), et.stdout
            assert re.search(r"^Y Resolution\s*:\s*72$", et.stdout, re.MULTILINE), et.stdout
    print("  [2.6 CLI] Bluesky EXIF TIFF offsets, prepared dimensions (640x480, rot 480x640, gray), and ExifTool -validate OK passed")

    # --- CLI Test 2.8: --info reports calculated 175,245-byte Bluesky limit; exact boundary enforced ---
    info_res = subprocess.run([BIN, "--info"], capture_output=True, text=True)
    assert info_res.returncode == 0, f"[2.8] --info failed: {info_res.stderr}"
    assert info_res.stdout.count("175,245 bytes (~171 KiB)") == 2, (
        f"[2.8] expected calculated 175,245 bytes (~171 KiB) twice in --info"
    )
    assert "175,104" not in info_res.stdout, "[2.8] stale 175,104 limit still present in --info"

    rng28 = random.Random(2828)
    big_rand = rng28.randbytes(175500)
    probe_n = 175000
    for _ in range(3):
        pay_probe = os.path.join(tmp, "p.bin")
        open(pay_probe, "wb").write(big_rand[:probe_n])
        wd_p = os.path.join(tmp, f"wd_28_probe_{probe_n}")
        os.mkdir(wd_p)
        rp = subprocess.run([BIN, "conceal", "-b", cov_bsky, pay_probe], cwd=wd_p, capture_output=True, text=True)
        assert rp.returncode == 0, f"[2.8] probe failed:\n{rp.stdout}\n{rp.stderr}"
        mp = re.search(r"(\d+) of 175245 bytes used", rp.stdout)
        assert mp, f"[2.8] missing Bluesky usage line:\n{rp.stdout}"
        enc_got = int(mp.group(1))
        if enc_got == 175245:
            break
        probe_n += 175245 - enc_got
    assert enc_got == 175245, f"[2.8] could not calibrate exact 175245 ciphertext (got {enc_got})"
    km28 = re.search(r"Recovery KEY: \[\*\*\*([^*]+)\*\*\*\]", rp.stdout)
    assert km28
    outs28 = [x for x in os.listdir(wd_p) if x.startswith("jrif_") and x.endswith(".jpg")]
    assert len(outs28) == 1
    rd28 = os.path.join(tmp, "rd_28_exact")
    os.mkdir(rd28)
    rec28 = subprocess.run(
        [BIN, "recover", os.path.join(wd_p, outs28[0])],
        cwd=rd28,
        input=km28.group(1) + "\n",
        capture_output=True,
        text=True,
    )
    assert rec28.returncode == 0, f"[2.8] recovery at 175245 failed:\n{rec28.stdout}\n{rec28.stderr}"
    assert sha256_file(os.path.join(rd28, "p.bin")) == sha256_file(pay_probe)

    pay_over = os.path.join(tmp, "p.bin")
    open(pay_over, "wb").write(big_rand[:probe_n + 1])
    wd_over = os.path.join(tmp, "wd_28_over")
    os.mkdir(wd_over)
    r_over = subprocess.run([BIN, "conceal", "-b", cov_bsky, pay_over], cwd=wd_over, capture_output=True, text=True)
    assert r_over.returncode != 0, "[2.8] 175246 ciphertext unexpectedly succeeded"
    # Compression is held to the most this cover and filename can carry, so it
    # stops one byte past it: the figure is a lower bound, here exact.
    assert "Encrypted payload is at least 175246 bytes, above the 175245-byte" in r_over.stderr, r_over.stderr
    assert not [x for x in os.listdir(wd_over) if x.startswith("jrif_")], "[2.8] rejected conceal left output"
    print("  [2.8 CLI] --info calculated 175,245-byte Bluesky limit and 175245/175246 boundary passed")

    # --- CLI Test 2.9: Carrier capacity diagnostic distinguishes filename vs cover limit ---
    def make_patch_cover(patch_w: int, out_path: str) -> None:
        im = Image.new("RGB", (400, 400), (128, 128, 128))
        patch = Image.frombytes("RGB", (patch_w, patch_w), random.Random(4242).randbytes(patch_w * patch_w * 3))
        im.paste(patch, (0, 0))
        im.save(out_path, "JPEG", quality=80, subsampling=2)

    cov_29_small = os.path.join(tmp, "29_cov_100b.jpg")
    make_patch_cover(54, cov_29_small)
    pay_short = os.path.join(tmp, "p.txt")
    pay_long = os.path.join(tmp, "twenty_byte_name.txt")
    assert len(os.path.basename(pay_long)) == 20
    open(pay_short, "wb").write(b"Z")
    open(pay_long, "wb").write(b"Z")

    # Identical 1-byte payload succeeds and recovers with short name "p.txt".
    conceal_and_recover(cov_29_small, pay_short, ["-x"], "29_short_ok")

    # With a 20-byte filename, must NOT claim the cover cannot conceal any file.
    wd_29_long = os.path.join(tmp, "wd_29_long")
    os.mkdir(wd_29_long)
    r29_long = subprocess.run([BIN, "conceal", "-x", cov_29_small, pay_long], cwd=wd_29_long, capture_output=True, text=True)
    assert r29_long.returncode != 0, "[2.9] 20-byte filename unexpectedly fit 100-byte carrier"
    assert "does not have enough usable capacity to conceal any file" not in r29_long.stderr, r29_long.stderr
    assert "cannot conceal any file with a 20-byte filename" in r29_long.stderr, r29_long.stderr
    assert "with a 1-byte filename" in r29_long.stderr, r29_long.stderr

    # A genuinely <96-byte carrier (17 bytes) reports it cannot conceal any file.
    cov_29_tiny = os.path.join(tmp, "29_cov_17b.jpg")
    make_patch_cover(32, cov_29_tiny)
    pay_tiny_name = os.path.join(tmp, "a")
    open(pay_tiny_name, "wb").write(b"Z")
    wd_29_tiny = os.path.join(tmp, "wd_29_tiny")
    os.mkdir(wd_29_tiny)
    r29_tiny = subprocess.run([BIN, "conceal", "-x", cov_29_tiny, pay_tiny_name], cwd=wd_29_tiny, capture_output=True, text=True)
    assert r29_tiny.returncode != 0
    assert "does not have enough usable capacity to conceal any file" in r29_tiny.stderr, r29_tiny.stderr
    assert "at least 96 bytes are required for a 1-byte file with a 1-byte filename" in r29_tiny.stderr, r29_tiny.stderr
    print("  [2.9 CLI] Carrier capacity diagnostic (filename-limited vs genuinely unusable cover) passed")

    # --- CLI Test 2.10: Direct-copy recovery fsync/close failure must not leave plaintext behind ---
    shim_c = os.path.join(tmp, "direct_copy_fault_shim.c")
    shim_so = os.path.join(tmp, "direct_copy_fault_shim.so")
    open(shim_c, "w").write(r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int fired = 0;

static const char* fault_mode(void) {
    const char* m = getenv("JDVRIF_DIRECT_COPY_FAULT");
    return m ? m : "";
}

static int force_direct_copy(void) {
    const char* v = getenv("JDVRIF_FORCE_DIRECT_COPY");
    return v != NULL && v[0] == '1';
}

static int fd_matches_target(int fd) {
    const char* suffix = getenv("JDVRIF_FAULT_TARGET_SUFFIX");
    if (!suffix || suffix[0] == '\0' || fd < 0) return 0;
    char proc_path[64];
    int n = snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", fd);
    if (n <= 0 || (size_t)n >= sizeof(proc_path)) return 0;
    char resolved[4096];
    ssize_t len = readlink(proc_path, resolved, sizeof(resolved) - 1);
    if (len <= 0) return 0;
    resolved[len] = '\0';
    size_t s_len = strlen(suffix);
    if ((size_t)len < s_len) return 0;
    return strcmp(resolved + (size_t)len - s_len, suffix) == 0;
}

static void record_marker(const char* tag) {
    const char* marker = getenv("JDVRIF_FAULT_MARKER");
    if (!marker || marker[0] == '\0') return;
    FILE* f = fopen(marker, "w");
    if (f) {
        fputs(tag, f);
        fclose(f);
    }
}

int linkat(int olddirfd, const char* oldpath, int newdirfd, const char* newpath, int flags) {
    static int (*real_fn)(int, const char*, int, const char*, int) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "linkat");
    if (force_direct_copy()) {
        errno = EPERM;
        return -1;
    }
    return real_fn(olddirfd, oldpath, newdirfd, newpath, flags);
}

int renameat2(int olddirfd, const char* oldpath, int newdirfd, const char* newpath, unsigned int flags) {
    static int (*real_fn)(int, const char*, int, const char*, unsigned int) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "renameat2");
    if (force_direct_copy()) {
        errno = EINVAL;
        return -1;
    }
    return real_fn(olddirfd, oldpath, newdirfd, newpath, flags);
}

int link(const char* oldpath, const char* newpath) {
    static int (*real_fn)(const char*, const char*) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "link");
    if (force_direct_copy()) {
        errno = EPERM;
        return -1;
    }
    return real_fn(oldpath, newpath);
}

int fsync(int fd) {
    static int (*real_fn)(int) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "fsync");
    const char* m = fault_mode();
    if (!fired &&
        (strcmp(m, "fsync_eio") == 0 || strcmp(m, "fsync_eio_replaced") == 0) &&
        fd_matches_target(fd)) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
            fired = 1;
            if (strcmp(m, "fsync_eio_replaced") == 0) {
                const char* name = getenv("JDVRIF_FAULT_TARGET_NAME");
                if (name && name[0] != '\0') {
                    char moved[512];
                    snprintf(moved, sizeof(moved), "%s.moved", name);
                    (void)rename(name, moved);
                    FILE* f = fopen(name, "wb");
                    if (f) {
                        fputs("BYSTANDER_KEEP", f);
                        fclose(f);
                    }
                }
            }
            record_marker(m);
            errno = EIO;
            return -1;
        }
    }
    return real_fn(fd);
}

int close(int fd) {
    static int (*real_fn)(int) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "close");
    const char* m = fault_mode();
    if (!fired && strcmp(m, "close_eio") == 0 && fd_matches_target(fd)) {
        int flags = fcntl(fd, F_GETFL);
        if (flags >= 0 && (flags & O_PATH) == 0) {
            struct stat st;
            if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
                fired = 1;
                (void)real_fn(fd);
                record_marker(m);
                errno = EIO;
                return -1;
            }
        }
    }
    return real_fn(fd);
}
""")
    cc = os.environ.get("CC", "cc")
    compile_shim = subprocess.run(
        [cc, "-O2", "-Wall", "-Wextra", "-shared", "-fPIC", shim_c, "-o", shim_so, "-ldl"],
        capture_output=True,
        text=True,
    )
    assert compile_shim.returncode == 0, f"[2.10] shim build failed:\n{compile_shim.stderr}"

    cov_210 = os.path.join(tmp, "210_cov.jpg")
    Image.new("RGB", (512, 512), (90, 140, 190)).save(cov_210, "JPEG", quality=85)
    pay_210 = os.path.join(tmp, "secret_2_10.txt")
    pay_210_bytes = b"TOP_SECRET_RECOVERED_PLAINTEXT_2_10\n" * 128
    open(pay_210, "wb").write(pay_210_bytes)
    wd_210_c = os.path.join(tmp, "wd_210_conceal")
    os.mkdir(wd_210_c)
    c210 = subprocess.run([BIN, "conceal", cov_210, pay_210], cwd=wd_210_c, capture_output=True, text=True)
    assert c210.returncode == 0, f"[2.10] conceal failed:\n{c210.stdout}\n{c210.stderr}"
    km210 = re.search(r"Recovery KEY: \[\*\*\*([^*]+)\*\*\*\]", c210.stdout)
    assert km210
    outs210 = [x for x in os.listdir(wd_210_c) if x.startswith("jrif_") and x.endswith(".jpg")]
    assert len(outs210) == 1
    emb_210 = os.path.join(wd_210_c, outs210[0])

    for fault_name in ("fsync_eio", "close_eio", "fsync_eio_replaced"):
        rd_210 = os.path.join(tmp, f"rd_210_{fault_name}")
        os.mkdir(rd_210)
        marker_path = os.path.join(tmp, f"marker_210_{fault_name}.txt")
        env = dict(os.environ)
        env["LD_PRELOAD"] = shim_so
        env["JDVRIF_FORCE_DIRECT_COPY"] = "1"
        env["JDVRIF_DIRECT_COPY_FAULT"] = fault_name
        env["JDVRIF_FAULT_TARGET_SUFFIX"] = "/secret_2_10.txt"
        env["JDVRIF_FAULT_TARGET_NAME"] = "secret_2_10.txt"
        env["JDVRIF_FAULT_MARKER"] = marker_path
        asan_opts = env.get("ASAN_OPTIONS", "")
        env["ASAN_OPTIONS"] = (asan_opts + ":" if asan_opts else "") + "verify_asan_link_order=0"

        r210 = subprocess.run(
            [BIN, "recover", emb_210],
            cwd=rd_210,
            input=km210.group(1) + "\n",
            env=env,
            capture_output=True,
            text=True,
        )
        assert r210.returncode != 0, f"[2.10:{fault_name}] recover unexpectedly succeeded:\n{r210.stdout}\n{r210.stderr}"
        assert os.path.exists(marker_path) and open(marker_path).read() == fault_name, (
            f"[2.10:{fault_name}] injected fault did not fire:\nstdout={r210.stdout}\nstderr={r210.stderr}"
        )
        assert "Complete! Please check your file." not in r210.stdout
        dest_210 = os.path.join(rd_210, "secret_2_10.txt")
        if fault_name == "fsync_eio_replaced":
            assert open(dest_210, "rb").read() == b"BYSTANDER_KEEP", (
                f"[2.10:{fault_name}] bystander file was corrupted or deleted"
            )
            assert open(dest_210 + ".moved", "rb").read() == pay_210_bytes
        else:
            assert not os.path.exists(dest_210), (
                f"[2.10:{fault_name}] failed recovery left plaintext behind at {dest_210}"
            )
        leftovers = [x for x in os.listdir(rd_210) if x.startswith(".jdvrif_")]
        assert not leftovers, f"[2.10:{fault_name}] leftover staging/temp files: {leftovers}"
    print("  [2.10 CLI] Direct-copy recovery fsync/close failure cleanup (and bystander preservation) passed")

    # --- CLI Test 2.11: Compression is bounded by the platform budget (performance review item 1) ---
    def conceal_expect_fail(opt: str, cover_p: str, payload_p: str, tag: str) -> subprocess.CompletedProcess:
        wd = os.path.join(tmp, f"wd_{tag}")
        os.mkdir(wd)
        r = subprocess.run([BIN, "conceal", opt, cover_p, payload_p], cwd=wd, capture_output=True, text=True)
        assert r.returncode != 0, f"[{tag}] conceal unexpectedly succeeded:\n{r.stdout}"
        assert "Recovery KEY" not in r.stdout, f"[{tag}] KEY delivered for a rejected conceal"
        left = os.listdir(wd)
        assert not left, f"[{tag}] rejected conceal left files behind: {left}"
        return r

    def conceal_expect_ok(opt: str, cover_p: str, payload_p: str, tag: str) -> subprocess.CompletedProcess:
        wd = os.path.join(tmp, f"wd_{tag}")
        os.mkdir(wd)
        r = subprocess.run([BIN, "conceal", opt, cover_p, payload_p], cwd=wd, capture_output=True, text=True)
        assert r.returncode == 0, f"[{tag}] conceal failed:\n{r.stdout}\n{r.stderr}"
        return r

    rng211 = random.Random(211)
    cov_211 = os.path.join(tmp, "211_noise_cover.jpg")
    Image.frombytes("RGB", (1024, 768), rng211.randbytes(1024 * 768 * 3)).save(cov_211, "JPEG", quality=90)

    # (a) Bluesky, 64 MiB incompressible: rejected after the first slice or
    # block, with a lower bound far below the input size, and nothing published.
    pay_211_rand = os.path.join(tmp, "r64.bin")
    open(pay_211_rand, "wb").write(os.urandom(64 * 1024 * 1024))
    r211a = conceal_expect_fail("-b", cov_bsky, pay_211_rand, "211_bsky_rand")
    m211a = re.search(r"Encrypted payload is at least (\d+) bytes, above the 175245-byte limit", r211a.stderr)
    assert m211a, f"[2.11a] missing lower-bound Bluesky error:\n{r211a.stderr}"
    assert 175245 < int(m211a.group(1)) < 8 * 1024 * 1024, f"[2.11a] compression did not stop early: {m211a.group(1)}"
    assert "✗ stopped: the compressed payload cannot fit the" in r211a.stdout, r211a.stdout

    # (b) Bluesky, 64 MiB of zeros: a large but compressible file is still accepted.
    pay_211_zeros = os.path.join(tmp, "z64.bin")
    open(pay_211_zeros, "wb").write(bytes(64 * 1024 * 1024))
    conceal_and_recover(cov_bsky, pay_211_zeros, ["-b"], "211_bsky_zeros")
    os.remove(pay_211_zeros)

    # (c) Reddit, 16 MiB incompressible: lower-bound diagnostic, nothing published.
    pay_211_r16 = os.path.join(tmp, "r16.bin")
    open(pay_211_r16, "wb").write(os.urandom(16 * 1024 * 1024))
    r211c = conceal_expect_fail("-r", cov_211, pay_211_r16, "211_reddit_rand")
    m211c = re.search(
        r"Stored payload exceeds this cover image's capacity \(at least (\d+) bytes, against a maximum of (\d+) bytes",
        r211c.stderr)
    assert m211c, f"[2.11c] missing lower-bound carrier error:\n{r211c.stderr}"
    assert int(m211c.group(2)) < int(m211c.group(1)) < 16 * 1024 * 1024, f"[2.11c] bad bounds: {m211c.groups()}"
    assert re.search(r"Stored payload size:\s+at least \d+ bytes \(compression stopped", r211c.stdout), r211c.stdout
    os.remove(pay_211_r16)
    os.remove(pay_211_rand)

    # (d) X-Twitter exact fit and one byte over. Random data never shrinks, so
    # the original form is stored: at the maximum it fits; one byte more and
    # neither form fits, and the figures stay exact.
    cov_211_x = os.path.join(tmp, "211_x_cover.jpg")
    make_patch_cover(200, cov_211_x)
    pay_211_x = os.path.join(tmp, "q.bin")
    x_rand = rng211.randbytes(64 * 1024)
    open(pay_211_x, "wb").write(x_rand)
    r211d = conceal_expect_fail("-x", cov_211_x, pay_211_x, "211_x_probe")
    m211d = re.search(r"against a maximum of (\d+) bytes? for this filename", r211d.stderr)
    assert m211d, f"[2.11d] missing maximum:\n{r211d.stderr}"
    x_max = int(m211d.group(1))
    assert 100 < x_max < 60 * 1024, f"[2.11d] unexpected X maximum {x_max}"
    open(pay_211_x, "wb").write(x_rand[:x_max])
    conceal_and_recover(cov_211_x, pay_211_x, ["-x"], "211_x_exact")
    open(pay_211_x, "wb").write(x_rand[:x_max + 1])
    r211d_over = conceal_expect_fail("-x", cov_211_x, pay_211_x, "211_x_over")
    assert (f"Stored payload of {x_max + 1} bytes exceeds this cover image's capacity by 1 byte."
            in r211d_over.stderr), r211d_over.stderr

    # (e) Bluesky with a cover near 2,000,000 bytes: the budget is tightened by
    # cover space below the ciphertext ceiling. Exact fit recovers; one byte
    # over is refused with the image-size error, and nothing is published.
    cov_211_big = os.path.join(tmp, "211_bsky_big_cover.jpg")
    noise_big = random.Random(2111).randbytes(1450 * 1450 * 3)
    for q in (90, 89, 91, 88, 92, 87):
        buf = io.BytesIO()
        Image.frombytes("RGB", (1450, 1450), noise_big).save(buf, "JPEG", quality=q, subsampling=2)
        if 1_860_000 < len(buf.getvalue()) < 1_960_000:
            open(cov_211_big, "wb").write(buf.getvalue())
            break
    else:
        raise AssertionError("[2.11e] could not build a near-limit Bluesky cover")
    pay_211_b = os.path.join(tmp, "b.bin")
    b_rand = rng211.randbytes(200_000)
    open(pay_211_b, "wb").write(b_rand[:150_000])
    r211e = conceal_expect_fail("-b", cov_211_big, pay_211_b, "211_bsky_big_probe")
    m211e = re.search(r"cannot fit the (\d+)-byte maximum for this cover and filename", r211e.stdout)
    assert m211e, f"[2.11e] missing Bluesky maximum:\n{r211e.stdout}"
    b_max = int(m211e.group(1))
    assert b_max < 175_000, f"[2.11e] cover space did not tighten the budget: {b_max}"
    assert "Final output image exceeds the 2,000,000-byte limit for the Bluesky platform." in r211e.stderr, r211e.stderr
    # Calibrate the random prefix so the compressed payload is exactly b_max
    # (one encryption frame: 4-byte length + 17-byte tag, plus the filename prefix).
    frame_overhead = 1 + len("b.bin") + 4 + 17
    b_n = b_max - 64
    for attempt in range(4):
        open(pay_211_b, "wb").write(b_rand[:b_n])
        r_cal = conceal_expect_ok("-b", cov_211_big, pay_211_b, f"211_bsky_big_cal{attempt}")
        stored = int(re.search(r"(\d+) of 175245 bytes used", r_cal.stdout).group(1)) - frame_overhead
        if stored == b_max:
            break
        b_n += b_max - stored
    else:
        raise AssertionError(f"[2.11e] could not calibrate an exact-fit payload (last stored {stored}, max {b_max})")
    m_size = re.search(r"(\d+) of 2000000 bytes \(", r_cal.stdout)
    assert m_size and int(m_size.group(1)) <= 2_000_000, r_cal.stdout
    conceal_and_recover(cov_211_big, pay_211_b, ["-b"], "211_bsky_big_exact")
    open(pay_211_b, "wb").write(b_rand[:b_n + 1])
    r211e_over = conceal_expect_fail("-b", cov_211_big, pay_211_b, "211_bsky_big_over")
    assert ("Final output image exceeds the 2,000,000-byte limit for the Bluesky platform."
            in r211e_over.stderr), r211e_over.stderr
    print("  [2.11 CLI] Budget-bounded compression (early rejection, compressible acceptance, "
          "exact fit / one over, cover-space budget, no publication) passed")

    # --- CLI Test 2.12: Smoothed default compression threshold, container verification, >2 GiB cap ---
    def conceal_default_capture(cover_p: str, payload_p: str, tag: str):
        wd = os.path.join(tmp, f"wd_{tag}")
        os.mkdir(wd)
        c = subprocess.run([BIN, "conceal", cover_p, payload_p], cwd=wd, capture_output=True, text=True)
        assert c.returncode == 0, f"[{tag}] conceal failed:\n{c.stdout}\n{c.stderr}"
        km = re.search(r"Recovery KEY: \[\*\*\*([^*]+)\*\*\*\]", c.stdout)
        assert km, f"[{tag}] missing recovery KEY:\n{c.stdout}"
        outs = [x for x in os.listdir(wd) if x.startswith("jrif_") and x.endswith(".jpg")]
        assert len(outs) == 1, f"[{tag}] unexpected outputs: {outs}"
        emb = os.path.join(wd, outs[0])
        return c, emb, km.group(1), wd

    def recover_and_compare(emb_p: str, key: str, expected_path: str, tag: str) -> None:
        rd = os.path.join(tmp, f"rd_{tag}")
        os.mkdir(rd)
        r = subprocess.run([BIN, "recover", emb_p], cwd=rd, input=key + "\n", capture_output=True, text=True)
        assert r.returncode == 0, f"[{tag}] recover failed:\n{r.stdout}\n{r.stderr}"
        rec = os.path.join(rd, os.path.basename(expected_path))
        assert sha256_file(rec) == sha256_file(expected_path), f"[{tag}] recovered payload mismatch"
        os.remove(rec)

    cov_212 = os.path.join(tmp, "212_cover.jpg")
    Image.new("RGB", (640, 480), (60, 110, 150)).save(cov_212, "JPEG", quality=85)

    # (a) Paired 10 MiB and 10 MiB + 1B random default conceals: both bypass via
    #     staggered sampling and recover byte-for-byte.
    rng212 = random.Random(270)
    rand_10m_plus = rng212.randbytes(10 * 1024 * 1024 + 1)
    for label, sz in (("212_10m", 10 * 1024 * 1024), ("212_10m_p1", 10 * 1024 * 1024 + 1)):
        p = os.path.join(tmp, f"{label}.bin")
        open(p, "wb").write(rand_10m_plus[:sz])
        c, emb, key, _ = conceal_default_capture(cov_212, p, label)
        assert "skipped (samples of the file do not compress)." in c.stdout, f"[{label}]\n{c.stdout}"
        recover_and_compare(emb, key, p, label)
        os.remove(emb)
        os.remove(p)

    # (b) Review's 8 MiB uneven payload (32 random 32 KiB windows on /31 grid in zeros):
    #     must compress (not bypass!), fit < 2,000,000 bytes (Mastodon & Bluesky), and recover.
    win = 32 * 1024
    uneven_n = 8 * 1024 * 1024
    uneven_buf = bytearray(uneven_n)
    stride31 = (uneven_n - win) // 31
    for i in range(32):
        uneven_buf[i * stride31 : i * stride31 + win] = rng212.randbytes(win)
    p_uneven = os.path.join(tmp, "uneven8.bin")
    open(p_uneven, "wb").write(uneven_buf)
    c_un, emb_un, key_un, _ = conceal_default_capture(cov_212, p_uneven, "212_uneven8")
    assert "skipped (" not in c_un.stdout, f"[2.12b] uneven payload bypassed:\n{c_un.stdout}"
    assert "smaller)." in c_un.stdout, f"[2.12b] expected compression reduction:\n{c_un.stdout}"
    assert os.path.getsize(emb_un) < 2_000_000, f"[2.12b] output bloated: {os.path.getsize(emb_un)}"
    assert " ✓ Mastodon" in c_un.stdout and " ✓ Bluesky" in c_un.stdout, c_un.stdout
    recover_and_compare(emb_un, key_un, p_uneven, "212_uneven8")
    os.remove(emb_un)
    os.remove(p_uneven)

    # (c) 12 MiB stored-zeros ZIP must NOT bypass; shrinks to < 500 KiB (Tumblr, Mastodon, Bluesky).
    #     12 MiB deflate-compressed random ZIP verifies incompressible and reports ZIP header bypass.
    p_zip0 = os.path.join(tmp, "stored0.zip")
    with zipfile.ZipFile(p_zip0, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("zeros.bin", bytes(12 * 1024 * 1024))
    c_z0, emb_z0, key_z0, _ = conceal_default_capture(cov_212, p_zip0, "212_zip_stored")
    assert "skipped (" not in c_z0.stdout, f"[2.12c] stored-zeros ZIP bypassed:\n{c_z0.stdout}"
    assert os.path.getsize(emb_z0) < 500_000, f"[2.12c] stored-zeros ZIP bloated: {os.path.getsize(emb_z0)}"
    assert " ✓ Tumblr" in c_z0.stdout and " ✓ Mastodon" in c_z0.stdout and " ✓ Bluesky" in c_z0.stdout, c_z0.stdout
    recover_and_compare(emb_z0, key_z0, p_zip0, "212_zip_stored")
    os.remove(emb_z0)
    os.remove(p_zip0)

    p_zipr = os.path.join(tmp, "deflated.zip")
    with zipfile.ZipFile(p_zipr, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("rand.bin", rng212.randbytes(12 * 1024 * 1024))
    c_zr, emb_zr, key_zr, _ = conceal_default_capture(cov_212, p_zipr, "212_zip_deflated")
    assert "skipped (file header shows ZIP data, already compressed)." in c_zr.stdout, c_zr.stdout
    recover_and_compare(emb_zr, key_zr, p_zipr, "212_zip_deflated")
    os.remove(emb_zr)
    os.remove(p_zipr)

    # (d) The JPEG header skips compression even for compressible padding.
    p_jpgz = os.path.join(tmp, "padded.jpg")
    jpgz = bytearray(10 * 1024 * 1024 + 512 * 1024)
    jpgz[0:4] = b"\xff\xd8\xff\xe0"
    open(p_jpgz, "wb").write(jpgz)
    c_def, emb_def, key_def, _ = conceal_default_capture(cov_212, p_jpgz, "212_jpg_default")
    assert "skipped (file header shows JPEG data, already compressed)." in c_def.stdout, c_def.stdout
    assert os.path.getsize(emb_def) > 10 * 1024 * 1024, os.path.getsize(emb_def)
    recover_and_compare(emb_def, key_def, p_jpgz, "212_jpg_default")
    os.remove(emb_def)
    os.remove(p_jpgz)

    # (e) Over-2-GiB sparse uneven file where ALL 16 sampler windows hold random data:
    #     bypass MUST be suppressed because raw exceeds the 2 GiB output cap, so full
    #     compression runs and succeeds with a small embedded JPEG (< 10 MiB).
    p_sparse = os.path.join(tmp, "sparse_2g.bin")
    sparse_size = 2_200_000_000  # ~2.05 GiB (> 2 GiB MAX_SIZE_CONCEAL, < 3 GiB MAX_FILE_SIZE)
    all_16_nums = (3, 7, 11, 15, 19, 24, 28, 32, 36, 41, 45, 49, 53, 58, 62, 65)
    span_2g = sparse_size - win
    with open(p_sparse, "wb") as f:
        f.truncate(sparse_size)
        for k in all_16_nums:
            off = (span_2g // 67) * k + ((span_2g % 67) * k) // 67
            f.seek(off)
            f.write(rng212.randbytes(win))
    try:
        c_2g, emb_2g, _, _ = conceal_default_capture(cov_212, p_sparse, "212_sparse_2g")
        assert "skipped (" not in c_2g.stdout, f"[2.12e] >2 GiB file bypassed:\n{c_2g.stdout}"
        assert os.path.getsize(emb_2g) < 10 * 1024 * 1024, f"[2.12e] unexpected size: {os.path.getsize(emb_2g)}"
        os.remove(emb_2g)
    finally:
        if os.path.exists(p_sparse):
            os.remove(p_sparse)

    print("  [2.12 CLI] Default threshold smoothing, container verification, and >2 GiB cap override passed")

    # --- CLI Test 2.13: Deferred default cover transform & encoding from stored size (performance review item 3) ---
    def read_jpeg_sof(path: str) -> tuple[int, int, int]:
        data = open(path, "rb").read()
        assert data[:2] == b"\xff\xd8", f"{path}: missing SOI"
        p = 2
        while p + 2 <= len(data):
            while p < len(data) and data[p] == 0xFF:
                p += 1
            assert p < len(data), f"{path}: truncated marker"
            m = data[p]
            p += 1
            if m in (0x01, 0xD8, 0xD9) or (0xD0 <= m <= 0xD7):
                continue
            assert p + 2 <= len(data), f"{path}: truncated segment length"
            ln = struct.unpack(">H", data[p:p + 2])[0]
            assert ln >= 2 and p + ln <= len(data), f"{path}: invalid segment length {ln}"
            if m in (0xC0, 0xC1, 0xC2):
                h, w = struct.unpack(">HH", data[p + 3:p + 7])
                return m, w, h
            if m == 0xDA:
                break
            p += ln
        raise AssertionError(f"{path}: SOF marker not found")

    # (a) Exact 10 KiB first-segment boundaries (10,240 vs 10,241 B) with 5B and 20B filenames.
    rng213 = random.Random(270)
    rand_213 = rng213.randbytes(17000)
    for tag, fname, sz, expect_prog in [
        ("213_short_fit", "a.bin", 9366, True),
        ("213_short_over", "a.bin", 9367, False),
        ("213_long_fit", "1234567890123456.bin", 9351, True),
        ("213_long_over", "1234567890123456.bin", 9366, False),
    ]:
        pdir = os.path.join(tmp, f"p_{tag}")
        os.mkdir(pdir)
        pay_p = os.path.join(pdir, fname)
        open(pay_p, "wb").write(rand_213[:sz])
        c, emb, key, _ = conceal_default_capture(cov_212, pay_p, tag)
        sof, w, h = read_jpeg_sof(emb)
        assert (w, h) == (640, 480), f"[{tag}] unexpected dims {(w, h)}"
        assert "Upgrading cover image" not in c.stdout, f"[{tag}] unexpected upgrade pass:\n{c.stdout}"
        assert c.stdout.count("Preparing cover image...") == 1, f"[{tag}] expected 1 cover prep:\n{c.stdout}"
        if expect_prog:
            assert sof == 0xC2, f"[{tag}] expected SOF2, got {hex(sof)}"
            assert "Progressive" in c.stdout and " ✓ X-Twitter" in c.stdout, c.stdout
        else:
            assert sof == 0xC0, f"[{tag}] expected SOF0, got {hex(sof)}"
            assert "Baseline" in c.stdout and "X-Twitter" not in c.stdout, c.stdout
        recover_and_compare(emb, key, pay_p, tag)
        os.remove(emb)

    # (b) 16 KiB source boundaries (16,384 vs 16,385 B): incompressible -> baseline;
    #     compressible (16,384, 16,385, 256 KiB zeros) -> progressive in one pass.
    for tag, data_bytes, expect_prog in [
        ("213_rand_16384", rand_213[:16384], False),
        ("213_rand_16385", rand_213[:16385], False),
        ("213_zero_16384", bytes(16384), True),
        ("213_zero_16385", bytes(16385), True),
        ("213_zero_256k", bytes(256 * 1024), True),
    ]:
        pay_p = os.path.join(tmp, f"{tag}.bin")
        open(pay_p, "wb").write(data_bytes)
        c, emb, key, _ = conceal_default_capture(cov_212, pay_p, tag)
        sof, _, _ = read_jpeg_sof(emb)
        assert "Upgrading cover image" not in c.stdout, f"[{tag}] unexpected upgrade pass:\n{c.stdout}"
        assert c.stdout.count("Preparing cover image...") == 1, f"[{tag}] expected 1 cover prep:\n{c.stdout}"
        if expect_prog:
            assert sof == 0xC2 and " ✓ X-Twitter" in c.stdout, f"[{tag}] sof={hex(sof)}\n{c.stdout}"
        else:
            assert sof == 0xC0 and "X-Twitter" not in c.stdout, f"[{tag}] sof={hex(sof)}\n{c.stdout}"
        recover_and_compare(emb, key, pay_p, tag)
        os.remove(emb)
        os.remove(pay_p)

    # (c) Grayscale, custom ICC (Display P3 Tier 1 & >716B 3D CLUT Tier 3), and
    #     EXIF Orientation 6 covers across both <= 10 KiB (progressive) and > 10 KiB (baseline).
    pay_213_small = os.path.join(tmp, "213_small.txt")
    open(pay_213_small, "wb").write(b"deferred cover encoding test\n" * 8)
    pay_213_large = os.path.join(tmp, "213_large.bin")
    open(pay_213_large, "wb").write(rand_213[:12000])

    cov_213_gray = os.path.join(tmp, "213_gray_g18.jpg")
    Image.new("L", (640, 480), 128).save(cov_213_gray, "JPEG", quality=90, icc_profile=gray_g18_compact)
    cov_213_p3 = os.path.join(tmp, "213_p3.jpg")
    Image.new("RGB", (640, 480), (210, 80, 160)).save(cov_213_p3, "JPEG", quality=90, subsampling=0, icc_profile=p3_icc)
    cov_213_clut = os.path.join(tmp, "213_clut.jpg")
    Image.new("RGB", (640, 480), (210, 80, 160)).save(cov_213_clut, "JPEG", quality=90, subsampling=0, icc_profile=make_clut_p3_icc(False))

    for kind, cov_p, exp_dims, tol, check_orient, check_gray in [
        ("gray", cov_213_gray, (640, 480), 1, False, True),
        ("p3", cov_213_p3, (640, 480), 1, False, False),
        ("clut", cov_213_clut, (640, 480), 4, False, False),
        ("rot6", cov_bsky_rot, (480, 640), 2, True, False),
    ]:
        orig_cm = color_managed_srgb_pixel(cov_p, (100, 100)) if not check_orient else None
        for sz_tag, pay_p, expect_prog in [
            ("prog", pay_213_small, True),
            ("base", pay_213_large, False),
        ]:
            tag = f"213_{kind}_{sz_tag}"
            c, emb, key, _ = conceal_default_capture(cov_p, pay_p, tag)
            sof, w, h = read_jpeg_sof(emb)
            assert (w, h) == exp_dims, f"[{tag}] dims={(w, h)}, expected={exp_dims}"
            assert sof == (0xC2 if expect_prog else 0xC0), f"[{tag}] sof={hex(sof)}"
            if expect_prog:
                assert " ✓ X-Twitter" in c.stdout, c.stdout
            else:
                assert "X-Twitter" not in c.stdout, c.stdout
            if check_orient:
                assert "EXIF orientation applied" in c.stdout, c.stdout
            if check_gray:
                emb_im = Image.open(emb)
                assert emb_im.mode == "L" and emb_im.info.get("icc_profile", b"")[12:20] == b"mntrGRAY"
                assert "Grayscale" in c.stdout, c.stdout
            if orig_cm is not None:
                assert_rgb_close(color_managed_srgb_pixel(emb, (100, 100)), orig_cm, tol, tag)
            recover_and_compare(emb, key, pay_p, tag)
            os.remove(emb)

    # Also verify EXIF orientation + Display P3 ICC survive the actual baseline->progressive
    # near-4-MiB retry path (with an incompressible > 10 KiB payload).
    c_213_retry, emb_213_retry, key_213_retry, _ = conceal_default_capture(
        cov_24_p3_rot, pay_rand24k, "213_retry_p3_rot"
    )
    assert read_jpeg_sof(emb_213_retry)[0] == 0xC2, "[213_retry] expected progressive fallback SOF2"
    assert "EXIF orientation applied" in c_213_retry.stdout, c_213_retry.stdout
    retry_icc = Image.open(emb_213_retry).info.get("icc_profile")
    assert retry_icc is not None and "Display P3".encode("utf-16-be") in retry_icc, "[213_retry] lost P3 ICC"
    recover_and_compare(emb_213_retry, key_213_retry, pay_rand24k, "213_retry_p3_rot")
    os.remove(emb_213_retry)

    # (d) Up-front cover error ordering: Q100 and >4096px covers fail before payload compression.
    cov_213_q100 = os.path.join(tmp, "213_q100.jpg")
    Image.new("RGB", (512, 512), (80, 120, 160)).save(cov_213_q100, "JPEG", quality=100)
    cov_213_wide = os.path.join(tmp, "213_wide4097.jpg")
    Image.new("RGB", (4097, 512), (80, 120, 160)).save(cov_213_wide, "JPEG", quality=85)
    pay_213_64m = os.path.join(tmp, "213_zeros64m.bin")
    open(pay_213_64m, "wb").write(bytes(64 * 1024 * 1024))
    try:
        for tag, bad_cov, err_needle in [
            ("213_err_q100", cov_213_q100, "exceeds maximum (97)"),
            ("213_err_wide", cov_213_wide, "exceed the safe cover-image limit"),
        ]:
            wd = os.path.join(tmp, f"wd_{tag}")
            os.mkdir(wd)
            r = subprocess.run([BIN, "conceal", bad_cov, pay_213_64m], cwd=wd, capture_output=True, text=True)
            assert r.returncode != 0, f"[{tag}] unexpectedly succeeded"
            assert err_needle in r.stderr, f"[{tag}] unexpected stderr:\n{r.stderr}"
            assert "Compressing data file" not in r.stdout, f"[{tag}] compressed before cover check:\n{r.stdout}"
            assert not os.listdir(wd), f"[{tag}] left files behind: {os.listdir(wd)}"
    finally:
        if os.path.exists(pay_213_64m):
            os.remove(pay_213_64m)

    print("  [2.13 CLI] Deferred default cover transform, 10 KiB / 16 KiB boundaries, ICC/EXIF/grayscale, retry & error ordering passed")

    # --- CLI Test 2.14: JDVRIF_DEFLATE_THREADS caps parallel deflate independently of OMP_* (performance review item 4) ---
    def conceal_env_capture(payload_p: str, env_over: dict, tag: str):
        wd = os.path.join(tmp, f"wd_{tag}")
        os.mkdir(wd)
        env = dict(os.environ)
        for k in ("JDVRIF_DEFLATE_THREADS", "OMP_NUM_THREADS", "OMP_THREAD_LIMIT"):
            env.pop(k, None)
        env.update(env_over)
        c = subprocess.run([BIN, "conceal", cov_212, payload_p], cwd=wd, env=env, capture_output=True, text=True)
        assert c.returncode == 0, f"[{tag}] conceal failed:\n{c.stdout}\n{c.stderr}"
        km = re.search(r"Recovery KEY: \[\*\*\*([^*]+)\*\*\*\]", c.stdout)
        outs = [x for x in os.listdir(wd) if x.startswith("jrif_") and x.endswith(".jpg")]
        assert km and len(outs) == 1, f"[{tag}] missing key or output:\n{c.stdout}"
        return os.path.join(wd, outs[0]), km.group(1)

    if len(os.sched_getaffinity(0)) >= 3:
        rng214 = random.Random(214)
        mixed214 = b"".join(rng214.randbytes(8192) + bytes(8192) for _ in range(1300))  # ~20.3 MiB
        p214 = os.path.join(tmp, "mixed214.bin")
        open(p214, "wb").write(mixed214)
        sizes214 = {}
        for tag, env_over in [
            ("214_default", {}),
            ("214_three", {"JDVRIF_DEFLATE_THREADS": "3"}),
            ("214_omp_one", {"OMP_NUM_THREADS": "1", "OMP_THREAD_LIMIT": "1"}),
            ("214_bad", {"JDVRIF_DEFLATE_THREADS": "0"}),
            ("214_one", {"JDVRIF_DEFLATE_THREADS": "1"}),
        ]:
            emb, key = conceal_env_capture(p214, env_over, tag)
            sizes214[tag] = os.path.getsize(emb)
            recover_and_compare(emb, key, p214, tag)
            os.remove(emb)
        # The sliced stream does not depend on the team size, and the carriers'
        # OMP_* settings and malformed values do not change the deflate team.
        for tag in ("214_three", "214_omp_one", "214_bad"):
            assert sizes214[tag] == sizes214["214_default"], f"[2.14] {tag} size differs: {sizes214}"
        # One worker takes the whole-buffer libdeflate path instead (a different stream).
        assert sizes214["214_one"] != sizes214["214_default"], f"[2.14] one worker did not leave the sliced path: {sizes214}"
        os.remove(p214)
        print("  [2.14 CLI] JDVRIF_DEFLATE_THREADS team cap (1 / 3 / default), OMP_* independence, malformed value passed")
    else:
        print("  [2.14 CLI] deflate worker limit skipped (fewer than 3 CPUs)")

    # --- CLI Test 2.15: the cover status line says what happened to the source ICC profile (security review 1) ---
    # Each output is checked independently of the message: a retained profile's
    # description is readable in the public bytes; a rebuilt or converted one's is not.
    def conceal_capture(cover_p: str, payload_p: str, mode_args: list[str], tag: str, env_over=None):
        wd = os.path.join(tmp, f"wd_{tag}")
        os.mkdir(wd)
        env = {k: v for k, v in os.environ.items() if not k.startswith("JDVRIF_")}
        env.update(env_over or {})
        c = subprocess.run([BIN, "conceal", *mode_args, cover_p, payload_p], cwd=wd, env=env,
                           capture_output=True, text=True)
        assert c.returncode == 0, f"[{tag}] conceal failed:\n{c.stdout}\n{c.stderr}"
        km = re.search(r"Recovery KEY: \[\*\*\*([^*]+)\*\*\*\]", c.stdout)
        outs = [x for x in os.listdir(wd) if x.startswith("jrif_") and x.endswith(".jpg")]
        assert km and len(outs) == 1, f"[{tag}] missing key or output:\n{c.stdout}"
        return os.path.join(wd, outs[0]), km.group(1), c

    def cover_status(stdout: str, tag: str) -> str:
        lines = [l for l in stdout.splitlines() if "quantization" in l and l.startswith(" ✓ ")]
        assert len(lines) == 1, f"[{tag}] expected one cover status line:\n{stdout}"
        return lines[0]

    RETAINED = "source ICC colour profile retained, other metadata removed."
    REBUILT = "source ICC colour data retained in a rebuilt profile, other metadata removed."
    TO_SRGB = "colours converted to sRGB (source ICC profile dropped), metadata removed."
    for tag, mode, icc_bytes, desc, orient, mode_args, clause, desc_public in [
        ("215_untagged", "RGB", None, None, 0, [], "Q90 quantization, metadata removed.", False),
        ("215_verbatim", "RGB", p3_icc, "Display P3", 0, [], RETAINED, True),
        ("215_verbatim_rot", "RGB", p3_icc, "Display P3", 6, [], "EXIF orientation applied, " + RETAINED, True),
        ("215_rebuilt", "RGB", a98_large_icc, "Adobe RGB 1998 Large", 0, [], REBUILT, False),
        ("215_converted", "RGB", make_clut_p3_icc(False), "CLUT P3", 0, [], TO_SRGB, False),
        ("215_gray_verbatim", "L", gray_g18_compact, "Gray Gamma 1.8", 0, [], RETAINED, True),
        ("215_gray_rebuilt", "L", gray_g18_large, "Gray Gamma 1.8 Large", 0, [], REBUILT, False),
        ("215_gray_untagged", "L", None, None, 0, [], "Q90 quantization, metadata removed.", False),
        # Bluesky and Reddit never carry a source profile into the output.
        ("215_bluesky", "RGB", p3_icc, "Display P3", 0, ["-b"], "Q90 quantization, metadata removed.", False),
        ("215_reddit", "RGB", p3_icc, "Display P3", 0, ["-r"], "quantization, metadata removed.", False),
    ]:
        cov = os.path.join(tmp, f"{tag}.jpg")
        im = Image.new(mode, (512, 512), 128 if mode == "L" else (128, 189, 119))
        save_kw = {"format": "JPEG", "quality": 90}
        if mode == "RGB":
            save_kw["subsampling"] = 0
        if icc_bytes is not None:
            save_kw["icc_profile"] = icc_bytes
        buf = io.BytesIO()
        im.save(buf, **save_kw)
        data = buf.getvalue()
        open(cov, "wb").write(add_exif_orientation(data, orient) if orient else data)
        if desc:
            assert desc.encode("utf-16-be") in open(cov, "rb").read(), f"[{tag}] fixture lacks its description"
        emb, key, c = conceal_capture(cov, pay_small, mode_args, tag)
        status = cover_status(c.stdout, tag)
        assert status.endswith(clause), f"[{tag}] status {status!r} does not end with {clause!r}"
        if "retained" not in clause:
            assert "retained" not in status, f"[{tag}] status claims retention: {status!r}"
        public = open(emb, "rb").read()
        if desc:
            assert (desc.encode("utf-16-be") in public) == desc_public, (
                f"[{tag}] source description public={desc.encode('utf-16-be') in public}, expected {desc_public}")
        if not mode_args:
            recover_and_compare(emb, key, pay_small, tag)
    print("  [2.15 CLI] ICC status line (retained / rebuilt / converted / none; grey, rotated, -b, -r) and public bytes passed")

    # --- CLI Test 2.16: local resource ceilings (security review 5) ---
    def recover_env(emb_p: str, key: str, env_over: dict, tag: str, preexec=None):
        rd = os.path.join(tmp, f"rd_{tag}")
        os.mkdir(rd)
        env = {k: v for k, v in os.environ.items() if not k.startswith("JDVRIF_")}
        env.update(env_over)
        r = subprocess.run([BIN, "recover", emb_p], cwd=rd, env=env, input=key + "\n",
                           capture_output=True, text=True, preexec_fn=preexec)
        return r, rd

    cov_216 = os.path.join(tmp, "216_cover.jpg")
    Image.frombytes("RGB", (64, 48), random.Random(216).randbytes(64 * 48 * 3)).resize((1024, 768)).save(
        cov_216, "JPEG", quality=90)
    raw_216 = os.path.join(tmp, "raw216.bin")
    open(raw_216, "wb").write(random.Random(2160).randbytes(4096))       # stored raw
    comp_216 = os.path.join(tmp, "comp216.txt")
    open(comp_216, "wb").write(b"jdvrif ceiling test\n" * 3277)          # 65,540 bytes, stored compressed
    for label, payload_p in (("raw", raw_216), ("comp", comp_216)):
        n = os.path.getsize(payload_p)
        emb, key, c = conceal_capture(cov_216, payload_p, [], f"216_{label}")
        # Exact fit recovers; one byte under refuses, names the setting, and publishes nothing.
        r, rd = recover_env(emb, key, {"JDVRIF_MAX_RECOVERED_BYTES": str(n)}, f"216_{label}_fit")
        assert r.returncode == 0, f"[2.16 {label}] exact ceiling refused:\n{r.stdout}\n{r.stderr}"
        assert sha256_file(os.path.join(rd, os.path.basename(payload_p))) == sha256_file(payload_p)
        r, rd = recover_env(emb, key, {"JDVRIF_MAX_RECOVERED_BYTES": str(n - 1)}, f"216_{label}_over")
        assert r.returncode == 1 and (
            f"Recovered data exceeds the local limit of {n - 1} bytes set by JDVRIF_MAX_RECOVERED_BYTES" in r.stderr), (
            f"[2.16 {label}] one byte over:\n{r.stderr}")
        assert os.listdir(rd) == [], f"[2.16 {label}] output published past the ceiling: {os.listdir(rd)}"
        # A failed write (RLIMIT_FSIZE below the output, ceiling above it) fails cleanly too.
        def small_fsize(limit=n // 2):
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            import resource
            resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
        r, rd = recover_env(emb, key, {"JDVRIF_MAX_RECOVERED_BYTES": str(n)}, f"216_{label}_wfail", small_fsize)
        assert r.returncode == 1 and "Write Error" in r.stderr, f"[2.16 {label}] failed write:\n{r.stderr}"
        assert os.listdir(rd) == [], f"[2.16 {label}] failed write left output: {os.listdir(rd)}"
    # Argon2id memory ceiling: below the 64 MiB cost refuses conceal before any
    # work and recovery before the KEY prompt; at the cost both run unchanged.
    emb, key, _ = conceal_capture(cov_216, raw_216, [], "216_kdf_src")
    wd = os.path.join(tmp, "wd_216_kdf63")
    os.mkdir(wd)
    env63 = {k: v for k, v in os.environ.items() if not k.startswith("JDVRIF_")}
    env63["JDVRIF_MAX_KDF_MEMORY_MIB"] = "63"
    c = subprocess.run([BIN, "conceal", cov_216, raw_216], cwd=wd, env=env63, capture_output=True, text=True)
    assert c.returncode == 1 and "needs 64 MiB of memory, above the local limit of 63 MiB" in c.stderr, c.stderr
    assert os.listdir(wd) == [] and "Compressing" not in c.stdout, f"[2.16] conceal did work past the ceiling:\n{c.stdout}"
    r, rd = recover_env(emb, key, {"JDVRIF_MAX_KDF_MEMORY_MIB": "63"}, "216_kdf63")
    assert r.returncode == 1 and "This image's key derivation needs 64 MiB" in r.stderr, r.stderr
    assert "KEY" not in r.stdout and os.listdir(rd) == [], f"[2.16] recovery prompted past the ceiling:\n{r.stdout}"
    for args in (["conceal", "-r", cov_216, raw_216],):
        wd = os.path.join(tmp, "wd_216_kdf63_r")
        os.mkdir(wd)
        c = subprocess.run([BIN, *args], cwd=wd, env=env63, capture_output=True, text=True)
        assert c.returncode == 1 and "needs 64 MiB" in c.stderr and os.listdir(wd) == [], c.stderr
    r, rd = recover_env(emb, key, {"JDVRIF_MAX_KDF_MEMORY_MIB": "64"}, "216_kdf64")
    assert r.returncode == 0, r.stderr
    _, _, c = conceal_capture(cov_216, raw_216, [], "216_kdf64_conceal", {"JDVRIF_MAX_KDF_MEMORY_MIB": "64"})
    # Malformed settings stop the run instead of being ignored; empty means unset.
    for name, value in (("JDVRIF_MAX_RECOVERED_BYTES", "abc"), ("JDVRIF_MAX_RECOVERED_BYTES", "0"),
                        ("JDVRIF_MAX_RECOVERED_BYTES", "-5"), ("JDVRIF_MAX_KDF_MEMORY_MIB", "64M"),
                        ("JDVRIF_MAX_KDF_MEMORY_MIB", " 64"),
                        ("JDVRIF_MAX_KDF_MEMORY_MIB", "99999999999999999999999")):
        env_bad = {k: v for k, v in os.environ.items() if not k.startswith("JDVRIF_")}
        env_bad[name] = value
        b = subprocess.run([BIN, "--info"], env=env_bad, capture_output=True, text=True)
        assert b.returncode == 1 and f"Setting Error: {name} must be a positive whole number" in b.stderr, (
            f"[2.16] {name}={value!r}: rc={b.returncode}\n{b.stderr}")
    env_empty = {k: v for k, v in os.environ.items() if not k.startswith("JDVRIF_")}
    env_empty["JDVRIF_MAX_RECOVERED_BYTES"] = ""
    assert subprocess.run([BIN, "--info"], env=env_empty, capture_output=True).returncode == 0
    print("  [2.16 CLI] recovered-byte ceiling (raw & compressed exact / +1, failed write), KDF memory ceiling, malformed settings passed")

    # --- CLI Test 2.17: key-page locking status and strict hardening (security review 6) ---
    if os.geteuid() != 0:
        import resource

        def no_memlock():
            resource.setrlimit(resource.RLIMIT_MEMLOCK, (0, 0))

        def conceal_nolock(strict: str, tag: str):
            wd = os.path.join(tmp, f"wd_{tag}")
            os.mkdir(wd)
            env = {k: v for k, v in os.environ.items() if not k.startswith("JDVRIF_")}
            env["JDVRIF_STRICT_HARDENING"] = strict
            c = subprocess.run([BIN, "conceal", cov_216, raw_216], cwd=wd, env=env, capture_output=True,
                               text=True, preexec_fn=no_memlock)
            return c, wd

        # Best effort: one warning, then a normal, recoverable run.
        c, wd = conceal_nolock("0", "217_warn")
        assert c.returncode == 0, c.stderr
        assert c.stderr.count("Warning: The system refused to lock key memory against swapping") == 1, c.stderr
        outs = [x for x in os.listdir(wd) if x.startswith("jrif_")]
        km = re.search(r"Recovery KEY: \[\*\*\*([^*]+)\*\*\*\]", c.stdout)
        r, rd = recover_env(os.path.join(wd, outs[0]), km.group(1), {}, "217_warn_rec", no_memlock)
        assert r.returncode == 0 and r.stderr.count("Warning: The system refused to lock key memory") == 1, r.stderr
        # Strict: stop before reading anything, nothing published.
        c, wd = conceal_nolock("1", "217_strict")
        assert c.returncode == 1 and "Hardening Error: The system refused to lock key memory" in c.stderr, c.stderr
        assert os.listdir(wd) == [] and "Cover image" not in c.stdout, f"[2.17] strict run did work:\n{c.stdout}"
        r, rd = recover_env(emb, key, {"JDVRIF_STRICT_HARDENING": "1"}, "217_strict_rec", no_memlock)
        assert r.returncode == 1 and "Hardening Error" in r.stderr and os.listdir(rd) == [], r.stderr
    else:
        print("  [2.17 CLI] mlock refusal cases skipped (running as root)")
    # Strict on a host that allows locking: silent and normal.
    _, _, c = conceal_capture(cov_216, raw_216, [], "217_strict_ok", {"JDVRIF_STRICT_HARDENING": "1"})
    assert c.stderr == "", f"[2.17] strict run on a capable host printed: {c.stderr!r}"
    env_bad = {k: v for k, v in os.environ.items() if not k.startswith("JDVRIF_")}
    env_bad["JDVRIF_STRICT_HARDENING"] = "yes"
    b = subprocess.run([BIN, "--info"], env=env_bad, capture_output=True, text=True)
    assert b.returncode == 1 and "Setting Error: JDVRIF_STRICT_HARDENING must be 0 or 1" in b.stderr, b.stderr
    print("  [2.17 CLI] key-page lock warning (once), strict hardening stop, malformed strict setting passed")

print("All CLI review regression tests passed.")
PY
