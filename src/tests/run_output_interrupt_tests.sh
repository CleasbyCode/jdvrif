#!/usr/bin/env bash
# Interrupted fsync(2) and stdout writes around conceal's output commit and
# KEY delivery, driven by an LD_PRELOAD fault shim (output_fault_shim.c):
#   - fsync EINTR with no signal is retried; with a cancelling signal pending
#     it ends the run as that signal (no "Write Error"), leaving no image;
#   - a signal interrupting the KEY-prefix flush cancels the run, not
#     "Failed to deliver recovery KEY";
#   - a stdout failure after the whole KEY was written keeps the image and
#     reports the report failure, not a KEY-delivery failure.
# Works for any jdvrif-compatible binary (C++ or Rust): pass --bin. For the
# web variant's jdv_in, which takes no "conceal" subcommand, also set
# JDVRIF_CONCEAL_SUBCOMMAND="".
set -euo pipefail

TESTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd "$TESTS/.." && pwd -P)"
[[ -f "$ROOT/compile_jdvrif.sh" ]] || ROOT="$ROOT/src"
BIN="${JDVRIF_BIN:-$ROOT/jdvrif}"
if [[ ${1:-} == --bin && $# == 2 ]]; then
    BIN="$2"
elif [[ $# != 0 ]]; then
    echo "Usage: tests/run_output_interrupt_tests.sh [--bin <path>]" >&2
    exit 2
fi
if [[ "$BIN" != /* ]]; then BIN="$(pwd -P)/${BIN#./}"; fi
WORK="$(mktemp -d "${TMPDIR:-/tmp}/jdvrif-output-interrupt.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

"${CC:-gcc}" -O2 -Wall -Wextra -shared -fPIC "$TESTS/output_fault_shim.c" \
    -o "$WORK/shim.so" -ldl -lpthread

python3 - "$BIN" "$WORK" "$TESTS/testdata/covers/cover_default.jpg" <<'PY'
import os
import pathlib
import pty
import re
import shutil
import signal
import subprocess
import sys
import threading
import time

binary, work = sys.argv[1], pathlib.Path(sys.argv[2])

cover = pathlib.Path(sys.argv[3])
(work / "secret.txt").write_text("interrupted output test\n")

KEY = re.compile(rb"Recovery KEY: \[\*\*\*([1-9A-HJ-NP-Za-km-z]{4}(?:-[1-9A-HJ-NP-Za-km-z]{4}){5})")
EXPECT = {
    # fault: (exit status, images kept, KEY shown, stderr must contain / must not contain)
    "none": (0, 1, True, None),
    "fsync-eintr": (0, 1, True, None),
    "fsync-sigint": (-signal.SIGINT, 0, False, None),
    "prefix-sigint": (-signal.SIGINT, 0, False, None),
    "after-key-full": (1, 1, True, "Failed to report committed output image"),
}
good_image = None
good_key = None
for fault, (status, images, key_shown, message) in EXPECT.items():
    run = work / fault
    run.mkdir()
    shutil.copy(cover, run / "cover.jpg")
    shutil.copy(work / "secret.txt", run)
    env = dict(os.environ, JDVRIF_FAULT=fault, LD_PRELOAD=str(work / "shim.so"))
    subcommand = os.environ.get("JDVRIF_CONCEAL_SUBCOMMAND", "conceal")
    command = [binary] + ([subcommand] if subcommand else []) + ["-r", "cover.jpg", "secret.txt"]
    proc = subprocess.Popen(command, cwd=run,
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if fault == "prefix-sigint":
        time.sleep(3)  # leave the stdout pipe full until the shim's SIGINT lands
    out, err = proc.communicate(timeout=120)
    key_match = KEY.search(out)
    got = (proc.returncode, len(list(run.glob("jrif_*"))), bool(key_match))
    assert got == (status, images, key_shown), (fault, got, err.decode(errors="replace"))
    assert b"deliver recovery KEY" not in err and b"Write Error" not in err, (fault, err)
    if message:
        assert message.encode() in err, (fault, err)
    if fault == "none":
        good_image = next(run.glob("jrif_*"))
        good_key = key_match.group(1)
    print(f"[PASS] {fault}: exit {proc.returncode}, {got[1]} image(s), KEY shown: {key_shown}")

# Interrupting clearCompressWait() on a TTY must unwind as SIGINT, never SIGABRT.
wait_run = work / "clear-wait-sigint"
wait_run.mkdir()
shutil.copy(cover, wait_run / "cover.jpg")
big = wait_run / "big.bin"
with open(big, "wb") as f:
    f.truncate(301 * 1024 * 1024)
master, slave = pty.openpty()
try:
    subcommand = os.environ.get("JDVRIF_CONCEAL_SUBCOMMAND", "conceal")
    command = [binary] + ([subcommand] if subcommand else []) + ["cover.jpg", "big.bin"]
    env = dict(os.environ, JDVRIF_FAULT="clear-wait-sigint", LD_PRELOAD=str(work / "shim.so"))
    proc = subprocess.Popen(command, cwd=wait_run, env=env,
                            stdin=subprocess.DEVNULL, stdout=slave, stderr=subprocess.PIPE)
    os.close(slave)
    slave = -1
    drained = []
    def drain_pty():
        while True:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            drained.append(chunk)
    t = threading.Thread(target=drain_pty, daemon=True)
    t.start()
    _, err = proc.communicate(timeout=120)
    t.join(timeout=5)
finally:
    if slave >= 0:
        os.close(slave)
    os.close(master)
assert proc.returncode == -signal.SIGINT, (proc.returncode, err.decode(errors="replace"))
assert list(wait_run.glob("jrif_*")) == [], list(wait_run.glob("jrif_*"))
print(f"[PASS] clear-wait-sigint: exit {proc.returncode}, 0 image(s)")

with open("/dev/full", "wb") as dev_full:
    res = subprocess.run([binary, "capsize", "-r", str(cover)], stdout=dev_full, stderr=subprocess.PIPE, timeout=30)
assert res.returncode == 1 and b"Failed to write standard output" in res.stderr, res
print("[PASS] capsize buffered stdout failure on /dev/full is caught on exit")

if os.environ.get("JDVRIF_CONCEAL_SUBCOMMAND", "conceal") == "conceal":
    with open("/dev/full", "wb") as dev_full:
        res = subprocess.run([binary, "--info"], stdout=dev_full, stderr=subprocess.PIPE, timeout=10)
    assert res.returncode == 1 and res.stderr.strip() and b"panicked" not in res.stderr, res
    print("[PASS] --info stdout failure on /dev/full exits 1 cleanly")

    # Recovery with already-failing stdout (/dev/full) must fail before committing any file.
    rec_pre = work / "recover-pre-full"
    rec_pre.mkdir()
    for attempt in range(2):
        with open("/dev/full", "wb") as dev_full:
            res = subprocess.run([binary, "recover", str(good_image)], cwd=rec_pre,
                                 input=good_key + b"\n", stdout=dev_full, stderr=subprocess.PIPE, timeout=60)
        assert res.returncode == 1, (attempt, res.returncode, res.stderr)
        assert b"Failed to write standard output" in res.stderr, (attempt, res.stderr)
        assert b"panicked" not in res.stderr, (attempt, res.stderr)
        assert list(rec_pre.iterdir()) == [], (attempt, list(rec_pre.iterdir()))
    print("[PASS] recover stops before committing when stdout fails on /dev/full")

    # If stdout fails after the recovered file is committed, stderr must name the saved file.
    rec_post = work / "recover-post-full"
    rec_post.mkdir()
    env = dict(os.environ, JDVRIF_FAULT="after-recover-commit-full", LD_PRELOAD=str(work / "shim.so"))
    res = subprocess.run([binary, "recover", str(good_image)], cwd=rec_post, env=env,
                         input=good_key + b"\n", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    assert res.returncode == 1, (res.returncode, res.stderr)
    assert (rec_post / "secret.txt").read_bytes() == b"interrupted output test\n"
    assert b'Recovered file was saved as "secret.txt"' in res.stderr, res.stderr
    assert b"failed to write standard output" in res.stderr, res.stderr
    assert b"panicked" not in res.stderr, res.stderr
    print("[PASS] recover reports saved path if stdout fails after commit")
PY
