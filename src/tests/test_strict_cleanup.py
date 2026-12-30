"""Run with python3 tests/test_strict_cleanup.py after building jdvrif."""

import csv
import os
from pathlib import Path
import pty
import resource
import select
import subprocess
import tempfile
import termios
import time
import unittest


TESTS = Path(__file__).resolve().parent
PARENT = TESTS.parent
SRC = PARENT if (PARENT / "compile_jdvrif.sh").is_file() else PARENT / "src"
BIN = Path(os.environ.get("JDVRIF_BIN", SRC / "jdvrif")).resolve()
FIXTURES = TESTS if (TESTS / "golden/manifest.tsv").is_file() else SRC.parent / "tests"
with (FIXTURES / "golden/manifest.tsv").open() as manifest:
    CASE = next(row for row in csv.DictReader(manifest, delimiter="\t")
                if row["case_id"] == "default_single")


def limit_lock(pages):
    size = pages * resource.getpagesize()
    resource.setrlimit(resource.RLIMIT_MEMLOCK, (size, size))


class StrictCleanup(unittest.TestCase):
    # Stack alignment changes which lock reaches the limit. Every alignment
    # must give either a usable result or a clean refusal.
    def run_cases(self, check):
        refusals = 0
        for pages in [0, 1] + [2, 3] * 16:
            with tempfile.TemporaryDirectory() as work:
                options = dict(cwd=work, stderr=subprocess.PIPE,
                               env=dict(os.environ, JDVRIF_STRICT_HARDENING="1"),
                               preexec_fn=lambda: limit_lock(pages))
                result, errors = check(options, Path(work))
                if result:
                    self.assertIn(b"refused to lock key memory", errors)
                    self.assertEqual(list(Path(work).iterdir()), [])
                    refusals += 1
        self.assertGreater(refusals, 0)

    def test_no_image_without_key(self):
        def conceal(options, work):
            # Keep the payload small enough to take the raw storage path.
            with tempfile.TemporaryDirectory() as source:
                payload = Path(source) / "a"
                payload.write_bytes(b"hello\n")
                proc = subprocess.run([BIN, "conceal", FIXTURES / CASE["cover_rel"], payload],
                                      stdout=subprocess.PIPE, timeout=10, **options)
            if not proc.returncode:
                self.assertIn(b"Recovery KEY: [***", proc.stdout)
                self.assertEqual(len(list(work.glob("jrif_*.jpg"))), 1)
            return proc.returncode, proc.stderr
        self.run_cases(conceal)

    def test_restore_terminal(self):
        def recover(options, work):
            master, slave = pty.openpty()
            try:
                before = termios.tcgetattr(slave)
                with subprocess.Popen([BIN, "recover", FIXTURES / CASE["golden_rel"]],
                                      stdin=slave, stdout=slave, **options) as proc:
                    try:
                        output = b""
                        deadline = time.monotonic() + 10
                        while proc.poll() is None and b"KEY: " not in output:
                            self.assertLess(time.monotonic(), deadline)
                            if select.select([master], [], [], 0.02)[0]:
                                output += os.read(master, 4096)
                        if proc.poll() is None:
                            os.write(master, CASE["key"].encode() + b"\n")
                        _, errors = proc.communicate(timeout=10)
                    finally:
                        if proc.poll() is None:
                            proc.kill()
                self.assertEqual(termios.tcgetattr(slave), before)
                if not proc.returncode:
                    payload = FIXTURES / CASE["payload_rel"]
                    self.assertEqual((work / payload.name).read_bytes(), payload.read_bytes())
                return proc.returncode, errors
            finally:
                os.close(master)
                os.close(slave)
        self.run_cases(recover)


if __name__ == "__main__":
    unittest.main()
