"""The engine's syscall table is generated from `oracle/syscalls.py`.

The table tells the mutator which argument positions are pinned constants and
which are flag bitmasks. A stale copy makes the mutator "randomise" `AT_FDCWD`
and every inserted call dies in argument validation, which reaches no
filesystem code and finds nothing.
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TABLE = os.path.join(ROOT, "engine", "syscalls.txt")


def _committed():
    with open(TABLE, encoding="utf-8", newline="") as f:
        return f.read().replace("\r\n", "\n")


def test_the_committed_table_matches_the_generator():
    out = subprocess.run(
        [sys.executable, os.path.join(ROOT, "tools", "dumpsys.py"), "table"],
        capture_output=True, text=True, check=True, encoding="utf-8").stdout
    assert out.replace("\r\n", "\n") == _committed()


def test_every_row_is_well_formed():
    lines = [l for l in _committed().splitlines() if l.strip()]
    assert lines
    for line in lines:
        cols = line.split("\t")
        assert len(cols) in (5, 6), line
        int(cols[0])
        assert cols[1]
        assert cols[2] == "" or all(c in "ctpbfdaDi" for c in cols[2]), line
        for x in cols[5].split(",") if len(cols) == 6 else []:
            assert x in ("", "E", "L", "0"), line
