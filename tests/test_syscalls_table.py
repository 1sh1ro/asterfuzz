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
OPERATORS = os.path.join(ROOT, "engine", "operators.txt")

sys.path.insert(0, ROOT)
from oracle import syscalls as S      # noqa: E402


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
        # Six columns for a plain row; eight for one that carries fixed
        # strings (column 7) or names the entry call (column 8).
        assert len(cols) in (5, 6, 8), line
        int(cols[0])
        assert cols[1]
        assert cols[2] == "" or all(c in "ctpbfdaDis" for c in cols[2]), line
        for x in cols[5].split(",") if len(cols) == 6 else []:
            assert x in ("", "E", "L", "0", "V"), line
        if len(cols) == 8:
            assert cols[7] in ("", "entry"), line


def test_every_table_argument_names_a_table_that_exists():
    """A typo here is silent: the generator falls back and the gate is 0.

    `fcntl` named `FCNTL_CMDS` while `_TABLES` held `FCNTL_LOCK_CMDS`, so the
    Python side drew its command word out of the open-flags table and the
    Rust side sent cmd=0 to every inserted call. Nothing failed loudly.
    """
    for name, spec in S.SYSCALLS.items():
        for a in spec.args:
            if a.kind in ("TABLE", "FLAGS"):
                assert a.table in S._TABLES, \
                    "%s.%s names table %r, which is not in _TABLES" % (
                        name, a.name, a.table)



def test_the_entry_call_is_in_the_generated_table():
    """The engine boots the kernel without mounting anything, so the mount
    has to be in the table -- and the table has to be generated, or the
    next change to the syscall set drops it again."""
    rows = {line.split("\t")[1]: line.split("\t")
            for line in _committed().splitlines() if line.strip()}
    assert "mount" in rows, "the table has no mount row"
    cols = rows["mount"]
    assert cols[0] == "165", "mount is not syscall 165"
    # source, target, fstype are STR; flags a TABLE; data a CONST 0 (a
    # random pointer is EFAULT before the mount code runs).
    assert cols[2] == "ssstc", cols[2]
    assert cols[3] == "0", cols[3]
    assert cols[6] == "/dev/vda;/mnt;ext2", cols[6]
    assert cols[7] == "entry", cols[7]
    assert cols[7] == "entry", cols[7]


def test_the_entry_call_is_declared_once_in_the_syscall_set():
    entries = [n for n, s in S.SYSCALLS.items() if s.entry]
    assert entries == ["mount"], entries
    # The strings the entry carries are fixed by the run, not by the
    # program, so there is one group per STR argument.
    spec = S.SYSCALLS["mount"]
    str_args = [a for a in spec.args if a.kind == "STR"]
    assert len(spec.strs) == len(str_args), (spec.strs, str_args)


def test_the_entry_call_is_not_in_the_generation_pool():
    """The runner's init script mounts the image, so the generator must
    not also emit a mount -- that would be a second mount of the same
    device."""
    assert "mount" not in S.KNOWN


def test_value_tables_hold_distinct_values():
    for t in S.VALUE_TABLES:
        vals = [v for _, v in S._TABLES[t]]
        assert len(vals) == len(set(vals)), t


def test_the_committed_operator_file_matches_the_generator():
    """The engine reads its own copy; a drift between the two is silent."""
    out = subprocess.run(
        [sys.executable, os.path.join(ROOT, "tools", "dumpsys.py"),
         "operators", os.path.join(ROOT, "ci", "operators.json")],
        capture_output=True, text=True, check=True, encoding="utf-8").stdout
    with open(OPERATORS, encoding="utf-8", newline="") as f:
        committed = f.read().replace("\r\n", "\n")
    assert out.replace("\r\n", "\n") == committed
