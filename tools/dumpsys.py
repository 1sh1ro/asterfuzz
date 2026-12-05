"""Emit the engine's inputs: the syscall table, the operator values, and a
seed corpus from existing programs.

    python3 tools/dumpsys.py table > syscalls.txt
    python3 tools/dumpsys.py operators ci/operators.json > operators.txt
    python3 tools/dumpsys.py seeds <src_dir> <dest_dir>

The table is derived from `oracle/syscalls.py` so the generator and the mutator
agree about which argument positions are pinned constants and which are flag
bitmasks. Two copies of that table would drift, and the drift shows up as the
mutator "randomising" `AT_FDCWD` and every inserted call dying in argument
validation.

`engine/src/syscalls.rs::SysTable::load` reads six tab-separated columns:

    nr  name  kinds  consts  gates  excl

`kinds` is one character per argument. `gates` carries, per flag position,
`TABLE:hex` where hex is the OR of every legal bit. `excl` marks how a table's
bits combine: `E` one-of-N, `L` the low three bits are one-of-N and the rest
are independent, `0` plain independent switches.
"""
import glob
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from oracle import syscalls as S                      # noqa: E402
from oracle.syscalls import EXCLUSIVE_TABLES         # noqa: E402

# Tables whose low three bits form a one-of-N group. `O_FLAGS` is the only one
# today: the rest of that table is independent switches, which is right for
# WHENCE and wrong for O_FLAGS.
LOW3_TABLES = {"O_FLAGS"}

# Tables whose entries are alternatives rather than switches. `MKNOD_MODE` is
# the odd one: its entries are the three file-type bits, and `mknodat` wants
# exactly one of them. A subset draw gives `S_IFIFO|S_IFCHR`, which is not two
# kinds of node, it is a mode with no file type at all.
ONE_OF_TABLES = EXCLUSIVE_TABLES | {"MKNOD_MODE"}

# One character per argument kind, as the Rust table's `kinds` column reads it.
# The descriptor kinds keep separate characters: a `read(fd, ...)` inserted
# with a random integer is rejected in argument validation and reaches no
# filesystem code.
KIND = {"CONST": "c", "PATH": "p", "PATH_NEW": "p", "PATH_EXIST": "p",
        "TABLE": "t",
        "MODE": "i", "INT": "i", "LEN": "i", "STATXBUF": "b", "TIMES": "b",
        # An xattr *name* is not a path: it is one of `user.*`/`system.*`,
        # never a name in the image, and drawing it from the path pool made
        # `setxattr(f, "d1/a_rw", ...)` -- a name no kernel accepts -- while
        # costing the call its real name argument. `s` is the string kind
        # the xattr templates carry their candidates in.
        "XATTR_NAME": "s", "XATTR_VALUE": "b", "DIRFD": "D", "BUF": "b",
        "FD_FILE": "f", "FD_DIR": "d", "FD_ANY": "a",
        "FLAGS": "t", "STR": "s"}


def _excl_class(table):
    if table in LOW3_TABLES:
        return "L"
    if table in ONE_OF_TABLES:
        return "E"
    return "0"


def emit_table():
    # LF regardless of platform: the Rust loader splits the line on tabs and
    # reads the last field as the exclusivity class, so a stray CR turns "E"
    # into "E\r" and silently downgrades it to the default class.
    out = sys.stdout
    try:
        out.reconfigure(newline="\n")
    except AttributeError:
        pass
    rows = []
    for name, spec in S.SYSCALLS.items():
        nr = getattr(spec, "nr", None)
        args = getattr(spec, "args", None)
        if nr is None or args is None:
            continue
        kinds, consts, tables, excl = [], [], [], []
        for a in args:
            kinds.append(KIND.get(a.kind, "i"))
            if a.kind == "CONST":
                consts.append(str(a.value))
            elif a.kind in ("TABLE", "FLAGS"):
                if a.table in S.VALUE_TABLES:
                    # An enum: every entry is one complete value, and the
                    # mutator draws one verbatim. `a|b|c` is the list.
                    vals = [v for _, v in S._TABLES[a.table]]
                    tables.append("%s:%s" % (
                        a.table, "|".join("%x" % v for v in vals)))
                    excl.append("V")
                    continue
                bits = 0
                for _, v in S._TABLES.get(a.table, []):
                    bits |= v
                tables.append("%s:%x" % (a.table, bits))
                excl.append(_excl_class(a.table))
        while len(excl) < len(tables):
            excl.append("0")
        # Column 7: the fixed strings a STR argument may point at, one
        # `;`-separated group per STR position. Column 8: the marker that
        # names the call every program starts with. Both are absent for the
        # rows that need neither, which is why the columns are only written
        # when they have something to say.
        strs = ";".join("|".join(g) for g in getattr(spec, "strs", []))
        entry = "entry" if getattr(spec, "entry", False) else ""
        cols = [str(nr), name, "".join(kinds), ",".join(consts),
                ",".join(tables), ",".join(excl)]
        if strs or entry:
            cols.append(strs)
            cols.append(entry)
        rows.append((nr, "\t".join(cols)))
    out.write("\n".join(r[1] for r in sorted(rows)) + "\n")


def emit_seeds(src, dest):
    os.makedirs(dest, exist_ok=True)
    n = 0
    for path in sorted(glob.glob(os.path.join(src, "*.prog"))):
        blob = open(path, "rb").read()
        # A truncated program makes the mutator's first child equally
        # truncated, so only well-formed AFS1 files are worth seeding with.
        if blob[:4] != b"AFS1":
            continue
        with open(os.path.join(dest, "s%03d.prog" % n), "wb") as f:
            f.write(blob)
        n += 1
    sys.stderr.write("wrote %d seeds to %s\n" % (n, dest))


def emit_operators(path):
    """The engine's copy of `ci/operators.json`, one entry per line.

    Columns: syscall, argument index, value (signed decimal), weight, id. The
    id is carried for the log line, not for the draw. Values live in the same
    argument order the syscall table uses, so the engine can look them up by
    (name, index) without a second coordinate system.
    """
    import json
    data = json.load(open(path, encoding="utf-8"))
    rows = []
    for op in data.get("operators", []):
        rows.append((op["syscall"], int(op["arg"]), int(op["value"]),
                     int(op.get("weight", 1)), op["id"]))
    out = sys.stdout
    try:
        out.reconfigure(newline="\n")
    except AttributeError:
        pass
    for syscall, arg, value, weight, oid in sorted(rows):
        out.write("%s\t%d\t%d\t%d\t%s\n" % (syscall, arg, value, weight, oid))


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else "table"
    if what == "table":
        emit_table()
    elif what == "operators":
        if len(sys.argv) < 3:
            sys.stderr.write(__doc__)
            sys.exit(2)
        emit_operators(sys.argv[2])
    elif what == "seeds":
        if len(sys.argv) < 4:
            sys.stderr.write(__doc__)
            sys.exit(2)
        emit_seeds(sys.argv[2], sys.argv[3])
    else:
        sys.stderr.write(__doc__)
        sys.exit(2)
