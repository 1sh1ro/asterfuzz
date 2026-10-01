"""Check sc_fallocate against the Linux 5.15 ext2 measurements.

The expected values below are transcribed from /tmp/fa2, run on the server's
own Linux against the seed image loop-mounted as ext2, as uid 1000 on a
mode-666 regular file, sweeping modes 0..63 against an O_RDONLY and an O_RDWR
descriptor.  They are not derived from the kernel source; they are what the
control kernel actually did, which is the only thing worth checking against.

Run from the directory that contains the `oracle` package:
    python -m oracle._fallocate_check
"""
from oracle.model import (Arg_lit, Fd, SysReplay, Tree, _Arg,
                          E_BADF, E_INVAL, E_OPNOTSUPP, E_OK)

BADF, OPNOTSUPP, INVAL, OK = 9, 95, 22, 0

# mode -> (O_RDONLY, O_RDWR), transcribed from the probe.
MEASURED = {
    0: (BADF, OPNOTSUPP), 1: (BADF, OPNOTSUPP), 2: (OPNOTSUPP, OPNOTSUPP),
    3: (BADF, OK), 4: (OPNOTSUPP, OPNOTSUPP), 5: (OPNOTSUPP, OPNOTSUPP),
    6: (OPNOTSUPP, OPNOTSUPP), 7: (OPNOTSUPP, OPNOTSUPP), 8: (BADF, OPNOTSUPP),
    9: (INVAL, INVAL), 10: (OPNOTSUPP, OPNOTSUPP), 11: (INVAL, INVAL),
    12: (OPNOTSUPP, OPNOTSUPP), 13: (OPNOTSUPP, OPNOTSUPP),
    14: (OPNOTSUPP, OPNOTSUPP), 15: (OPNOTSUPP, OPNOTSUPP),
    16: (BADF, OPNOTSUPP), 17: (BADF, OPNOTSUPP), 18: (OPNOTSUPP, OPNOTSUPP),
    19: (OPNOTSUPP, OPNOTSUPP), 20: (OPNOTSUPP, OPNOTSUPP),
    21: (OPNOTSUPP, OPNOTSUPP), 22: (OPNOTSUPP, OPNOTSUPP),
    23: (OPNOTSUPP, OPNOTSUPP), 24: (INVAL, INVAL), 25: (INVAL, INVAL),
    26: (OPNOTSUPP, OPNOTSUPP), 27: (OPNOTSUPP, OPNOTSUPP),
    28: (OPNOTSUPP, OPNOTSUPP), 29: (OPNOTSUPP, OPNOTSUPP),
    30: (OPNOTSUPP, OPNOTSUPP), 31: (OPNOTSUPP, OPNOTSUPP),
    32: (BADF, OPNOTSUPP), 33: (INVAL, INVAL), 34: (OPNOTSUPP, OPNOTSUPP),
    35: (INVAL, INVAL), 36: (OPNOTSUPP, OPNOTSUPP), 37: (OPNOTSUPP, OPNOTSUPP),
    38: (OPNOTSUPP, OPNOTSUPP), 39: (OPNOTSUPP, OPNOTSUPP),
    40: (INVAL, INVAL), 41: (INVAL, INVAL), 42: (OPNOTSUPP, OPNOTSUPP),
    43: (INVAL, INVAL), 44: (OPNOTSUPP, OPNOTSUPP), 45: (OPNOTSUPP, OPNOTSUPP),
    46: (OPNOTSUPP, OPNOTSUPP), 47: (OPNOTSUPP, OPNOTSUPP),
    48: (INVAL, INVAL), 49: (INVAL, INVAL), 50: (OPNOTSUPP, OPNOTSUPP),
    51: (OPNOTSUPP, OPNOTSUPP), 52: (OPNOTSUPP, OPNOTSUPP),
    53: (OPNOTSUPP, OPNOTSUPP), 54: (OPNOTSUPP, OPNOTSUPP),
    55: (OPNOTSUPP, OPNOTSUPP), 56: (INVAL, INVAL), 57: (INVAL, INVAL),
    58: (OPNOTSUPP, OPNOTSUPP), 59: (OPNOTSUPP, OPNOTSUPP),
    60: (OPNOTSUPP, OPNOTSUPP), 61: (OPNOTSUPP, OPNOTSUPP),
    62: (OPNOTSUPP, OPNOTSUPP), 63: (OPNOTSUPP, OPNOTSUPP),
}

NAMES = {BADF: "EBADF", OPNOTSUPP: "EOPNOTSUPP", INVAL: "EINVAL", OK: "OK"}


class _Sc:
    """The only shape sc_fallocate reads: a list of arguments."""

    def __init__(self, args):
        self.args = args


class _Prog:
    variables = []


def predict(flags, mode, path="d1/a_rw", off=0, length=4096):
    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755, nlink=2)
    if path == "d1":
        pass                            # the directory is already there
    else:
        t.nodes[path] = t._node("file", mode=0o666, uid=1000, size=100)
    r = SysReplay(_Prog(), t)
    r.uid = 1000
    kind = "dir" if path == "d1" else "file"
    r.fds[3] = Fd(kind, path, flags=flags)
    sc = _Sc([_Arg(index=3, is_variable=1), Arg_lit(off),
              Arg_lit(length), Arg_lit(mode)])
    return r.sc_fallocate(sc)


def main():
    bad = 0
    for mode, (want_ro, want_rw) in sorted(MEASURED.items()):
        for flags, want, tag in ((0, want_ro, "O_RDONLY"),
                                 (2, want_rw, "O_RDWR")):
            got = predict(flags, mode)
            if got != want:
                bad += 1
                print("MISMATCH mode=%-3d %-8s model=%-12s linux=%s"
                      % (mode, tag, NAMES.get(got, got), NAMES.get(want, want)))
    print("checked %d mode/fd combinations, %d mismatches"
          % (len(MEASURED) * 2, bad))

    # The cases the old code got wrong, spelled out so a future edit that
    # reintroduces them fails loudly rather than quietly.
    checks = [
        ("read-only fd, mode 0 -> EBADF not EACCES",
         predict(0, 0), E_BADF),
        ("read-only fd, mode 64 -> EBADF", predict(0, 64), E_BADF),
        ("read-only fd, mode 4 -> EOPNOTSUPP (reserved codepoint)",
         predict(0, 4), E_OPNOTSUPP),
        ("read-only fd, mode 12 -> EOPNOTSUPP, not EINVAL",
         predict(0, 12), E_OPNOTSUPP),
        ("read-only fd, mode 33 -> EINVAL (insert range exclusivity)",
         predict(0, 33), E_INVAL),
        ("writable fd, mode 0 -> EOPNOTSUPP on ext2",
         predict(2, 0), E_OPNOTSUPP),
        ("writable fd, mode 3 -> OK (punch hole)", predict(2, 3), E_OK),
        ("writable fd, mode 64 -> EOPNOTSUPP", predict(2, 64), E_OPNOTSUPP),
        ("negative offset -> EINVAL", predict(2, 0, off=-1), E_INVAL),
        ("zero length -> EINVAL", predict(2, 0, length=0), E_INVAL),
        ("mode 128 -> EOPNOTSUPP (outside the mask)",
         predict(2, 128), E_OPNOTSUPP),
    ]
    for name, got, want in checks:
        ok = got == want
        bad += 0 if ok else 1
        print("%-4s %-52s got=%s want=%s"
              % ("ok" if ok else "FAIL", name,
                 NAMES.get(got, got), NAMES.get(want, want)))

    # A directory is EISDIR on a writable descriptor and EBADF on a read-only
    # one, because the FMODE_WRITE test precedes the type test.
    for flags, want, tag in ((0, E_BADF, "O_RDONLY"), (2, 21, "O_RDWR")):
        got = predict(flags, 0, path="d1")
        ok = got == want
        bad += 0 if ok else 1
        print("%-4s directory on %-8s -> %-12s (want %s)"
              % ("ok" if ok else "FAIL", tag, NAMES.get(got, got),
                 NAMES.get(want, want)))

    print("\n%s" % ("all good" if bad == 0 else "%d FAILURES" % bad))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
