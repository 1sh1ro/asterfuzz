"""Check sc_fallocate (and the held-fd permission rule) against Linux 5.15.

The expected values below are transcribed from probes run on the server's own
Linux against the seed image loop-mounted as ext2, as uid 1000.  They are not
derived from the kernel source; they are what the control kernel actually did,
which is the only thing worth checking against.

Two probe families:

* /tmp/fa2 -- modes 0..63 against an O_RDONLY and an O_RDWR descriptor on a
  mode-666 regular file.
* the held-fd probes -- a descriptor opened as root on a file the *current*
  uid cannot write, after setresuid(1000) and after chmod 0000.  Access
  rights are fixed at open(2): every one of fallocate / ftruncate / write /
  read / readdir kept succeeding on the held descriptor while a fresh open
  was refused.  The model must not re-check DAC permission anywhere a
  descriptor is used rather than opened.

Run from the directory that contains the `oracle` package:
    python -m oracle._fallocate_check
"""
from oracle.model import (Arg_lit, Fd, SysReplay, Tree, _Arg,
                          E_ACCES, E_BADF, E_INVAL, E_OPNOTSUPP, E_OK)
from oracle.program import STRING, Variable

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
    def __init__(self, variables=None):
        self.variables = variables or []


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
    # fallocate(fd, mode, offset, len) -- the kernel's own order.  It was
    # (fd, offset, len, mode) here for the whole campaign, which made every
    # "mode N" label in the findings describe whatever number happened to sit
    # in the offset slot instead.
    sc = _Sc([_Arg(index=3, is_variable=1), Arg_lit(mode),
              Arg_lit(off), Arg_lit(length)])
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

    # ---- the held-fd rule ------------------------------------------------
    # Every case below is a descriptor that WAS legitimately opened (as root)
    # onto a file the current uid (1000) cannot write or read.  The old model
    # answered EACCES from here; the control kernel keeps succeeding.
    print("\nheld-fd permission cases (current uid cannot write the node):")
    held = [
        ("fallocate mode=0 on held O_RDWR fd", 2,
         lambda r: r.sc_fallocate(_Sc([_Arg(index=3, is_variable=1),
                                       Arg_lit(0), Arg_lit(0),
                                       Arg_lit(4096)])), E_OPNOTSUPP),
        ("fallocate mode=3 on held O_RDWR fd", 2,
         lambda r: r.sc_fallocate(_Sc([_Arg(index=3, is_variable=1),
                                       Arg_lit(3), Arg_lit(0),
                                       Arg_lit(4096)])), E_OK),
        ("ftruncate on held O_RDWR fd", 2,
         lambda r: r.sc_ftruncate(_Sc([_Arg(index=3, is_variable=1),
                                       Arg_lit(8192)])), E_OK),
        ("write on held O_RDWR fd", 2,
         lambda r: r.sc_write(_Sc([_Arg(index=3, is_variable=1),
                                   Arg_lit(0), Arg_lit(1)])), E_OK),
        ("read on held O_RDONLY fd", 0,
         lambda r: r.sc_read(_Sc([_Arg(index=3, is_variable=1),
                                  Arg_lit(0), Arg_lit(1)])), E_OK),
        ("readv on held O_RDONLY fd", 0,
         lambda r: r.sc_readv(_Sc([_Arg(index=3, is_variable=1),
                                   Arg_lit(0), Arg_lit(1)])), E_OK),
    ]
    for name, flags, call, want in held:
        t = Tree()
        t.nodes["d1"] = t._node("dir", mode=0o755, nlink=2)
        t.nodes["d1/a_ro"] = t._node("file", mode=0o444, uid=1000,
                                     size=100)
        r = SysReplay(_Prog(), t)
        r.uid = 1000                      # setresuid already happened
        r.fds[3] = Fd("file", "d1/a_ro", flags=flags)
        try:
            got = call(r)
        except Exception as e:            # noqa: BLE001
            got = repr(e)
        ok = got == want
        bad += 0 if ok else 1
        print("%-4s %-40s flags=%d -> %-12s (want %s)"
              % ("ok" if ok else "FAIL", name, flags,
                 NAMES.get(got, got), NAMES.get(want, want)))

    # getdents64: a held DIR* keeps listing after chmod 000 / setresuid.
    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o444, uid=1000, nlink=2)
    r = SysReplay(_Prog(), t)
    r.uid = 1000
    r.fds[3] = Fd("dir", "d1", flags=0)
    got = r.sc_getdents64(_Sc([_Arg(index=3, is_variable=1)]))
    ok = got == E_OK
    bad += 0 if ok else 1
    print("%-4s getdents64 on held DIR* (444)    -> %-12s (want %s)"
          % ("ok" if ok else "FAIL", NAMES.get(got, got),
             NAMES.get(E_OK, E_OK)))

    # The one thing that must NOT have changed: a path-based truncate on the
    # same file, with the same current uid, still says EACCES.  Dropping the
    # descriptor-side check must not leak into the path-side one.  The path
    # argument has to be a STRING variable: a literal in a path slot is an
    # unmapped address and _str answers EFAULT before any lookup happens.
    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755, nlink=2)
    t.nodes["d1/a_ro"] = t._node("file", mode=0o444, uid=1000, size=100)
    r = SysReplay(_Prog([Variable("p0", STRING, size=8, value=b"d1/a_ro")]), t)
    r.uid = 1000
    got = r.sc_truncate(_Sc([_Arg(index=0, is_variable=1), Arg_lit(8192)]))
    ok = got == E_ACCES
    bad += 0 if ok else 1
    print("%-4s path truncate on the 444 file     -> %-12s (want %s)"
          % ("ok" if ok else "FAIL", NAMES.get(got, got),
             NAMES.get(E_ACCES, E_ACCES)))

    print("\n%s" % ("all good" if bad == 0 else "%d FAILURES" % bad))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
