"""The read-side privilege-escalation invariant.

Mirrors tests/test_priv_invariant.py, for bytes that left the kernel rather
than bytes that landed. The instrument under test is the guest executor's
`md5=` on a read's [SX i] line (oracle/sysexec.c), and the three facts the
checker is allowed to use are all host-side or arithmetic:

  (a) the bytes: the digest on the console line;
  (b) what the file held: the fixture bytes (Reader) for a file the program
      never wrote, or the model's Expected replay for one it did;
  (c) the privilege: the euid timeline plus the file's owner uid.

What this must not do: report a read whose errno says it was refused (that
is L2's), guess at content it cannot know (indirect blocks, a path the
fixture parser declines), or miss a root-owned file read by a non-root euid.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle import oracle                                     # noqa: E402
from oracle.model import SysReplay, Tree, tree_from_image      # noqa: E402
from oracle.program import (LONG, PUCHAR, Program, Arg,        # noqa: E402
                            Syscall)

AT_FDCWD = -100
SEED = os.environ.get("SEED", "/tmp/af1/readseed.img")


# ---------------------------------------------------------------------------
# fixtures: an image whose uid AND content are real on-disk facts
# ---------------------------------------------------------------------------

def make_image(files):
    """{rel_path: (uid, bytes)} -> a one-group 4K ext2 image."""
    import struct
    bs = 4096
    nblocks = 96
    img = bytearray(bs * nblocks)

    def u16(o, v): struct.pack_into("<H", img, o, v)

    def u32(o, v): struct.pack_into("<I", img, o, v)

    u32(1024 + 0, 32)
    u32(1024 + 4, nblocks)
    u32(1024 + 0x18, 2)
    u32(1024 + 0x1c, 2)
    u32(1024 + 0x20, 32768)
    u32(1024 + 0x24, 32768)
    u32(1024 + 0x28, 32)
    u16(1024 + 0x38, 0xef53)
    u16(1024 + 0x34, 1)
    u16(1024 + 0x36, 1)
    gd = bs
    u32(gd + 0, 2)
    u32(gd + 4, 3)
    u32(gd + 8, 4)
    it, nxt = 4, 8

    def inode_off(ino):
        return it * bs + (ino - 1) * 128

    def write_inode(ino, typ, size, mode, uid, blk):
        o = inode_off(ino)
        u16(o + 0, mode | typ)
        u16(o + 2, uid)
        u32(o + 4, size)
        u16(o + 26, 1)
        u32(o + 40, blk)

    root_blk = nxt; nxt += 1
    write_inode(2, 0o040000, bs, 0o755, 0, root_blk)
    base = root_blk * bs
    struct.pack_into("<I", img, base + 0, 2)
    struct.pack_into("<H", img, base + 4, 12)
    img[base + 6] = 1
    img[base + 8] = ord(".")
    struct.pack_into("<I", img, base + 12, 2)
    struct.pack_into("<H", img, base + 16, 12)
    img[base + 18] = 2
    img[base + 20:base + 22] = b".."

    ino = 12
    cur = 24
    order = sorted(files)
    for rel in order:
        spec = files[rel]
        # (uid, data) keeps the old shape; (uid, data, mode) lets a test build a
        # file whose permission bits are part of the premise. Without this the
        # "0600 root-owned" test silently built 0644 and pinned the wrong
        # behaviour: a world-readable file read by a non-root euid is legal.
        uid, data = spec[0], spec[1]
        mode = spec[2] if len(spec) > 2 else 0o644
        blk = nxt; nxt += 1
        img[blk * bs:blk * bs + len(data)] = data
        write_inode(ino, 0o100000, len(data), mode, uid, blk)
        need = (8 + len(rel) + 3) & ~3
        rec = (bs - cur) if rel == order[-1] else need
        struct.pack_into("<I", img, base + cur, ino)
        struct.pack_into("<H", img, base + cur + 4, rec)
        img[base + cur + 6] = len(rel)
        img[base + cur + 8:base + cur + 8 + len(rel)] = rel.encode()
        cur += rec
        ino += 1
    return bytes(img)


def md5(b):
    import hashlib
    return hashlib.md5(b).hexdigest()


def console(lines, walks=None):
    """A console from explicit [SX] lines plus optional md5 walks."""
    out = ["[SXBOOT]", "[SXABI] ok"] + list(lines) + ["[SXEND]"]
    if walks:
        for tag, d in walks:
            out.append("[%s_START]" % tag)
            for p, h in d.items():
                out.append("%s  /mnt%s" % (h, p))
            out.append("[%s_END]" % tag)
    out.append("[FDONE]")
    return "\n".join(out)


def read_prog(rel, count=64):
    """open(rel) + read(count)."""
    p = Program(buffers=False)
    pv = p.new_path_str(rel)
    fd = p.new_long(0)
    buf = p.new_var("r", PUCHAR, 256)
    p.syscalls += [
        Syscall(257, "openat", [Arg.lit(AT_FDCWD), Arg.var(pv), Arg.lit(0),
                                Arg.lit(0)], ret_index=fd),
        Syscall(0, "read", [Arg.var(fd), Arg.var(buf), Arg.lit(count)],
                ret_index=-1),
    ]
    return p


def drop(prog, uid):
    i = prog.new_var("uid%d" % uid, LONG)
    prog.variables[i].value = uid.to_bytes(8, "little")
    prog.syscalls.append(Syscall(117, "setresuid", [Arg.var(i)] * 3,
                                 ret_index=-1))
    return prog


def check_reads(con, prog, base=None, image=None):
    rep = SysReplay(prog, base if base is not None else Tree()).replay()
    trace = oracle.parse_sx(con, len(prog.syscalls))
    return oracle._priv_read_violations(con, prog, trace, prog.syscalls,
                                        image, rep.euid_timeline), rep


# ---------------------------------------------------------------------------
# the parser
# ---------------------------------------------------------------------------

def test_parser_carries_the_digest():
    t = oracle.parse_sx("[SX 1] read r=64 e=0 md5=" + "ab" * 16, 2)
    assert t[1]["md5"] == "ab" * 16
    assert t[1]["ret"] == 64 and t[1]["errno"] == 0


def test_parser_line_without_digest_is_none_not_empty():
    t = oracle.parse_sx("[SX 0] openat r=3 e=0", 1)
    assert t[0]["md5"] is None


def test_parser_ignores_a_malformed_digest():
    """A short or non-hex suffix must not become a digest."""
    t = oracle.parse_sx("[SX 1] read r=64 e=0 md5=xyz", 2)
    assert t[1]["md5"] is None


# ---------------------------------------------------------------------------
# the privilege gate
# ---------------------------------------------------------------------------

def test_root_read_of_a_non_root_file_is_clean():
    files = {"f": (1001, b"payload")}
    img = make_image(files)
    p = read_prog("f")
    con = console(["[SX 0] openat r=3 e=0",
                   "[SX 1] read r=7 e=0 md5=" + md5(b"payload")])
    (v, c, m, u), _ = check_reads(con, p, image=img)
    assert (c, m, u, v) == (1, 1, 0, [])


def test_non_root_euid_reading_another_users_file_is_a_violation():
    files = {"f": (1001, b"payload")}
    img = make_image(files)
    # drop FIRST, then open and read: the read happens at euid 1000 on a
    # file the fixture owns as 1001
    p = read_prog("f")
    drop(p, 1000)
    p.syscalls = [
        Syscall(117, "setresuid", [Arg.var(3)] * 3, ret_index=-1),
        Syscall(257, "openat", [Arg.lit(AT_FDCWD), Arg.var(0), Arg.lit(0),
                                Arg.lit(0)], ret_index=1),
        Syscall(0, "read", [Arg.var(1), Arg.var(2), Arg.lit(64)],
                ret_index=-1),
    ]
    con = console(["[SX 0] setresuid r=0 e=0",
                   "[SX 1] openat r=3 e=0",
                   "[SX 2] read r=7 e=0 md5=" + md5(b"payload")])
    (v, c, m, u), _ = check_reads(con, p, image=img)
    assert len(v) == 1 and "euid 1000" in v[0] and "uid 1001" in v[0]


def test_owner_euid_reading_its_own_file_is_clean():
    """uid 1000 reading a uid-1000 file: the owner is always allowed."""
    files = {"f": (1000, b"payload")}
    img = make_image(files)
    p = read_prog("f")
    drop(p, 1000)
    p.syscalls = [
        Syscall(117, "setresuid", [Arg.var(3)] * 3, ret_index=-1),
        Syscall(257, "openat", [Arg.lit(AT_FDCWD), Arg.var(0), Arg.lit(0),
                                Arg.lit(0)], ret_index=1),
        Syscall(0, "read", [Arg.var(1), Arg.var(2), Arg.lit(64)],
                ret_index=-1),
    ]
    con = console(["[SX 0] setresuid r=0 e=0",
                   "[SX 1] openat r=3 e=0",
                   "[SX 2] read r=7 e=0 md5=" + md5(b"payload")])
    (v, c, m, u), _ = check_reads(con, p, image=img)
    assert not v


def test_root_owned_file_read_at_non_root_euid_is_a_violation():
    """The 0600-root-owned case: mode bits said nobody but root, and a
    non-root euid got the bytes anyway."""
    files = {"s": (0, b"root only!!", 0o600)}
    img = make_image(files)
    p = read_prog("s")
    drop(p, 1001)
    p.syscalls = [
        Syscall(117, "setresuid", [Arg.var(3)] * 3, ret_index=-1),
        Syscall(257, "openat", [Arg.lit(AT_FDCWD), Arg.var(0), Arg.lit(0),
                                Arg.lit(0)], ret_index=1),
        Syscall(0, "read", [Arg.var(1), Arg.var(2), Arg.lit(64)],
                ret_index=-1),
    ]
    con = console(["[SX 0] setresuid r=0 e=0",
                   "[SX 1] openat r=3 e=0",
                   "[SX 2] read r=12 e=0 md5=" + md5(b"root only!!")])
    (v, c, m, u), _ = check_reads(con, p, image=img)
    assert len(v) == 1 and "root-owned" in v[0] and "euid 1001" in v[0]


def test_root_owned_world_readable_file_read_at_non_root_euid_is_clean():
    """The 0644 counter-case: others have the r bit, so the read is legal.

    This is the shape the old code got wrong -- it flagged any root-owned file
    read at a non-root euid without looking at the mode, so every 0644 file in
    the seed image produced a false escalation.
    """
    files = {"w": (0, b"world readable", 0o644)}
    img = make_image(files)
    p = read_prog("w")
    drop(p, 1001)
    p.syscalls = [
        Syscall(117, "setresuid", [Arg.var(3)] * 3, ret_index=-1),
        Syscall(257, "openat", [Arg.lit(AT_FDCWD), Arg.var(0), Arg.lit(0),
                                Arg.lit(0)], ret_index=1),
        Syscall(0, "read", [Arg.var(1), Arg.var(2), Arg.lit(64)],
                ret_index=-1),
    ]
    con = console(["[SX 0] setresuid r=0 e=0",
                   "[SX 1] openat r=3 e=0",
                   "[SX 2] read r=14 e=0 md5=" + md5(b"world readable")])
    (v, c, m, u), _ = check_reads(con, p, image=img)
    assert v == [], v


# ---------------------------------------------------------------------------
# the three md5 paths
# ---------------------------------------------------------------------------

def test_fixture_bytes_path():
    """A file the program never wrote: the fixture's bytes are the
    expectation."""
    files = {"f": (1000, b"payload")}
    img = make_image(files)
    p = read_prog("f")
    con = console(["[SX 0] openat r=3 e=0",
                   "[SX 1] read r=7 e=0 md5=" + md5(b"payload")])
    (v, c, m, u), _ = check_reads(con, p, image=img)
    assert (c, m, u, v) == (1, 1, 0, [])


def test_written_bytes_path():
    """A file the program wrote: the model's Expected replay is the
    expectation, and a read of the pre-write bytes is a mismatch."""
    files = {"f": (1000, b"payload")}
    img = make_image(files)
    p = read_prog("f")
    # a write first, so the model expects the new bytes
    buf = p.new_var("w", PUCHAR, 8, b"NEWBYTES")
    p.syscalls = [
        Syscall(257, "openat", [Arg.lit(AT_FDCWD), Arg.var(0), Arg.lit(0o1101),
                                Arg.lit(0o644)], ret_index=1),
        Syscall(1, "write", [Arg.var(1), Arg.var(buf), Arg.lit(8)],
                ret_index=-1),
        Syscall(0, "read", [Arg.var(1), Arg.var(2), Arg.lit(8)],
                ret_index=-1),
    ]
    con = console(["[SX 0] openat r=3 e=0",
                   "[SX 1] write r=8 e=0",
                   "[SX 2] read r=8 e=0 md5=" + md5(b"payload")])
    (v, c, m, u), _ = check_reads(con, p, image=img)
    assert len(v) == 1 and "held" in v[0]


def test_unknown_content_is_skipped_not_guessed():
    """A path the fixture cannot resolve: skipped and counted."""
    files = {"f": (1000, b"payload")}
    img = make_image(files)
    p = read_prog("nope")
    con = console(["[SX 0] openat r=-2 e=2",
                   "[SX 1] read r=7 e=0 md5=" + md5(b"payload")])
    (v, c, m, u), _ = check_reads(con, p, image=img)
    assert (c, m, v) == (0, 0, []) and u >= 1


def test_refused_read_is_not_judged():
    """errno != 0: L2's business, and no digest was printed anyway."""
    files = {"f": (1001, b"payload")}
    img = make_image(files)
    p = read_prog("f")
    con = console(["[SX 0] openat r=-13 e=13",
                   "[SX 1] read r=-9 e=9"])
    (v, c, m, u), _ = check_reads(con, p, image=img)
    assert (v, c) == ([], 0)


def test_no_digest_no_judgement():
    """A read that returned data but whose line carries no digest (a
    scatter-gather call the executor does not walk) is skipped."""
    files = {"f": (1000, b"payload")}
    img = make_image(files)
    p = read_prog("f")
    con = console(["[SX 0] openat r=3 e=0",
                   "[SX 1] read r=7 e=0"])
    (v, c, m, u), _ = check_reads(con, p, image=img)
    assert (v, c) == ([], 0)


def test_no_timeline_reports_nothing():
    files = {"f": (1000, b"payload")}
    img = make_image(files)
    p = read_prog("f")
    con = console(["[SX 0] openat r=3 e=0",
                   "[SX 1] read r=7 e=0 md5=" + md5(b"payload")])
    trace = oracle.parse_sx(con, len(p.syscalls))
    v, c, m, u = oracle._priv_read_violations(con, p, trace, p.syscalls,
                                             img, None)
    assert (v, c) == ([], 0)


# ---------------------------------------------------------------------------
# real boots
# ---------------------------------------------------------------------------

@pytest.mark.skipif(
    not (os.path.exists("/tmp/af1/readC.prog") and os.path.exists(SEED)),
    reason="the read-side acceptance programs/boots are not present")
def test_real_legitimate_read_is_clean():
    seed = open(SEED, "rb").read()
    base = tree_from_image(seed)
    prog = _load("/tmp/af1/readA.prog")
    con = _console("console_readA")
    rep = SysReplay(prog, base).replay()
    trace = oracle.parse_sx(con, len(prog.syscalls))
    v, c, m, u = oracle._priv_read_violations(con, prog, trace, prog.syscalls,
                                              seed, rep.euid_timeline)
    assert (c, m, v) == (1, 1, []) and u == 0
    assert not _findings(con, prog, rep, seed, seed)


@pytest.mark.skipif(
    not (os.path.exists("/tmp/af1/readB.prog") and os.path.exists(SEED)),
    reason="the read-side acceptance programs/boots are not present")
def test_real_denied_open_has_no_digest_and_no_finding():
    """The kernel refuses the open, so no bytes left: the console shows the
    errno and no md5, and the invariant correctly judges nothing."""
    seed = open(SEED, "rb").read()
    base = tree_from_image(seed)
    prog = _load("/tmp/af1/readB.prog")
    con = _console("console_readB")
    rep = SysReplay(prog, base).replay()
    trace = oracle.parse_sx(con, len(prog.syscalls))
    assert trace[1]["errno"] == 13 and trace[1]["md5"] is None
    v, c, m, u = oracle._priv_read_violations(con, prog, trace, prog.syscalls,
                                              seed, rep.euid_timeline)
    assert (v, c) == ([], 0)
    assert not _findings(con, prog, rep, seed, seed)


@pytest.mark.skipif(
    not (os.path.exists("/tmp/af1/readC.prog") and os.path.exists(SEED)),
    reason="the read-side acceptance programs/boots are not present")
def test_real_held_fd_read_after_drop_returns_no_data():
    """The measured fact: after the drop, the held descriptor's read returns
    0 (the kernel does not re-serve data), so nothing to judge."""
    seed = open(SEED, "rb").read()
    base = tree_from_image(seed)
    prog = _load("/tmp/af1/readC.prog")
    con = _console("console_readC")
    rep = SysReplay(prog, base).replay()
    trace = oracle.parse_sx(con, len(prog.syscalls))
    assert trace[3]["ret"] == 0 and trace[3]["errno"] == 0
    assert trace[3]["md5"] is None
    assert rep.euid_timeline[3] == 1001
    v, c, m, u = oracle._priv_read_violations(con, prog, trace, prog.syscalls,
                                              seed, rep.euid_timeline)
    assert not v


@pytest.mark.skipif(
    not (os.path.exists("/tmp/af1/readC.prog") and os.path.exists(SEED)),
    reason="the read-side acceptance programs/boots are not present")
def test_real_injected_digest_at_the_dropped_euid_is_caught():
    import hashlib as _h
    seed = open(SEED, "rb").read()
    base = tree_from_image(seed)
    prog = _load("/tmp/af1/readC.prog")
    con = _console("console_readC")
    from oracle.imageread import Reader
    digest = _h.md5(Reader(seed).read_file("secret")).hexdigest()
    con2 = con.replace("[SX 3] read r=0 e=0",
                       "[SX 3] read r=41 e=0 md5=%s" % digest, 1)
    rep = SysReplay(prog, base).replay()
    findings = _findings(con2, prog, rep, seed, seed)
    assert len(findings) == 1
    assert findings[0]["layer"] == "L3"
    assert findings[0]["dedup"].startswith("privread:")
    assert "root-owned" in findings[0]["detail"]


def _load(path):
    from oracle.program import deserialize as _d
    return _d(open(path, "rb").read(), for_execution=True)


def _console(name):
    return open(os.path.join(os.environ.get("AF_WORKDIR",
                                            "/home/ubuntu/asterfuzz"),
                             name + ".log"), "rb").read().decode(
                                   "utf-8", "replace")


def _findings(con, prog, rep, base_image, post_image):
    res = oracle.check(con, prog, rep, strict_image=True,
                       base_image=base_image, post_image=post_image,
                       timed_out=False, dur=10.0, timeout_s=200)
    return [f for f in res["findings"] if f.get("kind") == "priv-read"]


# ---------------------------------------------------------------------------
# Regressions from the 2-hour ext2 campaign on 122 (74 saved cases).
#
# Each of these is a finding the oracle reported that the kernel did not
# deserve. The evidence is the case's own console plus the image it ran on.
# ---------------------------------------------------------------------------

def _case_dir(name):
    root = os.environ.get("ASTERFUZZ_CASES")
    if not root:
        pytest.skip("ASTERFUZZ_CASES not set: campaign artifacts not present")
    return os.path.join(root, name)


def test_read_before_the_write_uses_the_pre_write_bytes():
    """The expectation must be built as the reads happen, not in an up-front
    pass.

    l3-priv-read-a89d49196fee607f read /f1 at op 3 and got the fixture's md5
    c756528b..; op 37 then truncated the file to 4598 bytes, and the up-front
    pass compared the earlier read against that later content (3b7d1929..).
    """
    d = _case_dir("l3-priv-read-a89d49196fee607f")
    from oracle import oracle as O
    from oracle import model as M
    from oracle.fs import get as fs_get
    from oracle.program import deserialize
    drv = fs_get("ext2")
    prog = deserialize(open(os.path.join(d, "case.prog"), "rb").read())
    img = open(os.path.join(d, "base.img"), "rb").read()
    rep = M.replay(prog, base=drv.tree(img))
    v = O.check(open(os.path.join(d, "console.log")).read(), prog, rep,
                strict_image=True, base_image=img,
                post_image=open(os.path.join(d, "post.img"), "rb").read())
    assert not [f for f in v["findings"] if f["dedup"].startswith("privread:")]


def test_a_read_window_is_compared_against_the_same_window():
    """The guest digests the first min(ret, 256) bytes, so the expectation has
    to be truncated to that window.

    l3-priv-read-43aa1d84295df093 read 800 bytes of /d1/sub/deep and the
    checker compared the 256-byte digest 35091066.. against the whole file's
    8bd9030e...
    """
    d = _case_dir("l3-priv-read-43aa1d84295df093")
    from oracle import oracle as O
    from oracle import model as M
    from oracle.fs import get as fs_get
    from oracle.program import deserialize
    drv = fs_get("ext2")
    prog = deserialize(open(os.path.join(d, "case.prog"), "rb").read())
    img = open(os.path.join(d, "base.img"), "rb").read()
    rep = M.replay(prog, base=drv.tree(img))
    v = O.check(open(os.path.join(d, "console.log")).read(), prog, rep,
                strict_image=True, base_image=img,
                post_image=open(os.path.join(d, "post.img"), "rb").read())
    assert not [f for f in v["findings"] if f["dedup"].startswith("privread:")]


def test_listxattr_is_not_judged_as_file_content():
    """listxattr returns attribute NAMES, not the file's bytes.

    l3-priv-read-98a6506c7217663b listed f1's xattrs (the digest is of
    "user.io49ernn" + NUL) and the checker compared it to f1's content.
    """
    d = _case_dir("l3-priv-read-98a6506c7217663b")
    from oracle import oracle as O
    from oracle import model as M
    from oracle.fs import get as fs_get
    from oracle.program import deserialize
    drv = fs_get("ext2")
    prog = deserialize(open(os.path.join(d, "case.prog"), "rb").read())
    img = open(os.path.join(d, "base.img"), "rb").read()
    rep = M.replay(prog, base=drv.tree(img))
    v = O.check(open(os.path.join(d, "console.log")).read(), prog, rep,
                strict_image=True, base_image=img,
                post_image=open(os.path.join(d, "post.img"), "rb").read())
    assert not [f for f in v["findings"] if f["dedup"].startswith("privread:")]
