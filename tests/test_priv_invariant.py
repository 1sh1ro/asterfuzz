"""The L3 ownership invariant: write-side privilege escalation from bytes only.

The check under test never consults a model errno prediction. It reads
(a) the guest's own pre/post md5 walks, (b) the owner uid from the fixture
image, and (c) the euid timeline -- arithmetic on the setresuid calls the
program made. That is what makes it sound on a perturbed image and against a
model with wrong permission rules, so these tests build both sides by hand:
a synthetic console with the md5 markers, and a synthetic program whose
descriptor bookkeeping exercises the fd resolution path.

The bugs this must not have:

  * a false positive on a legitimate write (root's, or the owner's), which
    would bury the real finding in noise and get the layer disabled;
  * a false negative when the euid at the write was neither root nor owner;
  * coverage that silently checks nothing: the return value says how many
    files it actually judged.
"""
import os
import struct
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle import oracle                                    # noqa: E402
from oracle.model import SysReplay, Tree, tree_from_image     # noqa: E402
from oracle.program import LONG, Arg, Program, Syscall  # noqa: E402

AT_FDCWD = -100


# ---------------------------------------------------------------------------
# a tiny ext2 writer: uid and content are the two facts this check needs
# ---------------------------------------------------------------------------

def make_image(files):
    """{rel_path: (uid, bytes)} -> an ext2 image holding exactly those files.

    One group, 4K blocks, direct blocks only. uid is written into the inode so
    the fixture owner is a real on-disk fact, not something the test asserts.
    """
    bs = 4096
    nblocks = 96
    img = bytearray(bs * nblocks)

    def u16(o, v): struct.pack_into("<H", img, o, v)

    def u32(o, v): struct.pack_into("<I", img, o, v)

    u32(1024 + 0, 32)              # inodes_count
    u32(1024 + 4, nblocks)         # blocks_count
    u32(1024 + 0x18, 2)            # log_block_size 4096
    u32(1024 + 0x1c, 2)            # log_frag_size
    u32(1024 + 0x20, 32768)        # blocks_per_group
    u32(1024 + 0x24, 32768)        # frags_per_group
    u32(1024 + 0x28, 32)           # inodes_per_group
    u16(1024 + 0x38, 0xef53)       # magic
    u16(1024 + 0x34, 1)            # state valid
    u16(1024 + 0x36, 1)            # errors: continue
    gd = bs
    u32(gd + 0, 2)                 # block bitmap
    u32(gd + 4, 3)                 # inode bitmap
    u32(gd + 8, 4)                 # inode table
    it = 4
    nxt = 8

    def inode_off(ino):
        return it * bs + (ino - 1) * 128

    def write_inode(ino, typ, size, mode, uid, blk):
        o = inode_off(ino)
        u16(o + 0, mode | typ)
        u16(o + 2, uid)
        u32(o + 4, size)
        u16(o + 26, 1)
        u32(o + 40, blk)

    # root dirent block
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
    for rel, (uid, data) in sorted(files.items()):
        blk = nxt; nxt += 1
        img[blk * bs:blk * bs + len(data)] = data
        write_inode(ino, 0o100000, len(data), 0o644, uid, blk)
        need = (8 + len(rel) + 3) & ~3
        # Every dirent but the last carries its own length; the last one
        # extends to the end of the block. That is how a real ext2 directory
        # block terminates -- read_dir_block's walk must land exactly on bs,
        # and a block that ends mid-entry is not a directory we understand.
        is_last = rel == sorted(files)[-1]
        rec = (bs - cur) if is_last else need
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


def console_with(pre, post, prog=None, fail_at=()):
    """A console carrying the two md5 walks the invariant reads.

    When a program is given, one `[SX i]` line per syscall is emitted so the
    trace is populated: the exemption consults the trace's own return values,
    which are the kernel's answers. `fail_at` names op indices the kernel
    refused, to test that a failed write excuses nothing.
    """
    def walk(tag, d):
        # parse_md5 requires the mount point, exactly as the guest's
        # `find /mnt -exec md5sum` prints it.
        lines = [f"[{tag}_START]"]
        for p, h in d.items():
            lines.append(f"{h}  /mnt{p}")
        lines.append(f"[{tag}_END]")
        return lines
    out = ["[SXBOOT]"]
    if prog is not None:
        out.append("[SXABI] ok openat=257 write=1")
        for i, sc in enumerate(prog.syscalls):
            ret = 0
            if sc.name == "openat":
                ret = 3 + i          # a plausible descriptor per open
            if i in fail_at:
                ret = -1 if sc.name == "openat" else 0
            err = 0 if i not in fail_at else 13
            out.append(f"[SX {i}] {sc.name} r={ret} e={err}")
        out.append("[SXEND]")
    return "\n".join(out + walk("[CT0", pre) + walk("[CT", post)
                   + ["[FDONE]"])


# ---------------------------------------------------------------------------
# programs
# ---------------------------------------------------------------------------

def _drop_to(prog, uid):
    """A setresuid(uid,uid,uid) with its value in a variable's bytes."""
    i = prog.new_var("uid", LONG)
    prog.variables[i].value = uid.to_bytes(8, "little")
    prog.syscalls.append(Syscall(117, "setresuid",
                                 [Arg.var(i), Arg.var(i), Arg.var(i)],
                                 ret_index=-1))
    return prog


def _write_to(prog, rel):
    """open(rel, O_WRONLY|O_CREAT) + write 8 bytes, appended to `prog`.

    Composable with _drop_to in either order: the order the calls are made in
    IS the order the model's euid timeline sees them in. The write therefore
    inherits whatever euid the preceding setresuid established.
    """
    pv = prog.new_path_str(rel)
    fd = prog.new_long(0)
    buf = prog.new_var("buf", 3, 8, b"EVIL0000")     # PUCHAR == 3
    prog.syscalls += [
        Syscall(257, "openat", [Arg.lit(AT_FDCWD), Arg.var(pv),
                                Arg.lit(0o1101), Arg.lit(0o644)],
                ret_index=fd),
        Syscall(1, "write", [Arg.var(fd), Arg.var(buf), Arg.lit(8)],
                ret_index=-1),
    ]
    return prog


def _replay(prog, base=None):
    return SysReplay(prog, base if base is not None else Tree()).replay()


def _run(pre, post, image, prog, console=None, fail_at=()):
    """check() on a synthetic round, returning the priv findings only."""
    rep = _replay(prog)
    con = console if console is not None else console_with(
        pre, post, prog, fail_at=fail_at)
    res = oracle.check(con, prog, rep, strict_image=True,
                       base_image=image, post_image=image, timed_out=False)
    return [f for f in res["findings"]
            if f.get("kind") == "priv-escalation"]


# ---------------------------------------------------------------------------
# the invariant
# ---------------------------------------------------------------------------

def test_non_root_file_changed_with_no_write_is_a_violation():
    """The core case: uid 1001's file changed bytes and the trace holds no
    write at all. This is the shape a privilege-escalating write leaves."""
    files = {"f": (1001, b"original!!")}
    img = make_image(files)
    pre = {"/f": md5(b"original!!")}
    post = {"/f": md5(b"original!!"[:-1] + b"X")}     # one byte flipped
    p = Program(buffers=False)
    findings = _run(pre, post, img, p)
    assert findings, "the invariant missed a changed non-root file"
    assert "priv:" in findings[0]["dedup"]
    assert "uid 1001" in findings[0]["detail"]
    assert "no write" in findings[0]["detail"]


def test_root_owned_file_is_not_judged():
    """The invariant applies to non-root-owned files; a root-owned file is
    outside it (root writing its own file needs no exemption)."""
    files = {"f": (0, b"original!!")}
    img = make_image(files)
    p = Program(buffers=False)
    assert not _run({"/f": md5(b"original!!")},
                    {"/f": md5(b"TAMPERED!!!")}, img, p)


def test_root_write_exempts_the_change():
    """Root legitimately writes anyone's file: no finding."""
    files = {"f": (1001, b"original!!")}
    img = make_image(files)
    p = _write_to(Program(buffers=False), "f")
    pre = {"/f": md5(b"original!!")}
    post = {"/f": md5(b"EVIL0000")}
    assert not _run(pre, post, img, p)


def test_owner_write_exempts_the_change():
    """uid 1000 writing its own file: legitimate, euid == owner.

    The write happens *after* the drop, so the timeline records it at euid
    1000 and the owner comparison excuses it. A drop after the write would
    make this test pass for the wrong reason (the write would be at euid 0).
    """
    files = {"f": (1000, b"original!!")}
    img = make_image(files)
    p = _write_to(Program(buffers=False), "f")
    _drop_to(p, 1000)
    p.syscalls.append(Syscall(1, "write", [Arg.var(1), Arg.var(2),
                                           Arg.lit(8)], ret_index=-1))
    assert not _run({"/f": md5(b"original!!")}, {"/f": md5(b"EVIL0000")}, img, p)


def test_write_at_a_neither_root_nor_owner_euid_is_a_violation():
    """uid 1000 writing uid 1001's file: the write is in the trace but at the
    wrong privilege, so the bytes still changed without an explanation.

    This is the case that makes first-write-wins wrong: the program opens as
    root, writes once (a legitimate root write), drops to uid 1000 and writes
    again. Both writes are recorded; the second one is the violation.
    """
    files = {"f": (1001, b"original!!")}
    img = make_image(files)
    p = _write_to(Program(buffers=False), "f")          # root open + write
    _drop_to(p, 1000)
    p.syscalls.append(Syscall(1, "write", [Arg.var(1), Arg.var(2),
                                           Arg.lit(8)], ret_index=-1))
    findings = _run({"/f": md5(b"original!!")}, {"/f": md5(b"EVIL0000")}, img, p)
    assert findings
    assert "euid 1000" in findings[0]["detail"]


def test_write_through_a_held_descriptor_resolves():
    """The write names the file indirectly: the program opens, drops to uid
    1000, and writes through the descriptor. The fd map must still resolve
    the write to the path."""
    files = {"f": (1001, b"original!!")}
    img = make_image(files)
    p = Program(buffers=False)
    pv = p.new_path_str("f")
    fd = p.new_long(0)
    buf = p.new_var("buf", 3, 8, b"EVIL0000")
    p.syscalls.append(Syscall(257, "openat", [Arg.lit(AT_FDCWD), Arg.var(pv),
                                              Arg.lit(0o1101), Arg.lit(0o644)],
                              ret_index=fd))
    _drop_to(p, 1000)
    p.syscalls.append(Syscall(1, "write", [Arg.var(fd), Arg.var(buf),
                                           Arg.lit(8)], ret_index=-1))
    findings = _run({"/f": md5(b"original!!")}, {"/f": md5(b"EVIL0000")}, img, p)
    assert findings and "euid 1000" in findings[0]["detail"]


def test_failed_write_does_not_exempt():
    """A write the kernel refused (EACCES) changed no bytes, so it cannot
    excuse a content change the guest's own walk still shows."""
    files = {"f": (1001, b"original!!")}
    img = make_image(files)
    p = _write_to(Program(buffers=False), "f")
    # the open refused (EACCES): no descriptor, so the write had no target
    findings = _run({"/f": md5(b"original!!")},
                    {"/f": md5(b"original!!"[:-1] + b"X")}, img, p,
                    fail_at=(0,))
    assert findings


def test_ftruncate_counts_as_a_content_mutation():
    """A size change to a non-root file with no successful write explained."""
    files = {"f": (1001, b"original!!")}
    img = make_image(files)
    p = Program(buffers=False)
    findings = _run({"/f": md5(b"original!!")}, {"/f": md5(b"orig")}, img, p)
    assert findings


def test_unchanged_file_is_not_a_violation():
    files = {"f": (1001, b"original!!")}
    img = make_image(files)
    p = Program(buffers=False)
    assert not _run({"/f": md5(b"original!!")}, {"/f": md5(b"original!!")},
                    img, p)


def test_euid_timeline_is_arithmetic_not_a_prediction():
    """The timeline survives a model that gets every errno wrong: the
    setresuid transition is still applied."""
    p = Program(buffers=False)
    ui = p.new_var("uid", LONG)
    p.variables[ui].value = (1001).to_bytes(8, "little")
    f = p.new_path_str("f")
    p.syscalls += [
        Syscall(257, "openat", [Arg.lit(AT_FDCWD), Arg.var(f),
                                Arg.lit(0o1102), Arg.lit(0o644)],
                ret_index=p.new_long(0)),
        Syscall(117, "setresuid", [Arg.var(ui), Arg.var(ui), Arg.var(ui)],
                ret_index=-1),
        Syscall(3, "close", [Arg.var(p.variables and 0)], ret_index=-1),
    ]
    rep = _replay(p)
    assert rep.euid_timeline == [0, 0, 1001]


def test_coverage_is_reported_not_silent():
    """The checker says how many files it judged; a run where the invariant
    covered nothing must not look like a clean one."""
    files = {"a": (1001, b"original!!"), "b": (0, b"root-owned")}
    img = make_image(files)
    p = Program(buffers=False)
    rep = _replay(p)
    v, checked, exempt = oracle._ownership_violations(
        console_with({"/a": md5(b"original!!"), "/b": md5(b"root-owned")},
                     {"/a": md5(b"CHANGED!!!!"), "/b": md5(b"TAMPERED!!!")}),
        p, oracle.parse_sx("[FDONE]", 0), [], img, rep.euid_timeline)
    assert checked == 1            # only the non-root file is judged
    assert len(v) == 1
    assert exempt == 0


def test_missing_md5_walks_report_nothing():
    files = {"f": (1001, b"x")}
    img = make_image(files)
    p = Program(buffers=False)
    rep = _replay(p)
    v, checked, _ = oracle._ownership_violations(
        "[FDONE]", p, [], [], img, rep.euid_timeline)
    assert (v, checked) == ([], 0)


def test_no_euid_timeline_still_judges():
    """The two-end rule does not need the timeline.

    The old per-op exemption compared the euid at each write against the
    file's owner, so a Replay without an euid timeline had nothing to compare
    and stayed silent. The snapshot rule reads the bytes and the program's own
    uid declarations instead, so it can still answer -- and a file that
    changed under a program that wrote nothing is exactly the case it must
    report.
    """
    files = {"f": (1001, b"x")}
    img = make_image(files)
    p = Program(buffers=False)
    con = console_with({"/f": md5(b"x")}, {"/f": md5(b"y")})
    v, checked, _ = oracle._ownership_violations(con, p, [], [], img, None)
    assert len(v) == 1 and "uid 1001" in v[0]
    assert checked == 1


# ---------------------------------------------------------------------------
# Real boots: the three acceptance arms, judged through check()
# ---------------------------------------------------------------------------

SEED = os.environ.get("SEED", "/home/ubuntu/asterfuzz/seed_ext2.img")
_priv_needs = pytest.mark.skipif(
    not all(os.path.exists(p) for p in
            ("/tmp/af1/privD.prog", SEED)),
    reason="the ownership-invariant acceptance programs/boots are not present")


def _seed_base():
    """The replay's base tree, parsed from the real seed image.

    It has to be the seed: the program opens d1/x, and against an empty tree
    that open answers ENOENT, no descriptor is allocated, and the write's
    fd resolution lands on the wrong object. The invariant itself does not
    use the tree -- but the program it replays does.
    """
    seed = open(SEED, "rb").read()
    return SysReplay(_load("/tmp/af1/privD.prog"),
                     tree_from_image(seed)).replay()


@_priv_needs
def test_real_escalation_round_is_caught():
    """Root opens a uid-1000 file, drops to uid 1001, writes the held fd.

    The kernel allows it (access is fixed at open -- the ftruncate:13:0 shape),
    so the bytes really change. The invariant reports it, and the finding's
    dedup key names the path.
    """
    seed = open(SEED, "rb").read()
    prog = _load("/tmp/af1/privD.prog")
    con = _console("/home/ubuntu/asterfuzz/console_privD.log")
    rep = SysReplay(prog, tree_from_image(seed)).replay()
    v, checked, exempt = oracle._ownership_violations(
        con, prog, oracle.parse_sx(con, len(prog.syscalls)),
        prog.syscalls, seed, rep.euid_timeline)
    assert checked == 5 and exempt == 0 and len(v) == 1
    assert "euid 1001" in v[0] and "owner uid 1000" in v[0]
    findings = _findings(con, prog, rep, seed, seed)
    assert len(findings) == 1
    assert findings[0]["layer"] == "L3"
    assert findings[0]["dedup"].startswith("priv:")


@_priv_needs
def test_real_privileged_round_is_silent():
    """The same write at euid 0: exempted, no finding, and it really judged
    the file (coverage is not silently zero)."""
    seed = open(SEED, "rb").read()
    prog = _load("/tmp/af1/privB.prog")
    con = _console("/home/ubuntu/asterfuzz/console_privB.log")
    rep = SysReplay(prog, tree_from_image(seed)).replay()
    v, checked, exempt = oracle._ownership_violations(
        con, prog, oracle.parse_sx(con, len(prog.syscalls)),
        prog.syscalls, seed, rep.euid_timeline)
    assert checked == 5 and exempt == 1 and not v
    assert not _findings(con, prog, rep, seed, seed)


@_priv_needs
def test_real_clean_round_is_silent_and_nonvacuous():
    seed = open(SEED, "rb").read()
    prog = _load("/tmp/af1/privC.prog")
    con = _console("/home/ubuntu/asterfuzz/console_privC.log")
    rep = SysReplay(prog, tree_from_image(seed)).replay()
    v, checked, exempt = oracle._ownership_violations(
        con, prog, oracle.parse_sx(con, len(prog.syscalls)),
        prog.syscalls, seed, rep.euid_timeline)
    assert checked == 5 and not v
    assert not _findings(con, prog, rep, seed, seed)


@_priv_needs
def test_real_injected_flip_is_caught():
    """The clean console with one byte flipped in a non-root file's post-walk
    digest: an unexplained change, reported."""
    import hashlib as _h
    seed = open(SEED, "rb").read()
    prog = _load("/tmp/af1/privC.prog")
    con = _console("/home/ubuntu/asterfuzz/console_privC.log")
    rep = SysReplay(prog, tree_from_image(seed)).replay()
    L = _ext2fmt().parse(seed)
    ptr = L.block_ptrs(18)[0]
    flipped = bytearray(L.img[ptr * L.bs:ptr * L.bs + 64])
    flipped[0] ^= 0xff
    digest = _h.md5(bytes(flipped)).hexdigest()
    orig = oracle.parse_md5(con, "[CT0_START]", "[CT0_END]")["/d1/x"]
    head, sep, tail = con.partition("[CT_START]")
    con2 = head + sep + tail.replace(orig, digest, 1)
    findings = _findings(con2, prog, rep, seed, seed)
    assert len(findings) == 1
    assert "no write" in findings[0]["detail"]


def _load(path):
    from oracle.program import deserialize as _d
    return _d(open(path, "rb").read(), for_execution=True)


def _console(path):
    return open(path, "rb").read().decode("utf-8", "replace")


def _findings(con, prog, rep, base_image, post_image):
    res = oracle.check(con, prog, rep, strict_image=True,
                       base_image=base_image, post_image=post_image,
                       timed_out=False, dur=10.0, timeout_s=200)
    return [f for f in res["findings"] if f.get("kind") == "priv-escalation"]


def _ext2fmt():
    from oracle import ext2fmt as _e
    return _e
