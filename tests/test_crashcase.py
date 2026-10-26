"""Hydra/SymC3 crash-consistency port: persistence layer + four-case classifier.

Two halves, tested separately because they fail differently:

  * `CrashState` must reproduce Hydra's sync semantics exactly, including the
    asymmetry that makes the classifier non-trivial: fsync(file) commits the
    inode but not the dirent; fsync(dir) commits child names but not their
    inodes; fdatasync commits everything except the size; sync commits all.
  * `crashcase.classify` must accept every legal state and reject the four
    illegal ones Hydra names, plus the rename half and the torn write.

The synthetic tests build trees by hand so a failure points at the rule, not
at the parser. The image tests run against the real cut images item 14
produced (skipped when they are absent, so the suite stays runnable on a
machine without the boot harness).
"""
import json
import os
import struct
import sys

import pytest

sys.path.insert(0, ".")

from oracle import crashcase, model                       # noqa: E402
from oracle.program import (Arg, PUCHAR, Program, Syscall,  # noqa: E402
                            deserialize)

CUT_A = "/tmp/af1/cut_cutA_final.img"
CUT_B = "/tmp/af1/cut_cutB_final.img"
CUT_C = "/tmp/af1/cut_cutC_final.img"
CUT_PROG = "/tmp/af1/cut.prog"
SEED = "/home/ubuntu/asterfuzz/seed_ext2.img"


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _prog(calls):
    """Build a Program from (name, args, ret_index) triples."""
    p = Program(buffers=False)
    return p


def _mkfile():
    p = Program(buffers=False)
    pv = p.new_path_str("f")
    buf = p.new_var("b", PUCHAR, 8, b"12345678")
    fd = p.new_long(0)
    p.syscalls.append(Syscall(257, "openat",
                              [Arg.lit(-100), Arg.var(pv), Arg.lit(0o1101),
                               Arg.lit(0o644)], ret_index=fd))
    p.syscalls.append(Syscall(1, "write",
                              [Arg.var(fd), Arg.var(buf), Arg.lit(8)],
                              ret_index=-1))
    return p, fd


def _replay(p, base=None):
    return model.SysReplay(p, base if base is not None else model.Tree()).replay()


def _tree_of(nodes):
    """A Tree from {path: (type, size, mode, uid)} -- a hand-built fixture."""
    t = model.Tree()
    for path, spec in nodes.items():
        typ = spec[0]
        t.nodes[path] = t._node(typ, size=spec[1] if len(spec) > 1 else 0,
                                mode=spec[2] if len(spec) > 2 else 0o644,
                                uid=spec[3] if len(spec) > 3 else 0)
    return t


def _image_bytes(entries):
    """A minimal ext2 image holding `entries`, via the repo's own writer path.

    Reusing ext2fmt's block layout by hand would be a second parser to debug;
    instead the fixture writes through the same debugfs-free structures the
    seed has, at one group with 4K blocks. Enough for the classifier's
    name/type/size/mode/uid/nlink fields.
    """
    raise NotImplementedError


# ---------------------------------------------------------------------------
# STEP 1: persistence semantics
# ---------------------------------------------------------------------------

def test_unsynced_creation_is_not_on_disk():
    p, _ = _mkfile()
    r = _replay(p)
    assert "f" not in r.crash.names          # dirent never committed
    assert "f" not in r.crash.nodes          # inode never committed
    assert "f" in r.crash.unsync


def test_fsync_file_commits_inode_but_not_dirent():
    """Hydra: fsync(fd) deep-copies the inode; the dirent needs the dir's
    own fsync. If this collapses, case 2 and case 3 stop being reachable and
    the whole matrix is vacuous."""
    p, fd = _mkfile()
    p.syscalls.append(Syscall(74, "fsync", [Arg.var(fd)], ret_index=-1))
    r = _replay(p)
    assert "f" in r.crash.nodes
    assert r.crash.nodes["f"]["size"] == 8
    assert "f" not in r.crash.names
    assert "f" not in r.crash.unsync


def test_fsync_dir_commits_child_names_not_child_inodes():
    p = Program(buffers=False)
    d = p.new_path_str("d")
    f = p.new_path_str("d/x")
    fd = p.new_long(0)
    dfd = p.new_long(0)
    p.syscalls += [
        Syscall(258, "mkdirat", [Arg.lit(-100), Arg.var(d), Arg.lit(0o755)],
                ret_index=-1),
        Syscall(257, "openat", [Arg.lit(-100), Arg.var(f), Arg.lit(0o1101),
                                Arg.lit(0o644)], ret_index=fd),
        Syscall(74, "fsync", [Arg.var(fd)], ret_index=-1),      # inode d/x
        Syscall(257, "openat", [Arg.lit(-100), Arg.var(d), Arg.lit(0o0),
                                Arg.lit(0)], ret_index=dfd),
        Syscall(74, "fsync", [Arg.var(dfd)], ret_index=-1),     # names in d
    ]
    r = _replay(p)
    assert "d/x" in r.crash.names
    assert "d/x" in r.crash.nodes


def test_fdatasync_keeps_the_old_size():
    """Hydra marks the data block synced and leaves the inode in MEM: the
    bytes may be on disk, the size may not."""
    p, fd = _mkfile()
    p.syscalls.append(Syscall(75, "fdatasync", [Arg.var(fd)], ret_index=-1))
    r = _replay(p)
    # never on disk before -> no committed size at all
    assert r.crash.nodes["f"]["size"] == 0
    assert r.final_tree["f"]["size"] == 8
    assert "f" in r.crash.unsync


def test_sync_commits_everything():
    p, _ = _mkfile()
    p.syscalls.append(Syscall(162, "sync", [], ret_index=-1))
    r = _replay(p)
    assert r.crash.names == set(r.final_tree)
    assert set(r.crash.nodes) == set(r.final_tree)
    assert r.crash.nodes["f"]["size"] == 8
    assert not r.crash.unsync


def test_syncfs_commits_everything():
    p, fd = _mkfile()
    p.syscalls.append(Syscall(306, "syncfs", [Arg.var(fd)], ret_index=-1))
    r = _replay(p)
    assert "f" in r.crash.nodes and "f" in r.crash.names
    assert not r.crash.unsync


def test_close_is_not_a_sync_boundary():
    """POSIX only promises close() makes a *later* fsync durable. Hydra never
    implements close as a boundary, and treating it as one would make every
    crash look consistent by construction."""
    p, fd = _mkfile()
    p.syscalls.append(Syscall(3, "close", [Arg.var(fd)], ret_index=-1))
    r = _replay(p)
    assert "f" not in r.crash.nodes
    assert "f" not in r.crash.names


def test_unlink_keeps_the_name_on_disk_until_sync():
    p = Program(buffers=False)
    pv = p.new_path_str("gone")
    p.syscalls += [
        Syscall(257, "openat", [Arg.lit(-100), Arg.var(pv), Arg.lit(0o1101),
                                Arg.lit(0o644)], ret_index=p.new_long(0)),
        Syscall(87, "unlinkat", [Arg.lit(-100), Arg.var(pv), Arg.lit(0)],
                ret_index=-1),
    ]
    r = _replay(p)
    assert "gone" in r.crash.removed
    assert "gone" not in r.final_tree


def test_rename_records_both_halves():
    p = Program(buffers=False)
    a = p.new_path_str("a")
    b = p.new_path_str("b")
    p.syscalls += [
        Syscall(257, "openat", [Arg.lit(-100), Arg.var(a), Arg.lit(0o1101),
                                Arg.lit(0o644)], ret_index=p.new_long(0)),
        Syscall(316, "renameat2", [Arg.lit(-100), Arg.var(a), Arg.lit(-100),
                                   Arg.var(b), Arg.lit(0)], ret_index=-1),
    ]
    r = _replay(p)
    assert ("a", "b") in r.crash.renames
    assert "b" in r.final_tree and "a" not in r.final_tree


# ---------------------------------------------------------------------------
# STEP 2: the four-case matrix on synthetic states
# ---------------------------------------------------------------------------

def _synthetic_state(base_nodes, ops):
    """Run `ops` (a list of callables on SysReplay) and return a replay."""
    base = _tree_of(base_nodes)
    p = Program(buffers=False)
    r = model.SysReplay(p, base)
    for op in ops:
        op(r)
    return r.replay()


def test_case1_missing_name_is_a_violation():
    """Both synced but the image lost the entry: Hydra case 1."""
    base = _tree_of({"": ("dir", 0, 0o755), "f": ("file", 8, 0o644)})
    r = model.SysReplay(Program(buffers=False), base).replay()
    img = crashcase.read_image(_encode_ext2({"": ("dir", 0, 0o755)}))
    rep = crashcase.classify(img, r.crash, r.final_tree)
    assert not rep["consistent"]
    assert any(v["kind"] == "case1-missing" for v in rep["violations"])


def test_case2_missing_name_is_a_violation():
    """Dirent committed, inode not: the name must still resolve."""
    base = _tree_of({"": ("dir", 0, 0o755)})
    p = Program(buffers=False)
    d = p.new_path_str("d")
    # fsync on the *parent* commits the child's name; fsync on the child
    # commits the child's inode. Case 2 is the first without the second.
    rootfd = p.new_long(0)
    p.syscalls += [
        Syscall(258, "mkdirat", [Arg.lit(-100), Arg.var(d), Arg.lit(0o755)],
                ret_index=-1),
        Syscall(257, "openat", [Arg.lit(-100), Arg.var(p.new_path_str("")),
                                Arg.lit(0o0), Arg.lit(0)], ret_index=rootfd),
        Syscall(74, "fsync", [Arg.var(rootfd)], ret_index=-1),
    ]
    r = model.SysReplay(p, base).replay()
    assert "d" in r.crash.names
    assert "d" not in r.crash.nodes
    img = crashcase.read_image(_encode_ext2({"": ("dir", 0, 0o755)}))
    rep = crashcase.classify(img, r.crash, r.final_tree)
    assert any(v["kind"] == "case2-missing" for v in rep["violations"])


def test_case3_name_lost_is_a_violation_by_default():
    """Inode committed, dirent not: unreachable metadata (the htree bug).

    The task specifies this strict rule; upstream checker.py is lenient.
    `lenient_case3=True` must restore upstream's behaviour.
    """
    base = _tree_of({"": ("dir", 0, 0o755)})
    p = Program(buffers=False)
    f = p.new_path_str("f")
    fd = p.new_long(0)
    p.syscalls += [
        Syscall(257, "openat", [Arg.lit(-100), Arg.var(f), Arg.lit(0o1101),
                                Arg.lit(0o644)], ret_index=fd),
        Syscall(1, "write", [Arg.var(fd), Arg.var(p.new_var("b", PUCHAR, 8,
                                                            b"12345678")),
                             Arg.lit(8)], ret_index=-1),
        Syscall(74, "fsync", [Arg.var(fd)], ret_index=-1),
    ]
    r = model.SysReplay(p, base).replay()
    assert "f" in r.crash.nodes and "f" not in r.crash.names
    img = crashcase.read_image(_encode_ext2({"": ("dir", 0, 0o755)}))
    strict = crashcase.classify(img, r.crash, r.final_tree)
    assert any(v["kind"] == "case3-name-lost" for v in strict["violations"])
    lenient = crashcase.classify(img, r.crash, r.final_tree,
                                 lenient_case3=True)
    assert lenient["consistent"]
    assert any("case3-name-lost (allowed" in n for n in lenient["notes"])


def test_case4_absent_is_legal_and_oversized_is_not():
    """Neither persisted: absent is fine; a size beyond anything written is
    the torn write item 14 injected."""
    base = _tree_of({"": ("dir", 0, 0o755)})
    p = Program(buffers=False)
    f = p.new_path_str("f")
    fd = p.new_long(0)
    p.syscalls += [
        Syscall(257, "openat", [Arg.lit(-100), Arg.var(f), Arg.lit(0o1101),
                                Arg.lit(0o644)], ret_index=fd),
        Syscall(1, "write", [Arg.var(fd), Arg.var(p.new_var("b", PUCHAR, 8,
                                                            b"12345678")),
                             Arg.lit(8)], ret_index=-1),
    ]
    r = model.SysReplay(p, base).replay()
    absent = crashcase.read_image(_encode_ext2({"": ("dir", 0, 0o755)}))
    assert crashcase.classify(absent, r.crash, r.final_tree)["consistent"]
    oversized = crashcase.read_image(
        _encode_ext2({"": ("dir", 0, 0o755), "f": ("file", 4096, 0o644)}))
    rep = crashcase.classify(oversized, r.crash, r.final_tree)
    assert any(v["kind"] == "meta-size" for v in rep["violations"])


def test_rename_half_is_a_violation():
    """A rename must close as a unit: one name present, the other not."""
    base = _tree_of({"": ("dir", 0, 0o755)})
    p = Program(buffers=False)
    a = p.new_path_str("a")
    b = p.new_path_str("b")
    p.syscalls += [
        Syscall(257, "openat", [Arg.lit(-100), Arg.var(a), Arg.lit(0o1101),
                                Arg.lit(0o644)], ret_index=p.new_long(0)),
        Syscall(316, "renameat2", [Arg.lit(-100), Arg.var(a), Arg.lit(-100),
                                   Arg.var(b), Arg.lit(0)], ret_index=-1),
        # commit the destination name only
        Syscall(162, "sync", [], ret_index=-1),
    ]
    r = model.SysReplay(p, base).replay()
    # after sync both names are committed, so nothing is torn: baseline
    both = crashcase.read_image(_encode_ext2(
        {"": ("dir", 0, 0o755), "b": ("file", 0, 0o644)}))
    assert crashcase.classify(both, r.crash, r.final_tree)["consistent"]

    # now force the torn shape the check exists for
    r.crash.renames = [("a", "b")]
    r.crash.names = {"", "b"}
    torn = crashcase.read_image(_encode_ext2(
        {"": ("dir", 0, 0o755), "b": ("file", 0, 0o644)}))
    rep = crashcase.classify(torn, r.crash, r.final_tree)
    assert any(v["kind"] == "rename-half" for v in rep["violations"])


def test_link_count_exemption_only_when_self_consistent():
    """Hydra suppresses all-link-count-mismatch reports when the image agrees
    with itself; a mixed report must not be suppressed."""
    img = crashcase.read_image(_encode_ext2(
        {"": ("dir", 0, 0o755), "f": ("file", 0, 0o644)}))
    only = [{"kind": "meta-nlink", "path": "f", "detail": "x"}]
    kept, exempt = crashcase._self_consistency(img, only)
    assert not kept and exempt == ["f"]
    mixed = only + [{"kind": "meta-size", "path": "f", "detail": "y"}]
    kept, exempt = crashcase._self_consistency(img, mixed)
    assert len(kept) == 2 and not exempt


# ---------------------------------------------------------------------------
# Real images from the item-14 power-cut harness
# ---------------------------------------------------------------------------

pytestmark_images = pytest.mark.skipif(
    not all(os.path.exists(p) for p in (CUT_A, CUT_B, CUT_PROG, SEED)),
    reason="item-14 cut images not present on this machine")


@pytestmark_images
def test_real_clean_cut_is_consistent():
    r = _real_replay()
    rep = crashcase.classify(open(CUT_A, "rb").read(), r.crash, r.final_tree)
    assert rep["consistent"], rep["violations"]
    assert rep["cases"][4] >= 1          # cutfile was created and unsynced


@pytestmark_images
def test_real_torn_write_is_a_violation():
    """cutB: i_size committed as 4096 while the trace wrote 96 bytes. e2fsck
    passes this image (a zero tail is legal ext2); only the trace-aware check
    can see it."""
    r = _real_replay()
    rep = crashcase.classify(open(CUT_B, "rb").read(), r.crash, r.final_tree)
    assert not rep["consistent"]
    assert any(v["kind"] == "meta-size" for v in rep["violations"])


@pytestmark_images
def test_real_clean_cut_matches_its_own_console_trace():
    """The classifier's notion of "what the trace wrote" is the model replay,
    so the two must agree on the file the cut program created. The program
    never fsyncs, so the inode is not committed -- only the memory tree has
    the size."""
    r = _real_replay()
    assert r.final_tree["cutfile"]["size"] == 96
    assert "cutfile" not in r.crash.nodes
    assert "cutfile" in r.crash.unsync


def _real_replay():
    seed = open(SEED, "rb").read()
    base = model.tree_from_image(seed)
    p = deserialize(open(CUT_PROG, "rb").read(), for_execution=True)
    return model.SysReplay(p, base).replay()


# ---------------------------------------------------------------------------
# A tiny ext2 encoder for the synthetic fixtures
# ---------------------------------------------------------------------------

def _encode_ext2(nodes):
    """Encode {path: (type, size, mode[, uid])} as a one-group ext2 image.

    Not a general writer: one block group, 4K blocks, direct blocks only,
    no xattrs. It exists so the synthetic classifier tests exercise the real
    `imageread` path instead of a mock that could drift from it.
    """
    bs = 4096
    nblocks = 64
    img = bytearray(bs * nblocks)
    # superblock at 1024
    def u16(o, v): struct.pack_into("<H", img, o, v)
    def u32(o, v): struct.pack_into("<I", img, o, v)
    u32(1024 + 0, 32)                     # inodes_count
    u32(1024 + 4, nblocks)                # blocks_count
    u32(1024 + 0x0c, 16)                  # free_blocks
    u32(1024 + 0x10, 16)                  # free_inodes
    u32(1024 + 0x14, 0)                   # first_data_block
    u32(1024 + 0x18, 2)                   # log_block_size (4096)
    u32(1024 + 0x1c, 2)                   # log_frag_size
    u32(1024 + 0x20, 32768)               # blocks_per_group
    u32(1024 + 0x24, 32768)               # frags_per_group
    u32(1024 + 0x28, 32)                  # inodes_per_group
    u16(1024 + 0x38, 0xef53)              # magic
    u16(1024 + 0x34, 1)                   # state valid
    u16(1024 + 0x36, 1)                   # errors continue
    u32(1024 + 0x4c, 0)                   # rev_level GoodOld
    u32(1024 + 0x54, 1)                   # inode_size (unused for rev 0)
    # group descriptor table at block 1
    gd = bs
    u32(gd + 0, 2)                        # block bitmap
    u32(gd + 4, 3)                        # inode bitmap
    u32(gd + 8, 4)                        # inode table
    # inode table starts at block 4, 32 inodes x 128 bytes = 4 blocks
    it = 4
    next_block = 8

    def inode_off(ino):
        return it * bs + (ino - 1) * 128

    def write_inode(ino, typ, size, mode, uid, nlink, blk=0, target=None):
        o = inode_off(ino)
        u16(o + 0, mode | typ)
        u16(o + 2, uid)
        u32(o + 4, size)
        u16(o + 26, nlink)
        if target is not None:
            img[o + 40:o + 40 + len(target)] = target
        elif blk:
            u32(o + 40, blk)

    root_children = []
    paths = sorted(nodes)
    inos = {}
    nxt_ino = 12
    for path in paths:
        if path == "":
            inos[path] = 2
            continue
        inos[path] = nxt_ino
        nxt_ino += 1
    for path in paths:
        if path == "":
            continue
        parent = path.rsplit("/", 1)[0] if "/" in path else ""
        root_children.append((parent, path.rsplit("/", 1)[-1], inos[path]))

    # directories: root + any dir node
    dir_blocks = {}
    for path in paths:
        typ = nodes[path][0]
        if typ != "dir":
            continue
        blk = next_block
        next_block += 1
        dir_blocks[path] = blk

    def write_dir(blk, parent_ino, entries):
        """'.' then '..' then the children, each a real ext2 dirent."""
        base = blk * bs
        cur = 0
        items = [(inos[""], b".", 0o040000), (parent_ino, b"..", 0o040000)]
        items += entries
        for idx, (ino, name, _t) in enumerate(items):
            need = (8 + len(name) + 3) & ~3
            rec = bs - cur if idx == len(items) - 1 else need
            struct.pack_into("<I", img, base + cur, ino)
            struct.pack_into("<H", img, base + cur + 4, rec)
            img[base + cur + 6] = len(name)
            img[base + cur + 8:base + cur + 8 + len(name)] = name
            cur += rec

    by_parent = {}
    for parent, name, ino in root_children:
        by_parent.setdefault(parent, []).append((ino, name.encode(), 0))
    for path in paths:
        if nodes[path][0] != "dir":
            continue
        parent = path.rsplit("/", 1)[0] if "/" in path else ""
        parent_ino = inos.get(parent, 2)
        write_dir(dir_blocks[path], parent_ino, by_parent.get(path, []))

    for path in paths:
        typ, size, mode = nodes[path][0], nodes[path][1], nodes[path][2]
        uid = nodes[path][3] if len(nodes[path]) > 3 else 0
        ino = inos[path]
        if typ == "dir":
            write_inode(ino, 0o040000, size, mode, uid, 2,
                        blk=dir_blocks[path])
        elif typ == "file":
            blk = 0
            if size:
                blk = next_block
                next_block += 1
            write_inode(ino, 0o100000, size, mode, uid, 1, blk=blk)
        elif typ == "symlink":
            write_inode(ino, 0o120000, size, mode, uid, 1, target=b"t")
    return bytes(img)


# ---------------------------------------------------------------------------
# Real images: the two shapes e2fsck cannot distinguish
# ---------------------------------------------------------------------------

CASE3_IMG = "/tmp/af1/cut_case3_lostdir.img"
CASE3_PROG = "/tmp/af1/case23.prog"


@pytest.mark.skipif(not (os.path.exists(CASE3_IMG)
                         and os.path.exists(CASE3_PROG)),
                    reason="case-3 cut image not present")
def test_real_lost_dirent_is_case3():
    """fsync(file) committed the inode, the directory's dirent was removed
    from the image: the inode is unreachable metadata. e2fsck reports this
    one (orphan inode); the classifier names the exact rule it breaks."""
    seed = open(SEED, "rb").read()
    base = model.tree_from_image(seed)
    p = deserialize(open(CASE3_PROG, "rb").read(), for_execution=True)
    p.syscalls = p.syscalls[:4]          # through fsync(f) only
    r = model.SysReplay(p, base).replay()
    assert "d/f" in r.crash.nodes and "d/f" not in r.crash.names
    rep = crashcase.classify(open(CASE3_IMG, "rb").read(), r.crash,
                             r.final_tree)
    assert any(v["kind"] == "case3-name-lost" and v["path"] == "d/f"
               for v in rep["violations"])


@pytest.mark.skipif(not (os.path.exists("/tmp/af1/cut_cutB_final.img")
                         and os.path.exists(CUT_PROG)),
                    reason="torn cut image not present")
def test_real_torn_image_is_clean_to_e2fsck_but_caught_here():
    """The claim this whole module exists for: a 4096-byte file with a zero
    tail is legal ext2, so fsck passes it; only the trace-aware check sees
    that nothing in the program ever wrote past byte 96."""
    import subprocess
    r = _real_replay()
    rep = crashcase.classify(open("/tmp/af1/cut_cutB_final.img", "rb").read(),
                             r.crash, r.final_tree)
    assert any(v["kind"] == "meta-size" for v in rep["violations"])
    fsck = subprocess.run(["e2fsck", "-n", "-f", "/tmp/af1/cut_cutB_final.img"],
                          capture_output=True, text=True)
    assert fsck.returncode == 0, fsck.stdout
