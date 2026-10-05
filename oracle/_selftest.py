"""Offline self-test for the asterfuzz fixes. No QEMU, no Asterinas.

Run from the package parent so `from . import` resolves:
    python3 -m oracle._selftest      (or adapt the sys.path shim below)

RETIRED.  This file was written against a model API that no longer exists: it
calls ``M.replay([Op(...), ...])`` with a list of operations, and ``replay``
now takes a serialised ``Program``.  The ``Op`` -> ``Program`` conversion went
with the refactor, and the bridge reads ``.prog`` files directly, so there is
no replacement to point it at.

It used to exit 0 while raising ``AttributeError: 'list' object has no
attribute 'syscalls'`` partway through, which is the worst of both: a green
exit code over a check that never ran.  It now refuses to start instead.

What it covered is in ``tests/``, which CI runs on every push
(``python -m pytest tests/ -q``).  If you want this file back, port the calls
to build a ``Program`` and move the checks into ``tests/`` where they will be
kept honest.
"""
import sys, types, pathlib

# The real package is a directory with __init__.py; make it importable.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
pkg = types.ModuleType("asterfuzz")
pkg.__path__ = [str(pathlib.Path(__file__).resolve().parent)]
sys.modules["asterfuzz"] = pkg

from oracle import ops as O
from oracle import model as M
from oracle import oracle as OR
from oracle import config

import inspect

_sig = inspect.signature(M.replay)
if "base" not in _sig.parameters or _sig.parameters["base"].default is None:
    sys.stderr.write(
        "oracle._selftest is written against a retired model API and cannot "
        "run.\n\n"
        "  it calls  M.replay([Op(...), ...])\n"
        "  replay takes  %s\n\n"
        "Its checks live on in tests/, which CI runs.  Port the calls or drop "
        "this file.\n" % _sig)
    sys.exit(2)

fails = []


def check(name, cond, extra=""):
    print(f"  {'PASS' if cond else 'FAIL'}  {name}{(' -> ' + extra) if extra and not cond else ''}")
    if not cond:
        fails.append(name)


print("\n[1] write_extent: sub-block lengths stay distinguishable")
for L, want_bytes in [(0, 0), (1, 1), (511, 511), (512, 512), (4095, 4095), (4096, 4096)]:
    op = O.Op("write", 0, "/f", length=L, offset=0)
    got = O.write_extent_size(op)
    check(f"length={L:<5} -> {got} bytes", got == want_bytes, f"want {want_bytes}")
check("BOUNDARY 的 0/1/511 不再塌缩",
      len({O.write_extent_size(O.Op("write", 0, "/f", length=v)) for v in (0, 1, 511)}) == 3)

print("\n[2] write_extent: large lengths stay block-granular (TCG cost)")
bs, seek, count = O.write_extent(O.Op("write", 0, "/f", length=1048576))
check("1MB -> bs=512", bs == 512, f"bs={bs}")
bs2, _, _ = O.write_extent(O.Op("write", 0, "/f", length=4095))
check("4095 -> bs=1 (exact)", bs2 == 1, f"bs={bs2}")

print("\n[3] model and harness agree on write size")
op = O.Op("write", 0, "/f", length=4095)
r = M.replay([O.Op("creat", 0, "/f"), op])
check("model 预测 4095 字节", r.final_tree["/f"]["size"] == 4095,
      f"got {r.final_tree['/f']['size']}")
check("dd 命令用 bs=1", "bs=1" in O._shell(op, "/mnt/"))

print("\n[4] unlink 不跟随末级符号链接 (POSIX)")
# /d is a dir, /l is a symlink to it. unlink('/l') must SUCCEED.
ops = [O.Op("mkdir", 0, "/d"), O.Op("symlink", 0, "/l", target="/d"),
       O.Op("unlink", 0, "/l")]
r = M.replay(ops)
check("unlink 软链到目录 -> 期望成功(0)", r.expects[2] == 0, f"got {r.expects[2]}")
check("软链本身被删除", "/l" not in r.final_tree)

print("\n[5] rmdir 对符号链接返回 ENOTDIR")
ops = [O.Op("mkdir", 0, "/d"), O.Op("symlink", 0, "/l", target="/d"),
       O.Op("rmdir", 0, "/l")]
r = M.replay(ops)
check("rmdir 软链 -> ENOTDIR(20)", r.expects[2] == 20, f"got {r.expects[2]}")

print("\n[6] 符号链接环返回 ELOOP 而非 ENOENT")
ops = [O.Op("symlink", 0, "/a", target="/b"), O.Op("symlink", 0, "/b", target="/a"),
       O.Op("chmod", 0, "/a", mode=0o644)]
r = M.replay(ops)
check("环上 chmod -> ELOOP(40)", r.expects[2] == 40, f"got {r.expects[2]}")

print("\n[7] 多跳符号链接可以解析")
ops = [O.Op("creat", 0, "/real"), O.Op("symlink", 0, "/s1", target="/real"),
       O.Op("symlink", 0, "/s2", target="/s1"), O.Op("chmod", 0, "/s2", mode=0o600)]
r = M.replay(ops)
check("两跳后 chmod 成功", r.expects[3] == 0, f"got {r.expects[3]}")
check("改到的是最终目标", r.final_tree["/real"]["mode"] == 0o600,
      f"mode={oct(r.final_tree['/real']['mode'])}")

print("\n[8] 悬空符号链接:creat 应当创建目标")
ops = [O.Op("symlink", 0, "/l", target="/missing"), O.Op("creat", 0, "/l")]
r = M.replay(ops)
check("creat 穿过悬空软链 -> 成功", r.expects[1] == 0, f"got {r.expects[1]}")
check("目标是文件而非软链", r.final_tree.get("/missing", {}).get("type") == "file",
      f"tree={sorted(r.final_tree)}")

print("\n[9] rebuild_tree 能反映 unlink/rmdir/rename")
seq = O.Sequencer(__import__("random").Random(0), n_ops=0)
ops = [O.Op("mkdir", 0, "/keep"), O.Op("mkdir", 0, "/gone"),
       O.Op("creat", 0, "/keep/f"), O.Op("unlink", 0, "/keep/f"),
       O.Op("rmdir", 0, "/gone")]
seq.ops = ops
seq.rebuild_tree()
check("被 unlink 的文件不在树里", "/keep/f" not in seq.tree, f"tree={sorted(seq.tree)}")
check("被 rmdir 的目录不在树里", "/gone" not in seq.tree, f"tree={sorted(seq.tree)}")
check("幸存的目录还在", "/keep" in seq.tree)

seq2 = O.Sequencer(__import__("random").Random(0), n_ops=0)
# mkdir ops carry the mode render() will emit; the generator always picks a
# traversable one (755/777/1777). A default-mode Op would render
# `mkdir -m 0644`, which the guest really creates as drw-r--r-- -- no x
# bits, nothing can be created inside it.
seq2.ops = [O.Op("mkdir", 0, "/a", mode=0o755),
            O.Op("mkdir", 0, "/a/sub", mode=0o755),
            O.Op("creat", 0, "/a/sub/f"), O.Op("rename", 0, "/a", target="/b")]
seq2.rebuild_tree()
check("rename 后子树整体搬移", "/b/sub/f" in seq2.tree, f"tree={sorted(seq2.tree)}")
check("rename 后原路径消失", "/a" not in seq2.tree)

print("\n[9b] rename 到新名字是正常路径,不是 ENOENT")
r = M.replay([O.Op("creat", 0, "/a"), O.Op("rename", 0, "/a", target="/b")])
check("rename 到不存在的目标 -> 成功", r.expects[1] == 0, f"got {r.expects[1]}")
check("新名字出现在最终树里", "/b" in r.final_tree and "/a" not in r.final_tree,
      f"tree={sorted(r.final_tree)}")
r2 = M.replay([O.Op("mkdir", 0, "/d", mode=0o755), O.Op("creat", 0, "/d/f"),
               O.Op("rename", 0, "/d/f", target="/g")])
check("文件 rename 到新名字 -> 成功", r2.expects[2] == 0, f"got {r2.expects[2]}")
# And the guest-accurate negative: a 0644 directory admits no creations,
# because mkdir -m really does land the mode verbatim.
r3 = M.replay([O.Op("mkdir", 0, "/dx", mode=0o644), O.Op("creat", 0, "/dx/f")])
check("0644 目录里 creat 预期被拒(无 x/w 位)",
      r3.expects[1] != 0, f"got {r3.expects[1]}")

print("\n[10] Op.copy() 是独立副本")
a = O.Op("mkdir", 0, "/x", mode=0o755)
b = a.copy()
b.mode = 0o777
check("改副本不影响原件", a.mode == 0o755, f"a.mode={oct(a.mode)}")

import random as _r
sq = O.Sequencer(_r.Random(1), n_ops=0)
sq.ops = [O.Op("creat", 0, f"/f{i}") for i in range(6)]
sq.mutate(_r.Random(7), None)
ids = [id(o) for o in sq.ops]
check("mutate 后无同对象别名", len(ids) == len(set(ids)),
      f"{len(ids)} ops, {len(set(ids))} distinct")

print("\n[11] hang 检测")
class R:
    expects = [0, 0]
    final_tree = {"/": {"type": "dir", "mode": 0o755, "size": 0, "uid": 0,
                        "nlink": 2, "target": None}}
console = "echo\n[OP0]creat /f\n[RC0]=0\n[LS_START]\n[LS_END]\n[FDONE]\n"
# 主信号是 `timeout` 的退出码 124。dur 恰好等于超时上限也必须判为挂死 ——
# 这正是 round 14 那种情况(150.01s),靠 grace 余量永远抓不到。
v = OR.check(console, [O.Op("creat", 0, "/f")], R(), True,
             dur=150.01, timeout_s=config.BOOT_TIMEOUT_S, timed_out=True)
check("timeout 退出码 124 -> 挂死", v["hung"] is True)
check("挂死产生 L1 finding", any(f["kind"] == "hang" for f in v["findings"]))
check("挂死时 L3 被跳过", v["l3_skipped"] is True)
v2 = OR.check(console, [O.Op("creat", 0, "/f")], R(), True,
              dur=27.0, timeout_s=config.BOOT_TIMEOUT_S, timed_out=False)
check("正常 27s 不误报挂死", v2["hung"] is False)
check("正常轮次 L3 仍然生效", v2["l3_skipped"] is False)
# 兜底:退出码丢失时才靠 wall clock,必须越过 grace 才算
v3 = OR.check(console, [O.Op("creat", 0, "/f")], R(), True,
              dur=config.BOOT_TIMEOUT_S + config.BOOT_TIMEOUT_GRACE_S + 0.1,
              timeout_s=config.BOOT_TIMEOUT_S, timed_out=False)
check("无退出码时 wall-clock 兜底生效", v3["hung"] is True)
v4 = OR.check(console, [O.Op("creat", 0, "/f")], R(), True,
              dur=151.0, timeout_s=config.BOOT_TIMEOUT_S, timed_out=False)
check("151s(grace 内)不靠 wall clock 误报", v4["hung"] is False)

print("\n[12] L3 不再丢弃大规模损坏")
class R2:
    expects = [0]
    final_tree = {"/": {"type": "dir", "mode": 0o755, "size": 0, "uid": 0,
                         "nlink": 2, "target": None}}
body = "[LS_START]\n"
for i in range(40):
    body += f"-rw-r--r-- 1 0 0 10 Sep 27 14:10 g{i}\n"
body += "[LS_END]\n"
v3 = OR.check("[OP0]creat /f\n[RC0]=0\n" + body, [O.Op("creat", 0, "/f")], R2(), True,
              dur=27.0, timeout_s=config.BOOT_TIMEOUT_S)
check("40 条不一致仍然报出", any(f["kind"] == "integrity" for f in v3["findings"]),
      f"findings={[f['kind'] for f in v3['findings']]}")

print("\n[13] setxattr 默认关闭(xt 不在 guest 里)")
check("VERBS 不含 setxattr", "setxattr" not in O.VERBS)
check("开关存在且为 False", O.XATTR_ENABLED is False)

print("\n[14] 端到端:生成+变异+重建不崩")
sq3 = O.Sequencer(_r.Random(42), n_ops=8)
sq3.generate()
sq3.mutate(_r.Random(3), sq3)
sq3.rebuild_tree()
script = sq3.render()
check("render 产出脚本", script.count("[OP") >= 5, f"ops={script.count('[OP')}")
rep = M.replay(sq3.ops)
check("replay 长度匹配", len(rep.expects) == len(sq3.ops))

# ---------------------------------------------------------------- ext2 镜像变异
print("\n[15] ext2 布局解析与定向 poke")
from oracle.fuzzer import make_image_mutator

BS = 4096
NBLK = 2048                      # 8 MB
IT_BLK, DIR_BLK, FILE_BLK = 4, 5, 6


def w16(b, o, v): b[o:o + 2] = (v & 0xFFFF).to_bytes(2, "little")
def w32(b, o, v): b[o:o + 4] = (v & 0xFFFFFFFF).to_bytes(4, "little")


def build_ext2():
    """Minimal but structurally valid ext2: 4K blocks, 128B inodes, one group.

    Laid out so the pokes have something real to aim at: a superblock, a GDT,
    an inode table with a bad-block inode, a root directory and a regular file.
    """
    img = bytearray(BS * NBLK)
    sb = 1024
    w32(img, sb + 0x00, 512)          # s_inodes_count
    w32(img, sb + 0x04, NBLK)         # s_blocks_count
    w32(img, sb + 0x14, 0)            # s_first_data_block
    w32(img, sb + 0x18, 2)            # s_log_block_size -> 4096
    w32(img, sb + 0x20, 8192)         # s_blocks_per_group
    w32(img, sb + 0x28, 512)          # s_inodes_per_group
    w16(img, sb + 0x38, 0xEF53)       # s_magic
    w32(img, sb + 0x4C, 1)            # s_rev_level (dynamic)
    w16(img, sb + 0x58, 128)          # s_inode_size
    w16(img, sb + 0xFC, 64)           # s_desc_size

    gd = BS                           # group 0 descriptor table
    w32(img, gd + 0, 2)               # bg_block_bitmap
    w32(img, gd + 4, 3)               # bg_inode_bitmap
    w32(img, gd + 8, IT_BLK)          # bg_inode_table

    def inode(ino, mode, size, links, blk0):
        # Inode numbers are 1-based: number 1 sits at table index 0. Writing at
        # index `ino` shifted every inode one slot up, which is exactly the
        # off-by-one this test now guards against.
        o = IT_BLK * BS + (ino - 1) * 128
        w16(img, o + 0x00, mode)
        w32(img, o + 0x04, size)
        w16(img, o + 0x1A, links)
        if blk0 is not None:
            w32(img, o + 0x28, blk0)
        return o

    inode(1, 0x8000 | 0o644, 0, 1, None)                 # bad blocks
    inode(2, 0x4000 | 0o755, BS, 2, DIR_BLK)            # root directory
    for i in (3, 4, 5):
        inode(i, 0x8000 | 0o644, 10, 1, FILE_BLK)

    # Root directory block: "." (0) ".." (12) "f" (24) "z" (36, runs to the
    # end of the block -- ext2 requires the last entry to fill the remainder).
    base = DIR_BLK * BS
    for off, (ino, name, rec) in enumerate([(2, b".", 12), (2, b"..", 12),
                                             (3, b"f", 12),
                                             (5, b"z", BS - 36)]):
        o = base + off * 12
        w32(img, o + 0x00, ino)
        w16(img, o + 0x04, rec)
        img[o + 0x06] = len(name)
        img[o + 0x07] = 2
        img[o + 0x08:o + 0x08 + len(name)] = name
    return bytes(img)


SEED_IMG = build_ext2()
mut = make_image_mutator(SEED_IMG)
check("能解析自己构造的 ext2", mut.usable(SEED_IMG))
check("8MB 全零不是可用镜像", not mut.usable(bytes(BS * NBLK)))

# The pokes are closures inside make_image_mutator, reachable through
# mutate's free variables (the weighted POKES list holds them by reference).
# That lets each one run in isolation: a poke aimed at the wrong offset
# passes a "did anything change" test and still teaches the fuzzer nothing,
# so aiming is the thing worth asserting.
cells = {n: c.cell_contents for n, c in
         zip(mut.__code__.co_freevars, mut.__closure__)}
POKES = {f.__name__: f for f in cells["POKES"]}
dir_entries = {n: c.cell_contents for n, c in
               zip(POKES["p_dentry"].__code__.co_freevars,
                   POKES["p_dentry"].__closure__)}["dir_entries"]


def one(poke, data, rng):
    """Run a single poke against a fresh layout parsed from `data`."""
    L = cells["parse"](data)
    return POKES[poke](data, L, rng)


def hits(poke, field, tries=60):
    """How many of `tries` seeds had exactly `field` changed by `poke`."""
    n = 0
    for s in range(tries):
        d = bytearray(SEED_IMG)
        if one(poke, d, _r.Random(s)) and field(d) != field(bytearray(SEED_IMG)):
            n += 1
    return n


def changed(poke, tries=60):
    """How many of `tries` seeds had ANY byte changed by `poke`.

    Liveness, independent of aim: an operator that changes nothing is dead
    weight, however well aimed it would be if it fired.
    """
    n = 0
    for s in range(tries):
        d = bytearray(SEED_IMG)
        if one(poke, d, _r.Random(s)) and bytes(d) != SEED_IMG:
            n += 1
    return n


def off(ino, delta=0):
    # Table index is ino-1; inode numbers are 1-based. Using `ino` here made
    # every field assertion read the inode *after* the one it named.
    return IT_BLK * BS + (ino - 1) * 128 + delta


print("\n[16] 每个 poke 打在它命名的字段上")


def rd(delta, size):
    """The named field across every allocated inode.

    Not one inode: pick_inode chooses a target at random, so asserting on a
    single inode measures luck, not aim. Reading the field for all inodes
    asks the question that matters -- does the poke write this field anywhere
    it meant to?
    """
    def f(d):
        out = []
        for ino in range(1, 6):
            o = off(ino, delta)
            out.append(int.from_bytes(d[o:o + size], "little"))
        return tuple(out)
    return f


# Thresholds are a floor, not "> 0". A poke that silently no-ops still returns
# without raising, so a `> 0` check passes an operator that never fires: that
# is exactly how p_blockptr sat dead at 0/400 while its self-test was green.
check("p_isize 改的是 i_size", hits("p_isize", rd(0x04, 4)) >= 30,
      f"{hits('p_isize', rd(0x04, 4))}/60")
check("p_mode 改的是 i_mode", hits("p_mode", rd(0x00, 2)) >= 30,
      f"{hits('p_mode', rd(0x00, 2))}/60")
check("p_links 改的是 i_links_count", hits("p_links", rd(0x1A, 2)) >= 30,
      f"{hits('p_links', rd(0x1A, 2))}/60")
check("p_dtime 改的是 i_dtime", hits("p_dtime", rd(0x14, 4)) >= 30,
      f"{hits('p_dtime', rd(0x14, 4))}/60")
check("p_blockptr 改的是 i_block[]", hits("p_blockptr", rd(0x28, 4)) >= 30,
      f"{hits('p_blockptr', rd(0x28, 4))}/60")
check("没有 poke 是死代码(每个都至少半数命中)",
      all(changed(n) >= 30 for n in POKES),
      ", ".join(f"{n}={changed(n)}/60" for n in sorted(POKES)))

# p_dentry: the root block holds "." (0), ".." (12), "f" (24), "z" (36).
DIR_INODES = tuple(range(0, BS, 12))[:3] + (36,)


def dentries(d):
    base = DIR_BLK * BS
    return tuple(int.from_bytes(d[base + o:base + o + 4], "little")
                 for o in DIR_INODES)


check("构造的目录项布局正确", dentries(bytearray(SEED_IMG)) == (2, 2, 3, 5),
      f"{dentries(bytearray(SEED_IMG))}")
ok = 0
for s in range(60):
    d = bytearray(SEED_IMG)
    if one("p_dentry", d, _r.Random(s)):
        new = dentries(d)
        # "." and ".." must survive; a real name got crossed to another inode
        if new[0] == 2 and new[1] == 2 and new[2:] != (3, 5):
            ok += 1
check("p_dentry 交叉的是数据项而非 . / ..", ok > 0, f"{ok}/60")


def sb_magic(d):
    return int.from_bytes(d[1024 + 0x38:1024 + 0x3A], "little")


def sb_incompat(d):
    return int.from_bytes(d[1024 + 0x60:1024 + 0x64], "little")


check("p_magic 改的是 s_magic", hits("p_magic", sb_magic) > 0,
      f"{hits('p_magic', sb_magic)}/60")
check("p_incompat 改的是 s_feature_incompat", hits("p_incompat", sb_incompat) > 0,
      f"{hits('p_incompat', sb_incompat)}/60")

print("\n[17] 目录解析自校验")
ok = 0
for s in range(40):
    d = bytearray(SEED_IMG)
    L = cells["parse"](d)
    found = dir_entries(d, L, 2)
    if found and [n for _, _, n in found[1]] == [b".", b"..", b"f", b"z"]:
        ok += 1
check("dir_entries 正确解出 4 个目录项", ok == 40, f"{ok}/40")
d = bytearray(SEED_IMG)
d[DIR_BLK * BS + 4:DIR_BLK * BS + 6] = (7).to_bytes(2, "little")   # 非法 rec_len
L = cells["parse"](d)
check("非法 rec_len 被拒绝而非硬写", dir_entries(d, L, 2) is None)
check("非目录 inode 返回 None", dir_entries(d, L, 3) is None)

print("\n[18] mutate 契约与损坏传播门控")
ok_diff = ok_parse = 0
for s in range(120):
    out = mut(SEED_IMG, None, _r.Random(s))
    ok_diff += out != SEED_IMG
    ok_parse += mut.usable(out)
check("每次 mutate 都产生差异", ok_diff == 120, f"{ok_diff}/120")
# usable() is a mount precondition, not just a parse: an image whose root lost
# its S_IFMT bits parses fine and can never be mounted, and letting it become
# a parent spends every later round on a filesystem no guest will read.
check("产物多数仍可挂载(未误伤根目录)", ok_parse >= 100, f"{ok_parse}/120")

broken = bytearray(SEED_IMG)
broken[1024 + 0x38:1024 + 0x3A] = b"\x00\x00"
check("超级块损坏的镜像被 usable() 拒绝", not mut.usable(bytes(broken)))

typeless = bytearray(SEED_IMG)
w16(typeless, off(2, 0x00), 0o777)          # p_mode's worst case: no S_IFMT
check("根目录失去类型位后被 usable() 拒绝", not mut.usable(bytes(typeless)))
noblk = bytearray(SEED_IMG)
w32(noblk, off(2, 0x28), 0)                 # root data pointer wiped
check("根目录块指针被清零后被 usable() 拒绝", not mut.usable(bytes(noblk)))
oob = bytearray(SEED_IMG)
w32(oob, off(2, 0x28), 10 ** 6)             # pointer past the end of the image
check("根目录块指针越界后被 usable() 拒绝", not mut.usable(bytes(oob)))
still = sum(1 for s in range(20)
            if mut(bytes(broken), None, _r.Random(s)) != bytes(broken))
check("损坏镜像仍能降级为 havoc", still == 20, f"{still}/20")

# Splice: a block-aligned region of the donor must appear in the output.
# Marking every donor block makes the assertion independent of which region
# the random splice picked -- checking one specific block passes only by luck.
MARK = b"\xAA\xBB\xCC\xDD"
donor = bytearray(SEED_IMG)
lo_blk = 0x2000 // BS
for blk in range(lo_blk, NBLK):
    donor[blk * BS:blk * BS + 4] = MARK
swapped = 0
for s in range(60):
    out = mut(SEED_IMG, bytes(donor), _r.Random(s))
    if any(out[b * BS:b * BS + 4] == MARK
           and SEED_IMG[b * BS:b * BS + 4] != MARK
           for b in range(lo_blk, NBLK)):
        swapped += 1
check("splice 能把 donor 的块搬进来", swapped > 0, f"{swapped}/60")

print("\n[19] 模型从镜像读出起始状态")
bt = M.tree_from_image(SEED_IMG)
check("构造的镜像能读出树", bt is not None)
paths = set(bt.nodes)
check("根目录存在", "/" in paths, f"{sorted(paths)}")
check("目录项 f 被读出", "/f" in paths, f"{sorted(paths)}")
check("目录项 z 被读出", "/z" in paths, f"{sorted(paths)}")
check(". 与 .. 不进入树", "/." not in paths and "/.." not in paths)
check("根目录是 dir", bt.nodes["/"]["type"] == "dir")
check("f 的类型是 file", bt.nodes["/f"]["type"] == "file")
check("f 的 i_size 被读出", bt.nodes["/f"]["size"] == 10,
      f"size={bt.nodes['/f']['size']}")
check("根目录 nlink=2", bt.nodes["/"]["nlink"] == 2)
check("非 ext2 镜像返回 None", M.tree_from_image(bytes(BS * NBLK)) is None)

# The bug this exists to prevent: a model starting from an empty root expects
# mkdir on a path the image already holds to succeed, and every such op
# becomes a phantom "kernel denied" finding.
r = M.replay([O.Op("mkdir", 0, "/f")], base=M.tree_from_image(SEED_IMG))
check("镜像里已存在的路径 mkdir 预期 EEXIST", r.expects[0] == 17,
      f"got {r.expects[0]}")
r2 = M.replay([O.Op("creat", 0, "/newfile")], base=M.tree_from_image(SEED_IMG))
check("镜像里没有的路径 creat 预期成功", r2.expects[0] == 0,
      f"got {r2.expects[0]}")
r3 = M.replay([O.Op("unlink", 0, "/f")], base=M.tree_from_image(SEED_IMG))
check("能 unlink 镜像里已有的文件", r3.expects[0] == 0, f"got {r3.expects[0]}")
check("unlink 后该路径从最终树消失", "/f" not in r3.final_tree)
# Without the base tree the same op is a divergence by construction.
r4 = M.replay([O.Op("unlink", 0, "/f")])
check("没有 base tree 时会误判(这正是要修的)", r4.expects[0] == 2,
      f"got {r4.expects[0]}")

print("\n[20] Sequencer 接受 base tree")
sq = O.Sequencer(_r.Random(5), n_ops=0,
                 base_tree={p: {"type": n["type"], "uid": n["uid"],
                                "mode": n["mode"], "size": n["size"],
                                "nlink": n.get("nlink", 1),
                                "target": n.get("target")}
                           for p, n in M.tree_from_image(SEED_IMG).nodes.items()})
sq.ops = [O.Op("unlink", 0, "/f")]
sq.rebuild_tree()
check("rebuild_tree 保留镜像里未被 op 触及的条目", "/z" in sq.tree,
      f"tree={sorted(sq.tree)}")
check("rebuild_tree 应用了 unlink", "/f" not in sq.tree)

print("\n[21] 维度分工:扰动的镜像不参与 L2 判定")
from oracle.fuzzer import Corpus
from oracle import main as MAIN

fx = MAIN.build_fixtures(SEED_IMG, mut, n=4)
check("夹具集以纯净种子开头", fx[0] == SEED_IMG)
check("夹具集不止一个镜像", len(fx) > 1, f"len={len(fx)}")
check("夹具都还能挂载", all(mut.usable(f) for f in fx))
check("夹具之间确实有差异", len({bytes(f) for f in fx}) == len(fx))
check("build_fixtures 是确定的(同种子同结果)",
      MAIN.build_fixtures(SEED_IMG, mut, n=4) == fx)

# The preservation check is kernel-view: it compares the guest's own pre-op
# listing (LS0) with its post-remount listing (LS), so it never consults the
# parser and works on a perturbed fixture. It must also stay silent about
# paths the op list itself deletes.
ops = [O.Op("chmod", 1000, "/f", mode=0o777)]
rep = M.replay(ops, base=M.tree_from_image(SEED_IMG))
GOOD_LS0 = ("[LS0_START]\n/mnt:\n-rw-r--r-- 1 0 0 10 x f\n"
            "-rw-r--r-- 1 0 0 10 x g\n[LS0_END]\n")
GOOD_POST = "[LS_START]\n/mnt:\n-rw-r--r-- 1 0 0 10 x f\n-rw-r--r-- 1 0 0 10 x g\n[LS_END]\n"
strict = OR.check(GOOD_LS0 + "[OP0]chmod /f\n[RC0]=0\n" + GOOD_POST,
                  ops, rep, strict_image=True)
dirty = OR.check(GOOD_LS0 + "[OP0]chmod /f\n[RC0]=0\n" + GOOD_POST,
                 ops, rep, strict_image=False)
check("纯净镜像上 L2 会报分歧", strict["matrix_divergences"] == 1,
      f"got {strict['matrix_divergences']}")
check("扰动镜像上 L2 被关闭", dirty["matrix_divergences"] == 0
      and dirty["l2_skipped"] is True)
check("纯净镜像上不标 l2_skipped", strict["l2_skipped"] is False)
check("两种情况都没有 preservation 误报",
      not [f for f in dirty["findings"] + strict["findings"]
           if f["dedup"].startswith("preserved:")])

lost = OR.check(GOOD_LS0 + "[LS_START]\n/mnt:\n-rw-r--r-- 1 0 0 10 x f\n"
                "[LS_END]\n", ops, rep, strict_image=False)
check("内核自己列过的路径消失会被抓(未被 op 触及的 /g)", any(
    f["dedup"].startswith("preserved:") and "vanished /g" in f["detail"]
    for f in lost["findings"]),
    f"findings={[f['detail'] for f in lost['findings']]}")
check("被 op 点名的路径(/f)不算消失",
      not [f for f in lost["findings"]
           if f["dedup"].startswith("preserved:") and "vanished /f" in f["detail"]])

# A path the op list unlinks is supposed to vanish -- that is not a finding,
# and the untouched /g must still be reported as present.
unops = [O.Op("unlink", 0, "/f")]
unrep = M.replay(unops, base=M.tree_from_image(SEED_IMG))
ok = OR.check(GOOD_LS0 + "[OP0]unlink /f\n[RC0]=0\n"
              "[LS_START]\n/mnt:\n-rw-r--r-- 1 0 0 10 x g\n[LS_END]\n",
              unops, unrep, strict_image=False)
check("op 声明要删的路径消失不算发现", not [
    f for f in ok["findings"] if f["dedup"].startswith("preserved:")],
    f"findings={[f['detail'] for f in ok['findings']]}")

# Without either dump the check stays silent: a mount failure or a crash that
# prevented the remount must not be read as "everything vanished".
nodump = OR.check("[OP0]chmod /f\n[RC0]=0\n", ops, rep, strict_image=False)
check("缺任一 dump 时 preservation 静默", not [
    f for f in nodump["findings"] if f["dedup"].startswith("preserved:")])

print("\n[22] 语料按“重复同一 finding”衰减")
c = Corpus(SEED_IMG, [O.Op("mkdir", 0, "/a")])
hot = c.entries[0]
check("首次报出新 finding 时不衰减",
      c.mark_findings(hot, ["chmod:1000:1:0"], set()) == 1
      and hot["rounds_since_novel_finding"] == 0)
seen = {"chmod:1000:1:0"}
c.mark_findings(hot, ["chmod:1000:1:0"], seen)
c.mark_findings(hot, ["chmod:1000:1:0"], seen)
check("复读同一 finding 会累积 stale", hot["rounds_since_novel_finding"] == 2,
      f"got {hot['rounds_since_novel_finding']}")
check("报出新的 finding 会把 stale 清零",
      c.mark_findings(hot, ["errno:something:new"], seen) == 1
      and hot["rounds_since_novel_finding"] == 0)
fresh = {"rounds_since_new": 0, "rounds_since_novel_finding": 0}
tired = {"rounds_since_new": 0, "rounds_since_novel_finding": 3}
check("复读的条目比新鲜的采样权重低",
      Corpus._vitality(tired) < Corpus._vitality(fresh),
      f"{Corpus._vitality(tired):.4f} vs {Corpus._vitality(fresh):.4f}")
check("新鲜条目权重保持为 1", abs(Corpus._vitality(fresh) - 1.0) < 1e-9)
check("衰减有下限(好条目不会被彻底饿死)",
      Corpus._vitality({"rounds_since_new": 99, "rounds_since_novel_finding": 99})
      >= 0.001)
check("语料身份只认 op 列表,不认镜像",
      not c.add(b"\x00" * 16, [O.Op("mkdir", 0, "/a")], 5, 2))
check("新的 op 列表仍能入队",
      c.add(SEED_IMG, [O.Op("mkdir", 0, "/zzz")], 5, 2))

print("\n[23] 渲染出的命令不会交互等待")
for verb in ("mkdir", "creat", "truncate", "chmod", "chown", "unlink",
             "rmdir", "rename", "link", "symlink", "utimensat"):
    line = O._shell(O.Op(verb, 1000, "/x", target="/y"), "/mnt/")
    check(f"{verb} 的命令行重定向了 stdin", line.endswith("< /dev/null"), line)
    check(f"{verb} 的重定向在命令之后(shell 层生效)",
          line.index("< /dev/null") > line.index("busybox"), line)

print("\n[24] 模型预测 busybox 语义而非 POSIX 语义")
rt = M.replay([O.Op("truncate", 0, "/no/such/file")])
check("truncate -c 对缺失文件预测 rc=0(静默无操作)",
      rt.expects[0] == 0, f"got {rt.expects[0]}")
rt2 = M.replay([O.Op("creat", 0, "/f"),
                O.Op("truncate", 1000, "/f", length=0)],
               base=M.tree_from_image(SEED_IMG))
check("对存在但无写权限的文件仍预测 EACCES",
      rt2.expects[1] == 13, f"got {rt2.expects[1]}")

print("\n[25] per-verb 变异:每个 syscall 动自己真正有的参数")
import random as _rnd


def changed_count(verb, field, init, trials=300):
    from oracle.ops import ARG_MUTATORS
    tree = {"/": {"type": "dir"}, "/a": {"type": "file"}, "/b": {"type": "file"},
            "/d": {"type": "dir"}, "/lnk": {"type": "symlink"}}
    fn = ARG_MUTATORS[verb]
    n = 0
    for s in range(trials):
        op = O.Op(verb, 1000, "/a", target="/b", mode=0o644,
                  uid_target=0, length=512, offset=0)
        setattr(op, field, init)
        fn(op, _rnd.Random(s), tree)
        if getattr(op, field) != init:
            n += 1
    return n


check("chown 的 uid_target 会被变异", changed_count("chown", "uid_target", 0) >= 100,
      f"{changed_count('chown', 'uid_target', 0)}/300")
_uids = set()
for s in range(50):
    _o = O.Op("chown", 0, "/a", uid_target=0)
    O.ARG_MUTATORS["chown"](_o, _rnd.Random(s), {"/": {"type": "dir"}})
    _uids.add(_o.uid_target)
check("chown 变异出的 uid 都合法", _uids <= set(O.UIDS), f"got {sorted(_uids)}")
check("write 的 offset 会被变异", changed_count("write", "offset", 0) >= 100,
      f"{changed_count('write', 'offset', 0)}/300")
check("write 的 length 会被变异", changed_count("write", "length", 512) >= 100,
      f"{changed_count('write', 'length', 512)}/300")
check("chmod 的 mode 会被变异", changed_count("chmod", "mode", 0o644) >= 100,
      f"{changed_count('chmod', 'mode', 0o644)}/300")
check("rename 的 target 会被变异", changed_count("rename", "target", "/b") >= 100,
      f"{changed_count('rename', 'target', '/b')}/300")
check("symlink 的 target 会被变异",
      changed_count("symlink", "target", "/b") >= 100,
      f"{changed_count('symlink', 'target', '/b')}/300")
check("utimensat 的时间戳会被变异", changed_count("utimensat", "length", 0) >= 100,
      f"{changed_count('utimensat', 'length', 0)}/300")
check("truncate 的 length 会被变异", changed_count("truncate", "length", 512) >= 100,
      f"{changed_count('truncate', 'length', 512)}/300")
_times = set()
for s in range(50):
    _o = O.Op("utimensat", 0, "/a", length=0)
    O.ARG_MUTATORS["utimensat"](_o, _rnd.Random(s), {})
    _times.add(_o.length)
check("utimensat 变异只取时间边界", _times <= set(O.TIMES),
      f"got {sorted(_times)}")

# path dimension: reachable shapes over trials
sq = O.Sequencer(_rnd.Random(1), n_ops=0,
                 base_tree={"/": {"type": "dir"}, "/f": {"type": "file"},
                            "/d1": {"type": "dir"}, "/d1/g": {"type": "file"}})
shapes = set()
for s in range(400):
    op = O.Op("chmod", 0, "/d1/g")
    sq._mut_path(op, _rnd.Random(s))
    if op.path != "/d1/g":
        if op.path in ("/f", "/"):
            shapes.add("retarget")
        elif op.path.startswith("/d1/g/"):
            shapes.add("deepen")
        elif op.path == "/d1":
            shapes.add("shallow")
        elif len(op.path.rsplit("/", 1)[1] or "") >= 100:
            shapes.add("longname")
check("路径变异能到四种形态", shapes == {"retarget", "deepen", "shallow", "longname"},
      f"got {sorted(shapes)}")
check("没有 per-verb 算子的 verb 只有路径型的",
      set(O.VERBS) - set(O.ARG_MUTATORS) == {"unlink", "rmdir"},
      f"left={sorted(set(O.VERBS) - set(O.ARG_MUTATORS))}")

# No producer may emit a double slash: Linux collapses "//x" to "/x" and the
# model now normalizes too, but generating one means the rendered workload and
# the tree key can disagree about identity.
_bad = set()
for s in range(600):
    sq2 = O.Sequencer(_rnd.Random(s), n_ops=0,
                      base_tree={"/": {"type": "dir"}, "/f": {"type": "file"},
                                 "/d": {"type": "dir"}})
    for verb in O.VERBS:
        op = O.Op(verb, 0, "/f", target="/f", mode=0o644, length=512,
                  offset=0, uid_target=0)
        sq2._mut_path(op, _rnd.Random(s * 31 + hash(verb) % 97))
        fn = O.ARG_MUTATORS.get(verb)
        if fn:
            fn(op, _rnd.Random(s * 17 + 5), sq2.tree)
        for fld in ("path", "target"):
            v = getattr(op, fld)
            if v and "//" in v:
                _bad.add((verb, fld, v[:30]))
check("变异不会产生双斜杠路径", not _bad, f"bad={sorted(_bad)[:4]}")
_mt = M.Tree()
_mt.nodes["/x"] = _mt._node("file", uid=0, mode=0o644)
check("模型把 //x 归一化为 /x", _mt.resolve("//x")[1] == 0,
      f"got {_mt.resolve('//x')}")

print("\n[26] touch 对目录的语义(设时间戳,不是 open)")
_td = M.Tree()
_td.nodes["/"]["mode"] = 0o777
_td.nodes["/dd"] = _td._node("dir", uid=0, mode=0o755)
r = M.replay([O.Op("creat", 0, "/dd")])
check("root touch 目录 -> 成功", r.expects[0] == 0, f"got {r.expects[0]}")
r2 = M.replay([O.Op("creat", 1000, "/dd")], base=_td)
check("非属主 touch root 目录 -> EPERM(Linux 语义,内核放行即为 bug)",
      r2.expects[0] == 1, f"got {r2.expects[0]}")
_td2 = M.Tree()
_td2.nodes["/"]["mode"] = 0o777
_td2.nodes["/df"] = _td2._node("dir", uid=1000, mode=0o755)
r3 = M.replay([O.Op("creat", 1000, "/df")], base=_td2)
check("属主 touch 自己的目录 -> 成功", r3.expects[0] == 0, f"got {r3.expects[0]}")

print("\n[27] role(执行 uid)对所有 verb 可变异")
_flipped = set()
for s in range(300):
    sq3 = O.Sequencer(_rnd.Random(s), n_ops=0)
    sq3.ops = [O.Op("chmod", 0, "/f")]
    sq3.mutate(_rnd.Random(s), None)
    for _o in sq3.ops:
        if _o.role != 0:
            _flipped.add(_o.role)
check("role=0 的 op 变异后能到 1000", _flipped == {1000}, f"got {sorted(_flipped)}")
_back = set()
for s in range(300):
    sq4 = O.Sequencer(_rnd.Random(s), n_ops=0)
    sq4.ops = [O.Op("chmod", 1000, "/f")]
    sq4.mutate(_rnd.Random(s), None)
    for _o in sq4.ops:
        if _o.role != 1000:
            _back.add(_o.role)
check("role=1000 的 op 变异后能回到 0", _back == {0}, f"got {sorted(_back)}")

print("\n[28] hydra 遗产接入:libafl sidecar + 异常语料夹具")
from oracle.fuzzer import sidecar_havoc
if not config.HYDRA_MUTATOR.exists():
    print("  SKIP  hydra-mutator 二进制不存在,sidecar 分支保持沉默")
else:
    out = sidecar_havoc(SEED_IMG, _rnd.Random(1))
    check("sidecar 产出与输入等长", out is not None and len(out) == len(SEED_IMG),
          f"len={len(out) if out else None}")
    check("sidecar 确实改了字节", out != SEED_IMG)
    check("sidecar 产物仍可挂载(usable 过)", mut.usable(out),
          "产物被 usable() 拒绝,主循环会回退到未扰动镜像")
    outs = {sidecar_havoc(SEED_IMG, _rnd.Random(s)) for s in range(4)}
    check("sidecar 随种子可复现且多样", len(outs) == 4 and len(
        {bytes(o) for o in outs}) == 4)
    import subprocess as _sp
    _r = _sp.run([str(config.HYDRA_MUTATOR)], capture_output=True, timeout=10)
    check("sidecar 缺参数时报 usage 而非崩溃", _r.returncode != 0
          and b"usage" in _r.stderr)

import os as _os
if not config.HYDRA_CORPUS.is_dir():
    print("  SKIP  hydra 语料目录不存在")
else:
    import gzip as _gz
    _ok = _all = 0
    for p in sorted(config.HYDRA_CORPUS.glob("*.img.gz")):
        _all += 1
        try:
            if mut.usable(_gz.decompress(p.read_bytes())):
                _ok += 1
        except Exception:
            pass
    print(f"  hydra 语料 {_ok}/{_all} 通过 usable()")
    check("hydra 语料里有可用夹具", _ok >= 1, f"{_ok}/{_all}")
    fx2 = MAIN.build_fixtures(SEED_IMG, mut, n=2, n_from_corpus=1)
    check("build_fixtures 能并入语料镜像",
          len(fx2) > 3 and len(fx2[3]) != len(SEED_IMG),
          f"lens={[len(x) for x in fx2]}")

print("\n" + "=" * 60)
print(f"失败 {len(fails)} 项" + (": " + ", ".join(fails) if fails else " — 全部通过"))
sys.exit(1 if fails else 0)
