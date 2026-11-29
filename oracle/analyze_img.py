"""Decode what the image mutator actually changed, field by field.

Run against the queue/ directory after a run. For every dumped .img it
diffs the case against the pristine seed and reports the differences as ext2
field names, not byte offsets -- a raw offset diff cannot distinguish a real
semantic poke from a stray havoc byte, and that distinction is the whole
question.
"""
import json
import struct
import sys
from pathlib import Path

S_IFMT = {0x8000: "REG", 0x4000: "DIR", 0xA000: "LNK", 0x2000: "CHR",
          0x6000: "BLK", 0x1000: "FIFO", 0xC000: "SOCK"}


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


class Ext2:
    def __init__(self, img):
        self.b = img
        self.sb = 1024
        self.ok = len(img) > 2048 and u16(img, self.sb + 0x38) == 0xEF53
        if not self.ok:
            return
        self.bs = 1024 << u32(img, self.sb + 0x18)
        rev = u32(img, self.sb + 0x4C)
        self.isz = u16(img, self.sb + 0x58) if rev >= 1 else 128
        self.ipg = u32(img, self.sb + 0x28)
        desc = u16(img, self.sb + 0xFC) if rev >= 1 else 32
        if desc not in (32, 64, 128):
            desc = 32 if self.bs == 1024 else 64
        self.gd = (u32(img, self.sb + 0x14) + 1) * self.bs
        self.desc = desc
        self.tables = []
        n = (u32(img, self.sb + 0x04) - u32(img, self.sb + 0x14) +
             u32(img, self.sb + 0x20) - 1) // u32(img, self.sb + 0x20)
        for g in range(min(n, 64)):
            o = self.gd + g * desc
            if o + desc > len(img):
                break
            self.tables.append(u32(img, o + 8))

    def inodes(self):
        # From inode 1, not 11: the mutator deliberately biases toward low
        # inode numbers because that is where real content lives on a fresh
        # image (reserved inodes, root, lost+found). Skipping 1-10 would hide
        # exactly the pokes most likely to land.
        for ino in range(1, min(self.ipg * max(1, len(self.tables)), 4000)):
            # Inode numbers are 1-based; table index is ino-1. Using `ino`
            # reads the inode after the one named, which silently mislabels
            # every field this tool reports.
            g, idx = divmod(ino - 1, self.ipg)
            if g >= len(self.tables):
                break
            o = self.tables[g] * self.bs + idx * self.isz
            if o + self.isz > len(self.b):
                break
            mode = u16(self.b, o)
            if mode & 0xF000 not in (0x8000, 0x4000, 0xA000):
                continue
            yield ino, o, mode

    def dirents(self, ino=2):
        for i, o, mode in self.inodes():
            if i != ino or mode & 0xF000 != 0x4000:
                continue
            blk = u32(self.b, o + 0x28)
            size = u32(self.b, o + 0x04)
            if not blk or blk * self.bs + self.bs > len(self.b):
                return
            base, end, cur = blk * self.bs, min(size, self.bs), 0
            while cur + 8 <= end:
                rec = u16(self.b, base + cur + 4)
                nlen = self.b[base + cur + 6]
                if rec < 12 or rec & 3 or cur + rec > end or 8 + nlen > rec:
                    return
                yield cur, u32(self.b, base + cur), \
                    bytes(self.b[base + cur + 8:base + cur + 8 + nlen])
                cur += rec
            return


def describe_bytes(seed, img):
    """`seed` and `img` are bytearrays. Field-level diff, as (scope, field,
    before, after) rows, plus whether the mutated superblock still parses.

    Split out from the path-taking `describe` so the fixture builder can gate
    on the *same* comparison this tool reports. A gate that disagreed with the
    analysis would be worse than no gate: it would reject fixtures the report
    calls meaningful, and accept ones it calls inert.
    """
    seed = bytearray(seed)
    img = bytearray(img)
    out = []

    a, b = Ext2(seed), Ext2(img)
    if not b.ok:
        out.append(("superblock", "s_magic", hex(u16(seed, 1024 + 0x38)),
                    hex(u16(img, 1024 + 0x38)) if len(img) > 1026 else "n/a"))
        return out, False
    if not a.ok:
        return [("note", "seed did not parse", "", "")], False

    # superblock fields worth naming
    for name, off, size in [("s_magic", 0x38, 2), ("s_feature_incompat", 0x60, 4),
                            ("s_feature_ro_compat", 0x64, 4),
                            ("s_inode_size", 0x58, 2), ("s_rev_level", 0x4C, 4),
                            ("s_inodes_count", 0x00, 4)]:
        f = u16 if size == 2 else u32
        x, y = f(a.b, a.sb + off), f(b.b, b.sb + off)
        if x != y:
            out.append(("superblock", name, hex(x), hex(y)))

    # inodes
    ai = {i: (o, m) for i, o, m in a.inodes()}
    bi = {i: (o, m) for i, o, m in b.inodes()}
    for ino in sorted(set(ai) | set(bi)):
        if ino not in bi:
            out.append(("inode", f"#{ino} type", S_IFMT.get(ai[ino][1] & 0xF000, "?"),
                        "GONE"))
            continue
        if ino not in ai:
            out.append(("inode", f"#{ino} type", "-", S_IFMT.get(bi[ino][1] & 0xF000, "?")))
            continue
        oa, ob = ai[ino][0], bi[ino][0]
        kind = S_IFMT.get(bi[ino][1] & 0xF000, "?")
        for name, off, size in [("i_mode", 0x00, 2), ("i_uid", 0x02, 2),
                                ("i_size", 0x04, 4), ("i_dtime", 0x14, 4),
                                ("i_links_count", 0x1A, 2), ("i_blocks", 0x1C, 4),
                                ("i_flags", 0x20, 4)]:
            f = u16 if size == 2 else u32
            x, y = f(a.b, oa + off), f(b.b, ob + off)
            if x != y:
                out.append((f"inode#{ino}({kind})", name, oct(x) if size == 2 else x,
                            oct(y) if size == 2 else y))
        for k in range(15):
            x, y = u32(a.b, oa + 0x28 + k * 4), u32(b.b, ob + 0x28 + k * 4)
            if x != y:
                out.append((f"inode#{ino}({kind})", f"i_block[{k}]", x, y))

    # root directory entries
    ad = {n: i for _, i, n in a.dirents()}
    bd = {n: i for _, i, n in b.dirents()}
    for n in sorted(set(ad) | set(bd)):
        if ad.get(n) != bd.get(n):
            out.append(("dirent:" + n.decode(errors="replace"), "inode",
                        ad.get(n, "-"), bd.get(n, "-")))
    return out, True


def describe(seed_path, img_path):
    return describe_bytes(seed_path.read_bytes(), img_path.read_bytes())


def main():
    qdir = Path(sys.argv[1] if len(sys.argv) > 1 else "queue")
    seed = Path(sys.argv[2] if len(sys.argv) > 2 else "seed_ext2.img")
    imgs = sorted(qdir.glob("*.img"))
    if not imgs:
        print("no .img files in", qdir)
        return
    print(f"{len(imgs)} mutated image(s) in {qdir}\n")
    named = 0
    for ip in imgs:
        rows, parsed = describe(seed, ip)
        meta = ip.with_name(ip.stem + "_meta.json")
        extra = ""
        if meta.exists():
            m = json.loads(meta.read_text())
            extra = (f"round={m['round']} feats={m.get('new_features', '?')} "
                     f"syscalls={m.get('n_syscalls', '?')} "
                     f"ops_run={m.get('ops_executed', '?')} "
                     f"findings={len(m.get('findings', []))}")
        print("=" * 72)
        print(f"{ip.name}   {extra}")
        if not parsed:
            print("  !! superblock no longer parses -- mount will fail, "
                  "this image must not become a parent (usable() gate)")
        named += len(rows)
        for scope, field, x, y in rows[:24]:
            print(f"  {scope:22s} {field:18s} {x} -> {y}")
        if len(rows) > 24:
            print(f"  ... and {len(rows) - 24} more field change(s)")
        if not rows:
            print("  (no named field changed -- only raw data bytes moved)")
    print("=" * 72)
    print(f"total named field changes: {named}")


if __name__ == "__main__":
    main()
