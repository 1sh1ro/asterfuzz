"""Read a regular file's bytes straight out of an ext2 image.

The read-back half of L3 needs two ends:

  * the guest's view -- what the kernel serves after the remount -- and
  * the host's view -- what the bytes on the image *should* have become,
    which is the model's expectation, not the kernel's report.

Until now the host side stopped at sizes: SysReplay tracks
`node["size"]` for writes, so L3 compared `ls` numbers. A write that
landed in the wrong block, or a mutator flip inside a data block,
persists as a perfectly sized, perfectly wrong file.

This module is the host's reader, deliberately narrow:

  * direct blocks only (the first 12 i_block entries). The model's own
    image walk has the same limit (tree_from_image: "Indirect blocks are
    skipped rather than followed"), so this reads exactly the files the
    model can reason about and refuses the rest rather than guessing;
  * sparse and short files return what the on-disk bytes say -- a hole
    reads as zeros, which is what the kernel serves too;
  * anything unreadable raises, and the caller treats that as "no
    expectation", not as a mismatch. A missing expectation can only
    make the check silent; it can never manufacture a finding.
"""
from . import ext2fmt

I_BLOCK = 0x28          # 60: the 15 block-number slots
I_BLOCKS = 12           # direct ones only


class Reader:
    """One image, parsed once, many reads."""

    def __init__(self, img: bytes):
        self.img = img
        self.L = ext2fmt.parse(img)
        self.bs = self.L.bs if self.L else 0

    def _inode_off(self, rel_path: str):
        """Byte offset of the inode the path names, or None.

        Walks dirents the same way tree_from_image does -- no path
        resolution of symlinks, no `..`, because the programs the model
        judges use plain relative names already canonicalised by the
        caller.
        """
        if self.L is None:
            return None
        parts = [p for p in rel_path.strip("/").split("/") if p]
        ino = 2                                   # root
        for name in parts:
            nxt = None
            for _, child_ino, nm in self._dirents(ino):
                if nm.decode(errors="replace") == name:
                    nxt = child_ino
                    break
            if nxt is None:
                return None
            ino = nxt
        return self.L.inode_off(ino)

    def _dirents(self, ino):
        rec = self.L.inode(ino)
        if rec is None:
            return
        off, mode, uid, size, nlink = rec
        if mode & 0xF000 != ext2fmt.S_IFDIR:
            return
        for blk in self.L.block_ptrs(ino)[:12]:
            if not blk:
                continue
            ents = self.L.read_dir_block(blk)
            if ents:
                for e in ents:
                    yield e

    def resolve(self, rel_path: str) -> str:
        """The path a lookup lands on, final symlink followed (bounded).

        `_ino_of` walks dirents literally: it answers for the link itself.
        A descriptor opened on a link writes the *target*, so the two-end
        checks need the name that actually changed. Raising here means the
        path cannot be resolved in this image, which callers treat as "no
        evidence", never as a mismatch.
        """
        from .model.paths import canon

        parts = [p for p in rel_path.strip("/").split("/") if p]
        done = []
        hops = 0
        while parts:
            name = parts.pop(0)
            if name == ".":
                continue
            if name == "..":
                if done:
                    done.pop()
                continue
            cur = done + [name]
            ino = self._ino_of("/".join(cur))
            rec = self.L.inode(ino) if self.L is not None else None
            if rec is not None and rec[1] & 0xF000 == ext2fmt.S_IFLNK:
                hops += 1
                if hops > 40:
                    raise ValueError(f"{rel_path}: symlink loop")
                target = self.L.inline_symlink(ino)
                if not target:
                    raise ValueError(f"{rel_path}: empty symlink")
                if target.startswith("/"):
                    done = []
                parts = [p for p in target.strip("/").split("/") if p] + parts
            else:
                done.append(name)
        return "/".join(done)

    def read_file(self, rel_path: str) -> bytes:
        """The bytes of a regular file, direct blocks only.

        Raises ValueError for anything that is not a plainly readable
        regular file: missing path, a directory or symlink, a file whose
        extent reaches past the image, or one needing indirect blocks.
        Callers treat every raise the same way: no expectation.
        """
        off = self._inode_off(rel_path)
        if off is None:
            raise ValueError(f"{rel_path}: no such inode")
        mode = ext2fmt.u16(self.img, off)
        size = ext2fmt.u32(self.img, off + 0x04)
        if mode & 0xF000 != ext2fmt.S_IFREG:
            raise ValueError(f"{rel_path}: not a regular file")
        ptrs = [ext2fmt.u32(self.img, off + I_BLOCK + k * 4)
                for k in range(I_BLOCKS)]
        total_direct = I_BLOCKS * self.bs
        if size > total_direct:
            raise ValueError(f"{rel_path}: needs indirect blocks "
                             f"({size} > {total_direct})")
        out = bytearray(size)
        done = 0
        for blk in ptrs:
            if done >= size:
                break
            want = min(self.bs, size - done)
            if blk == 0:
                done += want                       # hole: stays zeros
                continue
            base = blk * self.bs
            if base + want > len(self.img):
                raise ValueError(f"{rel_path}: block {blk} past image end")
            out[done:done + want] = self.img[base:base + want]
            done += want
        return bytes(out)

    def _ino_of(self, rel_path: str):
        """The inode number a relative path names (for error messages)."""
        parts = [p for p in rel_path.strip("/").split("/") if p]
        ino = 2
        for name in parts:
            nxt = None
            for _, child_ino, nm in self._dirents(ino):
                if nm.decode(errors="replace") == name:
                    nxt = child_ino
                    break
            if nxt is None:
                raise ValueError(f"{rel_path}: missing component {name!r}")
            ino = nxt
        return ino
