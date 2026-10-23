#!/usr/bin/env python3
"""Structural pokes for exFAT fixtures, with checksums recomputed.

The image mutator's ext2 pokes aim at real on-disk structures; this is
the exFAT half. Each poke names the structure it targets and keeps the
image bootable unless the poke IS the corruption under test:

  boot-signature : the 0xAA55 signature at +510 (fs.rs: BOOT_SIGNATURE)
  fs-name        : the "EXFAT   " OEM name at +3 (fs.rs: STR_EXFAT)
  must-be-zero   : the 53-byte zero region at +11 (FAT-vs-exFAT selector)
  num-fats       : the FAT count at +78 (legal 1..2)
  fat-chain      : a FAT entry's next-cluster pointer (fat.rs walk)
  volume-length  : the volume sector count at +72 (consistency check)

The exFAT spec's boot region carries an 11-entry checksum array (sectors
11..21, one 32-bit sum of the corresponding boot sector's bytes). This
kernel skips that check (fs.rs: verify_boot_region TODO) but a poke that
leaves it stale produces an image mkfs/fsck would reject for a reason
unrelated to the poke -- so the checksum is recomputed here whenever a
boot-sector poke lands. The function is the spec's: per byte, rotate the
accumulator right by one if the byte's high bit is set, else left... no:
the spec checksum is a plain 32-bit sum with a rotate AFTER the add of
each byte:

    checksum = ((checksum << 31) | (checksum >> 1)) + byte   (u32)

per byte of each boot region sector, entry i covering sector i.

Usage:
    tools/exfat_poke.py <img> <poke> [--offset N] [--out <img>]
Pokes: boot-signature, fs-name, must-be-zero, num-fats, fat-chain,
       volume-length, checksum-only
"""
import argparse
import struct
import sys
from pathlib import Path

BOOT_SIG_OFF = 510
FS_NAME_OFF, FS_NAME = 3, b"EXFAT   "
MBZ_OFF, MBZ_LEN = 11, 53
NUM_FATS_OFF = 78
VOL_LEN_OFF = 72            # u64 volume length in sectors
FAT_OFF_FIELD = 80          # u32 fat1 start, sectors
SECTORS = 512               # fixture geometry: 512-byte sectors
BOOT_REGION_SECTORS = 11    # sectors 0..10, checksummed into 11..21


def boot_checksum(img: bytes, sector: int) -> int:
    """The exFAT spec's VBR checksum for one boot-region sector."""
    c = 0
    for b in img[sector * SECTORS:(sector + 1) * SECTORS]:
        c = (((c << 31) & 0xFFFFFFFF) | (c >> 1))
        c = (c + b) & 0xFFFFFFFF
    return c


def recompute_checksums(img: bytearray) -> None:
    """Rewrite the 11 checksum sectors (11..21) from sectors 0..10."""
    for i in range(BOOT_REGION_SECTORS):
        c = boot_checksum(bytes(img), i)
        off = (BOOT_REGION_SECTORS + i) * SECTORS
        img[off:off + SECTORS] = c.to_bytes(4, "little") * (SECTORS // 4)


def fat_entry_offset(img: bytes, cluster: int) -> int:
    """Byte offset of `cluster`'s FAT entry (fat.rs: FAT[cluster])."""
    fat_off = struct.unpack_from("<I", img, FAT_OFF_FIELD)[0] * SECTORS
    return fat_off + cluster * 4


POKES = {}


def poke(name):
    def deco(fn):
        POKES[name] = fn
        return fn
    return deco


@poke("boot-signature")
def p_boot_sig(img, offset):
    img[BOOT_SIG_OFF] ^= 0xFF


@poke("fs-name")
def p_fs_name(img, offset):
    img[FS_NAME_OFF:FS_NAME_OFF + 6] = b"EXTFAT"


@poke("must-be-zero")
def p_mbz(img, offset):
    img[MBZ_OFF] = 1


@poke("num-fats")
def p_num_fats(img, offset):
    img[NUM_FATS_OFF] = 7


@poke("volume-length")
def p_vol_len(img, offset):
    cur = struct.unpack_from("<Q", img, VOL_LEN_OFF)[0]
    struct.pack_into("<Q", img, VOL_LEN_OFF, cur * 2)


@poke("fat-chain")
def p_fat_chain(img, offset):
    """Point root's first FAT entry at itself: a cluster loop."""
    off = fat_entry_offset(img, offset or 5)
    img[off:off + 4] = struct.pack("<I", 0xFFFFFFF7)   # bad cluster mark


@poke("checksum-only")
def p_checksum(img, offset):
    pass


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("img")
    ap.add_argument("poke", choices=sorted(POKES))
    ap.add_argument("--offset", type=int, default=0,
                    help="cluster for fat-chain (default 5 = root)")
    ap.add_argument("--out", help="write the poked image here "
                                  "(default: in place)")
    a = ap.parse_args(argv)
    img = bytearray(Path(a.img).read_bytes())
    POKES[a.poke](img, a.offset)
    recompute_checksums(img)
    out = a.out or a.img
    Path(out).write_bytes(bytes(img))
    print(f"{out}: poke={a.poke} applied, boot-region checksums recomputed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
