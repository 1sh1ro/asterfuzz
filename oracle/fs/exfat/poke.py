"""Structural pokes for exFAT fixtures, with the boot region repaired.

This is the aimed half of the exFAT image dimension: a named field is
corrupted so the mount still succeeds and the kernel reads a structure that
contradicts another structure (a FAT entry pointing at itself, a volume
length that disagrees with the FAT). A poke that only breaks the mount is not
worth a boot -- the random havoc above the boot region already tests that.

The boot checksum is the specification's: one accumulated value over sectors
0..10, skipping VolumeFlags and PercentInUse, written into sector 11 and
copied -- with the rest of the boot region -- into the backup at sector 12.
Computing one checksum *per sector* and scattering them over sectors 11..21
makes every poked image unmountable or, worse, leaves the backup boot region
holding the original geometry, so the kernel falls back to it and the poke
never lands.
"""
import struct

from . import format as fmt

BOOT_SIG_OFF = fmt.BOOT_SIG_OFF
FS_NAME_OFF, FS_NAME = fmt.FS_NAME_OFF, fmt.FS_NAME
MBZ_OFF = fmt.MBZ_OFF
NUM_FATS_OFF = fmt.NUM_FATS_OFF
VOL_LEN_OFF = fmt.VOL_LEN_OFF
FAT_OFF_FIELD = fmt.FAT_OFF_FIELD
SECTORS = 512               # fixture geometry; Layout reads the real shift


def repair_boot_region(img: bytearray, bps: int = SECTORS) -> None:
    """Recompute the checksum sector and copy the main boot region to backup.

    Every poke below lands in sectors 0..10, which are checksummed. The
    checkout has to be repaired before the image is booted, or the kernel
    rejects the volume before it ever looks at the field the poke aimed at.
    """
    ck = fmt.boot_checksum(bytes(img), bps)
    off = fmt.CHECKSUM_SECTOR * bps
    img[off:off + bps] = ck.to_bytes(4, "little") * (bps // 4)
    n = fmt.BACKUP_SECTOR * bps
    img[n:n + n] = img[:n]


def fat_entry_offset(img, cluster: int, bps: int = SECTORS) -> int:
    """Byte offset of `cluster`'s FAT entry (fat.rs: FAT[cluster])."""
    fat_off = struct.unpack_from("<I", img, FAT_OFF_FIELD)[0] * bps
    return fat_off + cluster * 4


POKES = {}


def poke(name):
    def deco(fn):
        POKES[name] = fn
        return fn
    return deco


@poke("boot-signature")
def p_boot_sig(img, cluster):
    img[BOOT_SIG_OFF] ^= 0xFF


@poke("fs-name")
def p_fs_name(img, cluster):
    img[FS_NAME_OFF:FS_NAME_OFF + 6] = b"EXTFAT"


@poke("must-be-zero")
def p_mbz(img, cluster):
    img[MBZ_OFF] = 1


@poke("num-fats")
def p_num_fats(img, cluster):
    img[NUM_FATS_OFF] = 7


@poke("volume-length")
def p_vol_len(img, cluster):
    cur = struct.unpack_from("<Q", img, VOL_LEN_OFF)[0]
    struct.pack_into("<Q", img, VOL_LEN_OFF, cur * 2)


@poke("fat-chain")
def p_fat_chain(img, cluster):
    """Point a cluster's FAT entry at itself: a cluster loop."""
    off = fat_entry_offset(img, cluster or 5)
    img[off:off + 4] = struct.pack("<I", fmt.BAD_CLUSTER)


@poke("checksum-only")
def p_checksum(img, cluster):
    pass
