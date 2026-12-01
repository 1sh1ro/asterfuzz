"""Structural pokes for exFAT fixtures, with the boot region repaired.

This is the aimed half of the exFAT image dimension: a named field is
corrupted so the mount still succeeds and the kernel reads a structure that
contradicts another structure (a FAT entry pointing at itself, a directory
entry whose first cluster is 0, a data length that disagrees with the chain).
A poke that only breaks the mount is not worth a boot -- the random havoc
above the boot region already tests that.

The boot checksum is the specification's: one accumulated value over sectors
0..10, skipping VolumeFlags and PercentInUse, written into sector 11 and
copied -- with the rest of the boot region -- into the backup at sector 12.
Computing one checksum *per sector* and scattering them over sectors 11..21
makes every poked image unmountable or, worse, leaves the backup boot region
holding the original geometry, so the kernel falls back to it and the poke
never lands.

Two families, aimed at two different places:

  * **Boot-region pokes** corrupt a geometry field the kernel reads at mount
    time. They keep passing `usable()` only when the field is advisory --
    the ones that describe a volume the kernel refuses (signature, fs name,
    must-be-zero bytes, FAT count, volume length) are eaten by the mount
    gate, which is the correct outcome: they cannot produce a round. They
    stay registered because `usable()` decides, not the poke; measuring that
    decision is `tests/test_fs_registry.py`'s job.

  * **Live-structure pokes** corrupt a structure the kernel reaches only
    through a directory entry: the entry's first-cluster field, its data
    length, or the FAT entry of a cluster a chain really walks. These need
    to know WHERE the live structures are, so they receive a `targets`
    object (`live_targets()`) instead of guessing a cluster number. Poking a
    free cluster's FAT entry teaches nothing: the kernel never reads it.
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

# Stream-extension fields inside a 32-byte directory entry (the exFAT spec).
ST_FIRST_CLUSTER_OFF = 20   # u32
ST_DATA_LEN_OFF = 24        # u64


def repair_boot_region(img: bytearray, bps: int = SECTORS) -> None:
    """Recompute the checksum sector and copy the main boot region to backup.

    Every boot-region poke lands in sectors 0..10, which are checksummed. The
    checksum has to be repaired before the image is booted, or the kernel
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


def live_targets(img) -> dict:
    """Where the live structures are, for the pokes that need a real target.

    Walks the volume the same way `format.walk` does and returns:

      clusters   every cluster some FAT chain or directory really occupies --
                 poking a free cluster's FAT entry is a no-op the kernel
                 never reads;
      entries    [(directory cluster, slot)] for every parsed file entry set,
                 with the slot addressing the entry's 32-byte stream
                 extension (the second slot of the set).

    The walk is on the HOST's parser, so a volume the host cannot parse has
    no targets and the caller falls back to a boot-region poke. That is the
    right degrade: a live-structure poke on an unparseable volume would be
    aiming blind.
    """
    layout = fmt.parse(img)
    out = {"clusters": [], "entries": []}
    if layout is None:
        return out
    clusters = set()
    try:
        nodes = fmt.walk(img, layout, clusters=clusters)
    except ValueError:
        return out
    out["clusters"] = sorted(c for c in clusters
                             if 2 <= c < layout.cluster_count + 2)

    # Re-walk to record entry positions: walk() gives us the tree, not the
    # slots, so the slot arithmetic is repeated here. Bound by the same caps.
    seen = set()
    def visit(cluster_list, depth):
        if depth > 12 or len(seen) > 4000:
            return
        per = layout.cluster_bytes // 32
        total = len(cluster_list) * per
        slot = 0
        while slot < total:
            es = fmt._entry_set(img, layout, cluster_list, slot)
            if es is None:
                off = layout.cluster_off(cluster_list[slot // per])
                if img[off + (slot % per) * 32] == 0x00:
                    return
                slot += 1
                continue
            _name, attrs, _first, _len, _nfc, secondary = es
            if es[0] is not None and attrs & 0x20 and not attrs & 0x10:
                # A file's stream extension is the slot after the file entry.
                out["entries"].append((cluster_list[(slot + 1) // per],
                                       (slot + 1) % per))
            key = (slot, tuple(cluster_list))
            slot += 1 + secondary
            if attrs & fmt.ATTR_DIRECTORY:
                try:
                    sub = layout.dir_clusters(es[2], es[3], es[4])
                except ValueError:
                    continue
                if es[2] not in seen:
                    seen.add(es[2])
                    visit(sub, depth + 1)

    try:
        root = list(layout.chain(layout.root_cluster))
        out["clusters"] = sorted(set(out["clusters"]) | set(root))
        visit(root, 0)
    except (ValueError, StopIteration):
        pass
    return out


POKES = {}


def poke(name):
    def deco(fn):
        POKES[name] = fn
        return fn
    return deco


# The two families, as name sets. The mutator draws live-structure pokes at
# the poke rate and boot-region ones only as a fallback: boot geometry the
# kernel rejects is a spent boot, live structures are where a bug lives.
BOOT_POKES = frozenset(
    ("boot-signature", "fs-name", "must-be-zero", "num-fats",
     "volume-length"))
LIVE_POKES = frozenset(
    ("fat-chain", "first-cluster-zero", "data-length-mismatch"))


# --- boot-region pokes: geometry fields the mount reads -------------------

@poke("boot-signature")
def p_boot_sig(img, targets):
    img[BOOT_SIG_OFF] ^= 0xFF


@poke("fs-name")
def p_fs_name(img, targets):
    img[FS_NAME_OFF:FS_NAME_OFF + 6] = b"EXTFAT"


@poke("must-be-zero")
def p_mbz(img, targets):
    img[MBZ_OFF] = 1


@poke("num-fats")
def p_num_fats(img, targets):
    img[NUM_FATS_OFF] = 7


@poke("volume-length")
def p_vol_len(img, targets):
    cur = struct.unpack_from("<Q", img, VOL_LEN_OFF)[0]
    struct.pack_into("<Q", img, VOL_LEN_OFF, cur * 2)


# --- live-structure pokes: what a chain or entry really points at ----------

@poke("fat-chain")
def p_fat_chain(img, targets):
    """Point a LIVE cluster's FAT entry at itself: a chain loop.

    The loop has to be reachable: the kernel only walks FAT entries of
    clusters some chain enters, so the victim comes from `targets`. Writing
    BAD_CLUSTER instead (an early version) ends the chain the way a bad
    cluster should -- it does not loop, and the docstring that claimed it
    did was wrong about the bytes it wrote (found while auditing MAC-35's
    exFAT reachability).
    """
    if not targets["clusters"]:
        return
    c = targets["clusters"][0] if len(targets["clusters"]) == 1 \
        else targets["clusters"][len(targets["clusters"]) // 2]
    off = fat_entry_offset(img, c)
    img[off:off + 4] = struct.pack("<I", c)


@poke("first-cluster-zero")
def p_first_cluster_zero(img, targets):
    """A file entry whose first cluster is 0: a chain that starts nowhere.

    Cluster 0 and 1 are reserved by the spec; a kernel that walks `first`
    without the `2 <= first` guard dereferences FAT[0] (the FAT's reserved
    head) or treats 0 as an allocation. The claimed zero-cluster directory
    chain `unwrap()` panic is this shape.
    """
    if not targets["entries"]:
        return
    dir_cluster, slot = targets["entries"][0]
    layout = fmt.parse(img)
    if layout is None:
        return
    off = layout.cluster_off(dir_cluster) + slot * 32
    struct.pack_into("<I", img, off + ST_FIRST_CLUSTER_OFF, 0)


@poke("data-length-mismatch")
def p_data_length(img, targets):
    """A file's data length larger than its chain can hold.

    The stream extension states a size; the FAT chain states how many
    clusters exist. When they disagree, a read past the chain's end decides
    the difference -- the claimed DataLength-truncation bug is a kernel
    trusting one without re-reading the other. One cluster beyond the
    current chain keeps the volume mountable while making the overshoot
    the first read hits.
    """
    if not targets["entries"]:
        return
    dir_cluster, slot = targets["entries"][0]
    layout = fmt.parse(img)
    if layout is None:
        return
    off = layout.cluster_off(dir_cluster) + slot * 32
    cur = struct.unpack_from("<Q", img, off + ST_DATA_LEN_OFF)[0]
    struct.pack_into("<Q", img, off + ST_DATA_LEN_OFF,
                     cur + layout.cluster_bytes)


@poke("checksum-only")
def p_checksum(img, targets):
    pass
