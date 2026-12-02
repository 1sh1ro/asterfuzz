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
ST_VALID_LEN_OFF = 8       # u64 logical file size
ST_FIRST_CLUSTER_OFF = 20  # u32
ST_DATA_LEN_OFF = 24       # u64 allocated size


def _slot_offset(layout, clusters, slot):
    """Byte offset of one directory slot, following the cluster chain."""
    per_cluster = layout.cluster_bytes // 32
    if not 0 <= slot < len(clusters) * per_cluster:
        raise ValueError("directory slot outside its cluster chain")
    return layout.cluster_off(clusters[slot // per_cluster]) \
        + (slot % per_cluster) * 32


def _repair_entry_checksum(img, layout, clusters, stream_slot):
    """Recompute the entry-set checksum after changing its stream extension.

    The exFAT checksum covers the primary entry except bytes 2..4, then
    every secondary entry. A poke that changes `first_cluster` or
    `data_len` without this repair is not a malformed image the kernel
    reads: it is an entry set the kernel rejects at validation time.
    """
    primary_slot = stream_slot - 1
    primary_off = _slot_offset(layout, clusters, primary_slot)
    secondary = img[primary_off + 1]
    checksum = 0
    for slot in range(primary_slot, primary_slot + secondary + 1):
        off = _slot_offset(layout, clusters, slot)
        for pos, value in enumerate(img[off:off + 32]):
            if slot == primary_slot and pos in (2, 3):
                continue
            checksum = ((checksum << 15) | (checksum >> 1)) & 0xFFFF
            checksum = (checksum + value) & 0xFFFF
    struct.pack_into("<H", img, primary_off + 2, checksum)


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

    Returns:

      root        the root cluster, whose FAT chain is walked during mount;
      clusters    every directory cluster the volume really occupies;
      entries     [(parent cluster chain, stream slot)] for regular files;
      directories [(parent cluster chain, stream slot)] for directories.

    A target keeps the parent's whole cluster chain, not just one cluster:
    an entry set may straddle a cluster boundary, and its checksum covers
    every slot in that chain. Poking a free cluster's FAT entry is a no-op
    the kernel never reads, so victims come from this walk rather than
    from guessed cluster numbers.
    """
    layout = fmt.parse(img)
    out = {"root": None, "clusters": [], "entries": [], "directories": []}
    if layout is None:
        return out
    out["root"] = layout.root_cluster
    clusters = set()
    try:
        fmt.walk(img, layout, clusters=clusters)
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
                off = _slot_offset(layout, cluster_list, slot)
                if img[off] == 0x00:
                    return
                slot += 1
                continue
            _name, attrs, first, length, no_fat_chain, secondary = es
            target = (tuple(cluster_list), slot + 1)
            if attrs & fmt.ATTR_DIRECTORY:
                out["directories"].append(target)
            elif attrs & 0x20:
                out["entries"].append(target)
            slot += 1 + secondary
            if attrs & fmt.ATTR_DIRECTORY and first not in seen:
                seen.add(first)
                try:
                    sub = layout.dir_clusters(first, length, no_fat_chain)
                except ValueError:
                    continue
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
    ("fat-chain", "first-cluster-zero", "file-cluster-one",
     "data-length-mismatch"))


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

    Prefer the root: its chain is counted during mount, so this is the
    deterministic hang reproducer. Without a root target, use a directory
    cluster that lookup/readdir can reach.
    """
    root = targets.get("root")
    if root is not None:
        c = root
    elif targets["clusters"]:
        c = targets["clusters"][len(targets["clusters"]) // 2]
    else:
        return
    off = fat_entry_offset(img, c)
    img[off:off + 4] = struct.pack("<I", c)


def _poke_stream(img, targets, offset, pack, value, prefer):
    layout = fmt.parse(img)
    if layout is None:
        return
    candidates = targets[prefer] or targets["entries"] or targets["directories"]
    if not candidates:
        return
    clusters, stream_slot = candidates[0]
    off = _slot_offset(layout, clusters, stream_slot)
    struct.pack_into(pack, img, off + offset, value(off))
    _repair_entry_checksum(img, layout, clusters, stream_slot)


@poke("first-cluster-zero")
def p_first_cluster_zero(img, targets):
    """A directory entry whose first cluster is 0.

    Cluster 0 and 1 are reserved. A kernel that walks `first` without a
    `2 <= first` guard can underflow in `cluster_to_off`; the malformed
    entry itself must carry a valid checksum or the kernel never reads it.
    """
    _poke_stream(img, targets, ST_FIRST_CLUSTER_OFF, "<I", lambda _off: 0,
                 "directories")


@poke("file-cluster-one")
def p_file_cluster_one(img, targets):
    """A regular file's first cluster is 1 (upstream #3803's shape).

    Unlike a zero-cluster directory, this reaches the file read path:
    inode construction accepts `start_cluster=1`, and `cluster_to_off`
    subtracts the two reserved clusters without a lower-bound check.
    """
    _poke_stream(img, targets, ST_FIRST_CLUSTER_OFF, "<I", lambda _off: 1,
                 "entries")


@poke("data-length-mismatch")
def p_data_length(img, targets):
    """A file's valid size grows beyond its allocated cluster chain.

    `valid_size` (stream +8) is the logical file size used to bound reads;
    `size` (stream +24) is the allocation size. Increasing the latter
    leaves EOF unchanged and does not exercise the claimed truncation bug.
    """
    def bigger(off):
        layout = fmt.parse(img)
        cur = struct.unpack_from("<Q", img, off + ST_VALID_LEN_OFF)[0]
        return cur + layout.cluster_bytes

    _poke_stream(img, targets, ST_VALID_LEN_OFF, "<Q", bigger, "entries")


@poke("checksum-only")
def p_checksum(img, targets):
    pass
