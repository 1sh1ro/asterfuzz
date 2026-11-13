"""exFAT on-disk format: boot region, FAT chains, directory entry sets.

The same role `oracle/ext2fmt.py` plays for ext2: the mutator needs geometry
(where metadata ends, which bytes are safe to disturb), the reader needs the
tree, and both must come from one parser so a poke and the model cannot
disagree about where a field lives.

Only what the fuzzer reads is implemented: the boot region, the FAT, and
directory entry sets (name, type, size, first cluster). Allocation bitmaps
and the upcase table are recognised only far enough to be skipped.

Field offsets are the exFAT specification's, not struct guesses. The boot
checksum in particular is *one* value over sectors 0..10 (skipping
VolumeFlags and PercentInUse), stored in sector 11 and copied into the backup
boot region -- not one checksum per sector. Validated against a real volume
written by `newfs_exfat`; see tests/test_exfat_format.py.
"""
import struct

BOOT_SIG_OFF = 510
SIG = 0xAA55
FS_NAME_OFF = 3
FS_NAME = b"EXFAT   "
MBZ_OFF, MBZ_LEN = 11, 53
VOL_LEN_OFF = 72            # u64 volume length in sectors
FAT_OFF_FIELD = 80          # u32 FAT start, sectors
FAT_LEN_FIELD = 84          # u32 FAT length, sectors
HEAP_OFF_FIELD = 88         # u32 cluster heap start, sectors
CLUSTER_COUNT_FIELD = 92    # u32
ROOT_CLUSTER_FIELD = 96     # u32
BPS_SHIFT_OFF = 108         # u8  log2(bytes per sector)
SPC_SHIFT_OFF = 109         # u8  log2(sectors per cluster)
NUM_FATS_OFF = 110          # u8

BOOT_REGION_SECTORS = 11    # 0..10, checksummed
CHECKSUM_SECTOR = 11
BACKUP_SECTOR = 12          # backup boot region is a copy of sectors 0..11
CHECKSUM_SKIP = frozenset({106, 107, 112})   # VolumeFlags, PercentInUse

EOC = 0xFFFFFFF8            # first end-of-chain marker
BAD_CLUSTER = 0xFFFFFFF7
ENTRY_BITMAP = 0x81
ENTRY_UPCASE = 0x82
ENTRY_FILE = 0x85
ENTRY_STREAM = 0xC0
ENTRY_NAME = 0xC1
ATTR_DIRECTORY = 0x10
STREAM_NO_FAT_CHAIN = 0x02


class Layout:
    """Parsed exFAT geometry; raises ValueError when the image is not one."""

    def __init__(self, img):
        self.img = img
        n = len(img)
        if n < 24 * 512:
            raise ValueError("truncated image")
        if struct.unpack_from("<H", img, BOOT_SIG_OFF)[0] != SIG:
            raise ValueError("not an exFAT image")
        if img[FS_NAME_OFF:FS_NAME_OFF + 8] != FS_NAME:
            raise ValueError("not an exFAT image")
        if any(img[MBZ_OFF:MBZ_OFF + MBZ_LEN]):
            raise ValueError("reserved boot bytes are not zero")
        bps_shift = img[BPS_SHIFT_OFF]
        spc_shift = img[SPC_SHIFT_OFF]
        if not 9 <= bps_shift <= 12:
            raise ValueError("bad sector size shift")
        if spc_shift > 25 - bps_shift:
            raise ValueError("bad cluster size shift")
        self.bps = 1 << bps_shift
        self.spc = 1 << spc_shift
        self.cluster_bytes = self.bps * self.spc
        if n < 24 * self.bps:
            raise ValueError("truncated boot region")
        self.volume_length = struct.unpack_from("<Q", img, VOL_LEN_OFF)[0]
        self.fat_off = struct.unpack_from("<I", img, FAT_OFF_FIELD)[0]
        self.fat_len = struct.unpack_from("<I", img, FAT_LEN_FIELD)[0]
        self.heap_off = struct.unpack_from("<I", img, HEAP_OFF_FIELD)[0]
        self.cluster_count = struct.unpack_from(
            "<I", img, CLUSTER_COUNT_FIELD)[0]
        self.root_cluster = struct.unpack_from(
            "<I", img, ROOT_CLUSTER_FIELD)[0]
        num_fats = img[NUM_FATS_OFF]
        if self.volume_length * self.bps > n:
            raise ValueError("volume longer than the image")
        if not 1 <= num_fats <= 2:
            raise ValueError("bad number of FATs")
        if self.fat_off + self.fat_len > self.volume_length:
            raise ValueError("FAT outside the volume")
        if self.cluster_count == 0 or \
                self.heap_off + self.cluster_count * self.spc \
                > self.volume_length:
            raise ValueError("cluster heap outside the volume")
        if not 2 <= self.root_cluster < self.cluster_count + 2:
            raise ValueError("root cluster out of range")
        # Everything below the backup boot region is boot code, geometry, and
        # checksums: a flip there only fails the mount. Dirty fixtures are
        # built above this.
        self.guard = 2 * BACKUP_SECTOR * self.bps

    def cluster_off(self, cluster: int) -> int:
        if not 2 <= cluster < self.cluster_count + 2:
            raise ValueError(f"cluster {cluster} out of range")
        return (self.heap_off * self.bps
                + (cluster - 2) * self.cluster_bytes)

    def fat(self, cluster: int) -> int:
        o = self.fat_off * self.bps + cluster * 4
        if o + 4 > len(self.img):
            raise ValueError("FAT entry past image end")
        return struct.unpack_from("<I", self.img, o)[0]

    def chain(self, start: int):
        """Clusters of one FAT chain. Stops at EOC, a bad cluster, a repeat,
        or the end of the volume -- a corrupted FAT must not hang the run.
        """
        seen = set()
        cur = start
        while 2 <= cur < self.cluster_count + 2 and cur not in seen \
                and len(seen) < self.cluster_count:
            seen.add(cur)
            yield cur
            nxt = self.fat(cur)
            if nxt >= EOC:
                return
            cur = nxt

    def dir_clusters(self, first: int, data_len: int, no_fat_chain: bool):
        """Clusters holding one directory's entries."""
        if no_fat_chain:
            n = (data_len + self.cluster_bytes - 1) // self.cluster_bytes
            n = max(1, min(n, self.cluster_count))
            return list(range(first, first + n))
        return list(self.chain(first))


def boot_checksum(img: bytes, bps: int = 512) -> int:
    """The boot region's checksum: one value over sectors 0..10.

    Per byte: `checksum = ((checksum << 31) | (checksum >> 1)) + byte`,
    skipping the VolumeFlags and PercentInUse fields, which are not part of
    the checksummed image of the boot region.
    """
    c = 0
    end = BOOT_REGION_SECTORS * bps
    if len(img) < end:
        raise ValueError("image shorter than the boot region")
    for i in range(end):
        if i in CHECKSUM_SKIP:
            continue
        c = (((c << 31) | (c >> 1)) + img[i]) & 0xFFFFFFFF
    return c


def stored_checksum(img: bytes, layout: Layout) -> int:
    o = CHECKSUM_SECTOR * layout.bps
    return struct.unpack_from("<I", img, o)[0]


def checksum_ok(img: bytes, layout: Layout) -> bool:
    """True when the main checksum sector matches the boot region.

    The backup boot region is a copy; a volume whose backup checksum sector is
    zeroed is still mountable and is not rejected here.
    """
    want = boot_checksum(img, layout.bps)
    if stored_checksum(img, layout) != want:
        return False
    back = struct.unpack_from(
        "<I", img, (BACKUP_SECTOR + CHECKSUM_SECTOR) * layout.bps)[0]
    return back in (0, want)


def parse(img: bytes) -> "Layout | None":
    """Layout for `img`, or None when it is not a usable exFAT image."""
    try:
        return Layout(img)
    except (ValueError, struct.error):
        return None


def _entry_set(img, layout: Layout, cluster_list, slot):
    """(name, attributes, first_cluster, data_len, no_fat_chain) or None.

    Walks the raw 32-byte slots of one directory, which the caller indexes
    flatly across its clusters. Returns None for an entry set the parser
    will not interpret: a corrupt one is a mountability question for the
    kernel, not something the host reader should invent an answer for.
    """
    total = len(cluster_list) * layout.cluster_bytes // 32
    if slot + 2 > total:
        return None
    data = img
    bps = layout.bps

    def raw(k):
        off = layout.cluster_off(
            cluster_list[k // (layout.cluster_bytes // 32)])
        return data[off + (k % (layout.cluster_bytes // 32)) * 32:
                    off + (k % (layout.cluster_bytes // 32)) * 32 + 32]

    f = raw(slot)
    if f[0] != ENTRY_FILE:
        return None
    secondary = f[1]
    attributes = struct.unpack_from("<H", f, 4)[0]
    if secondary < 1:
        return None
    st = raw(slot + 1)
    if st[0] != ENTRY_STREAM:
        return None
    no_fat_chain = bool(st[1] & STREAM_NO_FAT_CHAIN)
    name_len = st[3]
    first = struct.unpack_from("<I", st, 20)[0]
    data_len = struct.unpack_from("<Q", st, 24)[0]
    if not 1 <= name_len <= 255:
        return None
    n_entries = (name_len + 14) // 15
    if secondary < 1 + n_entries:
        return None
    chars = []
    for i in range(n_entries):
        e = raw(slot + 2 + i)
        if e[0] != ENTRY_NAME:
            return None
        chars.extend(struct.unpack_from("<15H", e, 2))
    name = "".join(chr(c) for c in chars[:name_len]).rstrip("\x00")
    if not name or "/" in name:
        return None
    return (name, attributes, first, data_len, no_fat_chain, secondary)


def walk(img: bytes, layout: "Layout | None" = None, max_nodes=4000,
         max_depth=12, clusters=None) -> dict:
    """What the volume holds: relative path -> node, root included as "".

    A node is {"type": "dir"|"file", "size": int}. Directories are entered
    through their entry set; a directory that is not a FAT chain
    (`NoFatChain`, the spec's contiguous allocation) is read as a contiguous
    run instead, which is what mkfs.exfat and every Windows formatter write.

    `clusters`, when given, receives the number of every directory cluster
    visited. That is the metadata map the mutator aims at: directory entry
    sets are what a lookup or readdir parses, while file data clusters are
    not.
    """
    layout = layout or parse(img)
    if layout is None:
        raise ValueError("not an exFAT image")
    out = {"": {"type": "dir", "size": 0}}
    visited = set()

    def read_dir(path, first, data_len, no_fat_chain, depth):
        if depth > max_depth or len(out) >= max_nodes:
            return
        key = (first, no_fat_chain)
        if key in visited:
            return
        visited.add(key)
        try:
            entry_clusters = layout.dir_clusters(first, data_len,
                                                 no_fat_chain)
        except ValueError:
            return
        if clusters is not None:
            clusters.update(entry_clusters)
        total = len(entry_clusters) * layout.cluster_bytes // 32
        slot = 0
        while slot < total:
            f = _entry_set(img, layout, entry_clusters, slot)
            if f is None:
                # 0x00 is end-of-directory; anything else unknown is skipped
                # one slot at a time (volume labels, bitmaps, vendor data).
                off = layout.cluster_off(
                    entry_clusters[slot // (layout.cluster_bytes // 32)])
                b = img[off + (slot % (layout.cluster_bytes // 32)) * 32]
                if b == 0x00:
                    return
                slot += 1
                continue
            (name, attributes, first_cl, size, nfc, secondary) = f
            child = path + "/" + name if path else name
            is_dir = bool(attributes & ATTR_DIRECTORY)
            out[child] = {"type": "dir" if is_dir else "file",
                          "size": 0 if is_dir else size}
            if is_dir and 2 <= first_cl < layout.cluster_count + 2:
                read_dir(child, first_cl, size, nfc, depth + 1)
                if len(out) >= max_nodes:
                    return
            slot += 1 + secondary

    read_dir("", layout.root_cluster, 0, False, 0)
    return out


def _bitmap_clusters(img: bytes, layout: Layout) -> list:
    """Clusters of the allocation bitmap, read from the root entry set.

    The bitmap is metadata: it decides which clusters are in use, and a
    corrupted one changes what the kernel believes is free. It is a normal
    entry set (0x81 followed by a 0xC0 stream extension) whose first cluster
    and length are all the reader needs.
    """
    for start in layout.dir_clusters(layout.root_cluster, 0, False):
        try:
            base = layout.cluster_off(start)
        except ValueError:
            return []
        per = layout.cluster_bytes // 32
        for slot in range(per):
            off = base + slot * 32
            e = img[off:off + 32]
            if not e or e[0] == 0x00:
                return []
            if e[0] != ENTRY_BITMAP:
                continue
            st = img[off + 32:off + 64]
            if not st or st[0] != ENTRY_STREAM:
                return []
            first = struct.unpack_from("<I", st, 20)[0]
            length = struct.unpack_from("<Q", st, 24)[0]
            n = max(1, (length + layout.cluster_bytes - 1)
                    // layout.cluster_bytes)
            return list(range(first, first + n))
    return []


def metadata_ranges(img: bytes) -> list:
    """Byte ranges a mount, lookup or readdir parses: FAT, dirs, bitmap.

    File data clusters are excluded: a flip there is served back as data and
    never changes what the kernel does. The boot region is excluded too --
    it is checksummed, so a random flip only fails the mount; the aimed pokes
    in `poke.py` are what mutate it, with the checksum repaired.
    """
    layout = parse(img)
    if layout is None:
        return []
    n = len(img)
    out = [(layout.fat_off * layout.bps,
            min(n, (layout.fat_off + layout.fat_len) * layout.bps))]
    clusters = set()
    try:
        walk(img, layout, clusters=clusters)
        clusters.update(_bitmap_clusters(img, layout))
    except ValueError:
        pass
    for c in clusters:
        try:
            off = layout.cluster_off(c)
        except ValueError:
            continue
        out.append((off, min(n, off + layout.cluster_bytes)))
    return sorted({r for r in out if r[1] > r[0]})
