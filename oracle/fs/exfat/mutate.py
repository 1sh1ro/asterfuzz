"""Image-dimension mutator for exFAT.

Two operators, mirroring ext2's split between aimed and blind:

  * a structural poke from `poke.POKES` -- a named boot-region or FAT field,
    with the boot checksum and the backup boot region repaired so the volume
    still mounts and the kernel reads the contradiction; and
  * random havoc inside `metadata_ranges()` -- the FAT, the directory
    clusters and the allocation bitmap -- never in file data clusters, which
    the kernel serves back as bytes.

`splice` swaps one block-aligned run with a donor fixture, which keeps a
multi-cluster directory coherent while one of its clusters changes.

The `usable()` gate is the exFAT counterpart of ext2's `mountable()`: a
poked boot signature or a doubled volume length never reaches a boot (the
mount fails before the guest runs a single syscall), so such candidates are
replaced by the pristine fixture rather than spending a round on them.
"""
from ..base import havoc, splice
from . import format as fmt
from .format import metadata_ranges
from .poke import POKES, repair_boot_region

BOOT_END = 2 * fmt.BACKUP_SECTOR * 512      # fallback guard, no layout


def make_image_mutator(seed_image):
    names = sorted(POKES)

    def parse(data):
        return fmt.parse(data)

    def mutate(base, donor, rng):
        data = bytearray(base)
        L = parse(data)
        bps = L.bps if L is not None else 512
        lo = L.guard if L is not None else BOOT_END
        regions = metadata_ranges(data)
        roll = rng.random()
        if roll < 0.45:
            POKES[names[rng.randrange(len(names))]](
                data, rng.choice((5, 6, 7, 8, 9)))
            repair_boot_region(data, bps)
        elif roll < 0.75:
            havoc(data, rng, lo, regions=regions)
        elif not splice(data, donor, rng,
                        L.cluster_bytes if L is not None else 4096, lo,
                        regions=regions):
            havoc(data, rng, lo, regions=regions)
        if bytes(data) == base:
            havoc(data, rng, lo, regions=regions)
        if bytes(data) == base:
            data[min(len(data) - 1, lo)] ^= 0xFF
        return bytes(data)

    def usable(img):
        """A volume the guest can mount and whose root entry it can read."""
        L = parse(img)
        if L is None or not fmt.checksum_ok(img, L):
            return False
        try:
            next(iter(L.chain(L.root_cluster)))
        except (ValueError, StopIteration):
            return False
        return True

    mutate.usable = usable
    return mutate
