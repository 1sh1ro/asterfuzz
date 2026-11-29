"""exFAT: the image dimension, without a symbolic model yet.

`--fs exfat` runs the same shape of campaign as ext2 -- a pristine image,
dirty fixtures, a syscall program per round -- but the oracle is not allowed
to judge it with ext2's model. `MODEL = False` makes main.py pass
`strict_image=False`, which is the already-supported "the model cannot read
this image" state: L1 (crash/hang), the kernel-view preservation check, and
the privilege invariants still run; L2, the model half of L3, L4, and L5 stay
silent instead of manufacturing divergences from an empty starting tree.

The tree reader here is not a model: it says what names and sizes the volume
holds, which is what the generator's path vocabulary and the fixture-set
construction need. Writing an exFAT `SysReplay` (directory-entry chains and
FAT cluster allocation) is what would turn L2 on; until then this is
deliberately L1-only, and the run says so.
"""
from ...program import FO_DIR, FO_FILE
from .format import metadata_ranges, walk
from .mutate import make_image_mutator
from .seed import make_seed

NAME = "exfat"
MOUNT_TYPE = "exfat"
MODEL = False

_KINDS = {"dir": FO_DIR, "file": FO_FILE}


def nodes(img: bytes) -> dict:
    """path -> {"type", "size"}; {} when the image is not exFAT."""
    try:
        return walk(img)
    except ValueError:
        return {}


def image_kinds(img: bytes) -> dict:
    return {p: _KINDS.get(n["type"], FO_FILE)
            for p, n in nodes(img).items() if p}


def image_paths(img: bytes) -> list:
    return sorted(image_kinds(img))


def tree(img: bytes):
    """The same `Tree` the ext2 model would build, from exFAT entries.

    Fed to `model.replay` so programs are generated against names the volume
    really has; the replay's errno predictions are not judged (MODEL is
    False), so a semantics mismatch cannot become a finding.
    """
    try:
        got = walk(img)
    except ValueError:
        return None
    from ...model import Tree
    t = Tree()
    for path, n in got.items():
        if not path:
            continue
        is_dir = n["type"] == "dir"
        t.nodes[path] = t._node("dir" if is_dir else "file",
                                size=n["size"],
                                mode=0o755 if is_dir else 0o644)
    return t


def detect(img: bytes) -> bool:
    from .format import FS_NAME, FS_NAME_OFF
    return len(img) >= 512 and img[FS_NAME_OFF:FS_NAME_OFF + 8] == FS_NAME
