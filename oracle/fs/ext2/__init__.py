"""ext2: the default filesystem under test, and the only one with a model.

The on-disk format parser stays in `oracle/ext2fmt.py` on purpose: the
symbolic model, the read-back reader (`imageread`), and the L4 leak check all
parse with it directly, and moving it would be a rename across five core
modules for no behavioral gain. This package is the *driver* -- seed
construction, the image mutator, and the name vocabulary -- which is what
`--fs` selects.
"""
import struct

from ...model import tree_from_image
from .kinds import image_kinds, image_paths  # noqa: F401
from .metadata import metadata_ranges
from .mutate import make_image_mutator
from .seed import make_seed

NAME = "ext2"
MOUNT_TYPE = "ext2"
# model.tree_from_image reads this on-disk format, so L2/L3-model/L4/L5 are
# sound on rounds whose image is pristine.
MODEL = True

_SB_MAGIC = 1024 + 0x38


def tree(img: bytes):
    return tree_from_image(img)


def detect(img: bytes) -> bool:
    return len(img) >= 2048 and \
        struct.unpack_from("<H", img, _SB_MAGIC)[0] == 0xEF53
