"""What an ext2 image holds: path -> FileObject type.

Read from the same parse the symbolic model uses (`model.tree_from_image`),
never from a second reader: the generator's vocabulary has to be the model's
belief about the tree, or the model expects `mkdirat /d1` to succeed on an
image where `/d1` already exists and every such op becomes a phantom L2
finding.
"""
from ...model import tree_from_image
from ...program import FO_DIR, FO_FILE, FO_FIFO, FO_SOCK, FO_SYMLINK

_TMAP = {"dir": FO_DIR, "symlink": FO_SYMLINK, "file": FO_FILE,
         "fifo": FO_FIFO, "sock": FO_SOCK, "chr": FO_FILE, "blk": FO_FILE}


def image_kinds(img_data: bytes) -> dict:
    tree = tree_from_image(img_data)
    if tree is None:
        return {}
    return {path: _TMAP.get(n["type"], FO_FILE)
            for path, n in tree.nodes.items() if path}


def image_paths(img_data: bytes) -> list[str]:
    return sorted(image_kinds(img_data))
