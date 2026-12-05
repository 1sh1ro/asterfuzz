"""exFAT as the Python model sees it: a tree from the engine, not a parser.

The on-disk reader, the pokes and the mountability gate live in Rust
(`engine/src/exfat.rs`); this package holds only what the *model* needs to
replay syscalls against an exFAT volume, so that L2 and the model-derived L3
checks can judge exFAT rounds instead of staying silent.

`tree(img)` is deliberately absent: the tree comes from the engine as JSON
(`dump_tree_json`), read by `model.tree_from_engine_json`. A second exFAT
parser here would be free to disagree with the one that built the image.

Semantics that differ from ext2, and why they are not modelled as absences:

  * exFAT has no permission bits, no owner and no group. Every node is
    0777 and uid/gid 0, so a permission-denied expectation is never
    produced. `main.py`'s privilege oracles are gated on the driver
    answering `HAS_PERMS`, which this one does not.
  * exFAT has no symlinks, FIFOs, sockets or character devices. A program
    that asks for one gets the kernel's answer (EINVAL on creation), and
    the model agrees because its tree can never contain one.
  * Names are case-insensitive and compared in the *upcased* form the
    volume stores. `name_key` is what the model uses for lookups, so
    `open("f1")` and `open("F1")` are the same file, as in the guest.

`MODEL = True`: unlike the L1-only state the Python driver used to be in,
the tree is now good enough for the errno matrix.
"""

NAME = "exfat"
MOUNT_TYPE = "exfat"
# The tree comes from the engine's reader, so the model-derived checks are
# sound on rounds whose image is pristine.
MODEL = True
# No mode bits, no owner: the privilege oracles have nothing to judge.
HAS_PERMS = False
# No symlinks: the checks that follow a link have nothing to follow.
HAS_SYMLINKS = False


def name_key(name: str) -> str:
    """The form exFAT compares names in.

    The driver hashes the uppercased name (that is the whole reason the
    seed and the corpus are uppercase), so the model looks names up the
    same way. Without this every lowercase path in a program is ENOENT in
    the model while the guest finds it.
    """
    return name.upper()


def detect(img: bytes) -> bool:
    return len(img) >= 512 and img[3:11] == b"EXFAT   "
