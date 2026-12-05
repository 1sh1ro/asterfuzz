"""Filesystems under test: one package per type, selected with `--fs`.

A driver has to answer four questions, and no more:

  * `make_seed(path)` -- build the pristine image, and be cheap when the
    image already holds the tree;
  * `make_image_mutator(seed)` -- a callable `(base, donor, rng) -> bytes`
    carrying `.usable(img)`, the mountability gate;
  * `image_kinds(img)` -- which names the image holds, for the generator;
  * `tree(img)` -- the starting tree the symbolic model replays against;
  * `metadata_ranges(img)` -- the byte ranges the kernel parses as metadata
    (bitmaps, inode tables, directory blocks, FAT, directory clusters). The
    mutator aims its havoc and splice there: on a sparse fixture the rest of
    the image is free blocks and file data, which the kernel serves back
    verbatim. `[]` means "could not parse", and the mutator falls back to the
    old whole-tail behaviour.

`MODEL` says whether `model.tree_from_image` understands the format. It is
not a promise about the driver: a driver can answer every question and still
not be judgeable by the ext2 model, in which case main.py turns
`strict_image` off and only L1 and the model-free checks speak. That state
already existed for damaged images; this makes it explicit per filesystem
instead of accidental.

Adding a type is a directory here plus a line in `PROFILES`. The syscall
vocabulary, the executor, and the oracle do not change.

exFAT is here for one thing only: the *model's* view of it. Its on-disk
reader, pokes and mountability gate live in the Rust engine
(`engine/src/exfat.rs`), so this profile has no parser and no image mutator
-- `tree()` is absent and the model builds its tree from the JSON the
engine dumps. The runner, which does its own seeds and mutation, is
ext2-only.
"""
from . import exfat, ext2

PROFILES = {p.NAME: p for p in (ext2, exfat)}
DEFAULT = "ext2"
MODEL_FS = frozenset(n for n, p in PROFILES.items() if p.MODEL)


def names() -> list:
    return sorted(PROFILES)

def runnable() -> list:
    """The profiles a *runner* can drive: one that builds its own seed.

    exFAT's profile exists for the model, not for a search: the engine owns
    its seed builder and mutator, so `python -m runner.main --fs exfat`
    would fail on `.make_seed` a few lines in. Listing it in `--help` and
    then dying is worse than not listing it.
    """
    return sorted(n for n, p in PROFILES.items()
                  if hasattr(p, "make_seed") and hasattr(p, "make_image_mutator"))


def get(name: str):
    try:
        return PROFILES[name]
    except KeyError:
        raise SystemExit(
            f"[af] unknown filesystem {name!r}; available: "
            + ", ".join(names())) from None


def detect(img: bytes) -> "str | None":
    """The filesystem an image already is, by its own magic."""
    for name, p in PROFILES.items():
        try:
            if p.detect(img):
                return name
        except Exception:
            continue
    return None
