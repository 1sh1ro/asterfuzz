"""Build a seed corpus of syscall programs against a *specific* image.

    python3 -m oracle.mkseeds <image> <outdir> [count] [ops] [rng_seed]

(On the development server the package is still called `asterfuzz`, so the same
command there is `python3 -m asterfuzz.mkseeds`.)

The engine's `-seeds` directory has to agree with the image the campaign
mounts, and nothing used to enforce that. The corpus that shipped with the
engine was generated against `seed_ext2.img`; pointing a campaign at
`seed_ext2_v2.img` reused it unchanged, and since the two images share only
`d1` and `lost+found`, 60% of every program's path arguments were names the
mounted filesystem did not have. The symptom was not a crash -- it was a
campaign that looked busy and reached very little.

Generating the corpus from the image's own tree is what Hydra does: `istat`
runs once, `create_corpus` walks the resulting pool, and the seed directory is
a function of the image rather than an artifact that has to be kept in sync by
hand.
"""
import os
import random
import sys
from pathlib import Path

from . import generator as gen_mod
from .main import image_kinds
from .program import FO_DIR, FO_FILE, FO_FIFO, FO_SYMLINK, serialize


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 1
    img_path = Path(argv[1])
    outdir = Path(argv[2])
    count = int(argv[3]) if len(argv) > 3 else 12
    ops = int(argv[4]) if len(argv) > 4 else 24
    base = int(argv[5]) if len(argv) > 5 else 1

    img = img_path.read_bytes()
    kinds = image_kinds(img)
    if not kinds:
        print(f"mkseeds: {img_path} does not parse as ext2; refusing to "
              f"generate a corpus against it")
        return 1
    base_paths = sorted(kinds)
    outdir.mkdir(parents=True, exist_ok=True)
    for old in outdir.glob("*.prog"):
        old.unlink()

    n_of = lambda k: sum(1 for v in kinds.values() if v == k)  # noqa: E731
    print(f"mkseeds: {img_path.name} holds {len(base_paths)} names "
          f"({n_of(FO_DIR)} dir, {n_of(FO_FILE)} file, "
          f"{n_of(FO_SYMLINK)} symlink, {n_of(FO_FIFO)} fifo)")
    for i in range(count):
        rng = random.Random(base + i)
        g = gen_mod.Generator(rng, base_paths=base_paths, base_kinds=kinds)
        prog = g.generate(n_ops=ops)
        blob = serialize(prog)
        (outdir / f"s{i:03d}.prog").write_bytes(blob)
    print(f"mkseeds: wrote {count} programs of ~{ops} ops to {outdir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
