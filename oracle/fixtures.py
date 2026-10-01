"""Write the campaign's frozen image fixtures to disk.

The Rust engine builds its fixture set by calling this once at startup and
never mutates an image again during the run: the image dimension is decided
first and then fixed, while the syscall dimension mutates on top of it --
fixture perturbation, not evolution. Index 0 is always the pristine seed,
because a round on it is the only kind whose errno matrix means anything.

The perturbations themselves come from the same ext2-aware mutator the Python
campaign uses (make_image_mutator: structure pokes aimed at real fields,
havoc, splice, and the mountable() gate that stops a wrecked image from
becoming a fixture). Deterministic under base_seed, so a fixture id names the
same bytes across runs.

`mountable()` alone is a much weaker filter than it looks. Measured on the
old one-group seed, 26 of 30 perturbations passed it, yet only one of the four
fixtures that survived changed what the guest saw: booting the same program
against all of them produced byte-identical syscall results, because the flips
had landed in file data and free space. Three quarters of the dirty-image
budget was spent on images the guest could not tell from the pristine one.

So a candidate must also change a *named* field -- inode mode, uid, size, link
count, block pointer, directory entry, or a superblock field -- before it
becomes a fixture. The comparison is the one analyze_img.describe reports, so
the gate and the post-hoc analysis cannot drift apart.
"""
import os
import random
import shutil
import sys

from .analyze_img import describe_bytes
from .fuzzer import make_image_mutator


def main(argv):
    if len(argv) < 3:
        sys.stderr.write(
            "usage: python3 -m oracle.fixtures <seed.img> <outdir> "
            "[n_perturbed=4] [base_seed=1013]\n")
        return 2
    seed_path, outdir = argv[1], argv[2]
    n = int(argv[3]) if len(argv) > 3 else 4
    base_seed = int(argv[4]) if len(argv) > 4 else 1013

    base = open(seed_path, "rb").read()
    mut = make_image_mutator(base)

    shutil.rmtree(outdir, ignore_errors=True)
    os.makedirs(outdir)
    shutil.copyfile(seed_path, os.path.join(outdir, "fix0.img"))

    r = random.Random(base_seed)
    have, tries, wrecked, inert = 1, 0, 0, 0
    while have < n + 1 and tries < n * 40:
        tries += 1
        img = mut(base, base, r)
        if not mut.usable(img):
            wrecked += 1
            continue
        rows, parsed = describe_bytes(base, img)
        if not parsed or not rows:
            inert += 1
            continue
        with open(os.path.join(outdir, "fix%d.img" % have), "wb") as f:
            f.write(img)
        have += 1
    print("fixtures: fix0 pristine + %d perturbed in %s "
          "(%d tries, %d rejected unmountable, %d rejected inert)"
          % (have - 1, outdir, tries, wrecked, inert))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
