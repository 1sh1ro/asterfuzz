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
"""
import os
import random
import shutil
import sys

from .fuzzer import make_image_mutator


def main(argv):
    if len(argv) < 3:
        sys.stderr.write(
            "usage: python3 -m asterfuzz.fixtures <seed.img> <outdir> "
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
    have, tries = 1, 0
    while have < n + 1 and tries < n * 6:
        tries += 1
        img = mut(base, base, r)
        if not mut.usable(img):
            continue
        with open(os.path.join(outdir, "fix%d.img" % have), "wb") as f:
            f.write(img)
        have += 1
    print("fixtures: fix0 pristine + %d perturbed in %s (%d tries)"
          % (have - 1, outdir, tries))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
