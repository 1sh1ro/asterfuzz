"""Build the pristine ext2 fixture.

Built with `mke2fs -d`, which populates the filesystem from a staging
directory without mounting anything, so no loop device and no root -- the
reason this path is the cheap one and exFAT's is not.
"""
import subprocess
from pathlib import Path

from ... import config
from ..base import stage_tree
from .kinds import image_paths


def make_seed(seed_path: Path) -> bytes:
    """The pristine fixture, rebuilt if it is too empty to be worth using.

    The emptiness check matters: an 8 MB image that parses fine and holds one
    directory is a perfectly good ext2 image and a useless seed, and nothing
    downstream complains about it -- the run just runs, finds almost no new
    coverage, and reports a quiet week.
    """
    if seed_path.exists() and seed_path.stat().st_size >= 1024:
        if len(image_paths(seed_path.read_bytes())) > 2:
            return seed_path.read_bytes()
        print("[af] seed image holds nothing but lost+found; repopulating")
    seed_path.parent.mkdir(parents=True, exist_ok=True)
    stage = config.WORKDIR / "seedtree"
    subprocess.run(f"rm -rf {stage}", shell=True, check=True)
    stage_tree(stage)
    # A symlink and a fifo need the staging tree to be built with mknod, not
    # just written; both are shapes Hydra's seeds carry and both take different
    # code paths in every *at syscall that names them.
    subprocess.run(f"ln -sf ../f1 {stage}/d1/link", shell=True, check=True)
    subprocess.run(f"mkfifo {stage}/d1/pipe", shell=True, check=True)
    # mke2fs will not size a file it is asked to create ("no size was
    # specified"), so the fixture is laid down as a zero-filled file first and
    # formatted in place with -F. Written to a temporary name and moved into
    # place only on success: a failed mke2fs that truncates the fixture first
    # leaves a truncated image that still parses as ext2 and still mounts, as
    # an empty filesystem.
    tmp = seed_path.with_suffix(".new")
    subprocess.run(f"rm -f {tmp}", shell=True, check=True)
    tmp.write_bytes(bytes(8 * 1024 * 1024))
    r = subprocess.run(
        f"mke2fs -q -F -b 4096 -I 128 -d {stage} {tmp} 2>&1",
        shell=True, capture_output=True)
    if r.returncode != 0 or not tmp.exists():
        print("[af] ERROR: mke2fs failed:\n"
              + r.stdout.decode(errors="replace")[:1500]
              + r.stderr.decode(errors="replace")[:1500])
        raise SystemExit(1)
    tmp.replace(seed_path)
    print("[af] mkfs.ext2 seed created with "
          f"{len(image_paths(seed_path.read_bytes())) - 1} name(s)")
    return seed_path.read_bytes()
