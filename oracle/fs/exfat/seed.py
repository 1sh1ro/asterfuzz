"""Build the pristine exFAT fixture.

`mkfs.exfat` has no populate-from-directory option -- unlike ext2's
`mke2fs -d` -- so the tree can only be written through a loop mount, which
needs root and a free loop device. That is a host capability the run needs,
and it is stated as such: the failure mode this must not have is handing an
empty, perfectly parseable image downstream, where every round mounts
nothing, reports no coverage, and looks like a quiet week.

The finished image is kept: the build happens once per box, and a seed that
already holds the tree is reused.
"""
import os
import shutil
import subprocess
from pathlib import Path

from ... import config
from ..base import stage_tree
from . import format as fmt

SIZE = 8 * 1024 * 1024


def _names(blob: bytes) -> dict:
    try:
        return fmt.walk(blob)
    except ValueError:
        return {}


def make_seed(seed_path: Path) -> bytes:
    """The pristine fixture, rebuilt unless it already holds the tree."""
    if seed_path.exists() and seed_path.stat().st_size >= 1024:
        if len(_names(seed_path.read_bytes())) > 2:
            return seed_path.read_bytes()
        print("[af] exfat seed image holds nothing but the root; rebuilding")
    if shutil.which("mkfs.exfat") is None:
        raise SystemExit(
            "[af] ERROR: --fs exfat needs mkfs.exfat (exfatprogs) on the host")
    if os.geteuid() != 0:
        raise SystemExit(
            "[af] ERROR: --fs exfat builds its seed through a loop mount "
            "(mkfs.exfat cannot populate from a directory), which needs "
            "root. Run as root, or point ASTERFUZZ_SEED_IMAGE at an exFAT "
            "fixture that already holds the seed tree.")
    seed_path.parent.mkdir(parents=True, exist_ok=True)
    stage = config.WORKDIR / "seedtree_exfat"
    mnt = config.WORKDIR / "seedmnt_exfat"
    shutil.rmtree(stage, ignore_errors=True)
    # exFAT cannot represent a symlink or a fifo. They are not in SEED_TREE
    # at all -- the ext2 builder adds them out of band -- so the staged tree
    # is exactly the representable one.
    written = stage_tree(stage)
    shutil.rmtree(mnt, ignore_errors=True)
    mnt.mkdir(parents=True)

    tmp = seed_path.with_suffix(".new")
    tmp.unlink(missing_ok=True)
    tmp.write_bytes(bytes(SIZE))
    r = subprocess.run(["mkfs.exfat", "--full-format", str(tmp)],
                       capture_output=True)
    if r.returncode != 0:
        # Older exfatprogs spell the full format differently or not at all;
        # a plain format is still a valid volume, just without zeroed free
        # clusters.
        r = subprocess.run(["mkfs.exfat", str(tmp)], capture_output=True)
    if r.returncode != 0:
        raise SystemExit("[af] ERROR: mkfs.exfat failed:\n"
                         + (r.stdout + r.stderr).decode(errors="replace")[:1500])

    subprocess.run(["mount", "-o", "loop", str(tmp), str(mnt)], check=True)
    try:
        shutil.copytree(stage, mnt, dirs_exist_ok=True)
    finally:
        subprocess.run(["umount", str(mnt)], check=False)

    got = _names(tmp.read_bytes())
    missing = [p for p in written if p not in got]
    if missing:
        tmp.unlink(missing_ok=True)
        raise SystemExit("[af] ERROR: exFAT seed lost entries after the loop "
                         f"mount: {missing[:4]} (image discarded)")
    tmp.replace(seed_path)
    print(f"[af] mkfs.exfat seed created with {len(got) - 1} name(s)")
    return seed_path.read_bytes()
