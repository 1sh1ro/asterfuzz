#!/usr/bin/env python3
"""Structural pokes for exFAT fixtures, with checksums recomputed.

The pokes and the checksum repair live in `oracle/fs/exfat/poke.py` because
the mutator uses the same code; this file stays as the hand-run entry point.

Usage:
    tools/exfat_poke.py <img> <poke> [--out <img>]

Live-structure pokes (fat-chain, first-cluster-zero, data-length-mismatch)
pick their own victim from `live_targets`, so no --offset is needed; the
boot-region ones take no target at all.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from oracle.fs.exfat import format as fmt                     # noqa: E402
from oracle.fs.exfat.poke import (                            # noqa: E402
    POKES, live_targets, repair_boot_region)

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("img")
    ap.add_argument("poke", choices=sorted(POKES))
    ap.add_argument("--out", help="write the poked image here "
                                  "(default: in place)")
    a = ap.parse_args(argv)
    img = bytearray(Path(a.img).read_bytes())
    POKES[a.poke](img, live_targets(bytes(img)))
    L = fmt.parse(bytes(img))
    repair_boot_region(img, L.bps if L is not None else 512)
    out = Path(a.out or a.img)
    out.write_bytes(bytes(img))
    print(f"{a.poke}: {a.img} -> {out}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
