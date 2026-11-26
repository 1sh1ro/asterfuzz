#!/usr/bin/env python3
"""Build the batch workload image (ops.img / vdb) from serialized programs.

The batch replay runs the distilled corpus in ONE QEMU boot: sysexec's AFBATCH1
format is a self-describing TOC at the head of vdb,

    0..8       magic "AFBATCH1"
    8..12      n = number of programs (little-endian u32)
    12..12+8n  n entries of {u32 offset, u32 len}, from the start of vdb
    program bodies follow; padding to the last 512-byte sector

and `oracle/sysexec.c` (run_batch) walks that TOC, running each program and
bracketing its console output with [SXBEGIN]/[SXEND] exactly as a
single-program boot does.

With one program this writes the plain AFS1 wire format unchanged, so the
single-program path never sees a TOC. That keeps the old corpora and the
engine's own ops.img writer interchangeable with this tool.

Usage:
    tools/mkbatch.py -o ops.img seed1.prog seed2.prog ...
    python3 -m tools.mkbatch -o ops.img queue/*.prog     # same thing
"""
import argparse
import struct
import sys
from pathlib import Path

MAGIC = b"AFBATCH1"
MIN_VDB = 128 * 512      # the init script dd's bs=512 count=128 off vdb


def build(prog_paths) -> bytes:
    """The vdb bytes for these programs: batch TOC, or a single passthrough."""
    blobs = [Path(p).read_bytes() for p in prog_paths]
    for b in blobs:
        if b[:4] != b"AFS1":
            raise SystemExit(f"not an AFS1 program: {b[:8]!r}")
    if len(blobs) == 1:
        data = blobs[0]
    else:
        off = 12 + 8 * len(blobs)
        entries = []
        for b in blobs:
            entries.append((off, len(b)))
            off += len(b)
        if off > 262144:
            raise SystemExit(f"batch too large: {off} B (sysexec's vdb buffer "
                             f"is 256 KiB)")
        toc = MAGIC + struct.pack("<I", len(blobs)) \
            + b"".join(struct.pack("<II", o, l) for o, l in entries)
        data = toc + b"".join(blobs)
    # The guest reads vdb to end-of-device, and the init script's dd copies
    # MIN_VDB bytes to /tmp/prog.bin for nothing later to use; both want the
    # image at least one full sector, and at least MIN_VDB so a program that
    # (wrongly) re-reads the copied file still sees its whole program.
    pad = max((-len(data)) % 512, MIN_VDB - len(data))
    return data + b"\0" * pad


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("-o", "--out", required=True, help="ops.img to write")
    ap.add_argument("progs", nargs="+", help="serialized .prog files")
    a = ap.parse_args(argv)
    data = build(a.progs)
    Path(a.out).write_bytes(data)
    n = 1 if len(a.progs) == 1 else len(a.progs)
    print(f"{a.out}: {len(data)} B, {n} program(s)"
          + (" (batch TOC)" if n > 1 else " (single)"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
