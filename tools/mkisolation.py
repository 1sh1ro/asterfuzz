"""Generate the snapshot isolation workload: one program that proves the
filesystem and the RAM were rolled back.

The program does three things, in this order:

  1. `openat("/tmp/marker", O_RDONLY)` -- the RAM probe.  If the restore
     rolled the RAM back, this returns -2 (ENOENT); if the RAM still held
     the previous round's marker, it returns a file descriptor.
  2. `mkdirat("/mnt/SHARED")` -- the filesystem probe.  If the restore
     rolled the filesystem back, this returns 0; if the previous round's
     directory were still there, it would return -17 (EEXIST).
  3. `openat("/tmp/marker", O_CREAT|O_WRONLY)` -- create the RAM marker
     the next round's step 1 looks for.

The three are in one program so a single round leaves both traces: a
directory on the disk and a file in the RAM.

Usage: python3 tools/mkisolation.py /tmp/isolation_ops.img
"""
import argparse
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

parser = argparse.ArgumentParser()
parser.add_argument("out")
args = parser.parse_args()

sys.path.insert(0, ROOT)

from oracle.program import Program, Syscall, Arg, serialize  # noqa: E402

AT_FDCWD = (1 << 64) - 100
NR_OPENAT, NR_MKDIRAT, NR_CLOSE = 257, 258, 3
O_RDONLY = 0
O_CREAT, O_WRONLY = 0o100, 1
O_RDWR = 2

p = Program()
marker = p.new_str("/tmp/marker")
shared = p.new_str("/mnt/SHARED")
fd = p.new_var(name="fd", vtype=1, kind=1)

p.syscalls = [
    # 1. The RAM probe: does the marker from the previous round exist?
    Syscall(NR_OPENAT, "openat",
            [Arg(value=AT_FDCWD), Arg(index=marker, is_variable=1),
             Arg(value=O_RDONLY), Arg(value=0)],
            ret_index=fd),
    Syscall(NR_CLOSE, "close", [Arg(index=fd, is_variable=1)]),
    # 2. The filesystem probe: the directory must not exist yet.
    Syscall(NR_MKDIRAT, "mkdirat",
            [Arg(value=AT_FDCWD), Arg(index=shared, is_variable=1),
             Arg(value=0o755)]),
    # 3. Leave a RAM marker for the next round to find.
    Syscall(NR_OPENAT, "openat",
            [Arg(value=AT_FDCWD), Arg(index=marker, is_variable=1),
             Arg(value=O_CREAT | O_WRONLY), Arg(value=0o644)],
            ret_index=fd),
    Syscall(NR_CLOSE, "close", [Arg(index=fd, is_variable=1)]),
]

blob = serialize(p)
# The block layer parses a GPT header at LBA 1 before the rootfs mounts,
# so a one-sector workload makes the guest panic there instead of running
# the program. 4 KiB is the engine's own minimum.
if len(blob) < 4096:
    blob += b"\x00" * (4096 - len(blob))
blob += b"\x00" * ((4096 - len(blob) % 4096) % 4096)

with open(args.out, "wb") as f:
    f.write(blob)
print("wrote %s: %d bytes (program %d bytes, %d syscalls)"
      % (args.out, len(blob), len(serialize(p)), len(p.syscalls)))
