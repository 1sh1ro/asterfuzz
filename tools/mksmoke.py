"""Generate the smoke-test workload: a minimal, fixed 2-op program.

openat("d1/a_rw", O_RDWR|O_NONBLOCK) then close.  The program is
deliberately trivial -- smoke verifies the boot path and the judgement
chain are alive, not that anything interesting happened.

Usage: python3 tools/mksmoke.py /tmp/smoke_ops.img [--pkg-root PATH]
"""
import argparse
import os
import sys

parser = argparse.ArgumentParser()
parser.add_argument("out")
parser.add_argument("--pkg-root", default="/home/ubuntu",
                    help="directory that contains the asterfuzz package")
args = parser.parse_args()

sys.path.insert(0, args.pkg_root)

from asterfuzz.program import Program, Syscall, Arg, serialize  # noqa: E402

AT_FDCWD = (1 << 64) - 100
NR_OPENAT, NR_CLOSE = 257, 57
O_RDWR, O_NONBLOCK = 2, 0o4000

p = Program()
path = p.new_str("d1/a_rw")
fd = p.new_var(name="fd", vtype=1, kind=1)
p.syscalls = [
    Syscall(NR_OPENAT, "openat",
            [Arg(value=AT_FDCWD), Arg(index=path, is_variable=1),
             Arg(value=O_RDWR | O_NONBLOCK), Arg(value=0o644)],
            ret_index=fd),
    Syscall(NR_CLOSE, "close", [Arg(index=fd, is_variable=1)]),
]

blob = serialize(p)
blob += b"\x00" * ((4096 - len(blob) % 4096) % 4096)
# The block layer parses a GPT header at LBA 1 before the rootfs mounts;
# a one-sector workload panics there (see docs/github_issue_gpt_partition_
# parse_panics.md).  4 KiB is the engine's own minimum.
if len(blob) < 4096:
    blob += b"\x00" * (4096 - len(blob))

with open(args.out, "wb") as f:
    f.write(blob)
print("wrote %s: %d bytes (program %d)" % (args.out, len(blob), len(serialize(p))))
