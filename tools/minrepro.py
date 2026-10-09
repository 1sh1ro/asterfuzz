#!/usr/bin/env python3
"""Build minimal AFS1 programs to isolate what makes a syscall wedge the guest.

int248.prog hung the kernel at `read(v0, v0, 2)` where v0 is a T_CHAR buffer
variable. sysexec passes a non-LONG variable as its ADDRESS, so the fd argument
was a heap pointer -- a number no fd table can contain. Linux answers EBADF.
The question this script exists to answer is whether the hang needs that
specific shape (a huge fd) or whether any invalid descriptor does it.

Each case is written as its own directory holding ops.img, so repro.sh can boot
it in isolation. Cases differ only in the fd passed to read.

Wire format (oracle/program.py is authoritative; this mirrors program.py::serialize):
    "AFS1"
    u32 n_vars   { u8 name_len, name, u8 type, u32 size, u8 has_value, value }
    u32 n_syscalls { i32 nr, u8 n_args, n_args*(u8 is_var, u64 payload), i64 ret }
    u32 n_fileobjs
"""
import os
import struct
import sys

NR = {"read": 0, "write": 1, "close": 3, "openat": 257, "truncate": 76}
T_CHAR = 3
T_LONG = 1


def build(vars_, calls):
    out = bytearray(b"AFS1")
    out += struct.pack("<I", len(vars_))
    for name, vtype, size, value in vars_:
        nb = name.encode()
        out += struct.pack("<B", len(nb)) + nb
        out += struct.pack("<B", vtype)
        out += struct.pack("<I", size)
        if value is None:
            out += struct.pack("<B", 0)
        else:
            out += struct.pack("<B", 1) + value
    out += struct.pack("<I", len(calls))
    for nr, args, ret_index in calls:
        out += struct.pack("<i", nr)
        out += struct.pack("<B", len(args))
        for is_var, payload in args:
            out += struct.pack("<BQ", is_var, payload)
        out += struct.pack("<q", ret_index)
    out += struct.pack("<I", 0)
    return bytes(out)


# v0 = a 64-byte buffer; every case reads into it, so only the fd varies.
VARS = [("buf", T_CHAR, 64, None)]

CASES = {
    # fd is a literal far outside any fd table
    "fd_huge_lit":   [(NR["read"], [(0, 0x7F0000000000), (1, 0), (0, 2)], -1)],
    # fd just past the usual table
    "fd_small_bad":  [(NR["read"], [(0, 3), (1, 0), (0, 2)], -1)],
    # fd 0 is real (stdin) -- the control that must NOT hang
    "fd_stdin":      [(NR["read"], [(0, 0), (1, 0), (0, 2)], -1)],
    # a negative fd, the other extreme
    "fd_negative":   [(NR["read"], [(0, 0xFFFFFFFFFFFFFFFF), (1, 0), (0, 2)], -1)],
    # same huge fd on a different syscall: does it need to be read?
    "close_huge":    [(NR["close"], [(0, 0x7F0000000000)], -1)],
    # the exact int248 shape: buffer address used as fd
    "fd_var_addr":   [(NR["read"], [(1, 0), (1, 0), (0, 2)], -1)],
}


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else "/home/ubuntu/af14/minrepro"
    for name, calls in CASES.items():
        d = os.path.join(root, name)
        os.makedirs(d, exist_ok=True)
        blob = build(VARS, calls)
        # Pad exactly as the engine's write_workload does. A blob under two
        # sectors makes the block layer read past the end of /dev/vdb, which
        # panics parse_gpt before any syscall runs -- that would be the harness
        # failing, and it would hide the behaviour under test.
        raw = len(blob)
        blob += b"\x00" * ((512 - len(blob) % 512) % 512)
        if len(blob) < 4096:
            blob += b"\x00" * (4096 - len(blob))
        with open(os.path.join(d, "ops.img"), "wb") as f:
            f.write(blob)
        print("%-14s prog=%4d ops.img=%4d  %s"
              % (name, raw, len(blob), os.path.join(d, "ops.img")))


if __name__ == "__main__":
    main()
