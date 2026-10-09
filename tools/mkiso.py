#!/usr/bin/env python3
"""Splice a sysexec initramfs into a coverage-instrumented Asterinas ISO.

Why this exists: on the fuzzing host the two available ISOs each carried half
of what a coverage-guided run needs.

  * ``kernel/cov*.iso`` -- the kernel prints ``#### Coverage: <vaddr> <len>``
    at system exit, so the blob can be read back out; but its initramfs runs
    the workload as a shell script (``sh <bytes>``). The workload is an AFS1
    syscall program, not a shell script, so ``sh`` fails at once and no
    syscall ever reaches the kernel. The boot produces coverage of a kernel
    that ran nothing.
  * ``iso/asterfuzz.iso`` -- the initramfs is right (``/bin/sysexec`` issues
    the program as raw syscalls) over a kernel with no coverage
    instrumentation, so nothing is collected.

Neither alone can drive a coverage-guided run. Rebuilding the kernel is not an
option here: the build host is unreachable and no osdk or asterinas tree is
present on the fuzzing box, so this splices the two at the ISO9660 level --
overwrite the initramfs extent, fix the directory record's size field. No ISO
authoring tools are needed, because xorriso, genisoimage and mkisofs are all
absent.

Constraints, both load-bearing:

  * The replacement must be no larger than the original. Ours is 1428055 bytes
    against 1449498 -- ``strip`` on the two static binaries plus gzip -9 buys
    the margin. A larger file would overrun the extent into whatever the
    authoring tool placed next.
  * It must stay gzip-compressed newc cpio. grub.cfg loads the module with
    ``module2 --nounzip``, so GRUB does not decompress; the kernel does.

ISO9660 carries no per-file checksum, so a same-or-smaller overwrite is
invisible to the reader. The tail of the old extent is zeroed so that nothing
downstream can read stale bytes if it trusts the extent rather than the size.

Usage:
    python3 tools/mkiso.py --coverage-iso kernel/cov4.iso \
        --initramfs kernel/initramfs.cpio.gz --out kernel/cov5.iso
"""
import argparse
import gzip
import os
import shutil
import struct
import subprocess
import sys
import tempfile

SECTOR = 2048
# /BOOT's directory extent in the ISOs this was derived from. Verified by
# walking the PVD root record rather than assumed: see find_boot_dir below.
NEWC_MAGIC = b"070701"


def find_boot_dir(f, root_extent=None):
    """Locate the directory extent holding INITRAMF.GZ.

    Walks the PVD root directory for a subdirectory named BOOT rather than
    trusting the constant, so the script fails loudly on an ISO whose layout
    differs instead of overwriting an unrelated extent.
    """
    pvd = None
    f.seek(16 * SECTOR)
    pvd = f.read(SECTOR)
    if pvd[0] != 1 or pvd[1:6] != b"CD001":
        raise SystemExit("no primary volume descriptor at sector 16")

    def entries(lba, size):
        f.seek(lba * SECTOR)
        buf = f.read(size)
        o = 0
        while o < len(buf):
            rl = buf[o]
            if rl == 0:
                o = (o // SECTOR + 1) * SECTOR
                if o >= len(buf):
                    break
                continue
            rec = buf[o:o + rl]
            ext = struct.unpack("<I", rec[2:6])[0]
            ds = struct.unpack("<I", rec[10:14])[0]
            flags = rec[25]
            nl = rec[32]
            nm = rec[33:33 + nl]
            if not (nl == 1 and nm in (b"\x00", b"\x01")):
                yield o, rec, ext, ds, flags, nm
            o += rl

    root_rec = pvd[156:156 + 34]
    r_ext = struct.unpack("<I", root_rec[2:6])[0]
    r_size = struct.unpack("<I", root_rec[10:14])[0]
    for o, rec, ext, ds, flags, nm in entries(r_ext, r_size):
        if flags & 2 and nm.upper().rstrip(b";1") == b"BOOT":
            return ext
    raise SystemExit("no /BOOT directory in this ISO")


def build_initramfs(src_gz, out_gz):
    """Unpack src_gz, strip the static binaries, repack as newc cpio + gzip -9.

    Returns the new compressed size. Raises if it will not fit, because a
    silent overrun is the one failure mode that corrupts the ISO rather than
    just failing the run.
    """
    with tempfile.TemporaryDirectory() as td:
        p = subprocess.run(["cpio", "-idm"], cwd=td, input=open(src_gz, "rb").read(),
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if not os.path.exists(os.path.join(td, "init")):
            # cpio will not take a gzipped stream; go through zcat.
            subprocess.run("zcat %s | cpio -idm" % src_gz, shell=True, cwd=td,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if not os.path.exists(os.path.join(td, "init")):
            raise SystemExit("could not unpack %s" % src_gz)
        for root, _dirs, files in os.walk(td):
            for fn in files:
                subprocess.run(["strip", os.path.join(root, fn)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        names = ["."]
        for root, dirs, files in os.walk(td):
            for n in dirs + files:
                names.append(os.path.relpath(os.path.join(root, n), td))
        p1 = subprocess.Popen(["cpio", "-o", "-H", "newc", "--quiet"], cwd=td,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL)
        blob, _ = p1.communicate(("\n".join(names)).encode())
        if not blob.startswith(NEWC_MAGIC):
            raise SystemExit("rebuilt cpio is not newc format")
        with gzip.open(out_gz, "wb", compresslevel=9) as g:
            g.write(blob)
    return os.path.getsize(out_gz)


def patch(iso_in, iso_out, new_gz):
    newdata = open(new_gz, "rb").read()
    shutil.copyfile(iso_in, iso_out)
    with open(iso_out, "r+b") as f:
        boot = find_boot_dir(f)
        found = None
        f.seek(boot * SECTOR)
        d = f.read(SECTOR)
        o = 0
        while o < len(d):
            rl = d[o]
            if rl == 0:
                o = (o // SECTOR + 1) * SECTOR
                if o >= len(d):
                    break
                continue
            rec = d[o:o + rl]
            nl = rec[32]
            if b"INITRAMF" in rec[33:33 + nl].upper():
                found = (o, struct.unpack("<I", rec[2:6])[0],
                         struct.unpack("<I", rec[10:14])[0])
                break
            o += rl
        if found is None:
            raise SystemExit("INITRAMF entry not found in /BOOT")
        rec_off, ext, old = found
        if len(newdata) > old:
            raise SystemExit(
                "replacement %d > original %d: would overrun the extent"
                % (len(newdata), old))
        # Both-endian size fields: little-endian at 10, big-endian at 14.
        f.seek(boot * SECTOR + rec_off + 10)
        f.write(struct.pack("<I", len(newdata)))
        f.write(struct.pack(">I", len(newdata)))
        f.seek(ext * SECTOR)
        f.write(newdata)
        f.write(b"\x00" * (old - len(newdata)))
        return ext, old, len(newdata)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--coverage-iso", required=True,
                    help="ISO whose kernel has coverage instrumentation")
    ap.add_argument("--initramfs", required=True,
                    help="initramfs.cpio.gz whose init runs /bin/sysexec")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    with tempfile.NamedTemporaryFile(suffix=".cpio.gz", delete=False) as t:
        tmp = t.name
    try:
        n = build_initramfs(a.initramfs, tmp)
        sys.stderr.write("rebuilt initramfs: %d bytes\n" % n)
        ext, old, new = patch(a.coverage_iso, a.out, tmp)
        sys.stderr.write("patched extent LBA %d: %d -> %d bytes (%d zeroed)\n"
                         % (ext, old, new, old - new))
        sys.stderr.write("wrote %s\n" % a.out)
    finally:
        os.unlink(tmp)


if __name__ == "__main__":
    main()
