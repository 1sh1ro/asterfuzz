#!/usr/bin/env python3
"""Mint ext2 images with chosen on-disk geometry.

The field-level fixture mutator pokes inode *contents*; these candidates change
what the kernel must *do*: tree depth, directory size, file size past the
direct/indirect block boundaries, link counts, symlink target length, xattr
blocks, name lengths. One calibration boot per image then measures which of
them the kernel's code can see at all (FINDINGS_LEDGER §1c).

Usage: python3 mkgeom.py [outdir]
"""
import os
import subprocess
import sys

OUT = sys.argv[1] if len(sys.argv) > 1 else "/home/ubuntu/af14/geom"
FEATURES = "ext_attr,dir_index,filetype,sparse_super,large_file"
LABEL, UUID = "fuzzseed", "11111111-2222-3333-4444-555555555555"
TMP = "/tmp/af_geom"
ZERO = os.path.join(TMP, "zero")


def host_file(name: str, size: int) -> str:
    path = os.path.join(TMP, name)
    if not os.path.exists(path) or os.path.getsize(path) != size:
        with open(path, "wb") as f:
            f.truncate(size)  # sparse on the host; debugfs writes real blocks
    return path


def mk(name: str, size_mib: int, cmds: list[str]) -> None:
    os.makedirs(OUT, exist_ok=True)
    img = os.path.join(OUT, name + ".img")
    with open(img, "wb") as f:
        f.truncate(size_mib * 1024 * 1024)
    subprocess.run(
        ["mke2fs", "-q", "-t", "ext2", "-b", "4096", "-F", "-O", FEATURES,
         "-L", LABEL, "-U", UUID, "-I", "128", "-m", "5", img],
        check=True)
    script = os.path.join(TMP, name + ".dbg")
    with open(script, "w") as f:
        f.write("\n".join(cmds) + "\n")
    r = subprocess.run(["debugfs", "-w", "-f", script, img],
                       capture_output=True, text=True)
    n_ok = r.stdout.count("Allocated inode")
    if r.returncode != 0 or "error" in r.stderr.lower():
        print(f"{name:10} FAILED rc={r.returncode} {r.stderr.strip()[:200]}")
        return
    print(f"{name:10} ok  {size_mib:3d} MiB  inodes={n_ok}")


def main() -> None:
    os.makedirs(TMP, exist_ok=True)
    host_file("zero", 0)
    one = host_file("one", 1)
    b4095 = host_file("s4095", 4095)
    b4096 = host_file("s4096", 4096)
    b4097 = host_file("s4097", 4097)
    b49151 = host_file("s49151", 49151)   # 12 direct blocks - 1
    b49152 = host_file("s49152", 49152)   # exactly 12 direct blocks
    b49153 = host_file("s49153", 49153)   # first block of the indirect map
    big6 = host_file("big6m", 6 * 1024 * 1024)

    mk("deep", 8, ["mkdir /deep"] + [f"mkdir /deep/d{i}" for i in range(40)]
       + [f"write {ZERO} /deep/d39/leaf"])
    mk("wide", 8, ["mkdir /wide"] + [f"write {ZERO} /wide/f{i:04d}" for i in range(1500)])
    mk("manydirs", 8, ["mkdir /manydirs"] + [f"mkdir /manydirs/d{i:03d}" for i in range(300)])
    mk("names", 8, ["mkdir /names"] + [f"write {ZERO} /names/{'n' * 200}{i:03d}" for i in range(200)])
    mk("sizes", 8, ["mkdir /sizes"] + [
        f"write {b4095} /sizes/s4095", f"write {b4096} /sizes/s4096",
        f"write {b4097} /sizes/s4097", f"write {b49151} /sizes/s49151",
        f"write {b49152} /sizes/s49152", f"write {b49153} /sizes/s49153"])
    mk("bigfile", 16, ["mkdir /big", f"write {big6} /big/one"])
    mk("links", 8, ["mkdir /links", f"write {one} /links/f0"]
       + [f"link /links/f0 /links/h{i:03d}" for i in range(300)])
    mk("symlinks", 8, ["mkdir /sym", f"write {one} /sym/target"]
       + [f"symlink /sym/{'s' + str(i + 1) if i < 19 else 'target'} /sym/s{i}" for i in range(20)]
       + ["symlink /sym/loop /sym/loop", f"symlink /{'x' * 200} /sym/long"])
    mk("xattr", 8, ["mkdir /xa", f"write {one} /xa/f0", f"write {one} /xa/f1"]
       + [f"ea_set /xa/f0 user.k{i} v{i:03d}" for i in range(8)]
       + ["ea_set /xa/f1 user.long " + "V" * 600])
    mk("bigholes", 64, ["mkdir /big", f"write {host_file('big20m', 20 * 1024 * 1024)} /big/twenty"])
    print("minted into", OUT)


if __name__ == "__main__":
    main()
