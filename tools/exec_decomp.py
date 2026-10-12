"""Phase 0 of docs/SNAPSHOT_EXECUTOR.md: measure where the 22 s actually goes.

One cold boot, with the console polled for the guest's own markers so every
phase boundary is a wall-clock timestamp; then the monitor memsave is timed by
polling the output file to its announced size; then the two per-execution host
costs (llvm-profdata parse, oracle bridge) are timed standalone against
artifacts an existing run already produced.

    python3 tools/exec_decomp.py [--af /home/ubuntu/af14]

Numbers printed are wall clock under whatever else the host is doing; the
load average is printed first so a contaminated run cannot masquerade as a
clean one. The snapshot plan's Phase 0 gate wants these re-run in an
exclusive window before they replace the estimate table in §五.

Stdlib only, mirroring the engine's own boot (executor.rs): kvm, monitor
socket, no isa-debug-exit, the same virtio flags. QEMU is killed on every
exit path -- a diagnostic run must not leave a guest behind (one leaked
cf_guided QEMU has already outlived its campaign by a day on this host).
"""
import argparse
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

MARKERS = [
    ("[X0]",            "guest up (end of OVMF+GRUB+kernel+init)"),
    ("[X1] MOUNT_OK",   "ext2 mounted"),
    ("[LS0_END]",       "pre-op listing done  <-- proposed snapshot point"),
    ("[SX ",            "first syscall executed (absent for the empty program)"),
    ("[SXEND]",         "program finished"),
    ("[FDONE]",         "sync+umount+remount+listing finished"),
    ("#### Coverage:",  "profile announced (guest halts)"),
]
# The empty program emits no [SX line, so the poll deadline must not gate on
# the full table -- [SX ] is informational, not a phase boundary anyone waits
# for.
REQUIRED = [m for m, _ in MARKERS if m != "[SX "]


def poll_markers(console: Path, deadline: float, echo: bool = True):
    """First-appearance time of each marker, polled off the serial log."""
    seen = {}
    off = 0
    while time.monotonic() < deadline and not all(m in seen for m in REQUIRED):
        try:
            with open(console, "rb") as f:
                f.seek(off)
                chunk = f.read()
            off += len(chunk)
        except OSError:
            chunk = b""
        if chunk:
            text = chunk.decode("utf-8", "replace")
            for m, _ in MARKERS:
                if m not in seen and m in text:
                    seen[m] = time.monotonic()
                    if echo:
                        print(f"  {seen[m]:8.2f}s  {m}", flush=True)
            time.sleep(0.02)
        else:
            time.sleep(0.05)
    return seen


def parse_cov(console: Path):
    """(vaddr, nbytes) of the last #### Coverage: line, as executor.rs reads it."""
    hit = None
    try:
        for line in console.read_text(errors="replace").splitlines():
            if "#### Coverage: " in line:
                toks = line.split("#### Coverage: ", 1)[1].split()
                if len(toks) >= 2 and toks[0].startswith("0x"):
                    hit = (toks[0], int(toks[1]))
    except OSError:
        pass
    return hit


def monitor_cmd(sock: Path, cmd: str, wait: float = 0.0, read: bool = False):
    """Send one HMP command. With read=True, print what the monitor said --
    a rejected command is silent otherwise, and a silent rejection measures
    as a timeout (the bug this argument exists to prevent)."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(str(sock))
        s.settimeout(5)
        time.sleep(0.2)
        try:
            banner = s.recv(4096)
        except socket.timeout:
            banner = b""
        s.sendall((cmd + "\n").encode())
        if wait:
            time.sleep(wait)
        if read:
            try:
                resp = s.recv(4096)
            except socket.timeout:
                resp = b"(no reply in 5s)"
            print(f"    [mon] {cmd!r} -> {banner!r} {resp!r}", flush=True)


def console_tail(console: Path, n=1200):
    try:
        data = console.read_bytes()
    except OSError:
        return "(no console file)"
    return data[-n:].decode("utf-8", "replace")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--af", default="/home/ubuntu/af14")
    args = ap.parse_args()
    af = Path(args.af)
    work = af / "decomp" / "work"
    src = af / "basecase" / "work"
    for f in ("asterfuzz.iso", "disk.img", "ops.img", "seed_ext2.img"):
        if not (src / f).exists():
            sys.exit(f"missing asset: {src / f}")
    work.mkdir(parents=True, exist_ok=True)
    for f in ("asterfuzz.iso", "disk.img", "seed_ext2.img"):
        dst = work / f
        if not dst.exists():
            dst.write_bytes((src / f).read_bytes())
    (work / "ops.img").write_bytes(
        (af / "empty_seeds" / "empty.prog").read_bytes().ljust(4096, b"\0"))
    console = work / "console.log"
    mon = work / "mon.sock"
    blob = work / "blob.raw"
    for p in (console, mon, blob):
        p.unlink(missing_ok=True)

    with open("/proc/loadavg") as f:
        print(f"host loadavg: {f.read().strip()}")
    print("workload: empty.prog, cold boot, kvm+monitor (as executor.rs runs)\n")
    print("--- markers, first appearance ---")

    qemu = [
        "qemu-system-x86_64",
        "-drive", f"file={work}/asterfuzz.iso,format=raw,index=2,media=cdrom",
        "-cpu", "Icelake-Server,+x2apic,+vmx", "-smp", "1", "-m", "1G",
        "--no-reboot", "-machine", "q35,kernel-irqchip=split", "-accel", "kvm",
        "-serial", f"file:{console}", "-display", "none",
        "-monitor", f"unix:{mon},server,nowait",
        "-device", "virtio-blk-pci,bus=pcie.0,addr=0x6,drive=x0,serial=vfz,"
        "disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1,"
        "request-merging=off,backend_defaults=off,discard=off,"
        "write-zeroes=off,event_idx=off,indirect_desc=off",
        "-drive", f"if=none,format=raw,id=x0,file={work}/disk.img",
        "-device", "virtio-blk-pci,bus=pcie.0,addr=0xd,drive=x3,serial=vw2,"
        "disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1",
        "-drive", f"if=none,format=raw,id=x3,file={work}/ops.img",
        "-bios", "/root/ovmf/release/OVMF.fd",
    ]

    t0 = time.monotonic()
    # QEMU's first stderr line names the real cause of an instant exit (an
    # image lock another QEMU holds, above all) -- the engine learned this the
    # hard way, and so did this script's first version.
    qerr = work / "qemu_stderr.log"
    proc = subprocess.Popen(qemu, stdout=subprocess.DEVNULL,
                            stderr=open(qerr, "wb"))
    nbytes = 0
    t_memsave = None
    try:
        seen = poll_markers(console, deadline=t0 + 180)

        missing = [m for m, _ in MARKERS if m not in seen]
        if missing:
            print(f"\nWARN: markers never appeared: {missing}")
            print("--- qemu stderr ---")
            print(console_tail(qerr, 600) or "(empty)")
            print("--- console tail ---")
            print(console_tail(console))
            print("--- end console tail ---\n")

        print("\n--- boot phase breakdown (s, marker-to-marker) ---")
        prev = t0
        for (m, what) in MARKERS:
            if m in seen:
                print(f"{seen[m]-t0:7.2f}  (+{seen[m]-prev:6.2f})  {m:<18} {what}")
                prev = seen[m]

        cov = parse_cov(console)
        if cov and "#### Coverage:" in seen:
            vaddr, nbytes = cov
            # Mirror executor.rs::monitor_memsave exactly: one connection,
            # stop -> sleep -> memsave -> poll the file -> quit. Per-command
            # connections were tried and the dump never appeared; the
            # engine's interaction is the one proven on this host.
            t_m0 = time.monotonic()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.connect(str(mon))
                s.settimeout(5)
                time.sleep(0.2)
                s.sendall(b"stop\n")
                time.sleep(0.3)
                s.sendall(f'memsave {vaddr} {nbytes} "{blob}"\n'.encode())
                cap = time.monotonic() + 60
                done = False
                while time.monotonic() < cap and not done:
                    try:
                        done = blob.stat().st_size >= nbytes
                    except OSError:
                        pass
                    if not done:
                        time.sleep(0.05)
                s.sendall(b"quit\n")
            got = blob.stat().st_size if blob.exists() else -1
            t_memsave = time.monotonic() - t_m0
            if got < nbytes:
                print(f"        memsave INCOMPLETE after {t_memsave:.2f}s: "
                      f"{got} of {nbytes} bytes -- timing invalid")
            else:
                print(f"{time.monotonic()-t0:7.2f}  (+{t_memsave:6.2f})  "
                      f"{'memsave':<18} monitor readback of the {nbytes/1e6:.1f} MB blob")
        else:
            print("no coverage marker parsed; skipping memsave timing")
    finally:
        # quit via monitor if possible, then force-kill; a diagnostic must
        # not leak a guest.
        try:
            monitor_cmd(mon, "quit", wait=0.2)
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    t_total = time.monotonic() - t0
    print(f"{t_total:7.2f}            TOTAL qemu wall clock (incl. teardown)\n")

    # Host-side per-execution costs, timed on existing artifacts.
    def time3(cmd, cwd=None, env=None):
        best = None
        for _ in range(3):
            t = time.monotonic()
            subprocess.run(cmd, cwd=cwd, env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            d = time.monotonic() - t
            best = d if best is None else min(best, d)
        return best

    someblob = sorted((af / "fk10_on1" / "mc").glob("*.raw"),
                      key=lambda p: int(p.stem))[100]
    d_prof = time3([str(af / "llvm-profdata"), "show", "--all-functions",
                    "--counts", str(someblob)],
                   env={**os.environ, "LD_LIBRARY_PATH": str(af)})
    print(f"llvm-profdata show (best of 3): {d_prof:.2f} s   [{someblob.name}]")

    d_or = time3(["python3", str(af / "engine" / "oracle_bridge.py"),
                  str(af / "fk10_on1" / "out" / "int5.prog"),
                  str(af / "fk10_on1" / "out" / "int5.console"),
                  "0", "0", str(work / "seed_ext2.img"), "0"],
                  cwd="/home/ubuntu")
    print(f"oracle bridge (best of 3):      {d_or:.2f} s")
    print("\nreminder: numbers are only as clean as the loadavg above; the")
    print("Phase 0 gate wants a re-run in an exclusive window.")


if __name__ == "__main__":
    main()
