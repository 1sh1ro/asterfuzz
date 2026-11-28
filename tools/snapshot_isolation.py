#!/usr/bin/env python3
"""Snapshot isolation: one boot, many restores, one clean filesystem each.

The property under test is the one the oracle's contract depends on: a
restored round must start from the same filesystem state as a cold boot.
Without it, the engine would judge every program against the debris of
the programs before it -- a directory that already exists would make the
next program's mkdirat return EEXIST and the oracle would call it a
mismatch when nothing is wrong.

The test drives QEMU's savevm/loadvm directly, so it checks the
*mechanism*, not the engine's use of it:

  1. boot the guest with a writable qcow2 filesystem disk and a
     read-only raw workload disk;
  2. stop and `savevm` at the guest's [X0] up marker;
  3. restore and run N rounds, each of which creates the same directory
     and the same RAM marker;
  4. every round must see the directory and the marker as absent.

Paths are environment-overridable; defaults match the fuzzing host.
Exit 0 = isolated; 1 = the isolation failed; 2 = missing environment.
"""
import json
import os
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

ISO = os.environ.get("SNAP_ISO", "/home/ubuntu/asterfuzz/asterfuzz.iso")
OVMF = os.environ.get("SNAP_OVMF", "/root/ovmf/release/OVMF.fd")
SEED = os.environ.get("SNAP_SEED", "/home/ubuntu/asterfuzz/seed_ext2_v2.img")
WORK = os.environ.get("SNAP_WORK", "/tmp/asterfuzz-snapshot-isolation")
ROUNDS = int(os.environ.get("SNAP_ROUNDS", "5"))
QEMU = os.environ.get("SNAP_QEMU", "qemu-system-x86_64")
PKG_ROOT = os.environ.get("SNAP_PKG_ROOT", "/home/ubuntu")

# The guest's init script reads the workload with
#   dd if=/dev/vdb of=/tmp/prog.bin bs=512 count=128
# so the disk is 128 sectors, and it is that size from the start: QEMU
# opens the disk once, and a read-only raw disk's size is the file's size
# at that moment.
WORKLOAD_BYTES = 128 * 512

SNAPSHOT_MARKER = "[X0] up"


def fail(msg, code=1):
    print("SNAPSHOT ISOLATION FAIL: %s" % msg)
    sys.exit(code)


def qmp_connect(path, timeout=60.0):
    """Open the QMP socket and complete the capabilities handshake."""
    deadline = time.time() + timeout
    sock = None
    while time.time() < deadline:
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.connect(path)
            break
        except OSError:
            sock = None
            time.sleep(0.2)
    if sock is None:
        fail("the QMP socket never appeared: %s" % path)

    sock.settimeout(120.0)
    buf = b""

    def read_message():
        """Read one QMP message: a JSON object on one line."""
        nonlocal buf
        while b"\n" not in buf:
            chunk = sock.recv(65536)
            if not chunk:
                fail("the QMP socket closed")
            buf += chunk
        line, buf = buf.split(b"\n", 1)
        line = line.strip()
        if not line:
            return read_message()
        try:
            return json.loads(line)
        except ValueError:
            return read_message()

    def request(execute, **args):
        cmd = {"execute": execute}
        if args:
            cmd["arguments"] = args
        sock.sendall((json.dumps(cmd) + "\n").encode())
        while True:
            msg = read_message()
            if "event" in msg:
                continue  # an asynchronous event, not our reply
            if "error" in msg:
                fail("QMP %s failed: %s" % (execute, msg["error"]))
            return msg.get("return")

    read_message()  # the greeting
    request("qmp_capabilities")
    return request, sock


def hmp(request, cmd):
    """Run a human-monitor command through QMP.

    QEMU 6.2 has no direct QMP `savevm`/`loadvm`, so they go through
    `human-monitor-command`.
    """
    out = request("human-monitor-command", **{"command-line": cmd})
    if out is None:
        fail("the monitor did not answer %r" % cmd)
    return out


def console_bytes(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return b""


def main():
    for path, what in ((ISO, "ISO"), (OVMF, "OVMF"), (SEED, "seed image")):
        if not os.path.exists(path):
            fail("%s not found: %s" % (what, path), 2)
    for tool in ("qemu-img",):
        if not any(
            os.access(os.path.join(d, tool), os.X_OK)
            for d in os.environ.get("PATH", "").split(":")
        ):
            fail("%s not in PATH" % tool, 2)

    os.makedirs(WORK, exist_ok=True)
    for name in os.listdir(WORK):
        if name.endswith((".console", ".sock", ".img", ".log")):
            os.remove(os.path.join(WORK, name))

    # The workload: one program that probes the RAM for the previous
    # round's marker, probes the filesystem for the previous round's
    # directory, and leaves both traces behind for the next round.
    ops = os.path.join(WORK, "ops.img")
    subprocess.run(
        [sys.executable, os.path.join(ROOT, "tools", "mkisolation.py"), ops],
        check=True,
        stdout=subprocess.DEVNULL,
    )

    # The filesystem disk has to be qcow2: savevm refuses a writable
    # device that cannot hold a snapshot.
    base = os.path.join(WORK, "base.img")
    subprocess.run(["cp", SEED, base], check=True)
    fs_disk = os.path.join(WORK, "fs.qcow2")
    subprocess.run(
        ["qemu-img", "convert", "-f", "raw", "-O", "qcow2", base, fs_disk],
        check=True,
    )

    # The workload disk carries the program, at its fixed size.
    wl = os.path.join(WORK, "wl.img")
    with open(wl, "wb") as f:
        with open(ops, "rb") as src:
            data = src.read()
    if len(data) > WORKLOAD_BYTES:
        fail("the program is larger than the workload disk", 2)
    with open(wl, "wb") as f:
        f.write(data + b"\x00" * (WORKLOAD_BYTES - len(data)))

    console = os.path.join(WORK, "boot.console")
    qmp_sock = os.path.join(WORK, "qmp.sock")
    if os.path.exists(qmp_sock):
        os.remove(qmp_sock)

    args = [
        QEMU,
        "-drive", "file=%s,format=raw,index=2,media=cdrom" % ISO,
        "-cpu", "Icelake-Server,+x2apic,+vmx",
        "-smp", "1",
        "-m", "1G",
        "--no-reboot",
        "-machine", "q35,kernel-irqchip=split",
        "-accel", "tcg",
        "-serial", "file:%s" % console,
        "-display", "none",
        "-no-shutdown",
        "-qmp", "unix:%s,server,nowait" % qmp_sock,
        "-device", "virtio-blk-pci,bus=pcie.0,addr=0x6,drive=x0,serial=vfz,"
                  "disable-legacy=on,disable-modern=off,queue-size=64,"
                  "num-queues=1,request-merging=off,backend_defaults=off,"
                  "discard=off,write-zeroes=off,event_idx=off,indirect_desc=off",
        "-drive", "if=none,format=qcow2,id=x0,file=%s" % fs_disk,
        "-device", "virtio-blk-pci,bus=pcie.0,addr=0xd,drive=x3,serial=vw2,"
                  "disable-legacy=on,disable-modern=off,queue-size=64,"
                  "num-queues=1",
        "-drive", "if=none,format=raw,id=x3,file=%s,readonly=on,cache.direct=on" % wl,
        "-bios", OVMF,
    ]

    stderr_path = os.path.join(WORK, "qemu_stderr.log")
    with open(stderr_path, "wb") as errf:
        child = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=errf)

    def stderr_head():
        try:
            with open(stderr_path, "rb") as f:
                return f.read(400).decode("utf-8", "replace").splitlines()[:1]
        except OSError:
            return []

    try:
        # Wait for the guest's first marker.
        deadline = time.time() + 180
        while time.time() < deadline:
            if SNAPSHOT_MARKER.encode() in console_bytes(console):
                break
            if child.poll() is not None:
                fail("qemu died: %s" % (stderr_head() and stderr_head()[0]))
            time.sleep(0.2)
        if SNAPSHOT_MARKER.encode() not in console_bytes(console):
            fail("the guest never reached %s: %s"
                 % (SNAPSHOT_MARKER, stderr_head() and stderr_head()[0]))

        request, sock = qmp_connect(qmp_sock)

        hmp(request, "stop")
        hmp(request, "savevm snapstate")

        for rnd in range(1, ROUNDS + 1):
            # The offset is taken *before* the restore: a restored guest
            # resumes on its own, so its output can start arriving
            # before the monitor has taken the offset.
            before = len(console_bytes(console))
            hmp(request, "stop")
            hmp(request, "loadvm snapstate")
            hmp(request, "cont")
            deadline = time.time() + 120
            while time.time() < deadline:
                if b"FDONE" in console_bytes(console)[before:]:
                    break
                if child.poll() is not None:
                    fail("round %d: qemu died" % rnd)
                time.sleep(0.2)
            text = console_bytes(console)[before:]
            if b"FDONE" not in text:
                fail("round %d: the guest never finished the program" % rnd)

            # The filesystem check: the program's mkdir must succeed,
            # which it only can if the directory is not already there.
            # r=-17 is EEXIST: the previous round's directory survived.
            if b"[SX 2] mkdirat r=-17 " in text:
                fail("round %d: the filesystem still had the previous "
                     "round's directory (EEXIST)" % rnd)
            if b"[SX 2] mkdirat r=0 " not in text:
                fail("round %d: mkdirat did not succeed -- the filesystem "
                     "was not rolled back" % rnd)
            # The RAM check: the probe must find nothing, which it only
            # can if the RAM was rolled back. r=-2 is ENOENT.
            if b"[SX 0] openat r=-2 " not in text:
                fail("round %d: the RAM still had the previous round's "
                     "marker" % rnd)
            # The restored round must look like a cold boot: it mounts the
            # filesystem before the program runs. This one is checked last,
            # because it fails for a different reason than the two above
            # and would otherwise hide which one actually broke.
            if b"MOUNT_OK" not in text:
                fail("round %d: MOUNT_OK missing -- the restore did not roll "
                     "the mount back" % rnd)
    finally:
        try:
            child.kill()
            child.wait(timeout=10)
        except Exception:
            pass

    print("SNAPSHOT ISOLATION OK: %d restores, filesystem and RAM clean "
          "each round" % ROUNDS)
    return 0


if __name__ == "__main__":
    sys.exit(main())
