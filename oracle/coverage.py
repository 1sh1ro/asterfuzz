"""Coverage: one mechanism, read three ways.

The fuzzer above this module only ever sees a set of stable feature strings
and a count of how many of them are new. How those strings were produced is
decided once per run and printed at start-up, so a run's coverage numbers
always say where they came from.

The mechanism is the kernel's own LLVM instrumentation (minicov). It is the
same across accelerators -- the counters live in guest RAM and are indifferent
to whether KVM or TCG executed the code -- so KVM is preferred purely for
speed (it boots ~35% faster) and never changes what coverage means.

There are three ways to get those counters out of the guest, and they differ
only in WHEN the profile is serialized:

  on_exit    The kernel prints `#### Coverage: <vaddr> <len>` on its way out
             and halts. One blob per boot: correct, and the only option on a
             kernel built without the fuzzer's coverage syscall.

  shared     The kernel's `SYS_COV = 1000` (kernel/core/src/syscall/cov.rs)
             re-captures on demand into a REUSED buffer, so every capture
             returns the same guest address and the host can memsave that one
             place per case. `COV_RESET` zeroes the counters, which is what
             makes each case measured on its own. This is the mode a
             long-running, snapshot-backed campaign wants: one boot, N cases,
             N deltas.

  blind      No coverage: the run still judges every case, it just cannot
             steer. Used when the kernel is not a coverage build, or on
             request.

All three hand `Feedback` a set of feature strings, so corpus admission,
ageing and the parent rule are untouched by the choice.

A note on what the old TCG-plugin backend was, since it was deleted rather
than kept as a fallback: it instrumented QEMU's translation blocks and wrote
edge counts into host shared memory. It reported a different vocabulary
(`e:<slot>` vs `fn:`/`eb:`/`rb:`), at a coarser and hash-colliding granularity
(716 TBs collapsed into 416 slots in a measured run), and it required TCG --
so on a machine WITH KVM it was strictly worse, and on a machine WITHOUT KVM
minicov works there too. Its only real advantage was needing no coverage-built
kernel, which is a property of the kernel, not of the fuzzer.
"""
import struct
import subprocess
import sys
from pathlib import Path

from . import config


class BlobFeatures:
    """The kernel's own LLVM coverage, exported one of two ways.

    `mode` selects when the profile is serialized:

      "on_exit"  one blob per boot, announced on the console at system exit
      "shared"   on-demand capture through SYS_COV, reused buffer, per-case
                 deltas (requires a guest built from this tree's init that
                 drives the syscall)

    Every knob mirrors engine/src/executor.rs, and the feature rule is imported
    from tools/blobfeatures.py rather than reimplemented -- the Rust engine
    names that script as its Python counterpart, so one implementation means
    "the same program reports the same count" stays checkable.
    """

    name = "minicov"
    #: A coverage run must not take isa-debug-exit in "on_exit" mode: that
    #: device's whole job is to end QEMU before the monitor can read the blob.
    #: In "shared" mode the guest stays alive and the host drives capture, so
    #: the device is harmless and is kept for blind-equivalent boots.
    wants_debug_exit = False
    #: In "on_exit" mode the blob is announced on the console at system exit;
    #: in "shared" mode the guest prints [SXCOV] capture lines instead.
    wants_marker_poll = True
    #: Counters live in guest RAM; the accelerator is irrelevant to them.
    requires_accel = None

    def __init__(self, mode: str = "on_exit"):
        self.mode = mode
        self.dir = config.MINICOV
        self.blob = None
        self.boots = 0
        self.misses = 0

    def prepare(self, workdir: Path) -> None:
        """Refuse to start a run whose plumbing is not actually wired.

        A coverage run with a broken toolchain spends its whole budget
        producing "+0 features" lines, which look exactly like a converged
        run. Fail in the first second instead.
        """
        if self.dir is None:
            raise SystemExit(
                "[af] FATAL: coverage backend minicov needs ASTERFUZZ_MINICOV "
                "set to a blob directory (unset means 'blind').")
        self.dir.mkdir(parents=True, exist_ok=True)
        if not config.LLVM_PROFDATA or not Path(config.LLVM_PROFDATA).exists():
            raise SystemExit(
                f"[af] FATAL: minicov requested but llvm-profdata not found at "
                f"{config.LLVM_PROFDATA}; every parse would fail and the run "
                f"would report zero coverage.")

    def qemu_extra(self, workdir: Path) -> str:
        """QEMU arguments this backend needs beyond the shared disk set."""
        return f"-monitor unix:{config.MON_SOCK},server,nowait "

    def before_boot(self, workdir: Path) -> None:
        # A stale monitor socket makes QEMU refuse to start; delete it before
        # the boot, never after, or a run that crashed inherits the previous
        # boot's socket.
        if config.MON_SOCK.exists():
            config.MON_SOCK.unlink()

    def finished(self, console: str) -> bool:
        """Is this boot's guest work over?

        `on_exit` ends with the coverage announcement (or a panic). `shared`
        never announces at exit -- the guest stays alive -- so the end of a
        case is the capture line the init prints after the program, or a
        panic.
        """
        if "Uncaught panic" in console:
            return True
        if self.mode == "shared":
            return "[SXCOV] capture" in console
        return "#### Coverage:" in console

    def harvest(self, console: str, workdir: Path) -> set:
        """Pull the blob out with memsave and turn it into feature strings."""
        self.boots += 1
        marker = parse_minicov_marker(console)
        if marker is None:
            self.misses += 1
            self._warn_miss()
            return set()
        vaddr, length = marker
        out = self.dir / f"{self.boots}.raw"
        if out.exists():
            out.unlink()
        if not monitor_memsave(config.MON_SOCK, vaddr, length, out):
            self.misses += 1
            self._warn_miss()
            return set()
        self.misses = 0
        self.blob = out
        return features_of_blob(out)

    def harvest_ptr(self, vaddr, length, workdir: Path) -> set:
        """Harvest from an explicit (addr, len) -- the SYS_COV shared path.

        The address is the kernel's reused buffer, so successive cases read the
        same place; the blob is still copied out (memsave) because the guest
        keeps running and would overwrite it.
        """
        self.boots += 1
        out = self.dir / f"{self.boots}.raw"
        if out.exists():
            out.unlink()
        if not monitor_memsave(config.MON_SOCK, vaddr, length, out):
            self.misses += 1
            self._warn_miss()
            return set()
        self.misses = 0
        self.blob = out
        return features_of_blob(out)

    def _warn_miss(self) -> None:
        # Loud on the first few, then counted. A boot that crashed before
        # system exit legitimately has no blob, so this is not always a fault
        # -- but a run where most boots miss is a run whose coverage feedback
        # is not what the log says it is.
        if self.misses <= 5:
            print(f"[af] WARNING: boot {self.boots} produced no coverage blob "
                  f"({self.misses} so far)", flush=True)

    def describe(self) -> str:
        return f"minicov({self.mode}) -> {self.dir}"


class Blind:
    """No coverage: the run still judges every case, it just cannot steer."""

    name = "blind"
    wants_debug_exit = True
    wants_marker_poll = False
    requires_accel = None

    def prepare(self, workdir: Path) -> None:
        print("[af] coverage mode: blind; no novelty will be recorded",
              flush=True)

    def qemu_extra(self, workdir: Path) -> str:
        return ""

    def before_boot(self, workdir: Path) -> None:
        return None

    def finished(self, console: str) -> bool:
        return False

    def harvest(self, console: str, workdir: Path) -> set:
        return set()

    def harvest_ptr(self, vaddr, length, workdir: Path) -> set:
        return set()

    def describe(self) -> str:
        return "blind"


def kvm_available() -> bool:
    return Path("/dev/kvm").exists()


def select(use_cov: bool, shared_guest: bool = False) -> object:
    """Pick a coverage mode once per run and say which, on one line.

    `ASTERFUZZ_COV` pins the choice:

      auto      minicov when a blob dir is configured, else blind. The
                accelerator is irrelevant to coverage; it is chosen separately
                from /dev/kvm presence for boot speed.
      minicov   same, named explicitly
      shared    minicov through SYS_COV (per-case deltas from a live guest);
                falls back to blind if the guest cannot drive the syscall
      blind     no coverage
    """
    want = config.COV
    if not use_cov or want == "blind":
        return Blind()

    if want in ("auto", "minicov"):
        if config.MINICOV is None:
            return Blind()
        return BlobFeatures("on_exit" if not shared_guest else "shared")
    if want == "shared":
        if config.MINICOV is None:
            return Blind()
        return BlobFeatures("shared")

    raise SystemExit(
        f"[af] FATAL: unknown ASTERFUZZ_COV={want!r} "
        f"(expected auto|minicov|shared|blind)")


def parse_minicov_marker(console: str):
    """(vaddr, len) from the last `#### Coverage:` line, or None.

    The guest pointer and the byte count are the only two things the dump
    needs, and the last occurrence wins: a line that appears twice is a boot
    that exited twice, and the second announcement is the blob that is still
    in memory. Mirrors executor.rs parse_minicov_marker.
    """
    found = None
    for line in console.splitlines():
        rest = line.split("#### Coverage: ", 1)
        if len(rest) != 2:
            continue
        toks = rest[1].split()
        if len(toks) < 2 or not toks[0].startswith("0x"):
            continue
        try:
            ln = int(toks[1])
        except ValueError:
            continue
        found = (toks[0], ln)
    return found


def parse_capture_marker(console: str):
    """(str_addr, len) from the last `[SXCOV] capture ptr=<n> len=<n>` line.

    SYS_COV's COV_CAPTURE writes the pair back to user space and `sysexec`
    prints it. The address is decimal (it is a u64 the guest formats itself);
    `memsave` wants hex, which the caller converts.
    """
    found = None
    for line in console.splitlines():
        if "[SXCOV] capture ptr=" not in line:
            continue
        toks = line.split("[SXCOV] capture ptr=", 1)[1].split()
        if len(toks) < 2 or not toks[1].startswith("len="):
            continue
        try:
            ptr = int(toks[0])
            ln = int(toks[1][4:])
        except ValueError:
            continue
        found = (hex(ptr), ln)
    return found


def monitor_memsave(sock: Path, vaddr, length: int, out: Path) -> bool:
    """Speak stop / memsave / quit to the HMP monitor socket.

    The monitor echoes each command and a prompt, so a short read per command
    is enough to know it was accepted; the dump itself is synchronous, so by
    the time `memsave` answers the file is complete. A socket that never
    appears means QEMU died before the monitor came up.

    The output path is quoted: HMP splits its arguments on whitespace, and an
    unquoted path is accepted without complaint and then never written -- a
    silent failure that costs a whole run's coverage before anyone notices.
    """
    import socket
    import time
    deadline = time.time() + 5
    while not sock.exists() and time.time() < deadline:
        time.sleep(0.05)
    if not sock.exists():
        print("[af] WARNING: monitor socket never appeared; no blob",
              flush=True)
        return False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(30)
            s.connect(str(sock))
            time.sleep(0.2)
            s.sendall(b"stop\n")
            time.sleep(0.3)
            s.recv(4096)
            s.sendall(f'memsave {vaddr} {length} "{out}"\n'.encode())
            # The dump is synchronous as far as the monitor is concerned, but
            # the file is written by a background thread: poll to full size
            # rather than trusting a fixed sleep, and never quit before it.
            deadline = time.time() + 60
            while time.time() < deadline:
                if out.exists() and out.stat().st_size >= length:
                    break
                time.sleep(0.02)
            try:
                s.recv(4096)
            except OSError:
                pass
            s.sendall(b"quit\n")
            time.sleep(0.3)
    except OSError as e:
        print(f"[af] WARNING: monitor memsave failed: {e}", flush=True)
        return False
    return out.exists() and out.stat().st_size == length


def features_of_blob(blob) -> set:
    """One minicov blob -> the set of feature strings blobfeatures mode `all`.

    Imported from tools/blobfeatures.py rather than reimplemented: that script
    is the reference implementation of the quantisation the engine uses
    (engine/src/main.rs parse_profraw_features names it as its Python
    counterpart). A second copy would be two mechanisms wearing one name.
    """
    if not blob:
        return set()
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
    import blobfeatures
    return blobfeatures.features(str(blob), "all")
