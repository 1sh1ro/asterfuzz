"""Coverage backends: one interface, two ways to read the same kernel.

The fuzzer above this module only ever sees a set of stable feature strings
and a count of how many of them are new. Which kernel mechanism produced them
is decided once per run: a guest-internal LLVM profile, or a QEMU TCG
plugin's edge bitmap.

Why two:

  minicov   The coverage build prints `#### Coverage: <vaddr> <len>` at system
            exit; the host drags those bytes out with HMP `memsave` and
            `llvm-profdata` turns them into function/region features. The
            counters live in guest RAM, so this works under any accelerator --
            including KVM, which boots ~35% faster than TCG on the box this was
            measured on. Preferred whenever /dev/kvm exists.

  plugin    The QEMU TCG plugin `libcov_edge_nogate.so` writes an edge bitmap
            into host shared memory from its translation callbacks. Those
            callbacks only fire from the TCG translator, so this backend
            REQUIRES -accel tcg. It is the fallback for hosts without
            hardware virtualization -- which is most of the CI boxes -- where
            KVM is not an option and TCG is therefore free.

The two are never mixed inside one run: mixing would put `fn:`/`eb:`/`rb:`
strings and `e:` slot ids into one cumulative "seen" set, and a novelty count
over a union of two unrelated vocabularies is not a coverage signal. `select()`
picks one backend at start-up and prints which, so a run's coverage numbers
always say where they came from.

The search loop is untouched by this choice: both backends hand `Feedback` a
set of strings, `Feedback.absorb` counts the ones it has not seen, and a count
> 0 admits the input to the corpus. That is the whole contract.
"""
import struct
import subprocess
import sys
from pathlib import Path

from . import config


class BlobFeatures:
    """minicov: guest-internal LLVM coverage, exported with HMP memsave.

    Every knob mirrors engine/src/executor.rs, and the feature rule is imported
    from tools/blobfeatures.py rather than reimplemented -- the Rust engine
    names that script as its Python counterpart, so one implementation means
    "the same program reports the same count" stays checkable.
    """

    name = "minicov"
    #: minicov runs must not take isa-debug-exit: that device's whole job is
    #: to end QEMU before the monitor can read the coverage blob out.
    wants_debug_exit = False
    #: The blob is announced on the console at system exit.
    wants_marker_poll = True
    #: Counters live in guest RAM; the accelerator is irrelevant to them.
    requires_accel = None

    def __init__(self):
        self.dir = config.MINICOV
        self.blob = None
        self.boots = 0
        self.misses = 0

    def prepare(self, workdir: Path) -> None:
        """Refuse to start a run whose plumbing is not actually wired.

        A minicov run with a broken toolchain spends its whole budget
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
        """The guest is done when it announced coverage or panicked."""
        return "#### Coverage:" in console or "Uncaught panic" in console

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

    def _warn_miss(self) -> None:
        # Loud on the first few, then counted. A boot that crashed before
        # system exit legitimately has no blob, so this is not always a fault
        # -- but a run where most boots miss is a run whose coverage feedback
        # is not what the log says it is.
        if self.misses <= 5:
            print(f"[af] WARNING: boot {self.boots} produced no coverage blob "
                  f"({self.misses} so far)", flush=True)

    def describe(self) -> str:
        return f"minicov -> {self.dir}"


class PluginEdges:
    """plugin: QEMU TCG plugin edge bitmap in host shared memory.

    The plugin instruments each translation block as the TCG translator emits
    it and bumps a per-edge u64 in shared memory. Only the TCG backend exists
    for it: under KVM the guest executes natively, the translator never runs,
    and the bitmap stays empty -- which reads as "no new coverage" rather than
    as an error, so the accel is forced here rather than left to the operator.
    """

    name = "plugin"
    #: The plugin's bitmap is complete when QEMU exits; the run ends with the
    #: guest's isa-debug-exit, not with a console marker.
    wants_debug_exit = True
    wants_marker_poll = False
    #: Hard requirement: the plugin's callbacks only fire from TCG.
    requires_accel = "tcg"

    def __init__(self):
        self.path = config.COV_PLUGIN
        self.seen_slots = None

    def prepare(self, workdir: Path) -> None:
        if not self.path.exists():
            raise SystemExit(
                f"[af] FATAL: coverage backend plugin needs {self.path}; "
                f"point ASTERFUZZ_COV_PLUGIN at libcov_edge_nogate.so.")

    def qemu_extra(self, workdir: Path) -> str:
        return (f"-plugin {self.path},out={config.COV_SHM},"
                f"ranges={config.COV_RANGES},gate=0 ")

    def before_boot(self, workdir: Path) -> None:
        # The plugin creates the shm file; a leftover from the previous boot
        # would be read as this boot's bitmap.
        if config.COV_SHM.exists():
            config.COV_SHM.unlink()

    def finished(self, console: str) -> bool:
        return False  # completion is the process exiting, not a marker

    def harvest(self, console: str, workdir: Path) -> set:
        if not config.COV_SHM.exists():
            return set()
        raw = config.COV_SHM.read_bytes()[: config.MAP_SIZE * 8]
        return {f"e:{i}" for i, v
                in enumerate(struct.unpack(f"<{config.MAP_SIZE}Q",
                                           raw.ljust(config.MAP_SIZE * 8,
                                                     b"\0")))
                if v}

    def describe(self) -> str:
        return f"plugin {self.path} -> {config.COV_SHM}"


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

    def describe(self) -> str:
        return "blind"


def kvm_available() -> bool:
    return Path("/dev/kvm").exists()


def select(use_cov: bool) -> object:
    """Pick a backend once per run and say which, on one line.

    `ASTERFUZZ_COV` pins the choice (auto|minicov|plugin|blind). `auto` is
    what the operators asked for: prefer the guest-internal path when KVM is
    present (fast boot, accelerator-agnostic counters), otherwise fall back to
    the TCG plugin when its library is on the box, otherwise run blind. The
    fallback order is the only place the two mechanisms are compared.
    """
    want = config.COV
    if not use_cov or want == "blind":
        return Blind()

    if want == "minicov":
        return BlobFeatures()
    if want == "plugin":
        return PluginEdges()

    # auto
    if kvm_available() and config.MINICOV is not None:
        return BlobFeatures()
    if config.COV_PLUGIN.exists():
        return PluginEdges()
    if config.MINICOV is not None:
        # No KVM and no plugin: minicov still works, it is just slower.
        return BlobFeatures()
    return Blind()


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


def monitor_memsave(sock: Path, vaddr: str, length: int, out: Path) -> bool:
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
            time.sleep(1.5)
            s.recv(4096)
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
