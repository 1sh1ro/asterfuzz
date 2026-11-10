"""Executor (QEMU boot + coverage read), feedback, corpus."""
import os
import random
import signal
import subprocess
import sys
from pathlib import Path

from . import config, ext2fmt


def qemu_stderr_path(workdir) -> Path:
    """Where one run keeps QEMU's stderr.

    Per workdir on purpose. The path used to be
    `config.ASTERINAS / "qemu_stderr.log"`, shared by every instance on the
    box: five parallel campaigns deleted each other's file, and one of them
    died with FileNotFoundError on the unlink.
    """
    return Path(workdir) / "qemu_stderr.log"


class Executor:
    """Writes (image, workload), boots QEMU, returns console + minicov blob.

    Coverage is the kernel's own minicov instrumentation, the same mechanism
    the Rust engine uses (engine/src/executor.rs): the coverage build prints
    `#### Coverage: <vaddr> <len>` on its way out and then HALTS -- no
    isa-debug-exit, whose whole job would be to end the QEMU before the
    monitor could be used -- and this side asks the HMP monitor to memsave
    those bytes. With ASTERFUZZ_MINICOV unset there is no blob to fetch, the
    boot takes the debug-exit device instead, and the run is blind: said in
    one line, exactly like the engine.

    Guest disks: vda = target ext2 image (mounted at /mnt),
                 vdb = workload blob (executed by init).
    """

    def __init__(self, use_cov: bool = True):
        self.workdir = config.WORKDIR
        self.workdir.mkdir(parents=True, exist_ok=True)
        # Blind on request, or because the minicov dir is not configured --
        # both are stated in one line, the way the engine states it.
        self.minicov = config.MINICOV if use_cov else None
        self.accel = config.ACCEL
        self.boots = 0
        self.dump_misses = 0
        self.stderr = qemu_stderr_path(self.workdir)
        if self.minicov is not None:
            self.minicov.mkdir(parents=True, exist_ok=True)
            print(f"[af] coverage mode: minicov -> {self.minicov} "
                  f"(accel={self.accel})", flush=True)
            if not config.LLVM_PROFDATA or                     not Path(config.LLVM_PROFDATA).exists():
                raise SystemExit(
                    f"[af] FATAL: minicov requested but llvm-profdata not "
                    f"found at {config.LLVM_PROFDATA}; every parse would "
                    f"fail and the run would report zero coverage.")
            if self.accel == "kvm" and not Path("/dev/kvm").exists():
                print("[af] WARNING: ASTERFUZZ_ACCEL=kvm but /dev/kvm is "
                      "missing; QEMU will refuse to start. Use "
                      "ASTERFUZZ_ACCEL=tcg to run without it, at ~4x the "
                      "boot time -- coverage itself comes from the guest "
                      "and works either way.", flush=True)
        else:
            print("[af] coverage mode: blind (ASTERFUZZ_MINICOV unset); "
                  "no novelty will be recorded", flush=True)

    def write_image(self, data: bytes):
        config.TARGET_IMAGE.write_bytes(data)

    def write_workload(self, blob: bytes):
        """Write the serialized syscall program to vdb.

        Padded to a sector multiple so the virtio-blk device keeps a size the
        guest can read a whole number of blocks from. The bytes after the
        program are never interpreted: the wire format is self-delimiting and
        sysexec reads the device to end-of-file before parsing.
        """
        wl = self.workdir / "ops.img"
        data = bytes(blob)
        pad = (-len(data)) % 512
        wl.write_bytes(data + b"\0" * pad)

    @staticmethod
    def parse_minicov_marker(console: str):
        """(vaddr, len) from the last `#### Coverage:` line, or None.

        The guest pointer and the byte count are the only two things the dump
        needs, and the last occurrence wins: a line that appears twice is a
        boot that exited twice, and the second announcement is the blob that
        is still in memory. Mirrors executor.rs parse_minicov_marker.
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

    def boot(self):
        con = config.CONSOLE_LOG
        if con.exists():
            con.unlink()
        if self.minicov is not None:
            # A stale monitor socket makes QEMU refuse to start; delete it
            # before the boot, never after, or a run that crashed inherits
            # the previous boot's socket.
            if config.MON_SOCK.exists():
                config.MON_SOCK.unlink()
            monitor = f"-monitor unix:{config.MON_SOCK},server,nowait "
            debug_exit = ""
        else:
            monitor = ""
            debug_exit = "-device isa-debug-exit,iobase=0xf4,iosize=0x04 "
        # The accelerator is configurable, like the engine's: ASTERFUZZ_ACCEL.
        cmd = (
            f"cd {config.ASTERINAS} && "
            f"timeout {config.BOOT_TIMEOUT_S} {config.QEMU} "
            f"-drive file={config.ISO},format=raw,index=2,media=cdrom "
            f"-cpu {config.CPU} -smp 1 -m 1G --no-reboot "
            f"-machine q35,kernel-irqchip=split -accel {self.accel} "
            f"-serial file:{con} -display none "
            f"{monitor}{debug_exit}"
            f"-device virtio-blk-pci,bus=pcie.0,addr=0x6,drive=x0,serial=vfz,"
            f"disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1,"
            f"request-merging=off,backend_defaults=off,discard=off,"
            f"write-zeroes=off,event_idx=off,indirect_desc=off "
            f"-drive if=none,format=raw,id=x0,file={config.TARGET_IMAGE} "
            f"-device virtio-blk-pci,bus=pcie.0,addr=0xa,drive=x3,serial=vw2,"
            f"disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1 "
            f"-drive if=none,format=raw,id=x3,file={self.workdir}/ops.img "
            f"-bios {config.OVMF} >/dev/null"
        )
        import time as _t
        t0 = _t.time()
        # QEMU's stderr goes to a file rather than /dev/null: a boot that
        # never starts currently reports "no console output", and QEMU says
        # why in its first line. Mirrors engine/src/executor.rs.
        qerr = self.stderr
        if qerr.exists():
            qerr.unlink()
        with qerr.open("wb") as qf:
            # A new session makes the shell the leader of its own process
            # group, so `_kill_tree` can reach the `timeout` and QEMU it
            # starts. Killing the shell alone leaves QEMU holding the write
            # lock on disk.img, and every later round dies in 0.2 s with
            # `Failed to get "write" lock`.
            proc = subprocess.Popen(cmd, shell=True, stdout=subprocess.DEVNULL,
                                    stderr=qf, start_new_session=True)
        # A minicov run MUST NOT wait for QEMU to exit: the guest prints its
        # coverage marker and then HALTS (no isa-debug-exit, deliberately),
        # so the process lives on and `subprocess.run` would call every
        # successful coverage boot a 150 s hang. Poll instead, exactly as the
        # engine's wait_with_timeout(console_probe) does: the marker (or a
        # panic) is the signal that the run is over, and it is not a timeout.
        deadline = t0 + config.BOOT_TIMEOUT_S
        timed_out = False
        while True:
            if proc.poll() is not None:
                break
            if self.minicov is not None and con.exists():
                text = con.read_text(errors="replace")
                # A panic is not the end of the output: the kernel still
                # dumps coverage on its way out (abort() powers off, and
                # poweroff() calls coverage::on_system_exit()). Breaking at
                # "Uncaught panic" threw that blob away and made every
                # crashing round invisible to the coverage signal. Keep
                # reading until the blob lands; the deadline below still
                # bounds a panic that dies before it can print.
                if "#### Coverage:" in text:
                    break
            if _t.time() >= deadline:
                self._kill_tree(proc)
                proc.wait()
                timed_out = True
                break
            _t.sleep(0.1)
        console = con.read_text(errors="replace") if con.exists() else ""
        blob = None
        if self.minicov is not None:
            self.boots += 1
            blob = self._dump_minicov(console)
            if blob is not None:
                self.dump_misses = 0
            else:
                self.dump_misses += 1
                # Loud on the first few, then counted. A boot that crashed
                # before system exit legitimately has no blob.
                if self.dump_misses <= 5:
                    print(f"[af] WARNING: boot {self.boots} produced no "
                          f"coverage blob ({self.dump_misses} so far)",
                          flush=True)
            # The dump's `quit` should end the process; give it a moment,
            # then force it, so the next boot is not blocked by this one.
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self._kill_tree(proc)
                proc.wait()
        else:
            proc.wait()
        if not console and not timed_out:
            # QEMU's own first line of stderr names the real cause. The TCG
            # warnings are noise; the first line that is not one of those is
            # the one worth showing.
            why = "qemu said nothing"
            err = qerr.read_text(errors="replace") if qerr.exists() else ""
            for line in err.splitlines():
                line = line.strip()
                if line and "TCG doesn't support" not in line:
                    why = line
                    break
            print(f"[af] WARNING: qemu produced no console output "
                  f"(exit {proc.returncode}, {_t.time() - t0:.2f}s): {why}",
                  flush=True)
        # No console output means the boot never ran the guest: QEMU refused
        # to start, the image was locked, or the guest died before its first
        # write. Judging it produces "every path is missing" for every path
        # in the image -- in the HPCCUBE campaign that turned a locked
        # disk.img into dozens of L3 findings per round.
        launched = bool(console.strip())
        return console, blob, timed_out, launched

    @staticmethod
    def _kill_tree(proc):
        """Kill the boot and everything under it.

        `cmd` runs under `sh -c 'cd ... && timeout N qemu'`, so the direct
        child is a shell. Killing only it leaves `timeout` and QEMU alive;
        QEMU keeps the write lock on disk.img, and every later round dies in
        0.2 s with `Failed to get "write" lock`. `start_new_session=True`
        makes the shell a process-group leader, so one killpg reaches all of
        it.
        """
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (AttributeError, ProcessLookupError, PermissionError, OSError):
            # Windows has no process groups and no getpgid; a plain kill is
            # the best available answer there.
            proc.kill()

    def _dump_minicov(self, console: str):
        """Read the minicov blob out of a guest that announced it and halted.

        The monitor is the only handle on guest memory that outlives the
        guest: find the announcement, ask the monitor to stop the machine and
        write those bytes out, then ask it to quit. A boot with no marker (a
        crash before exit, a kill) has no blob and no dump -- that is a
        correct answer, not a failure.
        """
        if self.minicov is None:
            return None
        marker = self.parse_minicov_marker(console)
        if marker is None:
            return None
        vaddr, length = marker
        out = self.minicov / f"{self.boots}.raw"
        if out.exists():
            out.unlink()
        if not monitor_memsave(config.MON_SOCK, vaddr, length, out):
            return None
        return out if out.exists() else None


def monitor_memsave(sock: Path, vaddr: str, length: int, out: Path) -> bool:
    """Speak stop / memsave / quit to the HMP monitor socket.

    The monitor echoes each command and a prompt, so a short read per command
    is enough to know it was accepted; the dump itself is synchronous, so by
    the time `memsave` answers the file is complete. A socket that never
    appears means QEMU died before the monitor came up.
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


class Feedback:
    """Feature feedback: novelty against the cumulative seen set.

    Features come from the minicov blob through `tools/blobfeatures.py` mode
    `all` (function-entry buckets + region buckets, AFL's count_class_lookup8
    quantisation) -- the exact rule the Rust engine's parse_profraw_features
    applies, imported rather than reimplemented so the two mechanisms cannot
    drift apart. Reuse is the point: if the two sides disagreed, "the same
    program reports the same count" would be the first thing to stop being
    checkable.
    """

    def __init__(self):
        self.seen = set()

    def absorb(self, blob: str | None) -> int:
        """Count one blob's features that are new to the run.

        `blob` is the profraw path this boot dumped, or None for a blind or
        blob-less round -- both legal answers, both worth zero. The ids are
        exactly the strings blobfeatures mode `all` prints (fn:/eb:/rb:), so
        one is stable across processes and matches a queue entry's .feats
        file line for line.
        """
        if not blob:
            return 0
        new = 0
        for f in features_of_blob(blob):
            if f not in self.seen:
                self.seen.add(f)
                new += 1
        return new


def features_of_blob(blob: str | None) -> set:
    """One blob -> the set of feature strings blobfeatures mode `all` emits.

    Imported from tools/blobfeatures.py rather than reimplemented: that
    script is the reference implementation of the quantisation the engine
    uses (engine/src/main.rs parse_profraw_features names it as its Python
    counterpart). A second copy would be two mechanisms wearing one name.
    """
    if not blob:
        return set()
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
    import blobfeatures
    return blobfeatures.features(blob, "all")


def sidecar_havoc(img: bytes, rng) -> bytes | None:
    """One round of libafl havoc via the hydra-mutator sidecar binary.

    The sidecar applies libafl's HavocScheduledMutator (bit flips, byte
    arithmetic, block insert/delete/clone, ...) and restores the exact input
    length, which a virtio-blk disk requires. Structure-blind but far broader
    than the ext2 pokes, so it complements them: the pokes aim, this one
    wanders. Returns None on any failure so callers keep the unperturbed image.
    """
    import subprocess
    import tempfile

    if not config.HYDRA_MUTATOR.exists():
        return None
    fin = fout = None
    try:
        with tempfile.NamedTemporaryFile(dir=config.WORKDIR, delete=False,
                                         suffix=".hav_in") as f:
            f.write(img)
            fin = f.name
        fout = fin + ".out"
        seed = rng.randrange(1 << 30)
        r = subprocess.run([str(config.HYDRA_MUTATOR), fin, fout, "8",
                            str(seed)], capture_output=True, timeout=30)
        if r.returncode != 0:
            return None
        out = Path(fout).read_bytes()
        return out if len(out) == len(img) else None
    except Exception:
        return None
    finally:
        for p in (fin, fout):
            if p:
                try:
                    Path(p).unlink()
                except OSError:
                    pass


class Corpus:
    """Two-dimension entries: (image bytes, syscall program) equally first-class."""

    def __init__(self, seed_prog, seed=None):
        self.entries = [{"prog": seed_prog.clone(),
                         "id": 0, "score": 0, "total_new_features": 0,
                         "rounds_since_new": 0,
                         "rounds_since_novel_finding": 0,
                         "generation": 0,
                         "hash": self._hash(seed_prog)}]
        # Unseeded by default so offline callers get variety, but the run
        # passes its seed: sampling and donor choice are part of the run's
        # decision stream, and leaving them on OS entropy made two runs with
        # the same --seed diverge from round 2 onward.
        self.rng = random.Random(seed)

    @staticmethod
    def _hash(prog):
        """Identity of a program, for dedup.

        The serialized bytes, not a structural walk: a program is a list of
        syscalls over a table of variables, and two programs that differ only
        in a variable's *value* are different programs -- that is exactly what
        an argument mutation produces. Hashing the wire form gets that right
        for free and cannot miss a distinction a hand-written walk would.
        """
        from .program import serialize
        return hash(serialize(prog))

    def sample(self):
        pool = self.entries
        weights = [1.0 / (1.0 + e.get("generation", 0) * 0.1) *
                   (1.0 + min(e.get("total_new_features", 0), 30) / 5.0) *
                   self._vitality(e)
                   for e in pool]
        return self.rng.choices(pool, weights=weights, k=1)[0]

    @staticmethod
    def _vitality(e):
        """Decay for entries that have stopped paying off.

        Three independent ways an entry goes stale, decayed separately:

        * no new coverage for N rounds -- the usual AFL ageing.
        * re-reporting a finding the run has already seen. Coverage ageing
          alone does not catch this: an entry can keep a trickle of new
          features alive forever while the same op inside it yields the same
          divergence every round, and each of those rounds costs a full QEMU
          boot to learn nothing. That is how one bad op held a third of a
          run's findings -- 15 repeats of the same chmod divergence in 14
          rounds.
        * crashing. A crash also costs a boot and, unlike a repeated errno
          finding, yields no coverage at all (the guest dies before the
          profile is dumped), so a parent that crashes is penalised harder
          and immediately rather than one round at a time. Without this the
          campaign that found the out-of-memory task spawn spent 40 s per
          round re-deriving it from the same parent.
        """
        cov_stale = e.get("rounds_since_new", 0)
        find_stale = e.get("rounds_since_novel_finding", 0)
        crashes = e.get("crashes", 0)
        return (max(0.05, 0.72 ** cov_stale)
                * max(0.02, 0.45 ** find_stale)
                * max(0.02, 0.2 ** crashes))

    def splice_donor(self):
        return self.rng.choice(self.entries) if self.entries else None

    def mark_findings(self, entry, dedups, already_seen):
        """Record what this round's parent produced, novel or not.

        Returns how many findings the run had not seen before. A parent
        that produced something new is refreshed; one that only re-reports
        known findings starts ageing on the second axis above.
        """
        novel = sum(1 for d in dedups if d not in already_seen)
        if novel:
            entry["rounds_since_novel_finding"] = 0
        else:
            entry["rounds_since_novel_finding"] = \
                entry.get("rounds_since_novel_finding", 0) + 1
        return novel

    def mark_crash(self, entry):
        """Record that this parent killed the guest.

        Separate from mark_findings because a crash is not just another
        repeated finding: the boot cost the same wall clock and returned no
        coverage profile, so the parent must fall out of rotation faster.
        """
        entry["crashes"] = entry.get("crashes", 0) + 1

    def add(self, prog, new_features, generation):
        if new_features <= 0:
            return False
        # Identity is the program alone. The image is a per-round fixture, not
        # part of what evolves, so keying on it admitted the same program
        # twice under two fixtures and made dedup depend on which disk the
        # round happened to draw.
        h = self._hash(prog)
        for e in self.entries:
            if e["hash"] == h:
                return False
        self.entries.append({"prog": prog.clone(),
                             "id": len(self.entries), "score": new_features,
                             "total_new_features": new_features,
                             "rounds_since_new": 0,
                             "rounds_since_novel_finding": 0,
                             "generation": generation, "hash": h})
        if len(self.entries) > 60:
            # 60 entries is ample for a syscall-program corpus and keeps a 3 GB
            # box clear of the OOM killer alongside the 1 GB guest.
            self.entries.sort(key=lambda e: -e.get("total_new_features", 0))
            del self.entries[45:]
        return True

    def age(self):
        for e in self.entries:
            e["rounds_since_new"] = e.get("rounds_since_new", 0) + 1


def make_image_mutator(seed_image):
    """Image-dimension mutator: syzkaller-style bit-level havoc, block splice.

    Measured: the structural pokes this function used
    to carry are decorative for coverage -- four perturbed fixtures changed
    no function the guest executes (two changed the directory listing), ten
    hand-built geometry candidates added zero functions, and coverage steps
    only where the inode cache's B-tree grows. The only image property worth spending boots on is one random
    flips already reach: a byte somewhere in the metadata region that the
    kernel parses differently. Field-level aiming adds nothing that random
    flips inside the same region do not.

    Offsets are still parsed out of the superblock -- for the *guard*, not
    for aiming: havoc below the guard would land in the boot sector and the
    superblock, where almost every flip just breaks the mount and costs a
    boot that observes nothing. The image being mutated is a corpus entry
    earlier rounds already modified, so the guard position is no longer
    guaranteed to be the seed's and is re-derived each round.

    The returned mutator also gates which images may become a parent: a
    superblock that no longer parses must not propagate, so main.py consults
    `usable()` before inheriting an entry's image. Without that gate a
    single wrecked round seeds the next generation. This gate is the fsck
    step syzkaller runs before spending a boot; the harness has no separate
    fsck pass, so parse() is what stands in for it.
    """

    def parse(data):
        """Geometry for the guard and the gate. The model reads the same
        fields to learn what the filesystem holds; separate parsers would
        mean a silent disagreement, and every divergence after it is noise.
        """
        return ext2fmt.parse(data)


    def havoc(data, rng, lo):
        # 2-3 separate regions of 2-12 bytes. The old version did 1-4 bytes
        # in one region on 55% of rounds -- roughly 1.2 bytes per mutated
        # image, shallow enough to exhaust almost immediately. Overlapping
        # regions are the point: ext2 bugs need several fields to disagree.
        for _ in range(rng.randint(2, 3)):
            start = rng.randrange(lo, max(lo + 1, len(data) - 4096))
            for _ in range(rng.randint(2, 12)):
                i = min(len(data) - 1, start + rng.randrange(4096))
                roll = rng.random()
                if roll < 0.4:
                    data[i] ^= 1 << rng.randrange(8)
                elif roll < 0.7:
                    data[i] = (data[i] + rng.choice([-1, 1, 16, -16])) & 0xFF
                else:
                    data[i] = rng.randrange(256)

    def splice(data, donor, rng, L):
        # Block-aligned region swap with another corpus image -- AFL's splice
        # operator, which the op dimension had and the image dimension did not.
        # Alignment keeps the result a structurally coherent filesystem with
        # one region replaced by another's.
        if not donor or len(donor) != len(data):
            return False
        bs = L.bs if L else 4096
        lo = L.guard if L else 0x2000
        nblk = len(data) // bs
        if nblk < 4:
            return False
        start = rng.randrange(lo // bs, nblk - 2)
        end = min(start + rng.randint(1, 8), nblk)
        a, b = start * bs, end * bs
        if bytes(data[a:b]) == bytes(donor[a:b]):
            return False
        data[a:b] = donor[a:b]
        return True

    def mutate(base, donor, rng):
        """Return mutated bytes. Always differs from `base`.

        Bit-level operators only, in the syzkaller mold: bit flips, byte
        arithmetic, block-region splice. The guard keeps every flip inside
        the region the kernel actually parses (above the group descriptors);
        `mountable()` below is the gate that keeps a wrecked parent from
        seeding the next generation, standing in for the fsck pass
        syzkaller runs before spending an execution.
        """
        data = bytearray(base)
        L = parse(data)
        if L is None:
            # Unparseable parent. Fall back to a single region of havoc so
            # the round still does *something*; main.py's usable() gate is
            # what stops this from becoming the next generation's base.
            lo = 0x2000 if len(data) > 0x4000 else 0
            havoc(data, rng, lo)
            if bytes(data) == base:
                data[min(len(data) - 1, lo)] ^= 0xFF
            return bytes(data)

        if rng.random() < 0.25:
            splice(data, donor, rng, L)
        havoc(data, rng, L.guard)
        if bytes(data) == base:
            havoc(data, rng, L.guard)
        if bytes(data) == base:
            data[L.guard] ^= 0xFF
        return bytes(data)

    def mountable(img):
        """True if the guest still has a root directory it could reach.

        A parsing superblock is not enough. Every value p_mode writes --
        0o000, 0o644, 0o777, 0o1777, 0o2755, 0o4755, 0o7777 -- carries no
        S_IFMT bits, so a single hit strips the file type off an inode. Gating
        on parse() alone let such an image become a parent anyway: in a
        measured 20-generation chain every allocated inode had lost its type
        by the end, the filesystem could no longer be mounted, and the rest of
        the chain was spent mutating an image no guest will ever read.
        """
        L = parse(img)
        if L is None:
            return False
        rec = L.inode(2)
        if rec is None or rec[1] & 0xF000 != 0x4000:
            return False
        blk = L.block_ptrs(2)
        # block_ptrs always returns 15 slots, so `bool(blk)` is always true --
        # the test is whether the root's *first* pointer is a real, in-range
        # block. Zero means the root has no data block at all.
        return bool(blk) and blk[0] > 0 and blk[0] * L.bs + L.bs <= len(img)

    mutate.usable = mountable
    return mutate

