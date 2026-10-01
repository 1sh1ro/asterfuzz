"""Executor (QEMU boot + coverage read), feedback, corpus."""
import random
import subprocess
from pathlib import Path

from . import config, ext2fmt


class Executor:
    """Writes (image, workload), boots QEMU, returns console + edge bitmap.

    Guest disks: vda = target ext2 image (mounted at /mnt),
                 vdb = workload script blob (executed by init).
    """

    def __init__(self, use_cov: bool = True):
        self.workdir = config.WORKDIR
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.use_cov = use_cov and config.COV_PLUGIN.exists()
        if self.use_cov:
            print("[af] coverage plugin:", config.COV_PLUGIN)
        elif use_cov:
            print("[af] WARNING: coverage plugin not found, running blind")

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

    def boot(self):
        con = config.CONSOLE_LOG
        if con.exists():
            con.unlink()
        shm = config.COV_SHM
        if self.use_cov and shm.exists():
            shm.unlink()
        plugin = ""
        if self.use_cov:
            plugin = (f"-plugin {config.COV_PLUGIN},"
                      f"out=/dev/shm/asterfuzz_cov,"
                      f"ranges={config.COV_RANGES},gate=0 ")
        cmd = (
            f"cd {config.ASTERINAS} && "
            f"timeout {config.BOOT_TIMEOUT_S} qemu-system-x86_64 "
            f"-drive file={config.ISO},format=raw,index=2,media=cdrom "
            f"-cpu Icelake-Server,+x2apic,+vmx -smp 1 -m 1G --no-reboot "
            f"-machine q35,kernel-irqchip=split -accel tcg "
            f"-serial file:{con} -display none "
            f"-device isa-debug-exit,iobase=0xf4,iosize=0x04 "
            f"-device virtio-blk-pci,bus=pcie.0,addr=0x6,drive=x0,serial=vfz,"
            f"disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1,"
            f"request-merging=off,backend_defaults=off,discard=off,"
            f"write-zeroes=off,event_idx=off,indirect_desc=off "
            f"-drive if=none,format=raw,id=x0,file={config.TARGET_IMAGE} "
            f"-device virtio-blk-pci,bus=pcie.0,addr=0xa,drive=x3,serial=vw2,"
            f"disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1 "
            f"-drive if=none,format=raw,id=x3,file={self.workdir}/ops.img "
            f"-bios {config.OVMF} {plugin} >/dev/null"
        )
        proc = subprocess.run(cmd, shell=True, capture_output=True)
        # `timeout` exits 124 when it had to kill QEMU. That is the
        # authoritative hang signal: wall clock alone cannot tell a killed
        # boot (dur ~= BOOT_TIMEOUT_S + teardown) from a slow-but-finished
        # one, and a grace margin wide enough to be safe also swallows the
        # real case.
        timed_out = proc.returncode == 124
        # The plugin prints its own nonzero-slot count at exit. It is the
        # independent cross-check of feedback.absorb()'s Python-side count;
        # capturing stderr silently used to throw that number away.
        for line in (proc.stderr or b"").decode(errors="replace").splitlines():
            if "cov-edge" in line or "cov-plugin" in line:
                print("    [cov]", line.strip(), flush=True)
        console = con.read_text(errors="replace") if con.exists() else ""
        edges = None
        if self.use_cov and shm.exists():
            edges = shm.read_bytes()[:config.MAP_SIZE * 8]
        return console, edges, timed_out


class Feedback:
    """Edge-map feedback: new-edge detection against the cumulative set."""

    def __init__(self):
        self.seen = set()

    def absorb(self, edges):
        if not edges:
            return 0
        new = 0
        for i in range(config.MAP_SIZE):
            off = i * 8
            if edges[off:off + 8] != bytes(8) and i not in self.seen:
                self.seen.add(i)
                new += 1
        return new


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
        self.entries = [{"image": None, "prog": seed_prog.clone(),
                         "id": 0, "score": 0, "total_new_edges": 0,
                         "rounds_since_new": 0,
                         "rounds_since_novel_finding": 0,
                         "generation": 0,
                         "hash": self._hash(seed_prog)}]
        # Unseeded by default so offline callers get variety, but the campaign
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
                   (1.0 + min(e.get("total_new_edges", 0), 30) / 5.0) *
                   self._vitality(e)
                   for e in pool]
        return self.rng.choices(pool, weights=weights, k=1)[0]

    @staticmethod
    def _vitality(e):
        """Decay for entries that have stopped paying off.

        Two independent ways an entry goes stale, decayed separately:

        * no new coverage for N rounds -- the usual AFL ageing.
        * re-reporting a finding the campaign has already seen. Edge ageing
          alone does not catch this: an entry can keep a trickle of new edges
          alive forever while the same op inside it yields the same divergence
          every round, and each of those rounds costs a full QEMU boot to
          learn nothing. That is how one bad op held a third of a campaign's
          findings -- 15 repeats of the same chmod divergence in 14 rounds.
        """
        edge_stale = e.get("rounds_since_new", 0)
        find_stale = e.get("rounds_since_novel_finding", 0)
        return max(0.05, 0.72 ** edge_stale) * max(0.02, 0.45 ** find_stale)

    def splice_donor(self):
        return self.rng.choice(self.entries) if self.entries else None

    def mark_findings(self, entry, dedups, already_seen):
        """Record what this round's parent produced, novel or not.

        Returns how many findings the campaign had not seen before. A parent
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

    def add(self, image, prog, new_edges, generation):
        if new_edges <= 0:
            return False
        # Identity is the program alone. The image is a per-round fixture, not
        # part of what evolves, so keying on it admitted the same program
        # twice under two fixtures and made dedup depend on which disk the
        # round happened to draw.
        h = self._hash(prog)
        for e in self.entries:
            if e["hash"] == h:
                return False
        self.entries.append({"image": image, "prog": prog.clone(),
                             "id": len(self.entries), "score": new_edges,
                             "total_new_edges": new_edges,
                             "rounds_since_new": 0,
                             "rounds_since_novel_finding": 0,
                             "generation": generation, "hash": h})
        if len(self.entries) > 60:
            # 60 entries is ample for a syscall-program corpus and keeps a 3 GB
            # box clear of the OOM killer alongside the 1 GB guest.
            self.entries.sort(key=lambda e: -e.get("total_new_edges", 0))
            del self.entries[45:]
        return True

    def age(self):
        for e in self.entries:
            e["rounds_since_new"] = e.get("rounds_since_new", 0) + 1


def make_image_mutator(seed_image):
    """Image-dimension mutators: ext2-aware havoc, structure pokes, block splice.

    Offsets are parsed out of the superblock instead of hardcoded. The image
    being poked is now a corpus entry that earlier rounds already modified, so
    the block size, inode size and group-descriptor position are no longer
    guaranteed to be the seed's -- and a poke that lands on the wrong field is
    worse than no poke, because it spends a round to learn nothing.

    The returned mutator also gates which images may become a parent: a
    superblock that no longer parses cannot be poked meaningfully and must
    not propagate, so main.py consults `usable()` before inheriting an entry's
    image. Without that gate a single wrecked round seeds the next generation.
    """

    def u16(b, o):
        return int.from_bytes(b[o:o + 2], "little")

    def u32(b, o):
        return int.from_bytes(b[o:o + 4], "little")

    def w16(b, o, v):
        b[o:o + 2] = (v & 0xFFFF).to_bytes(2, "little")

    def w32(b, o, v):
        b[o:o + 4] = (v & 0xFFFFFFFF).to_bytes(4, "little")

    def parse(data):
        """Geometry shared with the model, so the two cannot disagree.

        The mutator aims pokes at fields by name; the model reads the same
        fields to learn what the filesystem holds. Separate parsers mean a
        silent disagreement, and every divergence after it is noise.
        """
        return ext2fmt.parse(data)


    def pick_inode(rng, L, data, kinds):
        """Random inode of one of `kinds` (S_IFMT values), or (None, None).

        Biased toward low inode numbers on purpose. Real content lives there --
        the reserved set, the root directory, lost+found, and whatever earlier
        rounds created -- while a uniform scan over the whole table lands on a
        free inode almost every time, where a poke is invisible. Failing that,
        fall back to a free inode anyway: ext2 does not clear i_size or
        i_block on allocation, so a stale value written into a free inode is
        exactly what the next allocation will inherit.
        """
        hi = L.n_inodes_usable
        lo_hi = max(3, min(hi, 64))
        for _ in range(40):
            ino = (rng.randrange(2, lo_hi) if rng.random() < 0.75
                   else rng.randrange(2, hi))
            off = L.inode_off(ino)
            if off is not None and u16(data, off) & 0xF000 in kinds:
                return ino, off
        ino = rng.randrange(2, hi)
        off = L.inode_off(ino)
        return (ino, off) if off is not None else (None, None)

    # -- structure pokes ---------------------------------------------------
    def p_magic(data, L, rng):
        w16(data, L.sb + 0x38, rng.choice([0x0000, 0x1234, 0xFFFF, 0xEF52]))
        return True

    def p_incompat(data, L, rng):
        # s_feature_incompat. The old poke flipped a random bit here, which
        # usually either did nothing or set a bit that made the mount fail for
        # a reason unrelated to the bit we meant to test. Setting a *named*
        # unsupported feature instead is deterministic: the kernel must refuse,
        # and the refusal is the code path under test.
        for bit in (0x40, 0x4000, 0x8000, 0x10000):  # extents/crypt/verity/orphan
            w32(data, L.sb + 0x60, u32(data, L.sb + 0x60) | bit)
        return True

    def p_isize(data, L, rng):
        # i_size at length-semantics boundaries. This poke was already
        # correct, except its base and stride were hardcoded for a 4K/128B
        # filesystem; now it follows the parsed inode table.
        hit = 0
        for _ in range(rng.randint(1, 3)):
            ino, off = pick_inode(rng, L, data, (0x8000, 0x4000))
            if off is None:
                continue
            w32(data, off + 4, rng.choice(BOUNDARY_SIZES))
            hit += 1
        return hit > 0

    def p_mode(data, L, rng):
        # i_mode. The old `mode_flip` poke picked a random byte in a 4K window
        # of the inode table: i_mode is 2 of every 128 bytes, so the name was
        # doing all the work and ~98% of its hits landed on i_uid, i_atime or
        # padding. Aim at the field.
        hit = 0
        for _ in range(rng.randint(1, 2)):
            ino, off = pick_inode(rng, L, data, (0x8000, 0x4000, 0xA000))
            if off is None:
                continue
            w16(data, off, rng.choice([0o000, 0o777, 0o4755, 0o2755, 0o1777,
                                       0o7777, 0o644]))
            hit += 1
        return hit > 0

    def p_links(data, L, rng):
        # i_links_count: zero on a still-linked file, or a count no unlink
        # sequence can legitimately produce.
        hit = 0
        for _ in range(rng.randint(1, 2)):
            ino, off = pick_inode(rng, L, data, (0x8000,))
            if off is None:
                continue
            w16(data, off + 0x1A, rng.choice([0, 1, 2, 0xFFFF, 300]))
            hit += 1
        return hit > 0

    def p_dtime(data, L, rng):
        # i_dtime nonzero while the link count still claims the inode is live:
        # a file the allocator considers free but the directory still names.
        hit = 0
        for _ in range(rng.randint(1, 2)):
            ino, off = pick_inode(rng, L, data, (0x8000, 0x4000))
            if off is None:
                continue
            w32(data, off + 0x14, rng.randrange(1, 2 ** 31))
            hit += 1
        return hit > 0

    def p_blockptr(data, L, rng):
        # i_block[] redirection: point a live file's direct block at metadata
        # (superblock, GDT, bitmaps, inode table) or at one of its own
        # siblings. This is how an image reaches a state where two paths
        # alias one block -- exactly what ext2's allocator cannot represent
        # and what L3 integrity is best at catching. Random bytes essentially
        # never land here.
        #
        # The slot to overwrite comes from the pointers that actually hold a
        # block number, never from the inode's i_size. Deriving it from i_size
        # made this operator dead code: the only regular file on a fresh mke2fs
        # image reports 4 MB, so every candidate inode was rejected by the
        # "too big" guard and the poke fired 0 times in 400 measured attempts.
        # A size that disagrees with the block pointers is exactly the state
        # worth generating, so i_size has no business gating it.
        hit = 0
        for _ in range(rng.randint(1, 2)):
            ino, off = pick_inode(rng, L, data, (0x8000, 0x4000))
            if off is None:
                continue
            live = [k for k in range(ext2fmt.I_BLOCKS)
                    if u32(data, off + 0x28 + k * 4)]
            k = rng.choice(live) if live else 0
            cur = u32(data, off + 0x28 + k * 4)
            sibs = [u32(data, off + 0x28 + j * 4)
                    for j in range(ext2fmt.I_BLOCKS)
                    if u32(data, off + 0x28 + j * 4) not in (0, cur)]
            if sibs and rng.random() < 0.4:
                # Alias a sibling: two paths backed by one block.
                tgt = rng.choice(sibs)
            else:
                grp = L.groups[0]
                tgt = rng.choice([0, 1, grp["bb"], grp["ib"], grp["it"],
                                  grp["it"] + 1, grp["it"] + 2])
            w32(data, off + 0x28 + k * 4, tgt)
            hit += 1
        return hit > 0

    def dir_entries(data, L, ino):
        """Walk a directory inode's first data block.

        Returns (block_offset, [(entry_offset, inode, name), ...]) or None.
        The walk self-validates: every rec_len must be 4-aligned, stay inside
        the block, and land exactly on the end. A block that fails the check
        is not a directory we understand, and the poke declines rather than
        writing a field offset it guessed.
        """
        off = L.inode_off(ino)
        if off is None or u16(data, off) & 0xF000 != 0x4000:
            return None
        blk = u32(data, off + 0x28)
        size = u32(data, off + 4)
        if not blk or blk * L.bs + L.bs > len(data):
            return None
        base = blk * L.bs
        end = min(size, L.bs)
        out, cur = [], 0
        while cur + 8 <= end:
            rec = u16(data, base + cur + 4)
            nlen = data[base + cur + 6]
            if rec < 12 or rec & 3 or cur + rec > end or 8 + nlen > rec:
                return None
            inum = u32(data, base + cur)
            if inum and nlen:
                out.append((cur, inum,
                            bytes(data[base + cur + 8:base + cur + 8 + nlen])))
            cur += rec
        return (base, out) if cur == end and out else None

    def p_dentry(data, L, rng):
        # Cross a directory entry to a different inode: the name says one
        # thing, the inode number says another. Produces a dentry->inode
        # mismatch, i.e. the same file reachable under two names or a name
        # resolving to the reserved bad-blocks inode.
        found = dir_entries(data, L, 2)
        if not found or len(found[1]) < 2:
            return False
        base, ents = found
        for _ in range(4):
            cur, inum, _name = rng.choice(ents)
            tgt = rng.choice([1, 7, 11, rng.randrange(1, max(2, L.n_inodes_usable))])
            if tgt == inum:
                continue
            w32(data, base + cur, tgt)
            return True
        return False

    # -- byte level --------------------------------------------------------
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

    # Weighted toward the pokes that reach states random bytes cannot.
    POKES = [p_dentry, p_dentry, p_blockptr, p_blockptr, p_isize, p_isize,
             p_mode, p_mode, p_links, p_dtime, p_incompat, p_magic]

    def mutate(base, donor, rng):
        """Return mutated bytes. Always differs from `base`."""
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
        roll = rng.random()
        if roll < 0.70:
            POKES[rng.randrange(len(POKES))](data, L, rng)
        if roll >= 0.20:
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


BOUNDARY_SIZES = [0, 1, 511, 512, 4095, 4096, 65535, 65536, 1048576]

