"""asterfuzz: two-dimension fuzzer with coverage-guided feedback.

Dimension A: ext2 disk image bytes (struct pokes + havoc).
Dimension B: syscall programs -- a mountable image plus a sequence of raw
    syscalls issued against it, in the shape Hydra fuzzes Asterinas. A
    program is a parsed list of calls with named arguments, not a byte blob,
    so it can be edited structurally: calls added, deleted, split, reordered,
    spliced from another corpus entry, or have one argument redrawn.
Feedback:    minicov coverage features -> novelty-driven corpus admission.
Oracles:     five layers -- L1 crash, L2 errno matrix, L3 persistence and
             privilege invariants, L4 disk-resource leak, L5 crash
             consistency. See docs/ORACLE.md.

The two dimensions are equally first-class and the round boots exactly one
pair: the program runs against the image it was paired with, and the oracle
judges what the kernel actually did with each call.
"""
import argparse
import json
import os
import random
import shutil
import subprocess
import time
from pathlib import Path

from . import config, generator as gen_mod, model, oracle
from . import fuzzer as fuzzer_mod
from .fuzzer import Executor, Feedback, Corpus, make_image_mutator
from .program import serialize, FO_FILE, FO_DIR, FO_SYMLINK, FO_FIFO

# Share of rounds that run on the pristine seed, i.e. the share whose errno
# matrix is judged against the symbolic model. The rest draw a perturbed
# fixture, which exercises mount robustness and L3 persistence but cannot be
# judged by L2. 0.35 here starved L2 to ~1 round in 14 and the chmod/chown
# bug went unseen for a whole run.
IMAGE_PRISTINE_P = 0.75
# Within a dirty round, the chance of one more perturbation on top of the
# fixture, so the fixture set does not bound the reachable states.
IMAGE_PERTURB_P = 0.5
# Chance a round splices in a run of syscalls from another corpus entry.
SPLICE_P = 0.25

INIT_SH = r'''#!/bin/busybox sh
export PATH=/bin:/sbin
/bin/busybox mkdir -p /proc /sys /dev /mnt /tmp
/bin/busybox mount -t proc none /proc
/bin/busybox mount -t sysfs none /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev
echo "[X0] up"
# The filesystem under test is named on the kernel command line (AFASTYPE=),
# default ext2: an exFAT round boots the same ISO with AFASTYPE=exfat and the
# same sysexec vocabulary. Everything downstream of the mount speaks paths
# and bytes, so it is type-agnostic by construction.
AFASTYPE=ext2
for kv in $(/bin/busybox cat /proc/cmdline); do
  case "$kv" in AFASTYPE=*) AFASTYPE=${kv#AFASTYPE=};; esac
done
echo "[X0] AFASTYPE=$AFASTYPE"
if /bin/busybox mount -t "$AFASTYPE" /dev/vda /mnt; then echo "[X1] MOUNT_OK"; else
  echo "[X1] MOUNT_FAIL"; /bin/busybox poweroff -f; fi
# The kernel's own view of the filesystem BEFORE the program runs. This is the
# reference the model-free preservation check compares against: what the
# parser believes and what the kernel actually mounted can disagree on a
# perturbed fixture, and only the kernel's view is ground truth.
echo "[LS0_START]"
/bin/busybox ls -laR /mnt
echo "[LS0_END]"
# The contents of every regular file BEFORE the program runs. This is the
# read-back half of L3: the tree listing above can only say a file exists and
# how long it is, so a write that landed in the wrong block -- or a byte
# flipped by a mutator after the last sync -- reads as "persisted fine".
# md5sum over find(1) rather than ls parsing, so a name with a space in it
# still lands in the table keyed by the same path the listing uses.
echo "[CT0_START]"
/bin/busybox find /mnt -type f -exec /bin/busybox md5sum {} \;
echo "[CT0_END]"
# The workload is a syscall program, not a shell script: it is read off vdb
# and issued as raw syscalls by sysexec. The old relay wrote vdb out as
# /tmp/w.sh and ran it with `sh`, which meant the sequence under test was
# whatever a shell decided to parse out of the bytes, not the bytes.
# A length of 0 means "to end of file": the wire format is self-delimiting.
/bin/busybox dd if=/dev/vdb of=/tmp/prog.bin bs=512 count=128 2>/dev/null
#
# cd /mnt before running, and this is load-bearing rather than cosmetic. Every
# path in a program is relative to the mount point -- that is the vocabulary
# the generator builds from, the image parser keys on, and parse_ls reports
# against -- but sysexec started from / would resolve "d1/sub/deep" against
# the initramfs root, where nothing exists. Every open in the sequence then
# came back ENOENT, the model predicted success, and the oracle reported the
# difference as a kernel divergence on every single round.
cd /mnt
/bin/sysexec 0
cd /
/bin/busybox sync
/bin/busybox umount /mnt
if /bin/busybox mount -t "$AFASTYPE" /dev/vda /mnt; then
  echo "[LS_START]"
  /bin/busybox ls -laR /mnt
  echo "[LS_END]"
  echo "[CT_START]"
  /bin/busybox find /mnt -type f -exec /bin/busybox md5sum {} ';'
  echo "[CT_END]"
  /bin/busybox umount /mnt
fi
echo "[FDONE]"
/bin/busybox poweroff -f
/bin/busybox sleep 300
'''


def build_sysexec() -> Path:
    """Compile the guest executor and refuse to continue without it.

    A failed build leaves the previous binary in place, and booting that
    reports the *old* behaviour inside a test that looks like it ran the new
    source. That is precisely how a stale fix reads as a fix that did not
    work, so this returns None rather than shipping a stale binary.

    The source is the one in this package; it is copied into the workdir
    because the compile happens there and a fresh box has no copy of it.
    """
    src = config.WORKDIR / "sysexec.c"
    packaged = Path(__file__).resolve().parent / "sysexec.c"
    if not src.exists() and packaged.exists():
        shutil.copyfile(packaged, src)
    if not src.exists():
        print(f"[af] ERROR: {src} missing and {packaged} is not in the "
              f"package; the guest executor has to be compiled from source")
        return None
    out = config.WORKDIR / "sysexec"
    r = subprocess.run(
        f"rm -f {out} && cd {config.WORKDIR} && "
        f"gcc -O2 -static -Wall -Wextra -o sysexec sysexec.c",
        shell=True, capture_output=True)
    if r.returncode != 0 or not out.exists():
        print("[af] ERROR: sysexec build failed:\n"
              + r.stderr.decode(errors="replace")[:2000])
        return None
    return out


def build_guest_iso(sysexec: Path):
    workdir = str(config.WORKDIR)
    rootfs = Path(workdir) / "rootfs"
    subprocess.run(f"rm -rf {rootfs} && mkdir -p {rootfs}/bin", shell=True,
                   check=True)
    subprocess.run(f"cp /bin/busybox {rootfs}/bin/", shell=True, check=True)
    subprocess.run(f"cp {sysexec} {rootfs}/bin/", shell=True, check=True)
    (rootfs / "init").write_text(INIT_SH)
    os.chmod(rootfs / "init", 0o755)
    subprocess.run(f"cd {rootfs} && find . | cpio -H newc -o 2>/dev/null | "
                   f"gzip -9 > {workdir}/initramfs.cpio.gz", shell=True, check=True)
    iso_root = Path(workdir) / "iso_root"
    subprocess.run(f"rm -rf {iso_root} && mkdir -p {iso_root}/boot && "
                   f"cp -r {config.KERNEL_ELF_ISO.parent}/. {iso_root}/boot/",
                   shell=True, check=True)
    subprocess.run(f"cp {workdir}/initramfs.cpio.gz {iso_root}/boot/initramfs.cpio.gz",
                   shell=True, check=True)
    # AFASTYPE on the kernel command line picks the filesystem under test
    # (default ext2). Written into grub.cfg here rather than patched per run:
    # one ISO per type, no in-place edits of a built image.
    fstype = os.environ.get("AFASTYPE", "ext2")
    cfg = (iso_root / "boot/grub/grub.cfg")
    if cfg.exists():
        t = cfg.read_text()
        if "AFASTYPE=" not in t:
            t = t.replace("loglevel=", f"AFASTYPE={fstype} loglevel=", 1)
            cfg.write_text(t)
    subprocess.run(f"cd {workdir} && grub-mkrescue -o {config.ISO} iso_root "
                   f">/dev/null 2>&1", shell=True, check=True)
    print("[af] guest ISO built")


# The tree the pristine fixture holds. A bare mke2fs image carries nothing but
# `lost+found`, and a generator whose entire path vocabulary is one directory
# spends its budget re-opening the same entry: the seed's job is to give the
# syscall sequence somewhere to go, the way Hydra's seeds are a populated
# filesystem rather than an empty one. This is deliberately ordinary -- nested
# directories, a few files of differing length, a symlink, a fifo -- because
# the interesting calls (rename across directories, unlink of a deep name,
# chmod of something the caller does not own) need those shapes to exist.
SEED_TREE = {
    "d1": None,
    "d1/x": b"x" * 64,
    "d1/sub": None,
    "d1/sub/deep": b"deep" * 200,
    "d1/empty": None,
    "f1": b"hello asterinas\n",
    "f2": b"",
    "top": b"t" * 4096,
}


def make_seed(seed_path: Path) -> bytes:
    """The pristine fixture, rebuilt if it is too empty to be worth using.

    Built with `mke2fs -d`, which populates the filesystem from a staging
    directory without mounting anything, so no loop device and no root. The
    emptiness check matters: an 8 MB image that parses fine and holds one
    directory is a perfectly good ext2 image and a useless seed, and nothing
    downstream complains about it -- the run just runs, finds almost no
    new coverage, and reports a quiet week.
    """
    if seed_path.exists() and seed_path.stat().st_size >= 1024:
        if len(image_paths(seed_path.read_bytes())) > 2:
            return seed_path.read_bytes()
        print("[af] seed image holds nothing but lost+found; repopulating")
    seed_path.parent.mkdir(parents=True, exist_ok=True)
    stage = config.WORKDIR / "seedtree"
    subprocess.run(f"rm -rf {stage}", shell=True, check=True)
    for rel, content in SEED_TREE.items():
        d = stage / rel
        if content is None:
            d.mkdir(parents=True, exist_ok=True)
            continue
        d.parent.mkdir(parents=True, exist_ok=True)
        d.write_bytes(content)
    # A symlink and a fifo need the staging tree to be built with mknod, not
    # just written; both are shapes Hydra's seeds carry and both take different
    # code paths in every *at syscall that names them.
    subprocess.run(f"ln -sf ../f1 {stage}/d1/link", shell=True, check=True)
    subprocess.run(f"mkfifo {stage}/d1/pipe", shell=True, check=True)
    # mke2fs will not size a file it is asked to create ("no size was
    # specified"), so the fixture is laid down as a zero-filled file first and
    # formatted in place with -F. Written to a temporary name and moved into
    # place only on success: a failed mke2fs that truncates the fixture first
    # leaves a truncated image that still parses as ext2 and still mounts, as
    # an empty filesystem.
    tmp = seed_path.with_suffix(".new")
    subprocess.run(f"rm -f {tmp}", shell=True, check=True)
    tmp.write_bytes(bytes(8 * 1024 * 1024))
    r = subprocess.run(
        f"mke2fs -q -F -b 4096 -I 128 -d {stage} {tmp} 2>&1",
        shell=True, capture_output=True)
    if r.returncode != 0 or not tmp.exists():
        print("[af] ERROR: mke2fs failed:\n"
              + r.stdout.decode(errors="replace")[:1500]
              + r.stderr.decode(errors="replace")[:1500])
        raise SystemExit(1)
    tmp.replace(seed_path)
    print("[af] mkfs.ext2 seed created with "
          f"{len(image_paths(seed_path.read_bytes())) - 1} name(s)")
    return seed_path.read_bytes()


def build_fixtures(seed_image, image_mut, n=6, base_seed=1013, n_from_corpus=2):
    """A small, fixed set of starting filesystems.

    Fixture perturbation, not evolution. The image is an *input* the run
    samples, not a lineage that accumulates: inheriting the previous round's
    post-boot image made this dimension re-mutate the guest's own output and
    hand a damaged filesystem to the symbolic model. A fixed set keeps runs
    comparable and keeps every perturbed round reproducible from its fixture
    id alone.

    Index 0 is always the pristine seed, because a round on it is the only
    kind whose errno matrix means anything.
    """
    out = [seed_image]
    r = random.Random(base_seed)
    tries = 0
    while len(out) < n + 1 and tries < n * 6:
        tries += 1
        img = image_mut(seed_image, seed_image, r)
        if image_mut.usable(img):
            out.append(img)
    if config.HYDRA_CORPUS.is_dir():
        cands = sorted(config.HYDRA_CORPUS.glob("*.img.gz"))
        r.shuffle(cands)
        for p in cands:
            if len(out) >= n + 1 + n_from_corpus:
                break
            try:
                import gzip
                img = gzip.decompress(p.read_bytes())
            except Exception:
                continue
            if image_mut.usable(img):
                out.append(img)
    return out


def image_kinds(img_data: bytes) -> dict:
    """What the image holds: path -> FileObject type.

    Read from the same ext2 parse the model uses, so the generator's belief
    about the fixture and the model's belief cannot drift apart. A generator
    that thinks a directory is a file sends every op naming it into ENOTDIR
    and calls that a finding.
    """
    tree = model.tree_from_image(img_data)
    if not tree:
        return {}
    tmap = {"dir": FO_DIR, "symlink": FO_SYMLINK, "file": FO_FILE,
            "fifo": FO_FIFO}
    return {path: tmap.get(n["type"], FO_FILE)
            for path, n in tree.nodes.items() if path}


def image_paths(img_data: bytes) -> list[str]:
    return sorted(image_kinds(img_data))


def print_oracle_registry():
    """What the run will dispatch to, before any boot: name, layer, gate."""
    from . import base
    rows = base.REGISTRY
    width = max(len(o.name) for o in rows)
    print(f"[af] {len(rows)} oracles registered:", flush=True)
    for o in rows:
        first = (o.__doc__ or "").strip().splitlines()[0] if o.__doc__ else ""
        print(f"[af]   {o.name:<{width}}  {o.layer:<2}  "
              f"gate: {o.gate:<44} {first}", flush=True)


def print_oracle_summary(totals, rounds):
    """Per-oracle scoreboard for the run: enabled/applied and what it found.

    `applied` is the honest number: an oracle whose gate did not hold on a
    round did not read that round's evidence, and a run report that only
    counts findings makes a check that never ran look like a check that
    passed.
    """
    if not totals or not rounds:
        return
    width = max(len(n) for n in totals)
    print(f"[af] oracle status over {rounds} judged round(s):", flush=True)
    for name in sorted(totals, key=lambda n: (totals[n]["layer"], n)):
        row = totals[name]
        print(f"[af]   {name:<{width}}  {row['layer']:<2}  "
              f"applied {row['applied']:>3}/{rounds:<3} "
              f"findings {row['findings']:>3}  gate: {row['gate']}",
              flush=True)


def main():
    ap = argparse.ArgumentParser(prog="asterfuzz")
    ap.add_argument("cmd", choices=["run", "show", "oracles"])
    ap.add_argument("-n", type=int, default=10)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--poc", choices=["none"], default="none")
    ap.add_argument("--ops", type=int, default=None,
                    help="syscalls per fresh program (default: 4..24)")
    ap.add_argument("--no-cov", action="store_true",
                    help="run blind: skip the minicov dump even if "
                         "ASTERFUZZ_MINICOV is set")
    ap.add_argument("--oracle-trace", action="store_true",
                    help="per round, print which oracles were enabled and "
                         "which were gated")
    args = ap.parse_args()

    if args.cmd == "oracles":
        print_oracle_registry()
        return

    workdir = str(config.WORKDIR)
    Path(workdir).mkdir(parents=True, exist_ok=True)
    use_cov = not args.no_cov
    rng = random.Random(args.seed)

    seed_path = config.SEED_IMAGE
    seed_image = make_seed(seed_path)
    image_mut = make_image_mutator(seed_image)
    fixtures = build_fixtures(seed_image, image_mut)
    base_kinds = image_kinds(seed_image)
    base_paths = sorted(base_kinds)
    print(f"[af] fixtures: {len(fixtures)} (index 0 = pristine seed), "
          f"image holds {len(base_paths) - 1} name(s): "
          f"{sum(1 for k in base_kinds.values() if k == FO_DIR)} dir, "
          f"{sum(1 for k in base_kinds.values() if k == FO_FILE)} file, "
          f"{sum(1 for k in base_kinds.values() if k == FO_SYMLINK)} symlink",
          flush=True)

    g = gen_mod.Generator(rng, base_paths=base_paths, base_kinds=base_kinds)
    seed_prog = g.generate(n_ops=args.ops)
    print(seed_prog.show(), flush=True)

    if args.cmd == "show":
        return

    # Building the guest ISO needs the kernel tree (the ELF is staged from
    # target/osdk/iso_root). A box that only fuzzes has no tree and ships a
    # prebuilt ISO instead: ASTERFUZZ_SKIP_BUILD=1 uses it as-is, and refuses
    # to start when it is not there rather than booting nothing.
    if os.environ.get("ASTERFUZZ_SKIP_BUILD") == "1":
        if not config.ISO.exists():
            print(f"[af] ERROR: ASTERFUZZ_SKIP_BUILD=1 but {config.ISO} is missing")
            raise SystemExit(1)
        print(f"[af] using the prebuilt ISO: {config.ISO}", flush=True)
    else:
        sysexec = build_sysexec()
        if sysexec is None:
            raise SystemExit(1)
        build_guest_iso(sysexec)
    ex = Executor(use_cov=use_cov)
    feedback = Feedback()
    corpus = Corpus(seed_prog, seed=args.seed)

    qdir = config.WORKDIR / "queue"
    subprocess.run(f"rm -rf {qdir} && mkdir -p {qdir}", shell=True, check=True)
    curve_csv = config.WORKDIR / "cov_curve.csv"
    curve_csv.write_text("round,new_feats,cov_total,queue_size,findings,"
                         "matrix_div,integrity,dur_s,hung,fixture,image_dirty,"
                         "l2_skipped,n_syscalls,ops_run,labels,verdict,"
                         "oracles\n")

    print(f"[af] start n={args.n} cov={'minicov' if use_cov and config.MINICOV else 'blind'} "
          f"accel={config.ACCEL} seed={args.seed} "
          f"seed_ops={len(seed_prog.syscalls)}", flush=True)
    total_findings = 0
    unique_dedups = set()
    oracle_totals: dict = {}
    oracle_rounds = 0
    booted = set()
    duplicates = 0
    launch_fails = 0

    for it in range(1, args.n + 1):
        entry = corpus.sample()
        prog = entry["prog"].clone()

        # The image is a FIXTURE, not a lineage. It used to be inherited from
        # the corpus parent, which meant the "image dimension" spent its whole
        # budget re-mutating the guest's own output, and it fed a damaged
        # filesystem into the symbolic model that L2 judges against.
        if rng.random() < IMAGE_PRISTINE_P:
            fx = 0
            img_data = bytearray(seed_image)
        else:
            fx = rng.randrange(1, len(fixtures))
            img_data = bytearray(fixtures[fx])
            if rng.random() < IMAGE_PERTURB_P:
                if (config.HYDRA_MUTATOR.exists()
                        and rng.random() < config.SIDECAR_P):
                    cand = fuzzer_mod.sidecar_havoc(bytes(img_data), rng)
                else:
                    cand = image_mut(bytes(img_data), bytes(img_data), rng)
                # A perturbation that cannot be mounted teaches nothing and
                # costs a boot, so the fixture stands in for it.
                if cand is not None and image_mut.usable(cand):
                    img_data = bytearray(cand)
        image_dirty = fx != 0

        # Any name the program invented during an earlier round is not in this
        # image: the fixture was reset, the program was not. Dropping those
        # names keeps the generator's belief about the tree equal to the
        # model's, which is the whole basis of the L2 judgement.
        for fo in list(prog.file_objects):
            if fo.origin != "image":
                prog.file_objects.remove(fo)
        prog.active_fds = [f for f in prog.active_fds
                           if f[1] in set(base_paths)]

        base_tree = model.tree_from_image(bytes(img_data))
        labels = []
        if it > 1:
            labels += g.mutate(prog)
            if rng.random() < SPLICE_P:
                donor = corpus.splice_donor()
                if donor is not None and donor["prog"] is not prog:
                    labels.append(g.splice(prog, donor["prog"]))

        # A program already booted this run costs a full boot and teaches
        # nothing: the run is deterministic, so the verdict and the profile
        # are the same ones already in hand. The engine has had this guard
        # (`keys.insert(inp.key())`) since the first version; the Python
        # driver did not, and mutation re-derives duplicates often enough to
        # matter at 10 s a boot.
        prog_key = Corpus._hash(prog)
        if prog_key in booted:
            duplicates += 1
            continue

        ex.write_image(bytes(img_data))
        ex.write_workload(serialize(prog))

        t0 = time.time()
        console, blob, timed_out, launched = ex.boot()
        dur = time.time() - t0
        if not launched:
            # The guest never ran. A boot that produced no console output
            # cannot be judged, and judging it reports every path in the
            # image as missing -- in the HPCCUBE campaign a locked disk.img
            # became dozens of L3 findings per round. The program is not
            # marked as booted, so a later round may retry it.
            launch_fails += 1
            print(f"[af] LAUNCH_FAIL round {it} ({dur:.2f}s); not judged",
                  flush=True)
            if launch_fails >= 3:
                raise SystemExit(
                    "[af] FATAL: three consecutive boots produced no console "
                    "output; the harness is broken, not the kernel")
            continue
        launch_fails = 0
        booted.add(prog_key)

        replay = model.replay(prog, base=base_tree)
        verdict = oracle.check(console, prog, replay,
                               strict_image=not image_dirty,
                               dur=dur, timeout_s=config.BOOT_TIMEOUT_S,
                               timed_out=timed_out,
                               base_image=bytes(img_data),
                               post_image=config.TARGET_IMAGE.read_bytes())

        # Per-oracle status: a check whose gate did not hold did not read this
        # round, and a report that only lists findings cannot tell that apart
        # from a check that looked and found nothing.
        oracle_rounds += 1
        for st in verdict.get("oracles", []):
            row = oracle_totals.setdefault(st["name"], {
                "layer": st["layer"], "gate": st["gate"],
                "applied": 0, "findings": 0})
            row["applied"] += 1 if st["applied"] else 0
            row["findings"] += st["findings"]
        oracle_on = sum(1 for st in verdict.get("oracles", []) if st["applied"])
        oracle_all = len(verdict.get("oracles", []))
        if args.oracle_trace:
            on = [s["name"] for s in verdict.get("oracles", []) if s["applied"]]
            off = [s["name"] for s in verdict.get("oracles", [])
                   if not s["applied"]]
            print(f"[af]   oracles {oracle_on}/{oracle_all} applied: "
                  + (", ".join(on) or "-")
                  + (f"; gated: {', '.join(off)}" if off else ""), flush=True)

        new_feats = feedback.absorb(blob)

        # A crash's evidence is the console and the pair it ran on, and both
        # are otherwise overwritten by the next round: the boot that panicked
        # leaves WORKDIR/console.log, which round N+1 truncates. Keep them the
        # moment the verdict says the guest died, so the panic site can be read
        # afterwards without re-running the campaign and hoping the same
        # mutation comes out (the run is deterministic under a fixed seed, but
        # a stored artifact beats a re-run as evidence).
        crash_findings = [f for f in verdict["findings"]
                          if f["kind"] in ("crash", "hang")]
        if crash_findings:
            cdir = config.WORKDIR / "crashes"
            cdir.mkdir(exist_ok=True)
            # One line per crash, always: the log is how a campaign answers
            # "how many times, from which parent, at what cost" without
            # re-reading consoles. The first occurrence of a signature also
            # keeps the artifacts; later ones would be 8 MB apiece of the same
            # thing, and the first is the reproducer.
            entry["crashes_seen"] = entry.get("crashes_seen", 0) + 1
            for f in crash_findings:
                first = f["dedup"] not in unique_dedups
                with (cdir / "crashes.jsonl").open("a") as cf:
                    cf.write(json.dumps({
                        "round": it,
                        "signature": f["dedup"],
                        "detail": f["detail"],
                        "parent": entry["id"],
                        "parent_generation": entry.get("generation", 0),
                        "parent_crashes": entry.get("crashes", 0),
                        "fixture": fx,
                        "image_dirty": image_dirty,
                        "ops": len(prog.syscalls),
                        "dur": round(dur, 1),
                        "timed_out": timed_out,
                        "artifacts": first,
                    }) + "\n")
                if first:
                    stem_c = "first_" + f["dedup"].replace("/", "_").replace(":", "-")[:60]
                    (cdir / f"{stem_c}.console").write_text(console)
                    (cdir / f"{stem_c}.prog").write_bytes(serialize(prog))
                    (cdir / f"{stem_c}.txt").write_text(prog.show())
                    (cdir / f"{stem_c}.img").write_bytes(bytes(img_data))
                    (cdir / f"{stem_c}.json").write_text(json.dumps(
                        verdict["findings"], indent=2))
            # The parent that killed the guest leaves rotation faster than one
            # that merely repeats a finding: same boot cost, no coverage back.
            corpus.mark_crash(entry)

        # A parent that only re-reports findings the run already has has
        # stopped paying for a boot, even if it trickles new features.
        corpus.mark_findings(entry, [f["dedup"] for f in verdict["findings"]],
                             unique_dedups)

        if new_feats > 0:
            entry["rounds_since_new"] = 0
            added = corpus.add(prog, new_feats, it)

            if added or it == 1:
                qid = len(corpus.entries) - 1
                stem = f"id_{qid:04d}_r{it:03d}_feats{new_feats}"
                (qdir / f"{stem}.prog").write_bytes(serialize(prog))
                (qdir / f"{stem}.txt").write_text(prog.show())
                # Keep the image next to the program it was paired with.
                # Without it a queue entry is unreproducible: the syscalls
                # alone do not say what the filesystem looked like going in.
                if image_dirty:
                    (qdir / f"{stem}.img").write_bytes(bytes(img_data))
                (qdir / f"{stem}_meta.json").write_text(json.dumps({
                    "id": qid, "round": it, "new_features": new_feats,
                    "cov_total": len(feedback.seen),
                    "fixture": fx, "image_dirty": image_dirty,
                    "l2_skipped": verdict["l2_skipped"],
                    "l2_desynced_at": verdict["l2_desynced_at"],
                    "n_syscalls": len(prog.syscalls),
                    "ops_executed": verdict["ops_executed"],
                    "labels": labels,
                    "findings": verdict["findings"],
                }, indent=2))

        corpus.age()
        kinds = "/".join(sorted({f["kind"] for f in verdict["findings"]})) or "pass"
        total_findings += len(verdict["findings"])
        for f in verdict["findings"]:
            unique_dedups.add(f["dedup"])
        with curve_csv.open("a") as cf:
            cf.write(f"{it},{new_feats},{len(feedback.seen)},{len(corpus.entries)},"
                     f"{len(verdict['findings'])},{verdict['matrix_divergences']},"
                     f"{verdict['integrity_mismatches']},{dur:.2f},"
                     f"{int(verdict['hung'])},{fx},{int(image_dirty)},"
                     f"{int(verdict['l2_skipped'])},{len(prog.syscalls)},"
                     f"{verdict['ops_executed']},"
                     f"{'|'.join(labels)},{kinds},{oracle_on}/{oracle_all}\n")
        print(f"[{it:03d}] {kinds:16s} new_feats={new_feats:5d} "
              f"cov_total={len(feedback.seen):4d} queue={len(corpus.entries):2d} "
              f"dur={dur:.1f}s ops={verdict['ops_executed']}/{len(prog.syscalls)} "
              f"matrix={verdict['matrix_divergences']} "
              f"integrity={verdict['integrity_mismatches']} fx={fx}"
              f"{'  HUNG' if verdict['hung'] else ''}", flush=True)

        for f in verdict["findings"][:4]:
            print(f"      -> [{f['layer']}] {f['detail'][:110]}", flush=True)

    print(f"[af] done. findings={total_findings} unique_bugs={len(unique_dedups)} "
          f"cov={len(feedback.seen)} queue={len(corpus.entries)} "
          f"boots={len(booted)} dup_skipped={duplicates}", flush=True)
    print_oracle_summary(oracle_totals, oracle_rounds)


if __name__ == "__main__":
    main()
