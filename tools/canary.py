"""Replay the canary and decide, per finding, whether it is news.

The verdict is three-way on purpose.  A binary pass/fail cannot tell these
apart, and they call for opposite responses:

    new       (red)    the kernel changed behaviour in a way nobody recorded
    known     (green)  the recorded divergence is still there, unchanged
    vanished  (yellow) a recorded divergence stopped happening

`vanished` is the one a two-state oracle throws away, and it is the most
informative: a bug that went away is either a fix (close the issue, retire the
baseline entry) or a regression in the *model* (the canary stopped judging
something it used to).  Reporting it as green would call both "fine".

Everything here is deliberately not the fuzzer.  No mutation, no corpus, no
randomness -- a fixed 35-case set replayed byte-for-byte, so the only variable
is the kernel under test.
"""

import argparse
import concurrent.futures as futures
from contextlib import contextmanager
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from oracle.checks.l1_crash import parse_panic, panic_kind  # noqa: E402

# What the guest prints for each syscall it issued:
#   [SX 7] openat r=3 e=0
SX_RE = re.compile(r"\[SX\s+(\d+)\]\s+(\w+)\s+r=(-?\d+)\s+e=(-?\d+)")

# ...but the file:line is *not* stable either, and this repository has the
# receipts. The baseline used to key every GPT panic on a line number
# (partition.rs:214/223/224/228); upstream then moved parse_gpt down by a few
# lines without fixing a single one of the three bugs, and the signature string
# changed for a kernel that was exactly as broken as before. A canary that
# reports that as one new finding plus one vanished one is worse than useless
# -- it trains people to ignore both colours.
#
# So a panic is identified by *what went wrong*, which is a property of the bug
# rather than of the file it currently lives on. The line number is still
# recorded, in the report, because that is what a human needs in order to look --
# but it is not the identity.
#
# The classification itself lives in the oracle, so the fuzzer's dedup key and
# the canary's baseline key cannot drift apart: one tool filing a panic under
# a different name than the other would make a new bug look like a known one.

EXIT_OK = 33            # (ExitCode::Success 0x10 << 1) | 1
EXIT_PANIC = 65         # (ExitCode::Failure 0x20 << 1) | 1

DEFAULT_ISO = "/home/ubuntu/asterfuzz/asterfuzz.iso"
DEFAULT_OVMF = "/root/ovmf/release/OVMF.fd"
DEFAULT_SEED = "/home/ubuntu/asterfuzz/seed_ext2_v2.img"


# --------------------------------------------------------------------------
# what counts as a finding
# --------------------------------------------------------------------------

def l1_findings(console, rc, timed_out):
    """Crash- and hang-class findings, as stable signature strings."""
    out = []
    if timed_out:
        out.append("L1:hang")
    panic = parse_panic(console)
    if panic:
        kind = panic_kind(panic.message)
        if panic.location:
            path, _ = panic.location
            out.append(f"L1:panic:{os.path.basename(path)}:{kind}")
        else:
            out.append(f"L1:panic:{kind}")
    if rc not in (EXIT_OK, EXIT_PANIC) and not out:
        # Neither a clean exit nor a panic we recognised: a triple fault, a
        # reboot loop cut short, a QEMU that refused to start.  Worth its own
        # signature rather than being folded into "hang".
        out.append("L1:exit:%d" % rc)
    return out


def l2_findings(console, expects, enabled, notes=()):
    """Errno divergences, as `name:actual:expected`.

    The order is the one the run's own reports use, so a signature in a
    GitHub issue and a signature in the baseline are the same string.
    """
    seen = {}
    for m in SX_RE.finditer(console):
        i = int(m.group(1))
        if not (0 <= i < len(expects)) or not enabled[i]:
            continue
        actual, want = int(m.group(4)), expects[i]
        if actual != want:
            seen.setdefault("%s:%d:%d" % (m.group(2), actual, want), i)
    return sorted(seen)


def unmodelled(notes=()):
    return sorted({n for n in notes if "no model" in n})


# --------------------------------------------------------------------------
# one boot
# --------------------------------------------------------------------------

def qemu_cmd(iso, ovmf, work, timeout_s, accel="tcg"):
    return (
        "qemu-system-x86_64 "
        "-drive file=%s,format=raw,index=2,media=cdrom "
        "-cpu Icelake-Server,+x2apic,+vmx -smp 1 -m 1G --no-reboot "
        "-machine q35,kernel-irqchip=split -accel %s "
        "-serial file:%s -display none "
        "-device isa-debug-exit,iobase=0xf4,iosize=0x04 "
        "-device virtio-blk-pci,bus=pcie.0,addr=0x6,drive=x0,serial=vfz,"
        "disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1,"
        "request-merging=off,backend_defaults=off,discard=off,"
        "write-zeroes=off,event_idx=off,indirect_desc=off "
        "-drive if=none,format=raw,id=x0,file=%s "
        "-device virtio-blk-pci,bus=pcie.0,addr=0xd,drive=x3,serial=vw2,"
        "disable-legacy=on,disable-modern=off,queue-size=64,num-queues=1 "
        "-drive if=none,format=raw,id=x3,file=%s "
        "-bios %s"
    ) % (shlex.quote(os.fspath(iso).replace(",", ",,")), shlex.quote(accel),
         shlex.quote(os.path.join(work, "console")),
         shlex.quote(os.path.join(work, "disk.img").replace(",", ",,")),
         shlex.quote(os.path.join(work, "ops.img").replace(",", ",,")),
         shlex.quote(os.fspath(ovmf)))


@contextmanager
def start_case(rec, manifest, seed_bytes, work, env, timeout_s=150):
    """Start a canary guest and collect it before releasing its work directory."""
    os.makedirs(work, exist_ok=True)

    if rec["kind"] == "program":
        workload = open(os.path.join(manifest["dir"], rec["file"]),
                        "rb").read()
        disk = seed_bytes
    else:
        import mkcanary
        if rec.get("image_delta"):
            # A retained image (canary/images.json): the delta is applied to
            # the seed on the runner, same rule as build_image's recipes.
            disk = mkcanary.build_image_delta(
                rec, os.path.join(manifest["dir"], "images"), seed_bytes)
        else:
            disk = mkcanary.build_image(rec, seed_bytes)
        # An image case still needs *a* workload: the guest's init reads the
        # second disk before it mounts anything, so an absent ops.img is a
        # harness failure indistinguishable from the panic being observed.
        # A retained case may carry the program that ran against it, which
        # makes the boot a semantic (L2/L3) probe instead of a bare mount.
        if rec.get("file"):
            workload = open(os.path.join(manifest["dir"], rec["file"]),
                            "rb").read()
        else:
            workload = open(os.path.join(manifest["dir"],
                                         manifest["carrier"]["file"]),
                            "rb").read()

    open(os.path.join(work, "ops.img"), "wb").write(
        workload + b"\x00" * ((-len(workload)) % 512))
    open(os.path.join(work, "disk.img"), "wb").write(disk)

    command = qemu_cmd(env["iso"], env["ovmf"], work, timeout_s, env.get("accel", "tcg"))
    started = time.monotonic()
    with subprocess.Popen(["timeout", str(timeout_s), *shlex.split(command)],
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as proc:
        def collect():
            _, stderr = proc.communicate()
            return case_observations(rec["id"], work, proc.returncode, stderr, started)

        try:
            yield collect
        finally:
            if proc.returncode is None:
                proc.communicate()


def case_observations(case_id, work, rc, stderr, started):
    con_path = os.path.join(work, "console")
    console = (open(con_path, errors="replace").read()
               if os.path.exists(con_path) else "")
    console = re.sub(r"\x1b\[[0-9;]*m", "", console)

    return {"id": case_id, "rc": rc, "timed_out": rc == 124,
            "console": console, "secs": round(time.monotonic() - started, 1),
            "stderr": stderr.decode(errors="replace")[-400:]}


def boot_case(rec, manifest, seed_bytes, work, env, timeout_s=150):
    """Run one case in its own directory; return its raw observations."""
    with start_case(rec, manifest, seed_bytes, work, env, timeout_s) as collect:
        return collect()


# --------------------------------------------------------------------------
# the run
# --------------------------------------------------------------------------

def _guest_spoke(console: str) -> bool:
    """Did the guest say anything at all?

    The kernel's first line and the init script's first line are the two
    markers a working boot always has. A console with neither is a boot
    whose output went somewhere else -- the VGA console, which QEMU runs
    with `-display none` -- and every observation drawn from it would be an
    observation of nothing.
    """
    return ("Spawn the first kernel thread" in console
            or "[X0] up" in console)


def run_case(rec, ctx):
    work = os.path.join(ctx["scratch"], rec["id"])
    shutil.rmtree(work, ignore_errors=True)
    try:
        obs = boot_case(rec, ctx["manifest"], ctx["seed"], work, ctx["env"],
                        ctx["timeout"])
    except Exception as exc:                      # harness bug, not a finding
        shutil.rmtree(work, ignore_errors=True)
        return {"id": rec["id"], "error": repr(exc), "findings": [],
                "l2": [], "unmodelled": [], "notes": [], "secs": 0}
    if not ctx.get("keep"):
        shutil.rmtree(work, ignore_errors=True)

    rec_case = ctx["by_id"][rec["id"]]
    expects, enabled, notes = [], [], []
    if rec["kind"] == "program":
        expects, enabled, notes = predict(rec_case, ctx)
    # A guest that never reached userspace has to be a harness error, not
    # a set of results.
    #
    # The canary used to read "the case did not reproduce" as "the
    # divergence is gone", and printed VANISHED for every one of them. That
    # is what happened when the ISO's kernel command line had no
    # `console=ttyS0`: the guest booted fine and printed to the VGA
    # console, which QEMU runs with `-display none`, so the serial log was
    # empty, every observation was empty, and the report said the whole
    # baseline had been fixed.
    #
    # Two markers bracket what a working boot looks like: the kernel's own
    # first line, and the init script's. An image case boots the ISO's
    # initramfs and a program case the runner's, so only the first marker
    # is common to both.
    if not obs["timed_out"] and not _guest_spoke(obs["console"]):
        return {"id": rec["id"], "error": "the guest produced no output at "
                "all (no kernel banner and no '[X0] up' on the serial "
                "console); the ISO's kernel command line probably has no "
                "console= and everything it printed went to the VGA "
                "console, so nothing was observed",
                "findings": [], "l2": [], "unmodelled": [], "notes": [],
                "secs": obs["secs"]}
    findings = l1_findings(obs["console"], obs["rc"], obs["timed_out"])
    l2 = l2_findings(obs["console"], expects, enabled, notes)
    # A retained case (canary/images.json) carries the program that produced
    # its evidence, and that evidence is usually L3/L4 -- ownership
    # preservation, integrity -- which l1/l2's serial-log parsing cannot see.
    # Judge it with the same oracle the engine's bridge uses, over the bytes
    # the guest actually mounted. `rec` is the merged manifest record and
    # knows its delta, so the pre-image is rebuilt from the seed + delta.
    retained = rec.get("image_delta") and rec.get("file")
    if retained and not obs["timed_out"]:
        for f in oracle_semantic_findings(rec_case, ctx, obs):
            sig = f.get("dedup") or ""
            if f.get("layer", "").startswith("L") and sig not in (
                    findings + l2):
                findings.append(sig)
    # The line number is deliberately not part of the signature, but a human
    # reading a red build needs it, so it is recorded next to it.
    panic = parse_panic(obs["console"])
    panic_at = None
    if panic and panic.location:
        path, line = panic.location
        panic_at = f"{path}:{line}"
    obs.update({"findings": findings, "l2": l2,
                "panic_at": panic_at,
                "unmodelled": unmodelled(notes), "notes": notes[:3],
                "expect_error": None})
    return obs


def predict(rec, ctx):
    """The model's answer for this case, from the seed image's own contents."""
    from oracle.program import deserialize
    from oracle.model import tree_from_image
    from oracle.model import SysReplay, Tree

    blob = open(os.path.join(ctx["manifest"]["dir"], rec["file"]),
                "rb").read()
    prog = deserialize(blob, for_execution=True)
    base = tree_from_image(ctx["seed"])
    if base is None:
        base = Tree()
    r = SysReplay(prog, base).replay()
    return r.expects, r.enabled, r.notes


def oracle_semantic_findings(rec, ctx, obs):
    """The full oracle's judgement for one retained image case.

    The boot wrote its disk back to `<scratch>/<id>/disk.img`; that is the
    post-image the L3/L4 layers compare against the model. The pre-image is
    the case's own delta applied to the seed -- the same bytes the guest
    mounted. Returns a findings list shaped like the engine bridge's.
    """
    import imagedelta as delta_mod
    try:
        from asterfuzz import model as M, oracle as OR, program as P
    except ImportError:
        from oracle import model as M, oracle as OR, program as P
    disk_path = os.path.join(ctx["scratch"], rec["id"], "disk.img")
    post = open(disk_path, "rb").read() if os.path.exists(disk_path) else None
    delta_path = os.path.join(ctx["manifest"]["dir"], rec["image_delta"])
    doc = delta_mod.from_json(open(delta_path).read())
    pre = delta_mod.apply(ctx["seed"], doc)
    prog = P.deserialize(open(os.path.join(ctx["manifest"]["dir"],
                                           rec["file"]), "rb").read())
    seed_tree = M.tree_from_image(pre)
    replay = M.SysReplay(prog, seed_tree).replay()
    kwargs = dict(dur=obs.get("secs"), timeout_s=ctx["timeout"],
                  timed_out=obs["timed_out"])
    # The L3/L4 layers need the pre/post images; an oracle deployed before
    # them accepts only the positional four. Signature-check rather than
    # version-check: the question is what *this* check() can consume.
    import inspect
    if "base_image" in inspect.signature(OR.check).parameters:
        kwargs.update(base_image=pre, post_image=post)
        out = OR.check(obs["console"], prog, replay, False, **kwargs)
    else:
        # Older oracle: only L1 (panic/hang) is judgeable here, and l1_findings
        # already covers that from the serial log. Returning nothing keeps the
        # case's recorded evidence from being mis-reported as still present.
        out = {}
        sys.stderr.write("canary: oracle predates base_image; retained case "
                         "%s judged L1-only\n" % rec["id"])
    return out.get("findings", [])


def load_baseline(path):
    if not path or not os.path.exists(path):
        return {}
    doc = json.load(open(path))
    return {e["sig"]: e for e in doc.get("entries", [])}


def classify(findings, baseline):
    """Split this run's signatures into new / known / vanished."""
    seen = set(findings)
    known_sigs = set(baseline)
    return {
        "new": sorted(s for s in seen if s not in known_sigs),
        "known": sorted(s for s in seen if s in known_sigs),
        "vanished": sorted(s for s in known_sigs if s not in seen),
    }


def per_case_coverage(results, baseline):
    """Which recorded *inputs* still reproduce their recorded divergence.

    The signature answers "what kind of crash", which is the right granularity
    for surviving an edit to the file.  It is deliberately too coarse to notice
    that one of two bugs behind it got fixed: zero and huge GPT entry sizes both
    die on the same divide-by-zero, so a fix to one leaves the signature
    unchanged and the build reads green.

    The case id is the identity of the input, so this is where the lost half of
    the signal is recovered -- a recorded case that came back clean.
    """
    seen = {o["id"]: set(o.get("findings", []) + o.get("l2", []))
            for o in results if not o.get("error")}
    out = {}
    for sig, entry in baseline.items():
        gone = [c for c in entry.get("cases", [])
                if c in seen and sig not in seen[c]]
        if gone:
            out[sig] = sorted(gone)
    return out


def _find_queue_dir():
    """Where the engine's queue is.

    The nightly and the weekly both run the engine into a work directory
    and then judge what it left in ``out/queue``. The name of that
    directory is a convention of the run rather than a fact this tool is
    told, so it is looked for: the work directory the run was given, the
    directories the workflows use, and the repository's own out/.

    The weekly invokes canary.py with no --only and no --queue-dir at
    all, so without this it replayed the committed canary and never the
    engine's output, while its report said "no new findings".
    """
    roots = []
    for var in ("ASTERFUZZ_WORKDIR", "WORKDIR"):
        v = os.environ.get(var)
        if v:
            roots.append(v)
    # The nightly and the weekly both name their work directory in the
    # workflow environment; canary.py is run from the repository, so the
    # directories the workflows use are tried as well.
    for name in ("asterfuzz-nightly", "asterfuzz-weekly"):
        roots.append("/home/ubuntu/" + name)
    roots.append(os.path.join(ROOT, "out"))
    for root in roots:
        cand = os.path.join(root, "out", "queue")
        if os.path.isdir(cand):
            return cand
        if os.path.basename(root) == "queue" and os.path.isdir(root):
            return root
    return None


def _names_queue_entries(queue_dir, wanted):
    """Do these names look like the engine's queue rather than canary ids?

    A queue entry is named after the worker that produced it:
    ``0-12345-seed7``. A canary case id is ``c01-open-rw`` or ``p0``.
    The test is whether the name matches a file in the queue, because a
    name that is in the queue is a queue name by definition.
    """
    if not wanted or not os.path.isdir(queue_dir):
        return False
    present = set(os.listdir(queue_dir))
    for w in wanted:
        for cand in (w, w + ".prog"):
            if cand in present:
                return True
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--canary", default=os.path.join(ROOT, "canary"))
    ap.add_argument("--known", default=os.path.join(ROOT, "canary",
                                                   "known-divergences.json"))
    ap.add_argument("--out", default=None, help="write the JSON report here")
    ap.add_argument("--iso", default=os.environ.get("SMOKE_ISO", DEFAULT_ISO))
    ap.add_argument("--ovmf", default=os.environ.get("SMOKE_OVMF",
                                                     DEFAULT_OVMF))
    ap.add_argument("--seed", default=os.environ.get("SMOKE_SEED",
                                                     DEFAULT_SEED))
    ap.add_argument("--scratch", default="/tmp/asterfuzz-canary")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--timeout", type=int, default=150)
    ap.add_argument("--only", default=None,
                    help="comma-separated case ids or prefixes (p0, c1)")
    ap.add_argument("--queue-dir", default=None,
                    help="also run every .prog in this directory (the "
                         "engine's queue). The queue's entries are named "
                         "after the worker that produced them, not after "
                         "canary cases, so they cannot be selected with "
                         "--only: --only matches canary case ids, and the "
                         "nightly used to pass queue filenames to it, which "
                         "matched nothing and made the run a no-op that "
                         "reported no findings and exited 0.")
    ap.add_argument("--update", action="store_true",
                    help="rewrite the baseline from what this run observed")
    ap.add_argument("--no-new-is-fine", action="store_true",
                    help="exit 0 even with new findings (for the drift check)")
    ap.add_argument("--keep", action="store_true",
                    help="leave each case's scratch directory in place. The "
                         "answer to 'what did the guest actually return' lives "
                         "in there and nothing else records it.")
    args = ap.parse_args()

    manifest_path = os.path.join(args.canary, "manifest.json")
    if not os.path.exists(manifest_path):
        sys.exit("no manifest at %s -- run tools/mkcanary.py first"
                 % manifest_path)
    manifest = json.load(open(manifest_path))
    manifest["dir"] = args.canary
    # Retained images live in their own file (canary/images.json, written by
    # tools/retain_images.py) rather than the hand-written manifest: the two
    # are generated differently and mkcanary.py --check would otherwise see
    # cases it cannot rebuild. Appending them makes the rest of the pipeline
    # -- selection, boot, judgement -- work on one case list.
    images_path = os.path.join(args.canary, "images.json")
    if os.path.exists(images_path):
        images = json.load(open(images_path))
        have = {c["id"] for c in manifest["cases"]}
        for c in images.get("cases", []):
            if c["id"] not in have:
                manifest["cases"].append(c)
    # The program an image case carries along: the cheapest one there is, so
    # that an image finding is about the image and nothing else.
    program_cases = [c for c in manifest["cases"] if c["kind"] == "program"]
    manifest["carrier"] = min(program_cases, key=lambda c: c["ops"])
    cases = manifest["cases"]
    available = len(cases)

    if args.only:
        wanted = [w.strip() for w in args.only.split(",") if w.strip()]
        # The engine's queue is named after the worker that produced each
        # entry ("0-12345-seed7"), not after a canary case, so --only --
        # which matches canary case ids -- never matches a queue entry.
        # The nightly used to pass the queue's filenames to --only, which
        # selected nothing and exited 0: a green nightly that judged
        # nothing at all. A --only that names queue entries is therefore
        # resolved to the queue, not to the manifest.
        #
        # The queue's location is taken from --queue-dir when it is given,
        # and otherwise from the run's work directory, which is where the
        # engine leaves it.
        queue_dir = args.queue_dir
        if queue_dir is None:
            queue_dir = _find_queue_dir()
        if queue_dir and _names_queue_entries(queue_dir, wanted):
            args.queue_dir = queue_dir
            args.only = None
            wanted = []
        elif wanted:
            cases = [c for c in cases if any(c["id"] == w or c["id"].startswith(w)
                                             for w in wanted)]
            if not cases:
                # --only selects canary case ids. Passing anything else --
                # the engine's queue filenames, say -- selects nothing,
                # and a run that selected nothing must not be mistaken for
                # a run that found nothing.
                print("INFRA: --only %s selected none of the %d available cases"
                      % (",".join(wanted[:8]), available))
                return 3


    # The queue is also found without being told. The weekly judges what
    # the engine found, and it invokes canary.py with no --only at all --
    # so before this, it replayed the committed canary and never the
    # engine's output, while its report said "no new findings". The
    # queue's location is a convention of the run, so it is looked for
    # when the caller does not say where it is.
    if args.queue_dir is None:
        found = _find_queue_dir()
        if found:
            args.queue_dir = found
            print("queue: %s" % found)
    # The engine's queue: the inputs the campaign found. They are named
    # after the worker that produced them ("0-12345-seed7"), not after
    # canary cases, which is why they cannot be selected with --only.
    if args.queue_dir:
        if not os.path.isdir(args.queue_dir):
            sys.exit("INFRA: queue directory not found: %s" % args.queue_dir)
        for name in sorted(os.listdir(args.queue_dir)):
            if not name.endswith(".prog"):
                continue
            path = os.path.join(args.queue_dir, name)
            if not os.path.isfile(path):
                continue
            # The queue lives outside the canary directory, so the path is
            # absolute: boot_case and predict both join it onto the
            # manifest's directory, and os.path.join with an absolute
            # second argument ignores the first.
            qrec = {
                "id": "q-" + name[:-len(".prog")],
                "kind": "program",
                "domain": "queue",
                "note": "engine queue entry %s" % name,
                "ops": 0,
                "file": path,
                "sha256": None,
            }
            try:
                from oracle.program import deserialize
                qrec["ops"] = len(deserialize(open(path, "rb").read(),
                                             for_execution=True).syscalls)
            except Exception:
                # A queue entry the model cannot parse is still worth
                # booting: it is an input the campaign thought was
                # interesting, and L1 (a panic, a hang) does not need a
                # model.
                pass
            cases = cases + [qrec]

    # How many queue entries there were, and how many of them ran. The
    # two numbers are the difference between "the judge looked at the
    # queue and found nothing" and "the judge never looked at the queue".
    queue_total = 0
    if args.queue_dir and os.path.isdir(args.queue_dir):
        queue_total = len([n for n in os.listdir(args.queue_dir)
                           if n.endswith(".prog")])
    # queue_judged is counted after the run, when the results exist.

    for path, what in ((args.iso, "ISO"), (args.ovmf, "OVMF")):
        if not os.path.exists(path):
            sys.exit("INFRA: %s not found: %s" % (what, path))
    if not os.path.exists(args.seed):
        sys.exit("INFRA: seed image not found: %s" % args.seed)

    seed_bytes = open(args.seed, "rb").read()
    ctx = {"manifest": manifest, "seed": seed_bytes, "env": args.__dict__,
           "timeout": args.timeout, "by_id": {c["id"]: c for c in cases},
           "scratch": args.scratch, "keep": args.keep}
    os.makedirs(args.scratch, exist_ok=True)

    baseline = load_baseline(args.known)
    # `--only` is how a developer re-runs one domain.  A signature whose cases
    # were not selected is not evidence of anything, so it must not be able to
    # come back "vanished" -- otherwise a targeted run of the GPT cases reports
    # the fallocate bug fixed every single time.
    if args.only:
        chosen = {c["id"] for c in cases}
        baseline = {s: e for s, e in baseline.items()
                    if chosen & set(e.get("cases", []))}
    print("canary: %d cases, %d baseline entries, %d jobs"
          % (len(cases), len(baseline), args.jobs))

    results = []
    started = time.time()
    with futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for obs in pool.map(lambda c: run_case(c, ctx), cases):
            results.append(obs)
            if obs.get("error"):
                state, why = "HARNESS", obs["error"]
            elif obs["findings"] or obs["l2"]:
                state, why = "!", "; ".join(obs["findings"] + obs["l2"])
            else:
                state, why = ".", "clean"
            print("  %-7s %-30s %5.1fs rc=%-5s %s"
                  % (state, obs["id"], obs["secs"], obs.get("rc"), why),
                  flush=True)

    all_sigs = sorted({s for o in results for s in o["findings"] + o["l2"]})
    errors = [o for o in results if o.get("error")]
    verdict = classify(all_sigs, baseline)

    # How many of the queue's entries ran. Together with queue_total this
    # is the difference between "the judge looked at the queue and found
    # nothing" and "the judge never looked at the queue".
    queue_judged = len([o for o in results
                        if str(o.get("id", "")).startswith("q-")])
    if queue_total:
        print("queue: %d entries, %d judged" % (queue_total, queue_judged))

    # A case that never ran cannot be evidence that a bug stopped happening.
    # Without this a broken harness -- which is exactly what a rebase onto a
    # rebuilt ISO looks like -- reports every recorded divergence as vanished,
    # and the yellow state reads as "someone fixed four bugs".
    if errors:
        still = [s for s in verdict["vanished"]
                 if not set(baseline[s].get("cases", [])) <= set(
                     o["id"] for o in errors)]
        dropped = [s for s in verdict["vanished"] if s not in still]
        verdict["vanished"] = still
    else:
        dropped = []

    print("\n%d cases in %.0fs" % (len(results), time.time() - started))
    print("observed %d distinct signatures: %d known, %d new"
          % (len(all_sigs), len(verdict["known"]), len(verdict["new"])))
    for s in verdict["new"]:
        where = [o["id"] for o in results
                 if s in o["findings"] + o["l2"]]
        print("  NEW      %-28s %s" % (s, ",".join(where)))
    for s in verdict["vanished"]:
        print("  VANISHED %-28s (a fix, or the model stopped judging)" % s)
    for s in dropped:
        print("  SKIPPED  %-28s (its case did not run; not evidence)" % s)
    coverage = per_case_coverage(results, baseline)
    for s, gone in sorted(coverage.items()):
        print("  FIXED?   %-28s %s stopped reproducing it" % (s, ",".join(gone)))
    for o in errors:
        print("  HARNESS  %-28s %s" % (o["id"], o["error"]))

    report = {"cases": len(results), "signatures": all_sigs,
              "new": verdict["new"], "known": verdict["known"],
              "vanished": verdict["vanished"], "skipped": dropped,
              "cases_no_longer_reproducing": coverage,
              "harness_errors": [o["id"] for o in errors],
              "cases_selected": len(cases),
              "cases_run": len(results),
              # The queue's own count, so a reader can tell "the judge ran
              # the queue" from "the judge ran the canary and the queue
              # was never looked at". The weekly's report said "no new
              # findings" while judging the committed canary, which reads
              # as "the engine's queue is clean" -- the opposite of what
              # happened.
              "queue_entries": queue_total,
              "queue_judged": queue_judged,
              "results": [{k: o.get(k) for k in
                           ("id", "rc", "secs", "findings", "l2",
                            "panic_at", "unmodelled", "error")}
                          for o in results]}
    if args.out:
        with open(args.out, "w") as f:
            json.dump(report, f, indent=2)
            f.write("\n")
        print("report: %s" % args.out)

    if args.update:
        entries = []
        for s in all_sigs:
            prev = baseline.get(s, {})
            entries.append({
                "sig": s,
                "status": prev.get("status", "open"),
                "cases": [o["id"] for o in results
                          if s in o["findings"] + o["l2"]],
                "note": prev.get("note", ""),
            })
        doc = {"version": 1,
               "description": "Recorded kernel behaviour that differs from "
                              "Linux. The canary is expected to keep "
                              "reproducing these; a new signature is a red "
                              "build, a vanished one is a yellow build.",
               "entries": entries}
        with open(args.known, "w") as f:
            json.dump(doc, f, indent=2)
            f.write("\n")
        print("baseline updated: %s (%d entries)" % (args.known, len(entries)))

    if errors:
        return 2
    # A run that selected cases and ran none of them is an infrastructure
    # failure, not a clean run. The nightly used to select the engine's
    # queue by passing the queue's filenames to --only, which matches canary
    # case ids and therefore matched nothing: zero cases ran, zero findings
    # came out, and the run exited 0 -- a green nightly that had evaluated
    # nothing at all.
    if len(results) == 0 and len(cases) > 0:
        print("INFRA: %d cases selected, 0 ran" % len(cases))
        return 3
    # A queue that was there and was not judged is the same failure one
    # level up: the run reported on the committed canary while the
    # engine's queue -- the thing the nightly is for -- went unexamined,
    # and the report said "no new findings", which reads as "the queue is
    # clean". The workflow cannot tell that from the report alone, so the
    # tool has to refuse to call it a clean run.
    if queue_total and not queue_judged:
        print("INFRA: %d queue entries, 0 judged" % queue_total)
        return 3
    if verdict["new"] and not args.no_new_is_fine:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
