"""Oracle bridge for the Rust engine.

Reads one serialized program and one console log, runs them through the same
model + oracle the Python run uses, and prints
`{"version": 1, "findings": [...]}` on stdout. Nothing else: the Rust side
refuses an unknown version and treats a non-zero exit as an oracle failure,
so this must stay quiet on the happy path.

    python3 engine/oracle_bridge.py <prog> <console> [timed_out] [dur] [image] [dirty]

`timed_out` is the word "1" when `timeout` had to kill QEMU, and `dur` is the
boot's wall-clock duration in seconds (optional). Both matter: a killed boot's
serial log stops mid-op-list, so every op after the kill is skipped rather than
judged, and its filesystem dump describes a filesystem that was never unmounted.
Getting that wrong turns every hang into a flood of phantom integrity findings.
`dur` is what lets `check` catch a hang even when the exit code was lost.

`image` is the file the guest actually mounted this boot and `dirty` is "1"
when it was a perturbed fixture (both optional; the engine always sends them
since the 5-argument form could not tell a dirty round from a clean one). On
a dirty image the model parses the same damaged bytes only partially, so the
call runs with strict_image=False -- L1 and the kernel-view preservation
check still fire, the per-op errno matrix does not.
"""
import json
import os
import pathlib
import sys

# Bump when the shape changes; `engine/src/oracle.rs` refuses a version it
# does not know instead of silently reading findings out of a new layout.
BRIDGE_SCHEMA = 1

# Resolve the package from THIS file's location, not a hardcoded path. The
# bridge lives at <repo>/engine/oracle_bridge.py and the package is <repo>/.
# The old "/home/ubuntu" entry pointed at the superseded flat layout, whose
# oracle.check() has a different signature -- every round then failed with
# "unexpected keyword argument 'base_image'" and the run reported zero
# findings while looking healthy.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from oracle import config, model as M, oracle as OR, program as P


def envelope(findings, oracles=None):
    """The bridge's whole stdout contract: engine/src/oracle.rs checks the
    version before reading `findings`, so an old/new layout fails loudly
    instead of being mistaken for zero findings.

    `oracles` carries each oracle's gate status for the round: whether it
    ran, whether it was skipped and why, and how many findings it produced.
    Without it the engine can only say "no findings", which reads the same
    whether the oracle looked and found nothing or the oracle never ran at
    all -- a gated oracle and a quiet one are indistinguishable in a log.
    """
    return {"version": BRIDGE_SCHEMA,
            "findings": [dict(f) for f in findings],
            "oracles": list(oracles or [])}


def _load_image_and_tree(path_str, need_ext2_tree, image_cache):
    """Read raw image bytes (and optionally parse ext2 Tree) with mtime caching."""
    if image_cache is None:
        raw = open(path_str, "rb").read()
        tree = M.tree_from_image(raw) if need_ext2_tree else None
        return raw, tree
    st = os.stat(path_str)
    key = (path_str, st.st_mtime_ns, st.st_size, need_ext2_tree)
    hit = image_cache.get(key)
    if hit is not None:
        raw, cached_tree = hit
        return raw, (cached_tree.copy() if cached_tree is not None else None)
    if len(image_cache) >= 32:
        image_cache.clear()
    raw = open(path_str, "rb").read()
    cached_tree = M.tree_from_image(raw) if need_ext2_tree else None
    image_cache[key] = (raw, cached_tree)
    return raw, (cached_tree.copy() if cached_tree is not None else None)


def evaluate_round(
    prog_path,
    console_path,
    timed_out=False,
    dur=None,
    image_path=None,
    dirty=False,
    post_image_path=None,
    lkl_trace_path=None,
    fs="ext2",
    fs_tree=None,
    *,
    image_cache=None,
):
    if fs not in ("ext2", "exfat", "ramfs"):
        raise ValueError("unknown fs %r" % fs)

    image = None
    seed = None
    image_named = bool(image_path)
    if image_named:
        try:
            image, seed = _load_image_and_tree(
                image_path, fs == "ext2", image_cache
            )
        except OSError as e:
            sys.stderr.write("unreadable image %s: %s\n" % (image_path, e))
    post_image = None
    if post_image_path:
        try:
            post_image = open(post_image_path, "rb").read()
        except OSError as e:
            sys.stderr.write("unreadable post image %s: %s\n" % (post_image_path, e))
    lkl_trace = None
    if lkl_trace_path:
        try:
            lkl_trace = json.loads(open(lkl_trace_path, "r").read())
        except (OSError, ValueError) as e:
            sys.stderr.write("unreadable lkl trace %s: %s\n" % (lkl_trace_path, e))

    blob = open(prog_path, "rb").read()
    console = open(console_path, "r", errors="replace").read()

    try:
        prog = P.deserialize(blob)
    except Exception as e:                       # noqa: BLE001
        # An unparseable program is not a kernel finding, it is a dead input.
        sys.stderr.write("unparseable program: %s\n" % e)
        return None

    strict = (image is not None) and not dirty
    if fs == "ext2":
        if image is None and not image_named and config.SEED_IMAGE.is_file():
            _, seed = _load_image_and_tree(
                str(config.SEED_IMAGE), True, image_cache
            )
    elif fs == "exfat":
        if fs_tree is not None:
            seed = M.tree_from_engine_json(fs_tree, str.upper)
    else:  # ramfs
        seed = M.Tree()
        image = None
        post_image = None
        strict = not dirty
    if fs in ("exfat", "ramfs"):
        mounted = True
        ops = prog.syscalls
        if ops and ops[0].name == "mount":
            sx = OR.parse_sx(console, len(ops))
            first = sx[0] if sx else None
            mounted = first is not None and first["ret"] == 0
        if not mounted:
            seed = None
        strict = strict and seed is not None
    caps = None
    if fs == "exfat":
        from oracle import caps as C
        caps = C.EXFAT
    elif fs == "ramfs":
        from oracle import caps as C
        caps = C.EXT2
    replay = (M.SysReplay(prog, seed, caps).replay() if seed is not None else None)

    out = OR.check(
        console,
        prog,
        replay,
        strict_image=strict,
        dur=dur,
        timeout_s=config.BOOT_TIMEOUT_S,
        timed_out=timed_out,
        base_image=image,
        post_image=post_image,
        lkl_trace=lkl_trace,
    )
    return envelope(out.get("findings", []), out.get("oracles", []))


def run_daemon():
    """Persistent NDJSON bridge: one JSON request per stdin line, one envelope
    JSON line on stdout. Keeps Python imports and parsed base ext2 trees warm
    across rounds."""
    image_cache = {}
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            env = evaluate_round(
                prog_path=req["prog"],
                console_path=req["console"],
                timed_out=bool(req.get("timed_out", False)),
                dur=req.get("dur"),
                image_path=req.get("image") or None,
                dirty=bool(req.get("dirty", False)),
                post_image_path=req.get("post_image") or None,
                lkl_trace_path=req.get("lkl_trace") or None,
                fs=req.get("fs", "ext2"),
                fs_tree=req.get("fs_tree") or None,
                image_cache=image_cache,
            )
            if env is None:
                env = envelope([], [])
            sys.stdout.write(json.dumps(env, separators=(",", ":")) + "\n")
            sys.stdout.flush()
        except Exception as e:                   # noqa: BLE001
            sys.stdout.write(
                json.dumps({"version": BRIDGE_SCHEMA, "error": str(e)},
                           separators=(",", ":")) + "\n"
            )
            sys.stdout.flush()
    return 0


def main(argv):
    if len(argv) == 2 and argv[1] == "--daemon":
        return run_daemon()
    if len(argv) not in (3, 4, 5, 6, 7, 8, 9, 10, 11):
        sys.stderr.write(
            "usage: oracle_bridge.py <prog> <console> [timed_out] [dur]"
            " [image] [dirty] [post_image] [lkl_trace] [fs] [fs_tree]\n"
            "       oracle_bridge.py --daemon\n")
        return 2

    timed_out = len(argv) >= 4 and argv[3] == "1"
    dur = float(argv[4]) if len(argv) >= 5 and argv[4] not in ("", "-") else None
    image_path = argv[5] if len(argv) >= 6 and argv[5] not in ("", "-") else None
    dirty = len(argv) >= 7 and argv[6] == "1"
    post_image_path = argv[7] if len(argv) >= 8 and argv[7] not in ("", "-") else None
    lkl_trace_path = argv[8] if len(argv) >= 9 and argv[8] not in ("", "-") else None
    fs = argv[9] if len(argv) >= 10 else "ext2"
    if fs not in ("ext2", "exfat", "ramfs"):
        sys.stderr.write("unknown fs %r\n" % fs)
        return 2
    fs_tree = argv[10] if len(argv) >= 11 and argv[10] not in ("", "-") else None

    env = evaluate_round(
        prog_path=argv[1],
        console_path=argv[2],
        timed_out=timed_out,
        dur=dur,
        image_path=image_path,
        dirty=dirty,
        post_image_path=post_image_path,
        lkl_trace_path=lkl_trace_path,
        fs=fs,
        fs_tree=fs_tree,
    )
    if env is None:
        return 0
    print(json.dumps(env))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
