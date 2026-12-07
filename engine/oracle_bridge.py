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


def main(argv):
    if len(argv) not in (3, 4, 5, 6, 7, 8, 9, 10, 11):
        sys.stderr.write(
            "usage: oracle_bridge.py <prog> <console> [timed_out] [dur]"
            " [image] [dirty] [post_image] [lkl_trace] [fs] [fs_tree]\n")
        return 2

    timed_out = len(argv) >= 4 and argv[3] == "1"
    dur = float(argv[4]) if len(argv) >= 5 and argv[4] not in ("", "-") else None
    image = None
    image_named = False
    if len(argv) >= 6 and argv[5] not in ("", "-"):
        image_named = True
        try:
            image = open(argv[5], "rb").read()
        except OSError as e:
            sys.stderr.write("unreadable image %s: %s\n" % (argv[5], e))
    dirty = len(argv) >= 7 and argv[6] == "1"
    post_image = None
    if len(argv) >= 8 and argv[7] not in ("", "-"):
        try:
            post_image = open(argv[7], "rb").read()
        except OSError as e:
            sys.stderr.write("unreadable post image %s: %s\n" % (argv[7], e))
    lkl_trace = None
    if len(argv) >= 9 and argv[8] not in ("", "-"):
        try:
            lkl_trace = json.loads(open(argv[8], "r").read())
        except (OSError, ValueError) as e:
            sys.stderr.write("unreadable lkl trace %s: %s\n" % (argv[8], e))
    # argv[9]: the filesystem under test (engine -fs). Older callers that
    # stop at argv[8] get the ext2 default, which is what every pre-multi-fs
    # run tested.
    fs = argv[9] if len(argv) >= 10 else "ext2"
    if fs not in ("ext2", "exfat", "ramfs"):
        sys.stderr.write("unknown fs %r\n" % fs)
        return 2
    # argv[10]: the tree the engine's reader saw in this round's image, as
    # JSON. Only filesystems whose reader lives in Rust send one; ext2 is
    # parsed here.
    fs_tree = argv[10] if len(argv) >= 11 and argv[10] not in ("", "-") else None
    blob = open(argv[1], "rb").read()
    console = open(argv[2], "r", errors="replace").read()

    try:
        prog = P.deserialize(blob)
    except Exception as e:                       # noqa: BLE001
        # An unparseable program is not a kernel finding, it is a dead input.
        sys.stderr.write("unparseable program: %s\n" % e)
        return 0

    # Judge against the bytes the guest actually mounted. A dirty image still
    # gets a model tree -- parser declines are a model limitation, not a
    # crash -- but the errno matrix is skipped for that round.
    # The image the guest actually ran against. When the engine named one
    # and it could not be read, there is no image to reason about: the
    # fallback below would be the *seed*, which is a different filesystem,
    # and the model's expectations would be about a tree the guest never
    # mounted. So an unreadable named image disables the strict comparison
    # instead of substituting another one.
    #
    # The fallback is a development-host convenience, not a requirement: on a
    # machine without that seed (CI, a fresh checkout) there is no tree to
    # replay against, and `check` already treats `model_replay=None` as "the
    # model-derived comparisons are off for this round". Crashing here failed
    # the whole bridge call, and the engine records that as a bridge failure
    # rather than as a round judged without the model.
    #
    # Per -fs, where the tree comes from. ext2 is parsed here (`ext2fmt` is
    # the repository's ext2 reader); exFAT's reader is the engine's, so the
    # tree arrives as JSON and is built from that -- one parser per format,
    # and the model sees exactly what the guest mounted. ramfs mounts empty
    # by definition, so there is no image and no pre/post state to compare.
    seed = None
    strict = (image is not None) and not dirty
    if fs == "ext2":
        if image is not None:
            seed = M.tree_from_image(image)
        elif not image_named and config.SEED_IMAGE.is_file():
            seed = M.tree_from_image(config.SEED_IMAGE.read_bytes())
    elif fs == "exfat":
        if fs_tree is not None:
            seed = M.tree_from_engine_json(fs_tree, str.upper)
    else:  # ramfs
        # ramfs mounts empty and supports the full POSIX surface (measured:
        # mkdir/open/symlink/setxattr/getxattr all succeed, a cross-user
        # unlink is EACCES). Its model is an empty tree with ext2's
        # capabilities: the program builds the filesystem as it goes, and L2
        # judges every call against what the earlier calls created.
        seed = M.Tree()
        image = None
        post_image = None
        # `strict_image` asks whether the model's starting tree is exactly
        # what the guest mounted. For ramfs that is trivially true -- both
        # are empty -- so the errno matrix is sound without an image.
        strict = not dirty
    # The mount gate applies to every filesystem whose model assumes a mount
    # happened: a failed first mount means every later call runs against
    # nothing. exFAT's `flags` can carry MS_REMOUNT (EINVAL) and a corrupted
    # volume can answer anything; ramfs refuses a bad flag word too.
    if fs in ("exfat", "ramfs"):
        mounted = True
        ops = prog.syscalls
        if ops and ops[0].name == "mount":
            sx = OR.parse_sx(console, len(ops))
            first = sx[0] if sx else None
            mounted = first is not None and first["ret"] == 0
        if not mounted:
            seed = None
        # No tree (or no mount) means no model for this round, which `check`
        # already handles (model_replay=None); the strict comparison needs
        # one, so it stays off in that case.
        strict = strict and seed is not None
    # What the filesystem can represent. The handlers encode POSIX-on-ext2;
    # on exFAT a symlink, a FIFO or an xattr is refused by the guest, and a
    # model that assumed otherwise would read every such program as a
    # divergence. `caps` is the driver's declaration, not a guess.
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
        # `check` takes the whole program and pulls `.syscalls` off it itself
        # (it reuses `prog` later to recompute what the model expected), so
        # passing the list here fails with `'list' object has no attribute
        # 'syscalls'`.
        prog,
        replay,
        # The engine re-stages the pristine seed image before every clean
        # round, so L2 and the model-derived half of L3 are sound there; on
        # a dirty fixture they are not, and the Python run makes the same
        # call (strict_image = not dirty).
        #
        # An image the engine named but that could not be read is a third
        # case: there is no image to reason about, so the strict comparison
        # is off. The seed fallback below parses a *different* filesystem,
        # and judging the round against it would be judging it against a
        # tree the guest never mounted.
        strict_image=strict,
        dur=dur,
        timeout_s=config.BOOT_TIMEOUT_S,
        timed_out=timed_out,
        base_image=image,
        post_image=post_image,
        lkl_trace=lkl_trace,
    )
    print(json.dumps(envelope(out.get("findings", []), out.get("oracles", []))))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
