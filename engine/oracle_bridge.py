"""Oracle bridge for the Rust engine.

Reads one serialized program and one console log, runs them through the same
model + oracle the Python campaign uses, and prints the findings as a flat JSON
array on stdout. Nothing else: the Rust side treats a non-zero exit or an
unparseable line as "no findings", so this must stay quiet on the happy path.

    python3 _oracle_bridge.py <prog> <console> [timed_out] [dur]

`timed_out` is the word "1" when `timeout` had to kill QEMU, and `dur` is the
boot's wall-clock duration in seconds (optional). Both matter: a killed boot's
serial log stops mid-op-list, so every op after the kill is skipped rather than
judged, and its filesystem dump describes a filesystem that was never unmounted.
Getting that wrong turns every hang into a flood of phantom integrity findings.
`dur` is what lets `check` catch a hang even when the exit code was lost.
"""
import json
import sys

sys.path.insert(0, "/home/ubuntu")

from asterfuzz import config, model as M, oracle as OR, program as P


def main(argv):
    if len(argv) not in (3, 4, 5):
        sys.stderr.write(
            "usage: _oracle_bridge.py <prog> <console> [timed_out] [dur]\n")
        return 2

    timed_out = len(argv) >= 4 and argv[3] == "1"
    dur = float(argv[4]) if len(argv) == 5 and argv[4] not in ("", "-") else None
    blob = open(argv[1], "rb").read()
    console = open(argv[2], "r", errors="replace").read()

    try:
        prog = P.deserialize(blob)
    except Exception as e:                       # noqa: BLE001
        # An unparseable program is not a kernel finding, it is a dead input.
        sys.stderr.write("unparseable program: %s\n" % e)
        return 0

    seed = M.tree_from_image(config.SEED_IMAGE.read_bytes())
    replay = M.SysReplay(prog, seed).replay()

    out = OR.check(
        console,
        # `check` takes the whole program and pulls `.syscalls` off it itself
        # (it reuses `prog` later to recompute what the model expected), so
        # passing the list here fails with `'list' object has no attribute
        # 'syscalls'`.
        prog,
        replay,
        # The Rust engine re-stages the pristine seed image before every run,
        # so L2 and the model-derived half of L3 are sound here. (The Python
        # campaign passes False on rounds where the sidecar perturbed the
        # image.)
        strict_image=True,
        dur=dur,
        timeout_s=config.BOOT_TIMEOUT_S,
        timed_out=timed_out,
    )
    print(json.dumps([dict(f) for f in out.get("findings", [])]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
