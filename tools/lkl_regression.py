"""Compare three checked-in ext2 programs on Asterinas and LKL, step by step."""

import argparse
import hashlib
from pathlib import Path
import sys
import tempfile

from tools import canary
from tools.reference_kernel import LklKernel, Replayer
from oracle.oracle import executor_reached_end, parse_sx
from oracle.program import deserialize


CASES = ("c01-open-rw", "c05-truncate-grow", "c09-mkdir-then-rmdir")
CASE_DIR = Path(canary.ROOT) / "canary" / "cases"


def compare_steps(names, guest, reference):
    """Each second step in this suite depends on the first step's state."""
    prefix_problem = None
    for index, name in enumerate(names):
        actual = guest[index]
        ref_name, expected, note = (reference[index] if index < len(reference)
                                    else (None, None, "missing LKL step"))
        observed = actual["errno"] if actual else None
        reason = prefix_problem
        if not reason:
            if actual is None or actual["name"] != name:
                reason = "missing or misaligned guest step"
            elif expected is None:
                reason = note or "no LKL errno"
            elif ref_name != name:
                reason = "misaligned LKL step"
        if reason:
            status = "incomparable"
        elif observed != expected:
            status = "different"
        else:
            status = "match"
        yield index, name, observed, expected, status, reason
        if status != "match" and prefix_problem is None:
            prefix_problem = f"step {index} did not establish equivalent state"


def run_case(case, work, env, timeout, seed, kernel):
    file = case + ".prog"
    blob = (CASE_DIR / file).read_bytes()
    prog = deserialize(blob)
    # QEMU and LKL use the same program bytes even if the checkout changes.
    work.mkdir()
    (work / file).write_bytes(blob)
    record = {"id": case, "kind": "program", "file": file}
    with canary.start_case(record, {"dir": work}, seed, work, env, timeout) as collect:
        reference = Replayer(prog, str(work), kernel, seed).run()
        obs = collect()
    console = obs["console"]
    if (obs["rc"] != canary.EXIT_OK or "[X1] MOUNT_OK" not in console
            or not executor_reached_end(console)):
        raise RuntimeError(f"guest did not complete the mounted case (rc={obs['rc']}) "
                           f"{obs['stderr'].strip()}")
    names = [sc.name for sc in prog.syscalls]
    return compare_steps(names, parse_sx(console, len(names)), reference)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", type=Path, required=True, help="Asterinas canary guest ISO")
    parser.add_argument("--ovmf", type=Path, required=True, help="OVMF firmware file")
    parser.add_argument("--seed", type=Path, required=True, help="ext2 canary seed image")
    parser.add_argument("--lkl-lib", type=Path, required=True, help="path to liblkl.so")
    parser.add_argument("--accel", choices=("tcg", "kvm"), default="tcg")
    parser.add_argument("--timeout", type=int, default=150, help="guest boot timeout in seconds")
    args = parser.parse_args()
    if args.timeout < 1:
        parser.error("--timeout must be positive")
    for path in (args.iso, args.ovmf, args.seed, args.lkl_lib):
        if not path.is_file():
            parser.error(f"file not found: {path}")
    env = {"iso": args.iso.resolve(), "ovmf": args.ovmf.resolve(), "accel": args.accel}
    exit_code = 0
    with tempfile.TemporaryDirectory(prefix="asterfuzz-lkl-") as scratch:
        root = Path(scratch)
        seed = args.seed.read_bytes()
        image = root / "seed.img"
        image.write_bytes(seed)
        print(f"seed_sha256={hashlib.sha256(seed).hexdigest()}", flush=True)
        kernel = LklKernel(str(args.lkl_lib.resolve()), str(image), work=str(root / "lkl.img"), copy=False)
        for case in CASES:
            try:
                rows = run_case(case, root / case, env, args.timeout, seed, kernel)
            except (OSError, RuntimeError) as exc:
                print(f"{case} incomparable: {exc}", flush=True)
                exit_code = 2
                continue
            for index, name, guest, lkl, status, reason in rows:
                detail = f" ({reason})" if reason else ""
                print(f"{case}[{index}] {name} guest={guest} lkl={lkl} {status}{detail}", flush=True)
                if status == "incomparable":
                    exit_code = 2
                elif status == "different":
                    exit_code = max(exit_code, 1)
    return exit_code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except OSError as exc:
        print(f"regression setup failed: {exc}", file=sys.stderr)
        sys.exit(2)
