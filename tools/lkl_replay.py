"""Replay one AFS1 program through LKL and write per-syscall results as JSON.

Used by the Rust engine to run LKL in parallel with QEMU during each round.
Stdout is quiet on success; the JSON array of `[name, errno, note]` rows goes
to `--out` so the oracle bridge can consume it without re-running LKL.
"""

import argparse
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from oracle.program import deserialize  # noqa: E402
from tools.reference_kernel import LklKernel, Replayer  # noqa: E402


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lkl-lib", type=Path, required=True)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--prog", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)

    prog = deserialize(args.prog.read_bytes())
    seed = args.image.read_bytes()
    with tempfile.TemporaryDirectory(prefix="asterfuzz-lkl-round-") as scratch:
        root = Path(scratch)
        kernel = LklKernel(
            str(args.lkl_lib.resolve()),
            str(args.image.resolve()),
            work=str(root / "lkl.img"),
            copy=False,
        )
        rows = Replayer(prog, str(root), kernel, seed).run()

    tmp_out = args.out.with_suffix(args.out.suffix + ".tmp")
    tmp_out.write_text(json.dumps([[n, e, note] for n, e, note in rows]))
    tmp_out.replace(args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
