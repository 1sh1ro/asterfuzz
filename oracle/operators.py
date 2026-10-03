"""The knowledge base, loaded once and consulted once per havoc.

`ci/operators.json` holds argument values that are worth trying because
somebody read the kernel and worked out why.  This module is the only thing
that knows about it, and it exists so that the cost of consulting it is a
dictionary lookup and a bisect -- never a file read, never a parse.

The generic alternative is the seven literals in the old havoc: 0, 1, -1, -100
and three large random numbers.  A value like `FALLOC_FL_PUNCH_HOLE |
FALLOC_FL_KEEP_SIZE` essentially never appears in that set, and that is not bad
luck: it is arithmetic.  Out of the whole 64-bit space, the interesting values
are the ones sitting next to a boundary someone else wrote down.

So the two are drawn from together, with the knowledge base carrying whatever
relative weight its entries were given.  An entry with `weight: 6` is worth six
times the entire generic pool, which is the point of saying 6 rather than
"high".
"""
import bisect
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DEFAULT_PATH = os.environ.get("ASTERFUZZ_OPERATORS",
                              os.path.join(ROOT, "ci", "operators.json"))

# The pool the knowledge base is mixed with, kept here rather than in the
# generator so that there is exactly one list of "arbitrary" values.
GENERIC_VALUES = [0, 1, -1, -100, 0xFFFFFFFFFFFFFFFF]

# One draw's worth of the generic pool, whatever its size: the weights in the
# knowledge base are relative to *arbitrary*, not to each seven-element list.
GENERIC_WEIGHT = 1.0


class Operators:
    """`{(syscall, arg): (values, cumulative_weights)}`, built once."""

    def __init__(self, entries=()):
        self.index = {}
        for op in entries:
            if op.get("status") == "retired":
                continue
            try:
                key = (op["syscall"], int(op["arg"]))
                value = int(op["value"])
                weight = float(op.get("weight", 1))
            except (KeyError, TypeError, ValueError):
                # `validate` reports these properly; skipping here means a
                # malformed entry degrades to the generic pool instead of
                # taking the whole campaign down at import time.
                continue
            if weight <= 0:
                continue
            self.index.setdefault(key, []).append((value, weight, op.get("id")))
        self._cumulative = {}
        for key, rows in self.index.items():
            total, cum = 0.0, []
            for _, weight, _ in rows:
                total += weight
                cum.append(total)
            self._cumulative[key] = (total, cum)

    def __len__(self):
        return sum(len(v) for v in self.index.values())

    def __bool__(self):
        return bool(self.index)

    def knows(self, syscall, arg):
        return (syscall, arg) in self.index

    def pick(self, rng, syscall, arg):
        """One value for `syscall`'s `arg`, or None to use the generic pool.

        None means "no opinion", which is the honest answer for the majority of
        (syscall, arg) pairs -- the knowledge base is six entries against a
        syscall table of a hundred and thirty.
        """
        entry = self._cumulative.get((syscall, arg))
        if entry is None:
            return None
        total, cum = entry
        draw = rng.random() * (total + GENERIC_WEIGHT)
        if draw >= total:
            return GENERIC_VALUES[rng.randrange(len(GENERIC_VALUES))]
        i = bisect.bisect_left(cum, draw)
        return self.index[(syscall, arg)][i][0]

    def explain(self, syscall, arg):
        """The entries behind one (syscall, arg), for a coverage log."""
        return [{"id": oid, "value": value, "weight": weight}
                for value, weight, oid in self.index.get((syscall, arg), [])]


def load(path=None):
    path = path or DEFAULT_PATH
    try:
        with open(path, encoding="utf-8") as f:
            return Operators(json.load(f).get("operators", []))
    except (OSError, ValueError):
        # A missing or unreadable knowledge base must not stop a fuzzing run.
        # The campaign behaves exactly as it did before the file existed, and
        # `operators.py validate` is what says so out loud.
        return Operators()
