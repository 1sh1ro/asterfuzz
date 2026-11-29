"""The oracle: one dispatcher, one oracle per defect class.

This module used to hold every check inline in a 250-line `check()`. It now
does three things and nothing else:

  1. parse the console once (the [SX] trace, the two md5 walks, the two `ls`
     listings);
  2. hand a `Round` with that evidence to each oracle in `base.REGISTRY`;
  3. enforce the one invariant of the finding stream -- a dedup key appears
     once -- and return the run report.

The checks themselves live in `oracle/checks/`, one module per defect class,
each declaring its own gate. Read `oracle/base.py` for the contract and
`oracle/checks/__init__.py` for the map from defect class to module.

Layers, as the rest of the tool speaks about them:

  L1  crash / hang                     checks/l1_crash.py
  L2  errno matrix vs the model        checks/l2_errno.py
  L3  persistence and privilege        checks/l3_*.py
  L4  superblock-vs-bitmap accounting  checks/l4_leak.py
  L5  post-power-cut legal states      checks/l5_crashcase.py

Two of the L3 oracles (`preserved`, `content`) and both privilege oracles never
consult a predicted errno: their evidence is the guest's own md5 walks, the
fixture's owner bytes, and arithmetic on the setresuid calls. That is
deliberate -- a model rule copied wrong once produced fourteen false signatures
in a single round, and bytes do not get copied wrong. The remaining two
(`readback`, `integrity`) are entirely model-derived and are gated on
`strict_image` accordingly.
"""
import re

from . import base
from .roundctx import ROOT_PATHS, Round          # noqa: F401  (re-exported)

# Re-exported for callers that name the parsers from here; the parsers live in
# this module because they are shared by several oracles and by the tests.
from .checks.l1_crash import (PANIC_SIGNS, panic_signature)   # noqa: F401
from .checks.l2_errno import ATTRIBUTE_MUTATORS               # noqa: F401
from .checks.l3_integrity import (SIZE_TOLERANCE as L3_SIZE_TOLERANCE,
                                  integrity_due as _integrity_finding_due)
from .checks.l4_leak import leak_findings as _leak_findings
from .checks.l3_privilege import (
    CONTENT_MUTATORS,
    escalation_findings,
    fd_target as _fd_target,
    path_of_arg as _path_of_arg,
    s64 as _s64)
from .checks.l3_content import untouched_mismatches as _untouched_raw
from .checks.l3_readback import readback_mismatches as _readback_raw
from .checks.l3_preserved import preserved_lost as _preserved_raw

# sysexec prints one line per syscall it issued:
#   [SX 7] openat r=3 e=0
# `r` is the raw return value, `e` the errno (-errno) or 0 on success. Both are
# printed because they answer different questions: `e` is what the errno matrix
# compares, `r` is what the persistence checks need for the calls whose return
# value is data (open's descriptor, read's byte count).
from .checks.l1_crash import CrashOracle          # noqa: E402
from .checks.l2_errno import find_divergence      # noqa: E402

SX_RE = re.compile(r"\[SX\s+(\d+)\]\s+(\w+)\s+r=(-?\d+)\s+e=(-?\d+)"
                   r"(?:\s+md5=([0-9a-f]{32}))?")


def digests(messages) -> str:
    """A stable 12-hex identity for a set of finding messages."""
    return base.digests(messages)


# The old private name, kept because callers and tests used it.
_digest = digests


def parse_sx(console: str, n_ops: int) -> list:
    """Per-syscall {name, ret, errno, md5} from the executor's own trace."""
    out: list = [None] * n_ops
    for m in SX_RE.finditer(console):
        i = int(m.group(1))
        if 0 <= i < n_ops:
            out[i] = {"name": m.group(2), "ret": int(m.group(3)),
                      "errno": int(m.group(4)),
                      "md5": m.group(5)}
    return out


def executor_reached_end(console: str) -> bool:
    """True when the executor ran to completion rather than dying partway.

    Without this a crash mid-program looks like "every later syscall returned
    nothing", and the oracle has to guess whether that is the finding or just
    the end of the log. `[SXEND]` is printed after the last syscall and before
    teardown, so its absence is a real signal and its presence is a promise
    that the op list was executed in full.
    """
    return "[SXEND]" in console


# `ls -l` columns before the name: type and mode, links, owner, group, size,
# month, day, then time-or-year. The name is *the rest of the line*, not its
# last word: a name may contain spaces, and the previous `(\S+)$` cut `a b`
# down to `b`. Measured: the tree check then claimed both "missing /a b" and
# "extra /b" for a listing that was correct.
#
# A device node's size column is `major, minor`, not one number; a single
# `(\d+)` did not match the line at all, so a char device such as
# `/lost+found/-` disappeared from the listing and was reported as missing.
_LS_LINE = re.compile(
    r"([-bcdlps])([rwxstST-]{9})\s+\d+\s+(\S+)\s+(\S+)\s+(\d+(?:,\s*\d+)?)\s+"
    r"\S+\s+\d+\s+(?:\d{1,2}:\d{2}|\d{4})(?:\s(.*))?$")


def parse_ls(console: str, begin: str = "[LS_START]",
             end: str = "[LS_END]") -> dict:
    """Parse `ls -laR` between two markers into {path: {type, size}}."""
    out = {}
    if begin not in console:
        return out
    body = console.split(begin, 1)[1].split(end, 1)[0]
    cwd = "/"
    for line in body.splitlines():
        # Only the carriage return is not part of the name: trailing spaces
        # are, and `rstrip()` here turned a file named " " into a line whose
        # name could not be recovered.
        line = line.rstrip("\r")
        m = _LS_LINE.match(line)
        if not m:
            # A directory header, not an entry. Tested after the entry
            # pattern, because a file whose name ends with ':' would
            # otherwise be taken for a header and silently change the
            # current directory.
            if line.endswith(":"):
                d = line[:-1].strip()
                if d in ("/mnt", "/mnt/"):
                    cwd = "/"
                elif d.startswith("/mnt/"):
                    cwd = "/" + d[len("/mnt/"):].strip("/")
                else:
                    cwd = "/"
            continue
        typ, modes, uid, gid, size, name = m.groups()
        size = int(size.split(",")[0])
        name = (name or "").strip()
        if typ == "l" and " -> " in name:
            name = name.split(" -> ", 1)[0]
        if name in (".", ".."):
            continue
        if not name:
            # Busybox prints `?` for a byte it cannot print, and a name made
            # only of spaces is indistinguishable from the column padding.
            # Such a line has no recoverable name. Skipping it is right: the
            # tree check drops a path whose name the listing cannot
            # represent, so reporting nothing here keeps the two halves in
            # step instead of manufacturing a finding against a listing
            # that was correct.
            continue
        # The full set, not just the three shapes the seed image is built from:
        # a fifo shows up as "p" and a device as "c"/"b", and a parser that
        # does not know those letters returns the raw character as the type.
        # The tree comparison would then read the node as a mismatch, or fail
        # to match it and report the guest's own file as "extra".
        tmap = {"-": "file", "d": "dir", "l": "symlink", "p": "fifo",
                "c": "chr", "b": "blk", "s": "sock"}
        out[(cwd.rstrip("/") + "/" + name).replace("//", "/")] = {
            "type": tmap.get(typ, typ), "size": size,
            "mode": modes, "uid": uid, "gid": gid}
    return out


def parse_md5(console: str, begin: str, end: str) -> dict:
    """Parse `md5sum` output between two markers into {abs_path: hex}.

    `find -exec md5sum` prints one line per regular file,
        <32 hex>  /mnt/d1/x
    with two spaces separating the digest from a path that may itself contain
    spaces, so the split is on the first run of whitespace and the path is
    whatever remains, verbatim. Paths are normalised to the same absolute form
    `parse_ls` produces (mount point stripped), so the two views of the same
    file can be joined on a key.
    """
    out = {}
    if begin not in console:
        return out
    body = console.split(begin, 1)[1].split(end, 1)[0]
    for line in body.splitlines():
        line = line.strip()
        if not line or len(line) < 34 or line[32] != " ":
            continue
        digest, path = line[:32], line[33:].lstrip()
        if not path.startswith("/mnt"):
            continue
        rel = path[len("/mnt"):].rstrip() or "/"
        out[("/" + rel).replace("//", "/")] = digest.lower()
    return out


# ---------------------------------------------------------------------------
# Backwards-compatible wrappers.
#
# The oracles take a Round; these take the argument list the old inline
# functions took, because the test suite calls them that way and a refactor is
# not a reason to make every caller build a context by hand.
# ---------------------------------------------------------------------------

def _ctx_from_args(console, prog, trace, ops, base_image, euid_timeline,
                   model=None, hung=False, crashed=False, strict_image=True):
    """A Round carrying only what these single-check wrappers need."""
    class _M:
        pass
    m = model
    if euid_timeline is not None and m is None:
        m = _M()
        m.euid_timeline = euid_timeline
        m.enabled, m.stateful, m.expects = [], [], []
        m.final_tree, m.base = {}, None
    r = Round(console, prog, m, strict_image, base_image, None, None,
              hung, crashed, -1, trace)
    return r


def _untouched_content_mismatches(console, prog, base_image):
    """Content mismatches for files the program never wrote."""
    return _untouched_raw(_ctx_from_args(console, prog, [], [], base_image, None))


def _ownership_violations(console, prog, trace, ops, base_image,
                          euid_timeline):
    """(violations, checked, exempted) for the snapshot-side write invariant.

    Kept at the old signature because the test suite drives it that way. The
    third return value counts files the round's uid set excuses.
    """
    # Without a timeline the old per-op exemption had nothing to compare, so
    # it reported nothing. The two-end rule does not need the timeline -- which
    # is the point of the simplification -- but a caller that passes None is
    # asking "could you judge this?", and the answer is yes. What it cannot do
    # is count only the files it *judged* against a privileged writer, because
    # it never looks at writers; `checked` therefore counts the non-root-owned
    # files the two walks share, which is the population it actually examines.
    r = _ctx_from_args(console, prog, trace, ops, base_image, euid_timeline)
    found, exempted = escalation_findings(r)
    pre, post = r.pre_ct, r.post_ct
    checked = sum(1 for rel, owner in r.owners.items()
                  if owner != 0 and ("/" + rel) in post)
    return [m for _k, m in found], checked, exempted


def _priv_read_violations(console, prog, trace, ops, base_image,
                          euid_timeline):
    """Read-side escalation is not part of the snapshot comparison yet.

    The read side needs the executor's per-read digests, which are a per-op
    fact; folding it into the two-end rule is the next step, and reporting a
    "not implemented" answer here is better than a check that says nothing
    while looking like it ran.
    """
    from .checks.l3_privilege import read_privilege_violations
    return read_privilege_violations(
        _ctx_from_args(console, prog, trace, ops, base_image, euid_timeline),
        euid_timeline)


def _written_readback_mismatches(console, ops, trace, prog, base_image):
    """Content mismatches for files the program DID write."""
    return _readback_raw(_ctx_from_args(console, prog, trace, ops, base_image,
                                        None))


def check(console: str, ops, model_replay, strict_image: bool,
          dur: float | None = None, timeout_s: int | None = None,
          timed_out: bool = False, base_image: bytes | None = None,
          post_image: bytes | None = None,
          crash_state=None) -> dict:
    """Returns findings + per-op verdicts.

    strict_image: True when the guest mounted a filesystem the symbolic model
    read in full. Only then are the errno matrix and the model-derived
    persistence checks sound -- on a perturbed image the model and the guest are
    working from the same damaged bytes, so any structure the parser declines to
    model becomes a divergence we manufactured. A perturbed round still gets the
    crash detector and every byte-fact check.

    timed_out: `timeout` had to kill QEMU, i.e. the guest hung. Its serial log
    is truncated mid-op-list, so every unreached op is skipped, and the remount
    dump reflects a filesystem that was never unmounted.
    """
    prog = ops
    op_list = ops.syscalls
    trace = parse_sx(console, len(op_list))

    # Whether the boot finished is a fact about the console, and two oracles
    # need it before anything else can be judged: a hung or crashed boot never
    # reached umount, so every post-remount comparison describes a dirty
    # filesystem. Computed here, once, and carried in the Round.
    crashed = bool(CrashOracle().check(
        Round(console, prog, model_replay, strict_image, base_image,
              post_image, crash_state, False, False, -1, trace, dur,
              timeout_s)))
    from . import config
    hung = bool(timed_out) or (
        dur is not None and timeout_s
        and dur >= timeout_s + config.BOOT_TIMEOUT_GRACE_S)

    # The errno matrix is the only oracle whose verdict other oracles need: its
    # `stop_at` says whether the model still describes the kernel, which is what
    # the tree comparison's gate depends on. Computed once here, and the Round
    # carries the answer.
    stop_at = -1
    if strict_image and model_replay is not None:
        _m, stop_at = find_divergence(
            Round(console, prog, model_replay, strict_image, base_image,
                  post_image, crash_state, hung, crashed, -1, trace, dur,
                  timeout_s))

    r = Round(console, prog, model_replay, strict_image, base_image,
              post_image, crash_state, hung, crashed, stop_at, trace, dur,
              timeout_s)

    oracle_status: list[dict] = []
    findings = list(base.run_registry(r, trace=oracle_status))
    matrix = [f for f in findings if f["layer"] == "L2"]

    # One finding per dedup key is the invariant, but a duplicate is a
    # legitimate outcome, not a programming error, so collapse instead of
    # asserting.  Two identical calls in one program reach the same code
    # with the same arguments, so they produce the same `name:want:got` key:
    # the L2 rule that stops after a state-moving divergence does not fire
    # for a pure reader, so a program that calls `readv` twice on the same
    # descriptor reports the same divergence twice.  That is one bug seen
    # twice -- and the assertion turned it into a crash that took the whole
    # campaign with it:
    #
    #   AssertionError: duplicate finding: readv:0:9   (round 5 of 11)
    #
    # The merge keeps the FIRST occurrence -- its detail names the earliest
    # op that hit it, which is the one to reproduce -- and counts the rest
    # in "occurrences", so nothing that read findings as "how many
    # violations" silently changes meaning.
    by_dedup = {}
    merged = []
    for f in findings:
        prev = by_dedup.get(f["dedup"])
        if prev is None:
            by_dedup[f["dedup"]] = f
            merged.append(f)
        else:
            prev["occurrences"] = prev.get("occurrences", 1) + 1
    findings = merged

    from .checks.l3_integrity import tree_mismatches
    mism, _want, _shadowed = (tree_mismatches(r) if model_replay is not None
                              and strict_image else ([], None, False))
    content_count = len(_untouched_raw(r)) + len(_readback_raw(r)) \
        if (model_replay is not None or base_image is not None) else 0

    return {"findings": findings,
            "oracles": oracle_status,
            "matrix_divergences": len(matrix),
            "integrity_mismatches": len(mism) + content_count,
            "l2_skipped": not strict_image,
            "l2_desynced_at": stop_at if stop_at >= 0 else None,
            "executed_all": executor_reached_end(console),
            "ops_executed": sum(1 for row in trace if row is not None),
            "ops_total": len(op_list),
            "hung": hung, "crashed": crashed,
            "l3_skipped": hung or crashed}
