"""L2: is every errno one Linux would give?

The model replays the program and derives an expected errno per call; a call
the kernel answered differently is a finding. This is the layer that carries
the run: every confirmed bug so far is an errno divergence.

Deliberately fussy about when it may speak -- four silent cases, each of
which would otherwise report every round:

  * the model has no handler for the call (no claim to judge);
  * the kernel answered ENOSYS (an unimplemented call is a gap, not a wrong
    answer);
  * a previous divergence already moved the tree, the descriptor table or the
    uid state (`stop_at`). Every prediction after that is arithmetic on a
    fiction, so the first divergence is kept and the cascade dropped.

The cutoff counts effects on *either* side. A call the model predicted to
fail and the guest performed moves the guest's filesystem and not the
model's, and the two have then diverged even though the model's own
fingerprint never changed. The model's `mutating` flag says which calls
could have changed state if they had succeeded, so a divergence on one of
those cuts the run off even when neither side's fingerprint noticed.
"""
from ..model import E_NOSYS, E_PERM
from ..model.mutators import is_mutating
from ..base import Oracle


# Calls whose effect is a persistent attribute of an inode rather than a
# descriptor or a return value. A divergence in one of these desyncs the model
# from the kernel even when the model believed it changed nothing: ext2's chmod
# applies the new mode with no ownership check, so the model records EPERM and
# leaves its tree alone while the kernel changes the inode. The fingerprint --
# which only the model updates -- sees nothing, so `moved` would be false and
# every later op would be judged against a filesystem state that no longer
# exists.
ATTRIBUTE_MUTATORS = frozenset({
    "fchmod", "fchmodat", "fchmodat2", "chmod",
    "fchown", "fchownat", "lchown", "chown",
    "utimensat", "futimesat", "utimes", "utime",
    "truncate", "ftruncate", "fallocate",
    "setxattr", "lsetxattr", "fsetxattr", "removexattr", "lremovexattr",
    "fremovexattr",
})


def find_divergence(r):
    """(findings, first divergence that moved the filesystem or -1).

    Split out of the oracle because `check()` needs `stop_at` to decide
    whether the model-derived tree comparison may speak; the registry returns
    findings only, so the caller recomputes this once.
    """
    model = r.model
    if model is None:
        return [], -1
    enabled = model.enabled
    stateful = model.stateful
    mutating = getattr(model, "mutating", [])
    expects = model.expects
    stop_at = -1
    findings = []
    for i, sc in enumerate(r.ops):
        row = r.trace[i]
        if row is None:
            break       # executor died before this call; nothing to judge
        if stop_at >= 0:
            break       # the model is no longer describing the kernel
        if not enabled[i]:
            continue    # no model for this syscall, so no claim to judge
        # The guest's name for the call has to be the model's. `?` is the
        # executor's "no name for this number" and is accepted: it says the
        # number was executed, which is all the comparison needs. Any other
        # mismatch means the trace is not the program -- a stale console, a
        # second boot in the capture -- and nothing after this line can be
        # lined up, so the model stops claiming here.
        row_name = row.get("name")
        # A row with no name (a hand-built trace in a test) is accepted: the
        # check is for rows the executor printed, and those always carry one.
        if row_name is not None and row_name != "?" and row_name != sc.name:
            stop_at = i
            break
        if row["errno"] == E_NOSYS:
            # An unimplemented call is a gap, not a wrong answer -- but it is
            # also a call the guest did not perform while the model did, so
            # the two sides may already have diverged. The model has to stop
            # claiming about the state that follows.
            if mutating[i] if i < len(mutating) else False:
                stop_at = i
            continue
        want = expects[i]
        if row["errno"] == want:
            continue
        moved = stateful[i] if i < len(stateful) else True
        if sc.name in ATTRIBUTE_MUTATORS:
            moved = True
        # A call that could have changed state, and did so on one side only,
        # desynchronises the model from the kernel even when the model's own
        # fingerprint never moved. The model predicted EACCES and the guest
        # created the directory anyway: the guest's filesystem now has a name
        # the model's does not, and every later prediction is arithmetic on a
        # fiction.
        if not moved and (mutating[i] if i < len(mutating) else False):
            moved = True
        kind = ("permission" if want == E_PERM or row["errno"] == E_PERM
                else "errno")
        findings.append({
            "kind": kind, "layer": "L2",
            "dedup": f"{sc.name}:{want}:{row['errno']}",
            "detail": (f"op{i} {sc.name} expect errno={want} "
                       f"got errno={row['errno']} (r={row['ret']})"
                       + ("  [model state differs from here on]"
                          if moved else ""))})
        if moved:
            stop_at = i
    return findings, stop_at


def find_lkl_divergence(r):
    """Compare guest errno against LKL replay results, stopping on desync."""
    lkl_trace = getattr(r, "lkl_trace", None)
    if lkl_trace is None:
        return []
    findings = []
    for i, sc in enumerate(r.ops):
        row = r.trace[i] if i < len(r.trace) else None
        if row is None:
            break
        if i >= len(lkl_trace):
            break
        ref_name, want, note = lkl_trace[i]
        # The guest side is checked the same way the reference side is below:
        # a row that names another call is not this call's answer.
        row_name = row.get("name")
        if row_name is not None and row_name != "?" and row_name != sc.name:
            break
        if row["errno"] == E_NOSYS:
            if is_mutating(sc.name) or sc.name in ATTRIBUTE_MUTATORS:
                break
            continue
        if want is None or (ref_name is not None and ref_name != sc.name):
            if is_mutating(sc.name) or sc.name in ATTRIBUTE_MUTATORS:
                break
            continue
        if row["errno"] == want:
            continue
        moved = is_mutating(sc.name) or sc.name in ATTRIBUTE_MUTATORS
        kind = ("permission" if want == E_PERM or row["errno"] == E_PERM
                else "errno")
        findings.append({
            "kind": kind, "layer": "L2",
            "dedup": f"{sc.name}:{want}:{row['errno']}",
            "detail": (f"op{i} {sc.name} expect errno={want} "
                       f"got errno={row['errno']} (r={row['ret']})"
                       + ("  [lkl state differs from here on]" if moved else "  [lkl]")),
        })
        if moved:
            break
    return findings

class ErrnoMatrixOracle(Oracle):
    """Gated on `strict_image`: only then did the model parse the same bytes
    the guest mounted.

    On a perturbed image the parser can decline a structure the kernel still
    sees (a directory block whose rec_len does not validate, a redirected
    block pointer) and then silently drop a subtree, so every op touching it
    would be reported as a divergence we manufactured ourselves.
    """

    name = "l2.errno"
    layer = "L2"
    kind = "errno"
    gate = "strict image + model + unambiguous trace"

    def applies(self, r):
        # A trace with two lines for one index has no single observation to
        # line up with that call. Comparing against whichever line came last
        # (the old behaviour) could report a divergence that neither line
        # states, or pass a call that one of them contradicts.
        if getattr(r, "trace_ambiguous", False):
            return False
        if getattr(r, "lkl_trace", None) is not None:
            return True
        return r.strict_image and r.model is not None

    def check(self, r):
        if getattr(r, "lkl_trace", None) is not None:
            return find_lkl_divergence(r)
        return find_divergence(r)[0]

    def compared(self, r):
        """How many calls this round lined up with a model expectation.

        An empty reference trace passes the gate and compares zero calls;
        the round then reads "L2 applied, 0 findings" -- indistinguishable
        from a round where every call matched. This number makes the
        difference visible.
        """
        if getattr(r, "lkl_trace", None) is not None:
            return _compared_lkl(r)
        return _compared_model(r)


def _compared_model(r) -> int:
    """The model comparison's aligned-call count, by the same walk it does."""
    model = r.model
    if model is None:
        return 0
    enabled = model.enabled
    n = 0
    for i, sc in enumerate(r.ops):
        row = r.trace[i]
        if row is None:
            break
        if not enabled[i]:
            continue
        if row["name"] != "?" and row["name"] != sc.name:
            break
        n += 1
    return n


def _compared_lkl(r) -> int:
    """The LKL comparison's aligned-call count, by the same walk it does."""
    lkl_trace = getattr(r, "lkl_trace", None) or []
    n = 0
    for i, sc in enumerate(r.ops):
        row = r.trace[i] if i < len(r.trace) else None
        if row is None or i >= len(lkl_trace):
            break
        ref_name, want, _note = lkl_trace[i]
        if row["name"] != "?" and row["name"] != sc.name:
            break
        if want is None or (ref_name is not None and ref_name != sc.name):
            continue
        n += 1
    return n
