"""The oracle interface and the registry that runs it.

One defect class -> one Oracle. `oracle.py` used to hold every check inline in
a 250-line `check()`, which meant a reader could not answer "what does this
tool actually check?" without reading all of it, and a fix to a shared parse
did not reach every check that used it.

Each Oracle answers exactly one question, names the defect it reports, and
declares its own gate. The gate belongs to the oracle because the reason a
check may not speak is a property of its evidence, not of the layer number:
`content` is sound on any mountable image, `readback` needs a model that
parsed the same bytes the guest mounted.

Adding a defect class is adding a class here plus one line in REGISTRY. The
`layer` and `kind` strings are what the finding stream groups by, so they are
part of the finding's identity: `priv:` findings stay `layer=L3, kind=priv-escalation`
even after the code that produces them moves to another file.
"""


class Oracle:
    """One defect class.

    Contract:
      name     short identifier, used in the run report
      layer    the L-number the rest of the tool speaks in ("L2", "L3", ...)
      kind     the finding kind this oracle emits
      gate     one line naming what `applies` needs, for the run report
      applies  whether this round's evidence can support any claim at all
      check    Round -> list of finding dicts
    """

    name = ""
    layer = ""
    kind = ""
    gate = "always"
    # Whether any live driver can ever satisfy this oracle's gate.
    #
    # A registered oracle whose gate no live driver satisfies is not a check
    # that found nothing -- it is a check that never ran, and the run report
    # has to say so. `active = False` marks that at the registry level, where
    # the report is built, rather than leaving each reader to infer it from a
    # gate string.
    active = True

    def applies(self, r) -> bool:
        return True

    def check(self, r):
        raise NotImplementedError


def digests(messages) -> str:
    """A stable 12-hex identity for a set of finding messages.

    Cannot be `hash()`: Python randomises string hashing per process, and the
    engine runs this bridge as a fresh `python3` per exec, so two runs that
    reported byte-identical mismatches got unrelated keys and the run counted
    rediscoveries instead of distinct behaviours. One real divergence was
    reported as 34 findings that way.

    Hashing the sorted, newline-joined text makes the key a function of the
    finding's content, which is what a dedup key is for.
    """
    import hashlib
    blob = "\n".join(sorted(messages)).encode("utf-8", "replace")
    return hashlib.sha1(blob).hexdigest()[:12]


def run_registry(round_, registry=None, trace=None):
    """Run every oracle that applies to this round; return its findings.

    Oracles run in registry order. That order is the finding order, and the
    first finding of a given kind is what a human reads first, so it is kept
    stable deliberately.

    `trace`, when given, receives one status row per *registered* oracle --
    applied or not -- so a run can report which checks actually spoke instead
    of only which findings came out:

        {"name", "layer", "kind", "gate", "active", "applied", "findings"}

    A gated oracle is evidence, not silence: the row says it was registered,
    what its gate needed, and whether the gate held this round. `active` says
    whether any live driver can hold that gate at all -- an oracle with
    `active = False` is registered but unreachable, and a run that reported it
    as merely "gated" would read as a check that ran and found nothing.
    """
    out = []
    for orc in (registry if registry is not None else REGISTRY):
        ok = bool(orc.applies(round_))
        found = list(orc.check(round_)) if ok else []
        if trace is not None:
            row = {"name": orc.name, "layer": orc.layer,
                   "kind": orc.kind, "gate": orc.gate,
                   "active": orc.active,
                   "applied": ok, "findings": len(found)}
            # `compared` is how many steps an oracle that walks the trace by
            # index actually lined up. `applied` says the gate held; an L2
            # with an empty reference trace passes the gate and compares
            # nothing, and the two facts read the same without this.
            compared = orc.compared(round_) if ok and hasattr(orc, "compared") else None
            if compared is not None:
                row["compared"] = compared
            trace.append(row)
        out.extend(found)
    return out


def _registry():
    """Built lazily: the oracle modules import this one for `digests`."""
    from .checks import (l1_crash, l2_errno, l3_preserved, l3_content,
                         l3_privilege, l3_readback, l3_integrity, l4_leak,
                         l3_inode_accounting, l3_metadata, l3_readdirect,
                         l5_crashcase, l3_unmount)
    return [
        l1_crash.CrashOracle(),
        l1_crash.HangOracle(),
        l2_errno.ErrnoMatrixOracle(),
        l3_preserved.PreservedOracle(),
        l3_content.ContentOracle(),
        l3_privilege.PrivilegeOracle(),
        l3_readback.ReadbackOracle(),
        l3_privilege.ReadPrivilegeOracle(),
        l4_leak.LeakOracle(),
        l5_crashcase.CrashConsistencyOracle(),
        l3_integrity.IntegrityOracle(),
        l3_inode_accounting.InodeAccountingOracle(),
        l3_metadata.MetadataOracle(),
        l3_unmount.UnmountOracle(),
        l3_readdirect.ReadConsistencyOracle(),
    ]


class _LazyRegistry(list):
    """A list that fills itself on first use, so import cycles stay broken."""

    def __init__(self):
        super().__init__()
        self._filled = False

    def _fill(self):
        if not self._filled:
            self._filled = True
            self.extend(_registry())

    def __iter__(self):
        self._fill()
        return super().__iter__()

    def __len__(self):
        self._fill()
        return super().__len__()

    def __getitem__(self, i):
        self._fill()
        return super().__getitem__(i)


REGISTRY = _LazyRegistry()
