"""Every syscall the model can judge must be reachable on the wire.

The wire format stores a syscall *number*.  The name is recovered by looking
that number up in the registry, and a number the registry does not know comes
back as "syscall<n>".  The model dispatches on the name, so a modelled
syscall missing from the registry is silently unmodelled: the oracle skips it,
the canary reports "clean", and the case that exists to check it checks
nothing.

chown was missing, so `c16-chown-other-file-as-user` had been reporting clean
without ever having looked at a chown.  This test is the check that would have
caught it on the day it was written.
"""
import re
from pathlib import Path

from oracle import syscalls as S
from oracle.model import SysReplay

MODEL = Path(__file__).resolve().parent.parent / "oracle" / "model"


def _modelled_names():
    """Every sc_* the model dispatches on, aliases included."""
    src = "\n".join(p.read_text(encoding="utf-8")
                    for p in sorted(MODEL.rglob("*.py")))
    names = set(re.findall(r"def (sc_[a-z0-9_]+)\(", src))
    names |= {a for a, _ in re.findall(r"(sc_[a-z0-9_]+) = (sc_[a-z0-9_]+)",
                                        src)}
    return {n[3:] for n in names}


def test_every_modelled_syscall_is_in_the_registry():
    missing = sorted(n for n in _modelled_names() if n not in S.SYSCALLS)
    # chownat and lchownat have no number: the kernel's dispatch table has no
    # SYS_CHOWNAT, only SYS_CHOWN, SYS_LCHOWN, SYS_FCHOWN and SYS_FCHOWNAT.
    # The handlers are kept because they document the shared code path, but
    # they cannot be named on the wire and so need not be registered.
    assert missing == ["chownat", "lchownat"], missing


def test_the_registry_has_no_duplicate_numbers():
    """Two names on one number makes NR2NAME pick one and lose the other."""
    by_nr = {}
    for name, spec in S.SYSCALLS.items():
        assert spec.nr not in by_nr, \
            "%s and %s are both %d" % (by_nr.get(spec.nr), name, spec.nr)
        by_nr[spec.nr] = name


def test_a_chown_program_resolves_to_a_modelled_name():
    """The regression, end to end: number in, name out, handler found."""
    from oracle.program import Program, Arg, Syscall, serialize, deserialize
    p = Program()
    path = p.new_str("d1/a_rw")
    p.syscalls = [Syscall(92, "chown",
                          [Arg(index=path, is_variable=1),
                           Arg(value=1001), Arg(value=1001)])]
    back = deserialize(serialize(p))
    assert back.syscalls[0].name == "chown"
    assert hasattr(SysReplay(p), "sc_chown")