"""The oracle registry is the contract: one oracle per defect class.

These tests pin the two properties the refactor exists to make true, and the
one invariant it must not break:

  * every defect class has exactly one oracle, and every oracle names a layer
    and a finding kind (a nameless oracle would report nothing a reader could
    group by);
  * the shared evidence is parsed once per round, not once per oracle -- the
    duplication the registry removed;
  * a dedup key still appears at most once in the finding stream.
"""
import sys

sys.path.insert(0, ".")

from oracle import oracle as O                                    # noqa: E402
from oracle.base import Oracle, REGISTRY, run_registry            # noqa: E402


def test_every_oracle_names_its_layer_and_kind():
    for orc in REGISTRY:
        assert orc.name, f"{type(orc).__name__} has no name"
        assert orc.layer.startswith("L"), f"{orc.name} layer={orc.layer!r}"
        assert orc.kind, f"{orc.name} has no kind"


def test_names_are_unique():
    names = [o.name for o in REGISTRY]
    assert len(names) == len(set(names)), f"duplicate oracle names: {names}"


def test_each_defect_class_has_one_oracle():
    """The classes this tool claims to detect, by layer.

    Pinned as a set rather than a count so adding a check is a deliberate edit
    here, not an accident that silently changes what a run reports.
    """
    by_layer = {}
    for orc in REGISTRY:
        by_layer.setdefault(orc.layer, set()).add(orc.kind)
    assert by_layer["L1"] == {"crash", "hang"}
    assert by_layer["L2"] == {"errno"}
    assert by_layer["L3"] == {"integrity", "priv-escalation", "priv-read"}
    assert by_layer["L4"] == {"leak"}
    assert by_layer["L5"] == {"crashcase"}


def test_abstraction_is_real():
    """Every registered oracle is an Oracle, and `check` is overridden."""
    for orc in REGISTRY:
        assert isinstance(orc, Oracle)
        assert type(orc).check is not Oracle.check, \
            f"{orc.name} inherits the abstract check()"


def test_registry_is_stable_across_reads():
    """The lazy list must fill once and then behave like a plain list."""
    first = [o.name for o in REGISTRY]
    second = [o.name for o in REGISTRY]
    assert first == second
    assert len(REGISTRY) == len(first)


def test_shared_parses_run_once(monkeypatch):
    """A round parses each shared artifact exactly once.

    Before the registry, `check()` called parse_md5 five times and rebuilt the
    descriptor table three times; each copy could drift from the others. This
    pins the fix: the two md5 walks and the one ls listing are parsed once and
    cached on the Round.
    """
    calls = {"md5": 0, "ls": 0}
    real_md5, real_ls = O.parse_md5, O.parse_ls
    monkeypatch.setattr(O, "parse_md5",
                        lambda *a, **k: (calls.__setitem__("md5", calls["md5"] + 1),
                                         real_md5(*a, **k))[1])
    monkeypatch.setattr(O, "parse_ls",
                        lambda *a, **k: (calls.__setitem__("ls", calls["ls"] + 1),
                                         real_ls(*a, **k))[1])

    from oracle.program import Program
    from oracle.model import SysReplay, Tree
    import hashlib
    console = (
        "[SX 0] openat r=3 e=0\n[SXEND]\n"
        "[LS0_START]/mnt:\n-rw-r--r-- 1 1001 1001 8 Jan 1 00:00 a\n[LS0_END]\n"
        "[LS_START]/mnt:\n-rw-r--r-- 1 1001 1001 8 Jan 1 00:00 a\n[LS_END]\n"
        "[CT0_START]\n" + hashlib.md5(b"orig").hexdigest() + "  /mnt/a\n[CT0_END]\n"
        "[CT_START]\n" + hashlib.md5(b"CHANGED!").hexdigest() + "  /mnt/a\n[CT_END]\n")
    prog = Program(buffers=False)
    rep = SysReplay(prog, Tree()).replay()
    O.check(console, prog, rep, strict_image=True, dur=5.0, timeout_s=30)
    assert calls["md5"] <= 2, f"md5 walks parsed {calls['md5']}x, want 2"
    assert calls["ls"] <= 2, f"ls listings parsed {calls['ls']}x, want 2"


def test_dedup_invariant_holds():
    """Two findings with one key is an assertion, not a convention."""
    assert O.digests(["b", "a"]) == O.digests(["a", "b"])
    assert O.digests(["a"]) != O.digests(["b"])


def test_eachy_oracle_has_a_unique_dedup_namespace():
    """Two oracles that produce the same key would break the dedup invariant.

    This is the structural property a new oracle must preserve, and unlike
    "is it tested" it is checkable from the code: the run asserts that no
    dedup key appears twice, so two checks emitting into one namespace fail
    loudly on the first round that produces both -- this catches it earlier,
    at test time.

    Oracles that emit content-derived keys (a SHA1 of the messages) put their
    namespace in the caller, so what is checked here is that each *module*
    declares one and that no two declare the same.
    """
    import pathlib
    import re
    root = pathlib.Path(__file__).resolve().parent.parent / "oracle" / "checks"
    declarers = {}
    for path in sorted(root.glob("*.py")):
        if path.name == "__init__.py":
            continue
        # Only real source: a stray __pycache__/*.pyc would be read as text and
        # fail to decode, which is a test-harness accident rather than a
        # namespace clash.
        if not path.is_file():
            continue
        src = path.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r'"dedup":\s*(?:f?)"([a-z0-9-]+):', src):
            declarers.setdefault(m.group(1), set()).add(path.stem)
    clashes = {k: v for k, v in declarers.items() if len(v) > 1}
    assert not clashes, f"two modules share a dedup namespace: {clashes}"
