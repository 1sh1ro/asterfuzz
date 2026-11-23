"""Every oracle must report whether it ran -- not only what it found.

The registry split made "which checks exist" answerable. It did not make
"which checks actually looked at this round" answerable: a gated oracle
returns no findings, and that is indistinguishable in the verdict from an
oracle that ran and found nothing. Those are opposite facts about coverage.

So `run_registry(trace=...)` records one row per *registered* oracle, applied
or not, and `check()` returns them under `oracles`. This file pins that, and
pins the two gates that matter most: `l2.errno` must not speak on an image
the model did not parse, and the always-on L1 checks must still run there.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle import base, oracle
from oracle.base import Oracle, run_registry
from oracle.model import SysReplay
from oracle.program import Program


class _Always(Oracle):
    name = "t.always"
    layer = "L1"
    kind = "t"
    gate = "always"

    def check(self, r):
        return [{"kind": "t", "layer": "L1", "dedup": "t:1", "detail": "x"}]


class _Never(Oracle):
    name = "t.never"
    layer = "L2"
    kind = "t"
    gate = "never holds"

    def applies(self, r):
        return False

    def check(self, r):
        raise AssertionError("a gated oracle must not be called")


def test_registry_is_named_oracles_each_with_a_gate():
    rows = list(base.REGISTRY)
    names = [o.name for o in rows]
    assert len(rows) == 12, names
    assert len(set(names)) == len(names)
    for o in rows:
        assert o.gate, o.name
        assert o.layer and o.kind, o.name


def test_the_trace_has_a_row_for_gated_oracles_too():
    trace = []
    out = run_registry(None, registry=[_Always(), _Never()], trace=trace)
    assert [f["dedup"] for f in out] == ["t:1"]
    assert [(t["name"], t["applied"], t["findings"]) for t in trace] == [
        ("t.always", True, 1), ("t.never", False, 0)]
    assert trace[1]["gate"] == "never holds"


def _empty_round(strict_image=False):
    prog = Program()
    replay = SysReplay(prog).replay()
    return oracle.check("", prog, replay, strict_image=strict_image)


def test_check_reports_every_registered_oracle():
    verdict = _empty_round()
    rows = verdict["oracles"]
    assert len(rows) == len(base.REGISTRY)
    by_name = {r["name"]: r for r in rows}
    assert by_name["l1.crash"]["applied"] is True
    assert by_name["l1.hang"]["applied"] is True
    # The finding rows and the registry rows must account for the same
    # findings; a mismatch means an oracle's output bypassed the trace.
    assert sum(r["findings"] for r in rows) == len(verdict["findings"])


def test_model_oracles_are_marked_gated_without_a_parsed_image():
    rows = {r["name"]: r for r in _empty_round(strict_image=False)["oracles"]}
    for name in ("l2.errno", "l3.integrity", "l3.readback", "l4.leak",
                 "l5.crash-consistency"):
        assert rows[name]["applied"] is False, name
    # Byte-fact checks still run: they do not need the model.
    assert rows["l3.content"]["applied"] is True
    assert rows["l3.preserved"]["applied"] is True


def test_the_status_command_lists_every_oracle(capsys):
    from oracle.status import print_oracle_registry
    print_oracle_registry()
    out = capsys.readouterr().out
    assert f"{len(base.REGISTRY)} oracles registered" in out
    for o in base.REGISTRY:
        assert o.name in out
        assert o.gate in out


def test_the_summary_reports_applied_rounds_not_only_findings(capsys):
    from oracle.status import print_oracle_summary
    print_oracle_summary(
        {"l2.errno": {"layer": "L2", "gate": "strict image + model",
                      "applied": 2, "findings": 3}}, rounds=5)
    out = capsys.readouterr().out
    assert "l2.errno" in out
    assert "applied   2/5" in out
    assert "findings   3" in out
