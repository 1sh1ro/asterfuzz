"""The L5 layer is registered but unreachable, and the report has to say so.

`l5.crash-consistency` needs a power cut: a `crash_state` built by a driver
that deliberately cut the boot, a post-image taken after the cut, and a model
of the filesystem at the cut. No live driver builds any of the three, so the
layer's gate can never hold in a normal run.

That is not the same as a check that ran and found nothing, and a run report
that cannot tell the two apart overstates what was judged. The registry
carries an `active` flag for that reason: an oracle with `active = False` is
registered but unreachable, and the report says so.

Only the offline acceptance tool (`tools/crashcheck.sh`) builds a
`crash_state`, which is where the layer is exercised.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle import base
from oracle.checks import l5_crashcase


def test_the_registry_marks_the_crash_consistency_layer_inactive():
    rows = {o.name: o for o in base.REGISTRY}
    assert "l5.crash-consistency" in rows
    assert rows["l5.crash-consistency"].active is False


def test_every_other_oracle_is_active():
    inactive = [o.name for o in base.REGISTRY if not o.active]
    assert inactive == ["l5.crash-consistency"]


def test_the_trace_row_carries_the_active_flag():
    trace = []
    base.run_registry(_round(), trace=trace)
    rows = {r["name"]: r for r in trace}
    assert rows["l5.crash-consistency"]["active"] is False
    assert rows["l5.crash-consistency"]["applied"] is False
    # The layer is registered, so the run reports it -- just as not applied.
    assert rows["l5.crash-consistency"]["findings"] == 0


def test_the_registry_listing_marks_the_inactive_layer(capsys):
    from oracle.status import print_oracle_registry
    print_oracle_registry()
    out = capsys.readouterr().out
    line = [ln for ln in out.splitlines() if "l5.crash-consistency" in ln]
    assert line, out
    assert "inactive" in line[0]


def test_the_run_summary_marks_the_inactive_layer(capsys):
    from oracle.status import print_oracle_summary
    print_oracle_summary(
        {"l5.crash-consistency": {"layer": "L5", "gate": "power cut",
                                  "active": False, "applied": 0,
                                  "findings": 0}},
        30)
    out = capsys.readouterr().out
    assert "INACTIVE" in out
    assert "applied   0/30" in out


def test_the_layer_still_works_when_a_crash_state_exists():
    """Inactive means no live driver can reach it, not that the layer is
    broken. A round that does carry a crash_state must still be judged."""
    r = _round()
    r.crash_state = {"kind": "power-cut"}
    r.strict_image = True
    r.post_image = b"not-empty"
    assert l5_crashcase.CrashConsistencyOracle().applies(r) is True


def _round():
    from oracle.roundctx import Round
    from oracle.program import Program
    from oracle.model import SysReplay

    prog = Program()
    replay = SysReplay(prog).replay()
    return Round(console="", prog=prog, model_replay=replay,
                 strict_image=False, base_image=b"", post_image=None,
                 crash_state=None, hung=False, crashed=False, stop_at=-1,
                 trace=[])
