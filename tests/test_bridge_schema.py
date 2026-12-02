"""The engine/oracle_bridge.py stdout contract.

`engine/src/oracle.rs` refuses a `version` it does not know; this pins the
producer half so a change to the envelope cannot silently look like a round
with no findings.
"""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _bridge():
    spec = importlib.util.spec_from_file_location(
        "oracle_bridge_under_test", ROOT / "engine" / "oracle_bridge.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_envelope_declares_the_schema_the_engine_expects():
    bridge = _bridge()
    out = bridge.envelope([{"kind": "errno", "layer": "L2",
                            "dedup": "openat:2:21", "detail": "x"}])
    assert out["version"] == 1
    assert out["findings"][0]["dedup"] == "openat:2:21"


def test_empty_envelope_is_not_an_empty_array():
    bridge = _bridge()
    assert bridge.envelope([]) == {"version": 1, "findings": [], "oracles": []}


def test_the_envelope_carries_the_oracle_gate_status():
    """The engine can only say "no findings" without this.

    A gated oracle and a quiet one look the same in a log that reports
    findings only, and the engine had no way to tell a round where an
    oracle ran and found nothing from a round where it never ran at all.
    """
    bridge = _bridge()
    status = [{"name": "l1.crash", "layer": "L1", "kind": "crash",
               "gate": "always", "active": True, "applied": True,
               "findings": 0}]
    out = bridge.envelope([], status)
    assert out["version"] == 1
    assert out["oracles"] == status
