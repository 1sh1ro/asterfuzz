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
    assert bridge.envelope([]) == {"version": 1, "findings": []}
