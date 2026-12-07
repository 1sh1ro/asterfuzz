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


def test_unreadable_named_image_does_not_fall_back_to_seed(tmp_path, monkeypatch, capsys):
    """When an explicit image path cannot be read, do not substitute SEED_IMAGE."""
    bridge = _bridge()
    prog_path = tmp_path / "p.prog"
    con_path = tmp_path / "c.console"
    fake_seed = tmp_path / "seed.img"
    fake_seed.write_bytes(b"not-a-real-image")

    prog = bridge.P.Program()
    prog_path.write_bytes(bridge.P.serialize(prog))
    con_path.write_text("[X1] MOUNT_OK\n[FDONE]\n")

    monkeypatch.setattr(bridge.config, "SEED_IMAGE", fake_seed)
    tree_calls = []
    monkeypatch.setattr(
        bridge.M,
        "tree_from_image",
        lambda raw: tree_calls.append(raw) or bridge.M.Tree(),
    )
    seen = {}

    def fake_check(console, p, replay, **kwargs):
        seen["replay"] = replay
        seen["strict_image"] = kwargs.get("strict_image")
        seen["base_image"] = kwargs.get("base_image")
        return {"findings": [], "oracles": []}

    monkeypatch.setattr(bridge.OR, "check", fake_check)

    rc = bridge.main([
        "oracle_bridge.py",
        str(prog_path),
        str(con_path),
        "0",
        "1.0",
        str(tmp_path / "missing.img"),
        "0",
    ])
    assert rc == 0
    assert tree_calls == [], "unreadable named image must not fall back to SEED_IMAGE"
    assert seen["replay"] is None
    assert seen["strict_image"] is False
    assert seen["base_image"] is None
    assert "unreadable image" in capsys.readouterr().err


def test_daemon_mode_caches_image_tree_and_isolates_copies(tmp_path, monkeypatch):
    """Daemon mode parses a base ext2 image once and hands each round an isolated copy."""
    import io
    import json

    bridge = _bridge()
    prog_path = tmp_path / "p.prog"
    con_path = tmp_path / "c.console"
    img_path = tmp_path / "seed.img"
    img_path.write_bytes(b"fake-ext2-bytes")

    prog = bridge.P.Program()
    prog_path.write_bytes(bridge.P.serialize(prog))
    con_path.write_text("[X1] MOUNT_OK\n[FDONE]\n")

    parse_calls = []

    def fake_tree_from_image(raw):
        parse_calls.append(len(raw))
        t = bridge.M.Tree()
        t.nodes["keep"] = t._node("file")
        return t

    monkeypatch.setattr(bridge.M, "tree_from_image", fake_tree_from_image)

    seen_entries = []

    class FakeReplay:
        def __init__(self, p, seed, caps):
            seen_entries.append(sorted(seed.nodes.keys()))
            # Mutate the round's tree to ensure the cached base tree is untouched.
            seed.nodes["mutated_by_round"] = seed._node("file")

        def replay(self):
            return []

    monkeypatch.setattr(bridge.M, "SysReplay", FakeReplay)
    monkeypatch.setattr(
        bridge.OR,
        "check",
        lambda *a, **kw: {"findings": [], "oracles": []},
    )

    req = json.dumps({
        "prog": str(prog_path),
        "console": str(con_path),
        "image": str(img_path),
        "fs": "ext2",
    })
    monkeypatch.setattr(bridge.sys, "stdin", io.StringIO(req + "\n" + req + "\n"))
    out_buf = io.StringIO()
    monkeypatch.setattr(bridge.sys, "stdout", out_buf)

    rc = bridge.main(["oracle_bridge.py", "--daemon"])
    assert rc == 0
    lines = [json.loads(l) for l in out_buf.getvalue().splitlines() if l.strip()]
    assert len(lines) == 2
    assert all(l["version"] == 1 and l["findings"] == [] for l in lines)
    assert len(parse_calls) == 1, "base ext2 image should be parsed once across rounds"
    assert seen_entries == [["", "keep"], ["", "keep"]], "each round must get an unmutated tree copy"
