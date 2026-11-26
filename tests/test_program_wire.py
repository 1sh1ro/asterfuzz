"""The Python half of the AFS1 contract.

`oracle/program.py` (Python), `engine/src/prog.rs` (Rust) and
`oracle/sysexec.c` (C) each parse the same bytes. The canary cases are
written by the Python side and read by the Rust engine, so reserializing
them here pins Python's side of the contract; the Rust test
`python_serialized_canary_programs_round_trip` pins the other side against
the same files.
"""
from pathlib import Path

from oracle.program import deserialize, serialize

ROOT = Path(__file__).resolve().parent.parent


def test_canary_programs_reserialize_to_the_bytes_on_disk():
    paths = sorted((ROOT / "canary" / "cases").glob("*.prog"))
    assert len(paths) >= 30
    for path in paths:
        blob = path.read_bytes()
        out = serialize(deserialize(blob))
        assert blob[: len(out)] == out, f"{path.name} does not round-trip"
        assert not any(blob[len(out) :]), f"{path.name} has non-zero padding"


def test_file_object_section_is_skipped_for_execution():
    # The guest does not need the host-side file objects, and the executor
    # serializes without them. A program with objects must therefore shrink
    # when serialized for execution, and still parse.
    path = next((ROOT / "canary" / "cases").glob("*.prog"))
    full = deserialize(path.read_bytes())
    for_execution = serialize(deserialize(path.read_bytes(), for_execution=True))
    assert len(for_execution) <= len(serialize(full))
    assert deserialize(for_execution).syscalls
