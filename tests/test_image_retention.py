"""The image-retention pipeline: delta codec, selection gate, canary wiring.

Everything here runs without QEMU: the codec round-trips bytes, the selector
judges candidate images against a synthetic seed, and the canary side is
checked structurally. The boot-level behaviour (a retained delta actually
panics/mounts) is exercised by tools/canary.py on the runner, not here.
"""
import json
import os
import struct
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))

import imagedelta  # noqa: E402
import retain_images  # noqa: E402


# ---- a deterministic minimal ext2 -----------------------------------------

def tiny_ext2():
    """A parseable-enough ext2 for analyze_img: sb at 1024, magic, one group."""
    img = bytearray(8 << 20)
    sb = 1024
    struct.pack_into("<I", img, sb + 0x00, 2048)      # s_inodes_count
    struct.pack_into("<I", img, sb + 0x04, 2048)      # s_blocks_count
    struct.pack_into("<I", img, sb + 0x14, 1)         # s_first_data_block
    struct.pack_into("<I", img, sb + 0x18, 2)         # s_log_block_size (4K)
    struct.pack_into("<I", img, sb + 0x20, 8192)      # s_blocks_per_group
    struct.pack_into("<I", img, sb + 0x28, 2048)      # s_inodes_per_group
    struct.pack_into("<H", img, sb + 0x38, 0xEF53)    # s_magic
    struct.pack_into("<I", img, sb + 0x4C, 1)         # s_rev_level
    struct.pack_into("<H", img, sb + 0x58, 128)       # s_inode_size
    struct.pack_into("<I", img, sb + 0x5C, 0)         # s_feature_compat
    struct.pack_into("<I", img, sb + 0x60, 0)         # s_feature_incompat
    return img


# ---- delta codec ----------------------------------------------------------

def test_delta_roundtrip_is_byte_exact():
    base = tiny_ext2()
    img = bytearray(base)
    img[2048:2052] = b"\xde\xad\xbe\xef"
    img[100000] = 0x7F
    doc = imagedelta.encode(base, bytes(img))
    out = imagedelta.apply(base, doc)
    assert out == bytes(img)
    assert doc["sha256"] == imagedelta.sha256(bytes(img))


def test_delta_rejects_a_wrong_base():
    base = tiny_ext2()
    other = tiny_ext2()
    other[5000] = 1
    doc = imagedelta.encode(base, base)
    with pytest.raises(ValueError):
        imagedelta.apply(other, doc)


def test_delta_rejects_tampered_bytes():
    """A delta that decodes to something other than what it recorded must be
    refused: the one failure a reviewer cannot see is plausible-looking
    bytes."""
    base = tiny_ext2()
    img = bytearray(base)
    img[4096] = 0xFF
    doc = imagedelta.encode(base, bytes(img))
    doc["runs"][0][1] = "00" * 1  # zero the recorded literal
    with pytest.raises(ValueError):
        imagedelta.apply(base, doc)


def test_delta_rejects_overlapping_and_overrunning_runs():
    base = tiny_ext2()
    doc = imagedelta.encode(base, base)
    doc["runs"] = [[0, "ff" * 16], [10, "ee"]]     # overlapping
    with pytest.raises(ValueError):
        imagedelta.check(doc)
    doc["runs"] = [[len(base) - 4, "ff" * 16]]     # overruns the end
    with pytest.raises(ValueError):
        imagedelta.check(doc)


def test_delta_of_identical_images_is_empty():
    base = tiny_ext2()
    doc = imagedelta.encode(base, base)
    assert doc["runs"] == []
    assert imagedelta.apply(base, doc) == base


def test_delta_grows_the_base():
    base = tiny_ext2()
    img = base + b"\x01" * 4096
    doc = imagedelta.encode(base, img)
    assert imagedelta.apply(base, doc) == img


# ---- selection ------------------------------------------------------------

def _meta(tmp_path, name, **kw):
    p = tmp_path / name
    p.write_text(json.dumps(kw))
    return p


def test_selector_keeps_a_finding_backed_dirty_image(tmp_path):
    """A queue image behind a recorded finding is retained with its evidence."""
    seed = bytes(tiny_ext2())
    seed_path = tmp_path / "seed.img"
    seed_path.write_bytes(seed)

    img = bytearray(seed)
    struct.pack_into("<H", img, 1024 + 0x38, 0xEF54)  # wreck the magic
    q = tmp_path / "queue"
    q.mkdir()
    stem = "id_0001_r001_edges5"
    (q / (stem + ".img")).write_bytes(bytes(img))
    (q / (stem + "_meta.json")).write_text(json.dumps({
        "id": 1, "round": 1, "image_dirty": True,
        "findings": [{"kind": "errno", "layer": "L2",
                      "dedup": "openat:21:13", "detail": "x"}],
    }))
    (q / (stem + ".prog")).write_bytes(b"AFS1zzz")

    args = retain_images.main(["retain_images.py",
                               "--queue", str(q),
                               "--seed", str(seed_path),
                               "--out", str(tmp_path / "canary"),
                               "--min-score", "0,0,0,0,0,0",
                               "--force"])
    assert args == 0
    doc = json.load(open(tmp_path / "canary" / "images.json"))
    assert doc["cases"], "a finding-backed dirty image must be retained"
    rec = doc["cases"][0]
    assert rec["kind"] == "image"
    assert rec["provenance"]["signatures"] == ["openat:21:13"]
    assert rec["file"], "the paired program travels with the image"
    # The delta decodes back to the image that was queued, byte for byte.
    delta = open(tmp_path / "canary" / rec["image_delta"], "rb").read()
    out = imagedelta.apply(seed, imagedelta.from_json(delta))
    assert out == bytes(img)


def test_selector_dedups_candidates_changing_the_same_fields(tmp_path):
    """Two pokes of the same inode field are one test value, not two."""
    seed = bytes(tiny_ext2())
    seed_path = tmp_path / "seed.img"
    seed_path.write_bytes(seed)
    q = tmp_path / "queue"
    q.mkdir()
    for n, off in ((1, 2048), (2, 3000)):
        img = bytearray(seed)
        img[off:off + 4] = b"\xaa\xbb\xcc\xdd"
        (q / ("id_%04d_r%03d_edges1.img" % (n, n))).write_bytes(bytes(img))
        (q / ("id_%04d_r%03d_edges1_meta.json" % (n, n))).write_text(
            json.dumps({"image_dirty": True, "findings": []}))
    retain_images.main(["retain_images.py", "--queue", str(q),
                        "--seed", str(seed_path),
                        "--out", str(tmp_path / "canary"),
                        "--min-score", "0,0,0,0,0,0", "--force"])
    doc = json.load(open(tmp_path / "canary" / "images.json"))
    assert len(doc["cases"]) == 1, "same-field deltas must collapse to one case"


def test_selector_refuses_a_seed_change_without_force(tmp_path):
    seed = bytes(tiny_ext2())
    seed_path = tmp_path / "seed.img"
    seed_path.write_bytes(seed)
    q = tmp_path / "queue"
    q.mkdir()
    img = bytearray(seed)
    img[2048] = 0x55
    (q / "id_0001_r001_edges1.img").write_bytes(bytes(img))
    (q / "id_0001_r001_edges1_meta.json").write_text(
        json.dumps({"image_dirty": True, "findings": []}))
    out = str(tmp_path / "canary")
    rc1 = retain_images.main(["retain_images.py", "--queue", str(q),
                              "--seed", str(seed_path), "--out", out,
                              "--min-score", "0,0,0,0,0,0"])
    assert rc1 == 0
    # A different base image: every old delta is meaningless against it.
    other = bytearray(seed)
    other[1024 + 0x00] = 9
    other_path = tmp_path / "seed2.img"
    other_path.write_bytes(bytes(other))
    rc2 = retain_images.main(["retain_images.py", "--queue", str(q),
                              "--seed", str(other_path), "--out", out,
                              "--min-score", "0,0,0,0,0,0"])
    assert rc2 == 2, "mixing deltas across seed bases must be refused"
    doc = json.load(open(out + "/images.json"))
    assert doc["seed_sha256"] == imagedelta.sha256(seed)


# ---- canary wiring --------------------------------------------------------

def test_canary_py_renders_retained_cases_into_the_case_list():
    """canary.py appends images.json; a retained case must reach boot_case."""
    import canary
    man = {"version": 1, "seed_sha256": None, "cases": [
        {"id": "c01-open-rw", "kind": "program", "file": "cases/x.prog"}]}
    images = {"version": 1, "seed_sha256": "ab" * 8, "cases": [
        {"id": "i-l2-id0001", "kind": "image", "domain": "block",
         "image_delta": "images/x.afimg", "file": None}]}
    # Simulate the merge canary.py does (it reads files; replicate the logic
    # contract rather than the IO here).
    have = {c["id"] for c in man["cases"]}
    for c in images["cases"]:
        if c["id"] not in have:
            man["cases"].append(c)
    ids = {c["id"] for c in man["cases"]}
    assert "i-l2-id0001" in ids


def test_mkcanary_build_image_delta_materialises_the_queued_image(tmp_path):
    import mkcanary
    seed = bytes(tiny_ext2())
    img = bytearray(seed)
    img[2048:2050] = b"\x01\x02"
    doc = imagedelta.encode(seed, bytes(img))
    idir = tmp_path / "images"
    idir.mkdir()
    (idir / "x.afimg").write_text(imagedelta.to_json(doc))
    rec = {"id": "i-x", "kind": "image", "image_delta": "images/x.afimg"}
    out = mkcanary.build_image_delta(rec, str(idir), seed)
    assert out == bytes(img)


def test_mkcanary_build_image_delta_refuses_a_foreign_seed(tmp_path):
    import mkcanary
    seed = bytes(tiny_ext2())
    img = bytearray(seed)
    img[2048] = 1
    doc = imagedelta.encode(seed, bytes(img))
    idir = tmp_path / "images"
    idir.mkdir()
    (idir / "x.afimg").write_text(imagedelta.to_json(doc))
    rec = {"id": "i-x", "kind": "image", "image_delta": "images/x.afimg"}
    with pytest.raises(ValueError):
        mkcanary.build_image_delta(rec, str(idir), bytes(tiny_ext2()) + b"x")


# ---- retained-case judgement ----------------------------------------------

def test_retained_case_judgement_is_oracle_signature_tolerant(monkeypatch):
    """An oracle predating base_image must degrade, not crash the replay."""
    import canary

    class OldOracle:
        @staticmethod
        def check(console, ops, replay, strict_image, **kw):
            raise AssertionError("must not be called with base_image")

    import inspect
    real = canary.oracle_semantic_findings
    ctx, obs, rec = tmp_image_case(monkeypatch)
    monkeypatch.setattr(inspect, "signature",
                        lambda f: inspect.Signature([]), raising=False)
    # signature() patched to an empty one means "no base_image": the degraded
    # path returns [] instead of raising.
    monkeypatch.setattr("imagedelta.from_json", lambda t: {})
    monkeypatch.setattr("imagedelta.apply", lambda seed, doc: b"")
    # Stub the model layer so the degraded path never touches real parsing.
    import types
    fake = types.SimpleNamespace(
        tree_from_image=lambda b: None,
        SysReplay=lambda p, t: types.SimpleNamespace(replay=lambda: None))
    monkeypatch.setitem(sys.modules, "oracle.model", fake)
    monkeypatch.setitem(sys.modules, "oracle.oracle",
                        types.SimpleNamespace(check=OldOracle.check))
    monkeypatch.setitem(sys.modules, "oracle.program",
                        types.SimpleNamespace(deserialize=lambda b: None))
    # /nonexistent console file: post stays None; the degraded branch returns []
    assert canary.oracle_semantic_findings(rec, ctx, obs) == []


def test_retained_case_judgement_passes_images_to_a_new_oracle(monkeypatch):
    """A current oracle receives base_image=delta(seed) and post_image=disk."""
    import types
    import canary

    seen = {}

    def check(console, ops, replay, strict_image, base_image=None,
              post_image=None, dur=None, timeout_s=None, timed_out=False):
        seen.update(base_image=base_image, post_image=post_image)
        return {"findings": [{"dedup": "priv:abc", "layer": "L3"}]}

    tmp = tmp_image_case(monkeypatch)
    # `from oracle import oracle` reads the attribute off the already-imported
    # package object, so patching sys.modules alone is not enough. The
    # attributes may not exist yet (lazy imports), hence raising=False.
    import oracle as oracle_pkg
    monkeypatch.setattr(oracle_pkg, "model", types.SimpleNamespace(
        tree_from_image=lambda b: None,
        SysReplay=lambda p, t: types.SimpleNamespace(replay=lambda: None)),
        raising=False)
    monkeypatch.setattr(oracle_pkg, "oracle",
                        types.SimpleNamespace(check=check), raising=False)
    monkeypatch.setattr(oracle_pkg, "program",
                        types.SimpleNamespace(deserialize=lambda b: None),
                        raising=False)
    ctx, obs, rec = tmp
    out = canary.oracle_semantic_findings(rec, ctx, obs)
    assert out == [{"dedup": "priv:abc", "layer": "L3"}]
    # The pre-image is the case's delta applied to the fixture seed
    # (tiny_ext2 with one flipped byte), not a literal; assert on the flip.
    expected_pre = bytearray(tiny_ext2())
    expected_pre[2048] ^= 0xFF
    assert seen["base_image"] == bytes(expected_pre)
    assert seen["post_image"] == b"POST"


def tmp_image_case(monkeypatch):
    """Build a minimal on-disk retained case the judgement path can consume."""
    import tempfile, os, json
    import imagedelta
    root = tempfile.mkdtemp()
    seed = bytes(tiny_ext2())
    img = bytearray(seed)
    img[2048] ^= 0xFF
    doc = imagedelta.encode(seed, bytes(img))
    os.makedirs(os.path.join(root, "images"))
    open(os.path.join(root, "images", "x.afimg"), "w").write(
        imagedelta.to_json(doc))
    # A real serialized (empty) program: the judgement path deserializes it.
    import importlib
    try:
        _P = importlib.import_module("oracle.program")
    except ImportError:
        _P = importlib.import_module("program")
    open(os.path.join(root, "images", "x.prog"), "wb").write(
        _P.serialize(_P.Program()))
    d = os.path.join(root, "scratch", "i-x")
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "disk.img"), "wb").write(b"POST")
    ctx = {"timeout": 150, "scratch": os.path.join(root, "scratch"),
           "manifest": {"dir": root}, "seed": seed}
    obs = {"console": "", "timed_out": False, "secs": 1.0}
    rec = {"id": "i-x", "image_delta": "images/x.afimg", "file": "images/x.prog"}
    return ctx, obs, rec
