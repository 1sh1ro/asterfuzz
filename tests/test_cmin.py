"""Minimization has two ways to be quietly wrong, and both look fine.

The first is dropping coverage: the kept set is smaller, the run is faster, and
the gate now misses whatever the dropped seed was carrying. That is a regression
gate that stopped gating, and nothing in the output says so. The second is
non-determinism: the distilled set changes between runs over the same matrix, so
"the corpus changed" stops being a signal. Both are pinned here, along with the
forced-seed rule, which is the one place greedy is not allowed to decide.
"""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import cmin  # noqa: E402


def test_a_feature_only_one_seed_has_forces_that_seed_in():
    """Greedy would not necessarily reach `a`, because `b` looks bigger."""
    m = {"a": {"rare"}, "b": {"x", "y", "z"}, "c": {"x", "y", "z"}}
    rep = cmin.minimize(m)
    assert "a" in rep["kept"]
    assert rep["forced_seeds"] == ["a"]


def test_every_feature_survives_minimization():
    m = {
        "a": {"1", "2"},
        "b": {"2", "3"},
        "c": {"3", "4"},
        "d": {"4", "5"},
        "e": {"5", "1"},
    }
    rep = cmin.minimize(m)
    universe = set().union(*m.values())
    kept_union = set().union(*(m[t] for t in rep["kept"]))
    assert kept_union == universe
    assert rep["features_lost"] == 0
    assert rep["features_kept"] == len(universe)


def test_minimization_actually_drops_something():
    """A minimizer that keeps everything is not a minimizer."""
    m = {"a": {"1", "2", "3"}, "b": {"1", "2"}, "c": {"3"}}
    rep = cmin.minimize(m)
    assert rep["seeds_kept"] < rep["seeds_in"]
    assert rep["kept"] == ["a"]


def test_seeds_with_identical_coverage_collapse_to_one():
    m = {"a": {"1", "2"}, "b": {"1", "2"}, "c": {"1", "2"}}
    rep = cmin.minimize(m)
    assert rep["seeds_kept"] == 1
    # No feature is unique, so nothing is forced and the choice is greedy's.
    assert rep["forced_seeds"] == []
    assert rep["kept"] == ["a"], "the tie-break must be the seed name"


def test_the_same_matrix_minimizes_to_the_same_set():
    m = {"z": {"1", "9"}, "a": {"1", "9"}, "m": {"9", "10"}, "q": {"10"}}
    first = cmin.minimize(m)["kept"]
    for _ in range(5):
        assert cmin.minimize(m)["kept"] == first


def test_a_seed_with_no_features_is_dropped_and_reported():
    m = {"a": {"1"}, "empty": set()}
    rep = cmin.minimize(m)
    assert rep["kept"] == ["a"]
    assert rep["empty_seeds"] == ["empty"]


def test_always_keeps_a_seed_that_contributes_nothing():
    """Tier 0 pins the confirmed-bug probes, whose value is the crash not the edge."""
    m = {"a": {"1"}, "b": {"1"}, "poc": set()}
    rep = cmin.minimize(m, always=["poc"])
    assert "poc" in rep["kept"]
    assert rep["always_seeds"] == ["poc"]


def test_an_unknown_always_tag_is_rejected():
    """A typo must not read as 'that probe is in the set'."""
    with pytest.raises(ValueError, match="unknown seeds"):
        cmin.minimize({"a": {"1"}}, always=["typo"])


def test_an_empty_matrix_is_an_error():
    with pytest.raises(ValueError, match="no seeds"):
        cmin.minimize({})


def _write_features(tmp_path, spec):
    d = tmp_path / "feats"
    d.mkdir()
    for tag, feats in spec.items():
        (d / (tag + ".feats")).write_text("\n".join(sorted(feats)) + "\n")
    return str(d)


def test_load_features_reads_each_seed_file(tmp_path):
    d = _write_features(tmp_path, {"a": {"eb:f:1", "rb:f#0:2"}, "b": {"eb:f:1"}})
    assert cmin.load_features(d) == {"a": {"eb:f:1", "rb:f#0:2"}, "b": {"eb:f:1"}}


def test_apply_copies_every_file_of_a_kept_seed(tmp_path):
    """The metadata file is `<tag>_meta.json`, so a dot-split loses it."""
    d = _write_features(tmp_path, {"a": {"eb:f:1"}, "b": {"eb:f:1"}})
    queue = tmp_path / "queue"
    queue.mkdir()
    for tag in ("a", "b"):
        for ext in ("prog", "txt", "_meta.json"):
            (queue / (tag + "." + ext if ext != "_meta.json" else tag + ext)).write_text(tag)
    out = tmp_path / "kept"

    matrix = cmin.load_features(d)
    rep = cmin.minimize(matrix)
    copied = cmin.apply_selection(rep["kept"], str(queue), str(out))

    assert copied == 3, "all three files of the kept seed, not just the .prog"
    assert sorted(os.listdir(out)) == ["a.prog", "a.txt", "a_meta.json"]


def test_a_tag_that_prefixes_another_does_not_capture_its_files(tmp_path):
    """`a` must not take `ab.prog`: the separator is what makes it a prefix."""
    d = _write_features(tmp_path, {"a": {"eb:f:1"}, "ab": {"eb:f:1"}})
    queue = tmp_path / "queue"
    queue.mkdir()
    for tag in ("a", "ab"):
        (queue / (tag + ".prog")).write_text(tag)
    out = tmp_path / "kept"

    rep = cmin.minimize(cmin.load_features(d))
    assert rep["kept"] == ["a"]
    cmin.apply_selection(rep["kept"], str(queue), str(out))

    assert sorted(os.listdir(out)) == ["a.prog"]


def test_cli_reports_a_missing_feature_directory(tmp_path):
    empty = tmp_path / "nothing"
    empty.mkdir()
    proc = subprocess.run(
        [sys.executable, os.path.join(ROOT, "tools", "cmin.py"),
         "--features", str(empty)],
        capture_output=True, text=True)
    assert proc.returncode == 2
    assert "no *.feats" in proc.stderr


def test_cli_json_report_is_machine_readable(tmp_path):
    d = _write_features(tmp_path, {"a": {"eb:f:1"}, "b": {"eb:f:1"}})
    proc = subprocess.run(
        [sys.executable, os.path.join(ROOT, "tools", "cmin.py"),
         "--features", d, "--json"],
        capture_output=True, text=True)
    assert proc.returncode == 0
    rep = json.loads(proc.stdout)
    assert rep["seeds_in"] == 2 and rep["seeds_kept"] == 1
    assert rep["features_lost"] == 0
