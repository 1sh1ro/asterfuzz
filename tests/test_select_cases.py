"""The diff-aware selector has to fail loudly when it falls back.

A selector that silently returns "everything" on every input is not a selector,
and a selector that silently returns a small wrong list is worse than one that
runs everything. Both failure modes are invisible from the outside, because the
output is just a list of case ids, so they are pinned here.
"""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import select_cases  # noqa: E402


@pytest.fixture(scope="module")
def cmap():
    return select_cases.load_map()


@pytest.fixture(scope="module")
def manifest():
    return select_cases.load_manifest()


def _sel(paths, cmap, manifest):
    return select_cases.select(paths, cmap, manifest)


def test_a_fallocate_change_selects_fallocate_and_the_probes(cmap, manifest):
    ids, rep = _sel(["kernel/core/src/syscall/fallocate.rs"], cmap, manifest)
    assert "p01-fallocate-mode0" in ids and "p06-gpt-zero-entry-size" in ids
    assert rep["full"] == [], "a targeted domain must not escalate to full"
    assert len(ids) < rep["total_cases"], "nothing was actually selected out"


def test_the_specific_rule_wins_over_the_catch_all(cmap):
    """`syscall/**` matches everything, so fallocate has to be tested first.

    If the order were reversed the catch-all would swallow every syscall file
    and escalate to `full`, and the selector would quietly become "run all 35"
    for the most common kind of diff there is.
    """
    hits, _ = select_cases.domains_for(
        ["kernel/core/src/syscall/fallocate.rs"], cmap)
    assert "fallocate" in hits
    assert "syscall-generic" not in hits


def test_the_catch_all_still_catches_what_it_should(cmap):
    hits, _ = select_cases.domains_for(
        ["kernel/core/src/syscall/arch/x86.rs"], cmap)
    assert "syscall-generic" in hits


def test_a_path_in_neither_tree_falls_back_and_says_so(cmap):
    hits, unmatched = select_cases.domains_for(["README.md"], cmap)
    assert cmap["fallback"] in hits
    assert unmatched == ["README.md"], "an unmatched path must be reported"


def test_probe_domains_run_even_when_the_diff_touches_nothing_of_theirs(
        cmap, manifest):
    """A bug with no probe is a bug that can be fixed silently."""
    ids, _ = _sel(["kernel/core/src/fs/vfs/path/mod.rs"], cmap, manifest)
    for probe in ("p01-fallocate-mode0", "p03-setxattr-order",
                  "p09-tiny-device"):
        assert probe in ids, "%s did not run for an unrelated diff" % probe


def test_a_full_weighted_domain_selects_everything(cmap, manifest):
    """The honest answer for the mount boundary is the whole canary."""
    ids, rep = _sel(["kernel/core/src/syscall/mount.rs"], cmap, manifest)
    assert rep["full"] == ["mount"]
    assert len(ids) == rep["total_cases"]


def test_always_on_alone_does_not_escalate_to_full(cmap, manifest):
    """`block` is both always-on and `full`; the always-on half must not fire.

    Without this separation every diff selects all 35 cases, which is the whole
    cost the selector exists to avoid.
    """
    ids, rep = _sel(["kernel/core/src/syscall/setxattr.rs"], cmap, manifest)
    assert rep["full"] == []
    assert len(ids) < rep["total_cases"]


def test_selected_ids_are_a_subset_in_manifest_order(cmap, manifest):
    """`canary.py --only` takes ids; order matters only for reading logs, but a
    selector that returns duplicates or invented ids would be a silent bug."""
    ids, _ = _sel(["kernel/core/src/syscall/fallocate.rs",
                   "kernel/core/src/fs/vfs/path/mod.rs"], cmap, manifest)
    order = [c["id"] for c in manifest["cases"]]
    assert ids == [i for i in order if i in set(ids)]


def test_every_selected_id_is_real(cmap, manifest):
    ids, _ = _sel(["kernel/core/src/syscall/fallocate.rs"], cmap, manifest)
    known = {c["id"] for c in manifest["cases"]}
    assert set(ids) <= known


def test_the_map_covers_every_case_domain_in_the_manifest(cmap, manifest):
    """An unreferenced domain is a class of bug CI can never select for.

    Not a claim that the mappings are right -- they are hand-written and
    incomplete by construction -- but a case domain that no kernel path can
    reach is one that only ever runs by accident.
    """
    covered = set()
    for entry in cmap["domains"].values():
        covered.update(entry.get("covers", []))
    covered.update(cmap.get("always", []))
    unreached = sorted({c["domain"] for c in manifest["cases"]} - covered)
    assert not unreached, ("case domains no kernel path can select for: %s -- "
                           "either add a domain or accept that these cases only "
                           "run in the full canary" % unreached)


def test_every_domain_has_a_weighting_and_a_reason(cmap):
    for name in cmap["domains"]:
        assert name in cmap["weighting"], "%s has no weighting" % name
        assert cmap["weighting"][name] in ("full", "targeted")
        assert cmap["domains"][name].get("why"), "%s has no why" % name


def test_the_cli_rejects_an_empty_diff_instead_of_guessing():
    proc = subprocess.run(
        [sys.executable, os.path.join(ROOT, "tools", "select_cases.py")],
        input="", capture_output=True, text=True)
    assert proc.returncode != 0
    assert "no changed paths" in proc.stderr


def test_the_cli_reads_paths_from_stdin():
    proc = subprocess.run(
        [sys.executable, os.path.join(ROOT, "tools", "select_cases.py")],
        input="kernel/core/src/syscall/fallocate.rs\n", capture_output=True,
        text=True)
    assert proc.returncode == 0, proc.stderr
    assert "p01-fallocate-mode0" in proc.stdout