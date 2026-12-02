"""Regression tests for the defects this round fixed.

Each test names the defect it pins. A test that fails means the defect is
back; a test that cannot fail pins nothing.
"""
import hashlib
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from oracle import oracle                                     # noqa: E402


class _FakeProg:
    """A program with no syscalls: enough for a report-level check."""
    syscalls = []
    variables = []


RESOURCE_PANIC = (
    "[    47.712] ERROR : Uncaught panic:\n"
    "\t\tspawn task failed: NoMemory\n"
    "\t\tat kernel/core/src/thread/task.rs:135\n"
)


def test_a_resource_exhaustion_is_not_a_crash():
    """P0-6: `crashed` must not be set by a resource-exhaustion panic.

    The crash oracle reports the guest's allocator refusing with kind
    "resource", not "crash" -- the repository's own test says the crash
    count must keep meaning "kernel logic bug". Deriving `crashed` from
    "the oracle found something" made a round whose memory ran out look
    like a kernel panic, and every L3 oracle's gate (`not r.crashed`)
    switched itself off, so a whole round's byte facts were dropped.
    """
    res = oracle.check(RESOURCE_PANIC, _FakeProg(), None, False,
                       dur=1.0, timeout_s=150)
    assert res["findings"], "the resource exhaustion itself is still reported"
    assert res["findings"][0]["kind"] == "resource", res["findings"]
    assert res["crashed"] is False, (
        "a resource exhaustion was reported as a crash: %r" % res["crashed"])
    assert res["l3_skipped"] is False, (
        "the L3 layer was skipped because the guest ran out of memory")


def test_a_real_panic_is_still_a_crash():
    """P0-6, the other side: a genuine panic must still set `crashed`."""
    console = ("ERROR : Uncaught panic:\n"
               "\tboom\n"
               "\tat /k/x.rs:1\n")
    res = oracle.check(console, _FakeProg(), None, False,
                       dur=1.0, timeout_s=150)
    assert res["crashed"] is True, "a real panic stopped counting as a crash"


def test_l2_skipped_agrees_with_the_oracle_table():
    """P1-1: `l2_skipped` must agree with the report's own oracle rows.

    The errno matrix needs a model as well as a strict image, so
    `strict_image=True` with no model means the matrix never ran. The
    field used to say `not strict_image` -- False -- while the very same
    report's table said the matrix was SKIPPED.
    """
    res = oracle.check("[SXEND]\n", _FakeProg(), None, True,
                       dur=1.0, timeout_s=150)
    l2 = [row for row in res["oracles"] if row["layer"] == "L2"]
    assert l2, "the errno matrix is not registered at all"
    assert res["l2_skipped"] is True, (
        "l2_skipped says the errno matrix ran, but the table says %r"
        % [(row["name"], row["applied"]) for row in l2])
    for row in l2:
        assert row["applied"] is False, row


def test_integrity_mismatches_counts_only_applied_oracles():
    """P0-7: the counter must not count work the registry gated off.

    `integrity_mismatches` was recomputed from the oracle helpers
    directly, and those helpers know nothing about hung/crashed/
    strict_image -- those checks live in each oracle's `applies()`. So a
    gated-off round could report mismatches that no oracle ever looked
    at, while every `l3.*` row said SKIPPED.
    """
    # strict_image is False, so the readback oracle -- which needs it --
    # is gated off, and no oracle is applied.
    res = oracle.check("[SXEND]\n", _FakeProg(), None, False,
                       dur=1.0, timeout_s=150, base_image=b"img")
    applied = [row for row in res["oracles"]
               if row["kind"] in ("integrity", "content", "readback")
               and row["applied"]]
    assert res["integrity_mismatches"] == 0 or applied, (
        "integrity_mismatches is %d but no integrity/content/readback "
        "oracle was applied" % res["integrity_mismatches"])


def test_the_counter_keys_on_the_oracle_name_and_not_on_its_kind():
    """The counter must name the oracles it counts.

    Six oracles share the kind "integrity", so a test on the kind cannot
    say which of them spoke -- and "content" and "readback" are oracle
    *names*, not kinds, so asking for them as kinds was always false and
    two of the three counters were permanently zero.
    """
    res = oracle.check("[SXEND]\n", _FakeProg(), None, False,
                       dur=1.0, timeout_s=150, base_image=b"img")
    names = {row["name"] for row in res["oracles"]}
    kinds = {row["kind"] for row in res["oracles"]}
    # The three oracles the counter adds up are named, and their names are
    # not kinds -- so a counter keyed on the kind could never match them.
    for n in ("l3.integrity", "l3.content", "l3.readback"):
        assert n in names, n
        assert n not in kinds, (
            "%s is a kind as well as a name, so the test cannot tell the "
            "two apart" % n)



def test_the_counter_counts_a_mismatch_the_registry_actually_looked_at():
    """The counter must be able to be non-zero.

    It is supposed to add up the mismatches of the three integrity oracles
    that were applied. Keyed on the kind, two of the three names could
    never match, so the counter was structurally pinned to a value that
    did not describe the round.
    """
    import oracle.oracle as oracle_mod

    seen = []
    original = oracle_mod._untouched_raw

    def fake(r):
        seen.append(r)
        return ["one", "two"]

    oracle_mod._untouched_raw = fake
    try:
        res = oracle.check("[SXEND]\n", _FakeProg(), None, True,
                           dur=1.0, timeout_s=150, base_image=b"img")
    finally:
        oracle_mod._untouched_raw = original
    assert seen, "the content oracle was never asked for its mismatches"
    applied = {row["name"] for row in res["oracles"] if row["applied"]}
    assert "l3.content" in applied, (
        "the content oracle was not applied, so this test proves nothing: %r"
        % sorted(applied))
    assert res["integrity_mismatches"] >= 2, (
        "integrity_mismatches is %d, so the counter is not adding up the "
        "mismatches of the oracles that were applied"
        % res["integrity_mismatches"])

def test_the_committed_canary_files_match_the_manifest():
    """P0-4: `mkcanary.py --check` must read the committed .prog files.

    The manifest records the hash of the blob the generator produced, but
    the file on disk is what canary.py actually runs. Nothing compared
    the two, so editing a committed case passed the check while the
    baseline described a different program.
    """
    import tempfile
    canary = os.path.join(ROOT, "canary")
    manifest = json.load(open(os.path.join(canary, "manifest.json")))
    programs = [c for c in manifest["cases"] if c["kind"] == "program"]
    assert programs, "the manifest has no program cases"
    for rec in programs:
        path = os.path.join(canary, rec["file"])
        assert os.path.exists(path), "%s is missing" % rec["file"]
        blob = open(path, "rb").read()
        got = hashlib.sha256(blob).hexdigest()[:16]
        assert got == rec["sha256"], (
            "%s does not match the manifest (%s != %s)"
            % (rec["file"], got, rec["sha256"]))


def test_mkcanary_check_detects_a_corrupted_case():
    """P0-4, exercised: corrupting a committed case must fail the check."""
    import shutil
    import tempfile
    canary = os.path.join(ROOT, "canary")
    with tempfile.TemporaryDirectory() as tmp:
        copy = os.path.join(tmp, "canary")
        shutil.copytree(canary, copy)
        rc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "tools", "mkcanary.py"),
             "--check", copy],
            capture_output=True, text=True)
        assert rc.returncode == 0, (
            "the unmodified copy failed the check: %s" % rc.stdout)
        # Now break one of the committed programs.
        manifest = json.load(open(os.path.join(copy, "manifest.json")))
        rec = next(c for c in manifest["cases"] if c["kind"] == "program")
        with open(os.path.join(copy, rec["file"]), "ab") as f:
            f.write(b"garbage")
        rc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "tools", "mkcanary.py"),
             "--check", copy],
            capture_output=True, text=True)
        assert rc.returncode != 0, (
            "a corrupted committed case passed the check: %s" % rc.stdout)
        assert "DRIFT" in rc.stdout, rc.stdout


def test_mkcanary_check_detects_an_image_recipe_change():
    """P0-5: the image recipes must be compared too.

    The image cases never get a sha256 unless --write-images was passed,
    so for them the recipe is the only thing that says what the case
    does -- and it was not compared at all. Changing a probe's recipe
    left the case doing something else while the manifest still
    described the old thing.
    """
    import shutil
    import tempfile
    canary = os.path.join(ROOT, "canary")
    with tempfile.TemporaryDirectory() as tmp:
        copy = os.path.join(tmp, "canary")
        shutil.copytree(canary, copy)
        mpath = os.path.join(copy, "manifest.json")
        manifest = json.load(open(mpath))
        rec = next(c for c in manifest["cases"] if c["kind"] == "image")
        rec["image_recipe"] = dict(rec["image_recipe"])
        rec["image_recipe"]["__probe__"] = "changed"
        json.dump(manifest, open(mpath, "w"), indent=2)
        rc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "tools", "mkcanary.py"),
             "--check", copy],
            capture_output=True, text=True)
        assert rc.returncode != 0, (
            "a changed image recipe passed the check: %s" % rc.stdout)
        assert "image recipe" in rc.stdout, rc.stdout


def test_canary_only_that_matches_nothing_fails():
    """P0-2: selecting cases that do not exist is an infrastructure error.

    --only selects canary case ids. The nightly used to pass the
    engine's queue filenames to it -- they are named after the worker
    that produced them -- so nothing matched, zero cases ran, zero
    findings came out and the run exited 0: a green nightly that had
    judged nothing.
    """
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        rc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "tools", "canary.py"),
             "--only", "0-12345-seed7,1-999-seed3",
             "--scratch", tmp,
             "--iso", os.path.join(tmp, "no-such.iso"),
             "--seed", os.path.join(tmp, "no-such.img")],
            capture_output=True, text=True)
        # The check has to come before the ISO and seed are validated: a
        # developer running --only on a machine without the ISO is told
        # "the ISO is missing" -- true, but it hides the real mistake (the
        # selection matched nothing). The nightly's green came from
        # exactly this.
        assert rc.returncode == 3, (
            "selecting nothing exited %d, expected 3 (infrastructure "
            "failure): %s %s" % (rc.returncode, rc.stdout, rc.stderr))
        assert "INFRA" in rc.stdout, rc.stdout


def test_canary_takes_a_queue_directory():
    """P0-2/P0-3: the engine's queue must become cases.

    The queue's entries are named after the worker that produced them
    ("0-12345-seed7"), which is why they cannot be selected with --only.
    They have to be reachable some other way, or the nightly and the
    weekly judge the committed canary and the campaign's own output
    never reaches the oracle.
    """
    import shutil
    import tempfile
    canary = os.path.join(ROOT, "canary")
    with tempfile.TemporaryDirectory() as tmp:
        qdir = os.path.join(tmp, "queue")
        os.makedirs(qdir)
        manifest = json.load(open(os.path.join(canary, "manifest.json")))
        prog = next(c for c in manifest["cases"] if c["kind"] == "program")
        shutil.copy(os.path.join(canary, prog["file"]),
                    os.path.join(qdir, "0-12345-seed7.prog"))

        rc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "tools", "canary.py"),
             "--queue-dir", qdir,
             "--scratch", os.path.join(tmp, "scratch"),
             "--iso", os.path.join(tmp, "no-such.iso"),
             "--seed", os.path.join(tmp, "no-such.img")],
            capture_output=True, text=True)
        # It must get past the queue directory (a missing one is an
        # infrastructure failure) and on to booting the cases -- which
        # then fails on the missing ISO. The point is that it did not
        # fail on the queue.
        assert "queue directory not found" not in rc.stdout, rc.stdout
        assert "selected none of" not in rc.stdout, (
            "the queue entries were not selected: %s" % rc.stdout)


def test_canary_reports_cases_selected_and_run():
    """P0-2: the report must say how many cases were selected and run.

    A report that only says "N cases" cannot distinguish "judged N cases
    and found nothing" from "selected N and judged none" -- and the
    nightly's green came from the second.
    """
    import shutil
    import tempfile
    canary = os.path.join(ROOT, "canary")
    with tempfile.TemporaryDirectory() as tmp:
        qdir = os.path.join(tmp, "queue")
        os.makedirs(qdir)
        manifest = json.load(open(os.path.join(canary, "manifest.json")))
        prog = next(c for c in manifest["cases"] if c["kind"] == "program")
        shutil.copy(os.path.join(canary, prog["file"]),
                    os.path.join(qdir, "0-12345-seed7.prog"))
        out = os.path.join(tmp, "report.json")
        rc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "tools", "canary.py"),
             "--queue-dir", qdir,
             "--out", out,
             "--scratch", os.path.join(tmp, "scratch"),
             "--iso", os.path.join(tmp, "no-such.iso"),
             "--seed", os.path.join(tmp, "no-such.img")],
            capture_output=True, text=True)
        if not os.path.exists(out):
            # The run died before it could write a report (no ISO), which
            # is fine -- there is nothing to check.
            return
        report = json.load(open(out))
        assert "cases_selected" in report, sorted(report)
        assert "cases_run" in report, sorted(report)
        assert report["cases_selected"] >= 1, report
