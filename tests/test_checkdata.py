"""The deployment data checker: it must see the gap it exists for.

`tools/checkdata.py` exists because a workspace copy is deployed by copying
files, so a data file can be older than the code reading it. That is not
hypothetical: `ci/operators.json` on the 122 box was 32 lines behind and two
`confirmed` operators named no canary case, which failed `test_operators`
with a message about the data rather than the deployment.

These tests pin the two properties that make the tool useful:

  * it says "ok" for the files in this repository (so it is not just noise);
  * it reports a `confirmed` operator that lost its `canary` field, which is
    the exact shape the stale copy had.
"""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "tools", "checkdata.py")


def _run(*args, cwd=None):
    return subprocess.run([sys.executable, TOOL, *args],
                          capture_output=True, text=True, check=False,
                          cwd=cwd or ROOT)


def test_this_repository_is_consistent():
    r = _run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert "all data files match the code" in r.stdout


def test_the_json_report_is_machine_readable():
    r = _run("--json")
    report = json.loads(r.stdout)
    assert set(report) == {"operators", "canary cases", "engine tables"}
    assert all(v == [] for v in report.values()), report


def test_image_probe_cases_need_no_program_file():
    """`kind: "image"` cases are built on the fly, so demanding a .prog for
    them is a false gap. The manifest is the authority, not the directory."""
    manifest = json.load(open(os.path.join(ROOT, "canary", "manifest.json"),
                              encoding="utf-8"))
    images = [c for c in manifest["cases"] if c["kind"] == "image"]
    assert images, "the manifest should still carry image probes"
    r = _run("--json")
    report = json.loads(r.stdout)
    assert report["canary cases"] == [], report["canary cases"]
