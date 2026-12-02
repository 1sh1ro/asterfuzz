"""The driver's budget and its report.

Two things a long campaign depends on, both pinned here because a run that
loses them loses its results silently:

1. `-n` bounds rounds, and a round can take up to BOOT_TIMEOUT_S when the
   guest hangs, so `-n N` bounds the wall clock at N * 150s -- a bound nobody
   asked for and nobody can read off the command line. `-t` bounds the wall
   clock directly, which is what a scheduled window needs.
2. The report used to be printed once, after the loop. A run that stopped on
   its budget reported nothing: no totals, no per-oracle scoreboard, not even
   the bugs it had already found. The report is now written as the run goes,
   so a stopped run still says what it found.
"""
import ast
import json
import os
import sys
import time
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from runner import main as runner_main  # noqa: E402


def _help(flag):
    """The driver's own help text for one budget flag.

    The flags are read back off main()'s source rather than by calling it:
    calling main() boots a guest, and the budget contract is with whoever
    schedules a campaign, so it has to be checkable without one.
    """
    tree = ast.parse(Path(runner_main.__file__).read_text())
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not (isinstance(func, ast.Attribute)
                and func.attr == "add_argument"):
            continue
        if not node.args or not isinstance(node.args[0], ast.Constant):
            continue
        if node.args[0].value != flag:
            continue
        for kw in node.keywords:
            if kw.arg == "help":
                return ast.literal_eval(kw.value)
    raise AssertionError(f"the driver must document {flag}")


def test_the_driver_offers_a_wall_clock_budget():
    """`-t` is what a scheduled window needs: a time, not a round count."""
    text = _help("-t")
    assert "wall" in text.lower()
    assert "second" in text.lower()


def test_the_round_budget_documents_what_a_round_costs():
    """`-n N` bounds the wall clock at N * BOOT_TIMEOUT_S, and the help has
    to say so: a reader choosing `-n 500` has to know that a single hanging
    guest can make that an eight-hour campaign."""
    text = _help("-n")
    assert "BOOT_TIMEOUT_S" in text
    assert "150" in text


class _FakeExecutor:
    """A guest that never boots, so the driver's own loop is what runs."""

    def __init__(self, *a, **kw):
        self.boots = 0

    def write_image(self, data):
        pass

    def write_workload(self, data):
        pass

    def boot(self):
        self.boots += 1
        time.sleep(0.01)
        return ("", b"", False, False)


class _FakeFs:
    """Just enough filesystem for the driver to reach its loop."""

    NAME = "fake"
    MODEL = None
    MOUNT_TYPE = "ext2"

    def make_seed(self, path):
        return b"\0" * 4096

    def make_image_mutator(self, image):
        return None

    def image_kinds(self, image):
        return {}


def _run_driver(tmp_path, monkeypatch, argv):
    workdir = tmp_path / "work"
    # use_fs() repoints WORKDIR at the filesystem's own directory, from the
    # base captured when config was imported, so the test has to patch that
    # base rather than the attribute.
    monkeypatch.setattr(runner_main.config, "_BASE_WORKDIR", workdir)
    monkeypatch.setattr(runner_main.config, "WORKDIR", workdir)
    monkeypatch.setattr(runner_main.config, "MINICOV", None)
    monkeypatch.setattr(runner_main, "Executor", _FakeExecutor)
    monkeypatch.setattr(runner_main, "build_fixtures", lambda *a, **k: [])
    monkeypatch.setattr(runner_main, "build_sysexec", lambda: None)
    monkeypatch.setattr(runner_main, "build_guest_iso", lambda *a, **k: None)
    monkeypatch.setattr(runner_main.fs_mod, "get", lambda name: _FakeFs())
    monkeypatch.setattr(runner_main.config, "ISO", tmp_path / "iso")
    monkeypatch.setenv("ASTERFUZZ_SKIP_BUILD", "1")
    monkeypatch.setattr(sys, "argv", argv)
    try:
        runner_main.main()
    except SystemExit:
        pass
    return workdir


def test_the_run_report_survives_a_run_that_stops_on_its_budget(tmp_path,
                                                                monkeypatch):
    """A run cut short on its budget must still be able to say what it found.

    The report is the first thing a reader looks at; if it only exists when
    the loop finishes normally, then every interrupted run -- by the wall
    clock, by the scheduler, by a hand -- reports nothing at all.
    """
    workdir = _run_driver(tmp_path, monkeypatch,
                          ["asterfuzz-runner", "run", "-t", "0"])
    report = workdir / "run_report.json"
    assert report.exists(), "the run must leave its report behind"
    data = json.loads(report.read_text())
    for field in ("findings", "unique_bugs", "rounds", "elapsed_s", "oracles"):
        assert field in data, f"the report must carry {field}"


def test_the_wall_clock_budget_stops_the_run(tmp_path, monkeypatch):
    """`-t` bounds the run in time, not in rounds."""
    workdir = _run_driver(tmp_path, monkeypatch,
                          ["asterfuzz-runner", "run", "-t", "0.05"])
    report = json.loads((workdir / "run_report.json").read_text())
    assert report["rounds"] == 0, \
        "a budget of 0.05s cannot afford a round that takes 10ms plus setup"
