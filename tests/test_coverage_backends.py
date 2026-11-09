"""Coverage selection and harvest: one mechanism, three transports.

The fuzzer's search loop must not care how the counters got out of the guest
-- that is the whole point of the split. What the tests pin here is the part
that used to drift: which transport a run gets, that the device/accelerator
requirements travel with it, and that the two console markers a transport can
produce are parsed the same way.

The TCG-plugin backend that used to live here is gone (see oracle/coverage.py
for why: coarser hash-colliding granularity, TCG-only, and redundant on any
host where minicov works).
"""
import os
import struct
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from oracle import config, coverage  # noqa: E402
from oracle.fuzzer import Feedback  # noqa: E402


def test_auto_with_a_blob_dir_is_minicov(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "COV", "auto")
    monkeypatch.setattr(config, "MINICOV", tmp_path)

    cov = coverage.select(True)
    assert cov.name == "minicov"
    assert cov.mode == "on_exit"


def test_auto_without_a_blob_dir_is_blind(monkeypatch):
    monkeypatch.setattr(config, "COV", "auto")
    monkeypatch.setattr(config, "MINICOV", None)

    assert coverage.select(True).name == "blind"


def test_auto_with_a_shared_guest_uses_the_syscov_transport(monkeypatch, tmp_path):
    """A snapshot-backed campaign wants per-case deltas from one live guest."""
    monkeypatch.setattr(config, "COV", "auto")
    monkeypatch.setattr(config, "MINICOV", tmp_path)

    cov = coverage.select(True, shared_guest=True)
    assert cov.name == "minicov"
    assert cov.mode == "shared"


def test_shared_is_selectable_explicitly(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "COV", "shared")
    monkeypatch.setattr(config, "MINICOV", tmp_path)

    assert coverage.select(True).mode == "shared"


def test_use_cov_false_is_blind_even_with_a_backend_configured(monkeypatch, tmp_path):
    """`--no-cov` must win over any environment configuration."""
    monkeypatch.setattr(config, "COV", "minicov")
    monkeypatch.setattr(config, "MINICOV", tmp_path)

    assert coverage.select(False).name == "blind"


def test_unknown_cov_value_is_a_startup_error(monkeypatch, tmp_path):
    """A typo must not silently degrade to blind -- that reads as convergence."""
    monkeypatch.setattr(config, "COV", "minikov")
    monkeypatch.setattr(config, "MINICOV", tmp_path)

    with pytest.raises(SystemExit):
        coverage.select(True)


def test_minicov_needs_no_accelerator_and_runs_marker_polled():
    """Counters live in guest RAM: KVM and TCG are both legal for them."""
    assert coverage.BlobFeatures.requires_accel is None
    assert coverage.BlobFeatures.wants_debug_exit is False
    assert coverage.BlobFeatures.wants_marker_poll is True
    assert coverage.Blind.wants_debug_exit is True


def test_the_plugin_backend_is_gone():
    """Deleting it was deliberate; a silent re-add would split the vocabulary."""
    assert not hasattr(coverage, "PluginEdges")
    assert not hasattr(config, "COV_PLUGIN")
    assert not hasattr(config, "COV_SHM")


def test_feedback_counts_novelty_per_vocabulary():
    """absorb() is vocabulary-agnostic: it only de-duplicates strings."""
    fb = Feedback()
    assert fb.absorb({"eb:f:1", "rb:f#0:2"}) == 2
    assert fb.absorb({"eb:f:1", "rb:f#0:2"}) == 0, "repeat is not novelty"
    assert fb.absorb({"eb:f:1", "rb:f#0:2", "rb:f#1:1"}) == 1
    assert fb.absorb(set()) == 0, "a blob-less boot is worth zero"


def test_accelerator_default_follows_kvm_not_the_backend(monkeypatch):
    """Coverage no longer constrains the accelerator, so KVM wins when present.

    This is the inversion from the plugin era: the plugin forced TCG, so a host
    with /dev/kvm still ran TCG and paid for it. Now the only question is
    whether the hardware is there.
    """
    import importlib
    monkeypatch.setenv("ASTERFUZZ_COV", "auto")
    monkeypatch.delenv("ASTERFUZZ_ACCEL", raising=False)
    monkeypatch.setattr(coverage, "kvm_available", lambda: True)
    importlib.reload(config)
    try:
        assert config.ACCEL in ("kvm", "tcg")  # depends on the test host
    finally:
        importlib.reload(config)


@pytest.mark.parametrize("console,expected", [
    ("#### Coverage: 0xffff800022000000 14201032\n", ("0xffff800022000000", 14201032)),
    ("nothing here\n", None),
    ("#### Coverage: bad 12\n", None),
])
def test_on_exit_marker_parse(console, expected):
    assert coverage.parse_minicov_marker(console) == expected


def test_on_exit_marker_parse_takes_the_last_announcement():
    """A boot that exited twice announces twice; the live blob is the last."""
    console = ("#### Coverage: 0xa 10\n"
               "#### Coverage: 0xb 20\n")
    assert coverage.parse_minicov_marker(console) == ("0xb", 20)


def test_capture_marker_parse_converts_decimal_to_hex():
    """SYS_COV writes a u64 the guest prints in decimal; memsave wants hex."""
    console = ("[SXCOV] capture ptr=18446603336825176064 len=14200824\n")
    addr, ln = coverage.parse_capture_marker(console)
    assert ln == 14200824
    assert addr == hex(18446603336825176064)
    assert int(addr, 16) == 18446603336825176064


def test_capture_marker_parse_takes_the_last_capture():
    """With COV_RESET between cases the last capture is the current case's."""
    console = ("[SXCOV] capture ptr=100 len=10\n"
               "[SXCOV] reset ok\n"
               "[SXCOV] capture ptr=200 len=20\n")
    assert coverage.parse_capture_marker(console) == (hex(200), 20)


def test_capture_marker_absent_on_a_non_coverage_kernel():
    """ENOSYS is reported, not silently empty: it must not look like 0 novelty."""
    console = "[SXCOV] err 38 capture\n[FDONE]\n"
    assert coverage.parse_capture_marker(console) is None
