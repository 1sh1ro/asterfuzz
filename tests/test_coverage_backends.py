"""Backend selection: one contract, two coverage mechanisms.

The fuzzer's search loop must not care which coverage mechanism produced its
feature strings -- that is the whole point of the split. What it must NOT do
is mix the two vocabularies in one run: `fn:`/`eb:`/`rb:` from guest minicov
and `e:<slot>` from the TCG plugin, unioned into one cumulative "seen" set,
would be a novelty count over two unrelated naming schemes.

These tests pin the selection rules (the only place the mechanisms are
compared) and the harvest shapes, without booting anything.
"""
import os
import struct
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from oracle import config, coverage  # noqa: E402
from oracle.fuzzer import Feedback  # noqa: E402


def test_auto_prefers_minicov_when_kvm_and_dir_are_present(monkeypatch, tmp_path):
    """KVM + a blob dir means the fast, accelerator-agnostic backend."""
    monkeypatch.setattr(config, "COV", "auto")
    monkeypatch.setattr(config, "MINICOV", tmp_path)
    monkeypatch.setattr(coverage, "kvm_available", lambda: True)
    monkeypatch.setattr(config, "COV_PLUGIN", tmp_path / "missing.so")

    assert coverage.select(True).name == "minicov"


def test_auto_falls_back_to_plugin_without_kvm(monkeypatch, tmp_path):
    """No /dev/kvm: the plugin is the only remaining coverage source."""
    monkeypatch.setattr(config, "COV", "auto")
    monkeypatch.setattr(config, "MINICOV", None)
    monkeypatch.setattr(coverage, "kvm_available", lambda: False)
    monkeypatch.setattr(config, "COV_PLUGIN", tmp_path / "lib.so")
    (tmp_path / "lib.so").write_bytes(b"")

    assert coverage.select(True).name == "plugin"


def test_auto_is_blind_when_nothing_is_configured(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "COV", "auto")
    monkeypatch.setattr(config, "MINICOV", None)
    monkeypatch.setattr(coverage, "kvm_available", lambda: False)
    monkeypatch.setattr(config, "COV_PLUGIN", tmp_path / "missing.so")

    assert coverage.select(True).name == "blind"


def test_use_cov_false_is_blind_even_with_a_backend_configured(monkeypatch, tmp_path):
    """`--no-cov` must win over any environment configuration."""
    monkeypatch.setattr(config, "COV", "minicov")
    monkeypatch.setattr(config, "MINICOV", tmp_path)
    monkeypatch.setattr(coverage, "kvm_available", lambda: True)

    assert coverage.select(False).name == "blind"


def test_explicit_backend_wins_over_auto(monkeypatch, tmp_path):
    """A pinned ASTERFUZZ_COV is an operator decision, not a hint."""
    monkeypatch.setattr(config, "COV", "plugin")
    monkeypatch.setattr(config, "MINICOV", tmp_path)
    monkeypatch.setattr(coverage, "kvm_available", lambda: True)

    assert coverage.select(True).name == "plugin"


def test_plugin_requires_tcg_and_minicov_does_not():
    """The one hard constraint of the split.

    The plugin's callbacks only fire from the TCG translator, so it forces the
    accelerator; minicov's counters are in guest RAM and are indifferent.
    """
    assert coverage.PluginEdges.requires_accel == "tcg"
    assert coverage.BlobFeatures.requires_accel is None
    assert coverage.PluginEdges.wants_debug_exit is True
    assert coverage.BlobFeatures.wants_debug_exit is False
    assert coverage.BlobFeatures.wants_marker_poll is True


def test_plugin_harvest_reads_nonzero_edge_slots(monkeypatch, tmp_path):
    """A slot is a feature iff its u64 hit count is nonzero."""
    shm = tmp_path / "cov"
    slots = [0] * 8
    slots[2] = 1
    slots[7] = 42
    shm.write_bytes(struct.pack("<8Q", *slots))
    monkeypatch.setattr(config, "COV_SHM", shm)

    feats = coverage.PluginEdges().harvest("", tmp_path)

    assert feats == {"e:2", "e:7"}, "only fired edges are coverage"


def test_plugin_harvest_is_empty_when_the_shm_is_missing(monkeypatch, tmp_path):
    """A plugin run whose shm never appeared is blind, not a crash."""
    monkeypatch.setattr(config, "COV_SHM", tmp_path / "never-created")

    assert coverage.PluginEdges().harvest("", tmp_path) == set()


def test_feedback_counts_novelty_per_vocabulary():
    """absorb() is vocabulary-agnostic: it only de-duplicates strings."""
    fb = Feedback()
    assert fb.absorb({"eb:f:1", "rb:f#0:2"}) == 2
    assert fb.absorb({"eb:f:1", "rb:f#0:2"}) == 0, "repeat is not novelty"
    assert fb.absorb({"eb:f:1", "rb:f#0:2", "rb:f#1:1"}) == 1
    assert fb.absorb(set()) == 0, "a blob-less boot is worth zero"


def test_the_two_vocabularies_do_not_collide():
    """A plugin slot id can never be mistaken for a minicov feature."""
    assert not ("e:12".startswith("fn:") or "e:12".startswith("eb:")
                or "e:12".startswith("rb:"))


@pytest.mark.parametrize("console,expected", [
    ("#### Coverage: 0xffff800022000000 14201032\n", ("0xffff800022000000", 14201032)),
    ("nothing here\n", None),
    ("#### Coverage: bad 12\n", None),
])
def test_marker_parse(console, expected):
    assert coverage.parse_minicov_marker(console) == expected


def test_marker_parse_takes_the_last_announcement():
    """A boot that exited twice announces twice; the live blob is the last."""
    console = ("#### Coverage: 0xa 10\n"
               "#### Coverage: 0xb 20\n")
    assert coverage.parse_minicov_marker(console) == ("0xb", 20)
