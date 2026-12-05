"""The model-derived L3 comparison is silent once L2 has desynced the worlds.

Found during the depth campaign's first live run (2026-10-12): nine integrity
findings in ten minutes, each a "size PATH: model != kernel" mismatch. Every
program behind them had an earlier L2 errno divergence, so the model's final
tree was replayed from a state the kernel never had -- one program's listing
even showed the kernel value the finding claimed was missing. Minimal repros
of the flagged paths (fallocate-extended size, a write to a 5-link inode)
persisted correctly across the harness's own remount. The mismatches were our
cascade; the gate below is what keeps them out of the finding stream.
"""
import sys

sys.path.insert(0, ".")

from oracle.oracle import _integrity_finding_due  # noqa: E402


def test_hung_or_crashed_never_reports():
    assert not _integrity_finding_due(True, False, -1, True, ["x"])
    assert not _integrity_finding_due(False, True, -1, True, ["x"])


def test_desync_without_a_shadow_never_reports():
    # stop_at >= 0: the model moved onto a state the kernel never had.
    assert not _integrity_finding_due(False, False, 0, True, ["size /a: 1 != 2"])
    assert not _integrity_finding_due(False, False, 17, True, ["missing /a"])


def test_desync_with_a_sound_shadow_reports():
    """The shadow replay rebuilt the tree from the kernel's own answers --
    the comparison is sound again, and a real persistence divergence gets
    through (this is what arm E's post-desync programs were silently
    losing)."""
    assert _integrity_finding_due(False, False, 3, True, ["size /a: 1 != 2"],
                                  shadowed=True)


def test_desync_with_a_shadow_but_no_mismatches_is_clean():
    assert not _integrity_finding_due(False, False, 3, True, [], shadowed=True)


def test_perturbed_image_never_reports():
    assert not _integrity_finding_due(False, False, -1, False, ["missing /a"])


def test_clean_round_with_mismatches_reports():
    assert _integrity_finding_due(False, False, -1, True, ["size /a: 1 != 2"])
    assert not _integrity_finding_due(False, False, -1, True, [])


def test_a_failed_umount_silences_the_tree_comparison():
    """umount ENOSPC leaves the image without the program's writes; the
    remount lists a filesystem the guest never produced (measured: 7 unique
    integrity cases, all with "can't unmount /mnt: No space left on device")."""
    from oracle.checks.l3_integrity import IntegrityOracle

    class R:
        model = object()
        strict_image = True
        umount_failed = False
        # The post-state listing. A filesystem whose init takes no snapshot
        # (ramfs) has none, and the comparison has nothing to compare then.
        real_ls = {"": {"type": "dir"}}

    r = R()
    assert IntegrityOracle().applies(r)
    r.umount_failed = True
    assert not IntegrityOracle().applies(r)
    r.umount_failed = False
    r.real_ls = None
    assert not IntegrityOracle().applies(r), "no post-state: nothing to compare"
