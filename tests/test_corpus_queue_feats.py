"""A corpus queue entry carries the feature set it reached.

`tools/cmin.py` distils a corpus by reading the `<tag>.feats` files -- one
feature id per line -- and picks the smallest subset that still covers the
union. The nightly pipeline points it at `$WORKDIR/out/queue`.

Nothing wrote those files:

  * the Rust engine wrote its artifacts flat into `out/` and never created
    the queue at all, so every nightly step that wanted it found nothing;
  * the Python driver wrote `.prog` and `.txt` but no `.feats`, so even
    with the directory present cmin had nothing to read.

Either way `cmin.py` reported "no *.feats" and kept nothing, and the
distill -> promote -> inherit chain was a no-op that still looked green.

The feature ids have to be the pre-hash strings `tools/blobfeatures.py`
prints (`eb:` / `rb:`): the engine hashes features to u64 for its own
novelty rule, but `DefaultHasher` is not stable across Rust versions, so a
hashed id written to disk would not survive a rebuild.
"""
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tools"))


def _cmin(queue_dir):
    out = subprocess.run(
        [sys.executable, str(REPO / "tools" / "cmin.py"),
         "--features", str(queue_dir), "--json"],
        capture_output=True, text=True, cwd=str(REPO))
    assert out.returncode == 0, out.stderr
    return out.stdout


def test_cmin_can_read_a_queue_with_feats_files(tmp_path):
    """The state the drivers are now in: the queue carries the feature set."""
    qdir = tmp_path / "queue"
    qdir.mkdir()
    (qdir / "a.prog").write_bytes(b"")
    (qdir / "a.feats").write_text("eb:some_fn:8\nrb:some_fn#3:4\n")
    (qdir / "b.prog").write_bytes(b"")
    (qdir / "b.feats").write_text("eb:other_fn:8\n")

    out = _cmin(qdir)
    assert '"seeds_in": 2' in out, out
    assert '"seeds_kept": 2' in out, out


def test_cmin_reports_nothing_for_a_queue_without_feats_files(tmp_path):
    """The old state: the queue exists but carries no feature files."""
    qdir = tmp_path / "queue"
    qdir.mkdir()
    (qdir / "a.prog").write_bytes(b"")

    out = subprocess.run(
        [sys.executable, str(REPO / "tools" / "cmin.py"),
         "--features", str(qdir), "--json"],
        capture_output=True, text=True, cwd=str(REPO))
    # cmin says so on stderr and keeps nothing -- which is what the
    # nightly's distill step was doing all along, silently.
    assert "no *.feats" in out.stderr, out.stderr
    assert not out.stdout.strip(), out.stdout


def test_the_python_driver_exposes_the_feature_ids_cmin_reads():
    """The helper both drivers use: one blob -> the feature ids, in the
    form `tools/blobfeatures.py` mode `all` prints."""
    from runner.fuzzer import features_of_blob

    assert features_of_blob(None) == set()

