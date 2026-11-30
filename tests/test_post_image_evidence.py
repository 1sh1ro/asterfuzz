"""The post-image is evidence about *this* round, and only this round.

`l3.content`, `l3.readback`, `l3.inode-accounting` and `l4.leak` all read the
state the program left behind. That state is the image the guest wrote back
after the program ran.

The image on the host is not always that. The guest writes it back only if
the program ran to completion and the post-program remount succeeded. A
guest that died, hung, or whose remount failed leaves the file on disk
holding whatever an earlier round left there -- and the export removes the
file before it tries, so a failed export leaves nothing at all.

Handing such a file to the oracle as "the state after this program" compares
the program against a filesystem it never saw, and the checks report the
difference as a kernel bug.

The guest says whether its round completed: `[FDONE]` is printed only after
the remount and the listing succeeded. A round without it has no post-state
evidence, and the checks that need post-state evidence stay silent.
"""
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from runner.main import _post_image_for  # noqa: E402


class _Exec:
    """The executor, with one image on disk."""

    def __init__(self, path):
        self._path = path

    def target_image(self):
        return Path(self._path)


def _exec_with_image(tmp, body=b"the image this round wrote"):
    path = os.path.join(tmp, "disk.img")
    with open(path, "wb") as fh:
        fh.write(body)
    return _Exec(path), body


def test_a_round_that_reached_fdone_keeps_its_post_image():
    with tempfile.TemporaryDirectory() as tmp:
        ex, body = _exec_with_image(tmp)
        got = _post_image_for("[FDONE]", False, ex)
        assert got == body


def test_a_round_without_fdone_has_no_post_image():
    """The guest never got to the remount, so the file on disk is an earlier
    round's."""
    with tempfile.TemporaryDirectory() as tmp:
        ex, _ = _exec_with_image(tmp)
        assert _post_image_for("some console output", False, ex) is None


def test_a_round_that_timed_out_has_no_post_image():
    with tempfile.TemporaryDirectory() as tmp:
        ex, _ = _exec_with_image(tmp)
        assert _post_image_for("[FDONE]", True, ex) is None


def test_a_round_whose_image_is_missing_has_no_post_image():
    """The export removes the file before it tries, so a failed export leaves
    nothing there."""
    with tempfile.TemporaryDirectory() as tmp:
        ex = _Exec(os.path.join(tmp, "disk.img"))
        assert _post_image_for("[FDONE]", False, ex) is None
