"""Harness invariants a long campaign depends on.

Both defects pinned here come from the 8-instance HPCCUBE run: QEMU's stderr
was one file under `ASTERINAS` shared by every instance, and the boot killer
reached only the shell, leaving QEMU holding the write lock on disk.img.
"""
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from runner.fuzzer import Executor, qemu_stderr_path  # noqa: E402


def test_qemu_stderr_is_per_workdir():
    a = qemu_stderr_path("/work/a")
    b = qemu_stderr_path("/work/b")
    assert a.name == "qemu_stderr.log"
    assert a == Path("/work/a") / "qemu_stderr.log"
    assert a != b


@pytest.mark.skipif(os.name == "nt", reason="process-group kill is POSIX")
def test_kill_tree_reaches_the_grandchild(tmp_path):
    """The direct child is a shell; killing only it orphans QEMU."""
    marker = tmp_path / "survived"
    proc = subprocess.Popen(
        ["sh", "-c", f"sh -c 'sleep 30; touch {marker}'"],
        start_new_session=True)
    Executor._kill_tree(proc)
    proc.wait(timeout=5)
    time.sleep(0.2)
    assert not marker.exists(), "the grandchild outlived the kill"
