"""A default path that names one account is a default that only works there.

The Python driver's config and the Rust engine's defaults both pointed at
`/home/ubuntu/...` and `/root/ovmf/...`. On a box with a different account
the defaults point at files that are not there, and the failure arrives
late and looks like something else: a boot that ends with no console
output at all, or a firmware that is silently the wrong one.

So the defaults follow `$HOME`, and the firmware is looked for in the
places it is actually installed -- the historical path first, then the
distro's own.
"""
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))


def test_the_first_existing_helper_prefers_a_path_that_is_there(tmp_path):
    """The helper the defaults are built on."""
    from oracle.config import _first_existing

    there = tmp_path / "there"
    there.write_text("x")
    missing = str(tmp_path / "missing")

    assert _first_existing([missing, str(there)]) == str(there)
    # Nothing there: the first candidate is the answer, so the caller still
    # has a path to report rather than an empty one.
    assert _first_existing([missing, "/also/missing"]) == missing


def test_the_workdir_and_the_kernel_follow_home():
    """With nothing set, the defaults are under $HOME."""
    from oracle import config

    home = str(Path.home())
    # The development host's layout still wins when it is there, which is
    # what the runs were measured on.
    if os.path.isdir("/home/ubuntu/asterfuzz"):
        assert str(config.WORKDIR) == "/home/ubuntu/asterfuzz"
    else:
        assert str(config.WORKDIR).startswith(home), config.WORKDIR
        assert str(config.ASTERINAS).startswith(home), config.ASTERINAS


def test_the_firmware_is_found_wherever_it_is_installed():
    """The firmware is looked for in the places it is actually installed."""
    from oracle import config

    candidates = [
        "/root/ovmf/release/OVMF.fd",
        "/usr/share/OVMF/OVMF.fd",
        "/usr/share/ovmf/OVMF.fd",
        "/usr/share/edk2/ovmf/OVMF.fd",
    ]
    present = [c for c in candidates if os.path.exists(c)]
    if not present:
        # No firmware on this box at all -- the CI runner, for one, which
        # never boots a guest. There is nothing to find, so the default
        # cannot point at anything real and is not claimed to: the caller
        # has to say where the firmware is.
        assert str(config.OVMF) in candidates, config.OVMF
        return
    if str(config.OVMF) not in candidates:
        # Overridden by the environment, which is always allowed.
        assert os.environ.get("ASTERFUZZ_OVMF"), config.OVMF
    else:
        # Not overridden: it has to be one of the paths that is really
        # there, not merely the first name in the list.
        assert os.path.exists(str(config.OVMF)), config.OVMF


def test_the_environment_still_wins():
    """Every one of these is overridable, which is the whole point."""
    from oracle import config

    assert os.environ.get("ASTERFUZZ_WORKDIR") in (None,) or \
        str(config.WORKDIR) == os.environ["ASTERFUZZ_WORKDIR"]
    if os.environ.get("ASTERFUZZ_OVMF"):
        assert str(config.OVMF) == os.environ["ASTERFUZZ_OVMF"]
    if os.environ.get("ASTERFUZZ_ASTERINAS"):
        assert str(config.ASTERINAS) == os.environ["ASTERFUZZ_ASTERINAS"]
