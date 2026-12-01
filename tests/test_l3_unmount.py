"""The umount failure is a finding, not only a gate.

`umount_failed` was introduced to shut the byte-evidence oracles up when the
guest's own `umount` failed: post.img is then a snapshot of a filesystem that
was never flushed, and comparing against it reports names the kernel had
created but not written back. That gate made the round read as clean -- a
kernel that could not unmount the filesystem it had just been serving
produced no finding at all (MAC-35: `setxattr` x3 at 4064 B, three guest
returns of 0, two console lines of
`umount: can't unmount /mnt: No space left on device`, findings: 0).

`l3.unmount` reports the failure independently of the gates it drives. The
dedup key is the failure reason's own text: ENOSPC and EBUSY are different
facts about the round, and the message is the only place the reason exists.
"""
import sys

sys.path.insert(0, ".")

from oracle.checks.l3_unmount import UnmountOracle       # noqa: E402
from oracle.roundctx import Round                        # noqa: E402


class _Prog:
    syscalls = []


def _round(console, **kw):
    defaults = dict(model_replay=None, strict_image=True, base_image=None,
                    post_image=None, crash_state=None, hung=False,
                    crashed=False, stop_at=-1, trace=[])
    defaults.update(kw)
    return Round(console, _Prog(), **defaults)


ENOSPC_CONSOLE = (
    "[SX 0] setxattr r=0 e=0\n"
    "[SXEND]\n"
    "umount: can't unmount /mnt: No space left on device\r\n"
    "[LS_START]\n"
)

BUSY_CONSOLE = "umount: /mnt: Device or resource busy\r\n"


def test_an_umount_failure_line_produces_a_finding():
    o = UnmountOracle()
    r = _round(ENOSPC_CONSOLE)
    f = o.check(r)
    assert len(f) == 1
    assert f[0]["layer"] == "L3"
    assert f[0]["kind"] == "integrity"
    assert f[0]["dedup"].startswith("umount:")
    # The detail carries the console's own errno text, not a paraphrase.
    assert "No space left on device" in f[0]["detail"]


def test_the_dedup_key_is_the_failure_reason():
    """Two different reasons are two different behaviours; two rounds with
    the same reason are one entry, wherever the campaign saw them."""
    o = UnmountOracle()
    enospc = o.check(_round(ENOSPC_CONSOLE))[0]["dedup"]
    busy = o.check(_round(BUSY_CONSOLE))[0]["dedup"]
    again = o.check(_round(ENOSPC_CONSOLE))[0]["dedup"]
    assert enospc != busy
    assert enospc == again
    assert enospc == "umount:" + _digest("No space left on device")


def _digest(msg):
    from oracle.base import digests
    return digests([msg])


def test_a_clean_round_reports_nothing():
    o = UnmountOracle()
    assert o.check(_round("[SX 0] mkdir r=0 e=0\n[FDONE]\n")) == []
    # The old "clean" console of the reproducing round: same bytes, minus
    # the umount line.
    clean = ENOSPC_CONSOLE.replace(
        "umount: can't unmount /mnt: No space left on device\r\n", "")
    assert o.check(_round(clean)) == []


def test_umount_failed_stays_true_when_the_reason_is_parsed():
    """The gate consumers (`l3.inode-accounting`, `l3.integrity`, `l4.leak`)
    read `umount_failed`; the parser change must not have moved it."""
    r = _round(ENOSPC_CONSOLE)
    assert r.umount_failed is True
    assert r.umount_error == "No space left on device"
    clean = _round("[FDONE]\n")
    assert clean.umount_failed is False
    assert clean.umount_error == ""


def test_a_hung_or_crashed_boot_is_not_judged():
    """A boot that never reached its own `umount` has no failure to report;
    the crash or the hang is the finding."""
    o = UnmountOracle()
    hung = _round(ENOSPC_CONSOLE, hung=True)
    assert not o.applies(hung)
    crashed = _round(ENOSPC_CONSOLE, crashed=True)
    assert not o.applies(crashed)
    # And a console that merely resembles one, on a boot that did reach it.
    assert o.applies(_round(ENOSPC_CONSOLE))


def test_the_short_busybox_form_is_parsed_too():
    """Some BusyBox builds print `umount: /mnt: <errno>` without the
    `can't unmount`; the old gate matched both spellings and so does the
    finding."""
    r = _round(BUSY_CONSOLE)
    assert r.umount_failed is True
    f = UnmountOracle().check(r)
    assert f and f[0]["dedup"].startswith("umount:")
    assert "Device or resource busy" in f[0]["detail"]


def test_the_failure_reason_goes_through_the_full_check_path():
    """End to end through `oracle.check()`: the reproducing round's console
    now yields the finding the issue describes as missing."""
    from oracle.model import SysReplay
    from oracle.oracle import check
    from oracle.program import Program

    prog = Program()
    replay = SysReplay(prog).replay()
    verdict = check(ENOSPC_CONSOLE, prog, replay, strict_image=True,
                    dur=1.0, timeout_s=150, timed_out=False,
                    base_image=b"", post_image=b"")
    um = [f for f in verdict["findings"] if f["dedup"].startswith("umount:")]
    assert um, f"no umount finding in {verdict['findings']}"
    assert "No space left on device" in um[0]["detail"]
    # And the gates it drives did not move: the byte comparisons stay shut.
    rows = {s["name"]: s for s in verdict["oracles"]}
    assert rows["l3.inode-accounting"]["applied"] is False
    assert rows["l3.integrity"]["applied"] is False
    assert rows["l3.unmount"]["applied"] is True
