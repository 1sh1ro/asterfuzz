"""L1 must catch every way the guest can die, and nothing that is not a death.

The failure this guards against is asymmetric: a missed death is a round that
looks clean, which is the worst thing an L1 can do. A false positive costs a
boot and a human's attention. The signature list is therefore wide, and the
false-positive cases below are the ones that actually bit -- a filename
containing the words "page fault" is a real example from the fuzzer's own
seed names.
"""
import sys

sys.path.insert(0, ".")

from oracle.checks.l1_crash import CrashOracle, PANIC_SIGNS       # noqa: E402


class _Round:
    """Just the one attribute the crash oracle reads."""

    def __init__(self, console):
        self.console = console


def _caught(console):
    return bool(CrashOracle().check(_Round(console)))


# Each of these is a shape the kernel or the CPU really prints.
DEATHS = [
    ("asterinas oops", "ERROR : Uncaught panic:\n\tboom\n\tat /k/x.rs:1\n"),
    ("divide by zero", "ERROR : Uncaught panic:\n\tattempt to divide by zero\n"),
    ("todo", "ERROR : Uncaught panic:\n\tnot yet implemented\n"),
    ("alloc slot", "ERROR : Failed to allocate a large slot\n"),
    ("heap layout", "Heap allocation error, layout =\n"),
    ("nomemory unwrap",
     "called `Result::unwrap()` on an `Err` value: NoMemory\n"),
    ("bare panicked at", "thread 'main' panicked at src/fs.rs:8:5:\n"),
    ("exception double fault", "EXCEPTION: Double Fault\n"),
    ("page fault", "EXCEPTION: Page Fault\n"),
    ("general protection", "General protection fault\n"),
    ("invalid opcode", "invalid opcode: 0000 [#1]\n"),
    ("triple fault", "Triple fault\n"),
]

NOT_DEATHS = [
    ("clean boot", "[SX 0] openat r=3 e=0\n[SXEND]\n[FDONE]\n"),
    ("refused syscall", "[SX 0] openat r=-13 e=13\n[SXEND]\n"),
    ("md5 walk", "[CT_START]\n344f1a2b  /mnt/x\n[CT_END]\n"),
    # The words appear in a filename the fuzzer itself can create.
    ("ls line naming a file 'page fault notes'",
     "[LS_START]\n-rw-r--r-- 1 0 0 4 Jan 1 00:00 page fault notes\n[LS_END]\n"),
]


def test_every_death_shape_is_caught():
    missed = [label for label, con in DEATHS if not _caught(con)]
    assert not missed, f"L1 missed: {missed}"


def test_nothing_else_is_called_a_crash():
    fired = [label for label, con in NOT_DEATHS if _caught(con)]
    assert not fired, f"L1 false positive on: {fired}"


def test_every_signature_has_a_producer_in_this_kernel():
    """No Linux wording: every entry is printed by something Asterinas runs.

    The list used to carry six Linux strings (Kernel panic, KASAN:, kernel BUG
    at, ...). Asterinas is no_std Rust with no such macros and no KASAN
    runtime, so nothing could ever match them -- dead signatures that read as
    coverage.
    """
    for linux_only in ("Kernel panic", "KASAN:", "AddressSanitizer",
                       "kernel BUG at", "BUG: unable to handle", "BUG: KASAN"):
        assert linux_only not in PANIC_SIGNS, linux_only
    for produced in ("Uncaught panic", "Failed to allocate", "panicked at",
                     "attempt to divide by zero", "Triple fault"):
        assert produced in PANIC_SIGNS, produced


def test_a_fault_carries_its_own_dedup_key():
    """Two different faults must not collapse to one finding."""
    a = CrashOracle().check(_Round("EXCEPTION: Page Fault\n"))
    b = CrashOracle().check(_Round("EXCEPTION: Double Fault\n"))
    assert a and b
    assert a[0]["dedup"] != b[0]["dedup"], (a[0]["dedup"], b[0]["dedup"])


def test_the_hang_message_names_the_ceiling_that_applied():
    """A caller that passes its own timeout must not be told about 150s.

    The acceptance probes boot with a 25s ceiling; the message used to name the
    configured default and then report a duration that contradicted it.
    """
    from oracle.checks.l1_crash import HangOracle

    class _R:
        console = ""
        hung = True
        dur = 25.0
        timeout_s = 25

    detail = HangOracle().check(_R())[0]["detail"]
    assert "25s QEMU timeout" in detail, detail
    assert "150s" not in detail, detail


def test_the_hang_message_falls_back_to_the_configured_ceiling():
    """No timeout_s on the round: the configured value is the only one known."""
    from oracle.checks.l1_crash import HangOracle
    from oracle import config

    class _R:
        console = ""
        hung = True
        dur = 150.0
        timeout_s = None

    detail = HangOracle().check(_R())[0]["detail"]
    assert f"{config.BOOT_TIMEOUT_S}s" in detail, detail


def test_a_hang_without_a_measured_duration_still_reports():
    """`dur` is optional: a caller that only knows the guest was killed has no
    duration to report. Formatting it unconditionally raised TypeError inside
    the oracle and took the whole verdict down -- a crash in the checker, not
    in the kernel under test."""
    from oracle.checks.l1_crash import HangOracle

    class _R:
        hung = True
        dur = None
        timeout_s = 150

    f = HangOracle().check(_R())
    assert len(f) == 1
    assert f[0]["dedup"] == "hang:timeout"
    assert "150s" in f[0]["detail"]
