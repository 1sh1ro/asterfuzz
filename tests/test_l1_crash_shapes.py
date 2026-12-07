"""The L1 console parser recognizes native panic records and fatal diagnostics."""
import sys

sys.path.insert(0, ".")

from oracle.checks.l1_crash import CrashOracle, parse_panic       # noqa: E402


class _Round:
    """The crash oracle receives the console for one round."""

    def __init__(self, console):
        self.console = console


def _caught(console):
    return bool(CrashOracle().check(_Round(console)))


DEATHS = [
    ("asterinas oops", "ERROR : Uncaught panic:\n\tboom\n\tat /k/x.rs:1\n"),
    ("divide by zero", "ERROR : Uncaught panic:\n\tattempt to divide by zero\n"),
    ("todo", "ERROR : Uncaught panic:\n\tnot yet implemented\n"),
    ("allocator abort", "ERROR : Heap allocation error, layout = Layout {\n"),
    ("OSTD panic", "Non-resettable panic! PanicInfo {\n"),
    ("panic handler panicked", "The panic handler panicked PanicInfo {\n"),
    ("truncated native header", "Uncaught panic:\n"),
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
    ("ls line naming a file 'page fault notes'",
     "[LS_START]\n-rw-r--r-- 1 0 0 4 Jan 1 00:00 page fault notes\n[LS_END]\n"),
    ("ls line naming a file 'a-NoMemory.txt'",
     "[LS_START]\n-rw-r--r-- 1 0 0 4 Jan 1 00:00 a-NoMemory.txt\n[LS_END]\n[FDONE]\n"),
    ("ls line with panic text in a filename",
     "-rw-r--r-- 1 0 0 4 Jan 1 00:00 Uncaught panic:\n"),
    ("allocation error without abort", "ERROR : Failed to allocate a large slot\n"),
    ("userspace panic", "thread 'main' panicked at src/fs.rs:8:5:\n"),
    ("Linux-style report", "BUG: KASAN: slab-out-of-bounds\n"),
]


def test_every_death_shape_is_caught():
    missed = [label for label, con in DEATHS if not _caught(con)]
    assert not missed, f"L1 missed: {missed}"


def test_nothing_else_is_called_a_crash():
    fired = [label for label, con in NOT_DEATHS if _caught(con)]
    assert not fired, f"L1 false positive on: {fired}"


def test_native_panic_uses_only_its_own_location():
    console = (
        "[   1.000] INFO  : earlier assertion at /build/kernel/unrelated.rs:12\n"
        "\x1b[32m[   2.000]\x1b[0m \x1b[31mERROR\x1b[0m : Uncaught panic:\n"
        "\tspawn task failed: NoMemory\n"
        "\tat kernel/core/src/thread/task.rs:135\n"
        "\ton CPU 0 by thread Some(Thread)\n"
    )
    panic = parse_panic(console)
    assert panic.location == ("kernel/core/src/thread/task.rs", 135)
    f = CrashOracle().check(_Round(console))[0]
    # The key still names the panic's own file and category -- the point of
    # this test. The prefix is `resource` because this particular panic is
    # the allocator refusing; see test_l1_resource_exhaustion.py.
    assert f["dedup"] == "resource:kernel/core/src/thread/task.rs:spawn task failed"
    assert "task.rs:135" in f["detail"]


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


def test_hang_dedup_distinguishes_boot_syscalls_and_post_phases():
    """Distinct hang sites (boot, specific syscalls like mount vs openat, post
    remount/sync) must not collapse into one `hang:timeout` key."""
    from types import SimpleNamespace
    from oracle.checks.l1_crash import HangOracle

    def _check(console, ops=()):
        r = SimpleNamespace(
            console=console,
            ops=ops,
            hung=True,
            dur=10.0,
            timeout_s=10,
        )
        return HangOracle().check(r)[0]

    boot = _check("Booting Asterinas...\n")
    assert boot["dedup"] == "hang:boot"

    ops = [SimpleNamespace(name="mount"), SimpleNamespace(name="openat")]
    in_mount = _check("[X0] up\n[SXBOOT]\n[SXBEGIN] n=2\n", ops=ops)
    assert in_mount["dedup"] == "hang:op:mount"
    assert "in op0 (mount)" in in_mount["detail"]

    in_openat = _check("[SXBEGIN] n=2\n[SX 0] mount r=0 e=0\n", ops=ops)
    assert in_openat["dedup"] == "hang:op:openat"
    assert "in op1 (openat)" in in_openat["detail"]

    in_post = _check("[SXBEGIN] n=1\n[SX 0] mount r=0 e=0\n[SXEND]\n", ops=ops)
    assert in_post["dedup"] == "hang:post"

    in_scan = _check("[SXEND]\n[LS_START]\n/mnt:\n", ops=ops)
    assert in_scan["dedup"] == "hang:post-scan"

    in_shutdown = _check("[SXEND]\n[FDONE]\n", ops=ops)
    assert in_shutdown["dedup"] == "hang:shutdown"

    keys = {
        boot["dedup"], in_mount["dedup"], in_openat["dedup"],
        in_post["dedup"], in_scan["dedup"], in_shutdown["dedup"],
    }
    assert len(keys) == 6


def test_hang_dedup_falls_back_to_after_op_when_ops_unavailable():
    from types import SimpleNamespace
    from oracle.checks.l1_crash import HangOracle

    r = SimpleNamespace(
        console="[SXBEGIN] n=3\n[SX 0] mount r=0 e=0\n",
        hung=True,
        dur=10.0,
        timeout_s=10,
    )
    f = HangOracle().check(r)[0]
    assert f["dedup"] == "hang:after:mount"
