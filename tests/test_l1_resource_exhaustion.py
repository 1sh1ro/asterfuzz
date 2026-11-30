"""A guest that ran out of memory is not a kernel crash.

`l1.crash` used to report every panic, including the one the guest's
allocator produces when it cannot hand out memory any more ("spawn task
failed: NoMemory", "Heap allocation error"). On a 1 GB guest running a long
program that is a fact about the run, not a kernel defect, and counting it as
a crash overstated what the campaign had found.

The panic is still detected and still reported -- under its own kind
(`resource`), so the two classes can be filtered separately and the crash
count keeps meaning "kernel logic bug".

The discriminator is the *shape* of the message, not a keyword list. A panic
raised inside a kernel allocation path ("failed to allocate a page table",
"out of memory while mapping the stack") is a kernel bug even though it
mentions memory, and stays a crash.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle.checks.l1_crash import (  # noqa: E402
    CrashOracle, CRASH_KINDS, RESOURCE_KIND, is_resource_exhaustion,
    parse_panic,
)


class _Round:
    """The crash oracle receives the console for one round."""

    def __init__(self, console):
        self.console = console


def _findings(console):
    return CrashOracle().check(_Round(console))


# The console a 1 GB guest produced when its allocator ran out, taken from
# the run that opened this issue: round 8 of a 30-round coverage run.
NO_MEMORY = (
    "[    47.712] ERROR : Uncaught panic:\n"
    "\t\tspawn task failed: NoMemory\n"
    "\t\tat kernel/core/src/thread/task.rs:135\n"
)

HEAP_ABORT = (
    "[    47.740] ERROR : Heap allocation error, layout = Layout { size: 0x904b80, align: 1 }\n"
)


def test_the_allocator_refusal_is_not_reported_as_a_crash():
    f = _findings(NO_MEMORY)
    assert len(f) == 1, f
    assert f[0]["kind"] == RESOURCE_KIND
    assert f[0]["kind"] != "crash"
    assert f[0]["layer"] == "L1"


def test_the_allocator_refusal_is_still_reported():
    """Not a crash, but not silence: the run has to say what happened."""
    f = _findings(NO_MEMORY)
    assert "NoMemory" in f[0]["detail"]
    assert f[0]["dedup"].startswith("resource:")


def test_the_allocator_abort_is_not_reported_as_a_crash():
    f = _findings(HEAP_ABORT)
    assert len(f) == 1, f
    assert f[0]["kind"] == RESOURCE_KIND


def test_a_resource_exhaustion_is_not_in_the_crash_corpus():
    assert RESOURCE_KIND not in CRASH_KINDS
    assert "crash" in CRASH_KINDS
    assert "hang" in CRASH_KINDS


def test_a_genuine_kernel_panic_is_still_a_crash():
    f = _findings("ERROR : Uncaught panic:\n\tboom\n\tat /k/x.rs:1\n")
    assert f[0]["kind"] == "crash"


def test_a_kernel_allocation_path_panic_stays_a_crash():
    """The words are the same, the shape is not.

    A kernel that over-committed, or a page-fault path that allocates without
    bound, is a kernel bug even though the message mentions memory.
    """
    for message in (
        "failed to allocate a page table",
        "out of memory while mapping the stack",
    ):
        console = f"ERROR : Uncaught panic:\n\t{message}\n\tat /k/x.rs:1\n"
        f = _findings(console)
        assert f[0]["kind"] == "crash", (message, f)


def test_only_the_last_line_decides():
    """The panic carries its reason on the last line; the lines before it are
    notes the runtime appended."""
    report = parse_panic(
        "ERROR : Uncaught panic:\n"
        "\t\tout of memory is what the allocator said\n"
        "\t\tspawn task failed: NoMemory\n"
    )
    assert is_resource_exhaustion(report) is True

    report = parse_panic(
        "ERROR : Uncaught panic:\n"
        "\t\tspawn task failed: NoMemory\n"
        "\t\tbut the page table was wrong\n"
    )
    assert is_resource_exhaustion(report) is False


def test_the_resource_finding_keeps_the_panic_site():
    f = _findings(NO_MEMORY)
    assert "task.rs:135" in f[0]["detail"]
