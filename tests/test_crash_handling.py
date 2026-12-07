"""Crash handling: a distinct signature per panic, and a parent that stops
being sampled once it starts killing the guest.

Three behaviours, each tied to something a campaign got wrong:

1. One coarse `crash:Uncaught panic` key for every panic made five distinct
   crashes look like one bug and made an out-of-memory task spawn
   indistinguishable from a divide-by-zero. The signature is now
   file + message, never the line number.
2. A parent that crashes costs a full boot and returns no coverage profile,
   so it has to fall out of rotation faster than one that merely repeats a
   finding -- the campaign that found the NoMemory spawn spent 40 s a round
   re-deriving it from the same parent.
3. An identical program must not be booted twice; the run is deterministic,
   so the second boot buys nothing.
"""
import sys

sys.path.insert(0, ".")

from oracle.oracle import panic_signature  # noqa: E402
from runner.fuzzer import Corpus  # noqa: E402
from oracle.program import Program  # noqa: E402

REAL_PANIC = """ERROR: Uncaught panic:
\tspawn task failed: NoMemory
\tat /home/ubuntu/asterinas/kernel/core/src/thread/task.rs:135
\ton CPU 0 by thread Some(Thread { task: (Weak) })
"""

DIV_PANIC = """ERROR: Uncaught panic:
\tattempt to divide by zero
\tat /home/ubuntu/asterinas/kernel/core/comps/block/src/partition.rs:214
"""


def test_panic_signature_names_the_file_and_the_reason():
    key, detail = panic_signature(REAL_PANIC, "Uncaught panic")
    assert key == "crash:kernel/core/src/thread/task.rs:spawn task failed"
    assert "NoMemory" in detail


def test_two_different_panics_get_two_signatures():
    """The bug this replaces: one key for every panic."""
    a, _ = panic_signature(REAL_PANIC, "Uncaught panic")
    b, _ = panic_signature(DIV_PANIC, "Uncaught panic")
    assert a != b


def test_the_line_number_is_not_part_of_the_signature():
    """Upstream moved a function a few lines without changing its behaviour;
    a line-keyed signature would report that as a new crash."""
    moved = REAL_PANIC.replace("task.rs:135", "task.rs:199")
    assert panic_signature(REAL_PANIC, "Uncaught panic")[0] == \
        panic_signature(moved, "Uncaught panic")[0]


def test_the_build_host_prefix_is_dropped():
    """Two machines build the kernel at different paths; the signature must
    not depend on which."""
    other = REAL_PANIC.replace("/home/ubuntu/asterinas/", "/build/ci/asterinas/")
    assert panic_signature(REAL_PANIC, "Uncaught panic")[0] == \
        panic_signature(other, "Uncaught panic")[0]



def test_two_unwrapped_errors_at_one_place_are_two_signatures():
    """The bug this replaces: the key was the headline cut at its first colon.

    "called `Result::unwrap()` on an `Err` value: InvalidArgs" and the same
    line with BadFd are different defects -- a device too short to read is
    not an offset past the end of the device -- but the truncation filed
    both under "called `Result", so the second one was never reported as
    new.
    """
    invalid = ("ERROR: Uncaught panic:\n"
               "\tcalled `Result::unwrap()` on an `Err` value: InvalidArgs\n"
               "\tat /home/ubuntu/asterinas/kernel/core/comps/block/src/"
               "partition.rs:228")
    bad_fd = invalid.replace("InvalidArgs", "BadFd")
    assert panic_signature(invalid, "Uncaught panic")[0] != \
        panic_signature(bad_fd, "Uncaught panic")[0]

def test_a_panic_key_names_what_went_wrong_not_the_wording():
    """The key says what went wrong, so the run report reads as a defect
    class rather than as a fragment of a sentence."""
    key, _ = panic_signature(DIV_PANIC, "Uncaught panic")
    assert key == \
        "crash:kernel/core/comps/block/src/partition.rs:divide-by-zero"

def test_a_truncated_console_falls_back_to_the_keyword():
    key, detail = panic_signature("Uncaught panic", "Uncaught panic")
    assert key == "crash:Uncaught panic"
    assert detail == "panic signature: Uncaught panic"


def test_a_crashing_parent_loses_vitality_faster_than_a_repeating_one():
    quiet = {"rounds_since_new": 0, "rounds_since_novel_finding": 0}
    repeating = {"rounds_since_new": 0, "rounds_since_novel_finding": 1}
    crashed = dict(quiet, crashes=1)
    assert Corpus._vitality(crashed) < Corpus._vitality(repeating)
    assert Corpus._vitality(dict(quiet, crashes=2)) < Corpus._vitality(crashed)


def test_vitality_floor_still_holds_after_many_crashes():
    e = {"rounds_since_new": 50, "rounds_since_novel_finding": 50, "crashes": 50}
    assert Corpus._vitality(e) >= 0.02 ** 3


def test_mark_crash_counts_separately_from_findings():
    c = Corpus(Program(buffers=False))
    entry = c.entries[0]
    c.mark_findings(entry, ["crash:x"], {"crash:x"})   # already seen
    c.mark_crash(entry)
    c.mark_crash(entry)
    assert entry["crashes"] == 2
    assert entry["rounds_since_novel_finding"] == 1


def test_program_hash_distinguishes_argument_values():
    """Identity for the pre-boot dedup: two programs differing only in a
    literal are different programs (that is exactly what mutation produces)."""
    from oracle.program import Arg, Syscall
    p1 = Program(buffers=False)
    p1.syscalls = [Syscall(257, "openat", [Arg(value=1), Arg(value=2)])]
    p2 = Program(buffers=False)
    p2.syscalls = [Syscall(257, "openat", [Arg(value=1), Arg(value=3)])]
    assert Corpus._hash(p1) != Corpus._hash(p2)
    assert Corpus._hash(p1) == Corpus._hash(p1.clone())


def test_two_unwrapped_asterinas_errors_with_different_errnos_get_two_signatures():
    """Asterinas wraps errno in `Error { errno: XXX, location: ... }`. Two
    different errnos unwrapped at the same site must not collapse."""
    p_estale = (
        "ERROR: Uncaught panic:\n"
        "\tcalled `Result::unwrap()` on an `Err` value: Error { errno: ESTALE, location: Location { file: \"inode/mod.rs\", line: 295 } }\n"
        "\tat /root/asterinas/kernel/core/src/fs/fs_impls/ext2/impl_for_vfs/fs.rs:36\n"
    )
    p_eio = (
        "ERROR: Uncaught panic:\n"
        "\tcalled `Result::unwrap()` on an `Err` value: Error { errno: EIO, location: Location { file: \"inode/mod.rs\", line: 321 } }\n"
        "\tat /root/asterinas/kernel/core/src/fs/fs_impls/ext2/impl_for_vfs/fs.rs:36\n"
    )
    k1, _ = panic_signature(p_estale, "Uncaught panic")
    k2, _ = panic_signature(p_eio, "Uncaught panic")
    assert k1 == "crash:kernel/core/src/fs/fs_impls/ext2/impl_for_vfs/fs.rs:unwrap-none:Error:ESTALE"
    assert k2 == "crash:kernel/core/src/fs/fs_impls/ext2/impl_for_vfs/fs.rs:unwrap-none:Error:EIO"
    assert k1 != k2


def test_two_assertions_in_the_same_file_get_two_signatures_and_stay_line_independent():
    """Two distinct `assert!`/`debug_assert!` expressions in the same file
    (e.g. inc_link_count vs dec_link_count) must stay distinguishable while
    remaining stable if line numbers shift."""
    p_inc = (
        "ERROR: Uncaught panic:\n"
        "\tassertion failed: self.desc.link_count <= u16::MAX - delta\n"
        "\tat /root/asterinas/kernel/core/src/fs/fs_impls/ext2/inode/mod.rs:576\n"
    )
    p_dec = (
        "ERROR: Uncaught panic:\n"
        "\tassertion failed: self.desc.link_count >= delta\n"
        "\tat /root/asterinas/kernel/core/src/fs/fs_impls/ext2/inode/mod.rs:581\n"
    )
    k_inc, _ = panic_signature(p_inc, "Uncaught panic")
    k_dec, _ = panic_signature(p_dec, "Uncaught panic")
    assert k_inc != k_dec
    assert k_inc == panic_signature(p_inc.replace(":576", ":612"), "Uncaught panic")[0]
    assert k_dec == panic_signature(p_dec.replace(":581", ":620"), "Uncaught panic")[0]
