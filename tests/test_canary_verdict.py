"""The canary's verdict logic, without booting anything.

These are the decisions a CI build turns red or yellow on, so they are tested
offline.  The thing being protected against is not a crash here but a quiet
misclassification: a `known` finding read as `new` blocks every merge, and a
`vanished` one read as fine hides the day the kernel stopped reproducing a
bug we filed.
"""
import json
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "tools"))

import canary  # noqa: E402

CONSOLE = """
[     1.234] [SXBOOT] asterinas fuzz executor
[     1.240] [SX 0] openat r=3 e=0
[     1.241] [SX 1] fallocate r=0 e=0
[     1.242] [SX 2] close r=0 e=0
[     1.250] [SXEND]
"""


# ---- L1 ------------------------------------------------------------------

def test_panic_signature_is_file_and_what_went_wrong():
    """Neither the wording nor the line number: both of those move on their own."""
    con = ("[ 1.0] ERROR : Uncaught panic:\n\tattempt to divide by zero\n"
           "\tat /home/ubuntu/asterinas/kernel/core/comps/block/src/"
           "partition.rs:223")
    assert canary.l1_findings(con, canary.EXIT_PANIC, False) == \
        ["L1:panic:partition.rs:divide-by-zero"]


def test_a_line_shift_alone_does_not_change_the_signature():
    """The receipts: same bug, same file, code inserted above it.

    Upstream moved `parse_gpt` a few lines down without fixing any of its three
    bugs.  A baseline keyed on the line called every case new *and* every case
    vanished, for a kernel that was exactly as broken as before.
    """
    before = ("[ 1.0] Uncaught panic:\n\tattempt to divide by zero\n"
              "\tat kernel/core/comps/block/src/partition.rs:223")
    after = ("[ 1.0] Uncaught panic:\n\tattempt to divide by zero\n"
             "\tat kernel/core/comps/block/src/partition.rs:231")
    assert canary.l1_findings(before, canary.EXIT_PANIC, False) == \
        canary.l1_findings(after, canary.EXIT_PANIC, False)


def test_different_panics_in_one_file_stay_distinguishable():
    """The kind must not be so coarse that two bugs in one file collide."""
    def sig(msg, line=100):
        con = "[ 1.0] Uncaught panic:\n\t%s\n\tat kernel/x/partition.rs:%d" \
            % (msg, line)
        return canary.l1_findings(con, canary.EXIT_PANIC, False)[0]
    assert len({sig("attempt to divide by zero"),
                sig("called `Option::unwrap()` on a `None` value"),
                sig("index out of bounds: the len is 4 but the index is 9")}) == 3


def test_an_arithmetic_overflow_is_not_mistaken_for_an_unwrap():
    """`unwrap` is matched last, on purpose.

    Nearly every Rust panic ends in a note about `RUST_BACKTRACE`; matching the
    wrong needle first would file every overflow as an unwrapped Option.
    """
    con = ("[ 1.0] Uncaught panic:\n\tattempt to multiply with overflow\n"
           "\tat kernel/x/inode.rs:12\n\tnote: run with "
           "`RUST_BACKTRACE=1` and `cargo`\n\tnote: some details are "
           "omitted, run with `RUST_BACKTRACE=full`")
    assert canary.panic_kind(con) == "mul-overflow"


def test_a_clean_boot_produces_no_l1_finding():
    assert canary.l1_findings(CONSOLE, canary.EXIT_OK, False) == []


def test_timeout_is_a_hang_not_an_exit_code():
    assert "L1:hang" in canary.l1_findings(CONSOLE, 124, True)


def test_an_unrecognised_exit_code_is_its_own_signature():
    """Not hang, not panic: still a finding, and distinguishable from both."""
    assert canary.l1_findings(CONSOLE, 3, False) == ["L1:exit:3"]


def test_a_recognised_panic_suppresses_the_bare_exit_code():
    """rc=65 plus a panic is one bug, not two."""
    con = "[ 1.0] Uncaught panic:\n\tboom\n\tat /x/y.rs:7"
    assert canary.l1_findings(con, canary.EXIT_PANIC, False) == \
        ["L1:panic:y.rs:other"]


def test_a_native_panic_without_location_still_reports():
    con = ("ERROR : Uncaught panic:\n\tboom\n\ton CPU 0 by thread None\n"
           "[   3.000] INFO  : later diagnostic at /x/other.rs:92\n")
    assert canary.l1_findings(con, canary.EXIT_PANIC, False) == ["L1:panic:other"]


# ---- L2 ------------------------------------------------------------------

def test_l2_signature_is_name_actual_expected():
    """The order the run's issue reports already use."""
    con = ("[SX 0] openat r=3 e=0\n"
           "[SX 1] fallocate r=0 e=95\n")
    finds = canary.l2_findings(con, expects=[0, 22], enabled=[True, True])
    assert finds == ["fallocate:95:22"]


def test_l2_skips_ops_the_model_did_not_judge():
    """An unmodelled op has no expectation, so it cannot be a divergence."""
    con = "[SX 0] chmod r=0 e=13\n"
    assert canary.l2_findings(con, expects=[0], enabled=[False]) == []


def test_l2_ignores_ops_the_guest_never_reached():
    """A program that dies at op 0 has no opinion about op 5."""
    con = "[SX 0] openat r=3 e=0\n"
    assert canary.l2_findings(con, expects=[0, 0, 0],
                              enabled=[True] * 3) == []


def test_l2_deduplicates_one_signature_across_a_repeated_call():
    con = "".join("[SX %d] fallocate r=0 e=95\n" % i for i in range(4))
    assert canary.l2_findings(con, expects=[22] * 4, enabled=[True] * 4) == \
        ["fallocate:95:22"]


# ---- the three-way verdict ------------------------------------------------

def test_new_known_and_vanished_are_separated():
    base = {"fallocate:95:22": {}, "truncate:13:0": {}}
    v = canary.classify(["fallocate:95:22", "getxattr:2:0"], base)
    assert v["known"] == ["fallocate:95:22"]
    assert v["new"] == ["getxattr:2:0"]
    assert v["vanished"] == ["truncate:13:0"]


def test_a_fixed_bug_is_reported_as_vanished_not_as_pass():
    """The whole reason the verdict is three-way."""
    v = canary.classify([], {"L1:panic:partition.rs:223": {}})
    assert v["vanished"] == ["L1:panic:partition.rs:223"]
    assert v["new"] == [] and v["known"] == []


def test_an_empty_baseline_makes_everything_new():
    v = canary.classify(["a:1:2", "b:3:4"], {})
    assert v["new"] == ["a:1:2", "b:3:4"]
    assert v["vanished"] == []


def test_classify_is_stable_regardless_of_input_order():
    base = {"b:1:0": {}, "c:2:0": {}}
    a = canary.classify(["c:2:0", "a:1:0"], base)
    b = canary.classify(["a:1:0", "c:2:0"], base)
    assert a == b


# ---- granularity recovered from the case id -------------------------------

BASE = {"L1:panic:partition.rs:divide-by-zero":
        {"cases": ["p06-gpt-zero-entry-size", "p07-gpt-huge-entry-size"]}}


def test_one_fix_behind_a_shared_signature_is_still_visible():
    """The signature cannot see it; the case id can.

    Zero and huge GPT entry sizes are different bugs that happen to die the
    same way, so one signature covers both.  Fixing only the zero case leaves
    the signature reproducing -- green -- and only the per-case view shows that
    half the recorded problem went away.
    """
    results = [
        {"id": "p06-gpt-zero-entry-size", "findings": [], "l2": []},
        {"id": "p07-gpt-huge-entry-size", "rc": 65,
         "findings": ["L1:panic:partition.rs:divide-by-zero"], "l2": []},
    ]
    assert canary.classify(["L1:panic:partition.rs:divide-by-zero"], BASE) == {
        "new": [], "known": ["L1:panic:partition.rs:divide-by-zero"],
        "vanished": []}
    assert canary.per_case_coverage(results, BASE) == \
        {"L1:panic:partition.rs:divide-by-zero": ["p06-gpt-zero-entry-size"]}


def test_per_case_coverage_is_silent_while_every_case_still_reproduces():
    results = [{"id": c, "findings": ["L1:panic:partition.rs:divide-by-zero"],
                "l2": []} for c in BASE["L1:panic:partition.rs:divide-by-zero"
                                         ]["cases"]]
    assert canary.per_case_coverage(results, BASE) == {}


def test_a_case_that_errored_is_not_reported_as_fixed():
    """A broken harness is not a fixed bug."""
    results = [{"id": "p06-gpt-zero-entry-size", "findings": [], "l2": [],
                "error": "OSError(28)"}]
    assert canary.per_case_coverage(results, BASE) == {}


def test_a_case_that_did_not_run_is_not_reported_as_fixed():
    """`--only p0` reruns half the set; the rest is silence, not a fix."""
    results = [{"id": "p01-fallocate-mode0", "findings": [], "l2": []}]
    assert canary.per_case_coverage(results, BASE) == {}


# ---- baseline file --------------------------------------------------------

def test_load_baseline_on_a_missing_file_is_empty_not_an_error(tmp_path):
    """A first run has no baseline; that must not stop it."""
    assert canary.load_baseline(str(tmp_path / "nope.json")) == {}


def test_baseline_round_trips(tmp_path):
    p = tmp_path / "k.json"
    p.write_text(json.dumps({"version": 1,
                             "entries": [{"sig": "x:1:2", "status": "open"}]}))
    assert canary.load_baseline(str(p))["x:1:2"]["status"] == "open"


# ---- the canary itself ----------------------------------------------------

def test_committed_canary_is_in_sync_with_its_generator():
    """`mkcanary.py --check` is a CI step; this is why it can be trusted."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    proc = subprocess.run(
        [sys.executable, os.path.join(root, "tools", "mkcanary.py"),
         "--check", os.path.join(root, "canary")],
        capture_output=True, text=True)
    assert proc.returncode == 0, (
        "canary/manifest.json does not match tools/mkcanary.py -- regenerate "
        "and commit, or the baseline describes cases nobody runs\n"
        + proc.stdout + proc.stderr)


def test_every_canary_case_has_a_unique_id_and_a_note():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    man = json.load(open(os.path.join(root, "canary", "manifest.json")))
    ids = [c["id"] for c in man["cases"]]
    assert len(ids) == len(set(ids))
    assert all(c.get("note") for c in man["cases"])


def test_confirmed_bug_probes_exist_for_every_reported_issue():
    """Each confirmed bug needs a case that fails without it.

    Not a coverage number: a bug with no probe can be fixed silently and the
    canary will never say so, which is the one thing a regression set is for.
    """
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    man = json.load(open(os.path.join(root, "canary", "manifest.json")))
    confirmed = [c for c in man["cases"] if c["note"].startswith("CONFIRMED")]
    domains = {c["domain"] for c in confirmed}
    assert {"fallocate", "xattr", "block"} <= domains, \
        "a confirmed-bug domain has no probe: %s" % domains


@pytest.mark.parametrize("name", ["gpt_header", "build_image"])
def test_mkcanary_exposes_the_image_recipe_builder(name):
    """canary.py imports these by name; a rename would break CI at run time."""
    import mkcanary
    assert callable(getattr(mkcanary, name))


def test_every_baseline_entry_explains_itself():
    """A signature with no write-up is a bug nobody is going to fix.

    The baseline is the thing CI holds the kernel to, so it is also the place
    where a finding gets explained: what Linux does, what the guest does, and
    how the two were measured. An entry with an empty note reads as "we found
    something" and tells the next person nothing.
    """
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    base = json.load(open(os.path.join(root, "canary",
                                       "known-divergences.json")))
    sigs = [e["sig"] for e in base["entries"]]
    assert len(sigs) == len(set(sigs)), "duplicate signature in the baseline"
    for e in base["entries"]:
        assert e.get("note"), "no note for %s" % e["sig"]
        assert e.get("status") in ("open", "fixed", "wontfix"), \
            "%s has status %r" % (e["sig"], e.get("status"))
        assert e.get("cases"), "%s names no case that reproduces it" % e["sig"]


def test_every_baseline_case_exists_in_the_generated_manifest():
    """A baseline entry naming a case mkcanary no longer emits is dead weight.

    It would also be invisible: the case never runs, so its signature never
    appears, and the entry is reported as *vanished* on every single build --
    a permanent yellow that nobody will ever look at.
    """
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    base = json.load(open(os.path.join(root, "canary",
                                       "known-divergences.json")))
    man = json.load(open(os.path.join(root, "canary", "manifest.json")))
    known = {c["id"] for c in man["cases"]}
    for e in base["entries"]:
        missing = set(e.get("cases", [])) - known
        assert not missing, "%s names cases that do not exist: %s" \
            % (e["sig"], sorted(missing))


# ---- a guest that said nothing --------------------------------------------


def test_a_console_with_no_kernel_output_is_not_a_working_boot():
    """A boot that printed nothing is not evidence that a bug stopped.

    A kernel with no `console=` on its command line writes to the VGA
    console, which QEMU runs with `-display none`. The guest boots, works,
    and prints nothing to the serial log -- and a case that prints nothing
    looks exactly like a case whose divergence stopped reproducing.

    The canary used to report those as VANISHED, which reads as "someone
    fixed the bug". It has to notice that nothing was observed.
    """
    assert not canary._guest_spoke("")
    assert not canary._guest_spoke("BdsDxe: loading Boot0001\n")
    # The firmware's own output is not the guest's.
    assert not canary._guest_spoke("BdsDxe: starting Boot0001\n")


def test_a_console_with_the_kernel_banner_is_a_working_boot():
    assert canary._guest_spoke("Spawn the first kernel thread\n")


def test_a_console_with_the_init_marker_is_a_working_boot():
    assert canary._guest_spoke("[X0] up\n")
