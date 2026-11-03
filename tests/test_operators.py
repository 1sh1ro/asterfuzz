"""The knowledge base has to be able to say it is wrong.

A table of "interesting argument values" that nobody checks is a table of
folklore. These tests are the other half of `ci/operators.json`: they pin the
rules the validator follows, so the drift report means something, and they pin
the invariants the committed file must satisfy.
"""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))

import operators as ops  # noqa: E402

KB_PATH = os.path.join(ROOT, "ci", "operators.json")
MAP_PATH = os.path.join(ROOT, "ci", "domain-map.json")


def kb():
    return json.load(open(KB_PATH, encoding="utf-8"))


def entry(op_id, file="a/b.rs", symbol="fn_thing", sha="a" * 64, **kw):
    e = {"id": op_id, "syscall": "openat", "arg": 0, "value": 0,
         "why": "because", "status": "candidate",
         "evidence": {"file": file, "symbol": symbol, "sha256": sha}}
    e.update(kw)
    return e


# ---- reading Rust ---------------------------------------------------------

SRC = """
pub const LIMIT: usize = 0x1000;

/// A doc comment with a brace { and a quote "
pub fn handler(fd: RawFd, mode: u64) -> Result<()> {
    let s = "a } brace inside a string";
    let c = '}';
    // a comment with { and }
    if mode & !FALLOC_FL_KEEP_SIZE == 0 {
        return Err(Error::new(Errno::EINVAL));
    }
    if offset + len > LIMIT as i64 {
        do_thing().unwrap();
    }
    Ok(())
}
"""


def test_it_finds_the_const_and_the_function():
    syms = ops.symbols(SRC)
    assert "LIMIT" in syms and syms["LIMIT"]["kind"] == "const"
    assert syms["handler"]["kind"] == "fn"
    assert syms["handler"]["line"] == 5


def test_a_brace_in_a_string_does_not_swallow_the_rest_of_the_file():
    """The failure this guards against is silent and total.

    A `{` inside a string literal opens a block that never closes, so the
    symbol extractor returns the whole remainder of the file as the function
    body -- and every fact harvested from it, and every line number, is wrong.
    """
    body = ops.symbols(SRC)["handler"]["body"]
    assert "Ok(())" in body
    assert len(body) < len(SRC)


def test_the_symbol_hash_changes_only_when_the_body_changes():
    a = ops.symbols(SRC)
    edited = SRC.replace("LIMIT: usize = 0x1000", "LIMIT: usize = 0x2000")
    b = ops.symbols(edited)
    # A different value in a different item must not invalidate `handler`.
    assert a["handler"]["sha256"] == b["handler"]["sha256"]
    assert a["LIMIT"]["sha256"] != b["LIMIT"]["sha256"]


def test_facts_pulls_out_what_an_operator_is_made_of():
    f = ops.facts(ops.symbols(SRC)["handler"]["body"])
    assert "FALLOC_FL_KEEP_SIZE" in f["masks"]
    # The whole expression, not just its last operand: `len > LIMIT` reads as
    # a bound on len, which is a different -- and wrong -- claim about the code.
    assert {"lhs": "offset + len", "op": ">", "rhs": "LIMIT"} in f["compares"]
    assert [u["call"] for u in f["unwraps"]] == ["unwrap"]


# ---- schema ---------------------------------------------------------------

def test_the_committed_knowledge_base_is_well_formed():
    assert ops.validate_schema(kb()) == []


def test_a_missing_field_is_named_in_the_problem():
    bad = entry("x")
    del bad["syscall"]
    problems = ops.validate_schema({"operators": [bad]})
    assert any("missing field 'syscall'" in p["problem"] for p in problems)


def test_a_short_hash_is_rejected():
    """A truncated or placeholder sha256 would make `edited` meaningless."""
    problems = ops.validate_schema({"operators": [entry("x", sha="deadbeef")]})
    assert any("sha256" in p["problem"] for p in problems)


def test_an_operator_nobody_can_justify_is_rejected():
    """`why` is the reviewable part; without it this is a magic number."""
    problems = ops.validate_schema({"operators": [entry("x", why="  ")]})
    assert any(p["problem"].startswith("why is empty") for p in problems)


def test_two_entries_with_one_id_are_a_problem():
    problems = ops.validate_schema({"operators": [entry("dup"), entry("dup")]})
    assert any("duplicate id" in p["problem"] for p in problems)


# ---- drift ----------------------------------------------------------------

TREE = {
    "a/b.rs": "pub fn fn_thing() { let x = 1; }\n",
    "a/moved_away.rs": "pub fn relocated() {}\n",
    "a/twin1.rs": "pub fn shared_name() {}\n",
    "a/twin2.rs": "pub fn shared_name() {}\n",
}


def states(kb_):
    return {a["op"]: a["state"] for a in ops.check_anchors(kb_, source=TREE)}


def test_an_unchanged_anchor_is_ok():
    real = ops.symbols(TREE["a/b.rs"])["fn_thing"]["sha256"]
    assert states({"operators": [entry("x", sha=real)]}) == {"x": "ok"}


def test_a_changed_body_is_edited_not_wrong():
    """The distinction the whole scheme rests on.

    Upstream inserted a few lines above `parse_gpt` and fixed none of its three
    bugs. A line-keyed baseline called every case new and vanished at once. An
    entry whose body changed is *unreviewed* -- the agent re-reads that one
    function -- which is a very different thing from a finding that stopped
    reproducing.
    """
    assert states({"operators": [entry("x", sha="b" * 64)]}) == {"x": "edited"}


def test_a_symbol_that_changed_file_is_moved():
    assert states({"operators": [entry("x", symbol="relocated")]}) == \
        {"x": "moved"}


def test_a_symbol_that_is_nowhere_is_gone():
    assert states({"operators": [entry("x", symbol="never_existed")]}) == \
        {"x": "gone"}


def test_a_name_other_files_also_use_is_ambiguous_not_moved():
    """`try_from` is defined in a dozen files.

    Reporting "it moved" would name whichever one the index happened to find
    first, which is a guess presented as a fact.  Saying it is ambiguous is
    both true and actionable: pick an anchor that identifies one function.
    """
    assert states({"operators": [entry("x", symbol="shared_name")]}) == \
        {"x": "ambiguous"}


def test_the_same_symbol_in_its_own_file_is_ok_however_common_the_name():
    real = ops.symbols(TREE["a/twin1.rs"])["shared_name"]["sha256"]
    assert states({"operators": [entry("x", file="a/twin1.rs",
                                       symbol="shared_name", sha=real)]}) == \
        {"x": "ok"}


# ---- the domain map rots the same way -------------------------------------

def test_a_pattern_that_matches_no_file_is_reported(tmp_path):
    m = tmp_path / "map.json"
    m.write_text(json.dumps({"domains": {"d": {"patterns": ["nowhere/*.rs",
                                                          "a/*.rs"]}}}))
    dead = ops.check_map_patterns(str(m), source={"a/b.rs": ""})
    assert [d["pattern"] for d in dead] == ["nowhere/*.rs"]


def test_the_committed_domain_map_has_no_dead_patterns():
    """Guarded against the real tree only; skipped on a stock CI runner.

    This file shipped 29 patterns naming files that do not exist in the kernel,
    including a whole phantom `kernel/src` tree.  Every one of those rules had
    never fired, so the selector was quietly falling through to its catch-all
    while reporting a confident, narrow selection.
    """
    kernel = ops.DEFAULT_KERNEL
    if not os.path.isdir(kernel):
        pytest.skip("no kernel checkout at %s" % kernel)
    assert ops.check_map_patterns(MAP_PATH, kernel) == []


# ---- planning --------------------------------------------------------------

def test_plan_selects_only_the_operators_whose_domains_the_diff_hit():
    k = {"operators": [entry("hit", domains=["fallocate"]),
                       entry("miss", domains=["time"])]}
    p = ops.plan(["kernel/core/src/syscall/fallocate.rs"], k,
                 ops.load_map(MAP_PATH))
    assert [o["id"] for o in p["operators"]] == ["hit"]
    assert p["not_selected"] == [{"id": "miss", "domains": ["time"]}]


def test_plan_emits_resolved_triples_the_generator_can_use():
    p = ops.plan(["kernel/core/src/syscall/fallocate.rs"], kb(),
                 ops.load_map(MAP_PATH))
    assert ["fallocate", 1, 0] in p["ops"]
    assert ["fallocate", 1, 3] in p["ops"]


def test_plan_reports_the_domains_it_matched_and_what_it_did_not():
    p = ops.plan(["kernel/core/src/syscall/utimens.rs"], kb(),
                 ops.load_map(MAP_PATH))
    assert "time" in p["domains"]
    assert p["unmatched"] == []


def test_a_path_matching_nothing_falls_back_and_says_so():
    p = ops.plan(["kernel/core/src/nowhere/at/all.rs"], kb(),
                 ops.load_map(MAP_PATH))
    assert p["unmatched"] == ["kernel/core/src/nowhere/at/all.rs"]
    assert "vfs-generic" in p["domains"]


# ---- the committed file ---------------------------------------------------

def test_the_knowledge_base_is_not_empty():
    assert len(kb()["operators"]) >= 1


def test_every_operator_names_a_syscall_that_exists_with_that_many_args():
    """An arg index past the end of the argument list is a silent no-op.

    The generator would look the operator up, find no such argument, and fall
    through to the generic havoc -- so the entry would sit in the file looking
    authoritative while doing nothing at all.
    """
    from oracle import syscalls as S
    for op in kb()["operators"]:
        spec = S.SYSCALLS.get(op["syscall"])
        assert spec is not None, "%s: no such syscall" % op["id"]
        assert 0 <= op["arg"] < len(spec.args), \
            "%s: arg %d, but %s takes %d" % (op["id"], op["arg"],
                                             op["syscall"], len(spec.args))


def test_every_operator_names_a_domain_the_map_defines():
    cmap = ops.load_map(MAP_PATH)
    for op in kb()["operators"]:
        for d in op.get("domains") or []:
            assert d in cmap["domains"], "%s: no domain %r" % (op["id"], d)


def test_every_anchor_carries_a_path_inside_the_kernel_tree():
    for op in kb()["operators"]:
        assert op["evidence"]["file"].startswith("kernel/"), op["id"]


def test_the_confirmed_divergences_name_a_canary_case():
    """A recorded divergence with no case is a claim with no evidence."""
    baseline = json.load(open(os.path.join(ROOT, "canary",
                                           "known-divergences.json"),
                              encoding="utf-8"))
    known = {c for e in baseline["entries"] for c in e["cases"]}
    for op in kb()["operators"]:
        if op.get("status") == "confirmed":
            case = op.get("canary")
            assert case, "%s claims to be confirmed but names no case" % op["id"]
            assert case in known, \
                "%s cites %r, which known-divergences.json does not carry" % (
                    op["id"], case)
