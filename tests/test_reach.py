"""Tests for the call-graph builder.

The interesting assertions here are about *not* over-connecting. It is easy to
write a call-graph tool that connects everything to everything and passes a
smoke test; `test_global_policy_is_a_single_blob` is the guard against that
becoming the default by accident, because it is the mistake that made this
worth building rather than worth writing down.
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import reach  # noqa: E402


# --- call extraction -------------------------------------------------------

def test_a_plain_call_is_found():
    called, macros = reach.calls_in("fn f() { helper(1); }")
    assert "helper" in called
    assert not macros


def test_a_method_call_is_found():
    called, _ = reach.calls_in("fn f() { file.fallocate(mode); }")
    assert "fallocate" in called


def test_an_associated_call_is_found():
    called, _ = reach.calls_in("fn f() { FallocMode::try_from(m)?; }")
    assert "try_from" in called


def test_keywords_are_not_calls():
    called, _ = reach.calls_in("fn f() { if a(x) { while b(y) {} } }")
    assert "if" not in called and "while" not in called


def test_a_field_access_is_not_a_call():
    # `self.name` must not read as a call to `name`, or every field in the
    # kernel becomes a call edge.
    called, _ = reach.calls_in("fn f() { self.name = other; }")
    assert "name" not in called


def test_a_macro_is_reported_separately_from_a_call():
    called, macros = reach.calls_in("fn f() { get_file_fast!(t, fd); }")
    assert "get_file_fast" in macros
    assert "get_file_fast" not in called


def test_boring_macros_are_filtered_out():
    _called, macros = reach.calls_in("fn f() { println!(\"x\"); assert!(y); }")
    assert not macros


# --- resolution ------------------------------------------------------------

def _index(*pairs):
    import collections
    idx = collections.defaultdict(list)
    for name, files in pairs:
        for f in files:
            idx[name].append((f, {"kind": "fn"}))
    return idx


def test_same_file_definition_wins_over_every_other_file():
    sites = {"a.rs": {"f": {"helper"}}}
    idx = _index(("helper", ["a.rs", "b.rs", "c.rs"]))
    edges, dropped = reach.resolve(sites, idx)
    assert edges[("a.rs", "f")] == {("a.rs", "helper")}
    assert dropped == {}


def test_a_unique_name_resolves_even_from_another_file():
    sites = {"a.rs": {"f": {"check_offset_and_len"}}}
    idx = _index(("check_offset_and_len", ["b.rs"]))
    edges, dropped = reach.resolve(sites, idx)
    assert edges[("a.rs", "f")] == {("b.rs", "check_offset_and_len")}
    assert dropped == {}


def test_an_ambiguous_name_is_dropped_and_counted():
    sites = {"a.rs": {"f": {"push"}}}
    idx = _index(("push", ["b.rs", "c.rs", "d.rs"]))
    edges, dropped = reach.resolve(sites, idx)
    assert edges[("a.rs", "f")] == set()
    assert dropped["push"] == 1


def test_global_policy_connects_an_ambiguous_name_to_all_of_them():
    sites = {"a.rs": {"f": {"push"}}}
    idx = _index(("push", ["b.rs", "c.rs"]))
    edges, _ = reach.resolve(sites, idx, policy="global")
    assert edges[("a.rs", "f")] == {("b.rs", "push"), ("c.rs", "push")}


def test_a_name_nobody_defines_is_dropped():
    sites = {"a.rs": {"f": {"from_the_stdlib"}}}
    edges, dropped = reach.resolve(sites, _index())
    assert edges[("a.rs", "f")] == set()
    assert dropped["from_the_stdlib"] == 1


# --- traversal -------------------------------------------------------------

def test_reachability_is_transitive():
    edges = {("a", "one"): {("b", "two")}, ("b", "two"): {("c", "three")}}
    out = reach.reachable([("a", "one")], edges)
    assert out[("a", "one")] == {("a", "one"), ("b", "two"), ("c", "three")}


def test_a_handler_that_calls_nothing_resolvable_still_reaches_itself():
    # `sys_alarm` is three lines and goes straight into a timer table. It is
    # reachable by itself; omitting it reported 120 of 176 real syscalls as
    # broken until the check found it.
    out = reach.reachable([("a", "sys_leaf")], {("a", "sys_leaf"): set()})
    assert out[("a", "sys_leaf")] == {("a", "sys_leaf")}


def test_a_cycle_counts_each_node_once():
    edges = {("a", "one"): {("b", "two")}, ("b", "two"): {("a", "one")}}
    out = reach.reachable([("a", "one")], edges)
    assert out[("a", "one")] == {("a", "one"), ("b", "two")}


# --- attribution -----------------------------------------------------------

def test_attribution_groups_by_file_and_strips_the_sys_prefix():
    reach_map = {("k/syscalls/fallocate.rs", "sys_fallocate"): {
        ("k/helpers.rs", "check_offset_and_len")}}
    out = reach.attribute(reach_map)
    assert out["k/helpers.rs"]["check_offset_and_len"] == ["fallocate"]


def test_overlap_of_one_is_reported_when_two_entries_share_everything():
    o = reach.overlap({"a": {1, 2}, "b": {1, 2}})
    assert o["mean_jaccard"] == 1.0


def test_overlap_of_zero_when_the_two_entries_share_nothing():
    o = reach.overlap({"a": {1}, "b": {2}})
    assert o["mean_jaccard"] == 0.0


# --- entry points ----------------------------------------------------------

def test_entry_points_come_from_the_syscall_layer_only():
    tree = {
        "kernel/core/src/syscall/fallocate.rs": "fn sys_fallocate() {}\n",
        "kernel/core/src/syscall/open.rs": "fn sys_open() {}\n",
        "kernel/core/src/fs/fs_impls/ext2/inode/file.rs": "fn sys_fallocate() {}\n",
    }
    found = sorted(n for _, n in reach.entries(tree))
    assert found == ["sys_fallocate", "sys_open"]


def test_a_non_sys_prefixed_function_is_not_an_entry_point():
    tree = {"kernel/core/src/syscall/fallocate.rs": "fn helper() {}\n"}
    assert reach.entries(tree) == []


# --- the committed artifact ------------------------------------------------

def _committed():
    path = os.path.join(ROOT, "ci", "reach.json")
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def test_the_committed_graph_was_built_with_the_local_policy():
    doc = _committed()
    if doc is None:
        return
    # `global` is kept in the tool as the documented counter-example. If it
    # ever becomes the committed default, every syscall reaches every other
    # one's code and the artifact selects nothing.
    assert doc["policy"] == "local"


def test_the_committed_graph_was_built_from_a_real_kernel_head():
    doc = _committed()
    if doc is None:
        return
    assert len(doc["kernel_head"]) == 40, "no kernel commit recorded"


def test_the_committed_graph_records_its_own_blind_spots():
    doc = _committed()
    if doc is None:
        return
    # An artifact that cannot say what it missed is the kind this project has
    # been burned by before.
    assert "unresolved_call_sites" in doc["counts"]
    assert doc["macros"], "no macro report, so the missing edges are invisible"


def test_no_reachable_function_belongs_to_no_file():
    doc = _committed()
    if doc is None:
        return
    for rel, syms in doc["by_file"].items():
        assert rel.startswith("kernel/"), rel
        assert syms