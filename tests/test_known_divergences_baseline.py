"""The known-divergence baseline has to say what the model actually says.

`canary/known-divergences.json` records the shapes where the guest answers
differently from Linux. Each entry's signature is
`name:kernel_got:model_wants` -- the canary's order. The third field is
what the *model* predicts for the call the case makes.

That third field goes stale the moment the model changes, and nothing
notices: the canary classifies the case as "vanished" (the recorded
signature did not come back) rather than as an error, and the engine --
which had no notion of the baseline at all -- reports the same divergence
as a fresh finding on every run.

Two entries had gone stale by the time this test was written:

  utimensat:0:1   the model answered EPERM; it now answers EACCES, which
                  is what Linux answers (measured: errno 13)

Two more are stale on purpose: the model follows the *guest's* fallocate
table rather than Linux's (commit dedbb78), so it no longer reproduces
those shapes. Those entries carry `model_reproduces: false`, and the
fuzzer has deliberately given up the ability to see them in exchange for
not raising a false finding on every fallocate in the corpus.

The test replays every program case the baseline cites, reads the
model's own answer for the syscall the signature names, and checks it
against the third field. The first call of the named syscall is the one
the case is about: the canary cases are written so the diverging call
comes first and the later calls are the controls.
"""
import copy
import json
import os

import pytest

from oracle.model import tree_from_image
from oracle.model.syscalls import SysReplay
from oracle.program import deserialize

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEED = os.environ.get("ASTERFUZZ_SEED_IMAGE",
                       "/home/ubuntu/asterfuzz/seed_ext2_v2.img")
BASELINE = os.path.join(ROOT, "canary", "known-divergences.json")
MANIFEST = os.path.join(ROOT, "canary", "manifest.json")


def _entries():
    with open(BASELINE, encoding="utf-8") as f:
        return json.load(f)["entries"]


def _cases():
    out = {}
    for e in _entries():
        for c in e.get("cases", []):
            out.setdefault(c, []).append(e)
    return out


def _case_kinds():
    with open(MANIFEST, encoding="utf-8") as f:
        return {c["id"]: c.get("kind") for c in json.load(f)["cases"]}


def _tree():
    if not os.path.exists(SEED):
        pytest.skip("no seed image at %s" % SEED)
    with open(SEED, "rb") as f:
        t = tree_from_image(f.read())
    if t is None:
        pytest.skip("seed image at %s is not parseable" % SEED)
    return t


def _model_answers(case_id, tree):
    """The model's answer for each call in the case, in order."""
    path = os.path.join(ROOT, "canary", "cases", "%s.prog" % case_id)
    if not os.path.exists(path):
        pytest.skip("no case file for %s" % case_id)
    with open(path, "rb") as f:
        prog = deserialize(f.read(), for_execution=True)
    r = SysReplay(prog, copy.deepcopy(tree)).replay()
    return prog, r.expects


def test_the_baseline_matches_what_the_model_says():
    tree = _tree()
    kinds = _case_kinds()
    mismatches = []
    for case_id, entries in sorted(_cases().items()):
        if kinds.get(case_id) != "program":
            # An image case: it hands the guest a malformed disk and has no
            # program to replay, so there is no model answer to compare.
            continue
        for entry in entries:
            parts = entry["sig"].split(":")
            if len(parts) != 3 or not parts[1].isdigit() or not parts[2].isdigit():
                # An L1 panic signature: `L1:panic:<file>:<kind>`. The
                # third field is not a model answer.
                continue
            if entry.get("model_reproduces") is False:
                # The model deliberately stopped reproducing this shape: it
                # follows the guest's table instead of Linux's, so the
                # divergence is real but the fuzzer can no longer see it.
                # The entry says so in its note.
                continue
            name = parts[0]
            model_wants = int(parts[2])
            prog, expects = _model_answers(case_id, tree)
            calls = [i for i, sc in enumerate(prog.syscalls) if sc.name == name]
            if not calls:
                continue
            # The first call is the one the case is about: the canary
            # cases are written so the diverging call comes first, and
            # the later calls are the controls.
            got = expects[calls[0]] if calls[0] < len(expects) else None
            if got != model_wants:
                mismatches.append(
                    "%s: baseline %s says the model wants %d, the model says %s"
                    % (case_id, entry["sig"], model_wants, got))
    assert not mismatches, "\n".join(mismatches)


def test_every_program_case_the_baseline_cites_has_a_case_file():
    """A cited *program* case must exist as a .prog file.

    The image cases -- the ones that hand the guest a malformed disk --
    carry no program: they are named by their image, not by a file under
    canary/cases/. Only the program cases have a .prog to replay.
    """
    kinds = _case_kinds()
    missing = []
    for case_id in _cases():
        if kinds.get(case_id) != "program":
            continue
        if not os.path.exists(
                os.path.join(ROOT, "canary", "cases", "%s.prog" % case_id)):
            missing.append(case_id)
    assert not missing, "baseline cites program cases with no .prog: %s" % missing


def test_the_baseline_has_no_duplicate_signatures():
    sigs = [e["sig"] for e in _entries()]
    assert len(sigs) == len(set(sigs)), "duplicate signature in the baseline"


def test_an_entry_that_the_model_does_not_reproduce_says_so():
    """A `model_reproduces: false` entry must explain itself.

    Otherwise a reader takes the entry for a claim about the guest alone
    and does not learn that the fuzzer can no longer see the divergence.
    """
    for e in _entries():
        if e.get("model_reproduces") is False:
            assert "no longer" in e.get("note", ""), (
                "%s is marked model_reproduces:false but its note does not "
                "say the model stopped reproducing it" % e["sig"])
