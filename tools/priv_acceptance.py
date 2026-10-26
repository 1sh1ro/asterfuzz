#!/usr/bin/env python3
"""Acceptance for the L3 ownership invariant: three real rounds + injection.

Re-runnable end to end. Each arm is one real boot (or one splice of a real
boot's console) and prints what the oracle concluded, so the claim can be
checked without reading the code:

  (a)  escalation  -- root opens a uid-1000 file, drops to uid 1001, writes
                      through the held descriptor. The kernel allows it
                      (access is fixed at open), so the bytes change; the
                      invariant reports it.
  (b)  privileged  -- the same file and write, no drop: euid 0 throughout,
                      exempted, no finding.
  (c)  clean       -- open + close, no content mutator: nothing changes, no
                      finding.
  (a') injected    -- the clean console with one byte flipped in a
                      non-root-owned file's post-walk digest: an unexplained
                      change, reported.

Usage: python3 tools/priv_acceptance.py
"""
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle import ext2fmt, model, oracle                      # noqa: E402
from oracle.program import deserialize                         # noqa: E402

SEED = os.environ.get("SEED", "/home/ubuntu/asterfuzz/seed_ext2.img")
W = os.environ.get("AF_WORKDIR", "/home/ubuntu/asterfuzz")

ARMS = [
    ("(a) escalation: root open, drop to uid 1001, write held fd",
     "privD", "console_privD", "privD_post.img",
     "access fixed at open, so the write succeeds at euid 1001"),
    ("(b) privileged write: root opens and writes, no drop",
     "privB", "console_privB", "privB_post.img",
     "same file, same write, euid 0 throughout"),
    ("(c) clean round: open + close, no content mutator",
     "privC", "console_privC", "privC_post.img",
     "nothing in the program can change bytes"),
]


def run_arm(tag, prog_rel, console_rel, post_rel, note):
    seed = open(SEED, "rb").read()
    base = model.tree_from_image(seed)
    prog = deserialize(open(os.path.join("/tmp/af1", prog_rel + ".prog"), "rb").read(),
                       for_execution=True)
    con = open(os.path.join(W, console_rel + ".log"), "rb").read().decode("utf-8",
                                                                "replace")
    rep = model.SysReplay(prog, base).replay()
    trace = oracle.parse_sx(con, len(prog.syscalls))
    v, checked, exempt = oracle._ownership_violations(
        con, prog, trace, prog.syscalls, seed, rep.euid_timeline)
    post_path = os.path.join("/tmp/af1", post_rel)
    post_image = open(post_path, "rb").read() if os.path.exists(post_path) \
        else seed
    res = oracle.check(con, prog, rep, strict_image=True, base_image=seed,
                       post_image=post_image, timed_out=False, dur=10.0,
                       timeout_s=200)
    priv = [f for f in res["findings"] if f.get("kind") == "priv-escalation"]
    print("== %s" % tag)
    print("   %s" % note)
    print("   euid timeline: %s" % rep.euid_timeline)
    print("   files judged=%d, exempted=%d, violations=%d"
          % (checked, exempt, len(v)))
    for x in v:
        print("     %s" % x)
    for f in priv:
        print("   FINDING dedup=%s" % f["dedup"])
        print("           %s" % f["detail"])
    print("   verdict: %s" % ("CAUGHT" if priv else "clean"))
    print()
    return bool(priv)


def run_injected():
    """One byte flipped in a non-root-owned file's post-walk digest only."""
    seed = open(SEED, "rb").read()
    base = model.tree_from_image(seed)
    prog = deserialize(open(os.path.join("/tmp/af1", "privC.prog"), "rb").read(),
                       for_execution=True)
    con = open(os.path.join(W, "console_privC.log"), "rb").read().decode(
        "utf-8", "replace")
    rep = model.SysReplay(prog, base).replay()
    L = ext2fmt.parse(seed)
    ptr = L.block_ptrs(18)[0]                      # /d1/x, owner uid 1000
    flipped = bytearray(L.img[ptr * L.bs:ptr * L.bs + 64])
    flipped[0] ^= 0xff
    digest = hashlib.md5(bytes(flipped)).hexdigest()
    orig = oracle.parse_md5(con, "[CT0_START]", "[CT0_END]")["/d1/x"]
    head, sep, tail = con.partition("[CT_START]")
    con2 = head + sep + tail.replace(orig, digest, 1)
    print("== (a') injected: one byte flipped in a non-root file's post walk")
    print("   pre /d1/x %s.. -> post /d1/x %s.." % (orig[:8], digest[:8]))
    res = oracle.check(con2, prog, rep, strict_image=True, base_image=seed,
                       post_image=seed, timed_out=False, dur=10.0,
                       timeout_s=200)
    priv = [f for f in res["findings"] if f.get("kind") == "priv-escalation"]
    for f in priv:
        print("   FINDING dedup=%s" % f["dedup"])
        print("           %s" % f["detail"])
    print("   verdict: %s" % ("CAUGHT" if priv else "clean"))
    print()
    return bool(priv)


def main():
    got = []
    for tag, prog_rel, console_rel, post_rel, note in ARMS:
        got.append(run_arm(tag, prog_rel, console_rel, post_rel, note))
    got.append(run_injected())
    want = [True, False, False, True]
    print("summary: escalation=%s privileged=%s clean=%s injected=%s"
          % tuple(got))
    if got != want:
        print("FAIL: expected %s" % want)
        return 1
    print("PASS: the invariant fires on the escalation and on the injection, "
          "and stays silent on the privileged write and the clean round")
    return 0


if __name__ == "__main__":
    sys.exit(main())
