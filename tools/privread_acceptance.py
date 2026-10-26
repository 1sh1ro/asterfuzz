#!/usr/bin/env python3
"""Acceptance for the read-side privilege-escalation invariant.

Four arms. Three are real boots of the af guest; the fourth is an injection,
because of a fact the boots established (see below).

  (a)  root reads a uid-1000-owned file            -> clean (legitimate)
  (b)  drop to uid 1001, open a root-owned 0600    -> clean, because the
        kernel refuses the open (EACCES), so no digest is ever printed
  (c)  root opens the 0600 file, drops, reads the  -> clean, because the
        held descriptor at euid 1001 returns 0 -- the kernel does NOT
        re-serve data on a descriptor it already drained before the drop
  (c') the same console with the digest the        -> CAUGHT
        executor WOULD have printed had data flowed

The fact recorded in (c) is measured, not assumed: [SX 3] read r=0 e=0. The
injection exercises the checker on the real euid timeline rather than
asserting a kernel behaviour the guest does not have.

Usage: python3 tools/privread_acceptance.py
"""
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle import model, oracle                                # noqa: E402
from oracle.imageread import Reader                              # noqa: E402
from oracle.program import deserialize                           # noqa: E402

SEED = os.environ.get("SEED", "/tmp/af1/readseed.img")
W = os.environ.get("AF_WORKDIR", "/home/ubuntu/asterfuzz")


def go(tag, prog_rel, con_rel, inject_at=None):
    seed = open(SEED, "rb").read()
    base = model.tree_from_image(seed)
    prog = deserialize(open("/tmp/af1/%s.prog" % prog_rel, "rb").read(),
                       for_execution=True)
    con = open(os.path.join(W, con_rel + ".log"), "rb").read().decode(
        "utf-8", "replace")
    if inject_at is not None:
        i, md5 = inject_at
        con = con.replace("[SX %d] read r=0 e=0" % i,
                          "[SX %d] read r=41 e=0 md5=%s" % (i, md5), 1)
    rep = model.SysReplay(prog, base).replay()
    trace = oracle.parse_sx(con, len(prog.syscalls))
    v, checked, matched, unknown = oracle._priv_read_violations(
        con, prog, trace, prog.syscalls, seed, rep.euid_timeline)
    res = oracle.check(con, prog, rep, strict_image=True, base_image=seed,
                       post_image=seed, timed_out=False, dur=10.0,
                       timeout_s=200)
    findings = [f for f in res["findings"] if f.get("kind") == "priv-read"]
    print("== %s" % tag)
    print("   euid timeline: %s" % rep.euid_timeline)
    print("   reads judged=%d matched=%d unknown=%d violations=%d"
          % (checked, matched, unknown, len(v)))
    for x in v:
        print("     %s" % x)
    for f in findings:
        print("   FINDING dedup=%s" % f["dedup"])
        print("           %s" % f["detail"])
    print("   verdict: %s" % ("CAUGHT" if findings else "clean"))
    print()
    return bool(findings)


def main():
    seed = open(SEED, "rb").read()
    md5secret = hashlib.md5(Reader(seed).read_file("secret")).hexdigest()
    a = go("(a) root reads uid-1000 d1/x: legitimate",
           "readA", "console_readA")
    b = go("(b) drop to uid 1001, open root-owned 0600: kernel denies",
           "readB", "console_readB")
    c = go("(c) root opens secret, drops, held-fd read",
           "readC", "console_readC")
    ci = go("(c') injected: post-drop read carries the secret's md5",
            "readC", "console_readC", inject_at=(3, md5secret))
    print("summary: legitimate=%s denied=%s heldfd=%s injected=%s"
          % (a, b, c, ci))
    if (a, b, c, ci) != (False, False, False, True):
        print("FAIL")
        return 1
    print("PASS: the invariant stays silent on the legitimate read and on "
          "the two rounds where no data flowed, and fires on the injected "
          "read at euid 1001 of a root-owned file")
    return 0


if __name__ == "__main__":
    sys.exit(main())
