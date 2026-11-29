#!/usr/bin/env python3
"""Select the images from a finished run that are worth keeping as regression cases.

The question this answers is not "which images are interesting to the fuzzer".
The engine freezes its image pool at startup (`oracle/fixtures.py`, index 0 the
pristine seed, the rest perturbed under two gates) and never mutates an image
again, so *no image in a run is new to the loop* -- image novelty is not a
signal that exists. Coverage cannot rank images either: the run measures
coverage of programs against a fixed image, and FINDINGS_LEDGER §1f measured
that signal saturating.

What does rank them is the two things a retained image has to be good for:

1. **It made the kernel answer wrongly.** `findings.json` already stamps every
   finding with the fixture path, its FNV content hash, the program and whether
   the image was dirty (`engine/src/oracle.rs:16-31`). That is evidence, and an
   image behind a confirmed divergence is a regression case by construction.

2. **The guest can tell it apart from the base.** `mountable()` alone is a weak
   filter -- measured in `oracle/fixtures.py:15-25`, 26 of 30 perturbations
   mounted and three of the four that survived four boots gave byte-identical
   syscall results, because the flips had landed in file data. The gate that
   fixed that is `analyze_img.describe_bytes`: it must name a changed ext2
   field (inode mode/uid/size/links/block pointers, a directory entry, a
   superblock field) before an image counts. This tool reuses that same
   function rather than inventing a second definition of "meaningful".

Two candidates that change the same *named fields* are one test value, not two:
they will exercise the same code paths for the same reasons. Dedup is by that
field-name signature, keeping the one with the stronger evidence -- the same
shape as `tools/cmin.py`'s set cover, with ties broken by name so two runs over
the same input agree.

Storage: a delta against a named base image, never the 8 MiB blob
(`tools/imagedelta.py`). A queue image is typically 40-80 bytes away from the
seed it was built from, so a delta is tens of bytes of reviewable text where a
blob is 8 MiB of git history nobody can read.

This tool reads a finished run, so it is not deterministic in the sense
`mkcanary.py` has to be -- it cannot be, the run was random. Its output is a
reviewable commit, like `canary/known-divergences.json` after `--update`.

Usage:
    tools/retain_images.py --queue <run>/queue --findings <run>/out/findings.json \
        --seed seed_ext2.img --out canary --max 8 [--dry-run]
"""
import argparse
import hashlib
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import imagedelta  # noqa: E402


def _pkg(name):
    """Import a module under whichever package name is live.

    The package is `oracle/` in the repository and `asterfuzz/` on the fuzzing
    host (`tools/mkcanary.py:67-80` has the same shim for the same reason).
    """
    try:
        return __import__("oracle." + name, fromlist=[name])
    except ImportError:
        return __import__(name)


analyze_img = _pkg("analyze_img")

# L1 (panic/hang) outranks the semantic layers: it is a broken boot, and a
# retained image that panics mount is the cheapest possible regression case.
LAYER_RANK = {"L1": 3, "L4": 2, "L5": 2, "L3": 1, "L2": 0}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def load_findings(path):
    if not path or not os.path.exists(path):
        return []
    try:
        doc = json.load(open(path))
    except (ValueError, OSError):
        return []
    return doc if isinstance(doc, list) else []


def image_sources(queue_dir):
    """Every image this run put on disk, as path -> provenance.

    Two sources, and they mean different things:

    * `queue/*.img` -- the Python driver's dirty-round queues
      (`oracle/main.py:424-431`). Written only when the round's image was
      perturbed, which is exactly the set worth looking at.
    * `findings.json`'s `fixture` -- the engine's frozen fixture the boot
      actually mounted (`engine/src/main.rs:177-204`, `oracle.rs:228-232`).
      Included because a finding-backed image outranks any queue entry, and
      the fixture directory is still on disk after the run.
    """
    out = {}
    if queue_dir and os.path.isdir(queue_dir):
        for name in sorted(os.listdir(queue_dir)):
            if not name.endswith(".img"):
                continue
            stem = name[: -len(".img")]
            meta_path = os.path.join(queue_dir, stem + "_meta.json")
            meta = {}
            if os.path.exists(meta_path):
                try:
                    meta = json.load(open(meta_path))
                except (ValueError, OSError):
                    meta = {}
            out[os.path.join(queue_dir, name)] = {
                "source": "queue",
                "stem": stem,
                "meta": meta,
                "prog": os.path.join(queue_dir, stem + ".prog"),
                "findings": meta.get("findings") or [],
            }
    return out


def add_fixture_sources(sources, findings, findings_dir):
    """Fold `findings.json` into the source map, one entry per distinct image."""
    for f in findings:
        path = f.get("fixture") or ""
        if not path or not os.path.exists(path):
            continue
        ent = sources.setdefault(path, {
            "source": "fixture", "stem": f.get("image_id") or "",
            "meta": {}, "prog": None, "findings": [],
        })
        ent["findings"].append(f)
        if ent["prog"] is None and f.get("input"):
            cand = os.path.join(findings_dir or "", f["input"])
            if os.path.exists(cand):
                ent["prog"] = cand
    return sources


def semantic_rows(seed, img):
    """Named ext2 field differences the guest can see, as (rows, parsed).

    Reused from `oracle/analyze_img.py:91` so the gate here and the gate the
    fixture builder applies cannot drift apart -- the docstring there says why
    that matters, and it is the one comparison in this repository that is
    already load-bearing.
    """
    try:
        return analyze_img.describe_bytes(seed, img)
    except (ValueError, IndexError, struct.error):
        # A truncated or hostile image is not a candidate, not a crash of the
        # selector: the run that produced it has already judged it.
        return [], False


def field_signature(rows):
    """Identity of a delta, as the set of fields it changes.

    `i_block[3]` of inode 12 and `i_block[3]` of inode 3000 are the same test
    value: the VFS reads a block pointer and does not care which inode owns it.
    Inode and directory *names* are folded out for the same reason; leaving
    them in would make two pokes of the same field look like two cases.
    """
    names = set()
    for row in rows:
        if len(row) < 2:
            continue
        names.add(str(row[1]).split(" (")[0].strip())
    return sha256("\n".join(sorted(names)).encode())[:16]


def score(ent, rows):
    """Retention score; the tuple is compared lexicographically.

    Not a single number on purpose: a weighted sum hides which axis won, and
    the axes here are not commensurable (a panic is not "worth 3 errno
    divergences"). Ordering is: strongest layer, then named-field breadth, then
    the run's own coverage gain, then provenance.
    """
    layers = [LAYER_RANK.get(f.get("layer", ""), 0) for f in ent["findings"]]
    best = max(layers) if layers else 0
    distinct = len({f.get("dedup") for f in ent["findings"] if f.get("dedup")})
    meta = ent.get("meta") or {}
    cov = meta.get("new_features") or meta.get("new_edges") or 0
    return (1 if best else 0, best, distinct, len(rows), cov,
            1 if ent["source"] == "queue" else 0)


def reason(ent, rows):
    layers = sorted({f.get("layer", "?") for f in ent["findings"]})
    parts = []
    if ent["findings"]:
        parts.append("finding(" + ",".join(layers) + ")")
    if rows:
        parts.append("%d named field(s)" % len(rows))
    return "+".join(parts) or "queued"


def case_id(ent, rows, taken):
    """A readable, stable id: provenance plus the layer that justified it.

    `i-` distinguishes retained images from `c`/`p` hand-written cases so a
    report reader can tell which half a failure came from.
    """
    layers = sorted({f.get("layer", "x").lower() for f in ent["findings"]})
    tag = layers[0] if layers else "cov"
    stem = ent["stem"] or os.path.basename(ent.get("path", "img"))
    slug = "".join(ch if ch.isalnum() else "-" for ch in stem).strip("-").lower()
    base = "i-%s-%s" % (tag, slug[:40] or "img")
    cid, n = base, 2
    while cid in taken:
        cid = "%s-%d" % (base, n)
        n += 1
    return cid


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--queue", default=None, help="run's queue/ directory")
    ap.add_argument("--findings", default=None,
                    help="run's out/findings.json (engine) -- may be absent")
    ap.add_argument("--seed", required=True, help="base image the run mutated")
    ap.add_argument("--out", default=os.path.join(ROOT, "canary"),
                    help="canary directory to write images.json/ under")
    ap.add_argument("--max", type=int, default=8,
                    help="how many cases to retain (per-commit cost is boots)")
    ap.add_argument("--min-score", default="1,0,0,1,0,0",
                    help="reject candidates below this score tuple; default "
                         "keeps finding-backed images and any image whose "
                         "delta names at least one field")
    ap.add_argument("--dry-run", action="store_true",
                    help="print the selection, write nothing")
    ap.add_argument("--force", action="store_true",
                    help="overwrite an existing images.json instead of merging")
    args = ap.parse_args(argv[1:])

    seed = open(args.seed, "rb").read()
    findings = load_findings(args.findings)
    fdir = os.path.dirname(args.findings) if args.findings else None
    sources = image_sources(args.queue)
    add_fixture_sources(sources, findings, fdir)

    floor = tuple(int(x) for x in args.min_score.split(","))
    cands = []
    for path in sorted(sources):
        ent = sources[path]
        ent["path"] = path
        try:
            img = open(path, "rb").read()
        except OSError:
            continue
        # Only images the seed can plausibly have produced: a delta is a
        # list of edits on top of the named base, so a 64 MB image against an
        # 8 MB seed is a different filesystem -- its delta would be one 64 MB
        # run of "literal bytes" and git would carry the blob after all.
        # (Measured: the queue on the fuzzing host holds 64 MB entries from a
        # size-mutation round; they are excluded, not re-based.)
        if len(img) != len(seed):
            print("skip %s: size %d != seed %d (not a poke of this seed)"
                  % (os.path.basename(path), len(img), len(seed)),
                  file=sys.stderr)
            continue
        rows, parsed = semantic_rows(seed, img)
        ent["rows"] = rows
        ent["image"] = img
        ent["score"] = score(ent, rows)
        if ent["score"] < floor:
            continue
        if not parsed and not ent["findings"]:
            # An image whose superblock no longer parses, with nothing behind
            # it, is a mount failure the run did not judge -- noise.
            continue
        # The finding has to be *about the image*. A divergence recorded on a
        # dirty image whose bytes are semantically identical to the seed
        # (describe_bytes names zero fields) was caused by the program, not
        # the image -- retaining the image would pin nothing. The `_meta.json`
        # of such entries shows `l2_skipped: true` and zero rows for exactly
        # this reason.
        if ent["findings"] and not rows:
            print("skip %s: findings recorded but the image names zero "
                  "changed fields -- the program is the cause, not the "
                  "image" % os.path.basename(path), file=sys.stderr)
            continue
        cands.append(ent)

    # Set-cover-shaped dedup: one candidate per delta signature, best first.
    best = {}
    for ent in sorted(cands, key=lambda e: (e["score"], e["path"]), reverse=True):
        sig = field_signature(ent["rows"]) if ent["rows"] else "nofields"
        if sig not in best:
            best[sig] = ent
    ranked = sorted(best.values(), key=lambda e: (e["score"], e["path"]),
                    reverse=True)[: args.max]

    taken = set()
    cases = []
    files = {}
    for ent in ranked:
        cid = case_id(ent, ent["rows"], taken)
        doc = imagedelta.encode(seed, ent["image"])
        doc["magic"] = imagedelta.MAGIC
        detail = [{"scope": r[0], "field": r[1], "from": str(r[2]),
                   "to": str(r[3])} for r in ent["rows"][:40]]
        rec = {
            "id": cid,
            "kind": "image",
            "domain": domain_of(ent),
            "note": note_for(ent),
            "ops": 0,
            "file": None,
            "sha256": doc["sha256"][:16],
            "image_delta": "images/%s.afimg" % cid,
            "summary": "; ".join(sorted({r[1] for r in ent["rows"]}))[:200]
                       or "no named field change",
            "delta_fields": detail,
            "provenance": {
                "source": ent["source"],
                "layer": sorted({f.get("layer", "?") for f in ent["findings"]}),
                "signatures": sorted({f.get("dedup") for f in ent["findings"]
                                      if f.get("dedup")}),
                "image_id": sha256(ent["image"])[:16],
                "score": list(ent["score"]),
            },
        }
        # The paired program travels with the image when the run kept one
        # (the queue writes both, `oracle/main.py:424-431`). A missing .prog
        # demotes the case to a bare mount probe, which is still a case.
        if ent["prog"] and os.path.exists(ent["prog"]):
            prog_name = "images/%s.prog" % cid
            files[prog_name] = open(ent["prog"], "rb").read()
            rec["file"] = prog_name
        cases.append(rec)
        files[rec["image_delta"]] = imagedelta.to_json(doc).encode()

    print("retain_images: %d candidate(s) from %d image(s), %d retained"
          % (len(cands), len(sources), len(cases)))
    for rec in cases:
        print("  %-42s %s  %s" % (rec["id"], rec["sha256"],
                                  rec["note"][:72]))

    if args.dry_run:
        return 0

    dest = args.out
    os.makedirs(os.path.join(dest, "images"), exist_ok=True)
    for name, data in files.items():
        with open(os.path.join(dest, name), "wb") as f:
            f.write(data)

    doc = {
        "version": 1,
        "seed_sha256": sha256(seed),
        "seed_size": len(seed),
        "note": "Retained from a fuzzing run by tools/retain_images.py. An "
                "image is a delta against the seed named above; apply it with "
                "tools/imagedelta.py. Every case names the fields its delta "
                "changes, which is the gate oracle/fixtures.py applies.",
        "cases": cases,
    }
    path = os.path.join(dest, "images.json")
    if os.path.exists(path) and not args.force:
        try:
            old = json.load(open(path))
        except (ValueError, OSError):
            old = {"cases": []}
        if old.get("seed_sha256") not in (None, doc["seed_sha256"]):
            # Every delta in the old file is against a different base, and a
            # delta applied to the wrong base silently decodes to a plausible
            # image. Refuse rather than mix the two ledgers.
            print("retain_images: images.json was built against seed %s, "
                  "this run's seed is %s; re-run with --force to replace it"
                  % (str(old.get("seed_sha256"))[:16],
                     doc["seed_sha256"][:16]), file=sys.stderr)
            return 2
        # Merging is the default because retention runs per night and a case
        # worth keeping last night has not stopped being worth keeping.
        fresh = {x["id"] for x in cases}
        doc["cases"] = [c for c in old.get("cases", [])
                        if c["id"] not in fresh] + cases
    with open(path, "w") as f:
        json.dump(doc, f, indent=2)
        f.write("\n")
    print("wrote %s (%d bytes, %d cases)" %
          (path, os.path.getsize(path), len(doc["cases"])))
    return 0


def domain_of(ent):
    """Which canary domain a retained case belongs to.

    Only whole filesystems and mount-time panics can change the answer here: a
    retained image is an ext2/block-level input, so it lands in `block` unless
    a finding says the divergence was a syscall semantic one, in which case the
    paired program carries it and the syscall family's domain is the honest
    label.
    """
    sigs = [f.get("dedup", "") for f in ent["findings"]]
    for s in sigs:
        head = s.split(":")[0]
        if head and head not in ("priv", "integrity", "content"):
            return head.split("/")[0]
    return "block"


def note_for(ent):
    kinds = sorted({f.get("kind", "?") for f in ent["findings"]})
    if kinds:
        return "retained: " + ",".join(kinds) + " on a mutated image"
    return "retained: %d named field(s) changed, no finding (coverage case)" % len(
        ent["rows"])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
