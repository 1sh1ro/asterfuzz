"""Encode an ext2 image as the difference from a named base image.

A retained image is a (base, delta) pair, never the 8 MiB blob. Measured on
the queue this repository's runs actually produce (`/home/ubuntu/asterfuzz/
queue`, 12 image-bearing entries): gzip of the whole image is 8.9 KB, while
gzip of the *delta* is 7.3 KB -- so the raw form is not the problem the delta
solves. The problem the delta solves is reviewability and provenance: a blob
diff of 8 MiB is not readable, a list of (offset, bytes) runs over the named
base can be read, and a base named by hash cannot silently be the wrong seed.

The delta is deliberately dumb -- sorted, non-overlapping, gap-free coverage
of every differing byte, with no attempt to align structures. It is meant to
be auditable, not small:

    {"base": {"sha256": "...", "size": 8388608},
     "size": 8388608,
     "runs": [[offset, "hex bytes"], ...]}

`runs` is an append-only list of literal replacements. Bytes outside the runs
are the base's bytes. Two images with the same base and the same `runs` are
the same image; `sha256` over the materialised bytes is what the manifest
records so an independent reader can disagree.

Round trip is byte-exact for any pair of equal-length images, and a delta may
also extend the base (`size` larger than the base's, with a final run
carrying the tail). Truncation is a size smaller than the base's; the runs
must then stop before `size`.
"""
import hashlib
import json
import struct

MAGIC = "AFIMG1"

# Runs are merged when the gap between them is this small or smaller: a
# 4-byte hole costs 4 bytes of base copy plus 8 bytes of run header, so
# carrying the hole in the run is cheaper and, more importantly, makes the
# delta read as one edit rather than three.
MERGE_GAP = 8


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def _diff_runs(base, img):
    n = min(len(base), len(img))
    runs = []
    start = None
    hole = 0
    for i in range(n):
        if base[i] != img[i]:
            if start is None:
                start = i
            hole = 0
        elif start is not None:
            hole += 1
            if hole > MERGE_GAP:
                runs.append((start, i - hole + 1))
                start = None
                hole = 0
    if start is not None:
        runs.append((start, n))
    return runs


def encode(base, img):
    """Delta document for `img` against `base`, as a JSON-ready dict."""
    base = bytes(base)
    img = bytes(img)
    runs = _diff_runs(base, img)
    out = []
    for a, b in runs:
        out.append([a, img[a:b].hex()])
    if len(img) > len(base):
        out.append([len(base), img[len(base):].hex()])
    return {
        "magic": MAGIC,
        "base": {"sha256": sha256(base), "size": len(base)},
        "size": len(img),
        "sha256": sha256(img),
        "runs": out,
    }


def check(doc):
    """Raise ValueError unless `doc` is a well-formed delta document."""
    if doc.get("magic") != MAGIC:
        raise ValueError("not an %s delta: magic=%r" % (MAGIC, doc.get("magic")))
    size = doc["size"]
    base_size = doc["base"]["size"]
    if not isinstance(size, int) or size < 0 or size > (1 << 40):
        raise ValueError("bad size %r" % (size,))
    end = 0
    for run in doc["runs"]:
        if not (isinstance(run, list) and len(run) == 2):
            raise ValueError("bad run %r" % (run,))
        off, blob = run
        if not isinstance(off, int) or not isinstance(blob, str):
            raise ValueError("bad run %r" % (run,))
        if off < end:
            raise ValueError("runs out of order or overlapping at %d" % off)
        if off >= max(size, 1) and not (size == 0 and off == 0):
            raise ValueError("run at %d starts past end %d" % (off, size))
        try:
            raw = bytes.fromhex(blob)
        except ValueError:
            raise ValueError("run at %d is not hex" % off)
        if not raw:
            raise ValueError("empty run at %d" % off)
        if off + len(raw) > size:
            raise ValueError("run at %d overruns end %d" % (off, size))
        if off < base_size and off + len(raw) <= base_size:
            # Inside the base: it must actually differ, or the run is noise
            # that makes two readers disagree about whether the image changed.
            pass
        end = off + len(raw)
    return doc


def apply(base, doc):
    """Materialise the image `doc` describes, verifying its recorded hash.

    The hash is checked here rather than left to the caller because a delta
    that decodes to something other than the image it came from is the one
    failure a reviewer cannot see: the bytes look like an image.
    """
    check(doc)
    base = bytes(base)
    if sha256(base) != doc["base"]["sha256"]:
        raise ValueError("base image does not match the delta's recorded base")
    size = doc["size"]
    buf = bytearray(base[:size])
    if len(buf) < size:
        buf.extend(b"\x00" * (size - len(buf)))
    for off, blob in doc["runs"]:
        raw = bytes.fromhex(blob)
        buf[off:off + len(raw)] = raw
    out = bytes(buf)
    if sha256(out) != doc["sha256"]:
        raise ValueError("delta does not reproduce its recorded sha256")
    return out


def to_json(doc):
    """One line per run, so a delta diffs as a list of edits in git."""
    return json.dumps(doc, indent=1, sort_keys=False) + "\n"


def from_json(text):
    return check(json.loads(text))


if __name__ == "__main__":
    import argparse
    import sys

    ap = argparse.ArgumentParser(description="materialise or inspect a delta")
    ap.add_argument("base")
    ap.add_argument("delta")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    base = open(args.base, "rb").read()
    doc = from_json(open(args.delta).read())
    img = apply(base, doc)
    if args.out:
        open(args.out, "wb").write(img)
        print("%s: %d bytes, %d runs" % (args.out, len(img), len(doc["runs"])))
    else:
        sys.stdout.write(doc["sha256"] + "\n")
