"""Read the kernel, propose argument values, and notice when the answer rots.

The kernel is a moving target.  A finding recorded against last month's source
is not evidence about today's source: the file may have moved, the function may
have been renamed, the constant may have been retyped.  A knowledge base that
cannot detect that decays into folklore within a few commits.

So every entry here is anchored the way a *symbol* is anchored, not the way a
path is:

    {"file": ..., "symbol": ..., "sha256": ...}

`file` is a convenience for the human.  `symbol` is the identity -- it is what
`validate` resolves, and it survives the file being renamed or moved.
`sha256` covers the body of that symbol, not the whole file, so an edit to an
unrelated function in the same file does not invalidate the entry.  When the
body does change, the entry is not thrown away: it is reported as *stale*,
which is the cue for the agent to re-read that one function and confirm the
value it recommends is still the interesting one.

Four subcommands, and the order they are meant to be used in:

    extract   read one Rust file, return the facts an operator is made of
    draft     turn those facts into an entry skeleton to be filled in
    validate  check every entry in the knowledge base against the kernel tree
    plan      turn a set of changed paths into the operators worth running now

The split matters: `extract` and `validate` are deterministic and testable, and
they are what keep the model honest.  Everything a language model contributes
sits in the fields `draft` leaves blank -- which value, and why that value --
and every such claim carries the anchor that lets `validate` check it later.

Nothing here runs in the fuzzing hot loop.  This is a cold-path tool: it is
called once per pull request, by CI or by a person, and its output is a
reviewed data file.
"""
import argparse
import fnmatch
import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

DEFAULT_KB = os.path.join(ROOT, "ci", "operators.json")
DEFAULT_KERNEL = os.environ.get("ASTERINAS", "/home/ubuntu/asterinas")
DEFAULT_MAP = os.path.join(ROOT, "ci", "domain-map.json")


# --------------------------------------------------------------------------
# reading Rust well enough to anchor to a symbol
# --------------------------------------------------------------------------
#
# A full parser would be the right tool and is not available in CI, which runs
# on a stock runner with no Rust toolchain.  What is needed here is narrow:
# find `fn`/`const`/`static` items, and take the text from the item's opening
# brace to its matching close.  Rust's block syntax is regular enough for this,
# and every construct that would break it -- a brace inside a string or a
# comment -- is handled by skipping those regions.

ITEM_RE = re.compile(
    r"^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?"
    r"(?P<kind>fn|const|static)[ \t]+(?P<name>[A-Za-z_][A-Za-z0-9_]*)",
    re.M)


def _blank(s):
    return re.sub(r"[^\n]", " ", s)


def _strip_noise(text):
    """Blank out strings, char literals and comments, keeping every offset.

    Left to right in one pass, which is the only order that works.  Run three
    independent regexes instead and a lone `"` inside a comment -- and comments
    are full of them -- pairs with the next string literal in the file, blanking
    out the code in between.  Everything downstream then reads a file that does
    not exist: wrong line numbers, wrong bodies, wrong hashes.

    Every replacement is spaces, so offsets survive and `_block_span` can walk
    the text it just blanked.
    """
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == "/" and text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(_blank(text[i:j]))
            i = j
        elif c == "/" and text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(_blank(text[i:j]))
            i = j
        elif c == "r" and text.startswith('r"', i) or \
                (c == "r" and re.match(r'r#+"', text[i:])):
            m = re.match(r'r(#*)"(?:.|\n)*?"\1', text[i:])
            if m:
                out.append(_blank(m.group(0)))
                i += m.end()
            else:
                out.append(c)
                i += 1
        elif c == '"':
            m = re.match(r'"(?:\\.|[^"\\])*"', text[i:])
            if m:
                out.append(_blank(m.group(0)))
                i += m.end()
            else:
                out.append(c)
                i += 1
        elif c == "'":
            # `'a`, `'\n'` and lifetimes (`&'a T`) all start with an apostrophe;
            # only the ones that close within a few characters are literals.
            m = re.match(r"'(?:\\.|[^'\\])'", text[i:])
            if m:
                out.append(_blank(m.group(0)))
                i += m.end()
            else:
                out.append(c)
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _block_span(clean, start):
    """(start, end) offsets of the brace block beginning at or after `start`."""
    brace = clean.find("{", start)
    if brace < 0:
        semi = clean.find(";", start)
        return (start, semi if semi >= 0 else len(clean))
    depth, i = 0, brace
    while i < len(clean):
        if clean[i] == "{":
            depth += 1
        elif clean[i] == "}":
            depth -= 1
            if depth == 0:
                return (start, i + 1)
        i += 1
    return (start, len(clean))


def symbols(text):
    """Map every `fn`/`const`/`static` in `text` to its kind, line and body."""
    clean = _strip_noise(text)
    out = {}
    for m in ITEM_RE.finditer(clean):
        start = clean.find("{", m.end())
        semi = clean.find(";", m.end())
        # A one-line `const X: u32 = 1;` has no block; take up to the semicolon.
        if start < 0 or (0 <= semi < start and "\n" not in clean[m.end():semi]):
            s, e = m.start(), (semi + 1 if semi >= 0 else m.end())
        else:
            s, e = _block_span(clean, m.end())
        out[m.group("name")] = {
            "kind": m.group("kind"),
            "line": text.count("\n", 0, m.start()) + 1,
            "end_line": text.count("\n", 0, e) + 1,
            "body": text[s:e],
            "sha256": hashlib.sha256(text[s:e].encode()).hexdigest(),
        }
    return out


def line_of(text, offset):
    return text.count("\n", 0, offset) + 1


# --------------------------------------------------------------------------
# the facts an operator is made of
# --------------------------------------------------------------------------

CONST_RE = re.compile(
    r"^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?const[ \t]+"
    r"(?P<name>[A-Z][A-Z0-9_]*)[^=]*=\s*(?P<value>[^;]+);", re.M)
HEX_RE = re.compile(r"0x[0-9a-fA-F_]+")
NUM_RE = re.compile(r"(?<![\w.])\d[\d_]*(?![\w.])")
UNWRAP_RE = re.compile(r"\.(unwrap|expect)\s*\(")
MASK_RE = re.compile(r"&[ \t]*!([A-Z][A-Z0-9_]*)")
COMPARE_RE = re.compile(
    r"(?P<lhs>[\w.()>]+(?:\s*[-+*/]\s*[\w.()>]+)*)\s*"
    r"(?P<op>==|!=|<=|>=|<|>)\s*(?P<rhs>[\w.()>-]+)")


def facts(body):
    """Pull out the argument-shaped constants and checks from a function body.

    This is deliberately shallow: it does not understand types or control flow.
    It collects the literals a human (or a model) would point at when deciding
    which values are worth trying -- masks that get rejected, bounds that get
    compared, unwraps that turn a rejected value into a panic.
    """
    out = {"consts": [], "hex": [], "masks": [], "compares": [], "unwraps": []}
    for m in CONST_RE.finditer(body):
        out["consts"].append({"name": m.group("name"),
                              "value": m.group("value").strip()})
    out["hex"] = sorted({h.replace("_", "") for h in HEX_RE.findall(body)})
    out["masks"] = sorted(set(MASK_RE.findall(body)))
    for m in UNWRAP_RE.finditer(body):
        out["unwraps"].append({"call": m.group(1),
                               "line": body.count("\n", 0, m.start()) + 1})
    for m in COMPARE_RE.finditer(body):
        rhs = m.group("rhs")
        if NUM_RE.fullmatch(rhs.replace("_", "")) or rhs.isupper() or \
                rhs.startswith("0x"):
            out["compares"].append({"lhs": m.group("lhs"), "op": m.group("op"),
                                    "rhs": rhs})
    return out


def kernel_rel(path, kernel_root=None):
    """Repo-relative, forward-slashed, and never `../../..` out of the tree.

    The anchor is written into a file that CI reads back on a Linux runner, so
    a path computed on Windows has to come out in the same shape as one
    computed there. os.sep would put backslashes in a committed knowledge base.
    """
    if not kernel_root:
        return path.replace("\\", "/")
    rel = os.path.relpath(os.path.abspath(path), os.path.abspath(kernel_root))
    return rel.replace("\\", "/")


def read_file(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


# --------------------------------------------------------------------------
# the knowledge base
# --------------------------------------------------------------------------

REQUIRED = ("id", "syscall", "arg", "value", "why", "evidence")


def load_kb(path=None):
    path = path or DEFAULT_KB
    if not os.path.exists(path):
        return {"version": 1, "operators": []}
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def validate_schema(kb):
    """Everything that can be checked without the kernel tree.

    Returns a list of `{op, problem}`.  An empty list means the file is
    well-formed -- not that it is correct, which is what `check_anchors` is
    for.
    """
    problems = []
    seen = set()
    for op in kb.get("operators", []):
        oid = op.get("id", "<no id>")
        for field in REQUIRED:
            if field not in op:
                problems.append({"op": oid,
                                 "problem": "missing field %r" % field})
        if oid in seen:
            problems.append({"op": oid, "problem": "duplicate id"})
        seen.add(oid)
        if not isinstance(op.get("arg"), int):
            problems.append({"op": oid, "problem": "arg must be an integer"})
        if not isinstance(op.get("value"), int):
            problems.append({"op": oid, "problem": "value must be an integer"})
        if op.get("weight") is not None and not isinstance(op["weight"], (int,
                                                                          float)):
            problems.append({"op": oid, "problem": "weight must be a number"})
        ev = op.get("evidence") or {}
        for field in ("file", "symbol", "sha256"):
            if field not in ev:
                problems.append({"op": oid,
                                 "problem": "evidence is missing %r" % field})
        if len(str(ev.get("sha256", ""))) != 64:
            problems.append({"op": oid,
                             "problem": "evidence.sha256 is not a sha256"})
        if str(op.get("why", "")).strip() == "":
            problems.append({"op": oid,
                             "problem": "why is empty: an operator nobody "
                                        "can justify is not reviewable"})
    return problems


def check_anchors(kb, kernel_root=DEFAULT_KERNEL, source=None):
    """Resolve every anchor against the kernel tree, and classify the drift.

    Three outcomes, and the difference between them is the whole point:

    * `ok`      -- the symbol is where it was, with the same body.
    * `edited`  -- the symbol is still there but its body changed.  The entry
                   is not wrong yet; it is *unreviewed*.  This is the cue for
                   the agent to re-read that one function.
    * `moved`   -- the symbol is gone from this file but exists elsewhere in
                   the tree.  The finding did not stop being true, its address
                   did.  Fixable mechanically, and worth reporting loudly
                   because it also means the path-based part of any mapping
                   table built alongside this is stale too.
    * `gone`      -- the symbol is nowhere.  Either the bug was fixed or the
                     function was renamed; a human has to say which.
    * `ambiguous` -- the symbol is gone from its file but is a name that other
                     files also define, so "it moved" would be a guess.  The
                     anchor was never specific enough; fix the anchor.

    `source` lets a caller supply `{path: text}` instead of reading a tree,
    which is how the tests exercise this without a kernel checkout.
    """
    tree = source
    if tree is None:
        tree = {}
        for dirpath, _, names in os.walk(kernel_root):
            for n in names:
                if n.endswith(".rs"):
                    p = os.path.join(dirpath, n)
                    try:
                        # Forward slashes always.  The anchor is written on one
                        # platform and read on another, and `os.sep` would make
                        # every entry in the file look moved on the other one.
                        tree[os.path.relpath(p, kernel_root).replace("\\", "/")]\
                            = read_file(p)
                    except OSError:
                        pass
    index = {}
    for rel, text in sorted(tree.items()):
        for name, info in symbols(text).items():
            index.setdefault(name, []).append((rel, info))

    out = []
    for op in kb.get("operators", []):
        ev = op.get("evidence") or {}
        rel, name = ev.get("file"), ev.get("symbol")
        oid = op.get("id", "<no id>")
        if not name:
            out.append({"op": oid, "state": "gone", "detail": "no symbol"})
            continue
        hits = index.get(name, [])
        here = [info for r, info in hits if r == rel]
        if here:
            state = ("ok" if here[0]["sha256"] == ev.get("sha256")
                     else "edited")
            out.append({"op": oid, "state": state, "file": rel, "symbol": name,
                        "line": here[0]["line"],
                        "detail": "" if state == "ok" else
                                  "body changed since the entry was written"})
            continue
        elsewhere = sorted({r for r, _ in hits})
        if not elsewhere:
            out.append({"op": oid, "state": "gone", "symbol": name, "file": rel,
                        "detail": "no definition of %s anywhere in the tree"
                                  % name})
        elif len(elsewhere) == 1:
            out.append({"op": oid, "state": "moved", "symbol": name,
                        "file": elsewhere[0], "was": rel,
                        "detail": "moved to %s" % elsewhere[0]})
        else:
            # The name was never a unique identity -- `try_from` and
            # `fallocate` are each defined a dozen times -- so reporting "it
            # moved" would be a guess dressed up as a fact.  Say what is
            # actually known, and let a human pick a better anchor.
            out.append({"op": oid, "state": "ambiguous", "symbol": name,
                        "file": rel,
                        "detail": "not in %s any more, and `%s` is defined in "
                        "%d other files (%s): the anchor needs a symbol that "
                        "identifies one function"
                        % (rel, name, len(elsewhere), ", ".join(elsewhere[:4]))})
    return out


# --------------------------------------------------------------------------
# planning: which operators does this diff call for
# --------------------------------------------------------------------------

def load_map(path=None):
    with open(path or DEFAULT_MAP, encoding="utf-8") as f:
        return json.load(f)


def domains_for_paths(paths, cmap):
    """Reuse the selector's rule rather than inventing a second one.

    Two vocabularies for "what is this change about" would drift apart within a
    commit, and then the replay set and the operator set would disagree about
    the same diff -- which is exactly the kind of bug nobody finds until a real
    one is missed.
    """
    hit, unmatched = set(), []
    for path in paths:
        path = path.strip().replace("\\", "/")
        if not path:
            continue
        for name, entry in cmap["domains"].items():
            if any(fnmatch.fnmatch(path, pat) for pat in entry["patterns"]):
                hit.add(name)
                break
        else:
            unmatched.append(path)
    if unmatched and cmap.get("fallback"):
        hit.add(cmap["fallback"])
    return hit, unmatched


def plan(paths, kb, cmap):
    """The operator set a diff calls for, as resolved `(syscall, arg, value)`.

    `weight` is what the generator draws against; an operator the diff made
    relevant is worth more than one it did not, but never zero -- a bug nobody
    is touching today is exactly the one that rots unnoticed.
    """
    domains, unmatched = domains_for_paths(paths, cmap)
    chosen, skipped = [], []
    for op in kb.get("operators", []):
        op_domains = set(op.get("domains") or [])
        if op_domains & domains:
            chosen.append(op)
        else:
            skipped.append(op)
    ops = [{"id": o["id"], "syscall": o["syscall"], "arg": o["arg"],
            "value": o["value"],
            "weight": float(o.get("weight", 1)) if o["id"] in
            {c["id"] for c in chosen} else 1.0,
            "domains": sorted(set(o.get("domains") or []) & domains),
            "why": o.get("why", "")}
           for o in chosen]
    ops.sort(key=lambda o: -o["weight"])
    return {
        "changed": [p.strip() for p in paths if p.strip()],
        "domains": sorted(domains),
        "unmatched": unmatched,
        "operators": ops,
        "ops": [[o["syscall"], o["arg"], o["value"]] for o in ops],
        "not_selected": [{"id": o["id"], "domains": sorted(o.get("domains")
                                                           or [])}
                         for o in skipped],
    }


# --------------------------------------------------------------------------
# the subcommands
# --------------------------------------------------------------------------

def cmd_extract(args):
    text = read_file(args.file)
    syms = symbols(text)
    if args.symbol:
        if args.symbol not in syms:
            sys.exit("no %s named %r in %s (found: %s)"
                     % ("symbol", args.symbol, args.file,
                        ", ".join(sorted(syms)[:12]) or "none"))
        syms = {args.symbol: syms[args.symbol]}
    rel = kernel_rel(args.file, args.kernel)
    if args.json:
        print(json.dumps({"file": rel, "sha256":
                          hashlib.sha256(text.encode()).hexdigest(),
                          "symbols": {k: {kk: vv for kk, vv in v.items()}
                                      for k, v in syms.items()}}, indent=2))
        return 0
    # The text form is the one a language model reads, so it is a digest: the
    # constants, masks, bounds and unwraps that decide what a function will
    # accept, and nothing else.  The full source is already on disk; sending it
    # again costs context and buries the four lines that matter.
    print("# %s\n" % rel)
    for name, info in sorted(syms.items()):
        f = facts(info["body"])
        print("## %s %s  (lines %d-%d, sha256 %s)"
              % (info["kind"], name, info["line"], info["end_line"],
                 info["sha256"][:12]))
        for c in f["consts"]:
            print("  const %s = %s" % (c["name"], c["value"]))
        for h in f["hex"]:
            print("  hex %s" % h)
        for k in f["masks"]:
            print("  mask-reject %s" % k)
        for c in f["compares"]:
            print("  compare %s %s %s" % (c["lhs"], c["op"], c["rhs"]))
        for u in f["unwraps"]:
            print("  %s() at body line %d" % (u["call"], u["line"]))
        if not any(f.values()):
            print("  (no argument-shaped constants here)")
        print("")
    return 0


def cmd_draft(args):
    """A skeleton entry with the anchor filled in and the judgement left open.

    Everything a script can decide is decided here, so what remains for a model
    to write is the part that needs reading: which value, and why that one.
    """
    text = read_file(args.file)
    syms = symbols(text)
    if args.symbol not in syms:
        sys.exit("no symbol %r in %s" % (args.symbol, args.file))
    info = syms[args.symbol]
    f = facts(info["body"])
    rel = kernel_rel(args.file, args.kernel)
    draft = {
        "id": args.id or "%s-%s-%s" % (args.syscall, args.arg, "TODO"),
        "syscall": args.syscall,
        "arg": args.arg,
        "value": None,
        "weight": 1,
        "domains": args.domain or [],
        "why": "",
        "linux": "",
        "status": "draft",
        "evidence": {"file": rel, "symbol": args.symbol,
                     "sha256": info["sha256"],
                     "lines": [info["line"], info["end_line"]]},
        "candidates_from_source": {
            "consts": f["consts"], "hex": f["hex"], "masks_rejected":
            f["masks"], "compares": f["compares"], "unwraps": f["unwraps"]},
    }
    print(json.dumps(draft, indent=2))
    return 0


def kernel_available(kernel_root, source_dir):
    """Is there actually a kernel tree to check against?

    CI's `oracle-regression` job runs on a stock runner with no kernel
    checkout.  Reporting every anchor as `gone` there would be a wall of false
    alarms that trains people to ignore the one real alarm, so the tree-bound
    half of the validation is skipped and says so.
    """
    if source_dir:
        return True
    return bool(kernel_root) and os.path.isdir(kernel_root)


def cmd_validate(args):
    kb = load_kb(args.kb)
    problems = validate_schema(kb)
    have_tree = kernel_available(args.kernel, args.source)
    if not have_tree:
        print("no kernel tree at %s -- checking the knowledge base against "
              "itself only.  Anchor and pattern drift are NOT checked; run "
              "this on a host with a checkout (or pass --source)." % args.kernel)
        print("")
        anchors, dead_patterns = [], []
    else:
        anchors = check_anchors(kb, args.kernel, source=read_source(args))
        # The domain map is the same kind of claim -- "this path means this
        # thing" -- and it rots the same way, so it is checked here rather
        # than in a second place that would be forgotten.
        dead_patterns = check_map_patterns(args.map, args.kernel, args.source)
    counts = {}
    for a in anchors:
        counts[a["state"]] = counts.get(a["state"], 0) + 1

    for a in anchors:
        if a["state"] != "ok" or args.verbose:
            print("  %-7s %-34s %s" % (a["state"].upper(), a["op"],
                                        a.get("detail", "")))
    for d in dead_patterns:
        print("  DEAD    %-34s %s" % (d["domain"], d["pattern"]))
    for p in problems:
        print("  SCHEMA  %-34s %s" % (p["op"], p["problem"]))

    print("\n%d operators: %s" % (len(kb.get("operators", [])),
          ", ".join("%d %s" % (v, k) for k, v in sorted(counts.items())) or
          "anchors not checked"))
    if have_tree:
        print("%d domain-map patterns match no file in the kernel tree"
              % len(dead_patterns))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump({"anchors": anchors, "schema": problems,
                       "dead_patterns": dead_patterns}, f, indent=2)
            f.write("\n")
        print("report: %s" % args.out)

    # `edited` is a warning, not a failure: the entry is unreviewed, not wrong.
    # A moved or gone symbol is a claim this repository can no longer support,
    # and shipping that silently is how a knowledge base turns into folklore.
    if problems or dead_patterns or \
            any(a["state"] in ("moved", "gone") for a in anchors):
        return 1
    return 0


def read_source(args):
    """Load a directory as a stand-in kernel tree, or None."""
    if not args.source:
        return None
    tree = {}
    for dirpath, _, names in os.walk(args.source):
        for n in names:
            if n.endswith(".rs"):
                p = os.path.join(dirpath, n)
                tree[os.path.relpath(p, args.source).replace("\\", "/")] = \
                    read_file(p)
    return tree


def check_map_patterns(map_path=DEFAULT_MAP, kernel_root=DEFAULT_KERNEL,
                       source=None):
    """Patterns in the domain map that match nothing in the kernel tree.

    A pattern for a file that does not exist is a rule that has never fired.
    It looks like coverage and is not, which is worse than an acknowledged
    gap: the selector reports a narrow, confident selection while silently
    falling through to the catch-all domain.
    """
    cmap = load_map(map_path)
    tree = source
    if tree is None:
        tree = set()
        for dirpath, _, names in os.walk(kernel_root):
            for n in names:
                p = os.path.join(dirpath, n)
                tree.add(os.path.relpath(p, kernel_root).replace("\\", "/"))
    dead = []
    for domain, entry in cmap["domains"].items():
        for pat in entry["patterns"]:
            if not any(fnmatch.fnmatch(p, pat) for p in tree):
                dead.append({"domain": domain, "pattern": pat})
    return dead


def cmd_plan(args):
    kb = load_kb(args.kb)
    cmap = load_map(args.map)
    paths = args.changed
    if paths is None:
        paths = [ln for ln in sys.stdin.read().splitlines() if ln.strip()]
    if not paths:
        sys.exit("no changed paths given; an empty diff is a bug in the caller")
    p = plan(paths, kb, cmap)
    if args.json:
        print(json.dumps(p, indent=2))
    else:
        print("changed: %s" % ", ".join(p["changed"]))
        print("domains: %s" % (", ".join(p["domains"]) or "none"))
        for o in p["operators"]:
            print("  %5.1f  %s(%s arg %d) = %d\n         %s"
                  % (o["weight"], o["syscall"], o["id"], o["arg"], o["value"],
                     o["why"]))
        if not p["operators"]:
            print("  (no operator is anchored to these domains -- that is a "
                  "gap in the knowledge base, not a clean bill of health)")
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(p, f, indent=2)
            f.write("\n")
        print("plan: %s" % args.out)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add_kernel(p):
        p.add_argument("--kernel", default=DEFAULT_KERNEL,
                       help="kernel checkout (default $ASTERINAS)")

    e = sub.add_parser("extract", help="digest one Rust file")
    e.add_argument("file")
    e.add_argument("--symbol", default=None)
    add_kernel(e)
    e.add_argument("--json", action="store_true")
    e.set_defaults(func=cmd_extract)

    d = sub.add_parser("draft", help="skeleton entry for one symbol")
    d.add_argument("file")
    d.add_argument("--symbol", required=True)
    d.add_argument("--syscall", required=True)
    d.add_argument("--arg", type=int, required=True)
    d.add_argument("--id", default=None)
    d.add_argument("--domain", action="append", default=[])
    add_kernel(d)
    d.set_defaults(func=cmd_draft)

    v = sub.add_parser("validate", help="check every entry against the tree")
    v.add_argument("--kb", default=DEFAULT_KB)
    v.add_argument("--map", default=DEFAULT_MAP)
    v.add_argument("--source", default=None,
                   help="a directory standing in for the kernel tree")
    add_kernel(v)
    v.add_argument("--out", default=None)
    v.add_argument("--verbose", action="store_true")
    v.set_defaults(func=cmd_validate)

    p = sub.add_parser("plan", help="changed paths -> operators to run")
    p.add_argument("--changed", nargs="*", default=None)
    p.add_argument("--kb", default=DEFAULT_KB)
    p.add_argument("--map", default=DEFAULT_MAP)
    p.add_argument("--json", action="store_true")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_plan)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
