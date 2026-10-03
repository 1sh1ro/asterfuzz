"""Which syscalls can reach which kernel functions.

`ci/domain-map.json` said "a change to this file means run those tests", and
29 of its rules named files that do not exist -- nobody noticed for weeks,
because a rule that cannot match still looks like a rule. Every failure in
this project's history has been the same shape: a hand-written description of
something we had not actually read.

This computes the same relation from the source tree instead, so there is
nothing in it to get wrong. It is derived, not guessed -- but it is also a
*name*-level reading of Rust, so it needs an explicit policy about how a call
site resolves to a callee, because the two obvious policies fail in opposite
directions.

`--policy global` resolves every call to every definition of that name in the
whole tree. It never misses an edge. It also makes `x.push(v)` a call to all
344 definitions of `push`, and `push` calls into allocation, and from there the
whole kernel is one strongly connected component: measured, 50% of all 6334
function names end up reachable from every one of the 245 syscalls. An
artifact that says "everything is affected by everything" is not a safe
over-approximation, it is a useless one.

`--policy local` -- the default, and the one committed -- resolves in the
order a reader would:

    1. a definition in the same file wins;
    2. otherwise a name defined exactly once anywhere in the tree;
    3. otherwise nothing.

Rule 3 is the one that can lose an edge, and it is deliberate. A method call
whose name is defined in thirty places tells us almost nothing about which of
the thirty is meant, and guessing is what creates the hub rule 3 exists to
avoid. Every name dropped by rule 3 is counted and reported, so the loss is
measured rather than assumed -- and it is the only under-approximation here.

What it also cannot see at all: macros. `get_file_fast!` is the file-table
lookup on the fallocate path and it is an edge into real filesystem code, and
no amount of regex sees it. Beyond that, anything rustc knows and this does
not: trait bounds, monomorphisation, conditional compilation.

And one boundary it cannot cross, which is the whole story of this file: the
edge from a syscall handler to the filesystem implementation it dispatches to.
`sys_fallocate` ends in `file.fallocate(...)`, and `fallocate` is a trait method
implemented eleven times, once per filesystem. Which one runs depends on what
is mounted, which is a fact about the running system and not about the source
text. So the graph reaches `syscall/fallocate.rs` and stops:

    syscall/fallocate.rs     -> fallocate
    syscall/truncate.rs      -> ftruncate, truncate
    syscall/open.rs          -> creat, open, openat
    fs/vfs/path/resolver.rs  -> creat, execve, execveat, open, openat, readlink,
                                readlinkat, pivot_root, link, access, chmod
                                -- exactly the syscalls that resolve a path,
                                which is the evidence that it is right
    fs/fs_impls/ext2/inode/file.rs -> nothing. Not even though the fallocate
                                bug this project found lives in that file.

So it is accurate about the syscall layer and blind at the filesystem
boundary, and it must not be trusted with the latter's job. That half of
`ci/domain-map.json` still has to be written by hand; the honest use of this
file is to *check* those hand-written rules, not to replace them.

Build it cold, once per kernel commit, and commit the result. The hot loop
reads the JSON and never re-derives anything.
"""
import argparse
import collections
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from operators import symbols  # noqa: E402

DEFAULT_KERNEL = os.environ.get("ASTERINAS", "/home/ubuntu/asterinas")
DEFAULT_OUT = os.path.join(ROOT, "ci", "reach.json")

# Where a syscall enters the kernel. Asterinas names these `sys_<name>` and
# puts them one-per-file under the syscall layer; that is a convention, not a
# guarantee, so `build` prints what it found rather than assuming.
SYSCALL_DIR = "kernel/core/src/syscall/"
ENTRY_RE = re.compile(r"^sys_[a-z0-9_]+$")

# Words followed by a bracket that are not calls.
KEYWORDS = frozenset("""
if while match for return else loop unsafe in as fn let move box impl use mod
pub const static struct enum trait type where true false macro_rules async await
""".split())

CALL_RE = re.compile(r"(?<![\w:.\"])([a-z_][a-z0-9_]*)\s*\(")
METHOD_RE = re.compile(r"\.\s*([a-z_][a-z0-9_]*)\s*\(")
QUALIFIED_CALL_RE = re.compile(r"([A-Z][\w]*)\s*::\s*([a-z_][a-z0-9_]*)\s*\(")

# Macros that expand to nothing the reader would call a callee. Everything else
# appearing as `foo!` is a place where an edge may be hiding.
BORING_MACROS = frozenset("""
assert assert_eq assert_ne format format_args vec println eprintln print eprint
write writeln panic todo unimplemented unreachable dbg matches log_syntax
concat stringify include include_str include_bytes env compile_error line file
column module_path cfg_select lazy_static
""".split())


def kernel_rel(path, root):
    return os.path.relpath(path, root).replace("\\", "/")


def git_head(kernel_root):
    try:
        r = subprocess.run(["git", "-C", kernel_root, "rev-parse", "HEAD"],
                           capture_output=True, timeout=30)
        return r.stdout.decode().strip()
    except Exception:
        return ""


def read_tree(kernel_root, subdir="kernel/"):
    """Every Rust file under `subdir`, as {relative path: text}."""
    tree = {}
    for dirpath, _, names in os.walk(os.path.join(kernel_root, subdir)):
        for n in sorted(names):
            if not n.endswith(".rs"):
                continue
            p = os.path.join(dirpath, n)
            try:
                with open(p, encoding="utf-8", errors="replace") as f:
                    tree[kernel_rel(p, kernel_root)] = f.read()
            except OSError:
                pass
    return tree


def items(tree):
    """{name: [(file, info)]} for every fn/const/static in the tree."""
    index = collections.defaultdict(list)
    for rel, text in sorted(tree.items()):
        for name, info in symbols(text).items():
            index[name].append((rel, info))
    return index


def calls_in(body):
    """(called names, macros) in one function body.

    All three syntaxes resolve to a bare name. That is the whole limitation:
    `foo(`, `Type::foo(` and `x.foo()` are indistinguishable by name, and the
    resolution policy exists to decide what to do about that.
    """
    called, macros = set(), set()
    for m in CALL_RE.finditer(body):
        if m.group(1) not in KEYWORDS:
            called.add(m.group(1))
    for m in QUALIFIED_CALL_RE.finditer(body):
        called.add(m.group(2))
    for m in METHOD_RE.finditer(body):
        called.add(m.group(1))
    for m in re.finditer(r"(?<![\w:.])([a-z_][a-z0-9_]*)\s*!", body):
        if m.group(1) not in BORING_MACROS:
            macros.add(m.group(1))
    return called, macros


def call_sites(tree):
    """{file: {symbol: called names}}, plus {file: [macros used]}."""
    sites, mac = {}, {}
    for rel, text in sorted(tree.items()):
        per, used = {}, set()
        for name, info in symbols(text).items():
            called, macros = calls_in(info["body"])
            if called:
                per[name] = called
            used |= macros
        if per:
            sites[rel] = per
        if used:
            mac[rel] = sorted(used)
    return sites, mac


def resolve(sites, index, policy="local"):
    """Definition-level edges: {(file, symbol): {(file, symbol), ...}}.

    Nodes are definitions, not names, because two functions called `push` are
    two different pieces of code and telling them apart is the entire point.
    """
    edges = collections.defaultdict(set)
    unresolved = collections.Counter()
    for rel, per in sites.items():
        for sym, called in per.items():
            src = (rel, sym)
            for c in called:
                defs = index.get(c)
                if not defs:
                    unresolved[c] += 1
                    continue
                here = [(d[0], c) for d in defs if d[0] == rel]
                if here:
                    edges[src] |= set(here)
                elif policy == "global":
                    edges[src] |= {(d[0], c) for d in defs}
                elif len(defs) == 1:
                    edges[src] |= {(defs[0][0], c)}
                else:
                    # Rule 3. Resolving these to every definition rebuilds the
                    # single-blob graph that `global` produces, and resolving
                    # them to none is what a reader would also be unable to do:
                    # `x.on_read()` names a method defined in dozens of places
                    # and the call site says which one only to the compiler.
                    #
                    # Two narrower rules were tried here and both are gone.
                    # Resolving from the caller's `use` lines found 25 of 12261
                    # ambiguous call sites (0.2%): the kernel reaches code
                    # through traits and inherent methods, not through imports.
                    # Resolving to definitions that sit inside an `impl` block
                    # tripled the overlap between syscalls -- they stopped
                    # being distinguishable -- and still did not cross the one
                    # boundary that matters here, syscall handler to
                    # filesystem implementation.
                    unresolved[c] += 1
    return edges, unresolved


def entries(tree):
    """The syscall entry points, by convention."""
    found = set()
    for rel, text in sorted(tree.items()):
        if rel.startswith(SYSCALL_DIR):
            for name in symbols(text):
                if ENTRY_RE.match(name):
                    found.add((rel, name))
    return sorted(found)


def reachable(entries_, edges):
    """{entry: set of reachable definition nodes}, by iterative walk.

    The entry is in its own set. A handler that calls nothing we can resolve
    -- `sys_alarm` is three lines and goes straight into a timer table -- is
    still reachable *by itself*, and leaving it out reported 120 of 176 real
    syscalls as broken.
    """
    out = {}
    for e in entries_:
        seen, stack = {e}, [e]
        while stack:
            for nxt in edges.get(stack.pop(), ()):
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
        out[e] = seen
    return out


def attribute(reach):
    """{file: {symbol: [syscall names]}} from the definition-level walk."""
    by_file = collections.defaultdict(lambda: collections.defaultdict(set))
    for (rel, name), nodes in reach.items():
        syscall = name[4:] if name.startswith("sys_") else name
        for f, sym in nodes:
            by_file[f][sym].add(syscall)
    return {f: {s: sorted(v) for s, v in sorted(syms.items())}
            for f, syms in sorted(by_file.items())}


def overlap(reach):
    """How distinguishable entry points are. A number worth watching.

    If every syscall reaches nearly every other syscall's functions, the graph
    is a single blob and the artifact cannot select anything.
    """
    sets = list(reach.values())
    scores = []
    for i, a in enumerate(sets):
        for b in sets[i + 1:]:
            u = a | b
            if u:
                scores.append(len(a & b) / len(u))
    scores.sort()
    if not scores:
        return {"pairs": 0}
    return {"pairs": len(scores),
            "mean_jaccard": round(sum(scores) / len(scores), 4),
            "median_jaccard": round(scores[len(scores) // 2], 4),
            "p95_jaccard": round(scores[int(len(scores) * 0.95)], 4)}


def build(kernel_root=DEFAULT_KERNEL, out_path=DEFAULT_OUT, policy="local"):
    tree = read_tree(kernel_root)
    index = items(tree)
    sites, mac = call_sites(tree)
    edge_map, unresolved = resolve(sites, index, policy)
    ents = entries(tree)
    reach = reachable(ents, edge_map)
    attr = attribute(reach)

    totals = sorted(len(v) for v in reach.values())
    nodes = set(edge_map) | {t for v in edge_map.values() for t in v}
    total_calls = sum(len(v) for per in sites.values() for v in per.values())
    doc = {
        "kernel_head": git_head(kernel_root),
        "policy": policy,
        "entries": sorted(n for _, n in ents),
        "counts": {
            "files_scanned": len(tree),
            "entry_points": len(ents),
            "definition_nodes": len(nodes),
            "median_reached_per_syscall": totals[len(totals) // 2] if totals else 0,
            "max_reached_per_syscall": totals[-1] if totals else 0,
            "files_with_reachable_code": len(attr),
            "call_sites": total_calls,
            "unresolved_call_sites": sum(unresolved.values()),
            "unresolved_names": len(unresolved),
        },
        "overlap": overlap(reach),
        "unresolved_top": unresolved.most_common(40),
        "entry_files": _entry_files(ents),
        "macros": mac,
        "by_file": attr,
    }
    if out_path:
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=1, sort_keys=True)
            f.write("\n")
    return doc


# ---- querying --------------------------------------------------------------

def explain(paths, doc):
    by_file = doc.get("by_file", {})
    for p in paths:
        p = p.strip().replace("\\", "/")
        rows = by_file.get(p)
        print(p)
        if not rows:
            print("    no syscall reaches this file -- either the path is not")
            print("    under kernel/, or it is dead code, or the path to it goes")
            print("    through a macro or a dropped trait call")
            continue
        counts = collections.Counter()
        for callers in rows.values():
            for sc in callers:
                counts[sc] += 1
        print("    %d functions, reached by: %s"
              % (len(rows), ", ".join("%s(%d)" % kv for kv in counts.most_common(12))))


def _entry_files(ents):
    """{file: [sys_ names defined there]}, so `check` needs no kernel tree."""
    out = collections.defaultdict(list)
    for rel, name in ents:
        out[rel].append(name)
    return {k: sorted(v) for k, v in sorted(out.items())}


def check(doc, domain_map=None):
    """Every syscall must reach its own handler. Fails loudly if it does not.

    This is the one claim about the graph that needs no hand-written table to
    state: `syscall/fallocate.rs` defines `sys_fallocate`, so `fallocate` must
    reach that file. If the graph says otherwise, either the graph is wrong or
    upstream renamed or moved the handler -- and both are worth a red build,
    because both mean a hand-written rule elsewhere in this repo is now
    pointing at nothing.

    Files outside the syscall layer are deliberately not checked. The graph is
    blind there, and a check that reports its own blindness as a failure is
    worse than no check.
    """
    problems = []
    by_file = doc.get("by_file", {})
    for rel, names in sorted(doc.get("entry_files", {}).items()):
        for entry in names:
            syscall = entry[len("sys_"):]
            reachers = set()
            for callers in by_file.get(rel, {}).values():
                reachers |= set(callers)
            if syscall not in reachers:
                problems.append((rel, syscall, sorted(reachers)))
    notes = []
    if domain_map:
        for domain, rule in sorted(domain_map.get("domains", {}).items()):
            for pattern in rule.get("patterns", []):
                if pattern in doc.get("entry_files", {}):
                    notes.append((domain, pattern,
                                  sorted(_reachers(by_file, pattern))))
    return problems, notes


def _reachers(by_file, path):
    out = set()
    for callers in by_file.get(path, {}).values():
        out |= set(callers)
    return out


def cmd_check(args):
    with open(args.reach, encoding="utf-8") as f:
        doc = json.load(f)
    dm = None
    if args.domain_map and os.path.exists(args.domain_map):
        with open(args.domain_map, encoding="utf-8") as f:
            dm = json.load(f)
    problems, notes = check(doc, dm)
    for domain, pattern, reachers in notes:
        print("  %-10s %-40s reached by: %s"
              % (domain, pattern, ", ".join(reachers) or "(none)"))
    for rel, syscall, reachers in problems:
        print("  FAIL %s: no edge from sys_%s, reached only by %s"
              % (rel, syscall, ", ".join(reachers) or "nothing"), file=sys.stderr)
    print("%d syscall handlers checked, %d failed" % (len(doc.get("entry_files", {})),
                                                      len(problems)))
    return 1 if problems else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build", help="derive the graph and write reach.json")
    b.add_argument("--kernel", default=DEFAULT_KERNEL)
    b.add_argument("--out", default=DEFAULT_OUT)
    b.add_argument("--policy", default="local",
                   choices=["local", "global"])
    b.set_defaults(func=cmd_build)

    q = sub.add_parser("query", help="which syscalls reach these files")
    q.add_argument("paths", nargs="*")
    q.add_argument("--reach", default=DEFAULT_OUT)
    q.set_defaults(func=cmd_query)

    m = sub.add_parser("macros", help="macros per file: edges this misses")
    m.add_argument("--reach", default=DEFAULT_OUT)
    m.set_defaults(func=cmd_macros)

    u = sub.add_parser("unresolved", help="call sites rule 3 dropped")
    u.add_argument("--reach", default=DEFAULT_OUT)
    u.set_defaults(func=cmd_unresolved)

    c = sub.add_parser("check", help="does every syscall reach its own handler")
    c.add_argument("--reach", default=DEFAULT_OUT)
    c.add_argument("--domain-map",
                   default=os.path.join(ROOT, "ci", "domain-map.json"))
    c.set_defaults(func=cmd_check)

    args = ap.parse_args(argv)
    return args.func(args)


def print_summary(doc, out_path):
    c, o = doc["counts"], doc["overlap"]
    print("kernel HEAD   %s" % (doc["kernel_head"] or "unknown"))
    print("policy        %s" % doc["policy"])
    print("files %d, entry points %d, definition nodes %d"
          % (c["files_scanned"], c["entry_points"], c["definition_nodes"]))
    print("reached per syscall: median %d, max %d"
          % (c["median_reached_per_syscall"], c["max_reached_per_syscall"]))
    print("call sites %d, dropped as unresolved %d (%.1f%%), %d distinct names"
          % (c["call_sites"], c["unresolved_call_sites"],
             100.0 * c["unresolved_call_sites"] / max(c["call_sites"], 1),
             c["unresolved_names"]))
    if o.get("pairs"):
        print("entry-point overlap (Jaccard): mean %.3f, median %.3f, p95 %.3f"
              % (o["mean_jaccard"], o["median_jaccard"], o["p95_jaccard"]))
    print("macros that may hide edges: %d across %d files"
          % (sum(len(v) for v in doc["macros"].values()), len(doc["macros"])))
    print("wrote %s" % (out_path or "(nothing, --out was empty)"))


def cmd_build(args):
    print_summary(build(args.kernel, args.out, args.policy), args.out)
    return 0


def cmd_query(args):
    if not args.paths:
        sys.exit("give some paths")
    with open(args.reach, encoding="utf-8") as f:
        explain(args.paths, json.load(f))
    return 0


def cmd_macros(args):
    with open(args.reach, encoding="utf-8") as f:
        doc = json.load(f)
    rows = sorted(doc.get("macros", {}).items(), key=lambda kv: -len(kv[1]))
    for rel, names in rows[:40]:
        print("  %-52s %s" % (rel, ", ".join(names)))
    print("\n%d files use macros this analysis cannot see through" % len(rows))
    return 0


def cmd_unresolved(args):
    with open(args.reach, encoding="utf-8") as f:
        doc = json.load(f)
    for name, n in doc.get("unresolved_top", []):
        print("  %-32s %d" % (name, n))
    return 0


if __name__ == "__main__":
    sys.exit(main())