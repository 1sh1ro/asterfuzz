"""Op representation, generation, and two-level mutation (arg + sequence).

Ops are deliberately expectation-free: the model replay in oracle.py
derives expected errno for ANY op list, so mutation is unconstrained.
"""
import random
from dataclasses import dataclass, field

BB = "/bin/busybox"
DROP = "/bin/dropexec"
XT = "/bin/xt"

VERBS = ["mkdir", "creat", "write", "truncate", "chmod", "chown",
         "unlink", "rmdir", "rename", "link", "symlink", "utimensat"]

# `xt` is not present in the guest initramfs, and a missing command exits 127,
# which the oracle would read as "kernel denied" on every single xattr op.
# Drop an `xt` binary into workdir/, add it to build_guest_iso(), then flip this.
XATTR_ENABLED = False
if XATTR_ENABLED:
    VERBS.append("setxattr")

# Below this length, dd switches to byte granularity: at a fixed bs=512 the
# integer division in count collapses 0, 1 and 511 onto one block, so three of
# the BOUNDARY values become indistinguishable on the write path. Above it,
# byte granularity would mean ~1M guest syscalls per op under TCG.
DD_BYTE_THRESHOLD = 4096

BOUNDARY = [0, 1, 511, 512, 4095, 4096, 4097, 65535, 65536, 1048576]
NAME_LENS = [1, 2, 8, 127, 250, 255]
MODES = [0o600, 0o644, 0o755, 0o000, 0o4755, 0o2755, 0o1777]
UIDS = [0, 1000, 65534]
# utimensat boundaries: epoch 0/1, the 2038 cliff on both sides, uint32 max.
TIMES = [0, 1, 2**31 - 1, 2**31, 2**32 - 1]


def _nodes(tree, kinds):
    return [p for p, n in tree.items()
            if n.get("type") in kinds and p != "/"]


def _join(base: str, name: str) -> str:
    """Join without ever emitting a double slash.

    Linux collapses "//x" to "/x" but the symbolic tree keys single-slash
    paths, so a f"{base}/..." with base == "/" used to produce paths the
    kernel resolves and the model calls nonexistent -- a manufactured
    "kernel allowed" finding on every hit.
    """
    return (base.rstrip("/") or "") + "/" + name


# -- per-syscall argument mutators -----------------------------------------
# Each verb's parameters differ, so mutation must dispatch on the verb: a
# single generic (length, mode) pass can never move chown's uid_target,
# rename's target or write's offset, and those fields then only change when a
# fresh op happens to be generated -- mutation proper cannot reach them.
# Every mutator owns exactly the fields its syscall really takes.

def _m_mode(op, rng, tree, choices):
    # Half boundary modes, half single-bit flips: the boundaries carry the
    # special bits (setuid/setgid/sticky), the flips explore between them.
    if rng.random() < 0.5:
        op.mode = rng.choice(choices)
    else:
        op.mode ^= 1 << rng.randrange(0, 12)


def _m_chmod(op, rng, tree):
    _m_mode(op, rng, tree, MODES)


def _m_mkdir(op, rng, tree):
    _m_mode(op, rng, tree, [0o755, 0o777, 0o1777, 0o000, 0o4755, 0o2755])


def _m_chown(op, rng, tree):
    cands = [u for u in UIDS if u != op.uid_target]
    if rng.random() < 0.3:
        # chown-to-self is its own bug shape (ownership transfer to the
        # caller), so it deserves an explicit slice of the probability.
        cands.append(op.role)
    op.uid_target = rng.choice(cands)


def _m_len(op, rng, tree):
    if rng.random() < 0.5:
        op.length = rng.choice(BOUNDARY)
    else:
        op.length = max(0, op.length + rng.choice([-1, 1, -4096, 4096]))


def _m_write(op, rng, tree):
    _m_len(op, rng, tree)
    if rng.random() < 0.5:
        # Offsets that matter: aligned, exactly at EOF, and past EOF -- the
        # last one turns the write into a hole puncher.
        op.offset = rng.choice([0, 512, 4096, 8192,
                                max(op.length, 0),
                                max(op.length, 0) + 4096])


def _m_time(op, rng, tree):
    op.length = rng.choice(TIMES)


def _m_dst(op, rng, tree):
    """rename/link destination: overwrite target, sibling, or cross-directory."""
    files = _nodes(tree, ("file",))
    r = rng.random()
    if r < 0.4 and files:
        op.target = rng.choice(files)          # rename onto existing (replace)
    elif r < 0.7:
        base = op.path.rsplit("/", 1)[0] or "/"
        op.target = _join(base, "n%d" % rng.randrange(10000))   # sibling
    else:
        dirs = _nodes(tree, ("dir",)) or ["/"]
        op.target = _join(rng.choice(dirs), "n%d" % rng.randrange(10000))


def _m_symlink_target(op, rng, tree):
    r = rng.random()
    nodes = [p for p in tree if p != "/"]
    if r < 0.35 and nodes:
        op.target = rng.choice(nodes)                     # chain to real node
    elif r < 0.5:
        op.target = op.path.rsplit("/", 1)[0] or "/"      # own parent: cycle bait
    elif r < 0.65:
        op.target = "/"
    else:
        op.target = f"/dangling{rng.randrange(10000)}"    # dangling


ARG_MUTATORS = {
    "chmod": _m_chmod,
    "mkdir": _m_mkdir,
    "chown": _m_chown,
    "truncate": _m_len,
    "creat": _m_len,
    "write": _m_write,
    "utimensat": _m_time,
    "rename": _m_dst,
    "link": _m_dst,
    "symlink": _m_symlink_target,
    # unlink/rmdir take only a path: their mutation is the shared path pass.
}


def write_extent(op) -> tuple[int, int, int]:
    """(bs, seek, count) for the dd invocation backing a `write` op.

    Single source of truth: ops._shell renders it and model.op_write predicts
    the resulting file size from it, so the harness and the model cannot drift.
    """
    length = max(0, int(op.length))
    offset = max(0, int(op.offset or 0))
    if length < DD_BYTE_THRESHOLD:
        return 1, offset, length
    return 512, offset // 512, max(1, length // 512)


def write_extent_size(op) -> int:
    """Highest byte offset the dd invocation can touch."""
    bs, seek, count = write_extent(op)
    return (seek + count) * bs



@dataclass
class Op:
    verb: str
    role: int                 # executing uid: 0 or 1000
    path: str
    target: str = ""          # rename dst / link src / symlink target
    mode: int = 0o644
    uid_target: int = 0
    length: int = 0
    offset: int | None = None
    value: str = ""
    idx: int = 0

    def key(self):
        return (self.verb, self.role, self.path, self.target, self.mode,
                self.uid_target, self.length, self.offset or 0, self.value)

    def copy(self) -> "Op":
        """Independent clone.

        The duplicate and splice operators used to insert the *same* object,
        so the two slots shared state: one arg-nudge pass rewrote both, and
        render() overwrote idx on whichever came last. Copy on insert.
        """
        return Op(self.verb, self.role, self.path, self.target, self.mode,
                  self.uid_target, self.length, self.offset, self.value,
                  self.idx)


def _shell(op: Op, g: str) -> str:
    p = (g.rstrip("/") + "/" + op.path.lstrip("/")).rstrip("/") or "/"
    t = (g.rstrip("/") + "/" + op.target.lstrip("/")).rstrip("/") if op.target else ""
    if op.verb == "write":
        bs, seek, count = write_extent(op)
        c = (f"{BB} dd if=/dev/zero of={p} bs={bs} conv=notrunc "
             f"seek={seek} count={count} 2>/dev/null")
    else:
        c = {
            "mkdir":     f"{BB} mkdir -m {op.mode:04o} {p}",
            "creat":     f"{BB} touch {p}",
            "truncate":  f"{BB} truncate -c -s {op.length} {p}",
            "chmod":     f"{BB} chmod {op.mode:04o} {p}",
            "chown":     f"{BB} chown {op.uid_target} {p}",
            "unlink":    f"{BB} rm {p}",
            "rmdir":     f"{BB} rmdir {p}",
            "rename":    f"{BB} mv {p} {t}",
            "link":      f"{BB} ln {p} {t}",
            "symlink":   f"{BB} ln -s {t} {p}",
            "utimensat": f"{BB} touch -c -d @{op.length} {p}",
            "setxattr":  f"{XT} set {p} user.k {op.value}",
        }.get(op.verb)
    if c is None:
        return ":"
    # busybox asks for confirmation ("rm: remove ...?", "mv: overwrite ...?")
    # when the target is not writable by the euid and stdin is a tty -- and
    # init's console is one. Nothing ever answers, so the round stalls at the
    # prompt until the QEMU timeout and is reported as a kernel hang. `rm -f`
    # would not do: it also swallows ENOENT into rc=0 and fakes an L2
    # divergence for every unlink of a missing path. Pointing stdin at
    # /dev/null keeps exit-code semantics byte-identical and only removes the
    # interaction.
    c += " < /dev/null"
    if op.role != 0:
        return f"{DROP} {op.role}:{op.role} {c}"
    return c


class Sequencer:
    """Generates role-tagged op sequences from a live symbolic tree."""

    def __init__(self, rng: random.Random, n_ops: int = 14,
                 base_tree: dict | None = None):
        self.rng = rng
        self.n_ops = n_ops
        self.ops: list[Op] = []
        self.tree: dict[str, dict] = dict(base_tree) if base_tree else {
            "/": {"type": "dir", "uid": 0, "mode": 0o755, "size": 0,
                  "nlink": 2, "target": None}}

    # -- tree helpers ------------------------------------------------------
    def _touch_tree(self, p, typ, op):
        # Guest truth, probed: mkdir -m applies its mode verbatim (no umask,
        # no forced x bits), touch lands on 0666 & ~umask = 0644.
        mode = (op.mode if typ == "dir"
                else 0o644 if typ == "file"
                else 0o777)
        self.tree[p] = {"type": typ, "uid": op.uid_target if op.verb == "chown"
                        else op.role, "mode": mode, "size": op.length,
                        "nlink": 1, "target": op.target if op.verb == "symlink" else None}

    def _files(self):
        return [p for p, n in self.tree.items() if n["type"] == "file"]

    def _dirs(self):
        return [p for p, n in self.tree.items() if n["type"] == "dir"]

    def _sticky_dirs(self):
        return [p for p, n in self.tree.items()
                if n["type"] == "dir" and n["mode"] & 0o1000]

    # -- generation --------------------------------------------------------
    def generate(self, poc: str | None = None) -> None:
        rng, t = self.rng, self.tree
        g = "/mnt/"
        for dn in ("d1", "d2"):
            self.ops.append(Op("mkdir", 0, f"/{dn}", mode=0o777))
            t[f"/{dn}"] = {"type": "dir", "uid": 0, "mode": 0o777,
                           "size": 0, "nlink": 2, "target": None}
        for fn in ("f1", "f2"):
            self.ops.append(Op("creat", 0, f"/{fn}"))
            t[f"/{fn}"] = {"type": "file", "uid": 0, "mode": 0o644,
                           "size": 0, "nlink": 1, "target": None}
        # sticky dir owned by root: the audited-bug family's favourite stage
        if poc == "sticky" or rng.random() < 0.8:
            self.ops.append(Op("mkdir", 0, "/st", mode=0o1777))
            t["/st"] = {"type": "dir", "uid": 0, "mode": 0o1777,
                        "size": 0, "nlink": 2, "target": None}
            self.ops.append(Op("creat", 0, "/st/rf"))
            t["/st/rf"] = {"type": "file", "uid": 0, "mode": 0o644,
                           "size": 0, "nlink": 1, "target": None}

        for _ in range(self.n_ops):
            role = rng.choice([0, 1000])
            verb = rng.choice(VERBS)
            op = self._gen_one(role, verb, rng)
            self.ops.append(op)
            if op._newtype in ("file", "dir", "symlink"):
                self._touch_tree(op.path, op._newtype, op)

    def _gen_one(self, role: int, verb: str, rng) -> Op:
        t = self.tree
        files, dirs = self._files(), self._dirs()
        subdirs = [d for d in dirs if d != "/"]
        name = "n%d" % rng.randrange(10000)
        base_dir = rng.choice(subdirs) if subdirs else "/"
        new_p = (base_dir.rstrip("/") + "/" + name)
        if rng.random() < 0.15:  # name-length dimension
            ln = rng.choice(NAME_LENS)
            name = ("x" * (ln or 1))[:ln]
            new_p = (base_dir.rstrip("/") + "/" + name)

        # Target existing nodes for operations that mutate/remove existing objects
        if verb in ("write", "truncate", "chmod", "chown", "unlink", "utimensat") and files and rng.random() < 0.85:
            p = rng.choice(files)
        elif verb == "rmdir" and subdirs and rng.random() < 0.85:
            p = rng.choice(subdirs)
        elif verb in ("rename", "link") and files and rng.random() < 0.85:
            p = rng.choice(files)
        else:
            p = new_p

        op = Op(verb, role, p)
        op._newtype = None
        if verb == "mkdir":
            op._newtype, op.mode = "dir", rng.choice([0o755, 0o777, 0o1777])
        elif verb == "creat":
            op._newtype = "file"
            op.length = rng.choice(BOUNDARY) if rng.random() < 0.5 else 512
            op.offset = 0
        elif verb == "write":
            op.length = rng.choice(BOUNDARY) if rng.random() < 0.5 else 512
            op.offset = rng.choice([0, 512, 4096, 8192]) if rng.random() < 0.4 else 0
        elif verb == "truncate":
            op.length = rng.choice(BOUNDARY)
        elif verb == "chmod":
            op.mode = rng.choice(MODES)
        elif verb == "chown":
            op.uid_target = rng.choice(UIDS)
        elif verb == "rename":
            op.target = new_p
        elif verb == "link":
            op.target = new_p
        elif verb == "symlink":
            op.target = rng.choice(files + dirs) if (files or dirs) else "/f1"
            op._newtype = "symlink"
        elif verb == "utimensat":
            op.length = rng.randrange(0, 2 ** 31)
        elif verb == "setxattr":
            op.value = "v%d" % rng.randrange(1000)
        return op

    # -- mutation ----------------------------------------------------------
    def _mut_path(self, op, rng):
        """Path mutation, shared by every verb: retarget / deepen / shallow /
        long-name sibling. The path is the one argument all these syscalls
        share, and it is where tree-shaped state (depth, name length, which
        inode) actually lives."""
        if op.verb == "rmdir":
            kind = ("dir",)
        elif op.verb in ("write", "truncate", "chmod", "chown",
                         "unlink", "utimensat", "rename", "link"):
            kind = ("file", "symlink")
        else:
            kind = ("file", "dir", "symlink")
        nodes = [p for p, n in self.tree.items()
                 if n.get("type") in kind and p not in ("/", op.path)]
        r = rng.random()
        if r < 0.35 and nodes:
            op.path = rng.choice(nodes)
        elif r < 0.55:
            op.path = _join(op.path, "n%04d" % rng.randrange(10000))
        elif r < 0.70 and op.path.count("/") > 1:
            op.path = op.path.rsplit("/", 1)[0] or "/"
        elif r < 0.85:
            base = op.path.rsplit("/", 1)[0] or "/"
            ln = rng.choice(NAME_LENS)
            op.path = _join(base, "x" * (ln or 1))

    def mutate(self, rng, donor: "Sequencer | None" = None) -> None:
        """Sequence-level operators: delete/duplicate/swap/splice."""
        ops = self.ops
        if not ops:
            return
        r = rng.random()
        if r < 0.2 and len(ops) > 2:
            del ops[rng.randrange(len(ops))]
        elif r < 0.4:
            ops.insert(rng.randrange(len(ops) + 1),
                       ops[rng.randrange(len(ops))].copy())
        elif r < 0.6 and len(ops) > 2:
            i = rng.randrange(len(ops) - 1)
            ops[i], ops[i + 1] = ops[i + 1], ops[i]
        elif r < 0.8 and donor and donor.ops:
            for _ in range(rng.randint(1, 3)):
                ops.insert(rng.randrange(len(ops) + 1),
                           donor.ops[rng.randrange(len(donor.ops))].copy())
        # Argument pass, dispatched per syscall. The old single (length, mode)
        # nudge was field-generic: it could never touch chown's uid_target,
        # rename's target or write's offset, so those parameters only ever
        # changed by accident of fresh generation, never by mutation.
        for op in ops:
            if rng.random() < 0.30:
                self._mut_path(op, rng)
            # role is a parameter of every syscall here -- the executing uid.
            # Flipping it re-asks the same permission question against the
            # same tree state, which is the entire chmod/chown/sticky bug
            # family; leaving it fixed meant an inherited op was stuck with
            # the uid it was generated with.
            if rng.random() < 0.20:
                op.role = 1000 if op.role == 0 else 0
            fn = ARG_MUTATORS.get(op.verb)
            if fn and rng.random() < 0.35:
                fn(op, rng, self.tree)

    def rebuild_tree(self, ops=None, base_tree: dict | None = None) -> None:
        """Reconstruct the symbolic tree by replaying the op list.

        Each round builds a fresh Sequencer, so without this every generated op
        is placed against a tree holding only '/' -- which silently disables
        the 85% "target an existing node" heuristics in _gen_one and pins new
        names to the root directory.

        Replaying rather than re-touching matters: unlink/rmdir withdraw
        nodes and rename relocates subtrees, none of which a
        mkdir/creat/symlink-only rebuild can represent.

        base_tree carries the state the *image* already holds, which the
        op list on its own cannot describe.
        """
        from . import model          # lazy import avoids circular import
        ops = self.ops if ops is None else ops
        # Default to the tree this Sequencer already holds, which is the
        # image's starting state. Defaulting to an empty root instead silently
        # discards it, and the model then disagrees with the kernel about
        # every path the image already contains.
        base_src = self.tree if base_tree is None else base_tree
        base = model.Tree()
        if base_src:
            base.nodes = dict(base_src)
        final = model.replay(ops, base=base).final_tree
        self.tree = {
            p: {"type": n["type"], "uid": n["uid"], "mode": n["mode"],
                "size": n["size"], "nlink": n.get("nlink", 1),
                "target": n.get("target")}
            for p, n in final.items()
        }



    # -- render ------------------------------------------------------------
    def render(self) -> str:
        out = ["#!/bin/busybox sh", "umask 022"]
        for i, op in enumerate(self.ops):
            op.idx = i
            out.append(f'echo "[OP{i}]{op.verb} {op.path}"')
            out.append(_shell(op, "/mnt/"))
            out.append(f'echo "[RC{i}]=$?"')
        return "\n".join(out) + "\n"
