"""The test case: a variable table plus a list of syscalls.

Port of Hydra's `src/combined/Program.{hpp,cpp}`. A test case is not a byte
blob; it is a parsed program, and that is the whole point. A byte blob cannot
say "this argument is a descriptor returned by the syscall three steps ago",
and without that the fuzzer cannot build the multi-step sequences where
filesystem bugs actually live (link then unlink, create then fchown the
handle, write then truncate then read).

    Program
      variables   [Variable]     named storage: ints, path strings, buffers
      syscalls    [Syscall]      nr + args + where the return value lands
      file_objects[FileObject]   what the initial image contains
      active_file_fds / active_dir_fds   descriptors the generator believes
                                        are live, as (var index, path) pairs

An argument is a union: either a literal, or an index into `variables`. That
is what makes sequencing possible -- `openat` writes its return value into a
variable and the next `write` refers to that variable as its fd.

The generator's belief about which descriptors are live lives here, in
`active_*_fds`, and is maintained by `Program.track()`. The oracle's belief
lives in the model, which replays the same program independently. They are
deliberately separate: a generator that "knows" the answer cannot report a
divergence, and every confirmed bug in this run came from the two
disagreeing.
"""

import struct

from . import syscalls as S

# Variable types, matching Hydra's `#define`s in Program.hpp.
LONG, STRING, PUCHAR, PVOID = 0x01, 0x02, 0x03, 0x04

# Descriptor kinds. Hydra tags these so `read` never gets handed a directory
# descriptor and `getdents64` never gets a file.
FD_NONE, FD_FILE, FD_DIR, FD_SYMLINK, FD_FIFO = 0, 1, 2, 3, 4

FO_FILE, FO_DIR, FO_SYMLINK, FO_FIFO = 0, 1, 2, 3

_TYPE_SIZE = {LONG: 8, STRING: 0, PUCHAR: 0, PVOID: 8}


class Arg:
    """A syscall argument: a literal, or a reference to a variable."""

    __slots__ = ("value", "index", "is_variable")

    def __init__(self, value=0, index=0, is_variable=0):
        self.value = value
        self.index = index
        self.is_variable = is_variable

    @staticmethod
    def lit(v):
        """A literal syscall argument, normalised to a 64-bit word.

        The wire format carries it as a raw u64 and the guest reads it as a
        register value, so a literal is only meaningful modulo 2**64. Left
        unmasked it can exceed that -- havoc adds, shifts and multiplies
        without bound -- and the serializer then refuses to pack it, which
        surfaces as `struct.error: argument out of range` from a run that
        looks like it is merely misconfigured.
        """
        return Arg(value=int(v) & 0xFFFFFFFFFFFFFFFF, is_variable=0)

    @staticmethod
    def var(i):
        return Arg(index=int(i), is_variable=1)

    def clone(self):
        return Arg(self.value, self.index, self.is_variable)

    def __repr__(self):
        if self.is_variable:
            return f"v{self.index}"
        # Signed, because a test case is read as a C call and 18446744073709
        # 551615 is not what anyone meant by -1.
        return str(self.value - (1 << 64) if self.value >= (1 << 63)
                   else self.value)


class Variable:
    __slots__ = ("name", "type", "size", "value", "kind")

    def __init__(self, name, vtype=LONG, size=0, value=b"", kind=FD_NONE):
        self.name = name
        self.type = vtype
        self.size = size or _TYPE_SIZE.get(vtype, 8)
        self.value = value
        self.kind = kind

    def clone(self):
        return Variable(self.name, self.type, self.size, self.value, self.kind)

    def as_str(self):
        if self.type == STRING:
            return self.value.split(b"\0", 1)[0].decode("utf-8", "replace")
        return None

    def as_int(self):
        if self.type == LONG:
            return int.from_bytes(self.value, "little") if self.value else 0
        return 0


class Syscall:
    __slots__ = ("nr", "name", "args", "ret_index", "meta")

    def __init__(self, nr, name, args, ret_index=-1, meta=None):
        self.nr = nr
        self.name = name
        self.args = list(args)
        self.ret_index = ret_index
        # Free-form annotations the generator wants to carry through mutation
        # (which path an fd refers to, say). Never serialized.
        self.meta = meta or {}

    def clone(self):
        return Syscall(self.nr, self.name, [a.clone() for a in self.args],
                       self.ret_index, dict(self.meta))

    def literal(self, i):
        return None if self.args[i].is_variable else self.args[i].value

    def __repr__(self):
        inner = ", ".join(f"{k}={v}" for k, v in zip(_argnames(self.name), self.args))
        return f"{self.name}({inner})"


_ARG_NAMES = {}


def _argnames(name):
    if not _ARG_NAMES:
        for n, spec in S.SYSCALLS.items():
            _ARG_NAMES[n] = [a.name for a in spec.args]
    return _ARG_NAMES.get(name, [f"a{i}" for i in range(8)])


class FileObject:
    """One entry of the image the program starts from.

    `origin` is "image" for objects the disk already had and "derived" for
    ones an operation in the sequence is believed to have created. The
    distinction survives regeneration: rebuilding the generator's belief from
    a deserialized program must not forget what was already on the disk.

    `path_var` is the index of the STRING variable that names this object, or
    -1. It lives on the object rather than in a side table keyed by id():
    every round clones the Program, and a clone's file objects are new objects
    at new addresses, so an id()-keyed table goes stale immediately -- every
    lookup misses until a fresh allocation lands on a retired address, at which
    point one object reads another's mapping and the serializer packs a heap
    address into a u32 field.
    """

    __slots__ = ("rel_path", "type", "xattrs", "origin", "path_var")

    def __init__(self, rel_path, ftype=FO_FILE, xattrs=None, origin="image",
                 path_var=-1):
        self.rel_path = rel_path
        self.type = ftype
        self.xattrs = list(xattrs or [])
        self.origin = origin
        self.path_var = path_var

    def clone(self):
        return FileObject(self.rel_path, self.type, list(self.xattrs),
                          self.origin, self.path_var)

    def __repr__(self):
        return f"<{['file', 'dir', 'symlink', 'fifo'][self.type]} {self.rel_path}>"


# Wire format. Hydra's, with one addition: a per-syscall argument count, so a
# reader need not carry a parallel table of arities. Little-endian throughout.
#
#   u32 n_vars
#     per var:  u8 name_len, name, u8 type, u32 size, u8 has_value, value
#   u32 n_syscalls
#     per sc:   i32 nr, u8 n_args, u8 argc * (u8 is_var, i64 payload), i64 ret
#   u32 n_fileobjs
#     per fo:   u32 path_var, u8 type, u8 n_xattr,
#               per xattr: u8 name_len, name, u8 val_len, value
#
# The executor skips the file-object section (Hydra passes `for_execution`
# for exactly this reason): the image itself carries that information, and it
# is only needed by the model on the host.
MAGIC = b"AFS1"


def serialize(prog: "Program") -> bytes:
    out = [MAGIC, struct.pack("<I", len(prog.variables))]
    for v in prog.variables:
        nm = v.name.encode()
        val = v.value or b""
        # The guest reads exactly `size` bytes when the has-value byte is set,
        # so the payload must BE `size` bytes. A short payload shifted every
        # later field (the reader then parses var bytes as the syscall count
        # and the call table as garbage -- the program arrived as n=0), and a
        # long one overran into the next variable's header. Pad with zeros or
        # truncate here, once, instead of asking every producer to remember.
        if len(val) < v.size:
            val = val + b"\0" * (v.size - len(val))
        elif len(val) > v.size:
            val = val[:v.size]
        out.append(struct.pack("<B", len(nm)) + nm)
        out.append(struct.pack("<B", v.type) + struct.pack("<I", v.size))
        out.append(struct.pack("<B", 1 if val else 0) + val)
    out.append(struct.pack("<I", len(prog.syscalls)))
    for sc in prog.syscalls:
        out.append(struct.pack("<iB", sc.nr, len(sc.args)))
        for a in sc.args:
            # Q, not q: the payload is a raw 64-bit word and the guest reads
            # it as int64_t. A signed pack rejects everything in [2**63,
            # 2**64), which is exactly where a masked literal lands, so a
            # perfectly legal -1 arrives here as 2**64-1 and cannot be packed.
            out.append(struct.pack("<BQ", a.is_variable,
                                   a.index if a.is_variable else a.value))
        out.append(struct.pack("<q", sc.ret_index))
    out.append(struct.pack("<I", len(prog.file_objects)))
    for fo in prog.file_objects:
        out.append(struct.pack("<IBB", fo.path_var & 0xFFFFFFFF, fo.type,
                               len(fo.xattrs)))
        for nm, val in fo.xattrs:
            n, vl = nm.encode(), val
            out.append(struct.pack("<B", len(n)) + n)
            out.append(struct.pack("<B", len(vl)) + vl)
    return b"".join(out)


def deserialize(blob: bytes, for_execution=False) -> "Program":
    prog = Program(buffers=False)
    p = 0
    if blob[:4] != MAGIC:
        raise ValueError("not an asterfuzz program")
    p = 4
    (n,) = struct.unpack_from("<I", blob, p); p += 4
    for _ in range(n):
        (ln,) = struct.unpack_from("<B", blob, p); p += 1
        name = blob[p:p + ln].decode(); p += ln
        vt, size = struct.unpack_from("<BI", blob, p); p += 5
        (hv,) = struct.unpack_from("<B", blob, p); p += 1
        val = blob[p:p + size] if hv else b""; p += size if hv else 0
        prog.variables.append(Variable(name, vt, size, val))
    (n,) = struct.unpack_from("<I", blob, p); p += 4
    for _ in range(n):
        nr, na = struct.unpack_from("<iB", blob, p); p += 5
        args = []
        for _ in range(na):
            isv, payload = struct.unpack_from("<BQ", blob, p); p += 9
            args.append(Arg(index=payload, is_variable=isv) if isv
                        else Arg(value=payload))
        (ri,) = struct.unpack_from("<q", blob, p); p += 8
        prog.syscalls.append(Syscall(nr, NR2NAME.get(nr, f"syscall{nr}"),
                                     args, ri))
    (n,) = struct.unpack_from("<I", blob, p); p += 4
    if not for_execution:
        for _ in range(n):
            pv, ft, nx = struct.unpack_from("<IBB", blob, p); p += 6
            xattrs = []
            for _ in range(nx):
                (ln,) = struct.unpack_from("<B", blob, p); p += 1
                nm = blob[p:p + ln].decode(); p += ln
                (vl,) = struct.unpack_from("<B", blob, p); p += 1
                xattrs.append((nm, blob[p:p + vl])); p += vl
            fo = FileObject("", ft, xattrs, path_var=pv)
            prog.file_objects.append(fo)
            if 0 <= pv < len(prog.variables):
                fo.rel_path = prog.variables[pv].as_str() or ""
                prog.var_paths[pv] = fo.rel_path
    prog._vcnt = len(prog.variables)
    # `var_paths` is generator-side bookkeeping, not wire data, but it is
    # recoverable: every entry is a STRING variable whose value is the path.
    # Repopulating it here is what lets a deserialized program be printed and
    # mutated with the same annotations a freshly generated one gets.
    for i, v in enumerate(prog.variables):
        if v.type == STRING:
            s = v.as_str()
            if s is not None and i not in prog.var_paths:
                prog.var_paths[i] = s
    return prog


# Number -> name, for displaying a deserialized program. Restricted to the
# registered syscalls: NR also lists aliases and neighbours, and a flat
# reverse map would silently attach whichever of them happens to be inserted
# last, so a deserialized `faccessat` could print as `faccessat2`.
NR2NAME = {}
for _spec in S.SYSCALLS.values():
    NR2NAME.setdefault(_spec.nr, _spec.name)


class Program:
    def __init__(self, buffers=True):
        self.variables: list[Variable] = []
        self.syscalls: list[Syscall] = []
        self.file_objects: list[FileObject] = []
        # var index -> the path it holds, and the inverse on the objects
        # themselves (FileObject.path_var). Neither is keyed by id(), so both
        # survive Program.clone().
        self.var_paths: dict[int, str] = {}      # var index -> the path it holds
        self.active_fds: list[tuple[int, str, int]] = []   # (var, path, kind)
        self.uid = 0
        self._vcnt = 0
        # Two scratch buffers, pre-allocated as variables 0 and 1 exactly as
        # Hydra does, so a `write` needs no allocation at generation time.
        # A deserialized program already carries them in the variable table,
        # so it is built with buffers=False and points at indices 0 and 1.
        if buffers:
            self.src8192 = self.new_var("src", PUCHAR, S.PAGE * 2)
            self.dest8192 = self.new_var("dest", PUCHAR, S.PAGE * 2)
        else:
            self.src8192, self.dest8192 = 0, 1

    # --- variables ---
    def new_var(self, name=None, vtype=LONG, size=0, value=b"", kind=FD_NONE):
        v = Variable(name or f"v{self._vcnt}", vtype, size, value, kind)
        self.variables.append(v)
        self._vcnt += 1
        return len(self.variables) - 1

    def new_str(self, path):
        return self.new_var(None, STRING, len(path) + 1,
                            path.encode() + b"\0")

    def new_path_str(self, path):
        """A STRING variable holding `path`, registered so `show()` can
        annotate arguments that name it and `track()` can reason about them.
        Every path in a program should be created through here; a path
        variable nobody has heard of is a name the generator cannot reuse."""
        idx = self.new_str(path)
        self.var_paths[idx] = path
        return idx

    def new_long(self, value):
        return self.new_var(None, LONG, 8,
                            int(value & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little"))

    def new_path_var(self, fo):
        """A STRING variable bound to a file object, and remembered as such."""
        idx = self.new_str(fo.rel_path)
        fo.path_var = idx
        self.var_paths[idx] = fo.rel_path
        return idx

    def new_buf(self):
        return self.new_var(None, PUCHAR, S.PAGE * 2, b"")

    # --- descriptors ---
    def fds(self, kind):
        return [f for f in self.active_fds if f[2] == kind]

    def files(self):
        return self.fds(FD_FILE)

    def dirs(self):
        return self.fds(FD_DIR)

    def any_fds(self):
        return list(self.active_fds)

    def close_fd(self, var_index):
        self.active_fds = [f for f in self.active_fds if f[0] != var_index]

    def path_of_var(self, index):
        """The path a variable holds, or None.

        The variable's own bytes are authoritative; `var_paths` is only a
        cache consulted for variables that are not STRINGs. The ordering
        matters: a rename moves a file object to a new name without rewriting
        the string variable the old name travelled in, so a cache that
        answered first would report the old argument as the new path and the
        rest of the generator would build on a name the kernel never sees.
        """
        if 0 <= index < len(self.variables):
            v = self.variables[index]
            if v.type == STRING:
                s = v.as_str()
                if s is not None:
                    return s
        return self.var_paths.get(index)

    # --- file objects ---
    def add_file_object(self, rel_path, ftype, xattrs=None, origin="image"):
        fo = FileObject(rel_path, ftype, xattrs, origin)
        self.file_objects.append(fo)
        self.new_path_var(fo)
        return fo

    def objects_of(self, ftype):
        return [fo for fo in self.file_objects if fo.type == ftype]

    # --- program text ---
    def show(self, header=True):
        """Hydra's `Program::show()`: the reproducer as a C program.

        This is also the run's own log format. A test case that cannot
        be printed as a list of `syscall(args)` is not inspectable, and an
        un-inspectable fuzzer is how a week gets spent guessing.
        """
        lines = []
        if header:
            n_img = sum(1 for f in self.file_objects if f.origin == "image")
            lines.append(f"/* {len(self.syscalls)} syscalls, "
                         f"{len(self.variables)} vars, "
                         f"{n_img} image objects, "
                         f"{len(self.file_objects) - n_img} derived */")
            for fo in self.file_objects:
                kind = ["file", "dir", "symlink", "fifo"][fo.type]
                # Origin matters when reading a reproducer: "image" is what
                # the disk held going in, "derived" is what an earlier
                # syscall in this same program is believed to have created.
                # Printing both the same way makes a program look like it
                # starts from a tree it does not.
                tag = "image  " if fo.origin == "image" else "derived"
                lines.append(f"/* {tag}: {kind:8s} {fo.rel_path} */")
        for i, sc in enumerate(self.syscalls):
            names = _argnames(sc.name)
            parts = []
            for j, a in enumerate(sc.args):
                nm = names[j] if j < len(names) else f"a{j}"
                if a.is_variable:
                    v = self.variables[a.index]
                    hint = self.path_of_var(a.index)
                    tag = f" /* {hint} */" if hint else ""
                    parts.append(f"{nm}=v{a.index}:{v.name}{tag}")
                else:
                    parts.append(f"{nm}={_fmt(a.value)}")
            rhs = "" if sc.ret_index < 0 else f" -> v{sc.ret_index}"
            lines.append(f"  [{i:3d}] {sc.name}({', '.join(parts)}){rhs}")
        return "\n".join(lines)

    def clone(self):
        p = Program()
        p.variables = [v.clone() for v in self.variables]
        p.syscalls = [s.clone() for s in self.syscalls]
        p.file_objects = [f.clone() for f in self.file_objects]
        p.var_paths = dict(self.var_paths)
        p.active_fds = list(self.active_fds)
        p.uid = self.uid
        p._vcnt = self._vcnt
        p.src8192, p.dest8192 = self.src8192, self.dest8192
        return p

    def __repr__(self):
        return f"<Program {len(self.syscalls)} syscalls>"


def _fmt(v):
    if isinstance(v, int):
        # A literal is stored as a raw 64-bit word, so a negative argument
        # arrives here as its two's complement. Decode first: without this
        # every AT_FDCWD prints as 0xffffffffffffff9c, and the one value a
        # reader most needs to recognise is the one they cannot.
        if v >= (1 << 63):
            v -= 1 << 64
        if 0 <= v < 128:
            return str(v)
        if v in (-100,):
            return str(v)
        if v > 0xFFFF:
            return f"0x{v:x}"
        return str(v)
    return str(v)
