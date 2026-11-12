"""The pre-*at spellings: open, creat, mkdir, rmdir, unlink, rename, link,
symlink, readlink, mknod, and dup/dup2/dup3.

Each namespace call is its *at counterpart with `AT_FDCWD` baked into every
dirfd slot and, where the bare call has no flags word, a literal one. The
argument list is rebuilt slot by slot rather than by dropping the dirfds:
`openat` expects `[dirfd, path, flags, mode]`, so a dropped dirfd shifts every
later slot by one -- the model then reads the path as a descriptor and answers
EBADF for a call the kernel answered normally.

No handler here predicts anything new: each delegates to the *at handler, so
one semantics keeps one implementation, and a mutation that reaches `open()`
reaches the same model code as `openat()`.
"""
from ...program import Syscall
from ..errors import AT_FDCWD, AT_REMOVEDIR, E_BADF, E_INVAL, E_OK
from ..image import Arg_lit


def _pre_at(sc, slots):
    """Rebuild `sc`'s arguments for its *at counterpart.

    `slots` is the new argument list: ("arg", i) keeps argument i of the
    original call (the same Arg object, so variables and buffers survive),
    ("lit", v) inserts a constant -- AT_FDCWD in every dirfd slot.
    """
    return Syscall(
        sc.nr, sc.name,
        [sc.args[v] if kind == "arg" else Arg_lit(v) for kind, v in slots],
        ret_index=sc.ret_index, meta=sc.meta)


class _LegacyOps:
    """SysReplay methods: the pre-*at spellings and descriptor duplication."""

    def sc_open(self, sc):
        return self.sc_openat(_pre_at(sc, [
            ("lit", AT_FDCWD), ("arg", 0), ("arg", 1), ("arg", 2)]))

    def sc_creat(self, sc):
        # creat(path, mode) == open(path, O_WRONLY|O_CREAT|O_TRUNC, mode).
        return self.sc_openat(_pre_at(sc, [
            ("lit", AT_FDCWD), ("arg", 0),
            ("lit", 0o1 | 0o100 | 0o1000), ("arg", 1)]))

    def sc_mkdir(self, sc):
        return self.sc_mkdirat(_pre_at(sc, [
            ("lit", AT_FDCWD), ("arg", 0), ("arg", 1)]))

    def sc_rmdir(self, sc):
        return self.sc_unlinkat(_pre_at(sc, [
            ("lit", AT_FDCWD), ("arg", 0), ("lit", AT_REMOVEDIR)]))

    def sc_unlink(self, sc):
        return self.sc_unlinkat(_pre_at(sc, [
            ("lit", AT_FDCWD), ("arg", 0), ("lit", 0)]))

    def sc_rename(self, sc):
        return self.sc_renameat2(_pre_at(sc, [
            ("lit", AT_FDCWD), ("arg", 0), ("lit", AT_FDCWD),
            ("arg", 1), ("lit", 0)]))

    def sc_link(self, sc):
        return self.sc_linkat(_pre_at(sc, [
            ("lit", AT_FDCWD), ("arg", 0), ("lit", AT_FDCWD),
            ("arg", 1), ("lit", 0)]))

    def sc_symlink(self, sc):
        # symlink(target, newpath): the target slot comes first, as in
        # symlinkat, so it is kept and AT_FDCWD goes into the middle slot.
        return self.sc_symlinkat(_pre_at(sc, [
            ("arg", 0), ("lit", AT_FDCWD), ("arg", 1)]))

    def sc_readlink(self, sc):
        return self.sc_readlinkat(_pre_at(sc, [
            ("lit", AT_FDCWD), ("arg", 0), ("arg", 1), ("arg", 2)]))

    def sc_mknod(self, sc):
        return self.sc_mknodat(_pre_at(sc, [
            ("lit", AT_FDCWD), ("arg", 0), ("arg", 1), ("arg", 2)]))

    def sc_dup(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        self._alloc_fd(sc.ret_index if sc.ret_index >= 0 else None, fd)
        return E_OK

    def sc_dup2(self, sc):
        return self._dup_to(sc, self._int(self._a(sc, 1)))

    def sc_dup3(self, sc):
        flags = self._int(self._a(sc, 2))
        if flags & ~0o2000000:                  # only O_CLOEXEC is valid
            return E_INVAL
        target = self._int(self._a(sc, 1))
        old = self._arg(self._a(sc, 0), fd=True)
        # dup3 requires a different target number, unlike dup2.
        if old[0] == "fd" and old[1].num == target:
            return E_INVAL
        return self._dup_to(sc, target)

    def _dup_to(self, sc, target):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        if target < 0:
            return E_BADF
        self._alloc_fd(sc.ret_index if sc.ret_index >= 0 else None, fd,
                       num=target)
        return E_OK
