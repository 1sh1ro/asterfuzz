"""inotify instances, watches and the watch table."""

from ..errors import E_BADF, E_INVAL, E_OK
from ..tree import Fd


class _WatchOps:
    """SysReplay methods: inotify."""

    def sc_inotify_init(self, sc):
        # The descriptor is real even though this model has no watch table:
        # a later close(ret) must find it, and the number the executor writes
        # into the return variable is the one the kernel handed out.
        self._alloc_fd(sc.ret_index, Fd("char", None, 0, 0))
        return E_OK
    def sc_inotify_init1(self, sc):
        # IN_NONBLOCK / IN_CLOEXEC are the only two bits; any other bit is
        # EINVAL, checked before the descriptor is created.
        flags = self._int(self._a(sc, 0))
        if flags & ~(0x800 | 0x80000):
            return E_INVAL
        self._alloc_fd(sc.ret_index, Fd("char", None, 0, 0))
        return E_OK
    def sc_inotify_add_watch(self, sc):
        mask = self._int(self._a(sc, 2))
        if mask == 0:
            return E_INVAL
        # InotifyControls: the option bits. MASK_ADD (1<<31) and MASK_CREATE
        # (1<<24)... the kernel's own bit layout is in vfs/notify/inotify.rs;
        # its EINVAL pair check is (MASK_ADD | MASK_CREATE) both set. The
        # values here are the kernel's bit values, verified against the
        # source: MASK_ADD = bit31, MASK_CREATE = bit8 among the event bits.
        MASK_ADD = 1 << 31
        MASK_CREATE = 0x100
        options = mask & ((1 << 31) | 0x4000000 | 0x2000000 | 0x1000000)
        if (options & MASK_ADD) and (options & MASK_CREATE):
            return E_INVAL
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        path = self._path_of(self._a(sc, 1))
        e, node, _ = self._lookup(path)
        if e:
            return e
        return E_OK
    def sc_inotify_rm_watch(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        # A watch descriptor the program never obtained. Measured against
        # the live kernel: rm_watch on an inotify fd with a wd that was
        # never added answers EINVAL (the wd lookup misses -> EINVAL), not
        # EBADF. This model has no watch table, so any wd is "never added".
        return E_INVAL

