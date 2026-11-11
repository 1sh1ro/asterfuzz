"""sync and syncfs."""

from ..errors import E_BADF, E_OK


class _SyncOps:
    """SysReplay methods: sync."""

    def sc_sync(self, sc):
        # Hydra's sync(): every in-memory inode reaches disk.
        self.crash.sync_all(self.t)
        return E_OK
    def sc_syncfs(self, sc):
        k, _ = self._arg(self._a(sc, 0))
        if k not in ("fd", "lit"):
            return E_BADF
        # syncfs(fd): validate the fd, then behave exactly like sync().
        self.crash.sync_all(self.t)
        return E_OK

