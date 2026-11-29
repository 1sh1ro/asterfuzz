"""move_mount and listmount."""

from ..errors import E_INVAL, E_OK


class _MountOps:
    """SysReplay methods: mounts."""

    def sc_move_mount(self, sc):
        # move_mount.rs validates flags before paths.
        flags = self._int(self._a(sc, 4))
        if flags & ~0xF:
            return E_INVAL
        return E_OK
    def sc_listmount(self, sc):
        # listmount.rs: flags mask, then nr limit, then the buffer.
        flags = self._int(self._a(sc, 3))
        if flags & ~0x1:                # LISTMOUNT_REVERSE only
            return E_INVAL
        count = self._int(self._a(sc, 2))
        if count > 0x1000000:           # LISTMOUNT_NR_LIMIT-ish upper bound
            return E_INVAL
        return E_OK

