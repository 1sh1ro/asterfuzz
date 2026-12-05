"""mount, move_mount and listmount."""

from ..errors import E_INVAL, E_NODEV, E_OK


class _MountOps:
    """SysReplay methods: mounts."""

    def sc_mount(self, sc):
        """The engine's entry call: the program mounts the image itself.

        The model is built from the image, so the filesystem it describes
        is already mounted -- the model's tree is rooted at the mount point
        (`oracle/model/tree.py`). The mount is therefore not a state change
        the model has to track; what it still has to answer is whether the
        kernel accepted the call, and that is decided by the flags and the
        filesystem type before anything is touched.

        The engine builds the call with a fixed source, target and type, so
        the paths are not the interesting part. The flags are: the mutator
        draws them from the MS_* set, and a bit the kernel does not accept
        for a filesystem mount is EINVAL.
        """
        flags = self._int(self._a(sc, 3))
        if flags & ~0x9FF:
            return E_INVAL
        # A filesystem type the kernel has no driver for is ENODEV. The
        # engine only ever mounts ext2, so this is the branch a wrong
        # string would take.
        fstype = self._str(self._a(sc, 2))
        if fstype not in ("", "ext2"):
            return E_NODEV
        return E_OK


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

