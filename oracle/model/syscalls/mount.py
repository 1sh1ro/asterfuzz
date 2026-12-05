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
        # MS_REMOUNT (32) asks the kernel to change the flags of an existing
        # mount. On the *first* mount of the volume there is nothing to
        # remount and the guest answers EINVAL (measured). A second plain
        # `mount` of the same source later in the program is different:
        # ramfs stacks it and succeeds, exFAT/ext2 refuse with EBUSY. Only
        # the remount bit is refused here; a later plain mount is judged on
        # what it does to the tree, which for a stacking mount is nothing.
        if flags & 32 and not self.mounted_once:
            return E_INVAL
        self.mounted_once = True
        # A filesystem type the kernel has no driver for is ENODEV. The
        # engine mounts one of the three it can build: ext2, exfat (both
        # registered in `fs/fs_impls/mod.rs`) or ramfs. The set is not the
        # *driver* list -- the runner's exFAT profile is model-only -- so it
        # is spelled out here rather than asking the registry.
        fstype = self._str(self._a(sc, 2))
        if fstype not in ("", "ext2", "exfat", "ramfs"):
            return E_NODEV
        # Remember where it was mounted. The tree is keyed relative to the
        # mount point, so a program naming `/mnt/d1/x` and one naming `d1/x`
        # mean the same file; without this the absolute form canonicalised
        # to `mnt/d1/x`, a path the tree does not have, and every such call
        # came back ENOENT against the guest's success.
        # MS_RDONLY (1): every write to the volume afterwards is EROFS. The
        # mutator draws mount flags from the MS_* set, so this is not a rare
        # corner -- measured, a program that mounted with flags=1 knew
        # `linkat` and `utimensat` were EROFS and the model did not.
        self.read_only = bool(flags & 1)
        target = self._str(self._a(sc, 1))
        if target:
            from oracle.model.paths import canon
            self.mount_point = canon(target)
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

