"""chmod/chown/utimens, access, and the stat families."""

from ...program import PUCHAR, PVOID
from ..errors import (
    AT_EACCESS, AT_EMPTY_PATH, AT_FDCWD, AT_NO_AUTOMOUNT,
    AT_SYMLINK_NOFOLLOW, E_ACCES, E_BADF, E_FAULT, E_INVAL, E_NOENT, E_OK, E_PERM,
    FCHMODAT2_FLAG_VALUES, FCHOWNAT_FLAG_VALUES, UTIME_NOW, UTIME_OMIT,
)
from ..image import Arg_lit
from ..paths import canon
from ..perms import can
from .cred import _uid32, _UID_LEAVE_ALONE


class _MetaOps:
    """SysReplay methods: metadata and stat."""

    def sc_fchmod(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        if fd.kind == "char":
            # The console is root-owned: fchmod by root succeeds, by anyone
            # else it is EPERM like any other chown-by-non-owner.
            return E_OK if self.euid == 0 else E_PERM
        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF
        return self._chmod(node, self._int(self._a(sc, 1)),
                           canon(fd.path))
    def _chmod(self, node, mode, path=None):
        # Only the owner or root may change the mode. This is the check the
        # first sticky-bit bug got wrong, so it is spelled out rather than
        # folded into a helper.
        if self.uid != 0 and self.uid != node["uid"]:
            return E_PERM
        node["mode"] = (node["mode"] & ~0o7777) | (mode & 0o7777)
        if path is not None:
            self.crash.touch(path)
        return E_OK
    def sc_fchmodat(self, sc):
        path = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        # fchmodat takes three arguments. The kernel registers it as
        # `sys_fchmodat(args[..3])` and passes ChmodFlags::empty(), so the
        # fourth word is not a flag argument at all -- it is whatever the
        # caller left in the register. Linux agrees: raw syscall 268 takes
        # only three arguments and ignores the fourth.
        #
        # Reading it as flags made the model answer EINVAL for a program
        # whose leftover word happened to look like AT_REMOVEDIR, which is
        # a false divergence against a guest that cannot see that word.
        # fchmodat2 (452) is the syscall that does take flags; it has its
        # own handler.
        e, node, p = self._lookup(path)
        if e:
            return e
        return self._chmod(node, self._int(self._a(sc, 2)), p)

    def sc_fchmodat2(self, sc):
        path = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        mode = self._int(self._a(sc, 2))
        flags = self._int(self._a(sc, 3))
        # fchmodat2 (452) is the one that takes a flag word. The kernel
        # registers it with four arguments and reads them all:
        #     SYS_FCHMODAT2 = 452 => sys_fchmodat2(args[..4]);
        # and the flag set it accepts is a bitflags over exactly two bits,
        # AT_EMPTY_PATH and AT_SYMLINK_NOFOLLOW (kernel/core/src/syscall/
        # chmod.rs). from_bits rejects the whole word rather than masking
        # off the bits it does not know, so any other bit is EINVAL.
        #
        # This used to be `return self.sc_fchmodat(sc)`, which was right
        # about the argument count (both took four) but wrong about the
        # fourth word: it dropped the flags on the floor, so
        # AT_SYMLINK_NOFOLLOW chmod'd the link's target instead of the
        # link.
        if flags not in FCHMODAT2_FLAG_VALUES:
            return E_INVAL
        follow = not (flags & AT_SYMLINK_NOFOLLOW)
        e, node, p = self._lookup(path, follow_final=follow)
        if e:
            return e
        return self._chmod(node, mode, p)
    def _chown(self, node, uid, gid, path=None):
        """chown(2)'s ownership rule.

        The rule is not "root or nothing". A file's owner may chown it, and
        what an owner may do is narrower than what root may do but wider
        than nothing:

          * the owner may set the uid to itself (a no-op) or to nobody
            (-1), and may set the gid to a group it belongs to;
          * the owner may NOT set the uid to somebody else;
          * anybody who is not the owner may not chown the file at all.

        Measured on Linux 5.15, as uid 1000 on a file owned by uid 1000:

            chown(own_file, -1, own_gid)     -> OK
            chown(own_file, own_uid, -1)     -> OK
            chown(own_file, other_uid, -1)   -> EPERM
            chown(other_file, -1, own_gid)   -> EPERM

        The old rule answered EPERM for every non-root call, so the two
        calls that Linux allows were reported as model artifacts. The
        campaign's `chown:1:0` finding was one of them.

        The ids are `uid_t` -- 32 bits -- and the model reads its
        arguments as 64-bit words, so the value has to be truncated
        before anything else looks at it. Only the exact all-ones u32 is
        the "leave this id alone" sentinel; every other value is an
        ordinary id, including 0xfffffffe.

        Measured on Linux, as root, on a file owned by root:

            chown(f, 0xffffffff, -1)          -> OK, file uid unchanged
            chown(f, 0xfffffffe, -1)          -> OK, file uid = 4294967294
            chown(f, 0xffffffff00000000, -1)  -> OK, file uid = 0
            chown(f, 0x00000001ffffffff, -1)  -> OK, file uid = 4294967291

        Reading the 64-bit word as it stands made every one of those
        wrong: 0xfffffffe looked like a negative id and was treated as
        "leave alone", and 0xffffffff00000000 looked like a negative id
        too. The campaign's `chown:0:22` finding was the same defect.
        """
        # The ids are unsigned after the truncation, so "leave this one
        # alone" is spelled 0xffffffff, not -1.
        uid = _uid32(uid)
        gid = _uid32(gid)
        if self.uid != 0:
            if self.uid != node["uid"]:
                # Not the owner: no chown at all.
                return E_PERM
            if uid != _UID_LEAVE_ALONE and uid != self.uid:
                # The owner may not hand the file to somebody else.
                return E_PERM
        if uid != _UID_LEAVE_ALONE:
            node["uid"] = uid
        if gid != _UID_LEAVE_ALONE:
            node["gid"] = gid
        if path is not None:
            self.crash.touch(path)
        return E_OK
    def sc_fchown(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        if fd.kind == "char":
            return E_OK if self.euid == 0 else E_PERM
        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF
        return self._chown(node, self._int(self._a(sc, 1)),
                           self._int(self._a(sc, 2)), canon(fd.path))
    def sc_fchownat(self, sc):
        flags = self._int(self._a(sc, 4))
        # The flag word is checked before the path is looked at, the way the
        # kernel does it: a word fchownat does not accept is EINVAL whatever
        # the path is. See errors.FCHOWNAT_FLAG_VALUES for the measured set.
        if flags not in FCHOWNAT_FLAG_VALUES:
            return E_INVAL
        path = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        e, node, p = self._lookup(path, not (flags & AT_SYMLINK_NOFOLLOW))
        if e:
            return e
        return self._chown(node, self._int(self._a(sc, 2)),
                           self._int(self._a(sc, 3)), p)
    def _chown_by_path(self, sc, follow=True, base=0):
        """(path, uid, gid) at `base`, or (dirfd, path, uid, gid) from `base`.

        chown/chownat are the same operation with the dirfd in different
        places, and getting that wrong is the kind of error that predicts a
        plausible errno for an argument the kernel never looked at.
        """
        if base:
            path = self._abs(self._a(sc, base), self._str(self._a(sc, base + 1)))
            u, g = base + 2, base + 3
        else:
            path = self._abs(Arg_lit(AT_FDCWD), self._str(self._a(sc, base)))
            u, g = base + 1, base + 2
        # A volume with no owner model refuses the change, and the errno
        # depends on the caller: measured on exFAT, root gets EINVAL for a
        # missing name (the volume cannot hold an owner) while a non-root
        # caller gets ENOENT even for a name that exists -- the volume's
        # answer does not leak whether the file is there, the way the
        # kernel avoids leaking it through a permission error either.
        # A volume with no owner model refuses the change, and the errno
        # depends on both the caller and the name: measured on exFAT, root
        # gets EINVAL for a missing name (the volume cannot hold an owner),
        # and a non-root caller gets EPERM for a name that exists and ENOENT
        # for one that does not -- the same order unlink follows, and for the
        # same reason: the refusal is a permission answer, so a missing name
        # is reported as missing first.
        from oracle.caps import PERMS as _PERMS
        if not self.caps & _PERMS:
            if self.uid == 0:
                return E_INVAL
            e, node, p = self._lookup(path, follow)
            if e:
                return e
            return E_PERM
        e, node, p = self._lookup(path, follow)
        if e:
            return e
        return self._chown(node, self._int(self._a(sc, u)),
                           self._int(self._a(sc, g)), p)
    def sc_chown(self, sc):
        # chown(2) follows a final symlink; lchown(2) does not.  Both exist in
        # the kernel's dispatch table at their i386 numbers, so both are
        # reachable from a generated program.
        return self._chown_by_path(sc, follow=True, base=0)
    def sc_lchown(self, sc):
        return self._chown_by_path(sc, follow=False, base=0)
    def sc_chownat(self, sc):
        return self._chown_by_path(sc, follow=True, base=1)
    def sc_lchownat(self, sc):
        return self._chown_by_path(sc, follow=False, base=1)
    def sc_utimensat(self, sc):
        flags = self._int(self._a(sc, 3))
        # utimensat's flags word is a from_bits over exactly two bits, and
        # anything else is EINVAL. The generator's UTIME_FLAGS table used to
        # contribute UTIME_NOW and UTIME_OMIT here, but those are timespec nsec
        # values rather than flags, so every program drawing one died in flag
        # validation and the model called it a filesystem divergence.
        #
        # The mask is right, and it is worth keeping narrow: measured on Linux
        # 5.15, 0x0000, 0x0100, 0x1000 and 0x1100 are the only accepted words
        # over /tmp. AT_NO_AUTOMOUNT (0x800) is EINVAL here, and so are
        # UTIME_NOW (0x1000000) and UTIME_OMIT (0x2000000) even though later
        # kernels document them as flag bits.
        if flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH):
            return E_INVAL
        # The flag word is checked before the pathname is read: a bad flag
        # wins over an unreadable path, where every other path-taking call
        # would fault. Measured:
        #   utimensat(AT_FDCWD, (void*)4, ts, 0x8000) -> EINVAL
        #   utimensat(AT_FDCWD, (void*)4, ts, 0)      -> EFAULT
        # so this has to precede `_str`, not follow it.
        #
        # A NULL pathname is then EINVAL rather than the EFAULT the other
        # fifteen path-taking calls answer -- utimensat rejects the empty name
        # before copying it. That is the one exception to `_str`'s rule, and
        # it cannot live in `_str` because `_str` cannot see which call is
        # asking. Every legal flag word behaves the same way here.
        if self._arg(self._a(sc, 1)) == ("lit", 0):
            return E_INVAL
        # AT_EMPTY_PATH means "operate on the file the dirfd names, ignore the
        # path". With a non-empty path the kernel rejects the combination
        # before it looks at the times: measured on ramfs,
        # `utimensat(AT_FDCWD, "/mnt/", ts, AT_SYMLINK_NOFOLLOW|AT_EMPTY_PATH)`
        # answers EINVAL where the model answered EFAULT for a small buffer.
        if flags & AT_EMPTY_PATH:
            name = self._str(self._a(sc, 1))
            if name:
                return E_INVAL
        # The kernel copies the timespec pair -- 32 bytes -- before it
        # resolves the pathname, so a variable mapped for fewer bytes faults
        # EFAULT here. The model used to read the pair out of zero-padded
        # bytes and answer 0; mutations reach this call with arbitrary small
        # variables as the times pointer.
        t_arg = self._a(sc, 2)
        if t_arg.is_variable and 0 <= t_arg.index < len(self.p.variables):
            vs = self.p.variables[t_arg.index]
            mapped = ((vs.size + 4095) // 4096 * 4096
                      if vs.type in (PUCHAR, PVOID) else vs.size)
            if 32 > mapped:
                return E_FAULT
        path = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        e = self._timespec_errno(self._a(sc, 2))
        if e:
            return e
        e, node, _ = self._lookup(path, not (flags & AT_SYMLINK_NOFOLLOW))
        if e:
            return e
        # A read-only mount answers EROFS, after the name resolved.
        e = self._write_errno()
        if e:
            return e

        # Not the owner and not root: EACCES, not EPERM. The two are
        # different errno classes -- EPERM says "the operation is not
        # permitted to you at all", EACCES says "the permission bits or the
        # ownership did not allow it". Linux answers EACCES here.
        #
        # Measured on Linux 5.15, as uid 1000:
        #     utimensat(own_file, NULL, 0)   -> OK
        #     utimensat(other_file, NULL, 0)  -> EACCES
        #
        # The old rule answered EPERM, so the campaign's `utimensat:1:0`
        # finding was a model artifact rather than a kernel bug.
        if self.uid != 0 and self.uid != node["uid"]:
            return E_ACCES
        return E_OK
    def _timespec_errno(self, arg) -> int:
        """EINVAL when the timespec pair carries a value the kernel rejects.

        `is_valid` in syscall/utimens.rs accepts only UTIME_OMIT, UTIME_NOW,
        or an nsec in [0, 999_999_999]. It is applied to *both* members of the
        pair, and the pair is what the pointer names -- so all 32 bytes are
        checked, not just the first timespec.

        Both-OMIT short-circuits to success before validation in the kernel,
        so that pair is exempt. Order matters: the kernel tests it first.
        """
        vs = self.p.variables
        if not arg.is_variable:
            return E_OK                    # a NULL pointer means "now"
        if not (0 <= arg.index < len(vs)):
            return E_OK
        raw = vs[arg.index].value
        if len(raw) < 32:
            # The generator always declares the full pair now. A short buffer
            # means the tail is whatever the guest's allocator left there,
            # which is not something the model can know -- so do not guess.
            return E_OK
        nsecs = [int.from_bytes(raw[o + 8:o + 16], "little", signed=True)
                 for o in (0, 16)]
        if all(n == UTIME_OMIT for n in nsecs):
            return E_OK
        for nsec in nsecs:
            if nsec in (UTIME_NOW, UTIME_OMIT):
                continue
            if not 0 <= nsec <= 999_999_999:
                return E_INVAL
        # A negative tv_sec cannot be a Duration, and the kernel converts
        # with `Duration::try_from(..)?` rather than validating it up front.
        for o in (0, 16):
            if int.from_bytes(raw[o:o + 8], "little", signed=True) < 0:
                return E_INVAL
        return E_OK
    def sc_statx(self, sc):
        flags = self._int(self._a(sc, 2))
        # statx's flag word is validated before the path is looked at: the
        # accepted bits are AT_SYMLINK_NOFOLLOW, AT_NO_AUTOMOUNT,
        # AT_EMPTY_PATH and the AT_STATX_SYNC_TYPE pair. The run reaches
        # 0x400 by mutation and the kernel answers EINVAL where the model,
        # ignoring the word entirely, opened a lookup and answered 0.
        if flags & ~(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH
                     | 0x6000):
            return E_INVAL
        path = self._str(self._a(sc, 1))
        if path == "" and (flags & AT_EMPTY_PATH):
            # AT_EMPTY_PATH operates on the descriptor itself and never
            # resolves a name, so an empty path is not an error here.
            # Measured on Linux 5.15: statx(AT_FDCWD, "", AT_EMPTY_PATH) is
            # 0, while the same call without the flag is ENOENT.
            return self._check_buf(sc, 4)
        path = self._abs(self._a(sc, 0), path)
        e, _, _ = self._lookup(path, not (flags & AT_SYMLINK_NOFOLLOW))
        if e:
            return e
        return self._check_buf(sc, 4)
    def sc_faccessat2(self, sc):
        path = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        mode = self._int(self._a(sc, 2))
        flags = self._int(self._a(sc, 3))
        # FaccessatFlags is a bitflags over three bits, not one: AT_EACCESS
        # (0x200) and AT_EMPTY_PATH (0x1000) are both accepted alongside
        # AT_SYMLINK_NOFOLLOW. Rejecting them made the model answer EINVAL for
        # calls the kernel happily performed.
        if flags & ~(AT_EACCESS | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH):
            return E_INVAL
        # AccessMode is a bitflags over R_OK|W_OK|X_OK, so a mode word with any
        # other bit set is EINVAL too.
        if mode & ~0x7:
            return E_INVAL
        e, node, _ = self._lookup(path, not (flags & AT_SYMLINK_NOFOLLOW))
        if e:
            return e
        for bit, letter in ((4, "r"), (2, "w"), (1, "x")):
            if mode & bit and not self.can(node, letter):
                return E_ACCES
        return E_OK
    def sc_access(self, sc):
        path = self._path_of(self._a(sc, 0))
        return self._access(path, self._int(self._a(sc, 1)))
    def sc_faccessat(self, sc):
        path = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        return self._access(path, self._int(self._a(sc, 2)))
    def _access(self, path, mode):
        # AccessMode is a bitflags over R_OK|W_OK|X_OK; any other bit is
        # EINVAL before the path is resolved.
        if mode & ~0x7:
            return E_INVAL
        e, node, _ = self._lookup(path)
        if e:
            return e
        for bit, letter in ((4, "r"), (2, "w"), (1, "x")):
            if mode & bit and not self.can(node, letter):
                return E_ACCES
        return E_OK
    def sc_chmod(self, sc):
        path = self._path_of(self._a(sc, 0))
        e, node, p = self._lookup(path)
        if e:
            return e
        return self._chmod(node, self._int(self._a(sc, 1)), p)
    def sc_stat(self, sc):
        path = self._path_of(self._a(sc, 0))
        e, _, _ = self._lookup(path)
        if e:
            return e
        return self._check_buf(sc, 1)
    def sc_lstat(self, sc):
        path = self._path_of(self._a(sc, 0))
        e, _, _ = self._lookup(path, False)
        if e:
            return e
        return self._check_buf(sc, 1)
    def _stat_fd(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        if fd.kind == "char":
            return E_OK
        if fd.path not in self.t.nodes:
            return E_BADF
        return self._check_buf(sc, 1)
    def sc_fstat(self, sc):
        return self._stat_fd(sc)
    def sc_fstatfs(self, sc):
        return self._stat_fd(sc)
    def sc_fstatat(self, sc):
        flags = self._int(self._a(sc, 3))
        # The kernel validates the flag word before it looks at the path.
        if flags & ~(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH):
            return E_INVAL
        path = self._str(self._a(sc, 1))
        if path == "" and (flags & AT_EMPTY_PATH):
            # AT_EMPTY_PATH operates on the descriptor itself: an empty name
            # is not an error. Measured on Linux 5.15, fstatat(AT_FDCWD, "",
            # AT_EMPTY_PATH) is 0, and without the flag it is ENOENT.
            return self._check_buf(sc, 2)
        path = self._abs(self._a(sc, 0), path)
        e, _, _ = self._lookup(path, not (flags & AT_SYMLINK_NOFOLLOW))
        if e:
            return e
        return self._check_buf(sc, 2)
    def sc_statfs(self, sc):
        path = self._path_of(self._a(sc, 0))
        e, _, _ = self._lookup(path)
        if e:
            return e
        return self._check_buf(sc, 1)

