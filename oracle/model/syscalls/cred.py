"""setresuid/setresgid and the checks they gate."""

from ..errors import E_OK, E_PERM


# The u32 all-ones value. `(uid_t)-1` is how "leave this id alone" is
# spelled, and the kernel compares the argument against it after truncating
# to 32 bits.
_UID_MAX = 0xFFFFFFFF
_UID_LEAVE_ALONE = 0xFFFFFFFF


def _uid32(v):
    """A uid/gid argument as the kernel sees it: truncated to 32 bits.

    The model reads its arguments as 64-bit words, but a uid is a `uid_t`:
    32 bits. The kernel truncates before it compares the argument against
    the "leave this id alone" sentinel, so the model has to truncate too.

    Measured on Linux, as root:

      chown(f, 0xffffffff00000000, -1)  -> file uid 0
      chown(f, 0x00000001ffffffff, -1)  -> file uid 4294967291
      setresuid(0xffffffff00000000, ...) -> euid 0
      setresuid(0x00000001ffffffff, ...) -> euid unchanged

    The result is an ordinary unsigned id. The sentinel is folded
    separately, by `_uid_sentinel`.
    """
    return v & _UID_MAX


def _uid_sentinel(v):
    """The id as the kernel sees it, with the sentinel folded to -1.

    The model reads arguments as 64-bit words, so `(uid_t)-1` arrives as
    4294967295. Every check downstream compares against -1, so the value is
    folded here, once, where the argument is read.

    Only the exact all-ones value is the sentinel. 0xfffffffe is an ordinary
    uid and stays one -- measured on Linux, as root:

      setresuid(4095, 0xffffffff, 2^31) -> euid=0          (left alone)
      setresuid(4095, 0xfffffffe, 2^31) -> euid=4294967294 (set to it)

    The truncation comes first: 0x00000001ffffffff truncates to
    0xffffffff, which *is* the sentinel, so it leaves the id alone.
    """
    v = _uid32(v)
    if v == _UID_MAX:
        return -1
    return v


class _CredOps:
    """SysReplay methods: credentials."""

    def sc_setresuid(self, sc):
        want = (self._int(self._a(sc, 0)), self._int(self._a(sc, 1)),
                self._int(self._a(sc, 2)))
        return self._setres_perm(want, 0)
    def sc_setresgid(self, sc):
        want = (self._int(self._a(sc, 0)), self._int(self._a(sc, 1)),
                self._int(self._a(sc, 2)))
        return self._setres_perm(want, 1)
    def sc_setreuid(self, sc):
        # -1 means "leave this id alone". The values are uid_t/gid_t (u32),
        # not i32: a high id such as 2508031800 is a legitimate value.
        r, e = (self._int(self._a(sc, 0)), self._int(self._a(sc, 1)))
        return self._setres_perm((r, e, -1), 0)

    def sc_setregid(self, sc):
        r, e = (self._int(self._a(sc, 0)), self._int(self._a(sc, 1)))
        return self._setres_perm((r, e, -1), 1)
    def _setres_perm(self, want, which):
        cur = list(self.ids if which == 0 else self.gids)
        # "Leave this id alone" is spelled `(uid_t)-1`, which is the u32
        # all-ones value 0xffffffff. The model sees the argument as a
        # 64-bit word, so the sentinel arrives as 4294967295 rather than as
        # -1, and the comparison `v != -1` did not recognise it: the model
        # treated 0xffffffff as a real uid and set the effective uid to it.
        #
        # Measured on Linux (5.15, as root):
        #
        #   setresuid(4095, 0xffffffff, 2^31) -> ruid=4095 euid=0
        #   setresuid(4095, 0xfffffffe, 2^31) -> ruid=4095 euid=4294967294
        #
        # The first leaves the effective uid alone (0xffffffff is the
        # sentinel); the second sets it. Only the exact all-ones value is
        # the sentinel -- 0xfffffffe is an ordinary uid.
        want = [_uid_sentinel(v) for v in want]
        # Whether the process may set the ids arbitrarily is decided by the
        # EFFECTIVE uid, and by nothing else. The capability that grants it
        # (CAP_SETUID / CAP_SETGID) lives in the effective set, so:
        #
        #   * the gids do not grant the privilege to change the gids -- a
        #     process whose gids are still 0 but whose uid is 1000 is not
        #     privileged, and one whose uid is 0 but whose gids are 1000 is;
        #   * the saved and real uids do not grant it either -- a process
        #     whose ruid or suid is still 0 has already dropped the
        #     capability, and Linux refuses to climb back with it.
        #
        # Measured on Linux, one case per process, asking for an id the
        # process does not hold (2000):
        #
        #   uid(0,0,0)      gid(0,0,0)      -> setresuid 0, setresgid 0
        #   uid(1000,0,1000) gid(1000,1000,1000) -> setresuid 0, setresgid 0
        #   uid(1000,1000,1000) gid(0,0,0) -> EPERM, EPERM
        #   uid(0,1000,1000) gid(1000,1000,1000) -> EPERM, EPERM
        #   uid(1000,1000,0) gid(1000,1000,1000) -> EPERM, EPERM
        #   uid(1000,1000,1000) gid(1000,1000,0) -> EPERM, EPERM
        #
        # The old rule -- "any of the relevant triple is 0" -- called the
        # three EPERM rows privileged, and each of those rows then diverged
        # from the kernel and was reported as a defect.
        if self.euid == 0:
            # Root may set anything, with -1 meaning "leave unchanged".
            self._apply_res([v if v != -1 else c for v, c in zip(want, cur)],
                            which)
            return E_OK
        # Unprivileged: each of real/effective/saved may only be set to one of
        # the three ids' *current* values. Anything else is EPERM -- and this
        # is exactly the rule the run's chown/chmod bugs violate.
        #
        # The requested values must not go into that set. Folding them in made
        # the check almost vacuous -- from (1000,1000,1000) a request for
        # (0,0,0) would supply its own 0 to the allowed set and sail through,
        # where Linux refuses every change but the unchanged triple. Measured:
        #
        #   setresuid(1000,1000,1000) from (1000,1000,1000) -> 0
        #   setresuid(0,0,0)          from (1000,1000,1000) -> EPERM
        #   setresuid(0,0,1000)       from (1000,1000,1000) -> EPERM
        #   setresuid(1000,0,1000)    from (1000,1000,1000) -> EPERM
        #   setresuid(1000,1000,0)    from (1000,1000,1000) -> EPERM
        #   setresuid(0,0,0)          from (0,1000,0)       -> 0
        allowed = set(cur)
        for v, c in zip(want, cur):
            if v != -1 and v not in allowed:
                return E_PERM
        self._apply_res([v if v != -1 else c for v, c in zip(want, cur)], which)
        return E_OK
    def _apply_res(self, new, which):
        """Record the new (real, effective, saved) triple.

        Two rules, both measured on Linux:

        * A PRIVILEGED caller gets exactly what it asked for. The old code
          forced the saved id to 0 whenever the effective id was 0, but
          Linux keeps the request:

              setresuid(1000, 0, 500)    ->  Uid: 1000 0 500 0
              setresuid(0, 0, 500)       ->  Uid: 0 0 500 0

          Forcing the saved id to 0 invented a root the process did not
          have, and a later climb back through it then looked legal.

        * An UNPRIVILEGED caller cannot set the saved id directly; it
          follows the new effective id. setresuid(2): "If the real user ID
          is set to a non-zero value, or the effective user ID is set to a
          non-zero value, then the saved set-user-ID is set to the new
          effective user ID."  Measured:

              from (1000, 1000, 0):  setresuid(1000,1000,1000) -> saved 1000

          The old code kept the requested value, which for a request of 0
          left a saved root that the process could then climb back through
          -- exactly the transition the privilege test has to catch.
        """
        ruid, euid, suid = new
        rgid, egid, sgid = new
        if which == 0:
            if self.euid != 0:
                # Unprivileged: the saved id follows the effective one.
                suid = euid
            self.ids = (ruid, euid, suid)
            self.uid = euid
        else:
            if self.euid != 0:
                sgid = egid
            self.gids = (rgid, egid, sgid)
