"""setresuid/setresgid and the checks they gate."""

from ..errors import E_OK, E_PERM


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
