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
        # CAP_SETUID/CAP_SETGID is retained while *any* of the real, effective
        # or saved id is still 0, not only while the effective one is. This is
        # observable: a root process that does setresuid(0, 1000, 0) drops its
        # effective capabilities (CapEff goes from 000001ffffffffff to 0) but
        # can still call setresuid(0, 0, 0) and get them back, because ruid and
        # suid are both still 0. Keying the privilege test on the effective id
        # alone gets the first transition right and the climb back wrong.
        if 0 in cur:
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
        if which == 0:
            ruid, euid, suid = new
            if euid == 0:
                suid = 0
            self.ids = (ruid, euid, suid)
            self.uid = euid
        else:
            rgid, egid, sgid = new
            if egid == 0:
                sgid = 0
            self.gids = (rgid, egid, sgid)

