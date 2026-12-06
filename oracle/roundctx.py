"""Shared context for the per-defect oracles.

Every oracle receives one `Round` and returns findings. The context is built
ONCE per round so the parsers run once: before this, `check()` parsed the
console's two md5 walks four times and rebuilt the descriptor table twice,
and each of those copies could drift from the others.

What is in here and why it is shared rather than per-oracle:

  trace / ops        parsed from the console and the program; every oracle
                     that talks about "op i" needs the same numbering.
  pre_ct / post_ct   the two md5sum walks. Two oracles compare them to each
                     other (content, priv) and one compares post_ct to the
                     fixture (readback); parsing three times was waste, and
                     worse, a fix to one parse did not reach the others.
  owners             fixture path -> owner uid, resolved lazily from the
                     image. A fact about the disk, not about the model.
  euid_timeline      euid before each op, arithmetic on the setresuid calls.
  model              the `Replay`, or None for a round the model cannot speak
                     about. Oracles that consult it must check for None.

The two fixtures differ in kind and the distinction is load-bearing:
`base_image` is the bytes the guest mounted (what the program started from),
`fixture` is a Reader over those bytes for host-side reads. `post_image` is
what sync+umount left behind.
"""
import hashlib
import re

from .imageread import Reader
from .model import STRING, canon

# BusyBox's umount failure, with the errno text captured. BusyBox prints
# `umount: can't unmount /mnt: <errno>` (and, in some builds,
# `umount: /mnt: <errno>`); the script carries on either way. The captured
# group is the failure reason -- "No space left on device", "Device or
# resource busy" -- and is the finding's dedup identity.
_UMOUNT_FAIL = re.compile(
    r"^umount: (?:can't unmount )?/mnt: (.+?)\s*\r?$", re.MULTILINE)

# Paths parse_ls emits for the mount root and the filesystem's own lost+found;
# never reported as "extra" by the tree comparison.
ROOT_PATHS = ("/", "/lost+found", "/mnt", "/mnt/lost+found")


class Round:
    """One boot's worth of parsed evidence, built once and read by every oracle."""

    __slots__ = ("console", "prog", "ops", "trace", "trace_ambiguous", "strict_image",
                 "base_image", "post_image", "crash_state", "hung", "crashed",
                 "model", "lkl_trace", "stop_at", "dur", "timeout_s",
                 "_pre_ct", "_post_ct", "_fixture", "_owners", "_paths",
                 "_real_ls", "_pre_ls", "_umount_error")

    def __init__(self, console, prog, model_replay, strict_image, base_image,
                 post_image, crash_state, hung, crashed, stop_at, trace,
                 dur=None, timeout_s=None, lkl_trace=None, trace_ambiguous=False):
        """One round's evidence.

        `dur` and `timeout_s` stay optional: the single-check wrappers that
        build a Round of their own -- the read-side privilege check, the
        readback and content checks -- have no timing to report and never
        read these two. Making them required meant every one of those
        wrappers had to invent a value it does not have.

        `lkl_trace` is the LKL replay's per-syscall answers, when the round
        ran one. With it the errno matrix compares the guest against LKL
        rather than against the model.
        """
        self.console = console
        self.prog = prog
        self.ops = prog.syscalls
        self.trace = trace               # parse_sx output, one row per op
        # True when two `[SX i]` lines carried the same i: the per-call
        # comparison has no single observation to line up with call i, and
        # every oracle that walks the trace by index declines the round.
        self.trace_ambiguous = trace_ambiguous
        self.strict_image = strict_image
        self.base_image = base_image
        self.post_image = post_image
        self.crash_state = crash_state
        self.hung = hung
        self.crashed = crashed
        self.model = model_replay
        self.lkl_trace = lkl_trace
        self.stop_at = stop_at
        self.dur = dur
        self.timeout_s = timeout_s
        self._pre_ct = None
        self._post_ct = None
        self._fixture = None
        self._owners = None
        self._paths = None
        self._real_ls = None
        self._pre_ls = None
        self._umount_error = None

    # --- the two md5 walks, parsed once -------------------------------------

    @property
    def pre_ct(self) -> dict:
        """{abs path: md5} for the walk taken BEFORE the program ran."""
        if self._pre_ct is None:
            from .oracle import parse_md5
            self._pre_ct = (parse_md5(self.console, "[CT0_START]", "[CT0_END]")
                            if "[CT0_START]" in self.console else {})
        return self._pre_ct

    @property
    def post_ct(self) -> dict:
        """{abs path: md5} for the walk taken after umount + remount."""
        if self._post_ct is None:
            from .oracle import parse_md5
            self._post_ct = (parse_md5(self.console, "[CT_START]", "[CT_END]")
                             if "[CT_START]" in self.console else {})
        return self._post_ct

    @property
    def umount_failed(self) -> bool:
        """Did the guest's own `umount` before the dump fail?

        The init script syncs, unmounts and remounts before it lists the tree.
        When the unmount fails, the listing describes a filesystem that was
        never flushed and `post_image` describes whatever QEMU had been handed
        at that moment: two different states of the same filesystem. Any check
        that joins them (inode accounting above all) then reports names the
        kernel had created but not yet written back as corrupt.

        BusyBox prints `umount: can't unmount /mnt: <errno>` and the script
        carries on, so this is the only signal that separates a clean round
        from one whose byte evidence is early.
        """
        return self.umount_error != ""

    @property
    def umount_error(self) -> str:
        """The errno text of the failed unmount, "" when it unmounted cleanly.

        A gate-off signal is a fact about the round, not only a reason to go
        quiet: "the kernel could not unmount the filesystem it had just been
        serving" is its own defect and deserves its own finding. The failure
        reason travels in the message -- ENOSPC ("No space left on device")
        says the filesystem refused the writeback, EBUSY says something still
        held it -- so the finding's identity is the reason, not the bare fact
        of a failure.
        """
        if self._umount_error is None:
            m = _UMOUNT_FAIL.search(self.console)
            self._umount_error = (m.group(1).rstrip(".")
                                  if m is not None else "")
        return self._umount_error

    @property
    def has_walks(self) -> bool:
        """Both md5 walks present: the byte-fact oracles need both ends."""
        return bool(self.pre_ct) or bool(self.post_ct)

    # --- the two ls listings, parsed once -----------------------------------

    @property
    def real_ls(self) -> dict:
        """The post-remount listing: what the filesystem actually holds."""
        if self._real_ls is None:
            from .oracle import parse_ls
            self._real_ls = parse_ls(self.console)
        return self._real_ls

    @property
    def pre_ls(self) -> dict:
        """The pre-program listing: what the kernel itself saw before the run."""
        if self._pre_ls is None:
            from .oracle import parse_ls
            self._pre_ls = (parse_ls(self.console, "[LS0_START]", "[LS0_END]")
                            if "[LS0_START]" in self.console else {})
        return self._pre_ls

    # --- fixture access -----------------------------------------------------

    @property
    def fixture(self):
        """A Reader over the mounted bytes, or None when there are none."""
        if self._fixture is None and self.base_image is not None:
            self._fixture = Reader(self.base_image)
        return self._fixture

    def owner_of(self, rel_path):
        """The owner uid the fixture gives this path, or None.

        Reads straight from the image rather than from `owners`: a read-side
        check names its object from the fd table, and that path need not appear
        in any md5 walk (a read leaves the bytes alone, so the walk need not
        mention it).
        """
        fixture = self.fixture
        if fixture is None:
            return None
        try:
            ino = fixture._ino_of(rel_path)
        except (ValueError, AttributeError):
            return None
        rec = fixture.L.inode(ino) if fixture.L else None
        return None if rec is None else rec[2]

    def mode_of(self, rel_path):
        """The permission bits the fixture gives this path, or None.

        The read-side invariant needs the mode, not just the owner: a
        root-owned 0644 file is world-readable, so a non-root read of it is
        legal. Judging on the owner alone reports every such read as an
        escalation.
        """
        fixture = self.fixture
        if fixture is None:
            return None
        try:
            ino = fixture._ino_of(rel_path)
        except (ValueError, AttributeError):
            return None
        rec = fixture.L.inode(ino) if fixture.L else None
        return None if rec is None else (rec[1] & 0o7777)

    @property
    def owners(self) -> dict:
        """{relative path: owner uid} for every path either walk names.

        Resolved from the fixture, so it is a fact about the disk. A path the
        fixture cannot resolve has no owner fact and is dropped: the invariant
        judges files the image actually holds, not files the guest listed.
        """
        if self._owners is None:
            self._owners = {}
            fixture = self.fixture
            if fixture is not None:
                for walk in (self.pre_ct, self.post_ct):
                    for abs_path in walk:
                        rel = abs_path.lstrip("/")
                        if not rel or rel in self._owners:
                            continue
                        try:
                            ino = fixture._ino_of(rel)
                        except (ValueError, AttributeError):
                            continue
                        if ino is None:
                            continue
                        rec = fixture.L.inode(ino) if fixture.L else None
                        if rec is None:
                            continue
                        self._owners[rel] = rec[2]
        return self._owners

    @property
    def touched_paths(self) -> set:
        """Every absolute path any string variable names.

        Used as an exclusion set: a path the program mentions can be changed
        or removed by the program, so a byte-fact oracle must not attribute
        that change to the kernel. An over-wide exclusion can only hide a
        finding, never manufacture one.
        """
        if self._paths is None:
            self._paths = {"/" + canon(v.as_str() or "")
                           for v in self.prog.variables if v.type == STRING}
        return self._paths

    def fixture_digest(self, rel_path, limit=None):
        """md5 of the fixture's bytes for a relative path, or None.

        None means "the host cannot read this file", which every caller treats
        as no expectation rather than as a mismatch.
        """
        fixture = self.fixture
        if fixture is None:
            return None
        try:
            data = fixture.read_file(rel_path)
        except ValueError:
            return None
        if limit is not None:
            data = data[:limit]
        return hashlib.md5(data).hexdigest()
