"""Host-side expected content for L3 read-back.

`check`'s content half compares, for every regular file the program
wrote, the digest the kernel itself served after the remount against the
digest the *model* says those bytes should have. This module computes
that expectation:

  expected_bytes(path) = image bytes, with each successful write's
                         effect applied at the offset the model's own
                         descriptor position says it landed

Only what the model already tracks is used: the program's variables
(the bytes a `write` copies), the fd a successful open returned, and
the position arithmetic `SysReplay._rw_common` does. Nothing new is
predicted; this is the model's own write bookkeeping, materialised as
bytes.

Paths this cannot resolve, files too large for the direct-block reader,
and unmodelled syscalls all leave the expectation at "unknown", and
unknown is skipped by the caller. A skipped expectation can only make
the check quieter, never wronger.
"""
import hashlib

from .imageread import Reader


class Expected:
    """Model-derived file contents for one (image, program) pair."""

    def __init__(self, base_image: bytes):
        self.r = Reader(base_image)
        # path -> bytearray, lazily seeded from the image on first touch
        self.touched: dict = {}

    def _bytes(self, path: str):
        if path not in self.touched:
            try:
                self.touched[path] = bytearray(self.r.read_file(path))
            except ValueError:
                self.touched[path] = None      # unknown, and stays unknown
        return self.touched[path]

    def note_open(self, path: str):
        """A successful open: the file exists on the model's terms."""
        self._bytes(path)

    def note_write(self, path: str, buf: bytes, pos: int):
        """A successful write of `buf` at `pos`, as the model books it.

        Short writes are the kernel's prerogative but the model already
        predicted the transferred count (`eff` in _rw_common); the trace
        hands back the return value actually achieved, so callers pass
        the achieved length and only that many bytes are applied.
        """
        b = self._bytes(path)
        if b is None:
            return
        end = pos + len(buf)
        if end > len(b):
            b.extend(b"\0" * (end - len(b)))
        b[pos:end] = buf

    def note_truncate(self, path: str, length: int):
        b = self._bytes(path)
        if b is None:
            return
        if length <= len(b):
            del b[length:]
        else:
            b.extend(b"\0" * (length - len(b)))

    def bytes_of(self, path: str):
        """The bytes the model currently believes the file holds.

        `None` when the file is one the model cannot read.  The readback
        oracle needs the *length* of the file to place an appending write,
        and reaching into `touched` for it would make the oracle know
        about the expectation's internals.
        """
        b = self._bytes(path)
        return None if b is None else bytes(b)

    def digest(self, path: str):
        b = self._bytes(path)
        if b is None:
            return None
        return hashlib.md5(bytes(b)).hexdigest()

    def digest_window(self, path: str, n: int):
        """md5 of the first `n` bytes the file should hold, or None.

        The guest digests a read's first min(ret, 256) bytes (sysexec.c
        READ_DIGEST_MAX) and the file can be longer than that, so a full-file
        digest is not the same claim. Comparing one against the other reports
        every read of a file longer than 256 bytes as a mismatch even when the
        bytes served were exactly right -- measured on the 122 campaign,
        /d1/sub/deep: the guest's 35091066.. is md5 of the file's first 256
        bytes and md5 of the whole 800-byte file is 8bd9030e...
        """
        b = self._bytes(path)
        if b is None:
            return None
        return hashlib.md5(bytes(b[:n])).hexdigest()


def buffer_of(prog, arg) -> bytes:
    """The bytes a program-side buffer argument carries, or b''.

    A write's second argument is a variable reference; its declared
    value is the bytes the guest's executor maps for it. A literal
    buffer argument is a number, not an address, and yields b''.
    """
    if not arg.is_variable:
        return b""
    i = arg.index
    if not 0 <= i < len(prog.variables):
        return b""
    return bytes(prog.variables[i].value or b"")
