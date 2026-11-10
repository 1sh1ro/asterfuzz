"""L1: did the guest die or hang?

Two defect classes in one module because they share an evidence source (the
console and the wall clock) and a consequence: the boot never reached umount,
so every later layer must stay silent.

The panic signature is `file + error class`, never the line number. Upstream
moved `parse_gpt` down a few lines without fixing any of its three bugs, and a
line-keyed baseline then reported every case as both new and vanished at once.
The line is still recorded in the detail, because that is what a human needs
in order to look.
"""
import re

from .. import config
from ..base import Oracle

# Every way the guest can report that it died. The first five are what
# Asterinas's own panic printer emits (kernel/core/src/thread/oops.rs); the
# rest are the arch and allocator failures that reach the serial line without
# going through it, plus the sanitizer shapes a differently-built kernel would
# print. A signature this list misses is a crash the run reports as a clean
# boot, which is the worst failure mode a fuzzer's L1 can have.
PANIC_SIGNS = [
    # Asterinas / Rust kernel panic printer
    "Uncaught panic",
    "Kernel panic",
    "not yet implemented",
    "attempt to divide by zero",
    "Triple fault",
    # Rust panics that bypass the kernel's own handler (e.g. in a task that
    # aborts before oops runs), and the abort paths that follow them
    "panicked at",
    "thread panicked",
    "RUST_BACKTRACE",
    # allocator and memory-subsystem failures: the guest prints these and then
    # either halts or loops, and neither shows up as "Uncaught panic"
    "Failed to allocate",
    "Heap allocation error",
    "out of memory",
    "OutOfMemory",
    "NoMemory",
    # CPU-level faults that end the boot before any Rust code can report. These
    # are matched with `FAULT_PATTERNS` rather than as bare substrings: the
    # words "page fault" appear in filenames the fuzzer itself creates, and a
    # substring match reports the ls line as a crash.
    "unhandled signal",
    # sanitizer output, so a kernel built with them is judged too
    "AddressSanitizer",
    "KASAN:",
    "kernel BUG at",
    "BUG: unable to handle",
    "BUG: KASAN",
]

PANIC_AT_RE = re.compile(r"\bat (/\S+?\.rs):\d+")

# CPU-level faults, anchored to the phrasing the CPU and the kernel use. Case
# insensitive because Asterinas prints "Page Fault" while other printers use
# "page fault", and a filename can contain either.
FAULT_PATTERNS = [
    re.compile(r"\bEXCEPTION:\s*(Double|Page|General Protection)\s*Fault", re.I),
    re.compile(r"\bDouble Fault\b", re.I),
    re.compile(r"\bGeneral protection fault\b", re.I),
    re.compile(r"\binvalid opcode\b", re.I),
]


def panic_signature(console: str, keyword: str):
    """(dedup key, detail) for a panic narrowed to what actually went wrong.

    A single `crash:Uncaught panic` key for every panic makes five distinct
    crashes look like one bug, and an out-of-memory task spawn
    indistinguishable from a divide-by-zero. Asterinas prints the message and
    an `at <file>:<line>` for every uncaught panic, so the signature uses the
    file plus the message and drops the line.

    Falls back to the bare keyword when the console does not have the shape (a
    truncated console, a different panic printer): a coarse signature beats no
    finding.
    """
    at = PANIC_AT_RE.search(console)
    message = ""
    if keyword in console:
        tail = console.split(keyword, 1)[1]
        for line in tail.splitlines()[1:]:
            line = line.strip()
            if not line:
                continue
            if line.startswith("at "):
                break
            message = line
            break
    # The kernel root is a build host's path; keep the part that identifies
    # the source file so two machines' consoles agree.
    path = ""
    if at:
        path = at.group(1)
        for root in ("/kernel/", "/ostd/"):
            if root in path:
                path = path[path.index(root) + 1:]
                break
        else:
            path = path.rsplit("/", 1)[-1]
    if not path and not message:
        return "crash:" + keyword, f"panic signature: {keyword}"
    narrow = message.split(":", 1)[0] if message else ""
    key = "crash:" + ":".join(p for p in (path, narrow) if p)
    detail = f"panic signature: {keyword}"
    if message:
        detail += f" -- {message}"
    if path:
        detail += f" at {path}"
    return key, detail


class CrashOracle(Oracle):
    """A panic signature in the console. First one wins; one panic per boot."""

    name = "l1.crash"
    layer = "L1"
    kind = "crash"

    def check(self, r):
        for sig in PANIC_SIGNS:
            if sig in r.console:
                key, detail = panic_signature(r.console, sig)
                return [{"kind": "crash", "layer": "L1",
                         "dedup": key, "detail": detail}]
        for pat in FAULT_PATTERNS:
            m = pat.search(r.console)
            if m:
                word = m.group(0).strip()
                return [{"kind": "crash", "layer": "L1",
                         "dedup": "crash:fault:" + word.lower().replace(" ", "-"),
                         "detail": f"panic signature: {word}"}]
        return []


class HangOracle(Oracle):
    """The guest did not finish: `timeout` killed QEMU, or the wall clock
    overran the ceiling when the exit code was lost.

    The wall-clock backstop exists because a replaced shell wrapper loses the
    exit code. It is a fallback, not the primary signal: a real timeout lands
    at timeout_s + teardown, well inside any margin wide enough to avoid false
    positives.
    """

    name = "l1.hang"
    layer = "L1"
    kind = "hang"

    def check(self, r):
        if r.hung:
            # The ceiling that actually applied, not the configured default: a
            # caller that passes its own timeout (an acceptance probe uses 25s)
            # otherwise gets a message naming 150s and a duration that
            # contradicts it.
            ceiling = r.timeout_s or config.BOOT_TIMEOUT_S
            return [{
                "kind": "hang", "layer": "L1", "dedup": "hang:timeout",
                "detail": (f"guest did not finish before the "
                           f"{ceiling}s QEMU timeout (killed "
                           f"after {r.dur:.1f}s); boot was cut mid-op-list, so "
                           f"the L2 tail and the L3 remount dump are "
                           f"discarded for this round")}]
        if (r.dur is not None and r.timeout_s
                and r.dur >= r.timeout_s + config.BOOT_TIMEOUT_GRACE_S):
            return [{
                "kind": "hang", "layer": "L1", "dedup": "hang:timeout",
                "detail": (f"guest ran {r.dur:.1f}s, past the "
                           f"{r.timeout_s + config.BOOT_TIMEOUT_GRACE_S}s "
                           f"ceiling; L2 tail and L3 result discarded for this "
                           f"round")}]
        return []
