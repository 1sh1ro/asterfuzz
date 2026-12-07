"""L1 diagnostics from the guest console and the executor's timeout."""

import re
from dataclasses import dataclass

from .. import config
from ..base import Oracle


# These are emitted by the kernel panic handler and the OSTD fallback handler.
PANIC_SIGNS = (
    "Uncaught panic",
    "Non-resettable panic!",
    "The panic handler panicked",
)

_ANSI_COLOR = re.compile(r"\x1b\[[0-9;]*m")
_LOG_PREFIX = r"[ \t]*(?:\[[ \t]*\d+(?:\.\d+)?\][ \t]*)?(?:ERROR[ \t]*:[ \t]*)?"
_EARLY_HEADERS = "|".join(re.escape(marker) for marker in PANIC_SIGNS[1:])
_PANIC_HEADER = re.compile(
    rf"^{_LOG_PREFIX}(?:(?P<main>{PANIC_SIGNS[0]}):[ \t]*\r?$"
    rf"|(?P<early>{_EARLY_HEADERS})(?=[ \t\r\n]|$))",
    re.MULTILINE,
)
_PANIC_LOCATION = re.compile(r"at (.+\.rs):(\d+)(?::\d+)?")


# What went wrong, independent of where it went wrong.
#
# A panic is identified by *what went wrong*, which is a property of the bug
# rather than of the file it currently lives on. The line number is still
# recorded in the report, because that is what a human needs in order to look
# -- but it is not the identity: line numbers move whenever anything is
# inserted above the panic, and upstream moved parse_gpt a few lines without
# fixing any of its three bugs, which made a line-keyed baseline report every
# case both new and vanished at once.
#
# Ordered: `unwrap` and `expect` come last because nearly every Rust panic
# ends in a note mentioning them, and matching those first would file an
# arithmetic overflow as an unwrapped Option.

PANIC_KINDS = (
    ("divide by zero", "divide-by-zero"),
    ("division by zero", "divide-by-zero"),
    ("attempt to subtract with overflow", "sub-overflow"),
    ("attempt to add with overflow", "add-overflow"),
    ("attempt to multiply with overflow", "mul-overflow"),
    ("index out of bounds", "index-oob"),
    ("slice index starts at", "slice-oob"),
    ("range end index", "slice-oob"),
    ("no entry found", "unwrap-none"),
    ("unwrap", "unwrap-none"),
    ("expected", "expect-none"),
)

# A panic that unwraps a failed Result carries the error value in its
# message: "called `Result::unwrap()` on an `Err` value: InvalidArgs". Two
# different failures unwrapped at the same place are two different bugs --
# a read that failed because the device was too short is not the same defect
# as a read that failed because the offset was out of range -- so the error
# value is part of the kind.
_UNWRAP_ERROR = re.compile(
    r"(?:unwrap|expect)\(\)[^\n]*?value:\s*(?P<err>[A-Z][A-Za-z0-9]*)"
)
_UNWRAP_ERRNO = re.compile(r"errno:\s*(?P<errno>[A-Z][A-Z0-9_]*)")
_ASSERT_HEAD = re.compile(
    r"^(?P<prefix>assertion(?:\s+`[^`]+`)?\s+failed)(?::\s*(?P<expr>.+))?$"
)
_SX_LINE = re.compile(r"\[SX\s+(\d+)\]\s+(\S+)")


def panic_kind(message: str) -> str:
    """The stable half of a panic: what went wrong, not where.

    Ordering matters -- `unwrap` and `expect` are last because nearly every
    Rust panic message ends in a note mentioning them, and matching those
    first would classify an arithmetic overflow as an unwrapped Option.
    """
    low = message.lower()
    for needle, kind in PANIC_KINDS:
        if needle in low:
            break
    else:
        kind = "other"
    if kind in ("unwrap-none", "expect-none"):
        err = _UNWRAP_ERROR.search(message)
        if err:
            errno = _UNWRAP_ERRNO.search(message, err.end())
            if errno:
                kind = "%s:%s:%s" % (kind, err.group("err"), errno.group("errno"))
            else:
                kind = "%s:%s" % (kind, err.group("err"))
    return kind

# The allocator emits this diagnostic immediately before aborting. It is the
# allocator's own refusal, not a panic, and it carries the same reading as
# `_RESOURCE_ERROR` below: the guest could not get memory.
_RESOURCE_ABORT = re.compile(
    rf"^{_LOG_PREFIX}Heap allocation error, layout[ \t]*=", re.MULTILINE,
)
# Keep standalone machine fault records for cases with no Rust panic report.
_MACHINE_FAULT = re.compile(
    rf"^{_LOG_PREFIX}(?P<fault>"
    r"EXCEPTION:[ \t]*(?:Double|Page|General Protection)[ \t]+Fault"
    r"|Double Fault|General protection fault|invalid opcode|Triple fault)"
    r"(?::[^\r\n]*)?[ \t]*\r?$",
    re.MULTILINE | re.IGNORECASE,
)

# The guest's memory manager cannot hand out more memory and says so with an
# error value rather than with a panic: the Asterinas `Error` enum carries a
# `NoMemory` variant, and the kernel propagates it verbatim
# ("spawn task failed: NoMemory"). A panic whose message ends in that error
# is the guest's allocator refusing -- a fact about the run, not a kernel
# defect.
#
# The shape is the discriminator, and it is what keeps the kernel-crash
# reading available. A panic raised inside a kernel allocation path reads
# differently ("failed to allocate a page table", "out of memory while
# mapping the stack"), and stays a crash: a kernel that over-committed, or a
# page-fault path that allocates without bound, is a kernel bug even though
# the words are the same.
_RESOURCE_ERROR = re.compile(
    r"(?:^|:[ \t]*)(?:NoMemory|OutOfMemory|out of memory)[ \t]*[.!]?$",
    re.IGNORECASE,
)

# The kinds that enter the crash corpus: the guest died, and the console next
# to it is the evidence that is kept. `resource` is deliberately not one of
# them -- an exhausted guest allocator is not a kernel crash, and the
# runner's crash-corpus filter (runner/main.py) keys on these kinds.
CRASH_KINDS = ("crash", "hang")

# The kind a resource-exhaustion observation carries. It is a finding of its
# own, not a crash: it says the guest ran out of memory, not that the kernel
# misbehaved.
RESOURCE_KIND = "resource"


@dataclass(frozen=True)
class PanicReport:
    marker: str
    message: str = ""
    location: tuple[str, int] | None = None


def parse_panic(console: str) -> PanicReport | None:
    """Find a native panic record, including a record cut short by guest exit."""
    console = _ANSI_COLOR.sub("", console)
    header = _PANIC_HEADER.search(console)
    if header is None:
        return None
    if header.group("early"):
        return PanicReport(header.group("early"))

    # The normal handler indents its continuation lines. Keep the source
    # location within this record and stop at its CPU/thread line.
    message = []
    for line in console[header.end():].splitlines()[1:]:
        if not line.startswith(("\t", " ")):
            break
        field = line.strip()
        if field.startswith("on CPU "):
            break
        location = _PANIC_LOCATION.fullmatch(field)
        if location:
            return PanicReport(
                header.group("main"), "\n".join(message),
                (location[1], int(location[2])),
            )
        if field:
            message.append(field)
    return PanicReport(header.group("main"), "\n".join(message))


def is_resource_exhaustion(report: PanicReport) -> bool:
    """Is this panic the guest's allocator refusing rather than a kernel bug?

    Only the last line of the message decides, because that is the line the
    panic carries its own reason on; the lines before it are notes the
    runtime appended.
    """
    lines = [line.strip() for line in report.message.splitlines()
             if line.strip()]
    if not lines:
        return False
    return bool(_RESOURCE_ERROR.search(lines[-1]))


def _panic_signature(report: PanicReport, prefix: str = "crash:",
                     label: str = "panic signature") -> tuple[str, str]:
    site = ""
    path = ""
    if report.location:
        source, line = report.location
        root = re.search(r"(?:^|/)((?:kernel|ostd)/.+)$", source)
        path = root[1] if root else source.rsplit("/", 1)[-1]
        site = f" at {path}:{line}"

    # The key is the file plus what went wrong. It used to be the file plus
    # the headline truncated at its first colon, which filed two different
    # bugs under one key: "attempt to divide by zero" at partition.rs:223
    # (entry size 0) and the same message at partition.rs:224 (entry size
    # 1024) produced the same key, so the second bug was never reported as
    # new. Truncating at the colon also collapsed `unwrap InvalidArgs` and
    # `unwrap BadFd` -- different bugs, one key -- and left the key reading
    # as "called `Result", which names neither.
    #
    # `panic_kind` is the classification canary already uses
    # (tools/canary.py), so both tools file a panic the same way and a
    # signature means the same thing in the run report and in the baseline.
    headline = report.message.partition("\n")[0]
    parts = [path]
    if report.message:
        kind = panic_kind(report.message)
        # "other" means the classifier did not recognise the panic, so the
        # headline is the only thing left to tell two such panics apart.
        # It carries no line number, so it stays stable when the code moves.
        if kind == "other":
            am = _ASSERT_HEAD.match(headline.strip())
            if am:
                expr = " ".join((am.group("expr") or "").split())[:80]
                if expr:
                    if "`" in am.group("prefix"):
                        expr = re.sub(r"\b(?:0x[0-9a-fA-F]+|\d+)\b", "N", expr)
                    kind = f"{am.group('prefix')}: {expr}"
                else:
                    kind = am.group("prefix")
            else:
                kind = headline.partition(":")[0].strip() or kind
        parts.append(kind)
    identity = ":".join(part for part in parts if part)
    key = prefix + (identity or report.marker)
    description = f" -- {headline}" if headline else ""
    return key, f"{label}: {report.marker}{description}{site}"


def panic_signature(console: str, keyword: str) -> tuple[str, str]:
    """Return a stable signature for a panic or a truncated saved log."""
    return _panic_signature(parse_panic(console) or PanicReport(keyword))


class CrashOracle(Oracle):
    """Report a native kernel panic or a standalone fatal diagnostic.

    A panic whose message is the guest's allocator refusing is not a kernel
    bug, so it is reported under its own kind (`resource`) instead of
    `crash`. Both are reported; only one of them is a crash.
    """

    name = "l1.crash"
    layer = "L1"
    kind = "crash"
    gate = "always"

    def check(self, r):
        panic = parse_panic(r.console)
        if panic:
            if is_resource_exhaustion(panic):
                key, detail = _panic_signature(
                    panic, prefix="resource:", label="resource exhaustion")
                return [{"kind": RESOURCE_KIND, "layer": "L1",
                         "dedup": key, "detail": detail}]
            key, detail = _panic_signature(panic)
            return [{"kind": "crash", "layer": "L1",
                     "dedup": key, "detail": detail}]

        console = _ANSI_COLOR.sub("", r.console)
        if _RESOURCE_ABORT.search(console):
            return [{"kind": RESOURCE_KIND, "layer": "L1",
                     "dedup": "resource:Heap allocation error",
                     "detail": "guest allocator aborted after allocation failure"}]
        fault = _MACHINE_FAULT.search(console)
        if fault:
            word = fault["fault"]
            key = "crash:fault:" + word.lower().replace(" ", "-")
            if word.lower() == "triple fault":
                key = "crash:Triple fault"
            return [{"kind": "crash", "layer": "L1",
                     "dedup": key, "detail": f"machine fault: {word}"}]
        return []


def _hang_site(r) -> tuple[str, str]:
    """Classify where a hung guest stalled so distinct hangs do not collapse.

    Returns `(dedup_key, detail_suffix)`. When no console output is available
    (e.g. a minimal mock round or an immediate QEMU kill before serial output),
    falls back to `hang:timeout`.
    """
    console = _ANSI_COLOR.sub("", getattr(r, "console", "") or "")
    if not console.strip():
        return "hang:timeout", ""
    if "[FDONE]" in console:
        return "hang:shutdown", " during shutdown after [FDONE]"
    if "[SXEND]" in console:
        if (("[LS_START]" in console and "[LS_END]" not in console)
                or ("[CT_START]" in console and "[CT_END]" not in console)):
            return "hang:post-scan", " during post-remount scan"
        return "hang:post", " after [SXEND]"
    sx_matches = list(_SX_LINE.finditer(console))
    if "[SXBEGIN]" in console or sx_matches:
        last_idx = int(sx_matches[-1].group(1)) if sx_matches else -1
        last_name = sx_matches[-1].group(2) if sx_matches else None
        ops = getattr(r, "ops", None) or ()
        next_idx = last_idx + 1
        if 0 <= next_idx < len(ops):
            op_name = getattr(ops[next_idx], "name", None)
            if op_name:
                return f"hang:op:{op_name}", f" in op{next_idx} ({op_name})"
        if last_name:
            return f"hang:after:{last_name}", f" after op{last_idx} ({last_name})"
        return "hang:op:unknown", " during syscall execution"
    if "[LS0_START]" in console and "[LS0_END]" not in console:
        return "hang:pre-scan", " during pre-program scan"
    if "[X0]" in console or "[SXBOOT]" in console:
        return "hang:pre-run", " before [SXBEGIN]"
    return "hang:boot", " during guest boot"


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
    gate = "always"

    def check(self, r):
        if r.hung:
            # The ceiling that actually applied, not the configured default: a
            # caller that passes its own timeout (an acceptance probe uses 25s)
            # otherwise gets a message naming 150s and a duration that
            # contradicts it.
            ceiling = r.timeout_s or config.BOOT_TIMEOUT_S
            # `dur` is what the caller measured, and a caller that only knows
            # the guest was killed (a replay from a saved console, an
            # acceptance probe) has no duration to report. Formatting it
            # unconditionally raised TypeError inside the oracle, which took
            # the whole verdict down -- a crash in the checker, not in the
            # kernel under test.
            took = f" after {r.dur:.1f}s" if r.dur is not None else ""
            dedup, where = _hang_site(r)
            return [{
                "kind": "hang", "layer": "L1", "dedup": dedup,
                "detail": (f"guest did not finish before the "
                           f"{ceiling}s QEMU timeout{took}{where}; boot was cut "
                           f"mid-op-list, so the L2 tail and the L3 remount "
                           f"dump are discarded for this round")}]
        if (r.dur is not None and r.timeout_s
                and r.dur >= r.timeout_s + config.BOOT_TIMEOUT_GRACE_S):
            dedup, where = _hang_site(r)
            return [{
                "kind": "hang", "layer": "L1", "dedup": dedup,
                "detail": (f"guest ran {r.dur:.1f}s, past the "
                           f"{r.timeout_s + config.BOOT_TIMEOUT_GRACE_S}s "
                           f"ceiling{where}; L2 tail and L3 result discarded "
                           f"for this round")}]
        return []
