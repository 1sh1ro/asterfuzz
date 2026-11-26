"""Path normalisation: the one place that decides what a path name means."""

import re


def norm(p: str) -> str:
    """Collapse repeated slashes: Linux resolves "//x" as "/x", and the tree
    keys single-slash paths, so an unnormalized lookup would report ENOENT
    for a path the kernel happily finds -- a manufactured finding."""
    return re.sub(r"/{2,}", "/", p)


def canon(p: str) -> str:
    """Lexically resolve "." and ".." the way path resolution does.

    The kernel walks components and applies ".." to the *resolved* directory
    it has reached, never consulting the filesystem to decide. So this is
    pure string arithmetic, and doing it before the lookup is what lets a
    path like "d1/sub/.." name "d1" instead of being reported ENOENT for a
    directory that plainly exists.

    Stays relative: the tree is keyed relative to the mount point, which is
    the root of the filesystem under test, and "" is that root. Prefixing a
    "/" here keys every lookup to a path the tree does not have, so every op
    comes back ENOENT while the generator cheerfully reports it as found --
    which is what happened before this returned "/" + ...
    """
    out = []
    for part in norm(p).split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if out:
                out.pop()
            continue
        out.append(part)
    return "/".join(out)


def join(base: str, path: str) -> str:
    """A base directory and a path, joined without collapsing a '..'.

    `canon` collapses '..' lexically, which is right for a path whose
    components are all ordinary names -- but a '..' that follows a
    symlink applies to the directory the symlink named, not to the
    component before it. Collapsing it here would answer the question
    before the symlink has been followed.

    So the '..' is kept and the resolution is left to the walk that
    follows symlinks. Measured on Linux 5.15, with `d1/link -> d2/sub`:

        mkdirat(rfd, "d1/link/../b") -> 0, creates d2/b

    The lexical collapse made it d1/b.
    """
    parts = [c for c in norm(path).split("/") if c and c != "."]
    out = [c for c in base.split("/") if c and c != "."]
    out.extend(parts)
    return "/".join(out)


