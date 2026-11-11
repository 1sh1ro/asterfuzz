"""POSIX permission arithmetic shared by every path-taking handler."""


def can(uid: int, node: dict, bit: str) -> bool:
    """POSIX mode-bit permission check (owner/group/other, group skipped).

    Root's one carve-out is the execute bit, and it is narrower than it looks.
    `inode_permission` refuses MAY_EXEC when the inode is a *regular file* with
    no execute bit in any class -- that is the "file mode 0644 is not
    executable" rule -- and there is no equivalent rule for directories or
    devices.  A directory with mode 0000 is still searchable by root.

    Getting that wrong is not hypothetical: the seed image has /d1 at mode
    0000, and the canary's mkdir-in-/d1 case came back reporting EACCES for
    root, which is a finding manufactured entirely by this function.  Two
    other cases inherited the same wrong answer, one of them cascading into a
    bogus ENOENT for the unlink of a directory the model believed it had
    failed to create.
    """
    if uid == 0:
        return not (bit == "x" and node["type"] == "file") or \
            bool(node["mode"] & 0o111)
    if node["uid"] == uid:
        return bool(node["mode"] & (0o400 if bit == "r" else
                                    0o200 if bit == "w" else 0o100))
    return bool(node["mode"] & (0o040 if bit == "r" else
                                0o020 if bit == "w" else 0o010))


def sticky_blocks(uid: int, dir_node: dict, child: dict) -> bool:
    if not (dir_node["mode"] & 0o1000):
        return False
    return not (uid == 0 or uid == dir_node["uid"] or uid == child["uid"])


