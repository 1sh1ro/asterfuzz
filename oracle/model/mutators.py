"""The calls that change the filesystem or the descriptor table.

Two things need to know this list, and they need it for opposite reasons.

The model's replay uses it to say whether a call *could* have changed state
if it had succeeded. That is a property of the call, not of what either side
did with it: a `mkdirat` the model predicted to fail and the guest performed
moves the guest's filesystem and not the model's, and the two have then
diverged even though the model's fingerprint never changed.

The L2 oracle uses it to decide when a divergence has desynchronised the
model from the kernel. A divergence on a pure query is a local fact -- report
it and keep going -- while a divergence on a call that may have changed
state means every prediction after it is arithmetic on a fiction.

The list is deliberately generous. A call that turns out to be harmless
costs the run a few later verdicts; a call that is missing from the list
costs it a false finding.
"""

# Calls that create, remove, move or resize a name, or change an inode's
# attributes.
NAMESPACE_MUTATORS = frozenset({
    "mkdirat", "mkdir", "unlinkat", "unlink", "renameat", "renameat2",
    "rename", "linkat", "link", "symlinkat", "symlink", "mknodat", "mknod",
    "mknodat2", "truncate", "ftruncate", "fallocate",
    "chmod", "fchmod", "fchmodat", "fchmodat2",
    "chown", "fchown", "lchown", "fchownat",
    "utimensat", "futimensat", "utimes", "utime", "futimesat",
    "setxattr", "lsetxattr", "fsetxattr",
    "removexattr", "lremovexattr", "fremovexattr",
    "creat",
})

# Calls that change the descriptor table: they open, duplicate, move or close
# a descriptor.
DESCRIPTOR_MUTATORS = frozenset({
    "open", "openat", "openat2", "open_by_handle_at",
    "close", "close_range",
    "dup", "dup2", "dup3",
    "fcntl",
})

# Calls that change the process's credentials or its group memberships. A
# divergence here means the model and the kernel disagree about who the
# program is, and every later permission check depends on the answer.
CREDENTIAL_MUTATORS = frozenset({
    "setuid", "setreuid", "setresuid",
    "setgid", "setregid", "setresgid",
    "setfsuid", "setfsgid",
})

# Calls that change a file's contents.
CONTENT_MUTATORS = frozenset({
    "write", "pwrite64", "writev", "pwritev",
    "sendfile", "copy_file_range", "splice", "tee",
    "ftruncate",
})


def is_mutating(name: str) -> bool:
    """Could this call have changed the filesystem, the descriptor table or
    the program's identity if it had succeeded?"""
    return (name in NAMESPACE_MUTATORS
            or name in DESCRIPTOR_MUTATORS
            or name in CREDENTIAL_MUTATORS
            or name in CONTENT_MUTATORS)
