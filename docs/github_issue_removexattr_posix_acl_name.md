# `removexattr` applies the `system.*` privilege check to POSIX ACL names, so removing an unset ACL reports `EPERM` where Linux reports success

## Summary

Linux intercepts the two POSIX ACL attribute names — `system.posix_acl_access`
and `system.posix_acl_default` — *before* namespace dispatch. Removing either
one is therefore defined to succeed even when no ACL is set, because ACLs are not
xattrs and "there was nothing to remove" is not an error.

Asterinas applies the generic `system.*` handling instead and returns `EPERM`.

| | result |
|---|---|
| Linux | `0` (success) |
| Asterinas | `1` (`EPERM`) |

## Reproduction

Loop-mount the seed image on the host, call as uid 1000 (the owner of every
file in it, and the uid the guest's `setresuid` sequence ends at), and issue the
same calls in the guest.

```c
removexattr("/mnt/d1/a_rw", "system.posix_acl_access");
```

The file has no xattrs at all. Full name-space sweep on real Linux, same image,
same uid, file and directory alike:

| name | `getxattr` | `removexattr` |
|---|---|---|
| `user.foo` | `ENODATA` | `ENODATA` (61) |
| `system.foo` | `ENODATA` | `ENOTSUP` (95) |
| `trusted.foo` | `ENODATA` | `EPERM` (1) |
| `security.foo` | `ENODATA` | `EPERM` (1) |
| `system.posix_acl_access` | `ENODATA` | **`0`** |
| `system.posix_acl_default` | `ENODATA` | **`0`** |

Every row is reproducible on repeat runs. Only the two ACL names are out of line,
and the shape of the answer is diagnostic:

* `system.foo` is `EOPNOTSUPP`, not `EPERM` — on ext2 the `system.*` namespace is
  simply not registered, so the call is rejected before any privilege check.
* `trusted.foo` and `security.foo` are `EPERM` — those namespaces *are*
  registered but require privilege, and uid 1000 has none.
* The ACL names return success even though their prefix is `system.`, which is
  only possible if the ACL special case runs first.

So Asterinas' `EPERM` matches the answer Linux gives for the *privileged*
namespaces, which is consistent with the ACL names being routed through the
generic `system.*` privilege check instead of being recognised as ACLs.

## What Linux does, and why

`system.posix_acl_access` and `system.posix_acl_default` are synthesised by the
POSIX ACL layer, not stored as ordinary attributes. `getxattr` still reports
`ENODATA` for them when no ACL is set, because *reading* has no meaningful
success value. Removing one does: `remove_xattr` on an ACL name is defined to
succeed whether or not an ACL was present, because the operation's contract is
"make sure no ACL is set here", and it already is.

This is also why the two operations legitimately disagree, and why a model that
reuses `getxattr` semantics for `removexattr` will predict `ENODATA` here and be
wrong. That is what the fuzzer's model did before this was measured.

## Suggested fix

Match the ACL names before the namespace dispatch in `removexattr` (and
`setxattr`), treating "remove a POSIX ACL" as success when no ACL is present,
and leaving ordinary `system.*` names on their current path. A file that has
`system.posix_acl_access` set should still have it removed for real rather than
silently accepted.

## How this was found

Coverage-guided syscall-sequence fuzzing (LibAFL + a QEMU TCG plugin) against a
mounted ext2 image, with a Python model predicting each return value. The
finding arrived as `removexattr:61:1` — the model expected `ENODATA`, the guest
returned `EPERM` — and was reduced by replaying the exact calls on the server's
own Linux with the seed image loop-mounted.

See `README.md` for the campaign and `docs/` for the sibling xattr ordering
report.