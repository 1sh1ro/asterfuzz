# `chown` succeeds for an unprivileged user, where Linux reports `EPERM`

## Summary

After dropping to uid 1000, `chown` on a file that uid owns succeeds and hands
the file to a different uid. Linux requires privilege for any `chown` that
actually changes the owner, and reports `EPERM` without it.

| | result |
|---|---|
| Linux | `1` (`EPERM`) |
| Asterinas | `0` (success) |

Measured on both sides on the same seed image, as uid 1000:

```
chown("d1/a_rw", 1001, 1001)   Linux 1    Asterinas 0
```

The file is owned by uid 1000 — the caller. So this is not even the
"change someone else's file" case; an ordinary user is giving away their own
file to any uid they like.

## Why it matters

`chown` is the ordinary way to give up a file, and it is also the first step of
most local privilege escalation: set the owner to your own uid on a file that
some privileged process will later execute or read, then arrange for that
process to touch it. A kernel that lets an unprivileged caller set an arbitrary
owner removes the check that would stop it.

It is also silent in the worst way — the call returns success, so nothing in
the calling program reports a problem.

## Reproduction

Loop-mount the seed image on the host, drop to uid 1000, and issue the same
call in the guest.

```c
setresuid(1000, 1000, 1000);
chown("/mnt/d1/a_rw", 1001, 1001);
```

The kernel source puts the privilege requirement in one place,
`syscall/chown.rs`, which `sys_chown`, `sys_lchown`, `sys_fchown` and
`sys_fchownat` all share. It is worth checking that all four enforce it, not
just the entry point that was reached here.

## Suggested fix

Reject the call unless the caller has privilege, as `inode_change_ok` does in
Linux: changing the owner or the group of a file requires `CAP_CHOWN`, with the
narrow exceptions Linux allows (the owner may change the group to one it is a
member of, and `chown` of a group to the caller's own login group is allowed).

Note that a file's setuid bit is cleared by a `chown`, and only by a `chown`
that actually succeeded. If the check is added after the owner is written
rather than before, a rejected call will still have cleared it.

## How this was found

Coverage-guided syscall-sequence fuzzing (LibAFL + guest minicov under KVM) against a
mounted ext2 image, with a Python model predicting each return value. The
model predicts `EPERM` for an unprivileged `chown`, the guest answered `0`,
and the difference is recorded under the signature `chown:0:1` in
`canary/known-divergences.json`.

The case that found it is `c16-chown-other-file-as-user`. It had been in the
canary for some time reporting "clean", because it was passing `AT_FDCWD` in
the `path` slot — `chown` takes no dirfd — so the guest was answering `EFAULT`
before it ever reached a permission check, and the model was making the same
mistake and agreeing with it. See `docs/` for the sibling xattr report, which
had the identical fault.

See `README.md` for the run.