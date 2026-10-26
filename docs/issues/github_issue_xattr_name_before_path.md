# The `*xattr` syscalls validate the attribute name before resolving the path, so a missing path reports `EOPNOTSUPP` where Linux reports `ENOENT`

## Summary

Every `getxattr` / `setxattr` / `removexattr` variant that takes a path parses and
namespace-checks the **attribute name** first and only then resolves the
**path**. Linux does the opposite: the syscall wrapper resolves the dentry
first, and if that fails it returns `ENOENT` without ever looking at the name.

The two orders agree on almost every call. They part company only when the path
is missing *and* the name is not in a recognised namespace — and then Linux says
`ENOENT` and Asterinas says `EOPNOTSUPP`:

```c
lgetxattr("d1/does_not_exist", "d1", NULL, 0);
```

| | errno | message |
|---|---|---|
| Linux | `2` | `ENOENT` |
| Asterinas | `95` | `EOPNOTSUPP` |

This is the same class as the already-reported `openat` `EISDIR`/`EACCES`
divergence — two checks that both correctly reject the call, ordered the wrong
way round — and it is the same shape as a large fraction of what the fuzzer
currently reports, which is why it is worth fixing rather than filing as a
one-off.

## Why `ENOENT` is the right answer

The name is only ever interpreted *relative to a file*. With no file there is
nothing for `user.comment` or `d1` to be relative to, so the question "is this
name in a namespace the caller may use?" never arises. Linux implements exactly
that: `SYSCALL_DEFINE5(getxattr, ...)` calls `filename_lookup()` and propagates
its error, and only a successful lookup reaches `vfs_getxattr()` →
`xattr_resolve_name()`, which is the only place `EOPNOTSUPP` can originate.

Measured on Linux 6.x, every member of the family, missing path against an
unprefixed name:

| call | errno |
|---|---|
| `lgetxattr(missing, "d1")` | `2` ENOENT |
| `getxattr(missing, "d1")` | `2` ENOENT |
| `lsetxattr(missing, "d1")` | `2` ENOENT |
| `setxattr(missing, "d1")` | `2` ENOENT |
| `lremovexattr(missing, "d1")` | `2` ENOENT |
| `removexattr(missing, "d1")` | `2` ENOENT |

And with the path present, so the name check is what fires:

| call | errno |
|---|---|
| `lgetxattr("f2", "d1")` | `95` EOPNOTSUPP |
| `lgetxattr("f2", "user.comment")` | succeeds |

An xattr name with no `.` belongs to no namespace, which is what `EOPNOTSUPP`
correctly reports — but only once there is a file to report it about.

## Root cause

`kernel/core/src/syscall/getxattr.rs:95-100`:

```rust
let name_cstr = read_xattr_name_cstr_from_user(name_ptr, user_space)?;
let name_str = name_cstr.to_string_lossy();
let xattr_name = parse_xattr_name(name_str.as_ref())?;          // EOPNOTSUPP
check_xattr_namespace(xattr_name.namespace(), ctx)/* ... */?;
let path = lookup_path_for_xattr(&file_ctx, ctx)?;               // ENOENT, too late
```

`parse_xattr_name` is the only source of `EOPNOTSUPP` in this path
(`setxattr.rs:219-227`):

```rust
let xattr_name = XattrName::try_from_full_name(name_str)
    .ok_or_else(|| Error::with_message(Errno::EOPNOTSUPP, "invalid xattr namespace"))?;
```

The same inversion appears in:

- `kernel/core/src/syscall/setxattr.rs:115-125`
- `kernel/core/src/syscall/removexattr.rs:63-68`

`listxattr` is **not** affected: it has no name argument, and
`listxattr.rs:93` resolves the path first. The `f*` variants are not affected
either — they already hold a file handle, so there is no path to resolve.

Note also that `getxattr.rs:98` maps a failed `check_xattr_namespace` to
`ENODATA`, which is also order-dependent: against a missing path it currently
yields `ENODATA` rather than `ENOENT`. Moving the lookup up fixes that too.

## How it was found

The syscall-sequence fuzzer reported it as `lgetxattr:2:95` — model expected
`ENOENT`, guest answered `EOPNOTSUPP`. The finding carries no
`[model state differs from here on]` marker, so the model's view of the
filesystem still matched at that op, which is what made it worth reducing.

Reduced to four syscalls from the corpus entry that produced it
(`asterafl` iteration 8, truncated after the offending op):

```
[SX 0] openat     r=-21 e=21
[SX 1] setresuid  r=0   e=0
[SX 2] close      r=-9  e=9
[SX 3] lgetxattr  r=-95 e=95     <- Linux: -2 (ENOENT)
```

with the arguments fully valid: path `mFgys0Fbu7zsbkmu` (nonexistent), name
`d1` (a legal `user`-namespace name as far as the caller knows — the point is
that Linux never gets far enough to judge it).

## Suggested fix

Hoist the path resolution above the name handling in all three files. The
lookup has no dependency on `xattr_name`, so this is a pure reorder.

`getxattr.rs`:

```rust
     let name_cstr = read_xattr_name_cstr_from_user(name_ptr, user_space)?;
     let name_str = name_cstr.to_string_lossy();
     let xattr_name = parse_xattr_name(name_str.as_ref())?;
     check_xattr_namespace(xattr_name.namespace(), ctx).map_err(|_| Error::new(Errno::ENODATA))?;

     let path = lookup_path_for_xattr(&file_ctx, ctx)?;
```

becomes

```rust
+    // Linux resolves the path before it looks at the name: the syscall
+    // wrapper's filename_lookup() failure is propagated as ENOENT, and
+    // vfs_getxattr() -- the only source of EOPNOTSUPP -- is never reached.
+    // Checking the name first reports EOPNOTSUPP for a file that is not
+    // there, which also hides the ENOENT the caller needs to create it.
+    let path = lookup_path_for_xattr(&file_ctx, ctx)?;
+
     let name_cstr = read_xattr_name_cstr_from_user(name_ptr, user_space)?;
     let name_str = name_cstr.to_string_lossy();
     let xattr_name = parse_xattr_name(name_str.as_ref())?;
     check_xattr_namespace(xattr_name.namespace(), ctx).map_err(|_| Error::new(Errno::ENODATA))?;
-
-    let path = lookup_path_for_xattr(&file_ctx, ctx)?;
```

`setxattr.rs` and `removexattr.rs` get the same hoist, with their own
`check_xattr_namespace` call sites.

One consequence worth deciding on explicitly: hoisting the lookup means
`setxattr` on a missing path now fails with `ENOENT` *before* `XATTR_CREATE`'s
"attribute already exists" check, and before the `E2BIG` value-length check.
That is the order Linux uses, and callers depend on it — `EEXIST` must not be
reachable for a path that does not exist — but it does move the `E2BIG` and
`EEXIST` checks behind a filesystem access on every `setxattr`.
