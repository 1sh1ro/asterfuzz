# Under memory pressure, fork panics the kernel instead of returning `EAGAIN`

## Summary

A task spawn that cannot allocate its kernel stack panics the whole kernel.
The kernel stack allocation is fallible, but the only caller turns the failure
into an `expect`:

```rust
// kernel/core/src/thread/task.rs:27 — returns Task, not Result
pub(crate) fn create_new_user_task(
    user_ctx: Box<UserContext>,
    thread_ref: Arc<Thread>,
    thread_local: ThreadLocal,
) -> Task {
    ...
    TaskOptions::new(move || { ... })
        .data(thread_ref)
        .local_data(thread_local)
        .build()
        .expect("spawn task failed")        // ← here
}
```

and `ostd`'s builder allocates the kernel stack as its very first step:

```rust
// ostd/src/task/mod.rs:213
let kstack = KernelStack::new_with_guard_page()?;   // -> Err(Error::NoMemory)
```

`ostd::Error::NoMemory` already maps to `Errno::ENOMEM`
(`kernel/core/src/error.rs:199`), so every layer below this point reports the
failure properly. It stops at the spawn, and the spawn is on the `fork`/`clone`
path.

On Linux a `fork` that cannot get memory returns `EAGAIN`/`ENOMEM` to the
caller and the system carries on. Here the entire kernel dies, so any process
that can consume memory can kill the machine with its next `fork`.

## Why it is structural, not a forgotten `?`

`PosixThreadBuilder::build` produces the task inside `Arc::new_cyclic`, because
the `Thread` it constructs needs a `Weak<Task>` pointing at the task being
created:

```rust
// kernel/core/src/process/posix_thread/builder.rs:181
Arc::new_cyclic(|weak_task| {
    let thread = Arc::new(Thread::new(weak_task.clone(), ...));
    ...
    task::create_new_user_task(user_ctx, thread, thread_local)   // must be a Task
})
```

The closure has to return a `Task`, so `?` cannot be used inside it and there
is no placeholder `Task` to return on failure. Making this path fallible means
changing how the cycle is initialised, which is why it is reported here rather
than patched.

## Reproduction

Measured on Asterinas `54f0ac2f7`, QEMU 6.2, KVM, `-m 1G`, an 8 MiB ext2
image. The workload is a syscall program that writes; the guest explains itself:

```
[SX 59] pwrite64 r=4096 e=0
[SX 60] openat r=-21 e=21
umount: can't unmount /mnt: No space left on device
ERROR: Uncaught panic:
	spawn task failed: NoMemory
	at /home/ubuntu/asterinas/kernel/core/src/thread/task.rs:135
	on CPU 0 by thread Some(Thread { ... fair: FairAttr { weight: 1024, ... vruntime: 66850222738 } })
```

The `mount` right after the failed `umount` starts a busybox child, and that
is the `fork` whose kernel stack cannot be allocated.

Independently reproduced 8 times across two campaigns (8 parallel fuzz
instances × 60–80 rounds each), from four different instances, and again by
booting the saved `(program, image)` pair on its own. The panicking program is
61 syscalls long and is attached by the fuzzer's crash dump; the shortest
reproduction path found so far is "dirty more pages than the guest has RAM,
then fork".

## Why memory runs out

There is no page reclaim in this tree: `grep -rniE "fn reclaim|kswapd|shrink_"`
over `ostd/src` and `kernel/core/src` finds only the boot-time
`reclaimable_memory_region()`. File writes therefore accumulate in the page
cache until the frame allocator has nothing left, which is exactly the state
the console above shows (the superblock still reports free blocks, the writes
have not been written back, and `umount` cannot flush them).

## Impact

- Unprivileged denial of service: a process only has to make memory tight,
  then call `fork`/`clone`. No privilege, no filesystem corruption, no
  malformed image.
- It also removes the last-resort failure mode that a filesystem reaching
  `ENOSPC` under memory pressure would otherwise have: instead of the attacker's
  fork failing, the kernel panics.

## Direction (for discussion)

The failure has to be reported to the caller of `fork`. Three shapes this
could take, none of them small:

1. Break the cycle: allocate the `Task` first with a weak slot that is filled
   afterwards, so `create_new_user_task` can return `Result` and `clone` can
   answer `EAGAIN`.
2. Reserve the kernel stack before entering `Arc::new_cyclic`, and pass it in.
3. Keep task creation infallible by construction: reserve a small pool of
   kernel stacks at boot so the allocation cannot fail (trades the panic for a
   limit on the number of tasks, which is what a `RLIMIT_NPROC`-style cap
   would do anyway).

A regression test can be written without the fuzzer: allocate memory until a
`fork` reports failure, and assert the guest is still alive afterwards. With
the current code that test panics.

---

*Found by [asterfuzz](../../README.md), which fuzzes syscall sequences against
ext2 images and judges each round on five layers (crash, errno, content,
leak, crash consistency). The crash layer saw
`spawn task failed: NoMemory` and the campaign kept the console, program and
image that produced it.*
