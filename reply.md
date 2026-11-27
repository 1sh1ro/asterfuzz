Connected to `172.28.102.14:8082` with the key you gave — it works. The box is **64 cores, 503 GB RAM, `/dev/kvm` present, QEMU 8.2.2**, so real KVM, not TCG.

I set up a separate workdir (`/home/ubuntu/afkvm`) and ran the whole flow there: engine built from the snapshot PR, the coverage ISO, a real campaign, and the isolation check.

## Per-round cost under KVM

```
[afl] round: stop=0.001 loadvm=0.264 write=0.015 guest=0.565 export=0.009
```

| | time |
|---|---|
| cold boot to `[FDONE]` | 4.74 s |
| **a snapshot round** | **0.83 s** |
| with minicov on | 2.0 s (the extra ~1.2 s is reading a 14 MB coverage blob back) |

For comparison, the same measurement under TCG on `122` was 1.4 s/round, and a cold boot there is 7.6 s.

## Throughput comes from parallelism, not from a fast round

A 0.83 s round is not fast by itself. syzkaller's speed is many parallel workers, so that is what I measured — independent engines side by side on the 64-core box:

| workers | executions | wall | throughput |
|---|---|---|---|
| 8 | 504 | 81 s | 6.2 exec/s |
| 24 | 1512 | 156 s | 9.7 exec/s |
| 48 | 3024 | 261 s | **11.6 exec/s** |

At 48 workers the load average is 72 on 64 cores, so ~12 exec/s is where this machine saturates.

**But the engine has no worker scheduler.** Those numbers come from running several engine *processes*; the engine itself is single-threaded and every worker keeps its own corpus. That is the next thing to build, and it is the part that actually gets to syzkaller-like iteration.

## Two real bugs this found

Running the coverage path on the KVM box turned up two defects that made every snapshot round a coverage miss — a snapshot run was blind no matter what the kernel said:

**The round stopped before the coverage marker.** The kernel prints `#### Coverage: <ptr> <len>` *after* the guest's `[FDONE]`, on its way out. The round waited for `[FDONE]` and read the console there, so the marker had not arrived yet. `coverage_dumps=1/60`.

**The dump was read back too early.** `monitor_memsave_live` sent `memsave`, slept 800 ms, and the caller then checked the file's size and threw the blob away if it did not match. The blob is ~14 MB and on a loaded machine the write takes well over a second, so the check failed and the dump was discarded.

Both are fixed (PR #59, commit `e6484e44`):

```
[afl] seed pass done: corpus=29 funcs=37024 feats=52729
[afl] done: boots=63 corpus=53 distinct_findings=12 functions_covered=37145
      fuzzer_added=894 features_covered=54390 fuzzer_added_features=4859
      coverage_dumps=63/63
```

Every round now dumps its blob, the corpus grows, and the fuzzer added 4859 features the baseline did not have.

`ASTERFUZZ_TRACE_ROUND=1` prints the per-round phase breakdown; that is what showed the round's cost is `loadvm` 0.26 s + guest 0.57 s, and that the coverage readback is the difference between 0.8 s and 2.0 s a round.

## The isolation check passes on the KVM box too

```
SNAPSHOT ISOLATION OK: 5 restores, filesystem and RAM clean each round
```

## Things I had to fix on that box, in case you hit them

- **`qemu-img` was not installed** — only `qemu-system-*`. The snapshot path needs it for the qcow2 overlay and the post-image export. `apt-get` has no working mirrors there, so I copied a `qemu-img` 8.2.2 that was already on the box into `/usr/local/bin`.
- **The `af14` ISO does not boot the initramfs** — it boots `sh -l` instead, so the guest never prints `[X0] up` and the snapshot point is never reached. I used the ISO built for the current `sysexec` instead.
- **`github.com` and `crates.io` are unreachable** from that box, so the engine could not be built there. I built it on `122` (x86-64 Linux) and shipped the binary; `qemu-img` and the ISO went the same way.

## What I did not do

- **No worker scheduler in the engine.** The parallel numbers above are several engine processes, not the engine fuzzing in parallel. They do not share a corpus, so they do not converge on coverage the way syzkaller's workers do. This is the gap between "fast" and "syzkaller-like".
- **The parallel throughput numbers are blind** (minicov off). With coverage on, a round costs ~2.0 s instead of 0.8 s, so the same 48 workers would be around 6 exec/s rather than 11.6 — and the 14 MB blob readback is the thing to attack first if you want that number up.
- **The guest-death path is still the `system_reset` case**, not a real kernel panic.
