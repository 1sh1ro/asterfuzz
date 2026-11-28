# tools

Index of the tooling, grouped by what it is for. The CI workflows call ten of
these directly (`canary.py`, `cmin.py`, `reach.py`, `select_cases.py`,
`operators.py`, `verify_seed.py`, `draft_issues.py`, `mkseed2.sh`,
`mkcanary.py`, `smoke.sh`); the rest are for a human at a shell.

## The judging path — what CI runs

| Tool | What it does |
|---|---|
| `canary.py` | Replay the 40 frozen cases, judge them against the committed baseline, report new signatures |
| `cmin.py` | Distill a grown corpus by set cover (`--apply` copies the kept seeds with their sidecar files) |
| `draft_issues.py` | One Markdown issue draft per new signature — drafts only, opening is a human decision |
| `select_cases.py` | Which canary cases replay for a set of changed kernel paths |
| `reach.py` | Which syscalls can reach which kernel functions (generates `ci/reach.json`) |
| `operators.py` | The operator knowledge base: extract / draft / validate / plan against kernel sources |

## Routing a diff

| Tool | What it does |
|---|---|
| `diff_router.py` | Turn a kernel diff into a mutation budget: line ranges per file → domain rules (`ci/domain-map.json`) → reachable syscalls (`ci/reach.json`) → image/program weights. Files that reach no syscall push the weight to the image dimension; `--changed` routes paths without line ranges, `--json` for a machine-readable plan |

## Seeds and images

| Tool | What it does |
|---|---|
| `mkseed2.sh` | Build the 8 MB mutation-tuned ext2 image (permission ladder, sticky dir, xattrs, link sets) |
| `verify_seed.py` | Check the built image against the modes/types/owners its builder declares — the check that caught a delivered image with three inodes at mode 0 |
| `mkcanary.py` | (Re)generate the canary case programs |
| `seedan.py` | Standalone ext2 structural dumper: walk and print any image |
| `mkgeom.py` | Build geometry-variant seed images (the sweep that showed geometry is not a coverage lever) |
| `mkbatch.py` | Build the batch workload image (sysexec's `AFBATCH1` TOC) for the single-boot corpus replay |
| `mkiso.py` | Splice an initramfs into an existing coverage ISO at the ISO9660 level, under the size constraint grub imposes |
| `dumpsys.py` | Emit the engine's syscall table and operator values from `oracle/syscalls.py` and `ci/operators.json`, and a seed corpus from a directory of `.prog` files |
| `exfat_poke.py` | Structural exFAT pokes with checksum recompute (the same code the `--fs exfat` mutator uses; the hand-run entry point) |

## Coverage and blobs

| Tool | What it does |
|---|---|
| `blobfeatures.py` | Turn a raw profraw blob into a feature set (the engine's own novelty unit) |
| `blobnames.py` | Function names covered by a blob |
| `linecov.py` / `depthcov.py` | Line- and depth-level coverage reports |
| `exec_decomp.py` | Decompose a boot into its parts (cold boot, teardown, memsave) |
| `fsreplay.py` | Replay a recorded round through the model without booting |

## Reproduction and minimisation

| Tool | What it does |
|---|---|
| `minimize.py` | Shrink one finding's program in two phases, split the way syz-repro splits them: syntactic (drop unreferenced variables, no boot) then semantic (halving-granularity chunk deletion, then single-op passes in both directions, one boot per candidate). 40 → 3 ops and 49 → 3 variables on a real fchmodat case in 49 boots, then re-read from disk and booted once more |
| `repro.sh` | Boot a single program and keep the console |
| `smoke.sh` / `mksmoke.py` | Smoke tests: does a guest boot, does the oracle still agree with itself |
| `linux_crosscheck.py` | Replay a run's findings against **real Linux** and say which ones are true positives. The oracle's verdict is a claim about the kernel, and a symbolic model can be wrong in either direction: this replays each finding's own `.prog` on the host kernel and compares three answers -- the model's, the guest's, and Linux's. Linux agreeing with the guest is a real divergence; Linux agreeing with the model means the *model* is the thing that is wrong. The programs carry Asterinas' syscall numbers, so every call is renumbered for Linux on the way out, and the paths are replayed against a mount of the same seed image |

## Deployment — is this copy older than the code?

A workspace copy is deployed by copying files, not by `git clone`, so a data
file can be older than the code that reads it and nothing notices until a test
fails with a message about the data rather than the deployment.

| Tool | What it does |
|---|---|
| `checkdata.py` | Verify the data files against the code: every `confirmed` operator names a canary case the baseline carries, every `program` case has its file, and the engine's two committed tables match what the generator emits now. `--json` for a machine-readable report; exits 1 on a gap |

Run it after deploying to a box that has no git history:

```sh
python3 tools/checkdata.py
```

## Acceptance — the harnesses behind a layer's claim

| Tool | What it does |
|---|---|
| `priv_acceptance.py` | Write-side privilege invariant: legitimate write silent, escalation caught |
| `privread_acceptance.py` | Read-side privilege invariant: same, for bytes that leave the kernel |
| `crashcheck.sh` | Cut power mid-program, classify the resulting image against SymC3's case matrix |
| `checkboot.sh` | The guest-recovery half: mount a cut image and see what the kernel serves |
| `snapshot_isolation.py` | The snapshot isolation check: one boot, N restores, and every round must see a pristine filesystem and a pristine RAM. This is the property the oracle's contract rests on — a restored round that inherited the previous round's directory would be judged against debris |
| `mkisolation.py` | The workload for the isolation check: one program that probes the RAM for the previous round's marker, probes the filesystem for the previous round's directory, and leaves both traces behind |
