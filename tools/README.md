# tools

Index of the tooling, grouped by what it is for. The CI workflows call ten of
these directly (`canary.py`, `cmin.py`, `reach.py`, `select_cases.py`,
`operators.py`, `verify_seed.py`, `draft_issues.py`, `mkseed2.sh`,
`mkcanary.py`, `smoke.sh`); the rest are for a human at a shell.

## The judging path — what CI runs

| Tool | What it does |
|---|---|
| `canary.py` | Replay the 33 frozen cases, judge them against the committed baseline, report new signatures |
| `cmin.py` | Distill a grown corpus by set cover (`--apply` copies the kept seeds with their sidecar files) |
| `draft_issues.py` | One Markdown issue draft per new signature — drafts only, opening is a human decision |
| `select_cases.py` | Which canary cases replay for a set of changed kernel paths |
| `reach.py` | Which syscalls can reach which kernel functions (generates `ci/reach.json`) |
| `operators.py` | The operator knowledge base: extract / draft / validate / plan against kernel sources |

## Seeds and images

| Tool | What it does |
|---|---|
| `mkseed2.sh` | Build the 8 MB mutation-tuned ext2 image (permission ladder, sticky dir, xattrs, link sets) |
| `verify_seed.py` | Check the built image against the modes/types/owners its builder declares — the check that caught a delivered image with three inodes at mode 0 |
| `mkcanary.py` | (Re)generate the canary case programs |
| `seedan.py` | Standalone ext2 structural dumper: walk and print any image |
| `mkgeom.py` | Build geometry-variant seed images (the sweep that showed geometry is not a coverage lever) |
| `mkbatch.py` | Build the batch workload image (sysexec's `AFBATCH1` TOC) for Tier 0 replay |
| `mkiso.py` | Splice an initramfs into an existing coverage ISO at the ISO9660 level, under the size constraint grub imposes |
| `exfat_poke.py` | Structural exFAT pokes with checksum recompute — the capability for bringing exFAT into the mutation space |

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
| `minrepro.py` | The one-off probe kit for the int248 read-hang question — hand-built cases isolating one argument, not a general minimiser |
| `repro.sh` / `runmin.sh` | Boot a single program, or a minimised one, and keep the console |
| `smoke.sh` / `mksmoke.py` | Smoke tests: does a guest boot, does the oracle still agree with itself |

## Acceptance — the harnesses behind a layer's claim

| Tool | What it does |
|---|---|
| `priv_acceptance.py` | Write-side privilege invariant: legitimate write silent, escalation caught |
| `privread_acceptance.py` | Read-side privilege invariant: same, for bytes that leave the kernel |
| `crashcheck.sh` | Cut power mid-program, classify the resulting image against SymC3's case matrix |
| `checkboot.sh` | The guest-recovery half: mount a cut image and see what the kernel serves |

## experiments/

One-off campaign runners kept as the evidence trail for the runs
`docs/FINDINGS_LEDGER.md` records (§1b–1i). They drive the parallel-instance
lever and expect the layout of the host they were written on
(`/home/ubuntu/af14`, a directory that no longer exists); they are here so the
numbers in the ledger can be traced to the script that produced them, not
because they run today. Every finding they contributed has been superseded by
the canary, which replays the same shapes on every run.