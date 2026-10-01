"""asterfuzz: clean two-dimension fuzzer for Asterinas.

Dimension A: ext2 disk image bytes (struct pokes + havoc).
Dimension B: role-tagged syscall op sequences (model-replayed oracles).
Feedback: QEMU TCG plugin edge bitmap (kcov-style gated), map feedback.
Oracles: L1 crash markers, L2 Linux-semantics errno matrix, L3 persistence.
"""
