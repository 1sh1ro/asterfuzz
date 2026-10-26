"""asterfuzz: clean two-dimension fuzzer for Asterinas.

Dimension A: ext2 disk image bytes (struct pokes + havoc).
Dimension B: role-tagged syscall op sequences (model-replayed oracles).
Feedback: minicov coverage features (blobfeatures mode all), novelty set.
Oracles: L1 crash markers, L2 Linux-semantics errno matrix, L3 persistence.
"""
