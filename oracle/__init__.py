"""asterfuzz: clean two-dimension fuzzer for Asterinas.

Dimension A: filesystem image bytes (ext2 by default; --fs selects a type).
Dimension B: role-tagged syscall op sequences (model-replayed oracles).
Feedback: minicov coverage features (blobfeatures mode all), novelty set.
Oracles: L1 crash markers, L2 Linux-semantics errno matrix, L3 persistence.
"""
