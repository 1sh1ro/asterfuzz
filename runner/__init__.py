"""The Python reference driver.

Search, scheduling, corpus and QEMU boot for the original two-dimension run.
This is deliberately *not* part of `oracle/`: the oracle is the semantic
model and the checks, and it stays free of mutation policy. The engine is the
product search path for ext2; this package is the reference/control runner and
the only driver for filesystem types the engine does not handle yet.

    python3 -m runner.main run --fs exfat -n 50
    python3 -m runner.mkseeds <image> <outdir>
"""
