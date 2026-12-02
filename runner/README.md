# runner

The original Python two-dimension driver, kept as the **reference/control**
implementation. It is not the product search path: for ext2 that is `engine/`.
It remains here for two reasons:

* it is the only driver for filesystem types the engine does not handle yet
  (`python -m runner.main run --fs exfat ...`); the engine's path pool and ISO
  mount type are still ext2-only;
* it is an independent search policy over the same oracle, useful as a control
  arm when measuring the engine.

The runner launches a new QEMU for each case. The Rust engine's `-snapshot`
flag is documented under [VM execution](../docs/SNAPSHOT.md).

```
main.py       CLI: run / show / oracles
fuzzer.py     QEMU Executor, feedback features, corpus sampling
generator.py  program generation and mutation weights
mkseeds.py    seed corpus builder (also used by the engine's documented flow)
```

The semantic half is in `oracle/` (model, checks, program contract, filesystem
drivers, fixture builder). The engine and runner share the syscall definitions and the `AFS1` wire format.
The engine's Python bridge also uses the
`{"version": 1, "findings": [...]}` envelope; `tests/test_program_wire.py`,
`tests/test_bridge_schema.py` and `engine/src/prog.rs` pin them.

Do not add new search features here. New search work goes into `engine/`; this
runner is frozen except for keeping the non-ext2 path alive until the engine
can take it over.
