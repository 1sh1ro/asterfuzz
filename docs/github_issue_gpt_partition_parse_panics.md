# The partition parser panics on a malformed GPT instead of reporting "no partition table"

## Summary

`parse_gpt` in `kernel/core/comps/block/src/partition.rs` reads the GPT header
at LBA 1 and then trusts three fields of it — `size_of_partition_entry`,
`nr_partition_entries` and `partition_entry_lba` — without validating them, and
`unwrap()`s the block reads. A 512-byte structure at a fixed offset on the boot
disk is therefore enough to panic the kernel during device initialisation,
before userspace starts. There are four distinct panics, all reproduced below
on a normal-sized 8 MiB disk.

None of them need a malformed *filesystem*. They need only bytes at LBA 1.

## Why a panic and not an error

`parse()` dispatches on the MBR:

```rust
pub(super) fn parse(device: &Arc<dyn BlockDevice>) -> Option<Vec<Option<PartitionInfo>>> {
    let mbr = device.read_val::<MbrHeader>(0).unwrap();

    // 0xEE indicates a GPT Protective MBR, a fake partition covering the entire disk.
    let partitions = if mbr.check_signature() && mbr.entries[0].type_ != 0xEE {
        parse_mbr(device, &mbr)
    } else {
        parse_gpt(device)
    };
    ...
```

`check_signature` is the whole of the validation:

```rust
fn check_signature(&self) -> bool {
    &self.signature.to_le_bytes() == b"EFI PART"
}
```

and `parse_gpt` says so itself, immediately after it:

```rust
    // TODO: Check the CRC32 of the header and the partition entries, check the backup GPT header.
```

Everything after that point is arithmetic on unvalidated header fields, with
each read `unwrap()`ed.

## Reproduction

Four 8 MiB images, LBA 0 all zero (so `mbr.check_signature()` is false and the
`parse_gpt` arm is taken), and a `GptHeader` at LBA 1. Booted under QEMU with
the coverage plugin attached; the guest's answer is the serial log and the
`isa-debug-exit` status. A clean shutdown is `33` (`ExitCode::Success`,
`0x10 << 1 | 1`); the panic path is `65` (`ExitCode::Failure`, `0x20 << 1 | 1`).

| # | `size_of_partition_entry` | `partition_entry_lba` | Asterinas | Linux |
|---|---|---|---|---|
| D (control) | 128 | 2 | boots, no panic, `33` | `failed to read partition table` |
| A | **0** | 2 | **panic: divide by zero, `partition.rs:223`** | `failed to read partition table` |
| B | **1024** | 2 | **panic: divide by zero, `partition.rs:224`** | `failed to read partition table` |
| C | 128 | **0x00FFFFF0** | **panic: `InvalidArgs`, `partition.rs:228`** | `failed to read partition table` |
| E | device is **1 sector** (512 B total) | — | **panic: `InvalidArgs`, `partition.rs:214`** | n/a — device too small to attach |

The three panics, verbatim from the serial log:

```
[     3.586] ERROR : Uncaught panic:
	attempt to divide by zero
	at /home/ubuntu/asterinas/kernel/core/comps/block/src/partition.rs:223

[     3.519] ERROR : Uncaught panic:
	attempt to divide by zero
	at /home/ubuntu/asterinas/kernel/core/comps/block/src/partition.rs:224

[     3.426] ERROR : Uncaught panic:
	called `Result::unwrap()` on an `Err` value: InvalidArgs
	at /home/ubuntu/asterinas/kernel/core/comps/block/src/partition.rs:228
```

They correspond one-to-one with the three lines of arithmetic:

```rust
    let entry_size = gpt.size_of_partition_entry as usize;
    let entries_per_sector = SECTOR_SIZE / entry_size;              // 223: entry_size == 0
    let total_sectors = gpt.nr_partition_entries as usize / entries_per_sector;  // 224: entry_size > 512
    for i in 0..total_sectors {
        let offset = (gpt.partition_entry_lba as usize + i) * SECTOR_SIZE;
        device.read_bytes(offset, buf.as_mut_slice()).unwrap();    // 228: offset past the device
```

Case A is `entry_size == 0`. Case B is the same division one step later:
any `entry_size > SECTOR_SIZE` makes `entries_per_sector` zero. Case C needs
`partition_entry_lba` beyond the last sector; nothing compares it against
`metadata().nr_sectors`.

Case E is a different read entirely — the header read itself, at line 214:

```rust
    // The primary GPT Header must be located in LBA 1.
    let gpt = device.read_val::<GptHeader>(SECTOR_SIZE).unwrap();
```

A device smaller than two sectors cannot satisfy it, so this panics on *every*
such device regardless of content. This is the one that bit our fuzzer: a
mutated program that serialised to under 512 bytes produced a one-sector
workload image, and the guest died here on every boot. It is also the one that
makes the other three easy to hit by accident, since anything that short is
already a degenerate input.

## What Linux does with the same four images

`losetup -P` attaches all four, and `partx` reports an error for each:

```
--- loop4  (control) ---   partx: /dev/loop4: failed to read partition table
--- loop9  (A) ---         partx: /dev/loop9: failed to read partition table
--- loop10 (B) ---         partx: /dev/loop10: failed to read partition table
--- loop11 (C) ---         partx: /dev/loop11: failed to read partition table
```

The loop device still attaches; there is simply no partition table. That is the
whole difference: a rejected table is a normal, reportable outcome, and Linux's
`gpt_verify_hdr` rejects on `sizeof_partition_entry` and
`num_partition_entries` before any division happens. The control row is
interesting on its own — Linux rejects it too, because the CRC32s are zero, so
Linux's validation is *stricter* than Asterinas'. Asterinas' problem is not that
it checks too little; it is that what it does not check turns into a panic
rather than into `None`.

## Suggested fix

Validate before using, and treat every failure as "no GPT":

1. In `parse()`, return `None` when the device is smaller than two sectors,
   before `parse_gpt` is reached. This alone removes case E and the four
   `.unwrap()`s at lines 151, 160/161 and 194 become reachable only for
   devices that can satisfy them.
2. In `parse_gpt`, check `size_of_partition_entry` against both bounds before
   dividing — reject `0` and anything `<= sizeof(GptEntry)` or `> SECTOR_SIZE`.
   This removes cases A and B and makes the `entry_offset` slicing below safe.
3. Bound `partition_entry_lba + total_sectors` by the device's `nr_sectors`
   before the read loop, and replace the `unwrap()` at line 228 with a `?` or
   an early return. This removes case C, and it also removes the general
   problem: an I/O error on a real disk should cost you a partition table, not
   the kernel.

Step 3 is the one that matters most. The first two are arithmetic hardening on
a field that should have been checked anyway; the `unwrap()` on a fallible
block read is the reason an ordinary I/O error — a bad sector, a truncated
image, a cable — is fatal instead of recoverable.

## Notes

Reproduced against the coverage-instrumented Asterinas build the fuzzer drives
(`-plugin libcov_edge_nogate.so`). The panic is in partition parsing, which runs
during device init, so it is independent of the coverage plugin and of any
syscall the fuzzer issues.

The four images and the boot harness are reproducible from this repository; the
generator writes a `GptHeader` at offset 512 of an otherwise zeroed 8 MiB file.
