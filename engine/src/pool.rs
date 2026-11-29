//! The snapshot pool: one guest per filesystem image.
//!
//! The engine's test case is (image, program), and the image comes first:
//! a fixed set of fixtures is built at startup -- index 0 the pristine
//! seed, the rest perturbed -- and a round draws which one it runs against.
//!
//! A snapshot pins one filesystem, so the pool holds one snapshot
//! executor per fixture: each has its own guest, its own qcow2 overlay and
//! its own snapshot. A round is then a restore in the executor of the
//! image it was going to run against, and the boot is paid once per
//! fixture rather than once per round.
//!
//! The cost is one resident QEMU per fixture -- about 300 MB of RSS each,
//! measured on the TCG box -- so a five-fixture pool needs roughly 1.5 GB.
//! A machine that cannot hold them all does not get a smaller pool
//! silently: `SnapshotPool::start` reports what it could not start, and
//! the caller falls back to cold boots for the fixtures it could not.
//!
//! # Why the guest is stopped rather than left running
//!
//! The guest's init script ends with `poweroff -f`, and Asterinas' poweroff
//! handler fails, so the guest *halts* the machine -- and QEMU exits with
//! it. So the guest has to be stopped by the monitor before it gets there,
//! which is what the snapshot point does: the snapshot is taken at the
//! init script's first marker, well before the halt.

use std::path::{Path, PathBuf};

use crate::executor::QemuExec;
use crate::snapshot::SnapshotExec;

/// One snapshot executor per fixture image.
pub struct SnapshotPool {
    /// The executors, one per fixture, in fixture order.
    ///
    /// An entry is `None` when that fixture's guest could not be started --
    /// the machine ran out of room for it. A round against such a fixture
    /// falls back to a cold boot.
    execs: Vec<Option<SnapshotExec>>,
    /// The fixture each entry was built from.
    images: Vec<PathBuf>,
    /// The directory the per-fixture files live in.
    dir: PathBuf,
}

impl SnapshotPool {
    /// Build the pool and start one guest per fixture.
    ///
    /// `qemu_args_for` is asked for the command line of each fixture's
    pub fn start(
        fixtures: &[PathBuf],
        dir: &Path,
        qemu_args_for: impl Fn(&Path, &Path, &Path, &Path, &Path) -> Vec<String>,
    ) -> Result<Self, String> {
        let _ = std::fs::create_dir_all(dir);
        let mut execs = Vec::with_capacity(fixtures.len());
        let mut images = Vec::with_capacity(fixtures.len());
        for (i, image) in fixtures.iter().enumerate() {
            let qmp_sock = dir.join(format!("snap{i}.qmp.sock"));
            let mon_sock = dir.join(format!("snap{i}.mon.sock"));
            let console = dir.join(format!("snap{i}.console"));
            let workload = dir.join(format!("snap{i}.workload"));
            let fs_disk = dir.join(format!("snap{i}.fs.qcow2"));
            let args = qemu_args_for(&qmp_sock, &mon_sock, &console, &workload, &fs_disk);
            let mut snap = SnapshotExec::new(
                image,
                &workload,
                &console,
                &qmp_sock,
                &mon_sock,
                &fs_disk,
            );
            match snap.start(&args) {
                Ok(()) => {
                    eprintln!(
                        "[afl] snapshot {i}: booted from {}",
                        image.display()
                    );
                    execs.push(Some(snap));
                }
                Err(e) => {
                    eprintln!("[afl] snapshot {i}: could not start ({e})");
                    execs.push(None);
                }
            }
            images.push(image.clone());
        }
        Ok(SnapshotPool {
            execs,
            images,
            dir: dir.to_path_buf(),
        })
    }

    /// How many guests are up.
    pub fn live_count(&self) -> usize {
        self.execs.iter().filter(|e| e.is_some()).count()
    }

    /// The executor for a fixture, if its guest is up.
    pub fn get(&mut self, index: usize) -> Option<&mut SnapshotExec> {
        self.execs.get_mut(index).and_then(|e| e.as_mut())
    }

    /// The fixture image for an index.
    pub fn image(&self, index: usize) -> Option<&Path> {
        self.images.get(index).map(|p| p.as_path())
    }

    /// Stop every guest.
    pub fn shutdown(&mut self) {
        for e in self.execs.iter_mut().flatten() {
            e.shutdown();
        }
    }
}
