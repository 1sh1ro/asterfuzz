//! Cooperative stop for an unbounded run.
//!
//! A run without `-t` has no deadline, so Ctrl+C is the only way it ends.
//! The default disposition for SIGINT kills the process on the spot: the
//! final summary is never printed, the coverage of the last round is never
//! collected, and the queue entry that round would have written is lost.
//!
//! So SIGINT is caught and only recorded, and every place that checks the
//! deadline checks this flag too. A stop therefore takes the same exit
//! path as an expired budget.
//!
//! Recording alone is not enough. The engine spends nearly all of its time
//! waiting on a child -- QEMU, the Python oracle bridge, the LKL replay,
//! `qemu-img` -- and a signal does not shorten that wait: the handler
//! returns, the interrupted syscall is restarted, and the flag is not
//! looked at until the child finishes on its own. That was measured, not
//! assumed: with the handler installed without `SA_RESTART`,
//! `Child::wait_with_output` still sat out a `sleep 30` in full, because
//! the standard library restarts the call itself. So the waits that matter
//! are polls (`wait_output` here, QEMU's own loop in the executor), and a
//! poll can look at the flag.
//!
//! A second Ctrl+C restores the default disposition: a guest that is wedged
//! must not hold the terminal hostage.

use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

static REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_sigint(_: libc::c_int) {
    if REQUESTED.swap(true, Ordering::SeqCst) {
        // Second signal: stop cooperating and let the default action end it.
        unsafe {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            libc::raise(libc::SIGINT);
        }
    }
}

/// Install the handler. Called once per process, before any guest runs.
pub(crate) fn install() {
    let handler: extern "C" fn(libc::c_int) = on_sigint;
    unsafe {
        // Zeroed fills `sa_restorer` (glibc's trampoline field on x86-64)
        // and the whole signal mask, which stays empty.
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handler as libc::sighandler_t;
        action.sa_flags = 0;
        libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
    }
}

/// Whether a stop was asked for. Polled while waiting on a child.
pub(crate) fn requested() -> bool {
    REQUESTED.load(Ordering::SeqCst)
}


/// How long a helper process may run before it is killed. The oracle
/// bridge parses one disk image; on the slowest host that is a few seconds.
/// A helper still running long after that is stuck, and without this limit
/// it held the whole campaign up forever.
pub(crate) const HELPER_TIMEOUT: Duration = Duration::from_secs(300);

pub(crate) fn wait_output(command: &mut Command, limit: Duration) -> std::io::Result<Output> {
    let mut child = command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    // The pipes are taken out of the child so they can be read while the
    // child itself is polled. Reading a pipe to its end is what waits for
    // the child: EOF arrives when the last holder of the write end exits.
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let out_thread = std::thread::spawn(move || read_all(&mut stdout));
    let err_thread = std::thread::spawn(move || read_all(&mut stderr));
    let deadline = Instant::now() + limit;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if requested() || Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            // The child is gone, so its pipes reach EOF; the reader threads
            // finish on their own and are joined so nothing is left running.
            // Their bytes are discarded: the caller wanted no result.
            drop(out_thread.join());
            drop(err_thread.join());
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                if requested() { "interrupted" } else { "helper timed out" },
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let out = out_thread.join().unwrap_or_default();
    let err = err_thread.join().unwrap_or_default();
    Ok(Output { status, stdout: out, stderr: err })
}

fn read_all(reader: &mut impl std::io::Read) -> Vec<u8> {
    let mut buffer = Vec::new();
    let _ = reader.read_to_end(&mut buffer);
    buffer
}

/// `Child::wait_with_output`, but a poll: ends on Ctrl+C or after `limit`.
///
/// For a child that was spawned earlier and is waited on later. The
/// child's stderr is returned when it exits in time; `None` when it was
/// killed because the run was interrupted or the helper timed out.
pub(crate) fn wait_child(
    child: &mut std::process::Child,
    limit: Duration,
) -> Option<std::process::Output> {
    // stderr is drained on its own thread: the LKL replay writes a line or
    // two, and a child whose pipe nobody reads blocks once it fills.
    let reader = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || read_all(&mut pipe))
    });
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait().ok().flatten() {
            let bytes = reader.map(|r| r.join().unwrap_or_default()).unwrap_or_default();
            return Some(std::process::Output {
                status,
                stdout: Vec::new(),
                stderr: bytes,
            });
        }
        if requested() || Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            if let Some(r) = reader {
                let _ = r.join();
            }
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static SIGINT_TEST_LOCK: Mutex<()> = Mutex::new(());

    /// Restores `SIGINT` disposition and clears `REQUESTED` when dropped so
    /// signal tests do not poison other tests in the same `cargo test` binary.
    struct SigintGuard {
        prev: libc::sigaction,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    impl SigintGuard {
        fn new() -> Self {
            let lock = SIGINT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let mut prev: libc::sigaction = unsafe { std::mem::zeroed() };
            unsafe {
                libc::sigaction(libc::SIGINT, std::ptr::null(), &mut prev);
            }
            REQUESTED.store(false, Ordering::SeqCst);
            install();
            SigintGuard { prev, _lock: lock }
        }
    }

    impl Drop for SigintGuard {
        fn drop(&mut self) {
            REQUESTED.store(false, Ordering::SeqCst);
            unsafe {
                libc::sigaction(libc::SIGINT, &self.prev, std::ptr::null_mut());
            }
        }
    }

    #[test]
    fn a_helper_wait_ends_on_ctrl_c() {
        let guard = SigintGuard::new();
        let mut command = Command::new("sleep");
        command.arg("30");
        let raiser = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(50));
            unsafe { libc::raise(libc::SIGINT) };
        });
        let t = Instant::now();
        let err = wait_output(&mut command, Duration::from_secs(60)).unwrap_err();
        raiser.join().unwrap();
        assert_eq!(err.kind(), std::io::ErrorKind::Interrupted);
        assert!(t.elapsed() < Duration::from_secs(5), "waited {:?}", t.elapsed());
        assert!(requested());
        drop(guard);
        assert!(!requested(), "stop test must reset REQUESTED after finishing");
    }
}
