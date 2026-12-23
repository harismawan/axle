//! Access to files on storage that may not answer, such as a network mount whose server is gone. The
//! kernel blocks a thread in such a call for as long as that takes, and nothing can interrupt it. So
//! the call is made on a thread of its own, which is left behind if it takes too long.

use parking_lot::Mutex;
use std::cell::Cell;
use std::collections::HashMap;
use std::io;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, LazyLock};
use std::time::Duration;
use tracing::{info, warn};

/// How long storage may take for one file.
const TIMEOUT: Duration = Duration::from_secs(10);
/// The same while another file is not answered. That is often on the same storage, and going through
/// many files must not add up to minutes.
const TIMEOUT_WHILE_STALLED: Duration = Duration::from_millis(500);

/// Calls that were given up, but are still blocked, by path.
static STALLED: LazyLock<Mutex<HashMap<PathBuf, usize>>> = LazyLock::new(Mutex::default);

thread_local! {
    static STALLS: Cell<u64> = const { Cell::new(0) };
}

/// How many calls of [`with_timeout`] on this thread were not answered so far. An increase tells that
/// something done in between had to do without a file that may well be there.
#[cfg_attr(not(feature = "pangolin"), allow(dead_code))]
pub(crate) fn stalls() -> u64 {
    STALLS.get()
}

/// Run `access`, which reads something at `path`. Fails with `TimedOut` if that takes too long, and at
/// once if an earlier call for the same path is still blocked, so there is only one blocked thread for
/// each path. The result of a call that was given up is dropped.
pub(crate) fn with_timeout<T: Send + 'static>(
    path: &Path,
    access: impl FnOnce() -> T + Send + 'static,
) -> io::Result<T> {
    let give_up = |message: String| {
        STALLS.set(STALLS.get() + 1);
        io::Error::new(io::ErrorKind::TimedOut, message)
    };
    let stalled = || give_up(format!("storage does not answer for '{}'", path.display()));
    let timeout = {
        let blocked = STALLED.lock();
        if blocked.contains_key(path) {
            return Err(stalled());
        }
        match blocked.is_empty() {
            true => TIMEOUT,
            false => TIMEOUT_WHILE_STALLED,
        }
    };
    #[cfg(test)]
    let timeout = hold::timeout(path).unwrap_or(timeout.max(TIMEOUT));
    let (done, result) = mpsc::channel();
    let owned_path = path.to_path_buf();
    std::thread::Builder::new()
        .name("axle-storage".into())
        .spawn(move || {
            #[cfg(test)]
            hold::wait(&owned_path);
            let result = catch_unwind(AssertUnwindSafe(access));
            if done.send(result).is_err() {
                give_back(&owned_path);
            }
        })
        .map_err(|e| {
            warn!(path = %path.display(), error = %e, "cannot start a thread to read this file");
            give_up(format!(
                "cannot start a thread to read '{}': {e}",
                path.display()
            ))
        })?;
    let unwrap = |result: std::thread::Result<T>| result.unwrap_or_else(|e| resume_unwind(e));
    if let Ok(result) = result.recv_timeout(timeout) {
        return Ok(unwrap(result));
    }
    let mut blocked = STALLED.lock();
    // It may have finished just now. From here on, its thread fails to send.
    if let Ok(result) = result.try_recv() {
        return Ok(unwrap(result));
    }
    drop(result);
    let count = blocked.entry(path.to_path_buf()).or_default();
    *count += 1;
    if *count == 1 {
        warn!(
            path = %path.display(),
            "storage does not answer; going on without this file until it does"
        );
    }
    Err(stalled())
}

fn give_back(path: &Path) {
    let mut blocked = STALLED.lock();
    if let Some(count) = blocked.get_mut(path) {
        *count -= 1;
        if *count == 0 {
            blocked.remove(path);
            info!(path = %path.display(), "storage answers again");
        }
    }
}

/// Lets tests block the access to a path.
#[cfg(test)]
pub(crate) mod hold {
    use super::*;
    use parking_lot::Condvar;

    static HELD: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    static RELEASED: Condvar = Condvar::new();

    pub(crate) struct Held(PathBuf);

    /// Block every access to `path` or, for a directory, below it, until the guard is dropped.
    pub(crate) fn hold(path: &Path) -> Held {
        HELD.lock().push(path.to_path_buf());
        Held(path.to_path_buf())
    }

    impl Drop for Held {
        fn drop(&mut self) {
            HELD.lock().retain(|held| *held != self.0);
            RELEASED.notify_all();
        }
    }

    fn is_held(held: &[PathBuf], path: &Path) -> bool {
        held.iter().any(|held| path.starts_with(held))
    }

    pub(super) fn wait(path: &Path) {
        let mut held = HELD.lock();
        while is_held(&held, path) {
            RELEASED.wait(&mut held);
        }
    }

    /// Short for what cannot answer anyway. Other tests running at the same time are not affected.
    pub(super) fn timeout(path: &Path) -> Option<Duration> {
        is_held(&HELD.lock(), path).then_some(Duration::from_millis(100))
    }

    /// Threads that are blocked at or below `path`.
    pub(crate) fn blocked_threads(path: &Path) -> usize {
        let blocked = STALLED.lock();
        let below = blocked.iter().filter(|(held, _)| held.starts_with(path));
        below.map(|(_, count)| count).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::util::captured_logs;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn blocked_storage_costs_one_thread_and_one_warning_for_each_path() {
        let dir = std::env::temp_dir().join(format!("axle_stalled_{}", std::process::id()));
        let path = dir.join("file");
        let calls = Arc::new(AtomicUsize::new(0));
        let read = |path: &Path| {
            let calls = Arc::clone(&calls);
            with_timeout(path, move || calls.fetch_add(1, Ordering::SeqCst))
        };
        assert_eq!(read(&path).unwrap(), 0);
        let before = stalls();
        let held = hold::hold(&dir);
        let logs = captured_logs(|| {
            for _ in 0..20 {
                assert_eq!(read(&path).unwrap_err().kind(), io::ErrorKind::TimedOut);
            }
        });
        assert_eq!(logs.matches("storage does not answer").count(), 1, "{logs}");
        assert_eq!(stalls() - before, 20);
        assert_eq!(hold::blocked_threads(&dir), 1);
        assert!(read(Path::new("/another/file")).is_ok());
        let panicking = || with_timeout(Path::new("/panics"), || panic!("expected by the test"));
        for _ in 0..2 {
            let caught = catch_unwind(|| drop(panicking()));
            assert!(caught.is_err(), "as if called directly, and not blocked");
        }

        drop(held);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while hold::blocked_threads(&dir) > 0 {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(read(&path).is_ok());
        // The held call, two that were not, and the one just now.
        assert_eq!(calls.load(Ordering::SeqCst), 4);
    }
}
