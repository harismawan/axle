//! Access to files on storage that may not answer, such as a network mount whose server is gone. The
//! kernel blocks a thread in such a call for as long as that takes, and nothing can interrupt it. So
//! the call is made on a thread of its own, which is left behind if nothing happens for too long.

use parking_lot::Mutex;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, LazyLock};
use std::time::{Duration, Instant};
use tracing::{info, warn};

static STORAGE: LazyLock<Storage> = LazyLock::new(|| Storage {
    patience: Duration::from_secs(10),
    patience_beside_blocked: Duration::from_millis(500),
    max_patience: Duration::from_secs(60),
    state: Mutex::default(),
    #[cfg(test)]
    pause_giving_up: Duration::ZERO,
});

/// So many blocked files in one directory mean that the whole directory does not answer.
const DEAD_DIRECTORY: usize = 2;

struct Storage {
    /// How long an access may go on without any progress.
    patience: Duration,
    /// The same while another file in the same directory is blocked. That is often on the same storage.
    patience_beside_blocked: Duration,
    /// The limit for files that are known to take longer.
    max_patience: Duration,
    state: Mutex<State>,
    /// Makes races while a thread is given up likely.
    #[cfg(test)]
    pause_giving_up: Duration,
}

#[derive(Default)]
struct State {
    /// Threads that were given up, but are still blocked, by path.
    blocked: HashMap<PathBuf, usize>,
    /// How long files needed that were slow, but did answer.
    slow: HashMap<PathBuf, Duration>,
}

impl State {
    fn blocked_beside(&self, path: &Path) -> usize {
        let beside = self.blocked.keys();
        beside.filter(|b| b.parent() == path.parent()).count()
    }

    fn is_blocked(&self, path: &Path) -> bool {
        self.blocked.contains_key(path) || self.blocked_beside(path) >= DEAD_DIRECTORY
    }

    fn give_back(&mut self, path: &Path) {
        if let Some(count) = self.blocked.get_mut(path) {
            *count -= 1;
            if *count == 0 {
                self.blocked.remove(path);
                info!(path = %path.display(), "storage answers again");
            }
        }
    }
}

/// Shows that an access is slow, but not blocked.
pub(crate) struct Progress {
    steps: Arc<AtomicU64>,
    last: Cell<Instant>,
    longest_step: Cell<Duration>,
}

impl Progress {
    pub(crate) fn step(&self) {
        self.steps.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        let step = now - self.last.replace(now);
        self.longest_step.set(self.longest_step.get().max(step));
    }

    pub(crate) fn reader<'a, R: io::Read + 'a>(&'a self, source: R) -> impl io::Read + 'a {
        ProgressReader(source, self)
    }
}

struct ProgressReader<'a, R>(R, &'a Progress);

impl<R: io::Read> io::Read for ProgressReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        const STEP: usize = 64 * 1024;
        let len = buf.len().min(STEP);
        let n = self.0.read(&mut buf[..len])?;
        self.1.step();
        Ok(n)
    }
}

/// Run `access`, which reads something at `path`. Fails with `TimedOut` if that makes no progress for
/// too long, and at once if an earlier call for the same path is still blocked, so there is only one
/// blocked thread for each path. The result of a call that was given up is dropped, but a later call
/// gets more time if this one did finish after all.
pub(crate) fn with_timeout<T: Send + 'static>(
    path: &Path,
    access: impl FnOnce(&Progress) -> T + Send + 'static,
) -> io::Result<T> {
    STORAGE.with_timeout(path, access)
}

pub(crate) fn metadata(path: &Path) -> io::Result<std::fs::Metadata> {
    let owned_path = path.to_path_buf();
    with_timeout(path, move |_| std::fs::metadata(owned_path)).flatten()
}

pub(crate) fn canonicalize(path: &Path) -> io::Result<PathBuf> {
    let owned_path = path.to_path_buf();
    with_timeout(path, move |_| std::fs::canonicalize(owned_path)).flatten()
}

/// Whether nothing would be read at `path` at the moment.
#[cfg_attr(not(feature = "pangolin"), allow(dead_code))]
pub(crate) fn is_blocked(path: &Path) -> bool {
    STORAGE.state.lock().is_blocked(path)
}

impl Storage {
    fn with_timeout<T: Send + 'static>(
        &'static self,
        path: &Path,
        access: impl FnOnce(&Progress) -> T + Send + 'static,
    ) -> io::Result<T> {
        let give_up = |message: String| {
            record(|reads| reads.add_blocked(path));
            io::Error::new(io::ErrorKind::TimedOut, message)
        };
        let blocked = || give_up(format!("storage does not answer for '{}'", path.display()));
        let patience = {
            let state = self.state.lock();
            if state.is_blocked(path) {
                drop(state);
                return Err(blocked());
            }
            let usual = match state.blocked_beside(path) {
                0 => self.patience,
                _ => self.patience_beside_blocked,
            };
            let slow = state.slow.get(path).copied().unwrap_or_default();
            usual.max((slow * 2).min(self.max_patience))
        };
        #[cfg(test)]
        let patience = hold::patience(path).unwrap_or(patience);
        let (done, result) = mpsc::channel();
        let steps = Arc::<AtomicU64>::default();
        let progress = Progress {
            steps: Arc::clone(&steps),
            last: Cell::new(Instant::now()),
            longest_step: Cell::default(),
        };
        let owned_path = path.to_path_buf();
        std::thread::Builder::new()
            .name("axle-storage".into())
            .spawn(move || {
                #[cfg(test)]
                hold::wait(&owned_path);
                let result = catch_unwind(AssertUnwindSafe(|| access(&progress)));
                progress.step();
                let needed = progress.longest_step.get();
                // Locked while sending, so that the caller either gets the result or has counted this
                // thread as blocked before.
                let mut state = self.state.lock();
                if needed > self.patience_beside_blocked / 2 {
                    state.slow.insert(owned_path.clone(), needed);
                } else {
                    state.slow.remove(&owned_path);
                }
                if done.send(result).is_err() {
                    state.give_back(&owned_path);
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
        let mut seen = 0;
        loop {
            if let Ok(result) = result.recv_timeout(patience) {
                return Ok(unwrap(result));
            }
            let now = steps.load(Ordering::Relaxed);
            if std::mem::replace(&mut seen, now) == now {
                break;
            }
        }
        let mut state = self.state.lock();
        if let Ok(result) = result.try_recv() {
            drop(state);
            return Ok(unwrap(result));
        }
        #[cfg(test)]
        std::thread::sleep(self.pause_giving_up);
        drop(result);
        let count = state.blocked.entry(path.to_path_buf()).or_default();
        *count += 1;
        let is_first = *count == 1;
        drop(state);
        if is_first {
            warn!(
                path = %path.display(),
                "storage does not answer; going on without this file until it does"
            );
        }
        Err(blocked())
    }
}

/// What was read during a call of [`observe`].
#[derive(Default)]
#[cfg_attr(not(feature = "pangolin"), allow(dead_code))]
pub(crate) struct Reads {
    /// Files that were not read because their storage does not answer.
    pub(crate) blocked: Vec<PathBuf>,
    /// SHA-256 of the contents of each file, or `None` if it could not be read, or not twice alike.
    pub(crate) contents: HashMap<PathBuf, Option<[u8; 32]>>,
}

thread_local! {
    static OBSERVED: RefCell<Vec<Reads>> = const { RefCell::new(Vec::new()) };
}

fn record(what: impl FnOnce(&mut Reads)) {
    OBSERVED.with_borrow_mut(|observed| {
        if let Some(reads) = observed.last_mut() {
            what(reads);
        }
    });
}

/// Run `f` and tell what it read on this thread. Nothing of that shows up in an outer call.
#[cfg_attr(not(feature = "pangolin"), allow(dead_code))]
pub(crate) fn observe<R>(f: impl FnOnce() -> R) -> (R, Reads) {
    struct Pop;
    impl Drop for Pop {
        fn drop(&mut self) {
            OBSERVED.with_borrow_mut(Vec::pop);
        }
    }
    OBSERVED.with_borrow_mut(|observed| observed.push(Reads::default()));
    let _pop = Pop;
    let result = f();
    let reads = OBSERVED.with_borrow_mut(|observed| observed.last_mut().map(std::mem::take));
    (result, reads.unwrap_or_default())
}

pub(crate) fn record_contents(path: &Path, contents: Option<&[u8]>) {
    use sha2::{Digest as _, Sha256};
    record(|reads| {
        let digest = contents.map(|contents| Sha256::digest(contents).into());
        reads.add_contents(path, digest);
    });
}

#[cfg_attr(not(feature = "pangolin"), allow(dead_code))]
impl Reads {
    fn add_blocked(&mut self, path: &Path) {
        if !self.blocked.iter().any(|b| b == path) {
            self.blocked.push(path.to_path_buf());
        }
    }

    fn add_contents(&mut self, path: &Path, digest: Option<[u8; 32]>) {
        let seen = self.contents.entry(path.to_path_buf()).or_insert(digest);
        if *seen != digest {
            *seen = None;
        }
    }

    pub(crate) fn add(&mut self, other: &Self) {
        for path in &other.blocked {
            self.add_blocked(path);
        }
        for (path, digest) in &other.contents {
            self.add_contents(path, *digest);
        }
    }

    /// Count these reads for the current call of [`observe`] as well.
    pub(crate) fn repeat(&self) {
        record(|reads| reads.add(self));
    }
}

/// Lets tests block the access to a path.
#[cfg(test)]
#[cfg_attr(not(feature = "pangolin"), allow(dead_code))]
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

    type Hook = Box<dyn FnMut(usize) + Send>;
    static HOOKS: Mutex<Vec<(PathBuf, usize, Hook)>> = Mutex::new(Vec::new());

    pub(crate) struct Hooked(PathBuf);

    /// Call `hook` before every access to `path` with the number of that access.
    pub(crate) fn on_access(path: &Path, hook: impl FnMut(usize) + Send + 'static) -> Hooked {
        HOOKS.lock().push((path.to_path_buf(), 0, Box::new(hook)));
        Hooked(path.to_path_buf())
    }

    impl Drop for Hooked {
        fn drop(&mut self) {
            HOOKS.lock().retain(|(path, _, _)| *path != self.0);
        }
    }

    fn is_held(held: &[PathBuf], path: &Path) -> bool {
        held.iter().any(|held| path.starts_with(held))
    }

    pub(super) fn wait(path: &Path) {
        for (hooked, count, hook) in HOOKS.lock().iter_mut() {
            if hooked == path {
                *count += 1;
                hook(*count);
            }
        }
        let mut held = HELD.lock();
        while is_held(&held, path) {
            RELEASED.wait(&mut held);
        }
    }

    /// Short for what cannot answer anyway.
    pub(super) fn patience(path: &Path) -> Option<Duration> {
        is_held(&HELD.lock(), path).then_some(Duration::from_millis(100))
    }

    /// Threads that are blocked at or below `path`.
    pub(crate) fn blocked_threads(path: &Path) -> usize {
        let state = STORAGE.state.lock();
        let below = state.blocked.iter().filter(|(b, _)| b.starts_with(path));
        below.map(|(_, count)| count).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::util::captured_logs;
    use std::sync::atomic::AtomicUsize;

    fn storage(patience_ms: u64, beside_ms: u64) -> &'static Storage {
        Box::leak(Box::new(Storage {
            patience: Duration::from_millis(patience_ms),
            patience_beside_blocked: Duration::from_millis(beside_ms),
            max_patience: Duration::from_secs(60),
            state: Mutex::default(),
            pause_giving_up: Duration::from_millis(1),
        }))
    }

    fn wait_until_free(storage: &Storage) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !storage.state.lock().blocked.is_empty() {
            assert!(Instant::now() < deadline, "no thread stays blocked");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Accesses that block until the returned sender is dropped, and a count of them.
    struct Blocking(
        mpsc::Sender<()>,
        Arc<Mutex<mpsc::Receiver<()>>>,
        Arc<AtomicUsize>,
    );

    impl Blocking {
        fn new() -> Self {
            let (release, released) = mpsc::channel();
            Self(release, Arc::new(Mutex::new(released)), Arc::default())
        }

        fn read(&self, storage: &'static Storage, path: &str) -> io::Result<()> {
            let (released, calls) = (Arc::clone(&self.1), Arc::clone(&self.2));
            storage.with_timeout(Path::new(path), move |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                let _ = released.lock().recv();
            })
        }
    }

    #[test]
    fn blocked_storage_costs_few_threads_and_little_time() {
        let storage = storage(400, 50);
        let blocking = Blocking::new();
        let start = Instant::now();
        let logs = captured_logs(|| {
            for _ in 0..20 {
                let error = blocking.read(storage, "/mnt/a/1").unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            }
            let first = start.elapsed();
            assert!(first >= Duration::from_millis(400), "{first:?}");
            // One more file shows that it is not only the first one.
            for file in 2..50 {
                assert!(blocking.read(storage, &format!("/mnt/a/{file}")).is_err());
            }
            let all = start.elapsed();
            assert!(all < Duration::from_millis(1600), "{all:?}");
        });
        assert_eq!(blocking.2.load(Ordering::SeqCst), 2);
        assert_eq!(logs.matches("storage does not answer").count(), 2, "{logs}");
        let elsewhere = |path: &str| storage.with_timeout(Path::new(path), |_| 7);
        assert!(elsewhere("/mnt/a/99").is_err());
        assert_eq!(elsewhere("/mnt/b/1").unwrap(), 7);

        drop(blocking.0);
        wait_until_free(storage);
        assert_eq!(elsewhere("/mnt/a/1").unwrap(), 7);
        assert_eq!(elsewhere("/mnt/a/99").unwrap(), 7);
    }

    #[test]
    fn a_blocked_file_shortens_the_wait_only_in_its_directory() {
        let storage = storage(1500, 100);
        let blocking = Blocking::new();
        assert!(blocking.read(storage, "/mnt/a/1").is_err());
        let slow = |path: &str| {
            let sleep = |_: &Progress| std::thread::sleep(Duration::from_millis(300));
            storage.with_timeout(Path::new(path), sleep)
        };
        assert!(slow("/mnt/b/1").is_ok(), "other storage has the usual time");
        assert!(slow("/mnt/a/2").is_err());
        let deadline = Instant::now() + Duration::from_secs(20);
        while storage.state.lock().blocked.len() > 1 {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(
            slow("/mnt/a/2").is_ok(),
            "it has shown that it only is slow"
        );
    }

    #[test]
    fn slow_files_are_read_in_the_end() {
        let storage = storage(600, 100);
        let path = Path::new("/mnt/slow");
        let in_steps = |progress: &Progress| {
            for _ in 0..8 {
                std::thread::sleep(Duration::from_millis(100));
                progress.step();
            }
        };
        assert!(storage.with_timeout(path, in_steps).is_ok(), "it goes on");
        let at_once = |_: &Progress| std::thread::sleep(Duration::from_millis(900));
        assert!(storage.with_timeout(path, at_once).is_err());
        wait_until_free(storage);
        assert!(storage.with_timeout(path, at_once).is_ok());
        assert!(
            storage.with_timeout(path, at_once).is_ok(),
            "and remains so"
        );
        assert!(storage.with_timeout(path, |_| ()).is_ok());
        assert!(storage.state.lock().slow.is_empty(), "it is fast again");
    }

    #[test]
    fn results_at_the_last_moment_do_not_leave_a_file_blocked() {
        let storage = storage(2, 2);
        for i in 0..200 {
            let path = PathBuf::from(format!("/mnt/{i}/file"));
            let nap = Duration::from_micros(1900 + i % 20 * 50);
            let _ = storage.with_timeout(&path, move |_| std::thread::sleep(nap));
        }
        wait_until_free(storage);
    }

    #[test]
    fn a_panic_reaches_the_caller() {
        let storage = storage(10_000, 500);
        for _ in 0..2 {
            let read =
                || storage.with_timeout(Path::new("/panics"), |_| panic!("expected by the test"));
            assert!(catch_unwind(AssertUnwindSafe(|| drop(read()))).is_err());
        }
    }

    #[test]
    fn observed_reads_show_what_was_read() {
        let dir = std::env::temp_dir().join(format!("axle_observed_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (file, changing) = (dir.join("file"), dir.join("changing"));
        std::fs::write(&file, "a").unwrap();
        std::fs::write(&changing, "a").unwrap();
        let read = |path: &Path| crate::util::read_bounded_regular_file(path, "file", 9, true);
        let (inner, outer) = observe(|| {
            let ((), inner) = observe(|| {
                assert!(read(&file).is_ok() && read(&changing).is_ok());
                std::fs::write(&changing, "b").unwrap();
                assert!(read(&file).is_ok() && read(&changing).is_ok());
                assert!(read(&dir.join("missing")).is_err());
            });
            inner
        });
        assert!(outer.contents.is_empty() && inner.blocked.is_empty());
        assert!(inner.contents[&file].is_some());
        assert_eq!(inner.contents[&changing], None);
        assert_eq!(inner.contents[&dir.join("missing")], None);
        let ((), repeated) = observe(|| inner.repeat());
        assert_eq!(repeated.contents, inner.contents);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
