//! Access to files on storage that may not answer, such as a network mount whose server is gone. The
//! kernel blocks a thread in such a call for as long as that takes, and nothing can interrupt it. So
//! the call is made on a thread of its own, which is left behind if nothing happens for too long.

use crate::util::LogThrottle;
use parking_lot::Mutex;
use std::any::TypeId;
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
    short_patience: Duration::from_millis(250),
    patience_per_pass: Duration::from_secs(60),
    first_retry: Duration::from_secs(60),
    last_retry: Duration::from_secs(60 * 60),
    state: Mutex::default(),
    #[cfg(test)]
    pause_giving_up: Duration::ZERO,
});

/// Limits for threads that are blocked. Those of retries stop earlier, so that they never keep a file
/// from being read for the first time.
const MAX_BLOCKED_PER_FILE: usize = 16;
const MAX_BLOCKED_AFTER_RETRY: usize = 128;
const MAX_BLOCKED: usize = 256;

struct Storage {
    /// How long an access may go on without any progress.
    patience: Duration,
    /// The same after one was given up in the same pass, and for retries.
    short_patience: Duration,
    /// How long one pass may wait in total for files that are given up.
    patience_per_pass: Duration,
    /// When to try a blocked file again. The time doubles with each retry, up to `last_retry`.
    first_retry: Duration,
    last_retry: Duration,
    state: Mutex<State>,
    /// Makes races while a thread is given up likely.
    #[cfg(test)]
    pause_giving_up: Duration,
}

#[derive(Default)]
struct State {
    /// Files with threads that were given up, but still hang.
    blocked: HashMap<PathBuf, BlockedFile>,
    /// How long files needed that were slow, but did answer, by the type of what was read of them.
    slow: HashMap<(PathBuf, TypeId), Duration>,
}

struct BlockedFile {
    threads: usize,
    /// `None` if the file has answered since these threads were given up.
    retry: Option<Retry>,
}

#[derive(Clone, Copy)]
struct Retry {
    at: Instant,
    interval: Duration,
}

/// What to do about a file.
#[derive(PartialEq, Eq)]
enum Turn {
    Read,
    Retry,
    Skip,
}

impl State {
    fn threads(&self) -> usize {
        self.blocked.values().map(|file| file.threads).sum()
    }

    fn is_blocked(&self, path: &Path) -> bool {
        self.blocked.get(path).is_some_and(|b| b.retry.is_some())
    }

    /// The blocked files in the directory of `path`. They often are on the same storage, so when it is
    /// time to try them again, one goes first.
    fn siblings<'a>(&'a mut self, path: &'a Path) -> impl Iterator<Item = (usize, &'a mut Retry)> {
        let in_directory = |other: &Path| other.parent() == path.parent();
        self.blocked.iter_mut().filter_map(move |(other, file)| {
            let retry = file.retry.as_mut().filter(|_| in_directory(other))?;
            Some((file.threads, retry))
        })
    }

    fn turn_of(&mut self, path: &Path, max_retry: Duration) -> Turn {
        let threads = self.threads();
        let Some(file) = self.blocked.get(path) else {
            return if threads < MAX_BLOCKED {
                Turn::Read
            } else {
                Turn::Skip
            };
        };
        let own_threads = file.threads;
        let Some(retry) = file.retry else {
            return if threads < MAX_BLOCKED {
                Turn::Read
            } else {
                Turn::Skip
            };
        };
        let now = Instant::now();
        let is_next = self
            .siblings(path)
            .all(|(threads, _)| threads >= own_threads);
        let may_block = own_threads < MAX_BLOCKED_PER_FILE && threads < MAX_BLOCKED_AFTER_RETRY;
        // The one whose turn it is may not be read any more.
        let is_overdue = now >= retry.at + retry.interval;
        if now < retry.at || !(is_next || is_overdue) || !may_block {
            return Turn::Skip;
        }
        for (_, retry) in self.siblings(path) {
            retry.interval = (retry.interval * 2).min(max_retry);
            retry.at = now + retry.interval;
        }
        Turn::Retry
    }

    /// Something was read at `path`, or failed for another reason.
    fn answered(&mut self, path: &Path) {
        if !self.is_blocked(path) {
            return;
        }
        info!(path = %path.display(), "storage answers again");
        let now = Instant::now();
        for (_, retry) in self.siblings(path) {
            retry.at = now;
        }
        if let Some(file) = self.blocked.get_mut(path) {
            file.retry = None;
        }
    }

    /// Tells whether this is news.
    fn give_up(&mut self, path: &Path, first_retry: Duration) -> bool {
        let file = self.blocked.entry(path.to_path_buf());
        let file = file.or_insert(BlockedFile {
            threads: 0,
            retry: None,
        });
        file.threads += 1;
        let is_first = file.retry.is_none();
        file.retry.get_or_insert_with(|| Retry {
            at: Instant::now() + first_retry,
            interval: first_retry,
        });
        is_first
    }

    fn thread_ended(&mut self, path: &Path) {
        if let Some(file) = self.blocked.get_mut(path) {
            file.threads -= 1;
            if file.threads == 0 {
                self.blocked.remove(path);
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
/// too long, and at once while an earlier call for the same path is still blocked, apart from retries at
/// growing intervals. The result of a call that was given up is dropped, but a later call of the same
/// kind gets more time if this one did finish after all.
pub(crate) fn with_timeout<T: Send + 'static>(
    path: &Path,
    access: impl FnOnce(&Progress) -> T + Send + 'static,
) -> io::Result<T> {
    STORAGE.with_timeout(path, access)
}

thread_local! {
    /// How long the current pass has waited for files that were given up.
    static WAITED: Cell<Option<Duration>> = const { Cell::new(None) };
}

/// Run `f`, which reads several files. The usual patience is for the first of them that is given up in
/// it. The others get less from then on, so that many files on storage that is gone do not add up.
pub(crate) fn pass<R>(f: impl FnOnce() -> R) -> R {
    struct Restore(Option<Duration>);
    impl Drop for Restore {
        fn drop(&mut self) {
            WAITED.set(self.0);
        }
    }
    let outer = WAITED.get();
    // Part of the outer pass, if there is one.
    let _restore = outer.is_none().then(|| {
        WAITED.set(Some(Duration::ZERO));
        Restore(None)
    });
    f()
}

pub(crate) fn metadata(path: &Path) -> io::Result<std::fs::Metadata> {
    let owned_path = path.to_path_buf();
    with_timeout(path, move |_| std::fs::metadata(owned_path)).flatten()
}

pub(crate) fn canonicalize(path: &Path) -> io::Result<PathBuf> {
    let owned_path = path.to_path_buf();
    with_timeout(path, move |_| std::fs::canonicalize(owned_path)).flatten()
}

/// Repeat `f` for as long as `limit` while it fails because storage does not answer.
#[cfg_attr(not(feature = "pangolin"), allow(dead_code))]
pub(crate) fn retry_for<T>(limit: Duration, f: impl Fn() -> io::Result<T>) -> io::Result<T> {
    let started = Instant::now();
    loop {
        match pass(&f) {
            Err(e) if e.kind() == io::ErrorKind::TimedOut && started.elapsed() < limit => {
                std::thread::sleep(Duration::from_millis(100));
            }
            result => return result,
        }
    }
}

/// Whether `path` was given up and has not answered since.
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
        let failed = |message: String| {
            record(|reads| reads.add_blocked(path));
            io::Error::new(io::ErrorKind::TimedOut, message)
        };
        let blocked = || failed(format!("storage does not answer for '{}'", path.display()));
        let kind = (path.to_path_buf(), TypeId::of::<T>());
        let waited = WAITED.get().unwrap_or_default();
        let patience = {
            let mut state = self.state.lock();
            let usual = match state.turn_of(path, self.last_retry) {
                Turn::Skip => {
                    let is_new = !state.is_blocked(path);
                    drop(state);
                    if is_new {
                        static WARN_THROTTLE: LogThrottle = LogThrottle::new(60);
                        if let Some(suppressed) = WARN_THROTTLE.should_log() {
                            warn!(path = %path.display(), suppressed, "not reading this file, because too many others do not answer");
                        }
                    }
                    return Err(blocked());
                }
                Turn::Retry => self.short_patience,
                Turn::Read => {
                    let slow = state.slow.get(&kind).copied().unwrap_or_default();
                    let usual = match waited.is_zero() {
                        true => self.patience,
                        false => self.short_patience,
                    };
                    usual.max(slow * 2)
                }
            };
            usual.min(self.patience_per_pass.saturating_sub(waited))
        };
        if patience.is_zero() {
            return Err(blocked());
        }
        #[cfg(test)]
        let patience = hold::patience(path).unwrap_or(patience);
        let (done, result) = mpsc::channel();
        let steps = Arc::<AtomicU64>::default();
        let progress = Progress {
            steps: Arc::clone(&steps),
            last: Cell::new(Instant::now()),
            longest_step: Cell::default(),
        };
        let started = Instant::now();
        std::thread::Builder::new()
            .name("axle-storage".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                #[cfg(test)]
                hold::wait(&kind.0);
                let result = catch_unwind(AssertUnwindSafe(|| access(&progress)));
                progress.step();
                let needed = progress.longest_step.get();
                // Locked while sending, so that the caller either gets the result or has counted this
                // thread as blocked before.
                let mut state = self.state.lock();
                state.answered(&kind.0);
                let was_given_up = done.send(result).is_err();
                if was_given_up {
                    state.thread_ended(&kind.0);
                }
                if needed > self.short_patience / 2 {
                    state.slow.insert(kind, needed);
                } else {
                    state.slow.remove(&kind);
                }
            })
            .map_err(|e| {
                warn!(path = %path.display(), error = %e, "cannot start a thread to read this file");
                failed(format!(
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
        let is_first = state.give_up(path, self.first_retry);
        drop(state);
        if WAITED.get().is_some() {
            WAITED.set(Some(waited + started.elapsed()));
        }
        if is_first {
            warn!(
                path = %path.display(),
                "storage does not answer; not reading this file until it does"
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

/// Run `f` as a [`pass`] and tell what it read on this thread. Nothing of that shows up in an outer
/// call.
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
    let result = pass(f);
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
        below.map(|(_, file)| file.threads).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::util::captured_logs;
    use std::sync::atomic::AtomicUsize;

    fn storage(patience_ms: u64, short_ms: u64) -> Storage {
        Storage {
            patience: Duration::from_millis(patience_ms),
            short_patience: Duration::from_millis(short_ms),
            patience_per_pass: Duration::from_secs(60),
            first_retry: Duration::from_secs(60),
            last_retry: Duration::from_secs(60 * 60),
            state: Mutex::default(),
            pause_giving_up: Duration::from_millis(1),
        }
    }

    fn leak(storage: Storage) -> &'static Storage {
        Box::leak(Box::new(storage))
    }

    fn wait_until_free(storage: &Storage) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !storage.state.lock().blocked.is_empty() {
            assert!(Instant::now() < deadline, "no thread stays blocked");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Accesses that hang until this is dropped, and a count of them.
    struct Dead {
        _release: mpsc::Sender<()>,
        released: Arc<Mutex<mpsc::Receiver<()>>>,
        count: Arc<AtomicUsize>,
    }

    impl Dead {
        fn new() -> Self {
            let (release, released) = mpsc::channel();
            Self {
                _release: release,
                released: Arc::new(Mutex::new(released)),
                count: Arc::default(),
            }
        }

        fn read(&self, storage: &'static Storage, path: &str) -> io::Result<()> {
            let (released, count) = (Arc::clone(&self.released), Arc::clone(&self.count));
            storage.with_timeout(Path::new(path), move |_| {
                count.fetch_add(1, Ordering::SeqCst);
                let _ = released.lock().recv();
            })
        }

        fn count(&self) -> usize {
            self.count.load(Ordering::SeqCst)
        }
    }

    fn read(storage: &'static Storage, path: &str) -> io::Result<()> {
        storage.with_timeout(Path::new(path), |_| ())
    }

    #[test]
    fn dead_files_cost_one_thread_and_little_time_and_do_not_affect_others() {
        let storage = leak(storage(500, 100));
        let dead = Dead::new();
        let start = Instant::now();
        let logs = captured_logs(|| {
            pass(|| {
                for file in 0..10 {
                    let error = dead.read(storage, &format!("/mnt/{file}")).unwrap_err();
                    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
                    assert!(read(storage, &format!("/mnt/healthy-{file}")).is_ok());
                }
            });
        });
        let first = start.elapsed();
        assert!(first >= Duration::from_millis(500 + 9 * 100), "{first:?}");
        assert!(first < Duration::from_millis(5000), "{first:?}");
        assert_eq!(logs.matches("storage does not answer").count(), 10);
        assert_eq!(dead.count(), 10);

        let start = Instant::now();
        let logs = captured_logs(|| {
            for file in 0..10 {
                assert!(dead.read(storage, &format!("/mnt/{file}")).is_err());
            }
        });
        assert!(start.elapsed() < Duration::from_millis(400));
        assert_eq!((dead.count(), &*logs), (10, ""));
        drop(dead);
        wait_until_free(storage);
        assert!(read(storage, "/mnt/7").is_ok());
    }

    #[test]
    fn a_pass_waits_only_so_long() {
        let storage = leak(Storage {
            patience_per_pass: Duration::from_millis(300),
            ..storage(100, 50)
        });
        let dead = Dead::new();
        let read_all = || {
            pass(|| {
                for file in 0..12 {
                    assert!(dead.read(storage, &format!("/mnt/{file}")).is_err());
                }
            });
            dead.count()
        };
        // 100 ms and four times 50 ms, or less often if it takes longer.
        let first = read_all();
        assert!((2..=5).contains(&first), "{first}");
        // The next pass goes on with those that were left out.
        assert!(read_all() > first);
        for _ in 0..12 {
            read_all();
        }
        assert_eq!(read_all(), 12);
        // Another pass inside belongs to the outer one.
        pass(|| {
            assert!(dead.read(storage, "/mnt/a").is_err());
            let start = Instant::now();
            pass(|| assert!(dead.read(storage, "/mnt/b").is_err()));
            assert!(start.elapsed() >= Duration::from_millis(50));
            assert!(WAITED.get().unwrap() >= Duration::from_millis(150));
        });
        assert!(WAITED.get().is_none());
    }

    #[test]
    fn repaired_storage_is_used_although_old_threads_still_hang() {
        let retry = Duration::from_millis(400);
        let storage = leak(Storage {
            first_retry: retry,
            ..storage(100, 60)
        });
        let dead = Dead::new();
        let files = ["/mnt/1", "/mnt/2", "/mnt/3"];
        for file in files {
            assert!(dead.read(storage, file).is_err());
        }
        assert_eq!(dead.count(), 3);
        // One of them tries it for all, each time another one.
        for round in 1..=3 {
            std::thread::sleep(retry * 2u32.pow(round - 1));
            for file in files {
                assert!(dead.read(storage, file).is_err());
            }
            assert_eq!(dead.count(), 3 + round as usize);
        }
        let threads = |file: &str| storage.state.lock().blocked[Path::new(file)].threads;
        assert_eq!(files.map(threads), [2, 2, 2]);

        assert!(read(storage, "/mnt/1").is_err(), "not yet");
        std::thread::sleep(retry * 8);
        assert!(read(storage, "/mnt/1").is_ok());
        assert!(files.iter().all(|file| read(storage, file).is_ok()));
        assert!(files.iter().all(|file| read(storage, file).is_ok()));
        assert_eq!(files.map(threads), [2, 2, 2], "these are still counted");

        // One that is not read any more does not hold up another one.
        let gone = "/other/gone";
        assert!(dead.read(storage, gone).is_err() && dead.read(storage, "/other/file").is_err());
        std::thread::sleep(retry);
        assert!(dead.read(storage, "/other/file").is_err());
        assert_eq!((threads(gone), threads("/other/file")), (1, 2));
        std::thread::sleep(retry * 2);
        assert!(
            read(storage, "/other/file").is_err(),
            "the other one is next"
        );
        std::thread::sleep(retry * 2);
        assert!(read(storage, "/other/file").is_ok());
        drop(dead);
        wait_until_free(storage);
    }

    #[test]
    fn retries_and_blocked_threads_are_limited() {
        let storage = leak(Storage {
            first_retry: Duration::ZERO,
            last_retry: Duration::ZERO,
            pause_giving_up: Duration::ZERO,
            ..storage(3, 1)
        });
        let dead = Dead::new();
        for _ in 0..30 {
            assert!(dead.read(storage, "/one/file").is_err());
        }
        let threads = || storage.state.lock().threads();
        assert_eq!(threads(), MAX_BLOCKED_PER_FILE);
        for i in 0..400 {
            assert!(dead.read(storage, &format!("/{}/file", i % 20)).is_err());
        }
        assert_eq!(threads(), MAX_BLOCKED_AFTER_RETRY);
        // Three milliseconds may be too short for this now and then.
        let read_healthy = || {
            let deadline = Instant::now() + Duration::from_secs(20);
            while read(storage, "/healthy").is_err() {
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        read_healthy();
        let logs = captured_logs(|| {
            for i in 0..200 {
                assert!(dead.read(storage, &format!("/more/{i}")).is_err());
            }
            assert!(read(storage, "/healthy").is_err());
        });
        assert_eq!(threads(), MAX_BLOCKED);
        assert_eq!(logs.matches("too many others").count(), 1, "{logs}");
        drop(dead);
        wait_until_free(storage);
        read_healthy();
    }

    #[test]
    fn slow_files_are_read_in_the_end() {
        let storage = leak(storage(600, 100));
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
        // Another kind of access that is fast says nothing about this one.
        assert!(storage.with_timeout(path, |_| "metadata").is_ok());
        assert!(storage.with_timeout(path, at_once).is_ok());
        assert!(storage.with_timeout(path, |_| "metadata").is_ok());
        assert!(
            storage.with_timeout(path, at_once).is_ok(),
            "and remains so"
        );
        assert!(storage.with_timeout(path, |_| ()).is_ok());
        assert!(storage.state.lock().slow.is_empty(), "it is fast again");
    }

    #[test]
    fn results_at_the_last_moment_do_not_leave_a_file_blocked() {
        let storage = leak(storage(2, 2));
        for i in 0..200 {
            let path = PathBuf::from(format!("/mnt/{i}/file"));
            let nap = Duration::from_micros(1900 + i % 20 * 50);
            let _ = storage.with_timeout(&path, move |_| std::thread::sleep(nap));
        }
        wait_until_free(storage);
    }

    #[test]
    fn a_panic_reaches_the_caller() {
        let storage = leak(storage(10_000, 500));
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
