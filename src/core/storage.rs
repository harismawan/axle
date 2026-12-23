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
    last_retry: Duration::from_secs(24 * 60 * 60),
    last_cheap_retry: Duration::from_secs(60 * 60),
    state: Mutex::default(),
    #[cfg(test)]
    pause_giving_up: Duration::ZERO,
});

/// Limits for threads that are blocked. Those of retries stop earlier, so that they never keep a file
/// from being read for the first time. The retries of one file last for about a week.
const MAX_BLOCKED_PER_FILE: usize = 18;
const MAX_BLOCKED_AFTER_RETRY: usize = 128;
const MAX_BLOCKED: usize = 256;

struct Storage {
    /// How long an access may go on without any progress.
    patience: Duration,
    /// The same after one was given up in the same pass, and for retries.
    short_patience: Duration,
    /// How long one pass may wait in total for files that are given up.
    patience_per_pass: Duration,
    /// When to try a blocked file again. The time doubles with each retry, up to `last_retry`, or only
    /// up to `last_cheap_retry` if the attempts end with an error and leave no thread behind.
    first_retry: Duration,
    last_retry: Duration,
    last_cheap_retry: Duration,
    state: Mutex<State>,
    /// Makes races while a thread is given up likely.
    #[cfg(test)]
    pause_giving_up: Duration,
}

/// A file, and the type of what is read of it: its contents may be blocked while its metadata is not.
type Access = (PathBuf, TypeId);

#[derive(Default)]
struct State {
    /// What was given up and has not answered since, or still has threads that hang.
    blocked: HashMap<Access, Blocked>,
    /// How long it took for what was slow, but did answer.
    slow: HashMap<Access, Duration>,
    attempts: u64,
}

struct Blocked {
    threads: usize,
    /// The last attempt that was given up. Only this one can show that the storage answers again.
    last_attempt: u64,
    /// `None` if there was an answer since these threads were given up.
    retry: Option<Retry>,
}

#[derive(Clone, Copy)]
struct Retry {
    at: Instant,
    interval: Duration,
    /// There are too many blocked threads to go on.
    has_stopped: bool,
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
        self.blocked.values().map(|blocked| blocked.threads).sum()
    }

    fn is_blocked(&self, access: &Access) -> bool {
        self.blocked.get(access).is_some_and(|b| b.retry.is_some())
    }

    /// What is blocked in the same directory. That often is on the same storage, so when it is time to
    /// try it again, one goes first.
    fn siblings<'a>(
        &'a mut self,
        (path, kind): &'a Access,
    ) -> impl Iterator<Item = (usize, &'a mut Retry)> {
        self.blocked.iter_mut().filter_map(move |(other, blocked)| {
            let is_sibling = other.0.parent() == path.parent() && other.1 == *kind;
            let retry = blocked.retry.as_mut().filter(|_| is_sibling)?;
            Some((blocked.threads, retry))
        })
    }

    fn turn_of(&mut self, access: &Access, storage: &Storage) -> Turn {
        let threads = self.threads();
        let blocked = self.blocked.get(access);
        let own_threads = blocked.map_or(0, |blocked| blocked.threads);
        let Some(retry) = blocked.and_then(|blocked| blocked.retry) else {
            return match threads < MAX_BLOCKED {
                true => Turn::Read,
                false => Turn::Skip,
            };
        };
        let now = Instant::now();
        let is_next = self
            .siblings(access)
            .all(|(threads, _)| threads >= own_threads);
        // The one whose turn it is may not be read any more.
        let is_overdue = now >= retry.at + retry.interval;
        if now < retry.at || !(is_next || is_overdue) {
            return Turn::Skip;
        }
        if own_threads >= MAX_BLOCKED_PER_FILE || threads >= MAX_BLOCKED_AFTER_RETRY {
            if !retry.has_stopped {
                warn!(
                    path = %access.0.display(),
                    blocked_threads = threads,
                    "giving up on this file, because too many attempts to read it hang; what was read of it before stays in use until a restart, unless one of them ends"
                );
            }
            if let Some(retry) = self.blocked.get_mut(access).and_then(|b| b.retry.as_mut()) {
                retry.has_stopped = true;
            }
            return Turn::Skip;
        }
        let max_retry = match own_threads {
            0 => storage.last_cheap_retry,
            _ => storage.last_retry,
        };
        for (_, retry) in self.siblings(access) {
            retry.interval = (retry.interval * 2).min(max_retry);
            retry.at = now + retry.interval;
            retry.has_stopped = false;
        }
        Turn::Retry
    }

    fn answered(&mut self, access: &Access) {
        if !self.is_blocked(access) {
            return;
        }
        info!(path = %access.0.display(), "storage answers again");
        let now = Instant::now();
        for (_, retry) in self.siblings(access) {
            retry.at = now;
        }
        if let Some(blocked) = self.blocked.get_mut(access) {
            blocked.retry = None;
        }
    }

    /// Tells whether this is news.
    fn give_up(&mut self, access: Access, attempt: u64, first_retry: Duration) -> bool {
        let blocked = self.blocked.entry(access).or_insert(Blocked {
            threads: 0,
            last_attempt: attempt,
            retry: None,
        });
        blocked.threads += 1;
        blocked.last_attempt = blocked.last_attempt.max(attempt);
        let is_first = blocked.retry.is_none();
        blocked.retry.get_or_insert(Retry {
            at: Instant::now() + first_retry,
            interval: first_retry,
            has_stopped: false,
        });
        is_first
    }

    /// An attempt that was given up has ended after all. Tells whether it was the last one.
    fn ended(&mut self, access: &Access, attempt: u64, is_answer: bool) -> bool {
        let Some(blocked) = self.blocked.get_mut(access) else {
            return false;
        };
        blocked.threads -= 1;
        let is_last = blocked.last_attempt == attempt;
        if is_answer && is_last {
            self.answered(access);
        }
        let is_over = |blocked: &Blocked| blocked.threads == 0 && blocked.retry.is_none();
        if self.blocked.get(access).is_some_and(is_over) {
            self.blocked.remove(access);
        }
        is_last
    }
}

/// Whether the storage has told something about the file. Other errors may only mean that it has been
/// unreachable for too long.
fn is_answer<T>(result: &io::Result<T>) -> bool {
    use io::ErrorKind::{InvalidData, InvalidInput, NotFound, PermissionDenied};
    match result {
        Ok(_) => true,
        Err(e) => matches!(
            e.kind(),
            NotFound | PermissionDenied | InvalidData | InvalidInput
        ),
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
/// growing intervals. The result of a call that was given up is dropped, but a later call for the same
/// type gets more time if this one did succeed after all.
pub(crate) fn with_timeout<T: Send + 'static>(
    path: &Path,
    read: impl FnOnce(&Progress) -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    STORAGE.with_timeout(path, read)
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
    with_timeout(path, move |_| std::fs::metadata(owned_path))
}

pub(crate) fn canonicalize(path: &Path) -> io::Result<PathBuf> {
    let owned_path = path.to_path_buf();
    with_timeout(path, move |_| std::fs::canonicalize(owned_path))
}

/// Repeat `f` for as long as `limit` while it fails because storage does not answer. That is as soon as
/// the storage does, since `f` may do a lot of work.
#[cfg_attr(not(feature = "pangolin"), allow(dead_code))]
pub(crate) fn retry_for<T>(limit: Duration, f: impl Fn() -> io::Result<T>) -> io::Result<T> {
    let started = Instant::now();
    loop {
        let (result, reads) = observe(&f);
        let is_blocked = |result: &io::Result<T>| {
            let error = result.as_ref().err();
            error.is_some_and(|e| e.kind() == io::ErrorKind::TimedOut)
        };
        if !is_blocked(&result) || started.elapsed() >= limit {
            return result;
        }
        loop {
            std::thread::sleep(limit / 60);
            let is_waiting = reads.blocked.iter().any(|path| self::is_blocked(path));
            if !is_waiting || started.elapsed() >= limit {
                break;
            }
        }
    }
}

/// Whether `path` was given up and has not answered since.
#[cfg_attr(not(feature = "pangolin"), allow(dead_code))]
pub(crate) fn is_blocked(path: &Path) -> bool {
    let state = STORAGE.state.lock();
    let mut blocked = state.blocked.iter().filter(|(_, b)| b.retry.is_some());
    blocked.any(|((blocked, _), _)| blocked == path)
}

impl Storage {
    fn with_timeout<T: Send + 'static>(
        &'static self,
        path: &Path,
        read: impl FnOnce(&Progress) -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let failed = |message: String| {
            record(|reads| reads.add_blocked(path));
            io::Error::new(io::ErrorKind::TimedOut, message)
        };
        let blocked = || failed(format!("storage does not answer for '{}'", path.display()));
        let access: Access = (path.to_path_buf(), TypeId::of::<T>());
        let waited = WAITED.get().unwrap_or_default();
        let left = self.patience_per_pass.saturating_sub(waited);
        if left.is_zero() {
            return Err(blocked());
        }
        let (patience, attempt) = {
            let mut state = self.state.lock();
            let usual = match state.turn_of(&access, self) {
                Turn::Skip => {
                    let is_new = !state.is_blocked(&access);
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
                    let slow = state.slow.get(&access).copied().unwrap_or_default();
                    let usual = match waited.is_zero() {
                        true => self.patience,
                        false => self.short_patience,
                    };
                    usual.max(slow * 2)
                }
            };
            state.attempts += 1;
            (usual.min(left), state.attempts)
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
        let started = Instant::now();
        let own_access = access.clone();
        std::thread::Builder::new()
            .name("axle-storage".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                #[cfg(test)]
                let read = |progress: &Progress| hold::before(&access).and_then(|()| read(progress));
                let result = catch_unwind(AssertUnwindSafe(|| read(&progress)));
                progress.step();
                let needed = progress.longest_step.get();
                let is_answer = matches!(&result, Ok(result) if is_answer(result));
                // Locked while sending, so that the caller either gets the result or has counted this
                // thread as blocked before.
                let mut state = self.state.lock();
                let is_current = if done.send(result).is_ok() {
                    state.answered(&access);
                    true
                } else {
                    state.ended(&access, attempt, is_answer)
                };
                if is_answer && is_current {
                    if needed > self.short_patience / 2 {
                        state.slow.insert(access, needed);
                    } else {
                        state.slow.remove(&access);
                    }
                }
            })
            .map_err(|e| {
                warn!(path = %path.display(), error = %e, "cannot start a thread to read this file");
                failed(format!(
                    "cannot start a thread to read '{}': {e}",
                    path.display()
                ))
            })?;
        let unwrap = |result: std::thread::Result<io::Result<T>>| {
            result.unwrap_or_else(|e| resume_unwind(e))
        };
        let mut seen = 0;
        loop {
            if let Ok(result) = result.recv_timeout(patience) {
                return unwrap(result);
            }
            let now = steps.load(Ordering::Relaxed);
            if std::mem::replace(&mut seen, now) == now {
                break;
            }
        }
        let mut state = self.state.lock();
        if let Ok(result) = result.try_recv() {
            drop(state);
            return unwrap(result);
        }
        #[cfg(test)]
        std::thread::sleep(self.pause_giving_up);
        drop(result);
        let is_first = state.give_up(own_access, attempt, self.first_retry);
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

    static FAILING: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    pub(crate) struct Failing(PathBuf);

    /// Let everything fail that is to be read at `path` or below it, except for metadata.
    pub(crate) fn fail(path: &Path) -> Failing {
        FAILING.lock().push(path.to_path_buf());
        Failing(path.to_path_buf())
    }

    impl Drop for Failing {
        fn drop(&mut self) {
            FAILING.lock().retain(|failing| *failing != self.0);
        }
    }

    pub(super) fn before((path, kind): &Access) -> io::Result<()> {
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
        drop(held);
        let is_metadata = *kind == TypeId::of::<std::fs::Metadata>();
        match !is_metadata && is_held(&FAILING.lock(), path) {
            true => Err(io::Error::other("made to fail by a test")),
            false => Ok(()),
        }
    }

    /// Short for what cannot answer anyway.
    pub(super) fn patience(path: &Path) -> Option<Duration> {
        is_held(&HELD.lock(), path).then_some(Duration::from_millis(100))
    }

    /// Threads that are blocked at or below `path`.
    pub(crate) fn blocked_threads(path: &Path) -> usize {
        let state = STORAGE.state.lock();
        let blocked = state.blocked.iter();
        let below = blocked.filter(|((blocked, _), _)| blocked.starts_with(path));
        below.map(|(_, blocked)| blocked.threads).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::util::captured_logs;

    fn storage(patience_ms: u64, short_ms: u64) -> Storage {
        Storage {
            patience: Duration::from_millis(patience_ms),
            short_patience: Duration::from_millis(short_ms),
            patience_per_pass: Duration::from_secs(60),
            first_retry: Duration::from_secs(60),
            last_retry: Duration::from_secs(24 * 60 * 60),
            last_cheap_retry: Duration::from_secs(60 * 60),
            state: Mutex::default(),
            pause_giving_up: Duration::from_millis(1),
        }
    }

    fn leak(storage: Storage) -> &'static Storage {
        Box::leak(Box::new(storage))
    }

    fn wait_until(what: &str, mut is_true: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !is_true() {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn wait_until_free(storage: &Storage) {
        let is_free = || storage.state.lock().blocked.is_empty();
        wait_until("nothing stays blocked", is_free);
    }

    /// As if this time had passed since everything was blocked.
    fn skip(storage: &Storage, time: Duration) {
        for blocked in storage.state.lock().blocked.values_mut() {
            if let Some(retry) = &mut blocked.retry {
                retry.at -= time;
            }
        }
    }

    /// Accesses that hang until this is dropped, and a count of them.
    struct Dead {
        _release: mpsc::Sender<()>,
        released: Arc<Mutex<mpsc::Receiver<()>>>,
        count: Cell<u64>,
    }

    impl Dead {
        fn new() -> Self {
            let (release, released) = mpsc::channel();
            Self {
                _release: release,
                released: Arc::new(Mutex::new(released)),
                count: Cell::default(),
            }
        }

        fn read(&self, storage: &'static Storage, path: &str) -> io::Result<()> {
            let released = Arc::clone(&self.released);
            // The thread may only start after it has been given up.
            let attempts = || storage.state.lock().attempts;
            let before = attempts();
            let result = storage.with_timeout(Path::new(path), move |_| {
                let _ = released.lock().recv();
                Ok(())
            });
            self.count.set(self.count.get() + attempts() - before);
            result
        }

        fn count(&self) -> usize {
            self.count.get() as usize
        }
    }

    /// Read a file that answers. A busy machine may need more time than such a short patience, but then
    /// the next attempt succeeds.
    fn read(storage: &'static Storage, path: &str) {
        let is_read = || storage.with_timeout(Path::new(path), |_| Ok(())).is_ok();
        wait_until(path, is_read);
    }

    /// Whether nothing is tried at `path` at the moment.
    fn is_skipped(storage: &'static Storage, path: &str) -> bool {
        let attempts = || storage.state.lock().attempts;
        let before = attempts();
        let result = storage.with_timeout(Path::new(path), |_| Ok(()));
        result.is_err() && attempts() == before
    }

    #[test]
    fn dead_files_cost_one_thread_and_little_time_and_do_not_affect_others() {
        const PATIENCE: Duration = Duration::from_secs(2);
        let storage = leak(storage(2000, 50));
        let dead = Dead::new();
        let start = Instant::now();
        let logs = captured_logs(|| {
            pass(|| {
                for file in 0..10 {
                    let error = dead.read(storage, &format!("/mnt/{file}")).unwrap_err();
                    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
                    read(storage, &format!("/mnt/healthy-{file}"));
                }
            });
        });
        let first = start.elapsed();
        assert!(first >= PATIENCE, "{first:?}");
        assert!(first < PATIENCE * 6, "{first:?}");
        let mentions = |file: usize| logs.matches(&format!("path=/mnt/{file}\n")).count();
        assert!((0..10).all(|file| mentions(file) == 1), "{logs}");
        assert_eq!(dead.count(), 10);

        let start = Instant::now();
        for file in 0..10 {
            assert!(is_skipped(storage, &format!("/mnt/{file}")));
        }
        assert!(start.elapsed() < PATIENCE);
        drop(dead);
        wait_until_free(storage);
        read(storage, "/mnt/7");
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
        const MINUTE: Duration = Duration::from_secs(60);
        let storage = leak(storage(100, 60));
        let dead = Dead::new();
        let files = ["/mnt/1", "/mnt/2", "/mnt/3"];
        for file in files {
            assert!(dead.read(storage, file).is_err());
        }
        assert_eq!(dead.count(), 3);
        // One of them tries it for all, each time another one.
        for round in 0..3 {
            assert!(files.iter().all(|file| is_skipped(storage, file)));
            skip(storage, MINUTE * 2u32.pow(round));
            for file in files {
                assert!(dead.read(storage, file).is_err());
            }
            assert_eq!(dead.count(), 4 + round as usize);
        }
        let threads = |file: &str| {
            let state = storage.state.lock();
            let mut blocked = state.blocked.iter();
            let blocked = blocked.find(|((path, _), _)| path == Path::new(file));
            blocked.unwrap().1.threads
        };
        assert_eq!(files.map(threads), [2, 2, 2]);

        assert!(is_skipped(storage, "/mnt/1"), "not yet");
        skip(storage, MINUTE * 8);
        for file in files.iter().chain(&files) {
            read(storage, file);
        }
        wait_until("these are still counted", || {
            files.map(threads) == [2, 2, 2]
        });

        // One that is not read any more does not hold up another one for ever.
        let (gone, file) = ("/other/gone", "/other/file");
        assert!(dead.read(storage, gone).is_err() && dead.read(storage, file).is_err());
        skip(storage, MINUTE);
        assert!(dead.read(storage, file).is_err());
        assert_eq!((threads(gone), threads(file)), (1, 2));
        skip(storage, MINUTE * 2);
        assert!(is_skipped(storage, file), "the other one is next");
        skip(storage, MINUTE * 2);
        read(storage, file);
        drop(dead);
        wait_until_free(storage);
    }

    /// For example a soft NFS mount, which returns an error after some minutes.
    #[test]
    fn an_attempt_that_ends_with_an_error_after_all_is_no_answer() {
        const MINUTE: Duration = Duration::from_secs(60);
        let storage = leak(storage(50, 20));
        let path = Path::new("/mnt/soft");
        let give_up = |result: fn() -> io::Result<()>| {
            let (end, ended) = mpsc::channel::<()>();
            let given_up = storage.with_timeout(path, move |_| {
                let _ = ended.recv();
                result()
            });
            assert_eq!(given_up.unwrap_err().kind(), io::ErrorKind::TimedOut);
            end
        };
        let retry = || {
            let state = storage.state.lock();
            let blocked = state.blocked.values().next().unwrap();
            assert!(state.slow.is_empty());
            (blocked.threads, blocked.retry.unwrap().interval)
        };
        let error = || Err(io::Error::other("I/O error"));
        drop(give_up(error));
        wait_until("the thread ends", || retry() == (0, MINUTE));
        assert!(is_skipped(storage, "/mnt/soft"));
        // Without threads that hang, there is no reason to wait for longer than an hour.
        for (skipped, next) in [
            (1, 2),
            (2, 4),
            (4, 8),
            (8, 16),
            (16, 32),
            (32, 60),
            (60, 60),
        ] {
            skip(storage, MINUTE * skipped);
            drop(give_up(error));
            wait_until("the thread ends", || retry() == (0, MINUTE * next));
        }

        // Only the last attempt tells something about the present.
        skip(storage, MINUTE * 60);
        let old = give_up(|| Ok(()));
        skip(storage, MINUTE * 60);
        let new = give_up(|| Ok(()));
        let interval = retry().1;
        drop(old);
        wait_until("the old thread ends", || retry() == (1, interval));
        drop(new);
        wait_until_free(storage);
        storage.state.lock().slow.clear();
        // That a file is gone, for example, is an answer.
        drop(give_up(|| Err(io::ErrorKind::NotFound.into())));
        wait_until_free(storage);
    }

    #[test]
    fn work_that_waits_for_storage_is_repeated_only_when_that_answers() {
        let path = std::env::temp_dir().join(format!("axle_repeated_{}", std::process::id()));
        std::fs::write(&path, "x").unwrap();
        let held = hold::hold(&path);
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(600));
            drop(held);
        });
        let count = Cell::new(0);
        let work = || {
            count.set(count.get() + 1);
            metadata(&path)
        };
        assert!(retry_for(Duration::from_secs(20), work).is_ok());
        assert_eq!(count.get(), 2);
        release.join().unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn metadata_says_nothing_about_blocked_contents() {
        let storage = leak(storage(50, 20));
        let dead = Dead::new();
        let stat = || {
            let stat = || storage.with_timeout(Path::new("/mnt/1"), |_| Ok("metadata"));
            wait_until("the metadata", || stat().is_ok());
        };
        stat();
        assert!(dead.read(storage, "/mnt/1").is_err());
        stat();
        assert!(is_skipped(storage, "/mnt/1"));
        let interval = || {
            let state = storage.state.lock();
            let mut intervals = state.blocked.values().filter_map(|b| b.retry);
            intervals.next().unwrap().interval
        };
        let first = interval();
        skip(storage, first);
        assert!(dead.read(storage, "/mnt/1").is_err());
        stat();
        assert_eq!(interval(), first * 2);
        drop(dead);
        wait_until_free(storage);
    }

    #[test]
    fn retries_and_blocked_threads_are_limited() {
        let storage = leak(Storage {
            first_retry: Duration::ZERO,
            last_retry: Duration::ZERO,
            last_cheap_retry: Duration::ZERO,
            pause_giving_up: Duration::ZERO,
            ..storage(3, 1)
        });
        let dead = Dead::new();
        let logs = captured_logs(|| {
            for _ in 0..30 {
                assert!(dead.read(storage, "/one/file").is_err());
            }
        });
        assert_eq!(logs.matches("giving up on this file").count(), 1, "{logs}");
        let threads = || storage.state.lock().threads();
        assert_eq!(threads(), MAX_BLOCKED_PER_FILE);
        for i in 0..400 {
            assert!(dead.read(storage, &format!("/{}/file", i % 20)).is_err());
        }
        assert_eq!(threads(), MAX_BLOCKED_AFTER_RETRY);
        read(storage, "/healthy");
        let logs = captured_logs(|| {
            for i in 0..200 {
                assert!(dead.read(storage, &format!("/more/{i}")).is_err());
            }
            assert!(is_skipped(storage, "/healthy"));
        });
        assert_eq!(threads(), MAX_BLOCKED);
        assert_eq!(logs.matches("too many others").count(), 1, "{logs}");
        drop(dead);
        wait_until_free(storage);
        read(storage, "/healthy");
    }

    #[test]
    fn the_retries_of_a_file_last_for_a_week() {
        let day = 24 * 60;
        let intervals = (0..).map(|n| 2u64.saturating_pow(n).min(day));
        let minutes: u64 = intervals.take(MAX_BLOCKED_PER_FILE - 1).sum();
        assert!((6 * day..8 * day).contains(&minutes), "{minutes}");
        let storage = leak(storage(1, 1));
        let dead = Dead::new();
        assert!(dead.read(storage, "/mnt/1").is_err());
        let mut waited = Duration::ZERO;
        while dead.count() < MAX_BLOCKED_PER_FILE {
            skip(storage, Duration::from_secs(60));
            waited += Duration::from_secs(60);
            assert!(dead.read(storage, "/mnt/1").is_err());
        }
        assert_eq!(waited.as_secs() / 60, minutes);
        drop(dead);
        wait_until_free(storage);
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
            Ok(())
        };
        assert!(storage.with_timeout(path, in_steps).is_ok(), "it goes on");
        let at_once = |_: &Progress| {
            std::thread::sleep(Duration::from_millis(900));
            Ok(())
        };
        assert!(storage.with_timeout(path, at_once).is_err());
        wait_until_free(storage);
        // Another kind of access that is fast says nothing about this one.
        assert!(storage.with_timeout(path, |_| Ok("metadata")).is_ok());
        assert!(storage.with_timeout(path, at_once).is_ok());
        assert!(storage.with_timeout(path, |_| Ok("metadata")).is_ok());
        assert!(
            storage.with_timeout(path, at_once).is_ok(),
            "and remains so"
        );
        let is_fast_again = || {
            read(storage, "/mnt/slow");
            storage.state.lock().slow.is_empty()
        };
        wait_until("it is fast again", is_fast_again);
    }

    #[test]
    fn results_at_the_last_moment_do_not_leave_a_file_blocked() {
        let storage = leak(storage(2, 2));
        for i in 0..200 {
            let path = PathBuf::from(format!("/mnt/{i}/file"));
            let nap = Duration::from_micros(1900 + i % 20 * 50);
            let _ = storage.with_timeout(&path, move |_| {
                std::thread::sleep(nap);
                Ok(())
            });
        }
        wait_until_free(storage);
    }

    #[test]
    fn a_panic_reaches_the_caller() {
        let storage = leak(storage(10_000, 500));
        for _ in 0..2 {
            let read = || {
                storage.with_timeout(Path::new("/panics"), |_| -> io::Result<()> {
                    panic!("expected by the test")
                })
            };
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
