//! Access to files on storage that may not answer, such as a network mount whose server is gone. The
//! kernel blocks a thread in such a call for as long as that takes, and nothing can interrupt it. So
//! the call is made on a thread of its own, which is left behind if nothing happens for too long.
//!
//! The file is blocked from then on: nobody waits for it, and what was read of it before stays in use.
//! Attempts to read it go on in the background, one at a time, until one of them succeeds, or tells that
//! there is no such file, in reasonable time.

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
    max_hanging: 512,
    max_hanging_with_retries: 384,
    state: Mutex::default(),
    #[cfg(test)]
    pause_giving_up: Duration::ZERO,
});

/// For [`retry_for`] in a caller that reads a file only once in a while. The file may still count as
/// blocked since the last time, and only this call shows that it is not any more.
pub(crate) const PATIENCE_OF_RARE_READERS: Duration = Duration::from_secs(2);
/// For [`retry_for`] at startup, when storage may be slow to come up.
pub(crate) const PATIENCE_AT_STARTUP: Duration = match cfg!(test) {
    true => Duration::from_secs(1),
    false => Duration::from_secs(60),
};

/// How long one pass may wait in total for files that are given up.
const PATIENCE_PER_PASS: Duration = Duration::from_secs(60);
/// Storage that needs longer than this without any progress is not slow, but blocked.
const SLOWEST_ANSWER: Duration = Duration::from_secs(20);
/// An error that takes longer than this may only tell that the storage cannot be reached.
const SLOWEST_ERROR: Duration = Duration::from_secs(1);
/// While an attempt hangs, the next one is made after this time, which doubles with each that hangs.
const FIRST_RETRY: Duration = Duration::from_secs(60);
const LAST_RETRY: Duration = Duration::from_secs(24 * 60 * 60);
/// With these intervals, the attempts for one file last for about a week.
const MAX_HANGING_PER_FILE: usize = 18;

struct Storage {
    /// How long to wait for a file without any progress.
    patience: Duration,
    /// The same after one was given up in the same pass.
    short_patience: Duration,
    /// Limits for attempts that hang. Further ones for blocked files stop earlier, so that they never
    /// keep another file from being read.
    max_hanging: usize,
    max_hanging_with_retries: usize,
    state: Mutex<State>,
    /// Makes races while an attempt is given up likely.
    #[cfg(test)]
    pause_giving_up: Duration,
}

/// A file, and the type of what is read of it: its contents may be blocked while its metadata is not.
type Access = (PathBuf, TypeId);

type Read<T> = Arc<dyn Fn(&Progress) -> io::Result<T> + Send + Sync>;

#[derive(Default)]
struct State {
    files: HashMap<Access, File>,
}

/// A file that is, or was, blocked or slow.
struct File {
    /// To try it again.
    read: Read<()>,
    is_blocked: bool,
    /// Attempts that nobody waits for any more, but that have not ended yet.
    hanging: usize,
    last_attempt: Instant,
    /// How long it takes to answer, if that is long.
    slow: Duration,
}

impl File {
    /// Whether to try it again now: at once if no attempt hangs, or else only now and then, in case
    /// something else is mounted there by now.
    fn is_due(&self) -> bool {
        let Some(hanging_before) = self.hanging.checked_sub(1) else {
            return true;
        };
        let doubled = 2u32.saturating_pow(hanging_before as u32);
        self.last_attempt.elapsed() >= FIRST_RETRY.saturating_mul(doubled).min(LAST_RETRY)
    }
}

impl State {
    fn hanging(&self) -> usize {
        self.files.values().map(|file| file.hanging).sum()
    }

    /// An attempt that nobody waits for has ended.
    fn ended(&mut self, access: &Access, is_answer: bool) {
        let Some(file) = self.files.get_mut(access) else {
            return;
        };
        file.hanging -= 1;
        if is_answer && std::mem::take(&mut file.is_blocked) {
            info!(path = %access.0.display(), "storage answers again");
        }
    }

    fn forget_if_normal(&mut self, access: &Access) {
        let is_normal = |f: &File| !f.is_blocked && f.hanging == 0 && f.slow.is_zero();
        if self.files.get(access).is_some_and(is_normal) {
            self.files.remove(access);
        }
    }
}

/// Whether this tells something about the file, not about the storage.
fn is_about_the_file<T>(result: &io::Result<T>, needed: Duration) -> bool {
    use io::ErrorKind::{InvalidData, InvalidInput, NotFound, PermissionDenied};
    match result.as_ref().map_err(io::Error::kind) {
        Ok(_) | Err(NotFound | PermissionDenied | InvalidData | InvalidInput) => true,
        Err(_) => needed <= SLOWEST_ERROR,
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

/// Call `read`, which reads something at `path`. Fails with `TimedOut` if that makes no progress for too
/// long, and at once while the file is blocked. `read` is also called to find out when it no longer is.
pub(crate) fn with_timeout<T: Send + 'static>(
    path: &Path,
    read: impl Fn(&Progress) -> io::Result<T> + Send + Sync + 'static,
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
    with_timeout(path, move |_| std::fs::metadata(&owned_path))
}

pub(crate) fn canonicalize(path: &Path) -> io::Result<PathBuf> {
    let owned_path = path.to_path_buf();
    with_timeout(path, move |_| std::fs::canonicalize(&owned_path))
}

/// Repeat `f` for as long as `limit` while it fails because of blocked files: as soon as they are not any
/// more, since `f` may do a lot of work.
pub(crate) fn retry_for<T, E>(limit: Duration, f: impl Fn() -> Result<T, E>) -> Result<T, E> {
    retry_for_and_tell(limit, |_| {}, f)
}

/// Like [`retry_for`]. Calls `tell` with the blocked files before it waits for them for the first time.
pub(crate) fn retry_for_and_tell<T, E>(
    limit: Duration,
    tell: impl FnOnce(&[PathBuf]),
    f: impl Fn() -> Result<T, E>,
) -> Result<T, E> {
    let mut tell = Some(tell);
    let started = Instant::now();
    loop {
        let (result, reads) = observe(&f);
        if result.is_ok() || reads.blocked.is_empty() || started.elapsed() >= limit {
            reads.repeat();
            return result;
        }
        if let Some(tell) = tell.take() {
            tell(&reads.blocked);
        }
        loop {
            std::thread::sleep(limit / 60);
            if !are_blocked(&reads.blocked) || started.elapsed() >= limit {
                break;
            }
        }
    }
}

/// Whether any of these files is still blocked. Tries them again if it is time to.
pub(crate) fn are_blocked(paths: &[PathBuf]) -> bool {
    STORAGE.are_blocked(paths)
}

/// What an attempt sends to whoever waits for it: the result, and how long it took without progress.
type Outcome<T> = (std::thread::Result<io::Result<T>>, Duration);

impl Storage {
    fn with_timeout<T: Send + 'static>(
        &'static self,
        path: &Path,
        read: impl Fn(&Progress) -> io::Result<T> + Send + Sync + 'static,
    ) -> io::Result<T> {
        let blocked = || {
            record(|reads| reads.add_blocked(path));
            let message = format!("storage does not answer for '{}'", path.display());
            io::Error::new(io::ErrorKind::TimedOut, message)
        };
        let access: Access = (path.to_path_buf(), TypeId::of::<T>());
        let waited = WAITED.get().unwrap_or_default();
        let left = PATIENCE_PER_PASS.saturating_sub(waited);
        let patience = {
            let mut state = self.state.lock();
            if self.is_blocked(&mut state, &access) || left.is_zero() {
                return Err(blocked());
            }
            if state.hanging() >= self.max_hanging {
                static WARN_THROTTLE: LogThrottle = LogThrottle::new(60);
                if let Some(suppressed) = WARN_THROTTLE.should_log() {
                    warn!(path = %path.display(), suppressed, "not reading this file, because too many others do not answer");
                }
                return Err(blocked());
            }
            let slow = state.files.get(&access).map_or(Duration::ZERO, |f| f.slow);
            let usual = match waited.is_zero() {
                true => self.patience,
                false => self.short_patience,
            };
            usual.max(slow * 2).min(left)
        };
        #[cfg(test)]
        let patience = hold::patience(path).unwrap_or(patience);
        let read: Read<T> = Arc::new(read);
        let started = Instant::now();
        let (result, steps) = self
            .start(&access, Arc::clone(&read))
            .map_err(|_| blocked())?;
        let mut seen = 0;
        let mut outcome = loop {
            if let Ok(outcome) = result.recv_timeout(patience) {
                break Some(outcome);
            }
            let now = steps.load(Ordering::Relaxed);
            if std::mem::replace(&mut seen, now) == now {
                break None;
            }
        };
        let mut state = self.state.lock();
        outcome = outcome.or_else(|| result.try_recv().ok());
        let is_hanging = outcome.is_none();
        if let Some((result, needed)) = outcome {
            let result = result.unwrap_or_else(|e| resume_unwind(e));
            if is_about_the_file(&result, needed) {
                return result;
            }
        }
        #[cfg(test)]
        std::thread::sleep(self.pause_giving_up);
        // The attempt either has sent its result before, or finds that nobody waits for it any more.
        drop(result);
        let file = state.files.entry(access).or_insert_with(|| File {
            read: Arc::new(move |progress| read(progress).map(drop)),
            is_blocked: false,
            hanging: 0,
            last_attempt: started,
            slow: Duration::ZERO,
        });
        file.hanging += usize::from(is_hanging);
        file.last_attempt = started;
        let is_news = !std::mem::replace(&mut file.is_blocked, true);
        drop(state);
        if WAITED.get().is_some() {
            WAITED.set(Some(waited + started.elapsed()));
        }
        if is_news {
            warn!(
                path = %path.display(),
                "storage does not answer; not reading this file until it does"
            );
        }
        Err(blocked())
    }

    /// Whether the file is still blocked. Tries it again if it is time to, but does not wait for that.
    fn is_blocked(&'static self, state: &mut State, access: &Access) -> bool {
        let hanging = state.hanging();
        let Some(file) = state.files.get_mut(access).filter(|f| f.is_blocked) else {
            return false;
        };
        if !file.is_due() {
            return true;
        }
        let limit = match file.hanging {
            0 => self.max_hanging,
            _ => self.max_hanging_with_retries,
        };
        if hanging >= limit || file.hanging >= MAX_HANGING_PER_FILE {
            static WARN_THROTTLE: LogThrottle = LogThrottle::new(24 * 60 * 60);
            if let Some(suppressed) = WARN_THROTTLE.should_log() {
                warn!(
                    path = %access.0.display(),
                    hanging,
                    suppressed,
                    "not trying to read this file again, because too many attempts hang; what was read of it before stays in use until one of them ends, or a restart"
                );
            }
            return true;
        }
        if self.start(access, Arc::clone(&file.read)).is_ok() {
            file.hanging += 1;
            file.last_attempt = Instant::now();
        }
        true
    }

    fn are_blocked(&'static self, paths: &[PathBuf]) -> bool {
        let mut state = self.state.lock();
        let blocked = state.files.iter().filter(|(_, file)| file.is_blocked);
        let blocked = blocked.map(|(access, _)| access.clone());
        let blocked: Vec<Access> = blocked.filter(|(path, _)| paths.contains(path)).collect();
        for access in &blocked {
            self.is_blocked(&mut state, access);
        }
        !blocked.is_empty()
    }

    /// Start an attempt. If the receiver is dropped before the attempt ends, count it as hanging.
    fn start<T: Send + 'static>(
        &'static self,
        access: &Access,
        read: Read<T>,
    ) -> io::Result<(mpsc::Receiver<Outcome<T>>, Arc<AtomicU64>)> {
        let (done, outcome) = mpsc::channel();
        let steps = Arc::<AtomicU64>::default();
        let progress = Progress {
            steps: Arc::clone(&steps),
            last: Cell::new(Instant::now()),
            longest_step: Cell::default(),
        };
        let access = access.clone();
        let path = access.0.clone();
        let attempt = move || {
            #[cfg(test)]
            let read =
                |progress: &Progress| hold::before(&access, progress).and_then(|()| read(progress));
            let result = catch_unwind(AssertUnwindSafe(|| read(&progress)));
            progress.step();
            let needed = progress.longest_step.get();
            let is_ok = matches!(result, Ok(Ok(_)));
            let is_answer = matches!(&result, Ok(r) if is_about_the_file(r, needed));
            // Locked while sending, so that this either arrives or is counted as hanging before.
            let mut state = self.state.lock();
            if done.send((result, needed)).is_err() {
                state.ended(&access, is_answer && needed <= SLOWEST_ANSWER);
            }
            if let Some(file) = state.files.get_mut(&access).filter(|_| is_ok) {
                file.slow = match needed > self.short_patience / 2 {
                    true => needed.min(SLOWEST_ANSWER),
                    false => Duration::ZERO,
                };
            }
            state.forget_if_normal(&access);
        };
        std::thread::Builder::new()
            .name("axle-storage".into())
            .stack_size(256 * 1024)
            .spawn(attempt)
            .inspect_err(|e| {
                warn!(path = %path.display(), error = %e, "cannot start a thread to read this file");
            })?;
        Ok((outcome, steps))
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

    static FAILING: Mutex<Vec<(PathBuf, Duration)>> = Mutex::new(Vec::new());

    pub(crate) struct Failing(PathBuf);

    /// Let everything fail that is to be read at `path` or below it, except for metadata.
    pub(crate) fn fail(path: &Path) -> Failing {
        fail_after(path, Duration::ZERO)
    }

    /// The same as if each attempt took some minutes to fail, like on a soft NFS mount.
    pub(crate) fn unreachable(path: &Path) -> Failing {
        fail_after(path, Duration::from_secs(180))
    }

    fn fail_after(path: &Path, needed: Duration) -> Failing {
        FAILING.lock().push((path.to_path_buf(), needed));
        Failing(path.to_path_buf())
    }

    impl Drop for Failing {
        fn drop(&mut self) {
            FAILING.lock().retain(|(failing, _)| *failing != self.0);
        }
    }

    pub(super) fn before((path, kind): &Access, progress: &Progress) -> io::Result<()> {
        for (hooked, count, hook) in HOOKS.lock().iter_mut() {
            if hooked == path {
                *count += 1;
                hook(*count);
            }
        }
        let mut held = HELD.lock();
        while is_held(&held, path) {
            RELEASED.wait(&mut held);
            // As after a long outage.
            progress.longest_step.set(Duration::from_secs(180));
        }
        drop(held);
        let failing = FAILING.lock();
        let failing = failing.iter().find(|(f, _)| path.starts_with(f));
        match failing.filter(|_| *kind != TypeId::of::<std::fs::Metadata>()) {
            Some((_, needed)) => {
                progress.longest_step.set(*needed);
                Err(io::Error::other("made to fail by a test"))
            }
            None => Ok(()),
        }
    }

    /// Short for what cannot answer anyway.
    pub(super) fn patience(path: &Path) -> Option<Duration> {
        is_held(&HELD.lock(), path).then_some(Duration::from_millis(100))
    }

    /// Threads that are blocked at or below `path`.
    pub(crate) fn blocked_threads(path: &Path) -> usize {
        let state = STORAGE.state.lock();
        let files = state.files.iter();
        let below = files.filter(|((file, _), _)| file.starts_with(path));
        below.map(|(_, file)| file.hanging).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::util::captured_logs;
    use parking_lot::Condvar;
    use std::time::Duration as D;

    const MINUTE: Duration = Duration::from_secs(60);

    /// What a mount does with those who read something on it.
    #[derive(Clone, Copy, PartialEq)]
    enum Does {
        Answer(Result<(), io::ErrorKind>),
        Hang,
    }
    use Does::{Answer, Hang};

    const FINE: Does = Answer(Ok(()));
    const IO_ERROR: Does = Answer(Err(io::ErrorKind::Other));
    const GONE: Does = Answer(Err(io::ErrorKind::NotFound));

    struct Mount {
        does: Mutex<Does>,
        changed: Condvar,
        /// How long readers were blocked, as far as they can tell.
        outage: Mutex<Duration>,
        waiting: AtomicU64,
    }

    impl Mount {
        fn new(does: Does) -> Arc<Self> {
            Arc::new(Self {
                does: Mutex::new(does),
                changed: Condvar::new(),
                outage: Mutex::new(MINUTE * 3),
                waiting: AtomicU64::new(0),
            })
        }

        fn read(&self, progress: &Progress) -> io::Result<()> {
            let mut does = self.does.lock();
            while *does == Hang {
                self.waiting.fetch_add(1, Ordering::SeqCst);
                self.changed.wait(&mut does);
                self.waiting.fetch_sub(1, Ordering::SeqCst);
                progress.longest_step.set(*self.outage.lock());
            }
            match *does {
                Answer(answer) => answer.map_err(io::Error::from),
                Hang => unreachable!(),
            }
        }
    }

    /// Storage that tasks look at in passes, with files on mounts that may be replaced.
    struct Test {
        storage: &'static Storage,
        mounts: Arc<Mutex<HashMap<PathBuf, Arc<Mount>>>>,
        /// Also those that were replaced.
        all_mounts: Mutex<Vec<Arc<Mount>>>,
    }

    impl Test {
        fn new(patience_ms: u64, short_ms: u64) -> Self {
            let storage = Storage {
                patience: D::from_millis(patience_ms),
                short_patience: D::from_millis(short_ms),
                // Each of them is a thread here.
                max_hanging: 60,
                max_hanging_with_retries: 48,
                state: Mutex::default(),
                pause_giving_up: D::from_millis(1),
            };
            Self {
                storage: Box::leak(Box::new(storage)),
                mounts: Arc::default(),
                all_mounts: Mutex::default(),
            }
        }

        /// Files in one directory, all on one mount.
        fn mount(&self, files: &[&str], does: Does) -> Arc<Mount> {
            let mount = Mount::new(does);
            self.all_mounts.lock().push(Arc::clone(&mount));
            for file in files {
                self.mounts.lock().insert(file.into(), Arc::clone(&mount));
            }
            mount
        }

        fn read(&self, file: &str) -> io::Result<()> {
            let (mounts, path) = (Arc::clone(&self.mounts), PathBuf::from(file));
            let read = move |progress: &Progress| {
                let mount = Arc::clone(&mounts.lock()[&path]);
                mount.read(progress)
            };
            self.storage.with_timeout(Path::new(file), read)
        }

        /// Read files that are not blocked. A busy machine may need more time than such a short patience,
        /// but then a later attempt succeeds.
        fn reads(&self, files: &[&str]) {
            for file in files {
                wait_until(file, || self.read(file).is_ok());
            }
        }

        /// One pass over the files: how each of them can be read.
        fn pass(&self, files: &[&str]) -> Vec<Result<(), io::ErrorKind>> {
            let read = |file: &&str| self.read(file).map_err(|e| e.kind());
            pass(|| files.iter().map(read).collect())
        }

        fn hanging(&self) -> usize {
            self.storage.state.lock().hanging()
        }

        fn is_blocked(&self, file: &str) -> bool {
            let state = self.storage.state.lock();
            let mut files = state.files.iter();
            files.any(|((path, _), f)| path == Path::new(file) && f.is_blocked)
        }

        fn change(&self, mount: &Mount, does: Does) {
            // Threads that have not even started yet would find the storage in its new state.
            let all_wait = || {
                let mounts = self.all_mounts.lock();
                let waiting = mounts.iter().map(|m| m.waiting.load(Ordering::SeqCst));
                waiting.sum::<u64>() == self.hanging() as u64
            };
            wait_until("all attempts hang", all_wait);
            *mount.does.lock() = does;
            mount.changed.notify_all();
        }

        /// Until attempts that do not hang have ended.
        fn until_hanging(&self, count: usize) {
            wait_until("the number of attempts that hang", || {
                self.hanging() == count
            });
        }

        /// As if this time had passed.
        fn skip(&self, time: Duration) {
            for file in self.storage.state.lock().files.values_mut() {
                file.last_attempt -= time;
            }
        }
    }

    fn wait_until(what: &str, mut is_true: impl FnMut() -> bool) {
        let deadline = Instant::now() + D::from_secs(20);
        while !is_true() {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(D::from_millis(1));
        }
    }

    const BLOCKED: Result<(), io::ErrorKind> = Err(io::ErrorKind::TimedOut);

    #[test]
    fn a_hard_mount_that_is_back_is_noticed_in_the_next_pass() {
        let test = Test::new(200, 50);
        let mount = test.mount(&["/m/1"], Hang);
        let logs = captured_logs(|| {
            let started = Instant::now();
            assert_eq!(test.pass(&["/m/1"]), [BLOCKED]);
            assert!(started.elapsed() >= D::from_millis(200));
            for _ in 0..50 {
                let started = Instant::now();
                assert_eq!(test.pass(&["/m/1"]), [BLOCKED]);
                assert!(started.elapsed() < D::from_millis(200), "nobody waits");
            }
        });
        assert_eq!(logs.matches("storage does not answer").count(), 1, "{logs}");
        assert_eq!(test.hanging(), 1);

        test.change(&mount, FINE);
        test.until_hanging(0);
        assert!(test.is_blocked("/m/1"), "it says nothing about the present");
        assert_eq!(test.pass(&["/m/1"]), [BLOCKED], "but this pass tries it");
        wait_until("it answers", || !test.is_blocked("/m/1"));
        test.reads(&["/m/1"]);
        assert!(test.storage.state.lock().files.is_empty());
    }

    #[test]
    fn a_replaced_hard_mount_is_noticed_after_growing_intervals() {
        let test = Test::new(50, 20);
        let old = test.mount(&["/m/1"], Hang);
        assert_eq!(test.pass(&["/m/1"]), [BLOCKED]);
        // An attempt more after 1, 2, 4... minutes, and not before.
        let mut waited = Duration::ZERO;
        for attempts in 1..MAX_HANGING_PER_FILE {
            let interval = MINUTE * 2u32.pow(attempts as u32 - 1).min(24 * 60);
            test.skip(interval - D::from_secs(5));
            test.pass(&["/m/1"]);
            assert_eq!(test.hanging(), attempts);
            test.skip(D::from_secs(5));
            test.pass(&["/m/1"]);
            assert_eq!(test.hanging(), attempts + 1);
            waited += interval;
        }
        let days = waited.as_secs_f64() / (24.0 * 60.0 * 60.0);
        assert!((7.0..8.0).contains(&days), "{days}");
        let logs = captured_logs(|| {
            for _ in 0..3 {
                test.skip(LAST_RETRY);
                test.pass(&["/m/1"]);
            }
        });
        assert_eq!(test.hanging(), MAX_HANGING_PER_FILE);
        assert!(
            logs.matches("too many attempts hang").count() <= 1,
            "{logs}"
        );
        test.change(&old, FINE);
        test.until_hanging(0);

        let test = Test::new(50, 20);
        let old = test.mount(&["/m/1"], Hang);
        assert_eq!(test.pass(&["/m/1"]), [BLOCKED]);
        test.mount(&["/m/1"], FINE);
        test.pass(&["/m/1"]);
        assert_eq!(test.hanging(), 1, "it is not known yet");
        test.skip(MINUTE);
        test.pass(&["/m/1"]);
        wait_until("it answers", || !test.is_blocked("/m/1"));
        test.reads(&["/m/1"]);
        assert_eq!(test.hanging(), 1, "the old one still counts");
        // The old attempt says nothing about the new mount.
        let new = test.mount(&["/m/1"], Hang);
        assert_eq!(test.pass(&["/m/1"]), [BLOCKED]);
        test.change(&old, FINE);
        test.until_hanging(1);
        assert!(test.is_blocked("/m/1"));
        test.change(&new, FINE);
        test.until_hanging(0);
    }

    #[test]
    fn a_soft_mount_that_is_back_is_noticed_in_the_next_pass() {
        let test = Test::new(50, 20);
        let mount = test.mount(&["/m/1"], Hang);
        let logs = captured_logs(|| {
            assert_eq!(test.pass(&["/m/1"]), [BLOCKED]);
            // The attempts end with an error after minutes, again and again.
            for _ in 0..20 {
                test.change(&mount, IO_ERROR);
                test.until_hanging(0);
                assert!(test.is_blocked("/m/1"));
                test.change(&mount, Hang);
                assert_eq!(test.pass(&["/m/1"]), [BLOCKED]);
                assert_eq!(test.hanging(), 1, "the next attempt");
            }
        });
        assert_eq!(logs.matches("storage does not answer").count(), 1, "{logs}");
        test.change(&mount, IO_ERROR);
        test.until_hanging(0);
        test.change(&mount, FINE);
        test.pass(&["/m/1"]);
        wait_until("it answers", || !test.is_blocked("/m/1"));
        test.reads(&["/m/1"]);
    }

    /// Without a hanging thread at any time.
    #[test]
    fn slow_errors_are_taken_for_blocked_storage() {
        let test = Test::new(10_000, 5000);
        let slow_error = |progress: &Progress| -> io::Result<()> {
            progress.longest_step.set(SLOWEST_ERROR * 2);
            Err(io::ErrorKind::Other.into())
        };
        let read = || {
            let result = test.storage.with_timeout(Path::new("/m/1"), slow_error);
            result.unwrap_err().kind()
        };
        assert_eq!(read(), io::ErrorKind::TimedOut);
        assert!(test.is_blocked("/m/1") && test.hanging() == 0);
        // It is tried again, but nobody waits.
        assert_eq!(read(), io::ErrorKind::TimedOut);
        test.until_hanging(0);
        assert!(test.is_blocked("/m/1"));
        test.mount(&["/m/2"], IO_ERROR);
        assert_eq!(test.pass(&["/m/2"]), [Err(io::ErrorKind::Other)], "at once");
    }

    #[test]
    fn mounts_in_one_directory_do_not_affect_each_other() {
        let test = Test::new(50, 20);
        let mut mounts = vec![
            test.mount(&["/d/hard"], Hang),
            test.mount(&["/d/soft-1"], Hang),
            test.mount(&["/d/soft-2"], Hang),
        ];
        test.mount(&["/d/healthy"], FINE);
        let files = ["/d/hard", "/d/soft-1", "/d/soft-2"];
        assert_eq!(test.pass(&files), [BLOCKED; 3]);
        test.reads(&["/d/healthy"]);
        // Attempts of the soft ones end with an error, while the hard one gets more and more of them.
        for hanging in 1..5 {
            for soft in &mounts[1..] {
                test.change(soft, IO_ERROR);
            }
            test.until_hanging(hanging);
            for soft in &mounts[1..] {
                test.change(soft, Hang);
            }
            test.skip(LAST_RETRY);
            test.pass(&files);
            assert_eq!(test.hanging(), hanging + 1 + 2);
        }
        // Each is noticed by itself.
        let last = mounts.pop().unwrap();
        test.change(&last, IO_ERROR);
        test.until_hanging(5 + 1);
        test.change(&last, FINE);
        test.pass(&files);
        wait_until("it answers", || !test.is_blocked("/d/soft-2"));
        test.reads(&["/d/soft-2"]);
        assert!(test.is_blocked("/d/hard") && test.is_blocked("/d/soft-1"));
        for mount in &mounts {
            test.change(mount, FINE);
        }
        test.until_hanging(0);
    }

    #[test]
    fn metadata_says_nothing_about_blocked_contents() {
        let test = Test::new(50, 20);
        let mount = test.mount(&["/m/1"], Hang);
        let stat = || {
            let stat = |_: &Progress| Ok("metadata");
            let is_ok = || test.storage.with_timeout(Path::new("/m/1"), stat).is_ok();
            wait_until("the metadata", is_ok);
        };
        stat();
        assert_eq!(test.pass(&["/m/1"]), [BLOCKED]);
        for _ in 0..5 {
            stat();
            assert_eq!(test.pass(&["/m/1"]), [BLOCKED]);
        }
        assert_eq!(test.hanging(), 1);
        // Whoever only looks at the metadata can ask for the contents to be tried again.
        let is_blocked = || test.storage.are_blocked(&["/m/1".into(), "/m/2".into()]);
        test.change(&mount, IO_ERROR);
        test.until_hanging(0);
        test.change(&mount, FINE);
        assert!(is_blocked());
        wait_until("it answers", || !is_blocked());
        test.reads(&["/m/1"]);
    }

    #[test]
    fn a_file_that_is_gone_after_an_outage_is_noticed() {
        for error in [io::ErrorKind::NotFound, io::ErrorKind::PermissionDenied] {
            let test = Test::new(50, 20);
            let mount = test.mount(&["/m/1"], Hang);
            assert_eq!(test.pass(&["/m/1"]), [BLOCKED]);
            test.change(&mount, Answer(Err(error)));
            test.until_hanging(0);
            test.pass(&["/m/1"]);
            wait_until("the answer", || !test.is_blocked("/m/1"));
            wait_until("the error", || test.pass(&["/m/1"]) == [Err(error)]);
        }
        // Also if that is what a slow answer says.
        let test = Test::new(50, 20);
        let mount = test.mount(&["/m/1"], Hang);
        *mount.outage.lock() = SLOWEST_ANSWER / 2;
        assert_eq!(test.pass(&["/m/1"]), [BLOCKED]);
        test.change(&mount, GONE);
        test.until_hanging(0);
        assert!(!test.is_blocked("/m/1"));
    }

    #[test]
    fn many_dead_files_cost_little_time_and_do_not_affect_others() {
        for count in [1, 10, 40] {
            let test = Test::new(1000, 5);
            let names: Vec<String> = (0..count).map(|n| format!("/m/{n}")).collect();
            let files: Vec<&str> = names.iter().map(String::as_str).collect();
            let mount = test.mount(&files, Hang);
            test.mount(&["/m/healthy"], FINE);
            let started = Instant::now();
            pass(|| {
                assert!(test.pass(&files).iter().all(|result| *result == BLOCKED));
                test.reads(&["/m/healthy"]);
            });
            assert!(started.elapsed() >= D::from_millis(1000));
            assert!(started.elapsed() < D::from_secs(1 + count as u64 / 3).max(D::from_secs(5)));
            assert_eq!(test.hanging(), count);
            // One attempt more for each after a minute, but only so many in total.
            test.skip(MINUTE);
            let started = Instant::now();
            test.pass(&files);
            assert!(started.elapsed() < D::from_secs(1), "nobody waits");
            assert_eq!(
                test.hanging(),
                (2 * count).min(test.storage.max_hanging_with_retries)
            );
            test.reads(&["/m/healthy"]);

            test.change(&mount, FINE);
            test.until_hanging(0);
            test.pass(&files);
            let is_blocked = || files.iter().any(|file| test.is_blocked(file));
            wait_until("all answer", || !is_blocked());
            test.reads(&files);
        }
    }

    #[test]
    fn no_file_is_read_when_too_many_attempts_hang() {
        let test = Test::new(1, 1);
        let names: Vec<String> = (0..test.storage.max_hanging + 10)
            .map(|n| format!("/m/{n}"))
            .collect();
        let files: Vec<&str> = names.iter().map(String::as_str).collect();
        let mount = test.mount(&files, Hang);
        test.mount(&["/healthy"], FINE);
        let logs = captured_logs(|| {
            assert!(test.pass(&files).iter().all(|result| *result == BLOCKED));
            assert_eq!(test.pass(&["/healthy"]), [BLOCKED]);
        });
        assert_eq!(test.hanging(), test.storage.max_hanging);
        assert!(logs.matches("too many others").count() <= 1, "{logs}");
        test.change(&mount, FINE);
        test.until_hanging(0);
        test.reads(&["/healthy"]);
    }

    #[test]
    fn a_pass_waits_only_so_long_in_total() {
        let test = Test::new(50, 20);
        let files = ["/m/1", "/m/2"];
        let mount = test.mount(&files, Hang);
        pass(|| {
            assert_eq!(test.pass(&files[..1]), [BLOCKED]);
            let waited = WAITED.get().unwrap();
            assert!(waited >= D::from_millis(50), "part of the outer pass");
            WAITED.set(Some(PATIENCE_PER_PASS));
            assert_eq!(test.pass(&files[1..]), [BLOCKED]);
            assert!(!test.is_blocked("/m/2"), "not even tried");
        });
        assert!(WAITED.get().is_none());
        assert_eq!(test.pass(&files), [BLOCKED; 2]);
        assert!(test.is_blocked("/m/2"), "the next pass goes on with it");
        test.change(&mount, FINE);
        test.until_hanging(0);
    }

    #[test]
    fn slow_files_are_read_in_the_end() {
        let test = Test::new(400, 100);
        let path = Path::new("/m/slow");
        let slow = |progress: &Progress| {
            for _ in 0..2 {
                std::thread::sleep(D::from_millis(300));
                progress.step();
            }
            Ok(())
        };
        assert!(test.storage.with_timeout(path, slow).is_ok(), "it goes on");
        let slower = |_: &Progress| {
            std::thread::sleep(D::from_millis(700));
            Ok(())
        };
        assert!(test.storage.with_timeout(path, slower).is_err());
        wait_until("it answers", || !test.is_blocked("/m/slow"));
        // Another kind of access that is fast says nothing about this one.
        for _ in 0..2 {
            let metadata = || test.storage.with_timeout(path, |_| Ok("metadata")).is_ok();
            wait_until("the metadata", metadata);
            assert!(test.storage.with_timeout(path, slower).is_ok());
        }
        let is_normal_again = || {
            let _ = test.storage.with_timeout(path, |_| Ok(()));
            test.storage.state.lock().files.is_empty()
        };
        wait_until("it is fast again", is_normal_again);
    }

    #[test]
    fn several_tasks_may_wait_for_the_same_file() {
        let test = Test::new(200, 50);
        let mount = test.mount(&["/m/1"], Hang);
        let logs = captured_logs(|| {
            std::thread::scope(|scope| {
                for _ in 0..3 {
                    scope.spawn(|| assert_eq!(test.pass(&["/m/1"]), [BLOCKED]));
                }
            });
            test.pass(&["/m/1"]);
        });
        assert!((1..=3).contains(&test.hanging()));
        assert_eq!(logs, "", "one of the others has reported it");
        test.change(&mount, FINE);
        test.until_hanging(0);
        test.pass(&["/m/1"]);
        wait_until("it answers", || !test.is_blocked("/m/1"));
        test.reads(&["/m/1"]);
    }

    #[test]
    fn work_that_waits_for_storage_is_repeated_only_when_that_answers() {
        let path = std::env::temp_dir().join(format!("axle_repeated_{}", std::process::id()));
        std::fs::write(&path, "x").unwrap();
        let held = hold::hold(&path);
        let release = std::thread::spawn(move || {
            std::thread::sleep(D::from_millis(600));
            drop(held);
        });
        let count = Cell::new(0);
        let work = || {
            count.set(count.get() + 1);
            metadata(&path)
        };
        let told = RefCell::new(Vec::new());
        let tell = |blocked: &[PathBuf]| told.borrow_mut().push(blocked.to_vec());
        assert!(retry_for_and_tell(D::from_secs(20), tell, work).is_ok());
        assert_eq!(told.borrow().len(), 1);
        assert!(!told.borrow()[0].is_empty());
        assert_eq!(count.get(), 2);
        release.join().unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn results_at_the_last_moment_do_not_leave_a_file_blocked() {
        let test = Test::new(2, 2);
        for i in 0..200 {
            let path = PathBuf::from(format!("/mnt/{i}/file"));
            let nap = D::from_micros(1900 + i % 20 * 50);
            let _ = test.storage.with_timeout(&path, move |_| {
                std::thread::sleep(nap);
                Ok(())
            });
        }
        let is_blocked = || {
            let state = test.storage.state.lock();
            state.files.values().any(|file| file.is_blocked)
        };
        wait_until("nothing stays blocked", || !is_blocked());
        assert_eq!(test.hanging(), 0);
    }

    #[test]
    fn a_panic_reaches_the_caller() {
        let test = Test::new(10_000, 500);
        for _ in 0..2 {
            let read = || {
                let read = |_: &Progress| -> io::Result<()> { panic!("expected by the test") };
                test.storage.with_timeout(Path::new("/panics"), read)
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
