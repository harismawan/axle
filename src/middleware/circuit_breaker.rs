use crate::cluster::events::{ClusterEvent, ClusterEventSink, EventBus};
use crate::config::CircuitBreakerConfig;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const STATE_CLOSED: u8 = 0;
const STATE_OPEN: u8 = 1;
const STATE_HALF_OPEN: u8 = 2;

// Single-word layout of `state_and_data: AtomicU64`:
// - bits 62..64 (2 bits):  state (`STATE_CLOSED`, `STATE_OPEN`, `STATE_HALF_OPEN`)
// - bits 60..62 (2 bits):  flags of the state, which only the cluster sets
// - bits 40..60 (20 bits): generation counter (incremented on every state transition)
// - bits  0..40 (40 bits): payload:
//     * `STATE_CLOSED`:    consecutive error count
//     * `STATE_OPEN`:      `opened_at_ms` since `epoch` (40 bits covers >34.8 years)
//     * `STATE_HALF_OPEN`: `probe_started_at_ms` since `epoch`
const STATE_SHIFT: u32 = 62;
const FLAG_SHIFT: u32 = 60;
const GEN_SHIFT: u32 = 40;
const GEN_MASK: u32 = (1u32 << (FLAG_SHIFT - GEN_SHIFT)) - 1;
const PAYLOAD_MASK: u64 = (1u64 << GEN_SHIFT) - 1;

/// `CLOSED`: no request of this node succeeded since the last [`CircuitBreaker::observe`]. The next success
/// clears it together with the errors, so that the path of requests has nothing more to do for it.
const FLAG_NO_SUCCESS: u64 = 1 << FLAG_SHIFT;
/// `CLOSED`: another node has opened its breaker, so that the next failure here opens this one as well.
const FLAG_SUSPECT: u64 = 1 << (FLAG_SHIFT + 1);
/// `OPEN`: only because another node said so.
const FLAG_REMOTE: u64 = 1 << FLAG_SHIFT;
const FLAGS_MASK: u64 = 0b11 << FLAG_SHIFT;

#[inline]
const fn pack_state(state: u8, gen: u32, payload: u64) -> u64 {
    ((state as u64) << STATE_SHIFT)
        | (((gen & GEN_MASK) as u64) << GEN_SHIFT)
        | (payload & PAYLOAD_MASK)
}

#[inline]
const fn unpack_state(packed: u64) -> u8 {
    (packed >> STATE_SHIFT) as u8
}

#[inline]
const fn unpack_gen(packed: u64) -> u32 {
    ((packed >> GEN_SHIFT) as u32) & GEN_MASK
}

#[inline]
const fn unpack_payload(packed: u64) -> u64 {
    packed & PAYLOAD_MASK
}

#[inline]
const fn next_gen(gen: u32) -> u32 {
    gen.wrapping_add(1) & GEN_MASK
}

/// Lock-free generation-aware atomic circuit breaker (Closed -> Open -> HalfOpen -> Closed).
///
/// Packs the 2-bit state, 2 bits of flags, 20-bit generation counter, and 40-bit payload (consecutive error count
/// in `CLOSED`, millisecond timestamp in `OPEN` and `HALF_OPEN`) into a single `AtomicU64`.
/// Every state transition is a single CAS, guaranteeing:
/// - strictly at most one half-open probe per window,
/// - stale successes from pre-open permits cannot close an `OPEN` or `HALF_OPEN` breaker,
/// - late failures arriving after the breaker is already `OPEN` cannot restart the open timer.
pub struct CircuitBreaker {
    max_errors: u32,
    timeout_ms: u64,
    response_code: http::StatusCode,
    epoch: Instant,
    state_and_data: AtomicU64,
    cluster_sink: ClusterEventSink,
    /// When [`Self::observe`] last noticed that a request of this node had succeeded, in the time of
    /// `now_ms`. Zero for never.
    last_success_ms: AtomicU64,
    /// Until when `FLAG_SUSPECT` counts.
    suspect_until_ms: AtomicU64,
}

/// RAII guard for an acquired circuit breaker slot.
///
/// Remembers the breaker generation it was acquired in so stale outcomes from an older
/// generation are ignored for state transitions.
///
/// - If dropped without an explicit outcome while acquired in `CLOSED` state
///   (for example, client disconnect cancels the request future), nothing is recorded
///   so external callers cannot trip the breaker by aborting requests.
/// - If dropped without an explicit outcome while holding the `HALF_OPEN` probe slot,
///   the breaker returns to `OPEN` and restarts the open timer without incrementing
///   `consecutive_errors`, preventing the breaker from staying stuck in `HALF_OPEN`.
pub struct CircuitPermit<'a> {
    breaker: &'a CircuitBreaker,
    gen: u32,
    half_open_probe_ts: Option<u64>,
    finished: bool,
}

impl<'a> CircuitPermit<'a> {
    #[inline]
    pub fn record_success(mut self) {
        self.finished = true;
        self.breaker
            .record_success_for_permit(self.gen, self.half_open_probe_ts);
    }

    #[inline]
    pub fn record_failure(mut self) {
        self.finished = true;
        self.breaker
            .record_failure_for_permit(self.gen, self.half_open_probe_ts);
    }

    /// Finish without recording a failure (used for non-upstream-health errors such as
    /// local `max_body_bytes` rejection). Closes a half-open probe since upstream responded,
    /// and leaves `CLOSED` error counters unchanged.
    #[inline]
    pub fn disarm_non_failure(mut self) {
        self.finished = true;
        if let Some(probe_ts) = self.half_open_probe_ts {
            self.breaker
                .record_success_for_permit(self.gen, Some(probe_ts));
        }
    }
}

impl Drop for CircuitPermit<'_> {
    fn drop(&mut self) {
        if !self.finished {
            if let Some(probe_ts) = self.half_open_probe_ts {
                self.breaker.reopen_from_aborted_probe(self.gen, probe_ts);
            }
        }
    }
}

impl CircuitBreaker {
    pub fn from_config(cfg: &CircuitBreakerConfig) -> Self {
        let timeout_ms = u64::try_from(cfg.timeout.as_millis())
            .unwrap_or(u64::MAX)
            .clamp(1, PAYLOAD_MASK / 2);
        let response_code = cfg
            .response_code
            .and_then(|c| http::StatusCode::from_u16(c).ok())
            .unwrap_or(http::StatusCode::SERVICE_UNAVAILABLE);
        Self {
            max_errors: cfg.max_errors.max(1),
            timeout_ms,
            response_code,
            epoch: Instant::now(),
            state_and_data: AtomicU64::new(pack_state(STATE_CLOSED, 0, 0)),
            cluster_sink: ClusterEventSink::empty(),
            last_success_ms: AtomicU64::new(0),
            suspect_until_ms: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn response_code(&self) -> http::StatusCode {
        self.response_code
    }

    /// Attach (or re-attach) this breaker to the cluster event bus.
    ///
    /// Replaces any previously attached sink (e.g. across SIGHUP cluster reloads) and stores only
    /// a `Weak` reference to `bus` so breakers held in old reload state never prevent
    /// `ClusterHandle` shutdown.
    pub fn attach_cluster(&self, bus: &Arc<EventBus>, id: String) {
        self.cluster_sink.attach(id, bus);
    }

    /// Detach this breaker from any previously attached cluster event bus.
    pub fn detach_cluster(&self) {
        self.cluster_sink.detach();
    }

    /// Returns `true` if a cluster event sink is currently attached to this breaker.
    pub fn has_cluster_sink(&self) -> bool {
        self.cluster_sink.is_attached()
    }

    #[cfg(test)]
    fn attach_test_sink(&self, id: String, sink: impl Fn(ClusterEvent) + Send + Sync + 'static) {
        self.cluster_sink.attach_test(id, sink);
    }

    #[inline]
    fn emit_open(&self) {
        let timeout_ms = self.timeout_ms;
        self.cluster_sink
            .emit_with(|id| ClusterEvent::CbOpen { id, timeout_ms });
    }

    #[inline]
    fn emit_close(&self) {
        self.cluster_sink
            .emit_with(|id| ClusterEvent::CbClose { id });
    }

    /// Offset by `timeout_ms` so `now - (timeout_ms - remaining)` in `open_as_told`
    /// never underflows even immediately after construction.
    #[inline]
    fn now_ms(&self) -> u64 {
        self.timeout_ms
            .saturating_add(self.epoch.elapsed().as_millis() as u64)
            & PAYLOAD_MASK
    }

    /// Start to note whether requests of this node succeed. Has to come before [`Self::observe`].
    pub(crate) fn start_observing(&self) {
        self.update(|cur| (unpack_state(cur) == STATE_CLOSED).then_some(cur | FLAG_NO_SUCCESS));
    }

    /// Note whether requests of this node succeeded since the last call. To be called now and then while the
    /// breaker is part of a cluster.
    pub(crate) fn observe(&self) {
        let now = self.now_ms();
        let is_suspicion_over = now >= self.suspect_until_ms.load(Ordering::Acquire);
        let before = self.update(|cur| {
            let kept = match is_suspicion_over {
                true => cur & !FLAG_SUSPECT,
                false => cur,
            };
            (unpack_state(cur) == STATE_CLOSED).then_some(kept | FLAG_NO_SUCCESS)
        });
        if before.is_some_and(|cur| cur & (FLAG_NO_SUCCESS | PAYLOAD_MASK) == 0) {
            self.last_success_ms.store(now, Ordering::Release);
        }
    }

    /// Replace the state as long as `change` tells what by. Returns the one before.
    fn update(&self, mut change: impl FnMut(u64) -> Option<u64>) -> Option<u64> {
        self.state_and_data
            .try_update(Ordering::AcqRel, Ordering::Acquire, &mut change)
            .ok()
    }

    /// Whether requests of this node reach the backend: the last one did, and that is not long ago.
    fn succeeds_here(&self, cur: u64) -> bool {
        const MIN_WINDOW_MS: u64 = 2000;
        let window = self.timeout_ms.saturating_mul(2).max(MIN_WINDOW_MS);
        let last = self.last_success_ms.load(Ordering::Acquire);
        let is_recent = || last > 0 && self.now_ms().saturating_sub(last) <= window;
        unpack_state(cur) == STATE_CLOSED
            && unpack_payload(cur) == 0
            && (cur & FLAG_NO_SUCCESS == 0 || is_recent())
    }

    /// Another node has opened its breaker for this backend, and it stays open for `remaining` (capped at
    /// `timeout_ms`). Never emits a cluster event.
    ///
    /// Follow it, unless requests of this node succeed: then it is more likely that the other node has a
    /// problem of its own, and it takes one failure here to open this breaker as well. One that is not
    /// closed goes on by its own timer, so that others cannot keep it open. Returns whether the news was
    /// ignored because of successes.
    pub fn open_as_told(&self, remaining: Duration) -> bool {
        if remaining.is_zero() {
            return false;
        }
        let rem_ms = u64::try_from(remaining.as_millis())
            .unwrap_or(u64::MAX)
            .clamp(1, self.timeout_ms);
        let now = self.now_ms();
        self.suspect_until_ms
            .fetch_max(now + rem_ms, Ordering::AcqRel);
        let opened_at = now.saturating_sub(self.timeout_ms - rem_ms);
        let mut is_ignored = false;
        self.update(|cur| {
            is_ignored = self.succeeds_here(cur);
            if unpack_state(cur) != STATE_CLOSED {
                None
            } else if is_ignored {
                Some(cur | FLAG_SUSPECT)
            } else {
                let gen = next_gen(unpack_gen(cur));
                Some(pack_state(STATE_OPEN, gen, opened_at) | FLAG_REMOTE)
            }
        });
        is_ignored
    }

    /// Another node has closed its breaker for this backend, as a request succeeded. Never emits a cluster
    /// event.
    ///
    /// Closes this one if it was only open because of others. If requests of this node have failed, it lets
    /// one of them try again at once.
    pub fn close_as_told(&self) {
        let retry_at = self.now_ms().saturating_sub(self.timeout_ms);
        self.update(|cur| {
            let gen = next_gen(unpack_gen(cur));
            if unpack_state(cur) != STATE_OPEN {
                None
            } else if cur & FLAG_REMOTE != 0 {
                Some(pack_state(STATE_CLOSED, gen, 0) | FLAG_NO_SUCCESS)
            } else if unpack_payload(cur) > retry_at {
                Some(pack_state(STATE_OPEN, gen, retry_at))
            } else {
                None
            }
        });
    }

    /// Acquire a permit to send a request to the upstream backend.
    /// Returns `None` when the circuit is open or a half-open probe is already active.
    #[inline]
    pub fn acquire(&self) -> Option<CircuitPermit<'_>> {
        let cur = self.state_and_data.load(Ordering::Acquire);
        let state = unpack_state(cur);
        let gen = unpack_gen(cur);
        if state == STATE_CLOSED {
            return Some(CircuitPermit {
                breaker: self,
                gen,
                half_open_probe_ts: None,
                finished: false,
            });
        }

        let now = self.now_ms();
        let ts = unpack_payload(cur);

        // Both STATE_OPEN (cooldown elapsed) and STATE_HALF_OPEN (stuck-probe safety net)
        // admit strictly one probe via a single atomic CAS once `timeout_ms` has elapsed.
        if now.saturating_sub(ts) >= self.timeout_ms {
            let next_g = next_gen(gen);
            if self
                .state_and_data
                .compare_exchange(
                    cur,
                    pack_state(STATE_HALF_OPEN, next_g, now),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                return Some(CircuitPermit {
                    breaker: self,
                    gen: next_g,
                    half_open_probe_ts: Some(now),
                    finished: false,
                });
            }
        }

        None
    }

    #[inline]
    fn reopen_from_aborted_probe(&self, permit_gen: u32, expected_probe_ts: u64) {
        let expected = pack_state(STATE_HALF_OPEN, permit_gen, expected_probe_ts);
        let target = pack_state(STATE_OPEN, next_gen(permit_gen), self.now_ms());
        let _ = self.state_and_data.compare_exchange(
            expected,
            target,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    #[inline]
    fn record_success_for_permit(&self, permit_gen: u32, half_open_probe_ts: Option<u64>) {
        if let Some(probe_ts) = half_open_probe_ts {
            let expected = pack_state(STATE_HALF_OPEN, permit_gen, probe_ts);
            let target = pack_state(STATE_CLOSED, next_gen(permit_gen), 0);
            if self
                .state_and_data
                .compare_exchange(expected, target, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.emit_close();
            }
            return;
        }

        let mut cur = self.state_and_data.load(Ordering::Acquire);
        loop {
            if unpack_state(cur) != STATE_CLOSED || unpack_gen(cur) != permit_gen {
                // Stale outcome from an older generation (breaker opened or moved on): ignore.
                return;
            }
            if cur & (FLAGS_MASK | PAYLOAD_MASK) == 0 {
                // Hot path: healthy CLOSED breaker with 0 errors needs zero atomic writes.
                return;
            }
            let target = pack_state(STATE_CLOSED, permit_gen, 0);
            match self.state_and_data.compare_exchange_weak(
                cur,
                target,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    fn record_failure_for_permit(&self, permit_gen: u32, half_open_probe_ts: Option<u64>) {
        if let Some(probe_ts) = half_open_probe_ts {
            let expected = pack_state(STATE_HALF_OPEN, permit_gen, probe_ts);
            let target = pack_state(STATE_OPEN, next_gen(permit_gen), self.now_ms());
            if self
                .state_and_data
                .compare_exchange(expected, target, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.emit_open();
            }
            return;
        }

        let mut cur = self.state_and_data.load(Ordering::Acquire);
        loop {
            if unpack_state(cur) != STATE_CLOSED || unpack_gen(cur) != permit_gen {
                // Stale failure after breaker already opened or moved on: never restart open timer.
                return;
            }
            let errs = unpack_payload(cur).saturating_add(1);
            let tripped = errs >= self.max_errors as u64 || cur & FLAG_SUSPECT != 0;
            let target = if tripped {
                pack_state(STATE_OPEN, next_gen(permit_gen), self.now_ms())
            } else {
                pack_state(STATE_CLOSED, permit_gen, errs) | cur & FLAGS_MASK
            };
            match self.state_and_data.compare_exchange_weak(
                cur,
                target,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if tripped {
                        self.emit_open();
                    }
                    return;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    pub fn record_success(&self) {
        let mut cur = self.state_and_data.load(Ordering::Acquire);
        loop {
            let state = unpack_state(cur);
            let gen = unpack_gen(cur);
            let (target, closed_from_half_open) = match state {
                STATE_CLOSED => {
                    if cur & (FLAGS_MASK | PAYLOAD_MASK) == 0 {
                        return;
                    }
                    (pack_state(STATE_CLOSED, gen, 0), false)
                }
                STATE_HALF_OPEN => (pack_state(STATE_CLOSED, next_gen(gen), 0), true),
                // Never close an OPEN breaker directly via record_success.
                _ => return,
            };
            match self.state_and_data.compare_exchange_weak(
                cur,
                target,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if closed_from_half_open {
                        self.emit_close();
                    }
                    return;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    pub fn record_failure(&self) {
        let mut cur = self.state_and_data.load(Ordering::Acquire);
        loop {
            let state = unpack_state(cur);
            let gen = unpack_gen(cur);
            let (target, opened) = match state {
                STATE_CLOSED => {
                    let errs = unpack_payload(cur).saturating_add(1);
                    if errs >= self.max_errors as u64 || cur & FLAG_SUSPECT != 0 {
                        (pack_state(STATE_OPEN, next_gen(gen), self.now_ms()), true)
                    } else {
                        let flags = cur & FLAGS_MASK;
                        (pack_state(STATE_CLOSED, gen, errs) | flags, false)
                    }
                }
                STATE_HALF_OPEN => (pack_state(STATE_OPEN, next_gen(gen), self.now_ms()), true),
                // Already OPEN: never restart the open timer.
                _ => return,
            };
            match self.state_and_data.compare_exchange_weak(
                cur,
                target,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if opened {
                        self.emit_open();
                    }
                    return;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    pub fn is_open(&self) -> bool {
        unpack_state(self.state_and_data.load(Ordering::Acquire)) == STATE_OPEN
    }

    /// Lock-free read-only pre-check for failover routing: returns `true` ONLY when an immediate
    /// `acquire()` call would be rejected (`STATE_OPEN` with cooldown still active, or
    /// `STATE_HALF_OPEN` with an active probe inside its timeout window). Returns `false` when
    /// `STATE_CLOSED` or once `timeout_ms` has elapsed so the caller proceeds to `acquire()` and
    /// transitions to a half-open recovery probe.
    #[inline]
    pub fn is_open_blocking(&self) -> bool {
        let cur = self.state_and_data.load(Ordering::Acquire);
        if unpack_state(cur) == STATE_CLOSED {
            return false;
        }
        let now = self.now_ms();
        let ts = unpack_payload(cur);
        now.saturating_sub(ts) < self.timeout_ms
    }

    /// Return current breaker state code for Prometheus exposition:
    /// `0` = closed, `1` = open, `2` = half-open.
    #[inline]
    pub fn state_code(&self) -> u8 {
        unpack_state(self.state_and_data.load(Ordering::Relaxed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Barrier};
    use std::time::Duration;

    fn breaker(max_errors: u32, timeout_ms: u64) -> CircuitBreaker {
        CircuitBreaker::from_config(&CircuitBreakerConfig {
            max_errors,
            timeout: Duration::from_millis(timeout_ms),
            response_code: None,
        })
    }

    #[test]
    fn half_open_concurrent_acquire_grants_strictly_one_probe_per_window() {
        let threads = 16usize;
        let rounds = 25usize;
        let cb = Arc::new(breaker(1, 25));
        let start_barrier = Arc::new(Barrier::new(threads + 1));
        let end_barrier = Arc::new(Barrier::new(threads + 1));
        let granted = Arc::new(AtomicUsize::new(0));

        let handles: Vec<_> = (0..threads)
            .map(|_| {
                let cb = Arc::clone(&cb);
                let start_barrier = Arc::clone(&start_barrier);
                let end_barrier = Arc::clone(&end_barrier);
                let granted = Arc::clone(&granted);
                std::thread::spawn(move || {
                    for _ in 0..rounds {
                        start_barrier.wait();
                        let permit = cb.acquire();
                        if permit.is_some() {
                            granted.fetch_add(1, Ordering::Relaxed);
                        }
                        // Hold the winning permit until all threads finish acquire()
                        end_barrier.wait();
                        if let Some(p) = permit {
                            p.record_success();
                        }
                        end_barrier.wait();
                    }
                })
            })
            .collect();

        for round in 0..rounds {
            cb.record_failure();
            assert!(cb.is_open(), "round {round}: breaker must be open");
            granted.store(0, Ordering::Relaxed);

            // Sleep right past the open timeout so all 16 threads race on Open -> HalfOpen
            std::thread::sleep(Duration::from_millis(27));
            start_barrier.wait();
            end_barrier.wait();
            assert_eq!(
                granted.load(Ordering::Relaxed),
                1,
                "round {round}: strictly one half-open probe must be admitted"
            );
            end_barrier.wait();
        }

        for h in handles {
            h.join().unwrap();
        }
    }

    #[test]
    fn closed_drop_does_not_trip_and_aborted_probe_reopens_until_timeout() {
        let cb = breaker(2, 25);

        // Dropping permits in CLOSED state must never record failures
        for _ in 0..5 {
            let permit = cb.acquire().expect("closed breaker must grant permit");
            drop(permit);
        }
        assert!(!cb.is_open());

        // Trip breaker with 2 failures
        cb.acquire().unwrap().record_failure();
        cb.acquire().unwrap().record_failure();
        assert!(cb.is_open());

        // Wait for half-open window, acquire probe, then drop without outcome -> reopens
        std::thread::sleep(Duration::from_millis(30));
        let probe = cb.acquire().expect("half-open probe must be granted");
        assert!(
            cb.acquire().is_none(),
            "second concurrent probe must be denied"
        );
        drop(probe);
        assert!(
            cb.is_open(),
            "aborted half-open probe must return breaker to OPEN"
        );
        assert!(
            cb.acquire().is_none(),
            "reopened breaker must reject during fresh timeout"
        );

        // Safety net: a stuck probe held past timeout_ms allows one replacement probe,
        // and dropping the old stuck probe afterwards does not clobber the replacement.
        std::thread::sleep(Duration::from_millis(30));
        let stuck_probe = cb.acquire().expect("first probe granted");
        std::thread::sleep(Duration::from_millis(30));
        let replacement = cb
            .acquire()
            .expect("replacement probe must be granted after stuck probe times out");
        assert!(
            cb.acquire().is_none(),
            "only one replacement probe may be granted"
        );
        drop(stuck_probe);
        assert!(
            !cb.is_open(),
            "dropping stale stuck probe must not reopen over active replacement probe"
        );
        replacement.record_success();
        assert!(!cb.is_open());
    }

    #[test]
    fn stale_success_from_before_open_does_not_close_breaker() {
        let cb = breaker(2, 40);

        // Acquire two permits while CLOSED before the outage starts
        let stale_open_ok = cb.acquire().unwrap();
        let stale_half_open_ok = cb.acquire().unwrap();

        // Trip breaker to OPEN
        cb.acquire().unwrap().record_failure();
        cb.acquire().unwrap().record_failure();
        assert!(cb.is_open());

        // Pre-open success must NOT close the OPEN breaker
        stale_open_ok.record_success();
        assert!(
            cb.is_open(),
            "stale success from pre-open generation must not close OPEN breaker"
        );
        assert!(
            cb.acquire().is_none(),
            "breaker must remain OPEN after stale pre-open success"
        );

        // Enter HALF_OPEN and hold the sole probe; another stale pre-open success must NOT close it
        std::thread::sleep(Duration::from_millis(45));
        let probe = cb.acquire().expect("half-open probe must be granted");
        stale_half_open_ok.record_success();
        assert!(
            cb.acquire().is_none(),
            "stale success must not prematurely close HALF_OPEN breaker while probe is active"
        );

        // Only the active half-open probe succeeding closes the breaker
        probe.record_success();
        assert!(!cb.is_open());
        assert!(cb.acquire().is_some());
    }

    #[test]
    fn stale_failure_while_open_does_not_restart_open_timer() {
        let cb = breaker(1, 50);

        // Acquire permits while CLOSED
        let trip_permit = cb.acquire().unwrap();
        let late_fail_1 = cb.acquire().unwrap();
        let late_fail_2 = cb.acquire().unwrap();

        // Trip breaker at t = 0
        trip_permit.record_failure();
        assert!(cb.is_open());

        // Record late failures at t = 30ms; if timer restarted, open would last until ~80ms
        std::thread::sleep(Duration::from_millis(30));
        late_fail_1.record_failure();
        late_fail_2.record_failure();
        assert!(cb.is_open());

        // At t = 58ms (past original 50ms timeout, well before 80ms), probe MUST be admitted
        std::thread::sleep(Duration::from_millis(28));
        let probe = cb
            .acquire()
            .expect("late failures while OPEN must not restart the open timer");
        probe.record_success();
        assert!(!cb.is_open());
    }

    #[test]
    fn concurrent_stale_outcomes_never_close_breaker_or_extend_open_timer() {
        let cb = Arc::new(breaker(2, 60));
        let workers = 16usize;

        // Clean two-barrier synchronization: acquire all pre-open permits -> trip -> fire stale outcomes
        let acquired_barrier = Arc::new(Barrier::new(workers + 1));
        let fire_barrier = Arc::new(Barrier::new(workers + 1));
        let handles: Vec<_> = (0..workers)
            .map(|idx| {
                let cb = Arc::clone(&cb);
                let acquired_barrier = Arc::clone(&acquired_barrier);
                let fire_barrier = Arc::clone(&fire_barrier);
                std::thread::spawn(move || {
                    let permit = cb.acquire().expect("CLOSED permit must succeed");
                    acquired_barrier.wait();
                    fire_barrier.wait();
                    if idx % 2 == 0 {
                        permit.record_success();
                    } else {
                        permit.record_failure();
                    }
                })
            })
            .collect();

        // Wait until all 16 threads hold CLOSED permits
        acquired_barrier.wait();

        // Trip breaker at t = 0
        cb.acquire().unwrap().record_failure();
        cb.acquire().unwrap().record_failure();
        assert!(cb.is_open());

        // Sleep 30ms, then unleash all 16 stale successes and stale failures concurrently
        std::thread::sleep(Duration::from_millis(30));
        fire_barrier.wait();
        for h in handles {
            h.join().unwrap();
        }

        // Breaker must still be OPEN right after stale outcomes (never closed by stale successes)
        assert!(
            cb.is_open(),
            "concurrent stale successes must not close OPEN breaker"
        );
        assert!(
            cb.acquire().is_none(),
            "must still reject before 60ms timeout"
        );

        // Sleep 38ms more (total ~68ms > 60ms, well before 30+60=90ms): probe must be admitted!
        std::thread::sleep(Duration::from_millis(38));
        let probe = cb
            .acquire()
            .expect("concurrent stale failures must not extend the OPEN timer");
        probe.record_success();
        assert!(!cb.is_open());
    }

    #[test]
    fn open_as_told_rejects_until_remaining_elapses() {
        let cb = breaker(3, 1000);
        cb.start_observing();
        assert!(!cb.is_open());

        assert!(!cb.open_as_told(Duration::from_millis(200)));
        assert!(cb.is_open());
        assert!(
            cb.acquire().is_none(),
            "breaker must reject immediately after open_as_told(200ms)"
        );

        // Others change nothing about it from then on.
        for remaining in [20, 1000] {
            assert!(!cb.open_as_told(Duration::from_millis(remaining)));
        }
        assert!(cb.acquire().is_none());

        std::thread::sleep(Duration::from_millis(250));
        let probe = cb
            .acquire()
            .expect("half-open probe must be granted after 250ms (> 200ms remaining)");
        probe.record_success();
        assert!(!cb.is_open());
    }

    #[test]
    fn forced_transitions_do_not_emit() {
        use crate::cluster::events::ClusterEvent;
        use parking_lot::Mutex;

        let cb = breaker(2, 500);
        let events: Arc<Mutex<Vec<ClusterEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        cb.attach_test_sink("cb-1".to_string(), move |ev| {
            captured.lock().push(ev);
        });

        cb.start_observing();
        cb.open_as_told(Duration::from_millis(300));
        assert!(cb.is_open());
        assert!(
            events.lock().is_empty(),
            "open_as_told must not emit any cluster event"
        );

        cb.close_as_told();
        assert!(!cb.is_open());
        assert!(
            events.lock().is_empty(),
            "close_as_told must not emit any cluster event"
        );

        // Aborted half-open probe must also not emit
        let cb2 = breaker(1, 30);
        let events2: Arc<Mutex<Vec<ClusterEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let captured2 = Arc::clone(&events2);
        cb2.attach_test_sink("cb-2".to_string(), move |ev| {
            captured2.lock().push(ev);
        });
        cb2.acquire().unwrap().record_failure();
        assert_eq!(events2.lock().len(), 1);
        std::thread::sleep(Duration::from_millis(40));
        let probe = cb2.acquire().expect("half-open probe");
        drop(probe);
        assert!(cb2.is_open());
        assert_eq!(
            events2.lock().len(),
            1,
            "reopen_from_aborted_probe must not emit any cluster event"
        );
    }

    #[test]
    fn a_node_whose_requests_succeed_does_not_follow_others() {
        let told = |cb: &CircuitBreaker| cb.open_as_told(Duration::from_millis(300));
        let healthy = || {
            let cb = breaker(5, 300);
            cb.start_observing();
            cb.acquire().unwrap().record_success();
            cb
        };
        // Whether the success was noticed before or not.
        for observed in [0, 1, 3] {
            let cb = healthy();
            (0..observed).for_each(|_| cb.observe());
            assert!(told(&cb), "{observed}");
            assert!(cb.acquire().is_some());

            // Another success shows that the backend works, so that it takes as many failures as usual.
            cb.acquire().unwrap().record_success();
            cb.acquire().unwrap().record_failure();
            assert!(!cb.is_open());
            // But as the last request failed, the others are likely to be right now.
            assert!(!told(&cb));
            assert!(cb.is_open());
        }

        // The first failure after the news confirms them.
        let cb = healthy();
        assert!(told(&cb));
        cb.acquire().unwrap().record_failure();
        assert!(cb.is_open());

        // Unless they are old.
        let cb = healthy();
        assert!(told(&cb));
        std::thread::sleep(Duration::from_millis(320));
        cb.observe();
        cb.acquire().unwrap().record_failure();
        assert!(!cb.is_open());

        // Without a success it does not matter how often anybody looked, nor what a success of others did.
        let cb = breaker(5, 300);
        cb.start_observing();
        cb.observe();
        assert!(!told(&cb));
        cb.close_as_told();
        cb.observe();
        assert!(!told(&cb));
        assert!(cb.is_open());

        // One that is long ago does not count either.
        let cb = breaker(5, 300);
        cb.start_observing();
        cb.acquire().unwrap().record_success();
        cb.observe();
        cb.last_success_ms.fetch_sub(200, Ordering::Relaxed);
        assert!(cb.succeeds_here(cb.state_and_data.load(Ordering::Relaxed)));
        std::thread::sleep(Duration::from_millis(2000));
        assert!(!told(&cb));
        assert!(cb.is_open());
    }

    #[test]
    fn a_node_whose_requests_fail_finds_out_itself_when_the_backend_is_back() {
        let cb = breaker(2, 60_000);
        cb.start_observing();
        cb.acquire().unwrap().record_failure();
        cb.acquire().unwrap().record_failure();
        assert!(cb.acquire().is_none());
        // One request may try, and not `max_errors` of them.
        cb.close_as_told();
        let probe = cb.acquire().expect("a request may try again");
        assert!(cb.acquire().is_none());
        // Its result counts, whatever others say meanwhile.
        cb.close_as_told();
        cb.open_as_told(Duration::from_secs(60));
        probe.record_failure();
        assert!(cb.is_open_blocking());
        cb.close_as_told();
        cb.acquire().unwrap().record_success();
        assert_eq!(cb.state_code(), 0);
        assert!(
            cb.open_as_told(Duration::from_secs(60)),
            "it succeeded here"
        );
    }

    #[test]
    fn own_failure_emits_once() {
        use crate::cluster::events::ClusterEvent;
        use parking_lot::Mutex;

        let cb = breaker(5, 40);
        let events: Arc<Mutex<Vec<ClusterEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        cb.attach_test_sink("cb-own".to_string(), move |ev| {
            captured.lock().push(ev);
        });

        for _ in 0..5 {
            cb.acquire().unwrap().record_failure();
        }
        assert!(cb.is_open());
        assert_eq!(
            *events.lock(),
            vec![ClusterEvent::CbOpen {
                id: "cb-own".to_string(),
                timeout_ms: 40,
            }],
            "5 failures at max_errors=5 must emit exactly one CbOpen"
        );

        // Subsequent failures while already OPEN must not emit again
        cb.record_failure();
        assert_eq!(events.lock().len(), 1);

        // Half-open probe failure emits CbOpen again
        std::thread::sleep(Duration::from_millis(50));
        cb.acquire().expect("half-open probe 1").record_failure();
        assert_eq!(events.lock().len(), 2);
        assert_eq!(
            events.lock()[1],
            ClusterEvent::CbOpen {
                id: "cb-own".to_string(),
                timeout_ms: 40,
            }
        );

        // Half-open probe success emits CbClose
        std::thread::sleep(Duration::from_millis(50));
        cb.acquire().expect("half-open probe 2").record_success();
        assert!(!cb.is_open());
        assert_eq!(events.lock().len(), 3);
        assert_eq!(
            events.lock()[2],
            ClusterEvent::CbClose {
                id: "cb-own".to_string(),
            }
        );
    }

    #[test]
    fn reattach_cluster_emits_to_new_bus_and_detach_stops_emission() {
        use crate::cluster::RedisStore;
        use crate::config::ClusterRedisConfig;
        use crate::metrics::Metrics;
        use tokio::sync::mpsc::error::TryRecvError;

        let metrics = Arc::new(Metrics::new());
        let store1 = RedisStore::new(
            &ClusterRedisConfig {
                url: "redis://127.0.0.1:6379".to_string(),
                ..Default::default()
            },
            Arc::clone(&metrics),
        )
        .expect("dummy store 1");
        let store2 = RedisStore::new(
            &ClusterRedisConfig {
                url: "redis://127.0.0.1:6379".to_string(),
                ..Default::default()
            },
            Arc::clone(&metrics),
        )
        .expect("dummy store 2");
        let (bus1, mut rx1) = EventBus::new(store1, Arc::clone(&metrics));
        let (bus2, mut rx2) = EventBus::new(store2, metrics);

        let cb = breaker(1, 1);

        // Attach to bus1: emits to bus1 only.
        cb.attach_cluster(&bus1, "cb-bus1".to_string());
        cb.record_failure();
        assert_eq!(
            rx1.try_recv().expect("bus1 must receive CbOpen"),
            ClusterEvent::CbOpen {
                id: "cb-bus1".to_string(),
                timeout_ms: 1,
            }
        );
        assert_eq!(rx2.try_recv(), Err(TryRecvError::Empty));

        let fail_probe = || {
            std::thread::sleep(Duration::from_millis(5));
            cb.acquire().expect("half-open probe").record_failure();
        };
        // Re-attach to bus2: emits to bus2 and NOT bus1.
        cb.attach_cluster(&bus2, "cb-bus2".to_string());
        fail_probe();
        assert_eq!(
            rx2.try_recv()
                .expect("bus2 must receive CbOpen after re-attach"),
            ClusterEvent::CbOpen {
                id: "cb-bus2".to_string(),
                timeout_ms: 1,
            }
        );
        assert_eq!(
            rx1.try_recv(),
            Err(TryRecvError::Empty),
            "old bus1 must not receive events after re-attach"
        );

        // Detach: stops emitting to either bus.
        cb.detach_cluster();
        fail_probe();
        assert_eq!(rx1.try_recv(), Err(TryRecvError::Empty));
        assert_eq!(rx2.try_recv(), Err(TryRecvError::Empty));
    }

    #[test]
    fn extreme_timeout_clamps_without_u64_truncation() {
        // 2^64 ms and 2^64 + 1 ms wrap to 0ms and 1ms if truncated via `as u64` before clamping.
        let exact_u64_wrap = Duration::new(18_446_744_073_709_551, 616_000_000);
        assert_eq!(exact_u64_wrap.as_millis(), 1u128 << 64);
        let one_ms_wrap = Duration::new(18_446_744_073_709_551, 617_000_000);
        assert_eq!(one_ms_wrap.as_millis(), (1u128 << 64) + 1);

        for timeout in [
            exact_u64_wrap,
            one_ms_wrap,
            Duration::from_secs(u64::MAX),
            Duration::MAX,
        ] {
            let cb = CircuitBreaker::from_config(&CircuitBreakerConfig {
                max_errors: 2,
                timeout,
                response_code: None,
            });
            assert_eq!(
                cb.timeout_ms,
                PAYLOAD_MASK / 2,
                "timeout {timeout:?} must clamp to PAYLOAD_MASK / 2 without truncation"
            );

            cb.acquire().expect("closed 1").record_failure();
            assert!(
                !cb.is_open(),
                "1st failure must not open max_errors=2 breaker"
            );
            cb.acquire().expect("closed 2").record_failure();
            assert!(
                cb.is_open(),
                "2nd failure must open breaker for {timeout:?}"
            );
            assert!(
                cb.acquire().is_none(),
                "breaker with extreme timeout {timeout:?} must reject immediately after opening"
            );

            std::thread::sleep(Duration::from_millis(10));
            assert!(
                cb.is_open() && cb.acquire().is_none(),
                "breaker with extreme timeout {timeout:?} must remain open (not wrap to a tiny timeout)"
            );
        }
    }

    #[test]
    fn is_open_blocking_tracks_open_cooldown_and_allows_half_open_probe() {
        let cb = breaker(1, 40);
        assert!(!cb.is_open_blocking());

        cb.acquire().expect("closed").record_failure();
        assert!(cb.is_open_blocking());

        std::thread::sleep(Duration::from_millis(55));
        assert!(
            !cb.is_open_blocking(),
            "once open cooldown elapses, is_open_blocking must return false so half-open probe runs"
        );

        // While the single half-open probe is in flight, concurrent callers see is_open_blocking == true
        let probe = cb.acquire().expect("half-open probe");
        assert!(cb.is_open_blocking());

        probe.record_success();
        assert!(!cb.is_open_blocking());
    }
}
