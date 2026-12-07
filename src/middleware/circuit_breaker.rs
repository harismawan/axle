use crate::config::CircuitBreakerConfig;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

const STATE_CLOSED: u8 = 0;
const STATE_OPEN: u8 = 1;
const STATE_HALF_OPEN: u8 = 2;

// Single-word layout of `state_and_data: AtomicU64`:
// - bits 62..64 (2 bits):  state (`STATE_CLOSED`, `STATE_OPEN`, `STATE_HALF_OPEN`)
// - bits 40..62 (22 bits): generation counter (incremented on every state transition)
// - bits  0..40 (40 bits): payload:
//     * `STATE_CLOSED`:    consecutive error count
//     * `STATE_OPEN`:      `opened_at_ms` since `epoch` (40 bits covers >34.8 years)
//     * `STATE_HALF_OPEN`: `probe_started_at_ms` since `epoch`
const STATE_SHIFT: u32 = 62;
const GEN_SHIFT: u32 = 40;
const GEN_MASK: u32 = (1u32 << (STATE_SHIFT - GEN_SHIFT)) - 1;
const PAYLOAD_MASK: u64 = (1u64 << GEN_SHIFT) - 1;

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
/// Packs the 2-bit state, 22-bit generation counter, and 40-bit payload (consecutive error count
/// in `CLOSED`, millisecond timestamp in `OPEN` and `HALF_OPEN`) into a single `AtomicU64`.
/// Every state transition is a single CAS, guaranteeing:
/// - strictly at most one half-open probe per window,
/// - stale successes from pre-open permits cannot close an `OPEN` or `HALF_OPEN` breaker,
/// - late failures arriving after the breaker is already `OPEN` cannot restart the open timer.
pub struct CircuitBreaker {
    max_errors: u32,
    timeout_ms: u64,
    epoch: Instant,
    state_and_data: AtomicU64,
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
        Self {
            max_errors: cfg.max_errors.max(1),
            timeout_ms: cfg.timeout.as_millis().max(1) as u64,
            epoch: Instant::now(),
            state_and_data: AtomicU64::new(pack_state(STATE_CLOSED, 0, 0)),
        }
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        (self.epoch.elapsed().as_millis() as u64) & PAYLOAD_MASK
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

        if state == STATE_OPEN {
            if now.saturating_sub(ts) >= self.timeout_ms {
                let next_g = next_gen(gen);
                // Single atomic CAS transitions Open -> HalfOpen and records probe start timestamp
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
            return None;
        }

        // STATE_HALF_OPEN safety net: if an existing probe has been stuck longer than
        // timeout_ms, allow strictly one replacement probe via a single CAS.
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
            let _ = self.state_and_data.compare_exchange(
                expected,
                target,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            return;
        }

        let mut cur = self.state_and_data.load(Ordering::Acquire);
        loop {
            if unpack_state(cur) != STATE_CLOSED || unpack_gen(cur) != permit_gen {
                // Stale outcome from an older generation (breaker opened or moved on): ignore.
                return;
            }
            if unpack_payload(cur) == 0 {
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
            let _ = self.state_and_data.compare_exchange(
                expected,
                target,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            return;
        }

        let mut cur = self.state_and_data.load(Ordering::Acquire);
        loop {
            if unpack_state(cur) != STATE_CLOSED || unpack_gen(cur) != permit_gen {
                // Stale failure after breaker already opened or moved on: never restart open timer.
                return;
            }
            let errs = unpack_payload(cur).saturating_add(1);
            let target = if errs >= self.max_errors as u64 {
                pack_state(STATE_OPEN, next_gen(permit_gen), self.now_ms())
            } else {
                pack_state(STATE_CLOSED, permit_gen, errs)
            };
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
    pub fn record_success(&self) {
        let mut cur = self.state_and_data.load(Ordering::Acquire);
        loop {
            let state = unpack_state(cur);
            let gen = unpack_gen(cur);
            let target = match state {
                STATE_CLOSED => {
                    if unpack_payload(cur) == 0 {
                        return;
                    }
                    pack_state(STATE_CLOSED, gen, 0)
                }
                STATE_HALF_OPEN => pack_state(STATE_CLOSED, next_gen(gen), 0),
                // Never close an OPEN breaker directly via record_success.
                _ => return,
            };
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
    pub fn record_failure(&self) {
        let mut cur = self.state_and_data.load(Ordering::Acquire);
        loop {
            let state = unpack_state(cur);
            let gen = unpack_gen(cur);
            let target = match state {
                STATE_CLOSED => {
                    let errs = unpack_payload(cur).saturating_add(1);
                    if errs >= self.max_errors as u64 {
                        pack_state(STATE_OPEN, next_gen(gen), self.now_ms())
                    } else {
                        pack_state(STATE_CLOSED, gen, errs)
                    }
                }
                STATE_HALF_OPEN => pack_state(STATE_OPEN, next_gen(gen), self.now_ms()),
                // Already OPEN: never restart the open timer.
                _ => return,
            };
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
    pub fn is_open(&self) -> bool {
        unpack_state(self.state_and_data.load(Ordering::Acquire)) == STATE_OPEN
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
}
