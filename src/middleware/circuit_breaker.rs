use crate::config::CircuitBreakerConfig;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Instant;

const STATE_CLOSED: u8 = 0;
const STATE_OPEN: u8 = 1;
const STATE_HALF_OPEN: u8 = 2;

const STATE_SHIFT: u32 = 62;
const TS_MASK: u64 = (1u64 << STATE_SHIFT) - 1;

#[inline]
const fn pack_state(state: u8, ts_ms: u64) -> u64 {
    ((state as u64) << STATE_SHIFT) | (ts_ms & TS_MASK)
}

#[inline]
const fn unpack_state(packed: u64) -> u8 {
    (packed >> STATE_SHIFT) as u8
}

#[inline]
const fn unpack_ts(packed: u64) -> u64 {
    packed & TS_MASK
}

/// Lock-free atomic circuit breaker (Closed -> Open -> HalfOpen -> Closed).
///
/// Packs the 2-bit state and 62-bit millisecond timestamp (`opened_at_ms` in `OPEN`,
/// `probe_started_at_ms` in `HALF_OPEN`) into a single `AtomicU64` so `OPEN -> HALF_OPEN`
/// and stuck-probe takeover happen in one atomic CAS, guaranteeing at most one half-open
/// probe is admitted per window.
pub struct CircuitBreaker {
    max_errors: u32,
    timeout_ms: u64,
    epoch: Instant,
    state_and_ts: AtomicU64,
    consecutive_errors: AtomicU32,
}

/// RAII guard for an acquired circuit breaker slot.
///
/// - If dropped without an explicit outcome while acquired in `CLOSED` state
///   (for example, client disconnect cancels the request future), nothing is recorded
///   so external callers cannot trip the breaker by aborting requests.
/// - If dropped without an explicit outcome while holding the `HALF_OPEN` probe slot,
///   the breaker returns to `OPEN` and restarts the open timer without incrementing
///   `consecutive_errors`, preventing the breaker from staying stuck in `HALF_OPEN`.
pub struct CircuitPermit<'a> {
    breaker: &'a CircuitBreaker,
    half_open_probe_ts: Option<u64>,
    finished: bool,
}

impl<'a> CircuitPermit<'a> {
    #[inline]
    pub fn record_success(mut self) {
        self.finished = true;
        self.breaker.record_success();
    }

    #[inline]
    pub fn record_failure(mut self) {
        self.finished = true;
        self.breaker.record_failure();
    }

    /// Finish without recording a failure (used for non-upstream-health errors such as
    /// local `max_body_bytes` rejection). Closes a half-open probe since upstream responded,
    /// and leaves `CLOSED` error counters unchanged.
    #[inline]
    pub fn disarm_non_failure(mut self) {
        self.finished = true;
        if self.half_open_probe_ts.is_some() {
            self.breaker.record_success();
        }
    }
}

impl Drop for CircuitPermit<'_> {
    fn drop(&mut self) {
        if !self.finished {
            if let Some(probe_ts) = self.half_open_probe_ts {
                self.breaker.reopen_from_aborted_probe(probe_ts);
            }
        }
    }
}

impl CircuitBreaker {
    pub fn from_config(cfg: &CircuitBreakerConfig) -> Self {
        Self {
            max_errors: cfg.max_errors,
            timeout_ms: cfg.timeout.as_millis().max(1) as u64,
            epoch: Instant::now(),
            state_and_ts: AtomicU64::new(pack_state(STATE_CLOSED, 0)),
            consecutive_errors: AtomicU32::new(0),
        }
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        (self.epoch.elapsed().as_millis() as u64) & TS_MASK
    }

    /// Acquire a permit to send a request to the upstream backend.
    /// Returns `None` when the circuit is open or a half-open probe is already active.
    #[inline]
    pub fn acquire(&self) -> Option<CircuitPermit<'_>> {
        let packed = self.state_and_ts.load(Ordering::Acquire);
        let state = unpack_state(packed);
        if state == STATE_CLOSED {
            return Some(CircuitPermit {
                breaker: self,
                half_open_probe_ts: None,
                finished: false,
            });
        }

        let now = self.now_ms();
        let ts = unpack_ts(packed);

        if state == STATE_OPEN {
            if now.saturating_sub(ts) >= self.timeout_ms {
                // Single atomic CAS transitions Open -> HalfOpen and records probe start timestamp
                if self
                    .state_and_ts
                    .compare_exchange(
                        packed,
                        pack_state(STATE_HALF_OPEN, now),
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    return Some(CircuitPermit {
                        breaker: self,
                        half_open_probe_ts: Some(now),
                        finished: false,
                    });
                }
            }
            return None;
        }

        // STATE_HALF_OPEN safety net: if an existing probe has been stuck longer than
        // timeout_ms, allow strictly one replacement probe via a single CAS.
        if now.saturating_sub(ts) >= self.timeout_ms
            && self
                .state_and_ts
                .compare_exchange(
                    packed,
                    pack_state(STATE_HALF_OPEN, now),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
        {
            return Some(CircuitPermit {
                breaker: self,
                half_open_probe_ts: Some(now),
                finished: false,
            });
        }

        None
    }

    #[inline]
    fn reopen_from_aborted_probe(&self, expected_probe_ts: u64) {
        let expected = pack_state(STATE_HALF_OPEN, expected_probe_ts);
        let target = pack_state(STATE_OPEN, self.now_ms());
        let _ = self.state_and_ts.compare_exchange(
            expected,
            target,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    #[inline]
    pub fn record_success(&self) {
        self.consecutive_errors.store(0, Ordering::Release);
        let packed = self.state_and_ts.load(Ordering::Acquire);
        if unpack_state(packed) != STATE_CLOSED {
            self.state_and_ts
                .store(pack_state(STATE_CLOSED, 0), Ordering::Release);
        }
    }

    #[inline]
    pub fn record_failure(&self) {
        let packed = self.state_and_ts.load(Ordering::Acquire);
        if unpack_state(packed) == STATE_HALF_OPEN {
            self.state_and_ts
                .store(pack_state(STATE_OPEN, self.now_ms()), Ordering::Release);
            return;
        }

        let errs = self.consecutive_errors.fetch_add(1, Ordering::AcqRel) + 1;
        if errs >= self.max_errors {
            self.state_and_ts
                .store(pack_state(STATE_OPEN, self.now_ms()), Ordering::Release);
        }
    }

    #[inline]
    pub fn is_open(&self) -> bool {
        unpack_state(self.state_and_ts.load(Ordering::Acquire)) == STATE_OPEN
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
        assert!(cb.acquire().is_none(), "second concurrent probe must be denied");
        drop(probe);
        assert!(cb.is_open(), "aborted half-open probe must return breaker to OPEN");
        assert!(cb.acquire().is_none(), "reopened breaker must reject during fresh timeout");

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
}
