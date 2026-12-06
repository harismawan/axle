use crate::config::CircuitBreakerConfig;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::time::Instant;

const STATE_CLOSED: u8 = 0;
const STATE_OPEN: u8 = 1;
const STATE_HALF_OPEN: u8 = 2;

/// Lock-free atomic circuit breaker (Closed -> Open -> HalfOpen -> Closed).
pub struct CircuitBreaker {
    max_errors: u32,
    timeout_ms: u64,
    epoch: Instant,
    state: AtomicU8,
    consecutive_errors: AtomicU32,
    opened_at_ms: AtomicU64,
    probe_started_at_ms: AtomicU64,
}

/// RAII guard for an acquired circuit breaker slot.
/// If dropped without calling `record_success` or `record_failure` (for example,
/// when a future is cancelled by an outer timeout or client disconnect), it records
/// a failure so a half-open probe can never leave the breaker stuck in `HALF_OPEN`.
pub struct CircuitPermit<'a> {
    breaker: &'a CircuitBreaker,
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
}

impl Drop for CircuitPermit<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.breaker.record_failure();
        }
    }
}

impl CircuitBreaker {
    pub fn from_config(cfg: &CircuitBreakerConfig) -> Self {
        Self {
            max_errors: cfg.max_errors,
            timeout_ms: cfg.timeout.as_millis().max(1) as u64,
            epoch: Instant::now(),
            state: AtomicU8::new(STATE_CLOSED),
            consecutive_errors: AtomicU32::new(0),
            opened_at_ms: AtomicU64::new(0),
            probe_started_at_ms: AtomicU64::new(0),
        }
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// Acquire a permit to send a request to the upstream backend.
    /// Returns `None` when the circuit is open or a half-open probe is already active.
    #[inline]
    pub fn acquire(&self) -> Option<CircuitPermit<'_>> {
        let state = self.state.load(Ordering::Acquire);
        if state == STATE_CLOSED {
            return Some(CircuitPermit {
                breaker: self,
                finished: false,
            });
        }

        let now = self.now_ms();

        if state == STATE_OPEN {
            let opened_at = self.opened_at_ms.load(Ordering::Acquire);
            if now.saturating_sub(opened_at) >= self.timeout_ms {
                // Single probe transitions Open -> HalfOpen
                if self
                    .state
                    .compare_exchange(
                        STATE_OPEN,
                        STATE_HALF_OPEN,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    self.probe_started_at_ms.store(now, Ordering::Release);
                    return Some(CircuitPermit {
                        breaker: self,
                        finished: false,
                    });
                }
            }
            return None;
        }

        // STATE_HALF_OPEN safety net: if an existing probe has been stuck longer than
        // timeout_ms, allow a single replacement probe to proceed.
        let started = self.probe_started_at_ms.load(Ordering::Acquire);
        if now.saturating_sub(started) >= self.timeout_ms
            && self
                .probe_started_at_ms
                .compare_exchange(started, now, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            return Some(CircuitPermit {
                breaker: self,
                finished: false,
            });
        }

        None
    }

    #[inline]
    pub fn record_success(&self) {
        self.consecutive_errors.store(0, Ordering::Release);
        let state = self.state.load(Ordering::Acquire);
        if state != STATE_CLOSED {
            self.state.store(STATE_CLOSED, Ordering::Release);
        }
    }

    #[inline]
    pub fn record_failure(&self) {
        let state = self.state.load(Ordering::Acquire);
        if state == STATE_HALF_OPEN {
            self.opened_at_ms.store(self.now_ms(), Ordering::Release);
            self.state.store(STATE_OPEN, Ordering::Release);
            return;
        }

        let errs = self.consecutive_errors.fetch_add(1, Ordering::AcqRel) + 1;
        if errs >= self.max_errors {
            self.opened_at_ms.store(self.now_ms(), Ordering::Release);
            self.state.store(STATE_OPEN, Ordering::Release);
        }
    }

    #[inline]
    pub fn is_open(&self) -> bool {
        self.state.load(Ordering::Acquire) == STATE_OPEN
    }
}
