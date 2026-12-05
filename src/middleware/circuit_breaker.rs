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
        }
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// Returns `true` if a request is permitted to proceed to the upstream backend.
    #[inline]
    pub fn allow_request(&self) -> bool {
        let state = self.state.load(Ordering::Acquire);
        if state == STATE_CLOSED {
            return true;
        }

        if state == STATE_OPEN {
            let opened_at = self.opened_at_ms.load(Ordering::Acquire);
            if self.now_ms().saturating_sub(opened_at) >= self.timeout_ms {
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
                    return true;
                }
            }
            return false;
        }

        // STATE_HALF_OPEN: a probe is already in flight
        false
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
