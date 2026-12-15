use std::{
    sync::atomic::{AtomicI64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

/// Time source corresponding to PHP `Utils::now()`.
pub trait Clock: Send + Sync {
    /// Returns the current Unix time in seconds.
    fn now_unix(&self) -> i64;
}

/// Uses system wall time, like PHP `Utils::now()`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> i64 {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(elapsed) => i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX),
            Err(error) => {
                let elapsed = error.duration();
                -i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX) - i64::from(elapsed.subsec_nanos() != 0)
            }
        }
    }
}

/// A fixed instant, like PHP's explicit Carbon test clock.
#[derive(Debug)]
pub struct FixedClock(AtomicI64);

impl Clone for FixedClock {
    fn clone(&self) -> Self {
        Self::new(self.now_unix())
    }
}

impl FixedClock {
    /// Freezes the clock at the given Unix second, like PHP `Carbon::setTestNow`.
    pub const fn new(now: i64) -> Self {
        Self(AtomicI64::new(now))
    }

    /// Changes the frozen time, like PHP `Carbon::setTestNow`.
    ///
    /// ```
    /// use laravel_rust_jwt_auth_core::{Clock, FixedClock};
    ///
    /// let clock = FixedClock::new(1_700_000_000);
    /// clock.set(1_700_000_060);
    /// assert_eq!(clock.now_unix(), 1_700_000_060);
    /// ```
    pub fn set(&self, unix_seconds: i64) {
        self.0.store(unix_seconds, Ordering::Relaxed);
    }
}

impl Clock for FixedClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }
}
