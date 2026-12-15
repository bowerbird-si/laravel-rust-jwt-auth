use std::time::{SystemTime, UNIX_EPOCH};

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
#[derive(Clone, Copy, Debug)]
pub struct FixedClock(i64);

impl FixedClock {
    /// Freezes the clock at the given Unix second, like PHP `Carbon::setTestNow`.
    pub const fn new(now: i64) -> Self {
        Self(now)
    }
}

impl Clock for FixedClock {
    fn now_unix(&self) -> i64 {
        self.0
    }
}
