//! Global request budget and rate limiting for the egress proxy.
//!
//! The RoE rate limit is per host, but the proxy is the single choke point for
//! the whole engagement, so it applies the same ceiling to *every* tunnelled
//! request: one agent that opens fifty connections cannot multiply its budget.

use std::time::Instant;

/// What the limiter decided for one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitVerdict {
    Allowed,
    /// The token bucket is empty.
    RateLimited,
    /// `constraints.max_requests` is exhausted.
    BudgetExhausted,
}

impl LimitVerdict {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Allowed => "in_scope",
            Self::RateLimited => "rate_limited",
            Self::BudgetExhausted => "budget_exhausted",
        }
    }
}

/// Token bucket shared by every proxied connection.
#[derive(Debug)]
pub struct RateLimiter {
    per_second: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
    max_requests: Option<u64>,
    issued: u64,
}

impl RateLimiter {
    /// Requests issued since start-up.
    #[must_use]
    pub const fn issued(&self) -> u64 {
        self.issued
    }

    /// Ceiling on the whole engagement, when the RoE sets one.
    #[must_use]
    pub const fn max_requests(&self) -> Option<u64> {
        self.max_requests
    }

    #[must_use]
    pub fn new(max_rps: u32, max_requests: Option<u64>) -> Self {
        let per_second = f64::from(max_rps.max(1));
        Self {
            per_second,
            burst: per_second,
            tokens: per_second,
            last: Instant::now(),
            max_requests,
            issued: 0,
        }
    }

    /// Consumes one token when available.
    pub fn acquire(&mut self) -> LimitVerdict {
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.acquire_with_elapsed(elapsed)
    }

    fn acquire_with_elapsed(&mut self, elapsed: f64) -> LimitVerdict {
        if self.max_requests.is_some_and(|max| self.issued >= max) {
            return LimitVerdict::BudgetExhausted;
        }
        self.tokens = (self.tokens + elapsed * self.per_second).min(self.burst);
        if self.tokens < 1.0 {
            return LimitVerdict::RateLimited;
        }
        self.tokens -= 1.0;
        self.issued = self.issued.saturating_add(1);
        LimitVerdict::Allowed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_is_allowed_then_throttled() {
        let mut limiter = RateLimiter::new(5, None);
        for _ in 0..5 {
            assert_eq!(limiter.acquire_with_elapsed(0.0), LimitVerdict::Allowed);
        }
        assert_eq!(limiter.acquire_with_elapsed(0.0), LimitVerdict::RateLimited);
        assert_eq!(limiter.acquire_with_elapsed(0.1), LimitVerdict::RateLimited);
        assert_eq!(limiter.acquire_with_elapsed(0.2), LimitVerdict::Allowed);
    }

    #[test]
    fn tokens_never_exceed_the_burst() {
        let mut limiter = RateLimiter::new(2, None);
        assert_eq!(limiter.acquire_with_elapsed(1_000.0), LimitVerdict::Allowed);
        assert_eq!(limiter.acquire_with_elapsed(0.0), LimitVerdict::Allowed);
        assert_eq!(limiter.acquire_with_elapsed(0.0), LimitVerdict::RateLimited);
    }

    #[test]
    fn hard_budget_wins_over_refill() {
        let mut limiter = RateLimiter::new(100, Some(2));
        assert_eq!(limiter.acquire_with_elapsed(10.0), LimitVerdict::Allowed);
        assert_eq!(limiter.acquire_with_elapsed(10.0), LimitVerdict::Allowed);
        assert_eq!(
            limiter.acquire_with_elapsed(10.0),
            LimitVerdict::BudgetExhausted
        );
        assert_eq!(limiter.issued(), 2);
    }

    #[test]
    fn a_zero_rate_is_treated_as_one_per_second() {
        let mut limiter = RateLimiter::new(0, None);
        assert_eq!(limiter.acquire_with_elapsed(0.0), LimitVerdict::Allowed);
        assert_eq!(limiter.acquire_with_elapsed(0.0), LimitVerdict::RateLimited);
    }
}
