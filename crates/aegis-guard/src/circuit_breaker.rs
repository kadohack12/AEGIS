use std::collections::VecDeque;

/// One observed result, fed by the orchestrator after every action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sample {
    /// HTTP status, or `0` for a transport-level failure.
    pub status: u16,
    pub latency_ms: u64,
}

impl Sample {
    #[must_use]
    pub const fn ok(latency_ms: u64) -> Self {
        Self {
            status: 200,
            latency_ms,
        }
    }

    #[must_use]
    pub const fn server_error(latency_ms: u64) -> Self {
        Self {
            status: 503,
            latency_ms,
        }
    }

    #[must_use]
    pub const fn transport_error(latency_ms: u64) -> Self {
        Self {
            status: 0,
            latency_ms,
        }
    }

    /// 5xx and transport failures count as errors; 4xx does not (it is an
    /// answer, not a symptom).
    #[must_use]
    pub const fn is_error(&self) -> bool {
        self.status == 0 || self.status >= 500
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

impl BreakerState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Open => "open",
            Self::HalfOpen => "half_open",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BreakerConfig {
    /// Number of recent samples considered.
    pub window: usize,
    /// Minimum samples before the breaker may open.
    pub min_samples: usize,
    /// Error ratio (0.0–1.0) that opens the breaker.
    pub error_rate_threshold: f64,
    /// p95 latency (ms) that opens the breaker.
    pub latency_threshold_ms: u64,
    /// How long the breaker stays open before a trial request.
    pub cooldown_ms: u64,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            window: 20,
            min_samples: 5,
            error_rate_threshold: 0.5,
            latency_threshold_ms: 2_000,
            cooldown_ms: 30_000,
        }
    }
}

/// Stops an engagement when the target is suffering.
///
/// The breaker is time-injected (`now_ms`) rather than reading the clock, so
/// its behaviour is reproducible in tests and identical across machines.
#[derive(Debug, Clone)]
pub struct CircuitBreaker {
    config: BreakerConfig,
    state: BreakerState,
    opened_at_ms: u64,
    samples: VecDeque<Sample>,
}

impl CircuitBreaker {
    #[must_use]
    pub fn new(config: BreakerConfig) -> Self {
        Self {
            config,
            state: BreakerState::Closed,
            opened_at_ms: 0,
            samples: VecDeque::with_capacity(config.window),
        }
    }

    #[must_use]
    pub fn state(&self) -> BreakerState {
        self.state
    }

    #[must_use]
    pub fn config(&self) -> BreakerConfig {
        self.config
    }

    /// `true` when the next action may be dispatched.
    pub fn allows(&mut self, now_ms: u64) -> bool {
        match self.state {
            BreakerState::Closed => true,
            BreakerState::Open => {
                if now_ms.saturating_sub(self.opened_at_ms) >= self.config.cooldown_ms {
                    self.state = BreakerState::HalfOpen;
                    true
                } else {
                    false
                }
            }
            BreakerState::HalfOpen => true,
        }
    }

    /// Records one result and returns the resulting state.
    pub fn record(&mut self, sample: Sample, now_ms: u64) -> BreakerState {
        match self.state {
            BreakerState::Open => self.state,
            BreakerState::HalfOpen => {
                if sample.is_error() {
                    self.open(now_ms);
                } else {
                    self.close();
                }
                self.state
            }
            BreakerState::Closed => {
                if self.config.window == 0 {
                    return self.state;
                }
                self.samples.push_back(sample);
                while self.samples.len() > self.config.window {
                    self.samples.pop_front();
                }
                if self.should_open() {
                    self.open(now_ms);
                }
                self.state
            }
        }
    }

    #[must_use]
    pub fn error_rate(&self) -> f64 {
        if self.samples.is_empty() {
            return 0.0;
        }
        let errors = self
            .samples
            .iter()
            .filter(|sample| sample.is_error())
            .count();
        errors as f64 / self.samples.len() as f64
    }

    /// Nearest-rank p95 of the current window.
    #[must_use]
    pub fn p95_latency_ms(&self) -> u64 {
        if self.samples.is_empty() {
            return 0;
        }
        let mut latencies: Vec<u64> = self
            .samples
            .iter()
            .map(|sample| sample.latency_ms)
            .collect();
        latencies.sort_unstable();
        let rank = ((latencies.len() as f64) * 0.95).ceil() as usize;
        latencies[rank.saturating_sub(1).min(latencies.len() - 1)]
    }

    fn should_open(&self) -> bool {
        if self.samples.len() < self.config.min_samples.max(1) {
            return false;
        }
        self.error_rate() >= self.config.error_rate_threshold
            || self.p95_latency_ms() >= self.config.latency_threshold_ms
    }

    fn open(&mut self, now_ms: u64) {
        self.state = BreakerState::Open;
        self.opened_at_ms = now_ms;
        self.samples.clear();
    }

    fn close(&mut self) {
        self.state = BreakerState::Closed;
        self.samples.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn breaker() -> CircuitBreaker {
        CircuitBreaker::new(BreakerConfig {
            window: 10,
            min_samples: 4,
            error_rate_threshold: 0.5,
            latency_threshold_ms: 1_000,
            cooldown_ms: 10_000,
        })
    }

    #[test]
    fn stays_closed_under_min_samples() {
        let mut breaker = breaker();
        for _ in 0..3 {
            assert_eq!(
                breaker.record(Sample::server_error(10), 0),
                BreakerState::Closed
            );
        }
        assert!(breaker.allows(0));
    }

    #[test]
    fn opens_on_error_rate() {
        let mut breaker = breaker();
        assert_eq!(breaker.record(Sample::ok(10), 0), BreakerState::Closed);
        assert_eq!(breaker.record(Sample::ok(10), 0), BreakerState::Closed);
        assert_eq!(
            breaker.record(Sample::server_error(10), 0),
            BreakerState::Closed
        );
        assert_eq!(
            breaker.record(Sample::server_error(10), 0),
            BreakerState::Open
        );
        assert!(!breaker.allows(0));
    }

    #[test]
    fn opens_on_latency_even_without_errors() {
        let mut breaker = breaker();
        for _ in 0..3 {
            breaker.record(Sample::ok(5_000), 0);
        }
        assert_eq!(breaker.state(), BreakerState::Closed);
        assert!(breaker.p95_latency_ms() >= 5_000);

        breaker.record(Sample::ok(5_000), 0);
        assert_eq!(breaker.state(), BreakerState::Open);
    }

    #[test]
    fn half_open_after_cooldown_then_closes_on_success() {
        let mut breaker = breaker();
        for _ in 0..4 {
            breaker.record(Sample::server_error(10), 1_000);
        }
        assert_eq!(breaker.state(), BreakerState::Open);
        assert!(!breaker.allows(5_000));
        assert!(breaker.allows(11_000), "cooldown elapsed");
        assert_eq!(breaker.state(), BreakerState::HalfOpen);
        assert_eq!(breaker.record(Sample::ok(20), 11_000), BreakerState::Closed);
        assert!(breaker.allows(11_000));
    }

    #[test]
    fn half_open_failure_reopens() {
        let mut breaker = breaker();
        for _ in 0..4 {
            breaker.record(Sample::server_error(10), 1_000);
        }
        assert!(breaker.allows(11_000));
        assert_eq!(
            breaker.record(Sample::transport_error(10), 11_000),
            BreakerState::Open
        );
        assert!(!breaker.allows(12_000));
    }

    #[test]
    fn client_errors_do_not_open_the_breaker() {
        let mut breaker = breaker();
        for _ in 0..10 {
            breaker.record(
                Sample {
                    status: 404,
                    latency_ms: 10,
                },
                0,
            );
        }
        assert_eq!(breaker.state(), BreakerState::Closed);
        assert!(breaker.error_rate() < 0.5);
    }

    #[test]
    fn p95_uses_nearest_rank() {
        let mut breaker = breaker();
        for latency in [10, 20, 30, 40, 50, 60, 70, 80, 90, 100] {
            breaker.record(Sample::ok(latency), 0);
        }
        assert_eq!(breaker.p95_latency_ms(), 100);
    }

    #[test]
    fn zero_window_is_inert() {
        let mut breaker = CircuitBreaker::new(BreakerConfig {
            window: 0,
            ..BreakerConfig::default()
        });
        for _ in 0..50 {
            breaker.record(Sample::server_error(1), 0);
        }
        assert_eq!(breaker.state(), BreakerState::Closed);
    }
}
