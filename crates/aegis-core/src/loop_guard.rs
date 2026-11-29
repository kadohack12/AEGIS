use std::collections::{HashMap, VecDeque};

/// What the loop detector thinks of the latest action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopVerdict {
    /// New enough to continue.
    Continue,
    /// Repeating; the orchestrator should change strategy.
    Warn { repeats: usize },
    /// Stuck; the orchestrator must stop the agent.
    Break { repeats: usize },
}

impl LoopVerdict {
    #[must_use]
    pub const fn should_break(self) -> bool {
        matches!(self, Self::Break { .. })
    }

    #[must_use]
    pub const fn repeats(self) -> usize {
        match self {
            Self::Continue => 0,
            Self::Warn { repeats } | Self::Break { repeats } => repeats,
        }
    }
}

/// Sliding-window repetition detector over action signatures.
///
/// Deterministic and clock-free: the orchestrator decides *what* counts as a
/// signature and feeds it in order. An LLM cannot talk its way past this — the
/// check is a counter, not a prompt.
#[derive(Debug, Clone)]
pub struct LoopDetector {
    window: usize,
    warn_at: usize,
    break_at: usize,
    history: VecDeque<String>,
    counts: HashMap<String, usize>,
}

impl LoopDetector {
    /// # Panics
    /// Panics when `window == 0`, `warn_at == 0` or `break_at <= warn_at`.
    #[must_use]
    pub fn new(window: usize, warn_at: usize, break_at: usize) -> Self {
        assert!(window > 0, "window must be non-zero");
        assert!(warn_at > 0, "warn threshold must be non-zero");
        assert!(
            break_at > warn_at,
            "break threshold must exceed the warn threshold"
        );
        Self {
            window,
            warn_at,
            break_at,
            history: VecDeque::with_capacity(window),
            counts: HashMap::new(),
        }
    }

    /// 32-action window, warn at 3, break at 5.
    #[must_use]
    pub fn with_defaults() -> Self {
        Self::new(32, 3, 5)
    }

    pub fn observe(&mut self, signature: impl Into<String>) -> LoopVerdict {
        let signature = signature.into();

        *self.counts.entry(signature.clone()).or_insert(0) += 1;
        self.history.push_back(signature.clone());

        while self.history.len() > self.window {
            if let Some(evicted) = self.history.pop_front() {
                if let Some(count) = self.counts.get_mut(&evicted) {
                    *count -= 1;
                    if *count == 0 {
                        self.counts.remove(&evicted);
                    }
                }
            }
        }

        let repeats = self.counts.get(&signature).copied().unwrap_or(0);
        if repeats >= self.break_at {
            LoopVerdict::Break { repeats }
        } else if repeats >= self.warn_at {
            LoopVerdict::Warn { repeats }
        } else {
            LoopVerdict::Continue
        }
    }

    pub fn reset(&mut self) {
        self.history.clear();
        self.counts.clear();
    }

    #[must_use]
    pub fn window(&self) -> usize {
        self.window
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warns_then_breaks_on_repetition() {
        let mut detector = LoopDetector::new(16, 3, 5);
        assert_eq!(detector.observe("GET /a"), LoopVerdict::Continue);
        assert_eq!(detector.observe("GET /a"), LoopVerdict::Continue);
        assert_eq!(detector.observe("GET /a"), LoopVerdict::Warn { repeats: 3 });
        assert_eq!(detector.observe("GET /a"), LoopVerdict::Warn { repeats: 4 });
        assert_eq!(
            detector.observe("GET /a"),
            LoopVerdict::Break { repeats: 5 }
        );
        assert!(detector.observe("GET /a").should_break());
    }

    #[test]
    fn distinct_actions_do_not_trip() {
        let mut detector = LoopDetector::new(16, 3, 5);
        for index in 0..20 {
            let verdict = detector.observe(format!("GET /page-{index}"));
            assert_eq!(verdict, LoopVerdict::Continue);
        }
    }

    #[test]
    fn eviction_forgets_old_repetitions() {
        let mut detector = LoopDetector::new(3, 3, 5);
        assert_eq!(detector.observe("A"), LoopVerdict::Continue);
        assert_eq!(detector.observe("B"), LoopVerdict::Continue);
        assert_eq!(detector.observe("C"), LoopVerdict::Continue);
        // "A" leaves the window here, so the next "A" starts from 1 again.
        assert_eq!(detector.observe("D"), LoopVerdict::Continue);
        assert_eq!(detector.observe("A"), LoopVerdict::Continue);
    }

    #[test]
    fn reset_clears_state() {
        let mut detector = LoopDetector::with_defaults();
        for _ in 0..5 {
            detector.observe("same");
        }
        detector.reset();
        assert_eq!(detector.observe("same"), LoopVerdict::Continue);
    }

    #[test]
    #[should_panic(expected = "break threshold must exceed the warn threshold")]
    fn rejects_incoherent_thresholds() {
        let _ = LoopDetector::new(10, 5, 5);
    }
}
