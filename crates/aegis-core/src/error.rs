use std::fmt;

use thiserror::Error;

/// A single reason why a RoE document was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    field: String,
    message: String,
}

impl Violation {
    pub fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
        }
    }

    #[must_use]
    pub fn field(&self) -> &str {
        &self.field
    }

    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} — {}", self.field, self.message)
    }
}

/// Every violation found in one validation pass.
///
/// Validation is exhaustive on purpose: an operator fixing a RoE should see all
/// the problems at once instead of rediscovering them one reload at a time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    violations: Vec<Violation>,
}

impl ValidationError {
    #[must_use]
    pub fn new(violations: Vec<Violation>) -> Self {
        Self { violations }
    }

    #[must_use]
    pub fn violations(&self) -> &[Violation] {
        &self.violations
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.violations.is_empty()
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "RoE rejected: {} violation(s)", self.violations.len())?;
        for violation in &self.violations {
            writeln!(f, "  - {violation}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ValidationError {}

/// A target string that could not be parsed into a [`crate::Target`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid target `{input}`: {reason}")]
pub struct TargetError {
    input: String,
    reason: String,
}

impl TargetError {
    #[must_use]
    pub fn new(input: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            input: input.into(),
            reason: reason.into(),
        }
    }

    #[must_use]
    pub fn input(&self) -> &str {
        &self.input
    }

    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

/// Top-level error type for the core crate.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("cannot read RoE file `{path}`")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid RoE YAML in `{path}`")]
    Parse {
        path: String,
        #[source]
        source: serde_yaml_ng::Error,
    },

    #[error("{0}")]
    Validation(#[from] ValidationError),

    #[error(transparent)]
    InvalidTarget(#[from] TargetError),

    #[error("cannot synthesise an engagement: {0}")]
    Synthesis(String),
}

pub type Result<T> = std::result::Result<T, CoreError>;
