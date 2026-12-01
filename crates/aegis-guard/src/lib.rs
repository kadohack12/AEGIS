//! # AEGIS guard
//!
//! Deterministic enforcement. Nothing in this crate asks an LLM for
//! permission: the scope matcher, the tier policy and the circuit breaker are
//! plain code paths that either return `Allow` or refuse.
//!
//! Layering:
//!
//! * [`CompiledScope`] answers "is this asset inside the signed perimeter?".
//! * [`PolicyEngine`] answers "may this *action* run, and does it need a human?".
//! * [`CircuitBreaker`] answers "is the target still healthy enough to continue?".
//! * [`proxy`] is the only path from the sandbox to the network: it applies
//!   the same decisions to every byte that leaves the worker, with DNS pinning.
//! * [`server`] exposes the same decisions over HTTP for the orchestrator.

pub mod audit;
pub mod circuit_breaker;
pub mod policy;
pub mod proxy;
pub mod ratelimit;
pub mod scope;
pub mod server;

pub use aegis_core::shell::{analyse_command, ShellCommand, ShellError};
pub use audit::chain::{Chain, Options, Record, Report, VerifyError};
pub use audit::key::{KeyError, Signer};
pub use audit::{AuditEntry, AuditLog};
pub use circuit_breaker::{BreakerConfig, BreakerState, CircuitBreaker, Sample};
pub use policy::{classify, Assessment, Decision, PolicyEngine};
pub use proxy::{Denial, Proxy, ProxyStatus};
pub use ratelimit::{LimitVerdict, RateLimiter};
pub use scope::{CompiledScope, DenyReason, DomainRule, ScopeError, ScopeSummary, ScopeVerdict};
pub use server::{route, serve, GuardServer, Request, Response};
