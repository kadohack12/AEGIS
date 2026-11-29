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
//! * [`server`] exposes the same decisions over HTTP for the orchestrator.

pub mod circuit_breaker;
pub mod policy;
pub mod scope;
pub mod server;

pub use circuit_breaker::{BreakerConfig, BreakerState, CircuitBreaker, Sample};
pub use policy::{classify, Assessment, Decision, PolicyEngine};
pub use scope::{CompiledScope, DenyReason, DomainRule, ScopeError, ScopeSummary, ScopeVerdict};
pub use server::{route, serve, GuardServer, Request, Response};
