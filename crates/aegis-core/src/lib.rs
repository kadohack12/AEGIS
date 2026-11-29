//! # AEGIS core
//!
//! Types and parsing shared by every AEGIS component.
//!
//! The crate is deliberately free of network and LLM code: it only describes
//! *what* an engagement authorises ([`RoE`]) and *what* an agent wants to do
//! ([`Action`]). Enforcement lives in `aegis-guard`, so the vocabulary can be
//! audited without reading the executor.

pub mod action;
pub mod error;
pub mod loop_guard;
pub mod mode;
pub mod net;
pub mod roe;
pub mod shell;
pub mod sign;
pub mod tier;

pub use action::{Action, ActionKind, Host, HttpMethod, Intensity, Scheme, Target};
pub use error::{CoreError, TargetError, ValidationError, Violation};
pub use loop_guard::{LoopDetector, LoopVerdict};
pub use mode::{synthesize, EngagementMode, QuickEngagement};
pub use net::{
    classify_address, is_always_blocked, is_private_or_reserved, validate_domain,
    validate_scope_pattern, AddressClass,
};
pub use roe::{
    Authorization, Constraints, Exclusions, HitlMode, Metadata, PortRange, RoE, ScopeSpec,
    ROE_KIND, SUPPORTED_API_VERSION,
};
pub use shell::{analyse_command, CommandClass, ShellCommand, ShellError, ShellTarget};
pub use sign::{KeyError, Signer};
pub use tier::{Approval, Tier};
