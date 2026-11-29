//! Key material for the audit trail.
//!
//! The primitives live in [`aegis_core::sign`], because the RoE signature and
//! the audit chain must share one implementation: two copies of the same crypto
//! is two places to get it wrong. This module keeps the path
//! `aegis_guard::audit::key` stable for callers.

pub use aegis_core::sign::{
    from_hex, parse_public, random_seed, to_hex, verify_hex, KeyError, Signer,
};
