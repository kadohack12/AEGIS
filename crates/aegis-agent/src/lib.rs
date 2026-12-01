//! AEGIS agent engine.
//!
//! This crate owns everything that reasons. It never touches the network
//! directly: every action it proposes is turned into a job for the worker, and
//! the worker can only reach the outside world through `aegis-guard`.
//!
//! The crate is built in layers, each one only trusting the layer below:
//!
//! * [`llm`] — provider-agnostic completion client, configured from the
//!   environment, never from the repository;
//! * `sanitizer` — turns untrusted tool output into typed facts and holds no
//!   tool capability at all (indirect prompt injection defence);
//! * `planner` — the only component allowed to choose an action, and the only
//!   one that sees a [`aegis_core::LoopDetector`];
//! * `event` — the live bridge to the terminal chat and the web UI: events
//!   out, operator commands in, and the state both sides render;
//! * `memory` — the target graph and semantic memory;
//! * `evidence` — the rule that no finding exists without a replayable proof;
//! * [`tools`] — the tool specs the conversational agent may call;
//! * [`sandbox`] — the only client that can ask a worker to run something.
//!
//! Nothing in this crate spawns a process. Jobs are executed by the worker
//! over a restricted runner, never through `docker.sock` and never through
//! `sh -c`: `sandbox` posts an argv vector to a worker that execs it directly.

pub mod event;
pub mod evidence;
pub mod graph;
pub mod hitl;
pub mod llm;
pub mod memory;
pub mod mission;
pub mod planner;
pub mod report;
pub mod sandbox;
pub mod sanitizer;
pub mod tools;
pub mod worker;
