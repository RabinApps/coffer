//! Coffer: a credential broker and a non-secret memory store for AI agents.
//!
//! The crate exposes two binaries:
//!
//! - `coffer` — uses secrets without revealing them (see [`server`]);
//! - `coffer-memory` — stores non-secret references and context (see [`memory`]).
//!
//! Both share the same design: agents authenticate with a bearer token whose
//! SHA-256 (broker) or SHA-512/256 (memory) digest is stored in configuration.

pub mod actions;
pub mod audit;
pub mod auth;
pub mod config;
pub mod error;
pub mod memory;
pub mod openbao;
pub mod process;
pub mod redact;
pub mod render;
pub mod server;
pub mod update;
