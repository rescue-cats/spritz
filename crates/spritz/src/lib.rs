//! Internal implementation modules for the `spritz` binary.
//!
//! # Stability Policy
//!
//! `spritz` is distributed as a standalone CLI/daemon application. Starting with `v1.0.0`,
//! Semantic Versioning guarantees apply to:
//! - CLI subcommands, flags, and exit codes
//! - `spritz.toml` configuration keys and semantics
//! - Machine-readable outputs (`spritz status --json`, `spritz status --prometheus`,
//!   and `spritz run --log-format json`)
//!
//! This Rust library crate is exposed solely for integration testing; its modules,
//! types, and functions are internal and are **not** subject to SemVer compatibility
//! guarantees.

#[doc(hidden)]
pub mod catalog;
#[doc(hidden)]
pub mod config;
#[doc(hidden)]
pub mod daemon;
#[doc(hidden)]
pub mod ip;
#[doc(hidden)]
pub mod logging;
#[doc(hidden)]
pub mod matcher;
#[doc(hidden)]
pub mod nft;
#[doc(hidden)]
pub mod source;
#[doc(hidden)]
pub mod tracker;
