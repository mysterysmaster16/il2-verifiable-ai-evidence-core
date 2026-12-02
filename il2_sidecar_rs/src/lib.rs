// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! IL² production sidecar crate.
//!
//! Macro recursion: the audit export is one large
//! `serde_json::json!` literal; the default limit (128)
//! broke when the export grew past it (roadmap 7 added
//! `attestation_seqs`), so the crate raises it to 256.
#![recursion_limit = "256"]
//!
//! The hardening track, in three layers (see README.md):
//!   1. Build profile -- Cargo.toml [profile.release].
//!   2. Target platform bindings -- build.rs captures the compile
//!      target triple; config.rs cross-checks it at startup.
//!   3. Runtime operational parameters -- config.rs parses the
//!      IL2_* environment (custody, TSA) and enforces the production
//!      interlock: dev stand-ins on a production server target
//!      refuse to start, hard.
//!
//! This crate ships the config layer and the HTTP governance proxy.
//! The contraction kernel is proprietary and is not part of this
//! public core: the kernel module was dead code (nothing in the
//! crate called it) and was dropped from the core at staging time.

pub mod config;
pub mod rate_limit;
pub mod merkle;
pub mod store;
pub mod governor;
pub mod overrides;
pub mod scope;
pub mod pack;
pub mod http;
pub mod http_client;
pub mod keystore;
pub mod pkcs11;
pub mod kms;
pub mod vault;
pub mod tsa;
pub mod checkpoint;
pub mod gossip;
pub mod outbox;
pub mod s3;
pub mod witness;
pub mod genesis;
pub mod crypto;
pub mod otel;
pub mod operator_failure;

/// Standard base64 (padded) encoding, shared by the HTTP
/// layer and the drivers.
pub fn base64_encode(bytes: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    B64.encode(bytes)
}

/// Standard base64 (padded) decoding. Rejects bad padding and
/// non-alphabet characters.
pub fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    B64.decode(s).map_err(|e| e.to_string())
}

#[cfg(test)]
pub static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
