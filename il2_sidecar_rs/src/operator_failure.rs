// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! OperatorFailure — typed failure evidence (frozen spec v1).
//!
//! OperatorFailure is **evidence, not logging**: a typed artifact that
//! records what failed, which scope/sequence/boundary was affected, and
//! whether the action was blocked — without mutating prior verified
//! history and without pretending an interrupted run was clean. Doctor,
//! gates, and bundles project views from the same records; bundles carry
//! `failures.json` plus a `failure_summary` roll-up.
//!
//! # Identity vs occurrence
//!
//! `failure_id` is a deterministic SHA-256 over the canonical facts —
//! never a caller-supplied identifier:
//!
//! ```text
//! failure_id = SHA256(FAILURE_ID_DOMAIN_V1
//!                     || schema_version (ASCII decimal) || 0x00
//!                     || facts_version (ASCII decimal)  || 0x00
//!                     || code (enum string)             || 0x00
//!                     || canonical_facts_bytes)
//! facts_hash = SHA256(FACTS_DOMAIN_V1 || canonical_facts_bytes)
//! ```
//!
//! The `0x00` separators are this build's pinned reading of the spec's
//! `||` concatenation: the spec leaves the scalar encoding open, and
//! bare decimal concatenation is ambiguous (`1`+`23` == `12`+`3`).
//! The separators remove that ambiguity; the golden vectors pin the
//! exact bytes. `facts_version` is in the preimage (changing it changes
//! the id, but not `facts_hash`); occurrence metadata (`occurrence_id`,
//! timestamps, diagnosis) is NEVER in the identity. `failure_id` hashes
//! the canonical facts BYTES directly, not the hex `facts_hash`.
//!
//! # Canonicalization
//!
//! Facts canonicalize under RFC 8785 (JCS), pinned: object keys sorted
//! by UTF-16 code unit, strings escaped per JCS §3.2.2.2 (only `"` ,
//! `\` and U+0000–U+001F escaped; non-ASCII emitted raw as UTF-8),
//! integers base-10, no floats, arrays in order. This is deliberately
//! NOT the spine's `canonical_bytes` (which reproduces Python's
//! `json.dumps` with `ensure_ascii=True` and float rounding): JCS is
//! its own pinned form, and the two differ on non-ASCII strings and
//! on key order for keys outside the BMP. The golden vectors include
//! a key-order case that distinguishes JCS from naive UTF-8 sorting.
//!
//! # Fact discipline
//!
//! Facts are structured key/value only — there is NO free-form `detail`
//! field. Strict types before canonicalization: integers are integers
//! (i64 range), uuid/hashes are lowercase hex strings, `backend` is an
//! enum string, optional null fields are DROPPED (never canonicalized),
//! timestamps stay OUTSIDE facts. Diagnosis text (`probable_cause`,
//! `impact`, `operator_action`) is validated against a pinned
//! forbidden-substring list so no key material or internal dump can
//! leak through it; the canonical facts remain sufficient for an
//! independent investigator to reproduce the finding.
//!
//! # Classification (v1 pin)
//!
//! `class` is a property of `code`, not an independent choice: the
//! constructor rejects a record whose class is not the code's
//! canonical class. `severity` and `diagnosis_confidence` are diagnosis
//! judgments (any enum member parses); `default_severity()` and
//! `default_confidence()` give the canonical defaults. Confidence
//! mapping: deterministic mismatches → PROVEN; environmental/timing →
//! LIKELY; unexplained divergence → UNKNOWN (never a default).
//!
//! `blocks_progression()` is true exactly for the Trust and
//! Verification classes — the fail-closed set. Availability and
//! Recovery failures (timeouts, missing receipts, outbox recovery)
//! are handled by the outbox retry/drain machinery and do not halt
//! the pipeline by themselves. Authorization denials are NOT an
//! OperatorFailure code in frozen v1: a denied request is recorded
//! as a `SCOPE_GATE` leaf in the spine (fail-closed at ingress),
//! and adding an authorization code is a spec-version decision,
//! not something this build invents.
//!
//! # Immutability
//!
//! `facts`, `facts_hash`, and `failure_id` have no setters and no
//! mutation path: the only in-place update is `update_diagnosis`,
//! which may change only `probable_cause`, `diagnosis_confidence`,
//! and `diagnosed_at`. A new observation is a new occurrence (new
//! `occurrence_id`, same `failure_id` when the facts are the same).

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Domain separator for the facts digest (frozen v1).
pub const FACTS_DOMAIN_V1: &str = "il2:operator_failure:facts:v1";
/// Domain separator for the failure identity digest (frozen v1).
pub const FAILURE_ID_DOMAIN_V1: &str = "il2:operator_failure:id:v1";
/// The only schema version this build writes or accepts.
pub const SCHEMA_VERSION: u32 = 1;
/// The only facts version this build writes or accepts.
pub const FACTS_VERSION: u32 = 1;

/// Canonical failure codes (append-only; retired codes are reserved
/// forever). The v1 set covers the failure shapes proven by the
/// D1 / Rekor D3 / D2 / S3 D3 / D4 drills.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum FailureCode {
    KeyContinuityBroken,
    Rekor409HashMismatch,
    WitnessTimeout,
    MissingWitnessReceipt,
    InclusionProofFailure,
    TsaVerificationFailure,
    ReplayDivergence,
    OutboxRecoveryFailed,
    OutboxRecoveryMismatch,
}

impl FailureCode {
    /// The canonical string spelling (the serde form).
    pub fn as_str(&self) -> &'static str {
        match self {
            FailureCode::KeyContinuityBroken => "KeyContinuityBroken",
            FailureCode::Rekor409HashMismatch => "Rekor409HashMismatch",
            FailureCode::WitnessTimeout => "WitnessTimeout",
            FailureCode::MissingWitnessReceipt => "MissingWitnessReceipt",
            FailureCode::InclusionProofFailure => "InclusionProofFailure",
            FailureCode::TsaVerificationFailure => "TsaVerificationFailure",
            FailureCode::ReplayDivergence => "ReplayDivergence",
            FailureCode::OutboxRecoveryFailed => "OutboxRecoveryFailed",
            FailureCode::OutboxRecoveryMismatch => "OutboxRecoveryMismatch",
        }
    }

    /// Parse the canonical spelling; anything else is rejected.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "KeyContinuityBroken" => Ok(FailureCode::KeyContinuityBroken),
            "Rekor409HashMismatch" => Ok(FailureCode::Rekor409HashMismatch),
            "WitnessTimeout" => Ok(FailureCode::WitnessTimeout),
            "MissingWitnessReceipt" => Ok(FailureCode::MissingWitnessReceipt),
            "InclusionProofFailure" => Ok(FailureCode::InclusionProofFailure),
            "TsaVerificationFailure" => Ok(FailureCode::TsaVerificationFailure),
            "ReplayDivergence" => Ok(FailureCode::ReplayDivergence),
            "OutboxRecoveryFailed" => Ok(FailureCode::OutboxRecoveryFailed),
            "OutboxRecoveryMismatch" => Ok(FailureCode::OutboxRecoveryMismatch),
            other => Err(format!("unknown FailureCode {:?}", other)),
        }
    }

    /// All nine codes, in spec order.
    pub fn all() -> [FailureCode; 9] {
        [
            FailureCode::KeyContinuityBroken,
            FailureCode::Rekor409HashMismatch,
            FailureCode::WitnessTimeout,
            FailureCode::MissingWitnessReceipt,
            FailureCode::InclusionProofFailure,
            FailureCode::TsaVerificationFailure,
            FailureCode::ReplayDivergence,
            FailureCode::OutboxRecoveryFailed,
            FailureCode::OutboxRecoveryMismatch,
        ]
    }

    /// The code's canonical class (a property of the code).
    pub fn canonical_class(&self) -> FailureClass {
        match self {
            FailureCode::KeyContinuityBroken => FailureClass::Trust,
            FailureCode::Rekor409HashMismatch => FailureClass::Trust,
            FailureCode::WitnessTimeout => FailureClass::Availability,
            FailureCode::MissingWitnessReceipt => FailureClass::Availability,
            FailureCode::InclusionProofFailure => FailureClass::Verification,
            FailureCode::TsaVerificationFailure => FailureClass::Verification,
            FailureCode::ReplayDivergence => FailureClass::Verification,
            FailureCode::OutboxRecoveryFailed => FailureClass::Recovery,
            FailureCode::OutboxRecoveryMismatch => FailureClass::Recovery,
        }
    }

    /// The canonical default confidence: deterministic mismatches
    /// are PROVEN; environmental/timing failures are LIKELY.
    /// UNKNOWN is never a default — it is a diagnosis judgment
    /// for an unexplained divergence.
    pub fn default_confidence(&self) -> DiagnosisConfidence {
        match self {
            FailureCode::KeyContinuityBroken
            | FailureCode::Rekor409HashMismatch
            | FailureCode::InclusionProofFailure
            | FailureCode::TsaVerificationFailure
            | FailureCode::ReplayDivergence => DiagnosisConfidence::Proven,
            FailureCode::WitnessTimeout
            | FailureCode::MissingWitnessReceipt
            | FailureCode::OutboxRecoveryFailed
            | FailureCode::OutboxRecoveryMismatch => DiagnosisConfidence::Likely,
        }
    }

    /// The canonical default severity.
    pub fn default_severity(&self) -> FailureSeverity {
        match self {
            FailureCode::KeyContinuityBroken => FailureSeverity::Critical,
            FailureCode::Rekor409HashMismatch => FailureSeverity::High,
            FailureCode::WitnessTimeout => FailureSeverity::Medium,
            FailureCode::MissingWitnessReceipt => FailureSeverity::High,
            FailureCode::InclusionProofFailure => FailureSeverity::Critical,
            FailureCode::TsaVerificationFailure => FailureSeverity::High,
            FailureCode::ReplayDivergence => FailureSeverity::Critical,
            FailureCode::OutboxRecoveryFailed => FailureSeverity::High,
            FailureCode::OutboxRecoveryMismatch => FailureSeverity::High,
        }
    }
}

impl std::fmt::Display for FailureCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Failure classes (frozen v1). No v1 code maps to Observability;
/// the class exists so a future appended code (e.g. a heartbeat-gap
/// code) has a home without a schema change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum FailureClass {
    Trust,
    Verification,
    Recovery,
    Availability,
    Observability,
}

impl FailureClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            FailureClass::Trust => "Trust",
            FailureClass::Verification => "Verification",
            FailureClass::Recovery => "Recovery",
            FailureClass::Availability => "Availability",
            FailureClass::Observability => "Observability",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "Trust" => Ok(FailureClass::Trust),
            "Verification" => Ok(FailureClass::Verification),
            "Recovery" => Ok(FailureClass::Recovery),
            "Availability" => Ok(FailureClass::Availability),
            "Observability" => Ok(FailureClass::Observability),
            other => Err(format!("unknown FailureClass {:?}", other)),
        }
    }

    pub fn all() -> [FailureClass; 5] {
        [
            FailureClass::Trust,
            FailureClass::Verification,
            FailureClass::Recovery,
            FailureClass::Availability,
            FailureClass::Observability,
        ]
    }
}

impl std::fmt::Display for FailureClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Severity levels. Serialized lowercase, matching the existing
/// `failures.json` fixtures (`"high"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FailureSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl FailureSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            FailureSeverity::Low => "low",
            FailureSeverity::Medium => "medium",
            FailureSeverity::High => "high",
            FailureSeverity::Critical => "critical",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "low" => Ok(FailureSeverity::Low),
            "medium" => Ok(FailureSeverity::Medium),
            "high" => Ok(FailureSeverity::High),
            "critical" => Ok(FailureSeverity::Critical),
            other => Err(format!("unknown FailureSeverity {:?}", other)),
        }
    }
}

/// The subsystem that observed the failure. Serialized lowercase,
/// matching the existing fixtures (`"witness"`, `"outbox"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FailureSubsystem {
    Witness,
    Outbox,
    Auditor,
    Keystore,
    Tsa,
    Replay,
    Store,
    Http,
    Gateway,
    Checkpoint,
    Fleet,
    Otel,
}

impl FailureSubsystem {
    pub fn as_str(&self) -> &'static str {
        match self {
            FailureSubsystem::Witness => "witness",
            FailureSubsystem::Outbox => "outbox",
            FailureSubsystem::Auditor => "auditor",
            FailureSubsystem::Keystore => "keystore",
            FailureSubsystem::Tsa => "tsa",
            FailureSubsystem::Replay => "replay",
            FailureSubsystem::Store => "store",
            FailureSubsystem::Http => "http",
            FailureSubsystem::Gateway => "gateway",
            FailureSubsystem::Checkpoint => "checkpoint",
            FailureSubsystem::Fleet => "fleet",
            FailureSubsystem::Otel => "otel",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "witness" => Ok(FailureSubsystem::Witness),
            "outbox" => Ok(FailureSubsystem::Outbox),
            "auditor" => Ok(FailureSubsystem::Auditor),
            "keystore" => Ok(FailureSubsystem::Keystore),
            "tsa" => Ok(FailureSubsystem::Tsa),
            "replay" => Ok(FailureSubsystem::Replay),
            "store" => Ok(FailureSubsystem::Store),
            "http" => Ok(FailureSubsystem::Http),
            "gateway" => Ok(FailureSubsystem::Gateway),
            "checkpoint" => Ok(FailureSubsystem::Checkpoint),
            "fleet" => Ok(FailureSubsystem::Fleet),
            "otel" => Ok(FailureSubsystem::Otel),
            other => Err(format!("unknown FailureSubsystem {:?}", other)),
        }
    }
}

/// Diagnosis confidence (frozen v1 spellings).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum DiagnosisConfidence {
    #[serde(rename = "PROVEN")]
    Proven,
    #[serde(rename = "LIKELY")]
    Likely,
    #[serde(rename = "UNKNOWN")]
    Unknown,
}

impl DiagnosisConfidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            DiagnosisConfidence::Proven => "PROVEN",
            DiagnosisConfidence::Likely => "LIKELY",
            DiagnosisConfidence::Unknown => "UNKNOWN",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "PROVEN" => Ok(DiagnosisConfidence::Proven),
            "LIKELY" => Ok(DiagnosisConfidence::Likely),
            "UNKNOWN" => Ok(DiagnosisConfidence::Unknown),
            other => Err(format!("unknown DiagnosisConfidence {:?}", other)),
        }
    }
}

/// Where the determination came from (frozen v1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum DeterminationSource {
    Rule,
    Verification,
    Replay,
    Operator,
}

impl DeterminationSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            DeterminationSource::Rule => "Rule",
            DeterminationSource::Verification => "Verification",
            DeterminationSource::Replay => "Replay",
            DeterminationSource::Operator => "Operator",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "Rule" => Ok(DeterminationSource::Rule),
            "Verification" => Ok(DeterminationSource::Verification),
            "Replay" => Ok(DeterminationSource::Replay),
            "Operator" => Ok(DeterminationSource::Operator),
            other => Err(format!("unknown DeterminationSource {:?}", other)),
        }
    }
}

/// Witness backends, as fact strings. A fact `backend` value must be
/// one of these; anything else is rejected at the fact boundary.
pub const BACKENDS: &[&str] = &["rekor", "s3"];

/// Fact keys whose values are hashes / UUIDs and must therefore be
/// lowercase hex (32–128 chars: 64-hex digests and 80-hex Rekor
/// UUIDs both fit). Any other spelling is rejected at the fact
/// boundary, so a fact can never smuggle an uppercase or truncated
/// digest past canonicalization.
pub const HEX_FACT_KEYS: &[&str] = &[
    "witness_hash",
    "payload_hash",
    "leaf_hash",
    "root_hash",
    "checkpoint_root",
    "expected_hash",
    "actual_hash",
    "expected_witness_hash",
    "actual_witness_hash",
    "expected_receipt_hash",
    "actual_receipt_hash",
    "entry_uuid",
    "log_uuid",
    "rekor_uuid",
    "signing_key_sha256",
    "genesis_key_sha256",
    "incoming_key_sha256",
    "retiring_key_sha256",
    "compromised_key_sha256",
    "node_key_sha256",
    "key_fingerprint",
];

/// Substrings that must never appear (case-insensitively) in
/// operator-facing diagnosis text. The check is deliberately
/// narrow: it catches leaked key material and internal dumps
/// without constraining honest diagnosis wording.
pub const FORBIDDEN_DIAGNOSTIC_SUBSTRINGS: &[&str] = &[
    "begin private key",
    "begin rsa private key",
    "begin ec private key",
    "serde_json",
    "backtrace",
    "-----begin",
];

/// A single structured fact value. There is deliberately NO float
/// and NO null variant: floats are forbidden in facts, and nulls
/// are dropped at the object level before canonicalization.
#[derive(Clone, Debug, PartialEq)]
pub enum FactValue {
    Bool(bool),
    Int(i64),
    Str(String),
    Array(Vec<FactValue>),
    Object(BTreeMap<String, FactValue>),
}

impl FactValue {
    /// Build a fact value from parsed JSON, enforcing the strict
    /// fact types: floats and out-of-range integers are rejected,
    /// nulls are rejected here (the object level drops them),
    /// nested objects recurse with the same rules.
    pub fn from_json(value: &serde_json::Value) -> Result<Self, String> {
        match value {
            serde_json::Value::Null => Err(
                "null is not a fact value (nulls are dropped at the object level)".to_string(),
            ),
            serde_json::Value::Bool(b) => Ok(FactValue::Bool(*b)),
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Ok(FactValue::Int(i))
                } else if let Some(u) = n.as_u64() {
                    i64::try_from(u)
                        .map(FactValue::Int)
                        .map_err(|_| format!("fact integer {} exceeds the i64 range", u))
                } else {
                    Err(format!(
                        "fact number {} is not an integer (floats are forbidden in facts)",
                        n
                    ))
                }
            }
            serde_json::Value::String(s) => Ok(FactValue::Str(s.clone())),
            serde_json::Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(FactValue::from_json(item)?);
                }
                Ok(FactValue::Array(out))
            }
            serde_json::Value::Object(map) => {
                let mut out = BTreeMap::new();
                for (k, v) in map {
                    validate_fact_key(k)?;
                    if v.is_null() {
                        continue; // dropped: optional null fields never canonicalize
                    }
                    validate_fact_value(k, v)?;
                    out.insert(k.clone(), FactValue::from_json(v)?);
                }
                Ok(FactValue::Object(out))
            }
        }
    }

    /// Render back to JSON (for `to_json` on the record).
    pub fn to_json(&self) -> serde_json::Value {
        match self {
            FactValue::Bool(b) => serde_json::Value::Bool(*b),
            FactValue::Int(n) => serde_json::Value::from(*n),
            FactValue::Str(s) => serde_json::Value::String(s.clone()),
            FactValue::Array(items) => serde_json::Value::Array(
                items.iter().map(|i| i.to_json()).collect(),
            ),
            FactValue::Object(map) => serde_json::Value::Object(
                map.iter()
                    .map(|(k, v)| (k.clone(), v.to_json()))
                    .collect(),
            ),
        }
    }
}

fn validate_fact_key(key: &str) -> Result<(), String> {
    if key.is_empty() {
        return Err("fact key must not be empty".to_string());
    }
    Ok(())
}

/// Per-key value rules: hash/uuid keys must be lowercase hex, and
/// a `backend` value must name a known witness backend.
fn validate_fact_value(key: &str, value: &serde_json::Value) -> Result<(), String> {
    if HEX_FACT_KEYS.contains(&key) {
        let s = value.as_str().ok_or_else(|| {
            format!("fact {:?} must be a lowercase hex string", key)
        })?;
        let ok = (32..=128).contains(&s.len())
            && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
        if !ok {
            return Err(format!(
                "fact {:?} must be 32-128 lowercase hex characters, got {:?}",
                key, s
            ));
        }
    }
    if key == "backend" {
        let s = value
            .as_str()
            .ok_or_else(|| "fact \"backend\" must be a string".to_string())?;
        if !BACKENDS.contains(&s) {
            return Err(format!("fact \"backend\" must be one of {:?}, got {:?}", BACKENDS, s));
        }
    }
    Ok(())
}

/// The structured facts of a failure: a validated, null-free
/// key/value map. The inner map is private; canonicalization is
/// the only serialization path, so no caller can smuggle an
/// unvalidated value into the digest.
#[derive(Clone, Debug, PartialEq)]
pub struct Facts(BTreeMap<String, FactValue>);

impl Facts {
    /// Build from parsed JSON: the top level must be an object;
    /// null-valued keys are DROPPED (never canonicalized).
    pub fn from_json(value: &serde_json::Value) -> Result<Self, String> {
        let obj = value
            .as_object()
            .ok_or_else(|| "facts must be a JSON object".to_string())?;
        let mut map = BTreeMap::new();
        for (k, v) in obj {
            validate_fact_key(k)?;
            if v.is_null() {
                continue; // dropped: optional null fields never canonicalize
            }
            validate_fact_value(k, v)?;
            map.insert(k.clone(), FactValue::from_json(v)?);
        }
        Ok(Facts(map))
    }

    /// Build from an already-validated map (used by producers).
    pub fn from_map(map: BTreeMap<String, FactValue>) -> Result<Self, String> {
        for (k, v) in &map {
            validate_fact_key(k)?;
            validate_fact_json_value(k, v)?;
        }
        Ok(Facts(map))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn get(&self, key: &str) -> Option<&FactValue> {
        self.0.get(key)
    }

    /// RFC 8785 canonical bytes of these facts (no trailing
    /// newline — the JCS form is its own pinned spelling).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        jcs_canonical(&FactValue::Object(self.0.clone())).into_bytes()
    }

    pub fn to_json(&self) -> serde_json::Value {
        FactValue::Object(self.0.clone()).to_json()
    }
}

/// Validate a built `FactValue` against its key's rules (the
/// `from_map` path, where values were not parsed from JSON).
fn validate_fact_json_value(key: &str, value: &FactValue) -> Result<(), String> {
    if HEX_FACT_KEYS.contains(&key) {
        let s = match value {
            FactValue::Str(s) => s,
            _ => {
                return Err(format!("fact {:?} must be a lowercase hex string", key));
            }
        };
        let ok = (32..=128).contains(&s.len())
            && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
        if !ok {
            return Err(format!(
                "fact {:?} must be 32-128 lowercase hex characters, got {:?}",
                key, s
            ));
        }
    }
    if key == "backend" {
        match value {
            FactValue::Str(s) if BACKENDS.contains(&s.as_str()) => {}
            _ => {
                return Err(format!(
                    "fact \"backend\" must be one of {:?}",
                    BACKENDS
                ));
            }
        }
    }
    if let FactValue::Object(map) = value {
        for (k, v) in map {
            validate_fact_key(k)?;
            validate_fact_json_value(k, v)?;
        }
    }
    if let FactValue::Array(items) = value {
        for item in items {
            if let FactValue::Object(map) = item {
                for (k, v) in map {
                    validate_fact_key(k)?;
                    validate_fact_json_value(k, v)?;
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------
// RFC 8785 (JCS) canonicalization, pinned.
// ---------------------------------------------------------------------

/// Compare two strings by UTF-16 code unit, per RFC 8785 §3.2.3.
/// (This differs from UTF-8 byte order for keys outside the BMP:
/// U+10000 sorts BEFORE U+FFFF under JCS.)
fn jcs_key_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let au: Vec<u16> = a.encode_utf16().collect();
    let bu: Vec<u16> = b.encode_utf16().collect();
    au.cmp(&bu)
}

/// Escape a string per RFC 8785 §3.2.2.2: `"` and `\` escaped,
/// control characters U+0000–U+001F escaped (`\b` `\t` `\n` `\f`
/// `\r` short, the rest `\u00xx` lowercase hex), everything else
/// — including all non-ASCII — emitted raw as UTF-8.
fn jcs_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{0009}' => out.push_str("\\t"),
            '\u{000A}' => out.push_str("\\n"),
            '\u{000C}' => out.push_str("\\f"),
            '\u{000D}' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// RFC 8785 canonical JSON for a fact value: compact separators,
/// keys sorted by UTF-16 code unit, integers base-10, no floats,
/// arrays in order.
pub fn jcs_canonical(value: &FactValue) -> String {
    match value {
        FactValue::Bool(true) => "true".to_string(),
        FactValue::Bool(false) => "false".to_string(),
        FactValue::Int(n) => n.to_string(),
        FactValue::Str(s) => jcs_escape_str(s),
        FactValue::Array(items) => {
            let parts: Vec<String> = items.iter().map(jcs_canonical).collect();
            format!("[{}]", parts.join(","))
        }
        FactValue::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| jcs_key_cmp(a, b));
            let parts: Vec<String> = keys
                .iter()
                .map(|k| format!("{}:{}", jcs_escape_str(k), jcs_canonical(&map[*k])))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

// ---------------------------------------------------------------------
// Digests (the ONLY way to compute them).
// ---------------------------------------------------------------------

/// Lowercase hex of a 32-byte digest.
pub fn hex32(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// `facts_hash = SHA256(FACTS_DOMAIN_V1 || canonical_facts_bytes)`,
/// computed BEFORE diagnosis.
pub fn operator_failure_facts_hash(facts: &Facts) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(FACTS_DOMAIN_V1.as_bytes());
    h.update(facts.canonical_bytes());
    h.finalize().into()
}

/// `failure_id = SHA256(FAILURE_ID_DOMAIN_V1 || schema_version ||
/// facts_version || code || canonical_facts_bytes)`, with the
/// scalar fields as ASCII decimals separated by 0x00 (see the
/// module docs for why). The canonical facts BYTES are hashed
/// directly, not the hex `facts_hash`.
pub fn operator_failure_id(
    schema_version: u32,
    facts_version: u32,
    code: FailureCode,
    canonical_facts: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(FAILURE_ID_DOMAIN_V1.as_bytes());
    h.update(schema_version.to_string().as_bytes());
    h.update([0u8]);
    h.update(facts_version.to_string().as_bytes());
    h.update([0u8]);
    h.update(code.as_str().as_bytes());
    h.update([0u8]);
    h.update(canonical_facts);
    h.finalize().into()
}

// ---------------------------------------------------------------------
// Validation helpers.
// ---------------------------------------------------------------------

/// Strict RFC 3339 UTC with millisecond precision and a `Z`
/// suffix: exactly `YYYY-MM-DDTHH:MM:SS.mmmZ`, valid calendar
/// date (leap years honored), 00–23 : 00–59 : 00–59. Leap
/// seconds (60) are rejected. Fixed width, so lexicographic
/// comparison is chronological comparison.
pub fn validate_rfc3339_millis(ts: &str) -> Result<(), String> {
    let b = ts.as_bytes();
    if b.len() != 24 {
        return Err(format!(
            "timestamp {:?} must be exactly RFC 3339 millis (YYYY-MM-DDTHH:MM:SS.mmmZ)",
            ts
        ));
    }
    for (i, want) in [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':'), (19, b'.'), (23, b'Z')] {
        if b[i] != want {
            return Err(format!("timestamp {:?} is not RFC 3339 millis", ts));
        }
    }
    for (i, ch) in b.iter().enumerate() {
        if [4, 7, 10, 13, 16, 19, 23].contains(&i) {
            continue;
        }
        if !ch.is_ascii_digit() {
            return Err(format!("timestamp {:?} is not RFC 3339 millis", ts));
        }
    }
    let num = |a: usize, z: usize| -> u32 {
        b[a..z].iter().fold(0u32, |acc, c| acc * 10 + (c - b'0') as u32)
    };
    let (year, month, day) = (num(0, 4), num(5, 7), num(8, 10));
    let (hour, min, sec) = (num(11, 13), num(14, 16), num(17, 19));
    if !(1..=12).contains(&month) {
        return Err(format!("timestamp {:?} has an invalid month", ts));
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let dim: [u32; 12] = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if day == 0 || day > dim[(month - 1) as usize] {
        return Err(format!("timestamp {:?} has an invalid day", ts));
    }
    if hour > 23 || min > 59 || sec > 59 {
        return Err(format!("timestamp {:?} has an invalid time", ts));
    }
    Ok(())
}

/// A lowercase canonical UUID: `8-4-4-4-12` lowercase hex.
pub fn validate_uuid(s: &str) -> Result<(), String> {
    let b = s.as_bytes();
    if b.len() != 36 {
        return Err(format!("occurrence_id {:?} is not a UUID", s));
    }
    for (i, ch) in b.iter().enumerate() {
        if [8, 13, 18, 23].contains(&i) {
            if *ch != b'-' {
                return Err(format!("occurrence_id {:?} is not a UUID", s));
            }
        } else if !ch.is_ascii_hexdigit() || ch.is_ascii_uppercase() {
            return Err(format!(
                "occurrence_id {:?} must be lowercase hex",
                s
            ));
        }
    }
    Ok(())
}

/// Diagnosis text must not carry leaked key material or internal
/// dumps. The check is case-insensitive over the pinned list.
pub fn validate_diagnostic_text(field: &str, text: &str) -> Result<(), String> {
    let lower = text.to_ascii_lowercase();
    for forbidden in FORBIDDEN_DIAGNOSTIC_SUBSTRINGS {
        if lower.contains(forbidden) {
            return Err(format!(
                "{} contains forbidden diagnostic content {:?}",
                field, forbidden
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------
// The record.
// ---------------------------------------------------------------------

/// A typed OperatorFailure record (frozen spec v1).
///
/// `facts`, `facts_hash`, and `failure_id` are private with no
/// setters: the only in-place update is `update_diagnosis`, which
/// may change only the diagnosis fields. A new observation is a
/// new occurrence (new `occurrence_id`, same `failure_id` when the
/// facts are the same).
#[derive(Clone, Debug, PartialEq)]
pub struct OperatorFailure {
    schema_version: u32,
    facts_version: u32,
    code: FailureCode,
    class: FailureClass,
    severity: FailureSeverity,
    subsystem: FailureSubsystem,
    facts: Facts,
    facts_hash: [u8; 32],
    failure_id: [u8; 32],
    occurrence_id: String,
    probable_cause: String,
    diagnosis_confidence: DiagnosisConfidence,
    impact: String,
    operator_action: String,
    replayable: bool,
    determination_source: DeterminationSource,
    observed_at: String,
    diagnosed_at: String,
}

impl OperatorFailure {
    /// Build and validate a record, deriving `facts_hash` and
    /// `failure_id` from the canonical facts. Versions are pinned
    /// to v1 by this build; a record claiming another version is
    /// rejected (fail closed on schema drift).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        schema_version: u32,
        facts_version: u32,
        code: FailureCode,
        class: FailureClass,
        severity: FailureSeverity,
        subsystem: FailureSubsystem,
        facts: Facts,
        occurrence_id: String,
        probable_cause: String,
        diagnosis_confidence: DiagnosisConfidence,
        impact: String,
        operator_action: String,
        replayable: bool,
        determination_source: DeterminationSource,
        observed_at: String,
        diagnosed_at: String,
    ) -> Result<Self, String> {
        if schema_version != SCHEMA_VERSION {
            return Err(format!(
                "schema_version must be {}, got {}",
                SCHEMA_VERSION, schema_version
            ));
        }
        if facts_version != FACTS_VERSION {
            return Err(format!(
                "facts_version must be {}, got {}",
                FACTS_VERSION, facts_version
            ));
        }
        if class != code.canonical_class() {
            return Err(format!(
                "class {:?} does not match code {} (canonical class is {:?})",
                class,
                code,
                code.canonical_class()
            ));
        }
        validate_uuid(&occurrence_id)?;
        validate_rfc3339_millis(&observed_at)?;
        validate_rfc3339_millis(&diagnosed_at)?;
        if diagnosed_at < observed_at {
            return Err(
                "diagnosed_at must not precede observed_at".to_string(),
            );
        }
        validate_diagnostic_text("probable_cause", &probable_cause)?;
        validate_diagnostic_text("impact", &impact)?;
        validate_diagnostic_text("operator_action", &operator_action)?;
        let canonical = facts.canonical_bytes();
        let facts_hash = operator_failure_facts_hash(&facts);
        let failure_id =
            operator_failure_id(schema_version, facts_version, code, &canonical);
        Ok(OperatorFailure {
            schema_version,
            facts_version,
            code,
            class,
            severity,
            subsystem,
            facts,
            facts_hash,
            failure_id,
            occurrence_id,
            probable_cause,
            diagnosis_confidence,
            impact,
            operator_action,
            replayable,
            determination_source,
            observed_at,
            diagnosed_at,
        })
    }

    /// The only permitted in-place update: diagnosis fields only.
    /// `facts`, `facts_hash`, and `failure_id` are untouched by
    /// construction (they have no setters and this method does not
    /// touch them). Validates before mutating: a rejected update
    /// leaves the record unchanged.
    pub fn update_diagnosis(
        &mut self,
        probable_cause: String,
        diagnosis_confidence: DiagnosisConfidence,
        diagnosed_at: String,
    ) -> Result<(), String> {
        validate_diagnostic_text("probable_cause", &probable_cause)?;
        validate_rfc3339_millis(&diagnosed_at)?;
        if diagnosed_at < self.observed_at {
            return Err(
                "diagnosed_at must not precede observed_at".to_string(),
            );
        }
        self.probable_cause = probable_cause;
        self.diagnosis_confidence = diagnosis_confidence;
        self.diagnosed_at = diagnosed_at;
        Ok(())
    }

    /// Fail-closed progression rule: Trust and Verification
    /// failures block progression/promotion. Availability and
    /// Recovery failures are handled by the outbox retry/drain
    /// machinery and do not halt the pipeline by themselves.
    pub fn blocks_progression(&self) -> bool {
        matches!(
            self.class,
            FailureClass::Trust | FailureClass::Verification
        )
    }

    // Getters (facts/facts_hash/failure_id are read-only).
    pub fn schema_version(&self) -> u32 {
        self.schema_version
    }
    pub fn facts_version(&self) -> u32 {
        self.facts_version
    }
    pub fn code(&self) -> FailureCode {
        self.code
    }
    pub fn class(&self) -> FailureClass {
        self.class
    }
    pub fn severity(&self) -> FailureSeverity {
        self.severity
    }
    pub fn subsystem(&self) -> FailureSubsystem {
        self.subsystem
    }
    pub fn facts(&self) -> &Facts {
        &self.facts
    }
    pub fn facts_hash(&self) -> [u8; 32] {
        self.facts_hash
    }
    pub fn facts_hash_hex(&self) -> String {
        hex32(&self.facts_hash)
    }
    pub fn failure_id(&self) -> [u8; 32] {
        self.failure_id
    }
    pub fn failure_id_hex(&self) -> String {
        hex32(&self.failure_id)
    }
    pub fn occurrence_id(&self) -> &str {
        &self.occurrence_id
    }
    pub fn probable_cause(&self) -> &str {
        &self.probable_cause
    }
    pub fn diagnosis_confidence(&self) -> DiagnosisConfidence {
        self.diagnosis_confidence
    }
    pub fn impact(&self) -> &str {
        &self.impact
    }
    pub fn operator_action(&self) -> &str {
        &self.operator_action
    }
    pub fn replayable(&self) -> bool {
        self.replayable
    }
    pub fn determination_source(&self) -> DeterminationSource {
        self.determination_source
    }
    pub fn observed_at(&self) -> &str {
        &self.observed_at
    }
    pub fn diagnosed_at(&self) -> &str {
        &self.diagnosed_at
    }

    /// Serialize the record (the `failures.json` shape).
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "schema_version": self.schema_version,
            "facts_version": self.facts_version,
            "code": self.code.as_str(),
            "class": self.class.as_str(),
            "severity": self.severity.as_str(),
            "subsystem": self.subsystem.as_str(),
            "facts": self.facts.to_json(),
            "facts_hash": self.facts_hash_hex(),
            "failure_id": self.failure_id_hex(),
            "occurrence_id": self.occurrence_id,
            "probable_cause": self.probable_cause,
            "diagnosis_confidence": self.diagnosis_confidence.as_str(),
            "impact": self.impact,
            "operator_action": self.operator_action,
            "replayable": self.replayable,
            "determination_source": self.determination_source.as_str(),
            "observed_at": self.observed_at,
            "diagnosed_at": self.diagnosed_at,
        })
    }

    /// Parse and fully validate a record: unknown codes/classes/
    /// severities/subsystems/confidences/sources are rejected, and
    /// the carried `facts_hash` / `failure_id` must recompute
    /// exactly from the carried facts — a tampered record fails
    /// here, never silently.
    pub fn from_json(value: &serde_json::Value) -> Result<Self, String> {
        let get = |key: &str| -> Result<&serde_json::Value, String> {
            value
                .get(key)
                .ok_or_else(|| format!("OperatorFailure is missing {:?}", key))
        };
        let get_str = |key: &str| -> Result<String, String> {
            get(key)?
                .as_str()
                .map(|s| s.to_string())
                .ok_or_else(|| format!("OperatorFailure {:?} must be a string", key))
        };
        let get_u32 = |key: &str| -> Result<u32, String> {
            get(key)?
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| format!("OperatorFailure {:?} must be a non-negative integer", key))
        };
        let schema_version = get_u32("schema_version")?;
        let facts_version = get_u32("facts_version")?;
        let code = FailureCode::parse(&get_str("code")?)?;
        let class = FailureClass::parse(&get_str("class")?)?;
        let severity = FailureSeverity::parse(&get_str("severity")?)?;
        let subsystem = FailureSubsystem::parse(&get_str("subsystem")?)?;
        let facts = Facts::from_json(get("facts")?)?;
        let facts_hash_hex = get_str("facts_hash")?;
        let failure_id_hex = get_str("failure_id")?;
        let occurrence_id = get_str("occurrence_id")?;
        let probable_cause = get_str("probable_cause")?;
        let diagnosis_confidence =
            DiagnosisConfidence::parse(&get_str("diagnosis_confidence")?)?;
        let impact = get_str("impact")?;
        let operator_action = get_str("operator_action")?;
        let replayable = get("replayable")?
            .as_bool()
            .ok_or_else(|| "OperatorFailure \"replayable\" must be a bool".to_string())?;
        let determination_source =
            DeterminationSource::parse(&get_str("determination_source")?)?;
        let observed_at = get_str("observed_at")?;
        let diagnosed_at = get_str("diagnosed_at")?;
        let rec = OperatorFailure::new(
            schema_version,
            facts_version,
            code,
            class,
            severity,
            subsystem,
            facts,
            occurrence_id,
            probable_cause,
            diagnosis_confidence,
            impact,
            operator_action,
            replayable,
            determination_source,
            observed_at,
            diagnosed_at,
        )?;
        if rec.facts_hash_hex() != facts_hash_hex {
            return Err(format!(
                "facts_hash mismatch: carried {} but the facts recompute to {}",
                facts_hash_hex,
                rec.facts_hash_hex()
            ));
        }
        if rec.failure_id_hex() != failure_id_hex {
            return Err(format!(
                "failure_id mismatch: carried {} but the facts recompute to {}",
                failure_id_hex,
                rec.failure_id_hex()
            ));
        }
        Ok(rec)
    }
}

// ---------------------------------------------------------------------
// failure_summary roll-up (projected from the same records).
// ---------------------------------------------------------------------

/// The `failure_summary` roll-up, projected from the same records
/// that `failures.json` carries. `dropped` / `exhausted` are the
/// outbox totals (the JS verifier reconciles them against
/// `outbox_summary`); `failures_sha256` is the SHA-256 of the exact
/// `failures.json` file bytes when a companion document exists,
/// and null when none does (the Rust export holds no records, so
/// it emits null; whoever writes the final `failures.json` sets
/// the pin via the merge step).
#[derive(Clone, Debug, PartialEq)]
pub struct FailureSummary {
    pub total: usize,
    pub by_code: BTreeMap<String, usize>,
    pub by_class: BTreeMap<String, usize>,
    pub by_severity: BTreeMap<String, usize>,
    pub dropped: u64,
    pub exhausted: u64,
    pub failures_sha256: Option<String>,
}

impl FailureSummary {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "total": self.total,
            "dropped": self.dropped,
            "exhausted": self.exhausted,
            "by_code": self.by_code,
            "by_class": self.by_class,
            "by_severity": self.by_severity,
            "failures_sha256": self.failures_sha256,
        })
    }
}

/// Project a summary from records plus the outbox totals.
pub fn summarize_failures(
    records: &[OperatorFailure],
    dropped: u64,
    exhausted: u64,
) -> FailureSummary {
    let mut by_code: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_class: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_severity: BTreeMap<String, usize> = BTreeMap::new();
    for r in records {
        *by_code.entry(r.code.as_str().to_string()).or_insert(0) += 1;
        *by_class.entry(r.class.as_str().to_string()).or_insert(0) += 1;
        *by_severity
            .entry(r.severity.as_str().to_string())
            .or_insert(0) += 1;
    }
    FailureSummary {
        total: records.len(),
        by_code,
        by_class,
        by_severity,
        dropped,
        exhausted,
        failures_sha256: None,
    }
}

/// The `failures.json` document shape: `{schema_version, failures,
/// summary}`. The `summary` here carries no pin (the pin lives in
/// the package's `failure_summary`, computed over the file bytes
/// by whoever writes the file).
pub fn build_failures_doc(
    records: &[OperatorFailure],
    dropped: u64,
    exhausted: u64,
) -> serde_json::Value {
    let summary = summarize_failures(records, dropped, exhausted);
    serde_json::json!({
        "schema_version": SCHEMA_VERSION,
        "failures": records.iter().map(|r| r.to_json()).collect::<Vec<_>>(),
        "summary": summary.to_json(),
    })
}

/// A fresh random occurrence id (UUID v4).
pub fn new_occurrence_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// A deterministic occurrence id for a replay-emitted record:
/// SHA-256 over a fixed namespace plus the failure id, stamped
/// as a UUIDv8 (custom, RFC 9562) — so re-running the same replay
/// over the same package emits the same occurrence id (the
/// finding is the same instance of the same failure type).
/// SHA-256, not UUIDv5/SHA-1: the crate carries no SHA-1, and
/// the Python mirror implements this exact construction.
pub fn deterministic_occurrence_id(failure_id_hex: &str) -> String {
    // The namespace is the fixed v1 namespace UUID bytes.
    let ns: [u8; 16] = [
        0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f,
        0xd4, 0x30, 0xc8,
    ];
    let mut h = Sha256::new();
    h.update(ns);
    h.update(failure_id_hex.as_bytes());
    let digest = h.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // UUIDv8: version nibble 8; variant bits 10xx.
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = |b: &[u8]| -> String { b.iter().map(|x| format!("{:02x}", x)).collect() };
    format!(
        "{}-{}-{}-{}-{}",
        hex(&bytes[0..4]),
        hex(&bytes[4..6]),
        hex(&bytes[6..8]),
        hex(&bytes[8..10]),
        hex(&bytes[10..16]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_facts() -> Facts {
        Facts::from_json(&json!({
            "checkpoint_seq": 19,
            "backend": "s3",
            "attempts": 10,
        }))
        .unwrap()
    }

    fn sample_record() -> OperatorFailure {
        OperatorFailure::new(
            1,
            1,
            FailureCode::WitnessTimeout,
            FailureClass::Availability,
            FailureSeverity::Medium,
            FailureSubsystem::Witness,
            sample_facts(),
            "00000000-0000-4000-8000-000000000001".to_string(),
            "S3 dispatch timed out 10 times".to_string(),
            DiagnosisConfidence::Likely,
            "checkpoint 19 unpublished".to_string(),
            "re-drive the outbox row".to_string(),
            true,
            DeterminationSource::Verification,
            "2026-11-28T12:00:00.000Z".to_string(),
            "2026-11-28T12:00:00.000Z".to_string(),
        )
        .unwrap()
    }

    #[test]
    fn digests_are_deterministic_for_a_fixed_vector() {
        let a = sample_record();
        let b = sample_record();
        assert_eq!(a.facts_hash_hex(), b.facts_hash_hex());
        assert_eq!(a.failure_id_hex(), b.failure_id_hex());
        // Canonical facts bytes for the sample (sorted keys, compact).
        assert_eq!(
            String::from_utf8(a.facts().canonical_bytes()).unwrap(),
            "{\"attempts\":10,\"backend\":\"s3\",\"checkpoint_seq\":19}"
        );
        // The digest functions are the only path: recompute agrees.
        assert_eq!(
            operator_failure_facts_hash(a.facts()),
            a.facts_hash()
        );
        assert_eq!(
            operator_failure_id(1, 1, FailureCode::WitnessTimeout, &a.facts().canonical_bytes()),
            a.failure_id()
        );
    }

    #[test]
    fn facts_version_is_in_the_identity_preimage() {
        let facts = sample_facts();
        let canonical = facts.canonical_bytes();
        let id_v1 = operator_failure_id(1, 1, FailureCode::WitnessTimeout, &canonical);
        let id_v2 = operator_failure_id(1, 2, FailureCode::WitnessTimeout, &canonical);
        assert_ne!(id_v1, id_v2, "changing facts_version must change the id");
        // facts_hash has no version in its preimage: unchanged.
        let fh = operator_failure_facts_hash(&facts);
        assert_eq!(fh, operator_failure_facts_hash(&facts));
        // And the id preimage is unambiguous: "1"+"23" != "12"+"3".
        let a = operator_failure_id(1, 23, FailureCode::WitnessTimeout, &canonical);
        let b = operator_failure_id(12, 3, FailureCode::WitnessTimeout, &canonical);
        assert_ne!(a, b, "separator-free concatenation would collide here");
    }

    #[test]
    fn occurrence_metadata_never_changes_identity() {
        let a = sample_record();
        // A second occurrence of the same failure: new occurrence
        // id, different timestamps and diagnosis — same identity.
        let b = OperatorFailure::new(
            1,
            1,
            FailureCode::WitnessTimeout,
            FailureClass::Availability,
            FailureSeverity::Medium,
            FailureSubsystem::Witness,
            sample_facts(),
            "00000000-0000-4000-8000-000000000002".to_string(),
            "a different operator's read of the same timeout".to_string(),
            DiagnosisConfidence::Likely,
            "checkpoint 19 unpublished".to_string(),
            "re-drive the outbox row".to_string(),
            true,
            DeterminationSource::Operator,
            "2026-11-28T12:05:00.000Z".to_string(),
            "2026-11-28T12:06:00.000Z".to_string(),
        )
        .unwrap();
        assert_eq!(a.failure_id_hex(), b.failure_id_hex());
        assert_eq!(a.facts_hash_hex(), b.facts_hash_hex());
        assert_ne!(a.occurrence_id(), b.occurrence_id());
    }

    #[test]
    fn diagnosis_updates_touch_only_diagnosis_fields() {
        let mut rec = sample_record();
        let before_facts = rec.facts().clone();
        let before_fh = rec.facts_hash_hex();
        let before_id = rec.failure_id_hex();
        rec.update_diagnosis(
            "confirmed: the S3 endpoint was unreachable, not the sidecar".to_string(),
            DiagnosisConfidence::Proven,
            "2026-11-28T12:30:00.000Z".to_string(),
        )
        .unwrap();
        assert_eq!(rec.probable_cause(), "confirmed: the S3 endpoint was unreachable, not the sidecar");
        assert_eq!(rec.diagnosis_confidence(), DiagnosisConfidence::Proven);
        assert_eq!(rec.diagnosed_at(), "2026-11-28T12:30:00.000Z");
        assert_eq!(*rec.facts(), before_facts);
        assert_eq!(rec.facts_hash_hex(), before_fh);
        assert_eq!(rec.failure_id_hex(), before_id);
        // A rejected update leaves the record unchanged.
        let err = rec
            .update_diagnosis(
                "leaked: BEGIN PRIVATE KEY in the trace".to_string(),
                DiagnosisConfidence::Proven,
                "2026-11-28T12:31:00.000Z".to_string(),
            )
            .unwrap_err();
        assert!(err.contains("forbidden"));
        assert_eq!(rec.probable_cause(), "confirmed: the S3 endpoint was unreachable, not the sidecar");
        assert_eq!(rec.diagnosed_at(), "2026-11-28T12:30:00.000Z");
    }

    #[test]
    fn all_codes_classes_and_confidence_defaults() {
        assert_eq!(FailureCode::all().len(), 9);
        assert_eq!(FailureClass::all().len(), 5);
        // Canonical class per code; Trust/Verification block.
        let expected: [(FailureCode, FailureClass, bool); 9] = [
            (FailureCode::KeyContinuityBroken, FailureClass::Trust, true),
            (FailureCode::Rekor409HashMismatch, FailureClass::Trust, true),
            (FailureCode::WitnessTimeout, FailureClass::Availability, false),
            (FailureCode::MissingWitnessReceipt, FailureClass::Availability, false),
            (FailureCode::InclusionProofFailure, FailureClass::Verification, true),
            (FailureCode::TsaVerificationFailure, FailureClass::Verification, true),
            (FailureCode::ReplayDivergence, FailureClass::Verification, true),
            (FailureCode::OutboxRecoveryFailed, FailureClass::Recovery, false),
            (FailureCode::OutboxRecoveryMismatch, FailureClass::Recovery, false),
        ];
        for (code, class, blocks) in expected {
            assert_eq!(code.canonical_class(), class, "{}", code);
            assert_eq!(FailureCode::parse(code.as_str()).unwrap(), code);
            assert_eq!(FailureClass::parse(class.as_str()).unwrap(), class);
            let rec = OperatorFailure::new(
                1,
                1,
                code,
                class,
                code.default_severity(),
                FailureSubsystem::Auditor,
                sample_facts(),
                "00000000-0000-4000-8000-000000000001".to_string(),
                "test record".to_string(),
                code.default_confidence(),
                "test impact".to_string(),
                "test action".to_string(),
                true,
                DeterminationSource::Verification,
                "2026-11-28T12:00:00.000Z".to_string(),
                "2026-11-28T12:00:00.000Z".to_string(),
            )
            .unwrap();
            assert_eq!(rec.blocks_progression(), blocks, "{}", code);
        }
        // Deterministic mismatches are PROVEN; timing is LIKELY.
        assert_eq!(
            FailureCode::KeyContinuityBroken.default_confidence(),
            DiagnosisConfidence::Proven
        );
        assert_eq!(
            FailureCode::Rekor409HashMismatch.default_confidence(),
            DiagnosisConfidence::Proven
        );
        assert_eq!(
            FailureCode::InclusionProofFailure.default_confidence(),
            DiagnosisConfidence::Proven
        );
        assert_eq!(
            FailureCode::TsaVerificationFailure.default_confidence(),
            DiagnosisConfidence::Proven
        );
        assert_eq!(
            FailureCode::ReplayDivergence.default_confidence(),
            DiagnosisConfidence::Proven
        );
        assert_eq!(
            FailureCode::WitnessTimeout.default_confidence(),
            DiagnosisConfidence::Likely
        );
        assert_eq!(
            FailureCode::MissingWitnessReceipt.default_confidence(),
            DiagnosisConfidence::Likely
        );
        assert_eq!(
            FailureCode::OutboxRecoveryFailed.default_confidence(),
            DiagnosisConfidence::Likely
        );
        assert_eq!(
            FailureCode::OutboxRecoveryMismatch.default_confidence(),
            DiagnosisConfidence::Likely
        );
        // Observability has no v1 code (reserved for a future
        // appended code, e.g. a heartbeat-gap code).
        assert_eq!(FailureClass::parse("Observability").unwrap(), FailureClass::Observability);
    }

    #[test]
    fn known_failure_shapes_round_trip() {
        // One record per code, with drill-realistic facts; each
        // serializes and re-parses with identical digests.
        let h = "a".repeat(64);
        let u80 = "b".repeat(80);
        let shapes: [(FailureCode, serde_json::Value); 9] = [
            (
                FailureCode::KeyContinuityBroken,
                json!({"checkpoint_seq": 1, "leaf_count": 3, "signing_key_sha256": h, "genesis_key_sha256": h}),
            ),
            (
                FailureCode::Rekor409HashMismatch,
                json!({"checkpoint_seq": 6, "backend": "rekor", "expected_witness_hash": h, "actual_witness_hash": "c".repeat(64), "rekor_uuid": u80}),
            ),
            (
                FailureCode::WitnessTimeout,
                json!({"checkpoint_seq": 19, "backend": "s3", "attempts": 10, "timeout_ms": 5000}),
            ),
            (
                FailureCode::MissingWitnessReceipt,
                json!({"checkpoint_seq": 22, "backend": "s3", "object_url": "s3://il2-witness-staging-989603044432/il2-witness/sidecar-staging-test-01/checkpoint-22.json"}),
            ),
            (
                FailureCode::InclusionProofFailure,
                json!({"checkpoint_seq": 17, "log_index": 57098457, "tree_size": 123456}),
            ),
            (
                FailureCode::TsaVerificationFailure,
                json!({"checkpoint_seq": 28, "authority_url": "https://timestamp.sigstage.dev/api/v1/timestamp", "token_serial": "00bff569bfa81f17944d41f6838619cd49dc1ce261"}),
            ),
            (
                FailureCode::ReplayDivergence,
                json!({"node_id": "sidecar-staging-test-01", "leaf_count": 51, "failed_check": "key_lifecycle"}),
            ),
            (
                FailureCode::OutboxRecoveryFailed,
                json!({"checkpoint_seq": 20, "backend": "rekor", "attempts": 10}),
            ),
            (
                FailureCode::OutboxRecoveryMismatch,
                json!({"checkpoint_seq": 8, "backend": "rekor", "expected_receipt_hash": h, "actual_receipt_hash": "d".repeat(64)}),
            ),
        ];
        for (code, facts_json) in shapes {
            let facts = Facts::from_json(&facts_json).unwrap();
            let rec = OperatorFailure::new(
                1,
                1,
                code,
                code.canonical_class(),
                code.default_severity(),
                FailureSubsystem::Auditor,
                facts,
                "00000000-0000-4000-8000-000000000001".to_string(),
                "drill shape".to_string(),
                code.default_confidence(),
                "shape impact".to_string(),
                "shape action".to_string(),
                true,
                DeterminationSource::Verification,
                "2026-11-28T12:00:00.000Z".to_string(),
                "2026-11-28T12:00:00.000Z".to_string(),
            )
            .unwrap();
            let back = OperatorFailure::from_json(&rec.to_json()).unwrap();
            assert_eq!(back, rec, "round-trip for {}", code);
        }
    }

    #[test]
    fn gap_and_sequence_span_facts_are_explicit() {
        // A missing heartbeat/sequence span is recorded as
        // structured facts with a sequence range — never as a
        // silent absence.
        let facts = Facts::from_json(&json!({
            "node_id": "sidecar-staging-test-01",
            "failed_check": "heartbeat",
            "start_seq": 161,
            "end_seq": 164,
            "missing_seqs": [161, 162, 163, 164],
        }))
        .unwrap();
        let rec = OperatorFailure::new(
            1,
            1,
            FailureCode::ReplayDivergence,
            FailureClass::Verification,
            FailureSeverity::Critical,
            FailureSubsystem::Replay,
            facts,
            "00000000-0000-4000-8000-000000000003".to_string(),
            "heartbeat gap: no leaves for seqs 161-164".to_string(),
            DiagnosisConfidence::Proven,
            "sequence span 161-164 unverifiable".to_string(),
            "investigate the recording gap".to_string(),
            false,
            DeterminationSource::Replay,
            "2026-11-29T00:00:00.000Z".to_string(),
            "2026-11-29T00:00:00.000Z".to_string(),
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(rec.facts().canonical_bytes()).unwrap(),
            "{\"end_seq\":164,\"failed_check\":\"heartbeat\",\"missing_seqs\":[161,162,163,164],\"node_id\":\"sidecar-staging-test-01\",\"start_seq\":161}"
        );
        assert!(rec.blocks_progression());
    }

    #[test]
    fn validation_rejects_bad_inputs() {
        // Unknown enums.
        assert!(FailureCode::parse("SequenceOrHeartbeatGap").is_err());
        assert!(FailureCode::parse("op-fail-001").is_err());
        assert!(FailureClass::parse("Nope").is_err());
        assert!(DiagnosisConfidence::parse("MAYBE").is_err());
        assert!(FailureSeverity::parse("urgent").is_err());
        assert!(FailureSubsystem::parse("sidecar").is_err());
        assert!(DeterminationSource::parse("Guess").is_err());
        // Floats are forbidden in facts.
        assert!(Facts::from_json(&json!({"entropy": 5.341739})).is_err());
        assert!(Facts::from_json(&json!({"ratio": 1e3})).is_err());
        assert!(Facts::from_json(&json!({"n": 1.0})).is_err());
        // Out-of-range integers.
        assert!(Facts::from_json(&json!({"n": 9223372036854775808u64})).is_err());
        // Nulls are DROPPED, not stored: the canonical bytes
        // never contain the key.
        let f = Facts::from_json(&json!({"a": 1, "b": null, "c": {"d": null, "e": 2}})).unwrap();
        assert_eq!(
            String::from_utf8(f.canonical_bytes()).unwrap(),
            "{\"a\":1,\"c\":{\"e\":2}}"
        );
        // Null array elements are rejected (a null is not a
        // droppable field inside an array).
        assert!(Facts::from_json(&json!({"xs": [1, null]})).is_err());
        // Uppercase / truncated hashes are rejected.
        assert!(Facts::from_json(&json!({"witness_hash": "A".repeat(64)})).is_err());
        assert!(Facts::from_json(&json!({"witness_hash": "abcd"})).is_err());
        assert!(Facts::from_json(&json!({"witness_hash": 42})).is_err());
        // Unknown backend.
        assert!(Facts::from_json(&json!({"backend": "gcs"})).is_err());
        // Empty key.
        assert!(Facts::from_json(&json!({"": 1})).is_err());
        // Facts must be an object.
        assert!(Facts::from_json(&json!([1, 2])).is_err());
        // Bad timestamps / uuids / diagnosis ordering.
        assert!(validate_rfc3339_millis("2026-11-28T12:00:00Z").is_err()); // no millis
        assert!(validate_rfc3339_millis("2026-11-28 12:00:00.000Z").is_err());
        assert!(validate_rfc3339_millis("2026-02-29T12:00:00.000Z").is_err()); // 2026 not a leap year
        assert!(validate_rfc3339_millis("2024-02-29T12:00:00.000Z").is_ok()); // leap year
        assert!(validate_rfc3339_millis("2026-11-28T24:00:00.000Z").is_err());
        assert!(validate_rfc3339_millis("2026-11-28T12:00:60.000Z").is_err()); // no leap seconds
        assert!(validate_uuid("00000000-0000-4000-8000-000000000001").is_ok());
        assert!(validate_uuid("00000000-0000-4000-8000-00000000001").is_err());
        assert!(validate_uuid("00000000-0000-4000-8000-00000000000G").is_err());
        assert!(validate_uuid("00000000-0000-4000-8000-00000000000A").is_err()); // uppercase
        // Forbidden diagnostic content.
        assert!(validate_diagnostic_text("probable_cause", "key: BEGIN PRIVATE KEY").is_err());
        assert!(validate_diagnostic_text("impact", "see serde_json dump").is_err());
        assert!(validate_diagnostic_text("operator_action", "read the backtrace").is_err());
        // Class must match the code.
        let err = OperatorFailure::new(
            1,
            1,
            FailureCode::WitnessTimeout,
            FailureClass::Trust,
            FailureSeverity::Medium,
            FailureSubsystem::Witness,
            sample_facts(),
            "00000000-0000-4000-8000-000000000001".to_string(),
            "x".to_string(),
            DiagnosisConfidence::Likely,
            "x".to_string(),
            "x".to_string(),
            true,
            DeterminationSource::Verification,
            "2026-11-28T12:00:00.000Z".to_string(),
            "2026-11-28T12:00:00.000Z".to_string(),
        )
        .unwrap_err();
        assert!(err.contains("does not match"));
        // Versions are pinned to v1.
        let mut rec_json = sample_record().to_json();
        rec_json["facts_version"] = json!(2);
        assert!(OperatorFailure::from_json(&rec_json).is_err());
        rec_json = sample_record().to_json();
        rec_json["schema_version"] = json!(2);
        assert!(OperatorFailure::from_json(&rec_json).is_err());
        // diagnosed_at before observed_at.
        rec_json = sample_record().to_json();
        rec_json["diagnosed_at"] = json!("2026-11-28T11:00:00.000Z");
        assert!(OperatorFailure::from_json(&rec_json).is_err());
        // A tampered record fails re-parse (digests recompute).
        rec_json = sample_record().to_json();
        rec_json["facts"]["attempts"] = json!(9);
        assert!(OperatorFailure::from_json(&rec_json).is_err());
        rec_json = sample_record().to_json();
        rec_json["failure_id"] = json!("0".repeat(64));
        assert!(OperatorFailure::from_json(&rec_json).is_err());
        rec_json = sample_record().to_json();
        rec_json["facts_hash"] = json!("0".repeat(64));
        assert!(OperatorFailure::from_json(&rec_json).is_err());
        // Missing fields.
        rec_json = sample_record().to_json();
        rec_json.as_object_mut().unwrap().remove("code");
        assert!(OperatorFailure::from_json(&rec_json).is_err());
    }

    #[test]
    fn jcs_edge_cases() {
        // Key order is by UTF-16 code unit: U+10000 sorts BEFORE
        // U+FFFF (UTF-8 byte order would put U+FFFF first).
        let v = FactValue::Object(BTreeMap::from([
            ("\u{FFFF}".to_string(), FactValue::Int(1)),
            ("\u{10000}".to_string(), FactValue::Int(2)),
        ]));
        assert_eq!(jcs_canonical(&v), "{\"𐀀\":2,\"￿\":1}");
        // String escaping: only " \ and controls; non-ASCII raw.
        let v = FactValue::Object(BTreeMap::from([(
            "s".to_string(),
            FactValue::Str("a\"b\\c\nd\te\rf\u{0001}g\u{0008}h\u{000C}i\u{00e9}j".to_string()),
        )]));
        assert_eq!(
            jcs_canonical(&v),
            "{\"s\":\"a\\\"b\\\\c\\nd\\te\\rf\\u0001g\\bh\\fiéj\"}"
        );
        // Nested objects sort at every level; arrays keep order.
        let v = FactValue::Object(BTreeMap::from([
            (
                "z".to_string(),
                FactValue::Object(BTreeMap::from([
                    ("b".to_string(), FactValue::Int(2)),
                    ("a".to_string(), FactValue::Int(1)),
                ])),
            ),
            (
                "a".to_string(),
                FactValue::Array(vec![
                    FactValue::Int(3),
                    FactValue::Int(2),
                    FactValue::Int(1),
                ]),
            ),
        ]));
        assert_eq!(jcs_canonical(&v), "{\"a\":[3,2,1],\"z\":{\"a\":1,\"b\":2}}");
        // Integer edges print base-10.
        let v = FactValue::Object(BTreeMap::from([
            ("max".to_string(), FactValue::Int(i64::MAX)),
            ("min".to_string(), FactValue::Int(i64::MIN)),
            ("neg".to_string(), FactValue::Int(-1)),
            ("zero".to_string(), FactValue::Int(0)),
        ]));
        assert_eq!(
            jcs_canonical(&v),
            "{\"max\":9223372036854775807,\"min\":-9223372036854775808,\"neg\":-1,\"zero\":0}"
        );
        // Booleans.
        let v = FactValue::Object(BTreeMap::from([
            ("t".to_string(), FactValue::Bool(true)),
            ("f".to_string(), FactValue::Bool(false)),
        ]));
        assert_eq!(jcs_canonical(&v), "{\"f\":false,\"t\":true}");
    }

    #[test]
    fn failure_summary_projection() {
        let recs = vec![sample_record(), sample_record()];
        let s = summarize_failures(&recs, 2, 1);
        assert_eq!(s.total, 2);
        assert_eq!(s.by_code.get("WitnessTimeout"), Some(&2));
        assert_eq!(s.by_class.get("Availability"), Some(&2));
        assert_eq!(s.by_severity.get("medium"), Some(&2));
        assert_eq!(s.dropped, 2);
        assert_eq!(s.exhausted, 1);
        assert_eq!(s.failures_sha256, None);
        let j = s.to_json();
        assert_eq!(j["total"], 2);
        assert_eq!(j["by_code"]["WitnessTimeout"], 2);
        assert!(j["failures_sha256"].is_null());
        // The failures.json doc shape.
        let doc = build_failures_doc(&recs, 2, 1);
        assert_eq!(doc["schema_version"], 1);
        assert_eq!(doc["failures"].as_array().unwrap().len(), 2);
        assert_eq!(doc["summary"]["total"], 2);
        // Empty projection.
        let e = summarize_failures(&[], 0, 0);
        assert_eq!(e.total, 0);
        assert!(e.by_code.is_empty());
    }

    #[test]
    fn deterministic_occurrence_id_is_stable() {
        let a = deterministic_occurrence_id("ab".repeat(32).as_str());
        let b = deterministic_occurrence_id("ab".repeat(32).as_str());
        assert_eq!(a, b);
        validate_uuid(&a).unwrap();
        let c = deterministic_occurrence_id("cd".repeat(32).as_str());
        assert_ne!(a, c);
        let fresh = new_occurrence_id();
        validate_uuid(&fresh).unwrap();
        assert_ne!(fresh, a);
    }

    #[test]
    fn golden_vectors_agree() {
        // The shared fixture file is the authority both tracks
        // verify against; this test fails if the Rust digests
        // diverge from it by even one byte.
        let path = format!(
            "{}/../operator_failure/golden_vectors.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("cannot read golden vectors at {}: {}", path, e));
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["schema"], "il2.operator_failure.golden_vectors.v1");
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(!vectors.is_empty(), "golden vectors must not be empty");
        let mut codes_seen: Vec<String> = Vec::new();
        for v in vectors {
            let name = v["name"].as_str().unwrap();
            let code = FailureCode::parse(v["code"].as_str().unwrap()).unwrap();
            codes_seen.push(code.as_str().to_string());
            let facts_version = v
                .get("facts_version")
                .and_then(|n| n.as_u64())
                .unwrap_or(1) as u32;
            let schema_version = v
                .get("schema_version")
                .and_then(|n| n.as_u64())
                .unwrap_or(1) as u32;
            let facts = Facts::from_json(&v["facts"]).unwrap();
            let canonical = facts.canonical_bytes();
            assert_eq!(
                hex32(&operator_failure_facts_hash(&facts)),
                v["facts_hash"].as_str().unwrap(),
                "facts_hash mismatch for vector {}",
                name
            );
            assert_eq!(
                hex32(&operator_failure_id(
                    schema_version,
                    facts_version,
                    code,
                    &canonical
                )),
                v["failure_id"].as_str().unwrap(),
                "failure_id mismatch for vector {}",
                name
            );
            // A full record built from the vector round-trips.
            if facts_version == 1 && schema_version == 1 {
                let rec = OperatorFailure::new(
                    schema_version,
                    facts_version,
                    code,
                    FailureClass::parse(v["class"].as_str().unwrap()).unwrap(),
                    FailureSeverity::parse(v["severity"].as_str().unwrap()).unwrap(),
                    FailureSubsystem::parse(v["subsystem"].as_str().unwrap()).unwrap(),
                    facts,
                    v["occurrence_id"].as_str().unwrap().to_string(),
                    v["probable_cause"].as_str().unwrap().to_string(),
                    DiagnosisConfidence::parse(v["diagnosis_confidence"].as_str().unwrap())
                        .unwrap(),
                    v["impact"].as_str().unwrap().to_string(),
                    v["operator_action"].as_str().unwrap().to_string(),
                    v["replayable"].as_bool().unwrap(),
                    DeterminationSource::parse(v["determination_source"].as_str().unwrap())
                        .unwrap(),
                    v["observed_at"].as_str().unwrap().to_string(),
                    v["diagnosed_at"].as_str().unwrap().to_string(),
                )
                .unwrap_or_else(|e| panic!("vector {} does not build: {}", name, e));
                assert_eq!(rec.failure_id_hex(), v["failure_id"].as_str().unwrap());
                let back = OperatorFailure::from_json(&rec.to_json()).unwrap();
                assert_eq!(back, rec);
            }
        }
        // Every code has at least one vector.
        for code in FailureCode::all() {
            assert!(
                codes_seen.contains(&code.as_str().to_string()),
                "no golden vector for {}",
                code
            );
        }
        // The JCS vectors pin canonicalization independently of
        // the digest functions.
        let jcs = doc["jcs_vectors"].as_array().unwrap();
        assert!(!jcs.is_empty());
        for v in jcs {
            let value = FactValue::from_json(&v["value"]).unwrap();
            assert_eq!(
                jcs_canonical(&value),
                v["expected"].as_str().unwrap(),
                "JCS mismatch for vector {}",
                v["name"].as_str().unwrap()
            );
        }
    }
}
