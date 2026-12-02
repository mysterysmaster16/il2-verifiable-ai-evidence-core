// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! SCOPE GATE -- categorical admission control, runs BEFORE the
//! statistical governor (entropy / grace / TRIP).
//!
//! A scope violation is not a degree-of-badness question, so it
//! never touches grace and is never excusable by the one-shot
//! ALLOW_ONCE override: widening a scope means shipping a new
//! signed pack (new `policy_fingerprint`), which is visible in
//! the ledger.
//!
//! Layer order, enforced here and in `http.rs`:
//!   1. scope gate (this module) -- deterministic, default-deny
//!   2. policy matcher (banned phrases) -- deterministic
//!   3. statistical governor (entropy / grace) -- cheap signal
//!   4. independent judge -- borderline cases only (not built)
//!
//! Honest limits:
//! - Client identity (`client_fp`) comes from the `X-IL2-Client`
//!   header in this build. That header is caller-controlled, so
//!   it is a STAND-IN: in production the fingerprint must be set
//!   by an authenticating gateway (mTLS subject or a
//!   sidecar-issued credential verified by signature) in front
//!   of the sidecar, and the sidecar must not be reachable
//!   directly. mTLS termination inside the sidecar is a
//!   follow-up; the std-only server has no TLS.
//! - The response-model check reads the `model` field of EVERY
//!   streamed chunk (non-streaming: the response body's `model`).
//!   The first chunk is checked before any header is sent
//!   (peek); later chunks are checked only if they carry a
//!   model, per vendor protocol -- some vendors report the
//!   model once (Anthropic `message_start`) rather than per
//!   chunk. A change to a non-allowlisted model records a
//!   SCOPE_MODEL_CHANGED leaf (one per transition); a change
//!   between allowlisted models is recorded, not a breach.
//! - `on_model_mismatch: FLAG` releases output that came from
//!   an unapproved model, with a SCOPE_MODEL_CHANGED leaf as
//!   the evidence. That is the pack author's recorded choice,
//!   not a safety judgement by the gate.
//! - Rules come from a signed scope pack (`IL2_SCOPE_PACK_PATH`,
//!   see `crate::pack`): a versioned JSON document carrying the
//!   profiles, signed by the same 3-of-5 genesis operator quorum
//!   as the jurisdiction packs. The pack fingerprint (SHA-256 of
//!   the canonical pack bytes minus "signatures") is folded into
//!   `policy_fingerprint` by `Sidecar::new_with_scope`
//!   (`{policy}+scope:{fingerprint[:16]}`), so every leaf binds
//!   to the signed pack. An unsigned rules file is refused: the
//!   retired `IL2_SCOPE_GATE_PATH` variable is an error, not a
//!   fallback -- an unsigned file path would be a bypass around
//!   the signed pack.
//!
//! Design source: the partner's sketch (`scope_1_ne16.rs`),
//! built as written except for the load-time validation below,
//! which the sketch did not include.

use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum GateAction {
    Deny,
    Flag,
}

#[derive(Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ScopeClass {
    /// The only class the gate admits. A critical use is never
    /// a profile: it is a DENY. Anything the gate lets through
    /// is non-critical by construction.
    NonCritical,
}

impl ScopeClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            ScopeClass::NonCritical => "NON_CRITICAL",
        }
    }
}

#[derive(Deserialize, Clone, Debug)]
pub struct Profile {
    pub profile_id: String,
    pub client_fp: Vec<String>,
    pub scope_class: ScopeClass,
    pub allowed_endpoints: Vec<String>,
    pub allowed_models: Vec<String>,
    pub require_declared_use: bool,
    pub allowed_uses: Vec<String>,
    pub forbidden_uses: Vec<String>, // explicit, and wins over allowed_uses
    pub on_model_mismatch: GateAction,
    pub oversight_role: String,
}

#[derive(Deserialize, Clone, Debug)]
pub struct ScopeGateRules {
    pub version: u32,
    pub default_action: GateAction, // v1: must be DENY; reject the pack otherwise
    pub profiles: Vec<Profile>,
}

/// What the sidecar can actually observe about a request.
pub struct ScopeRequest<'a> {
    /// Identity of the CALLER, from mTLS subject or a sidecar-issued
    /// credential. Not the upstream API key, which is passed through.
    pub client_fp: &'a str,
    pub path: &'a str,
    pub requested_model: Option<&'a str>,
    /// X-IL2-Use header. May only NARROW what the profile allows;
    /// it can never widen it, because the caller controls it.
    pub declared_use: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct ScopeVerdict {
    pub allowed: bool,
    pub profile_id: Option<String>,
    pub scope_class: Option<ScopeClass>,
    pub breach: Option<&'static str>,
}

impl ScopeVerdict {
    fn deny(profile: Option<&Profile>, breach: &'static str) -> Self {
        ScopeVerdict {
            allowed: false,
            profile_id: profile.map(|p| p.profile_id.clone()),
            scope_class: profile.map(|p| p.scope_class),
            breach: Some(breach),
        }
    }

    /// (profile_id, scope_class) for leaf fields, when a profile matched.
    pub fn scope_fields(&self) -> Option<(&str, &str)> {
        match (&self.profile_id, &self.scope_class) {
            (Some(id), Some(class)) => Some((id.as_str(), class.as_str())),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScopeGate {
    rules: ScopeGateRules,
}

impl ScopeGate {
    /// Load-time validation. Fail-closed at startup: a bad pack
    /// refuses to start, never silently admits traffic.
    pub fn new(rules: ScopeGateRules) -> Result<Self, String> {
        if rules.version != 1 {
            return Err(format!(
                "scope_gate.version must be 1, got {}",
                rules.version
            ));
        }
        if rules.default_action != GateAction::Deny {
            return Err("scope_gate.default_action must be DENY".into());
        }
        let mut ids = std::collections::HashSet::new();
        for p in &rules.profiles {
            if p.profile_id.is_empty() {
                return Err("scope_gate profile with empty profile_id".into());
            }
            if !ids.insert(&p.profile_id) {
                return Err(format!(
                    "scope_gate duplicate profile_id {:?}",
                    p.profile_id
                ));
            }
            if p.client_fp.is_empty() || p.client_fp.iter().any(|f| f.is_empty()) {
                return Err(format!(
                    "scope_gate profile {:?} needs at least one non-empty client_fp",
                    p.profile_id
                ));
            }
            if p.allowed_endpoints.is_empty() {
                return Err(format!(
                    "scope_gate profile {:?} needs at least one allowed_endpoint",
                    p.profile_id
                ));
            }
            if p.allowed_models.is_empty() {
                return Err(format!(
                    "scope_gate profile {:?} needs at least one allowed_model",
                    p.profile_id
                ));
            }
            if p.oversight_role.is_empty() {
                return Err(format!(
                    "scope_gate profile {:?} needs a non-empty oversight_role",
                    p.profile_id
                ));
            }
        }
        Ok(ScopeGate { rules })
    }

    /// SHA-256 of the canonical JSON of a parsed rules object
    /// (sorted keys, no whitespace, no trailing newline) -- the
    /// same construction as `ScopeGate.fingerprint` in
    /// `il2_scope.py`, so the same rules hash identically in both
    /// languages and the fingerprint is stable under file
    /// formatting. Used by the cross-track golden test; the
    /// production path loads rules from a signed pack
    /// (`crate::pack`), whose fingerprint is the PACK
    /// fingerprint, not this one.
    pub fn rules_fingerprint(rules: &serde_json::Value) -> String {
        let inner = rules.get("scope_gate").unwrap_or(rules);
        // Canonical bytes end with one "\n" (the Merkle encoder's
        // line terminator); the Python fingerprint hashes the JSON
        // without it.
        let mut canon = crate::merkle::canonical_bytes(&crate::merkle::cval_from_json(inner));
        if canon.last() == Some(&b'\n') {
            canon.pop();
        }
        crate::http::sha256_hex(&canon)
    }

    pub fn profile_count(&self) -> usize {
        self.rules.profiles.len()
    }

    pub fn profile_for_id(&self, profile_id: &str) -> Option<&Profile> {
        self.rules.profiles.iter().find(|p| p.profile_id == profile_id)
    }

    fn profile_for(&self, client_fp: &str) -> Option<&Profile> {
        self.rules
            .profiles
            .iter()
            .find(|p| p.client_fp.iter().any(|f| f == client_fp))
    }

    /// Pre-flight: runs before any upstream call. First failing check
    /// wins. Default-deny: no registered profile, no traffic.
    pub fn gate_request(&self, req: &ScopeRequest) -> ScopeVerdict {
        let Some(p) = self.profile_for(req.client_fp) else {
            return ScopeVerdict::deny(None, "SCOPE_UNREGISTERED_CLIENT");
        };
        if !p.allowed_endpoints.iter().any(|e| e == req.path) {
            return ScopeVerdict::deny(Some(p), "SCOPE_ENDPOINT_NOT_ALLOWED");
        }
        match req.requested_model {
            Some(m) if p.allowed_models.iter().any(|a| a == m) => {}
            _ => return ScopeVerdict::deny(Some(p), "SCOPE_MODEL_NOT_ALLOWED"),
        }
        match req.declared_use {
            None if p.require_declared_use => {
                return ScopeVerdict::deny(Some(p), "SCOPE_USE_UNDECLARED");
            }
            Some(u) => {
                if p.forbidden_uses.iter().any(|f| f == u) {
                    return ScopeVerdict::deny(Some(p), "SCOPE_FORBIDDEN_USE");
                }
                if !p.allowed_uses.iter().any(|a| a == u) {
                    return ScopeVerdict::deny(Some(p), "SCOPE_USE_NOT_ALLOWED");
                }
            }
            None => {}
        }
        ScopeVerdict {
            allowed: true,
            profile_id: Some(p.profile_id.clone()),
            scope_class: Some(p.scope_class),
            breach: None,
        }
    }

    /// Post-flight: the model the upstream ACTUALLY reports (a vendor
    /// can swap versions silently) must still be on the allowlist.
    /// Returns (action, breach) when it is not. An unknown profile
    /// fails closed (DENY): the profile can only come from a verdict
    /// that passed pre-flight, so an unknown one means something is
    /// wrong. (Mirrors `il2_scope.py`.)
    pub fn check_response_model(
        &self,
        profile_id: &str,
        response_model: Option<&str>,
    ) -> Option<(GateAction, &'static str)> {
        let p = match self.profile_for_id(profile_id) {
            Some(p) => p,
            None => return Some((GateAction::Deny, "SCOPE_MODEL_CHANGED")),
        };
        match response_model {
            Some(m) if p.allowed_models.iter().any(|a| a == m) => None,
            _ => Some((p.on_model_mismatch, "SCOPE_MODEL_CHANGED")),
        }
    }
}

/// SHA-256 fingerprint of a client credential. The credential
/// itself is never stored or logged; profiles hold fingerprints.
/// (Mirrors `client_fingerprint` in `il2_scope.py`.)
pub fn client_fingerprint(credential: &str) -> String {
    format!("sha256:{}", crate::http::sha256_hex(credential.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules_json() -> serde_json::Value {
        serde_json::json!({
            "version": 1,
            "default_action": "DENY",
            "profiles": [
                {
                    "profile_id": "pharma-qa-doc-assistant",
                    "client_fp": ["sha256:abc"],
                    "scope_class": "NON_CRITICAL",
                    "allowed_endpoints": ["/v1/chat/completions"],
                    "allowed_models": ["pinned-model-1"],
                    "require_declared_use": true,
                    "allowed_uses": ["sop_drafting", "document_search"],
                    "forbidden_uses": ["batch_release", "process_control"],
                    "on_model_mismatch": "DENY",
                    "oversight_role": "process_sme"
                },
                {
                    "profile_id": "bank-customer-faq",
                    "client_fp": ["sha256:def"],
                    "scope_class": "NON_CRITICAL",
                    "allowed_endpoints": ["/v1/chat/completions"],
                    "allowed_models": ["pinned-model-2"],
                    "require_declared_use": true,
                    "allowed_uses": ["faq_answering"],
                    "forbidden_uses": ["credit_decision"],
                    "on_model_mismatch": "FLAG",
                    "oversight_role": "risk_officer"
                }
            ]
        })
    }

    fn gate() -> ScopeGate {
        let rules: ScopeGateRules = serde_json::from_value(rules_json()).unwrap();
        ScopeGate::new(rules).unwrap()
    }

    fn req<'a>(fp: &'a str, model: Option<&'a str>, use_: Option<&'a str>) -> ScopeRequest<'a> {
        ScopeRequest {
            client_fp: fp,
            path: "/v1/chat/completions",
            requested_model: model,
            declared_use: use_,
        }
    }

    #[test]
    fn happy_path_admits_and_names_profile() {
        let v = gate().gate_request(&req("sha256:abc", Some("pinned-model-1"), Some("sop_drafting")));
        assert!(v.allowed);
        assert_eq!(v.profile_id.as_deref(), Some("pharma-qa-doc-assistant"));
        assert_eq!(v.scope_class, Some(ScopeClass::NonCritical));
        assert_eq!(v.breach, None);
        assert_eq!(v.scope_fields(), Some(("pharma-qa-doc-assistant", "NON_CRITICAL")));
    }

    #[test]
    fn unregistered_client_denied() {
        let v = gate().gate_request(&req("sha256:nobody", Some("pinned-model-1"), Some("sop_drafting")));
        assert!(!v.allowed);
        assert_eq!(v.breach, Some("SCOPE_UNREGISTERED_CLIENT"));
        assert_eq!(v.profile_id, None);
    }

    #[test]
    fn forbidden_use_beats_allowed_use() {
        // batch_release is in NEITHER list here; the decisive case
        // is a use in BOTH lists -- forbidden must win.
        let mut rules: ScopeGateRules = serde_json::from_value(rules_json()).unwrap();
        rules.profiles[0].allowed_uses.push("batch_release".to_string());
        let g = ScopeGate::new(rules).unwrap();
        let v = g.gate_request(&req("sha256:abc", Some("pinned-model-1"), Some("batch_release")));
        assert!(!v.allowed);
        assert_eq!(v.breach, Some("SCOPE_FORBIDDEN_USE"));
    }

    #[test]
    fn model_not_allowed_and_undeclared_use() {
        let g = gate();
        let v = g.gate_request(&req("sha256:abc", Some("some-other-model"), Some("sop_drafting")));
        assert_eq!(v.breach, Some("SCOPE_MODEL_NOT_ALLOWED"));
        let v = g.gate_request(&req("sha256:abc", Some("pinned-model-1"), None));
        assert_eq!(v.breach, Some("SCOPE_USE_UNDECLARED"));
        // No model field at all is a denial, not an open door.
        let v = g.gate_request(&req("sha256:abc", None, Some("sop_drafting")));
        assert_eq!(v.breach, Some("SCOPE_MODEL_NOT_ALLOWED"));
    }

    #[test]
    fn endpoint_not_allowed() {
        let g = gate();
        let v = g.gate_request(&ScopeRequest {
            client_fp: "sha256:abc",
            path: "/v1/completions",
            requested_model: Some("pinned-model-1"),
            declared_use: Some("sop_drafting"),
        });
        assert_eq!(v.breach, Some("SCOPE_ENDPOINT_NOT_ALLOWED"));
    }

    #[test]
    fn response_model_swap_per_profile() {
        let g = gate();
        // Pharma profile: DENY on mismatch.
        assert_eq!(
            g.check_response_model("pharma-qa-doc-assistant", Some("unapproved-9")),
            Some((GateAction::Deny, "SCOPE_MODEL_CHANGED"))
        );
        assert_eq!(g.check_response_model("pharma-qa-doc-assistant", Some("pinned-model-1")), None);
        // Bank profile: FLAG on mismatch.
        assert_eq!(
            g.check_response_model("bank-customer-faq", Some("unapproved-9")),
            Some((GateAction::Flag, "SCOPE_MODEL_CHANGED"))
        );
        // No model reported at all is a mismatch.
        assert_eq!(
            g.check_response_model("pharma-qa-doc-assistant", None),
            Some((GateAction::Deny, "SCOPE_MODEL_CHANGED"))
        );
        // Unknown profile: no profile to act on (the request could
        // never have passed the pre-flight gate) -- fails closed.
        assert_eq!(
            g.check_response_model("no-such-profile", Some("x")),
            Some((GateAction::Deny, "SCOPE_MODEL_CHANGED"))
        );
    }

    #[test]
    fn bad_packs_refused_at_load() {
        // default_action FLAG
        let mut r: ScopeGateRules = serde_json::from_value(rules_json()).unwrap();
        r.default_action = GateAction::Flag;
        assert!(ScopeGate::new(r).is_err());
        // version 2
        let mut r: ScopeGateRules = serde_json::from_value(rules_json()).unwrap();
        r.version = 2;
        assert!(ScopeGate::new(r).is_err());
        // duplicate profile_id
        let mut r: ScopeGateRules = serde_json::from_value(rules_json()).unwrap();
        r.profiles.push(r.profiles[0].clone());
        assert!(ScopeGate::new(r).is_err());
        // empty allowed_models
        let mut r: ScopeGateRules = serde_json::from_value(rules_json()).unwrap();
        r.profiles[0].allowed_models.clear();
        assert!(ScopeGate::new(r).is_err());
        // empty oversight_role
        let mut r: ScopeGateRules = serde_json::from_value(rules_json()).unwrap();
        r.profiles[0].oversight_role.clear();
        assert!(ScopeGate::new(r).is_err());
    }

    #[test]
    fn rules_fingerprint_is_stable_under_file_shape() {
        // Same rules, wrapped vs bare: the fingerprint is over the
        // canonical rules, not the file bytes.
        let wrapped = serde_json::json!({"scope_gate": rules_json()});
        let bare = rules_json();
        assert_eq!(
            ScopeGate::rules_fingerprint(&wrapped),
            ScopeGate::rules_fingerprint(&bare)
        );
        assert_eq!(ScopeGate::rules_fingerprint(&wrapped).len(), 64);
    }

    #[test]
    fn client_fingerprint_is_a_hash_not_the_credential() {
        let fp = client_fingerprint("cred-pharma-001");
        assert!(fp.starts_with("sha256:"));
        assert_eq!(fp.len(), 7 + 64);
        assert_ne!(fp, "cred-pharma-001");
        assert_eq!(fp, client_fingerprint("cred-pharma-001"));
        assert_ne!(fp, client_fingerprint("cred-bank-001"));
    }
}
