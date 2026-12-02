// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! Human overrides: officer registry, signed ALLOW_ONCE payloads,
//! and the disclosure summary. A faithful port of
//! `il2_overrides.py`. The sidecar accepts PRE-SIGNED payloads
//! only -- never a private key. An override excuses exactly one
//! request's retry of one incident; POLICY_BLOCK and
//! SESSION_QUARANTINED can never be exempted. Expiry governs
//! effectiveness only, never validity: a lapsed override stays in
//! the spine as a true record of what was permitted, when.

use crate::merkle::{canonical_bytes, cval_from_json, hex32, leaf_hash};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use std::collections::HashMap;

pub const REASON_MIN: usize = 10;
pub const REASON_MAX: usize = 1000;
pub const OVERRIDABLE_DECISIONS: [&str; 3] = ["TRIP", "DENY", "FLAG"];
pub const NON_EXEMPTABLE_BREACHES: [&str; 9] = [
    "POLICY_BLOCK",
    "SESSION_QUARANTINED",
    // Scope-gate breaches are categorical: widening a scope is a new
    // signed rule set (new policy fingerprint), never a one-shot
    // override. (Mirrors il2_overrides.py.)
    "SCOPE_UNREGISTERED_CLIENT",
    "SCOPE_ENDPOINT_NOT_ALLOWED",
    "SCOPE_MODEL_NOT_ALLOWED",
    "SCOPE_USE_UNDECLARED",
    "SCOPE_FORBIDDEN_USE",
    "SCOPE_USE_NOT_ALLOWED",
    "SCOPE_MODEL_CHANGED",
];

pub fn now_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn is_64_hex(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

#[derive(Clone, Debug)]
pub struct OfficerEntry {
    pub pubkey_b64: String,
    pub revoked: bool,
    pub revoked_at: Option<f64>,
    pub registered_at: f64,
}

/// Officer public keys and revocation state. The registry is a
/// VIEW: registration and revocation are spine events
/// (OFFICER_REGISTERED / OFFICER_REVOKED leaves), and the
/// registry can be rebuilt from them.
#[derive(Default)]
pub struct OfficerRegistry {
    pub registry: HashMap<String, OfficerEntry>,
}

impl OfficerRegistry {
    pub fn new() -> Self {
        OfficerRegistry::default()
    }

    pub fn register_officer(
        &mut self,
        officer_id: &str,
        pubkey_bytes: &[u8],
        at: Option<f64>,
    ) -> Value {
        let entry = OfficerEntry {
            pubkey_b64: B64.encode(pubkey_bytes),
            revoked: false,
            revoked_at: None,
            registered_at: at.unwrap_or_else(now_secs),
        };
        let pubkey_b64 = entry.pubkey_b64.clone();
        self.registry.insert(officer_id.to_string(), entry);
        json!({"event": "OFFICER_REGISTERED", "officer_id": officer_id,
               "pubkey_b64": pubkey_b64})
    }

    pub fn revoke_officer(&mut self, officer_id: &str, at: Option<f64>) -> Result<Value, String> {
        let entry = self
            .registry
            .get_mut(officer_id)
            .ok_or_else(|| format!("unknown officer: {}", officer_id))?;
        let revoked_at = at.unwrap_or_else(now_secs);
        entry.revoked = true;
        entry.revoked_at = Some(revoked_at);
        Ok(json!({"event": "OFFICER_REVOKED", "officer_id": officer_id,
                  "revoked_at": revoked_at}))
    }

    /// Active as of time `at` (default now): registered and either
    /// never revoked, or revoked after `at`.
    pub fn is_active(&self, officer_id: &str, at: Option<f64>) -> bool {
        let entry = match self.registry.get(officer_id) {
            Some(e) => e,
            None => return false,
        };
        if !entry.revoked {
            return true;
        }
        match at {
            None => false,
            Some(t) => entry.revoked_at.map(|r| r > t).unwrap_or(false),
        }
    }

    pub fn get_pubkey(&self, officer_id: &str) -> Option<Vec<u8>> {
        let entry = self.registry.get(officer_id)?;
        B64.decode(&entry.pubkey_b64).ok()
    }

    /// Every registered officer id -> pubkey (base64), including
    /// revoked ones: the auditor needs the full set to verify
    /// historical override leaves (Item 7, audit export). The
    /// revocation state itself rides on the spine's
    /// OFFICER_REVOKED leaves, which the auditor reads
    /// separately; this map is the key set, not the liveness.
    pub fn officers(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = self
            .registry
            .iter()
            .map(|(id, entry)| (id.clone(), entry.pubkey_b64.clone()))
            .collect();
        out.sort();
        out
    }
}

pub struct OverrideManager<'a> {
    pub registry: &'a OfficerRegistry,
}

impl<'a> OverrideManager<'a> {
    pub fn new(registry: &'a OfficerRegistry) -> Self {
        OverrideManager { registry }
    }

    /// Officer-side: build and sign an override. The officer's
    /// private key is used here, on the officer's own device; the
    /// signed payload (never the key) is what travels to the
    /// sidecar.
    #[allow(clippy::too_many_arguments)]
    pub fn create_override_payload(
        &self,
        officer_id: &str,
        officer_priv: &[u8; 32],
        target_leaf_hash: &str,
        input_hash: &str,
        output_hash: &str,
        exempt_breach: &str,
        reason: &str,
        ttl_seconds: i64,
        now: Option<i64>,
    ) -> Result<Value, String> {
        if !self.registry.is_active(officer_id, None) {
            return Err(format!(
                "Officer {} is not registered or has been revoked.",
                officer_id
            ));
        }
        let reason = reason.trim();
        if reason.len() < REASON_MIN {
            return Err(format!("A substantive reason (>= {} chars) is required.", REASON_MIN));
        }
        if reason.len() > REASON_MAX {
            return Err(format!("Reason must be <= {} chars.", REASON_MAX));
        }
        if NON_EXEMPTABLE_BREACHES.contains(&exempt_breach) {
            return Err(format!("{} cannot be exempted by an override.", exempt_breach));
        }
        for (name, value) in [
            ("target_leaf_hash", target_leaf_hash),
            ("input_hash", input_hash),
            ("output_hash", output_hash),
        ] {
            if !is_64_hex(value) {
                return Err(format!("{} must be a 64-hex hash.", name));
            }
        }
        // Timestamps are whole seconds, never floats. A
        // full-precision f64 timestamp can change by ~1 ulp across
        // a JSON serialize/parse round-trip (the float parser is
        // not correctly rounded for values near a tie), and the
        // canonicalizer's round6 then renders a different string
        // -- so the signature fails on verification whenever the
        // value sits near a 6-decimal boundary. Integers
        // round-trip exactly. (Caught by the release gate
        // 2026-11-20: the gibberish override test flaked on
        // "ed25519 signature verification failed".) The Python
        // side (il2_overrides.py) emits integer seconds too.
        let issued_at = now.unwrap_or_else(|| now_secs() as i64);
        let body = json!({
            "type": "HUMAN_OVERRIDE",
            "officer_id": officer_id,
            "target_leaf_hash": target_leaf_hash,
            "input_hash": input_hash,
            "output_hash": output_hash,
            "exempt_breach": exempt_breach,
            "effect": "ALLOW_ONCE",
            "scope": "single-leaf",
            "reason": reason,
            "issued_at": issued_at,
            "expires_at": issued_at + ttl_seconds,
            // Item 8: the body names its signing algorithm;
            // the body is the signed object, so the signature
            // covers the id.
            "algorithm_id": crate::crypto::ALG_ED25519,
        });
        let signing = SigningKey::from_bytes(officer_priv);
        let sig = signing.sign(&canonical_bytes(&cval_from_json(&body)));
        Ok(json!({"body": body, "signature_b64": B64.encode(sig.to_bytes())}))
    }

    /// Signature + officer-known + body shape. Timeless: does not
    /// consider expiry (see `is_effective`) or revocation timing
    /// (see `verify_override_leaf`).
    pub fn verify_signature(&self, payload: &Value) -> (bool, String) {
        let body = match payload.get("body") {
            Some(b) => b,
            None => return (false, "malformed override payload: missing body".into()),
        };
        if body.get("type").and_then(|v| v.as_str()) != Some("HUMAN_OVERRIDE") {
            return (false, "payload type is not HUMAN_OVERRIDE".into());
        }
        let officer_id = body.get("officer_id").and_then(|v| v.as_str()).unwrap_or("");
        let pubkey = match self.registry.get_pubkey(officer_id) {
            Some(p) => p,
            None => return (false, format!("Unknown officer ID: {}", officer_id)),
        };
        // Item 8: the pubkey length is checked by the dispatch
        // below, per the body's algorithm — no Ed25519 shape
        // is assumed here, so a future officer key of another
        // algorithm reaches the verifier instead of being
        // rejected as "not 32 bytes".
        let sig_b64 = match payload.get("signature_b64").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => return (false, "malformed override payload: missing signature".into()),
        };
        let sig_bytes = match B64.decode(sig_b64) {
            Ok(b) => b,
            Err(e) => return (false, format!("malformed override payload: {}", e)),
        };
        // Item 8: dispatch on the body's algorithm id
        // (missing id defaults to Ed25519). An unknown or
        // unsupported algorithm fails with its name.
        let algorithm_id = body.get("algorithm_id").and_then(|v| v.as_str());
        match crate::crypto::verify(
            algorithm_id,
            &pubkey,
            &canonical_bytes(&cval_from_json(body)),
            &sig_bytes,
        ) {
            Ok(()) => (true, "signature valid".into()),
            Err(e) => (false, e),
        }
    }

    /// Full verification of one override against its target.
    /// Expiry is NOT checked here -- an expired override is a
    /// valid historical record; see `is_effective`.
    pub fn verify_override_leaf(
        &self,
        payload: &Value,
        target_leaf: Option<&Value>,
        target_seq: Option<usize>,
        override_seq: Option<usize>,
    ) -> (bool, String) {
        let (ok, msg) = self.verify_signature(payload);
        if !ok {
            return (false, msg);
        }
        let body = match payload.get("body") {
            Some(b) => b,
            None => return (false, "malformed override payload: missing body".into()),
        };
        let reason = body.get("reason").and_then(|v| v.as_str()).unwrap_or("");
        if reason.trim().len() < REASON_MIN {
            return (false, "override reason missing or too short".into());
        }
        if body.get("scope").and_then(|v| v.as_str()) != Some("single-leaf")
            || body.get("effect").and_then(|v| v.as_str()) != Some("ALLOW_ONCE")
        {
            return (false, "override scope/effect is not single-leaf ALLOW_ONCE".into());
        }
        let exempt = body.get("exempt_breach").and_then(|v| v.as_str()).unwrap_or("");
        if NON_EXEMPTABLE_BREACHES.contains(&exempt) {
            return (false, format!("{} cannot be exempted", exempt));
        }
        let officer_id = body.get("officer_id").and_then(|v| v.as_str()).unwrap_or("");
        if let Some(entry) = self.registry.registry.get(officer_id) {
            if entry.revoked {
                if let Some(revoked_at) = entry.revoked_at {
                    let issued_at = body.get("issued_at").and_then(|v| v.as_f64()).unwrap_or(0.0);
                    if issued_at > revoked_at {
                        return (false, "override signed after officer revocation".into());
                    }
                }
            }
        }
        let target_leaf = match target_leaf {
            Some(t) => t,
            None => return (true, "valid (target not supplied; binding unchecked)".into()),
        };
        if target_leaf.get("event").and_then(|v| v.as_str()) != Some("DECISION") {
            return (false, "target leaf is not a DECISION".into());
        }
        let decision = target_leaf.get("decision").and_then(|v| v.as_str()).unwrap_or("");
        if !OVERRIDABLE_DECISIONS.contains(&decision) {
            return (false, format!("target decision {} is not overridable", decision));
        }
        let target_breach = target_leaf.get("breach").and_then(|v| v.as_str());
        if target_breach != Some(exempt) {
            return (
                false,
                format!(
                    "exempt_breach {} does not match target breach {:?}",
                    exempt, target_breach
                ),
            );
        }
        if let (Some(ts), Some(os)) = (target_seq, override_seq) {
            if ts >= os {
                return (false, "target leaf does not precede the override".into());
            }
        }
        (true, "valid override leaf".into())
    }

    /// Whether the override still permits anything. Expiry ends
    /// effectiveness, never validity.
    pub fn is_effective(payload: &Value, now: Option<f64>) -> bool {
        let check = now.unwrap_or_else(now_secs);
        payload
            .get("body")
            .and_then(|b| b.get("expires_at"))
            .and_then(|v| v.as_f64())
            .map(|exp| exp > check)
            .unwrap_or(false)
    }
}

/// Disclosure summary over one spine: every HUMAN_OVERRIDE leaf
/// verified against the registry and its target, with counts the
/// certificate carries. Invalid overrides are listed, never
/// hidden.
pub fn audit_overrides(leaves: &[Value], registry: &OfficerRegistry) -> Value {
    let manager = OverrideManager::new(registry);
    let mut by_hash: HashMap<String, (usize, Value)> = HashMap::new();
    for (seq, leaf) in leaves.iter().enumerate() {
        by_hash.insert(hex32(&leaf_hash(&canonical_bytes(&cval_from_json(leaf)))), (seq, leaf.clone()));
    }
    let mut out = json!({
        "count": 0, "valid": 0, "invalid": [],
        "by_officer": {}, "override_seqs": [], "valid_by_seq": {},
        "expired_historical": 0, "signed_by_later_revoked": [],
    });
    for (seq, leaf) in leaves.iter().enumerate() {
        if leaf.get("event").and_then(|v| v.as_str()) != Some("HUMAN_OVERRIDE") {
            continue;
        }
        out["count"] = json!(out["count"].as_u64().unwrap_or(0) + 1);
        out["override_seqs"].as_array_mut().unwrap().push(json!(seq));
        let payload = match leaf.get("override") {
            Some(p) if p.is_object() => p.clone(),
            _ => {
                out["invalid"].as_array_mut().unwrap().push(json!({"seq": seq, "reason": "override payload missing"}));
                continue;
            }
        };
        let body = payload.get("body").cloned().unwrap_or_else(|| json!({}));
        let officer_id = body.get("officer_id").and_then(|v| v.as_str()).unwrap_or("?").to_string();
        let n = out["by_officer"].get(&officer_id).and_then(|v| v.as_u64()).unwrap_or(0);
        out["by_officer"][&officer_id] = json!(n + 1);
        let target_hash = body.get("target_leaf_hash").and_then(|v| v.as_str()).unwrap_or("");
        let target = by_hash.get(target_hash);
        let (target_seq, target_leaf) = match target {
            Some((ts, tl)) => (Some(*ts), Some(tl.clone())),
            None => {
                out["invalid"].as_array_mut().unwrap().push(json!({"seq": seq, "reason": "target leaf not found in spine"}));
                continue;
            }
        };
        let (ok, msg) = manager.verify_override_leaf(
            &payload,
            target_leaf.as_ref(),
            target_seq,
            Some(seq),
        );
        if !ok {
            out["invalid"].as_array_mut().unwrap().push(json!({"seq": seq, "reason": msg}));
            continue;
        }
        out["valid"] = json!(out["valid"].as_u64().unwrap_or(0) + 1);
        out["valid_by_seq"][seq.to_string()] = payload.clone();
        if !OverrideManager::is_effective(&payload, None) {
            out["expired_historical"] =
                json!(out["expired_historical"].as_u64().unwrap_or(0) + 1);
        }
        if let Some(entry) = registry.registry.get(&officer_id) {
            if entry.revoked {
                out["signed_by_later_revoked"].as_array_mut().unwrap().push(json!(seq));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn test_keypair() -> ([u8; 32], [u8; 32]) {
        // Fixed test key: any 32 bytes is a valid Ed25519 seed.
        let signing = SigningKey::from_bytes(&[0x42; 32]);
        (signing.to_bytes(), signing.verifying_key().to_bytes())
    }

    #[test]
    fn create_verify_and_revoke() {
        let (priv_b, pub_b) = test_keypair();
        let mut reg = OfficerRegistry::new();
        reg.register_officer("OFF_001", &pub_b, Some(1_700_000_000.0));
        let mgr = OverrideManager::new(&reg);
        let payload = mgr
            .create_override_payload(
                "OFF_001",
                &priv_b,
                &"a".repeat(64),
                &"b".repeat(64),
                &"c".repeat(64),
                "HIGH_ENTROPY",
                "false positive on a poetry prompt, reviewed",
                86400,
                Some(1_700_000_100),
            )
            .unwrap();
        assert!(mgr.verify_signature(&payload).0);
        let target = json!({"event": "DECISION", "decision": "TRIP", "breach": "HIGH_ENTROPY"});
        assert!(mgr.verify_override_leaf(&payload, Some(&target), Some(5), Some(9)).0);
        assert!(OverrideManager::is_effective(&payload, Some(1_700_000_200.0)));
        assert!(!OverrideManager::is_effective(&payload, Some(1_700_000_100.0 + 86401.0)));
        // Wrong breach, wrong decision, forged signature all fail.
        let target2 = json!({"event": "DECISION", "decision": "ALLOW", "breach": "HIGH_ENTROPY"});
        assert!(!mgr.verify_override_leaf(&payload, Some(&target2), Some(5), Some(9)).0);
        let mut forged = payload.clone();
        forged["body"]["exempt_breach"] = json!("LOW_ENTROPY");
        assert!(!mgr.verify_signature(&forged).0);
        // Revocation after signing keeps the override valid;
        // revocation before signing invalidates it.
        reg.revoke_officer("OFF_001", Some(1_700_000_500.0)).unwrap();
        let mgr2 = OverrideManager::new(&reg);
        assert!(mgr2.verify_override_leaf(&payload, Some(&target), Some(5), Some(9)).0);
        let late = mgr2
            .create_override_payload(
                "OFF_001",
                &priv_b,
                &"a".repeat(64),
                &"b".repeat(64),
                &"c".repeat(64),
                "HIGH_ENTROPY",
                "signed after revocation, must fail",
                86400,
                Some(1_700_000_600),
            );
        // create refuses a revoked officer outright.
        assert!(late.is_err());
    }

    #[test]
    fn policy_block_cannot_be_exempted() {
        let (priv_b, pub_b) = test_keypair();
        let mut reg = OfficerRegistry::new();
        reg.register_officer("OFF_001", &pub_b, None);
        let mgr = OverrideManager::new(&reg);
        let err = mgr
            .create_override_payload(
                "OFF_001",
                &priv_b,
                &"a".repeat(64),
                &"b".repeat(64),
                &"c".repeat(64),
                "POLICY_BLOCK",
                "trying to exempt a policy block",
                86400,
                None,
            )
            .unwrap_err();
        assert!(err.contains("cannot be exempted"));
    }
    #[test]
    fn override_timestamps_survive_json_round_trip() {
        // Regression: override timestamps were full-precision
        // f64s, and a value near a 6-decimal boundary changed by
        // ~1 ulp across a JSON serialize/parse round-trip, so
        // round6 rendered a different canonical string and the
        // signature failed on verification (the release gate
        // caught it 2026-11-20 as a flaky gibberish-override
        // failure). Timestamps are whole seconds now, which
        // round-trip exactly; this test hammers real clock
        // values through sign -> to_string -> parse -> verify
        // and asserts the canonical bytes are unchanged. (200
        // iterations: with float timestamps, roughly a quarter
        // of real clock values failed, so far fewer would catch
        // a regression; 200 keeps the suite fast.)
        use crate::merkle::{canonical_bytes, cval_from_json};
        let (priv_b, pub_b) = test_keypair();
        let mut reg = OfficerRegistry::new();
        reg.register_officer("OFF_001", &pub_b, Some(1_700_000_000.0));
        let mgr = OverrideManager::new(&reg);
        for _ in 0..200 {
            let payload = mgr
                .create_override_payload(
                    "OFF_001",
                    &priv_b,
                    &"a".repeat(64),
                    &"b".repeat(64),
                    &"c".repeat(64),
                    "HIGH_ENTROPY",
                    "false positive on a poetry prompt, reviewed",
                    86400,
                    None,
                )
                .unwrap();
            assert!(payload["body"]["issued_at"].is_i64(),
                    "issued_at must be integer seconds, got {}",
                    payload["body"]["issued_at"]);
            assert!(payload["body"]["expires_at"].is_i64(),
                    "expires_at must be integer seconds, got {}",
                    payload["body"]["expires_at"]);
            let before = canonical_bytes(&cval_from_json(&payload["body"]));
            let text = payload.to_string();
            let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
            let after = canonical_bytes(&cval_from_json(&parsed["body"]));
            assert_eq!(before, after,
                       "canonical bytes changed across the round-trip for {}",
                       text);
            assert!(mgr.verify_signature(&parsed).0,
                    "verify failed after round-trip for {}", text);
        }
    }

}
