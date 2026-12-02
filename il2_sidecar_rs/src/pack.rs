// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! SIGNED SCOPE PACKS (option B) -- scope rules as signed,
//! versioned data, verified by the same operator quorum as the
//! jurisdiction packs.
//!
//! A scope pack is a pack in the same sense as the jurisdiction
//! packs (same canonical bytes, same 3-of-5 genesis operator
//! quorum, same registry) but a different kind: it carries
//! deployment client profiles, not article rows. The separation
//! is deliberate: jurisdiction packs are shared across
//! deployments and change when regulations change; scope
//! profiles are deployment-specific and change when clients
//! change. One scope change costs one signing ceremony, not
//! three pack bumps, and a client change never churns a
//! regulatory mapping's version.
//!
//! The loader is fail-closed at every step: a pack whose kind
//! is not "scope", whose listed operator set differs from the
//! registered officers (a pack cannot smuggle in its own
//! quorum), whose rules fail validation, or whose valid
//! signatures do not meet the threshold refuses to load --
//! and the sidecar refuses to start. The pack fingerprint
//! (SHA-256 of the canonical pack bytes minus "signatures",
//! the same construction as the Python `pack_fingerprint`)
//! is folded into `policy_fingerprint` by
//! `Sidecar::new_with_scope`, so every leaf binds to the
//! signed pack.
//!
//! Mirrors `load_scope_pack` in `il2_jurisdiction.py`.

use crate::merkle::{canonical_bytes, cval_from_json};
use crate::scope::{ScopeGate, ScopeGateRules};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde_json::Value;

pub const SCOPE_PACK_ID: &str = "il2-scope-gate";

/// A verified pack envelope: the pack's identity, its
/// temporal fields, and (for kind "scope") the built gate.
/// The fingerprint is SHA-256 of the canonical pack bytes
/// minus "signatures", the same construction as the Python
/// `pack_fingerprint` and as `load_scope_pack` computed
/// before this refactor — so the golden does not move.
#[derive(Debug)]
pub struct VerifiedPack {
    pub fingerprint: String,
    pub kind: String,
    pub pack_id: String,
    pub version: String,
    pub effective_from: Option<String>,
    pub supersedes: Option<String>,
    /// Some for kind "scope" (the built gate); None for kind
    /// "jurisdiction" (the sidecar does not enforce
    /// jurisdiction articles at request time — D5).
    pub gate: Option<ScopeGate>,
}

/// Verify a signed pack envelope from in-memory JSON
/// (roadmap 9 D1): kind, pack id, operator-set EQUALITY
/// with the registered officers (a pack cannot smuggle in
/// its own quorum), schema, and the operator-quorum
/// signatures over canonical bytes minus "signatures"
/// (Item 8 algorithm dispatch). Works for kind "scope"
/// and kind "jurisdiction" alike; the caller decides what
/// an activated pack of each kind means. Errors keep the
/// substrings the existing tests assert ("operator set
/// differs", "quorum not met").
pub fn verify_pack_envelope(
    doc: &Value,
    officers: &[(String, Vec<u8>)],
    threshold: usize,
) -> Result<VerifiedPack, String> {
    if threshold < 1 || threshold > officers.len() {
        return Err(format!(
            "scope pack threshold {} out of range for {} registered officer(s)",
            threshold,
            officers.len()
        ));
    }
    let pack = doc
        .as_object()
        .ok_or_else(|| "pack envelope is not a JSON object".to_string())?;
    let kind = pack
        .get("kind")
        .and_then(|k| k.as_str())
        .ok_or_else(|| "pack envelope has no kind".to_string())?;
    if kind != "scope" && kind != "jurisdiction" {
        return Err(format!("pack kind {:?} is not scope or jurisdiction", kind));
    }
    let pack_id = pack
        .get("pack_id")
        .and_then(|p| p.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "pack envelope has no pack_id".to_string())?
        .to_string();
    if kind == "scope" && pack_id != SCOPE_PACK_ID {
        return Err(format!("scope pack id is not {:?}", SCOPE_PACK_ID));
    }
    // The pack's listed operator set must EQUAL the registered
    // officer set: a pack cannot smuggle in its own quorum.
    // (Mirrors the auditor's operator-set rule for jurisdiction
    // packs, and `load_scope_pack` in il2_jurisdiction.py.)
    let listed: Vec<String> = pack
        .get("operator_pubkeys_b64")
        .and_then(|o| o.as_array())
        .ok_or_else(|| "pack operator_pubkeys_b64 must be a list".to_string())?
        .iter()
        .map(|o| {
            o.as_str()
                .map(|s| s.to_string())
                .ok_or_else(|| "pack operator pubkey is not a string".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut listed_sorted = listed.clone();
    listed_sorted.sort();
    let mut registered: Vec<String> = officers.iter().map(|(_, k)| B64.encode(k)).collect();
    registered.sort();
    if listed_sorted != registered {
        return Err("scope pack operator set differs from the registered officer set".into());
    }
    // Schema: a scope pack must carry a valid gate
    // (default-deny, complete profiles, no duplicates,
    // non-empty allowlists); a jurisdiction pack must at
    // least name its version (the auditor enforces the
    // full jurisdiction schema on replay).
    let gate = if kind == "scope" {
        let rules_value = pack
            .get("scope_gate")
            .ok_or_else(|| "scope pack has no scope_gate field".to_string())?;
        let rules: ScopeGateRules = serde_json::from_value(rules_value.clone())
            .map_err(|e| format!("scope pack rules do not match the schema: {}", e))?;
        Some(ScopeGate::new(rules)?)
    } else {
        None
    };
    let version = pack
        .get("version")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "pack envelope has no version".to_string())?
        .to_string();
    let effective_from = pack
        .get("effective_from")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let supersedes = pack
        .get("supersedes")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    // Canonical bytes of the pack minus "signatures" -- the same
    // bytes the Python canonical_pack_bytes produces (canonical
    // JSON with the trailing newline the Merkle encoder adds).
    let mut body = serde_json::Map::new();
    for (k, v) in pack {
        if k != "signatures" {
            body.insert(k.clone(), v.clone());
        }
    }
    let canon = canonical_bytes(&cval_from_json(&Value::Object(body)));
    let fingerprint = crate::http::sha256_hex(&canon);
    // Count distinct valid signatures from the registered
    // officers. A signature from a non-operator, a duplicate,
    // or a bad signature does not count.
    let sigs = pack
        .get("signatures")
        .and_then(|s| s.as_array())
        .ok_or_else(|| "pack signatures must be a list".to_string())?;
    let mut seen: Vec<String> = Vec::new();
    let mut valid = 0usize;
    for sig in sigs {
        let pub_b64 = match sig.get("operator_pubkey_b64").and_then(|p| p.as_str()) {
            Some(p) => p,
            None => continue,
        };
        let sig_b64 = match sig.get("signature_b64").and_then(|s| s.as_str()) {
            Some(s) => s,
            None => continue,
        };
        if seen.iter().any(|p| p == pub_b64) {
            continue; // duplicates do not count twice
        }
        let Some((_, pub_bytes)) = officers.iter().find(|(_, k)| B64.encode(k) == pub_b64)
        else {
            continue; // non-operator: does not count
        };
        seen.push(pub_b64.to_string());
        // Item 8: dispatch on the entry's algorithm id
        // (missing id defaults to Ed25519). An unknown or
        // unsupported algorithm does not count toward the
        // quorum. The entry's key length must match its
        // algorithm — a 57-byte key under "ed25519" (or the
        // reverse) is not a valid signature from anyone.
        let algorithm_id = sig.get("algorithm_id").and_then(|v| v.as_str());
        let Ok(sig_bytes) = B64.decode(sig_b64) else {
            continue;
        };
        if crate::crypto::verify(algorithm_id, pub_bytes, &canon, &sig_bytes).is_ok() {
            valid += 1;
        }
    }
    if valid < threshold {
        return Err(format!(
            "scope pack quorum not met: {}/{} valid signatures",
            valid, threshold
        ));
    }
    Ok(VerifiedPack {
        fingerprint,
        kind: kind.to_string(),
        pack_id,
        version,
        effective_from,
        supersedes,
        gate,
    })
}

/// Load a signed scope pack from a JSON file and verify it
/// against the registered officers (the deployment's genesis
/// operator set) and the threshold. Returns the gate plus the
/// pack fingerprint. A file-reading wrapper over
/// `verify_pack_envelope` (roadmap 9 D1): the startup path
/// and the gossip/stage path verify the same bytes.
pub fn load_scope_pack(
    path: &str,
    officers: &[(String, Vec<u8>)],
    threshold: usize,
) -> Result<(ScopeGate, String), String> {
    let bytes = std::fs::read(path)
        .map_err(|e| format!("cannot read scope pack {:?}: {}", path, e))?;
    let doc: Value = serde_json::from_slice(&bytes)
        .map_err(|e| format!("scope pack {:?} is not valid JSON: {}", path, e))?;
    let verified = verify_pack_envelope(&doc, officers, threshold)?;
    if verified.kind != "scope" {
        return Err("not a scope pack (kind is not \"scope\")".into());
    }
    let gate = verified
        .gate
        .ok_or_else(|| "scope pack verified without a gate".to_string())?;
    Ok((gate, verified.fingerprint))
}

/// Days since the Unix epoch for a civil date (Howard
/// Hinnant's days_from_civil; no chrono in this crate).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Civil date for days since the Unix epoch (the inverse
/// of days_from_civil).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Parse a pack `effective_from` value to Unix seconds:
/// "YYYY-MM-DD" (midnight UTC, the form the pack builders
/// write) or full RFC 3339 "YYYY-MM-DDTHH:MM:SSZ". None
/// when the value does not parse — the caller treats an
/// unparseable effective date as a schema failure, never
/// as "effective now".
pub fn effective_from_unix(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let y: i64 = s.get(0..4)?.parse().ok()?;
    let m: u32 = s.get(5..7)?.parse().ok()?;
    let d: u32 = s.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let mut secs = days_from_civil(y, m, d) * 86_400;
    if b.len() > 10 {
        // "T"HH:MM:SS with an optional "Z" (offsets are not
        // accepted: pack dates are UTC by construction).
        if b[10] != b'T' || b.len() < 19 || b[13] != b':' || b[16] != b':' {
            return None;
        }
        let hh: i64 = s.get(11..13)?.parse().ok()?;
        let mm: i64 = s.get(14..16)?.parse().ok()?;
        let ss: i64 = s.get(17..19)?.parse().ok()?;
        if hh > 23 || mm > 59 || ss > 60 {
            return None;
        }
        secs += hh * 3600 + mm * 60 + ss;
    }
    Some(secs)
}

/// The current time as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`),
/// for PACK_* spine leaves. Node-asserted local time, NOT
/// TSA time — same standing caveat as the other system
/// leaves. Std-only on purpose: no chrono in this crate.
pub fn rfc3339_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

/// The PACK_STAGED spine leaf (roadmap 9 D1): staging is
/// recorded, never silent. `policy_fingerprint` is the
/// folded fingerprint in force at this seq (the auditor's
/// `_policy_at` check reads it); `output_hash` carries the
/// staged pack's fingerprint, like SCOPE_PACK_ACTIVATED.
pub fn pack_staged_leaf(
    node_id: &str,
    policy_fingerprint: &str,
    pack_id: &str,
    version: &str,
    kind: &str,
    fingerprint: &str,
    effective_from: Option<&str>,
    supersedes: Option<&str>,
    staged_by: &str,
) -> Value {
    serde_json::json!({
        "session_id": "system", "node_id": node_id,
        "event": "PACK_STAGED", "decision": "PACK_STAGED",
        "policy_fingerprint": policy_fingerprint,
        "measurement_space": "proxy",
        "timestamp": rfc3339_now(),
        "input_hash": "", "output_hash": fingerprint,
        "pack_id": pack_id, "pack_version": version,
        "pack_kind": kind, "pack_fingerprint": fingerprint,
        "effective_from": effective_from,
        "supersedes": supersedes,
        "staged_by": staged_by,
    })
}

/// The PACK_ACTIVATED spine leaf (roadmap 9 D2): the
/// activation boundary. `policy_fingerprint` is the NEW
/// folded fingerprint (the swap happens before the leaf
/// appends, so the leaf itself is governed by the new
/// pack); `input_hash` names the pack it supersedes (or
/// "" when none was active). The leaf's seq IS its
/// activation seq — the auditor reads the boundary from
/// the leaf position, so no at_seq field is carried.
pub fn pack_activated_leaf(
    node_id: &str,
    policy_fingerprint: &str,
    pack_id: &str,
    version: &str,
    kind: &str,
    fingerprint: &str,
    supersedes: Option<&str>,
    effective_from: Option<&str>,
    previous_fingerprint: &str,
) -> Value {
    serde_json::json!({
        "session_id": "system", "node_id": node_id,
        "event": "PACK_ACTIVATED", "decision": "PACK_ACTIVATED",
        "policy_fingerprint": policy_fingerprint,
        "measurement_space": "proxy",
        "timestamp": rfc3339_now(),
        "input_hash": previous_fingerprint, "output_hash": fingerprint,
        "pack_id": pack_id, "pack_version": version,
        "pack_kind": kind, "pack_fingerprint": fingerprint,
        "effective_from": effective_from,
        "supersedes": supersedes,
    })
}

/// The PACK_ACTIVATION_FAILED spine leaf (roadmap 9 D2):
/// a failed activation leaves the old pack active and
/// writes this leaf — never a half-swapped gate, never
/// fail-open. `policy_fingerprint` is the still-active
/// (old) folded fingerprint.
pub fn pack_activation_failed_leaf(
    node_id: &str,
    policy_fingerprint: &str,
    pack_id: &str,
    version: &str,
    kind: &str,
    fingerprint: &str,
    reason: &str,
) -> Value {
    serde_json::json!({
        "session_id": "system", "node_id": node_id,
        "event": "PACK_ACTIVATION_FAILED",
        "decision": "PACK_ACTIVATION_FAILED",
        "policy_fingerprint": policy_fingerprint,
        "measurement_space": "proxy",
        "timestamp": rfc3339_now(),
        "input_hash": "", "output_hash": fingerprint,
        "pack_id": pack_id, "pack_version": version,
        "pack_kind": kind, "pack_fingerprint": fingerprint,
        "reason": reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::canonical_bytes as _canon;
    use ed25519_dalek::{Signer, SigningKey};

    const NOTE: &str = "Scope profiles are deployment-specific client bindings. The rules are signed by the same operator quorum as the jurisdiction packs; the sidecar refuses to start on a pack whose quorum does not verify. A scope change is a new pack version, never an unsigned file edit.";

    fn fixed_rules() -> Value {
        serde_json::json!({
            "version": 1, "default_action": "DENY",
            "profiles": [{
                "profile_id": "x", "client_fp": ["sha256:abc"],
                "scope_class": "NON_CRITICAL",
                "allowed_endpoints": ["/v1/chat/completions"],
                "allowed_models": ["m1"], "require_declared_use": true,
                "allowed_uses": ["u1"], "forbidden_uses": ["u2"],
                "on_model_mismatch": "DENY", "oversight_role": "process_sme",
            }],
        })
    }

    fn fixed_operators() -> (Vec<[u8; 32]>, Vec<(String, Vec<u8>)>) {
        let seeds: Vec<[u8; 32]> = vec![[0xA1; 32], [0xA2; 32], [0xA3; 32], [0xA4; 32], [0xA5; 32]];
        let officers: Vec<(String, Vec<u8>)> = seeds
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let sk = SigningKey::from_bytes(s);
                (format!("OP{}", i + 1), sk.verifying_key().to_bytes().to_vec())
            })
            .collect();
        (seeds, officers)
    }

    fn fixed_pack(seeds: &[[u8; 32]], signers: &[usize]) -> Value {
        fixed_pack_variant(seeds, signers, "scope", SCOPE_PACK_ID, true)
    }

    /// A pack of another kind / id, signed over exactly the
    /// doc it carries (a kind or gate changed after signing
    /// invalidates the quorum — that is the point).
    fn fixed_pack_variant(
        seeds: &[[u8; 32]],
        signers: &[usize],
        kind: &str,
        pack_id: &str,
        with_gate: bool,
    ) -> Value {
        let (_, officers) = fixed_operators();
        let pubs: Vec<String> = officers.iter().map(|(_, k)| B64.encode(k)).collect();
        let mut pack = serde_json::json!({
            "pack_id": pack_id,
            "kind": kind,
            "version": "1.0.0",
            "jurisdiction": "deployment",
            "regulation": "IL² scope gate — deployment client profiles",
            "effective_from": "2026-11-09",
            "supersedes": null,
            "note": NOTE,
            "operator_pubkeys_b64": pubs,
            "signatures": [],
        });
        if with_gate {
            pack["scope_gate"] = fixed_rules();
        }
        // Sign the canonical bytes minus "signatures", in order.
        let mut body = pack.as_object().unwrap().clone();
        body.remove("signatures");
        let canon = _canon(&cval_from_json(&Value::Object(body)));
        let mut sigs = Vec::new();
        for &i in signers {
            let sk = SigningKey::from_bytes(&seeds[i]);
            let sig = sk.sign(&canon);
            sigs.push(serde_json::json!({
                "operator_pubkey_b64": pubs[i],
                "signature_b64": B64.encode(sig.to_bytes()),
                // Item 8: the entry names its algorithm.
                "algorithm_id": crate::crypto::ALG_ED25519,
            }));
        }
        pack["signatures"] = Value::Array(sigs);
        pack
    }

    fn write_pack(pack: &Value) -> String {
        let path = format!("/tmp/il2_scope_pack_{}.json", uuid::Uuid::new_v4().simple());
        std::fs::write(&path, pack.to_string()).unwrap();
        path
    }

    #[test]
    fn scope_pack_fingerprint_matches_python() {
        // Fixed-keys pack, identical to the Python golden in
        // test_il2_scope_pack.py section 7: same seeds, same
        // rules, same fields, same signatures (Ed25519 is
        // deterministic), so the fingerprint must match exactly.
        let (seeds, officers) = fixed_operators();
        let pack = fixed_pack(&seeds, &[0, 1, 2]);
        let path = write_pack(&pack);
        let (gate, fp) = load_scope_pack(&path, &officers, 3).unwrap();
        assert_eq!(
            fp,
            "90a681170a185859068a1c90485bb2a4e14387fa350718ced99adf0dcf388ed1"
        );
        assert_eq!(gate.profile_count(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn envelope_verifies_jurisdiction_and_rejects_foreign_set() {
        // A jurisdiction envelope verifies through the same
        // path (no gate built), and a foreign operator set
        // is refused before any signature is counted.
        let (seeds, officers) = fixed_operators();
        let jur = fixed_pack_variant(&seeds, &[0, 1, 2], "jurisdiction", "eu-ai-act", false);
        let v = verify_pack_envelope(&jur, &officers, 3).unwrap();
        assert_eq!(v.kind, "jurisdiction");
        assert_eq!(v.pack_id, "eu-ai-act");
        assert!(v.gate.is_none());
        assert_eq!(v.version, "1.0.0");
        assert_eq!(v.effective_from.as_deref(), Some("2026-11-09"));
        // Foreign operators: refused at staging (never
        // staged, no leaf) — the same rule as the file path.
        let foreign: Vec<(String, Vec<u8>)> = vec![[0xB1; 32], [0xB2; 32], [0xB3; 32]]
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let sk = SigningKey::from_bytes(s);
                (format!("F{}", i + 1), sk.verifying_key().to_bytes().to_vec())
            })
            .collect();
        let err = verify_pack_envelope(&jur, &foreign, 2).unwrap_err();
        assert!(err.contains("operator set differs"), "{}", err);
    }

    #[test]
    fn effective_from_parses_dates_and_rejects_garbage() {
        // 2026-11-09 00:00:00 UTC = 1794182400
        // (2026-01-01 + 312 days).
        assert_eq!(effective_from_unix("2026-11-09"), Some(1_794_182_400));
        assert_eq!(
            effective_from_unix("2026-11-09T12:00:00Z"),
            Some(1_794_182_400 + 43_200)
        );
        assert_eq!(effective_from_unix("not a date"), None);
        assert_eq!(effective_from_unix("2026-13-01"), None);
        assert_eq!(effective_from_unix("2026-11-09T25:00:00Z"), None);
        // Round-trip through the RFC 3339 formatter.
        let now = rfc3339_now();
        assert!(now.len() == 20 && now.ends_with('Z'));
        assert!(effective_from_unix(&now).is_some());
    }

    #[test]
    fn pack_leaf_builders_carry_the_activation_fields() {
        let staged = pack_staged_leaf(
            "sidecar-01", "test-policy+scope:90a681170a185859",
            "il2-scope-gate", "1.1.0", "scope",
            "aa".repeat(32).as_str(), Some("2026-11-22"), Some("1.0.0"), "sidecar-01",
        );
        assert_eq!(staged["event"], "PACK_STAGED");
        assert_eq!(staged["output_hash"], staged["pack_fingerprint"]);
        assert_eq!(staged["effective_from"], "2026-11-22");
        let activated = pack_activated_leaf(
            "sidecar-01", "test-policy+scope:bbccddee",
            "il2-scope-gate", "1.1.0", "scope",
            "bb".repeat(32).as_str(), Some("1.0.0"), Some("2026-11-22"),
            "aa".repeat(32).as_str(),
        );
        assert_eq!(activated["event"], "PACK_ACTIVATED");
        assert_eq!(activated["input_hash"], "aa".repeat(32));
        let failed = pack_activation_failed_leaf(
            "sidecar-01", "test-policy+scope:90a681170a185859",
            "il2-scope-gate", "1.1.0", "scope",
            "cc".repeat(32).as_str(), "quorum not met: 1/3 valid signatures",
        );
        assert_eq!(failed["event"], "PACK_ACTIVATION_FAILED");
        assert!(failed["reason"].as_str().unwrap().contains("quorum"));
    }

    #[test]
    fn scope_pack_tamper_and_quorum_refused() {
        let (seeds, officers) = fixed_operators();
        // Tampered: one allowed_use added after signing.
        let mut bad = fixed_pack(&seeds, &[0, 1, 2]);
        bad["scope_gate"]["profiles"][0]["allowed_uses"]
            .as_array_mut()
            .unwrap()
            .push(Value::String("u2".to_string()));
        let path = write_pack(&bad);
        let err = load_scope_pack(&path, &officers, 3).unwrap_err();
        assert!(err.contains("quorum not met"), "{}", err);
        let _ = std::fs::remove_file(&path);
        // 2-of-5 does not meet a 3-of-5 quorum.
        let pack2 = fixed_pack(&seeds, &[0, 1]);
        let path2 = write_pack(&pack2);
        assert!(load_scope_pack(&path2, &officers, 3).is_err());
        let _ = std::fs::remove_file(&path2);
        // Foreign operators: the pack lists a different set.
        let foreign: Vec<(String, Vec<u8>)> = vec![[0xB1; 32], [0xB2; 32], [0xB3; 32]]
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let sk = SigningKey::from_bytes(s);
                (format!("F{}", i + 1), sk.verifying_key().to_bytes().to_vec())
            })
            .collect();
        let pack3 = fixed_pack(&seeds, &[0, 1, 2]);
        let path3 = write_pack(&pack3);
        let err = load_scope_pack(&path3, &foreign, 2).unwrap_err();
        assert!(err.contains("operator set differs"), "{}", err);
        let _ = std::fs::remove_file(&path3);
        // A jurisdiction pack (wrong kind) is refused.
        let mut jur = fixed_pack(&seeds, &[0, 1, 2]);
        jur["kind"] = Value::String("jurisdiction".to_string());
        let path4 = write_pack(&jur);
        assert!(load_scope_pack(&path4, &officers, 3).is_err());
        let _ = std::fs::remove_file(&path4);
        // Threshold out of range.
        let pack5 = fixed_pack(&seeds, &[0, 1, 2]);
        let path5 = write_pack(&pack5);
        assert!(load_scope_pack(&path5, &officers, 0).is_err());
        assert!(load_scope_pack(&path5, &officers, 6).is_err());
        assert!(load_scope_pack("/tmp/il2_scope_pack_no_such_file.json", &officers, 3).is_err());
        let _ = std::fs::remove_file(&path5);
    }
}
