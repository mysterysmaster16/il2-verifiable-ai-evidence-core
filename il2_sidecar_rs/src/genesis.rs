// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! Genesis manifest validation (Item 7, audit export).
//!
//! The trust root cannot be node-asserted: the operator
//! provisions the same signed genesis manifest the Python
//! fleet uses, as a file (IL2_GENESIS_PATH), and the
//! sidecar validates it at startup. This module owns that
//! check: shape + a threshold of Ed25519 signatures over
//! the genesis canonical bytes — exactly
//! `GenesisManifest.canonical()` in il2_fleet.py
//! (compact sorted-key JSON + trailing `\n`, fixed_point
//! rounded to 6 decimals, operator pubkeys sorted as
//! base64 strings).
//!
//! Rounding note: Python's `round(x, 6)` is banker's
//! rounding; Rust's `f64::round` rounds half away from
//! zero. The two agree on every value a real genesis
//! carries (0, 1, 0.25, 0.888, ...); a genesis whose
//! fixed point needed a half-way rounding would be
//! rejected by one side or the other, which is the safe
//! direction.

use crate::merkle::{canonical_bytes, cval_from_json};
use serde_json::Value;

/// Validate a parsed genesis manifest (the `genesis_to_dict`
/// shape). Returns Ok(()) when the shape is right and
/// distinct listed-operator signatures meet the threshold.
/// Anything else is an Err naming the defect; the caller
/// refuses to start.
pub fn validate_genesis(genesis: &Value) -> Result<(), String> {
    let obj = genesis
        .as_object()
        .ok_or("genesis manifest is not an object")?;
    let fixed = obj
        .get("fixed_point")
        .and_then(|v| v.as_array())
        .ok_or("genesis fixed_point is not an array")?;
    if fixed.len() != 8 {
        return Err(format!(
            "genesis fixed_point has {} entries, expected 8",
            fixed.len()
        ));
    }
    for x in fixed {
        if !x.is_number() {
            return Err("genesis fixed_point entry is not a number".to_string());
        }
    }
    if !obj.get("config").map(|v| v.is_object()).unwrap_or(false) {
        return Err("genesis config is not an object".to_string());
    }
    let policy = obj
        .get("policy_fingerprint")
        .and_then(|v| v.as_str())
        .ok_or("genesis policy_fingerprint is not a string")?;
    if policy.is_empty() {
        return Err("genesis policy_fingerprint is empty".to_string());
    }
    let operators = obj
        .get("operator_pubkeys_b64")
        .and_then(|v| v.as_array())
        .ok_or("genesis operator_pubkeys_b64 is not an array")?;
    if operators.is_empty() {
        return Err("genesis operator_pubkeys_b64 is empty".to_string());
    }
    let mut operator_pubs: Vec<[u8; 32]> = Vec::new();
    let mut operator_b64: Vec<String> = Vec::new();
    for p in operators {
        let s = p
            .as_str()
            .ok_or("genesis operator pubkey is not a string")?;
        let raw = crate::base64_decode(s)
            .map_err(|_| "genesis operator pubkey is not base64".to_string())?;
        if raw.len() != 32 {
            return Err("genesis operator pubkey is not 32 bytes".to_string());
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        operator_pubs.push(arr);
        operator_b64.push(s.to_string());
    }
    let threshold = obj
        .get("threshold")
        .and_then(|v| v.as_u64())
        .ok_or("genesis threshold is not an integer")? as usize;
    if threshold < 1 || threshold > operator_pubs.len() {
        return Err(format!(
            "genesis threshold {} out of range for {} operators",
            threshold,
            operator_pubs.len()
        ));
    }
    let signatures = obj
        .get("signatures")
        .and_then(|v| v.as_array())
        .ok_or("genesis signatures is not an array")?;
    let canonical = genesis_canonical(genesis)?;
    let mut signers: Vec<[u8; 32]> = Vec::new();
    for sig in signatures {
        let pair = sig
            .as_array()
            .ok_or("genesis signature entry is not a [pubkey, signature] pair")?;
        // Item 8: entries are triples [pubkey, signature,
        // algorithm_id]; a pair is a pre-Item-8 entry and
        // defaults to Ed25519.
        if pair.len() != 2 && pair.len() != 3 {
            return Err(
                "genesis signature entry is not a [pubkey, signature] pair".to_string(),
            );
        }
        let algorithm_id = if pair.len() == 3 {
            pair[2]
                .as_str()
                .ok_or("genesis signature algorithm_id is not a string")?
        } else {
            crate::crypto::ALG_ED25519
        };
        let pub_b64 = pair[0]
            .as_str()
            .ok_or("genesis signature pubkey is not a string")?;
        let sig_b64 = pair[1]
            .as_str()
            .ok_or("genesis signature is not a string")?;
        let pub_raw = crate::base64_decode(pub_b64)
            .map_err(|_| "genesis signature pubkey is not base64".to_string())?;
        if pub_raw.len() != 32 {
            return Err("genesis signature pubkey is not 32 bytes".to_string());
        }
        let mut pub_arr = [0u8; 32];
        pub_arr.copy_from_slice(&pub_raw);
        if !operator_pubs.contains(&pub_arr) {
            return Err("genesis signed by a pubkey that is not a listed operator".to_string());
        }
        if signers.contains(&pub_arr) {
            continue; // duplicates do not count twice
        }
        let sig_raw = crate::base64_decode(sig_b64)
            .map_err(|_| "genesis signature is not base64".to_string())?;
        // Item 8: dispatch on the entry's algorithm. An
        // unknown or unsupported algorithm fails the whole
        // validation — a trust root that cannot be fully
        // verified refuses to start, rather than running on
        // a partially verified one.
        crate::crypto::verify(Some(algorithm_id), &pub_arr, &canonical, &sig_raw)
            .map_err(|e| format!("genesis signature does not verify: {}", e))?;
        signers.push(pub_arr);
    }
    if signers.len() < threshold {
        return Err(format!(
            "genesis has {} valid operator signatures, threshold {}",
            signers.len(),
            threshold
        ));
    }
    Ok(())
}

/// The canonical bytes a genesis signature covers:
/// `GenesisManifest.canonical()` — fixed_point rounded to
/// 6 decimals, config as-is, policy fingerprint, sorted
/// operator pubkeys (base64), threshold.
fn genesis_canonical(genesis: &Value) -> Result<Vec<u8>, String> {
    let obj = genesis
        .as_object()
        .ok_or("genesis manifest is not an object")?;
    let fixed = obj["fixed_point"]
        .as_array()
        .ok_or("genesis fixed_point is not an array")?;
    let mut rounded: Vec<Value> = Vec::with_capacity(8);
    for x in fixed {
        if let Some(i) = x.as_i64() {
            rounded.push(Value::from(i));
        } else if let Some(f) = x.as_f64() {
            let r = (f * 1_000_000.0).round() / 1_000_000.0;
            let n = serde_json::Number::from_f64(r)
                .ok_or("genesis fixed_point entry is not finite")?;
            rounded.push(Value::Number(n));
        } else {
            return Err("genesis fixed_point entry is not a number".to_string());
        }
    }
    let mut pubs: Vec<String> = obj["operator_pubkeys_b64"]
        .as_array()
        .ok_or("genesis operator_pubkeys_b64 is not an array")?
        .iter()
        .map(|v| v.as_str().unwrap_or("").to_string())
        .collect();
    pubs.sort();
    let canonical_obj = serde_json::json!({
        "fixed_point": rounded,
        "config": obj["config"].clone(),
        "policy_fingerprint": obj["policy_fingerprint"].clone(),
        "operator_pubkeys": pubs,
        "threshold": obj["threshold"].clone(),
    });
    Ok(canonical_bytes(&cval_from_json(&canonical_obj)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer as _;

    fn test_genesis() -> Value {
        // Operators: seeds 0xA1..0xA5 (the fixed-keys scope-pack
        // operators). Signed by the first three (threshold 3).
        // The manifest shape is the `genesis_to_dict` shape the
        // Python side produces; the live run is the cross-track
        // check (a Python-generated genesis validated here at
        // startup), and test_il2_export.py builds the same
        // manifest in Python and checks it the same way.
        let mut pubs: Vec<String> = Vec::new();
        let mut keys: Vec<ed25519_dalek::SigningKey> = Vec::new();
        for seed in [0xA1u8, 0xA2, 0xA3, 0xA4, 0xA5] {
            let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
            pubs.push(crate::base64_encode(sk.verifying_key().as_bytes()));
            keys.push(sk);
        }
        let mut manifest = serde_json::json!({
            "fixed_point": [0.0, 0.0, 0.0, 1.0, 1.0, 0.25, 0.0, 0.0],
            "config": {"k_max": 0.888, "epsilon_initial": 0.8, "max_grace": 6, "epoch_size": 4, "trust_threshold": 0.5},
            "policy_fingerprint": "test-policy",
            "operator_pubkeys_b64": pubs,
            "threshold": 3,
            "signatures": [],
        });
        let canonical = genesis_canonical(&manifest).unwrap();
        let mut sigs: Vec<Value> = Vec::new();
        for (i, sk) in keys.iter().enumerate().take(3) {
            // Item 8: triples [pubkey, signature, algorithm_id].
            sigs.push(serde_json::json!([
                pubs[i],
                crate::base64_encode(&sk.sign(&canonical).to_bytes()),
                "ed25519",
            ]));
        }
        manifest["signatures"] = Value::Array(sigs);
        manifest
    }

    #[test]
    fn valid_genesis_passes() {
        assert!(validate_genesis(&test_genesis()).is_ok());
    }

    #[test]
    fn threshold_not_met_fails() {
        let mut g = test_genesis();
        g["signatures"] = serde_json::json!([g["signatures"][0].clone()]);
        assert!(validate_genesis(&g).is_err());
    }

    #[test]
    fn unknown_signer_fails() {
        let mut g = test_genesis();
        let outsider = ed25519_dalek::SigningKey::from_bytes(&[0xEE; 32]);
        let canonical = genesis_canonical(&g).unwrap();
        let mut sigs = g["signatures"].as_array().unwrap().clone();
        sigs[0] = serde_json::json!([
            crate::base64_encode(outsider.verifying_key().as_bytes()),
            crate::base64_encode(&outsider.sign(&canonical).to_bytes()),
        ]);
        g["signatures"] = Value::Array(sigs);
        assert!(validate_genesis(&g).is_err());
    }

    #[test]
    fn tampered_fixed_point_fails() {
        let mut g = test_genesis();
        g["fixed_point"] = serde_json::json!([0.0, 0.0, 0.0, 1.0, 1.0, 0.5, 0.0, 0.0]);
        assert!(validate_genesis(&g).is_err());
    }

    #[test]
    fn duplicate_signatures_do_not_count_twice() {
        let mut g = test_genesis();
        let mut sigs = g["signatures"].as_array().unwrap().clone();
        sigs.push(sigs[0].clone());
        sigs.truncate(2);
        // Two entries, one distinct signer: below threshold 3.
        g["signatures"] = Value::Array(sigs);
        assert!(validate_genesis(&g).is_err());
    }

    #[test]
    fn pair_format_entries_still_validate() {
        // Pre-Item-8 pairs (no algorithm id) default to
        // Ed25519.
        let mut g = test_genesis();
        let pairs: Vec<Value> = g["signatures"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| serde_json::json!([s[0].clone(), s[1].clone()]))
            .collect();
        g["signatures"] = Value::Array(pairs);
        assert!(validate_genesis(&g).is_ok());
    }

    #[test]
    fn unknown_algorithm_entry_fails_and_names_itself() {
        let mut g = test_genesis();
        let mut sigs = g["signatures"].as_array().unwrap().clone();
        sigs[0] = serde_json::json!([sigs[0][0].clone(), sigs[0][1].clone(), "dilithium5"]);
        g["signatures"] = Value::Array(sigs);
        let err = validate_genesis(&g).unwrap_err();
        assert!(err.contains("dilithium5"), "{}", err);
    }
}
