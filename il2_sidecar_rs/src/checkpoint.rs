// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! Signed epoch checkpoints (fleet heads) for the Rust spine.
//!
//! A faithful port of the Python fleet's `FleetNode.checkpoint()`
//! (`il2_fleet.py`): the signed tree head at an epoch boundary --
//! node id, epoch index, leaf count, root -- with an RFC 3161
//! timestamp token inside the signed head when a TSA is
//! configured. The Python auditor's `time_anchor` check consumes
//! exactly this shape: it verifies the checkpoint signature over
//! the canonical head bytes, then the token against a
//! caller-supplied TSA certificate. The field names, the base64
//! root, and the canonicalization are byte-identical to Python's,
//! so a checkpoint cut here verifies in Python and vice versa.
//!
//! Epochs are `leaf_count` windows of `DEFAULT_EPOCH_SIZE`
//! (10,000, the fleet's parity default): epoch = (n - 1) // 10,000.
//! Checkpoints are stored in the `checkpoints` table; they are NOT
//! leaves and never change the root they attest to.

use crate::keystore::KeyStore;
use crate::merkle::{canonical_bytes, cval_from_json, leaf_hash, merkle_root};
use crate::tsa::TimestampToken;
use serde_json::{json, Value};

/// Parity default with the Python fleet (`epoch_size` in the
/// genesis config): 10,000 leaves per epoch.
pub const DEFAULT_EPOCH_SIZE: usize = 10_000;

/// Default super-checkpoint interval (Item 11, super-checkpoints):
/// one super-head per 100 checkpoint cuts. Overridden by
/// IL2_SUPER_CHECKPOINT_EVERY in main().
pub const DEFAULT_SUPER_CHECKPOINT_EVERY: usize = 100;

/// Epoch index of a tree with `leaf_count` leaves.
pub fn epoch_of(leaf_count: usize, epoch_size: usize) -> usize {
    (leaf_count - 1) / epoch_size
}

/// The RFC 3161 timestamp token as a JSON object, in the exact
/// shape the Python fleet's `Rfc3161TsaClient.issue_timestamp_token`
/// produces: the RFC 3161 fields plus the fleet fields, and
/// `unixtime` equal to `gen_time`, the fleet's conventional
/// token-time field, so the auditor reads the token time without
/// knowing which TSA kind minted it. `serial` is the TSTInfo
/// serial number as a JSON integer; it is omitted when the serial
/// does not fit in an i64 (the auditor treats an absent field as
/// not cross-checked, and the DER still carries it).
pub fn rfc3161_token_dict(token: &TimestampToken, node_id: &str, leaf_count: usize) -> Value {
    let mut t = json!({
        "kind": "rfc3161",
        "token_der_b64": crate::base64_encode(&token.token_der),
        "gen_time": token.gen_time_unix,
        "imprint_hex": token.imprint.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
        "merkle_root": token.imprint.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
        "node_id": node_id,
        "leaf_count": leaf_count,
        "unixtime": token.gen_time_unix,
    });
    if let Some(serial) = der_int_to_i64(&token.serial) {
        if let Value::Object(ref mut m) = t {
            m.insert("serial".to_string(), json!(serial));
        }
    }
    t
}

/// A DER INTEGER's content bytes as an i64, or None when the
/// value does not fit (a leading zero byte is the DER sign
/// padding and is stripped first).
fn der_int_to_i64(content: &[u8]) -> Option<i64> {
    let mut b = content;
    while b.len() > 1 && b[0] == 0 {
        b = &b[1..];
    }
    if b.is_empty() || b.len() > 8 {
        return None;
    }
    let mut v: i64 = 0;
    for &x in b {
        v = v.checked_mul(256)?.checked_add(x as i64)?;
    }
    Some(v)
}

/// The checkpoint head, before signing: node id, epoch, leaf
/// count, root (base64), and the timestamp token when one was
/// issued. The signature is computed over the canonical bytes
/// of exactly this object.
pub fn checkpoint_head(
    node_id: &str,
    epoch: usize,
    leaf_count: usize,
    root: &[u8; 32],
    timestamp_token: Option<Value>,
) -> Value {
    let mut head = json!({
        "node_id": node_id,
        "epoch": epoch,
        "leaf_count": leaf_count,
        "root": crate::base64_encode(root),
    });
    if let Some(t) = timestamp_token {
        if let Value::Object(ref mut m) = head {
            m.insert("timestamp_token".to_string(), t);
        }
    }
    head
}

/// Sign a checkpoint head: canonical bytes of the head (without
/// the signature field), Ed25519 via the keystore, signature
/// attached as `signature_b64`. Mirrors
/// `FleetNode.checkpoint()`'s signing step. Item 8: the head
/// also carries `algorithm_id`, stamped from the signing
/// keystore BEFORE the canonical bytes are computed, so the
/// algorithm is covered by the signature itself — a verifier
/// that flips the id breaks the signature instead of silently
/// re-interpreting it.
pub fn sign_head(head: Value, keystore: &dyn KeyStore) -> Result<Value, String> {
    let mut head = head;
    if let Value::Object(ref mut m) = head {
        m.insert(
            "algorithm_id".to_string(),
            json!(keystore.algorithm_id()),
        );
    }
    let canonical = canonical_bytes(&cval_from_json(&head));
    let sig = keystore.sign(&canonical).map_err(|e| e.to_string())?;
    let mut signed = head;
    if let Value::Object(ref mut m) = signed {
        m.insert("signature_b64".to_string(), json!(crate::base64_encode(&sig)));
    }
    Ok(signed)
}

/// Canonical bytes of a checkpoint head without its signature --
/// what the signature covers. Mirrors
/// `FleetNode.checkpoint_canonical()`.
pub fn checkpoint_canonical(cp: &Value) -> Result<Vec<u8>, String> {
    let mut head = cp.clone();
    if let Value::Object(ref mut m) = head {
        m.remove("signature_b64");
    }
    Ok(canonical_bytes(&cval_from_json(&head)))
}

/// Verify a checkpoint's signature against a caller-supplied
/// 32-byte public key, dispatching on the head's
/// `algorithm_id` (Item 8). A missing id defaults to Ed25519
/// (pre-Item-8 heads); an unknown or unsupported id fails.
/// (The Python auditor does the same with
/// `FleetNode.verify_checkpoint_sig`.)
pub fn verify_checkpoint_sig(cp: &Value, public_key: &[u8; 32]) -> bool {
    verify_signed_object(cp, public_key)
}

/// Verify any signed head-shaped object (checkpoint head or
/// super-head): the signature covers the canonical bytes of
/// the object without `signature_b64`, dispatching on its
/// `algorithm_id`.
fn verify_signed_object(obj: &Value, public_key: &[u8; 32]) -> bool {
    let Ok(canonical) = checkpoint_canonical(obj) else {
        return false;
    };
    let Some(sig_b64) = obj.get("signature_b64").and_then(|v| v.as_str()) else {
        return false;
    };
    let Ok(sig) = crate::base64_decode(sig_b64) else {
        return false;
    };
    let algorithm_id = obj.get("algorithm_id").and_then(|v| v.as_str());
    crate::crypto::verify(algorithm_id, public_key, &canonical, &sig).is_ok()
}

// -- super-checkpoints (Item 11) ---------------------------------
// A checkpoint over checkpoints: every N checkpoint cuts, one
// signed super-head aggregates the span's checkpoint heads.
// The super-root is the Merkle root over the span's heads in
// cut order, where each leaf is SHA-256 of the canonical bytes
// of one full checkpoint head AS STORED (signature included):
// hashing the stored head binds the TSA token, the algorithm
// id, and the signature itself -- a swapped token inside a
// head breaks the rebuild. The Python auditor rebuilds the
// same root from the package's heads, verbatim.

/// The Merkle root over a span of checkpoint heads, in cut
/// order. Each leaf is the SHA-256 of one head's canonical
/// bytes (the head as stored, signature included).
pub fn super_root(heads: &[Value]) -> [u8; 32] {
    let leaves: Vec<[u8; 32]> = heads
        .iter()
        .map(|h| leaf_hash(&canonical_bytes(&cval_from_json(h))))
        .collect();
    merkle_root(&leaves)
}

/// The super-head, before signing: node id, super sequence
/// (0-based, monotonic per node), the span's checkpoint seqs
/// (1-based, cut order) and leaf counts, the checkpoint
/// count, the super-root (base64), and the timestamp token
/// when one was issued. Signed with `sign_head`, exactly like
/// a checkpoint head (the `algorithm_id` is stamped before
/// the canonical bytes are computed).
#[allow(clippy::too_many_arguments)]
pub fn super_head(
    node_id: &str,
    super_seq: i64,
    first_checkpoint_seq: i64,
    last_checkpoint_seq: i64,
    first_leaf_count: i64,
    last_leaf_count: i64,
    checkpoint_count: i64,
    root: &[u8; 32],
    timestamp_token: Option<Value>,
) -> Value {
    let mut head = json!({
        "node_id": node_id,
        "super_seq": super_seq,
        "first_checkpoint_seq": first_checkpoint_seq,
        "last_checkpoint_seq": last_checkpoint_seq,
        "first_leaf_count": first_leaf_count,
        "last_leaf_count": last_leaf_count,
        "checkpoint_count": checkpoint_count,
        "super_root": crate::base64_encode(root),
    });
    if let Some(t) = timestamp_token {
        if let Value::Object(ref mut m) = head {
            m.insert("timestamp_token".to_string(), t);
        }
    }
    head
}

/// Verify a super-head's signature against a caller-supplied
/// public key, dispatching on the head's `algorithm_id`.
pub fn verify_super_head_sig(head: &Value, public_key: &[u8; 32]) -> bool {
    verify_signed_object(head, public_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::SoftwareKeyStore;

    #[test]
    fn der_int_conversion() {
        assert_eq!(der_int_to_i64(&[0x01]), Some(1));
        assert_eq!(der_int_to_i64(&[0x00, 0x80]), Some(128));
        assert_eq!(der_int_to_i64(&[0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]), Some(i64::MAX));
        // 9 bytes: does not fit in an i64.
        assert_eq!(der_int_to_i64(&[0x01, 0, 0, 0, 0, 0, 0, 0, 0]), None);
        assert_eq!(der_int_to_i64(&[]), None);
    }

    #[test]
    fn super_root_and_signature_golden() {
        // Three fixed checkpoint heads (no TSA token), signed
        // with the 0x42 test key: the super-root and the
        // super-head signature are pinned, so a drift in the
        // head canonicalization or the signing input is
        // caught. (The Python test pins the same values.)
        let ks = SoftwareKeyStore::from_seed([0x42; 32], "test");
        let mut heads = Vec::new();
        for (leaf_count, root_byte) in [(4usize, 0x11u8), (8, 0x22), (12, 0x33)] {
            let head = checkpoint_head("node-00", 0, leaf_count, &[root_byte; 32], None);
            heads.push(sign_head(head, &ks).unwrap());
        }
        let root = super_root(&heads);
        assert_eq!(crate::merkle::hex32(&root), "a9cdd9e824d21db6021b5b24d8abeba7035a07e59dccc67d9636e2f7d4ce4285");
        // A swapped byte inside one head breaks the rebuild.
        let mut tampered = heads.clone();
        tampered[1]["leaf_count"] = json!(9);
        assert_ne!(super_root(&tampered), root);
        // The super-head itself signs and verifies.
        let shead = super_head("node-00", 0, 1, 3, 4, 12, 3, &root, None);
        let signed = sign_head(shead, &ks).unwrap();
        assert!(verify_super_head_sig(&signed, &ks.public_key()));
        assert_eq!(signed["algorithm_id"], "ed25519");
        assert_eq!(
            signed["signature_b64"].as_str().unwrap(),
            "b9prtoE1s50xY3VFEqf6AxDRJShN7VbuyKlj47p/l4ki5BSNuQmmzyumopuqPV9RvTY0SdEHVmb3dCgvJji6Dw=="
        );
        // Tampering with the span breaks the signature.
        let mut bad = signed.clone();
        bad["checkpoint_count"] = json!(2);
        assert!(!verify_super_head_sig(&bad, &ks.public_key()));
    }

    #[test]
    fn epoch_of_boundaries() {
        assert_eq!(epoch_of(1, 10_000), 0);
        assert_eq!(epoch_of(10_000, 10_000), 0);
        assert_eq!(epoch_of(10_001, 10_000), 1);
        assert_eq!(epoch_of(20_000, 10_000), 1);
    }

    #[test]
    fn sign_and_verify_round_trip() {
        let ks = SoftwareKeyStore::from_seed([0x42; 32], "test");
        let head = checkpoint_head("node-01", 0, 3, &[0xab; 32], None);
        let signed = sign_head(head, &ks).unwrap();
        assert!(verify_checkpoint_sig(&signed, &ks.public_key()));
        // Item 8: the signer stamps its algorithm on the head,
        // inside the signed object.
        assert_eq!(signed["algorithm_id"], "ed25519");
        // Tampering with the head breaks the signature.
        let mut bad = signed.clone();
        bad["leaf_count"] = json!(4);
        assert!(!verify_checkpoint_sig(&bad, &ks.public_key()));
        // A different key does not verify.
        let other = SoftwareKeyStore::from_seed([0x43; 32], "other");
        assert!(!verify_checkpoint_sig(&signed, &other.public_key()));
        // An unknown algorithm id fails closed — and because
        // the id is inside the signed head, flipping it also
        // breaks the signature.
        let mut unknown = signed.clone();
        unknown["algorithm_id"] = json!("dilithium5");
        assert!(!verify_checkpoint_sig(&unknown, &ks.public_key()));
        // A pre-Item-8 head (no id) still verifies as Ed25519.
        // A head cut without the field, signed as such.
        let legacy_head = checkpoint_head("node-01", 0, 3, &[0xab; 32], None);
        let legacy_canonical = canonical_bytes(&cval_from_json(&legacy_head));
        let legacy_sig = ks.sign(&legacy_canonical).unwrap();
        let mut legacy_signed = legacy_head;
        legacy_signed.as_object_mut().unwrap().insert(
            "signature_b64".to_string(),
            json!(crate::base64_encode(&legacy_sig)),
        );
        assert!(verify_checkpoint_sig(&legacy_signed, &ks.public_key()));
    }
}
