// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! Signature algorithm agility (Item 8, crypto agility).
//!
//! Every signed record names its algorithm explicitly — the
//! signer stamps it, the verifier dispatches on it. Before
//! this module, Ed25519 was implicit everywhere: a record
//! carried `signature_b64` and a 32-byte key, and every
//! verifier assumed Ed25519. That assumption is now a
//! dispatch, in exactly one place per language (the Python
//! mirror is `il2_crypto.py`).
//!
//! Rules:
//! * `algorithm_id_or_default` — a missing id defaults to
//!   `"ed25519"`, so pre-Item-8 records verify unchanged.
//! * `verify` — dispatches on the id. An unknown id fails
//!   closed with the id named; it never falls back to
//!   Ed25519. `"ed448"` is known but unsupported in this
//!   build: crates.io returns 403 from this VM, so
//!   `ed448-goldilocks` cannot be fetched and no Ed448 code
//!   can be compiled here. The branch exists so a foreign
//!   Ed448 record is rejected with a true reason instead of
//!   being mis-verified as Ed25519. Our own signers stamp
//!   only what their keystore is, so the branch is
//!   unreachable from our own records.
//! * The binary gossip wire carries the algorithm as a
//!   trailing `u8` discriminant (1 = ed25519, 2 = ed448),
//!   mapped here so the JSON and postcard spellings cannot
//!   drift.

/// The Ed25519 algorithm id, carried on JSON records.
pub const ALG_ED25519: &str = "ed25519";
/// The Ed448 algorithm id, carried on JSON records.
pub const ALG_ED448: &str = "ed448";

/// Postcard discriminant for Ed25519 on the gossip wire.
pub const ALG_ED25519_U8: u8 = 1;
/// Postcard discriminant for Ed448 on the gossip wire.
pub const ALG_ED448_U8: u8 = 2;

/// The algorithm id a record carries, defaulting to Ed25519
/// when absent (pre-Item-8 records carry no id).
pub fn algorithm_id_or_default(id: Option<&str>) -> &str {
    match id {
        Some(s) if !s.is_empty() => s,
        _ => ALG_ED25519,
    }
}

/// The JSON id for a wire discriminant, or None when the
/// discriminant names no known algorithm.
pub fn id_from_discriminant(d: u8) -> Option<&'static str> {
    match d {
        ALG_ED25519_U8 => Some(ALG_ED25519),
        ALG_ED448_U8 => Some(ALG_ED448),
        _ => None,
    }
}

/// The wire discriminant for a JSON id, or None when the id
/// names no known algorithm.
pub fn discriminant_from_id(id: &str) -> Option<u8> {
    match id {
        ALG_ED25519 => Some(ALG_ED25519_U8),
        ALG_ED448 => Some(ALG_ED448_U8),
        _ => None,
    }
}

/// Expected public key length in bytes, or None for an
/// unknown algorithm.
pub fn public_key_len(id: &str) -> Option<usize> {
    match id {
        ALG_ED25519 => Some(32),
        ALG_ED448 => Some(57),
        _ => None,
    }
}

/// Expected signature length in bytes, or None for an
/// unknown algorithm.
pub fn signature_len(id: &str) -> Option<usize> {
    match id {
        ALG_ED25519 => Some(64),
        ALG_ED448 => Some(114),
        _ => None,
    }
}

/// Verify a signature, dispatching on the algorithm id.
/// `algorithm_id` None means the record predates Item 8 and
/// is Ed25519. Returns Ok(()) on a valid signature, else an
/// Err naming the defect — including, for an unknown or
/// unsupported algorithm, the id itself.
pub fn verify(
    algorithm_id: Option<&str>,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let id = algorithm_id_or_default(algorithm_id);
    match id {
        ALG_ED25519 => {
            if public_key.len() != 32 {
                return Err(format!(
                    "ed25519 public key is {} bytes, expected 32",
                    public_key.len()
                ));
            }
            if signature.len() != 64 {
                return Err(format!(
                    "ed25519 signature is {} bytes, expected 64",
                    signature.len()
                ));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(public_key);
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&key)
                .map_err(|e| format!("ed25519 public key invalid: {}", e))?;
            let mut sig = [0u8; 64];
            sig.copy_from_slice(signature);
            vk.verify_strict(message, &ed25519_dalek::Signature::from_bytes(&sig))
                .map_err(|_| "ed25519 signature verification failed".to_string())
        }
        ALG_ED448 => Err(
            "ed448 signatures are not supported by this build \
             (no ed448 implementation available offline)"
                .to_string(),
        ),
        other => Err(format!("unknown signature algorithm {:?}", other)),
    }
}

/// Verify a signature against a 32-byte Ed25519 key, the
/// common case for node and authority keys in this build.
/// Kept as a convenience so call sites that already hold a
/// fixed key do not re-slice; the dispatch above does the
/// work.
pub fn verify_ed25519_key(
    algorithm_id: Option<&str>,
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    verify(algorithm_id, public_key, message, signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer as _;

    fn key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[0x42; 32])
    }

    #[test]
    fn ed25519_round_trip_via_dispatch() {
        let sk = key();
        let msg = b"dispatch me";
        let sig = sk.sign(msg);
        assert!(verify(
            Some(ALG_ED25519),
            sk.verifying_key().as_bytes(),
            msg,
            &sig.to_bytes()
        )
        .is_ok());
        // A missing id defaults to Ed25519.
        assert!(verify(
            None,
            sk.verifying_key().as_bytes(),
            msg,
            &sig.to_bytes()
        )
        .is_ok());
        // A tampered message fails.
        assert!(verify(
            Some(ALG_ED25519),
            sk.verifying_key().as_bytes(),
            b"dispatch you",
            &sig.to_bytes()
        )
        .is_err());
    }

    #[test]
    fn wrong_lengths_fail_with_a_reason() {
        let sk = key();
        let msg = b"lengths";
        let sig = sk.sign(msg);
        let err = verify(
            Some(ALG_ED25519),
            &sk.verifying_key().as_bytes()[..31],
            msg,
            &sig.to_bytes(),
        )
        .unwrap_err();
        assert!(err.contains("32"), "{}", err);
        let err = verify(
            Some(ALG_ED25519),
            sk.verifying_key().as_bytes(),
            msg,
            &sig.to_bytes()[..63],
        )
        .unwrap_err();
        assert!(err.contains("64"), "{}", err);
    }

    #[test]
    fn unknown_algorithm_fails_closed_and_names_itself() {
        let sk = key();
        let msg = b"unknown";
        let sig = sk.sign(msg);
        let err = verify(
            Some("dilithium5"),
            sk.verifying_key().as_bytes(),
            msg,
            &sig.to_bytes(),
        )
        .unwrap_err();
        assert!(err.contains("dilithium5"), "{}", err);
    }

    #[test]
    fn ed448_is_known_but_unsupported_in_this_build() {
        let err = verify(Some(ALG_ED448), &[0u8; 57], b"x", &[0u8; 114]).unwrap_err();
        assert!(err.contains("ed448"), "{}", err);
        assert!(err.contains("not supported"), "{}", err);
        // The discriminant round-trips through the mapping.
        assert_eq!(id_from_discriminant(ALG_ED448_U8), Some(ALG_ED448));
        assert_eq!(discriminant_from_id(ALG_ED448), Some(ALG_ED448_U8));
        assert_eq!(public_key_len(ALG_ED448), Some(57));
        assert_eq!(signature_len(ALG_ED448), Some(114));
        assert_eq!(id_from_discriminant(9), None);
        assert_eq!(discriminant_from_id("dilithium5"), None);
    }
}
