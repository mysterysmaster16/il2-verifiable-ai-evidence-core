// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! External witness publication (2026-11-17, revised 2026-11-18,
//! multi-witness 2026-11-18): publish each signed checkpoint
//! head to every configured witness backend via the persistent
//! outbox. Opt-in only (`IL2_WITNESS_BACKENDS` — unset means
//! off, falling back to the legacy single
//! `IL2_WITNESS_BACKEND=rekor`; the sidecar never phones a
//! public log home by default).
//!
//! The witnessed object is a SIGNED WITNESS ARTIFACT, not the
//! Merkle root and not the checkpoint head alone:
//!
//! ```text
//! witness payload (node_id, checkpoint_seq, leaf_count,
//!                  merkle_root_hex, tsa_gen_time, tsa_tokens,
//!                  previous_witness_hash)
//!     -> signed by the node key (Ed25519 over the payload's
//!        canonical bytes)
//!     -> artifact {payload, signature_b64, pubkey_b64}
//!     -> witness_hash = SHA-256(canonical artifact bytes)
//!     -> Rekor DSSE entry {payloadHash: witness_hash,
//!        envelopeHash, signatures}
//!     -> S3 object {artifact canonical bytes}
//! ```
//!
//! `previous_witness_hash` chains each artifact to the most
//! recent earlier PUBLISHED artifact (null for the first), so
//! submission ordering is tamper-evident, not just
//! attribution. One artifact per checkpoint, published to all
//! backends — one witness_hash everywhere.
//!
//! Governance events (Item 6) use the same artifact model
//! with a different payload: `queue_event_publication`
//! publishes one signed artifact per governance decision
//! (QUORUM_REVOCATION, KEY_REVOCATION, NODE_ADDED,
//! NODE_REMOVED) to the same backends under the same quorum,
//! with its own per-stream chain (ordered by leaf seq) and
//! its own receipt table (`event_receipts`, keyed by
//! `<EVENT>:<leaf_seq>`). The event payload carries no
//! timestamp and no TSA fields — the decision's time binding
//! is the checkpoint that covers its leaf.
//!
//! An auditor recomputes the payload from the checkpoint head
//! plus the dual-TSA receipts, verifies the node signature,
//! recomputes the artifact hash, and verifies each backend's
//! receipt — the Rekor inclusion proof, or the S3 object
//! fetched and hashed — tying the log entry back to the
//! checkpoint root without trusting any locally stored
//! metadata. (Review 2026-11-18: hashing the Merkle root
//! alone would prove only that a hash existed, not which
//! checkpoint it came from; and the receipt must carry the
//! log's own metadata, never locally invented values.)
//!
//! Receipts are durable: the worker merges each backend's
//! receipt into the checkpoint's quorum receipt in the
//! `checkpoint_receipts` table (survives restart, served by
//! GET /audit/checkpoint?seq=N), and the log index, uuid,
//! integrated time, tree size and root hash all come from
//! Rekor's real 201 response — the create-entry response is
//! a map keyed by entry UUID, and the inclusion proof lives
//! under `verification.inclusionProof`.

use crate::keystore::KeyStore;
use crate::merkle::{canonical_bytes, cval_from_json};
use crate::outbox;
use crate::store::AuditStore;
use sha2::{Digest, Sha256};

/// One configured witness backend. `name` is the receipt key:
/// the kind, plus `#2`, `#3` when the kind repeats (two Rekor
/// endpoints). `destination` is the URL the outbox row posts
/// to (Rekor entries endpoint) or the S3 endpoint base.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessBackend {
    pub name: String,
    pub kind: WitnessKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessKind {
    Rekor { url: String },
    S3 { endpoint: String },
}

/// The configured witness backends, in order. Empty means the
/// witness is off. `IL2_WITNESS_BACKENDS` is a comma list of
/// `kind` or `kind=url` (`rekor`, `s3`); unset falls back to
/// the legacy single `IL2_WITNESS_BACKEND` (`rekor` or unset).
/// Unknown kind → Err (the sidecar refuses to start on a
/// misconfigured witness list rather than silently publishing
/// nowhere).
pub fn witness_backends_from_env() -> Result<Vec<WitnessBackend>, String> {
    let raw = std::env::var("IL2_WITNESS_BACKENDS")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let specs: Vec<String> = match raw {
        Some(list) => list
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        None => match std::env::var("IL2_WITNESS_BACKEND").ok() {
            Some(v) if v.trim().eq_ignore_ascii_case("rekor") => vec!["rekor".to_string()],
            _ => vec![],
        },
    };
    let mut out: Vec<WitnessBackend> = Vec::new();
    let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for spec in specs {
        let (kind, url) = match spec.split_once('=') {
            Some((k, u)) => (k.trim().to_lowercase(), Some(u.trim().to_string())),
            None => (spec.trim().to_lowercase(), None),
        };
        let base = match kind.as_str() {
            "rekor" => WitnessKind::Rekor {
                url: url.unwrap_or_else(outbox::rekor_url_from_env),
            },
            "s3" => {
                if url.is_some() {
                    return Err(
                        "s3 backend takes no =url; set IL2_WITNESS_S3_ENDPOINT instead"
                            .to_string(),
                    );
                }
                let endpoint = std::env::var("IL2_WITNESS_S3_ENDPOINT")
                    .ok()
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| {
                        "s3 witness backend is configured but IL2_WITNESS_S3_ENDPOINT is not set"
                            .to_string()
                    })?;
                WitnessKind::S3 { endpoint }
            }
            other => {
                return Err(format!(
                    "unknown witness backend kind {:?} (want rekor or s3)",
                    other
                ))
            }
        };
        let n = counts.entry(kind.clone()).or_insert(0);
        *n += 1;
        let name = if *n == 1 {
            kind.clone()
        } else {
            format!("{}#{}", kind, n)
        };
        out.push(WitnessBackend { name, kind: base });
    }
    Ok(out)
}

/// The witness backend is opt-in: a non-empty backend list
/// enables publication.
pub fn witness_enabled() -> bool {
    witness_backends_from_env().map(|b| !b.is_empty()).unwrap_or(false)
}

/// Required witnesses: `IL2_WITNESS_REQUIRED`, default = all
/// configured backends. Out of range (1..=N) → Err (refuse
/// to start rather than publish to a quorum nobody asked
/// for).
pub fn witness_required_from_env(backends: &[WitnessBackend]) -> Result<usize, String> {
    match std::env::var("IL2_WITNESS_REQUIRED").ok() {
        Some(v) => {
            let n: usize = v.trim().parse().map_err(|_| {
                format!("IL2_WITNESS_REQUIRED {:?} is not a number", v)
            })?;
            if n == 0 || n > backends.len() {
                return Err(format!(
                    "IL2_WITNESS_REQUIRED {} is out of range for {} backend(s)",
                    n,
                    backends.len()
                ));
            }
            Ok(n)
        }
        None => Ok(backends.len()),
    }
}

/// Canonical bytes of a JSON value: sorted keys, compact,
/// trailing newline — the same canonicalization as the
/// checkpoint heads, so the Python auditor reproduces
/// these bytes exactly.
pub fn canonical_json(value: &serde_json::Value) -> Vec<u8> {
    canonical_bytes(&cval_from_json(value))
}

/// The witness payload: the node's statement about one
/// checkpoint. `tsa_tokens` is the dual-stamp receipts
/// array (the "tokens" list from the checkpoint's TSA
/// receipts; empty when no TSA is configured).
/// `previous_witness_hash` chains the artifact to the most
/// recent earlier published artifact (None → JSON null, the
/// first published artifact). Item 8: `algorithm_id` names
/// the algorithm that signed this payload — it comes from
/// the signed checkpoint head, the shared source of truth
/// the auditor rebuilds from, so the two sides cannot
/// disagree about it.
pub fn build_witness_payload(
    node_id: &str,
    checkpoint_seq: i64,
    leaf_count: u64,
    merkle_root_hex: &str,
    tsa_gen_time: i64,
    tsa_tokens: &serde_json::Value,
    previous_witness_hash: Option<&str>,
    algorithm_id: &str,
) -> serde_json::Value {
    serde_json::json!({
        "node_id": node_id,
        "checkpoint_seq": checkpoint_seq,
        "leaf_count": leaf_count,
        "merkle_root_hex": merkle_root_hex,
        "tsa_gen_time": tsa_gen_time,
        "tsa_tokens": tsa_tokens,
        "previous_witness_hash": previous_witness_hash,
        "algorithm_id": algorithm_id,
    })
}

/// Sign a payload and build the artifact. Returns
/// (artifact_json, witness_hash) where witness_hash is
/// SHA-256 of the artifact's canonical bytes. Item 8: the
/// artifact carries `algorithm_id` — the payload's id, so a
/// verifier reading the artifact alone knows the algorithm
/// without parsing the payload, and the hash covers it.
pub fn sign_witness_payload(
    payload: &serde_json::Value,
    keystore: &dyn KeyStore,
) -> Result<(serde_json::Value, String), String> {
    let payload_bytes = canonical_json(payload);
    let sig = keystore
        .sign(&payload_bytes)
        .map_err(|e| e.to_string())?;
    let algorithm_id = payload
        .get("algorithm_id")
        .and_then(|v| v.as_str())
        .unwrap_or(crate::crypto::ALG_ED25519);
    let artifact = serde_json::json!({
        "payload": payload,
        "signature_b64": crate::base64_encode(&sig),
        "pubkey_b64": crate::base64_encode(&keystore.public_key()),
        "algorithm_id": algorithm_id,
    });
    let mut h = Sha256::new();
    h.update(canonical_json(&artifact));
    let witness_hash = h
        .finalize()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<String>();
    Ok((artifact, witness_hash))
}

/// The event key for a governance event: `<EVENT>:<leaf_seq>`.
/// The receipt-table key and the S3 object key suffix.
pub fn event_key(event: &str, leaf_seq: i64) -> String {
    format!("{}:{}", event, leaf_seq)
}

/// The event payload: the governance decision's content.
/// `fields` is the leaf's decision fields (see the Item 6
/// spec for the per-event lists); `event`, `node_id`,
/// `leaf_seq`, and `previous_witness_hash` are added here.
/// No timestamp, no TSA fields: the leaf's timestamp is
/// node-asserted wall clock, and the event's time binding is
/// the checkpoint that covers its leaf. The auditor rebuilds
/// this payload from the leaf alone, so the fields must be
/// exactly the leaf's decision fields — nothing the auditor
/// cannot recompute. Item 8: `algorithm_id` names the node
/// key's algorithm; the auditor resolves it from the
/// checkpoint head covering the event's leaf (see the Item 8
/// spec — the leaf itself cannot name it).
pub fn build_event_payload(
    event: &str,
    node_id: &str,
    leaf_seq: i64,
    fields: &serde_json::Value,
    previous_witness_hash: Option<&str>,
    algorithm_id: &str,
) -> serde_json::Value {
    let mut obj = fields
        .as_object()
        .cloned()
        .unwrap_or_else(serde_json::Map::new);
    obj.insert(
        "event".to_string(),
        serde_json::Value::String(event.to_string()),
    );
    obj.insert(
        "node_id".to_string(),
        serde_json::Value::String(node_id.to_string()),
    );
    obj.insert(
        "leaf_seq".to_string(),
        serde_json::json!(leaf_seq),
    );
    obj.insert(
        "previous_witness_hash".to_string(),
        match previous_witness_hash {
            Some(h) => serde_json::Value::String(h.to_string()),
            None => serde_json::Value::Null,
        },
    );
    obj.insert(
        "algorithm_id".to_string(),
        serde_json::Value::String(algorithm_id.to_string()),
    );
    serde_json::Value::Object(obj)
}

/// The DSSE payload type for witness artifacts. Stable: the
/// auditor rebuilds the PAE with this exact string, and the
/// entry is unverifiable under any other.
pub const DSSE_PAYLOAD_TYPE: &str = "application/vnd.il2.witness+json";

/// The DSSE pre-authentication encoding (PAE): `DSSEv1` +
/// decimal-ASCII byte length + payload type + decimal-ASCII
/// byte length + payload. Lengths are BYTE lengths, not
/// character lengths. Byte-exact: the log verifies the
/// signature over exactly these bytes.
pub fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        7 + payload_type.len().to_string().len()
            + payload_type.len()
            + payload.len().to_string().len()
            + payload.len()
            + 3,
    );
    out.extend_from_slice(b"DSSEv1 ");
    out.extend_from_slice(payload_type.len().to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload_type.as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload.len().to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload);
    out
}

/// Encode a raw 32-byte Ed25519 public key as a PEM SPKI
/// block, then base64 the PEM text (the form Rekor's DSSE
/// `verifiers` field takes). Strict: the key must decode to
/// exactly 32 bytes; the DER prefix is the fixed Ed25519
/// SPKI header (`30 2A 30 05 06 03 2B 65 70 03 21 00` — the
/// `0x21` is the 33-byte BIT STRING: one `0x00` unused-bits
/// byte + the 32 key bytes). PEM lines wrap at 64 columns
/// with `\n` newlines.
pub fn ed25519_spki_pem_b64(raw_pubkey_b64: &str) -> Result<String, String> {
    let raw = crate::base64_decode(raw_pubkey_b64)
        .map_err(|e| format!("public key does not decode: {}", e))?;
    if raw.len() != 32 {
        return Err(format!(
            "Ed25519 public key must be 32 bytes, got {}",
            raw.len()
        ));
    }
    let mut der = Vec::with_capacity(44);
    der.extend_from_slice(&[
        0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
    ]);
    der.extend_from_slice(&raw);
    let der_b64 = crate::base64_encode(&der);
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
    for chunk in der_b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END PUBLIC KEY-----\n");
    Ok(crate::base64_encode(pem.as_bytes()))
}

/// The per-backend destination + extra payload fields for one
/// artifact: the Rekor entries endpoint + the DSSE body, or
/// the S3 endpoint base + nothing (the artifact itself is
/// the object). Shared by all three queue functions
/// (checkpoint, event, super) so they cannot drift. The DSSE
/// signature is a second signature from the same node key:
/// pure Ed25519 over the PAE of the artifact bytes, made
/// through the keystore (the HSM path — no prehashed signing
/// anywhere). Returns Err (and the enqueue fails loudly)
/// rather than queueing an entry Rekor would refuse.
fn backend_destination_and_body(
    backend: &WitnessBackend,
    artifact_json: &str,
    pubkey_b64: &str,
    keystore: &dyn KeyStore,
) -> Result<(String, serde_json::Value), String> {
    match &backend.kind {
        WitnessKind::Rekor { url } => {
            let pae = dsse_pae(DSSE_PAYLOAD_TYPE, artifact_json.as_bytes());
            let dsse_sig = keystore
                .sign(&pae)
                .map_err(|e| format!("DSSE envelope signing failed: {}", e))?;
            let pubkey_pem_b64 = ed25519_spki_pem_b64(pubkey_b64)?;
            let body = build_dsse_body(
                artifact_json,
                &crate::base64_encode(&dsse_sig),
                &pubkey_pem_b64,
            );
            Ok((url.clone(), serde_json::json!({ "rekor_body": body })))
        }
        WitnessKind::S3 { endpoint } => Ok((endpoint.clone(), serde_json::json!({}))),
    }
}

/// The Rekor DSSE entry for one artifact. `artifact_json` is
/// the artifact's canonical bytes (the payload); its SHA-256
/// is the witness hash, so the entry's `payloadHash` is that
/// hash and the receipt shape is unchanged. `dsse_sig_b64`
/// is the pure-Ed25519 signature over the PAE (see
/// `dsse_pae`); `pubkey_pem_b64` is the base64 PEM SPKI
/// public key. hashedrekord is gone: it needs Ed25519ph +
/// SHA-512, which the HSM-held node key cannot produce
/// (see fleet_rekor_dsse_spec.md).
pub fn build_dsse_body(
    artifact_json: &str,
    dsse_sig_b64: &str,
    pubkey_pem_b64: &str,
) -> serde_json::Value {
    let envelope = serde_json::json!({
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": crate::base64_encode(artifact_json.as_bytes()),
        "signatures": [{ "keyid": "", "sig": dsse_sig_b64 }],
    });
    serde_json::json!({
        "kind": "dsse",
        "apiVersion": "0.0.1",
        "spec": {
            "proposedContent": {
                "envelope": envelope.to_string(),
                "verifiers": [pubkey_pem_b64],
            },
        },
    })
}

/// Build the payload from a signed checkpoint head and
/// enqueue it for publication to every configured backend.
/// Enqueue-only: the caller (the checkpoint cut) must never
/// block or fail on this. Returns the outbox row ids, one
/// per backend. The chain link is the witness_hash of the
/// most recent earlier checkpoint published to at least one
/// backend (null for the first); the quorum skeleton is
/// written first so the worker's per-backend receipts have
/// a shape to merge into. The outbox payload carries the
/// artifact, the chain link, and the backend name — never
/// credentials (the S3 secret stays in the dispatcher).
pub fn queue_witness_publication(
    store: &AuditStore,
    checkpoint_seq: i64,
    signed_head: &serde_json::Value,
    keystore: &dyn KeyStore,
    tsa_tokens: &serde_json::Value,
    backends: &[WitnessBackend],
    required_witnesses: usize,
) -> Result<Vec<i64>, String> {
    let node_id = signed_head
        .get("node_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "signed head has no node_id".to_string())?;
    let leaf_count = signed_head
        .get("leaf_count")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "signed head has no leaf_count".to_string())?;
    // The head stores the root base64; the payload names it
    // in hex, the form the auditor and the receipt use.
    let root_b64 = signed_head
        .get("root")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "signed head has no root".to_string())?;
    let root_bytes = crate::base64_decode(root_b64)
        .map_err(|e| format!("signed head root does not decode: {}", e))?;
    let merkle_root_hex: String = root_bytes
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect();
    let tsa_gen_time = signed_head
        .get("timestamp_token")
        .and_then(|t| t.get("gen_time"))
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    // The chain link: the last published artifact's hash, or
    // null for the first publication. Read at enqueue time so
    // the signed payload commits to the chain.
    let previous = store.latest_published_witness_hash(checkpoint_seq)?;
    // Item 8: the payload's algorithm comes from the signed
    // head — the shared source the auditor rebuilds from.
    let algorithm_id = signed_head
        .get("algorithm_id")
        .and_then(|v| v.as_str())
        .unwrap_or(crate::crypto::ALG_ED25519);
    let payload = build_witness_payload(
        node_id,
        checkpoint_seq,
        leaf_count,
        &merkle_root_hex,
        tsa_gen_time,
        tsa_tokens,
        previous.as_deref(),
        algorithm_id,
    );
    let (artifact, witness_hash) = sign_witness_payload(&payload, keystore)?;
    let pubkey_b64 = artifact
        .get("pubkey_b64")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "signed artifact has no pubkey_b64".to_string())?;
    let artifact_json = String::from_utf8(canonical_json(&artifact))
        .map_err(|e| format!("signed artifact is not UTF-8: {}", e))?;
    store.init_witness_receipt(
        checkpoint_seq,
        required_witnesses,
        &witness_hash,
        previous.as_deref(),
    )?;
    let mut rows = Vec::new();
    for backend in backends {
        let (destination, body_json) = backend_destination_and_body(
            backend,
            &artifact_json,
            pubkey_b64,
            keystore,
        )?;
        let mut payload_json = serde_json::json!({
            "checkpoint_seq": checkpoint_seq,
            "backend": backend.name,
            "backend_kind": match &backend.kind {
                WitnessKind::Rekor { .. } => "rekor",
                WitnessKind::S3 { .. } => "s3",
            },
            "node_id": node_id,
            "artifact_json": artifact_json,
            "tsa_gen_time": tsa_gen_time,
            "witness_hash": witness_hash,
            "previous_witness_hash": previous,
            "checkpoint_root_hex": merkle_root_hex,
        });
        if let Some(obj) = payload_json.as_object_mut() {
            if let Some(extra) = body_json.as_object() {
                for (k, v) in extra {
                    obj.insert(k.clone(), v.clone());
                }
            }
        }
        rows.push(store.enqueue_outbox(
            outbox::KIND_WITNESS,
            &destination,
            &payload_json.to_string(),
            crate::store::now_unix(),
        )?);
    }
    Ok(rows)
}

/// Build the payload for one governance event and enqueue it
/// for publication to every configured backend. Enqueue-only,
/// like the checkpoint path: the caller (the recorder) must
/// never block or fail on this. Returns the outbox row ids,
/// one per backend. The chain link is the witness_hash of
/// the most recent earlier EVENT published to at least one
/// backend (null for the first); the event chain is
/// per-stream, ordered by leaf seq — it does not touch the
/// checkpoint chain. Empty backends → Ok(vec![]) (witness
/// off): the event is recorded, just not published.
pub fn queue_event_publication(
    store: &AuditStore,
    event: &str,
    node_id: &str,
    leaf_seq: i64,
    fields: &serde_json::Value,
    keystore: &dyn KeyStore,
    backends: &[WitnessBackend],
    required_witnesses: usize,
) -> Result<Vec<i64>, String> {
    let key = event_key(event, leaf_seq);
    // The chain link: the last published event's hash, or
    // null for the first publication. Read at enqueue time so
    // the signed payload commits to the chain.
    let previous = store.latest_published_event_hash(leaf_seq)?;
    let payload = build_event_payload(
        event,
        node_id,
        leaf_seq,
        fields,
        previous.as_deref(),
        keystore.algorithm_id(),
    );
    let (artifact, witness_hash) = sign_witness_payload(&payload, keystore)?;
    let pubkey_b64 = artifact
        .get("pubkey_b64")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "signed artifact has no pubkey_b64".to_string())?;
    let artifact_json = String::from_utf8(canonical_json(&artifact))
        .map_err(|e| format!("signed artifact is not UTF-8: {}", e))?;
    store.init_event_receipt(
        &key,
        leaf_seq,
        required_witnesses,
        &witness_hash,
        previous.as_deref(),
    )?;
    let mut rows = Vec::new();
    for backend in backends {
        let (destination, body_json) = backend_destination_and_body(
            backend,
            &artifact_json,
            pubkey_b64,
            keystore,
        )?;
        let mut payload_json = serde_json::json!({
            "event_key": key,
            "event": event,
            "leaf_seq": leaf_seq,
            "backend": backend.name,
            "backend_kind": match &backend.kind {
                WitnessKind::Rekor { .. } => "rekor",
                WitnessKind::S3 { .. } => "s3",
            },
            "node_id": node_id,
            "artifact_json": artifact_json,
            "witness_hash": witness_hash,
            "previous_witness_hash": previous,
        });
        if let Some(obj) = payload_json.as_object_mut() {
            if let Some(extra) = body_json.as_object() {
                for (k, v) in extra {
                    obj.insert(k.clone(), v.clone());
                }
            }
        }
        rows.push(store.enqueue_outbox(
            outbox::KIND_EVENT_WITNESS,
            &destination,
            &payload_json.to_string(),
            crate::store::now_unix(),
        )?);
    }
    Ok(rows)
}

/// The super-checkpoint witness payload (Item 11): the same
/// artifact model as a checkpoint payload, with `super_seq` /
/// `super_root_hex` in place of `checkpoint_seq` /
/// `merkle_root_hex`, and `previous_super_witness_hash`
/// chaining super artifacts in their own chain, separate
/// from the checkpoint and event chains. The auditor rebuilds
/// this payload from the super-head plus the dual-TSA
/// receipts, so the fields must be exactly what the
/// super-head carries -- nothing the auditor cannot
/// recompute.
pub fn build_super_witness_payload(
    node_id: &str,
    super_seq: i64,
    super_root_hex: &str,
    tsa_gen_time: i64,
    tsa_tokens: &serde_json::Value,
    previous_super_witness_hash: Option<&str>,
    algorithm_id: &str,
) -> serde_json::Value {
    serde_json::json!({
        "node_id": node_id,
        "super_seq": super_seq,
        "super_root_hex": super_root_hex,
        "tsa_gen_time": tsa_gen_time,
        "tsa_tokens": tsa_tokens,
        "previous_super_witness_hash": previous_super_witness_hash,
        "algorithm_id": algorithm_id,
    })
}

/// Build the payload from a signed super-head and enqueue it
/// for publication to every configured backend. Enqueue-only,
/// like the checkpoint path: the caller (the super cut) must
/// never block or fail on this. Returns the outbox row ids,
/// one per backend. The chain link is the witness_hash of
/// the most recent earlier super-checkpoint published to at
/// least one backend (null for the first); the quorum
/// skeleton is written first so the worker's per-backend
/// receipts have a shape to merge into. The outbox payload
/// carries the artifact, the chain link, and the backend
/// name -- never credentials (the S3 secret stays in the
/// dispatcher). Empty backends -> Ok(vec![]) (witness off):
/// the super-head is recorded, just not published.
pub fn queue_super_witness_publication(
    store: &AuditStore,
    super_seq: i64,
    signed_head: &serde_json::Value,
    keystore: &dyn KeyStore,
    tsa_tokens: &serde_json::Value,
    backends: &[WitnessBackend],
    required_witnesses: usize,
) -> Result<Vec<i64>, String> {
    let node_id = signed_head
        .get("node_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "signed super-head has no node_id".to_string())?;
    // The head stores the super-root base64; the payload
    // names it in hex, the form the auditor and the receipt
    // use.
    let root_b64 = signed_head
        .get("super_root")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "signed super-head has no super_root".to_string())?;
    let root_bytes = crate::base64_decode(root_b64)
        .map_err(|e| format!("signed super-head root does not decode: {}", e))?;
    let super_root_hex: String = root_bytes
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect();
    let tsa_gen_time = signed_head
        .get("timestamp_token")
        .and_then(|t| t.get("gen_time"))
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    // The chain link: the last published super artifact's
    // hash, or null for the first publication. Read at
    // enqueue time so the signed payload commits to the
    // chain.
    let previous = store.latest_published_super_witness_hash(super_seq)?;
    // Item 8: the payload's algorithm comes from the signed
    // head -- the shared source the auditor rebuilds from.
    let algorithm_id = signed_head
        .get("algorithm_id")
        .and_then(|v| v.as_str())
        .unwrap_or(crate::crypto::ALG_ED25519);
    let payload = build_super_witness_payload(
        node_id,
        super_seq,
        &super_root_hex,
        tsa_gen_time,
        tsa_tokens,
        previous.as_deref(),
        algorithm_id,
    );
    let (artifact, witness_hash) = sign_witness_payload(&payload, keystore)?;
    let pubkey_b64 = artifact
        .get("pubkey_b64")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "signed artifact has no pubkey_b64".to_string())?;
    let artifact_json = String::from_utf8(canonical_json(&artifact))
        .map_err(|e| format!("signed artifact is not UTF-8: {}", e))?;
    store.init_super_witness_receipt(
        super_seq,
        required_witnesses,
        &witness_hash,
        previous.as_deref(),
    )?;
    let mut rows = Vec::new();
    for backend in backends {
        let (destination, body_json) = backend_destination_and_body(
            backend,
            &artifact_json,
            pubkey_b64,
            keystore,
        )?;
        let mut payload_json = serde_json::json!({
            "super_seq": super_seq,
            "backend": backend.name,
            "backend_kind": match &backend.kind {
                WitnessKind::Rekor { .. } => "rekor",
                WitnessKind::S3 { .. } => "s3",
            },
            "node_id": node_id,
            "artifact_json": artifact_json,
            "tsa_gen_time": tsa_gen_time,
            "witness_hash": witness_hash,
            "previous_super_witness_hash": previous,
            "super_root_hex": super_root_hex,
        });
        if let Some(obj) = payload_json.as_object_mut() {
            if let Some(extra) = body_json.as_object() {
                for (k, v) in extra {
                    obj.insert(k.clone(), v.clone());
                }
            }
        }
        rows.push(store.enqueue_outbox(
            outbox::KIND_SUPER_WITNESS,
            &destination,
            &payload_json.to_string(),
            crate::store::now_unix(),
        )?);
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::SoftwareKeyStore;

    fn test_keystore() -> SoftwareKeyStore {
        SoftwareKeyStore::from_seed([0x42; 32], "test")
    }

    fn fixed_payload() -> serde_json::Value {
        build_witness_payload(
            "node-00",
            1,
            4,
            &"00".repeat(32),
            1_700_000_000,
            &serde_json::json!([]),
            None,
            crate::crypto::ALG_ED25519,
        )
    }

    #[test]
    fn signed_artifact_golden() {
        // Fixed payload + fixed key: the signature and the
        // witness hash are pinned, so a drift in the
        // canonicalization or the signing input is caught.
        // (The Python test pins the same values.) The payload
        // carries previous_witness_hash: null here — the first
        // published artifact has no predecessor.
        let ks = test_keystore();
        let (artifact, witness_hash) = sign_witness_payload(&fixed_payload(), &ks).unwrap();
        let sig = artifact["signature_b64"].as_str().unwrap();
        let pubkey = artifact["pubkey_b64"].as_str().unwrap();
        assert_eq!(
            sig,
            "NAba1fpCCxyBmBvHDrv/cFb2SJP/14+R/RCQkb4WXvYJK2Rh1KhSskyA35SKe9CC35e6G5y7aMlQHBeFOmyVDw=="
        );
        assert_eq!(witness_hash, "da2f4b8e4d2b6779faf889e9d4d32848bce9015ab9c6ae96bd023d526d40c973");
        // The pubkey is the 0x42 seed's verifying key.
        assert_eq!(
            pubkey,
            crate::base64_encode(&ks.public_key())
        );
        // The signature verifies over the payload's
        // canonical bytes under that key.
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&ks.public_key()).unwrap();
        let sig_bytes = crate::base64_decode(sig).unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes.try_into().unwrap());
        assert!(vk
            .verify_strict(&canonical_json(&fixed_payload()), &sig)
            .is_ok());
    }

    #[test]
    fn chain_link_changes_the_signature() {
        // The same checkpoint with a predecessor signs a
        // different payload: the chain link is covered by the
        // node signature, so a reordered artifact cannot be
        // passed off as the first.
        let ks = test_keystore();
        let chained = build_witness_payload(
            "node-00",
            1,
            4,
            &"00".repeat(32),
            1_700_000_000,
            &serde_json::json!([]),
            Some("aa".repeat(32).as_str()),
            crate::crypto::ALG_ED25519,
        );
        let (artifact, hash) = sign_witness_payload(&chained, &ks).unwrap();
        assert_ne!(
            artifact["signature_b64"].as_str().unwrap(),
            "NAba1fpCCxyBmBvHDrv/cFb2SJP/14+R/RCQkb4WXvYJK2Rh1KhSskyA35SKe9CC35e6G5y7aMlQHBeFOmyVDw=="
        );
        assert_ne!(hash, "da2f4b8e4d2b6779faf889e9d4d32848bce9015ab9c6ae96bd023d526d40c973");
    }

    #[test]
    fn dsse_body_shape() {
        let artifact = "{\"payload\":{\"checkpoint_seq\":1}}";
        let body = build_dsse_body(artifact, "c2ln", "cHVi");
        assert_eq!(body["kind"], "dsse");
        assert_eq!(body["apiVersion"], "0.0.1");
        let env_str = body["spec"]["proposedContent"]["envelope"]
            .as_str()
            .unwrap();
        // Golden: the envelope serializes compactly with keys
        // in serde_json's order (alphabetical — BTreeMap,
        // preserve_order is off). The Python auditor must
        // reproduce exactly these bytes for the envelopeHash
        // check: json.dumps(..., sort_keys=True,
        // separators=(',', ':')).
        assert_eq!(
            env_str,
            "{\"payload\":\"eyJwYXlsb2FkIjp7ImNoZWNrcG9pbnRfc2VxIjoxfX0=\",\"payloadType\":\"application/vnd.il2.witness+json\",\"signatures\":[{\"keyid\":\"\",\"sig\":\"c2ln\"}]}"
        );
        let env: serde_json::Value = serde_json::from_str(env_str).unwrap();
        assert_eq!(env["payloadType"], DSSE_PAYLOAD_TYPE);
        assert_eq!(
            crate::base64_decode(env["payload"].as_str().unwrap()).unwrap(),
            artifact.as_bytes()
        );
        assert_eq!(env["signatures"][0]["sig"], "c2ln");
        assert_eq!(env["signatures"][0]["keyid"], "");
        assert_eq!(body["spec"]["proposedContent"]["verifiers"][0], "cHVi");
    }

    #[test]
    fn pem_helper_round_trips_and_rejects_short_keys() {
        // 32-byte key 0x00..0x1f: the DER is the fixed SPKI
        // prefix + the key; the PEM wraps at 64 columns.
        let raw: Vec<u8> = (0u8..32).collect();
        let raw_b64 = crate::base64_encode(&raw);
        let pem_b64 = ed25519_spki_pem_b64(&raw_b64).unwrap();
        let pem = String::from_utf8(crate::base64_decode(&pem_b64).unwrap()).unwrap();
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
        assert!(pem.ends_with("-----END PUBLIC KEY-----\n"));
        let body_lines: Vec<&str> = pem.lines().collect();
        assert_eq!(body_lines.len(), 3); // header + 1 b64 line + footer
        assert_eq!(body_lines[1].len(), 60); // 44-byte DER -> 60 b64 chars
        let der = crate::base64_decode(body_lines[1]).unwrap();
        assert_eq!(der.len(), 44);
        assert_eq!(
            &der[..12],
            &[0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00]
        );
        assert_eq!(&der[12..], raw.as_slice());
        assert!(ed25519_spki_pem_b64(&crate::base64_encode(&[0u8; 31])).is_err());
        assert!(ed25519_spki_pem_b64(&crate::base64_encode(&[0u8; 33])).is_err());
        assert!(ed25519_spki_pem_b64("!!!not-base64!!!").is_err());
    }

    #[test]
    fn pae_is_byte_exact_with_non_ascii_payload() {
        // Payload with multi-byte UTF-8 + raw binary bytes:
        // the lengths are BYTE lengths (decimal ASCII), so a
        // char-counting implementation would frame this wrong.
        let payload: Vec<u8> = {
            let mut v = "caf\u{e9} ".as_bytes().to_vec();
            v.extend_from_slice(&[0x00, 0xFF, 0x80]);
            v
        };
        let ptype = "application/vnd.il2.witness+json";
        let pae = dsse_pae(ptype, &payload);
        let mut want = b"DSSEv1 ".to_vec();
        want.extend_from_slice(ptype.len().to_string().as_bytes());
        want.push(b' ');
        want.extend_from_slice(ptype.as_bytes());
        want.push(b' ');
        want.extend_from_slice(payload.len().to_string().as_bytes());
        want.push(b' ');
        want.extend_from_slice(&payload);
        assert_eq!(pae, want);
        assert_eq!(payload.len(), 9); // 6 UTF-8 bytes + 3 binary
        assert_eq!(ptype.len(), 32);
    }

    #[test]
    fn queue_enqueues_one_row_per_backend_and_writes_the_skeleton() {
        let store = AuditStore::open(":memory:").unwrap();
        let ks = test_keystore();
        let head = crate::checkpoint::checkpoint_head(
            "node-00",
            0,
            4,
            &[0u8; 32],
            None,
        );
        let signed = crate::checkpoint::sign_head(head, &ks).unwrap();
        let backends = vec![
            WitnessBackend {
                name: "rekor".to_string(),
                kind: WitnessKind::Rekor {
                    url: "https://example.invalid/rekor".to_string(),
                },
            },
            WitnessBackend {
                name: "s3".to_string(),
                kind: WitnessKind::S3 {
                    endpoint: "http://127.0.0.1:18082".to_string(),
                },
            },
        ];
        let rows = queue_witness_publication(
            &store,
            1,
            &signed,
            &ks,
            &serde_json::json!([]),
            &backends,
            2,
        )
        .unwrap();
        assert_eq!(rows.len(), 2);
        // The quorum skeleton is in place before any backend
        // answers: required 2, nothing successful yet, chain
        // link null for the first publication.
        let (_, wit) = store.checkpoint_receipts(1).unwrap().unwrap();
        let skeleton: serde_json::Value = serde_json::from_str(&wit.unwrap()).unwrap();
        assert_eq!(skeleton["required_witnesses"], 2);
        assert_eq!(skeleton["successful_witnesses"], serde_json::json!([]));
        assert!(skeleton["previous_witness_hash"].is_null());
        let claimed = store
            .claim_due_outbox(crate::store::now_unix(), 10)
            .unwrap();
        assert_eq!(claimed.len(), 2);
        let by_backend: std::collections::HashMap<String, serde_json::Value> = claimed
            .iter()
            .map(|row| {
                let p: serde_json::Value =
                    serde_json::from_str(&row.payload_json).unwrap();
                (p["backend"].as_str().unwrap().to_string(), p)
            })
            .collect();
        let rekor = &by_backend["rekor"];
        assert_eq!(rekor["checkpoint_seq"], 1);
        assert_eq!(rekor["checkpoint_root_hex"], "00".repeat(32));
        // The Rekor entry is DSSE: the envelope payload is the
        // artifact bytes, and their SHA-256 is the artifact hash.
        let payload_built = build_witness_payload(
            "node-00",
            1,
            4,
            &"00".repeat(32),
            0,
            &serde_json::json!([]),
            None,
            crate::crypto::ALG_ED25519,
        );
        let (_, want_hash) = sign_witness_payload(&payload_built, &ks).unwrap();
        let env_str = rekor["rekor_body"]["spec"]["proposedContent"]["envelope"]
            .as_str()
            .unwrap();
        let env: serde_json::Value = serde_json::from_str(env_str).unwrap();
        assert_eq!(env["payloadType"], DSSE_PAYLOAD_TYPE);
        let payload_bytes =
            crate::base64_decode(env["payload"].as_str().unwrap()).unwrap();
        assert_eq!(
            String::from_utf8(payload_bytes.clone()).unwrap(),
            rekor["artifact_json"].as_str().unwrap()
        );
        let digest = Sha256::digest(&payload_bytes);
        let got_hash: String =
            digest.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(got_hash, want_hash);
        assert_eq!(rekor["witness_hash"], want_hash);
        assert_eq!(skeleton["witness_hash"], want_hash);
        // The S3 row carries the same artifact, not a second
        // signature: one artifact, one hash, two backends.
        let s3 = &by_backend["s3"];
        assert_eq!(s3["witness_hash"], want_hash);
        assert_eq!(s3["artifact_json"], rekor["artifact_json"]);
        assert!(s3["previous_witness_hash"].is_null());
        // A second checkpoint's enqueue links to the first
        // — but only once the first is published: with no
        // receipts yet the link stays null.
        let head2 = crate::checkpoint::checkpoint_head(
            "node-00",
            0,
            8,
            &[1u8; 32],
            None,
        );
        let signed2 = crate::checkpoint::sign_head(head2, &ks).unwrap();
        let rows2 = queue_witness_publication(
            &store,
            2,
            &signed2,
            &ks,
            &serde_json::json!([]),
            &backends,
            2,
        )
        .unwrap();
        assert_eq!(rows2.len(), 2);
        let (_, wit2) = store.checkpoint_receipts(2).unwrap().unwrap();
        let skel2: serde_json::Value = serde_json::from_str(&wit2.unwrap()).unwrap();
        assert!(skel2["previous_witness_hash"].is_null());
        // Record a Rekor receipt for checkpoint 1, then the
        // next enqueue links to it.
        store
            .record_witness_receipt(
                1,
                "rekor",
                &serde_json::json!({"backend": "rekor", "witness_hash": want_hash}).to_string(),
            )
            .unwrap();
        let head3 = crate::checkpoint::checkpoint_head(
            "node-00",
            0,
            12,
            &[2u8; 32],
            None,
        );
        let signed3 = crate::checkpoint::sign_head(head3, &ks).unwrap();
        queue_witness_publication(
            &store,
            3,
            &signed3,
            &ks,
            &serde_json::json!([]),
            &backends,
            2,
        )
        .unwrap();
        let (_, wit3) = store.checkpoint_receipts(3).unwrap().unwrap();
        let skel3: serde_json::Value = serde_json::from_str(&wit3.unwrap()).unwrap();
        assert_eq!(skel3["previous_witness_hash"], want_hash);
    }

    #[test]
    fn event_artifact_golden() {
        // Fixed QUORUM_REVOCATION payload + fixed key: the
        // signature and the witness hash are pinned, so a
        // drift in the event canonicalization or the signing
        // input is caught. (The Python test pins the same
        // values.) The payload carries
        // previous_witness_hash: null here — the first
        // published event has no predecessor.
        let ks = test_keystore();
        let fields = serde_json::json!({
            "suspect_node_id": "a1".repeat(32),
            "attestations": 3,
            "needed": 3,
            "output_hash": crate::base64_encode(&[0u8; 32]),
            "policy_fingerprint": "test-policy",
        });
        let payload = build_event_payload(
            "QUORUM_REVOCATION", "node-00", 42, &fields, None,
            crate::crypto::ALG_ED25519,
        );
        assert_eq!(payload["event"], "QUORUM_REVOCATION");
        assert_eq!(payload["leaf_seq"], 42);
        assert!(payload["previous_witness_hash"].is_null());
        let (artifact, witness_hash) = sign_witness_payload(&payload, &ks).unwrap();
        assert_eq!(
            artifact["signature_b64"].as_str().unwrap(),
            "pvBkAkwJ65nG3T+oJigXd44ze0oqBMYk1YmLNiJ4TYLbB5XShrhHcTjeHslqy5GEf3DspsfsmexiVL38MEtqCA=="
        );
        assert_eq!(
            witness_hash,
            "18b9ca89c0a2aee73960b3f3f4d8484e78d7e927eb6f4a1ee39698324e16a225"
        );
    }

    #[test]
    fn event_chain_link_changes_the_signature() {
        // The same event with a predecessor signs a different
        // payload: the chain link is covered by the node
        // signature, so a reordered event cannot be passed
        // off as the first.
        let ks = test_keystore();
        let fields = serde_json::json!({
            "suspect_node_id": "a1".repeat(32),
            "attestations": 3,
            "needed": 3,
            "output_hash": crate::base64_encode(&[0u8; 32]),
            "policy_fingerprint": "test-policy",
        });
        let chained = build_event_payload(
            "QUORUM_REVOCATION",
            "node-00",
            42,
            &fields,
            Some("aa".repeat(32).as_str()),
            crate::crypto::ALG_ED25519,
        );
        let (artifact, hash) = sign_witness_payload(&chained, &ks).unwrap();
        assert_ne!(
            artifact["signature_b64"].as_str().unwrap(),
            "pvBkAkwJ65nG3T+oJigXd44ze0oqBMYk1YmLNiJ4TYLbB5XShrhHcTjeHslqy5GEf3DspsfsmexiVL38MEtqCA=="
        );
        assert_ne!(
            hash,
            "18b9ca89c0a2aee73960b3f3f4d8484e78d7e927eb6f4a1ee39698324e16a225"
        );
    }

    #[test]
    fn queue_event_enqueues_one_row_per_backend_and_writes_the_skeleton() {
        let store = AuditStore::open(":memory:").unwrap();
        let ks = test_keystore();
        let backends = vec![
            WitnessBackend {
                name: "rekor".to_string(),
                kind: WitnessKind::Rekor {
                    url: "https://example.invalid/rekor".to_string(),
                },
            },
            WitnessBackend {
                name: "s3".to_string(),
                kind: WitnessKind::S3 {
                    endpoint: "http://127.0.0.1:18082".to_string(),
                },
            },
        ];
        let fields = serde_json::json!({
            "suspect_node_id": "a1".repeat(32),
            "attestations": 3,
            "needed": 3,
            "output_hash": crate::base64_encode(&[0u8; 32]),
            "policy_fingerprint": "test-policy",
        });
        let rows = queue_event_publication(
            &store,
            "QUORUM_REVOCATION",
            "node-00",
            42,
            &fields,
            &ks,
            &backends,
            2,
        )
        .unwrap();
        assert_eq!(rows.len(), 2);
        let (leaf_seq, receipt) = store
            .event_receipt("QUORUM_REVOCATION:42")
            .unwrap()
            .unwrap();
        assert_eq!(leaf_seq, 42);
        let skeleton: serde_json::Value =
            serde_json::from_str(&receipt).unwrap();
        assert_eq!(skeleton["required_witnesses"], 2);
        assert_eq!(skeleton["successful_witnesses"], serde_json::json!([]));
        assert!(skeleton["previous_witness_hash"].is_null());
        let want_hash = skeleton["witness_hash"].as_str().unwrap().to_string();
        let claimed = store
            .claim_due_outbox(crate::store::now_unix(), 10)
            .unwrap();
        assert_eq!(claimed.len(), 2);
        for row in &claimed {
            assert_eq!(row.kind, crate::outbox::KIND_EVENT_WITNESS);
            let p: serde_json::Value =
                serde_json::from_str(&row.payload_json).unwrap();
            assert_eq!(p["event_key"], "QUORUM_REVOCATION:42");
            assert_eq!(p["leaf_seq"], 42);
            assert_eq!(p["witness_hash"], want_hash);
        }
        // A second event's enqueue links to nothing until the
        // first is published.
        queue_event_publication(
            &store,
            "KEY_REVOCATION",
            "node-00",
            43,
            &serde_json::json!({
                "compromised_key_id": "k1",
                "compromised_key_sha256": "b2".repeat(32),
                "reason": "lost",
                "revoking_admin_identity": "op-1",
                "containment_action": "deny",
            }),
            &ks,
            &backends,
            2,
        )
        .unwrap();
        let (_, receipt2) = store
            .event_receipt("KEY_REVOCATION:43")
            .unwrap()
            .unwrap();
        let skel2: serde_json::Value = serde_json::from_str(&receipt2).unwrap();
        assert!(skel2["previous_witness_hash"].is_null());
        // Record a Rekor receipt for the first event, then the
        // next enqueue links to it — the event chain is
        // per-stream, ordered by leaf seq.
        store
            .record_event_receipt(
                "QUORUM_REVOCATION:42",
                "rekor",
                &serde_json::json!({
                    "backend": "rekor",
                    "witness_hash": want_hash,
                    "leaf_seq": 42,
                })
                .to_string(),
            )
            .unwrap();
        queue_event_publication(
            &store,
            "NODE_ADDED",
            "node-00",
            44,
            &serde_json::json!({
                "node_id_hex": "c3".repeat(32),
                "public_key_b64": crate::base64_encode(&[0xA1; 32]),
                "public_key_sha256": "d4".repeat(32),
                "added_by": "operator-1",
                "reason": "peer joined",
                "operator_signature_b64": serde_json::Value::Null,
            }),
            &ks,
            &backends,
            2,
        )
        .unwrap();
        let (_, receipt3) = store.event_receipt("NODE_ADDED:44").unwrap().unwrap();
        let skel3: serde_json::Value = serde_json::from_str(&receipt3).unwrap();
        assert_eq!(skel3["previous_witness_hash"], want_hash);
    }

    #[test]
    fn backends_parse_and_reject() {
        // Env vars are process-global and tests run in
        // parallel, so every env assertion in this module
        // lives in this one test, run in order.
        // Unset in the test process: the witness is off.
        std::env::remove_var("IL2_WITNESS_BACKENDS");
        std::env::remove_var("IL2_WITNESS_BACKEND");
        assert!(witness_backends_from_env().unwrap().is_empty());
        assert!(!witness_enabled());
        std::env::remove_var("IL2_WITNESS_BACKENDS");
        std::env::set_var("IL2_WITNESS_BACKEND", "rekor");
        let backends = witness_backends_from_env().unwrap();
        assert_eq!(backends.len(), 1);
        assert_eq!(backends[0].name, "rekor");
        // A list with two Rekor endpoints names the second.
        std::env::set_var(
            "IL2_WITNESS_BACKENDS",
            "rekor=https://a.invalid/r,rekor=https://b.invalid/r",
        );
        let backends = witness_backends_from_env().unwrap();
        assert_eq!(backends.len(), 2);
        assert_eq!(backends[0].name, "rekor");
        assert_eq!(backends[1].name, "rekor#2");
        // Unknown kind is an error, not a silent no-op.
        std::env::set_var("IL2_WITNESS_BACKENDS", "carrier-pigeon");
        assert!(witness_backends_from_env().is_err());
        // s3 without an endpoint is an error.
        std::env::set_var("IL2_WITNESS_BACKENDS", "s3");
        std::env::remove_var("IL2_WITNESS_S3_ENDPOINT");
        assert!(witness_backends_from_env().is_err());
        std::env::remove_var("IL2_WITNESS_BACKENDS");
        std::env::remove_var("IL2_WITNESS_BACKEND");
    }
}
