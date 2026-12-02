// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! Fleet gossip wire protocol: binary `FleetCheckpoint` and
//! `VaccineEnvelope` (David's structs, 2026-11-12), serde +
//! postcard, Ed25519-signed, verify-then-quarantine.
//!
//! Confirmed readings (David 2026-11-12):
//! 1. The binary format is a second, gossip-only format. The
//!    JSON checkpoint head (`checkpoint.rs`, byte-identical to
//!    Python `FleetNode.checkpoint()`) stays untouched — it is
//!    what the Python auditor consumes, verified live.
//! 2. Q32 is Q16.16 signed i32, scale 65536. `f_total` is the
//!    cumulative hardening factor, `eps` is the current
//!    Lyapunov boundary: baseline 0.30 (the governor's
//!    `epsilon_threshold`), widening to 2.50 max
//!    under stress. NOTE: the Python containment Directive's
//!    `epsilon_initial` is 0.80 — a different layer's value,
//!    calibrated to a different distance function (see the
//!    tiered-boundary note below). The checkpoint's eps tracks
//!    the governor's boundary, not the Directive's. Aligned
//!    2026-11-17 to 0.30 (David authorized): the original
//!    fixed governor used 0.209 before the alignment, and
//!    0.209 false-trips on confident-but-correct output.
//!
//!    Tiered boundaries (measured 2026-11-16, see
//!    `test_il2_epsilon_sweep.py`): the three epsilons are NOT
//!    stages on one ruler. Each layer thresholds its own
//!    distance function, with its own fixed point and axes,
//!    so the numbers are not comparable across layers. The
//!    hierarchy is architectural, not numeric:
//!    - Inner, streaming governor (fixed threshold): 0.30 in
//!      all shipping governors (v2/v3/v4 and the fixed
//!      governor since the 2026-11-17 alignment; the
//!      original fixed governor used 0.209 before that).
//!      0.209 false-trips on confident-but-correct output
//!      (distance ~0.27 from the entropy axis alone);
//!      0.30 clears the whole benign band and still trips
//!      borderline drift (semantic distance >= 0.30) and
//!      hostile input at grace 6.
//!    - Outer, containment / fleet (adaptive): 0.80 at rest,
//!      expanding +0.10 per trip to 2.50 max, decaying
//!      -0.02 per normal step back to 0.80. Its distance
//!      floor is ~0.54 (its fixed point expects risk 0 and
//!      confidence 1.0, but the missing-logprob defaults give
//!      risk 0.20 and confidence 0.50), so 0.209 or 0.30 as
//!      its epsilon_initial would trip on ideal input.
//!      0.80 sits ~0.26 above that floor and below hostile
//!      input (~1.85). Do not force the three values into
//!      one number: changing one changes that layer's
//!      governance behaviour, and the containment's value
//!      cannot be the governor's.
//! 3. A vaccine is verify-then-quarantine. The receiver
//!    validates the checkpoint signature, the 3-of-5 quorum,
//!    expiry, and sequence freshness, adopting the source as
//!    a comparison reference. On divergence it quarantines
//!    and preserves the local tree — never a silent overwrite.
//!    RFC 3161 sits alongside as the absolute timestamp
//!    anchor; the vaccine does not replace it.
//!
//! Wire format: serde + postcard (David's call — compact,
//! deterministic for these fixed types). One encoding serves
//! both the wire and the signature: the canonical bytes are
//! the postcard encoding of the unsigned view (all fields
//! except the signature), so the wire bytes of a checkpoint
//! are its canonical bytes followed by the 64 signature
//! bytes. The quorum message is the postcard encoding of the
//! unsigned envelope (source checkpoint + issued_at +
//! expires_at, quorum signatures excluded).
//!
//! Field derivations (confirmed): `observed_models_root` is
//! the Merkle root over the sorted set of distinct reported
//! model ids from DECISION/MARKED leaves (leaf = the
//! spine's `leaf_hash` of the id's UTF-8 bytes); `node_id`
//! is SHA-256 of the string node id; `policy_hash` is
//! SHA-256 of the policy fingerprint string.
//!
//! The gossip listener (`serve_gossip`) is opt-in: it binds
//! only when `IL2_GOSSIP_ADDR` is set. Frames are
//! `[u32 LE length][u8 kind][postcard payload]` with
//! `0 = VaccineEnvelope`, `1 = PeerAttestationMsg`; the
//! listener replies with one outcome byte (0 accepted,
//! 1 rejected, 2 quarantine — for an attestation, 2 means
//! this attestation reached the revocation threshold and a
//! new quorum revocation was recorded). An unknown kind
//! byte, or a frame without a kind byte (the pre-attestation
//! format), is rejected, never mis-parsed.
//!
//! Peer attestation is ENFORCED (2026-11-16, David: "Yes,
//! build it" on the peer-attestation spec). It closes the
//! gap in vector 1 (threshold consensus): the envelope is
//! already quorum-signed 3-of-5 before divergence is even
//! considered, but no node could tell its peers "I
//! independently verified this suspect diverged", and no
//! Rust leaf could carry breach "QUORUM_REVOCATION" — in
//! Python that breach means >= 0.60 of active peers
//! attested, and a single divergent envelope is not that.
//! The transport:
//!   * A node emits an attestation ONLY after its own
//!     `handle_envelope` found that suspect divergent
//!     (`attest_divergence` refuses otherwise — no
//!     transitive attestation; a forged divergence cannot
//!     cascade). Emission builds the signed message and,
//!     when `IL2_FLEET_PEER_ADDRS` is configured,
//!     broadcasts it automatically (2026-11-16, David:
//!     "Do the broadcast"): the attestation is sent to
//!     every configured peer address except the suspect,
//!     this node itself, and locally denylisted nodes,
//!     in a detached thread, best-effort — a peer that
//!     is down or slow never changes the envelope
//!     outcome (the quarantine is already recorded) and
//!     never blocks the listener. Without peer
//!     addresses configured there is no broadcast and
//!     delivery stays manual (gossip_sender fixture /
//!     operator tooling).
//!   * The receiver verifies before counting: the attester
//!     must be a member — in `IL2_FLEET_NODES` or active
//!     on the union walk (dynamic membership, spec D1) —
//!     not denylisted, not the receiver itself, and not
//!     the suspect; the signature must verify under the
//!     attester's registered pubkey; a duplicate (attester
//!     + suspect + failure_kind) counts once. Anything
//!     failing is dropped, never counted, never stored.
//!     Item 3b adds one more gate: an attester the spine
//!     has removed (seen in a membership leaf, no longer
//!     active) is rejected even when the config still
//!     lists it, and does not count toward the revocation
//!     threshold denominator — a removed node can no longer
//!     attest, so counting it would make a later threshold
//!     unreachable.
//!   * Attestations live in the `attestations` store table
//!     (mutable peer state, like `gossip_peers` — not
//!     spine leaves; the spine records only the quarantine
//!     outcome). Restored on startup, so a restart does
//!     not reset a count. No expiry (Python parity);
//!     clearing is operator-action-only — a suspect that
//!     later presents a verified in-sync checkpoint leaves
//!     stale attestations counted against it (fail-closed
//!     default, documented in the spec).
//!   * Threshold: `need = ceil(0.60 x active peers
//!     excluding the suspect)`, where active peers are the
//!     configured `IL2_FLEET_NODES` UNION the union walk's
//!     admitted set (dynamic membership, spec D4) minus the
//!     suspect, minus locally denylisted nodes, minus the
//!     receiver itself (its own attestation is dropped on
//!     receipt, so it can never count toward its own
//!     threshold — including it would raise the bar by a
//!     vote that can never arrive). Rust has no "partitioned"
//!     concept yet; a node that never gossips simply never
//!     attests, which raises the bar — a liveness limit,
//!     not silently papered over.
//!   * On reaching threshold the receiver appends a
//!     QUARANTINED leaf with breach "QUORUM_REVOCATION"
//!     (now legitimate — it IS quorum-attested), signs a
//!     trip manifest (kind "quorum_revocation", with the
//!     attestations count and the needed threshold) served
//!     at GET /audit/quarantine alongside the existing
//!     manifest, and denylists the suspect locally. The
//!     node keeps governing — observer-only, as with the
//!     2026-11-14 quarantine decision. No self-halt:
//!     receiver-side revocation only (a compromised 60%
//!     quorum could otherwise halt a healthy node);
//!     self-halt is a separate, explicit decision later.
//!     No fleet-wide revocation broadcast: each peer
//!     counts independently, so there is no separate
//!     revocation message to design.
//!
//! Root-witness stream (2026-11-16, David: "Build both,
//! witness stream first"). Closes the pre-timestamp
//! window from the witness side: after EVERY leaf commit
//! the node signs (node_id, leaf_count, root) with its
//! KeyStore key and streams the `RootWitness` frame
//! (kind byte 2) to every configured peer address except
//! itself and denylisted nodes, in a detached thread,
//! best-effort — a slow KeyStore or a down peer can never
//! stall a commit. The receiver remembers the last
//! (count, root) per source in the `witness_peers` store
//! table (mutable peer state, not a leaf). A later claim
//! of a DIFFERENT root at the SAME count is a provable
//! fork — the source rewrote history and re-committed —
//! and quarantines the source immediately (WITNESS_FORK
//! leaf + signed manifest + denylist), no quorum needed.
//! A higher count is recorded; a lower count is stale
//! and dropped. Honest limit: the receiver keeps only
//! the last witnessed head, so it cannot judge an old
//! claim, and it cannot verify that a higher count
//! extends the witnessed head without the leaves — the
//! witness proves the source SAID this root at this
//! count, and a same-count contradiction proves the fork.
//! Without peer addresses there is no witness stream.
//!
//! Canonical bytes for attestations are the postcard
//! encoding of the unsigned view, the same discipline as
//! `FleetCheckpoint` / `VaccineEnvelope` — NOT Python's
//! JSON canonical bytes: Python's `sign_attestation`
//! signs string node ids, while the Rust gossip wire
//! identifies nodes by SHA-256 hashes, so the two
//! functions cannot share signed bytes. The cross-track
//! golden instead proves both languages agree on the
//! postcard bytes (the Python test hand-encodes them).
//!
//!
//! Quarantine is ENFORCED, not merely observed (2026-11-14,
//! David: "Yes to the recommended set"). On a verified
//! divergence the listener:
//!   1. appends a QUARANTINED leaf to the local spine (the
//!      spine is extended, never rewritten — the pre-divergence
//!      prefix is preserved and still proves);
//!   2. signs a trip manifest with the node's KeyStore key
//!      and persists it in the `quarantines` table
//!      (append-only), served at GET /audit/quarantine;
//!   3. denylists the source node id locally (the
//!      `gossip_denylist` table): later envelopes from that
//!      source are rejected without verification.
//!
//! Spine removal is enforced the same way, asymmetrically
//! (item 3b, 2026-11-18): an envelope, attestation, or witness
//! from a node the spine has removed (named by a membership
//! leaf, no longer active) is rejected even when the config
//! still lists it. A node the spine never saw is untouched —
//! additions stay config-gated, so a slow node never rejects
//! a legitimate peer it has not recorded yet. The removed set
//! is cached by leaf count on the gossip state.
//! The node keeps governing throughout (observer-only halt
//! scope): a single divergent envelope is not proof the
//! source is compromised, and halting on it would let an
//! attacker halt nodes by flooding fake divergence. The
//! runtime state carries `quarantined: bool` and the latest
//! `quarantine_manifest`, restored from the store on
//! startup, so the flag survives a restart. Hard reset on
//! quarantine and token revocation are NOT built: there is
//! no participation-token system in the Rust sidecar yet
//! (local denylist at most). Peer attestation of a
//! divergence (the quorum revocation above) is the
//! fleet-wide revocation signal — there is no separate
//! revocation broadcast message, by design: each peer
//! counts independently.
//!
//! Honesty on the leaf: the Python fleet's QUARANTINED leaf
//! carries breach "QUORUM_REVOCATION" — peer-attested
//! revocation at >= 0.60 of active peers. A single divergent
//! gossip envelope is NOT a quorum revocation, so the Rust
//! leaf uses breach "GOSSIP_DIVERGENCE" (event stays
//! QUARANTINED, the shape the Python auditor recognises and
//! skips in its grace replay). The governor's k/epsilon are
//! not carried: they are drift-governance state, not
//! divergence evidence, and the auditor does not check them
//! on non-DECISION leaves.
//!
//! Comparison honesty: two nodes are comparable only on the
//! fields that are comparable. `policy_hash` is always
//! compared (a different policy is divergence at any leaf
//! count). `local_root` and `observed_models_root` are
//! compared only when the leaf counts match — different
//! counts mean different trees, not an attack (standing
//! correction: different roots are not an attack signal).
//! `f_total`/`eps` are recorded as reference values, not
//! compared: the Rust sidecar does not yet track the
//! containment adaptation state, so there is no live local
//! value to compare against (follow-up).

use crate::keystore::KeyStore;
use crate::merkle;
use crate::merkle::{canonical_bytes, cval_from_json};
use crate::store::AuditStore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Q32: Q16.16 signed fixed point, scale 65536. Covers
/// eps 0.30–2.50 and f_total up to ~32767.
pub type Q32 = i32;
pub const Q32_SCALE: i32 = 65_536;

/// The Lyapunov boundary baseline: the governor's
/// `epsilon_threshold` (0.30, aligned 2026-11-17 from the
/// original fixed governor's 0.209 on David's authorization;
/// the shipping governors already used 0.30).
/// 0.30 * 65536 = 19660.8.
pub const EPSILON_BASELINE_Q32: Q32 = 19_661;
/// The Lyapunov boundary maximum under stress (2.50).
pub const EPSILON_MAX_Q32: Q32 = 163_840;

/// Quorum threshold: 3 of the fleet authority set (5).
pub const QUORUM_THRESHOLD: usize = 3;

/// Attestations needed to revoke a suspect:
/// ceil(0.60 x active peers), in exact integer math
/// (ceil(3n/5) = (3n + 4) / 5 — no float, so the
/// boundary is unambiguous at every fleet size).
/// n=4 -> 3, n=5 -> 3, n=1 -> 1, n=0 -> 0 (a zero
/// threshold never fires on its own: the caller must
/// still require a counted attestation).
pub fn quorum_needed(active_peers: usize) -> usize {
    (3 * active_peers + 4) / 5
}

/// Convert a float to Q32, rounding to nearest. Fail-closed
/// on NaN, infinity, or a value outside the Q16.16 range.
pub fn q32_from_f64(f: f64) -> Result<Q32, String> {
    if !f.is_finite() {
        return Err(format!("Q32: not a finite number: {}", f));
    }
    let scaled = (f * Q32_SCALE as f64).round();
    if scaled < i32::MIN as f64 || scaled > i32::MAX as f64 {
        return Err(format!("Q32: {} is outside the Q16.16 range", f));
    }
    Ok(scaled as Q32)
}

pub fn q32_to_f64(q: Q32) -> f64 {
    q as f64 / Q32_SCALE as f64
}

/// SHA-256 of the string node id (e.g. "sidecar-01").
pub fn node_id_from_str(id: &str) -> [u8; 32] {
    Sha256::digest(id.as_bytes()).into()
}

/// SHA-256 of the policy fingerprint string.
pub fn policy_hash_from_str(fingerprint: &str) -> [u8; 32] {
    Sha256::digest(fingerprint.as_bytes()).into()
}

/// Merkle root over the sorted set of distinct reported
/// model ids, plus the set size. Leaf = the spine's
/// `leaf_hash` of the id's UTF-8 bytes. An empty set roots
/// to the spine's empty hash (SHA-256 of "").
pub fn observed_models_root(model_ids: &[&str]) -> ([u8; 32], u32) {
    let mut ids: Vec<&str> = model_ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    let hashes: Vec<[u8; 32]> = ids
        .iter()
        .map(|id| merkle::leaf_hash(id.as_bytes()))
        .collect();
    (merkle::merkle_root(&hashes), ids.len() as u32)
}

/// Distinct reported model ids from a store's DECISION /
/// MARKED leaves (the model-id leaf field, 2026-11-11).
/// Leaves without a model (scope denial, quarantine,
/// malformed, upstream error) contribute nothing.
pub fn observed_models_from_store(store: &AuditStore) -> Result<Vec<String>, String> {
    let n = store.leaf_count()?;
    let mut out: Vec<String> = Vec::new();
    for seq in 0..n {
        let leaf = store.leaf(seq)?;
        if let Some(m) = leaf.get("model").and_then(|v| v.as_str()) {
            out.push(m.to_string());
        }
    }
    Ok(out)
}

/// Binary fleet checkpoint: the gossip form of a checkpoint
/// head. Same evidence as the JSON head, in a compact
/// fixed layout for high-throughput gossip between sidecars.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetCheckpoint {
    pub node_id: [u8; 32],
    pub issued_at_ns: u64,
    pub envelope_seq: u64,
    pub local_root: [u8; 32],
    pub leaf_count: u64,
    pub observed_models_root: [u8; 32],
    pub observed_models_count: u32,
    pub f_total: Q32,
    pub eps: Q32,
    pub policy_hash: [u8; 32],
    /// Signature algorithm discriminant (Item 8): 1 =
    /// ed25519, 2 = ed448. Trailing so the wire prefix is
    /// stable; the signature covers it (it is in the
    /// unsigned view below).
    pub algorithm: u8,
    #[serde(with = "serde_big_array::BigArray")]
    pub signature: [u8; 64],
}

/// The unsigned view: everything the signature covers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct FleetCheckpointUnsigned {
    node_id: [u8; 32],
    issued_at_ns: u64,
    envelope_seq: u64,
    local_root: [u8; 32],
    leaf_count: u64,
    observed_models_root: [u8; 32],
    observed_models_count: u32,
    f_total: Q32,
    eps: Q32,
    policy_hash: [u8; 32],
    algorithm: u8,
}

impl FleetCheckpoint {
    /// Canonical bytes: the postcard encoding of the
    /// unsigned view. This is what the Ed25519 signature
    /// covers, and a strict prefix of the wire encoding.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, String> {
        let unsigned = FleetCheckpointUnsigned {
            node_id: self.node_id,
            issued_at_ns: self.issued_at_ns,
            envelope_seq: self.envelope_seq,
            local_root: self.local_root,
            leaf_count: self.leaf_count,
            observed_models_root: self.observed_models_root,
            observed_models_count: self.observed_models_count,
            f_total: self.f_total,
            eps: self.eps,
            policy_hash: self.policy_hash,
            algorithm: self.algorithm,
        };
        postcard::to_allocvec(&unsigned).map_err(|e| format!("postcard encode failed: {}", e))
    }

    /// Encode the full checkpoint (signature included) for
    /// the wire.
    pub fn to_wire(&self) -> Result<Vec<u8>, String> {
        postcard::to_allocvec(self).map_err(|e| format!("postcard encode failed: {}", e))
    }

    pub fn from_wire(bytes: &[u8]) -> Result<Self, String> {
        postcard::from_bytes(bytes).map_err(|e| format!("postcard decode failed: {}", e))
    }

    /// Sign the canonical bytes with the node's KeyStore
    /// key, storing the signature. Any previous signature
    /// is replaced (the canonical bytes exclude it).
    pub fn sign(&mut self, keystore: &dyn KeyStore) -> Result<(), String> {
        // Item 8: the algorithm is stamped from the signing
        // key before the canonical bytes are computed, so
        // the signature covers it.
        self.algorithm = crate::crypto::discriminant_from_id(keystore.algorithm_id())
            .unwrap_or(crate::crypto::ALG_ED25519_U8);
        let canonical = self.canonical_bytes()?;
        self.signature = keystore.sign(&canonical).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Verify the signature against the source node's
    /// public key, dispatching on the checkpoint's
    /// `algorithm` discriminant (Item 8). A bad key, a
    /// tampered field, or an unknown algorithm fails.
    pub fn verify_signature(&self, public_key: &[u8; 32]) -> bool {
        let Ok(canonical) = self.canonical_bytes() else {
            return false;
        };
        let Some(id) = crate::crypto::id_from_discriminant(self.algorithm) else {
            return false;
        };
        crate::crypto::verify(Some(id), public_key, &canonical, &self.signature).is_ok()
    }
}

/// One authority's signature over the quorum message:
/// the authority's public key, its signature, and the
/// signature algorithm discriminant (Item 8: 1 = ed25519,
/// 2 = ed448). Encodes on the wire as the
/// `([u8; 32], [u8; 64])` tuple in David's struct plus the
/// trailing discriminant; the named struct exists only
/// because serde's derive covers arrays up to [u8; 32] and
/// the 64-byte signature needs BigArray.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumSignature {
    pub authority: [u8; 32],
    #[serde(with = "serde_big_array::BigArray")]
    pub signature: [u8; 64],
    pub algorithm: u8,
}

/// A quorum-attested checkpoint: the fleet's vaccine. The
/// source checkpoint, signed by M of N fleet authority
/// keys, with a validity window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaccineEnvelope {
    pub source_checkpoint: FleetCheckpoint,
    pub source_quorum_signatures: Vec<QuorumSignature>,
    pub issued_at_ns: u64,
    pub expires_at_ns: u64,
}

/// The unsigned view: everything the quorum signs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct VaccineEnvelopeUnsigned {
    source_checkpoint: FleetCheckpoint,
    issued_at_ns: u64,
    expires_at_ns: u64,
}

impl VaccineEnvelope {
    /// The quorum message: the postcard encoding of the
    /// unsigned envelope. Each authority signs this.
    pub fn quorum_message(&self) -> Result<Vec<u8>, String> {
        let unsigned = VaccineEnvelopeUnsigned {
            source_checkpoint: self.source_checkpoint.clone(),
            issued_at_ns: self.issued_at_ns,
            expires_at_ns: self.expires_at_ns,
        };
        postcard::to_allocvec(&unsigned).map_err(|e| format!("postcard encode failed: {}", e))
    }

    pub fn to_wire(&self) -> Result<Vec<u8>, String> {
        postcard::to_allocvec(self).map_err(|e| format!("postcard encode failed: {}", e))
    }

    pub fn from_wire(bytes: &[u8]) -> Result<Self, String> {
        postcard::from_bytes(bytes).map_err(|e| format!("postcard decode failed: {}", e))
    }

    /// Attach one authority's signature over the quorum
    /// message. The caller supplies the authority's
    /// KeyStore (tests sign with software keys).
    pub fn add_quorum_signature(
        &mut self,
        authority_pubkey: [u8; 32],
        keystore: &dyn KeyStore,
    ) -> Result<(), String> {
        let msg = self.quorum_message()?;
        let sig = keystore.sign(&msg).map_err(|e| e.to_string())?;
        self.source_quorum_signatures.push(QuorumSignature {
            authority: authority_pubkey,
            signature: sig,
            algorithm: crate::crypto::discriminant_from_id(keystore.algorithm_id())
                .unwrap_or(crate::crypto::ALG_ED25519_U8),
        });
        Ok(())
    }
}

/// A peer's signed claim that a suspect node failed
/// verification. Mirrors Python's `PeerAttestation`
/// (`il2_fleet.py`): the same four failure kinds, the
/// same dedupe key (attester + suspect + kind), the same
/// 0.60 threshold — adapted to the Rust wire: node ids
/// are SHA-256 hashes (as in `FleetCheckpoint`), and the
/// canonical bytes are the postcard encoding of the
/// unsigned view (see module docs: Python signs JSON
/// canonical bytes over string ids, so the two functions
/// cannot share signed bytes; the cross-track golden pins
/// the postcard bytes in both languages instead).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttestationKind {
    Consistency,
    BadSignature,
    ProbeDivergence,
    PolicyViolation,
}

impl AttestationKind {
    /// The Python failure_kind string (`il2_fleet.py`):
    /// the form stored in the `attestations` table, so
    /// the store stays readable across the two tracks.
    pub fn as_str(&self) -> &'static str {
        match self {
            AttestationKind::Consistency => "consistency",
            AttestationKind::BadSignature => "bad_signature",
            AttestationKind::ProbeDivergence => "probe_divergence",
            AttestationKind::PolicyViolation => "policy_violation",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "consistency" => Some(AttestationKind::Consistency),
            "bad_signature" => Some(AttestationKind::BadSignature),
            "probe_divergence" => Some(AttestationKind::ProbeDivergence),
            "policy_violation" => Some(AttestationKind::PolicyViolation),
            _ => None,
        }
    }
}

/// One attestation message on the wire. The wire bytes
/// are the postcard encoding of this struct; the
/// signature covers the canonical bytes (the postcard
/// encoding of the unsigned view), exactly as a
/// checkpoint's signature covers its canonical bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerAttestationMsg {
    pub attester_id: [u8; 32],
    pub suspect_id: [u8; 32],
    pub failure_kind: AttestationKind,
    /// What the attester saw: the divergent checkpoint's
    /// root hex and envelope seq (`{root_hex}:{seq}`).
    /// Capped at 256 chars (protocol rule, enforced on
    /// signing and on verification).
    pub detail: String,
    /// Signature algorithm discriminant (Item 8): 1 =
    /// ed25519, 2 = ed448. Trailing; the signature covers
    /// it (it is in the unsigned view below).
    pub algorithm: u8,
    /// Freshness (roadmap 7 D1): nanoseconds since the
    /// Unix epoch when the attester signed, and when the
    /// frame stops being acceptable. Both are inside the
    /// signed bytes (unsigned view below). Expiry is
    /// `issued_at_ns + ATTESTATION_EXPIRY_NS` (24h).
    pub issued_at_ns: u64,
    pub expires_at_ns: u64,
    /// Per-attester monotonic sequence (roadmap 7 D1),
    /// starting at 1. The receiver keeps the last seen
    /// seq per attester in the store — outside the
    /// mutable attestations table, so clearing the
    /// records cannot reset the anti-replay state — and
    /// rejects `seq <= last_seen`. A replay after a
    /// clearing is rejected on seq, not on the row.
    pub attester_seq: u64,
    #[serde(with = "serde_big_array::BigArray")]
    pub signature: [u8; 64],
}

/// Maximum attestation detail length, in chars.
pub const ATTESTATION_DETAIL_MAX: usize = 256;

/// Attestation freshness (roadmap 7 D1): a frame is
/// acceptable for 24h from issue. Attestations are about
/// a divergence *now*; a revocation that needs to stand
/// longer is a spine leaf, which already exists.
pub const ATTESTATION_EXPIRY_NS: u64 = 86_400_000_000_000;
/// Clock-skew window for `issued_at_ns`: a frame dated
/// more than 300s in the future is rejected (same window
/// as the heartbeat continuity check).
pub const ATTESTATION_FUTURE_SKEW_NS: u64 = 300_000_000_000;

/// The unsigned view: everything the signature covers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PeerAttestationUnsigned {
    attester_id: [u8; 32],
    suspect_id: [u8; 32],
    failure_kind: AttestationKind,
    detail: String,
    algorithm: u8,
    issued_at_ns: u64,
    expires_at_ns: u64,
    attester_seq: u64,
}

impl PeerAttestationMsg {
    /// Canonical bytes: the postcard encoding of the
    /// unsigned view. This is what the Ed25519 signature
    /// covers, and a strict prefix of the wire encoding.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, String> {
        let unsigned = PeerAttestationUnsigned {
            attester_id: self.attester_id,
            suspect_id: self.suspect_id,
            failure_kind: self.failure_kind.clone(),
            detail: self.detail.clone(),
            algorithm: self.algorithm,
            issued_at_ns: self.issued_at_ns,
            expires_at_ns: self.expires_at_ns,
            attester_seq: self.attester_seq,
        };
        postcard::to_allocvec(&unsigned).map_err(|e| format!("postcard encode failed: {}", e))
    }

    /// Encode the full attestation (signature included)
    /// for the wire.
    pub fn to_wire(&self) -> Result<Vec<u8>, String> {
        postcard::to_allocvec(self).map_err(|e| format!("postcard encode failed: {}", e))
    }

    pub fn from_wire(bytes: &[u8]) -> Result<Self, String> {
        postcard::from_bytes(bytes).map_err(|e| format!("postcard decode failed: {}", e))
    }

    /// Sign the canonical bytes with the attester's
    /// KeyStore key, storing the signature. Fail-closed
    /// on an over-long detail (protocol rule).
    pub fn sign(&mut self, keystore: &dyn KeyStore) -> Result<(), String> {
        if self.detail.chars().count() > ATTESTATION_DETAIL_MAX {
            return Err(format!(
                "attestation detail is {} chars, over the {} cap",
                self.detail.chars().count(),
                ATTESTATION_DETAIL_MAX
            ));
        }
        // Item 8: stamp the algorithm before the canonical
        // bytes are computed, so the signature covers it.
        self.algorithm = crate::crypto::discriminant_from_id(keystore.algorithm_id())
            .unwrap_or(crate::crypto::ALG_ED25519_U8);
        let canonical = self.canonical_bytes()?;
        self.signature = keystore.sign(&canonical).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Verify the signature against the attester's public
    /// key, dispatching on the message's `algorithm`
    /// discriminant (Item 8). A bad key, a tampered field,
    /// an over-long detail, or an unknown algorithm fails.
    pub fn verify_signature(&self, public_key: &[u8; 32]) -> bool {
        if self.detail.chars().count() > ATTESTATION_DETAIL_MAX {
            return false;
        }
        let Ok(canonical) = self.canonical_bytes() else {
            return false;
        };
        let Some(id) = crate::crypto::id_from_discriminant(self.algorithm) else {
            return false;
        };
        crate::crypto::verify(Some(id), public_key, &canonical, &self.signature).is_ok()
    }

    /// Freshness (roadmap 7 D1): window, then expiry.
    /// Structural only — the caller checks sequence
    /// freshness against the store, then the signature.
    pub fn check_freshness(&self, now_ns: u64) -> Result<(), String> {
        if self.attester_seq == 0 {
            return Err("attestation seq 0 is invalid (seqs start at 1)".to_string());
        }
        if self.expires_at_ns <= self.issued_at_ns {
            return Err("attestation expires before it is issued".to_string());
        }
        if self.issued_at_ns > now_ns.saturating_add(ATTESTATION_FUTURE_SKEW_NS) {
            return Err("attestation issued too far in the future".to_string());
        }
        if now_ns > self.expires_at_ns {
            return Err("attestation expired".to_string());
        }
        Ok(())
    }
}

/// A signed root witness (2026-11-16): a node's claim
/// about its own spine at one moment — "my chain has
/// `leaf_count` leaves and its Merkle root is `root`",
/// signed with the node's checkpoint (KeyStore) key.
/// Sent after EVERY leaf commit (the store's commit hook),
/// so peers hold a dense, signed record of the chain head
/// over time. The receiver remembers the last 64 (count,
/// root) heads per source; a later claim of a DIFFERENT
/// root at the SAME count is a provable fork — the source
/// rewrote history and re-committed — and quarantines the
/// source immediately, no quorum needed. A claim at a
/// HIGHER count must carry an RFC 6962 consistency proof
/// from a head the receiver holds (2026-11-17): the proof
/// is stapled to the frame, starting from the last head
/// that peer accepted from this source, so a
/// rollback-and-extend past the witnessed head cannot
/// verify and is rejected, never recorded. A claim at a
/// LOWER count is stale and dropped. No quorum, no expiry:
/// this is a first-party claim about the claimant's own
/// chain, verified by signature plus proof. The frame kind
/// byte is 2.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootWitness {
    pub node_id: [u8; 32],
    pub leaf_count: u64,
    pub root: [u8; 32],
    /// The leaf count the consistency proof starts from.
    /// 0 = no proof (first frame to this peer, or the
    /// sender has no accepted head for it yet).
    pub proof_first_count: u64,
    /// The root at `proof_first_count`, as the sender
    /// claims it. EMPTY_HASH when there is no proof.
    pub proof_first_root: [u8; 32],
    /// RFC 6962 consistency proof from `proof_first_count`
    /// to `leaf_count`. Empty when there is no proof.
    /// Capped at 64 hashes on receipt (a tree under 2^32
    /// leaves needs at most 32).
    pub proof: Vec<[u8; 32]>,
    /// Signature algorithm discriminant (Item 8): 1 =
    /// ed25519, 2 = ed448. Trailing; the signature covers
    /// it (it is in the unsigned view below).
    pub algorithm: u8,
    #[serde(with = "serde_big_array::BigArray")]
    pub signature: [u8; 64],
}

/// The unsigned view: everything the signature covers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct RootWitnessUnsigned {
    node_id: [u8; 32],
    leaf_count: u64,
    root: [u8; 32],
    proof_first_count: u64,
    proof_first_root: [u8; 32],
    proof: Vec<[u8; 32]>,
    algorithm: u8,
}

impl RootWitness {
    /// Canonical bytes: the postcard encoding of the
    /// unsigned view. This is what the Ed25519 signature
    /// covers, and a strict prefix of the wire encoding.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, String> {
        let unsigned = RootWitnessUnsigned {
            node_id: self.node_id,
            leaf_count: self.leaf_count,
            root: self.root,
            proof_first_count: self.proof_first_count,
            proof_first_root: self.proof_first_root,
            proof: self.proof.clone(),
            algorithm: self.algorithm,
        };
        postcard::to_allocvec(&unsigned).map_err(|e| format!("postcard encode failed: {}", e))
    }

    /// Encode the full witness (signature included) for
    /// the wire.
    pub fn to_wire(&self) -> Result<Vec<u8>, String> {
        postcard::to_allocvec(self).map_err(|e| format!("postcard encode failed: {}", e))
    }

    pub fn from_wire(bytes: &[u8]) -> Result<Self, String> {
        postcard::from_bytes(bytes).map_err(|e| format!("postcard decode failed: {}", e))
    }

    /// Sign the canonical bytes with the node's KeyStore
    /// key, storing the signature.
    pub fn sign(&mut self, keystore: &dyn KeyStore) -> Result<(), String> {
        // Item 8: stamp the algorithm before the canonical
        // bytes are computed, so the signature covers it.
        self.algorithm = crate::crypto::discriminant_from_id(keystore.algorithm_id())
            .unwrap_or(crate::crypto::ALG_ED25519_U8);
        let canonical = self.canonical_bytes()?;
        self.signature = keystore.sign(&canonical).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Verify the signature against the node's public key,
    /// dispatching on the frame's `algorithm` discriminant
    /// (Item 8). A bad key, a tampered field, or an unknown
    /// algorithm fails.
    pub fn verify_signature(&self, public_key: &[u8; 32]) -> bool {
        let Ok(canonical) = self.canonical_bytes() else {
            return false;
        };
        let Some(id) = crate::crypto::id_from_discriminant(self.algorithm) else {
            return false;
        };
        crate::crypto::verify(Some(id), public_key, &canonical, &self.signature).is_ok()
    }
}

/// A signed pack envelope (roadmap 9 D1): one node
/// distributing a staged scope/jurisdiction pack to its
/// peers. Mirrors PeerAttestationMsg: the sender's gossip
/// id, the algorithm discriminant, the 24h freshness
/// window (same discipline as attestations), the signed
/// pack envelope JSON verbatim, and the sender's node
/// signature over canonical bytes (postcard of the
/// unsigned view). No per-sender sequence — idempotency
/// is by pack fingerprint (a re-delivery inside the
/// window re-stages a no-op). The frame kind byte is 6.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackEnvelopeMsg {
    pub node_id: [u8; 32],
    /// Signature algorithm discriminant (Item 8): 1 =
    /// ed25519, 2 = ed448. Trailing; the signature covers
    /// it (it is in the unsigned view below).
    pub algorithm: u8,
    /// Freshness: nanoseconds since the Unix epoch when
    /// the sender signed, and when the frame stops being
    /// acceptable. Both are inside the signed bytes.
    /// Expiry is `issued_at_ns + ATTESTATION_EXPIRY_NS`
    /// (24h) — a pack that needs to stand longer is a
    /// spine leaf, which already exists.
    pub issued_at_ns: u64,
    pub expires_at_ns: u64,
    /// The signed pack envelope JSON, verbatim.
    pub pack_json: String,
    #[serde(with = "serde_big_array::BigArray")]
    pub signature: [u8; 64],
}

/// Maximum pack JSON length, in bytes (the listener caps
/// frames at 1 MiB; a pack over this cannot be sent).
pub const PACK_JSON_MAX: usize = 1_048_576;

/// The unsigned view: everything the signature covers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PackEnvelopeUnsigned {
    node_id: [u8; 32],
    algorithm: u8,
    issued_at_ns: u64,
    expires_at_ns: u64,
    pack_json: String,
}

impl PackEnvelopeMsg {
    /// Build an unsigned envelope for a pack JSON,
    /// expiring 24h after issue.
    pub fn new(node_id: [u8; 32], pack_json: String, issued_at_ns: u64) -> Self {
        PackEnvelopeMsg {
            node_id,
            algorithm: 0,
            issued_at_ns,
            expires_at_ns: issued_at_ns.saturating_add(ATTESTATION_EXPIRY_NS),
            pack_json,
            signature: [0u8; 64],
        }
    }

    /// Canonical bytes: the postcard encoding of the
    /// unsigned view. This is what the node's signature
    /// covers, and a strict prefix of the wire encoding.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, String> {
        let unsigned = PackEnvelopeUnsigned {
            node_id: self.node_id,
            algorithm: self.algorithm,
            issued_at_ns: self.issued_at_ns,
            expires_at_ns: self.expires_at_ns,
            pack_json: self.pack_json.clone(),
        };
        postcard::to_allocvec(&unsigned).map_err(|e| format!("postcard encode failed: {}", e))
    }

    /// Encode the full envelope (signature included) for
    /// the wire.
    pub fn to_wire(&self) -> Result<Vec<u8>, String> {
        postcard::to_allocvec(self).map_err(|e| format!("postcard encode failed: {}", e))
    }

    pub fn from_wire(bytes: &[u8]) -> Result<Self, String> {
        postcard::from_bytes(bytes).map_err(|e| format!("postcard decode failed: {}", e))
    }

    /// Sign the canonical bytes with the node's KeyStore
    /// key, storing the signature. Fail-closed on an
    /// over-long pack JSON (protocol rule).
    pub fn sign(&mut self, keystore: &dyn KeyStore) -> Result<(), String> {
        if self.pack_json.len() > PACK_JSON_MAX {
            return Err(format!(
                "pack JSON is {} bytes, over the {} cap",
                self.pack_json.len(),
                PACK_JSON_MAX
            ));
        }
        // Item 8: stamp the algorithm before the canonical
        // bytes are computed, so the signature covers it.
        self.algorithm = crate::crypto::discriminant_from_id(keystore.algorithm_id())
            .unwrap_or(crate::crypto::ALG_ED25519_U8);
        let canonical = self.canonical_bytes()?;
        self.signature = keystore.sign(&canonical).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Verify the signature against the sender's public
    /// key, dispatching on the message's `algorithm`
    /// discriminant (Item 8). A bad key, a tampered field,
    /// an over-long pack, or an unknown algorithm fails.
    pub fn verify_signature(&self, public_key: &[u8; 32]) -> bool {
        if self.pack_json.len() > PACK_JSON_MAX {
            return false;
        }
        let Ok(canonical) = self.canonical_bytes() else {
            return false;
        };
        let Some(id) = crate::crypto::id_from_discriminant(self.algorithm) else {
            return false;
        };
        crate::crypto::verify(Some(id), public_key, &canonical, &self.signature).is_ok()
    }

    /// Freshness (roadmap 9 D1): window, then expiry — the
    /// same order as attestations (the caller checks the
    /// envelope quorum after the signature). No sequence:
    /// idempotency is by pack fingerprint.
    pub fn check_freshness(&self, now_ns: u64) -> Result<(), String> {
        if self.expires_at_ns <= self.issued_at_ns {
            return Err("pack envelope expires before it is issued".to_string());
        }
        if self.issued_at_ns > now_ns.saturating_add(ATTESTATION_FUTURE_SKEW_NS) {
            return Err("pack envelope issued too far in the future".to_string());
        }
        if now_ns > self.expires_at_ns {
            return Err("pack envelope expired".to_string());
        }
        Ok(())
    }
}

/// Frame discriminator bytes: the first payload byte of
/// every gossip frame. 0 = VaccineEnvelope, 1 =
/// PeerAttestationMsg, 2 = RootWitness, 3 = SyncDigest,
/// 4 = SyncResponse, 5 = HandshakeNonce (reserved,
/// roadmap 7 D5). Anything else is rejected,
/// fail-closed; a frame with no kind byte (the
/// pre-attestation format) cannot parse as any type and
/// is likewise rejected.
pub const FRAME_ENVELOPE: u8 = 0;
pub const FRAME_ATTESTATION: u8 = 1;
pub const FRAME_WITNESS: u8 = 2;
pub const FRAME_SYNC_DIGEST: u8 = 3;
pub const FRAME_SYNC_RESPONSE: u8 = 4;
/// Reserved for the rung-2 handshake nonce (roadmap 7
/// D5): the listener issues a nonce per connection and
/// the first frame must sign it. Not implemented — until
/// it is, kind 5 is rejected as unknown, like any other
/// unassigned kind. Do not reuse this number.
pub const FRAME_HANDSHAKE_NONCE: u8 = 5;
/// A signed pack envelope (roadmap 9 D1): one node
/// distributing a staged scope/jurisdiction pack to its
/// peers. Kind 6; the frame is a PackEnvelopeMsg.
pub const FRAME_PACK_ENVELOPE: u8 = 6;

/// Anti-entropy bounds (spec fleet_anti_entropy_spec.md,
/// D5): one sync round fetches at most this many leaves
/// and this many checkpoint heads; a round that hits a
/// bound reports `more: true` and the caller repeats with
/// an updated digest.
pub const MAX_SYNC_LEAVES: usize = 256;
pub const MAX_SYNC_CHECKPOINTS: usize = 8;

/// The sync request: what the requester already holds of
/// the responder's spine — one (checkpoint_seq, leaf_count,
/// root) per checkpoint it holds. Empty `known` means "I
/// hold nothing of yours".
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SyncDigest {
    pub requester_id: [u8; 32],
    pub known: Vec<(u64, u64, [u8; 32])>,
    /// Pack fingerprints the requester already holds
    /// (roadmap 9 D1): the responder offers the packs the
    /// requester lacks, so a lagging node converges on
    /// packs the same way it converges on leaves.
    pub known_packs: Vec<String>,
}

/// One replicated leaf: the leaf JSON exactly as the peer
/// recorded it, with its inclusion proof against its
/// covering checkpoint's root.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SyncLeaf {
    pub seq: u64,
    pub leaf_json: String,
    pub proof: Vec<[u8; 32]>,
}

/// One offered checkpoint head: the head JSON verbatim,
/// the key that signed it, and the consistency proof from
/// the previous offered head (or the requester's last
/// known count for the first).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SyncCheckpoint {
    pub seq: u64,
    pub head_json: String,
    pub signing_pubkey: [u8; 32],
    pub consistency_proof: Vec<[u8; 32]>,
}

/// The sync response, written after the outcome byte as a
/// length-prefixed frame (same 1 MB cap as inbound frames).
/// `more` says a further round is needed.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SyncResponse {
    pub checkpoints: Vec<SyncCheckpoint>,
    pub leaves: Vec<SyncLeaf>,
    pub more: bool,
    /// Pack envelope JSONs the requester lacks (roadmap 9
    /// D1): the full signed envelope JSON per pack, so the
    /// requester can verify + stage it. Capped by
    /// MAX_SYNC_PACKS / the byte budget in handle_sync.
    pub packs: Vec<String>,
}

/// Anti-entropy pack bounds (roadmap 9 D1): one sync
/// round offers at most this many packs and this many
/// pack bytes; a round that hits a bound reports `more:
/// true` and the caller repeats with an updated digest
/// (which then lists the newly-held packs).
pub const MAX_SYNC_PACKS: usize = 8;
pub const MAX_SYNC_PACK_BYTES: usize = 524_288;

/// The result of one sync round against a peer, as the
/// HTTP trigger returns it and the sync_state table
/// records its outcome.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SyncSummary {
    pub peer_id: String,
    pub fetched_leaves: usize,
    pub checkpoints_applied: usize,
    pub more: bool,
    pub fork: bool,
    pub failures: Vec<String>,
    /// Packs staged from the peer's sync response this
    /// round (roadmap 9 D1).
    pub packs_staged: usize,
}

/// Parse a peer id from its 64-hex gossip form (the value
/// POST /audit/sync takes and GET /audit/sync returns).
pub fn parse_peer_id(hex: &str) -> Result<[u8; 32], String> {
    let err = || "peer_id must be 64 hex characters".to_string();
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err(err());
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(err()),
    };
    let mut id = [0u8; 32];
    for i in 0..32 {
        id[i] = (nibble(bytes[2 * i])? << 4) | nibble(bytes[2 * i + 1])?;
    }
    Ok(id)
}

/// A SyncSummary as JSON for the /audit/sync response.
pub fn sync_summary_json(s: &SyncSummary) -> serde_json::Value {
    serde_json::json!({
        "peer_id": s.peer_id,
        "fetched_leaves": s.fetched_leaves,
        "checkpoints_applied": s.checkpoints_applied,
        "more": s.more,
        "fork": s.fork,
        "failures": s.failures,
    })
}

/// A witness consistency proof longer than this is
/// malformed (2026-11-17). A tree under 2^32 leaves
/// needs at most 32 hashes; 64 leaves room for a
/// generous margin and bounds the frame size.
pub const MAX_WITNESS_PROOF_HASHES: usize = 64;

/// What the verifier needs. Authority keys are
/// caller-supplied (like TSA trust anchors): the
/// deployment's fleet authority set. `last_seen_seq` is
/// the persisted envelope_seq last accepted from this
/// source node (None = never seen).
pub struct VerifyConfig<'a> {
    pub authority_keys: &'a [[u8; 32]],
    pub quorum: usize,
    pub now_ns: u64,
    pub last_seen_seq: Option<u64>,
}

/// Verify a vaccine envelope, fail-closed. Checks, in
/// order: the validity window, sequence freshness, the
/// source checkpoint's signature, and the quorum. The
/// first failure is the error; a valid envelope returns
/// Ok(()).
pub fn verify_envelope(
    env: &VaccineEnvelope,
    source_pubkey: &[u8; 32],
    cfg: &VerifyConfig,
) -> Result<(), String> {
    if env.expires_at_ns <= env.issued_at_ns {
        return Err("vaccine envelope expires before it is issued".to_string());
    }
    if env.issued_at_ns < env.source_checkpoint.issued_at_ns {
        return Err("vaccine envelope predates its checkpoint".to_string());
    }
    if cfg.now_ns > env.expires_at_ns {
        return Err("vaccine envelope expired".to_string());
    }
    if let Some(last) = cfg.last_seen_seq {
        if env.source_checkpoint.envelope_seq <= last {
            return Err(format!(
                "vaccine envelope_seq {} is not newer than last seen {}",
                env.source_checkpoint.envelope_seq, last
            ));
        }
    }
    if !env
        .source_checkpoint
        .verify_signature(source_pubkey)
    {
        return Err("checkpoint signature does not verify".to_string());
    }
    let msg = env.quorum_message()?;
    let mut distinct: HashSet<[u8; 32]> = HashSet::new();
    for qs in &env.source_quorum_signatures {
        let pubkey = &qs.authority;
        if !cfg.authority_keys.contains(pubkey) {
            continue; // not an authority: does not count
        }
        // Item 8: each authority signature names its
        // algorithm; an unknown or unsupported one does not
        // count toward the quorum.
        let Some(id) = crate::crypto::id_from_discriminant(qs.algorithm) else {
            continue;
        };
        if crate::crypto::verify(Some(id), pubkey, &msg, &qs.signature).is_ok() {
            distinct.insert(*pubkey);
        }
    }
    if distinct.len() < cfg.quorum {
        return Err(format!(
            "quorum not reached: {} of {} distinct valid authority signatures, need {}",
            distinct.len(),
            cfg.authority_keys.len(),
            cfg.quorum
        ));
    }
    Ok(())
}

/// The local view a receiver compares a vaccine against:
/// what this node can compute from its own spine.
pub struct LocalView {
    pub local_root: [u8; 32],
    pub leaf_count: u64,
    pub observed_models_root: [u8; 32],
    pub observed_models_count: u32,
    pub policy_hash: [u8; 32],
    /// The source's f_total/eps, recorded as reference
    /// values (not compared: the Rust sidecar does not yet
    /// track the adaptation state).
    pub source_f_total: Q32,
    pub source_eps: Q32,
}

/// Compare a verified vaccine against the local view.
/// Ok(false) = in sync (adopt as reference).
/// Ok(true) = divergence: quarantine. The comparison is
/// honest about comparability (see module docs): the
/// policy hash is always compared; roots are compared
/// only when the leaf counts match.
pub fn is_divergent(local: &LocalView, source: &FleetCheckpoint) -> bool {
    if local.policy_hash != source.policy_hash {
        return true;
    }
    if local.leaf_count == source.leaf_count {
        if local.local_root != source.local_root {
            return true;
        }
        if local.observed_models_root != source.observed_models_root
            || local.observed_models_count != source.observed_models_count
        {
            return true;
        }
    }
    false
}

/// A quarantine event: a verified vaccine diverged from
/// the local tree. The local tree is preserved; this
/// record is the evidence that the node saw the divergence.
/// `quarantine_leaf_seq` is the seq of the QUARANTINED
/// spine leaf appended for this event; `issued_at_ns` is
/// the wall-clock time the manifest was signed.
#[derive(Clone, Debug)]
pub struct QuarantineEvent {
    pub source_node_id: [u8; 32],
    pub envelope_seq: u64,
    pub source_root: [u8; 32],
    pub local_root: [u8; 32],
    pub local_leaf_count: u64,
    pub source_leaf_count: u64,
    pub quarantine_leaf_seq: usize,
    pub issued_at_ns: u64,
}

/// The QUARANTINED spine leaf for a verified divergence.
/// Mirrors the Python fleet's QUARANTINED leaf shape
/// (event, decision null, policy fingerprint, distance 0,
/// input_hash empty, output_hash = the local root before
/// the leaf) plus the gossip-specific fields. The breach
/// is "GOSSIP_DIVERGENCE", NOT "QUORUM_REVOCATION": a
/// single divergent envelope is not a peer-attested
/// revocation (see module docs).
#[allow(clippy::too_many_arguments)]
pub fn quarantine_leaf(
    node_id: &str,
    policy_fingerprint: &str,
    source_node_id: &[u8; 32],
    envelope_seq: u64,
    source_root: &[u8; 32],
    source_leaf_count: u64,
    local_root: &[u8; 32],
    local_leaf_count: u64,
) -> Value {
    json!({
        "event": "QUARANTINED",
        "decision": null,
        "node_id": node_id,
        "policy_fingerprint": policy_fingerprint,
        "distance": 0.0,
        "breach": "GOSSIP_DIVERGENCE",
        "input_hash": "",
        "output_hash": crate::base64_encode(local_root),
        "source_node_id": merkle::hex32(source_node_id),
        "source_envelope_seq": envelope_seq,
        "source_root": merkle::hex32(source_root),
        "source_leaf_count": source_leaf_count,
        "local_leaf_count": local_leaf_count,
    })
}

/// The SYNC spine leaf for a completed round (spec
/// fleet_anti_entropy_spec.md, D6): this node fetched
/// leaves [from_leaf, to_leaf) from `peer_id` (the peer's
/// string node id, as its heads name it) and verified them
/// against the checkpoint root `root_hex`. A local fact, so
/// it belongs in the local spine; the auditor's Step 14
/// verifies it against the export's replicas.
pub fn sync_leaf(
    node_id: &str,
    policy_fingerprint: &str,
    peer_id: &str,
    from_leaf: u64,
    to_leaf: u64,
    root_hex: &str,
    checkpoint_seqs: &[i64],
) -> Value {
    json!({
        "event": "SYNC",
        "decision": "SYNC",
        "node_id": node_id,
        "policy_fingerprint": policy_fingerprint,
        "timestamp": crate::http::Sidecar::rfc3339_now(),
        "peer_id": peer_id,
        "from_leaf": from_leaf,
        "to_leaf": to_leaf,
        "root": root_hex,
        "checkpoint_seqs": checkpoint_seqs,
        "input_hash": "",
        "output_hash": "",
    })
}

/// The trip manifest for a verified divergence, before
/// signing: everything the KeyStore signature covers.
/// `quarantine_leaf_seq` is the seq of the QUARANTINED
/// spine leaf; it is known only after the leaf is
/// appended, so the manifest is built after the leaf.
#[allow(clippy::too_many_arguments)]
pub fn quarantine_manifest(
    node_id: &str,
    policy_fingerprint: &str,
    source_node_id: &[u8; 32],
    envelope_seq: u64,
    source_root: &[u8; 32],
    source_leaf_count: u64,
    local_root: &[u8; 32],
    local_leaf_count: u64,
    quarantine_leaf_seq: usize,
    issued_at_ns: u64,
) -> Value {
    json!({
        "kind": "quarantine",
        "node_id": node_id,
        "source_node_id": merkle::hex32(source_node_id),
        "source_envelope_seq": envelope_seq,
        "source_root": merkle::hex32(source_root),
        "source_leaf_count": source_leaf_count,
        "local_root": merkle::hex32(local_root),
        "local_leaf_count": local_leaf_count,
        "quarantine_leaf_seq": quarantine_leaf_seq,
        "policy_fingerprint": policy_fingerprint,
        "reason": "GOSSIP_DIVERGENCE",
        "issued_at_ns": issued_at_ns,
    })
}

/// The QUARANTINED spine leaf for a quorum revocation:
/// >= 0.60 of active peers independently attested the
/// suspect's divergence. Same event shape as
/// `quarantine_leaf` (the Python auditor recognises and
/// skips it in its grace replay), but the breach is
/// "QUORUM_REVOCATION" — now legitimate, because it IS
/// quorum-attested — and there is no single envelope to
/// name: the evidence is the attestation count against
/// the threshold, not a root or a seq. No fake envelope
/// fields are carried.
pub fn quorum_revocation_leaf(
    node_id: &str,
    policy_fingerprint: &str,
    suspect_id: &[u8; 32],
    local_root: &[u8; 32],
    attestations: usize,
    needed: usize,
) -> Value {
    json!({
        "event": "QUARANTINED",
        "decision": null,
        "node_id": node_id,
        "policy_fingerprint": policy_fingerprint,
        "distance": 0.0,
        "breach": "QUORUM_REVOCATION",
        "input_hash": "",
        "output_hash": crate::base64_encode(local_root),
        "suspect_node_id": merkle::hex32(suspect_id),
        "attestations": attestations,
        "needed": needed,
    })
}

/// The trip manifest for a quorum revocation, before
/// signing: everything the KeyStore signature covers.
/// `quarantine_leaf_seq` is the seq of the QUORUM_REVOCATION
/// spine leaf; it is known only after the leaf is
/// appended, so the manifest is built after the leaf.
/// Served at GET /audit/quarantine alongside the
/// "quarantine" (GOSSIP_DIVERGENCE) manifests.
pub fn quorum_revocation_manifest(
    node_id: &str,
    policy_fingerprint: &str,
    suspect_id: &[u8; 32],
    attestations: usize,
    needed: usize,
    quarantine_leaf_seq: usize,
    issued_at_ns: u64,
) -> Value {
    json!({
        "kind": "quorum_revocation",
        "node_id": node_id,
        "suspect_node_id": merkle::hex32(suspect_id),
        "attestations": attestations,
        "needed": needed,
        "quarantine_leaf_seq": quarantine_leaf_seq,
        "policy_fingerprint": policy_fingerprint,
        "reason": "QUORUM_REVOCATION",
        "issued_at_ns": issued_at_ns,
    })
}

/// The QUARANTINED spine leaf for a witness fork: a peer
/// claimed a different root at a leaf count it had already
/// witnessed. Same event shape as `quarantine_leaf`, but
/// the breach is "WITNESS_FORK" and the evidence is the two
/// roots at the same count: `source_root` is the newly
/// claimed root, `witnessed_root` the root this node had
/// already recorded for that count. Both are signed claims
/// by the source, so the fork is provable from the two
/// frames alone.
pub fn witness_fork_leaf(
    node_id: &str,
    policy_fingerprint: &str,
    source_node_id: &[u8; 32],
    source_leaf_count: u64,
    source_root: &[u8; 32],
    witnessed_root: &[u8; 32],
    witnessed_at_count: Option<u64>,
    local_root: &[u8; 32],
    local_leaf_count: u64,
) -> Value {
    let mut leaf = json!({
        "event": "QUARANTINED",
        "decision": null,
        "node_id": node_id,
        "policy_fingerprint": policy_fingerprint,
        "distance": 0.0,
        "breach": "WITNESS_FORK",
        "input_hash": "",
        "output_hash": crate::base64_encode(local_root),
        "source_node_id": merkle::hex32(source_node_id),
        "source_leaf_count": source_leaf_count,
        "source_root": merkle::hex32(source_root),
        "witnessed_root": merkle::hex32(witnessed_root),
        "local_leaf_count": local_leaf_count,
    });
    // A same-count fork names the witnessed root at the
    // source count, so the field is omitted; a proof
    // mismatch names it at the proof's starting count.
    if let Some(at) = witnessed_at_count {
        if let Value::Object(ref mut m) = leaf {
            m.insert("witnessed_leaf_count".to_string(), json!(at));
        }
    }
    leaf
}

/// The trip manifest for a witness fork, before signing.
/// `quarantine_leaf_seq` is the seq of the QUARANTINED
/// spine leaf. Served at GET /audit/quarantine alongside
/// the other kinds; the `kind` is the discriminator.
#[allow(clippy::too_many_arguments)]
pub fn witness_fork_manifest(
    node_id: &str,
    policy_fingerprint: &str,
    source_node_id: &[u8; 32],
    source_leaf_count: u64,
    source_root: &[u8; 32],
    witnessed_root: &[u8; 32],
    witnessed_at_count: Option<u64>,
    local_root: &[u8; 32],
    local_leaf_count: u64,
    quarantine_leaf_seq: usize,
    issued_at_ns: u64,
) -> Value {
    let mut manifest = json!({
        "kind": "witness_fork",
        "node_id": node_id,
        "source_node_id": merkle::hex32(source_node_id),
        "source_leaf_count": source_leaf_count,
        "source_root": merkle::hex32(source_root),
        "witnessed_root": merkle::hex32(witnessed_root),
        "local_root": merkle::hex32(local_root),
        "local_leaf_count": local_leaf_count,
        "quarantine_leaf_seq": quarantine_leaf_seq,
        "policy_fingerprint": policy_fingerprint,
        "reason": "WITNESS_FORK",
        "issued_at_ns": issued_at_ns,
    });
    if let Some(at) = witnessed_at_count {
        if let Value::Object(ref mut m) = manifest {
            m.insert("witnessed_leaf_count".to_string(), json!(at));
        }
    }
    manifest
}

/// Canonical bytes of a manifest without its signature --
/// what the signature covers. Mirrors
/// `checkpoint::checkpoint_canonical` (same canonical
/// JSON: sorted keys, floats rounded 6dp, trailing "\n").
pub fn manifest_canonical(manifest: &Value) -> Result<Vec<u8>, String> {
    let mut unsigned = manifest.clone();
    if let Value::Object(ref mut m) = unsigned {
        m.remove("signature_b64");
    }
    Ok(canonical_bytes(&cval_from_json(&unsigned)))
}

/// Sign a manifest: canonical bytes of the manifest
/// (without the signature field), Ed25519 via the
/// keystore, signature attached as `signature_b64`.
/// Mirrors `checkpoint::sign_head`. Item 8: the manifest
/// also carries `algorithm_id` (stamped from the signing
/// keystore) and `public_key_b64` (the signer's key, so the
/// manifest is self-contained) — both inserted BEFORE the
/// canonical bytes are computed, so the signature covers
/// them.
pub fn sign_manifest(manifest: Value, keystore: &dyn KeyStore) -> Result<Value, String> {
    let mut manifest = manifest;
    if let Value::Object(ref mut m) = manifest {
        m.insert(
            "algorithm_id".to_string(),
            json!(keystore.algorithm_id()),
        );
        m.insert(
            "public_key_b64".to_string(),
            json!(crate::base64_encode(&keystore.public_key())),
        );
    }
    let canonical = manifest_canonical(&manifest)?;
    let sig = keystore.sign(&canonical).map_err(|e| e.to_string())?;
    let mut signed = manifest;
    if let Value::Object(ref mut m) = signed {
        m.insert(
            "signature_b64".to_string(),
            json!(crate::base64_encode(&sig)),
        );
    }
    Ok(signed)
}

/// Verify a manifest's signature against a
/// caller-supplied 32-byte public key, dispatching on the
/// manifest's `algorithm_id` (Item 8; missing id defaults
/// to Ed25519). A manifest that carries `public_key_b64`
/// must name the caller-supplied key — a manifest that
/// claims another signer fails even if its signature
/// verifies under that signer's key.
/// (The Python auditor does the same shape of check
/// with `FleetNode.verify_checkpoint_sig` for heads.)
pub fn verify_manifest_sig(manifest: &Value, public_key: &[u8; 32]) -> bool {
    if let Some(carried) = manifest.get("public_key_b64").and_then(|v| v.as_str()) {
        let Ok(raw) = crate::base64_decode(carried) else {
            return false;
        };
        if raw.as_slice() != public_key {
            return false;
        }
    }
    let Ok(canonical) = manifest_canonical(manifest) else {
        return false;
    };
    let Some(sig_b64) = manifest.get("signature_b64").and_then(|v| v.as_str()) else {
        return false;
    };
    let Ok(sig) = crate::base64_decode(sig_b64) else {
        return false;
    };
    let algorithm_id = manifest.get("algorithm_id").and_then(|v| v.as_str());
    crate::crypto::verify(algorithm_id, public_key, &canonical, &sig).is_ok()
}

/// Wall-clock time in nanoseconds since the Unix epoch
/// (0 when the clock is unavailable).
pub fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Outcome bytes the gossip listener replies with.
pub const GOSSIP_ACCEPTED: u8 = 0;
pub const GOSSIP_REJECTED: u8 = 1;
pub const GOSSIP_QUARANTINE: u8 = 2;
/// Rate-limited (spec fleet_rate_limiting_spec.md, D5): the
/// frame was dropped before verification, not judged. Additive:
/// every existing sender treats only 0 as accepted, so old code
/// reads 3 as "not accepted" and does not advance its proof base.
pub const GOSSIP_RATE_LIMITED: u8 = 3;

/// Parse the gossip config from the environment. None
/// when IL2_GOSSIP_ADDR is unset (gossip disabled). When
/// set, IL2_FLEET_AUTHORITIES (comma-separated base64
/// 32-byte authority pubkeys) and IL2_FLEET_NODES
/// (comma-separated node_id_hex:base64_pubkey) are required
/// and must parse, else Err — the sidecar refuses to
/// start rather than gossip with a half-configured fleet.
/// IL2_FLEET_PEER_ADDRS (comma-separated
/// node_id_hex:host:port, IP literal) is optional:
/// absent or empty means no automatic attestation
/// broadcast (manual delivery only).
pub struct GossipEnvConfig {
    pub addr: String,
    pub authority_keys: Vec<[u8; 32]>,
    pub node_keys: HashMap<[u8; 32], [u8; 32]>,
    pub peer_addrs: HashMap<[u8; 32], SocketAddr>,
}

pub fn gossip_config_from_env() -> Result<Option<GossipEnvConfig>, String> {
    let Ok(addr) = std::env::var("IL2_GOSSIP_ADDR") else {
        return Ok(None);
    };
    let addr = addr.trim().to_string();
    if addr.is_empty() {
        return Ok(None);
    }
    let raw_auth = std::env::var("IL2_FLEET_AUTHORITIES").map_err(|_| {
        "IL2_GOSSIP_ADDR is set but IL2_FLEET_AUTHORITIES is missing".to_string()
    })?;
    let raw_nodes = std::env::var("IL2_FLEET_NODES").map_err(|_| {
        "IL2_GOSSIP_ADDR is set but IL2_FLEET_NODES is missing".to_string()
    })?;
    let raw_addrs = std::env::var("IL2_FLEET_PEER_ADDRS").unwrap_or_default();
    Ok(Some(parse_gossip_config(
        &addr, &raw_auth, &raw_nodes, &raw_addrs,
    )?))
}

/// Parse the gossip values (pure, for tests). Peer
/// addresses must name nodes already in `IL2_FLEET_NODES`
/// (an address for an unknown node is a config error,
/// fail-closed); the address itself must be an IP literal
/// `host:port` (no DNS at startup — fleet addresses are
/// deployment config, resolved by the operator).
fn parse_gossip_config(
    addr: &str,
    raw_auth: &str,
    raw_nodes: &str,
    raw_addrs: &str,
) -> Result<GossipEnvConfig, String> {
    let mut authority_keys: Vec<[u8; 32]> = Vec::new();
    for part in raw_auth.split(',') {
        let bytes = crate::base64_decode(part.trim()).map_err(|e| {
            format!("IL2_FLEET_AUTHORITIES: bad base64 {:?}: {}", part, e)
        })?;
        if bytes.len() != 32 {
            return Err(format!(
                "IL2_FLEET_AUTHORITIES: key {:?} decodes to {} bytes, not 32",
                part,
                bytes.len()
            ));
        }
        let mut k = [0u8; 32];
        k.copy_from_slice(&bytes);
        authority_keys.push(k);
    }
    if authority_keys.is_empty() {
        return Err("IL2_FLEET_AUTHORITIES is empty".to_string());
    }
    let mut node_keys: HashMap<[u8; 32], [u8; 32]> = HashMap::new();
    for part in raw_nodes.split(',') {
        let (id_hex, pub_b64) = part.split_once(':').ok_or_else(|| {
            format!(
                "IL2_FLEET_NODES: {:?} is not node_id_hex:base64_pubkey",
                part
            )
        })?;
        let id = hex32_decode(id_hex.trim()).ok_or_else(|| {
            format!("IL2_FLEET_NODES: bad node id hex {:?}", id_hex)
        })?;
        let bytes = crate::base64_decode(pub_b64.trim())
            .map_err(|e| format!("IL2_FLEET_NODES: bad base64 {:?}: {}", pub_b64, e))?;
        if bytes.len() != 32 {
            return Err(format!(
                "IL2_FLEET_NODES: key {:?} decodes to {} bytes, not 32",
                pub_b64,
                bytes.len()
            ));
        }
        let mut k = [0u8; 32];
        k.copy_from_slice(&bytes);
        node_keys.insert(id, k);
    }
    if node_keys.is_empty() {
        return Err("IL2_FLEET_NODES is empty".to_string());
    }
    let mut peer_addrs: HashMap<[u8; 32], SocketAddr> = HashMap::new();
    let raw_addrs = raw_addrs.trim();
    if !raw_addrs.is_empty() {
        for part in raw_addrs.split(',') {
            let (id_hex, addr_str) = part.split_once(':').ok_or_else(|| {
                format!(
                    "IL2_FLEET_PEER_ADDRS: {:?} is not node_id_hex:host:port",
                    part
                )
            })?;
            let id = hex32_decode(id_hex.trim()).ok_or_else(|| {
                format!("IL2_FLEET_PEER_ADDRS: bad node id hex {:?}", id_hex)
            })?;
            if !node_keys.contains_key(&id) {
                return Err(format!(
                    "IL2_FLEET_PEER_ADDRS: node {} is not in IL2_FLEET_NODES",
                    id_hex
                ));
            }
            let sock: SocketAddr = addr_str.trim().parse().map_err(|_| {
                format!(
                    "IL2_FLEET_PEER_ADDRS: bad address {:?} (need an IP literal host:port)",
                    addr_str
                )
            })?;
            peer_addrs.insert(id, sock);
        }
    }
    Ok(GossipEnvConfig {
        addr: addr.to_string(),
        authority_keys,
        node_keys,
        peer_addrs,
    })
}

pub(crate) fn hex32_decode(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// The gossip listener's shared state: the store, the
/// node key registry (node_id -> public key), the fleet
/// authority set, the signing keystore, and the quarantine
/// state. The registry and authority set are deployment
/// config (see main.rs); the store supplies the local view
/// and persists the last-seen envelope_seq per source node,
/// the quarantine manifests, and the denylist. The
/// `quarantined` flag and `quarantine_manifest` are the
/// runtime mirror of the persisted record (restored from
/// the store at startup): the flag means this node has
/// quarantined (denylisted) at least one peer — it never
/// halts the node. The `quarantines` vec is the in-process
/// event log; the store tables are the truth.
pub struct GossipState {
    pub store: Arc<AuditStore>,
    pub node_id: String,
    pub policy_fingerprint: String,
    pub node_keys: HashMap<[u8; 32], [u8; 32]>,
    pub authority_keys: Vec<[u8; 32]>,
    /// Peer gossip addresses (node_id -> socket addr),
    /// from `IL2_FLEET_PEER_ADDRS`. Empty means no
    /// automatic broadcast. Deployment config, not
    /// evidence — it is never written to the store.
    pub peer_addrs: HashMap<[u8; 32], SocketAddr>,
    pub quorum: usize,
    pub keystore: Option<Arc<dyn KeyStore>>,
    /// Per-peer proof base for the witness stream
    /// (2026-11-17): the last (count, root) each peer
    /// ACCEPTED from this node. The next witness to that
    /// peer proves consistency from this head. Mirrors
    /// the `witness_sent` store table (loaded at startup,
    /// advanced only on outcome byte 0). Arc-shared so
    /// the detached witness thread can advance it.
    pub witness_sent: Arc<Mutex<HashMap<[u8; 32], (u64, [u8; 32])>>>,
    pub quarantined: Mutex<bool>,
    pub quarantine_manifest: Mutex<Option<Value>>,
    pub quarantines: Mutex<Vec<QuarantineEvent>>,
    /// The spine-derived union membership view, cached by
    /// (local leaf count, replica generation) — spec D3.
    /// `admitted` is node_id_hex -> 32-byte key for every
    /// node active in at least one source walk (the local
    /// spine or any verified replica) and removed in none;
    /// `removed` is every node seen-but-inactive in any
    /// source walk. Leaf counts only grow and the replica
    /// generation bumps on every replica write, so the pair
    /// is a sound cache key; a membership change lands on
    /// the next frame after its leaf appends or its sync
    /// applies. Any store error fails the frame closed
    /// (see member_pubkey / spine_removed).
    pub membership_cache: Mutex<Option<CachedUnion>>,
    /// Witness backends for governance-event publication
    /// (item 6): the configured targets, from
    /// IL2_WITNESS_BACKENDS (or the legacy single
    /// IL2_WITNESS_BACKEND). Empty = witness off. Set after
    /// construction in main(), like the Sidecar's.
    pub witness_backends: Vec<crate::witness::WitnessBackend>,
    /// Required witnesses for the event quorum (item 6): from
    /// IL2_WITNESS_REQUIRED, default = all backends.
    pub witness_required: usize,
    /// Per-peer rate limiter (spec fleet_rate_limiting_spec.md):
    /// None = off (the default — an unconfigured node behaves
    /// exactly as before). Set in main() from the IL2_RATE_*
    /// vars; shared with the HTTP sidecar so /audit/rate-limits
    /// reports one limiter, not two.
    pub rate_limiter: Option<Arc<crate::rate_limit::RateLimiter>>,
    /// Pack officers + threshold (roadmap 9 D1): the
    /// registered officer set a pack envelope must verify
    /// against (operator-set equality + quorum). Set in
    /// main() from the same officers/threshold as the
    /// startup pack load; an empty set refuses every pack.
    pub pack_officers: Vec<(String, Vec<u8>)>,
    pub pack_threshold: usize,
    /// The folded policy fingerprint currently in force
    /// (roadmap 9 D2): what gossip-written PACK_STAGED
    /// leaves carry. Set in main() to the Sidecar's folded
    /// fp and updated by the Sidecar on activation — the
    /// gossip state deliberately does NOT fold it itself
    /// (its policy_fingerprint stays the unfolded base, so
    /// checkpoint policy_hash never moves on activation).
    pub leaf_policy_fingerprint: Mutex<String>,
}

/// The cached union membership view (spec D3): one walk per
/// source spine (the local spine plus every verified peer
/// replica), merged. `admitted` holds the nodes active in at
/// least one source walk and removed in none, with their
/// decoded keys; `removed` holds every node seen-but-inactive
/// in any source walk. Cached by (local leaf count, replica
/// generation).
pub struct CachedUnion {
    leaf_count: usize,
    replica_version: u64,
    admitted: BTreeMap<String, [u8; 32]>,
    removed: BTreeSet<String>,
}

impl GossipState {
    /// Build the local view for comparison: the current
    /// root, leaf count, observed-models root, and policy
    /// hash. `source` supplies the reference f_total/eps.
    pub fn local_view(&self, source: &FleetCheckpoint) -> Result<LocalView, String> {
        let (leaf_count, local_root) = self.store.snapshot()?;
        let models = observed_models_from_store(&self.store)?;
        let model_refs: Vec<&str> = models.iter().map(|s| s.as_str()).collect();
        let (models_root, models_count) = observed_models_root(&model_refs);
        Ok(LocalView {
            local_root,
            leaf_count: leaf_count as u64,
            observed_models_root: models_root,
            observed_models_count: models_count,
            policy_hash: policy_hash_from_str(&self.policy_fingerprint),
            source_f_total: source.f_total,
            source_eps: source.eps,
        })
    }

    /// Restore the runtime quarantine state from the store
    /// (restart persistence): when a manifest was recorded
    /// before the restart, the node is quarantined-flagged
    /// and the latest manifest is in memory. The denylist
    /// needs no restore: it lives in the store table and is
    /// checked on every envelope. Call once at startup;
    /// fail-closed (a store that cannot be read refuses
    /// the listener).
    pub fn restore_from_store(&self) -> Result<(), String> {
        if let Some((_, manifest)) = self.store.latest_quarantine()? {
            *self.quarantined.lock().map_err(|e| e.to_string())? = true;
            *self
                .quarantine_manifest
                .lock()
                .map_err(|e| e.to_string())? = Some(manifest);
        }
        // Witness proof bases: what each peer last
        // accepted from this node. Without them the first
        // frame after a restart would carry no proof and
        // every witnessed peer would reject it.
        let mut sent = self.witness_sent.lock().map_err(|e| e.to_string())?;
        for (id, seq, root) in self.store.witness_sent_all()? {
            sent.insert(id, (seq, root));
        }
        Ok(())
    }

    /// The seq of a QUARANTINED spine leaf already recorded
    /// for this (source, envelope_seq), if any. Lets a
    /// retried divergence reuse the existing leaf instead of
    /// appending a second one for the same envelope (the leaf
    /// may have landed while the manifest signing or persist
    /// failed on a previous attempt).
    fn find_quarantine_leaf_seq(
        &self,
        source_node_id: &[u8; 32],
        envelope_seq: u64,
    ) -> Result<Option<usize>, String> {
        let source_hex = merkle::hex32(source_node_id);
        let n = self.store.leaf_count()?;
        for seq in 0..n {
            let leaf = self.store.leaf(seq)?;
            if leaf.get("event").and_then(|v| v.as_str()) != Some("QUARANTINED") {
                continue;
            }
            if leaf.get("source_node_id").and_then(|v| v.as_str()) != Some(source_hex.as_str())
            {
                continue;
            }
            if leaf.get("source_envelope_seq").and_then(|v| v.as_u64()) != Some(envelope_seq) {
                continue;
            }
            return Ok(Some(seq));
        }
        Ok(None)
    }

    /// Record a verified divergence (idempotent). A manifest
    /// already recorded for this (source, envelope_seq) is
    /// reused — no second leaf, no second manifest. Otherwise
    /// the QUARANTINED leaf is appended (reusing an existing
    /// leaf for this envelope when the manifest step failed on
    /// a previous attempt), the trip manifest is signed with
    /// the KeyStore key, and the manifest + denylist land in
    /// one transaction. Sets the runtime quarantined flag and
    /// latest manifest, and logs the event. Returns the
    /// quarantine seq (the manifest table seq).
    ///
    /// Partial-failure modes (all logged, all fail-closed
    /// for the caller): when the leaf append fails, nothing
    /// is recorded; when signing or the manifest persist
    /// fails after the leaf landed, the leaf stands alone as
    /// evidence (it carries every divergence field) and a
    /// retried envelope reuses it instead of duplicating it.
    fn record_quarantine(
        &self,
        env: &VaccineEnvelope,
        local: &LocalView,
    ) -> Result<i64, String> {
        let source_id = env.source_checkpoint.node_id;
        let envelope_seq = env.source_checkpoint.envelope_seq;
        // Already recorded: reuse, do not duplicate. A
        // quorum_revocation manifest stored under this
        // (source, seq) key is NOT a divergence record
        // for this envelope (quorum manifests land with
        // envelope_seq 0) — it must not be reused here.
        if let Some((seq, manifest)) = self.store.quarantine_for(&source_id, envelope_seq)? {
            if manifest.get("kind").and_then(|v| v.as_str()) == Some("quarantine") {
                *self.quarantined.lock().map_err(|e| e.to_string())? = true;
                *self
                    .quarantine_manifest
                    .lock()
                    .map_err(|e| e.to_string())? = Some(manifest);
                return Ok(seq);
            }
        }
        let keystore = self.keystore.as_ref().ok_or_else(|| {
            "no keystore configured (custody is required for a signed quarantine manifest)"
                .to_string()
        })?;
        // Reuse a leaf that landed on a previous attempt
        // whose manifest step failed, else append a fresh one.
        let leaf_seq = match self.find_quarantine_leaf_seq(&source_id, envelope_seq)? {
            Some(seq) => seq,
            None => {
                let leaf = quarantine_leaf(
                    &self.node_id,
                    &self.policy_fingerprint,
                    &source_id,
                    envelope_seq,
                    &env.source_checkpoint.local_root,
                    env.source_checkpoint.leaf_count,
                    &local.local_root,
                    local.leaf_count,
                );
                self.store.append(leaf)?
            }
        };
        let issued = now_ns();
        let manifest = quarantine_manifest(
            &self.node_id,
            &self.policy_fingerprint,
            &source_id,
            envelope_seq,
            &env.source_checkpoint.local_root,
            env.source_checkpoint.leaf_count,
            &local.local_root,
            local.leaf_count,
            leaf_seq,
            issued,
        );
        let signed = sign_manifest(manifest, keystore.as_ref())?;
        let seq =
            self.store
                .record_quarantine_and_deny(&signed, &source_id, envelope_seq, issued)?;
        *self.quarantined.lock().map_err(|e| e.to_string())? = true;
        *self
            .quarantine_manifest
            .lock()
            .map_err(|e| e.to_string())? = Some(signed);
        self.quarantines.lock().unwrap().push(QuarantineEvent {
            source_node_id: source_id,
            envelope_seq,
            source_root: env.source_checkpoint.local_root,
            local_root: local.local_root,
            local_leaf_count: local.leaf_count,
            source_leaf_count: env.source_checkpoint.leaf_count,
            quarantine_leaf_seq: leaf_seq,
            issued_at_ns: issued,
        });
        Ok(seq)
    }

    /// Fold one source walk into the union's accumulators
    /// (spec D3): removed gains every seen-but-inactive id;
    /// fps gains each active id's fingerprint (a second
    /// source disagreeing on one id marks it conflicted);
    /// pubkeys keeps the first non-empty pubkey per id.
    fn union_fold(
        walk: crate::http::MembershipWalk,
        fps: &mut BTreeMap<String, String>,
        pubkeys: &mut BTreeMap<String, String>,
        removed: &mut BTreeSet<String>,
        conflicts: &mut BTreeSet<String>,
    ) {
        for id in &walk.seen {
            if !walk.active.contains_key(id) {
                removed.insert(id.clone());
            }
        }
        for (id, fp) in &walk.active {
            match fps.get(id) {
                Some(existing) if existing != fp => {
                    conflicts.insert(id.clone());
                }
                Some(_) => {}
                None => {
                    fps.insert(id.clone(), fp.clone());
                }
            }
            if let Some(b64) = walk.pubkeys.get(id) {
                if !b64.is_empty() {
                    pubkeys.entry(id.clone()).or_insert_with(|| b64.clone());
                }
            }
        }
    }

    /// The union membership view (spec D3): one walk per source
    /// spine — the local spine plus every verified peer replica
    /// — merged. A node is admitted iff it is active in at least
    /// one source walk and removed in none (removed =
    /// seen-but-inactive in that source's final walk state); a
    /// fingerprint conflict for one node id across sources
    /// excludes that node. A malformed stored pubkey (bad
    /// base64, wrong length) excludes that node without
    /// poisoning the rest. Cached by (local leaf count, replica
    /// generation); a store error fails closed.
    fn union_membership(
        &self,
    ) -> Result<(BTreeMap<String, [u8; 32]>, BTreeSet<String>), String> {
        let count = self.store.leaf_count()?;
        let replica_version = self.store.replica_version();
        {
            let cache = self
                .membership_cache
                .lock()
                .map_err(|e| e.to_string())?;
            if let Some(cached) = cache.as_ref() {
                if cached.leaf_count == count
                    && cached.replica_version == replica_version
                {
                    return Ok((cached.admitted.clone(), cached.removed.clone()));
                }
            }
        }
        let mut fps: BTreeMap<String, String> = BTreeMap::new();
        let mut pubkeys: BTreeMap<String, String> = BTreeMap::new();
        let mut removed: BTreeSet<String> = BTreeSet::new();
        let mut conflicts: BTreeSet<String> = BTreeSet::new();
        Self::union_fold(
            crate::http::membership_walk_from(&self.store, count)?,
            &mut fps,
            &mut pubkeys,
            &mut removed,
            &mut conflicts,
        );
        for peer in self.store.replica_peers()? {
            let leaves: Vec<(usize, Value)> = self
                .store
                .replica_leaves(&peer)?
                .into_iter()
                .map(|(seq, leaf)| (seq as usize, leaf))
                .collect();
            Self::union_fold(
                crate::http::membership_walk_leaves(&leaves),
                &mut fps,
                &mut pubkeys,
                &mut removed,
                &mut conflicts,
            );
        }
        let mut admitted: BTreeMap<String, [u8; 32]> = BTreeMap::new();
        for (id, _fp) in &fps {
            if removed.contains(id) || conflicts.contains(id) {
                continue;
            }
            let Some(b64) = pubkeys.get(id) else {
                continue;
            };
            let Ok(bytes) = crate::base64_decode(b64) else {
                continue;
            };
            let Ok(key): Result<[u8; 32], _> = bytes.try_into() else {
                continue;
            };
            admitted.insert(id.clone(), key);
        }
        let removed_out = removed.clone();
        *self
            .membership_cache
            .lock()
            .map_err(|e| e.to_string())? = Some(CachedUnion {
            leaf_count: count,
            replica_version,
            admitted: admitted.clone(),
            removed: removed_out,
        });
        Ok((admitted, removed))
    }

    /// Resolve a sender's key: the configured `IL2_FLEET_NODES`
    /// first, else the union walk (spec D1). Ok(None) is an
    /// unknown node — rejected by the caller. Err is a store
    /// error — also rejected, with a distinct log line.
    fn member_pubkey(&self, node_id: &[u8; 32]) -> Result<Option<[u8; 32]>, String> {
        if let Some(key) = self.node_keys.get(node_id) {
            return Ok(Some(*key));
        }
        let (admitted, _) = self.union_membership()?;
        Ok(admitted.get(&merkle::hex32(node_id)).copied())
    }

    /// Whether the spine says this node was removed (item 3b,
    /// now over the union walk — spec D3): the node was named
    /// by a membership leaf in any source spine and is not
    /// currently active in any. A node no spine ever saw is NOT
    /// removed. The removed set is cached (see the
    /// membership_cache field); a store error fails closed
    /// (the caller rejects the frame).
    fn spine_removed(&self, node_id: &[u8; 32]) -> Result<bool, String> {
        let node_hex = merkle::hex32(node_id);
        let (_, removed) = self.union_membership()?;
        Ok(removed.contains(&node_hex))
    }

    /// Active peers for a suspect's revocation threshold:
    /// the configured `IL2_FLEET_NODES` UNION the union
    /// walk's admitted set (spec D4) — minus the suspect,
    /// minus locally denylisted nodes, minus this node
    /// itself (its own attestation is dropped on receipt,
    /// so it can never count toward its own threshold).
    /// Rust has no "partitioned" concept; a node that
    /// never gossips simply never attests (liveness limit,
    /// see module docs).
    fn active_peer_count(&self, suspect_id: &[u8; 32]) -> Result<usize, String> {
        let self_id = node_id_from_str(&self.node_id);
        let mut ids: BTreeSet<[u8; 32]> =
            self.node_keys.keys().copied().collect();
        let (admitted, _) = self.union_membership()?;
        for hex in admitted.keys() {
            if let Some(key) = hex32_decode(hex) {
                ids.insert(key);
            }
        }
        let mut count = 0;
        for id in &ids {
            if id == suspect_id || *id == self_id {
                continue;
            }
            if self.store.gossip_is_denied(id)? {
                continue;
            }
            // Item 3b: a spine-removed node can no longer
            // attest, so it must not count toward the
            // denominator either — counting it would make a
            // later revocation threshold unreachable.
            if self.spine_removed(id)? {
                continue;
            }
            count += 1;
        }
        Ok(count)
    }

    /// Record a quorum revocation (idempotent). A manifest
    /// already recorded for this suspect is reused — no
    /// second leaf, no second manifest. Otherwise the
    /// QUORUM_REVOCATION leaf is appended (the local root
    /// BEFORE the leaf is the leaf's output_hash), the trip
    /// manifest is signed with the KeyStore key, and the
    /// manifest + denylist land in one transaction (the
    /// `quarantines` table stores the manifest with
    /// envelope_seq 0 — there is no single envelope; the
    /// manifest's kind is the discriminator, and
    /// `record_quarantine` refuses to reuse a
    /// quorum_revocation manifest as a divergence record).
    /// Sets the runtime quarantined flag and latest
    /// manifest. Returns the quarantine seq and whether
    /// this call recorded it (false = reused).
    ///
    /// Partial-failure modes mirror `record_quarantine`:
    /// a leaf that landed while signing or persisting
    /// failed stands alone as evidence; a retry reuses
    /// the existing record instead of duplicating it.
    /// (A leaf that landed alone is found by scanning
    /// for a QUORUM_REVOCATION leaf naming this suspect;
    /// the manifest step then reuses it.)
    fn record_quorum_revocation(
        &self,
        suspect_id: &[u8; 32],
        attestations: usize,
        needed: usize,
    ) -> Result<(i64, bool), String> {
        if let Some((seq, manifest)) = self.store.quorum_revocation_for(suspect_id)? {
            *self.quarantined.lock().map_err(|e| e.to_string())? = true;
            *self
                .quarantine_manifest
                .lock()
                .map_err(|e| e.to_string())? = Some(manifest);
            return Ok((seq, false));
        }
        let keystore = self.keystore.as_ref().ok_or_else(|| {
            "no keystore configured (custody is required for a signed quorum manifest)"
                .to_string()
        })?;
        let local_root = self.store.root()?;
        let leaf_seq = match self.find_quorum_leaf_seq(suspect_id)? {
            Some(seq) => seq,
            None => {
                let leaf = quorum_revocation_leaf(
                    &self.node_id,
                    &self.policy_fingerprint,
                    suspect_id,
                    &local_root,
                    attestations,
                    needed,
                );
                self.store.append(leaf)?
            }
        };
        let issued = now_ns();
        let manifest = quorum_revocation_manifest(
            &self.node_id,
            &self.policy_fingerprint,
            suspect_id,
            attestations,
            needed,
            leaf_seq,
            issued,
        );
        let signed = sign_manifest(manifest, keystore.as_ref())?;
        let seq =
            self.store
                .record_quarantine_and_deny(&signed, suspect_id, 0, issued)?;
        *self.quarantined.lock().map_err(|e| e.to_string())? = true;
        *self
            .quarantine_manifest
            .lock()
            .map_err(|e| e.to_string())? = Some(signed);
        // Publish the governance event (item 6): the
        // revocation is witnessed at record time, to the same
        // backends under the same quorum as checkpoints.
        // Best-effort — a queue failure is logged, the
        // revocation stands. The dedup path above returns
        // before here, so a re-attested revocation is never
        // published twice.
        if !self.witness_backends.is_empty() {
            let fields = serde_json::json!({
                "suspect_node_id": crate::merkle::hex32(suspect_id),
                "attestations": attestations,
                "needed": needed,
                "output_hash": crate::base64_encode(&local_root),
                "policy_fingerprint": self.policy_fingerprint,
            });
            if let Err(e) = crate::witness::queue_event_publication(
                &self.store,
                "QUORUM_REVOCATION",
                &self.node_id,
                leaf_seq as i64,
                &fields,
                keystore.as_ref(),
                &self.witness_backends,
                self.witness_required,
            ) {
                eprintln!(
                    "gossip: quorum-revocation event for {} not queued for witnessing (logged): {}",
                    crate::merkle::hex32(suspect_id),
                    e
                );
            }
        }
        Ok((seq, true))
    }

    /// The seq of a QUORUM_REVOCATION spine leaf already
    /// recorded for this suspect, if any. Lets a retried
    /// threshold reuse the existing leaf instead of
    /// appending a second one for the same suspect (the
    /// leaf may have landed while the manifest signing or
    /// persist failed on a previous attempt).
    fn find_quorum_leaf_seq(&self, suspect_id: &[u8; 32]) -> Result<Option<usize>, String> {
        let suspect_hex = merkle::hex32(suspect_id);
        let n = self.store.leaf_count()?;
        for seq in 0..n {
            let leaf = self.store.leaf(seq)?;
            if leaf.get("event").and_then(|v| v.as_str()) != Some("QUARANTINED") {
                continue;
            }
            if leaf.get("breach").and_then(|v| v.as_str()) != Some("QUORUM_REVOCATION") {
                continue;
            }
            if leaf.get("suspect_node_id").and_then(|v| v.as_str()) != Some(suspect_hex.as_str())
            {
                continue;
            }
            return Ok(Some(seq));
        }
        Ok(None)
    }

    /// The seq of a WITNESS_FORK spine leaf already
    /// recorded for this source at this leaf count, if
    /// any. Lets a retried fork reuse the existing leaf
    /// instead of appending a second one for the same
    /// fork (the leaf may have landed while the manifest
    /// signing or persist failed on a previous attempt).
    fn find_witness_fork_leaf_seq(
        &self,
        source_node_id: &[u8; 32],
        source_leaf_count: u64,
    ) -> Result<Option<usize>, String> {
        let source_hex = merkle::hex32(source_node_id);
        let n = self.store.leaf_count()?;
        for seq in 0..n {
            let leaf = self.store.leaf(seq)?;
            if leaf.get("event").and_then(|v| v.as_str()) != Some("QUARANTINED") {
                continue;
            }
            if leaf.get("breach").and_then(|v| v.as_str()) != Some("WITNESS_FORK") {
                continue;
            }
            if leaf.get("source_node_id").and_then(|v| v.as_str()) != Some(source_hex.as_str())
            {
                continue;
            }
            if leaf.get("source_leaf_count").and_then(|v| v.as_u64()) != Some(source_leaf_count)
            {
                continue;
            }
            return Ok(Some(seq));
        }
        Ok(None)
    }

    /// Record a witness fork (idempotent). A manifest
    /// already recorded for this (source, leaf count) with
    /// kind "witness_fork" is reused — no second leaf, no
    /// second manifest. (A divergence record at the same
    /// key is a different kind and is NOT reused: the
    /// `quarantines` table holds one row per record, and
    /// `quarantine_for` returns the latest, so the kind
    /// check is what keeps the two apart.) Otherwise the
    /// WITNESS_FORK leaf is appended (reusing an existing
    /// leaf for this fork when the manifest step failed on
    /// a previous attempt), the trip manifest is signed
    /// with the KeyStore key, and the manifest + denylist
    /// land in one transaction. The manifest's
    /// `envelope_seq` column carries the forked leaf count
    /// (there is no envelope here); the manifest itself
    /// names the count as `source_leaf_count`. Sets the
    /// runtime quarantined flag and latest manifest.
    /// Returns Ok(()) — the quarantine seq is available
    /// from `quarantine_for` when needed.
    ///
    /// Partial-failure modes mirror `record_quarantine`:
    /// a leaf that landed while signing or persisting
    /// failed stands alone as evidence; a retry reuses
    /// it instead of duplicating it.
    fn record_witness_fork(
        &self,
        w: &RootWitness,
        witnessed_root: &[u8; 32],
        witnessed_at_count: Option<u64>,
    ) -> Result<(), String> {
        let source_id = w.node_id;
        let leaf_count = w.leaf_count;
        if let Some((_seq, manifest)) = self.store.quarantine_for(&source_id, leaf_count)? {
            if manifest.get("kind").and_then(|v| v.as_str()) == Some("witness_fork") {
                *self.quarantined.lock().map_err(|e| e.to_string())? = true;
                *self
                    .quarantine_manifest
                    .lock()
                    .map_err(|e| e.to_string())? = Some(manifest);
                return Ok(());
            }
        }
        let keystore = self.keystore.as_ref().ok_or_else(|| {
            "no keystore configured (custody is required for a signed quarantine manifest)"
                .to_string()
        })?;
        let (local_leaf_count, local_root) = self.store.snapshot()?;
        let leaf_seq = match self.find_witness_fork_leaf_seq(&source_id, leaf_count)? {
            Some(seq) => seq,
            None => {
                let leaf = witness_fork_leaf(
                    &self.node_id,
                    &self.policy_fingerprint,
                    &source_id,
                    leaf_count,
                    &w.root,
                    witnessed_root,
                    witnessed_at_count,
                    &local_root,
                    local_leaf_count as u64,
                );
                self.store.append(leaf)?
            }
        };
        let issued = now_ns();
        let manifest = witness_fork_manifest(
            &self.node_id,
            &self.policy_fingerprint,
            &source_id,
            leaf_count,
            &w.root,
            witnessed_root,
            witnessed_at_count,
            &local_root,
            local_leaf_count as u64,
            leaf_seq,
            issued,
        );
        let signed = sign_manifest(manifest, keystore.as_ref())?;
        let _seq =
            self.store
                .record_quarantine_and_deny(&signed, &source_id, leaf_count, issued)?;
        *self.quarantined.lock().map_err(|e| e.to_string())? = true;
        *self
            .quarantine_manifest
            .lock()
            .map_err(|e| e.to_string())? = Some(signed);
        self.quarantines.lock().unwrap().push(QuarantineEvent {
            source_node_id: source_id,
            // No envelope here: the forked leaf count is
            // carried in this column (see above).
            envelope_seq: leaf_count,
            source_root: w.root,
            local_root,
            local_leaf_count: local_leaf_count as u64,
            source_leaf_count: leaf_count,
            quarantine_leaf_seq: leaf_seq,
            issued_at_ns: issued,
        });
        Ok(())
    }

    /// Handle one received attestation: verify before
    /// counting, then count, then (on threshold) record
    /// the quorum revocation. Returns the outcome byte:
    /// ACCEPTED = verified and counted (threshold not
    /// newly reached, or already revoked for this
    /// suspect); REJECTED = dropped (forged, unknown or
    /// denylisted attester, self-attestation, suspect
    /// attesting about itself, over-long detail, or a
    /// duplicate); QUARANTINE = this attestation reached
    /// threshold and a NEW quorum revocation was recorded.
    ///
    /// Attestations about an already-denylisted suspect
    /// are still counted: the GOSSIP_DIVERGENCE denylist
    /// is this node's own single observation, and the
    /// quorum record is the stronger, peer-attested
    /// evidence on top of it — the denylist must not
    /// block that evidence from accumulating.
    pub fn handle_attestation(&self, msg: &PeerAttestationMsg) -> u8 {
        let self_id = node_id_from_str(&self.node_id);
        if msg.attester_id == self_id {
            eprintln!("gossip: rejecting attestation from self (self-attestation)");
            return GOSSIP_REJECTED;
        }
        if msg.attester_id == msg.suspect_id {
            eprintln!("gossip: rejecting attestation: suspect attesting about itself");
            return GOSSIP_REJECTED;
        }
        // Dynamic membership (spec D1): the attester key comes
        // from the config or the union walk.
        let attester_pubkey = match self.member_pubkey(&msg.attester_id) {
            Ok(Some(key)) => key,
            Ok(None) => {
                eprintln!(
                    "gossip: rejecting attestation from unknown node {}",
                    merkle::hex32(&msg.attester_id)
                );
                return GOSSIP_REJECTED;
            }
            Err(e) => {
                eprintln!("gossip: cannot read membership: {}", e);
                return GOSSIP_REJECTED;
            }
        };
        // Item 3b: a spine-removed attester's word no longer
        // counts, even when the config still lists it.
        match self.spine_removed(&msg.attester_id) {
            Ok(true) => {
                eprintln!(
                    "gossip: rejecting attestation from spine-removed node {}",
                    merkle::hex32(&msg.attester_id)
                );
                return GOSSIP_REJECTED;
            }
            Ok(false) => {}
            Err(e) => {
                eprintln!("gossip: cannot read membership spine: {}", e);
                return GOSSIP_REJECTED;
            }
        }
        match self.store.gossip_is_denied(&msg.attester_id) {
            Ok(true) => {
                eprintln!(
                    "gossip: rejecting attestation from denylisted node {}",
                    merkle::hex32(&msg.attester_id)
                );
                return GOSSIP_REJECTED;
            }
            Ok(false) => {}
            Err(e) => {
                eprintln!("gossip: cannot read denylist: {}", e);
                return GOSSIP_REJECTED;
            }
        }
        // Roadmap 7 D1: freshness first (window, expiry,
        // sequence), then signature — the same fail-closed
        // order as `verify_envelope`. The seq check reads
        // the store's per-attester last-seen seq, which
        // lives outside the mutable attestations table, so
        // a replay after an operator clearing is rejected
        // here even though the row is gone. The seq is
        // only ADVANCED inside `attestation_record`, after
        // the signature verifies, so a forged frame with a
        // huge seq cannot poison the state.
        if let Err(e) = msg.check_freshness(now_ns()) {
            eprintln!("gossip: rejecting attestation: {}", e);
            return GOSSIP_REJECTED;
        }
        match self.store.attestation_last_seq(&msg.attester_id) {
            Ok(Some(last)) if msg.attester_seq <= last => {
                eprintln!(
                    "gossip: rejecting attestation: seq {} not newer than last seen {}",
                    msg.attester_seq, last
                );
                return GOSSIP_REJECTED;
            }
            Ok(_) => {}
            Err(e) => {
                eprintln!("gossip: cannot read attestation seq: {}", e);
                return GOSSIP_REJECTED;
            }
        }
        if !msg.verify_signature(&attester_pubkey) {
            eprintln!("gossip: rejecting attestation: signature does not verify");
            return GOSSIP_REJECTED;
        }
        let Ok(recorded) = self.store.attestation_record(
            &msg.attester_id,
            &msg.suspect_id,
            msg.failure_kind.as_str(),
            &msg.detail,
            &msg.signature,
            msg.issued_at_ns,
            msg.expires_at_ns,
            msg.attester_seq,
            msg.algorithm,
            now_ns(),
        ) else {
            eprintln!("gossip: cannot record attestation");
            return GOSSIP_REJECTED;
        };
        if !recorded {
            eprintln!("gossip: dropping duplicate attestation (already counted)");
            return GOSSIP_REJECTED;
        }
        let count = match self.store.attestation_count(&msg.suspect_id) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("gossip: cannot count attestations: {}", e);
                return GOSSIP_REJECTED;
            }
        };
        let peers = match self.active_peer_count(&msg.suspect_id) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("gossip: cannot count active peers: {}", e);
                return GOSSIP_REJECTED;
            }
        };
        let need = quorum_needed(peers);
        if need == 0 || count < need {
            eprintln!(
                "gossip: attestation counted: suspect {} now {}/{} (need {})",
                merkle::hex32(&msg.suspect_id),
                count,
                peers,
                need
            );
            return GOSSIP_ACCEPTED;
        }
        match self.record_quorum_revocation(&msg.suspect_id, count, need) {
            Ok((_seq, true)) => {
                eprintln!(
                    "gossip: QUORUM REVOCATION: suspect {} attested by {}/{} peers; QUORUM_REVOCATION leaf + signed manifest recorded; suspect denylisted; local tree preserved, node keeps governing",
                    merkle::hex32(&msg.suspect_id),
                    count,
                    peers
                );
                GOSSIP_QUARANTINE
            }
            Ok((_seq, false)) => GOSSIP_ACCEPTED, // already revoked: counted, nothing new
            Err(e) => {
                eprintln!(
                    "gossip: threshold reached but quorum revocation recording failed: {}",
                    e
                );
                GOSSIP_REJECTED
            }
        }
    }

    /// Handle a signed root-witness frame: a peer's claim
    /// about its own chain head. Verify-before-record, in
    /// order: not self, known node, not denylisted,
    /// signature valid, non-empty chain. Then compare
    /// against the last witnessed (count, root) for this
    /// source:
    /// - never seen: record, ACCEPTED.
    /// - same count, same root: duplicate, ACCEPTED.
    /// - same count, DIFFERENT root: a provable fork --
    ///   the source rewrote history and re-committed.
    ///   Record a WITNESS_FORK quarantine (leaf + signed
    ///   manifest + denylist) and return QUARANTINE. The
    ///   witnessed root is NOT overwritten: the fork claim
    ///   is rejected as evidence.
    /// - higher count: record the new head, ACCEPTED.
    /// - lower count: stale, REJECTED (the receiver keeps
    ///   only the last witnessed head, so it cannot judge
    ///   an old claim -- it drops it rather than trusting
    ///   it).
    /// Verify a pack envelope against this node's officers
    /// + threshold and stage it (roadmap 9 D1): the shared
    /// staging core for the gossip receiver and the
    /// anti-entropy pack exchange. Idempotent by
    /// fingerprint (an already-held pack is a no-op).
    /// Returns Ok(true) when the pack was newly staged,
    /// Ok(false) when it was already held. A newly staged
    /// pack writes a PACK_STAGED spine leaf carrying the
    /// folded fingerprint in force (leaf_policy_fingerprint,
    /// kept current by the Sidecar) — never record_system:
    /// the gossip state holds the store, not a Sidecar.
    pub fn stage_gossip_pack(&self, pack_json: &str) -> Result<bool, String> {
        let doc: Value = serde_json::from_str(pack_json)
            .map_err(|e| format!("pack JSON is not valid: {}", e))?;
        let verified =
            crate::pack::verify_pack_envelope(&doc, &self.pack_officers, self.pack_threshold)?;
        if self
            .store
            .staged_pack(&verified.fingerprint)?
            .is_some()
        {
            return Ok(false);
        }
        let inserted = self.store.stage_pack(
            &verified.fingerprint,
            &verified.kind,
            pack_json,
            &verified.version,
            verified.effective_from.as_deref(),
            verified.supersedes.as_deref(),
            crate::store::now_unix(),
        )?;
        if !inserted {
            return Ok(false);
        }
        let folded = self
            .leaf_policy_fingerprint
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|e| e.into_inner().clone());
        let leaf = crate::pack::pack_staged_leaf(
            &self.node_id,
            &folded,
            &verified.pack_id,
            &verified.version,
            &verified.kind,
            &verified.fingerprint,
            verified.effective_from.as_deref(),
            verified.supersedes.as_deref(),
            &self.node_id,
        );
        self.store.append(leaf)?;
        Ok(true)
    }

    /// Receive a signed pack envelope (roadmap 9 D1): the
    /// same fail-closed order as attestations — self-check,
    /// known-node check, spine-removed check, denylist,
    /// freshness (window, expiry, future), frame signature
    /// against the sender's membership pubkey — then the
    /// envelope verifies against this node's own officers +
    /// threshold and stages. A re-delivery inside the 24h
    /// window is an accepted no-op (idempotent by
    /// fingerprint), not a rejection. No per-sender
    /// sequence: the pack fingerprint is the replay key.
    pub fn handle_pack_envelope(&self, msg: &PackEnvelopeMsg) -> u8 {
        let self_id = node_id_from_str(&self.node_id);
        if msg.node_id == self_id {
            eprintln!("gossip: rejecting pack envelope from self (self-delivery)");
            return GOSSIP_REJECTED;
        }
        let sender_pubkey = match self.member_pubkey(&msg.node_id) {
            Ok(Some(key)) => key,
            Ok(None) => {
                eprintln!(
                    "gossip: rejecting pack envelope from unknown node {}",
                    merkle::hex32(&msg.node_id)
                );
                return GOSSIP_REJECTED;
            }
            Err(e) => {
                eprintln!("gossip: cannot read membership: {}", e);
                return GOSSIP_REJECTED;
            }
        };
        match self.spine_removed(&msg.node_id) {
            Ok(true) => {
                eprintln!(
                    "gossip: rejecting pack envelope from spine-removed node {}",
                    merkle::hex32(&msg.node_id)
                );
                return GOSSIP_REJECTED;
            }
            Ok(false) => {}
            Err(e) => {
                eprintln!("gossip: cannot read membership spine: {}", e);
                return GOSSIP_REJECTED;
            }
        }
        match self.store.gossip_is_denied(&msg.node_id) {
            Ok(true) => {
                eprintln!(
                    "gossip: rejecting pack envelope from denylisted node {}",
                    merkle::hex32(&msg.node_id)
                );
                return GOSSIP_REJECTED;
            }
            Ok(false) => {}
            Err(e) => {
                eprintln!("gossip: cannot read denylist: {}", e);
                return GOSSIP_REJECTED;
            }
        }
        if let Err(e) = msg.check_freshness(now_ns()) {
            eprintln!("gossip: rejecting pack envelope: {}", e);
            return GOSSIP_REJECTED;
        }
        if !msg.verify_signature(&sender_pubkey) {
            eprintln!("gossip: rejecting pack envelope: signature does not verify");
            return GOSSIP_REJECTED;
        }
        match self.stage_gossip_pack(&msg.pack_json) {
            Ok(true) => {
                eprintln!(
                    "gossip: staged pack from {}",
                    merkle::hex32(&msg.node_id)
                );
                GOSSIP_ACCEPTED
            }
            Ok(false) => {
                eprintln!("gossip: pack already held (no-op)");
                GOSSIP_ACCEPTED
            }
            Err(e) => {
                eprintln!("gossip: rejecting pack envelope: {}", e);
                GOSSIP_REJECTED
            }
        }
    }

    /// Broadcast a staged pack to every peer (roadmap 9
    /// D1): build the signed PackEnvelopeMsg, frame it,
    /// and enqueue one durable outbox row per recipient
    /// (the same durable path as attestations — a down
    /// peer retries instead of losing the pack). Best
    /// effort: no recipients, no keystore, or an enqueue
    /// failure is logged, never fatal to the staging that
    /// triggered it. Receipts do NOT re-broadcast —
    /// anti-entropy converges the rest.
    pub fn broadcast_pack(&self, pack_json: &str) {
        if self.peer_addrs.is_empty() {
            return;
        }
        let Some(ks) = &self.keystore else {
            eprintln!("gossip: pack broadcast skipped: no keystore");
            return;
        };
        let mut msg = PackEnvelopeMsg::new(
            node_id_from_str(&self.node_id),
            pack_json.to_string(),
            now_ns(),
        );
        if let Err(e) = msg.sign(ks.as_ref()) {
            eprintln!("gossip: pack broadcast skipped: cannot sign: {}", e);
            return;
        }
        let Ok(payload) = msg.to_wire() else {
            eprintln!("gossip: pack broadcast skipped: cannot encode envelope");
            return;
        };
        let mut frame = ((payload.len() + 1) as u32).to_le_bytes().to_vec();
        frame.push(FRAME_PACK_ENVELOPE);
        frame.extend_from_slice(&payload);
        let frame_b64 = crate::base64_encode(&frame);
        // No suspect for a pack broadcast: passing our own
        // id reuses the recipient filter (skip self +
        // denylisted) without excluding any peer.
        let self_id = node_id_from_str(&self.node_id);
        let recipients = match self.broadcast_recipients(&self_id) {
            Ok(r) => r,
            Err(e) => {
                eprintln!(
                    "gossip: pack broadcast skipped: cannot list recipients: {}",
                    e
                );
                return;
            }
        };
        if recipients.is_empty() {
            return;
        }
        let now = crate::store::now_unix();
        for (peer_id, addr) in &recipients {
            let payload_json = serde_json::json!({
                "frame_b64": frame_b64,
                "peer_node_id_hex": merkle::hex32(peer_id),
            })
            .to_string();
            if let Err(e) = self.store.enqueue_outbox(
                crate::outbox::KIND_PACK,
                &addr.to_string(),
                &payload_json,
                now,
            ) {
                eprintln!(
                    "gossip: pack broadcast to {} not queued (logged): {}",
                    merkle::hex32(peer_id),
                    e
                );
            }
        }
    }

    pub fn handle_witness(&self, w: &RootWitness) -> u8 {
        let self_id = node_id_from_str(&self.node_id);
        if w.node_id == self_id {
            eprintln!("gossip: rejecting witness from self");
            return GOSSIP_REJECTED;
        }
        // Dynamic membership (spec D1): the witness key comes
        // from the config or the union walk.
        let pubkey = match self.member_pubkey(&w.node_id) {
            Ok(Some(key)) => key,
            Ok(None) => {
                eprintln!(
                    "gossip: rejecting witness from unknown node {}",
                    merkle::hex32(&w.node_id)
                );
                return GOSSIP_REJECTED;
            }
            Err(e) => {
                eprintln!("gossip: cannot read membership: {}", e);
                return GOSSIP_REJECTED;
            }
        };
        // Item 3b: a spine-removed node's witness no longer
        // counts, even when the config still lists it.
        match self.spine_removed(&w.node_id) {
            Ok(true) => {
                eprintln!(
                    "gossip: rejecting witness from spine-removed node {}",
                    merkle::hex32(&w.node_id)
                );
                return GOSSIP_REJECTED;
            }
            Ok(false) => {}
            Err(e) => {
                eprintln!("gossip: cannot read membership spine: {}", e);
                return GOSSIP_REJECTED;
            }
        }
        match self.store.gossip_is_denied(&w.node_id) {
            Ok(true) => {
                eprintln!(
                    "gossip: rejecting witness from denylisted node {}",
                    merkle::hex32(&w.node_id)
                );
                return GOSSIP_REJECTED;
            }
            Ok(false) => {}
            Err(e) => {
                eprintln!("gossip: cannot read denylist: {}", e);
                return GOSSIP_REJECTED;
            }
        }
        if !w.verify_signature(&pubkey) {
            eprintln!("gossip: rejecting witness: signature does not verify");
            return GOSSIP_REJECTED;
        }
        if w.leaf_count == 0 {
            eprintln!("gossip: rejecting witness for an empty chain");
            return GOSSIP_REJECTED;
        }
        let last = match self.store.witness_last_seen(&w.node_id) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("gossip: cannot read witnessed roots: {}", e);
                return GOSSIP_REJECTED;
            }
        };
        match last {
            None => match self.store.witness_set_last_seen(&w.node_id, w.leaf_count, &w.root) {
                Ok(()) => GOSSIP_ACCEPTED,
                Err(e) => {
                    eprintln!("gossip: cannot record witnessed root: {}", e);
                    GOSSIP_REJECTED
                }
            },
            Some((last_seq, last_root)) => {
                if w.leaf_count == last_seq && w.root == last_root {
                    return GOSSIP_ACCEPTED;
                }
                if w.leaf_count == last_seq {
                    // Same count, different root: provable fork.
                    return match self.record_witness_fork(w, &last_root, None) {
                        Ok(()) => {
                            eprintln!(
                                "gossip: WITNESS FORK: node {} claimed root {} at leaf count {}, previously witnessed {}; WITNESS_FORK leaf + signed manifest recorded; source denylisted; local tree preserved, node keeps governing",
                                merkle::hex32(&w.node_id),
                                merkle::hex32(&w.root),
                                w.leaf_count,
                                merkle::hex32(&last_root)
                            );
                            GOSSIP_QUARANTINE
                        }
                        Err(e) => {
                            eprintln!(
                                "gossip: fork detected but quarantine recording failed: {}",
                                e
                            );
                            GOSSIP_REJECTED
                        }
                    };
                }
                if w.leaf_count < last_seq {
                    eprintln!(
                        "gossip: rejecting stale witness: count {} below last witnessed {}",
                        w.leaf_count, last_seq
                    );
                    return GOSSIP_REJECTED;
                }
                // Higher count (2026-11-17): the claim must
                // prove it extends a head we hold. An
                // unverified higher head is no longer
                // recorded — that was the rollback-and-extend
                // hole.
                if w.proof_first_count == 0 {
                    if !w.proof.is_empty() {
                        eprintln!("gossip: rejecting witness: proof without a starting count");
                    } else {
                        eprintln!(
                            "gossip: rejecting witness: higher count {} with no consistency proof (last witnessed {})",
                            w.leaf_count, last_seq
                        );
                    }
                    return GOSSIP_REJECTED;
                }
                if w.proof_first_count > w.leaf_count
                    || w.proof.len() > MAX_WITNESS_PROOF_HASHES
                {
                    eprintln!(
                        "gossip: rejecting witness: malformed proof (first {} to {}, {} hashes)",
                        w.proof_first_count,
                        w.leaf_count,
                        w.proof.len()
                    );
                    return GOSSIP_REJECTED;
                }
                let held_root = match self
                    .store
                    .witness_head_at(&w.node_id, w.proof_first_count)
                {
                    Ok(Some(r)) => r,
                    Ok(None) => {
                        eprintln!(
                            "gossip: rejecting witness: no witnessed head at proof start {} (last witnessed {}); sender advances only on ACCEPTED, so the next frame's proof starts where we are",
                            w.proof_first_count, last_seq
                        );
                        return GOSSIP_REJECTED;
                    }
                    Err(e) => {
                        eprintln!("gossip: cannot read witnessed roots: {}", e);
                        return GOSSIP_REJECTED;
                    }
                };
                if held_root != w.proof_first_root {
                    // The source claims a different history
                    // at a count we already witnessed: a
                    // fork at the proof's starting count.
                    return match self.record_witness_fork(
                        w,
                        &held_root,
                        Some(w.proof_first_count),
                    ) {
                        Ok(()) => {
                            eprintln!(
                                "gossip: WITNESS FORK: node {} claimed proof root {} at leaf count {}, previously witnessed {}; WITNESS_FORK leaf + signed manifest recorded; source denylisted; local tree preserved, node keeps governing",
                                merkle::hex32(&w.node_id),
                                merkle::hex32(&w.proof_first_root),
                                w.proof_first_count,
                                merkle::hex32(&held_root)
                            );
                            GOSSIP_QUARANTINE
                        }
                        Err(e) => {
                            eprintln!(
                                "gossip: fork detected but quarantine recording failed: {}",
                                e
                            );
                            GOSSIP_REJECTED
                        }
                    };
                }
                if !merkle::verify_consistency(
                    &w.proof_first_root,
                    &w.root,
                    w.proof_first_count as usize,
                    w.leaf_count as usize,
                    &w.proof,
                ) {
                    // The signature is valid but the proof
                    // does not verify: the source signed a
                    // false extension claim. Same treatment
                    // as a fork — the two signed frames are
                    // the evidence.
                    return match self.record_witness_fork(
                        w,
                        &held_root,
                        Some(w.proof_first_count),
                    ) {
                        Ok(()) => {
                            eprintln!(
                                "gossip: WITNESS FORK: node {} sent a consistency proof from {} to {} that does not verify; WITNESS_FORK leaf + signed manifest recorded; source denylisted; local tree preserved, node keeps governing",
                                merkle::hex32(&w.node_id),
                                w.proof_first_count,
                                w.leaf_count
                            );
                            GOSSIP_QUARANTINE
                        }
                        Err(e) => {
                            eprintln!(
                                "gossip: fork detected but quarantine recording failed: {}",
                                e
                            );
                            GOSSIP_REJECTED
                        }
                    };
                }
                match self.store.witness_set_last_seen(&w.node_id, w.leaf_count, &w.root) {
                    Ok(()) => GOSSIP_ACCEPTED,
                    Err(e) => {
                        eprintln!("gossip: cannot record witnessed root: {}", e);
                        GOSSIP_REJECTED
                    }
                }
            }
        }
    }

    /// Broadcast recipients for an attestation about
    /// `suspect_id`: every configured peer address
    /// except the suspect itself, this node itself, and
    /// locally denylisted nodes (a denylisted peer is
    /// not trusted to act on the attestation, and the
    /// suspect has no business receiving word of its
    /// own attestation). Sorted by node id, so send
    /// order and logs are deterministic.
    fn broadcast_recipients(
        &self,
        suspect_id: &[u8; 32],
    ) -> Result<Vec<([u8; 32], SocketAddr)>, String> {
        let self_id = node_id_from_str(&self.node_id);
        let mut out: Vec<([u8; 32], SocketAddr)> = Vec::new();
        for (id, addr) in &self.peer_addrs {
            if id == suspect_id || *id == self_id {
                continue;
            }
            if self.store.gossip_is_denied(id)? {
                continue;
            }
            out.push((*id, *addr));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    /// Broadcast this node's attestation about a suspect
    /// it has itself verified divergent, when peer
    /// addresses are configured. Best-effort and
    /// asynchronous: the attestation is built here (via
    /// `attest_divergence`, which refuses unless the
    /// divergence is recorded), then a detached thread
    /// sends the tagged frame to each recipient and logs
    /// the outcome byte it gets back (or the failure).
    /// A peer that is down, slow, or rejects the frame
    /// never affects the caller — the quarantine is
    /// already recorded before this runs, and the
    /// envelope outcome is decided independently. No
    /// recipients, or no configured addresses, is a
    /// silent no-op (manual delivery stays available).
    fn broadcast_attestation_for(&self, suspect_id: &[u8; 32]) {
        if self.peer_addrs.is_empty() {
            return;
        }
        let msg = match self.attest_divergence(suspect_id) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("gossip: broadcast skipped: {}", e);
                return;
            }
        };
        let recipients = match self.broadcast_recipients(suspect_id) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("gossip: broadcast skipped: cannot list recipients: {}", e);
                return;
            }
        };
        if recipients.is_empty() {
            return;
        }
        let Ok(payload) = msg.to_wire() else {
            eprintln!("gossip: broadcast skipped: cannot encode attestation");
            return;
        };
        let mut frame = ((payload.len() + 1) as u32).to_le_bytes().to_vec();
        frame.push(FRAME_ATTESTATION);
        frame.extend_from_slice(&payload);
        let frame_b64 = crate::base64_encode(&frame);
        let suspect_hex = merkle::hex32(suspect_id);
        // Durable broadcast (2026-11-17): one outbox row per
        // recipient, dispatched by the worker thread with
        // retry and outcome handling. A down peer no longer
        // loses the attestation — the row retries until the
        // peer answers or exhausts. An enqueue failure is
        // logged, never fatal to the quarantine that
        // triggered the broadcast.
        let now = crate::store::now_unix();
        for (peer_id, addr) in &recipients {
            let payload_json = serde_json::json!({
                "frame_b64": frame_b64,
                "peer_node_id_hex": merkle::hex32(peer_id),
            })
            .to_string();
            if let Err(e) = self.store.enqueue_outbox(
                crate::outbox::KIND_ATTESTATION,
                &addr.to_string(),
                &payload_json,
                now,
            ) {
                eprintln!(
                    "gossip: broadcast to {} about {} not queued (logged): {}",
                    merkle::hex32(peer_id),
                    suspect_hex,
                    e
                );
            }
        }
    }

    /// Recipients for a root witness about THIS node's own
    /// chain: every configured peer address except this
    /// node itself and locally denylisted nodes. (A
    /// witness is not about a suspect, so there is no
    /// suspect to exclude; a denylisted peer is not
    /// trusted to hold the witness.) Sorted by node id,
    /// so send order and logs are deterministic.
    fn witness_recipients(&self) -> Result<Vec<([u8; 32], SocketAddr)>, String> {
        let self_id = node_id_from_str(&self.node_id);
        let mut out: Vec<([u8; 32], SocketAddr)> = Vec::new();
        for (id, addr) in &self.peer_addrs {
            if *id == self_id {
                continue;
            }
            if self.store.gossip_is_denied(id)? {
                continue;
            }
            out.push((*id, *addr));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    /// Witness this node's own chain head after a leaf
    /// commit: sign (node_id, leaf_count, root, proof) with
    /// the KeyStore key and send the tagged frame to every
    /// witness recipient. Called from the store's commit
    /// hook, on the append path — so the signing and the
    /// sending both happen in a detached thread, and a
    /// slow KeyStore (KMS/Vault round trip per leaf) or a
    /// down peer can never stall a commit or a request.
    /// Best-effort: a failed sign or send is logged and
    /// forgotten; the next leaf's witness covers the
    /// chain again.
    ///
    /// The frame carries an RFC 6962 consistency proof
    /// from the last head that peer ACCEPTED (2026-11-17),
    /// so the receiver can verify the new root extends
    /// the head it holds. Frames are built per recipient
    /// — the proof differs per peer — so one KeyStore
    /// sign per leaf per peer. The proof base advances
    /// ONLY on outcome byte 0 (ACCEPTED): a peer that
    /// rejected or never answered keeps its old base, and
    /// the next frame's proof spans the gap, so a missed
    /// frame self-heals on the next leaf instead of
    /// desyncing the peer. A proof that cannot be computed
    /// (the store holds fewer leaves than the count —
    /// only possible with a caller that passes counts the
    /// store does not have) falls back to a no-proof frame
    /// rather than skipping the witness: a witnessed
    /// receiver rejects a no-proof frame, so the fallback
    /// is fail-closed at the receiver.
    pub fn witness(&self, leaf_count: usize, root: [u8; 32]) {
        if self.peer_addrs.is_empty() {
            return;
        }
        let Some(keystore) = self.keystore.clone() else {
            return;
        };
        let recipients = match self.witness_recipients() {
            Ok(r) => r,
            Err(e) => {
                eprintln!("gossip: witness skipped: cannot list recipients: {}", e);
                return;
            }
        };
        if recipients.is_empty() {
            return;
        }
        let node_id = node_id_from_str(&self.node_id);
        let leaf_count_u64 = leaf_count as u64;
        let store = Arc::clone(&self.store);
        // The proof bases are read under the map lock here
        // (one read per recipient) and advanced by the
        // sending thread on ACCEPTED; a stale read only
        // means a proof from an older head, which the
        // receiver still holds in its window.
        let bases: Vec<([u8; 32], Option<(u64, [u8; 32])>)> = {
            let sent = match self.witness_sent.lock() {
                Ok(g) => g,
                Err(e) => {
                    eprintln!("gossip: witness skipped: cannot read proof bases: {}", e);
                    return;
                }
            };
            recipients
                .iter()
                .map(|(id, _)| (*id, sent.get(id).copied()))
                .collect()
        };
        let witness_sent = self.witness_sent.clone();
        std::thread::spawn(move || {
            for (peer_id, addr) in recipients {
                let base = bases
                    .iter()
                    .find(|(id, _)| *id == peer_id)
                    .and_then(|(_, b)| *b);
                let (proof_first_count, proof_first_root, proof) = match base {
                    Some((first, first_root)) if (first as usize) <= leaf_count => {
                        match store.consistency_proof(first as usize, leaf_count) {
                            Ok(p) => (first, first_root, p),
                            Err(e) => {
                                eprintln!(
                                    "gossip: witness to {}: proof {}..{} failed ({}); sending no-proof frame",
                                    merkle::hex32(&peer_id),
                                    first,
                                    leaf_count,
                                    e
                                );
                                (0, merkle::EMPTY_HASH, Vec::new())
                            }
                        }
                    }
                    Some((first, _)) => {
                        eprintln!(
                            "gossip: witness to {}: proof base {} ahead of leaf count {}; sending no-proof frame",
                            merkle::hex32(&peer_id),
                            first,
                            leaf_count
                        );
                        (0, merkle::EMPTY_HASH, Vec::new())
                    }
                    None => (0, merkle::EMPTY_HASH, Vec::new()),
                };
                let mut w = RootWitness {
                    algorithm: crate::crypto::ALG_ED25519_U8,
                    node_id,
                    leaf_count: leaf_count_u64,
                    root,
                    proof_first_count,
                    proof_first_root,
                    proof,
                    signature: [0u8; 64],
                };
                if let Err(e) = w.sign(keystore.as_ref()) {
                    eprintln!("gossip: witness skipped: cannot sign: {}", e);
                    continue;
                }
                let Ok(payload) = w.to_wire() else {
                    eprintln!("gossip: witness skipped: cannot encode witness");
                    continue;
                };
                let mut frame = ((payload.len() + 1) as u32).to_le_bytes().to_vec();
                frame.push(FRAME_WITNESS);
                frame.extend_from_slice(&payload);
                let outcomes = send_gossip_frame_outcomes(
                    &frame,
                    &[(peer_id, addr)],
                    &format!(
                        "witness leaf_count={} root={} proof_from={}",
                        leaf_count_u64,
                        merkle::hex32(&root),
                        proof_first_count
                    ),
                );
                // Advance the proof base only on ACCEPTED.
                // A concurrent thread for a later leaf may
                // have advanced it further already; the
                // store guard keeps it monotonic.
                if outcomes.first().map(|(_, o)| *o) == Some(Some(GOSSIP_ACCEPTED)) {
                    if let Ok(mut sent) = witness_sent.lock() {
                        let entry = sent.entry(peer_id).or_insert((0, merkle::EMPTY_HASH));
                        if leaf_count_u64 > entry.0 {
                            *entry = (leaf_count_u64, root);
                        }
                    }
                    if let Err(e) = store.witness_set_sent(&peer_id, leaf_count_u64, &root) {
                        eprintln!("gossip: cannot persist witness-sent head: {}", e);
                    }
                    // Quorum view (2026-11-22, roadmap 9 gate
                    // run 2): the export names a CHECKPOINT
                    // head peers accepted, so record this
                    // acceptance when the sent count is a
                    // checkpoint head. The cut for this count
                    // runs in the request handler just after
                    // the leaf append that spawned this
                    // thread, so it may not exist yet — poll
                    // a few times (a delayed forced cut lands
                    // within ~1s). A count that never becomes
                    // a head simply records nothing; the view
                    // keeps the last checkpoint head accepted.
                    // The root at a count is fixed by the
                    // leaves, so matching the count alone
                    // identifies the head.
                    let store_ckpt = Arc::clone(&store);
                    let is_head = |n: u64| -> bool {
                        store_ckpt
                            .all_checkpoints()
                            .map(|cps| {
                                cps.iter().any(|(_, h)| {
                                    h.get("leaf_count").and_then(|v| v.as_u64()) == Some(n)
                                })
                            })
                            .unwrap_or(false)
                    };
                    for wait_ms in [0u64, 50, 200, 800] {
                        if wait_ms > 0 {
                            std::thread::sleep(Duration::from_millis(wait_ms));
                        }
                        if is_head(leaf_count_u64) {
                            if let Err(e) = store.witness_set_checkpoint_sent(
                                &peer_id,
                                leaf_count_u64,
                                &root,
                            ) {
                                eprintln!(
                                    "gossip: cannot persist witness-checkpoint-sent head: {}",
                                    e
                                );
                            }
                            break;
                        }
                    }
                }
            }
        });
    }

    /// Emit an attestation about a suspect this node has
    /// ITSELF verified divergent. Refuses (Err) unless a
    /// GOSSIP_DIVERGENCE quarantine is already recorded
    /// for the suspect — the anti-amplification rule: a
    /// node that only heard about a divergence (never
    /// verified it itself) cannot emit an attestation, and
    /// a node never forwards an attestation as its own.
    /// The returned message is signed with the node's
    /// KeyStore key; delivery to peers is automatic via
    /// `broadcast_attestation_for` when
    /// `IL2_FLEET_PEER_ADDRS` is configured, and manual
    /// (gossip_sender fixture / operator tooling)
    /// otherwise. The detail names the divergence:
    /// `{source_root_hex}:{envelope_seq}`.
    pub fn attest_divergence(
        &self,
        suspect_id: &[u8; 32],
    ) -> Result<PeerAttestationMsg, String> {
        let Some((_seq, manifest, envelope_seq)) =
            self.store.divergence_quarantine_for(suspect_id)?
        else {
            return Err(
                "no independently verified divergence recorded for this suspect: \
                 attestation refused (transitive attestation is not allowed)"
                    .to_string(),
            );
        };
        let keystore = self.keystore.as_ref().ok_or_else(|| {
            "no keystore configured (custody is required to sign an attestation)".to_string()
        })?;
        let source_root = manifest
            .get("source_root")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "recorded divergence manifest has no source_root".to_string())?;
        let detail = format!("{}:{}", source_root, envelope_seq);
        // Roadmap 7 D1: stamp freshness and allocate the
        // next per-attester seq (persisted at build time;
        // a gap from a never-sent frame is fine — seqs
        // are monotonic, not contiguous).
        let issued_at_ns = now_ns();
        let attester_seq = self
            .store
            .next_attestation_seq(&node_id_from_str(&self.node_id))?;
        let mut msg = PeerAttestationMsg {
            algorithm: crate::crypto::ALG_ED25519_U8,
            attester_id: node_id_from_str(&self.node_id),
            suspect_id: *suspect_id,
            failure_kind: AttestationKind::Consistency,
            detail,
            issued_at_ns,
            expires_at_ns: issued_at_ns.saturating_add(ATTESTATION_EXPIRY_NS),
            attester_seq,
            signature: [0u8; 64],
        };
        msg.sign(keystore.as_ref())?;
        Ok(msg)
    }

    /// Handle one received envelope: verify, then compare,
    /// then (on divergence) record the quarantine. Returns
    /// the outcome byte. The envelope_seq is consumed only
    /// once the outcome is decided: a valid in-sync envelope
    /// consumes it on accept; a valid divergent envelope
    /// consumes it once the quarantine is recorded. An
    /// invalid envelope, a denylisted source, or a failed
    /// quarantine recording consumes nothing, so a re-sent
    /// envelope can still be processed (and a retried
    /// divergence reuses the existing record instead of
    /// duplicating it).
    /// The responder side of a sync round (spec
    /// fleet_anti_entropy_spec.md, D2/D5): given the
    /// requester's digest of what it holds of THIS node's
    /// spine, return the missing signed checkpoint heads
    /// (each with its consistency proof and the key that
    /// signed it) and the leaves in the missing ranges
    /// (each with its inclusion proof against its covering
    /// checkpoint's root). Returns (outcome, response):
    /// REJECTED with no response when the requester is not
    /// a known member or the digest is malformed; ACCEPTED
    /// with the (possibly empty) offer otherwise. A
    /// checkpoint's leaves always travel whole — a range
    /// that does not fit the remaining leaf budget is
    /// deferred, except the first missing checkpoint, which
    /// is always sent whole. A forked head (same seq, a
    /// different root than the requester holds) is sent and
    /// the offer stops there; the requester refuses it.
    /// Only checkpoint-covered history is offered: trailing
    /// leaves (after the last checkpoint) arrive after the
    /// next automatic cut. The gossip listener never cuts a
    /// checkpoint itself — cutting needs the TSA, and the
    /// listener must not own stamping.
    /// One token from the (kind, peer) bucket (spec D3). `true`
    /// means allowed — including when the limiter is off (None),
    /// so an unconfigured node behaves exactly as before.
    /// Called after decode, before any verification or proof
    /// work: a refused frame is never verified, never applied,
    /// and never logged (drops are counted only, see the
    /// snapshot on `GET /audit/rate-limits`).
    pub fn rate_check(
        &self,
        kind: crate::rate_limit::BucketKind,
        peer_id: [u8; 32],
    ) -> bool {
        match &self.rate_limiter {
            None => true,
            Some(lim) => lim.allow(kind, crate::rate_limit::BucketKey::Peer(peer_id)),
        }
    }

    pub fn handle_sync(&self, digest: &SyncDigest) -> (u8, Option<SyncResponse>) {
        // Dynamic membership (spec D1): the requester is
        // admitted from the config or the union walk.
        match self.member_pubkey(&digest.requester_id) {
            Ok(Some(_)) => {}
            Ok(None) => {
                eprintln!("gossip: rejecting sync digest from unknown requester");
                return (GOSSIP_REJECTED, None);
            }
            Err(e) => {
                eprintln!("gossip: cannot read membership: {}", e);
                return (GOSSIP_REJECTED, None);
            }
        }
        let signing_pubkey = match &self.keystore {
            Some(ks) => ks.public_key(),
            None => {
                eprintln!("gossip: sync responder has no keystore");
                return (GOSSIP_REJECTED, None);
            }
        };
        let checkpoints = match self.store.all_checkpoints() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("gossip: sync cannot read checkpoints: {}", e);
                return (GOSSIP_REJECTED, None);
            }
        };
        let mut known: HashMap<u64, (u64, [u8; 32])> = HashMap::new();
        let mut known_max: u64 = 0;
        for (seq, leaf_count, root) in &digest.known {
            known.insert(*seq, (*leaf_count, *root));
            known_max = known_max.max(*leaf_count);
        }
        let mut offered: Vec<SyncCheckpoint> = Vec::new();
        let mut leaves: Vec<SyncLeaf> = Vec::new();
        let mut sent_seqs: HashSet<u64> = HashSet::new();
        let mut proof_base: u64 = known_max;
        let mut more = false;
        for (seq, head) in &checkpoints {
            let seq_u = *seq as u64;
            let leaf_count = match head.get("leaf_count").and_then(|v| v.as_u64()) {
                Some(n) => n,
                None => {
                    eprintln!("gossip: sync skipping checkpoint {} without leaf_count", seq);
                    continue;
                }
            };
            let root = match head
                .get("root")
                .and_then(|v| v.as_str())
                .and_then(|s| hex32_decode(s).or_else(|| {
                    crate::base64_decode(s).ok().and_then(|b| {
                        if b.len() == 32 {
                            let mut a = [0u8; 32];
                            a.copy_from_slice(&b);
                            Some(a)
                        } else {
                            None
                        }
                    })
                }))
            {
                Some(r) => r,
                None => {
                    eprintln!("gossip: sync skipping checkpoint {} without a root", seq);
                    continue;
                }
            };
            let mut fork_here = false;
            if let Some((held_count, held_root)) = known.get(&seq_u) {
                if *held_root == root && *held_count == leaf_count {
                    continue;
                }
                fork_here = true;
            }
            if offered.len() >= MAX_SYNC_CHECKPOINTS {
                more = true;
                break;
            }
            let range_start: u64 = if fork_here { leaf_count } else { proof_base };
            let range_len: u64 = if fork_here { 0 } else { leaf_count - proof_base };
            if range_len > 0
                && (leaves.len() as u64) + range_len > MAX_SYNC_LEAVES as u64
                && !leaves.is_empty()
            {
                more = true;
                break;
            }
            let proof = if fork_here {
                // A forked head is refused by the requester on
                // its root alone; no consistency proof can (or
                // need) bind it to the requester's base, whose
                // leaf count is past this head's.
                Vec::new()
            } else {
                match self
                    .store
                    .consistency_proof(proof_base as usize, leaf_count as usize)
                {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!(
                            "gossip: sync cannot prove consistency to checkpoint {}: {}",
                            seq, e
                        );
                        return (GOSSIP_REJECTED, None);
                    }
                }
            };
            let head_json = match serde_json::to_string(head) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("gossip: sync cannot serialize head {}: {}", seq, e);
                    return (GOSSIP_REJECTED, None);
                }
            };
            sent_seqs.insert(seq_u);
            offered.push(SyncCheckpoint {
                seq: seq_u,
                head_json,
                signing_pubkey,
                consistency_proof: proof,
            });
            proof_base = leaf_count;
            for leaf_seq in range_start..leaf_count {
                let leaf = match self.store.leaf(leaf_seq as usize) {
                    Ok(l) => l,
                    Err(e) => {
                        eprintln!("gossip: sync cannot read leaf {}: {}", leaf_seq, e);
                        return (GOSSIP_REJECTED, None);
                    }
                };
                let leaf_proof = match self
                    .store
                    .inclusion_proof_at(leaf_seq as usize, leaf_count as usize)
                {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!(
                            "gossip: sync cannot prove leaf {}: {}",
                            leaf_seq, e
                        );
                        return (GOSSIP_REJECTED, None);
                    }
                };
                let leaf_json = match serde_json::to_string(&leaf) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("gossip: sync cannot serialize leaf {}: {}", leaf_seq, e);
                        return (GOSSIP_REJECTED, None);
                    }
                };
                leaves.push(SyncLeaf {
                    seq: leaf_seq,
                    leaf_json,
                    proof: leaf_proof,
                });
            }
            if fork_here {
                break;
            }
        }
        if checkpoints
            .iter()
            .any(|(seq, _)| !known.contains_key(&(*seq as u64)) && !sent_seqs.contains(&(*seq as u64)))
        {
            more = true;
        }
        // Pack convergence (roadmap 9 D1): offer the staged
        // packs the requester does not hold, bounded by
        // MAX_SYNC_PACKS / MAX_SYNC_PACK_BYTES; a round that
        // hits a bound reports more: true and the caller
        // repeats with an updated digest (which then lists
        // the newly-held packs).
        let known_packs: HashSet<&str> =
            digest.known_packs.iter().map(|s| s.as_str()).collect();
        let mut packs: Vec<String> = Vec::new();
        let mut pack_bytes: usize = 0;
        match self.store.staged_packs_all() {
            Ok(rows) => {
                for row in rows {
                    if known_packs.contains(row.fingerprint.as_str()) {
                        continue;
                    }
                    if packs.len() >= MAX_SYNC_PACKS
                        || pack_bytes + row.pack_json.len() > MAX_SYNC_PACK_BYTES
                    {
                        more = true;
                        break;
                    }
                    pack_bytes += row.pack_json.len();
                    packs.push(row.pack_json);
                }
            }
            Err(e) => {
                eprintln!("gossip: sync cannot read staged packs: {}", e);
                return (GOSSIP_REJECTED, None);
            }
        }
        (
            GOSSIP_ACCEPTED,
            Some(SyncResponse {
                checkpoints: offered,
                leaves,
                more,
                packs,
            }),
        )
    }

    /// The requester side of a sync round (spec
    /// fleet_anti_entropy_spec.md, D1/D3/D4/D6): one bounded
    /// round against the peer at `peer_addr`. Sends what this
    /// node holds of the peer's spine, verifies everything the
    /// peer offers before applying any of it (signature under
    /// a candidate key for the peer, consistency from the
    /// replica's last checkpoint, every leaf's inclusion proof,
    /// then a full root recompute), and applies only what
    /// verifies. A fork refuses that checkpoint and everything
    /// after it and records the conflicting head. A completed
    /// round that fetched a non-SYNC leaf records a SYNC leaf
    /// in this node's own spine (bookkeeping-only fetches do
    /// not — see the Python model's D6 rule, which keeps a
    /// fleet from syncing forever). Failures are recorded in
    /// the sync_state table and returned, never raised: a
    /// failed round is a report, not a crash.
    pub fn sync_with_peer(
        &self,
        peer_addr: SocketAddr,
        peer_id: &[u8; 32],
    ) -> SyncSummary {
        let peer_hex = merkle::hex32(peer_id);
        let mut summary = SyncSummary {
            peer_id: peer_hex.clone(),
            fetched_leaves: 0,
            checkpoints_applied: 0,
            more: false,
            fork: false,
            failures: Vec::new(),
            packs_staged: 0,
        };
        let finish = |summary: &mut SyncSummary, state: &GossipState| {
            let now_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let leaves = state.store.replica_leaf_hashes(peer_id).map(|h| h.len() as i64).unwrap_or(0);
            let cps = state.store.replica_digest(peer_id).map(|d| d.len() as i64).unwrap_or(0);
            let fork_json = state
                .store
                .sync_status(peer_id)
                .ok()
                .flatten()
                .and_then(|s| s.fork_head_json);
            let last_failure = summary.failures.last().cloned();
            let _ = state.store.record_sync_status(&crate::store::SyncStatus {
                peer_id: *peer_id,
                last_sync_unix: now_unix,
                leaves_replicated: leaves,
                checkpoints_held: cps,
                fork_head_json: fork_json,
                last_failure,
            });
        };
        // Dynamic membership (spec D1): the peer key comes from
        // the config or the union walk — a spine-added peer's
        // offer must verify under its spine-recorded key.
        let membership_pubkey = match self.member_pubkey(peer_id) {
            Ok(Some(key)) => key,
            Ok(None) => {
                summary.failures.push(format!(
                    "peer {} is not a known member (no key in the membership registry)",
                    peer_hex
                ));
                finish(&mut summary, self);
                return summary;
            }
            Err(e) => {
                summary.failures.push(format!(
                    "peer {}: cannot read membership: {}",
                    peer_hex, e
                ));
                finish(&mut summary, self);
                return summary;
            }
        };
        let digest_known = match self.store.replica_digest(peer_id) {
            Ok(d) => d
                .into_iter()
                .map(|(seq, count, root)| (seq as u64, count as u64, root))
                .collect::<Vec<_>>(),
            Err(e) => {
                summary.failures.push(format!("cannot read replica digest: {}", e));
                finish(&mut summary, self);
                return summary;
            }
        };
        let digest = SyncDigest {
            requester_id: node_id_from_str(&self.node_id),
            known: digest_known,
            known_packs: self.store.pack_fingerprints().unwrap_or_default(),
        };
        let payload = match postcard::to_allocvec(&digest) {
            Ok(p) => p,
            Err(e) => {
                summary.failures.push(format!("cannot encode sync digest: {}", e));
                finish(&mut summary, self);
                return summary;
            }
        };
        let mut stream = match TcpStream::connect_timeout(&peer_addr, Duration::from_secs(10)) {
            Ok(s) => s,
            Err(e) => {
                summary.failures.push(format!("cannot reach peer {}: {}", peer_addr, e));
                finish(&mut summary, self);
                return summary;
            }
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let mut frame = Vec::with_capacity(payload.len() + 5);
        frame.extend_from_slice(&((payload.len() + 1) as u32).to_le_bytes());
        frame.push(FRAME_SYNC_DIGEST);
        frame.extend_from_slice(&payload);
        if stream.write_all(&frame).is_err() || stream.flush().is_err() {
            summary.failures.push("cannot send sync digest".to_string());
            finish(&mut summary, self);
            return summary;
        }
        let mut outcome = [0u8; 1];
        if stream.read_exact(&mut outcome).is_err() {
            summary.failures.push("peer closed the sync connection".to_string());
            finish(&mut summary, self);
            return summary;
        }
        if outcome[0] != GOSSIP_ACCEPTED {
            summary.failures.push(format!(
                "peer rejected the sync digest (outcome {})",
                outcome[0]
            ));
            finish(&mut summary, self);
            return summary;
        }
        let mut len_buf = [0u8; 4];
        if stream.read_exact(&mut len_buf).is_err() {
            summary.failures.push("peer sent no sync response".to_string());
            finish(&mut summary, self);
            return summary;
        }
        let len = u32::from_le_bytes(len_buf) as usize;
        if len == 0 || len > 1_048_576 {
            summary.failures.push(format!("sync response frame is {} bytes", len));
            finish(&mut summary, self);
            return summary;
        }
        let mut buf = vec![0u8; len];
        if stream.read_exact(&mut buf).is_err() {
            summary.failures.push("sync response frame truncated".to_string());
            finish(&mut summary, self);
            return summary;
        }
        let response: SyncResponse = match postcard::from_bytes(&buf) {
            Ok(r) => r,
            Err(e) => {
                summary.failures.push(format!("cannot decode sync response: {}", e));
                finish(&mut summary, self);
                return summary;
            }
        };
        summary.more = response.more;
        let verified = self.verify_sync_response(peer_id, &membership_pubkey, &response, &mut summary);
        let Some((verified_cps, verified_leaves, peer_str, applied_seqs)) = verified else {
            finish(&mut summary, self);
            return summary;
        };
        // Everything verified: apply to the replica, then record
        // the SYNC leaf when the round fetched a non-SYNC leaf.
        let mut fetched = 0usize;
        for (seq, head) in &verified_cps {
            if let Err(e) = self.store.record_replica_checkpoint(peer_id, *seq, head) {
                summary.failures.push(format!("cannot store replica checkpoint {}: {}", seq, e));
                finish(&mut summary, self);
                return summary;
            }
        }
        for (seq, leaf) in &verified_leaves {
            if let Err(e) = self.store.record_replica_leaf(peer_id, *seq, leaf) {
                summary.failures.push(format!("cannot store replica leaf {}: {}", seq, e));
                finish(&mut summary, self);
                return summary;
            }
            fetched += 1;
        }
        summary.fetched_leaves = fetched;
        summary.checkpoints_applied = applied_seqs.len();
        // Pack convergence (roadmap 9 D1): stage the packs
        // the peer offered. Each envelope verifies against
        // this node's officers + threshold before staging;
        // a pack that fails verification is reported, not
        // applied — the leaves and checkpoints above already
        // verified on their own proofs, so a bad pack does
        // not discard them.
        for pack_json in &response.packs {
            match self.stage_gossip_pack(pack_json) {
                Ok(true) => summary.packs_staged += 1,
                Ok(false) => {}
                Err(e) => summary
                    .failures
                    .push(format!("cannot stage offered pack: {}", e)),
            }
        }
        if fetched > 0 && verified_leaves.iter().any(|(_, l)| l.get("event").and_then(|v| v.as_str()) != Some("SYNC")) {
            let from_leaf = verified_leaves.first().map(|(s, _)| *s).unwrap_or(0);
            let to_leaf = verified_leaves.last().map(|(s, _)| *s + 1).unwrap_or(0);
            let root_hex = verified_cps
                .last()
                .and_then(|(_, h)| h.get("root").and_then(|v| v.as_str()).map(|s| s.to_string()))
                .unwrap_or_default();
            let root_hex = crate::gossip::hex32_decode(&root_hex)
                .map(|b| merkle::hex32(&b))
                .unwrap_or_else(|| {
                    crate::base64_decode(&root_hex)
                        .ok()
                        .and_then(|b| {
                            if b.len() == 32 {
                                let mut a = [0u8; 32];
                                a.copy_from_slice(&b);
                                Some(merkle::hex32(&a))
                            } else {
                                None
                            }
                        })
                        .unwrap_or_default()
                });
            let leaf = sync_leaf(
                &self.node_id,
                &self.policy_fingerprint,
                &peer_str,
                from_leaf as u64,
                to_leaf as u64,
                &root_hex,
                &applied_seqs,
            );
            if let Err(e) = self.store.append(leaf) {
                summary.failures.push(format!("cannot record SYNC leaf: {}", e));
            }
        }
        finish(&mut summary, self);
        summary
    }

    /// Verify one sync response against the replica state,
    /// without touching the store. Returns the verified
    /// (checkpoints, leaves, peer string id, applied seqs)
    /// on success, or None (with `summary` carrying the
    /// failure) on the first failure. A fork records the
    /// conflicting head in the sync_state table and returns
    /// None with `summary.fork` set.
    fn verify_sync_response(
        &self,
        peer_id: &[u8; 32],
        membership_pubkey: &[u8; 32],
        response: &SyncResponse,
        summary: &mut SyncSummary,
    ) -> Option<(Vec<(i64, Value)>, Vec<(i64, Value)>, String, Vec<i64>)> {
        let rep_digest = match self.store.replica_digest(peer_id) {
            Ok(d) => d,
            Err(e) => {
                summary.failures.push(format!("cannot read replica digest: {}", e));
                return None;
            }
        };
        let rep_hashes = match self.store.replica_leaf_hashes(peer_id) {
            Ok(h) => h,
            Err(e) => {
                summary.failures.push(format!("cannot read replica leaves: {}", e));
                return None;
            }
        };
        let mut base_count = rep_hashes.len();
        let mut base_root = merkle::merkle_root(&rep_hashes);
        let mut candidate_keys: HashSet<[u8; 32]> = HashSet::new();
        candidate_keys.insert(*membership_pubkey);
        let mut collect_rotation_keys = |leaf: &Value, keys: &mut HashSet<[u8; 32]>| {
            if leaf.get("event").and_then(|v| v.as_str()) == Some("KEY_ROTATION") {
                if let Some(b64) = leaf.get("incoming_public_key_b64").and_then(|v| v.as_str()) {
                    if let Ok(bytes) = crate::base64_decode(b64) {
                        if bytes.len() == 32 {
                            let mut k = [0u8; 32];
                            k.copy_from_slice(&bytes);
                            keys.insert(k);
                        }
                    }
                }
            }
        };
        if let Ok(rep_leaves) = self.store.replica_leaves(peer_id) {
            for (_, leaf) in &rep_leaves {
                collect_rotation_keys(leaf, &mut candidate_keys);
            }
        }
        // Parse the offered leaves once, up front.
        let mut offered_leaves: Vec<(u64, Value, Vec<[u8; 32]>)> = Vec::new();
        for entry in &response.leaves {
            let leaf: Value = match serde_json::from_str(&entry.leaf_json) {
                Ok(l) => l,
                Err(e) => {
                    summary.failures.push(format!("offered leaf {} is not JSON: {}", entry.seq, e));
                    return None;
                }
            };
            collect_rotation_keys(&leaf, &mut candidate_keys);
            offered_leaves.push((entry.seq, leaf, entry.proof.clone()));
        }
        let mut verified_cps: Vec<(i64, Value)> = Vec::new();
        let mut verified_leaves: Vec<(i64, Value)> = Vec::new();
        let mut applied_seqs: Vec<i64> = Vec::new();
        let mut peer_str: Option<String> = None;
        let mut work_hashes: Vec<[u8; 32]> = rep_hashes.clone();
        for offer in &response.checkpoints {
            let head: Value = match serde_json::from_str(&offer.head_json) {
                Ok(h) => h,
                Err(e) => {
                    summary.failures.push(format!("offered checkpoint {} is not JSON: {}", offer.seq, e));
                    return None;
                }
            };
            let head_node = head.get("node_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if peer_str.is_none() {
                peer_str = Some(head_node.clone());
            }
            if node_id_from_str(&head_node) != *peer_id {
                summary.failures.push(format!(
                    "offered checkpoint {} names node {:?}, not the peer",
                    offer.seq, head_node
                ));
                return None;
            }
            let leaf_count = match head.get("leaf_count").and_then(|v| v.as_u64()) {
                Some(n) => n as usize,
                None => {
                    summary.failures.push(format!("offered checkpoint {} has no leaf_count", offer.seq));
                    return None;
                }
            };
            let head_root = match head
                .get("root")
                .and_then(|v| v.as_str())
                .and_then(|s| hex32_decode(s).or_else(|| {
                    crate::base64_decode(s).ok().and_then(|b| {
                        if b.len() == 32 {
                            let mut a = [0u8; 32];
                            a.copy_from_slice(&b);
                            Some(a)
                        } else {
                            None
                        }
                    })
                }))
            {
                Some(r) => r,
                None => {
                    summary.failures.push(format!("offered checkpoint {} has no root", offer.seq));
                    return None;
                }
            };
            let held = rep_digest.iter().find(|(s, _, _)| *s as u64 == offer.seq);
            if let Some((_, held_count, held_root)) = held {
                if *held_root == head_root && *held_count as usize == leaf_count {
                    continue;
                }
                // Fork: same seq, different root. Record the
                // conflicting head and stop — never overwrite.
                summary.fork = true;
                summary.failures.push(format!(
                    "checkpoint {}: fork — same leaf count, different root; replica untouched",
                    offer.seq
                ));
                let now_unix = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let _ = self.store.record_sync_status(&crate::store::SyncStatus {
                    peer_id: *peer_id,
                    last_sync_unix: now_unix,
                    leaves_replicated: rep_hashes.len() as i64,
                    checkpoints_held: rep_digest.len() as i64,
                    fork_head_json: Some(offer.head_json.clone()),
                    last_failure: summary.failures.last().cloned(),
                });
                return None;
            }
            if offer.seq != (rep_digest.len() as u64 + verified_cps.len() as u64 + 1) {
                summary.failures.push(format!(
                    "checkpoint {}: out of order (replica holds {})",
                    offer.seq,
                    rep_digest.len() + verified_cps.len()
                ));
                return None;
            }
            if !candidate_keys.contains(&offer.signing_pubkey) {
                summary.failures.push(format!(
                    "checkpoint {}: signing key is not the peer's key",
                    offer.seq
                ));
                return None;
            }
            if !crate::checkpoint::verify_checkpoint_sig(&head, &offer.signing_pubkey) {
                summary.failures.push(format!("checkpoint {}: bad signature", offer.seq));
                return None;
            }
            if !merkle::verify_consistency(
                &base_root,
                &head_root,
                base_count,
                leaf_count,
                &offer.consistency_proof,
            ) {
                summary.failures.push(format!(
                    "checkpoint {}: consistency proof fails",
                    offer.seq
                ));
                return None;
            }
            let cover_leaves: Vec<&(u64, Value, Vec<[u8; 32]>)> = offered_leaves
                .iter()
                .filter(|(seq, _, _)| {
                    let cover = response
                        .checkpoints
                        .iter()
                        .find(|c| {
                            serde_json::from_str::<Value>(&c.head_json)
                                .ok()
                                .and_then(|h| h.get("leaf_count").and_then(|v| v.as_u64()))
                                .map(|n| (n as u64) > *seq)
                                .unwrap_or(false)
                        });
                    cover.map(|c| c.seq) == Some(offer.seq)
                })
                .collect();
            for (leaf_seq, leaf, proof) in cover_leaves {
                if *leaf_seq as usize != work_hashes.len() {
                    summary.failures.push(format!(
                        "leaf {}: out of order (replica holds {})",
                        leaf_seq,
                        work_hashes.len()
                    ));
                    return None;
                }
                if leaf.get("node_id").and_then(|v| v.as_str()) != Some(head_node.as_str()) {
                    summary.failures.push(format!("leaf {}: node_id is not the peer's", leaf_seq));
                    return None;
                }
                if leaf.get("seq").and_then(|v| v.as_u64()) != Some(*leaf_seq) {
                    summary.failures.push(format!("leaf {}: seq field disagrees", leaf_seq));
                    return None;
                }
                let leaf_h = merkle::leaf_hash(&merkle::canonical_bytes(&merkle::cval_from_json(leaf)));
                if !merkle::verify_inclusion(&leaf_h, *leaf_seq as usize, leaf_count, proof, &head_root) {
                    summary.failures.push(format!(
                        "leaf {}: inclusion proof fails against checkpoint {}",
                        leaf_seq, offer.seq
                    ));
                    return None;
                }
                work_hashes.push(leaf_h);
                verified_leaves.push((*leaf_seq as i64, (*leaf).clone()));
            }
            if work_hashes.len() != leaf_count {
                summary.failures.push(format!(
                    "checkpoint {}: leaf range incomplete ({} of {})",
                    offer.seq,
                    work_hashes.len(),
                    leaf_count
                ));
                return None;
            }
            if merkle::merkle_root(&work_hashes) != head_root {
                summary.failures.push(format!(
                    "checkpoint {}: recomputed root disagrees",
                    offer.seq
                ));
                return None;
            }
            verified_cps.push((offer.seq as i64, head));
            applied_seqs.push(offer.seq as i64);
            base_count = leaf_count;
            base_root = head_root;
        }
        Some((
            verified_cps,
            verified_leaves,
            peer_str.unwrap_or_default(),
            applied_seqs,
        ))
    }

    pub fn handle_envelope(&self, env: &VaccineEnvelope, now_ns: u64) -> u8 {
        let source_id = env.source_checkpoint.node_id;
        // Dynamic membership (spec D1): the source key comes
        // from the config or the union walk — a spine-added
        // node is admitted, an unknown node is not.
        let source_pubkey = match self.member_pubkey(&source_id) {
            Ok(Some(key)) => key,
            Ok(None) => {
                eprintln!(
                    "gossip: rejecting envelope from unknown node {}",
                    merkle::hex32(&source_id)
                );
                return GOSSIP_REJECTED;
            }
            Err(e) => {
                eprintln!("gossip: cannot read membership: {}", e);
                return GOSSIP_REJECTED;
            }
        };
        // Item 3b: the spine removes a peer even when the
        // config still lists it.
        match self.spine_removed(&source_id) {
            Ok(true) => {
                eprintln!(
                    "gossip: rejecting envelope from spine-removed node {}",
                    merkle::hex32(&source_id)
                );
                return GOSSIP_REJECTED;
            }
            Ok(false) => {}
            Err(e) => {
                eprintln!("gossip: cannot read membership spine: {}", e);
                return GOSSIP_REJECTED;
            }
        }
        match self.store.gossip_is_denied(&source_id) {
            Ok(true) => {
                eprintln!(
                    "gossip: rejecting envelope from denylisted node {}",
                    merkle::hex32(&source_id)
                );
                return GOSSIP_REJECTED;
            }
            Ok(false) => {}
            Err(e) => {
                eprintln!("gossip: cannot read denylist: {}", e);
                return GOSSIP_REJECTED;
            }
        }
        let last_seen = match self.store.gossip_last_seen(&source_id) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("gossip: cannot read last-seen seq: {}", e);
                return GOSSIP_REJECTED;
            }
        };
        let cfg = VerifyConfig {
            authority_keys: &self.authority_keys,
            quorum: self.quorum,
            now_ns,
            last_seen_seq: last_seen,
        };
        if let Err(e) = verify_envelope(env, &source_pubkey, &cfg) {
            eprintln!("gossip: rejecting envelope: {}", e);
            return GOSSIP_REJECTED;
        }
        let local = match self.local_view(&env.source_checkpoint) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("gossip: cannot build local view: {}", e);
                return GOSSIP_REJECTED;
            }
        };
        if is_divergent(&local, &env.source_checkpoint) {
            match self.record_quarantine(env, &local) {
                Ok(qseq) => {
                    eprintln!(
                        "gossip: QUARANTINE: source {} seq {} diverges (source root {}, local root {}); QUARANTINED leaf + signed manifest recorded (quarantine seq {}); source denylisted; local tree preserved, node keeps governing",
                        merkle::hex32(&source_id),
                        env.source_checkpoint.envelope_seq,
                        merkle::hex32(&env.source_checkpoint.local_root),
                        merkle::hex32(&local.local_root),
                        qseq
                    );
                    if let Err(e) = self
                        .store
                        .gossip_set_last_seen(&source_id, env.source_checkpoint.envelope_seq)
                    {
                        eprintln!(
                            "gossip: quarantine recorded but cannot persist last-seen seq: {}",
                            e
                        );
                        return GOSSIP_REJECTED;
                    }
                    // The quarantine is recorded and the seq
                    // consumed: now tell the peers. Broadcast
                    // failure never changes this outcome.
                    self.broadcast_attestation_for(&source_id);
                    return GOSSIP_QUARANTINE;
                }
                Err(e) => {
                    eprintln!(
                        "gossip: divergence detected but quarantine recording failed: {}",
                        e
                    );
                    return GOSSIP_REJECTED;
                }
            }
        }
        // In sync: consume the seq and accept.
        if let Err(e) = self
            .store
            .gossip_set_last_seen(&source_id, env.source_checkpoint.envelope_seq)
        {
            eprintln!("gossip: cannot persist last-seen seq: {}", e);
            return GOSSIP_REJECTED;
        }
        GOSSIP_ACCEPTED
    }
}

/// Send one tagged attestation frame to each recipient,
/// in order, and log what each peer replied. Best-effort:
/// a failed connect, a failed write, or a missing
/// outcome byte is logged and the next peer is tried.
/// Runs on the broadcast thread, never on the listener.
/// Send one tagged gossip frame to each recipient in
/// turn, read the outcome byte back, and log the result
/// per peer. Best-effort: a down, slow, or rejecting peer
/// is logged, never propagated — the caller already
/// recorded whatever the frame witnesses, so delivery
/// failure changes nothing locally. `label` names the
/// frame in the logs.
fn send_gossip_frame(
    frame: &[u8],
    recipients: &[([u8; 32], SocketAddr)],
    label: &str,
) {
    send_gossip_frame_outcomes(frame, recipients, label);
}

/// Send one tagged frame to each recipient and return
/// the outcome byte each sent back (None = no byte:
/// connect/send failed, or the peer closed without
/// answering). The witness sender uses the outcomes to
/// advance its per-peer proof base only on ACCEPTED.
/// The attestation broadcast used to ignore them; the
/// outbox dispatcher honours them (2026-11-17).
pub(crate) fn send_gossip_frame_outcomes(
    frame: &[u8],
    recipients: &[([u8; 32], SocketAddr)],
    label: &str,
) -> Vec<([u8; 32], Option<u8>)> {
    let mut outcomes = Vec::with_capacity(recipients.len());
    for (id, addr) in recipients {
        let id_hex = merkle::hex32(id);
        match TcpStream::connect_timeout(addr, Duration::from_secs(2)) {
            Ok(mut stream) => {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                let sent = stream.write_all(frame).and_then(|()| stream.flush());
                match sent {
                    Ok(()) => {
                        let mut out = [0u8; 1];
                        match stream.read_exact(&mut out) {
                            Ok(()) => {
                                eprintln!(
                                    "gossip: {} to {} @ {}: outcome {}",
                                    label, id_hex, addr, out[0]
                                );
                                outcomes.push((*id, Some(out[0])));
                            }
                            Err(_) => {
                                eprintln!(
                                    "gossip: {} to {} @ {}: sent, no outcome byte back",
                                    label, id_hex, addr
                                );
                                outcomes.push((*id, None));
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!(
                            "gossip: {} to {} @ {}: send failed: {}",
                            label, id_hex, addr, e
                        );
                        outcomes.push((*id, None));
                    }
                }
            }
            Err(e) => {
                eprintln!(
                    "gossip: {} to {} @ {}: connect failed: {}",
                    label, id_hex, addr, e
                );
                outcomes.push((*id, None));
            }
        }
    }
    outcomes
}

/// Serve gossip on `addr` (e.g. "127.0.0.1:19090") until
/// the process exits. One frame per connection:
/// `[u32 LE length][u8 kind][postcard payload]` with
/// kind 0 = VaccineEnvelope, 1 = PeerAttestationMsg,
/// 2 = RootWitness; one outcome byte back. Each
/// connection is handled inline; gossip is low-rate
/// (epoch checkpoints), so no thread pool. Returns only
/// on a listen error.
pub fn serve_gossip(state: Arc<GossipState>, addr: &str) -> Result<(), String> {
    let listener = TcpListener::bind(addr).map_err(|e| format!("gossip listen on {} failed: {}", addr, e))?;
    serve_gossip_on(state, listener)
}

/// Serve on an already-bound listener (lets tests use port 0).
pub fn serve_gossip_on(state: Arc<GossipState>, listener: TcpListener) -> Result<(), String> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    eprintln!("gossip: listening on {:?}", listener.local_addr());
    // One thread per connection (spec D10): the sequential loop
    // let one slow peer stall the whole mesh for the 10 s read
    // timeout. Concurrent connections are capped (spec D4: 32);
    // past the cap a connection is closed at accept with no
    // outcome byte. The cap is per-listener, not per-peer.
    let in_flight = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(s) => s,
            Err(_) => continue,
        };
        // Per-IP connection budget (spec D2), checked at accept
        // before any frame is read: a connection flood burns its
        // own bucket, not the listener. A refused connection is
        // dropped with the client's bytes still unread, so the
        // kernel answers RST, not EOF — that is the intended
        // refusal signal (the client is freed at once, and the
        // live check counts a reset as a refusal).
        if let Some(lim) = &state.rate_limiter {
            if let Ok(peer) = stream.peer_addr() {
                use crate::rate_limit::{BucketKey, BucketKind};
                if !lim.allow(BucketKind::Conn, BucketKey::Ip(peer.ip())) {
                    continue;
                }
            }
        }
        if in_flight.fetch_add(1, Ordering::SeqCst) >= 32 {
            in_flight.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let state = Arc::clone(&state);
        let in_flight = Arc::clone(&in_flight);
        std::thread::spawn(move || {
            let (outcome, response) = handle_connection(&state, &mut stream);
            let _ = stream.write_all(&[outcome]);
            // A sync exchange carries a response frame after the
            // outcome byte: [u32 LE length][postcard payload],
            // same 1 MB cap as inbound frames. Nothing else
            // returns a response.
            if let Some(payload) = response {
                let _ = stream.write_all(&(payload.len() as u32).to_le_bytes());
                let _ = stream.write_all(&payload);
            }
            let _ = stream.flush();
            in_flight.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

fn handle_connection(state: &GossipState, stream: &mut TcpStream) -> (u8, Option<Vec<u8>>) {
    let mut len_buf = [0u8; 4];
    if stream.read_exact(&mut len_buf).is_err() {
        return (GOSSIP_REJECTED, None);
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > 1_048_576 {
        return (GOSSIP_REJECTED, None);
    }
    let mut buf = vec![0u8; len];
    if stream.read_exact(&mut buf).is_err() {
        return (GOSSIP_REJECTED, None);
    }
    // The first payload byte is the frame kind. A frame
    // without one (the pre-attestation format) has its
    // first postcard byte read as the kind: unless that
    // byte happens to be 0, 1, or 2 the frame is rejected
    // here, and if it is, the remaining bytes fail to
    // decode as that type — either way, fail-closed,
    // never mis-parsed.
    let (kind, payload) = buf.split_first().expect("len >= 1, checked above");
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    match *kind {
        FRAME_ENVELOPE => {
            let Ok(env) = VaccineEnvelope::from_wire(payload) else {
                return (GOSSIP_REJECTED, None);
            };
            if !state.rate_check(
                crate::rate_limit::BucketKind::Envelope,
                env.source_checkpoint.node_id,
            ) {
                return (GOSSIP_RATE_LIMITED, None);
            }
            (state.handle_envelope(&env, now_ns), None)
        }
        FRAME_ATTESTATION => {
            let Ok(msg) = PeerAttestationMsg::from_wire(payload) else {
                return (GOSSIP_REJECTED, None);
            };
            if !state.rate_check(
                crate::rate_limit::BucketKind::Attestation,
                msg.attester_id,
            ) {
                return (GOSSIP_RATE_LIMITED, None);
            }
            (state.handle_attestation(&msg), None)
        }
        FRAME_PACK_ENVELOPE => {
            let Ok(msg) = PackEnvelopeMsg::from_wire(payload) else {
                return (GOSSIP_REJECTED, None);
            };
            // Shares the Attestation bucket: a signed peer
            // frame under the same 24h window discipline.
            if !state.rate_check(
                crate::rate_limit::BucketKind::Attestation,
                msg.node_id,
            ) {
                return (GOSSIP_RATE_LIMITED, None);
            }
            (state.handle_pack_envelope(&msg), None)
        }
        FRAME_WITNESS => {
            let Ok(w) = RootWitness::from_wire(payload) else {
                return (GOSSIP_REJECTED, None);
            };
            if !state.rate_check(
                crate::rate_limit::BucketKind::Witness,
                w.node_id,
            ) {
                return (GOSSIP_RATE_LIMITED, None);
            }
            (state.handle_witness(&w), None)
        }
        FRAME_SYNC_DIGEST => {
            let Ok(digest) = postcard::from_bytes::<SyncDigest>(payload) else {
                return (GOSSIP_REJECTED, None);
            };
            // Unknown requesters are REJECTED before the limiter
            // (spec D2): there is no bucket for an id the node
            // does not know, and the connection bucket is the
            // only guard for them. "Known" is config OR the
            // union walk (dynamic membership): a spine-added
            // requester gets its sync bucket like any member.
            // A store error reads as unknown here; handle_sync
            // rejects it with the store error below.
            if state
                .member_pubkey(&digest.requester_id)
                .ok()
                .flatten()
                .is_some()
                && !state.rate_check(
                    crate::rate_limit::BucketKind::Sync,
                    digest.requester_id,
                )
            {
                return (GOSSIP_RATE_LIMITED, None);
            }
            let (outcome, response) = state.handle_sync(&digest);
            let encoded = response.and_then(|r| postcard::to_allocvec(&r).ok());
            (outcome, encoded)
        }
        _ => {
            eprintln!("gossip: rejecting frame with unknown kind byte {}", kind);
            (GOSSIP_REJECTED, None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::SoftwareKeyStore;
    use std::net::TcpListener as StdListener;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn test_key(seed: u8) -> SoftwareKeyStore {
        SoftwareKeyStore::from_seed([seed; 32], "test")
    }

    /// A checkpoint with fixed values, unsigned. The golden
    /// pins its canonical bytes and its signature under the
    /// 0x42 key.
    fn golden_checkpoint() -> FleetCheckpoint {
        FleetCheckpoint {
            algorithm: crate::crypto::ALG_ED25519_U8,
            node_id: [0x01; 32],
            issued_at_ns: 1_700_000_000_000_000_000,
            envelope_seq: 7,
            local_root: [0x02; 32],
            leaf_count: 42,
            observed_models_root: [0x03; 32],
            observed_models_count: 2,
            f_total: 0,
            eps: EPSILON_BASELINE_Q32,
            policy_hash: [0x04; 32],
            signature: [0u8; 64],
        }
    }

    #[test]
    fn q32_conversions() {
        assert_eq!(q32_from_f64(0.30).unwrap(), 19_661);
        assert_eq!(q32_from_f64(2.50).unwrap(), 163_840);
        assert_eq!(q32_from_f64(0.0).unwrap(), 0);
        assert!((q32_to_f64(19_661) - 0.30).abs() < 0.0001);
        assert!(q32_from_f64(f64::NAN).is_err());
        assert!(q32_from_f64(f64::INFINITY).is_err());
        assert!(q32_from_f64(40_000.0).is_err());
        assert_eq!(EPSILON_BASELINE_Q32, 19_661);
        assert_eq!(EPSILON_MAX_Q32, 163_840);
    }

    #[test]
    fn checkpoint_codec_round_trip_and_golden() {
        let mut cp = golden_checkpoint();
        let ks = test_key(0x42);
        cp.sign(&ks).unwrap();
        let wire = cp.to_wire().unwrap();
        // The wire bytes are the canonical bytes followed by
        // the 64 signature bytes (signature is last).
        let canonical = cp.canonical_bytes().unwrap();
        assert_eq!(&wire[..canonical.len()], canonical.as_slice());
        assert_eq!(&wire[canonical.len()..], cp.signature.as_slice());
        let back = FleetCheckpoint::from_wire(&wire).unwrap();
        assert_eq!(back, cp);
        assert!(back.verify_signature(&ks.public_key()));
        // Tampering breaks the signature.
        let mut bad = back.clone();
        bad.leaf_count = 43;
        assert!(!bad.verify_signature(&ks.public_key()));
        let mut bad_sig = back.clone();
        bad_sig.signature[0] ^= 0xff;
        assert!(!bad_sig.verify_signature(&ks.public_key()));
        let other = test_key(0x43);
        assert!(!back.verify_signature(&other.public_key()));
        // Golden: the canonical bytes and signature under
        // the 0x42 key are pinned, so the format cannot
        // drift silently. Values captured from the first run
        // (see CANONICAL_HEX / SIGNATURE_HEX below).
        assert_eq!(hex_bytes(&canonical), CANONICAL_HEX);
        assert_eq!(hex_bytes(&cp.signature), SIGNATURE_HEX);
    }

    /// Hex of the golden checkpoint's canonical bytes
    /// (postcard of the unsigned view).
    const CANONICAL_HEX: &str = "01010101010101010101010101010101010101010101010101010101010101018080a8b1e39fe7cb170702020202020202020202020202020202020202020202020202020202020202022a030303030303030303030303030303030303030303030303030303030303030302009ab302040404040404040404040404040404040404040404040404040404040404040401";
    /// Hex of the golden checkpoint's Ed25519 signature
    /// under the 0x42 key.
    const SIGNATURE_HEX: &str = "03efa9c3e2ce98aa561afdb5d8a435e0fa7e98db66865d0f610fe1c3e7587052286938435f69685423345511115ee457091b33c7e46658b8887dac992db64407";

    fn hex_bytes(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    fn make_envelope() -> (VaccineEnvelope, [u8; 32], Vec<[u8; 32]>) {
        // Source node key (0x42) + 5 authority keys (0xA1..0xA5).
        let source_ks = test_key(0x42);
        let mut cp = golden_checkpoint();
        cp.sign(&source_ks).unwrap();
        let auth_keys: Vec<SoftwareKeyStore> =
            (0xA1..=0xA5).map(test_key).collect();
        let auth_pubs: Vec<[u8; 32]> =
            auth_keys.iter().map(|k| k.public_key()).collect();
        let mut env = VaccineEnvelope {
            source_checkpoint: cp,
            source_quorum_signatures: vec![],
            issued_at_ns: 1_700_000_000_000_000_000,
            expires_at_ns: 1_700_000_000_000_000_000 + 3_600_000_000_000,
        };
        for k in &auth_keys[..3] {
            env.add_quorum_signature(k.public_key(), k).unwrap();
        }
        (env, source_ks.public_key(), auth_pubs)
    }

    fn verify_cfg<'a>(
        auth: &'a [[u8; 32]],
        last_seen: Option<u64>,
    ) -> VerifyConfig<'a> {
        VerifyConfig {
            authority_keys: auth,
            quorum: QUORUM_THRESHOLD,
            now_ns: 1_700_000_000_000_000_000 + 1_000_000_000,
            last_seen_seq: last_seen,
        }
    }

    #[test]
    fn envelope_verify_quorum_ok() {
        let (env, source_pub, auth) = make_envelope();
        assert!(verify_envelope(&env, &source_pub, &verify_cfg(&auth, None)).is_ok());
        // Codec round-trip preserves verification.
        let wire = env.to_wire().unwrap();
        let back = VaccineEnvelope::from_wire(&wire).unwrap();
        assert_eq!(back, env);
        assert!(verify_envelope(&back, &source_pub, &verify_cfg(&auth, None)).is_ok());
    }

    #[test]
    fn envelope_quorum_below_threshold_fails() {
        let (mut env, source_pub, auth) = make_envelope();
        env.source_quorum_signatures.truncate(2);
        let err = verify_envelope(&env, &source_pub, &verify_cfg(&auth, None)).unwrap_err();
        assert!(err.contains("quorum"), "{}", err);
    }

    #[test]
    fn envelope_duplicate_signer_counts_once() {
        let (mut env, source_pub, auth) = make_envelope();
        // 3 signatures, but two are from the same authority.
        let dup = env.source_quorum_signatures[0].clone();
        env.source_quorum_signatures[2] = dup;
        let err = verify_envelope(&env, &source_pub, &verify_cfg(&auth, None)).unwrap_err();
        assert!(err.contains("quorum"), "{}", err);
    }

    #[test]
    fn envelope_unknown_authority_does_not_count() {
        let (mut env, source_pub, auth) = make_envelope();
        // Replace one authority signature with a signature
        // from an outsider key (0x77) — quorum must fail.
        let outsider = test_key(0x77);
        let msg = env.quorum_message().unwrap();
        let sig = outsider.sign(&msg).unwrap();
        env.source_quorum_signatures[2] = QuorumSignature {
            algorithm: crate::crypto::ALG_ED25519_U8,
            authority: outsider.public_key(),
            signature: sig,
        };
        let err = verify_envelope(&env, &source_pub, &verify_cfg(&auth, None)).unwrap_err();
        assert!(err.contains("quorum"), "{}", err);
    }

    #[test]
    fn envelope_expired_fails() {
        let (env, source_pub, auth) = make_envelope();
        let cfg = VerifyConfig {
            authority_keys: &auth,
            quorum: QUORUM_THRESHOLD,
            now_ns: 1_700_000_000_000_000_000 + 3_600_000_000_001,
            last_seen_seq: None,
        };
        let err = verify_envelope(&env, &source_pub, &cfg).unwrap_err();
        assert!(err.contains("expired"), "{}", err);
    }

    #[test]
    fn envelope_replayed_seq_fails() {
        let (env, source_pub, auth) = make_envelope();
        // Last seen is 7, the envelope's seq is 7: stale.
        let err =
            verify_envelope(&env, &source_pub, &verify_cfg(&auth, Some(7))).unwrap_err();
        assert!(err.contains("newer"), "{}", err);
        // Last seen 6: fresh.
        assert!(verify_envelope(&env, &source_pub, &verify_cfg(&auth, Some(6))).is_ok());
    }

    #[test]
    fn envelope_tampered_checkpoint_fails() {
        let (mut env, source_pub, auth) = make_envelope();
        env.source_checkpoint.leaf_count = 43;
        let err = verify_envelope(&env, &source_pub, &verify_cfg(&auth, None)).unwrap_err();
        assert!(err.contains("signature"), "{}", err);
    }

    #[test]
    fn observed_models_root_golden() {
        // Empty set: the spine's empty hash.
        let (root, n) = observed_models_root(&[]);
        assert_eq!(n, 0);
        assert_eq!(root, merkle::EMPTY_HASH);
        // One model: the root is its leaf hash.
        let (r1, n1) = observed_models_root(&["mock-model-001"]);
        assert_eq!(n1, 1);
        assert_eq!(r1, merkle::leaf_hash(b"mock-model-001"));
        // Order and duplicates do not matter.
        let (r2, n2) = observed_models_root(&["b-model", "a-model", "b-model"]);
        let (r3, _) = observed_models_root(&["a-model", "b-model"]);
        assert_eq!(n2, 2);
        assert_eq!(r2, r3);
    }

    #[test]
    fn gossip_env_config_parses_and_rejects() {
        let auth_b64 = crate::base64_encode(&[0xA1; 32]);
        let node_b64 = crate::base64_encode(&[0x42; 32]);
        let node_hex = merkle::hex32(&[0x01; 32]);
        let cfg = parse_gossip_config(
            "127.0.0.1:19090",
            &auth_b64,
            &format!("{}:{}", node_hex, node_b64),
            "",
        )
        .unwrap();
        assert_eq!(cfg.addr, "127.0.0.1:19090");
        assert_eq!(cfg.authority_keys.len(), 1);
        assert_eq!(cfg.node_keys.len(), 1);
        assert!(cfg.peer_addrs.is_empty());
        // Peer addresses: valid, and the node must be
        // in IL2_FLEET_NODES.
        let other_hex = merkle::hex32(&[0x02; 32]);
        let cfg2 = parse_gossip_config(
            "127.0.0.1:19090",
            &auth_b64,
            &format!("{}:{},{}:{}", node_hex, node_b64, other_hex, node_b64),
            &format!("{}:127.0.0.1:19091,{}:127.0.0.1:19092", node_hex, other_hex),
        )
        .unwrap();
        assert_eq!(cfg2.peer_addrs.len(), 2);
        assert_eq!(
            cfg2.peer_addrs[&[0x01; 32]],
            "127.0.0.1:19091".parse().unwrap()
        );
        // An address for a node not in the registry is
        // rejected (fail-closed).
        let ghost_hex = merkle::hex32(&[0x09; 32]);
        assert!(parse_gossip_config(
            "127.0.0.1:19090",
            &auth_b64,
            &format!("{}:{}", node_hex, node_b64),
            &format!("{}:127.0.0.1:19091", ghost_hex),
        )
        .is_err());
        // A malformed address is rejected; a hostname is
        // rejected too (IP literals only, no DNS).
        assert!(parse_gossip_config(
            "127.0.0.1:19090",
            &auth_b64,
            &format!("{}:{}", node_hex, node_b64),
            &format!("{}:not-an-addr", node_hex),
        )
        .is_err());
        assert!(parse_gossip_config(
            "127.0.0.1:19090",
            &auth_b64,
            &format!("{}:{}", node_hex, node_b64),
            &format!("{}:localhost:19091", node_hex),
        )
        .is_err());
        // A 31-byte authority key is rejected.
        let short = crate::base64_encode(&[0xA1; 31]);
        assert!(parse_gossip_config("127.0.0.1:19090", &short, "00:AA==", "").is_err());
        // A malformed node entry is rejected.
        assert!(parse_gossip_config(
            "127.0.0.1:19090",
            &auth_b64,
            "not-a-pair",
            ""
        )
        .is_err());
    }

    #[test]
    fn gossip_listener_accept_reject_quarantine() {
        use crate::store::AuditStore;
        let dir = std::env::temp_dir().join("il2_gossip_test");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let store = Arc::new(
            AuditStore::open(dir.join("gossip.db").to_str().unwrap()).unwrap(),
        );
        // Local spine: one DECISION leaf reporting mock-model-001.
        let leaf = serde_json::json!({
            "event": "DECISION", "decision": "ALLOW", "distance": 0.3,
            "seq": 0, "model": "mock-model-001"
        });
        store.append(leaf).unwrap();
        let (leaf_count, local_root) = store.snapshot().unwrap();
        let _ = (local_root, leaf_count);

        let source_ks = test_key(0x42);
        let auth_keys: Vec<SoftwareKeyStore> = (0xA1..=0xA5).map(test_key).collect();
        let auth_pubs: Vec<[u8; 32]> =
            auth_keys.iter().map(|k| k.public_key()).collect();
        let mut node_keys = HashMap::new();
        let source_id = node_id_from_str("sidecar-remote-01");
        node_keys.insert(source_id, source_ks.public_key());
        let state = Arc::new(GossipState {
            store: Arc::clone(&store),
            node_id: "sidecar-01".to_string(),
            policy_fingerprint: "test-policy".to_string(),
            node_keys,
            authority_keys: auth_pubs.clone(),
            quorum: QUORUM_THRESHOLD,
            peer_addrs: HashMap::new(),
            keystore: Some(Arc::new(test_key(0x33))),
            witness_sent: Arc::new(Mutex::new(HashMap::new())),
                quarantined: Mutex::new(false),
            quarantine_manifest: Mutex::new(None),
            quarantines: Mutex::new(vec![]),
            membership_cache: Mutex::new(None),
            witness_backends: Vec::new(),
            witness_required: 0,
            rate_limiter: None,
            pack_officers: Vec::new(),
            pack_threshold: 0,
            leaf_policy_fingerprint: Mutex::new("test-policy".to_string()),
        });
        let listener = StdListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let state2 = Arc::clone(&state);
        std::thread::spawn(move || {
            // Serve exactly six connections, then stop.
            for stream in listener.incoming().take(6) {
                let mut stream = match stream {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                let (outcome, _) = handle_connection(&state2, &mut stream);
                let _ = stream.write_all(&[outcome]);
                let _ = stream.flush();
            }
        });

        // Build a valid envelope whose source matches the
        // local view: same root, leaf count, policy, models.
        let models = observed_models_from_store(&store).unwrap();
        let model_refs: Vec<&str> = models.iter().map(|s| s.as_str()).collect();
        let (models_root, models_count) = observed_models_root(&model_refs);
        let mut cp = FleetCheckpoint {
            algorithm: crate::crypto::ALG_ED25519_U8,
            node_id: source_id,
            issued_at_ns: 1_700_000_000_000_000_000,
            envelope_seq: 1,
            local_root,
            leaf_count: leaf_count as u64,
            observed_models_root: models_root,
            observed_models_count: models_count,
            f_total: 0,
            eps: EPSILON_BASELINE_Q32,
            policy_hash: policy_hash_from_str("test-policy"),
            signature: [0u8; 64],
        };
        cp.sign(&source_ks).unwrap();
        let mut env = VaccineEnvelope {
            source_checkpoint: cp,
            source_quorum_signatures: vec![],
            issued_at_ns: 1_700_000_000_000_000_000,
            expires_at_ns: 1_700_000_000_000_000_000 + 3_600_000_000_000,
        };
        for k in &auth_keys[..3] {
            env.add_quorum_signature(k.public_key(), k).unwrap();
        }
        // The listener uses wall-clock time for expiry, so
        // the envelope must be valid now: re-issue it with
        // current timestamps.
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        env.issued_at_ns = now_ns;
        env.expires_at_ns = now_ns + 3_600_000_000_000;
        env.source_checkpoint.issued_at_ns = now_ns;
        // Re-sign both: the checkpoint, then the quorum
        // (the quorum message covers the checkpoint).
        env.source_checkpoint.sign(&source_ks).unwrap();
        env.source_quorum_signatures.clear();
        for k in &auth_keys[..3] {
            env.add_quorum_signature(k.public_key(), k).unwrap();
        }

        // Frames are tagged: [u32 LE len][u8 kind][payload],
        // len counting the kind byte. `send_raw` sends a
        // frame exactly as given (for the untagged /
        // unknown-kind cases below).
        let send = |wire: &[u8]| -> u8 {
            let mut s = TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            s.write_all(&((wire.len() + 1) as u32).to_le_bytes())
                .unwrap();
            s.write_all(&[FRAME_ENVELOPE]).unwrap();
            s.write_all(wire).unwrap();
            s.flush().unwrap();
            let mut out = [0u8; 1];
            s.read_exact(&mut out).unwrap();
            out[0]
        };

        let send_raw = |frame: &[u8]| -> u8 {
            let mut s = TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            s.write_all(&(frame.len() as u32).to_le_bytes()).unwrap();
            s.write_all(frame).unwrap();
            s.flush().unwrap();
            let mut out = [0u8; 1];
            s.read_exact(&mut out).unwrap();
            out[0]
        };

        // 1. Valid envelope, in sync: accepted.
        assert_eq!(send(&env.to_wire().unwrap()), GOSSIP_ACCEPTED);
        // 2. Same envelope again: replayed seq, rejected.
        assert_eq!(send(&env.to_wire().unwrap()), GOSSIP_REJECTED);
        // 3. Valid envelope, divergent root, fresh seq:
        // quarantine. The spine is EXTENDED by one
        // QUARANTINED leaf (not rewritten): the
        // pre-divergence prefix still proves, the new leaf
        // is the quarantine record, the manifest is
        // persisted and signed, and the source is denylisted.
        let mut env2 = env.clone();
        env2.source_checkpoint.envelope_seq = 2;
        env2.source_checkpoint.local_root = [0x99; 32];
        env2.source_checkpoint.sign(&source_ks).unwrap();
        env2.source_quorum_signatures.clear();
        for k in &auth_keys[..3] {
            env2.add_quorum_signature(k.public_key(), k).unwrap();
        }
        assert_eq!(send(&env2.to_wire().unwrap()), GOSSIP_QUARANTINE);
        assert_eq!(state.quarantines.lock().unwrap().len(), 1);
        assert!(*state.quarantined.lock().unwrap());
        let (count_after, root_after) = store.snapshot().unwrap();
        assert_eq!(count_after, leaf_count + 1);
        // The pre-divergence prefix is preserved: the root
        // of the first `leaf_count` leaves is unchanged.
        assert_eq!(store.root_at(leaf_count).unwrap(), local_root);
        // The new leaf is the QUARANTINED record.
        let qleaf = store.leaf(leaf_count).unwrap();
        assert_eq!(qleaf["event"], "QUARANTINED");
        assert_eq!(qleaf["breach"], "GOSSIP_DIVERGENCE");
        assert_eq!(qleaf["source_envelope_seq"], 2);
        assert_eq!(qleaf["node_id"], "sidecar-01");
        // The root moved (the leaf is in the spine) — the
        // old root is the prefix root, not the current one.
        assert_ne!(root_after, local_root);
        // The manifest is persisted and verifies under the
        // node's keystore key; the source is denylisted.
        let (_, manifest) = store.latest_quarantine().unwrap().unwrap();
        assert_eq!(manifest["kind"], "quarantine");
        assert_eq!(manifest["quarantine_leaf_seq"], leaf_count);
        assert!(verify_manifest_sig(&manifest, &test_key(0x33).public_key()));
        assert!(store.gossip_is_denied(&source_id).unwrap());
        assert_eq!(
            *state.quarantine_manifest.lock().unwrap(),
            Some(manifest.clone())
        );
        // 4. A fresh, valid, in-sync envelope from the SAME
        // source (new root/count after the leaf): rejected
        // by the denylist, and no second leaf is recorded.
        let mut env3 = env.clone();
        env3.source_checkpoint.envelope_seq = 3;
        env3.source_checkpoint.local_root = root_after;
        env3.source_checkpoint.leaf_count = count_after as u64;
        env3.source_checkpoint.sign(&source_ks).unwrap();
        env3.source_quorum_signatures.clear();
        for k in &auth_keys[..3] {
            env3.add_quorum_signature(k.public_key(), k).unwrap();
        }
        assert_eq!(send(&env3.to_wire().unwrap()), GOSSIP_REJECTED);
        assert_eq!(store.leaf_count().unwrap(), leaf_count + 1);
        // 5. An untagged frame (the pre-attestation format:
        // raw envelope wire, no kind byte) is rejected at
        // the frame layer, and no leaf is recorded.
        assert_eq!(send_raw(&env.to_wire().unwrap()), GOSSIP_REJECTED);
        assert_eq!(store.leaf_count().unwrap(), leaf_count + 1);
        // 6. An unknown kind byte is rejected, fail-closed.
        let mut bad_frame = vec![0x07];
        bad_frame.extend_from_slice(&env.to_wire().unwrap());
        assert_eq!(send_raw(&bad_frame), GOSSIP_REJECTED);
        assert_eq!(store.leaf_count().unwrap(), leaf_count + 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_sign_and_verify_round_trip() {
        let ks = test_key(0x33);
        let manifest = quarantine_manifest(
            "sidecar-01",
            "test-policy",
            &[0x01; 32],
            2,
            &[0x99; 32],
            5,
            &[0x02; 32],
            4,
            4,
            1_700_000_000_000_000_000,
        );
        let signed = sign_manifest(manifest, &ks).unwrap();
        assert!(verify_manifest_sig(&signed, &ks.public_key()));
        // The signature is deterministic: signing the same
        // manifest again gives the same signature.
        let signed2 = sign_manifest(
            signed.clone(),
            &ks,
        )
        .unwrap();
        assert_eq!(signed["signature_b64"], signed2["signature_b64"]);
        // Tampering with a signed field breaks verification.
        let mut bad = signed.clone();
        bad["local_leaf_count"] = json!(99);
        assert!(!verify_manifest_sig(&bad, &ks.public_key()));
        // A different key does not verify.
        let other = test_key(0x34);
        assert!(!verify_manifest_sig(&signed, &other.public_key()));
        // An unsigned manifest does not verify.
        let unsigned = quarantine_manifest(
            "sidecar-01",
            "test-policy",
            &[0x01; 32],
            2,
            &[0x99; 32],
            5,
            &[0x02; 32],
            4,
            4,
            1_700_000_000_000_000_000,
        );
        assert!(!verify_manifest_sig(&unsigned, &ks.public_key()));
    }

    #[test]
    fn quarantine_leaf_shape() {
        let leaf = quarantine_leaf(
            "sidecar-01",
            "test-policy",
            &[0x01; 32],
            2,
            &[0x99; 32],
            5,
            &[0x02; 32],
            4,
        );
        assert_eq!(leaf["event"], "QUARANTINED");
        // Honest breach: a single divergent envelope is not
        // a quorum revocation (see module docs).
        assert_eq!(leaf["breach"], "GOSSIP_DIVERGENCE");
        assert_eq!(leaf["decision"], Value::Null);
        assert_eq!(leaf["node_id"], "sidecar-01");
        assert_eq!(leaf["policy_fingerprint"], "test-policy");
        assert_eq!(leaf["source_envelope_seq"], 2);
        assert_eq!(leaf["source_leaf_count"], 5);
        assert_eq!(leaf["local_leaf_count"], 4);
        assert_eq!(
            leaf["output_hash"],
            crate::base64_encode(&[0x02; 32])
        );
    }

    /// Build a GossipState over a fresh store with one
    /// DECISION leaf, plus a divergent envelope from a
    /// registered source. Returns the state, the source
    /// key, the authority keys, and the envelope.
    fn divergent_setup(
        dir_name: &str,
    ) -> (
        Arc<GossipState>,
        SoftwareKeyStore,
        Vec<SoftwareKeyStore>,
        VaccineEnvelope,
        std::path::PathBuf,
    ) {
        use crate::store::AuditStore;
        let dir = std::env::temp_dir().join(dir_name);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let store = Arc::new(
            AuditStore::open(dir.join("gossip.db").to_str().unwrap()).unwrap(),
        );
        let leaf = serde_json::json!({
            "event": "DECISION", "decision": "ALLOW", "distance": 0.3,
            "seq": 0, "model": "mock-model-001"
        });
        store.append(leaf).unwrap();
        let source_ks = test_key(0x42);
        let auth_keys: Vec<SoftwareKeyStore> = (0xA1..=0xA5).map(test_key).collect();
        let auth_pubs: Vec<[u8; 32]> =
            auth_keys.iter().map(|k| k.public_key()).collect();
        let mut node_keys = HashMap::new();
        let source_id = node_id_from_str("sidecar-remote-01");
        node_keys.insert(source_id, source_ks.public_key());
        // A second source (remote-02), registered up front
        // so the governing test can use it without mutating
        // the shared state.
        node_keys.insert(
            node_id_from_str("sidecar-remote-02"),
            test_key(0x43).public_key(),
        );
        let state = Arc::new(GossipState {
            store: Arc::clone(&store),
            node_id: "sidecar-01".to_string(),
            policy_fingerprint: "test-policy".to_string(),
            node_keys,
            authority_keys: auth_pubs,
            quorum: QUORUM_THRESHOLD,
            peer_addrs: HashMap::new(),
            keystore: Some(Arc::new(test_key(0x33))),
            witness_sent: Arc::new(Mutex::new(HashMap::new())),
                quarantined: Mutex::new(false),
            quarantine_manifest: Mutex::new(None),
            quarantines: Mutex::new(vec![]),
            membership_cache: Mutex::new(None),
            witness_backends: Vec::new(),
            witness_required: 0,
            rate_limiter: None,
            pack_officers: Vec::new(),
            pack_threshold: 0,
            leaf_policy_fingerprint: Mutex::new("test-policy".to_string()),
        });
        let now = now_ns();
        let mut cp = FleetCheckpoint {
            algorithm: crate::crypto::ALG_ED25519_U8,
            node_id: source_id,
            issued_at_ns: now,
            envelope_seq: 1,
            local_root: [0x99; 32],
            leaf_count: 1,
            observed_models_root: observed_models_root(&["mock-model-001"]).0,
            observed_models_count: 1,
            f_total: 0,
            eps: EPSILON_BASELINE_Q32,
            policy_hash: policy_hash_from_str("test-policy"),
            signature: [0u8; 64],
        };
        cp.sign(&source_ks).unwrap();
        let mut env = VaccineEnvelope {
            source_checkpoint: cp,
            source_quorum_signatures: vec![],
            issued_at_ns: now,
            expires_at_ns: now + 3_600_000_000_000,
        };
        for k in &auth_keys[..3] {
            env.add_quorum_signature(k.public_key(), k).unwrap();
        }
        (state, source_ks, auth_keys, env, dir)
    }

    #[test]
    fn quarantine_denylist_and_restart_persistence() {
        let (state, source_ks, auth_keys, env, dir) =
            divergent_setup("il2_gossip_quarantine");
        let store = Arc::clone(&state.store);
        let source_id = env.source_checkpoint.node_id;
        let now = now_ns();
        // 1. Divergent envelope: quarantine, one leaf, one
        // manifest, source denylisted.
        assert_eq!(state.handle_envelope(&env, now), GOSSIP_QUARANTINE);
        assert_eq!(store.leaf_count().unwrap(), 2);
        assert!(*state.quarantined.lock().unwrap());
        assert!(store.gossip_is_denied(&source_id).unwrap());
        let (_, manifest) = store.latest_quarantine().unwrap().unwrap();
        assert!(verify_manifest_sig(&manifest, &test_key(0x33).public_key()));
        // 2. A second divergent envelope from the same source
        // (fresh seq, new root): rejected by the denylist,
        // and no second leaf is recorded.
        let mut env2 = env.clone();
        env2.source_checkpoint.envelope_seq = 2;
        env2.source_checkpoint.local_root = [0x88; 32];
        env2.source_checkpoint.sign(&source_ks).unwrap();
        env2.source_quorum_signatures.clear();
        for k in &auth_keys[..3] {
            env2.add_quorum_signature(k.public_key(), k).unwrap();
        }
        assert_eq!(state.handle_envelope(&env2, now), GOSSIP_REJECTED);
        assert_eq!(store.leaf_count().unwrap(), 2);
        // 3. Replay of the first envelope: rejected too.
        assert_eq!(state.handle_envelope(&env, now), GOSSIP_REJECTED);
        assert_eq!(store.leaf_count().unwrap(), 2);
        // 4. Restart: a fresh state over the reopened store
        // restores the flag, the manifest, and the denylist.
        drop(state);
        let store2 = Arc::new(
            crate::store::AuditStore::open(dir.join("gossip.db").to_str().unwrap()).unwrap(),
        );
        assert_eq!(store2.leaf_count().unwrap(), 2);
        assert_eq!(store2.leaf(1).unwrap()["event"], "QUARANTINED");
        let mut node_keys = HashMap::new();
        node_keys.insert(source_id, source_ks.public_key());
        let state2 = Arc::new(GossipState {
            store: Arc::clone(&store2),
            node_id: "sidecar-01".to_string(),
            policy_fingerprint: "test-policy".to_string(),
            node_keys,
            authority_keys: auth_keys.iter().map(|k| k.public_key()).collect(),
            quorum: QUORUM_THRESHOLD,
            peer_addrs: HashMap::new(),
            keystore: Some(Arc::new(test_key(0x33))),
            witness_sent: Arc::new(Mutex::new(HashMap::new())),
                quarantined: Mutex::new(false),
            quarantine_manifest: Mutex::new(None),
            quarantines: Mutex::new(vec![]),
            membership_cache: Mutex::new(None),
            witness_backends: Vec::new(),
            witness_required: 0,
            rate_limiter: None,
            pack_officers: Vec::new(),
            pack_threshold: 0,
            leaf_policy_fingerprint: Mutex::new("test-policy".to_string()),
        });
        assert!(!*state2.quarantined.lock().unwrap());
        state2.restore_from_store().unwrap();
        assert!(*state2.quarantined.lock().unwrap());
        assert!(state2.quarantine_manifest.lock().unwrap().is_some());
        assert!(store2.gossip_is_denied(&source_id).unwrap());
        // A fresh divergent envelope after restart is still
        // rejected by the persisted denylist.
        let mut env3 = env.clone();
        env3.source_checkpoint.envelope_seq = 3;
        env3.source_checkpoint.sign(&source_ks).unwrap();
        env3.source_quorum_signatures.clear();
        for k in &auth_keys[..3] {
            env3.add_quorum_signature(k.public_key(), k).unwrap();
        }
        assert_eq!(state2.handle_envelope(&env3, now), GOSSIP_REJECTED);
        assert_eq!(store2.leaf_count().unwrap(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantine_recording_is_idempotent() {
        let (state, _source_ks, _auth_keys, env, dir) =
            divergent_setup("il2_gossip_quarantine_idem");
        let store = Arc::clone(&state.store);
        let local = state.local_view(&env.source_checkpoint).unwrap();
        // Recording the same divergence twice reuses the
        // first record: one leaf, one manifest, same seq.
        let seq1 = state.record_quarantine(&env, &local).unwrap();
        let seq2 = state.record_quarantine(&env, &local).unwrap();
        assert_eq!(seq1, seq2);
        assert_eq!(store.leaf_count().unwrap(), 2);
        assert_eq!(store.latest_quarantine().unwrap().unwrap().0, seq1);
        assert_eq!(state.quarantines.lock().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_keeps_governing_after_quarantine() {
        // Observer-only: after quarantining one source, a
        // valid in-sync envelope from a DIFFERENT source is
        // still accepted (the node keeps governing).
        let (state, _source_ks, auth_keys, env, dir) =
            divergent_setup("il2_gossip_quarantine_gov");
        let store = Arc::clone(&state.store);
        let now = now_ns();
        assert_eq!(state.handle_envelope(&env, now), GOSSIP_QUARANTINE);
        assert_eq!(store.leaf_count().unwrap(), 2);
        // Second source, in sync with the CURRENT tree (the
        // quarantine leaf included).
        let source2_ks = test_key(0x43);
        let source2_id = node_id_from_str("sidecar-remote-02");
        let (count_now, root_now) = store.snapshot().unwrap();
        let models = observed_models_from_store(&store).unwrap();
        let model_refs: Vec<&str> = models.iter().map(|s| s.as_str()).collect();
        let (models_root, models_count) = observed_models_root(&model_refs);
        let mut cp2 = FleetCheckpoint {
            algorithm: crate::crypto::ALG_ED25519_U8,
            node_id: source2_id,
            issued_at_ns: now,
            envelope_seq: 1,
            local_root: root_now,
            leaf_count: count_now as u64,
            observed_models_root: models_root,
            observed_models_count: models_count,
            f_total: 0,
            eps: EPSILON_BASELINE_Q32,
            policy_hash: policy_hash_from_str("test-policy"),
            signature: [0u8; 64],
        };
        cp2.sign(&source2_ks).unwrap();
        let mut env2 = VaccineEnvelope {
            source_checkpoint: cp2,
            source_quorum_signatures: vec![],
            issued_at_ns: now,
            expires_at_ns: now + 3_600_000_000_000,
        };
        for k in &auth_keys[..3] {
            env2.add_quorum_signature(k.public_key(), k).unwrap();
        }
        assert_eq!(state.handle_envelope(&env2, now), GOSSIP_ACCEPTED);
        // No quarantine leaf for the in-sync source.
        assert_eq!(store.leaf_count().unwrap(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quorum_needed_boundaries() {
        // ceil(0.60 x n), exact integer math.
        assert_eq!(quorum_needed(0), 0);
        assert_eq!(quorum_needed(1), 1);
        assert_eq!(quorum_needed(2), 2);
        assert_eq!(quorum_needed(3), 2);
        assert_eq!(quorum_needed(4), 3);
        assert_eq!(quorum_needed(5), 3);
        assert_eq!(quorum_needed(10), 6);
    }

    #[test]
    fn attestation_codec_round_trip_and_golden() {
        let ks = test_key(0x42);
        let mut msg = PeerAttestationMsg {
            algorithm: crate::crypto::ALG_ED25519_U8,
            attester_id: [0x11; 32],
            suspect_id: [0x22; 32],
            failure_kind: AttestationKind::Consistency,
            detail: format!("{}:2", "9".repeat(64)),
            issued_at_ns: 1_700_000_000_000_000_000,
            expires_at_ns: 1_700_086_400_000_000_000,
            attester_seq: 7,
            signature: [0u8; 64],
        };
        msg.sign(&ks).unwrap();
        let wire = msg.to_wire().unwrap();
        // The wire bytes are the canonical bytes followed by
        // the 64 signature bytes (signature is last).
        let canonical = msg.canonical_bytes().unwrap();
        assert_eq!(&wire[..canonical.len()], canonical.as_slice());
        assert_eq!(&wire[canonical.len()..], msg.signature.as_slice());
        let back = PeerAttestationMsg::from_wire(&wire).unwrap();
        assert_eq!(back, msg);
        assert!(back.verify_signature(&ks.public_key()));
        // Tampering breaks the signature.
        let mut bad = back.clone();
        bad.detail = format!("{}:3", "9".repeat(64));
        assert!(!bad.verify_signature(&ks.public_key()));
        let mut bad_sig = back.clone();
        bad_sig.signature[0] ^= 0xff;
        assert!(!bad_sig.verify_signature(&ks.public_key()));
        let other = test_key(0x43);
        assert!(!back.verify_signature(&other.public_key()));
        // An over-long detail cannot be signed, and a
        // valid signature over one does not verify.
        let mut long = PeerAttestationMsg {
            algorithm: crate::crypto::ALG_ED25519_U8,
            attester_id: [0x11; 32],
            suspect_id: [0x22; 32],
            failure_kind: AttestationKind::Consistency,
            detail: "x".repeat(257),
            issued_at_ns: 1_700_000_000_000_000_000,
            expires_at_ns: 1_700_086_400_000_000_000,
            attester_seq: 7,
            signature: [0u8; 64],
        };
        assert!(long.sign(&ks).is_err());
        let sig = ks.sign(&long.canonical_bytes().unwrap()).unwrap();
        long.signature = sig;
        assert!(!long.verify_signature(&ks.public_key()));
        // Golden: the canonical bytes and signature under
        // the 0x42 key are pinned, so the format cannot
        // drift silently — and the Python cross-track test
        // (`test_il2_attestation_cross_track.py`) must
        // reproduce these exact bytes.
        assert_eq!(hex_bytes(&canonical), ATTESTATION_CANONICAL_HEX);
        assert_eq!(hex_bytes(&msg.signature), ATTESTATION_SIGNATURE_HEX);
    }

    /// Hex of the golden attestation's canonical bytes
    /// (postcard of the unsigned view).
    const ATTESTATION_CANONICAL_HEX: &str = "111111111111111111111111111111111111111111111111111111111111111122222222222222222222222222222222222222222222222222222222222222220042393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393a32018080a8b1e39fe7cb178080e4bbacf2facb1707";
    /// Hex of the golden attestation's Ed25519 signature
    /// under the 0x42 key.
    const ATTESTATION_SIGNATURE_HEX: &str = "a7e1b6033b3e4822a1f05590528ae60769a718e3604a17fcaaa2f1374a30e50f6306f09711a7e7366fb36f54ce7076b33e8b07019b8b7f85e271240fe4e9af05";

    /// Per-call attestation seq for test frames: each
    /// `signed_attestation` call gets a fresh seq, so two
    /// frames from the same test attester are never
    /// rejected as stale (seqs are per-attester monotonic
    /// in the receiver).
    static TEST_ATTESTATION_SEQ: AtomicU64 = AtomicU64::new(0);
    fn next_test_attestation_seq() -> u64 {
        TEST_ATTESTATION_SEQ.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Build a signed attestation from a keystore.
    fn signed_attestation(
        ks: &SoftwareKeyStore,
        attester_id: [u8; 32],
        suspect_id: [u8; 32],
        kind: AttestationKind,
        detail: &str,
    ) -> PeerAttestationMsg {
        let issued_at_ns = now_ns();
        let mut msg = PeerAttestationMsg {
            algorithm: crate::crypto::ALG_ED25519_U8,
            attester_id,
            suspect_id,
            failure_kind: kind,
            detail: detail.to_string(),
            issued_at_ns,
            expires_at_ns: issued_at_ns.saturating_add(ATTESTATION_EXPIRY_NS),
            attester_seq: next_test_attestation_seq(),
            signature: [0u8; 64],
        };
        msg.sign(ks).unwrap();
        msg
    }

    /// A 5-node fleet state: suspect `sidecar-remote-01`
    /// (key 0x42) plus four peers `peer-a`..`peer-d`
    /// (keys 0x51..0x54), all registered in `node_keys`.
    /// Active peers excluding the suspect: 4, so the
    /// revocation threshold is ceil(0.60 x 4) = 3.
    /// Returns the state, the suspect id, the peer keys
    /// with their ids, and the temp dir.
    fn attestation_fleet_setup(
        dir_name: &str,
    ) -> (
        Arc<GossipState>,
        [u8; 32],
        Vec<(SoftwareKeyStore, [u8; 32])>,
        std::path::PathBuf,
    ) {
        use crate::store::AuditStore;
        let dir = std::env::temp_dir().join(dir_name);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let store = Arc::new(
            AuditStore::open(dir.join("gossip.db").to_str().unwrap()).unwrap(),
        );
        let leaf = serde_json::json!({
            "event": "DECISION", "decision": "ALLOW", "distance": 0.3,
            "seq": 0, "model": "mock-model-001"
        });
        store.append(leaf).unwrap();
        let suspect_ks = test_key(0x42);
        let suspect_id = node_id_from_str("sidecar-remote-01");
        let mut node_keys = HashMap::new();
        node_keys.insert(suspect_id, suspect_ks.public_key());
        let mut peers = Vec::new();
        for (i, name) in ["peer-a", "peer-b", "peer-c", "peer-d"]
            .iter()
            .enumerate()
        {
            let ks = test_key(0x51 + i as u8);
            let id = node_id_from_str(name);
            node_keys.insert(id, ks.public_key());
            peers.push((ks, id));
        }
        let auth_keys: Vec<SoftwareKeyStore> = (0xA1..=0xA5).map(test_key).collect();
        let state = Arc::new(GossipState {
            store: Arc::clone(&store),
            node_id: "sidecar-01".to_string(),
            policy_fingerprint: "test-policy".to_string(),
            node_keys,
            authority_keys: auth_keys.iter().map(|k| k.public_key()).collect(),
            quorum: QUORUM_THRESHOLD,
            peer_addrs: HashMap::new(),
            keystore: Some(Arc::new(test_key(0x33))),
            witness_sent: Arc::new(Mutex::new(HashMap::new())),
                quarantined: Mutex::new(false),
            quarantine_manifest: Mutex::new(None),
            quarantines: Mutex::new(vec![]),
            membership_cache: Mutex::new(None),
            witness_backends: Vec::new(),
            witness_required: 0,
            rate_limiter: None,
            pack_officers: Vec::new(),
            pack_threshold: 0,
            leaf_policy_fingerprint: Mutex::new("test-policy".to_string()),
        });
        (state, suspect_id, peers, dir)
    }

    #[test]
    fn attestation_receiver_drops_forged_unknown_duplicate_self() {
        let (state, suspect_id, peers, dir) = attestation_fleet_setup("il2_gossip_attest_drop");
        let store = Arc::clone(&state.store);
        let (peer_a_ks, peer_a_id) = &peers[0];
        let detail = format!("{}:2", "9".repeat(64));
        // A valid attestation counts.
        let good = signed_attestation(
            peer_a_ks,
            *peer_a_id,
            suspect_id,
            AttestationKind::Consistency,
            &detail,
        );
        assert_eq!(state.handle_attestation(&good), GOSSIP_ACCEPTED);
        assert_eq!(store.attestation_count(&suspect_id).unwrap(), 1);
        // The same attestation again: duplicate, dropped.
        assert_eq!(state.handle_attestation(&good), GOSSIP_REJECTED);
        assert_eq!(store.attestation_count(&suspect_id).unwrap(), 1);
        // A second kind from the same attester is a new row
        // but counts once (distinct attesters, Python parity).
        let second_kind = signed_attestation(
            peer_a_ks,
            *peer_a_id,
            suspect_id,
            AttestationKind::BadSignature,
            &detail,
        );
        assert_eq!(state.handle_attestation(&second_kind), GOSSIP_ACCEPTED);
        assert_eq!(store.attestation_count(&suspect_id).unwrap(), 1);
        // Forged: peer A's id, signed by an outsider key.
        let outsider = test_key(0x77);
        let forged_issued = now_ns();
        let mut forged = PeerAttestationMsg {
            algorithm: crate::crypto::ALG_ED25519_U8,
            attester_id: *peer_a_id,
            suspect_id,
            failure_kind: AttestationKind::Consistency,
            detail: detail.clone(),
            issued_at_ns: forged_issued,
            expires_at_ns: forged_issued.saturating_add(ATTESTATION_EXPIRY_NS),
            attester_seq: next_test_attestation_seq(),
            signature: [0u8; 64],
        };
        forged.sign(&outsider).unwrap();
        assert_eq!(state.handle_attestation(&forged), GOSSIP_REJECTED);
        assert_eq!(store.attestation_count(&suspect_id).unwrap(), 1);
        // Unknown attester: a real signature, but the id is
        // not in the registry.
        let unknown = signed_attestation(
            &outsider,
            node_id_from_str("peer-unknown"),
            suspect_id,
            AttestationKind::Consistency,
            &detail,
        );
        assert_eq!(state.handle_attestation(&unknown), GOSSIP_REJECTED);
        assert_eq!(store.attestation_count(&suspect_id).unwrap(), 1);
        // Self-attestation: the local node attesting (its id
        // registered, its keystore key signing) is dropped.
        let local_ks = test_key(0x33);
        let local_id = node_id_from_str("sidecar-01");
        // Register the local node as a peer for this check.
        // (GossipState has no mutation API; rebuild the
        // state over the same store with the local id added.)
        let mut node_keys2 = HashMap::new();
        node_keys2.insert(suspect_id, test_key(0x42).public_key());
        for (ks, id) in &peers {
            node_keys2.insert(*id, ks.public_key());
        }
        node_keys2.insert(local_id, local_ks.public_key());
        let state2 = Arc::new(GossipState {
            store: Arc::clone(&store),
            node_id: "sidecar-01".to_string(),
            policy_fingerprint: "test-policy".to_string(),
            node_keys: node_keys2,
            authority_keys: state.authority_keys.clone(),
            quorum: QUORUM_THRESHOLD,
            peer_addrs: HashMap::new(),
            keystore: Some(Arc::new(test_key(0x33))),
            witness_sent: Arc::new(Mutex::new(HashMap::new())),
                quarantined: Mutex::new(false),
            quarantine_manifest: Mutex::new(None),
            quarantines: Mutex::new(vec![]),
            membership_cache: Mutex::new(None),
            witness_backends: Vec::new(),
            witness_required: 0,
            rate_limiter: None,
            pack_officers: Vec::new(),
            pack_threshold: 0,
            leaf_policy_fingerprint: Mutex::new("test-policy".to_string()),
        });
        let self_att = signed_attestation(
            &local_ks,
            local_id,
            suspect_id,
            AttestationKind::Consistency,
            &detail,
        );
        assert_eq!(state2.handle_attestation(&self_att), GOSSIP_REJECTED);
        assert_eq!(store.attestation_count(&suspect_id).unwrap(), 1);
        // The suspect attesting about itself is dropped.
        let suspect_ks = test_key(0x42);
        let self_suspect = signed_attestation(
            &suspect_ks,
            suspect_id,
            suspect_id,
            AttestationKind::Consistency,
            &detail,
        );
        assert_eq!(state.handle_attestation(&self_suspect), GOSSIP_REJECTED);
        assert_eq!(store.attestation_count(&suspect_id).unwrap(), 1);
        // An over-long detail with a valid signature is dropped.
        let long_issued = now_ns();
        let mut long = PeerAttestationMsg {
            algorithm: crate::crypto::ALG_ED25519_U8,
            attester_id: *peer_a_id,
            suspect_id,
            failure_kind: AttestationKind::ProbeDivergence,
            detail: "y".repeat(257),
            issued_at_ns: long_issued,
            expires_at_ns: long_issued.saturating_add(ATTESTATION_EXPIRY_NS),
            attester_seq: next_test_attestation_seq(),
            signature: [0u8; 64],
        };
        let sig = peer_a_ks.sign(&long.canonical_bytes().unwrap()).unwrap();
        long.signature = sig;
        assert_eq!(state.handle_attestation(&long), GOSSIP_REJECTED);
        assert_eq!(store.attestation_count(&suspect_id).unwrap(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn attestation_freshness_seq_and_replay_after_clear() {
        let (state, suspect_id, peers, dir) = attestation_fleet_setup("il2_gossip_attest_fresh");
        let store = Arc::clone(&state.store);
        let (peer_a_ks, peer_a_id) = &peers[0];
        let detail = format!("{}:2", "9".repeat(64));
        let now = now_ns();
        // Expired: issued 25h ago, expired 1h ago.
        let mut expired = PeerAttestationMsg {
            algorithm: crate::crypto::ALG_ED25519_U8,
            attester_id: *peer_a_id,
            suspect_id,
            failure_kind: AttestationKind::Consistency,
            detail: detail.clone(),
            issued_at_ns: now - 25 * 3_600_000_000_000,
            expires_at_ns: now - 3_600_000_000_000,
            attester_seq: next_test_attestation_seq(),
            signature: [0u8; 64],
        };
        expired.sign(peer_a_ks).unwrap();
        assert_eq!(state.handle_attestation(&expired), GOSSIP_REJECTED);
        assert_eq!(store.attestation_count(&suspect_id).unwrap(), 0);
        // Future-dated: issued 10 min from now.
        let mut future = PeerAttestationMsg {
            algorithm: crate::crypto::ALG_ED25519_U8,
            attester_id: *peer_a_id,
            suspect_id,
            failure_kind: AttestationKind::Consistency,
            detail: detail.clone(),
            issued_at_ns: now + 600_000_000_000,
            expires_at_ns: now + 600_000_000_000 + ATTESTATION_EXPIRY_NS,
            attester_seq: next_test_attestation_seq(),
            signature: [0u8; 64],
        };
        future.sign(peer_a_ks).unwrap();
        assert_eq!(state.handle_attestation(&future), GOSSIP_REJECTED);
        assert_eq!(store.attestation_count(&suspect_id).unwrap(), 0);
        // A good attestation counts, and its seq is remembered.
        let good = signed_attestation(
            peer_a_ks,
            *peer_a_id,
            suspect_id,
            AttestationKind::Consistency,
            &detail,
        );
        let good_seq = good.attester_seq;
        assert_eq!(state.handle_attestation(&good), GOSSIP_ACCEPTED);
        assert_eq!(store.attestation_count(&suspect_id).unwrap(), 1);
        assert_eq!(
            store.attestation_last_seq(peer_a_id).unwrap(),
            Some(good_seq)
        );
        // Same seq, different kind: stale, rejected even
        // though the kind is new.
        let mut stale = PeerAttestationMsg {
            algorithm: crate::crypto::ALG_ED25519_U8,
            attester_id: *peer_a_id,
            suspect_id,
            failure_kind: AttestationKind::BadSignature,
            detail: detail.clone(),
            issued_at_ns: now,
            expires_at_ns: now + ATTESTATION_EXPIRY_NS,
            attester_seq: good_seq,
            signature: [0u8; 64],
        };
        stale.sign(peer_a_ks).unwrap();
        assert_eq!(state.handle_attestation(&stale), GOSSIP_REJECTED);
        assert_eq!(store.attestation_count(&suspect_id).unwrap(), 1);
        // Replay after clearing: delete the row via the
        // operator clearing path, then replay the exact
        // same frame. The row is gone, but the seq state
        // survives — rejected on seq, count stays 0.
        assert_eq!(store.clear_attestations_for(peer_a_id).unwrap(), 1);
        assert_eq!(store.attestation_count(&suspect_id).unwrap(), 0);
        assert_eq!(state.handle_attestation(&good), GOSSIP_REJECTED);
        assert_eq!(store.attestation_count(&suspect_id).unwrap(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quorum_revocation_threshold_boundary() {
        let (state, suspect_id, peers, dir) =
            attestation_fleet_setup("il2_gossip_attest_threshold");
        let store = Arc::clone(&state.store);
        let (leaf_count_before, root_before) = store.snapshot().unwrap();
        let detail = format!("{}:2", "9".repeat(64));
        // 1 of 4: counted, nothing happens.
        let a = signed_attestation(
            &peers[0].0,
            peers[0].1,
            suspect_id,
            AttestationKind::Consistency,
            &detail,
        );
        assert_eq!(state.handle_attestation(&a), GOSSIP_ACCEPTED);
        assert_eq!(store.attestation_count(&suspect_id).unwrap(), 1);
        assert_eq!(store.leaf_count().unwrap(), leaf_count_before);
        assert!(!*state.quarantined.lock().unwrap());
        // 2 of 4: still below the threshold of 3.
        let b = signed_attestation(
            &peers[1].0,
            peers[1].1,
            suspect_id,
            AttestationKind::Consistency,
            &detail,
        );
        assert_eq!(state.handle_attestation(&b), GOSSIP_ACCEPTED);
        assert_eq!(store.attestation_count(&suspect_id).unwrap(), 2);
        assert_eq!(store.leaf_count().unwrap(), leaf_count_before);
        assert!(!*state.quarantined.lock().unwrap());
        // 3 of 4: threshold reached — QUORUM_REVOCATION.
        let c = signed_attestation(
            &peers[2].0,
            peers[2].1,
            suspect_id,
            AttestationKind::Consistency,
            &detail,
        );
        assert_eq!(state.handle_attestation(&c), GOSSIP_QUARANTINE);
        assert_eq!(store.attestation_count(&suspect_id).unwrap(), 3);
        assert_eq!(store.leaf_count().unwrap(), leaf_count_before + 1);
        assert!(*state.quarantined.lock().unwrap());
        assert!(store.gossip_is_denied(&suspect_id).unwrap());
        // The pre-revocation prefix is preserved: the root
        // of the first `leaf_count_before` leaves is unchanged.
        assert_eq!(store.root_at(leaf_count_before).unwrap(), root_before);
        // The new leaf is the QUORUM_REVOCATION record.
        let qleaf = store.leaf(leaf_count_before).unwrap();
        assert_eq!(qleaf["event"], "QUARANTINED");
        assert_eq!(qleaf["breach"], "QUORUM_REVOCATION");
        assert_eq!(qleaf["suspect_node_id"], merkle::hex32(&suspect_id));
        assert_eq!(qleaf["attestations"], 3);
        assert_eq!(qleaf["needed"], 3);
        assert_eq!(
            qleaf["output_hash"],
            crate::base64_encode(&root_before)
        );
        // The manifest is persisted, kind quorum_revocation,
        // and verifies under the node's keystore key.
        let (qseq, manifest) = store.latest_quarantine().unwrap().unwrap();
        assert_eq!(manifest["kind"], "quorum_revocation");
        assert_eq!(manifest["reason"], "QUORUM_REVOCATION");
        assert_eq!(manifest["attestations"], 3);
        assert_eq!(manifest["needed"], 3);
        assert_eq!(manifest["quarantine_leaf_seq"], leaf_count_before);
        assert!(verify_manifest_sig(&manifest, &test_key(0x33).public_key()));
        assert_eq!(
            *state.quarantine_manifest.lock().unwrap(),
            Some(manifest.clone())
        );
        // A 4th attestation (already revoked): counted, but
        // no second leaf and no second manifest.
        let d = signed_attestation(
            &peers[3].0,
            peers[3].1,
            suspect_id,
            AttestationKind::Consistency,
            &detail,
        );
        assert_eq!(state.handle_attestation(&d), GOSSIP_ACCEPTED);
        assert_eq!(store.attestation_count(&suspect_id).unwrap(), 4);
        assert_eq!(store.leaf_count().unwrap(), leaf_count_before + 1);
        assert_eq!(store.latest_quarantine().unwrap().unwrap().0, qseq);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quorum_revocation_enqueues_a_witness_event() {
        // The same threshold drive, but with witness backends
        // configured: the fresh revocation enqueues one event
        // row per backend and writes the event skeleton. The
        // dedup path (a fourth attestation after the
        // revocation) must NOT enqueue a second event.
        let (mut state, suspect_id, peers, dir) =
            attestation_fleet_setup("il2_gossip_attest_event_witness");
        Arc::get_mut(&mut state).unwrap().witness_backends = vec![
            crate::witness::WitnessBackend {
                name: "rekor".to_string(),
                kind: crate::witness::WitnessKind::Rekor {
                    url: "https://example.invalid/rekor".to_string(),
                },
            },
            crate::witness::WitnessBackend {
                name: "s3".to_string(),
                kind: crate::witness::WitnessKind::S3 {
                    endpoint: "http://127.0.0.1:18082".to_string(),
                },
            },
        ];
        Arc::get_mut(&mut state).unwrap().witness_required = 2;
        let store = Arc::clone(&state.store);
        let (leaf_count_before, _) = store.snapshot().unwrap();
        let detail = format!("{}:2", "9".repeat(64));
        for (i, peer) in peers.iter().take(3).enumerate() {
            let att = signed_attestation(
                &peer.0,
                peer.1,
                suspect_id,
                AttestationKind::Consistency,
                &detail,
            );
            let outcome = state.handle_attestation(&att);
            if i < 2 {
                assert_eq!(outcome, GOSSIP_ACCEPTED);
            } else {
                assert_eq!(outcome, GOSSIP_QUARANTINE);
            }
        }
        // The event skeleton is in place: required 2, first
        // event, chain link null.
        let key = format!("QUORUM_REVOCATION:{}", leaf_count_before);
        let (seq, receipt) = store.event_receipt(&key).unwrap().unwrap();
        assert_eq!(seq, leaf_count_before as i64);
        let skeleton: serde_json::Value =
            serde_json::from_str(&receipt).unwrap();
        assert_eq!(skeleton["required_witnesses"], 2);
        assert_eq!(skeleton["successful_witnesses"], serde_json::json!([]));
        assert!(skeleton["previous_witness_hash"].is_null());
        // One outbox row per backend, kind event_witness.
        let claimed = store
            .claim_due_outbox(crate::store::now_unix(), 10)
            .unwrap();
        assert_eq!(claimed.len(), 2);
        for row in &claimed {
            assert_eq!(row.kind, crate::outbox::KIND_EVENT_WITNESS);
            let p: serde_json::Value =
                serde_json::from_str(&row.payload_json).unwrap();
            assert_eq!(p["event_key"], key);
            assert_eq!(p["leaf_seq"], leaf_count_before);
            assert_eq!(p["event"], "QUORUM_REVOCATION");
        }
        // A fourth attestation is counted (already revoked)
        // but enqueues no second event row.
        let d = signed_attestation(
            &peers[3].0,
            peers[3].1,
            suspect_id,
            AttestationKind::Consistency,
            &detail,
        );
        assert_eq!(state.handle_attestation(&d), GOSSIP_ACCEPTED);
        assert_eq!(
            store
                .claim_due_outbox(crate::store::now_unix(), 10)
                .unwrap()
                .len(),
            0
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn spine_removal_rejects_frames_and_shrinks_threshold() {
        // Item 3b: a peer the spine removed is refused on all
        // three frame kinds even though the config still lists
        // it; a peer the spine never saw is still refused
        // unless the config lists it (additions come from the
        // config or the union walk — dynamic membership); and
        // the removed peer no longer counts toward the
        // revocation threshold.
        let (state, suspect_id, peers, dir) =
            attestation_fleet_setup("il2_gossip_spine_removal");
        let store = Arc::clone(&state.store);
        let (peer_a_ks, peer_a_id) = &peers[0];
        let (peer_b_ks, peer_b_id) = &peers[1];
        // Threshold before any removal: 4 active peers.
        assert_eq!(state.active_peer_count(&suspect_id).unwrap(), 4);
        // peer-a joins, then is removed, on the local spine.
        let pub_a = peer_a_ks.public_key();
        let fp_a = crate::http::sha256_hex(&pub_a);
        store
            .append(serde_json::json!({
                "event": "NODE_ADDED",
                "node_id_hex": crate::merkle::hex32(peer_a_id),
                "public_key_b64": crate::base64_encode(&pub_a),
                "public_key_sha256": fp_a,
            }))
            .unwrap();
        store
            .append(serde_json::json!({
                "event": "NODE_REMOVED",
                "node_id_hex": crate::merkle::hex32(peer_a_id),
                "public_key_sha256": fp_a,
            }))
            .unwrap();
        // The walk sees peer-a as removed, peer-b as unseen.
        assert!(state.spine_removed(peer_a_id).unwrap());
        assert!(!state.spine_removed(peer_b_id).unwrap());
        assert!(!state.spine_removed(&suspect_id).unwrap());
        // The threshold denominator shrinks: 3 active peers.
        assert_eq!(state.active_peer_count(&suspect_id).unwrap(), 3);
        // Attestation from the removed attester is dropped.
        let msg = signed_attestation(
            peer_a_ks,
            *peer_a_id,
            suspect_id,
            AttestationKind::Consistency,
            "consistency",
        );
        assert_eq!(state.handle_attestation(&msg), GOSSIP_REJECTED);
        // Attestation from the never-seen peer counts.
        let msg = signed_attestation(
            peer_b_ks,
            *peer_b_id,
            suspect_id,
            AttestationKind::Consistency,
            "consistency",
        );
        assert_eq!(state.handle_attestation(&msg), GOSSIP_ACCEPTED);
        // Witness from the removed peer is dropped; from the
        // never-seen peer it is recorded (first sighting).
        let (leaf_count, local_root) = store.snapshot().unwrap();
        let w = signed_witness(peer_a_ks, *peer_a_id, leaf_count as u64, local_root);
        assert_eq!(state.handle_witness(&w), GOSSIP_REJECTED);
        let w = signed_witness(peer_b_ks, *peer_b_id, leaf_count as u64, local_root);
        assert_eq!(state.handle_witness(&w), GOSSIP_ACCEPTED);
        // Envelopes: build a valid in-sync envelope for each
        // peer; the removed peer's is rejected at the spine
        // gate, the never-seen peer's is accepted.
        let auth_keys: Vec<SoftwareKeyStore> = (0xA1..=0xA5).map(test_key).collect();
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        let models = observed_models_from_store(&store).unwrap();
        let model_refs: Vec<&str> = models.iter().map(|s| s.as_str()).collect();
        let (models_root, models_count) = observed_models_root(&model_refs);
        let make_env = |id: [u8; 32], ks: &SoftwareKeyStore| {
            let mut cp = FleetCheckpoint {
                algorithm: crate::crypto::ALG_ED25519_U8,
                node_id: id,
                issued_at_ns: now_ns,
                envelope_seq: 1,
                local_root,
                leaf_count: leaf_count as u64,
                observed_models_root: models_root,
                observed_models_count: models_count,
                f_total: 0,
                eps: EPSILON_BASELINE_Q32,
                policy_hash: policy_hash_from_str("test-policy"),
                signature: [0u8; 64],
            };
            cp.sign(ks).unwrap();
            let mut env = VaccineEnvelope {
                source_checkpoint: cp,
                source_quorum_signatures: vec![],
                issued_at_ns: now_ns,
                expires_at_ns: now_ns + 3_600_000_000_000,
            };
            for k in &auth_keys[..3] {
                env.add_quorum_signature(k.public_key(), k).unwrap();
            }
            env
        };
        let env_a = make_env(*peer_a_id, peer_a_ks);
        assert_eq!(state.handle_envelope(&env_a, now_ns), GOSSIP_REJECTED);
        let env_b = make_env(*peer_b_id, peer_b_ks);
        assert_eq!(state.handle_envelope(&env_b, now_ns), GOSSIP_ACCEPTED);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn spine_added_node_witness_accepted() {
        // Dynamic membership (spec D1): a node the spine added
        // — but the config never listed — is admitted, with a
        // witness frame signed under its spine-recorded key.
        let (store, state, _pub) =
            sync_state_with_leaves("il2_dyn_witness", "sidecar-01", 0x33, 0, 0, &[]);
        let new_ks = test_key(0xD4);
        let new_id = node_id_from_str("peer-new");
        let w = signed_witness(&new_ks, new_id, 1, [0x77; 32]);
        assert_eq!(state.handle_witness(&w), GOSSIP_REJECTED);
        store
            .append(json!({
                "event": "NODE_ADDED",
                "node_id_hex": merkle::hex32(&new_id),
                "public_key_b64": crate::base64_encode(&new_ks.public_key()),
                "public_key_sha256": crate::http::sha256_hex(&new_ks.public_key()),
            }))
            .unwrap();
        assert_eq!(
            state.member_pubkey(&new_id).unwrap(),
            Some(new_ks.public_key())
        );
        let w = signed_witness(&new_ks, new_id, 1, [0x77; 32]);
        assert_eq!(state.handle_witness(&w), GOSSIP_ACCEPTED);
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join("il2_dyn_witness"));
    }

    #[test]
    fn spine_added_then_removed_witness_rejected() {
        // Removal wins over the add (spec D2): the same node,
        // added and then removed on the spine, is refused.
        let (store, state, _pub) = sync_state_with_leaves(
            "il2_dyn_removed",
            "sidecar-01",
            0x33,
            0,
            0,
            &[],
        );
        let new_ks = test_key(0xD4);
        let new_id = node_id_from_str("peer-d");
        let fp = crate::http::sha256_hex(&new_ks.public_key());
        store
            .append(json!({
                "event": "NODE_ADDED",
                "node_id_hex": merkle::hex32(&new_id),
                "public_key_b64": crate::base64_encode(&new_ks.public_key()),
                "public_key_sha256": fp,
            }))
            .unwrap();
        let w = signed_witness(&new_ks, new_id, 1, [0x77; 32]);
        assert_eq!(state.handle_witness(&w), GOSSIP_ACCEPTED);
        store
            .append(json!({
                "event": "NODE_REMOVED",
                "node_id_hex": merkle::hex32(&new_id),
                "public_key_sha256": fp,
            }))
            .unwrap();
        assert!(state.spine_removed(&new_id).unwrap());
        assert_eq!(state.member_pubkey(&new_id).unwrap(), None);
        let w = signed_witness(&new_ks, new_id, 1, [0x77; 32]);
        assert_eq!(state.handle_witness(&w), GOSSIP_REJECTED);
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join("il2_dyn_removed"));
    }

    #[test]
    fn spine_added_node_sync_admitted() {
        // Dynamic membership (spec D1): a sync digest from a
        // spine-added requester gets an offer; an unknown
        // requester is still REJECTED.
        let (store, state, _pub) =
            sync_state_with_leaves("il2_dyn_sync", "sidecar-01", 0x33, 1, 0, &[]);
        let new_ks = test_key(0xD4);
        let new_id = node_id_from_str("peer-d");
        let digest = SyncDigest {
            requester_id: new_id,
            known: vec![],
            known_packs: vec![],
        };
        assert_eq!(state.handle_sync(&digest).0, GOSSIP_REJECTED);
        store
            .append(json!({
                "event": "NODE_ADDED",
                "node_id_hex": merkle::hex32(&new_id),
                "public_key_b64": crate::base64_encode(&new_ks.public_key()),
                "public_key_sha256": crate::http::sha256_hex(&new_ks.public_key()),
            }))
            .unwrap();
        let (outcome, response) = state.handle_sync(&digest);
        assert_eq!(outcome, GOSSIP_ACCEPTED);
        assert!(response.is_some());
        // An unknown requester is still refused after the add.
        let ghost = SyncDigest {
            requester_id: node_id_from_str("peer-ghost"),
            known: vec![],
            known_packs: vec![],
        };
        assert_eq!(state.handle_sync(&ghost).0, GOSSIP_REJECTED);
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join("il2_dyn_sync"));
    }

    #[test]
    fn malformed_spine_pubkey_does_not_poison() {
        // A NODE_ADDED leaf with an undecodable pubkey excludes
        // only that node (spec D3): the receiver refuses it,
        // and a well-formed spine-added node is still admitted.
        let (store, state, _pub) = sync_state_with_leaves(
            "il2_dyn_malformed",
            "sidecar-01",
            0x33,
            0,
            0,
            &[],
        );
        let bad_id = node_id_from_str("peer-bad");
        store
            .append(json!({
                "event": "NODE_ADDED",
                "node_id_hex": merkle::hex32(&bad_id),
                "public_key_b64": "!!!not-base64",
                "public_key_sha256": crate::http::sha256_hex(&[0xB0; 32]),
            }))
            .unwrap();
        let good_ks = test_key(0xD4);
        let good_id = node_id_from_str("peer-d");
        store
            .append(json!({
                "event": "NODE_ADDED",
                "node_id_hex": merkle::hex32(&good_id),
                "public_key_b64": crate::base64_encode(&good_ks.public_key()),
                "public_key_sha256": crate::http::sha256_hex(&good_ks.public_key()),
            }))
            .unwrap();
        assert_eq!(state.member_pubkey(&bad_id).unwrap(), None);
        assert_eq!(
            state.member_pubkey(&good_id).unwrap(),
            Some(good_ks.public_key())
        );
        let w = signed_witness(&good_ks, good_id, 1, [0x77; 32]);
        assert_eq!(state.handle_witness(&w), GOSSIP_ACCEPTED);
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join("il2_dyn_malformed"));
    }

    #[test]
    fn active_peer_count_includes_spine_added() {
        // Dynamic membership (spec D4): the revocation
        // threshold denominator counts a spine-added node.
        let (state, suspect_id, _peers, dir) =
            attestation_fleet_setup("il2_dyn_threshold");
        assert_eq!(state.active_peer_count(&suspect_id).unwrap(), 4);
        // A fresh id: "peer-d" is already one of the setup's
        // four config peers, so adding it would not move the
        // count.
        let new_ks = test_key(0xD4);
        let new_id = node_id_from_str("peer-new");
        let store = Arc::clone(&state.store);
        store
            .append(json!({
                "event": "NODE_ADDED",
                "node_id_hex": merkle::hex32(&new_id),
                "public_key_b64": crate::base64_encode(&new_ks.public_key()),
                "public_key_sha256": crate::http::sha256_hex(&new_ks.public_key()),
            }))
            .unwrap();
        assert_eq!(state.active_peer_count(&suspect_id).unwrap(), 5);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn transitive_attestation_refused() {
        // A node that never verified the divergence itself
        // cannot emit an attestation about the suspect.
        let (state, _source_ks, _auth_keys, env, dir) =
            divergent_setup("il2_gossip_attest_transitive");
        let suspect_id = env.source_checkpoint.node_id;
        let err = state.attest_divergence(&suspect_id).unwrap_err();
        assert!(err.contains("transitive"), "{}", err);
        // After its own handle_envelope records the
        // divergence, emission succeeds: the attestation
        // names the local node as attester, the suspect,
        // kind Consistency, and the divergent root:seq.
        let now = now_ns();
        assert_eq!(state.handle_envelope(&env, now), GOSSIP_QUARANTINE);
        let msg = state.attest_divergence(&suspect_id).unwrap();
        assert_eq!(msg.attester_id, node_id_from_str("sidecar-01"));
        assert_eq!(msg.suspect_id, suspect_id);
        assert_eq!(msg.failure_kind, AttestationKind::Consistency);
        assert_eq!(
            msg.detail,
            format!("{}:{}", merkle::hex32(&[0x99; 32]), 1)
        );
        assert!(msg.verify_signature(&test_key(0x33).public_key()));
        // No divergence recorded for any other suspect.
        let other = node_id_from_str("sidecar-remote-02");
        assert!(state.attest_divergence(&other).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn attestation_restart_persistence() {
        let (state, suspect_id, peers, dir) =
            attestation_fleet_setup("il2_gossip_attest_restart");
        let store = Arc::clone(&state.store);
        let detail = format!("{}:2", "9".repeat(64));
        for peer in &peers[..2] {
            let msg = signed_attestation(
                &peer.0,
                peer.1,
                suspect_id,
                AttestationKind::Consistency,
                &detail,
            );
            assert_eq!(state.handle_attestation(&msg), GOSSIP_ACCEPTED);
        }
        assert_eq!(store.attestation_count(&suspect_id).unwrap(), 2);
        // Restart: a fresh state over the reopened store
        // keeps the count, and the 3rd attestation then
        // reaches threshold.
        drop(state);
        let store2 = Arc::new(
            crate::store::AuditStore::open(dir.join("gossip.db").to_str().unwrap()).unwrap(),
        );
        assert_eq!(store2.attestation_count(&suspect_id).unwrap(), 2);
        let mut node_keys = HashMap::new();
        node_keys.insert(suspect_id, test_key(0x42).public_key());
        for (ks, id) in &peers {
            node_keys.insert(*id, ks.public_key());
        }
        let state2 = Arc::new(GossipState {
            store: Arc::clone(&store2),
            node_id: "sidecar-01".to_string(),
            policy_fingerprint: "test-policy".to_string(),
            node_keys,
            authority_keys: (0xA1..=0xA5)
                .map(test_key)
                .map(|k| k.public_key())
                .collect(),
            quorum: QUORUM_THRESHOLD,
            peer_addrs: HashMap::new(),
            keystore: Some(Arc::new(test_key(0x33))),
            witness_sent: Arc::new(Mutex::new(HashMap::new())),
                quarantined: Mutex::new(false),
            quarantine_manifest: Mutex::new(None),
            quarantines: Mutex::new(vec![]),
            membership_cache: Mutex::new(None),
            witness_backends: Vec::new(),
            witness_required: 0,
            rate_limiter: None,
            pack_officers: Vec::new(),
            pack_threshold: 0,
            leaf_policy_fingerprint: Mutex::new("test-policy".to_string()),
        });
        let msg = signed_attestation(
            &peers[2].0,
            peers[2].1,
            suspect_id,
            AttestationKind::Consistency,
            &detail,
        );
        assert_eq!(state2.handle_attestation(&msg), GOSSIP_QUARANTINE);
        assert_eq!(store2.attestation_count(&suspect_id).unwrap(), 3);
        assert_eq!(
            store2.leaf(store2.leaf_count().unwrap() - 1).unwrap()["breach"],
            "QUORUM_REVOCATION"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_keeps_governing_after_quorum_revocation() {
        // Observer-only: after quorum-revoking one peer, a
        // valid in-sync envelope from a DIFFERENT peer is
        // still accepted (the node keeps governing).
        let (state, suspect_id, peers, dir) =
            attestation_fleet_setup("il2_gossip_attest_gov");
        let store = Arc::clone(&state.store);
        let detail = format!("{}:2", "9".repeat(64));
        for peer in &peers[..3] {
            let msg = signed_attestation(
                &peer.0,
                peer.1,
                suspect_id,
                AttestationKind::Consistency,
                &detail,
            );
            let _ = state.handle_attestation(&msg);
        }
        assert_eq!(store.leaf_count().unwrap(), 2);
        assert!(store.gossip_is_denied(&suspect_id).unwrap());
        // The 4th peer, in sync with the CURRENT tree (the
        // quorum leaf included). It needs a quorum-signed
        // envelope, so build it with the authority keys.
        let (count_now, root_now) = store.snapshot().unwrap();
        let models = observed_models_from_store(&store).unwrap();
        let model_refs: Vec<&str> = models.iter().map(|s| s.as_str()).collect();
        let (models_root, models_count) = observed_models_root(&model_refs);
        let now = now_ns();
        let mut cp = FleetCheckpoint {
            algorithm: crate::crypto::ALG_ED25519_U8,
            node_id: peers[3].1,
            issued_at_ns: now,
            envelope_seq: 1,
            local_root: root_now,
            leaf_count: count_now as u64,
            observed_models_root: models_root,
            observed_models_count: models_count,
            f_total: 0,
            eps: EPSILON_BASELINE_Q32,
            policy_hash: policy_hash_from_str("test-policy"),
            signature: [0u8; 64],
        };
        cp.sign(&peers[3].0).unwrap();
        let auth_keys: Vec<SoftwareKeyStore> = (0xA1..=0xA5).map(test_key).collect();
        let mut env = VaccineEnvelope {
            source_checkpoint: cp,
            source_quorum_signatures: vec![],
            issued_at_ns: now,
            expires_at_ns: now + 3_600_000_000_000,
        };
        for k in &auth_keys[..3] {
            env.add_quorum_signature(k.public_key(), k).unwrap();
        }
        assert_eq!(state.handle_envelope(&env, now), GOSSIP_ACCEPTED);
        // No leaf for the in-sync peer.
        assert_eq!(store.leaf_count().unwrap(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gossip_listener_attestation_threshold() {
        use crate::store::AuditStore;
        let dir = std::env::temp_dir().join("il2_gossip_attest_listener");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let store = Arc::new(
            AuditStore::open(dir.join("gossip.db").to_str().unwrap()).unwrap(),
        );
        let leaf = serde_json::json!({
            "event": "DECISION", "decision": "ALLOW", "distance": 0.3,
            "seq": 0, "model": "mock-model-001"
        });
        store.append(leaf).unwrap();
        let suspect_id = node_id_from_str("sidecar-remote-01");
        let mut node_keys = HashMap::new();
        node_keys.insert(suspect_id, test_key(0x42).public_key());
        let mut peers = Vec::new();
        for (i, name) in ["peer-a", "peer-b", "peer-c", "peer-d"]
            .iter()
            .enumerate()
        {
            let ks = test_key(0x51 + i as u8);
            let id = node_id_from_str(name);
            node_keys.insert(id, ks.public_key());
            peers.push((ks, id));
        }
        let state = Arc::new(GossipState {
            store: Arc::clone(&store),
            node_id: "sidecar-01".to_string(),
            policy_fingerprint: "test-policy".to_string(),
            node_keys,
            authority_keys: (0xA1..=0xA5)
                .map(test_key)
                .map(|k| k.public_key())
                .collect(),
            quorum: QUORUM_THRESHOLD,
            peer_addrs: HashMap::new(),
            keystore: Some(Arc::new(test_key(0x33))),
            witness_sent: Arc::new(Mutex::new(HashMap::new())),
                quarantined: Mutex::new(false),
            quarantine_manifest: Mutex::new(None),
            quarantines: Mutex::new(vec![]),
            membership_cache: Mutex::new(None),
            witness_backends: Vec::new(),
            witness_required: 0,
            rate_limiter: None,
            pack_officers: Vec::new(),
            pack_threshold: 0,
            leaf_policy_fingerprint: Mutex::new("test-policy".to_string()),
        });
        let listener = StdListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let state2 = Arc::clone(&state);
        std::thread::spawn(move || {
            // Serve exactly three attestation frames.
            for stream in listener.incoming().take(3) {
                let mut stream = match stream {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                let (outcome, _) = handle_connection(&state2, &mut stream);
                let _ = stream.write_all(&[outcome]);
                let _ = stream.flush();
            }
        });
        let send_attestation = |msg: &PeerAttestationMsg| -> u8 {
            let wire = msg.to_wire().unwrap();
            let mut s = TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            s.write_all(&((wire.len() + 1) as u32).to_le_bytes())
                .unwrap();
            s.write_all(&[FRAME_ATTESTATION]).unwrap();
            s.write_all(&wire).unwrap();
            s.flush().unwrap();
            let mut out = [0u8; 1];
            s.read_exact(&mut out).unwrap();
            out[0]
        };
        let detail = format!("{}:2", "9".repeat(64));
        // Two attestations over the wire: counted, nothing yet.
        for peer in &peers[..2] {
            let msg = signed_attestation(
                &peer.0,
                peer.1,
                suspect_id,
                AttestationKind::Consistency,
                &detail,
            );
            assert_eq!(send_attestation(&msg), GOSSIP_ACCEPTED);
        }
        assert_eq!(store.leaf_count().unwrap(), 1);
        // The third: threshold reached over the wire.
        let msg = signed_attestation(
            &peers[2].0,
            peers[2].1,
            suspect_id,
            AttestationKind::Consistency,
            &detail,
        );
        assert_eq!(send_attestation(&msg), GOSSIP_QUARANTINE);
        assert_eq!(store.leaf_count().unwrap(), 2);
        assert_eq!(
            store.leaf(1).unwrap()["breach"],
            "QUORUM_REVOCATION"
        );
        let (_, manifest) = store.latest_quarantine().unwrap().unwrap();
        assert_eq!(manifest["kind"], "quorum_revocation");
        assert!(verify_manifest_sig(&manifest, &test_key(0x33).public_key()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quorum_revocation_leaf_and_manifest_shape() {
        let leaf = quorum_revocation_leaf(
            "sidecar-01",
            "test-policy",
            &[0x22; 32],
            &[0x02; 32],
            3,
            3,
        );
        assert_eq!(leaf["event"], "QUARANTINED");
        assert_eq!(leaf["breach"], "QUORUM_REVOCATION");
        assert_eq!(leaf["decision"], Value::Null);
        assert_eq!(leaf["node_id"], "sidecar-01");
        assert_eq!(leaf["policy_fingerprint"], "test-policy");
        // The evidence is the count, not a single envelope:
        // no source_envelope_seq, no source_root.
        assert!(leaf.get("source_envelope_seq").is_none());
        assert!(leaf.get("source_root").is_none());
        assert_eq!(leaf["suspect_node_id"], merkle::hex32(&[0x22; 32]));
        assert_eq!(leaf["attestations"], 3);
        assert_eq!(leaf["needed"], 3);
        assert_eq!(
            leaf["output_hash"],
            crate::base64_encode(&[0x02; 32])
        );
        let manifest = quorum_revocation_manifest(
            "sidecar-01",
            "test-policy",
            &[0x22; 32],
            3,
            3,
            4,
            1_700_000_000_000_000_000,
        );
        assert_eq!(manifest["kind"], "quorum_revocation");
        assert_eq!(manifest["reason"], "QUORUM_REVOCATION");
        assert_eq!(manifest["attestations"], 3);
        assert_eq!(manifest["needed"], 3);
        assert_eq!(manifest["quarantine_leaf_seq"], 4);
        // The manifest signs and verifies like the
        // quarantine manifest (same canonical JSON).
        let ks = test_key(0x33);
        let signed = sign_manifest(manifest, &ks).unwrap();
        assert!(verify_manifest_sig(&signed, &ks.public_key()));
    }

    #[test]
    fn broadcast_recipients_excludes_suspect_self_and_denylisted() {
        let (mut state, suspect_id, peers, dir) =
            attestation_fleet_setup("il2_gossip_bcast_rcpts");
        let store = Arc::clone(&state.store);
        // Denylist peer-c (peers[2]).
        store
            .record_quarantine_and_deny(
                &serde_json::json!({"kind": "quarantine"}),
                &peers[2].1,
                0,
                now_ns(),
            )
            .unwrap();
        // Addresses for everyone: the suspect, this node
        // itself (registered here so the self-skip is
        // exercised), and all four peers.
        let mut addrs = HashMap::new();
        addrs.insert(suspect_id, "127.0.0.1:19091".parse().unwrap());
        addrs.insert(
            node_id_from_str("sidecar-01"),
            "127.0.0.1:19092".parse().unwrap(),
        );
        for (i, (_ks, id)) in peers.iter().enumerate() {
            addrs.insert(
                *id,
                format!("127.0.0.1:{}", 19093 + i).parse().unwrap(),
            );
        }
        Arc::get_mut(&mut state).unwrap().peer_addrs = addrs;
        let recipients = state.broadcast_recipients(&suspect_id).unwrap();
        // peer-a, peer-b, peer-d remain: the suspect, the
        // node itself, and denylisted peer-c are out.
        // Recipients come back sorted by node id.
        let ids: Vec<[u8; 32]> = recipients.iter().map(|(id, _)| *id).collect();
        assert_eq!(ids.len(), 3);
        assert!(ids.contains(&peers[0].1));
        assert!(ids.contains(&peers[1].1));
        assert!(ids.contains(&peers[3].1));
        assert_eq!(ids, {
            let mut s = ids.clone();
            s.sort();
            s
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gossip_broadcast_reaches_receiver_and_threshold() {
        use crate::store::AuditStore;
        // Receiver R: local node "receiver-01" (key 0x66).
        // It knows the suspect (0x42), the attester A
        // (0x33), and peer-b (0x52). Active peers for the
        // suspect: {A, peer-b} = 2, so need = 2.
        let dir_r = std::env::temp_dir().join("il2_gossip_bcast_rx");
        let _ = std::fs::remove_dir_all(&dir_r);
        let _ = std::fs::create_dir_all(&dir_r);
        let store_r = Arc::new(
            AuditStore::open(dir_r.join("gossip.db").to_str().unwrap()).unwrap(),
        );
        store_r
            .append(serde_json::json!({
                "event": "DECISION", "decision": "ALLOW", "distance": 0.3,
                "seq": 0, "model": "mock-model-001"
            }))
            .unwrap();
        let suspect_id = node_id_from_str("sidecar-remote-01");
        let attester_id = node_id_from_str("sidecar-01");
        let peer_b_id = node_id_from_str("peer-b");
        let mut node_keys_r = HashMap::new();
        node_keys_r.insert(suspect_id, test_key(0x42).public_key());
        node_keys_r.insert(attester_id, test_key(0x33).public_key());
        node_keys_r.insert(peer_b_id, test_key(0x52).public_key());
        let state_r = Arc::new(GossipState {
            store: Arc::clone(&store_r),
            node_id: "receiver-01".to_string(),
            policy_fingerprint: "test-policy".to_string(),
            node_keys: node_keys_r,
            authority_keys: (0xA1..=0xA5)
                .map(test_key)
                .map(|k| k.public_key())
                .collect(),
            peer_addrs: HashMap::new(),
            quorum: QUORUM_THRESHOLD,
            keystore: Some(Arc::new(test_key(0x66))),
            witness_sent: Arc::new(Mutex::new(HashMap::new())),
                quarantined: Mutex::new(false),
            quarantine_manifest: Mutex::new(None),
            quarantines: Mutex::new(vec![]),
            membership_cache: Mutex::new(None),
            witness_backends: Vec::new(),
            witness_required: 0,
            rate_limiter: None,
            pack_officers: Vec::new(),
            pack_threshold: 0,
            leaf_policy_fingerprint: Mutex::new("test-policy".to_string()),
        });
        let listener_r = StdListener::bind("127.0.0.1:0").unwrap();
        let port_r = listener_r.local_addr().unwrap().port();
        let state_r2 = Arc::clone(&state_r);
        std::thread::spawn(move || {
            // Two frames: the broadcast attestation, then
            // peer-b's direct attestation.
            for stream in listener_r.incoming().take(2) {
                let mut stream = match stream {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                let (outcome, _) = handle_connection(&state_r2, &mut stream);
                let _ = stream.write_all(&[outcome]);
                let _ = stream.flush();
            }
        });
        // Attester A: divergent_setup, plus peer
        // addresses for the receiver (live) and peer-b
        // (dead port 1: the broadcast must still reach
        // the receiver, and the envelope outcome must
        // still be QUARANTINE).
        let (mut state_a, _sk, _auth_keys, env, dir_a) =
            divergent_setup("il2_gossip_bcast_tx");
        let mut addrs = HashMap::new();
        addrs.insert(
            node_id_from_str("receiver-01"),
            format!("127.0.0.1:{}", port_r).parse().unwrap(),
        );
        addrs.insert(peer_b_id, "127.0.0.1:1".parse().unwrap());
        Arc::get_mut(&mut state_a).unwrap().peer_addrs = addrs;
        let listener_a = StdListener::bind("127.0.0.1:0").unwrap();
        let port_a = listener_a.local_addr().unwrap().port();
        let state_a2 = Arc::clone(&state_a);
        std::thread::spawn(move || {
            for stream in listener_a.incoming().take(1) {
                let mut stream = match stream {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                let (outcome, _) = handle_connection(&state_a2, &mut stream);
                let _ = stream.write_all(&[outcome]);
                let _ = stream.flush();
            }
        });
        // Send the divergent envelope to A over TCP.
        let wire = env.to_wire().unwrap();
        let mut s = TcpStream::connect(format!("127.0.0.1:{}", port_a)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(&((wire.len() + 1) as u32).to_le_bytes())
            .unwrap();
        s.write_all(&[FRAME_ENVELOPE]).unwrap();
        s.write_all(&wire).unwrap();
        s.flush().unwrap();
        let mut out = [0u8; 1];
        s.read_exact(&mut out).unwrap();
        assert_eq!(out[0], GOSSIP_QUARANTINE);
        // The broadcast is now durable, not direct: A
        // enqueued one outbox row per recipient, and the
        // worker thread dispatches them. Drive one worker
        // pass here (the live sidecar runs the thread).
        // The dead peer-b row retries and reschedules;
        // the live receiver row is SENT.
        let dispatcher = crate::outbox::OutboxDispatcher::new(
            Arc::clone(&state_a.store),
            state_a.peer_addrs.clone(),
            crate::outbox::rekor_url_from_env(),
            None,
            2,
        );
        dispatcher.run_once().unwrap();
        // The broadcast is async: poll until the receiver
        // has counted the attestation (or time out).
        let mut counted = 0;
        for _ in 0..100 {
            counted = store_r.attestation_count(&suspect_id).unwrap();
            if counted >= 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(counted, 1);
        // Peer-b's direct attestation reaches threshold
        // (2 of 2): the receiver records the quorum
        // revocation.
        let detail = format!("{}:1", "9".repeat(64));
        let msg_b = signed_attestation(
            &test_key(0x52),
            peer_b_id,
            suspect_id,
            AttestationKind::Consistency,
            &detail,
        );
        let wire_b = msg_b.to_wire().unwrap();
        let mut s2 = TcpStream::connect(format!("127.0.0.1:{}", port_r)).unwrap();
        s2.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s2.write_all(&((wire_b.len() + 1) as u32).to_le_bytes())
            .unwrap();
        s2.write_all(&[FRAME_ATTESTATION]).unwrap();
        s2.write_all(&wire_b).unwrap();
        s2.flush().unwrap();
        let mut out2 = [0u8; 1];
        s2.read_exact(&mut out2).unwrap();
        assert_eq!(out2[0], GOSSIP_QUARANTINE);
        assert_eq!(store_r.attestation_count(&suspect_id).unwrap(), 2);
        assert!(store_r
            .quorum_revocation_for(&suspect_id)
            .unwrap()
            .is_some());
        assert!(store_r.gossip_is_denied(&suspect_id).unwrap());
        assert_eq!(store_r.leaf_count().unwrap(), 2);
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_r);
    }

    fn signed_witness(
        ks: &SoftwareKeyStore,
        node_id: [u8; 32],
        leaf_count: u64,
        root: [u8; 32],
    ) -> RootWitness {
        // No-proof frame: valid as a first sighting
        // (baseline), rejected for a higher count from an
        // already-witnessed source.
        signed_witness_proof(
            ks,
            node_id,
            leaf_count,
            root,
            0,
            merkle::EMPTY_HASH,
            Vec::new(),
        )
    }

    /// A witness with an explicit consistency proof.
    /// `proof` is the RFC 6962 proof from
    /// `proof_first_count` (root `proof_first_root`) to
    /// `leaf_count`.
    fn signed_witness_proof(
        ks: &SoftwareKeyStore,
        node_id: [u8; 32],
        leaf_count: u64,
        root: [u8; 32],
        proof_first_count: u64,
        proof_first_root: [u8; 32],
        proof: Vec<[u8; 32]>,
    ) -> RootWitness {
        let mut w = RootWitness {
            algorithm: crate::crypto::ALG_ED25519_U8,
            node_id,
            leaf_count,
            root,
            proof_first_count,
            proof_first_root,
            proof,
            signature: [0u8; 64],
        };
        w.sign(ks).unwrap();
        w
    }

    /// A small real Merkle tree for proof tests: leaf
    /// hashes are [i; 32] for i in 0..n. Returns
    /// (leaf_hashes, root_at) where root_at(k) is the
    /// root of the first k leaves.
    fn proof_tree(n: usize) -> (Vec<[u8; 32]>, Vec<[u8; 32]>) {
        let hashes: Vec<[u8; 32]> = (0..n).map(|i| [i as u8; 32]).collect();
        let roots: Vec<[u8; 32]> = (0..=n)
            .map(|k| crate::merkle::merkle_root(&hashes[..k]))
            .collect();
        (hashes, roots)
    }

    #[test]
    fn witness_golden_bytes_and_signature() {
        // Fixed values, signed under the 0x42 key. The
        // canonical bytes are the postcard encoding of the
        // unsigned view (32B node_id, varint leaf_count,
        // 32B root, varint proof_first_count, 32B
        // proof_first_root, varint proof length + 32B per
        // hash); the signature is Ed25519 over them.
        // Cross-checked in Python (cryptography).
        let mut w = RootWitness {
            algorithm: crate::crypto::ALG_ED25519_U8,
            node_id: [0x01; 32],
            leaf_count: 42,
            root: [0x02; 32],
            proof_first_count: 40,
            proof_first_root: [0x03; 32],
            proof: vec![[0x04; 32], [0x05; 32]],
            signature: [0u8; 64],
        };
        let canonical = w.canonical_bytes().unwrap();
        assert_eq!(
            canonical.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
            format!(
                "{}{}{}{}{}{}{}",
                "01".repeat(32),
                "2a",
                "02".repeat(32),
                "28",
                "03".repeat(32),
                "02",
                "04".repeat(32),
            ) + &"05".repeat(32)
                + "01"
        );
        assert_eq!(canonical.len(), 164);
        w.sign(&test_key(0x42)).unwrap();
        assert_eq!(
            w.signature.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
            "0cc0e7fab1d07005d136c2fc05185393462a289014560ad055d154f8367fb75f58bd35d2074871989a9b4a535a02bf671f54d12e15ceef5e9f1e2dbb6013e30e"
        );
        assert!(w.verify_signature(&test_key(0x42).public_key()));
        // Round-trip through the wire.
        let wire = w.to_wire().unwrap();
        assert_eq!(RootWitness::from_wire(&wire).unwrap(), w);
        // The v1 shape (no proof fields) does not decode
        // as v2: an old frame is rejected, never misread.
        let v1_wire: Vec<u8> = {
            let mut v = Vec::new();
            v.extend_from_slice(&[0x01; 32]);
            v.push(0x2a);
            v.extend_from_slice(&[0x02; 32]);
            v.extend_from_slice(&[0u8; 64]);
            v
        };
        assert!(RootWitness::from_wire(&v1_wire).is_err());
    }

    #[test]
    fn witness_receiver_drops_forged_unknown_self_denylisted_empty() {
        let (state, suspect_id, peers, dir) = attestation_fleet_setup("il2_gossip_witness_drop");
        let store = Arc::clone(&state.store);
        let (peer_a_ks, peer_a_id) = &peers[0];
        // Forged: signed by the wrong key.
        let forged = signed_witness(&test_key(0x99), *peer_a_id, 1, [0xAA; 32]);
        assert_eq!(state.handle_witness(&forged), GOSSIP_REJECTED);
        // Unknown node.
        let unknown = signed_witness(&test_key(0x98), [0x77; 32], 1, [0xAA; 32]);
        assert_eq!(state.handle_witness(&unknown), GOSSIP_REJECTED);
        // Self.
        let self_w = signed_witness(
            &test_key(0x33),
            node_id_from_str("sidecar-01"),
            1,
            [0xAA; 32],
        );
        assert_eq!(state.handle_witness(&self_w), GOSSIP_REJECTED);
        // Empty chain.
        let empty = signed_witness(peer_a_ks, *peer_a_id, 0, [0xAA; 32]);
        assert_eq!(state.handle_witness(&empty), GOSSIP_REJECTED);
        // Nothing recorded by any of the drops.
        assert!(store.witness_last_seen(peer_a_id).unwrap().is_none());
        assert!(store.witness_last_seen(&suspect_id).unwrap().is_none());
        // Denylisted source: record a valid witness first,
        // then denylist, then a fresh witness is dropped.
        let w1 = signed_witness(peer_a_ks, *peer_a_id, 1, [0xAA; 32]);
        assert_eq!(state.handle_witness(&w1), GOSSIP_ACCEPTED);
        store
            .record_quarantine_and_deny(
                &serde_json::json!({"kind": "quarantine"}),
                peer_a_id,
                0,
                0,
            )
            .unwrap();
        let w2 = signed_witness(peer_a_ks, *peer_a_id, 2, [0xBB; 32]);
        assert_eq!(state.handle_witness(&w2), GOSSIP_REJECTED);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn witness_fork_same_seq_different_root_quarantines() {
        let (state, suspect_id, peers, dir) = attestation_fleet_setup("il2_gossip_witness_fork");
        let store = Arc::clone(&state.store);
        let (peer_a_ks, peer_a_id) = &peers[0];
        // A real tree, so the higher-count step can carry
        // a valid consistency proof.
        let (hashes, roots) = proof_tree(8);
        let root_a = roots[5];
        let root_b = roots[7];
        // First sighting at count 5: recorded (no proof
        // needed — trust on first use).
        let w1 = signed_witness(peer_a_ks, *peer_a_id, 5, root_a);
        assert_eq!(state.handle_witness(&w1), GOSSIP_ACCEPTED);
        assert_eq!(
            store.witness_last_seen(peer_a_id).unwrap(),
            Some((5, root_a))
        );
        // Duplicate (same count, same root): accepted, no
        // new leaf, no quarantine.
        assert_eq!(state.handle_witness(&w1), GOSSIP_ACCEPTED);
        assert_eq!(store.leaf_count().unwrap(), 1);
        // Higher count with a VALID proof from 5: recorded.
        let proof = crate::merkle::consistency_proof(&hashes, 5, 7).unwrap();
        let w2 = signed_witness_proof(peer_a_ks, *peer_a_id, 7, root_b, 5, root_a, proof);
        assert_eq!(state.handle_witness(&w2), GOSSIP_ACCEPTED);
        assert_eq!(
            store.witness_last_seen(peer_a_id).unwrap(),
            Some((7, root_b))
        );
        // Stale (lower count): rejected, head unchanged.
        let stale = signed_witness(peer_a_ks, *peer_a_id, 6, root_a);
        assert_eq!(state.handle_witness(&stale), GOSSIP_REJECTED);
        assert_eq!(
            store.witness_last_seen(peer_a_id).unwrap(),
            Some((7, root_b))
        );
        // Same count 7, DIFFERENT root: provable fork.
        let fork = signed_witness(peer_a_ks, *peer_a_id, 7, root_a);
        assert_eq!(state.handle_witness(&fork), GOSSIP_QUARANTINE);
        // One WITNESS_FORK leaf, naming both roots.
        assert_eq!(store.leaf_count().unwrap(), 2);
        let leaf = store.leaf(1).unwrap();
        assert_eq!(leaf["event"], "QUARANTINED");
        assert_eq!(leaf["breach"], "WITNESS_FORK");
        assert_eq!(leaf["source_leaf_count"], 7);
        assert_eq!(leaf["source_root"], merkle::hex32(&root_a));
        assert_eq!(leaf["witnessed_root"], merkle::hex32(&root_b));
        // Signed manifest, kind witness_fork, served as
        // the latest quarantine; source denylisted.
        let (_qseq, manifest) = store.quarantine_for(peer_a_id, 7).unwrap().unwrap();
        assert_eq!(manifest["kind"], "witness_fork");
        assert_eq!(manifest["reason"], "WITNESS_FORK");
        assert_eq!(manifest["source_root"], merkle::hex32(&root_a));
        assert_eq!(manifest["witnessed_root"], merkle::hex32(&root_b));
        assert!(verify_manifest_sig(
            &manifest,
            &test_key(0x33).public_key()
        ));
        assert!(store.gossip_is_denied(peer_a_id).unwrap());
        // The witnessed head is NOT overwritten by the
        // fork claim.
        assert_eq!(
            store.witness_last_seen(peer_a_id).unwrap(),
            Some((7, root_b))
        );
        // The source is denylisted now, so a re-sent fork
        // frame is dropped at the gate (no second leaf).
        assert_eq!(state.handle_witness(&fork), GOSSIP_REJECTED);
        assert_eq!(store.leaf_count().unwrap(), 2);
        // Recorder-level idempotence: calling the fork
        // recorder again reuses the record.
        state.record_witness_fork(&fork, &root_b, None).unwrap();
        assert_eq!(store.leaf_count().unwrap(), 2);
        let _ = suspect_id;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn witness_higher_count_without_proof_rejected() {
        let (state, _suspect, peers, dir) =
            attestation_fleet_setup("il2_gossip_witness_no_proof");
        let store = Arc::clone(&state.store);
        let (peer_a_ks, peer_a_id) = &peers[0];
        let (_hashes, roots) = proof_tree(8);
        // Baseline at 5 (no proof — first sighting).
        let w1 = signed_witness(peer_a_ks, *peer_a_id, 5, roots[5]);
        assert_eq!(state.handle_witness(&w1), GOSSIP_ACCEPTED);
        // Higher count with NO proof: rejected, head
        // unchanged. This is the behaviour change that
        // closes the rollback-and-extend hole.
        let w2 = signed_witness(peer_a_ks, *peer_a_id, 7, roots[7]);
        assert_eq!(state.handle_witness(&w2), GOSSIP_REJECTED);
        assert_eq!(
            store.witness_last_seen(peer_a_id).unwrap(),
            Some((5, roots[5]))
        );
        assert_eq!(store.leaf_count().unwrap(), 1);
        // Malformed: a proof with no starting count.
        let bad = signed_witness_proof(
            peer_a_ks,
            *peer_a_id,
            7,
            roots[7],
            0,
            merkle::EMPTY_HASH,
            vec![[0x01; 32]],
        );
        assert_eq!(state.handle_witness(&bad), GOSSIP_REJECTED);
        // Malformed: proof starts after the claimed count.
        let bad2 = signed_witness_proof(
            peer_a_ks,
            *peer_a_id,
            7,
            roots[7],
            8,
            roots[7],
            vec![],
        );
        assert_eq!(state.handle_witness(&bad2), GOSSIP_REJECTED);
        assert_eq!(
            store.witness_last_seen(peer_a_id).unwrap(),
            Some((5, roots[5]))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn witness_bad_proof_and_first_root_mismatch_quarantine() {
        let (state, _suspect, peers, dir) =
            attestation_fleet_setup("il2_gossip_witness_bad_proof");
        let store = Arc::clone(&state.store);
        let (hashes, roots) = proof_tree(10);
        // Peer A: baseline at 5, valid step to 7, then a
        // TAMPERED proof to 9 (valid signature, proof that
        // does not verify) → quarantine.
        let (peer_a_ks, peer_a_id) = &peers[0];
        let w1 = signed_witness(peer_a_ks, *peer_a_id, 5, roots[5]);
        assert_eq!(state.handle_witness(&w1), GOSSIP_ACCEPTED);
        let proof57 = crate::merkle::consistency_proof(&hashes, 5, 7).unwrap();
        let w2 = signed_witness_proof(peer_a_ks, *peer_a_id, 7, roots[7], 5, roots[5], proof57);
        assert_eq!(state.handle_witness(&w2), GOSSIP_ACCEPTED);
        let mut proof59 = crate::merkle::consistency_proof(&hashes, 5, 9).unwrap();
        proof59[0][0] ^= 0xFF;
        let w3 = signed_witness_proof(peer_a_ks, *peer_a_id, 9, roots[9], 5, roots[5], proof59);
        assert_eq!(state.handle_witness(&w3), GOSSIP_QUARANTINE);
        assert_eq!(store.leaf_count().unwrap(), 2);
        let leaf = store.leaf(1).unwrap();
        assert_eq!(leaf["breach"], "WITNESS_FORK");
        assert_eq!(leaf["source_leaf_count"], 9);
        assert_eq!(leaf["witnessed_leaf_count"], 5);
        assert_eq!(leaf["witnessed_root"], merkle::hex32(&roots[5]));
        let (_qseq, manifest) = store.quarantine_for(peer_a_id, 9).unwrap().unwrap();
        assert_eq!(manifest["kind"], "witness_fork");
        assert_eq!(manifest["witnessed_leaf_count"], 5);
        assert!(store.gossip_is_denied(peer_a_id).unwrap());
        // Peer B: baseline at 5, then a proof whose
        // starting root is from a DIFFERENT tree (the
        // proof verifies against that tree, not against
        // the head we hold) → quarantine.
        let (peer_b_ks, peer_b_id) = &peers[1];
        let (hashes2, roots2) = {
            let h: Vec<[u8; 32]> = (0..10).map(|i| [0x80 + i as u8; 32]).collect();
            let r: Vec<[u8; 32]> = (0..=10)
                .map(|k| crate::merkle::merkle_root(&h[..k]))
                .collect();
            (h, r)
        };
        let b1 = signed_witness(peer_b_ks, *peer_b_id, 5, roots[5]);
        assert_eq!(state.handle_witness(&b1), GOSSIP_ACCEPTED);
        let proof27 = crate::merkle::consistency_proof(&hashes2, 5, 7).unwrap();
        let b2 = signed_witness_proof(
            peer_b_ks, *peer_b_id, 7, roots2[7], 5, roots2[5], proof27,
        );
        assert_eq!(state.handle_witness(&b2), GOSSIP_QUARANTINE);
        let (_qseq, manifest) = store.quarantine_for(peer_b_id, 7).unwrap().unwrap();
        assert_eq!(manifest["kind"], "witness_fork");
        assert_eq!(manifest["witnessed_leaf_count"], 5);
        assert_eq!(manifest["witnessed_root"], merkle::hex32(&roots[5]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn witness_gap_rejected_then_next_frame_recovers() {
        let (state, _suspect, peers, dir) =
            attestation_fleet_setup("il2_gossip_witness_gap");
        let store = Arc::clone(&state.store);
        let (peer_a_ks, peer_a_id) = &peers[0];
        let (hashes, roots) = proof_tree(10);
        // Baseline at 5.
        let w1 = signed_witness(peer_a_ks, *peer_a_id, 5, roots[5]);
        assert_eq!(state.handle_witness(&w1), GOSSIP_ACCEPTED);
        // A frame to 8 whose proof starts at 7 — a count
        // we never witnessed (gap): rejected, head stays
        // at 5, no quarantine (absence of proof is not
        // proof of a fork).
        let proof78 = crate::merkle::consistency_proof(&hashes, 7, 8).unwrap();
        let gap = signed_witness_proof(peer_a_ks, *peer_a_id, 8, roots[8], 7, roots[7], proof78.clone());
        assert_eq!(state.handle_witness(&gap), GOSSIP_REJECTED);
        assert_eq!(
            store.witness_last_seen(peer_a_id).unwrap(),
            Some((5, roots[5]))
        );
        assert_eq!(store.leaf_count().unwrap(), 1);
        // The next frame (7, proof from 5) verifies and
        // advances the head — the sender only moves its
        // proof base on ACCEPTED, so the gap self-heals.
        let proof57 = crate::merkle::consistency_proof(&hashes, 5, 7).unwrap();
        let w2 = signed_witness_proof(peer_a_ks, *peer_a_id, 7, roots[7], 5, roots[5], proof57);
        assert_eq!(state.handle_witness(&w2), GOSSIP_ACCEPTED);
        // And now the 8-frame verifies against the head
        // at 7 we hold.
        let gap2 = signed_witness_proof(peer_a_ks, *peer_a_id, 8, roots[8], 7, roots[7], proof78);
        assert_eq!(state.handle_witness(&gap2), GOSSIP_ACCEPTED);
        assert_eq!(
            store.witness_last_seen(peer_a_id).unwrap(),
            Some((8, roots[8]))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn witness_stream_reaches_receiver_and_fork_quarantines() {
        use crate::store::AuditStore;
        // Receiver R: local node "receiver-01" (key 0x66).
        // It knows the sender A ("sidecar-01", 0x33).
        let dir_r = std::env::temp_dir().join("il2_gossip_witness_rx");
        let _ = std::fs::remove_dir_all(&dir_r);
        let _ = std::fs::create_dir_all(&dir_r);
        let store_r = Arc::new(
            AuditStore::open(dir_r.join("gossip.db").to_str().unwrap()).unwrap(),
        );
        store_r
            .append(serde_json::json!({
                "event": "DECISION", "decision": "ALLOW", "distance": 0.3,
                "seq": 0, "model": "mock-model-001"
            }))
            .unwrap();
        let sender_id = node_id_from_str("sidecar-01");
        let mut node_keys_r = HashMap::new();
        node_keys_r.insert(sender_id, test_key(0x33).public_key());
        let state_r = Arc::new(GossipState {
            store: Arc::clone(&store_r),
            node_id: "receiver-01".to_string(),
            policy_fingerprint: "test-policy".to_string(),
            node_keys: node_keys_r,
            authority_keys: (0xA1..=0xA5)
                .map(test_key)
                .map(|k| k.public_key())
                .collect(),
            peer_addrs: HashMap::new(),
            quorum: QUORUM_THRESHOLD,
            keystore: Some(Arc::new(test_key(0x66))),
            witness_sent: Arc::new(Mutex::new(HashMap::new())),
                quarantined: Mutex::new(false),
            quarantine_manifest: Mutex::new(None),
            quarantines: Mutex::new(vec![]),
            membership_cache: Mutex::new(None),
            witness_backends: Vec::new(),
            witness_required: 0,
            rate_limiter: None,
            pack_officers: Vec::new(),
            pack_threshold: 0,
            leaf_policy_fingerprint: Mutex::new("test-policy".to_string()),
        });
        let listener_r = StdListener::bind("127.0.0.1:0").unwrap();
        let port_r = listener_r.local_addr().unwrap().port();
        let state_r2 = Arc::clone(&state_r);
        std::thread::spawn(move || {
            // Three witness frames (arriving in any order
            // -- each is sent by its own thread), then the
            // forged fork. take(10): a slow witness may
            // still be in flight when the fork is sent.
            for stream in listener_r.incoming().take(10) {
                let mut stream = match stream {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                let (outcome, _) = handle_connection(&state_r2, &mut stream);
                let _ = stream.write_all(&[outcome]);
                let _ = stream.flush();
            }
        });
        // Sender A: attestation_fleet_setup state
        // ("sidecar-01", keystore 0x33) with peer_addrs
        // pointing at the receiver. Give it a real
        // 3-leaf chain so its proofs verify: the
        // setup appended 1 leaf; append 2 more and
        // witness the prefix roots in order.
        let (mut state_a, _suspect, _peers, dir_a) =
            attestation_fleet_setup("il2_gossip_witness_tx");
        for i in 1..3 {
            state_a
                .store
                .append(serde_json::json!({
                    "event": "DECISION", "decision": "ALLOW", "distance": 0.3,
                    "seq": i, "model": "mock-model-001"
                }))
                .unwrap();
        }
        let root1 = state_a.store.root_at(1).unwrap();
        let root2 = state_a.store.root_at(2).unwrap();
        let root3 = state_a.store.root_at(3).unwrap();
        let mut addrs = HashMap::new();
        addrs.insert(
            node_id_from_str("receiver-01"),
            format!("127.0.0.1:{}", port_r).parse().unwrap(),
        );
        Arc::get_mut(&mut state_a).unwrap().peer_addrs = addrs;
        // Three witnesses, sent in order and each awaited:
        // frame 2's proof starts from the head frame 1
        // established, so out-of-order delivery would
        // reject it — the sender only advances its proof
        // base on ACCEPTED, and the test waits for each
        // acceptance before sending the next.
        let receiver_id = node_id_from_str("receiver-01");
        for (count, root) in [(1, root1), (2, root2), (3, root3)] {
            state_a.witness(count, root);
            // Wait for the SENDER's proof base to advance --
            // the outcome byte coming back -- before sending
            // the next frame. Polling only the receiver's
            // record is not enough: the receiver records the
            // head before the outcome byte reaches the sender,
            // and a frame built before the base advances
            // carries no proof and is correctly rejected
            // (fail-closed). That race flaked under load.
            let mut last = None;
            for _ in 0..100 {
                last = state_a
                    .witness_sent
                    .lock()
                    .unwrap()
                    .get(&receiver_id)
                    .copied();
                if last == Some((count as u64, root)) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            assert_eq!(last, Some((count as u64, root)));
            assert_eq!(
                store_r.witness_last_seen(&sender_id).unwrap(),
                Some((count as u64, root))
            );
        }
        // The sender's proof base advanced to the last
        // accepted head, in memory and in the store.
        assert_eq!(
            state_a
                .witness_sent
                .lock()
                .unwrap()
                .get(&receiver_id)
                .copied(),
            Some((3, root3))
        );
        assert_eq!(
            state_a.store.witness_sent_last(&receiver_id).unwrap(),
            Some((3, root3))
        );
        // A forged fork: same count 3, different root,
        // signed by the sender's own key (the sender
        // rewrote history and re-committed).
        let fork = signed_witness(&test_key(0x33), sender_id, 3, [0x44; 32]);
        let wire = fork.to_wire().unwrap();
        let mut s = TcpStream::connect(format!("127.0.0.1:{}", port_r)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(&((wire.len() + 1) as u32).to_le_bytes())
            .unwrap();
        s.write_all(&[FRAME_WITNESS]).unwrap();
        s.write_all(&wire).unwrap();
        s.flush().unwrap();
        let mut out = [0u8; 1];
        s.read_exact(&mut out).unwrap();
        assert_eq!(out[0], GOSSIP_QUARANTINE);
        assert_eq!(store_r.leaf_count().unwrap(), 2);
        assert_eq!(
            store_r.leaf(1).unwrap()["breach"],
            "WITNESS_FORK"
        );
        assert!(store_r.gossip_is_denied(&sender_id).unwrap());
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_r);
    }

    #[test]
    fn witness_sender_advances_only_on_accepted() {
        use crate::store::AuditStore;
        // Receiver R live; peer D dead (nothing listens).
        let dir_r = std::env::temp_dir().join("il2_gossip_witness_adv_rx");
        let _ = std::fs::remove_dir_all(&dir_r);
        let _ = std::fs::create_dir_all(&dir_r);
        let store_r = Arc::new(
            AuditStore::open(dir_r.join("gossip.db").to_str().unwrap()).unwrap(),
        );
        store_r
            .append(serde_json::json!({
                "event": "DECISION", "decision": "ALLOW", "distance": 0.3,
                "seq": 0, "model": "mock-model-001"
            }))
            .unwrap();
        let sender_id = node_id_from_str("sidecar-01");
        let mut node_keys_r = HashMap::new();
        node_keys_r.insert(sender_id, test_key(0x33).public_key());
        let state_r = Arc::new(GossipState {
            store: Arc::clone(&store_r),
            node_id: "receiver-01".to_string(),
            policy_fingerprint: "test-policy".to_string(),
            node_keys: node_keys_r,
            authority_keys: (0xA1..=0xA5)
                .map(test_key)
                .map(|k| k.public_key())
                .collect(),
            peer_addrs: HashMap::new(),
            quorum: QUORUM_THRESHOLD,
            keystore: Some(Arc::new(test_key(0x66))),
            witness_sent: Arc::new(Mutex::new(HashMap::new())),
            quarantined: Mutex::new(false),
            quarantine_manifest: Mutex::new(None),
            quarantines: Mutex::new(vec![]),
            membership_cache: Mutex::new(None),
            witness_backends: Vec::new(),
            witness_required: 0,
            rate_limiter: None,
            pack_officers: Vec::new(),
            pack_threshold: 0,
            leaf_policy_fingerprint: Mutex::new("test-policy".to_string()),
        });
        let listener_r = StdListener::bind("127.0.0.1:0").unwrap();
        let port_r = listener_r.local_addr().unwrap().port();
        let state_r2 = Arc::clone(&state_r);
        std::thread::spawn(move || {
            for stream in listener_r.incoming().take(10) {
                let mut stream = match stream {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                let (outcome, _) = handle_connection(&state_r2, &mut stream);
                let _ = stream.write_all(&[outcome]);
                let _ = stream.flush();
            }
        });
        // A dead port: bind, take the port, drop it.
        let dead_port = StdListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let (mut state_a, _suspect, _peers, dir_a) =
            attestation_fleet_setup("il2_gossip_witness_adv_tx");
        let receiver_id = node_id_from_str("receiver-01");
        let dead_id = node_id_from_str("peer-dead");
        let mut addrs = HashMap::new();
        addrs.insert(
            receiver_id,
            format!("127.0.0.1:{}", port_r).parse().unwrap(),
        );
        addrs.insert(
            dead_id,
            format!("127.0.0.1:{}", dead_port).parse().unwrap(),
        );
        Arc::get_mut(&mut state_a).unwrap().peer_addrs = addrs;
        // Leaf 1: R accepts (baseline), D is unreachable.
        let root1 = state_a.store.root_at(1).unwrap();
        state_a.witness(1, root1);
        let mut last = None;
        for _ in 0..100 {
            last = store_r.witness_last_seen(&sender_id).unwrap();
            if last == Some((1, root1)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(last, Some((1, root1)));
        // Give the sender thread time to read the outcome
        // byte and advance the base.
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(
            state_a.store.witness_sent_last(&receiver_id).unwrap(),
            Some((1, root1))
        );
        assert!(state_a.store.witness_sent_last(&dead_id).unwrap().is_none());
        // Leaf 2: R's frame carries a proof from 1 and is
        // accepted; D still gets nothing (its base stays
        // empty, so its next frame would be no-proof).
        state_a
            .store
            .append(serde_json::json!({
                "event": "DECISION", "decision": "ALLOW", "distance": 0.3,
                "seq": 1, "model": "mock-model-001"
            }))
            .unwrap();
        let root2 = state_a.store.root_at(2).unwrap();
        state_a.witness(2, root2);
        let mut last = None;
        for _ in 0..100 {
            last = store_r.witness_last_seen(&sender_id).unwrap();
            if last == Some((2, root2)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(last, Some((2, root2)));
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(
            state_a.store.witness_sent_last(&receiver_id).unwrap(),
            Some((2, root2))
        );
        assert!(state_a.store.witness_sent_last(&dead_id).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_r);
    }

    // -- anti-entropy (spec fleet_anti_entropy_spec.md) -----------

    /// A state with `n` DECISION leaves and a signed checkpoint
    /// covering all of them, plus `extra` further leaves and a
    /// second checkpoint when `extra > 0`. Returns (store,
    /// state, keystore pubkey). The state's node_keys holds
    /// every id in `known` (the peers it will serve or sync
    /// from).
    fn sync_state_with_leaves(
        dir_name: &str,
        node_str: &str,
        key_seed: u8,
        n: usize,
        extra: usize,
        known: &[(String, [u8; 32])],
    ) -> (Arc<AuditStore>, Arc<GossipState>, [u8; 32]) {
        sync_state_with_leaves_tagged(dir_name, node_str, key_seed, n, extra, known, "")
    }

    /// As above, with a `tag` salted into every leaf's hashes,
    /// so two states with the same node id can hold genuinely
    /// different histories (the fork test's forged peer).
    fn sync_state_with_leaves_tagged(
        dir_name: &str,
        node_str: &str,
        key_seed: u8,
        n: usize,
        extra: usize,
        known: &[(String, [u8; 32])],
        tag: &str,
    ) -> (Arc<AuditStore>, Arc<GossipState>, [u8; 32]) {
        let dir = std::env::temp_dir().join(dir_name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(
            AuditStore::open(dir.join("gossip.db").to_str().unwrap()).unwrap(),
        );
        let ks = test_key(key_seed);
        let pubkey = ks.public_key();
        for i in 0..(n + extra) {
            store
                .append(json!({
                    "event": "DECISION", "decision": "ALLOW", "distance": 0.3,
                    "node_id": node_str,
                    "policy_fingerprint": "test-policy",
                    "input_hash": format!("{:064x}", i + tag.len() * 7919),
                    "output_hash": format!("{:064x}", i + 1000 + tag.len() * 104729),
                    "session_id": "s1", "grace": 0,
                }))
                .unwrap();
            if i + 1 == n || i + 1 == n + extra {
                let (count, root) = store.snapshot().unwrap();
                let head = crate::checkpoint::checkpoint_head(
                    node_str,
                    0,
                    count,
                    &root,
                    None,
                );
                let signed = crate::checkpoint::sign_head(head, &ks).unwrap();
                store.record_checkpoint(&signed).unwrap();
            }
        }
        let mut node_keys = HashMap::new();
        for (name, key) in known {
            node_keys.insert(node_id_from_str(name), *key);
        }
        let state = Arc::new(GossipState {
            store: Arc::clone(&store),
            node_id: node_str.to_string(),
            policy_fingerprint: "test-policy".to_string(),
            node_keys,
            authority_keys: vec![],
            quorum: QUORUM_THRESHOLD,
            peer_addrs: HashMap::new(),
            keystore: Some(Arc::new(ks)),
            witness_sent: Arc::new(Mutex::new(HashMap::new())),
            quarantined: Mutex::new(false),
            quarantine_manifest: Mutex::new(None),
            quarantines: Mutex::new(vec![]),
            membership_cache: Mutex::new(None),
            witness_backends: Vec::new(),
            witness_required: 0,
            rate_limiter: None,
            pack_officers: Vec::new(),
            pack_threshold: 0,
            leaf_policy_fingerprint: Mutex::new("test-policy".to_string()),
        });
        (store, state, pubkey)
    }

    /// Serve `n` connections on a fresh listener, with the
    /// full serve_gossip write discipline (outcome byte, then
    /// the sync response frame when one is returned).
    fn serve_frames(state: Arc<GossipState>, n: usize) -> u16 {
        let listener = StdListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(n) {
                let mut stream = match stream {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                let (outcome, response) = handle_connection(&state, &mut stream);
                let _ = stream.write_all(&[outcome]);
                if let Some(payload) = response {
                    let _ = stream.write_all(&(payload.len() as u32).to_le_bytes());
                    let _ = stream.write_all(&payload);
                }
                let _ = stream.flush();
            }
        });
        port
    }

    #[test]
    fn sync_round_trip_over_tcp() {
        let dir_a = std::env::temp_dir().join("il2_sync_a");
        let dir_b = std::env::temp_dir().join("il2_sync_b");
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
        let (store_b, state_b, pub_b) = sync_state_with_leaves(
            "il2_sync_b",
            "peer-b",
            0xB0,
            6,
            6,
            &[("peer-a".to_string(), test_key(0xA0).public_key())],
        );
        let (store_a, state_a, _pub_a) = sync_state_with_leaves(
            "il2_sync_a",
            "peer-a",
            0xA0,
            0,
            0,
            &[("peer-b".to_string(), pub_b)],
        );
        let port = serve_frames(Arc::clone(&state_b), 2);
        let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();
        let peer_id = node_id_from_str("peer-b");
        let s1 = state_a.sync_with_peer(addr, &peer_id);
        assert!(s1.failures.is_empty(), "{:?}", s1.failures);
        assert_eq!(s1.fetched_leaves, 12);
        assert_eq!(s1.checkpoints_applied, 2);
        assert!(!s1.more && !s1.fork);
        assert_eq!(store_a.replica_leaf_hashes(&peer_id).unwrap().len(), 12);
        assert_eq!(
            store_a.replica_root(&peer_id).unwrap(),
            store_b.root().unwrap()
        );
        // One SYNC leaf names the range.
        assert_eq!(store_a.leaf_count().unwrap(), 1);
        let sync_leaf = store_a.leaf(0).unwrap();
        assert_eq!(sync_leaf["event"], "SYNC");
        assert_eq!(sync_leaf["peer_id"], "peer-b");
        assert_eq!(sync_leaf["from_leaf"], 0);
        assert_eq!(sync_leaf["to_leaf"], 12);
        assert_eq!(sync_leaf["checkpoint_seqs"], json!([1, 2]));
        // Second sync: idempotent, nothing fetched.
        let s2 = state_a.sync_with_peer(addr, &peer_id);
        assert!(s2.failures.is_empty(), "{:?}", s2.failures);
        assert_eq!(s2.fetched_leaves, 0);
        assert_eq!(s2.checkpoints_applied, 0);
        assert_eq!(store_a.leaf_count().unwrap(), 1);
        let status = store_a.sync_status(&peer_id).unwrap().unwrap();
        assert_eq!(status.leaves_replicated, 12);
        assert_eq!(status.checkpoints_held, 2);
        assert!(status.fork_head_json.is_none());
        assert!(status.last_failure.is_none());
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn sync_fork_refused_over_tcp() {
        let (_store_b, state_b, pub_b) = sync_state_with_leaves(
            "il2_sync_b2",
            "peer-b",
            0xB0,
            6,
            6,
            &[("peer-a".to_string(), test_key(0xA0).public_key())],
        );
        let (store_a, state_a, pub_a) = sync_state_with_leaves(
            "il2_sync_a2",
            "peer-a",
            0xA0,
            0,
            0,
            &[("peer-b".to_string(), pub_b)],
        );
        let port = serve_frames(Arc::clone(&state_b), 1);
        let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();
        let peer_id = node_id_from_str("peer-b");
        let s1 = state_a.sync_with_peer(addr, &peer_id);
        assert!(s1.failures.is_empty(), "{:?}", s1.failures);
        assert_eq!(s1.fetched_leaves, 12);
        // A forged responder with the same node id but different
        // leaves: same leaf count at checkpoint 1, another root.
        let (_store_f, state_f, _pub_f) = sync_state_with_leaves_tagged(
            "il2_sync_f2",
            "peer-b",
            0xF0,
            6,
            6,
            &[("peer-a".to_string(), pub_a)],
            "forged",
        );
        let port_f = serve_frames(Arc::clone(&state_f), 1);
        let addr_f: SocketAddr = format!("127.0.0.1:{}", port_f).parse().unwrap();
        let s2 = state_a.sync_with_peer(addr_f, &peer_id);
        assert!(s2.fork, "{:?}", s2);
        assert_eq!(s2.fetched_leaves, 0);
        assert_eq!(store_a.replica_leaf_hashes(&peer_id).unwrap().len(), 12);
        let status = store_a.sync_status(&peer_id).unwrap().unwrap();
        assert!(status.fork_head_json.is_some());
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join("il2_sync_a2"));
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join("il2_sync_b2"));
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join("il2_sync_f2"));
    }

    #[test]
    fn sync_verify_rejects_tampered_leaf() {
        let (store_b, state_b, pub_b) = sync_state_with_leaves(
            "il2_sync_b3",
            "peer-b",
            0xB0,
            6,
            0,
            &[("peer-a".to_string(), test_key(0xA0).public_key())],
        );
        let (store_a, state_a, _pub_a) = sync_state_with_leaves(
            "il2_sync_a3",
            "peer-a",
            0xA0,
            0,
            0,
            &[("peer-b".to_string(), pub_b)],
        );
        let digest = SyncDigest {
            requester_id: node_id_from_str("peer-a"),
            known: vec![],
            known_packs: vec![],
        };
        let (outcome, response) = state_b.handle_sync(&digest);
        assert_eq!(outcome, GOSSIP_ACCEPTED);
        let mut response = response.unwrap();
        // Tamper one leaf's decision: its inclusion proof no
        // longer binds it to the checkpoint root.
        let mut leaf: Value =
            serde_json::from_str(&response.leaves[3].leaf_json).unwrap();
        leaf["decision"] = json!("DENY");
        response.leaves[3].leaf_json = serde_json::to_string(&leaf).unwrap();
        let peer_id = node_id_from_str("peer-b");
        let mut summary = SyncSummary {
            peer_id: merkle::hex32(&peer_id),
            fetched_leaves: 0,
            checkpoints_applied: 0,
            more: false,
            fork: false,
            failures: vec![],
            packs_staged: 0,
        };
        let verified =
            state_a.verify_sync_response(&peer_id, &pub_b, &response, &mut summary);
        assert!(verified.is_none());
        assert!(
            summary.failures.iter().any(|f| f.contains("inclusion proof fails")),
            "{:?}",
            summary.failures
        );
        assert_eq!(store_a.replica_leaf_hashes(&peer_id).unwrap().len(), 0);
        let _ = store_b;
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join("il2_sync_a3"));
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join("il2_sync_b3"));
    }


    // --- Roadmap 9 D1/D2 pack gossip tests ---

    /// Five pack officers (seeds 0xA1..0xA5), as (id,
    /// pubkey) pairs for GossipState.pack_officers.
    fn pack_test_officers() -> Vec<(String, Vec<u8>)> {
        (0..5)
            .map(|i| {
                let seed = [0xA1 + i as u8; 32];
                (
                    format!("OP{}", i + 1),
                    test_key(seed[0]).public_key().to_vec(),
                )
            })
            .collect()
    }

    /// A signed pack JSON string, mirroring http.rs's
    /// pack_test_pack (same rules, same note, so the
    /// fingerprint agrees across modules): scope kind
    /// carries the one-profile gate and pack id
    /// "il2-scope-gate"; jurisdiction carries no gate.
    fn pack_test_json(signers: &[usize], kind: &str, effective_from: &str) -> String {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        use ed25519_dalek::Signer;
        let seeds: Vec<[u8; 32]> = vec![[0xA1; 32], [0xA2; 32], [0xA3; 32], [0xA4; 32], [0xA5; 32]];
        let pubs: Vec<String> = seeds
            .iter()
            .map(|s| {
                B64.encode(
                    ed25519_dalek::SigningKey::from_bytes(s)
                        .verifying_key()
                        .to_bytes(),
                )
            })
            .collect();
        let pack_id = if kind == "scope" {
            "il2-scope-gate"
        } else {
            "il2-jurisdiction-test"
        };
        let mut pack = serde_json::json!({
            "pack_id": pack_id,
            "kind": kind,
            "version": "1.0.0",
            "jurisdiction": "deployment",
            "regulation": "IL² scope gate — deployment client profiles",
            "effective_from": effective_from,
            "supersedes": null,
            "note": "roadmap 9 test pack",
            "operator_pubkeys_b64": pubs,
            "signatures": [],
        });
        if kind == "scope" {
            pack["scope_gate"] = serde_json::json!({
                "version": 1, "default_action": "DENY",
                "profiles": [{
                    "profile_id": "x", "client_fp": ["sha256:abc"],
                    "scope_class": "NON_CRITICAL",
                    "allowed_endpoints": ["/v1/chat/completions"],
                    "allowed_models": ["m1"], "require_declared_use": true,
                    "allowed_uses": ["u1"], "forbidden_uses": ["u2"],
                    "on_model_mismatch": "DENY", "oversight_role": "process_sme",
                }],
            });
        }
        let mut body = pack.as_object().unwrap().clone();
        body.remove("signatures");
        let canon = crate::merkle::canonical_bytes(&crate::merkle::cval_from_json(
            &Value::Object(body),
        ));
        let mut sigs = Vec::new();
        for &i in signers {
            let sk = ed25519_dalek::SigningKey::from_bytes(&seeds[i]);
            let sig = sk.sign(&canon);
            sigs.push(serde_json::json!({
                "operator_pubkey_b64": pubs[i],
                "signature_b64": B64.encode(sig.to_bytes()),
                "algorithm_id": crate::crypto::ALG_ED25519,
            }));
        }
        pack["signatures"] = Value::Array(sigs);
        serde_json::to_string(&pack).unwrap()
    }

    /// A GossipState with pack officers configured, on a
    /// fresh store in a temp dir. `known` maps peer node
    /// strings to their membership pubkeys.
    fn pack_test_state(
        dir_name: &str,
        node_str: &str,
        key_seed: u8,
        known: &[(String, [u8; 32])],
    ) -> (Arc<AuditStore>, Arc<GossipState>) {
        let dir = std::env::temp_dir().join(dir_name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(
            AuditStore::open(dir.join("gossip.db").to_str().unwrap()).unwrap(),
        );
        let ks = test_key(key_seed);
        let mut node_keys = HashMap::new();
        for (name, key) in known {
            node_keys.insert(node_id_from_str(name), *key);
        }
        let state = Arc::new(GossipState {
            store: Arc::clone(&store),
            node_id: node_str.to_string(),
            policy_fingerprint: "test-policy".to_string(),
            node_keys,
            authority_keys: vec![],
            quorum: QUORUM_THRESHOLD,
            peer_addrs: HashMap::new(),
            keystore: Some(Arc::new(ks)),
            witness_sent: Arc::new(Mutex::new(HashMap::new())),
            quarantined: Mutex::new(false),
            quarantine_manifest: Mutex::new(None),
            quarantines: Mutex::new(vec![]),
            membership_cache: Mutex::new(None),
            witness_backends: Vec::new(),
            witness_required: 0,
            rate_limiter: None,
            pack_officers: pack_test_officers(),
            pack_threshold: 3,
            leaf_policy_fingerprint: Mutex::new("test-policy".to_string()),
        });
        (store, state)
    }

    #[test]
    fn pack_envelope_round_trip_tamper_and_freshness() {
        let ks = test_key(0x44);
        let pack_json = pack_test_json(&[0, 1, 2], "scope", "2026-11-09");
        let now = now_ns();
        let mut msg = PackEnvelopeMsg::new(node_id_from_str("peer-a"), pack_json.clone(), now);
        msg.sign(&ks).unwrap();
        assert_eq!(msg.expires_at_ns, now + ATTESTATION_EXPIRY_NS);
        // Wire round-trip, then the signature verifies.
        let wire = msg.to_wire().unwrap();
        let back = PackEnvelopeMsg::from_wire(&wire).unwrap();
        assert_eq!(back, msg);
        assert!(back.verify_signature(&ks.public_key()));
        assert!(back.check_freshness(now).is_ok());
        // Tampering with the pack breaks the signature.
        let mut tampered = back.clone();
        tampered.pack_json = pack_test_json(&[0, 1, 2], "scope", "2026-11-10");
        assert!(!tampered.verify_signature(&ks.public_key()));
        // A different key does not verify.
        assert!(!back.verify_signature(&test_key(0x45).public_key()));
        // Expired, and issued too far in the future, fail
        // freshness (the 24h window + 300s skew).
        let mut old = PackEnvelopeMsg::new(
            node_id_from_str("peer-a"),
            pack_json.clone(),
            now - ATTESTATION_EXPIRY_NS - 1,
        );
        old.sign(&ks).unwrap();
        assert!(old.check_freshness(now).is_err());
        let mut future = PackEnvelopeMsg::new(
            node_id_from_str("peer-a"),
            pack_json,
            now + ATTESTATION_FUTURE_SKEW_NS + 1,
        );
        future.sign(&ks).unwrap();
        assert!(future.check_freshness(now).is_err());
    }

    #[test]
    fn pack_envelope_received_and_staged_idempotently() {
        let sender_ks = test_key(0x44);
        let (_store, state) = pack_test_state(
            "il2_pack_recv",
            "sidecar-01",
            0x33,
            &[("peer-a".to_string(), sender_ks.public_key())],
        );
        let pack_json = pack_test_json(&[0, 1, 2], "scope", "2026-11-09");
        let mut msg = PackEnvelopeMsg::new(node_id_from_str("peer-a"), pack_json, now_ns());
        msg.sign(&sender_ks).unwrap();
        assert_eq!(state.handle_pack_envelope(&msg), GOSSIP_ACCEPTED);
        // The pack is staged and the PACK_STAGED leaf carries
        // the folded fp in force (leaf_policy_fingerprint).
        let fp = state.store.pack_fingerprints().unwrap();
        assert_eq!(fp.len(), 1);
        let n = state.store.leaf_count().unwrap();
        assert_eq!(n, 1);
        let leaf = state.store.leaf(0).unwrap();
        assert_eq!(leaf["event"], "PACK_STAGED");
        assert_eq!(leaf["output_hash"], fp[0]);
        assert_eq!(leaf["policy_fingerprint"], "test-policy");
        assert_eq!(leaf["staged_by"], "sidecar-01");
        // A re-delivery inside the window is an accepted
        // no-op: no second row, no second leaf.
        assert_eq!(state.handle_pack_envelope(&msg), GOSSIP_ACCEPTED);
        assert_eq!(state.store.pack_fingerprints().unwrap().len(), 1);
        assert_eq!(state.store.leaf_count().unwrap(), 1);
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join("il2_pack_recv"));
    }

    #[test]
    fn pack_envelope_rejects_foreign_set_bad_signature_and_unknown_sender() {
        let sender_ks = test_key(0x44);
        let (_store, state) = pack_test_state(
            "il2_pack_rej",
            "sidecar-01",
            0x33,
            &[("peer-a".to_string(), sender_ks.public_key())],
        );
        // A pack whose operator set differs from the
        // registered officers is refused (never staged).
        let foreign = {
            use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
            use ed25519_dalek::Signer;
            let seeds: Vec<[u8; 32]> = vec![[0xB1; 32], [0xB2; 32], [0xB3; 32]];
            let pubs: Vec<String> = seeds
                .iter()
                .map(|s| {
                    B64.encode(
                        ed25519_dalek::SigningKey::from_bytes(s)
                            .verifying_key()
                            .to_bytes(),
                    )
                })
                .collect();
            let mut pack = serde_json::json!({
                "pack_id": "il2-scope-gate", "kind": "scope", "version": "1.0.0",
                "jurisdiction": "deployment",
                "regulation": "IL² scope gate — deployment client profiles",
                "effective_from": "2026-11-09", "supersedes": null,
                "note": "foreign-operator test pack",
                "operator_pubkeys_b64": pubs, "signatures": [],
                "scope_gate": serde_json::json!({
                    "version": 1, "default_action": "DENY", "profiles": [],
                }),
            });
            let mut body = pack.as_object().unwrap().clone();
            body.remove("signatures");
            let canon = crate::merkle::canonical_bytes(&crate::merkle::cval_from_json(
                &Value::Object(body),
            ));
            let mut sigs = Vec::new();
            for (i, seed) in seeds.iter().enumerate() {
                let sk = ed25519_dalek::SigningKey::from_bytes(seed);
                let sig = sk.sign(&canon);
                sigs.push(serde_json::json!({
                    "operator_pubkey_b64": pubs[i],
                    "signature_b64": B64.encode(sig.to_bytes()),
                    "algorithm_id": crate::crypto::ALG_ED25519,
                }));
            }
            pack["signatures"] = Value::Array(sigs);
            serde_json::to_string(&pack).unwrap()
        };
        let mut msg = PackEnvelopeMsg::new(node_id_from_str("peer-a"), foreign, now_ns());
        msg.sign(&sender_ks).unwrap();
        assert_eq!(state.handle_pack_envelope(&msg), GOSSIP_REJECTED);
        assert_eq!(state.store.pack_fingerprints().unwrap().len(), 0);
        assert_eq!(state.store.leaf_count().unwrap(), 0);
        // A frame signed by a different key than the
        // sender's membership key is refused.
        let good = pack_test_json(&[0, 1, 2], "scope", "2026-11-09");
        let mut bad_sig = PackEnvelopeMsg::new(node_id_from_str("peer-a"), good, now_ns());
        bad_sig.sign(&test_key(0x45)).unwrap();
        assert_eq!(state.handle_pack_envelope(&bad_sig), GOSSIP_REJECTED);
        assert_eq!(state.store.pack_fingerprints().unwrap().len(), 0);
        // An unknown sender is refused before any crypto.
        let mut ghost = PackEnvelopeMsg::new(
            node_id_from_str("peer-ghost"),
            pack_test_json(&[0, 1, 2], "scope", "2026-11-09"),
            now_ns(),
        );
        ghost.sign(&test_key(0x46)).unwrap();
        assert_eq!(state.handle_pack_envelope(&ghost), GOSSIP_REJECTED);
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join("il2_pack_rej"));
    }

    #[test]
    fn sync_offers_missing_packs_and_requester_stages_them() {
        let sender_ks = test_key(0x44);
        let (_store_a, state_a) = pack_test_state(
            "il2_pack_sync_a",
            "peer-a",
            0x44,
            &[("peer-b".to_string(), test_key(0x45).public_key())],
        );
        let (_store_b, state_b) = pack_test_state(
            "il2_pack_sync_b",
            "peer-b",
            0x45,
            &[("peer-a".to_string(), sender_ks.public_key())],
        );
        // A stages a pack (as if via its own HTTP stage).
        let pack_json = pack_test_json(&[0, 1, 2], "scope", "2026-11-09");
        assert!(state_a.stage_gossip_pack(&pack_json).unwrap());
        let fp = state_a.store.pack_fingerprints().unwrap();
        assert_eq!(fp.len(), 1);
        // B's digest holds no packs: A offers the pack.
        let digest = SyncDigest {
            requester_id: node_id_from_str("peer-b"),
            known: vec![],
            known_packs: vec![],
        };
        let (outcome, response) = state_a.handle_sync(&digest);
        assert_eq!(outcome, GOSSIP_ACCEPTED);
        let response = response.unwrap();
        assert_eq!(response.packs.len(), 1);
        assert_eq!(response.packs[0], pack_json);
        // B stages the offered pack (verifies + inserts +
        // writes its own PACK_STAGED leaf).
        assert!(state_b.stage_gossip_pack(&response.packs[0]).unwrap());
        assert_eq!(state_b.store.pack_fingerprints().unwrap(), fp);
        assert_eq!(state_b.store.leaf_count().unwrap(), 1);
        assert_eq!(
            state_b.store.leaf(0).unwrap()["event"],
            "PACK_STAGED"
        );
        // B's next digest lists the pack: A offers nothing.
        let digest2 = SyncDigest {
            requester_id: node_id_from_str("peer-b"),
            known: vec![],
            known_packs: fp,
        };
        let (outcome, response) = state_a.handle_sync(&digest2);
        assert_eq!(outcome, GOSSIP_ACCEPTED);
        assert!(response.unwrap().packs.is_empty());
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join("il2_pack_sync_a"));
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join("il2_pack_sync_b"));
    }

    #[test]
    fn sync_rejects_unknown_requester() {
        let (_store_b, state_b, _pub_b) = sync_state_with_leaves(
            "il2_sync_b4",
            "peer-b",
            0xB0,
            6,
            0,
            &[],
        );
        let digest = SyncDigest {
            requester_id: node_id_from_str("stranger"),
            known: vec![],
            known_packs: vec![],
        };
        let (outcome, response) = state_b.handle_sync(&digest);
        assert_eq!(outcome, GOSSIP_REJECTED);
        assert!(response.is_none());
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join("il2_sync_b4"));
    }

    // --- Per-peer rate limiting (spec fleet_rate_limiting_spec.md) ---

    fn tight_limits() -> crate::rate_limit::RateLimits {
        use crate::rate_limit::BucketKind;
        let mut config = std::collections::HashMap::new();
        // One token per bucket: the first frame passes, the
        // second is limited. Refill is 0.01/s, so nothing
        // refills during the test.
        for k in [
            BucketKind::Witness,
            BucketKind::Envelope,
            BucketKind::Attestation,
            BucketKind::Sync,
            BucketKind::HttpMutation,
            BucketKind::Conn,
        ] {
            config.insert(k, (0.01, 1.0));
        }
        crate::rate_limit::RateLimits { config }
    }

    #[test]
    fn rate_limited_sync_returns_outcome_3() {
        let dir_a = std::env::temp_dir().join("il2_rl_a");
        let dir_b = std::env::temp_dir().join("il2_rl_b");
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
        let (_store_b, state_b, pub_b) = sync_state_with_leaves(
            "il2_rl_b",
            "peer-b",
            0xB0,
            6,
            6,
            &[("peer-a".to_string(), test_key(0xA0).public_key())],
        );
        let (store_a, state_a, _pub_a) = sync_state_with_leaves(
            "il2_rl_a",
            "peer-a",
            0xA0,
            0,
            0,
            &[("peer-b".to_string(), pub_b)],
        );
        // Tight sync bucket on the responder: burst 1.
        let mut state_b = Arc::try_unwrap(state_b).unwrap_or_else(|_| {
            panic!("rate test: responder state shared");
        });
        state_b.rate_limiter = Some(Arc::new(crate::rate_limit::RateLimiter::new(
            tight_limits(),
        )));
        let state_b = Arc::new(state_b);
        let port = serve_frames(Arc::clone(&state_b), 2);
        let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();
        let peer_id = node_id_from_str("peer-b");
        let s1 = state_a.sync_with_peer(addr, &peer_id);
        assert!(s1.failures.is_empty(), "{:?}", s1.failures);
        assert_eq!(s1.fetched_leaves, 12);
        let s2 = state_a.sync_with_peer(addr, &peer_id);
        assert_eq!(s2.fetched_leaves, 0);
        assert!(
            s2.failures
                .iter()
                .any(|f| f.contains("outcome 3")),
            "expected outcome-3 rejection, got {:?}",
            s2.failures
        );
        // The limiter counted the refusal for peer-a's sync bucket.
        let totals = state_b
            .rate_limiter
            .as_ref()
            .unwrap()
            .kind_totals();
        assert_eq!(
            totals[&crate::rate_limit::BucketKind::Sync],
            (1, 1),
            "one allowed, one limited"
        );
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
        let _ = store_a;
    }

    #[test]
    fn rate_limited_witness_returns_outcome_3() {
        let dir = std::env::temp_dir().join("il2_rl_w");
        let _ = std::fs::remove_dir_all(&dir);
        let (_store, state, _pub) = sync_state_with_leaves(
            "il2_rl_w",
            "peer-b",
            0xB0,
            0,
            0,
            &[("peer-a".to_string(), test_key(0xA0).public_key())],
        );
        let mut state = Arc::try_unwrap(state).unwrap_or_else(|_| {
            panic!("rate test: witness state shared");
        });
        state.rate_limiter = Some(Arc::new(crate::rate_limit::RateLimiter::new(
            tight_limits(),
        )));
        let state = Arc::new(state);
        // Two identical first-sighting witness frames from
        // peer-a: the first is accepted, the second is limited
        // before any verification runs.
        let ks = test_key(0xA0);
        let w = signed_witness(&ks, node_id_from_str("peer-a"), 1, [0x77; 32]);
        let payload = w.to_wire().unwrap();
        let mut frame = ((payload.len() + 1) as u32).to_le_bytes().to_vec();
        frame.push(FRAME_WITNESS);
        frame.extend_from_slice(&payload);
        let port = serve_frames(Arc::clone(&state), 2);
        let mut outcomes = Vec::new();
        for _ in 0..2 {
            let mut stream =
                TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            stream.write_all(&frame).unwrap();
            stream.flush().unwrap();
            let mut out = [0u8; 1];
            stream.read_exact(&mut out).unwrap();
            outcomes.push(out[0]);
        }
        assert_eq!(outcomes, vec![GOSSIP_ACCEPTED, GOSSIP_RATE_LIMITED]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn accept_bucket_refuses_connections() {
        let dir = std::env::temp_dir().join("il2_rl_c");
        let _ = std::fs::remove_dir_all(&dir);
        let (_store, state, _pub) = sync_state_with_leaves(
            "il2_rl_c",
            "peer-b",
            0xB0,
            0,
            0,
            &[],
        );
        let mut state = Arc::try_unwrap(state).unwrap_or_else(|_| {
            panic!("rate test: accept state shared");
        });
        state.rate_limiter = Some(Arc::new(crate::rate_limit::RateLimiter::new(
            tight_limits(),
        )));
        let state = Arc::new(state);
        let listener = StdListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let serve_state = Arc::clone(&state);
        std::thread::spawn(move || {
            let _ = serve_gossip_on(serve_state, listener);
        });
        // Four rapid connects from 127.0.0.1: burst 1 admits
        // one, the rest are closed at accept with no byte.
        // Each admitted connection gets a zero-length frame so
        // it is answered (REJECTED) and the slot frees at once.
        let mut got_byte = 0;
        for _ in 0..4 {
            let mut stream = TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.write_all(&0u32.to_le_bytes());
            let _ = stream.flush();
            let mut out = [0u8; 1];
            if stream.read_exact(&mut out).is_ok() {
                assert_eq!(out[0], GOSSIP_REJECTED);
                got_byte += 1;
            }
        }
        assert_eq!(got_byte, 1, "burst 1 admits exactly one connect");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
