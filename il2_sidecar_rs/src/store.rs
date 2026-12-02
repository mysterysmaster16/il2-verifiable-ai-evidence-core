// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! Durable hash-only decision log: SQLite, INSERT-only, Merkle
//! spine. A faithful port of the Python reference sidecar's
//! `AuditStore` (`il2_sidecar.py`): same schema, same triggers,
//! same API. Append-only is enforced by SQLite triggers
//! (UPDATE/DELETE raise), not by convention. The Merkle root is
//! recomputed from stored leaves on every read; no cached root is
//! ever trusted.

use crate::merkle::{
    canonical_bytes, consistency_proof, cval_from_json, inclusion_proof, leaf_hash, merkle_root,
};
use rusqlite::{params, Connection};
use serde_json::Value;
use std::sync::Mutex;

/// Witnessed heads retained per source (2026-11-17): the
/// window a consistency proof's starting count must fall
/// inside for the receiver to verify it. 64 heads is far
/// more than the gap a healthy peer ever sees (the sender
/// only advances its proof base on ACCEPTED), and small
/// enough that the table stays trivial.
pub const WITNESS_WINDOW: usize = 64;

/// One row of the `sync_state` table (anti-entropy, D8):
/// mutable per-peer sync status, not evidence.
#[derive(Debug, Clone)]
pub struct SyncStatus {
    pub peer_id: [u8; 32],
    pub last_sync_unix: i64,
    pub leaves_replicated: i64,
    pub checkpoints_held: i64,
    pub fork_head_json: Option<String>,
    pub last_failure: Option<String>,
}

/// One staged pack row (roadmap 9 D1/D2). `status` is
/// "staged", "active" or "failed". `effective_from` is the
/// pack's own string ("YYYY-MM-DD" or RFC 3339), or None.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedPack {
    pub fingerprint: String,
    pub kind: String,
    pub pack_json: String,
    pub version: String,
    pub effective_from: Option<String>,
    pub supersedes: Option<String>,
    pub staged_at: i64,
    pub status: String,
}

const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS leaves (
        seq INTEGER PRIMARY KEY,
        leaf_json TEXT NOT NULL,
        leaf_hash BLOB NOT NULL
    );
    CREATE TRIGGER IF NOT EXISTS no_update_leaves
        BEFORE UPDATE ON leaves BEGIN
            SELECT RAISE(ABORT, 'il2: leaves are append-only');
        END;
    CREATE TRIGGER IF NOT EXISTS no_delete_leaves
        BEFORE DELETE ON leaves BEGIN
            SELECT RAISE(ABORT, 'il2: leaves are append-only');
        END;
    CREATE TABLE IF NOT EXISTS anchors (
        seq INTEGER PRIMARY KEY,
        token_der BLOB NOT NULL,
        gen_time_unix INTEGER NOT NULL,
        serial BLOB NOT NULL,
        imprint BLOB NOT NULL,
        tsa_name TEXT NOT NULL,
        signature_verified INTEGER NOT NULL
    );
    CREATE TRIGGER IF NOT EXISTS no_update_anchors
        BEFORE UPDATE ON anchors BEGIN
            SELECT RAISE(ABORT, 'il2: anchors are append-only');
        END;
    CREATE TRIGGER IF NOT EXISTS no_delete_anchors
        BEFORE DELETE ON anchors BEGIN
            SELECT RAISE(ABORT, 'il2: anchors are append-only');
        END;
    -- Signed epoch checkpoints (fleet heads): the signed tree
    -- head at an epoch boundary, exactly as the Python fleet's
    -- FleetNode.checkpoint() cuts it. Checkpoints are append-only
    -- evidence, like anchors, but they are NOT leaves: a
    -- checkpoint does not change the root it attests to.
    CREATE TABLE IF NOT EXISTS checkpoints (
        seq INTEGER PRIMARY KEY,
        head_json TEXT NOT NULL,
        epoch INTEGER NOT NULL,
        leaf_count INTEGER NOT NULL,
        root_hex TEXT NOT NULL
    );
    CREATE TRIGGER IF NOT EXISTS no_update_checkpoints
        BEFORE UPDATE ON checkpoints BEGIN
            SELECT RAISE(ABORT, 'il2: checkpoints are append-only');
        END;
    CREATE TRIGGER IF NOT EXISTS no_delete_checkpoints
        BEFORE DELETE ON checkpoints BEGIN
            SELECT RAISE(ABORT, 'il2: checkpoints are append-only');
        END;
    -- Gossip peer state: the last envelope_seq accepted
    -- from each fleet node (replay protection for
    -- VaccineEnvelope). This is MUTABLE peer state, not
    -- evidence: it is updated in place, has no append-only
    -- triggers, and is never part of the Merkle spine.
    CREATE TABLE IF NOT EXISTS gossip_peers (
        node_id BLOB PRIMARY KEY,
        last_seen_seq INTEGER NOT NULL
    );
    -- Signed quarantine manifests (fleet trip evidence):
    -- one row per verified divergence, append-only like
    -- checkpoints and anchors, but NOT leaves: a manifest
    -- does not change the root it attests to (the
    -- QUARANTINED spine leaf does). The manifest JSON is
    -- stored verbatim: it is exactly what the auditor
    -- verifies, so it must not be re-serialized here.
    CREATE TABLE IF NOT EXISTS quarantines (
        seq INTEGER PRIMARY KEY,
        manifest_json TEXT NOT NULL,
        source_node_id BLOB NOT NULL,
        envelope_seq INTEGER NOT NULL
    );
    CREATE TRIGGER IF NOT EXISTS no_update_quarantines
        BEFORE UPDATE ON quarantines BEGIN
            SELECT RAISE(ABORT, 'il2: quarantines are append-only');
        END;
    CREATE TRIGGER IF NOT EXISTS no_delete_quarantines
        BEFORE DELETE ON quarantines BEGIN
            SELECT RAISE(ABORT, 'il2: quarantines are append-only');
        END;
    -- Fleet gossip denylist: source node ids (SHA-256 of
    -- the string id) this node refuses envelopes from,
    -- after a verified divergence or a quorum revocation.
    -- Mutable peer state, like gossip_peers: no
    -- append-only triggers, never a leaf. Local-only by
    -- design: each peer counts attestations and revokes
    -- independently (2026-11-16); there is no separate
    -- revocation broadcast message.
    CREATE TABLE IF NOT EXISTS gossip_denylist (
        node_id BLOB PRIMARY KEY,
        denied_at_ns INTEGER NOT NULL
    );
    -- Peer attestations of divergence (2026-11-16):
    -- one row per (attester, suspect, failure_kind),
    -- deduplicated by the primary key — a duplicate
    -- attestation counts once (Python parity). Mutable
    -- peer state, like gossip_peers: no append-only
    -- triggers, never a leaf; the spine records only
    -- the quarantine outcome, plus the ATTESTATION_BATCH
    -- anchor leaf (roadmap 7). Clearing is
    -- operator-action-only. Freshness (roadmap 7 D1):
    -- each row carries the frame's issued/expiry/seq
    -- and algorithm; the per-attester last-seen seq
    -- lives in `attestation_seqs`, deliberately NOT in
    -- this table, so a clearing cannot reset the
    -- anti-replay state.
    CREATE TABLE IF NOT EXISTS attestations (
        attester_id BLOB NOT NULL,
        suspect_id BLOB NOT NULL,
        failure_kind TEXT NOT NULL,
        detail TEXT NOT NULL,
        signature BLOB NOT NULL,
        issued_at_ns INTEGER NOT NULL,
        expires_at_ns INTEGER NOT NULL,
        attester_seq INTEGER NOT NULL,
        algorithm INTEGER NOT NULL,
        received_at_ns INTEGER NOT NULL,
        PRIMARY KEY (attester_id, suspect_id, failure_kind)
    );
    -- Per-attester last-seen attestation seq (roadmap 7
    -- D1): the anti-replay state. One row per attester,
    -- advanced on every signature-verified frame (even a
    -- dedupe drop) and never cleared with the records —
    -- a replay after a clearing is rejected on seq.
    CREATE TABLE IF NOT EXISTS attestation_seqs (
        attester_id BLOB PRIMARY KEY,
        last_seq INTEGER NOT NULL
    );
    -- Witnessed roots (2026-11-16, windowed 2026-11-17):
    -- the last 64 (leaf count, Merkle root) heads each peer
    -- node claimed in signed RootWitness frames. A later
    -- claim of a DIFFERENT root at the same leaf count is
    -- a provable fork, and a claim at a higher count must
    -- now carry a consistency proof from a head in this
    -- window. Mutable peer state, like gossip_peers: no
    -- append-only triggers, never a leaf; the spine
    -- records only the quarantine outcome. The old
    -- witness_peers table (one last head per source) is
    -- superseded; its rows are ignored after upgrade.
    CREATE TABLE IF NOT EXISTS witness_heads (
        node_id BLOB NOT NULL,
        seq INTEGER NOT NULL,
        root BLOB NOT NULL,
        PRIMARY KEY (node_id, seq)
    );
    -- Last witness head each peer ACCEPTED from this node
    -- (2026-11-17): the sender's per-peer proof base. The
    -- next witness to that peer proves consistency from
    -- this head. Advanced only when the peer's outcome
    -- byte is ACCEPTED, never on a send alone — so a
    -- missed frame does not move the base past what the
    -- peer holds. Mutable peer state, not evidence.
    CREATE TABLE IF NOT EXISTS witness_sent (
        node_id BLOB PRIMARY KEY,
        last_seq INTEGER NOT NULL,
        last_root BLOB NOT NULL
    );
    -- Last CHECKPOINT head each peer ACCEPTED from this
    -- node (2026-11-22, roadmap 9 gate run 2): the export's
    -- quorum view names a checkpoint head, so it reads this
    -- table, not witness_sent. The per-leaf witness stream
    -- sends a head after every leaf, so witness_sent holds
    -- the latest leaf's head — which is a checkpoint head
    -- only when that leaf sits on a cut boundary. Once the
    -- run's only peer is quarantined (the peer-a fork), no
    -- more sends happen at all and witness_sent freezes at
    -- a non-checkpoint head, so the view vanished even
    -- though the peer had accepted every checkpoint head
    -- up to that point. A row here is written only when the
    -- frame for a checkpoint head is ACCEPTED (same
    -- outcome-byte rule as witness_sent), so the view
    -- reports exactly the checkpoint heads peers accepted.
    -- Mutable peer state, not evidence.
    CREATE TABLE IF NOT EXISTS witness_checkpoint_sent (
        node_id BLOB PRIMARY KEY,
        last_seq INTEGER NOT NULL,
        last_root BLOB NOT NULL
    );
    -- Anti-entropy replicas (2026-11-20, spec
    -- fleet_anti_entropy_spec.md): this node's copy of each
    -- peer's spine. One row per replicated leaf (the leaf JSON
    -- exactly as the peer recorded it, plus its hash) and one
    -- row per replicated checkpoint head (stored verbatim: it
    -- is exactly what the auditor verifies). Append-only per
    -- peer, like the local spine: sync only extends a replica,
    -- never rewrites it, and a fork is refused, never merged.
    CREATE TABLE IF NOT EXISTS peer_replicas (
        peer_id BLOB NOT NULL,
        leaf_seq INTEGER NOT NULL,
        leaf_json TEXT NOT NULL,
        leaf_hash BLOB NOT NULL,
        PRIMARY KEY (peer_id, leaf_seq)
    );
    CREATE TRIGGER IF NOT EXISTS no_update_peer_replicas
        BEFORE UPDATE ON peer_replicas BEGIN
            SELECT RAISE(ABORT, 'il2: peer replicas are append-only');
        END;
    CREATE TRIGGER IF NOT EXISTS no_delete_peer_replicas
        BEFORE DELETE ON peer_replicas BEGIN
            SELECT RAISE(ABORT, 'il2: peer replicas are append-only');
        END;
    CREATE TABLE IF NOT EXISTS peer_replica_checkpoints (
        peer_id BLOB NOT NULL,
        checkpoint_seq INTEGER NOT NULL,
        head_json TEXT NOT NULL,
        PRIMARY KEY (peer_id, checkpoint_seq)
    );
    CREATE TRIGGER IF NOT EXISTS no_update_peer_replica_checkpoints
        BEFORE UPDATE ON peer_replica_checkpoints BEGIN
            SELECT RAISE(ABORT, 'il2: peer replica checkpoints are append-only');
        END;
    CREATE TRIGGER IF NOT EXISTS no_delete_peer_replica_checkpoints
        BEFORE DELETE ON peer_replica_checkpoints BEGIN
            SELECT RAISE(ABORT, 'il2: peer replica checkpoints are append-only');
        END;
    -- Sync status (D8): mutable per-peer state, not evidence.
    -- last_sync_unix is node-local wall time; leaves_replicated
    -- and checkpoints_held are counts; fork_head_json is the
    -- conflicting head when a fork was detected (else NULL);
    -- last_failure is the latest failure reason (else NULL).
    CREATE TABLE IF NOT EXISTS sync_state (
        peer_id BLOB PRIMARY KEY,
        last_sync_unix INTEGER NOT NULL,
        leaves_replicated INTEGER NOT NULL,
        checkpoints_held INTEGER NOT NULL,
        fork_head_json TEXT,
        last_failure TEXT
    );
    -- Persistent fleet outbox (2026-11-17): deliveries that
    -- must not be silently lost when a peer or a witness
    -- endpoint is down — attestation broadcasts (one row
    -- per recipient) and Rekor publications (one row per
    -- checkpoint). A worker thread claims due rows,
    -- dispatches them, and retries with jittered
    -- exponential backoff. Mutable queue state, like
    -- gossip_peers: no append-only triggers, never a leaf;
    -- the evidence is the spine leaf / the checkpoint
    -- receipt, not the queue. Rows are never deleted:
    -- SENT / EXHAUSTED / DROPPED rows stay for the
    -- operator to inspect.
    CREATE TABLE IF NOT EXISTS staged_packs (
        fingerprint TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        pack_json TEXT NOT NULL,
        version TEXT NOT NULL,
        effective_from TEXT,
        supersedes TEXT,
        staged_at INTEGER NOT NULL,
        status TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS fleet_outbox (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        kind TEXT NOT NULL,
        destination TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        retry_count INTEGER NOT NULL DEFAULT 0,
        next_attempt_at INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'PENDING',
        last_error TEXT,
        created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_outbox_due
        ON fleet_outbox(status, next_attempt_at);
    -- Receipts attached to a signed checkpoint (2026-11-17):
    -- the dual-TSA tokens that stamped it and the external
    -- witness publication receipt (Rekor log index + entry
    -- uuid), if any. A separate table because the
    -- checkpoints table is append-only (its no-update
    -- trigger forbids touching a row after the cut): the
    -- receipt arrives later, from the outbox worker, and
    -- attaches here. INSERT OR REPLACE: a re-publish after
    -- a crash may overwrite a receipt with the same
    -- checkpoint seq.
    CREATE TABLE IF NOT EXISTS checkpoint_receipts (
        checkpoint_seq INTEGER PRIMARY KEY,
        tsa_tokens_json TEXT,
        witness_receipt_json TEXT
    );
    -- Receipts attached to a published governance event
    -- (Item 6): the quorum receipt for one event, keyed by
    -- <EVENT>:<leaf_seq>. Same shape as the checkpoint
    -- quorum receipt; leaf_seq is a column so the chain
    -- lookup can order events without parsing keys. No
    -- trigger: receipts arrive after the event, from the
    -- outbox worker.
    CREATE TABLE IF NOT EXISTS event_receipts (
        event_key TEXT PRIMARY KEY,
        leaf_seq INTEGER NOT NULL,
        receipt_json TEXT
    );
    -- Signed super-checkpoints (Item 11): one signed head per
    -- span of N checkpoint cuts, aggregating the span's heads
    -- under one super-root. Append-only evidence, like
    -- checkpoints and anchors, but NOT leaves: a
    -- super-checkpoint does not change the root it attests
    -- to. super_seq is 0-based and monotonic per node; the
    -- span's checkpoint seqs and leaf counts are columns so
    -- the cut can be validated without parsing the head.
    CREATE TABLE IF NOT EXISTS super_checkpoints (
        super_seq INTEGER PRIMARY KEY,
        head_json TEXT NOT NULL,
        first_checkpoint_seq INTEGER NOT NULL,
        last_checkpoint_seq INTEGER NOT NULL,
        first_leaf_count INTEGER NOT NULL,
        last_leaf_count INTEGER NOT NULL,
        checkpoint_count INTEGER NOT NULL
    );
    CREATE TRIGGER IF NOT EXISTS no_update_super_checkpoints
        BEFORE UPDATE ON super_checkpoints BEGIN
            SELECT RAISE(ABORT, 'il2: super-checkpoints are append-only');
        END;
    CREATE TRIGGER IF NOT EXISTS no_delete_super_checkpoints
        BEFORE DELETE ON super_checkpoints BEGIN
            SELECT RAISE(ABORT, 'il2: super-checkpoints are append-only');
        END;
    -- Receipts attached to a signed super-checkpoint (Item
    -- 11): the dual-TSA tokens that stamped it and the
    -- external witness publication receipt, if any. Same
    -- shape as checkpoint_receipts, keyed by super_seq.
    CREATE TABLE IF NOT EXISTS super_checkpoint_receipts (
        super_seq INTEGER PRIMARY KEY,
        tsa_tokens_json TEXT,
        witness_receipt_json TEXT
    );
";

/// One stored root anchor: the TSA token that binds a Merkle
/// root to TSA time. Anchors are append-only evidence, like
/// leaves (same triggers), but they are NOT leaves: an anchor
/// does not change the root it attests to.
#[derive(Debug, Clone)]
pub struct AnchorRecord {
    pub seq: i64,
    pub token_der: Vec<u8>,
    pub gen_time_unix: i64,
    pub serial: Vec<u8>,
    pub imprint: [u8; 32],
    pub tsa_name: String,
    pub signature_verified: bool,
}

/// One claimed outbox row: claimed atomically by the worker
/// (PENDING -> IN_FLIGHT in a single UPDATE ... RETURNING),
/// so two workers can never claim the same row.
#[derive(Debug, Clone)]
pub struct OutboxItem {
    pub id: i64,
    pub kind: String,
    pub destination: String,
    pub payload_json: String,
    pub retry_count: i64,
}

/// Unix seconds from the system clock. The outbox runs on
/// wall-clock seconds (retry scheduling), not the gossip
/// monotonic-nanosecond clock.
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

struct Inner {
    conn: Connection,
    leaves: Vec<Value>,
    hashes: Vec<[u8; 32]>,
}

/// The append-only store. One mutex serializes all access (the
/// Python reference does the same with one connection + one lock);
/// WAL is deliberately not enabled.
pub struct AuditStore {
    inner: Mutex<Inner>,
    #[allow(dead_code)]
    path: String,
    /// Called after every successful leaf append, with the
    /// leaf's event, the new leaf count, and the new root.
    /// Set once at startup (main.rs): the witness sender
    /// and the async anchor trigger. A hook must never fail
    /// an append -- it runs after the lock is released, and
    /// a panic in it is caught, not propagated.
    commit_hook: Mutex<Option<CommitHook>>,
    /// Monotonic generation of the replica tables: bumped by
    /// every record_replica_* call. The gossip receiver's
    /// membership cache keys on it (spec D3) — a sync round
    /// that stores replica leaves must invalidate the cached
    /// union walk, and the store is the one place that sees
    /// every replica write.
    replica_version: Mutex<u64>,
}

/// A commit notification: (leaf event, new leaf count, new
/// root). `Send + Sync` so it can spawn sender threads.
pub type CommitHook = Box<dyn Fn(&str, usize, [u8; 32]) + Send + Sync>;

/// Merge one backend's receipt into a quorum receipt
/// shape. Shared by the checkpoint path (Item 5) and the
/// event path (Item 6) so the two receipt tables cannot
/// drift. `existing` is the stored receipt JSON, if any; a
/// missing row becomes the default quorum (required 1, that
/// backend successful); a legacy flat receipt is migrated
/// into the quorum shape. Inserts or replaces
/// `receipts[backend]` and recomputes
/// `successful_witnesses` sorted.
fn merge_quorum_receipt(
    existing: Option<String>,
    backend: &str,
    receipt: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    let mut quorum: serde_json::Value = match existing {
        Some(s) => serde_json::from_str(&s).map_err(|e| e.to_string())?,
        None => serde_json::json!({
            "required_witnesses": 1,
            "successful_witnesses": [],
            "witness_hash": receipt.get("witness_hash").cloned().unwrap_or(serde_json::Value::Null),
            "previous_witness_hash": serde_json::Value::Null,
            "receipts": {},
        }),
    };
    // Migrate a legacy flat receipt into the quorum shape.
    if quorum.get("receipts").is_none() {
        let old_backend = quorum
            .get("backend")
            .and_then(|v| v.as_str())
            .unwrap_or("rekor")
            .to_string();
        let mut receipts = serde_json::Map::new();
        receipts.insert(old_backend.clone(), quorum.clone());
        let mut migrated = serde_json::json!({
            "required_witnesses": 1,
            "successful_witnesses": [old_backend],
            "witness_hash": quorum.get("witness_hash").cloned().unwrap_or(serde_json::Value::Null),
            "previous_witness_hash": serde_json::Value::Null,
            "receipts": receipts,
        });
        std::mem::swap(&mut quorum, &mut migrated);
    }
    let obj = quorum
        .as_object_mut()
        .ok_or_else(|| "witness receipt is not an object".to_string())?;
    let receipts = obj
        .entry("receipts".to_string())
        .or_insert_with(|| serde_json::json!({}));
    if let Some(map) = receipts.as_object_mut() {
        map.insert(backend.to_string(), receipt.clone());
        let mut names: Vec<String> = map.keys().cloned().collect();
        names.sort();
        obj.insert(
            "successful_witnesses".to_string(),
            serde_json::json!(names),
        );
    }
    Ok(quorum)
}

/// One attestations-table row as JSON (shared by
/// `attestations_for` and `all_attestations`).
fn attestation_row_json(
    attester_id: &[u8],
    suspect_id: &[u8],
    failure_kind: &str,
    detail: &str,
    signature: &[u8],
    issued_at_ns: i64,
    expires_at_ns: i64,
    attester_seq: i64,
    algorithm: u8,
    received_at_ns: i64,
) -> Result<serde_json::Value, String> {
    if attester_id.len() != 32 || suspect_id.len() != 32 {
        return Err("attestation row has a malformed node id".to_string());
    }
    // Fail-closed on an unknown discriminant: the
    // receiver only records verified frames, whose
    // algorithm is always a known id.
    let Some(algorithm_id) = crate::crypto::id_from_discriminant(algorithm) else {
        return Err("attestation row has an unknown algorithm discriminant".to_string());
    };
    let mut attester_arr = [0u8; 32];
    attester_arr.copy_from_slice(attester_id);
    let mut suspect_arr = [0u8; 32];
    suspect_arr.copy_from_slice(suspect_id);
    Ok(serde_json::json!({
        "attester_node_id_hex": crate::merkle::hex32(&attester_arr),
        "suspect_node_id_hex": crate::merkle::hex32(&suspect_arr),
        "failure_kind": failure_kind,
        "detail": detail,
        "signature_b64": crate::base64_encode(signature),
        "issued_at_ns": issued_at_ns,
        "expires_at_ns": expires_at_ns,
        "attester_seq": attester_seq,
        "algorithm_id": algorithm_id,
        "received_at_ns": received_at_ns,
    }))
}

impl AuditStore {
    pub fn open(path: &str) -> Result<AuditStore, String> {
        let conn = Connection::open(path).map_err(|e| e.to_string())?;
        conn.execute_batch(SCHEMA).map_err(|e| e.to_string())?;
        // Roadmap 7 migration: a pre-freshness store has an
        // `attestations` table without the new columns
        // (CREATE TABLE IF NOT EXISTS never alters it), and
        // the new 10-column INSERT would then fail on every
        // attestation while the cut's SELECT would fail too.
        // ADD COLUMN with a default keeps old rows readable;
        // they carry seq 0 and are never batch-anchored (the
        // batch writer skips seq 0). First migration in the
        // codebase: fresh stores were the norm until now.
        for (col, ddl) in [
            ("issued_at_ns", "ALTER TABLE attestations ADD COLUMN issued_at_ns INTEGER NOT NULL DEFAULT 0"),
            ("expires_at_ns", "ALTER TABLE attestations ADD COLUMN expires_at_ns INTEGER NOT NULL DEFAULT 0"),
            ("attester_seq", "ALTER TABLE attestations ADD COLUMN attester_seq INTEGER NOT NULL DEFAULT 0"),
            ("algorithm", "ALTER TABLE attestations ADD COLUMN algorithm INTEGER NOT NULL DEFAULT 1"),
        ] {
            let exists: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM pragma_table_info('attestations') WHERE name = ?1",
                    params![col],
                    |row| row.get(0),
                )
                .map_err(|e| e.to_string())?;
            if exists == 0 {
                conn.execute_batch(ddl).map_err(|e| e.to_string())?;
            }
        }
        let mut leaves = Vec::new();
        let mut hashes = Vec::new();
        {
            let mut stmt = conn
                .prepare("SELECT leaf_json, leaf_hash FROM leaves ORDER BY seq")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |row| {
                    let j: String = row.get(0)?;
                    let h: Vec<u8> = row.get(1)?;
                    Ok((j, h))
                })
                .map_err(|e| e.to_string())?;
            for r in rows {
                let (j, h) = r.map_err(|e| e.to_string())?;
                leaves.push(serde_json::from_str(&j).map_err(|e| e.to_string())?);
                let mut arr = [0u8; 32];
                if h.len() != 32 {
                    return Err(format!("stored leaf hash is {} bytes, not 32", h.len()));
                }
                arr.copy_from_slice(&h);
                hashes.push(arr);
            }
        }
        if leaves.len() != hashes.len() {
            return Err("leaf/hash count mismatch on open".to_string());
        }
        Ok(AuditStore {
            inner: Mutex::new(Inner { conn, leaves, hashes }),
            path: path.to_string(),
            commit_hook: Mutex::new(None),
            replica_version: Mutex::new(0),
        })
    }

    /// Set the commit hook (once, at startup). Replaces any
    /// previous hook.
    pub fn set_commit_hook(&self, hook: CommitHook) {
        *self.commit_hook.lock().unwrap() = Some(hook);
    }

    /// Commit one leaf, then return its seq. Raises on failure:
    /// the caller must treat a failed append as fail-closed DENY.
    /// The leaf's `seq` is assigned here, exactly as in the
    /// Python store.
    pub fn append(&self, mut leaf: Value) -> Result<usize, String> {
        let event = leaf
            .get("event")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let (seq, root) = {
            let mut inner = self.inner.lock().map_err(|e| e.to_string())?;
            let seq = inner.leaves.len();
            if let Value::Object(ref mut map) = leaf {
                map.insert("seq".to_string(), Value::from(seq as u64));
            } else {
                return Err("leaf must be a JSON object".to_string());
            }
            let leaf_json = serde_json::to_string(&leaf).map_err(|e| e.to_string())?;
            let h = leaf_hash(&canonical_bytes(&cval_from_json(&leaf)));
            inner
                .conn
                .execute(
                    "INSERT INTO leaves (seq, leaf_json, leaf_hash) VALUES (?1, ?2, ?3)",
                    params![seq as i64, leaf_json, h.to_vec()],
                )
                .map_err(|e| e.to_string())?;
            // rusqlite autocommits each execute, so one INSERT is one
            // durable commit per leaf, exactly as in the reference.
            inner.leaves.push(leaf);
            inner.hashes.push(h);
            (seq, merkle_root(&inner.hashes))
        };
        // The leaf is committed. Notify the hook (witness +
        // anchor trigger) outside the lock, so a slow hook can
        // never stall appends and a panicking hook can never
        // fail the commit: the notification is derived work,
        // the append is the decision.
        if let Ok(guard) = self.commit_hook.lock() {
            if let Some(hook) = guard.as_ref() {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    hook(&event, seq + 1, root)
                }));
            }
        }
        Ok(seq)
    }

    pub fn root(&self) -> Result<[u8; 32], String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        Ok(merkle_root(&inner.hashes))
    }

    pub fn leaf_count(&self) -> Result<usize, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        Ok(inner.leaves.len())
    }

    /// Leaf count and root read under one lock, so a checkpoint
    /// head built from them is a consistent snapshot even while
    /// other threads append leaves.
    pub fn snapshot(&self) -> Result<(usize, [u8; 32]), String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        Ok((inner.leaves.len(), merkle_root(&inner.hashes)))
    }

    /// Root of the first `n` leaves (n <= leaf count). Used for
    /// consistency proofs between checkpointed sizes.
    pub fn root_at(&self, n: usize) -> Result<[u8; 32], String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        if n > inner.hashes.len() {
            return Err(format!("root_at {} of {} leaves", n, inner.hashes.len()));
        }
        Ok(merkle_root(&inner.hashes[..n]))
    }

    /// RFC 6962 consistency proof that the first `first` leaves
    /// are a prefix of the first `second` leaves.
    pub fn consistency_proof(
        &self,
        first: usize,
        second: usize,
    ) -> Result<Vec<[u8; 32]>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        consistency_proof(&inner.hashes, first, second)
    }

    /// Store one signed checkpoint head (already signed by the
    /// caller). Returns the checkpoint seq. The head JSON is
    /// stored verbatim: it is exactly what the auditor verifies,
    /// so it must not be re-serialized here.
    pub fn record_checkpoint(&self, head: &Value) -> Result<i64, String> {
        let epoch = head
            .get("epoch")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| "checkpoint head has no integer epoch".to_string())?;
        let leaf_count = head
            .get("leaf_count")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| "checkpoint head has no integer leaf_count".to_string())?;
        let root_hex = head
            .get("root")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "checkpoint head has no root".to_string())?
            .to_string();
        let head_json = serde_json::to_string(head).map_err(|e| e.to_string())?;
        let mut inner = self.inner.lock().map_err(|e| e.to_string())?;
        inner
            .conn
            .execute(
                "INSERT INTO checkpoints (head_json, epoch, leaf_count, root_hex) VALUES (?1, ?2, ?3, ?4)",
                params![head_json, epoch, leaf_count, root_hex],
            )
            .map_err(|e| e.to_string())?;
        Ok(inner.conn.last_insert_rowid())
    }

    /// The latest checkpoint head, if any.
    pub fn latest_checkpoint(&self) -> Result<Option<(i64, Value)>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare("SELECT seq, head_json FROM checkpoints ORDER BY seq DESC LIMIT 1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        let Some(row) = rows.next().map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let seq: i64 = row.get(0).map_err(|e| e.to_string())?;
        let head_json: String = row.get(1).map_err(|e| e.to_string())?;
        Ok(Some((
            seq,
            serde_json::from_str(&head_json).map_err(|e| e.to_string())?,
        )))
    }

    /// Every checkpoint head, in cut order (Item 7, audit
    /// export). The heads are stored verbatim: exactly what
    /// the auditor verifies.
    pub fn all_checkpoints(&self) -> Result<Vec<(i64, Value)>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare("SELECT seq, head_json FROM checkpoints ORDER BY seq ASC")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let seq: i64 = row.get(0).map_err(|e| e.to_string())?;
            let head_json: String = row.get(1).map_err(|e| e.to_string())?;
            out.push((
                seq,
                serde_json::from_str(&head_json).map_err(|e| e.to_string())?,
            ));
        }
        Ok(out)
    }

    /// Store one signed super-head (already signed by the
    /// caller). Returns the super seq. The head JSON is stored
    /// verbatim: it is exactly what the auditor verifies, so
    /// it must not be re-serialized here. The super_seq
    /// column is the head's own `super_seq` (0-based,
    /// monotonic); a duplicate super_seq is a caller error.
    pub fn record_super_checkpoint(&self, head: &Value) -> Result<i64, String> {
        let super_seq = head
            .get("super_seq")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| "super-head has no integer super_seq".to_string())?;
        let first_seq = head
            .get("first_checkpoint_seq")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| "super-head has no integer first_checkpoint_seq".to_string())?;
        let last_seq = head
            .get("last_checkpoint_seq")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| "super-head has no integer last_checkpoint_seq".to_string())?;
        let first_lc = head
            .get("first_leaf_count")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| "super-head has no integer first_leaf_count".to_string())?;
        let last_lc = head
            .get("last_leaf_count")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| "super-head has no integer last_leaf_count".to_string())?;
        let count = head
            .get("checkpoint_count")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| "super-head has no integer checkpoint_count".to_string())?;
        let head_json = serde_json::to_string(head).map_err(|e| e.to_string())?;
        let mut inner = self.inner.lock().map_err(|e| e.to_string())?;
        inner
            .conn
            .execute(
                "INSERT INTO super_checkpoints (super_seq, head_json, first_checkpoint_seq, last_checkpoint_seq, first_leaf_count, last_leaf_count, checkpoint_count) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![super_seq, head_json, first_seq, last_seq, first_lc, last_lc, count],
            )
            .map_err(|e| e.to_string())?;
        Ok(super_seq)
    }

    /// The latest super-head, if any.
    pub fn latest_super_checkpoint(&self) -> Result<Option<(i64, Value)>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare("SELECT super_seq, head_json FROM super_checkpoints ORDER BY super_seq DESC LIMIT 1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        let Some(row) = rows.next().map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let seq: i64 = row.get(0).map_err(|e| e.to_string())?;
        let head_json: String = row.get(1).map_err(|e| e.to_string())?;
        Ok(Some((
            seq,
            serde_json::from_str(&head_json).map_err(|e| e.to_string())?,
        )))
    }

    /// Every super-head, in super_seq order (Item 11, audit
    /// export). The heads are stored verbatim: exactly what
    /// the auditor verifies.
    pub fn all_super_checkpoints(&self) -> Result<Vec<(i64, Value)>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare("SELECT super_seq, head_json FROM super_checkpoints ORDER BY super_seq ASC")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let seq: i64 = row.get(0).map_err(|e| e.to_string())?;
            let head_json: String = row.get(1).map_err(|e| e.to_string())?;
            out.push((
                seq,
                serde_json::from_str(&head_json).map_err(|e| e.to_string())?,
            ));
        }
        Ok(out)
    }

    /// One super-head by its super seq.
    pub fn super_checkpoint_by_seq(&self, seq: i64) -> Result<Option<Value>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare("SELECT head_json FROM super_checkpoints WHERE super_seq = ?1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query(params![seq]).map_err(|e| e.to_string())?;
        match rows.next().map_err(|e| e.to_string())? {
            Some(row) => {
                let head_json: String = row.get(0).map_err(|e| e.to_string())?;
                Ok(Some(
                    serde_json::from_str(&head_json).map_err(|e| e.to_string())?,
                ))
            }
            None => Ok(None),
        }
    }

    /// One checkpoint head by its checkpoint seq.
    pub fn checkpoint_by_seq(&self, seq: i64) -> Result<Option<Value>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare("SELECT head_json FROM checkpoints WHERE seq = ?1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query(params![seq]).map_err(|e| e.to_string())?;
        let Some(row) = rows.next().map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let head_json: String = row.get(0).map_err(|e| e.to_string())?;
        Ok(Some(
            serde_json::from_str(&head_json).map_err(|e| e.to_string())?,
        ))
    }

    /// Enqueue one outbox delivery. Returns the row id. The
    /// row starts PENDING and due at `next_attempt_at` (unix
    /// seconds; pass the current time for immediate delivery).
    pub fn enqueue_outbox(
        &self,
        kind: &str,
        destination: &str,
        payload_json: &str,
        next_attempt_at: i64,
    ) -> Result<i64, String> {
        let mut inner = self.inner.lock().map_err(|e| e.to_string())?;
        inner
            .conn
            .execute(
                "INSERT INTO fleet_outbox (kind, destination, payload_json, retry_count, next_attempt_at, status, created_at) VALUES (?1, ?2, ?3, 0, ?4, 'PENDING', ?5)",
                params![kind, destination, payload_json, next_attempt_at, now_unix()],
            )
            .map_err(|e| e.to_string())?;
        Ok(inner.conn.last_insert_rowid())
    }

    /// Atomically claim up to `limit` due rows: one UPDATE
    /// flips PENDING -> IN_FLIGHT and RETURNING hands back
    /// the claimed rows, so two workers (or a restarted
    /// process) can never claim the same row.
    pub fn claim_due_outbox(
        &self,
        now_unix: i64,
        limit: i64,
    ) -> Result<Vec<OutboxItem>, String> {
        let mut inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "UPDATE fleet_outbox SET status = 'IN_FLIGHT' WHERE id IN \
                 (SELECT id FROM fleet_outbox WHERE status = 'PENDING' AND next_attempt_at <= ?1 \
                  ORDER BY next_attempt_at ASC LIMIT ?2) \
                 RETURNING id, kind, destination, payload_json, retry_count",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![now_unix, limit], |row| {
                Ok(OutboxItem {
                    id: row.get(0)?,
                    kind: row.get(1)?,
                    destination: row.get(2)?,
                    payload_json: row.get(3)?,
                    retry_count: row.get(4)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    /// Move a claimed row to a terminal status (SENT or
    /// DROPPED), recording the last dispatch error if any.
    pub fn mark_outbox(
        &self,
        id: i64,
        status: &str,
        last_error: Option<&str>,
    ) -> Result<(), String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        inner
            .conn
            .execute(
                "UPDATE fleet_outbox SET status = ?1, last_error = ?2 WHERE id = ?3",
                params![status, last_error, id],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Re-queue a failed row for another attempt: back to
    /// PENDING with its new retry count and next-attempt
    /// time, recording the failure that caused the retry.
    pub fn reschedule_outbox(
        &self,
        id: i64,
        retry_count: i64,
        next_attempt_at: i64,
        last_error: &str,
    ) -> Result<(), String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        inner
            .conn
            .execute(
                "UPDATE fleet_outbox SET status = 'PENDING', retry_count = ?1, next_attempt_at = ?2, last_error = ?3 WHERE id = ?4",
                params![retry_count, next_attempt_at, last_error, id],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Crash recovery, run once at worker start: rows left
    /// IN_FLIGHT by a dead process go back to PENDING, so a
    /// dispatch interrupted mid-flight is retried instead of
    /// stuck. Returns how many rows were re-queued.
    pub fn reset_inflight_outbox(&self) -> Result<usize, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let n = inner
            .conn
            .execute(
                "UPDATE fleet_outbox SET status = 'PENDING' WHERE status = 'IN_FLIGHT'",
                [],
            )
            .map_err(|e| e.to_string())?;
        Ok(n)
    }

    /// Queue depth by status, for the operator endpoint.
    pub fn outbox_counts(&self) -> Result<Vec<(String, i64)>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare("SELECT status, COUNT(*) FROM fleet_outbox GROUP BY status")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                let status: String = row.get(0)?;
                let n: i64 = row.get(1)?;
                Ok((status, n))
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    /// The latest terminal rows (SENT / EXHAUSTED / DROPPED),
    /// newest first, for the operator endpoint.
    pub fn outbox_recent_terminal(&self, limit: i64) -> Result<Vec<Value>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT id, kind, destination, retry_count, status, last_error, created_at \
                 FROM fleet_outbox WHERE status IN ('SENT', 'EXHAUSTED', 'DROPPED') \
                 ORDER BY id DESC LIMIT ?1",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![limit], |row| {
                let id: i64 = row.get(0)?;
                let kind: String = row.get(1)?;
                let destination: String = row.get(2)?;
                let retry_count: i64 = row.get(3)?;
                let status: String = row.get(4)?;
                let last_error: Option<String> = row.get(5)?;
                let created_at: i64 = row.get(6)?;
                Ok(serde_json::json!({
                    "id": id,
                    "kind": kind,
                    "destination": destination,
                    "retry_count": retry_count,
                    "status": status,
                    "last_error": last_error,
                    "created_at": created_at,
                }))
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    /// One outbox row by id, for the re-drive endpoint (D4):
    /// (kind, status, last_error). None when no such row.
    pub fn outbox_row_by_id(
        &self,
        id: i64,
    ) -> Result<Option<(String, String, Option<String>)>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT kind, status, last_error FROM fleet_outbox WHERE id = ?1",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query_map(params![id], |row| {
                let kind: String = row.get(0)?;
                let status: String = row.get(1)?;
                let last_error: Option<String> = row.get(2)?;
                Ok((kind, status, last_error))
            })
            .map_err(|e| e.to_string())?;
        match rows.next() {
            Some(r) => Ok(Some(r.map_err(|e| e.to_string())?)),
            None => Ok(None),
        }
    }

    // -- staged packs (roadmap 9 D1/D2) --------------------------

    /// Stage a verified pack. INSERT OR IGNORE: staging a
    /// pack the node already has is a no-op (idempotent by
    /// fingerprint — a gossip re-delivery or a re-staged
    /// file). Returns true when the row is new.
    #[allow(clippy::too_many_arguments)]
    pub fn stage_pack(
        &self,
        fingerprint: &str,
        kind: &str,
        pack_json: &str,
        version: &str,
        effective_from: Option<&str>,
        supersedes: Option<&str>,
        staged_at: i64,
    ) -> Result<bool, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let n = inner
            .conn
            .execute(
                "INSERT OR IGNORE INTO staged_packs \
                 (fingerprint, kind, pack_json, version, effective_from, supersedes, staged_at, status) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'staged')",
                params![fingerprint, kind, pack_json, version, effective_from, supersedes, staged_at],
            )
            .map_err(|e| e.to_string())?;
        Ok(n == 1)
    }

    /// One staged pack by fingerprint, or None.
    pub fn staged_pack(&self, fingerprint: &str) -> Result<Option<StagedPack>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT fingerprint, kind, pack_json, version, effective_from, supersedes, staged_at, status \
                 FROM staged_packs WHERE fingerprint = ?1",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query_map(params![fingerprint], |row| {
                Ok(StagedPack {
                    fingerprint: row.get(0)?,
                    kind: row.get(1)?,
                    pack_json: row.get(2)?,
                    version: row.get(3)?,
                    effective_from: row.get(4)?,
                    supersedes: row.get(5)?,
                    staged_at: row.get(6)?,
                    status: row.get(7)?,
                })
            })
            .map_err(|e| e.to_string())?;
        match rows.next() {
            Some(r) => Ok(Some(r.map_err(|e| e.to_string())?)),
            None => Ok(None),
        }
    }

    /// All staged packs, oldest first.
    pub fn staged_packs_all(&self) -> Result<Vec<StagedPack>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT fingerprint, kind, pack_json, version, effective_from, supersedes, staged_at, status \
                 FROM staged_packs ORDER BY staged_at ASC, fingerprint ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                Ok(StagedPack {
                    fingerprint: row.get(0)?,
                    kind: row.get(1)?,
                    pack_json: row.get(2)?,
                    version: row.get(3)?,
                    effective_from: row.get(4)?,
                    supersedes: row.get(5)?,
                    staged_at: row.get(6)?,
                    status: row.get(7)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    /// Move a staged pack's status ("active", "failed",
    /// "superseded"). Marking a pack active demotes any
    /// other active row to superseded first, so exactly one
    /// staged pack is active at a time.
    pub fn set_pack_status(&self, fingerprint: &str, status: &str) -> Result<(), String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        if status == "active" {
            inner
                .conn
                .execute(
                    "UPDATE staged_packs SET status = 'superseded' WHERE status = 'active' AND fingerprint != ?1",
                    params![fingerprint],
                )
                .map_err(|e| e.to_string())?;
        }
        inner
            .conn
            .execute(
                "UPDATE staged_packs SET status = ?2 WHERE fingerprint = ?1",
                params![fingerprint, status],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Fingerprints of every staged pack (any status), for
    /// the anti-entropy SyncDigest's known-pack list.
    pub fn pack_fingerprints(&self) -> Result<Vec<String>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare("SELECT fingerprint FROM staged_packs ORDER BY fingerprint ASC")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    /// Fingerprint of the currently active staged pack, if
    /// any (the startup pack is not a staged row — the
    /// caller falls back to the Sidecar's startup
    /// fingerprint when this is None).
    pub fn active_pack_fingerprint(&self) -> Result<Option<String>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare("SELECT fingerprint FROM staged_packs WHERE status = 'active' ORDER BY staged_at DESC LIMIT 1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        match rows.next() {
            Some(r) => Ok(Some(r.map_err(|e| e.to_string())?)),
            None => Ok(None),
        }
    }

    /// Terminal rows (EXHAUSTED / DROPPED) of one kind, for
    /// the export's skeleton disclosure (D4): (id, status,
    /// payload_json, last_error), oldest first. The caller
    /// matches the payload's seq field to the receipt.
    pub fn outbox_terminal_rows_by_kind(
        &self,
        kind: &str,
    ) -> Result<Vec<(i64, String, String, Option<String>)>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT id, status, payload_json, last_error FROM fleet_outbox \
                 WHERE kind = ?1 AND status IN ('EXHAUSTED', 'DROPPED') \
                 ORDER BY id ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![kind], |row| {
                let id: i64 = row.get(0)?;
                let status: String = row.get(1)?;
                let payload_json: String = row.get(2)?;
                let last_error: Option<String> = row.get(3)?;
                Ok((id, status, payload_json, last_error))
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    /// Attach receipts to a signed checkpoint: the dual-TSA
    /// tokens that stamped it and/or the external witness
    /// publication receipt. Either side may be None (the
    /// other is left untouched). INSERT OR REPLACE: a
    /// re-publish after a crash may overwrite a receipt for
    /// the same checkpoint seq.
    pub fn record_checkpoint_receipts(
        &self,
        checkpoint_seq: i64,
        tsa_tokens_json: Option<&str>,
        witness_receipt_json: Option<&str>,
    ) -> Result<(), String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        inner
            .conn
            .execute(
                "INSERT INTO checkpoint_receipts (checkpoint_seq, tsa_tokens_json, witness_receipt_json) \
                 VALUES (?1, ?2, ?3) \
                 ON CONFLICT(checkpoint_seq) DO UPDATE SET \
                 tsa_tokens_json = COALESCE(?2, tsa_tokens_json), \
                 witness_receipt_json = COALESCE(?3, witness_receipt_json)",
                params![checkpoint_seq, tsa_tokens_json, witness_receipt_json],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// The receipts attached to a checkpoint seq, if any:
    /// (tsa_tokens_json, witness_receipt_json).
    pub fn checkpoint_receipts(
        &self,
        checkpoint_seq: i64,
    ) -> Result<Option<(Option<String>, Option<String>)>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT tsa_tokens_json, witness_receipt_json FROM checkpoint_receipts WHERE checkpoint_seq = ?1",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query(params![checkpoint_seq]).map_err(|e| e.to_string())?;
        let Some(row) = rows.next().map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let tsa: Option<String> = row.get(0).map_err(|e| e.to_string())?;
        let wit: Option<String> = row.get(1).map_err(|e| e.to_string())?;
        Ok(Some((tsa, wit)))
    }

    /// Write the quorum receipt skeleton for a checkpoint
    /// (Item 5, multi-witness): `{required_witnesses,
    /// successful_witnesses: [], witness_hash,
    /// previous_witness_hash, receipts: {}}`. UPSERT with
    /// COALESCE: the TSA receipts row for this seq usually
    /// already exists (the cut writes it before the witness
    /// hook runs), so a plain INSERT OR IGNORE would silently
    /// drop the skeleton — and the per-backend merge would
    /// then invent required 1 / previous null. The skeleton
    /// fills the witness column only when it is still NULL.
    pub fn init_witness_receipt(
        &self,
        checkpoint_seq: i64,
        required_witnesses: usize,
        witness_hash: &str,
        previous_witness_hash: Option<&str>,
    ) -> Result<(), String> {
        let skeleton = serde_json::json!({
            "required_witnesses": required_witnesses,
            "successful_witnesses": [],
            "witness_hash": witness_hash,
            "previous_witness_hash": previous_witness_hash,
            "receipts": {},
        })
        .to_string();
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        inner
            .conn
            .execute(
                "INSERT INTO checkpoint_receipts (checkpoint_seq, witness_receipt_json) VALUES (?1, ?2) \
                 ON CONFLICT(checkpoint_seq) DO UPDATE SET witness_receipt_json = COALESCE(witness_receipt_json, ?2)",
                params![checkpoint_seq, skeleton],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Merge one backend's receipt into a quorum receipt
    /// (Item 5 checkpoints, Item 6 events — one shared helper
    /// so the two receipt tables cannot drift). `existing` is
    /// the stored receipt JSON, if any. A missing row becomes
    /// the default quorum (required 1, that backend
    /// successful — the defensive shape when no skeleton was
    /// ever written); a legacy flat receipt `{"backend":
    /// "rekor", ...}` is migrated into the quorum shape
    /// (required 1, that backend successful). Inserts or
    /// replaces `receipts[backend]` and recomputes
    /// `successful_witnesses` sorted. The skeleton's
    /// `witness_hash` / `previous_witness_hash` are kept (the
    /// per-backend receipt carries the same hash; a mismatch
    /// is a bug, not a merge).
    pub fn record_witness_receipt(
        &self,
        checkpoint_seq: i64,
        backend: &str,
        receipt_json: &str,
    ) -> Result<(), String> {
        let receipt: serde_json::Value =
            serde_json::from_str(receipt_json).map_err(|e| e.to_string())?;
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let existing: Option<String> = {
            let mut stmt = inner
                .conn
                .prepare(
                    "SELECT witness_receipt_json FROM checkpoint_receipts WHERE checkpoint_seq = ?1",
                )
                .map_err(|e| e.to_string())?;
            let mut rows = stmt.query(params![checkpoint_seq]).map_err(|e| e.to_string())?;
            match rows.next().map_err(|e| e.to_string())? {
                Some(row) => row.get(0).map_err(|e| e.to_string())?,
                None => None,
            }
        };
        let quorum = merge_quorum_receipt(existing, backend, &receipt)?;
        let merged = serde_json::to_string(&quorum).map_err(|e| e.to_string())?;
        inner
            .conn
            .execute(
                "INSERT INTO checkpoint_receipts (checkpoint_seq, witness_receipt_json) VALUES (?1, ?2) \
                 ON CONFLICT(checkpoint_seq) DO UPDATE SET witness_receipt_json = ?2",
                params![checkpoint_seq, merged],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Write the quorum receipt skeleton for one governance
    /// event (Item 6): `{required_witnesses,
    /// successful_witnesses: [], witness_hash,
    /// previous_witness_hash, receipts: {}}`. Same
    /// COALESCE-upsert form as the checkpoint skeleton — a
    /// re-enqueue never clobbers receipts that arrived.
    pub fn init_event_receipt(
        &self,
        event_key: &str,
        leaf_seq: i64,
        required_witnesses: usize,
        witness_hash: &str,
        previous_witness_hash: Option<&str>,
    ) -> Result<(), String> {
        let skeleton = serde_json::json!({
            "required_witnesses": required_witnesses,
            "successful_witnesses": [],
            "witness_hash": witness_hash,
            "previous_witness_hash": previous_witness_hash,
            "receipts": {},
        })
        .to_string();
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        inner
            .conn
            .execute(
                "INSERT INTO event_receipts (event_key, leaf_seq, receipt_json) VALUES (?1, ?2, ?3) \
                 ON CONFLICT(event_key) DO UPDATE SET receipt_json = COALESCE(receipt_json, ?3)",
                params![event_key, leaf_seq, skeleton],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Merge one backend's receipt into an event's quorum
    /// receipt (Item 6). Same shared merge as checkpoints;
    /// events have no legacy flat shape to migrate.
    pub fn record_event_receipt(
        &self,
        event_key: &str,
        backend: &str,
        receipt_json: &str,
    ) -> Result<(), String> {
        let receipt: serde_json::Value =
            serde_json::from_str(receipt_json).map_err(|e| e.to_string())?;
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let existing: Option<String> = {
            let mut stmt = inner
                .conn
                .prepare("SELECT receipt_json FROM event_receipts WHERE event_key = ?1")
                .map_err(|e| e.to_string())?;
            let mut rows = stmt.query(params![event_key]).map_err(|e| e.to_string())?;
            match rows.next().map_err(|e| e.to_string())? {
                Some(row) => row.get(0).map_err(|e| e.to_string())?,
                None => None,
            }
        };
        let quorum = merge_quorum_receipt(existing, backend, &receipt)?;
        let merged = serde_json::to_string(&quorum).map_err(|e| e.to_string())?;
        inner
            .conn
            .execute(
                "INSERT INTO event_receipts (event_key, leaf_seq, receipt_json) VALUES (?1, ?2, ?3) \
                 ON CONFLICT(event_key) DO UPDATE SET receipt_json = ?3",
                params![
                    event_key,
                    receipt
                        .get("leaf_seq")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(-1),
                    merged
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// The witness_hash of the most recent event before
    /// `before_leaf_seq` that was published to at least one
    /// backend (Item 6 chain link). Events are ordered by
    /// leaf seq — the event chain is per-stream, not unified
    /// with the checkpoint chain (see the spec).
    pub fn latest_published_event_hash(
        &self,
        before_leaf_seq: i64,
    ) -> Result<Option<String>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT receipt_json FROM event_receipts \
                 WHERE leaf_seq < ?1 AND receipt_json IS NOT NULL \
                 ORDER BY leaf_seq DESC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![before_leaf_seq], |row| {
                let s: String = row.get(0)?;
                Ok(s)
            })
            .map_err(|e| e.to_string())?;
        for r in rows {
            let s = r.map_err(|e| e.to_string())?;
            let v: serde_json::Value =
                serde_json::from_str(&s).map_err(|e| e.to_string())?;
            if v.get("receipts").is_some() {
                let published = v
                    .get("successful_witnesses")
                    .and_then(|x| x.as_array())
                    .map(|a| !a.is_empty())
                    .unwrap_or(false);
                if published {
                    if let Some(h) = v.get("witness_hash").and_then(|x| x.as_str()) {
                        return Ok(Some(h.to_string()));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Every event receipt row: (event_key, leaf_seq,
    /// receipt_json). For the health endpoint and the
    /// read endpoint.
    pub fn all_event_receipts(
        &self,
    ) -> Result<Vec<(String, i64, String)>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT event_key, leaf_seq, receipt_json FROM event_receipts \
                 WHERE receipt_json IS NOT NULL ORDER BY leaf_seq ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                let key: String = row.get(0)?;
                let seq: i64 = row.get(1)?;
                let s: String = row.get(2)?;
                Ok((key, seq, s))
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    /// One event's receipt, if any: (leaf_seq,
    /// receipt_json). The read endpoint serves it.
    pub fn event_receipt(
        &self,
        event_key: &str,
    ) -> Result<Option<(i64, String)>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare("SELECT leaf_seq, receipt_json FROM event_receipts WHERE event_key = ?1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query(params![event_key]).map_err(|e| e.to_string())?;
        match rows.next().map_err(|e| e.to_string())? {
            Some(row) => {
                let seq: i64 = row.get(0).map_err(|e| e.to_string())?;
                let s: String = row.get(1).map_err(|e| e.to_string())?;
                Ok(Some((seq, s)))
            }
            None => Ok(None),
        }
    }

    /// The witness_hash of the most recent checkpoint before
    /// `before_seq` that was published to at least one backend
    /// (Item 5 chain link). Scans the receipt rows in seq
    /// order; a legacy flat receipt counts as published with
    /// its own witness_hash. None when no earlier checkpoint
    /// was published.
    pub fn latest_published_witness_hash(
        &self,
        before_seq: i64,
    ) -> Result<Option<String>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT witness_receipt_json FROM checkpoint_receipts \
                 WHERE checkpoint_seq < ?1 AND witness_receipt_json IS NOT NULL \
                 ORDER BY checkpoint_seq DESC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![before_seq], |row| {
                let s: String = row.get(0)?;
                Ok(s)
            })
            .map_err(|e| e.to_string())?;
        for r in rows {
            let s = r.map_err(|e| e.to_string())?;
            let v: serde_json::Value =
                serde_json::from_str(&s).map_err(|e| e.to_string())?;
            if v.get("receipts").is_some() {
                let published = v
                    .get("successful_witnesses")
                    .and_then(|x| x.as_array())
                    .map(|a| !a.is_empty())
                    .unwrap_or(false);
                if published {
                    if let Some(h) = v.get("witness_hash").and_then(|x| x.as_str()) {
                        return Ok(Some(h.to_string()));
                    }
                }
            } else if let Some(h) = v.get("witness_hash").and_then(|x| x.as_str()) {
                // Legacy flat receipt: published to its backend.
                return Ok(Some(h.to_string()));
            }
        }
        Ok(None)
    }

    /// Every witness-receipt row: (checkpoint_seq,
    /// witness_receipt_json). For the health endpoint's
    /// last-success times.
    pub fn all_witness_receipts(&self) -> Result<Vec<(i64, String)>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT checkpoint_seq, witness_receipt_json FROM checkpoint_receipts \
                 WHERE witness_receipt_json IS NOT NULL ORDER BY checkpoint_seq ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                let seq: i64 = row.get(0)?;
                let s: String = row.get(1)?;
                Ok((seq, s))
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    /// Attach the dual-TSA tokens / witness receipt to a
    /// super-checkpoint (Item 11). Same COALESCE upsert as
    /// the checkpoint receipts: a later write fills only
    /// the column it carries.
    pub fn record_super_checkpoint_receipts(
        &self,
        super_seq: i64,
        tsa_tokens_json: Option<&str>,
        witness_receipt_json: Option<&str>,
    ) -> Result<(), String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        inner
            .conn
            .execute(
                "INSERT INTO super_checkpoint_receipts (super_seq, tsa_tokens_json, witness_receipt_json)                  VALUES (?1, ?2, ?3)                  ON CONFLICT(super_seq) DO UPDATE SET                  tsa_tokens_json = COALESCE(?2, tsa_tokens_json),                  witness_receipt_json = COALESCE(?3, witness_receipt_json)",
                params![super_seq, tsa_tokens_json, witness_receipt_json],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// The receipts attached to a super seq, if any:
    /// (tsa_tokens_json, witness_receipt_json).
    pub fn super_checkpoint_receipts(
        &self,
        super_seq: i64,
    ) -> Result<Option<(Option<String>, Option<String>)>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT tsa_tokens_json, witness_receipt_json FROM super_checkpoint_receipts WHERE super_seq = ?1",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query(params![super_seq]).map_err(|e| e.to_string())?;
        let Some(row) = rows.next().map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let tsa: Option<String> = row.get(0).map_err(|e| e.to_string())?;
        let wit: Option<String> = row.get(1).map_err(|e| e.to_string())?;
        Ok(Some((tsa, wit)))
    }

    /// Write the quorum receipt skeleton for a
    /// super-checkpoint (Item 11): same shape as the
    /// checkpoint skeleton, keyed by super_seq. The TSA
    /// receipts row for this super seq usually already
    /// exists (the cut writes it before the witness hook
    /// runs), so the COALESCE upsert fills the witness
    /// column only when it is still NULL.
    pub fn init_super_witness_receipt(
        &self,
        super_seq: i64,
        required_witnesses: usize,
        witness_hash: &str,
        previous_witness_hash: Option<&str>,
    ) -> Result<(), String> {
        let skeleton = serde_json::json!({
            "required_witnesses": required_witnesses,
            "successful_witnesses": [],
            "witness_hash": witness_hash,
            "previous_witness_hash": previous_witness_hash,
            "receipts": {},
        })
        .to_string();
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        inner
            .conn
            .execute(
                "INSERT INTO super_checkpoint_receipts (super_seq, witness_receipt_json) VALUES (?1, ?2)                  ON CONFLICT(super_seq) DO UPDATE SET witness_receipt_json = COALESCE(witness_receipt_json, ?2)",
                params![super_seq, skeleton],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Merge one backend's receipt into a super-checkpoint's
    /// quorum receipt (Item 11). Same shared merge as
    /// checkpoints and events.
    pub fn record_super_witness_receipt(
        &self,
        super_seq: i64,
        backend: &str,
        receipt_json: &str,
    ) -> Result<(), String> {
        let receipt: serde_json::Value =
            serde_json::from_str(receipt_json).map_err(|e| e.to_string())?;
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let existing: Option<String> = {
            let mut stmt = inner
                .conn
                .prepare(
                    "SELECT witness_receipt_json FROM super_checkpoint_receipts WHERE super_seq = ?1",
                )
                .map_err(|e| e.to_string())?;
            let mut rows = stmt.query(params![super_seq]).map_err(|e| e.to_string())?;
            match rows.next().map_err(|e| e.to_string())? {
                Some(row) => row.get(0).map_err(|e| e.to_string())?,
                None => None,
            }
        };
        let quorum = merge_quorum_receipt(existing, backend, &receipt)?;
        let merged = serde_json::to_string(&quorum).map_err(|e| e.to_string())?;
        inner
            .conn
            .execute(
                "INSERT INTO super_checkpoint_receipts (super_seq, witness_receipt_json) VALUES (?1, ?2)                  ON CONFLICT(super_seq) DO UPDATE SET witness_receipt_json = ?2",
                params![super_seq, merged],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// The witness_hash of the most recent super-checkpoint
    /// before `before_super_seq` that was published to at
    /// least one backend (Item 11 chain link). The super
    /// chain is per-stream, ordered by super_seq — it does
    /// not touch the checkpoint or event chains.
    pub fn latest_published_super_witness_hash(
        &self,
        before_super_seq: i64,
    ) -> Result<Option<String>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT witness_receipt_json FROM super_checkpoint_receipts                  WHERE super_seq < ?1 AND witness_receipt_json IS NOT NULL                  ORDER BY super_seq DESC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![before_super_seq], |row| {
                let s: String = row.get(0)?;
                Ok(s)
            })
            .map_err(|e| e.to_string())?;
        for r in rows {
            let s = r.map_err(|e| e.to_string())?;
            let v: serde_json::Value =
                serde_json::from_str(&s).map_err(|e| e.to_string())?;
            if v.get("receipts").is_some() {
                let published = v
                    .get("successful_witnesses")
                    .and_then(|x| x.as_array())
                    .map(|a| !a.is_empty())
                    .unwrap_or(false);
                if published {
                    if let Some(h) = v.get("witness_hash").and_then(|x| x.as_str()) {
                        return Ok(Some(h.to_string()));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Every super witness-receipt row: (super_seq,
    /// witness_receipt_json). For the health endpoint's
    /// last-success times and the export.
    pub fn all_super_witness_receipts(&self) -> Result<Vec<(i64, String)>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT super_seq, witness_receipt_json FROM super_checkpoint_receipts                  WHERE witness_receipt_json IS NOT NULL ORDER BY super_seq ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                let seq: i64 = row.get(0)?;
                let s: String = row.get(1)?;
                Ok((seq, s))
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    /// Every outbox row of a given kind, for the health
    /// endpoint: (id, status, retry_count, payload_json,
    /// created_at, next_attempt_at). The backend is read from
    /// the payload at serve time — no schema change.
    pub fn outbox_rows_by_kind(
        &self,
        kind: &str,
    ) -> Result<Vec<(i64, String, i64, String, i64, i64)>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT id, status, retry_count, payload_json, created_at, next_attempt_at \
                 FROM fleet_outbox WHERE kind = ?1 ORDER BY id ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![kind], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    /// Every outbox row of kind `witness`, for the health
    /// endpoint: (id, status, retry_count, payload_json,
    /// created_at, next_attempt_at). The backend is read from
    /// the payload at serve time — no schema change.
    pub fn witness_outbox_rows(
        &self,
    ) -> Result<Vec<(i64, String, i64, String, i64, i64)>, String> {
        self.outbox_rows_by_kind(crate::outbox::KIND_WITNESS)
    }

    /// Append one root anchor (a TSA token binding the current
    /// root to TSA time). Returns the anchor seq. The anchor
    /// does not change the root it attests to.
    pub fn record_anchor(
        &self,
        token: &crate::tsa::TimestampToken,
    ) -> Result<i64, String> {
        let mut inner = self.inner.lock().map_err(|e| e.to_string())?;
        inner
            .conn
            .execute(
                "INSERT INTO anchors (token_der, gen_time_unix, serial, imprint, tsa_name, signature_verified) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    token.token_der,
                    token.gen_time_unix,
                    token.serial,
                    token.imprint.to_vec(),
                    token.tsa_name,
                    if token.signature_verified { 1i64 } else { 0i64 },
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(inner.conn.last_insert_rowid())
    }

    /// The latest anchor, if any.
    pub fn latest_anchor(&self) -> Result<Option<AnchorRecord>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT seq, token_der, gen_time_unix, serial, imprint, tsa_name, signature_verified FROM anchors ORDER BY seq DESC LIMIT 1",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        let Some(row) = rows.next().map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let imprint_v: Vec<u8> = row.get(4).map_err(|e| e.to_string())?;
        if imprint_v.len() != 32 {
            return Err(format!(
                "stored anchor imprint is {} bytes, not 32",
                imprint_v.len()
            ));
        }
        let mut imprint = [0u8; 32];
        imprint.copy_from_slice(&imprint_v);
        Ok(Some(AnchorRecord {
            seq: row.get(0).map_err(|e| e.to_string())?,
            token_der: row.get(1).map_err(|e| e.to_string())?,
            gen_time_unix: row.get(2).map_err(|e| e.to_string())?,
            serial: row.get(3).map_err(|e| e.to_string())?,
            imprint,
            tsa_name: row.get(5).map_err(|e| e.to_string())?,
            signature_verified: row.get::<_, i64>(6).map_err(|e| e.to_string())? != 0,
        }))
    }

    pub fn leaf(&self, seq: usize) -> Result<Value, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        inner
            .leaves
            .get(seq)
            .cloned()
            .ok_or_else(|| format!("no leaf at seq {}", seq))
    }

    /// The last envelope_seq accepted from a gossip peer
    /// (node_id is the 32-byte SHA-256 of the string id).
    /// None = never seen. Mutable peer state, not evidence.
    pub fn gossip_last_seen(&self, node_id: &[u8; 32]) -> Result<Option<u64>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare("SELECT last_seen_seq FROM gossip_peers WHERE node_id = ?1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query_map(params![node_id.as_slice()], |row| row.get::<_, i64>(0))
            .map_err(|e| e.to_string())?;
        match rows.next() {
            Some(Ok(v)) => Ok(Some(v as u64)),
            Some(Err(e)) => Err(e.to_string()),
            None => Ok(None),
        }
    }

    /// Record the last envelope_seq accepted from a gossip
    /// peer. Upserts in place (mutable state, not a leaf).
    pub fn gossip_set_last_seen(
        &self,
        node_id: &[u8; 32],
        seq: u64,
    ) -> Result<(), String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        inner
            .conn
            .execute(
                "INSERT INTO gossip_peers (node_id, last_seen_seq) VALUES (?1, ?2) \
                 ON CONFLICT(node_id) DO UPDATE SET last_seen_seq = excluded.last_seen_seq",
                params![node_id.as_slice(), seq as i64],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// The last (leaf count, root) a peer node claimed in a
    /// signed RootWitness frame. None = never witnessed.
    /// Mutable peer state, not evidence. Reads the newest
    /// head in the per-source window (`witness_heads`).
    pub fn witness_last_seen(
        &self,
        node_id: &[u8; 32],
    ) -> Result<Option<(u64, [u8; 32])>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT seq, root FROM witness_heads WHERE node_id = ?1 \
                 ORDER BY seq DESC LIMIT 1",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query_map(params![node_id.as_slice()], |row| {
                let seq: i64 = row.get(0)?;
                let root: Vec<u8> = row.get(1)?;
                Ok((seq, root))
            })
            .map_err(|e| e.to_string())?;
        match rows.next() {
            Some(Ok((seq, root))) => {
                if root.len() != 32 {
                    return Err(format!("stored witness root is {} bytes, not 32", root.len()));
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&root);
                Ok(Some((seq as u64, arr)))
            }
            Some(Err(e)) => Err(e.to_string()),
            None => Ok(None),
        }
    }

    /// The root a peer claimed at one exact leaf count, if
    /// that count is still inside the per-source window.
    /// None = never witnessed at that count (or pruned).
    pub fn witness_head_at(
        &self,
        node_id: &[u8; 32],
        seq: u64,
    ) -> Result<Option<[u8; 32]>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare("SELECT root FROM witness_heads WHERE node_id = ?1 AND seq = ?2")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query_map(params![node_id.as_slice(), seq as i64], |row| {
                let root: Vec<u8> = row.get(0)?;
                Ok(root)
            })
            .map_err(|e| e.to_string())?;
        match rows.next() {
            Some(Ok(root)) => {
                if root.len() != 32 {
                    return Err(format!("stored witness root is {} bytes, not 32", root.len()));
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&root);
                Ok(Some(arr))
            }
            Some(Err(e)) => Err(e.to_string()),
            None => Ok(None),
        }
    }

    /// How many witnessed heads are retained for a source
    /// (test hook for the window size).
    pub fn witness_head_count(&self, node_id: &[u8; 32]) -> Result<usize, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare("SELECT COUNT(*) FROM witness_heads WHERE node_id = ?1")
            .map_err(|e| e.to_string())?;
        let n: i64 = stmt
            .query_row(params![node_id.as_slice()], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        Ok(n as usize)
    }

    /// Record a witnessed (leaf count, root) head. Inserts
    /// into the per-source window and prunes it to the
    /// newest `WITNESS_WINDOW` heads (mutable state, not a
    /// leaf). Re-recording the same count is a no-op.
    pub fn witness_set_last_seen(
        &self,
        node_id: &[u8; 32],
        seq: u64,
        root: &[u8; 32],
    ) -> Result<(), String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        inner
            .conn
            .execute(
                "INSERT OR IGNORE INTO witness_heads (node_id, seq, root) VALUES (?1, ?2, ?3)",
                params![node_id.as_slice(), seq as i64, root.as_slice()],
            )
            .map_err(|e| e.to_string())?;
        inner
            .conn
            .execute(
                "DELETE FROM witness_heads WHERE node_id = ?1 AND seq NOT IN \
                 (SELECT seq FROM witness_heads WHERE node_id = ?1 \
                  ORDER BY seq DESC LIMIT ?2)",
                params![node_id.as_slice(), WITNESS_WINDOW as i64],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// The last (leaf count, root) this node sent to a peer
    /// that the peer ACCEPTED — the proof base for the next
    /// witness to that peer. None = nothing accepted yet.
    pub fn witness_sent_last(
        &self,
        node_id: &[u8; 32],
    ) -> Result<Option<(u64, [u8; 32])>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare("SELECT last_seq, last_root FROM witness_sent WHERE node_id = ?1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query_map(params![node_id.as_slice()], |row| {
                let seq: i64 = row.get(0)?;
                let root: Vec<u8> = row.get(1)?;
                Ok((seq, root))
            })
            .map_err(|e| e.to_string())?;
        match rows.next() {
            Some(Ok((seq, root))) => {
                if root.len() != 32 {
                    return Err(format!("stored witness-sent root is {} bytes, not 32", root.len()));
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&root);
                Ok(Some((seq as u64, arr)))
            }
            Some(Err(e)) => Err(e.to_string()),
            None => Ok(None),
        }
    }

    /// Advance the accepted-sent head for a peer. Moves
    /// forward only: a stale (older or equal) count is a
    /// no-op, so concurrent witness threads cannot rewind
    /// the proof base.
    pub fn witness_set_sent(
        &self,
        node_id: &[u8; 32],
        seq: u64,
        root: &[u8; 32],
    ) -> Result<(), String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        inner
            .conn
            .execute(
                "INSERT INTO witness_sent (node_id, last_seq, last_root) VALUES (?1, ?2, ?3) \
                 ON CONFLICT(node_id) DO UPDATE SET last_seq = excluded.last_seq, \
                 last_root = excluded.last_root WHERE excluded.last_seq > witness_sent.last_seq",
                params![node_id.as_slice(), seq as i64, root.as_slice()],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Record that a peer ACCEPTED the checkpoint head at
    /// `seq` (2026-11-22, roadmap 9 gate run 2): the export's
    /// quorum view reads this table. Same monotonic rule as
    /// witness_set_sent — only a strictly later head moves
    /// the row — and the caller only records a seq it has
    /// just seen ACCEPTED for a head that exists.
    pub fn witness_set_checkpoint_sent(
        &self,
        node_id: &[u8; 32],
        seq: u64,
        root: &[u8; 32],
    ) -> Result<(), String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        inner
            .conn
            .execute(
                "INSERT INTO witness_checkpoint_sent (node_id, last_seq, last_root) VALUES (?1, ?2, ?3) \
                 ON CONFLICT(node_id) DO UPDATE SET last_seq = excluded.last_seq, \
                 last_root = excluded.last_root WHERE excluded.last_seq > witness_checkpoint_sent.last_seq",
                params![node_id.as_slice(), seq as i64, root.as_slice()],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// All peers with an accepted-sent head, with their
    /// (count, root). Used to restore the sender's
    /// proof-base map at startup.
    pub fn witness_sent_all(&self) -> Result<Vec<([u8; 32], u64, [u8; 32])>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare("SELECT node_id, last_seq, last_root FROM witness_sent")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                let id: Vec<u8> = row.get(0)?;
                let seq: i64 = row.get(1)?;
                let root: Vec<u8> = row.get(2)?;
                Ok((id, seq, root))
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            let (id, seq, root) = r.map_err(|e| e.to_string())?;
            if id.len() != 32 || root.len() != 32 {
                return Err("stored witness-sent row is not 32-byte ids/roots".to_string());
            }
            let mut id_arr = [0u8; 32];
            let mut root_arr = [0u8; 32];
            id_arr.copy_from_slice(&id);
            root_arr.copy_from_slice(&root);
            out.push((id_arr, seq as u64, root_arr));
        }
        Ok(out)
    }

    /// All peers with an accepted CHECKPOINT head, with
    /// their (count, root). Read by the export's quorum
    /// view (2026-11-22, roadmap 9 gate run 2).
    pub fn witness_checkpoint_sent_all(
        &self,
    ) -> Result<Vec<([u8; 32], u64, [u8; 32])>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare("SELECT node_id, last_seq, last_root FROM witness_checkpoint_sent")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                let id: Vec<u8> = row.get(0)?;
                let seq: i64 = row.get(1)?;
                let root: Vec<u8> = row.get(2)?;
                Ok((id, seq, root))
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            let (id, seq, root) = r.map_err(|e| e.to_string())?;
            if id.len() != 32 || root.len() != 32 {
                return Err(
                    "stored witness-checkpoint-sent row is not 32-byte ids/roots"
                        .to_string(),
                );
            }
            let mut id_arr = [0u8; 32];
            let mut root_arr = [0u8; 32];
            id_arr.copy_from_slice(&id);
            root_arr.copy_from_slice(&root);
            out.push((id_arr, seq as u64, root_arr));
        }
        Ok(out)
    }

    /// Anti-entropy replicas (spec fleet_anti_entropy_spec.md).
    /// The digest of what this node holds of a peer's spine:
    /// (checkpoint_seq, leaf_count, root) in seq order.
    pub fn replica_digest(
        &self,
        peer_id: &[u8; 32],
    ) -> Result<Vec<(i64, i64, [u8; 32])>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT checkpoint_seq, head_json FROM peer_replica_checkpoints \
                 WHERE peer_id = ?1 ORDER BY checkpoint_seq ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![peer_id.as_slice()], |row| {
                let seq: i64 = row.get(0)?;
                let head_json: String = row.get(1)?;
                Ok((seq, head_json))
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            let (seq, head_json) = r.map_err(|e| e.to_string())?;
            let head: Value =
                serde_json::from_str(&head_json).map_err(|e| e.to_string())?;
            let leaf_count = head
                .get("leaf_count")
                .and_then(|v| v.as_i64())
                .ok_or_else(|| "replica checkpoint has no leaf_count".to_string())?;
            let root = head
                .get("root")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "replica checkpoint has no root".to_string())?;
            // The root is hex in Rust heads and base64 in Python
            // heads; a replica may hold either, and the digest
            // must read both.
            let arr = if let Some(decoded) = crate::gossip::hex32_decode(root) {
                decoded
            } else {
                let bytes = crate::base64_decode(root)
                    .map_err(|_| "replica checkpoint root is not hex or base64".to_string())?;
                if bytes.len() != 32 {
                    return Err("replica checkpoint root is not 32 bytes".to_string());
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                arr
            };
            out.push((seq, leaf_count, arr));
        }
        Ok(out)
    }

    /// Leaf hashes of a peer's replica, in seq order.
    pub fn replica_leaf_hashes(
        &self,
        peer_id: &[u8; 32],
    ) -> Result<Vec<[u8; 32]>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT leaf_hash FROM peer_replicas WHERE peer_id = ?1 \
                 ORDER BY leaf_seq ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![peer_id.as_slice()], |row| {
                let h: Vec<u8> = row.get(0)?;
                Ok(h)
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            let h = r.map_err(|e| e.to_string())?;
            if h.len() != 32 {
                return Err("stored replica leaf hash is not 32 bytes".to_string());
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&h);
            out.push(arr);
        }
        Ok(out)
    }

    /// Root of a peer's replica (Merkle root over its stored
    /// leaf hashes); the empty-tree hash when nothing is held.
    pub fn replica_root(&self, peer_id: &[u8; 32]) -> Result<[u8; 32], String> {
        let hashes = self.replica_leaf_hashes(peer_id)?;
        Ok(merkle_root(&hashes))
    }

    /// Store one replicated checkpoint head, verbatim. The
    /// checkpoint_seq is the peer's seq (1-based, cut order).
    /// The replica generation (see the replica_version field):
    /// every replica write bumps it, so the gossip receiver's
    /// membership cache can tell a stale union walk from a fresh one.
    pub fn replica_version(&self) -> u64 {
        self.replica_version.lock().map(|g| *g).unwrap_or(0)
    }

    pub fn record_replica_checkpoint(
        &self,
        peer_id: &[u8; 32],
        checkpoint_seq: i64,
        head: &Value,
    ) -> Result<(), String> {
        let head_json = serde_json::to_string(head).map_err(|e| e.to_string())?;
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        inner
            .conn
            .execute(
                "INSERT OR IGNORE INTO peer_replica_checkpoints \
                 (peer_id, checkpoint_seq, head_json) VALUES (?1, ?2, ?3)",
                params![peer_id.as_slice(), checkpoint_seq, head_json],
            )
            .map_err(|e| e.to_string())?;
        if let Ok(mut g) = self.replica_version.lock() {
            *g += 1;
        }
        Ok(())
    }

    /// Store one replicated leaf, verbatim, with its hash
    /// recomputed from the canonical bytes (never a carried
    /// hash). Idempotent: a re-delivered leaf is ignored.
    pub fn record_replica_leaf(
        &self,
        peer_id: &[u8; 32],
        leaf_seq: i64,
        leaf: &Value,
    ) -> Result<(), String> {
        let leaf_json = serde_json::to_string(leaf).map_err(|e| e.to_string())?;
        let h = leaf_hash(&canonical_bytes(&cval_from_json(leaf)));
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        inner
            .conn
            .execute(
                "INSERT OR IGNORE INTO peer_replicas \
                 (peer_id, leaf_seq, leaf_json, leaf_hash) VALUES (?1, ?2, ?3, ?4)",
                params![peer_id.as_slice(), leaf_seq, leaf_json, h.to_vec()],
            )
            .map_err(|e| e.to_string())?;
        if let Ok(mut g) = self.replica_version.lock() {
            *g += 1;
        }
        Ok(())
    }

    /// Every replicated checkpoint head of a peer, in seq order.
    pub fn replica_checkpoints(
        &self,
        peer_id: &[u8; 32],
    ) -> Result<Vec<(i64, Value)>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT checkpoint_seq, head_json FROM peer_replica_checkpoints \
                 WHERE peer_id = ?1 ORDER BY checkpoint_seq ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![peer_id.as_slice()], |row| {
                let seq: i64 = row.get(0)?;
                let head_json: String = row.get(1)?;
                Ok((seq, head_json))
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            let (seq, head_json) = r.map_err(|e| e.to_string())?;
            out.push((
                seq,
                serde_json::from_str(&head_json).map_err(|e| e.to_string())?,
            ));
        }
        Ok(out)
    }

    /// Every replicated leaf of a peer, in seq order.
    pub fn replica_leaves(
        &self,
        peer_id: &[u8; 32],
    ) -> Result<Vec<(i64, Value)>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT leaf_seq, leaf_json FROM peer_replicas \
                 WHERE peer_id = ?1 ORDER BY leaf_seq ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![peer_id.as_slice()], |row| {
                let seq: i64 = row.get(0)?;
                let leaf_json: String = row.get(1)?;
                Ok((seq, leaf_json))
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            let (seq, leaf_json) = r.map_err(|e| e.to_string())?;
            out.push((
                seq,
                serde_json::from_str(&leaf_json).map_err(|e| e.to_string())?,
            ));
        }
        Ok(out)
    }

    /// Peers this node holds any replica data for.
    pub fn replica_peers(&self) -> Result<Vec<[u8; 32]>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT DISTINCT peer_id FROM peer_replica_checkpoints \
                 UNION SELECT DISTINCT peer_id FROM peer_replicas",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                let id: Vec<u8> = row.get(0)?;
                Ok(id)
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            let id = r.map_err(|e| e.to_string())?;
            if id.len() != 32 {
                return Err("stored replica peer id is not 32 bytes".to_string());
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&id);
            out.push(arr);
        }
        Ok(out)
    }

    /// The sync status row for a peer, if any.
    /// Every sync_state row, for the GET /audit/sync status
    /// table (a peer can hold a fork record with no replica
    /// leaves yet, so the status table is not the replica
    /// peer list).
    pub fn sync_statuses(&self) -> Result<Vec<SyncStatus>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT peer_id, last_sync_unix, leaves_replicated, checkpoints_held, \
                 fork_head_json, last_failure FROM sync_state ORDER BY peer_id",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                let peer_blob: Vec<u8> = row.get(0)?;
                let mut peer_id = [0u8; 32];
                peer_id.copy_from_slice(&peer_blob);
                Ok(SyncStatus {
                    peer_id,
                    last_sync_unix: row.get(1)?,
                    leaves_replicated: row.get(2)?,
                    checkpoints_held: row.get(3)?,
                    fork_head_json: row.get(4)?,
                    last_failure: row.get(5)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())
    }

    pub fn sync_status(
        &self,
        peer_id: &[u8; 32],
    ) -> Result<Option<SyncStatus>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT last_sync_unix, leaves_replicated, checkpoints_held, \
                 fork_head_json, last_failure FROM sync_state WHERE peer_id = ?1",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query_map(params![peer_id.as_slice()], |row| {
                let last_sync_unix: i64 = row.get(0)?;
                let leaves_replicated: i64 = row.get(1)?;
                let checkpoints_held: i64 = row.get(2)?;
                let fork_head_json: Option<String> = row.get(3)?;
                let last_failure: Option<String> = row.get(4)?;
                Ok(SyncStatus {
                    peer_id: *peer_id,
                    last_sync_unix,
                    leaves_replicated,
                    checkpoints_held,
                    fork_head_json,
                    last_failure,
                })
            })
            .map_err(|e| e.to_string())?;
        match rows.next() {
            Some(Ok(s)) => Ok(Some(s)),
            Some(Err(e)) => Err(e.to_string()),
            None => Ok(None),
        }
    }

    /// Upsert the sync status row for a peer (mutable state,
    /// not evidence).
    pub fn record_sync_status(&self, status: &SyncStatus) -> Result<(), String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        inner
            .conn
            .execute(
                "INSERT INTO sync_state (peer_id, last_sync_unix, leaves_replicated, \
                 checkpoints_held, fork_head_json, last_failure) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                 ON CONFLICT(peer_id) DO UPDATE SET last_sync_unix = excluded.last_sync_unix, \
                 leaves_replicated = excluded.leaves_replicated, \
                 checkpoints_held = excluded.checkpoints_held, \
                 fork_head_json = excluded.fork_head_json, \
                 last_failure = excluded.last_failure",
                params![
                    status.peer_id.as_slice(),
                    status.last_sync_unix,
                    status.leaves_replicated,
                    status.checkpoints_held,
                    status.fork_head_json,
                    status.last_failure,
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Inclusion proof for a leaf against a PREFIX tree (the
    /// first `n` leaves), for sync offers: the proof must bind
    /// the leaf to its covering checkpoint's root, not to the
    /// current (longer) tree.
    pub fn inclusion_proof_at(
        &self,
        seq: usize,
        n: usize,
    ) -> Result<Vec<[u8; 32]>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        if seq >= n || n > inner.hashes.len() {
            return Err(format!(
                "inclusion proof at {} of {} leaves (have {})",
                seq,
                n,
                inner.hashes.len()
            ));
        }
        Ok(inclusion_proof(&inner.hashes[..n], seq))
    }

    /// Store one signed quarantine manifest (already signed
    /// by the caller) and denylist the source node, in one
    /// transaction: either both land or neither does.
    /// Returns the quarantine seq. The manifest JSON is
    /// stored verbatim: it is exactly what the auditor
    /// verifies, so it must not be re-serialized here.
    pub fn record_quarantine_and_deny(
        &self,
        manifest: &Value,
        source_node_id: &[u8; 32],
        envelope_seq: u64,
        denied_at_ns: u64,
    ) -> Result<i64, String> {
        let manifest_json = serde_json::to_string(manifest).map_err(|e| e.to_string())?;
        let mut inner = self.inner.lock().map_err(|e| e.to_string())?;
        inner
            .conn
            .execute_batch("BEGIN")
            .map_err(|e| e.to_string())?;
        let res = (|| -> Result<i64, String> {
            inner
                .conn
                .execute(
                    "INSERT INTO quarantines (manifest_json, source_node_id, envelope_seq) VALUES (?1, ?2, ?3)",
                    params![
                        manifest_json,
                        source_node_id.as_slice(),
                        envelope_seq as i64
                    ],
                )
                .map_err(|e| e.to_string())?;
            let seq = inner.conn.last_insert_rowid();
            inner
                .conn
                .execute(
                    "INSERT INTO gossip_denylist (node_id, denied_at_ns) VALUES (?1, ?2) \
                     ON CONFLICT(node_id) DO UPDATE SET denied_at_ns = excluded.denied_at_ns",
                    params![source_node_id.as_slice(), denied_at_ns as i64],
                )
                .map_err(|e| e.to_string())?;
            Ok(seq)
        })();
        match res {
            Ok(seq) => {
                inner
                    .conn
                    .execute_batch("COMMIT")
                    .map_err(|e| e.to_string())?;
                Ok(seq)
            }
            Err(e) => {
                let _ = inner.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// The latest quarantine manifest, if any.
    pub fn latest_quarantine(&self) -> Result<Option<(i64, Value)>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare("SELECT seq, manifest_json FROM quarantines ORDER BY seq DESC LIMIT 1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        let Some(row) = rows.next().map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let seq: i64 = row.get(0).map_err(|e| e.to_string())?;
        let manifest_json: String = row.get(1).map_err(|e| e.to_string())?;
        Ok(Some((
            seq,
            serde_json::from_str(&manifest_json).map_err(|e| e.to_string())?,
        )))
    }

    /// One quarantine manifest by its quarantine seq.
    pub fn quarantine_by_seq(&self, seq: i64) -> Result<Option<Value>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare("SELECT manifest_json FROM quarantines WHERE seq = ?1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query(params![seq]).map_err(|e| e.to_string())?;
        let Some(row) = rows.next().map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let manifest_json: String = row.get(0).map_err(|e| e.to_string())?;
        Ok(Some(
            serde_json::from_str(&manifest_json).map_err(|e| e.to_string())?,
        ))
    }

    /// Every quarantine manifest, in seq order. The
    /// evidence bundle filters these by the manifest's
    /// `quarantine_leaf_seq` against the checkpoint's
    /// leaf count.
    pub fn all_quarantines(&self) -> Result<Vec<(i64, Value)>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare("SELECT seq, manifest_json FROM quarantines ORDER BY seq ASC")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let seq: i64 = row.get(0).map_err(|e| e.to_string())?;
            let manifest_json: String = row.get(1).map_err(|e| e.to_string())?;
            out.push((
                seq,
                serde_json::from_str(&manifest_json).map_err(|e| e.to_string())?,
            ));
        }
        Ok(out)
    }

    /// The manifest already recorded for a (source node,
    /// envelope_seq) pair, if any. A retried divergence
    /// reuses it instead of recording a second leaf for the
    /// same envelope.
    pub fn quarantine_for(
        &self,
        source_node_id: &[u8; 32],
        envelope_seq: u64,
    ) -> Result<Option<(i64, Value)>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT seq, manifest_json FROM quarantines WHERE source_node_id = ?1 AND envelope_seq = ?2 ORDER BY seq DESC LIMIT 1",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query(params![source_node_id.as_slice(), envelope_seq as i64])
            .map_err(|e| e.to_string())?;
        let Some(row) = rows.next().map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let seq: i64 = row.get(0).map_err(|e| e.to_string())?;
        let manifest_json: String = row.get(1).map_err(|e| e.to_string())?;
        Ok(Some((
            seq,
            serde_json::from_str(&manifest_json).map_err(|e| e.to_string())?,
        )))
    }

    /// True when the source node is on the local denylist
    /// (a verified divergence was recorded for it).
    pub fn gossip_is_denied(&self, node_id: &[u8; 32]) -> Result<bool, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare("SELECT 1 FROM gossip_denylist WHERE node_id = ?1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query(params![node_id.as_slice()])
            .map_err(|e| e.to_string())?;
        Ok(rows.next().map_err(|e| e.to_string())?.is_some())
    }

    /// Record one verified peer attestation. True when
    /// the row is new; false when this (attester, suspect,
    /// failure_kind) was already counted — a duplicate
    /// counts once (INSERT OR IGNORE on the primary key).
    /// The signature is stored with the claim so the
    /// record is auditable, not just a count.
    pub fn attestation_record(
        &self,
        attester_id: &[u8; 32],
        suspect_id: &[u8; 32],
        failure_kind: &str,
        detail: &str,
        signature: &[u8; 64],
        issued_at_ns: u64,
        expires_at_ns: u64,
        attester_seq: u64,
        algorithm: u8,
        received_at_ns: u64,
    ) -> Result<bool, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let n = inner
            .conn
            .execute(
                "INSERT OR IGNORE INTO attestations (attester_id, suspect_id, failure_kind, detail, signature, issued_at_ns, expires_at_ns, attester_seq, algorithm, received_at_ns) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    attester_id.as_slice(),
                    suspect_id.as_slice(),
                    failure_kind,
                    detail,
                    signature.as_slice(),
                    issued_at_ns as i64,
                    expires_at_ns as i64,
                    attester_seq as i64,
                    algorithm as i64,
                    received_at_ns as i64
                ],
            )
            .map_err(|e| e.to_string())?;
        // Advance the per-attester last-seen seq in the
        // same lock hold, even when the row was a dedupe
        // drop: the seq state is the anti-replay defense,
        // independent of the row. MAX keeps it monotonic
        // under concurrent frames from one attester.
        inner
            .conn
            .execute(
                "INSERT INTO attestation_seqs (attester_id, last_seq) VALUES (?1, ?2) \
                 ON CONFLICT(attester_id) DO UPDATE SET last_seq = MAX(last_seq, excluded.last_seq)",
                params![attester_id.as_slice(), attester_seq as i64],
            )
            .map_err(|e| e.to_string())?;
        Ok(n == 1)
    }

    /// Operator clearing (roadmap 7 D1): delete one
    /// attester's records. The per-attester last-seen seq
    /// is deliberately NOT cleared — a replay after a
    /// clearing is rejected on seq. Returns the rows
    /// removed. (Previously this was raw SQL in the store
    /// test; the method is the clearing path.)
    pub fn clear_attestations_for(&self, attester_id: &[u8; 32]) -> Result<usize, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let n = inner
            .conn
            .execute(
                "DELETE FROM attestations WHERE attester_id = ?1",
                params![attester_id.as_slice()],
            )
            .map_err(|e| e.to_string())?;
        Ok(n)
    }

    /// The last attestation seq seen from an attester
    /// (roadmap 7 D1). None = never seen. This state
    /// survives clearing of the attestations table by
    /// design — it is the anti-replay defense.
    pub fn attestation_last_seq(&self, attester_id: &[u8; 32]) -> Result<Option<u64>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare("SELECT last_seq FROM attestation_seqs WHERE attester_id = ?1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query_map(params![attester_id.as_slice()], |row| row.get::<_, i64>(0))
            .map_err(|e| e.to_string())?;
        match rows.next() {
            Some(Ok(v)) => Ok(Some(v as u64)),
            Some(Err(e)) => Err(e.to_string()),
            None => Ok(None),
        }
    }

    /// Allocate the next attestation seq for the local
    /// node (roadmap 7 D1): last-seen own seq + 1,
    /// persisted at build time. Seqs start at 1. The
    /// read and the write hold one lock, so two
    /// concurrent allocations cannot return the same seq.
    pub fn next_attestation_seq(&self, own_id: &[u8; 32]) -> Result<u64, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let last: Option<i64> = inner
            .conn
            .query_row(
                "SELECT last_seq FROM attestation_seqs WHERE attester_id = ?1",
                params![own_id.as_slice()],
                |row| row.get(0),
            )
            .ok();
        let next = last.unwrap_or(0) + 1;
        inner
            .conn
            .execute(
                "INSERT INTO attestation_seqs (attester_id, last_seq) VALUES (?1, ?2) \
                 ON CONFLICT(attester_id) DO UPDATE SET last_seq = MAX(last_seq, excluded.last_seq)",
                params![own_id.as_slice(), next],
            )
            .map_err(|e| e.to_string())?;
        Ok(next as u64)
    }

    /// Every attester's last-seen seq, as hex id -> seq
    /// (roadmap 7 D4: the export carries this so a
    /// verifier can check freshness from the package
    /// alone).
    pub fn all_attestation_seqs(&self) -> Result<serde_json::Value, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare("SELECT attester_id, last_seq FROM attestation_seqs ORDER BY attester_id ASC")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        let mut out = serde_json::Map::new();
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let attester_id: Vec<u8> = row.get(0).map_err(|e| e.to_string())?;
            let last_seq: i64 = row.get(1).map_err(|e| e.to_string())?;
            if attester_id.len() != 32 {
                return Err("attestation seq row has a malformed node id".to_string());
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&attester_id);
            out.insert(crate::merkle::hex32(&arr), serde_json::json!(last_seq));
        }
        Ok(serde_json::Value::Object(out))
    }

    /// Distinct attesters counted against a suspect, over
    /// all failure kinds (Python parity: two kinds from
    /// the same attester count once).
    pub fn attestation_count(&self, suspect_id: &[u8; 32]) -> Result<usize, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT COUNT(DISTINCT attester_id) FROM attestations WHERE suspect_id = ?1",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query_map(params![suspect_id.as_slice()], |row| row.get::<_, i64>(0))
            .map_err(|e| e.to_string())?;
        match rows.next() {
            Some(Ok(v)) => Ok(v as usize),
            Some(Err(e)) => Err(e.to_string()),
            None => Ok(0),
        }
    }

    /// Every attestation record naming a suspect, in
    /// arrival order. The evidence bundle serves these
    /// for the suspects of the covered revocation leaves,
    /// with the signatures attached so a verifier can
    /// check each claim against the bundle's membership.
    /// Every attestation record, oldest first (Item 7, audit
    /// export). The records are evidence, not replay inputs:
    /// they carry no spine seq (see the export spec), so the
    /// package lists them raw and the replay does not feed
    /// them to the membership-attestation check.
    pub fn all_attestations(&self) -> Result<Vec<Value>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT attester_id, suspect_id, failure_kind, detail, signature, issued_at_ns, expires_at_ns, attester_seq, algorithm, received_at_ns \
                 FROM attestations ORDER BY received_at_ns ASC, attester_id ASC, failure_kind ASC",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let attester_id: Vec<u8> = row.get(0).map_err(|e| e.to_string())?;
            let suspect_id: Vec<u8> = row.get(1).map_err(|e| e.to_string())?;
            let failure_kind: String = row.get(2).map_err(|e| e.to_string())?;
            let detail: String = row.get(3).map_err(|e| e.to_string())?;
            let signature: Vec<u8> = row.get(4).map_err(|e| e.to_string())?;
            let issued_at_ns: i64 = row.get(5).map_err(|e| e.to_string())?;
            let expires_at_ns: i64 = row.get(6).map_err(|e| e.to_string())?;
            let attester_seq: i64 = row.get(7).map_err(|e| e.to_string())?;
            let algorithm: i64 = row.get(8).map_err(|e| e.to_string())?;
            let received_at_ns: i64 = row.get(9).map_err(|e| e.to_string())?;
            out.push(attestation_row_json(
                &attester_id,
                &suspect_id,
                &failure_kind,
                &detail,
                &signature,
                issued_at_ns,
                expires_at_ns,
                attester_seq,
                algorithm as u8,
                received_at_ns,
            )?);
        }
        Ok(out)
    }

    pub fn attestations_for(&self, suspect_id: &[u8; 32]) -> Result<Vec<Value>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT attester_id, suspect_id, failure_kind, detail, signature, issued_at_ns, expires_at_ns, attester_seq, algorithm, received_at_ns \
                 FROM attestations WHERE suspect_id = ?1 ORDER BY received_at_ns ASC, attester_id ASC, failure_kind ASC",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query(params![suspect_id.as_slice()])
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let attester_id: Vec<u8> = row.get(0).map_err(|e| e.to_string())?;
            let suspect_id: Vec<u8> = row.get(1).map_err(|e| e.to_string())?;
            let failure_kind: String = row.get(2).map_err(|e| e.to_string())?;
            let detail: String = row.get(3).map_err(|e| e.to_string())?;
            let signature: Vec<u8> = row.get(4).map_err(|e| e.to_string())?;
            let issued_at_ns: i64 = row.get(5).map_err(|e| e.to_string())?;
            let expires_at_ns: i64 = row.get(6).map_err(|e| e.to_string())?;
            let attester_seq: i64 = row.get(7).map_err(|e| e.to_string())?;
            let algorithm: i64 = row.get(8).map_err(|e| e.to_string())?;
            let received_at_ns: i64 = row.get(9).map_err(|e| e.to_string())?;
            out.push(attestation_row_json(
                &attester_id,
                &suspect_id,
                &failure_kind,
                &detail,
                &signature,
                issued_at_ns,
                expires_at_ns,
                attester_seq,
                algorithm as u8,
                received_at_ns,
            )?);
        }
        Ok(out)
    }

    /// The quorum-revocation manifest already recorded
    /// for a suspect, if any (kind "quorum_revocation").
    /// A retried threshold reuses it instead of recording
    /// a second leaf for the same suspect.
    pub fn quorum_revocation_for(
        &self,
        suspect_id: &[u8; 32],
    ) -> Result<Option<(i64, Value)>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT seq, manifest_json FROM quarantines WHERE source_node_id = ?1 ORDER BY seq DESC",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query(params![suspect_id.as_slice()])
            .map_err(|e| e.to_string())?;
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let seq: i64 = row.get(0).map_err(|e| e.to_string())?;
            let manifest_json: String = row.get(1).map_err(|e| e.to_string())?;
            let manifest: Value =
                serde_json::from_str(&manifest_json).map_err(|e| e.to_string())?;
            if manifest.get("kind").and_then(|v| v.as_str()) == Some("quorum_revocation") {
                return Ok(Some((seq, manifest)));
            }
        }
        Ok(None)
    }

    /// The GOSSIP_DIVERGENCE quarantine already recorded
    /// for a suspect, if any: the manifest, and the
    /// envelope_seq of the divergent envelope. This is
    /// the proof that this node independently verified
    /// the divergence — the gate for emitting an
    /// attestation about the suspect.
    pub fn divergence_quarantine_for(
        &self,
        suspect_id: &[u8; 32],
    ) -> Result<Option<(i64, Value, u64)>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        let mut stmt = inner
            .conn
            .prepare(
                "SELECT seq, manifest_json, envelope_seq FROM quarantines WHERE source_node_id = ?1 ORDER BY seq DESC",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query(params![suspect_id.as_slice()])
            .map_err(|e| e.to_string())?;
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let seq: i64 = row.get(0).map_err(|e| e.to_string())?;
            let manifest_json: String = row.get(1).map_err(|e| e.to_string())?;
            let envelope_seq: i64 = row.get(2).map_err(|e| e.to_string())?;
            let manifest: Value =
                serde_json::from_str(&manifest_json).map_err(|e| e.to_string())?;
            if manifest.get("kind").and_then(|v| v.as_str()) == Some("quarantine")
                && manifest.get("reason").and_then(|v| v.as_str())
                    == Some("GOSSIP_DIVERGENCE")
            {
                return Ok(Some((seq, manifest, envelope_seq as u64)));
            }
        }
        Ok(None)
    }

    /// Find a leaf by its Merkle leaf hash (hex). Used to resolve
    /// an override's target_leaf_hash against the spine.
    pub fn find_by_hash(&self, hash_hex: &str) -> Result<Option<(usize, Value)>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        for (seq, (leaf, h)) in inner.leaves.iter().zip(inner.hashes.iter()).enumerate() {
            if crate::merkle::hex32(h) == hash_hex {
                return Ok(Some((seq, leaf.clone())));
            }
        }
        Ok(None)
    }

    pub fn inclusion_proof(&self, seq: usize) -> Result<Vec<[u8; 32]>, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        if seq >= inner.hashes.len() {
            return Err(format!("no leaf at seq {}", seq));
        }
        Ok(inclusion_proof(&inner.hashes, seq))
    }

    /// Recompute every leaf hash from the stored JSON and the
    /// root from the hashes. True only if the store is intact.
    pub fn verify(&self) -> Result<bool, String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        for (leaf, h) in inner.leaves.iter().zip(inner.hashes.iter()) {
            if leaf_hash(&canonical_bytes(&cval_from_json(leaf))) != *h {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tmp_path(name: &str) -> String {
        format!("/tmp/il2_rs_store_{}.db", name)
    }

    #[test]
    fn append_root_proof_and_reopen() {
        let path = tmp_path("basic");
        let _ = std::fs::remove_file(&path);
        let store = AuditStore::open(&path).unwrap();
        let s0 = store.append(json!({"event": "DECISION", "decision": "ALLOW"})).unwrap();
        let s1 = store.append(json!({"event": "DECISION", "decision": "FLAG"})).unwrap();
        assert_eq!((s0, s1), (0, 1));
        assert_eq!(store.leaf_count().unwrap(), 2);
        assert_eq!(store.leaf(1).unwrap()["decision"], "FLAG");
        assert!(store.verify().unwrap());
        let root = store.root().unwrap();
        let proof = store.inclusion_proof(1).unwrap();
        let leaf1_hash = leaf_hash(&canonical_bytes(&cval_from_json(&store.leaf(1).unwrap())));
        assert!(crate::merkle::verify_inclusion(&leaf1_hash, 1, 2, &proof, &root));
        drop(store);
        // Reopen: the spine survives, seq continues.
        let store2 = AuditStore::open(&path).unwrap();
        assert_eq!(store2.leaf_count().unwrap(), 2);
        assert_eq!(store2.root().unwrap(), root);
        assert_eq!(
            store2.append(json!({"event": "DECISION", "decision": "DENY"})).unwrap(),
            2
        );
        assert!(store2.verify().unwrap());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn triggers_reject_update_and_delete() {
        let path = tmp_path("triggers");
        let _ = std::fs::remove_file(&path);
        let store = AuditStore::open(&path).unwrap();
        store.append(json!({"event": "DECISION"})).unwrap();
        let inner = store.inner.lock().unwrap();
        let upd = inner
            .conn
            .execute("UPDATE leaves SET leaf_json='{}' WHERE seq=0", []);
        assert!(upd.is_err());
        assert!(upd.unwrap_err().to_string().contains("append-only"));
        let del = inner.conn.execute("DELETE FROM leaves WHERE seq=0", []);
        assert!(del.is_err());
        assert!(del.unwrap_err().to_string().contains("append-only"));
        drop(inner);
        assert_eq!(store.leaf_count().unwrap(), 1);
        assert!(store.verify().unwrap());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn leaf_hash_matches_python_for_same_leaf() {
        // The Python store hashes canonical_bytes(leaf); the Rust
        // store must produce the identical hash for the identical
        // leaf dict (seq assigned by append, sorted keys).
        let path = tmp_path("pyhash");
        let _ = std::fs::remove_file(&path);
        let store = AuditStore::open(&path).unwrap();
        store
            .append(json!({"event": "DECISION", "decision": "ALLOW", "distance": 0.3}))
            .unwrap();
        let leaf = store.leaf(0).unwrap();
        let h = leaf_hash(&canonical_bytes(&cval_from_json(&leaf)));
        // Independent check: recompute with Python's rules via the
        // golden canonical form (keys sorted, floats 6dp, newline).
        let expected = "{\"decision\":\"ALLOW\",\"distance\":0.3,\"event\":\"DECISION\",\"seq\":0}\n";
        assert_eq!(leaf_hash(expected.as_bytes()), h);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn attestations_record_count_dedupe_and_reopen() {
        let path = tmp_path("attestations");
        let _ = std::fs::remove_file(&path);
        let store = AuditStore::open(&path).unwrap();
        let attester_a = [0x51; 32];
        let attester_b = [0x52; 32];
        let suspect = [0x22; 32];
        assert_eq!(store.attestation_count(&suspect).unwrap(), 0);
        // First record from A: new.
        assert!(store
            .attestation_record(
                &attester_a, &suspect, "consistency", "99:2", &[0xAA; 64],
                100, 100 + 86_400_000_000_000, 1, 1, 100
            )
            .unwrap());
        assert_eq!(store.attestation_count(&suspect).unwrap(), 1);
        assert_eq!(store.attestation_last_seq(&attester_a).unwrap(), Some(1));
        // Duplicate (same attester, suspect, kind): not new
        // — but the seq still advances: the seq state is
        // the anti-replay defense, independent of the row.
        assert!(!store
            .attestation_record(
                &attester_a, &suspect, "consistency", "99:2", &[0xAA; 64],
                101, 101 + 86_400_000_000_000, 2, 1, 101
            )
            .unwrap());
        assert_eq!(store.attestation_count(&suspect).unwrap(), 1);
        assert_eq!(store.attestation_last_seq(&attester_a).unwrap(), Some(2));
        // A second kind from A: new row, but the distinct
        // attester count stays 1 (Python parity).
        assert!(store
            .attestation_record(
                &attester_a,
                &suspect,
                "bad_signature",
                "99:2",
                &[0xAB; 64],
                102, 102 + 86_400_000_000_000, 3, 1, 102
            )
            .unwrap());
        assert_eq!(store.attestation_count(&suspect).unwrap(), 1);
        assert_eq!(store.attestation_last_seq(&attester_a).unwrap(), Some(3));
        // B attesting: the count rises to 2.
        assert!(store
            .attestation_record(
                &attester_b, &suspect, "consistency", "99:2", &[0xAC; 64],
                103, 103 + 86_400_000_000_000, 1, 1, 103
            )
            .unwrap());
        assert_eq!(store.attestation_count(&suspect).unwrap(), 2);
        assert_eq!(store.attestation_last_seq(&attester_b).unwrap(), Some(1));
        // A different suspect is counted separately.
        assert_eq!(store.attestation_count(&[0x23; 32]).unwrap(), 0);
        // The attestations table is mutable peer state, not
        // evidence: UPDATE/DELETE are allowed (no triggers).
        // (Only the spine leaves, checkpoints, anchors and
        // quarantine manifests are append-only.)
        let inner = store.inner.lock().unwrap();
        let del = inner.conn.execute(
            "DELETE FROM attestations WHERE attester_id = ?1",
            [attester_b.as_slice()],
        );
        assert!(del.is_ok());
        drop(inner);
        assert_eq!(store.attestation_count(&suspect).unwrap(), 1);
        // Roadmap 7 D1: the seq survives the clearing —
        // a replay of B's frame is rejected on seq even
        // though the row is gone (see the gossip test).
        assert_eq!(store.attestation_last_seq(&attester_b).unwrap(), Some(1));
        assert_eq!(store.attestation_last_seq(&attester_a).unwrap(), Some(3));
        // Reopen: the remaining count survives.
        drop(store);
        let store2 = AuditStore::open(&path).unwrap();
        assert_eq!(store2.attestation_count(&suspect).unwrap(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn attestations_table_migrates_from_pre_freshness_schema() {
        // Build an old-schema DB by hand (pre-roadmap-7
        // columns only), then open it the normal way.
        let path = tmp_path("attestations_migrate");
        let _ = std::fs::remove_file(&path);
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE attestations (
                    attester_id BLOB NOT NULL,
                    suspect_id BLOB NOT NULL,
                    failure_kind TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    signature BLOB NOT NULL,
                    received_at_ns INTEGER NOT NULL,
                    PRIMARY KEY (attester_id, suspect_id, failure_kind)
                );",
            )
            .unwrap();
            let attester: [u8; 32] = [0x51; 32];
            let suspect: [u8; 32] = [0x22; 32];
            let sig: [u8; 64] = [0xAA; 64];
            conn.execute(
                "INSERT INTO attestations VALUES (?1, ?2, 'consistency', '99:2', ?3, 100)",
                params![attester.as_slice(), suspect.as_slice(), sig.as_slice()],
            )
            .unwrap();
        }
        let store = AuditStore::open(&path).unwrap();
        let rows = store.all_attestations().unwrap();
        assert_eq!(rows.len(), 1);
        // Migrated defaults: seq 0 (never batch-anchored),
        // algorithm ed25519.
        assert_eq!(rows[0]["attester_seq"], 0);
        assert_eq!(rows[0]["algorithm_id"], "ed25519");
        // New records write fine against the migrated table.
        assert!(store
            .attestation_record(
                &[0x52; 32],
                &[0x22; 32],
                "consistency",
                "99:2",
                &[0xAB; 64],
                200,
                200 + 86_400_000_000_000,
                1,
                1,
                200
            )
            .unwrap());
        assert_eq!(store.all_attestations().unwrap().len(), 2);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn quarantine_manifest_and_denylist_round_trip() {
        let path = tmp_path("quarantine");
        let _ = std::fs::remove_file(&path);
        let store = AuditStore::open(&path).unwrap();
        assert!(store.latest_quarantine().unwrap().is_none());
        assert!(!store.gossip_is_denied(&[0x01; 32]).unwrap());
        assert!(store.quarantine_for(&[0x01; 32], 7).unwrap().is_none());
        let manifest = json!({"kind": "quarantine", "source_envelope_seq": 7});
        let seq = store
            .record_quarantine_and_deny(&manifest, &[0x01; 32], 7, 1_700_000_000_000_000_000)
            .unwrap();
        assert_eq!(seq, 1);
        assert!(store.gossip_is_denied(&[0x01; 32]).unwrap());
        assert!(!store.gossip_is_denied(&[0x02; 32]).unwrap());
        let (latest_seq, latest) = store.latest_quarantine().unwrap().unwrap();
        assert_eq!(latest_seq, 1);
        assert_eq!(latest["kind"], "quarantine");
        assert_eq!(
            store.quarantine_by_seq(1).unwrap().unwrap()["source_envelope_seq"],
            7
        );
        assert!(store.quarantine_by_seq(2).unwrap().is_none());
        let (for_seq, _) = store.quarantine_for(&[0x01; 32], 7).unwrap().unwrap();
        assert_eq!(for_seq, 1);
        assert!(store.quarantine_for(&[0x01; 32], 8).unwrap().is_none());
        // The quarantines table is append-only: UPDATE/DELETE raise.
        let inner = store.inner.lock().unwrap();
        let upd = inner
            .conn
            .execute("UPDATE quarantines SET manifest_json='{}' WHERE seq=1", []);
        assert!(upd.is_err());
        assert!(upd.unwrap_err().to_string().contains("append-only"));
        let del = inner.conn.execute("DELETE FROM quarantines WHERE seq=1", []);
        assert!(del.is_err());
        assert!(del.unwrap_err().to_string().contains("append-only"));
        drop(inner);
        // Reopen: the manifest and the denylist survive.
        drop(store);
        let store2 = AuditStore::open(&path).unwrap();
        assert!(store2.latest_quarantine().unwrap().is_some());
        assert!(store2.gossip_is_denied(&[0x01; 32]).unwrap());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn witness_peers_round_trip() {
        let path = tmp_path("witness_peers");
        let _ = std::fs::remove_file(&path);
        let store = AuditStore::open(&path).unwrap();
        assert!(store.witness_last_seen(&[0x01; 32]).unwrap().is_none());
        assert!(store.witness_head_at(&[0x01; 32], 5).unwrap().is_none());
        store
            .witness_set_last_seen(&[0x01; 32], 5, &[0xAA; 32])
            .unwrap();
        assert_eq!(
            store.witness_last_seen(&[0x01; 32]).unwrap(),
            Some((5, [0xAA; 32]))
        );
        assert_eq!(
            store.witness_head_at(&[0x01; 32], 5).unwrap(),
            Some([0xAA; 32])
        );
        // A higher count appends to the window; the old
        // head stays addressable by count.
        store
            .witness_set_last_seen(&[0x01; 32], 9, &[0xBB; 32])
            .unwrap();
        assert_eq!(
            store.witness_last_seen(&[0x01; 32]).unwrap(),
            Some((9, [0xBB; 32]))
        );
        assert_eq!(
            store.witness_head_at(&[0x01; 32], 5).unwrap(),
            Some([0xAA; 32])
        );
        assert!(store.witness_last_seen(&[0x02; 32]).unwrap().is_none());
        // The window prunes to the newest WITNESS_WINDOW
        // heads: fill it past the cap and check the oldest
        // is gone while the newest 64 remain.
        for seq in 10..=80u64 {
            store
                .witness_set_last_seen(&[0x01; 32], seq, &[0xCC; 32])
                .unwrap();
        }
        assert_eq!(store.witness_head_count(&[0x01; 32]).unwrap(), WITNESS_WINDOW);
        assert_eq!(
            store.witness_last_seen(&[0x01; 32]).unwrap(),
            Some((80, [0xCC; 32]))
        );
        assert!(store.witness_head_at(&[0x01; 32], 5).unwrap().is_none());
        assert!(store.witness_head_at(&[0x01; 32], 16).unwrap().is_none());
        assert_eq!(
            store.witness_head_at(&[0x01; 32], 17).unwrap(),
            Some([0xCC; 32])
        );
        // Accepted-sent heads: forward-only, per peer.
        assert!(store.witness_sent_last(&[0x02; 32]).unwrap().is_none());
        store.witness_set_sent(&[0x02; 32], 3, &[0x11; 32]).unwrap();
        assert_eq!(
            store.witness_sent_last(&[0x02; 32]).unwrap(),
            Some((3, [0x11; 32]))
        );
        // A stale (older) update is a no-op.
        store.witness_set_sent(&[0x02; 32], 2, &[0x22; 32]).unwrap();
        assert_eq!(
            store.witness_sent_last(&[0x02; 32]).unwrap(),
            Some((3, [0x11; 32]))
        );
        store.witness_set_sent(&[0x02; 32], 7, &[0x33; 32]).unwrap();
        assert_eq!(store.witness_sent_all().unwrap().len(), 1);
        // Accepted CHECKPOINT heads (2026-11-22, roadmap 9
        // gate run 2): same forward-only rule, separate
        // table — a non-checkpoint acceptance never lands
        // here, so the export's quorum view cannot freeze
        // at a non-checkpoint head.
        assert!(store.witness_checkpoint_sent_all().unwrap().is_empty());
        store
            .witness_set_checkpoint_sent(&[0x02; 32], 4, &[0x44; 32])
            .unwrap();
        assert_eq!(
            store.witness_checkpoint_sent_all().unwrap(),
            vec![([0x02; 32], 4, [0x44; 32])]
        );
        store
            .witness_set_checkpoint_sent(&[0x02; 32], 3, &[0x55; 32])
            .unwrap();
        assert_eq!(
            store.witness_checkpoint_sent_all().unwrap(),
            vec![([0x02; 32], 4, [0x44; 32])]
        );
        store
            .witness_set_checkpoint_sent(&[0x02; 32], 8, &[0x66; 32])
            .unwrap();
        assert_eq!(
            store.witness_checkpoint_sent_all().unwrap(),
            vec![([0x02; 32], 8, [0x66; 32])]
        );
        // Reopen: the window and the sent heads survive.
        drop(store);
        let store2 = AuditStore::open(&path).unwrap();
        assert_eq!(
            store2.witness_last_seen(&[0x01; 32]).unwrap(),
            Some((80, [0xCC; 32]))
        );
        assert_eq!(
            store2.witness_sent_last(&[0x02; 32]).unwrap(),
            Some((7, [0x33; 32]))
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn commit_hook_fires_on_append_with_event_count_root() {
        use std::sync::{Arc as StdArc, Mutex as StdMutex};
        let path = tmp_path("commit_hook");
        let _ = std::fs::remove_file(&path);
        let store = AuditStore::open(&path).unwrap();
        let seen: StdArc<StdMutex<Vec<(String, usize, [u8; 32])>>> =
            StdArc::new(StdMutex::new(Vec::new()));
        let seen2 = StdArc::clone(&seen);
        store.set_commit_hook(Box::new(move |event, count, root| {
            seen2.lock().unwrap().push((event.to_string(), count, root));
        }));
        let seq = store
            .append(json!({"event": "DECISION", "decision": "ALLOW"}))
            .unwrap();
        assert_eq!(seq, 0);
        let root = store.root().unwrap();
        let fired = seen.lock().unwrap();
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].0, "DECISION");
        assert_eq!(fired[0].1, 1);
        assert_eq!(fired[0].2, root);
        drop(fired);
        // A panicking hook must not fail the append.
        store.set_commit_hook(Box::new(|_, _, _| panic!("hook boom")));
        assert_eq!(
            store
                .append(json!({"event": "MARKED", "decision": "MARKED"}))
                .unwrap(),
            1
        );
        assert_eq!(store.leaf_count().unwrap(), 2);
        let _ = std::fs::remove_file(&path);
    }
    #[test]
    fn witness_skeleton_lands_after_the_tsa_row() {
        // Regression (Item 5 live run): cut_checkpoint writes
        // the TSA receipts row BEFORE the witness hook runs,
        // so the skeleton upsert must fill the witness column
        // of the existing row — a plain INSERT OR IGNORE
        // silently dropped it, and the merge then invented
        // required 1 / previous null.
        let path = tmp_path("witness_skeleton");
        let _ = std::fs::remove_file(&path);
        let store = AuditStore::open(&path).unwrap();
        store
            .record_checkpoint_receipts(1, Some("{\"tokens\": []}"), None)
            .unwrap();
        store
            .init_witness_receipt(1, 2, &"ab".repeat(32), Some(&"cd".repeat(32)))
            .unwrap();
        let (tsa, wit) = store.checkpoint_receipts(1).unwrap().unwrap();
        assert!(tsa.is_some(), "TSA tokens must survive the skeleton upsert");
        let skeleton: serde_json::Value =
            serde_json::from_str(&wit.unwrap()).unwrap();
        assert_eq!(skeleton["required_witnesses"], 2);
        assert_eq!(skeleton["witness_hash"], "ab".repeat(32));
        assert_eq!(skeleton["previous_witness_hash"], "cd".repeat(32));
        assert_eq!(skeleton["successful_witnesses"], json!([]));
        // A second init must not clobber a receipt that
        // already arrived.
        store
            .record_witness_receipt(
                1,
                "rekor",
                &json!({"backend": "rekor", "witness_hash": "ab".repeat(32)}).to_string(),
            )
            .unwrap();
        store
            .init_witness_receipt(1, 2, &"ab".repeat(32), Some(&"cd".repeat(32)))
            .unwrap();
        let (_, wit) = store.checkpoint_receipts(1).unwrap().unwrap();
        let merged: serde_json::Value =
            serde_json::from_str(&wit.unwrap()).unwrap();
        assert_eq!(merged["successful_witnesses"], json!(["rekor"]));
        let _ = std::fs::remove_file(&path);
    }
}
