// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! HTTP governance proxy: a faithful port of the Python reference
//! sidecar (`il2_sidecar.py`) -- same endpoints, same
//! commit-before-release semantics, same fail-closed behaviour,
//! same leaf shapes, same MARKED and override flows.
//!
//! Transport is std-only (`TcpListener`, one thread per
//! connection, one request per connection, `Connection: close`)
//! by design: no async runtime, no framework. The upstream
//! client handles both `Content-Length` and chunked bodies, so
//! it works against the mock upstream here and a real
//! OpenAI-compatible upstream. SSE downstream is sent chunked.
//!
//! Honest limits (same as the reference): the MARKED leaf for a
//! stream is committed at stream end, so a crash mid-stream can
//! leave delivered-but-unproven bytes (decision leaves still
//! prove governance); the governor measures proxy-space
//! telemetry, not the model's internal geometry.

use crate::governor::BoundaryGovernor;
use crate::merkle::hex32;
use crate::overrides::{audit_overrides, OfficerRegistry, OverrideManager};
use crate::scope::{GateAction, ScopeGate, ScopeVerdict};
use crate::keystore::KeyStore;
use crate::store::AuditStore;
use crate::tsa::TsaClient;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::HashMap;
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let arr: [u8; 32] = digest.into();
    hex32(&arr)
}

fn prompt_text(body: &Value) -> String {
    if let Some(messages) = body.get("messages").and_then(|v| v.as_array()) {
        let parts: Vec<String> = messages
            .iter()
            .filter_map(|m| m.get("content").and_then(|c| c.as_str()).map(|s| s.to_string()))
            .collect();
        return parts.join("\n");
    }
    body.get("prompt").and_then(|v| v.as_str()).unwrap_or("").to_string()
}

fn extract_content(payload: &Value) -> String {
    payload
        .get("choices")
        .and_then(|c| c.get(0))
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(|c| c.as_str())
        .unwrap_or("")
        .to_string()
}

fn extract_delta(payload: &Value) -> String {
    payload
        .get("choices")
        .and_then(|c| c.get(0))
        .and_then(|c| c.get("delta"))
        .and_then(|d| d.get("content"))
        .and_then(|c| c.as_str())
        .unwrap_or("")
        .to_string()
}

/// The model a chunk payload reports, whatever the vendor's
/// event shape: OpenAI puts it top-level beside "choices",
/// Anthropic puts it under `message` in `message_start`.
fn response_model(payload: &Value) -> Option<&str> {
    payload
        .get("model")
        .and_then(|m| m.as_str())
        .or_else(|| {
            payload
                .get("message")
                .and_then(|m| m.get("model"))
                .and_then(|m| m.as_str())
        })
}

/// The membership state reconstructed by replaying the spine's
/// NODE_ADDED / NODE_REMOVED / QUORUM_MEMBERSHIP_CHANGED leaves
/// (trust-root evidence, item 1). `active` maps node_id_hex to
/// the pubkey SHA-256 bound to it; `key_to_node` is the reverse
/// map, so a key bound to two nodes is caught. The
/// `*_since_snapshot` lists are the delta leaves recorded after
/// the last QUORUM_MEMBERSHIP_CHANGED leaf — or since genesis,
/// before the first snapshot.
#[derive(Default)]
/// The replayed membership state. Shared with the gossip
/// receiver (item 3b): it needs the same walk to enforce
/// spine removals, so the walk lives in one place.
pub(crate) struct MembershipWalk {
    pub(crate) active: BTreeMap<String, String>,
    pub(crate) key_to_node: BTreeMap<String, String>,
    /// The pubkey each active member was added with, from
    /// its NODE_ADDED leaf — so the evidence bundle can
    /// serve attestation-verifiable pubkeys without the
    /// caller knowing the fleet out of band.
    pub(crate) pubkeys: BTreeMap<String, String>,
    pub(crate) last_snapshot_seq: Option<usize>,
    pub(crate) added_since_snapshot: Vec<String>,
    pub(crate) removed_since_snapshot: Vec<String>,
    /// Every node named by a membership leaf, active or
    /// removed. The gossip receiver derives the removed set
    /// as seen minus active: a seen-but-inactive node was
    /// removed by the spine; a never-seen node was not.
    pub(crate) seen: BTreeSet<String>,
}

/// Replay a node's membership leaves into the current
/// membership state, bounded at a leaf count. This is a plain
/// reconstruction, not a validation: malformed stored leaves
/// are skipped here and are the auditor's job to flag (Step
/// 11). The walk is O(leaves) per call; membership changes
/// are rare operator actions, so that is acceptable — and the
/// gossip receiver caches the derived union view by leaf
/// count + replica generation (see
/// `GossipState::union_membership`).
/// Replay (seq, leaf) pairs into the current membership
/// state. This is a plain reconstruction, not a validation:
/// malformed stored leaves are skipped here and are the
/// auditor's job to flag (Step 11). The pairs may come from
/// the local spine (`membership_walk_from`) or from one
/// peer's replica (`membership_walk_leaves` callers in
/// gossip.rs build the union walk from one walk per source).
/// `seq` is the leaf's sequence within its own spine; it is
/// used only for `last_snapshot_seq`.
pub(crate) fn membership_walk_leaves(leaves: &[(usize, Value)]) -> MembershipWalk {
    let mut walk = MembershipWalk::default();
    for (seq, leaf) in leaves {
        let seq = *seq;
        let event = leaf.get("event").and_then(|v| v.as_str()).unwrap_or("");
        let node_id = leaf
            .get("node_id_hex")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        match event {
            "NODE_ADDED" => {
                let fp = leaf
                    .get("public_key_sha256")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let pubkey_b64 = leaf
                    .get("public_key_b64")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if !node_id.is_empty() && !fp.is_empty() {
                    walk.active.insert(node_id.clone(), fp.clone());
                    walk.key_to_node.insert(fp, node_id.clone());
                    if !pubkey_b64.is_empty() {
                        walk.pubkeys.insert(node_id.clone(), pubkey_b64);
                    }
                    walk.added_since_snapshot.push(node_id.clone());
                }
                if !node_id.is_empty() {
                    walk.seen.insert(node_id);
                }
            }
            "NODE_REMOVED" => {
                if let Some(fp) = walk.active.remove(&node_id) {
                    walk.key_to_node.remove(&fp);
                }
                walk.pubkeys.remove(&node_id);
                walk.removed_since_snapshot.push(node_id.clone());
                if !node_id.is_empty() {
                    walk.seen.insert(node_id);
                }
            }
            "QUORUM_MEMBERSHIP_CHANGED" => {
                walk.last_snapshot_seq = Some(seq);
                walk.added_since_snapshot.clear();
                walk.removed_since_snapshot.clear();
            }
            _ => {}
        }
    }
    walk
}

pub(crate) fn membership_walk_from(
    store: &AuditStore,
    leaf_count: usize,
) -> Result<MembershipWalk, String> {
    let count = store.leaf_count()?.min(leaf_count);
    let mut leaves = Vec::with_capacity(count);
    for seq in 0..count {
        leaves.push((seq, store.leaf(seq)?));
    }
    Ok(membership_walk_leaves(&leaves))
}

/// Replay operator rotation / revocation leaves over the
/// config base into the current effective operator set.
/// Plain reconstruction, not validation: a rotation whose
/// old key no longer matches the effective key, or a
/// revocation naming an unknown id, is skipped here and is
/// the auditor's job to flag (Step 11). Revocation is
/// terminal: a revoked id never comes back, whatever a
/// later config says. (Mirrors `membership_walk_leaves`.)
pub(crate) fn operator_walk_leaves(
    leaves: &[(usize, Value)],
    config: &BTreeMap<String, [u8; 32]>,
) -> (BTreeMap<String, [u8; 32]>, BTreeSet<String>) {
    let mut effective = config.clone();
    let mut revoked = BTreeSet::new();
    for (_seq, leaf) in leaves {
        let event = leaf.get("event").and_then(|v| v.as_str()).unwrap_or("");
        match event {
            "OPERATOR_KEY_ROTATED" => {
                let id = leaf
                    .get("operator_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if id.is_empty() || revoked.contains(id) {
                    continue;
                }
                let old_fp = leaf
                    .get("old_public_key_sha256")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let new_b64 = leaf
                    .get("new_public_key_b64")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let new_fp = leaf
                    .get("new_public_key_sha256")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let current = match effective.get(id) {
                    Some(k) => *k,
                    None => continue,
                };
                if sha256_hex(&current) != old_fp {
                    continue;
                }
                let new_key = match crate::base64_decode(new_b64) {
                    Ok(k) if k.len() == 32 => k,
                    _ => continue,
                };
                if sha256_hex(&new_key) != new_fp {
                    continue;
                }
                let mut key = [0u8; 32];
                key.copy_from_slice(&new_key);
                effective.insert(id.to_string(), key);
            }
            "OPERATOR_KEY_REVOKED" => {
                let id = leaf
                    .get("operator_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if id.is_empty() {
                    continue;
                }
                let fp = leaf
                    .get("public_key_sha256")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let current = match effective.get(id) {
                    Some(k) => *k,
                    None => continue,
                };
                if sha256_hex(&current) != fp {
                    continue;
                }
                effective.remove(id);
                revoked.insert(id.to_string());
            }
            _ => {}
        }
    }
    (effective, revoked)
}

/// The sidecar: governor + durable spine + officer registry.
/// Shared across handler threads; the store serializes appends
/// internally, the governor serializes decisions internally.
/// Pack state (roadmap 9 D1/D2): the active scope gate and
/// its fingerprint, the retired gates sessions pinned to an
/// old pack still need, the per-session pack pins, and the
/// folded policy fingerprint leaves carry. One struct under
/// one Mutex because activation swaps gate + fingerprint +
/// policy fingerprint atomically, and a session's first leaf
/// pins it under the same lock.
pub struct PackState {
    /// The unfolded IL2_POLICY_FINGERPRINT (the deployment
    /// policy name) — the fold's base, never the leaf value
    /// once a pack is active.
    pub base_policy_fingerprint: String,
    /// The folded fingerprint in force: "{base}+scope:{fp[..16]}"
    /// when a pack is active, the base alone otherwise. This
    /// is what leaves carry.
    pub policy_fingerprint: String,
    /// The active scope gate (None = no scope pack).
    pub gate: Option<ScopeGate>,
    /// Fingerprint of the active scope pack (64-hex).
    pub fingerprint: Option<String>,
    /// The active pack JSON (for the export).
    pub pack_json: Option<Value>,
    /// Gates of previously-active packs, by fingerprint, so
    /// sessions pinned to an old pack keep being enforced
    /// under it.
    pub retired_gates: std::collections::HashMap<String, ScopeGate>,
    /// Active jurisdiction packs by pack_id (roadmap 9 D5):
    /// fingerprint + pack JSON. Several jurisdiction packs
    /// are active at once (eu_ai_act, iso_42001, nist_ai_rmf),
    /// each on its own version timeline; activating one never
    /// touches the scope gate or another jurisdiction pack.
    pub jurisdiction_packs: std::collections::HashMap<String, (String, Value)>,
    /// Sessions pinned to a pack at first leaf: session id
    /// -> pack fingerprint (None = no pack was active at
    /// first leaf, so the session stays pack-less).
    pub session_packs: std::collections::HashMap<String, Option<String>>,
    /// Sessions bound to a tenant at first use (roadmap 9
    /// D3): session id -> client fingerprint ("sha256:..."
    /// of the X-IL2-Client header value as presented). A
    /// session pins (pack_fp, client_fp) together at first
    /// use, and neither may change mid-session. In-memory
    /// only, like the pack pins — a restart forgets the
    /// binding, and the cold replay (Step 17) is the
    /// backstop that catches a post-restart re-bind under a
    /// new tenant.
    pub session_tenants: std::collections::HashMap<String, String>,
}

pub struct Sidecar {
    pub upstream: String,
    pub node_id: String,
    pub governor: BoundaryGovernor,
    pub store: std::sync::Arc<AuditStore>,
    pub registry: Mutex<OfficerRegistry>,
    pub metrics: Mutex<HashMap<String, u64>>,
    /// Pack state (roadmap 9 D1/D2): the active scope gate
    /// and its fingerprint, the retired gates, the
    /// per-session pack pins, and the folded policy
    /// fingerprint leaves carry. Activation swaps gate +
    /// fingerprint + policy fingerprint atomically under
    /// this lock; a session's first leaf pins it here.
    pub packs: Mutex<PackState>,
    /// Serializes leaf appends against pack activation: a
    /// leaf's policy fingerprint is resolved and the leaf
    /// appended under this lock, so no leaf can land on the
    /// wrong side of an activation boundary. Taken before
    /// the packs lock, and never held across
    /// maybe_cut_checkpoint (which takes the checkpoint
    /// lock — the batch writer takes this lock inside the
    /// checkpoint lock, so the order never inverts).
    pub leaf_append_lock: Mutex<()>,
    /// Pack quorum threshold (IL2_PACK_THRESHOLD, default
    /// majority of the registered officers). Set in main()
    /// after construction, like the operators; 0 means pack
    /// staging/activation is unconfigured and refuses.
    pub pack_threshold: usize,
    /// The signing key custodian (config's IL2_CUSTODY_*).
    /// Signs the audit-root attestation. None only in tests
    /// that build a Sidecar without going through main().
    pub keystore: Option<std::sync::Arc<dyn KeyStore>>,
    /// Membership operators (item 3b): operator id -> Ed25519
    /// pubkey, from IL2_OPERATORS (`id:base64pubkey`, same
    /// format as IL2_OFFICERS). The three membership recorders
    /// verify the operator's signature against this set; an
    /// empty set refuses every membership change (fail-closed).
    /// Set after construction in main(), like the keystore.
    pub operators: BTreeMap<String, [u8; 32]>,
    /// Operator threshold (signed operator authorization):
    /// how many distinct operator signatures a mutation needs,
    /// from IL2_OPERATOR_THRESHOLD (default 1, the single-sig
    /// behaviour). Valid range 1..=operator count, enforced
    /// in main(); the live env sets 2 with 3 operators.
    /// Set after construction in main(), like operators.
    pub operator_threshold: usize,
    /// Witness backends (item 5): the configured publication
    /// targets, from IL2_WITNESS_BACKENDS (or the legacy
    /// single IL2_WITNESS_BACKEND). Empty = witness off.
    /// Set after construction in main(), like the keystore.
    pub witness_backends: Vec<crate::witness::WitnessBackend>,
    /// Required witnesses for the quorum (item 5): from
    /// IL2_WITNESS_REQUIRED, default = all configured
    /// backends. Set after construction in main().
    pub witness_required: usize,
    /// The S3 witness backend's config (D1, roadmap 8):
    /// the export signs its S3 GETs with these credentials
    /// when the object URL is under the configured endpoint.
    /// None when S3 is not configured. Set after
    /// construction in main(), like witness_backends. The
    /// secret lives here in memory, never in a leaf or the
    /// export.
    pub s3_config: Option<crate::s3::S3Config>,
    /// The startup Object Lock check (D6, roadmap 8):
    /// {"enabled": bool, "checked_at": unix, "error"?} when
    /// an S3 backend is configured, null otherwise.
    /// Recorded in witness health; a disabled lock warns,
    /// never refuses startup. A Mutex because the Sidecar
    /// lives in an Arc and main() writes this once at
    /// startup; GET /audit/witness reads it.
    pub s3_object_lock: Mutex<Option<Value>>,
    /// The RFC 3161 TSA certificate path (IL2_TSA_CERT_PATH),
    /// when a TSA is configured. The export reads the cert
    /// and carries its DER as the replay's TSA trust anchor
    /// (Item 7). Set after construction in main().
    pub tsa_cert_path: Option<String>,
    /// The secondary TSA's certificate path
    /// (IL2_TSA_SECONDARY_CERT_PATH), when dual-TSA is
    /// configured. Unset, the secondary shares the primary
    /// cert (trust bundle, B5). Set after construction in
    /// main().
    pub tsa_secondary_cert_path: Option<String>,
    /// The secondary TSA's URI, when dual-TSA is configured.
    /// The export uses it to decide single vs multi TSA mode
    /// (trust bundle, B4). Set after construction in main().
    pub tsa_secondary_uri: Option<String>,
    /// The operator-provisioned auditor pins file
    /// (IL2_AUDITOR_PINS_PATH, JSON {file: "sha256:..."}).
    /// The export carries the pins in the trust bundle
    /// (B6); absent, the bundle records null + a warning.
    /// Set after construction in main().
    pub auditor_pins_path: Option<String>,
    /// Fleet nodes (IL2_FLEET_NODES): node_id hex ->
    /// Ed25519 pubkey (Item 7). The export names them as
    /// the attestation signers, so a reader can verify the
    /// attestation records. Set after construction in main().
    pub fleet_nodes: BTreeMap<String, [u8; 32]>,
    /// The provisioned genesis manifest (IL2_GENESIS_PATH),
    /// verbatim (Item 7). The trust root is operator-
    /// provisioned, never node-asserted; the export carries
    /// it as-is. None when unprovisioned (the export then
    /// carries genesis null + a warning). Set after
    /// construction in main(), after signature validation.
    pub genesis: Option<Value>,
    /// The RFC 3161 TSA client (config's IL2_TSA_*). None
    /// when the config names the local-clock stand-in.
    pub tsa: Option<std::sync::Arc<dyn TsaClient>>,
    /// Leaves per checkpoint epoch (parity default 10,000, the
    /// fleet's `epoch_size`). Overridden by IL2_CHECKPOINT_EPOCH
    /// in main().
    pub epoch_size: usize,
    /// Checkpoint cuts per super-checkpoint span (Item 11,
    /// default 100). Overridden by IL2_SUPER_CHECKPOINT_EVERY
    /// in main(). The live env sets 5 (its epoch is 4 leaves,
    /// so a 100-span is unreachable live).
    pub super_checkpoint_every: usize,
    /// Serializes checkpoint cuts: two threads crossing the
    /// same epoch boundary must not cut two checkpoints for the
    /// same leaf count.
    pub checkpoint_lock: Mutex<()>,
    /// Nanoseconds of the last event-driven anchor cut
    /// (see `anchor_after_critical_leaf`): rate-limits
    /// forced cuts to one per second.
    pub last_anchor_ns: AtomicU64,
    /// A delayed anchor cut is already scheduled (see
    /// `anchor_after_critical_leaf`): at most one pending
    /// delayed cut exists at a time.
    pub anchor_pending: AtomicBool,
    /// Chat requests accepted for processing (streaming or
    /// not). Reported on HEARTBEAT leaves as
    /// `cumulative_requests`. Malformed requests that never
    /// parse are not counted.
    pub requests_served: AtomicU64,
    /// The heartbeat interval in seconds
    /// (IL2_HEARTBEAT_INTERVAL_SECS, 0 = off). Set in main()
    /// after construction; GET /health reports it so the
    /// operator sees whether heartbeat continuity is even
    /// expected. Atomic so main() can set it after the
    /// Sidecar is shared.
    pub heartbeat_interval_secs: AtomicU64,
    /// The fleet gossip state (anti-entropy, D7): the shared
    /// listener state, when gossip is configured. None when
    /// gossip is off — the sync endpoints then refuse with
    /// 503. Set after construction in main(), like the
    /// keystore.
    pub gossip: Option<std::sync::Arc<crate::gossip::GossipState>>,
    /// Per-peer rate limiter (spec fleet_rate_limiting_spec.md):
    /// None = off. Set in main() from the IL2_RATE_* vars; the
    /// SAME Arc the gossip listener carries, so the counters on
    /// GET /audit/rate-limits cover both listeners.
    pub rate_limiter: Option<std::sync::Arc<crate::rate_limit::RateLimiter>>,
    /// Gateway-bridge enforcement (gap 1, step 3): the shared
    /// secret the authenticating gateway sends as
    /// X-IL2-Gateway-Auth. None = enforcement off (today's
    /// behavior: X-IL2-Client honored as presented). Some =
    /// enforcement on: a non-empty X-IL2-Client without a valid
    /// credential is refused with a GATEWAY_AUTH_REJECTED leaf.
    /// Set in main() from IL2_GATEWAY_SECRET; the secret lives
    /// here in memory, never in a leaf or the export.
    pub gateway_secret: Option<String>,
    /// Optional second factor (gap 1): when non-empty, the
    /// gateway credential is honored only from one of these
    /// peer addresses. Empty = no address check. Set in main()
    /// from IL2_TRUSTED_GATEWAY_ADDRS.
    pub trusted_gateway_addrs: Vec<IpAddr>,
}

impl Sidecar {
    pub fn new(
        upstream: &str,
        store_path: &str,
        node_id: &str,
        policy_fingerprint: &str,
    ) -> Result<Sidecar, String> {
        Sidecar::new_with_scope(upstream, store_path, node_id, policy_fingerprint, None, None)
    }

    pub fn new_with_scope(
        upstream: &str,
        store_path: &str,
        node_id: &str,
        policy_fingerprint: &str,
        scope: Option<ScopeGate>,
        scope_fingerprint: Option<String>,
    ) -> Result<Sidecar, String> {
        // The scope pack is part of the policy: its fingerprint is
        // folded into the fingerprint every leaf carries, so a new
        // scope pack (a new rule set) is visible in the ledger.
        // (Mirrors il2_sidecar.py: "{policy}+scope:{fingerprint[:16]}".)
        let base_policy_fingerprint = policy_fingerprint.to_string();
        let policy_fingerprint = match (&scope, &scope_fingerprint) {
            (Some(_), Some(hash)) => {
                Self::fold_policy(&base_policy_fingerprint, Some(hash))
            }
            (Some(_), None) => {
                return Err("scope gate loaded without its rules fingerprint".into());
            }
            _ => base_policy_fingerprint.clone(),
        };
        let packs = PackState {
            base_policy_fingerprint,
            policy_fingerprint,
            gate: scope,
            fingerprint: scope_fingerprint,
            pack_json: None,
            retired_gates: std::collections::HashMap::new(),
            jurisdiction_packs: std::collections::HashMap::new(),
            session_packs: std::collections::HashMap::new(),
            session_tenants: std::collections::HashMap::new(),
        };
        Ok(Sidecar {
            upstream: upstream.trim_end_matches('/').to_string(),
            node_id: node_id.to_string(),
            governor: BoundaryGovernor::default(),
            store: std::sync::Arc::new(AuditStore::open(store_path)?),
            registry: Mutex::new(OfficerRegistry::new()),
            metrics: Mutex::new(HashMap::from([
                ("ALLOW".to_string(), 0),
                ("FLAG".to_string(), 0),
                ("TRIP".to_string(), 0),
                ("DENY".to_string(), 0),
            ])),
            packs: Mutex::new(packs),
            leaf_append_lock: Mutex::new(()),
            pack_threshold: 0,
            keystore: None,
            operators: BTreeMap::new(),
            operator_threshold: 1,
            witness_backends: Vec::new(),
            witness_required: 0,
            s3_config: None,
            s3_object_lock: Mutex::new(None),
            tsa_cert_path: None,
            tsa_secondary_cert_path: None,
            tsa_secondary_uri: None,
            auditor_pins_path: None,
            fleet_nodes: BTreeMap::new(),
            genesis: None,
            tsa: None,
            epoch_size: crate::checkpoint::DEFAULT_EPOCH_SIZE,
            super_checkpoint_every: crate::checkpoint::DEFAULT_SUPER_CHECKPOINT_EVERY,
            checkpoint_lock: Mutex::new(()),
            last_anchor_ns: AtomicU64::new(0),
            anchor_pending: AtomicBool::new(false),
            requests_served: AtomicU64::new(0),
            heartbeat_interval_secs: AtomicU64::new(0),
            gossip: None,
            rate_limiter: None,
            gateway_secret: None,
            trusted_gateway_addrs: Vec::new(),
        })
    }

    /// Fold a pack fingerprint into the policy fingerprint:
    /// "{base}+scope:{fp[..16]}" when a pack is active, the
    /// base alone otherwise. (Mirrors il2_sidecar.py.)
    pub fn fold_policy(base: &str, pack_fp: Option<&str>) -> String {
        match pack_fp {
            Some(fp) if fp.len() >= 16 => format!("{}+scope:{}", base, &fp[..16]),
            Some(fp) => format!("{}+scope:{}", base, fp),
            None => base.to_string(),
        }
    }

    /// Lock the pack state, recovering the inner value when
    /// a previous holder panicked (poison means the process
    /// is already broken; the data is still there).
    fn packs_lock(&self) -> std::sync::MutexGuard<'_, PackState> {
        self.packs.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Lock the leaf-append lock, recovering on poison.
    fn leaf_append_lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.leaf_append_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// The folded policy fingerprint currently in force.
    pub fn current_policy_fingerprint(&self) -> String {
        self.packs_lock().policy_fingerprint.clone()
    }

    /// Fingerprint of the active scope pack (64-hex), or
    /// None when no pack is active. (The startup pack is
    /// the active pack; the staged_packs table only knows
    /// packs that arrived through staging.)
    pub fn active_pack_fingerprint(&self) -> Option<String> {
        self.packs_lock().fingerprint.clone()
    }

    /// The active pack JSON, for the export.
    pub fn active_pack_json(&self) -> Option<Value> {
        self.packs_lock().pack_json.clone()
    }

    /// The active jurisdiction packs (roadmap 9 D5):
    /// pack_id -> pack JSON, for the export.
    pub fn active_jurisdiction_packs(&self) -> std::collections::HashMap<String, Value> {
        self.packs_lock()
            .jurisdiction_packs
            .iter()
            .map(|(k, (_, v))| (k.clone(), v.clone()))
            .collect()
    }

    /// Pin a session to the pack in force (or None when no
    /// pack is active) and return the pinned fingerprint.
    /// The pin is created at the session's first leaf; later
    /// calls return the same pin, so in-flight sessions
    /// finish under their first-leaf pack (roadmap 9 D2).
    fn session_pack_pin(&self, session_id: &str) -> Option<String> {
        let mut packs = self.packs_lock();
        let current = packs.fingerprint.clone();
        packs
            .session_packs
            .entry(session_id.to_string())
            .or_insert(current)
            .clone()
    }

    /// The pack fingerprint pinned to a session (roadmap 9
    /// D2): the pack in force at the session's first leaf,
    /// or the current pack when the session has no pin yet.
    pub fn session_pack_fingerprint(&self, session_id: &str) -> Option<String> {
        self.session_pack_pin(session_id)
    }

    /// The folded policy fingerprint for a session's leaves
    /// (roadmap 9 D2): the pack in force at the session's
    /// first leaf, pinned here on first use. In-flight
    /// sessions finish under their first-leaf pack; new
    /// sessions pin the new pack.
    pub fn session_policy_fingerprint(&self, session_id: &str) -> String {
        let pinned = self.session_pack_pin(session_id);
        let packs = self.packs_lock();
        Self::fold_policy(&packs.base_policy_fingerprint, pinned.as_deref())
    }

    /// The scope gate enforcing a session's requests
    /// (roadmap 9 D2): the session's pinned pack's gate —
    /// the active gate when the session pinned the current
    /// pack, the retired gate when it pinned an old one,
    /// None when the session pinned no pack, the CURRENT
    /// gate when the session has no pin yet. Read-only on
    /// purpose: the pin is created at the session's first
    /// LEAF (session_policy_fingerprint, under the
    /// leaf-append lock), so the leaf's fingerprint always
    /// agrees with pack_at(seq). Pinning here would let an
    /// activation landing between the gate check and the
    /// leaf append leave a leaf under the old pack after
    /// the activation boundary. The gate is cloned under
    /// the lock, so enforcement never holds pack state
    /// across a request.
    pub fn gate_for_session(&self, session_id: &str) -> Option<ScopeGate> {
        let packs = self.packs_lock();
        match packs.session_packs.get(session_id) {
            Some(None) => None,
            Some(Some(fp)) => {
                if Some(fp.clone()) == packs.fingerprint {
                    packs.gate.clone()
                } else {
                    packs.retired_gates.get(fp).cloned()
                }
            }
            None => packs.gate.clone(),
        }
    }

    /// Bind a session to its tenant (roadmap 9 D3): the
    /// first request for a session binds (session_id,
    /// client_fp); a later request with a different
    /// fingerprint is a mismatch. Returns
    /// Err((bound_fp, presented_fp)) on mismatch. The
    /// binding is created at first USE (any request that
    /// reaches the chat handler), never by the mismatch
    /// leaf itself — the leaf records a refusal, it does
    /// not re-bind anything.
    pub fn check_session_tenant(
        &self,
        session_id: &str,
        client_fp: &str,
    ) -> Result<(), (String, String)> {
        let mut packs = self.packs_lock();
        match packs.session_tenants.get(session_id) {
            Some(bound) if bound != client_fp => {
                Err((bound.clone(), client_fp.to_string()))
            }
            Some(_) => Ok(()),
            None => {
                packs
                    .session_tenants
                    .insert(session_id.to_string(), client_fp.to_string());
                Ok(())
            }
        }
    }

    /// The client fingerprint a session is bound to
    /// (roadmap 9 D3), or None when the session has never
    /// been used from the chat handler (system leaves,
    /// overrides). Read-only: binding happens in
    /// check_session_tenant, never here.
    pub fn session_client_fp(&self, session_id: &str) -> Option<String> {
        self.packs_lock()
            .session_tenants
            .get(session_id)
            .cloned()
    }

    /// The registered officers as (id, pubkey bytes), for
    /// pack-envelope verification (staging, activation,
    /// gossip receipt). Read from the officer registry the
    /// same way the export reads it.
    pub fn pack_officers(&self) -> Result<Vec<(String, Vec<u8>)>, String> {
        let reg = self
            .registry
            .lock()
            .map_err(|e| format!("officer registry lock poisoned: {}", e))?;
        let mut out = Vec::new();
        for (id, pub_b64) in reg.officers() {
            let bytes = crate::base64_decode(&pub_b64)
                .map_err(|e| format!("officer {} pubkey is not base64: {}", id, e))?;
            out.push((id, bytes));
        }
        Ok(out)
    }

    /// Stage a signed pack envelope (roadmap 9 D1): verify
    /// against the registered officers + threshold, insert
    /// into staged_packs (idempotent by fingerprint), and
    /// write a PACK_STAGED spine leaf. A pack with a foreign
    /// operator set is refused here — never staged, no leaf.
    /// (The fingerprint is computed over canonical bytes
    /// minus "signatures", so a re-staged identical pack is
    /// the same row.)
    pub fn stage_pack(&self, pack_json: Value) -> Result<Value, String> {
        let officers = self.pack_officers()?;
        let verified =
            crate::pack::verify_pack_envelope(&pack_json, &officers, self.pack_threshold)?;
        let pack_str = serde_json::to_string(&pack_json).map_err(|e| e.to_string())?;
        let inserted = self.store.stage_pack(
            &verified.fingerprint,
            &verified.kind,
            &pack_str,
            &verified.version,
            verified.effective_from.as_deref(),
            verified.supersedes.as_deref(),
            crate::store::now_unix(),
        )?;
        if !inserted {
            return Ok(json!({
                "fingerprint": verified.fingerprint,
                "kind": verified.kind,
                "pack_id": verified.pack_id,
                "pack_version": verified.version,
                "status": "already_staged",
            }));
        }
        // The PACK_STAGED leaf carries the folded fingerprint
        // in force at this seq, resolved under the leaf-append
        // lock in the same critical section as the append.
        let seq = {
            let _append_guard = self.leaf_append_lock();
            let leaf = crate::pack::pack_staged_leaf(
                &self.node_id,
                &self.current_policy_fingerprint(),
                &verified.pack_id,
                &verified.version,
                &verified.kind,
                &verified.fingerprint,
                verified.effective_from.as_deref(),
                verified.supersedes.as_deref(),
                &self.node_id,
            );
            self.store.append(leaf)?
        };
        self.maybe_cut_checkpoint();
        // Distribute (roadmap 9 D1): a newly staged pack
        // goes to the fleet over gossip (durable outbox
        // rows, one per peer). Best-effort — a missing
        // gossip config or a failed enqueue never fails the
        // staging itself; anti-entropy converges the rest.
        if let Some(g) = &self.gossip {
            g.broadcast_pack(&pack_str);
        }
        Ok(json!({
            "fingerprint": verified.fingerprint,
            "kind": verified.kind,
            "pack_id": verified.pack_id,
            "pack_version": verified.version,
            "status": "staged",
            "staged_seq": seq,
        }))
    }

    /// Write a PACK_ACTIVATION_FAILED leaf for a staged pack
    /// that could not activate (the old pack stays active).
    /// Best-effort on the store write: a failure here must
    /// not mask the activation error it records.
    fn record_pack_activation_failed(
        &self,
        fingerprint: &str,
        kind: &str,
        version: &str,
        pack_id: &str,
        reason: &str,
    ) -> Result<usize, String> {
        let seq = {
            let _append_guard = self.leaf_append_lock();
            let leaf = crate::pack::pack_activation_failed_leaf(
                &self.node_id,
                &self.current_policy_fingerprint(),
                pack_id,
                version,
                kind,
                fingerprint,
                reason,
            );
            self.store.append(leaf)?
        };
        self.maybe_cut_checkpoint();
        Ok(seq)
    }

    /// Activate a staged pack at a leaf boundary (roadmap 9
    /// D2): re-verify the staged envelope, enforce
    /// effective_from on node wall clock, swap the gate
    /// atomically between leaves, and append a
    /// PACK_ACTIVATED leaf. A failed activation leaves the
    /// old pack active and writes a PACK_ACTIVATION_FAILED
    /// leaf — never a half-swapped gate, never fail-open.
    /// Shared by the endpoint and the sweep. A pack whose
    /// effective_from has not arrived is refused WITHOUT a
    /// failure leaf (that is not a failure — the sweep
    /// retries when the time arrives) and stays staged.
    pub fn activate_pack(&self, fingerprint: &str) -> Result<Value, String> {
        let row = self
            .store
            .staged_pack(fingerprint)?
            .ok_or_else(|| format!("no staged pack {}", fingerprint))?;
        if row.status == "active" {
            return Ok(json!({
                "fingerprint": row.fingerprint,
                "kind": row.kind,
                "status": "already_active",
                "policy_fingerprint": self.current_policy_fingerprint(),
            }));
        }
        let officers = self.pack_officers()?;
        let pack_json: Value = serde_json::from_str(&row.pack_json)
            .map_err(|e| format!("staged pack {} is not valid JSON: {}", fingerprint, e))?;
        // Pack id for the failure leaf, read leniently from
        // the stored JSON (a row is only ever written after
        // verification, so this is always present in
        // practice; "" only when the row itself is corrupt).
        let row_pack_id = pack_json
            .get("pack_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        // Re-verify from the stored JSON. A failure is a
        // spine event (the old pack stays active) and the row
        // is marked failed so the sweep stops retrying it; a
        // manual re-activation stays possible.
        let verified = match crate::pack::verify_pack_envelope(
            &pack_json,
            &officers,
            self.pack_threshold,
        ) {
            Ok(v) => v,
            Err(reason) => {
                let _ = self.record_pack_activation_failed(
                    &row.fingerprint,
                    &row.kind,
                    &row.version,
                    &row_pack_id,
                    &reason,
                );
                let _ = self.store.set_pack_status(fingerprint, "failed");
                return Err(reason);
            }
        };
        // effective_from is enforced for both kinds
        // (roadmap 9 D2): a pack whose date has not arrived
        // is refused WITHOUT a failure leaf — the sweep
        // retries when the time arrives.
        if let Some(eff) = verified.effective_from.as_deref() {
            match crate::pack::effective_from_unix(eff) {
                Some(t) => {
                    if crate::store::now_unix() < t {
                        return Err(format!(
                            "pack {} is not effective until {}",
                            fingerprint, eff
                        ));
                    }
                }
                None => {
                    let reason =
                        format!("pack effective_from {:?} is not a parseable date", eff);
                    let _ = self.record_pack_activation_failed(
                        &row.fingerprint,
                        &row.kind,
                        &row.version,
                        &verified.pack_id,
                        &reason,
                    );
                    let _ = self.store.set_pack_status(fingerprint, "failed");
                    return Err(reason);
                }
            }
        }
        // Roadmap 9 D5: a jurisdiction pack activates
        // into the registry/history WITHOUT swapping the
        // scope gate; a scope pack keeps swapping the gate
        // below. The sweep calls activate_pack, so it gets
        // the same kind-aware rule.
        if verified.kind == "jurisdiction" {
            return self.activate_jurisdiction_pack(&row, &pack_json, &verified);
        }
        let gate = match verified.gate {
            Some(g) => g,
            None => {
                let reason = "scope pack verified without a gate".to_string();
                let _ = self.record_pack_activation_failed(
                    &row.fingerprint,
                    &row.kind,
                    &row.version,
                    &verified.pack_id,
                    &reason,
                );
                let _ = self.store.set_pack_status(fingerprint, "failed");
                return Err(reason);
            }
        };
        // Swap under the leaf-append lock, then append the
        // activation leaf (built with the NEW folded fp) in
        // the same critical section: no leaf can land on the
        // wrong side of the boundary. The old gate retires
        // under its fingerprint, so sessions pinned to it
        // keep being enforced under it.
        let (new_fp, seq) = {
            let _append_guard = self.leaf_append_lock();
            let (new_fp, prev_fp) = {
                let mut packs = self.packs_lock();
                let prev_fp = packs.fingerprint.clone();
                if let (Some(old_gate), Some(old_fp)) =
                    (packs.gate.take(), prev_fp.clone())
                {
                    packs.retired_gates.insert(old_fp, old_gate);
                }
                packs.gate = Some(gate);
                packs.fingerprint = Some(verified.fingerprint.clone());
                packs.pack_json = Some(pack_json);
                packs.policy_fingerprint = Self::fold_policy(
                    &packs.base_policy_fingerprint,
                    Some(&verified.fingerprint),
                );
                (packs.policy_fingerprint.clone(), prev_fp)
            };
            let leaf = crate::pack::pack_activated_leaf(
                &self.node_id,
                &new_fp,
                &verified.pack_id,
                &verified.version,
                &verified.kind,
                &verified.fingerprint,
                verified.supersedes.as_deref(),
                verified.effective_from.as_deref(),
                prev_fp.as_deref().unwrap_or(""),
            );
            let seq = self.store.append(leaf)?;
            (new_fp, seq)
        };
        self.store.set_pack_status(fingerprint, "active")?;
        // The gossip receiver writes PACK_STAGED leaves with
        // the folded fingerprint in force: keep its copy
        // current (roadmap 9 D2). A poisoned lock just
        // leaves the stale value — the next activation
        // retries the update.
        if let Some(g) = &self.gossip {
            if let Ok(mut f) = g.leaf_policy_fingerprint.lock() {
                *f = new_fp.clone();
            }
        }
        self.maybe_cut_checkpoint();
        Ok(json!({
            "fingerprint": verified.fingerprint,
            "kind": verified.kind,
            "pack_id": verified.pack_id,
            "pack_version": verified.version,
            "status": "active",
            "activated_seq": seq,
            "policy_fingerprint": new_fp,
        }))
    }

    /// Activate a staged jurisdiction pack (roadmap 9 D5):
    /// record it in the active jurisdiction set by pack_id
    /// and append a PACK_ACTIVATED leaf with the same shape
    /// as a scope activation. The scope gate is NOT swapped
    /// and the folded policy fingerprint does not change —
    /// the sidecar does not enforce jurisdiction articles
    /// at request time; the activation is evidence for the
    /// auditor, which evaluates each leaf range against the
    /// pack in force. `input_hash` names the previous
    /// fingerprint for the same pack_id ("" when none was
    /// active for that pack_id).
    fn activate_jurisdiction_pack(
        &self,
        row: &crate::store::StagedPack,
        pack_json: &Value,
        verified: &crate::pack::VerifiedPack,
    ) -> Result<Value, String> {
        let (seq, policy_fp) = {
            let _append_guard = self.leaf_append_lock();
            let (prev_fp, policy_fp) = {
                let mut packs = self.packs_lock();
                let prev = packs
                    .jurisdiction_packs
                    .get(&verified.pack_id)
                    .map(|(fp, _)| fp.clone());
                packs.jurisdiction_packs.insert(
                    verified.pack_id.clone(),
                    (verified.fingerprint.clone(), pack_json.clone()),
                );
                (prev, packs.policy_fingerprint.clone())
            };
            let leaf = crate::pack::pack_activated_leaf(
                &self.node_id,
                &policy_fp,
                &verified.pack_id,
                &verified.version,
                &verified.kind,
                &verified.fingerprint,
                verified.supersedes.as_deref(),
                verified.effective_from.as_deref(),
                prev_fp.as_deref().unwrap_or(""),
            );
            let seq = self.store.append(leaf)?;
            (seq, policy_fp)
        };
        self.store.set_pack_status(&row.fingerprint, "active")?;
        self.maybe_cut_checkpoint();
        Ok(json!({
            "fingerprint": verified.fingerprint,
            "kind": verified.kind,
            "pack_id": verified.pack_id,
            "pack_version": verified.version,
            "status": "active",
            "activated_seq": seq,
            "policy_fingerprint": policy_fp,
        }))
    }

    /// Periodic sweep (roadmap 9 D2): activate every staged
    /// pack whose effective_from has arrived. Called by the
    /// detached sweep thread in main() and directly by
    /// tests. A pack that fails activation is marked failed
    /// (by activate_pack) so the sweep stops retrying it; a
    /// pack whose effective_from has not arrived stays
    /// staged and is retried next round. Returns the
    /// fingerprints activated in this round.
    pub fn sweep_pack_activations(&self) -> Vec<String> {
        let mut activated = Vec::new();
        let rows = match self.store.staged_packs_all() {
            Ok(r) => r,
            Err(_) => return activated,
        };
        for row in rows {
            if row.status != "staged" {
                continue;
            }
            let due = match row.effective_from.as_deref() {
                None => true,
                Some(s) => match crate::pack::effective_from_unix(s) {
                    Some(t) => crate::store::now_unix() >= t,
                    // Unparseable effective date: never
                    // auto-activate (manual activation refuses
                    // it with a failure leaf instead).
                    None => false,
                },
            };
            if due {
                if let Ok(v) = self.activate_pack(&row.fingerprint) {
                    if v.get("status").and_then(|s| s.as_str()) == Some("active") {
                        activated.push(row.fingerprint.clone());
                    }
                }
            }
        }
        activated
    }

    /// GET /audit/packs: the staged + active packs (roadmap
    /// 9 D1), with the active pack's fingerprint from
    /// PackState (the startup pack is active without being
    /// a staged row).
    pub fn list_packs(&self) -> Result<Value, String> {
        let rows = self.store.staged_packs_all()?;
        let packs: Vec<Value> = rows
            .iter()
            .map(|r| {
                json!({
                    "fingerprint": r.fingerprint,
                    "kind": r.kind,
                    "version": r.version,
                    "effective_from": r.effective_from,
                    "supersedes": r.supersedes,
                    "staged_at": r.staged_at,
                    "status": r.status,
                })
            })
            .collect();
        let jurisdiction_pack_fingerprints: serde_json::Map<String, Value> = self
            .packs_lock()
            .jurisdiction_packs
            .iter()
            .map(|(k, (fp, _))| (k.clone(), json!(fp)))
            .collect();
        Ok(json!({
            "active_pack_fingerprint": self.active_pack_fingerprint(),
            "jurisdiction_pack_fingerprints": jurisdiction_pack_fingerprints,
            "policy_fingerprint": self.current_policy_fingerprint(),
            "packs": packs,
        }))
    }

    /// The signed root attestation: the canonical JSON of
    /// {leaf_count, node_id, root}, signed by the keystore.
    /// An auditor verifies it with the returned public key.
    pub fn signed_root(&self) -> Result<Value, String> {
        let ks = self.keystore.as_ref().ok_or_else(|| {
            "no keystore configured (custody is required for a signed root)".to_string()
        })?;
        let root = self.store.root()?;
        let leaf_count = self.store.leaf_count()?;
        let attestation = json!({
            "leaf_count": leaf_count,
            "node_id": self.node_id,
            "root": hex32(&root),
        });
        let canonical = crate::merkle::canonical_bytes(&crate::merkle::cval_from_json(
            &attestation,
        ));
        let sig = ks.sign(&canonical).map_err(|e| e.to_string())?;
        Ok(json!({
            "leaf_count": leaf_count,
            "node_id": self.node_id,
            "root_hex": hex32(&root),
            "public_key_b64": crate::base64_encode(&ks.public_key()),
            "key_id": ks.key_id(),
            "signature_b64": crate::base64_encode(&sig),
        }))
    }

    /// Cut a signed, TSA-stamped checkpoint head for the current
    /// tree, exactly as the Python fleet's `FleetNode.checkpoint()`.
    /// Returns Ok(None) when not forced and the leaf count is not
    /// on an epoch boundary; Ok(Some((seq, head))) when a
    /// checkpoint was cut, or when one already exists at this leaf
    /// count (idempotent -- the existing head is returned, not
    /// re-cut). Err is fail-closed: no keystore, no leaves, a TSA
    /// failure, or a store failure all mean NO checkpoint is
    /// stored. The TSA stamp is part of the signed head, so it is
    /// taken before signing; with no TSA configured the checkpoint
    /// is unanchored (no `timestamp_token` field), as in the fleet.
    /// The head is byte-identical in form to the Python fleet's,
    /// so the Python auditor's `time_anchor` check consumes it.
    /// Decode a 64-hex-char node id to 32 bytes; None
    /// when malformed.
    fn hex32_to_bytes(s: &str) -> Option<[u8; 32]> {
        let b = s.as_bytes();
        if b.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for i in 0..32 {
            let pair = std::str::from_utf8(&b[2 * i..2 * i + 2]).ok()?;
            out[i] = u8::from_str_radix(pair, 16).ok()?;
        }
        Some(out)
    }

    /// Roadmap 7 D3: write one ATTESTATION_BATCH spine
    /// leaf covering every attestation record counted
    /// since the last batch leaf, or Ok(None) when there
    /// is nothing unanchored. The leaf carries the Merkle
    /// root over the canonical bytes of the covered
    /// records (sorted by attester, suspect, kind, seq),
    /// the count, and the covered identities in root
    /// order, so the auditor can rebuild the root from
    /// the exported records. Called from cut_checkpoint
    /// after the epoch check, before the snapshot the
    /// head covers. Appends via `store.append` directly
    /// — never `record_system`, which re-triggers the cut
    /// under the held checkpoint lock (deadlock). A
    /// malformed row is skipped and logged, never allowed
    /// to fail the cut; it stays unanchored until cleared.
    fn write_attestation_batch(&self) -> Result<Option<usize>, String> {
        // Identities already anchored by earlier batch leaves.
        let mut covered: Vec<(String, String, String, i64)> = Vec::new();
        let n = self.store.leaf_count()?;
        for seq in 0..n {
            let leaf = self.store.leaf(seq)?;
            if leaf.get("event").and_then(|v| v.as_str()) != Some("ATTESTATION_BATCH") {
                continue;
            }
            if let Some(records) = leaf.get("records").and_then(|v| v.as_array()) {
                for r in records {
                    covered.push((
                        r.get("attester_id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        r.get("suspect_id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        r.get("failure_kind").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        r.get("attester_seq").and_then(|v| v.as_i64()).unwrap_or(-1),
                    ));
                }
            }
        }
        let rows = self.store.all_attestations()?;
        // (attester bytes, suspect bytes, kind, detail,
        // algorithm discriminant, issued, expires, seq)
        let mut fresh: Vec<([u8; 32], [u8; 32], String, String, u8, i64, i64, i64)> =
            Vec::new();
        for row in &rows {
            let att_hex = row.get("attester_node_id_hex").and_then(|v| v.as_str()).unwrap_or("");
            let sus_hex = row.get("suspect_node_id_hex").and_then(|v| v.as_str()).unwrap_or("");
            let kind = row.get("failure_kind").and_then(|v| v.as_str()).unwrap_or("");
            let seq = row.get("attester_seq").and_then(|v| v.as_i64()).unwrap_or(-1);
            if seq <= 0 {
                // Legacy pre-freshness row (migration default):
                // unanchorable — no seq to bind it by. It stays
                // countable by the old cross-check, never listed.
                eprintln!("il2_sidecar: skipping legacy attestation row (seq 0) for the batch leaf");
                continue;
            }
            if covered.contains(&(att_hex.to_string(), sus_hex.to_string(), kind.to_string(), seq)) {
                continue;
            }
            let (Some(att), Some(sus)) = (Self::hex32_to_bytes(att_hex), Self::hex32_to_bytes(sus_hex)) else {
                eprintln!("il2_sidecar: skipping attestation row with malformed node id for the batch leaf");
                continue;
            };
            let Some(algorithm) = row
                .get("algorithm_id")
                .and_then(|v| v.as_str())
                .and_then(crate::crypto::discriminant_from_id)
            else {
                eprintln!("il2_sidecar: skipping attestation row with unknown algorithm for the batch leaf");
                continue;
            };
            let detail = row.get("detail").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let issued = row.get("issued_at_ns").and_then(|v| v.as_i64()).unwrap_or(0);
            let expires = row.get("expires_at_ns").and_then(|v| v.as_i64()).unwrap_or(0);
            fresh.push((att, sus, kind.to_string(), detail, algorithm, issued, expires, seq));
        }
        if fresh.is_empty() {
            return Ok(None);
        }
        fresh.sort_by(|a, b| {
            (a.0, a.1, a.2.clone(), a.7).cmp(&(b.0, b.1, b.2.clone(), b.7))
        });
        let mut hashes: Vec<[u8; 32]> = Vec::new();
        let mut records: Vec<serde_json::Value> = Vec::new();
        for (att, sus, kind, detail, algorithm, issued, expires, seq) in &fresh {
            let Some(kind_enum) = crate::gossip::AttestationKind::from_str(kind) else {
                eprintln!("il2_sidecar: skipping attestation row with unknown kind for the batch leaf");
                continue;
            };
            let msg = crate::gossip::PeerAttestationMsg {
                attester_id: *att,
                suspect_id: *sus,
                failure_kind: kind_enum,
                detail: detail.clone(),
                algorithm: *algorithm,
                issued_at_ns: *issued as u64,
                expires_at_ns: *expires as u64,
                attester_seq: *seq as u64,
                signature: [0u8; 64],
            };
            let Ok(canonical) = msg.canonical_bytes() else {
                eprintln!("il2_sidecar: skipping attestation row whose canonical bytes fail for the batch leaf");
                continue;
            };
            hashes.push(crate::merkle::leaf_hash(&canonical));
            records.push(serde_json::json!({
                "attester_id": crate::merkle::hex32(att),
                "suspect_id": crate::merkle::hex32(sus),
                "failure_kind": kind,
                "attester_seq": seq,
            }));
        }
        if records.is_empty() {
            return Ok(None);
        }
        let root = crate::merkle::merkle_root(&hashes);
        // Resolved and appended under the leaf-append lock
        // (roadmap 9 D2): the batch leaf carries the
        // fingerprint in force at its own seq.
        let _append_guard = self.leaf_append_lock();
        let leaf = serde_json::json!({
            "session_id": "system", "node_id": self.node_id,
            "event": "ATTESTATION_BATCH", "decision": "ATTESTATION_BATCH",
            "policy_fingerprint": self.current_policy_fingerprint(),
            "measurement_space": "proxy",
            "timestamp": Self::rfc3339_now(),
            "input_hash": "", "output_hash": "",
            "attestation_root": crate::merkle::hex32(&root),
            "attestation_count": records.len(),
            "records": records,
        });
        let seq = self.store.append(leaf)?;
        Ok(Some(seq))
    }

    pub fn cut_checkpoint(&self, force: bool) -> Result<Option<(i64, Value)>, String> {
        let ks = self.keystore.as_ref().ok_or_else(|| {
            "no keystore configured (custody is required for a signed checkpoint)".to_string()
        })?;
        // One cut at a time (see `checkpoint_lock`).
        let _guard = self.checkpoint_lock.lock().map_err(|e| e.to_string())?;
        // A consistent snapshot: leaf count and root under one lock.
        // (The count drives the dedup/epoch checks below; the
        // root the head covers comes from the re-snapshot
        // after the batch write.)
        let (n, _root) = self.store.snapshot()?;
        if n == 0 {
            return Err("no leaves to checkpoint".to_string());
        }
        if let Some((seq, head)) = self.store.latest_checkpoint()? {
            if head.get("leaf_count").and_then(|v| v.as_u64()) == Some(n as u64) {
                return Ok(Some((seq, head)));
            }
        }
        if !force && n % self.epoch_size != 0 {
            return Ok(None);
        }
        // Roadmap 7 D3: anchor any attestation records
        // counted since the last batch leaf, BEFORE the
        // snapshot the head covers — the batch leaf is
        // then covered by this checkpoint's TSA stamp and
        // witness quorum like any other leaf. A failed TSA
        // stamp after this point leaves a truthful batch
        // leaf for the next cut to cover.
        self.write_attestation_batch()?;
        // Re-snapshot: the batch leaf (if any) is now in
        // the spine and the head must cover it.
        let (n, root) = self.store.snapshot()?;
        let epoch = crate::checkpoint::epoch_of(n, self.epoch_size);
        // Dual stamp (2026-11-17): every authority this
        // client knows, in parallel. At least one valid
        // token advances the cut; all failing fails it
        // closed. The head carries the first valid token
        // (primary preferred, so the pinned head format is
        // unchanged); every valid token's receipt is
        // attached to the checkpoint row afterwards.
        let mut tsa_receipts: Option<String> = None;
        let token = match &self.tsa {
            Some(tsa) => {
                let attempts = tsa.timestamp_all(&root);
                let mut receipts = Vec::new();
                let mut failed: Vec<serde_json::Value> = Vec::new();
                let mut head_token: Option<crate::tsa::TimestampToken> = None;
                for attempt in attempts {
                    match attempt.result {
                        Ok(t) => {
                            if head_token.is_none() {
                                head_token = Some(t.clone());
                            }
                            receipts.push(crate::tsa::tsa_receipt_json(
                                &t,
                                attempt.is_fallback,
                            ));
                        }
                        Err(e) => failed.push(serde_json::json!({
                            "authority_url": attempt.authority_url,
                            "error": e.to_string(),
                        })),
                    }
                }
                let Some(t) = head_token else {
                    return Err(format!(
                        "all TSAs failed: {}",
                        failed
                            .iter()
                            .map(|f| f.to_string())
                            .collect::<Vec<_>>()
                            .join("; ")
                    ));
                };
                if !receipts.is_empty() || !failed.is_empty() {
                    tsa_receipts = Some(
                        serde_json::json!({"tokens": receipts, "failed": failed})
                            .to_string(),
                    );
                }
                Some(crate::checkpoint::rfc3161_token_dict(&t, &self.node_id, n))
            }
            None => None,
        };
        let head = crate::checkpoint::checkpoint_head(&self.node_id, epoch, n, &root, token);
        let signed = crate::checkpoint::sign_head(head, ks.as_ref())?;
        let seq = self.store.record_checkpoint(&signed)?;
        if let Some(receipts) = &tsa_receipts {
            // Attached evidence, not the cut itself: a
            // failed receipt write is logged, never raised
            // — the head (with its own token) is already
            // written.
            if let Err(e) =
                self.store
                    .record_checkpoint_receipts(seq, Some(receipts), None)
            {
                eprintln!(
                    "il2_sidecar: TSA receipts for checkpoint {} not recorded (logged): {}",
                    seq, e
                );
            }
        }
        // Witness publication (2026-11-17, artifact model
        // 2026-11-18, multi-witness 2026-11-18): build the
        // signed witness artifact from the head plus the
        // dual-TSA receipts and enqueue it for every
        // configured backend. Enqueue-only — a failure here
        // is logged, never raised, and never fails the cut.
        if !self.witness_backends.is_empty() {
            let tokens = tsa_receipts
                .as_ref()
                .and_then(|r| serde_json::from_str::<serde_json::Value>(r).ok())
                .and_then(|v| v.get("tokens").cloned())
                .unwrap_or(serde_json::json!([]));
            if let Err(e) = crate::witness::queue_witness_publication(
                &self.store,
                seq,
                &signed,
                ks.as_ref(),
                &tokens,
                &self.witness_backends,
                self.witness_required,
            ) {
                eprintln!(
                    "il2_sidecar: witness enqueue for checkpoint {} failed (logged): {}",
                    seq, e
                );
            }
        }
        // Super-checkpoint (Item 11): when this cut completes
        // a span, cut the super-head over it. Best-effort,
        // like the witness enqueue: a failed auto-cut is
        // logged, never raised, and never fails the checkpoint
        // cut (liveness separated from trust -- a TSA/witness
        // outage grows a backlog, it never stops governance).
        // The checkpoint lock is already held here, so the
        // locked variant is called.
        if let Err(e) = self.cut_super_checkpoint_locked(false) {
            eprintln!(
                "il2_sidecar: automatic super-checkpoint cut failed: {}",
                e
            );
        }
        Ok(Some((seq, signed)))
    }

    /// The span for the next super-checkpoint: the checkpoint
    /// (seq, head) pairs for super_seq `seq`, in cut order.
    /// Pure over the stored list, so the gap rule is
    /// unit-testable. A span with a missing checkpoint seq is
    /// refused fail-closed (S5a): a super-head over a gappy
    /// span would certify an incomplete history.
    fn super_span(
        checkpoints: &[(i64, Value)],
        super_seq: i64,
        every: usize,
    ) -> Result<Vec<(i64, Value)>, String> {
        let start = (super_seq as usize).checked_mul(every).ok_or_else(|| {
            "super-checkpoint span overflows".to_string()
        })?;
        let end = start + every;
        if checkpoints.len() < end {
            return Err(format!(
                "super-checkpoint span incomplete: {} checkpoint(s), need {}",
                checkpoints.len(),
                end
            ));
        }
        let span: Vec<(i64, Value)> = checkpoints[start..end].to_vec();
        for w in span.windows(2) {
            if w[1].0 != w[0].0 + 1 {
                return Err(format!(
                    "super-checkpoint span has a gap in checkpoint seqs: {} then {}",
                    w[0].0, w[1].0
                ));
            }
        }
        Ok(span)
    }

    /// Cut a super-checkpoint over the next span of
    /// `super_checkpoint_every` checkpoint cuts (Item 11):
    /// one signed super-head aggregating the span's heads
    /// under one super-root, dual-TSA-stamped and witnessed
    /// through the same backends and quorum as ordinary
    /// checkpoints. `force` cuts the span even when it is
    /// not yet complete in count -- no: force is the
    /// POST /audit/super-checkpoint path, and it still
    /// refuses an incomplete or gappy span (S5a fail-closed);
    /// force only bypasses the "span not yet due" return of
    /// Ok(None) -- a manual cut of a complete span that the
    /// auto-hook missed (a backlog). One cut at a time (see
    /// `checkpoint_lock`, shared with checkpoint cuts so a
    /// checkpoint cannot land mid-span).
    pub fn cut_super_checkpoint(
        &self,
        force: bool,
    ) -> Result<Option<(i64, Value)>, String> {
        let _guard = self.checkpoint_lock.lock().map_err(|e| e.to_string())?;
        self.cut_super_checkpoint_locked(force)
    }

    /// The super cut, assuming the checkpoint lock is already
    /// held (cut_checkpoint calls it for the automatic cut
    /// while holding the same lock; a std Mutex is not
    /// reentrant, so the public wrapper must not be called
    /// from inside a cut).
    fn cut_super_checkpoint_locked(
        &self,
        force: bool,
    ) -> Result<Option<(i64, Value)>, String> {
        let ks = self.keystore.as_ref().ok_or_else(|| {
            "no keystore configured (custody is required for a signed super-checkpoint)"
                .to_string()
        })?;
        let every = self.super_checkpoint_every;
        let all = self.store.all_checkpoints()?;
        if all.is_empty() {
            return Err("no checkpoints to aggregate".to_string());
        }
        let existing = self.store.all_super_checkpoints()?;
        let super_seq = existing.len() as i64;
        // Dedup: when the checkpoint count sits exactly on a
        // span boundary that is already cut, a manual POST is
        // an idempotent re-read of the latest super-head
        // (mirrors the checkpoint cut's dedup by leaf count).
        let next_end = (super_seq as usize + 1) * every;
        if all.len() < next_end
            && super_seq > 0
            && all.len() == super_seq as usize * every
        {
            if let Some((seq, head)) = existing.last() {
                return Ok(Some((*seq, head.clone())));
            }
        }
        let span = match Self::super_span(&all, super_seq, every) {
            Ok(span) => span,
            Err(e) => {
                if force {
                    return Err(e);
                }
                return Ok(None);
            }
        };
        let (first_seq, first_head) = &span[0];
        let (last_seq, last_head) = &span[span.len() - 1];
        let first_lc = first_head
            .get("leaf_count")
            .and_then(|v| v.as_i64())
            .ok_or("span head has no leaf_count")?;
        let last_lc = last_head
            .get("leaf_count")
            .and_then(|v| v.as_i64())
            .ok_or("span head has no leaf_count")?;
        let heads: Vec<Value> = span.iter().map(|(_, h)| h.clone()).collect();
        let root = crate::checkpoint::super_root(&heads);
        // Dual stamp (same shape as the checkpoint cut): every
        // authority this client knows, in parallel. At least
        // one valid token advances the cut; all failing fails
        // it closed. The head carries the first valid token
        // (primary preferred); every valid token's receipt is
        // attached to the super-checkpoint row afterwards. The
        // token imprint is the super-root, and `leaf_count`
        // is the span's last leaf count.
        let mut tsa_receipts: Option<String> = None;
        let token = match &self.tsa {
            Some(tsa) => {
                let attempts = tsa.timestamp_all(&root);
                let mut receipts = Vec::new();
                let mut failed: Vec<serde_json::Value> = Vec::new();
                let mut head_token: Option<crate::tsa::TimestampToken> = None;
                for attempt in attempts {
                    match attempt.result {
                        Ok(t) => {
                            if head_token.is_none() {
                                head_token = Some(t.clone());
                            }
                            receipts.push(crate::tsa::tsa_receipt_json(
                                &t,
                                attempt.is_fallback,
                            ));
                        }
                        Err(e) => failed.push(serde_json::json!({
                            "authority_url": attempt.authority_url,
                            "error": e.to_string(),
                        })),
                    }
                }
                let Some(t) = head_token else {
                    return Err(format!(
                        "all TSAs failed: {}",
                        failed
                            .iter()
                            .map(|f| f.to_string())
                            .collect::<Vec<_>>()
                            .join("; ")
                    ));
                };
                if !receipts.is_empty() || !failed.is_empty() {
                    tsa_receipts = Some(
                        serde_json::json!({"tokens": receipts, "failed": failed})
                            .to_string(),
                    );
                }
                Some(crate::checkpoint::rfc3161_token_dict(
                    &t, &self.node_id, last_lc as usize,
                ))
            }
            None => None,
        };
        let head = crate::checkpoint::super_head(
            &self.node_id,
            super_seq,
            *first_seq,
            *last_seq,
            first_lc,
            last_lc,
            span.len() as i64,
            &root,
            token,
        );
        let signed = crate::checkpoint::sign_head(head, ks.as_ref())?;
        let seq = self.store.record_super_checkpoint(&signed)?;
        if let Some(receipts) = &tsa_receipts {
            // Attached evidence, not the cut itself: a
            // failed receipt write is logged, never raised.
            if let Err(e) = self.store.record_super_checkpoint_receipts(
                seq,
                Some(receipts),
                None,
            ) {
                eprintln!(
                    "il2_sidecar: TSA receipts for super-checkpoint {} not recorded (logged): {}",
                    seq, e
                );
            }
        }
        // Witness publication (Item 11): the signed super
        // artifact goes through the same backends and quorum
        // as a checkpoint artifact, in its own chain.
        // Enqueue-only -- a failure here is logged, never
        // raised, and never fails the cut.
        if !self.witness_backends.is_empty() {
            let tokens = tsa_receipts
                .as_ref()
                .and_then(|r| serde_json::from_str::<serde_json::Value>(r).ok())
                .and_then(|v| v.get("tokens").cloned())
                .unwrap_or(serde_json::json!([]));
            if let Err(e) = crate::witness::queue_super_witness_publication(
                &self.store,
                seq,
                &signed,
                ks.as_ref(),
                &tokens,
                &self.witness_backends,
                self.witness_required,
            ) {
                eprintln!(
                    "il2_sidecar: witness enqueue for super-checkpoint {} failed (logged): {}",
                    seq, e
                );
            }
        }
        Ok(Some((seq, signed)))
    }

    /// Best-effort automatic cut at epoch boundaries, called
    /// after a leaf is appended. A checkpoint is derived evidence,
    /// not a decision: a failed cut must never fail the request
    /// whose leaf crossed the boundary (the leaf is already
    /// committed and the response is due). The failure is logged
    /// and the next boundary cut, or a manual POST
    /// /audit/checkpoint, covers the same leaves -- the
    /// consistency proof chains from the previous checkpoint, so
    /// a missed cut loses no coverage.
    fn maybe_cut_checkpoint(&self) {
        if self.keystore.is_none() {
            return;
        }
        let Ok(n) = self.store.leaf_count() else {
            return;
        };
        if n == 0 || n % self.epoch_size != 0 {
            return;
        }
        match self.cut_checkpoint(false) {
            Ok(_) => {}
            Err(e) => eprintln!("il2_sidecar: automatic checkpoint cut failed: {}", e),
        }
    }

    /// Event-driven TSA anchoring (2026-11-16): a critical
    /// leaf — a scope denial, a human override, or a
    /// quarantine record — forces an out-of-band checkpoint
    /// cut immediately, instead of waiting for the next
    /// epoch boundary (up to 10,000 leaves in production).
    /// The TSA timestamp in that checkpoint binds the root
    /// covering the critical leaf to TSA time within about
    /// one TSA round trip, closing the pre-timestamp window
    /// for exactly the leaves that matter most.
    ///
    /// Async and best-effort, by design: the cut runs in
    /// a detached thread, so a slow or failing TSA can
    /// never block the decision whose leaf triggered it
    /// (the leaf is already committed; the anchor is
    /// derived evidence, and the periodic epoch cut still
    /// covers the leaf if the forced cut fails). A failed
    /// cut is logged, never raised. Non-critical events
    /// are a silent no-op.
    ///
    /// Rate-limited to one forced cut per second: a burst
    /// of critical leaves (a misconfigured client hammering
    /// denied paths) must not become a burst of TSA calls.
    /// A critical leaf inside the window is NOT dropped:
    /// it coalesces into ONE delayed cut, scheduled for
    /// the end of the window (at most one pending delayed
    /// cut exists at a time). The delayed cut snapshots
    /// the leaf count when it runs, so it covers every
    /// leaf that arrived during the window -- every
    /// critical leaf is anchored within ~1s + one TSA
    /// round trip, and the TSA still sees at most one
    /// forced call per second. `cut_checkpoint` also
    /// dedups by leaf count, so a cut for a count that
    /// already has a checkpoint returns the existing head.
    pub fn anchor_after_critical_leaf(self: &Arc<Self>, event: &str) {
        if !matches!(event, "SCOPE_GATE" | "HUMAN_OVERRIDE" | "QUARANTINED" | "KEY_ROTATION" | "KEY_REVOCATION" | "NODE_ADDED" | "NODE_REMOVED" | "QUORUM_MEMBERSHIP_CHANGED" | "OPERATOR_KEY_ROTATED" | "OPERATOR_KEY_REVOKED") {
            return;
        }
        let now = crate::gossip::now_ns();
        let last = self.last_anchor_ns.load(Ordering::Relaxed);
        if now.saturating_sub(last) >= 1_000_000_000 {
            self.last_anchor_ns.store(now, Ordering::Relaxed);
            let this = Arc::clone(self);
            let event = event.to_string();
            std::thread::spawn(move || this.log_forced_cut(&event));
            return;
        }
        // Inside the window: coalesce into the one pending
        // delayed cut (or schedule it, if none is pending).
        // A pending cut already covers this leaf.
        if self
            .anchor_pending
            .compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let delay_ns = 1_000_000_000u64.saturating_sub(now.saturating_sub(last));
        let this = Arc::clone(self);
        let event = event.to_string();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_nanos(delay_ns));
            this.anchor_pending.store(false, Ordering::Relaxed);
            this.last_anchor_ns
                .store(crate::gossip::now_ns(), Ordering::Relaxed);
            this.log_forced_cut(&event);
        });
    }

    /// Run one forced checkpoint cut and log the outcome.
    /// A failure is logged, never raised (see above).
    fn log_forced_cut(&self, event: &str) {
        match self.cut_checkpoint(true) {
            Ok(Some((seq, head))) => eprintln!(
                "anchor: forced checkpoint {} after {} leaf (leaf_count {})",
                seq,
                event,
                head.get("leaf_count").and_then(|v| v.as_u64()).unwrap_or(0)
            ),
            Ok(None) => eprintln!("anchor: no checkpoint cut after {} leaf", event),
            Err(e) => eprintln!(
                "anchor: forced checkpoint after {} leaf failed (logged, leaf stands): {}",
                event, e
            ),
        }
    }

    /// Timestamp the current root with the TSA client and
    /// store the token. The digest IS the root (already a
    /// SHA-256 hash). Fails closed when no TSA is configured.
    pub fn anchor_root(&self) -> Result<Value, String> {
        let tsa = self.tsa.as_ref().ok_or_else(|| {
            "no TSA client configured (IL2_TSA_MODE is local_system_clock_unverified)".to_string()
        })?;
        let root = self.store.root()?;
        let token = tsa.timestamp(&root).map_err(|e| e.to_string())?;
        let seq = self.store.record_anchor(&token)?;
        Ok(json!({
            "anchor_seq": seq,
            "root_hex": hex32(&root),
            "gen_time_unix": token.gen_time_unix,
            "serial_hex": token.serial.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
            "imprint_hex": token.imprint.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
            "tsa_name": token.tsa_name,
            "signature_verified": token.signature_verified,
        }))
    }

    /// Commit one decision leaf (commit-before-release). Bumps
    /// the decision metric. Raises on failure: the caller must
    /// treat a failed append as fail-closed DENY.
    /// `scope` carries (profile_id, scope_class) when the gate
    /// admitted the request; None leaves the fields out.
    /// `model` is the model the upstream REPORTED serving (never
    /// the requested one); None leaves the field out (the request
    /// never reached the upstream).
    /// `extra` merges additional fields into the leaf (e.g.
    /// `models_seen`, `system_fingerprint`, chunk index and
    /// swap detail on a SCOPE_MODEL_CHANGED leaf); None adds
    /// nothing. It must never override the fields above.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        session_id: &str,
        decision: &str,
        breach: Option<&str>,
        input_hash: &str,
        output_hash: &str,
        entropy: f64,
        words: usize,
        grace: i64,
        event: &str,
        override_ref: Option<usize>,
        scope: Option<(&str, &str)>,
        model: Option<&str>,
        extra: Option<Value>,
    ) -> Result<usize, String> {
        // A leaf's policy fingerprint is resolved and the leaf
        // appended under the leaf-append lock (roadmap 9 D2):
        // no leaf can land on the wrong side of an activation
        // boundary. The lock is released before the checkpoint
        // cut below (which takes the checkpoint lock).
        let seq = {
            let _append_guard = self.leaf_append_lock();
            let mut leaf = json!({
                "session_id": session_id, "node_id": self.node_id,
                "event": event, "decision": decision,
                "policy_fingerprint": self.session_policy_fingerprint(session_id),
                "measurement_space": "proxy",
                "entropy": crate::merkle::round6(entropy), "words": words,
                "grace": grace, "breach": breach,
                "input_hash": input_hash, "output_hash": output_hash,
            });
            if let Some(r) = override_ref {
                leaf["override_ref"] = json!(r);
            }
            // The pack whose rules produced this verdict
            // (roadmap 9 D2): the session's pinned pack, so the
            // auditor can bind the leaf to the pack in force
            // for that session. Null when no pack was pinned
            // (no pack active at the session's first leaf).
            // A scope denial names its pack even when no
            // profile matched (an unregistered client has no
            // profile, but the gate that denied it is still a
            // pack's gate).
            let binds_pack = scope.is_some() || event == "SCOPE_GATE";
            if let Some((profile, class)) = scope {
                leaf["scope_profile"] = json!(profile);
                leaf["scope_class"] = json!(class);
            }
            if binds_pack {
                leaf["scope_pack_fingerprint"] = match self.session_pack_pin(session_id) {
                    Some(fp) => json!(fp),
                    None => Value::Null,
                };
            }
            if let Some(m) = model {
                leaf["model"] = json!(m);
            }
            if let Some(Value::Object(extra_map)) = extra {
                for (k, v) in extra_map {
                    leaf[k] = v;
                }
            }
            // The tenant this session is bound to (roadmap 9
            // D3): stamped from the binding map, never from
            // the request — a request that presented a
            // different fingerprint never reaches here (the
            // handler refuses it first), so the stamped fp is
            // always the bound one. Sessions with no binding
            // (system leaves, overrides) carry no client_fp.
            if let Some(fp) = self.session_client_fp(session_id) {
                leaf["client_fp"] = json!(fp);
            }
            self.store.append(leaf)?
        };
        let mut m = self.metrics.lock().map_err(|e| e.to_string())?;
        *m.entry(decision.to_string()).or_insert(0) += 1;
        drop(m);
        // Epoch boundary: cut a checkpoint if this leaf crossed one.
        self.maybe_cut_checkpoint();
        Ok(seq)
    }

    /// Append a MARKED leaf (Article 50). Raises on a store
    /// failure -- the caller decides whether that is fail-closed
    /// (non-streaming: do not release) or a recorded gap
    /// (streaming: bytes already left).
    /// `scope_class` is "NON_CRITICAL" when the gate admitted
    /// the request, so a downstream QMS/LIMS gateway can verify
    /// the inclusion proof and refuse anything carrying it.
    /// `model` is the reported model id, as in `record`.
    /// `extra` merges additional fields into the leaf (e.g.
    /// the full `models_seen` list, `system_fingerprint`,
    /// forwarded-malformed-chunk hashes); None adds nothing.
    pub fn record_marked(
        &self,
        session_id: &str,
        input_hash: &str,
        output_hash: &str,
        decision_seqs: &[usize],
        complete: bool,
        scope_class: Option<&str>,
        model: Option<&str>,
        extra: Option<Value>,
    ) -> Result<usize, String> {
        let seq = {
            let _append_guard = self.leaf_append_lock();
            let mut leaf = json!({
                "session_id": session_id, "node_id": self.node_id,
                "event": "MARKED", "decision": "MARKED",
                "policy_fingerprint": self.session_policy_fingerprint(session_id),
                "measurement_space": "proxy",
                "input_hash": input_hash, "output_hash": output_hash,
                "decision_seqs": decision_seqs,
                "method": "il2-header-v1",
                "complete": complete,
            });
            if let Some(c) = scope_class {
                leaf["scope_class"] = json!(c);
            }
            if let Some(m) = model {
                leaf["model"] = json!(m);
            }
            if let Some(Value::Object(extra_map)) = extra {
                for (k, v) in extra_map {
                    leaf[k] = v;
                }
            }
            // The tenant this session is bound to (roadmap 9
            // D3), like record(): a MARKED leaf is part of the
            // session's output, so it carries the same binding.
            if let Some(fp) = self.session_client_fp(session_id) {
                leaf["client_fp"] = json!(fp);
            }
            self.store.append(leaf)?
        };
        // Epoch boundary: cut a checkpoint if this leaf crossed one.
        self.maybe_cut_checkpoint();
        Ok(seq)
    }

    /// Write a SESSION_TENANT_MISMATCH spine leaf (roadmap
    /// 9 D3): a request presented a session id bound to a
    /// different tenant. The leaf records the attempt and
    /// the refusal; it never touches grace or quarantine
    /// state, and it must not create or change the session's
    /// tenant binding or pack pin — the binding is what the
    /// refusal is about. Written through record(), which
    /// stamps client_fp from the binding map (the BOUND
    /// fingerprint), so the leaf's client_fp is the
    /// session's true tenant, never the refuser's; the
    /// extra fields name both fingerprints so the auditor
    /// can verify the conflict (Step 17).
    pub fn record_session_tenant_mismatch(
        &self,
        session_id: &str,
        bound_client_fp: &str,
        presented_client_fp: &str,
        input_hash: &str,
    ) -> Result<usize, String> {
        self.record(
            session_id,
            "DENY",
            Some("SESSION_TENANT_MISMATCH"),
            input_hash,
            "",
            0.0,
            0,
            0,
            "SESSION_TENANT_MISMATCH",
            None,
            None,
            None,
            Some(json!({
                "bound_client_fp": bound_client_fp,
                "presented_client_fp": presented_client_fp,
                "timestamp": Self::rfc3339_now(),
            })),
        )
    }

    /// Write a GATEWAY_AUTH_REJECTED spine leaf (gap 1, step
    /// 3): a request presented a non-empty X-IL2-Client without
    /// a valid gateway credential. The leaf records the attempt
    /// and the refusal; it is written BEFORE any session binding
    /// (the handler refuses before check_session_tenant), so it
    /// never touches grace or quarantine state and never creates
    /// or changes a binding. Written through record(), which
    /// stamps client_fp from the binding map — an unbound
    /// session carries none, so the leaf's client_fp is absent
    /// and the presented fingerprint lives in the details, never
    /// the header value itself (Step 17 verifies it).
    pub fn record_gateway_auth_rejected(
        &self,
        session_id: &str,
        presented_client_fp: &str,
        input_hash: &str,
    ) -> Result<usize, String> {
        self.record(
            session_id,
            "DENY",
            Some("GATEWAY_AUTH_REJECTED"),
            input_hash,
            "",
            0.0,
            0,
            0,
            "GATEWAY_AUTH_REJECTED",
            None,
            None,
            None,
            Some(json!({
                "presented_client_fp": presented_client_fp,
                "timestamp": Self::rfc3339_now(),
            })),
        )
    }

    /// Gateway-bridge enforcement active? (gap 1: a configured
    /// secret turns it on; unset = today's behavior.)
    pub fn gateway_enforcement_active(&self) -> bool {
        self.gateway_secret.is_some()
    }

    /// Is this request's tenant claim gateway-authenticated?
    /// The presented credential must equal the configured
    /// secret (constant-time), and when trusted gateway
    /// addresses are configured the peer must be one of them.
    /// Called only when enforcement is on and the request
    /// presents a non-empty X-IL2-Client.
    pub fn gateway_auth_valid(
        &self,
        presented: Option<&str>,
        peer: Option<IpAddr>,
    ) -> bool {
        let Some(secret) = &self.gateway_secret else {
            return false;
        };
        if !self.trusted_gateway_addrs.is_empty() {
            match peer {
                Some(ip) if self.trusted_gateway_addrs.contains(&ip) => {}
                _ => return false,
            }
        }
        match presented {
            Some(p) => Self::constant_time_eq(p.as_bytes(), secret.as_bytes()),
            None => false,
        }
    }

    /// Constant-time byte equality (gap 1): no early return,
    /// the length difference folded into the accumulator, so a
    /// wrong credential of any length takes the same path.
    /// Hand-rolled because the crate has no `subtle` dependency
    /// and crates.io is unreachable from this VM.
    fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        let mut diff = a.len() ^ b.len();
        let n = a.len().max(b.len());
        for i in 0..n {
            let x = a.get(i).copied().unwrap_or(0);
            let y = b.get(i).copied().unwrap_or(0);
            diff |= (x ^ y) as usize;
        }
        diff == 0
    }

    /// The current time as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`),
    /// for HEARTBEAT / KEY_ROTATION / KEY_REVOCATION leaves.
    /// Node-asserted local time, NOT TSA time: a compromised node
    /// can lie about it, and the auditor treats it as such (the
    /// gap rule reads it as the node's own claim of liveness).
    /// Std-only on purpose: no chrono in this crate.
    pub fn rfc3339_now() -> String {
        let secs = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self::rfc3339_from_unix(secs)
    }

    /// Civil-date conversion (Howard Hinnant's algorithm), so the
    /// timestamp above needs no date crate. Unit-tested against
    /// known epoch values. `pub(crate)` so the OTel adapter can
    /// stamp span start times (seconds precision, matching every
    /// other leaf; the exact nanoseconds ride on `timestamp_ns`).
    pub(crate) fn rfc3339_from_unix(secs: u64) -> String {
        let days = (secs / 86400) as i64;
        let rem = secs % 86400;
        let (hour, min, sec) = (rem / 3600, (rem % 3600) / 60, rem % 60);
        let z = days + 719468;
        let era = if z >= 0 { z } else { z - 146096 } / 146097;
        let doe = z - era * 146097;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = if month <= 2 { y + 1 } else { y };
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            year, month, day, hour, min, sec
        )
    }

    /// Commit one system leaf: HEARTBEAT, KEY_ROTATION,
    /// KEY_REVOCATION, NODE_ADDED, NODE_REMOVED or
    /// QUORUM_MEMBERSHIP_CHANGED. System leaves carry no
    /// request/response, so `input_hash` / `output_hash` are
    /// empty (a SCOPE_GATE DENY already uses "" for output_hash).
    /// `extra` merges the type's fields (metrics, rotation or
    /// revocation metadata); it must never override the envelope.
    /// The store's commit hook already calls
    /// `anchor_after_critical_leaf`, so key and membership events
    /// force a TSA-stamped checkpoint with no call needed here;
    /// HEARTBEAT is not critical and returns early there.
    pub fn record_system(&self, event: &str, extra: Value) -> Result<usize, String> {
        let seq = {
            let _append_guard = self.leaf_append_lock();
            let mut leaf = json!({
                "session_id": "system", "node_id": self.node_id,
                "event": event, "decision": event,
                "policy_fingerprint": self.current_policy_fingerprint(),
                "measurement_space": "proxy",
                "timestamp": Self::rfc3339_now(),
                "input_hash": "", "output_hash": "",
            });
            if let Value::Object(extra_map) = extra {
                for (k, v) in extra_map {
                    leaf[k] = v;
                }
            }
            self.store.append(leaf)?
        };
        self.maybe_cut_checkpoint();
        Ok(seq)
    }

    /// The active pack's `pack_id`, when a pack is active (the
    /// pack JSON carries it); None otherwise. OTel leaves stamp
    /// this as `policy_pack_id` so the auditor can bind the
    /// leaf to the pack in force; the fingerprint binding rides
    /// on the standard `policy_fingerprint` field.
    pub fn active_pack_id(&self) -> Option<String> {
        self.active_pack_json()
            .and_then(|p| p.get("pack_id").and_then(|v| v.as_str()).map(|s| s.to_string()))
    }

    /// Append an already-built OTel leaf (`OTEL_SPAN` or
    /// `OTEL_REFUSED`) to the spine. The leaf carries its own
    /// envelope (system session, `client_asserted`
    /// measurement space, RFC 3339 span time); the store
    /// assigns `seq`. Calls `maybe_cut_checkpoint` like
    /// `record()`. Counts the leaf by event in the metrics
    /// map (best-effort: a poisoned metrics lock never fails
    /// a committed leaf). Recorded, NOT gated: this never
    /// touches containment, grace, or the scope gate.
    pub fn record_otel_leaf(&self, leaf: Value) -> Result<usize, String> {
        let event = leaf
            .get("event")
            .and_then(|v| v.as_str())
            .unwrap_or(crate::otel::OTEL_SPAN_EVENT)
            .to_string();
        let seq = {
            let _append_guard = self.leaf_append_lock();
            self.store.append(leaf)?
        };
        if let Ok(mut m) = self.metrics.lock() {
            *m.entry(event).or_insert(0) += 1;
        }
        self.maybe_cut_checkpoint();
        Ok(seq)
    }

    /// Commit the gateway-enforcement startup leaf (gap 1
    /// completion): the boot posture, recorded before any
    /// request is served. The secret fingerprint is an HMAC
    /// over a fixed label (reusing the S3 client's helper),
    /// truncated to 64 bits — it proves rotation across
    /// restarts without exposing secret material. The policy
    /// binding rides on the standard `policy_fingerprint`
    /// field that `record_system` stamps (folded when a pack
    /// is active, base otherwise). Returns the leaf seq.
    pub fn record_gateway_posture(
        &self,
        gateway_secret: Option<&str>,
    ) -> Result<usize, String> {
        let fingerprint = gateway_secret.map(|secret| {
            let digest =
                crate::s3::hmac_sha256(secret.as_bytes(), b"il2-gateway-fp-v1");
            format!("sha256:{}", &crate::s3::hex(&digest)[..16])
        });
        self.record_system(
            "GATEWAY_AUTH_CONFIGURED",
            serde_json::json!({
                "schema_version": 1,
                "boot_id": uuid::Uuid::new_v4().to_string(),
                "enforcement_active": gateway_secret.is_some(),
                "auth_mechanism": if gateway_secret.is_some() { "shared_secret_header" } else { "none" },
                "secret_fingerprint": fingerprint,
                "network_isolation_attested": false,
            }),
        )
    }

    /// Window gateway enforcement from GATEWAY_AUTH_CONFIGURED
    /// leaves (gap 1 completion): "full" iff the first
    /// CONFIGURED leaf sits at seq 0 with enforcement on and
    /// every CONFIGURED leaf in the window has it on; "none"
    /// iff the first sits at seq 0 with enforcement off and
    /// every CONFIGURED leaf has it off; "partial" otherwise —
    /// including no CONFIGURED leaf at all, or a first leaf
    /// after seq 0 (the posture before the first recorded boot
    /// is unknown), or a malformed posture leaf. Computed over
    /// ALL leaves, never the filtered subset.
    fn gateway_window_enforcement(leaves: &[Value]) -> &'static str {
        let mut first_seq: Option<usize> = None;
        let mut any_true = false;
        let mut any_false = false;
        for (seq, leaf) in leaves.iter().enumerate() {
            if leaf.get("event").and_then(|v| v.as_str())
                != Some("GATEWAY_AUTH_CONFIGURED")
            {
                continue;
            }
            if first_seq.is_none() {
                first_seq = Some(seq);
            }
            match leaf.get("enforcement_active").and_then(|v| v.as_bool()) {
                Some(true) => any_true = true,
                Some(false) => any_false = true,
                // A malformed posture leaf poisons the window:
                // unknown, never full/none.
                None => return "partial",
            }
        }
        match (first_seq, any_true, any_false) {
            (Some(0), true, false) => "full",
            (Some(0), false, true) => "none",
            _ => "partial",
        }
    }

    /// Publish one governance event to the witnesses,
    /// best-effort (Item 6). Called after a governance leaf
    /// appends. A queue failure is logged; the recording
    /// stands. No-op when the witness is off (empty backends)
    /// or no keystore is set (tests that build a Sidecar
    /// without one).
    fn publish_event(&self, event: &str, leaf_seq: i64, fields: Value) {
        if self.witness_backends.is_empty() {
            return;
        }
        let Some(ks) = &self.keystore else {
            return;
        };
        if let Err(e) = crate::witness::queue_event_publication(
            &self.store,
            event,
            &self.node_id,
            leaf_seq,
            &fields,
            ks.as_ref(),
            &self.witness_backends,
            self.witness_required,
        ) {
            eprintln!(
                "sidecar: {} event at leaf {} not queued for witnessing (logged): {}",
                event, leaf_seq, e
            );
        }
    }

    /// Commit one HEARTBEAT leaf (gap 8). Metrics are real values
    /// only: requests served since start and the leaf count at
    /// write time (the seq this leaf will carry). The sidecar
    /// tracks neither active connections nor Lyapunov energy, so
    /// those are not invented here.
    pub fn record_heartbeat(&self) -> Result<usize, String> {
        let leaf_count = self.store.leaf_count().unwrap_or(0);
        let requests = self.requests_served.load(Ordering::Relaxed);
        self.record_system(
            "HEARTBEAT",
            json!({"metrics": {"cumulative_requests": requests, "leaf_count": leaf_count}}),
        )
    }

    /// The canonical bytes the rotation authorization covers:
    /// `{key_id, retiring_key_sha256, incoming_key_sha256,
    /// incoming_public_key_b64}` in the checkpoint canonical
    /// form (sorted-key compact JSON + trailing newline), so the
    /// Python auditor verifies it with the same bytes.
    pub fn rotation_canonical(
        key_id: &str,
        retiring_fp: &str,
        incoming_fp: &str,
        incoming_pub_b64: &str,
        algorithm_id: &str,
    ) -> Vec<u8> {
        crate::merkle::canonical_bytes(&crate::merkle::cval_from_json(&json!({
            "key_id": key_id,
            "retiring_key_sha256": retiring_fp,
            "incoming_key_sha256": incoming_fp,
            "incoming_public_key_b64": incoming_pub_b64,
            // Item 8: the statement names its signing
            // algorithm; the statement is the signed object,
            // so the signature covers the id.
            "algorithm_id": algorithm_id,
        })))
    }

    /// Record a KEY_ROTATION leaf (gap 9). The caller supplies
    /// the incoming key's id, fingerprints and pubkey; the
    /// sidecar verifies the hash binding and that the retiring
    /// fingerprint is its CURRENT signing key, then authorizes
    /// the succession itself by signing the canonical rotation
    /// statement with the retiring key. Fail-closed on every
    /// mismatch: a rotation that does not retire the active key
    /// is not recorded. Recording the leaf does NOT change the
    /// sidecar's signing key — the key change itself is a
    /// redeploy (new key in the custodian, restart); the leaf is
    /// the evidence linking the two keys, and the auditor
    /// verifies the chain across the restart. Returns
    /// (leaf_seq, authorization_signature_b64).
    pub fn record_key_rotation(
        &self,
        key_id: &str,
        retiring_fp: &str,
        incoming_fp: &str,
        incoming_pub_b64: &str,
    ) -> Result<(usize, String), String> {
        let ks = self.keystore.as_ref().ok_or_else(|| {
            "no keystore configured (custody is required to authorize a rotation)".to_string()
        })?;
        if key_id.trim().is_empty() {
            return Err("key_id must not be empty".to_string());
        }
        let incoming_pub = crate::base64_decode(incoming_pub_b64)
            .map_err(|e| format!("incoming_public_key_b64 undecodable: {}", e))?;
        if incoming_pub.len() != 32 {
            return Err("incoming_public_key_b64 must decode to 32 bytes".to_string());
        }
        if sha256_hex(&incoming_pub) != incoming_fp {
            return Err(
                "incoming_key_sha256 does not match incoming_public_key_b64".to_string(),
            );
        }
        if sha256_hex(&ks.public_key()) != retiring_fp {
            return Err(
                "retiring_key_sha256 does not match the current signing key".to_string(),
            );
        }
        let canonical = Self::rotation_canonical(
            key_id,
            retiring_fp,
            incoming_fp,
            incoming_pub_b64,
            ks.algorithm_id(),
        );
        let sig = ks.sign(&canonical).map_err(|e| e.to_string())?;
        let auth_b64 = crate::base64_encode(&sig);
        let seq = self.record_system(
            "KEY_ROTATION",
            json!({
                "key_id": key_id,
                "retiring_key_sha256": retiring_fp,
                "incoming_key_sha256": incoming_fp,
                "incoming_public_key_b64": incoming_pub_b64,
                "authorization_signature_b64": auth_b64,
                // Item 8: the leaf carries the statement's
                // algorithm so the auditor rebuilds the exact
                // signed bytes from the leaf alone.
                "algorithm_id": ks.algorithm_id(),
            }),
        )?;
        Ok((seq, auth_b64))
    }

    /// Record a KEY_REVOCATION leaf (gap 9, stolen-key playbook).
    /// Every field is required; the fingerprint must be lowercase
    /// 64-hex (the auditor matches it exactly against the active
    /// key). No keystore is needed: the leaf is covered by the
    /// checkpoint chain, not by a per-leaf signature, and the
    /// revoking identity / containment action are labels —
    /// recorded and disclosed, not verified. Recording the leaf
    /// does not stop the node signing with the key: the operator
    /// must re-key out of band, and the auditor refuses every
    /// checkpoint cut after the revocation until then.
    pub fn record_key_revocation(
        &self,
        compromised_key_id: &str,
        compromised_fp: &str,
        reason: &str,
        revoking_admin_identity: &str,
        containment_action: &str,
    ) -> Result<usize, String> {
        for (name, v) in [
            ("compromised_key_id", compromised_key_id),
            ("reason", reason),
            ("revoking_admin_identity", revoking_admin_identity),
            ("containment_action", containment_action),
        ] {
            if v.trim().is_empty() {
                return Err(format!("{} must not be empty", name));
            }
        }
        if compromised_fp.len() != 64
            || !compromised_fp
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        {
            return Err(
                "compromised_key_sha256 must be 64 lowercase hex characters".to_string(),
            );
        }
        let fields = json!({
            "compromised_key_id": compromised_key_id,
            "compromised_key_sha256": compromised_fp,
            "reason": reason,
            "revoking_admin_identity": revoking_admin_identity,
            "containment_action": containment_action,
        });
        let seq = self.record_system("KEY_REVOCATION", fields.clone())?;
        // Publish the governance event (item 6).
        self.publish_event("KEY_REVOCATION", seq as i64, fields);
        Ok(seq)
    }

    /// 64 lowercase hex, the shape of a node id and of a
    /// SHA-256 fingerprint.
    fn is_hex64(s: &str) -> bool {
        s.len() == 64
            && s.chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    }

    /// Replay this node's membership leaves into the current
    /// membership state. Delegates to the shared walk (see
    /// `membership_walk_from`); the gossip receiver calls
    /// the same function for spine enforcement.
    fn membership_walk(&self) -> Result<MembershipWalk, String> {
        let count = self.store.leaf_count()?;
        self.membership_walk_up_to(count)
    }

    /// The current effective operator set: the config base
    /// overlaid with the spine's rotation / revocation
    /// leaves, in seq order. The second element is the
    /// revoked ids (terminal — see operator_walk_leaves).
    /// No cache: the walk is O(leaves) and membership
    /// mutations are rare operator actions, not a hot path
    /// (the spec's caching line is a premature optimization;
    /// recorded in the as-built section).
    fn operator_walk(&self) -> Result<(BTreeMap<String, [u8; 32]>, BTreeSet<String>), String> {
        let count = self.store.leaf_count()?;
        let mut leaves = Vec::with_capacity(count);
        for seq in 0..count {
            leaves.push((seq, self.store.leaf(seq)?));
        }
        Ok(operator_walk_leaves(&leaves, &self.operators))
    }

    /// The membership walk bounded at a leaf count: the
    /// active set as it stood when the checkpoint covering
    /// `leaf_count` leaves was cut. The evidence bundle
    /// serves this snapshot so a verifier can check the
    /// attestations that produced the covered revocations.
    fn membership_walk_up_to(&self, leaf_count: usize) -> Result<MembershipWalk, String> {
        membership_walk_from(&self.store, leaf_count)
    }

    /// Assemble the evidence bundle for one checkpoint
    /// (item 2): the signed head, its TSA and witness
    /// receipts, the quarantine manifests the checkpoint
    /// covers, the attestation records behind the covered
    /// quorum revocations, and the membership snapshot at
    /// the checkpoint's leaf count. The bundle adds no new
    /// signature — it is a container of already-signed
    /// pieces, and the node's own pubkey is included so a
    /// verifier needs nothing from the server to check the
    /// head and the manifests.
    /// Build the complete audit package (Item 7, GET
    /// /audit/export): the replay package v1 shape over the
    /// Rust spine. Cuts a checkpoint first when leaves exist
    /// beyond the last one (fail-closed on a TSA failure,
    /// like the Python builder), so the package is always
    /// checkpoint-covered. Rekor entries and S3 objects are
    /// fetched best-effort at export time; every gap lands
    /// in `export_warnings` and is omitted, never retried —
    /// the export never blocks on a witness outage and
    /// never claims an entry it does not hold. The package
    /// is evidence, not a promise: a missing genesis means
    /// it cannot be replayed until the verifier supplies
    /// their trusted copy (see the export spec).
    /// The provenance graph (item 9): the evidence map for the
    /// current store, in the same node/edge shape as Python's
    /// build_provenance_graph over an export package. Read-only:
    /// no checkpoint cut, no network fetches -- a receipt's
    /// entry_uuid / object_url names the Rekor entry / S3 object
    /// without fetching it. A live view of the current store,
    /// not a historical record: the signed report is the durable
    /// artifact, this endpoint is the operator's window onto it.
    pub fn build_provenance_graph(&self) -> Result<Value, String> {
        let leaf_count = self.store.leaf_count()?;
        let checkpoints = self.store.all_checkpoints()?;
        let mut nodes: Vec<Value> = Vec::new();
        let mut edges: Vec<Value> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        // (checkpoint seq, leaf_count) in cut order, for the
        // covering checkpoint of a leaf.
        let mut covers: Vec<(i64, usize)> = Vec::new();
        for (seq, head) in &checkpoints {
            let count = head
                .get("leaf_count")
                .and_then(|v| v.as_u64())
                .ok_or("checkpoint head has no leaf_count")? as usize;
            covers.push((*seq, count));
        }
        let covering = |leaf_seq: usize| -> Option<i64> {
            for (seq, count) in &covers {
                if *count > leaf_seq {
                    return Some(*seq);
                }
            }
            covers.last().map(|(seq, _)| *seq)
        };
        // Checkpoints + TSA tokens + witness receipts.
        let mut witness_by_seq: HashMap<i64, Value> = HashMap::new();
        for (seq, receipt_json) in self.store.all_witness_receipts()? {
            let receipt: Value =
                serde_json::from_str(&receipt_json).map_err(|e| e.to_string())?;
            witness_by_seq.insert(seq, receipt);
        }
        for (seq, head) in &checkpoints {
            let count = head
                .get("leaf_count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let root_hex = head_root_hex(head)?;
            let cid = format!("checkpoint:{}", seq);
            graph_node(
                &mut nodes,
                &mut seen,
                &cid,
                "checkpoint",
                format!("checkpoint {} ({} leaves)", seq, count),
                vec![
                    ("leaf_count", json!(count)),
                    ("root_hex", json!(root_hex)),
                ],
            );
            let tokens: Vec<Value> = match self.store.checkpoint_receipts(*seq)? {
                Some((Some(tsa_json), _)) => {
                    let v: Value =
                        serde_json::from_str(&tsa_json).map_err(|e| e.to_string())?;
                    v.get("tokens")
                        .and_then(|t| t.as_array())
                        .cloned()
                        .unwrap_or_default()
                }
                _ => Vec::new(),
            };
            for (j, tok) in tokens.iter().enumerate() {
                let auth = tok
                    .get("authority_url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("tsa");
                let gen = tok.get("gen_time_unix").and_then(|v| v.as_i64());
                let label = match gen {
                    Some(g) => format!("TSA token {} @{}", auth, g),
                    None => format!("TSA token {}", auth),
                };
                let tid = format!("tsa:{}:{}", seq, j);
                graph_node(&mut nodes, &mut seen, &tid, "tsa_token", label, vec![]);
                graph_edge(&mut edges, &cid, &tid, "anchored_by");
            }
            if let Some(receipt) = witness_by_seq.get(seq) {
                let wid = format!("witness:{}", seq);
                graph_node(
                    &mut nodes,
                    &mut seen,
                    &wid,
                    "witness_receipt",
                    format!("witness receipt for checkpoint {}", seq),
                    vec![],
                );
                graph_edge(&mut edges, &cid, &wid, "witnessed_by");
                graph_recorded_in(&mut nodes, &mut seen, &mut edges, &wid, receipt);
            }
        }
        // Governance events from the leaves, with their witness
        // receipts when present.
        let mut event_receipts: HashMap<String, Value> = HashMap::new();
        for (key, _, receipt_json) in self.store.all_event_receipts()? {
            let receipt: Value =
                serde_json::from_str(&receipt_json).map_err(|e| e.to_string())?;
            event_receipts.insert(key, receipt);
        }
        let mut revocation_by_suspect: HashMap<String, i64> = HashMap::new();
        for seq in 0..leaf_count {
            let leaf = self.store.leaf(seq)?;
            let event = match governance_event_kind(&leaf) {
                Some(e) => e,
                None => continue,
            };
            let eid = format!("event:{}:{}", event, seq);
            graph_node(
                &mut nodes,
                &mut seen,
                &eid,
                "governance_event",
                format!("{} at leaf {}", event, seq),
                vec![("leaf_seq", json!(seq))],
            );
            if let Some(cov) = covering(seq) {
                graph_edge(&mut edges, &format!("checkpoint:{}", cov), &eid, "covers");
            }
            if event == "QUORUM_REVOCATION" {
                if let Some(sus) = leaf.get("suspect_node_id").and_then(|v| v.as_str()) {
                    revocation_by_suspect.insert(sus.to_string(), seq as i64);
                }
            }
            let key = format!("{}:{}", event, seq);
            if let Some(receipt) = event_receipts.get(&key) {
                let wid = format!("witness:event:{}", key);
                graph_node(
                    &mut nodes,
                    &mut seen,
                    &wid,
                    "witness_receipt",
                    format!("witness receipt for {}", key),
                    vec![],
                );
                graph_edge(&mut edges, &eid, &wid, "witnessed_by");
                graph_recorded_in(&mut nodes, &mut seen, &mut edges, &wid, receipt);
            }
        }
        // Quarantine manifests, covered by their checkpoint.
        for (_row, manifest) in self.store.all_quarantines()? {
            let qseq = match manifest
                .get("quarantine_leaf_seq")
                .and_then(|v| v.as_i64())
            {
                Some(q) => q,
                None => continue,
            };
            let mid = format!("manifest:{}", qseq);
            graph_node(
                &mut nodes,
                &mut seen,
                &mid,
                "quarantine_manifest",
                format!("quarantine manifest (leaf {})", qseq),
                vec![],
            );
            if let Some(cov) = covering(qseq as usize) {
                graph_edge(&mut edges, &format!("checkpoint:{}", cov), &mid, "covers");
            }
        }
        // Attestation records: linked to the revocation leaf by
        // suspect (sub-threshold records stand unlinked -- the
        // omission is visible, not hidden).
        for rec in self.store.all_attestations()? {
            let att = match rec.get("attester_node_id_hex").and_then(|v| v.as_str()) {
                Some(a) => a,
                None => continue,
            };
            let sus = match rec.get("suspect_node_id_hex").and_then(|v| v.as_str()) {
                Some(s) => s,
                None => continue,
            };
            let rseq = revocation_by_suspect.get(sus).copied();
            let aid = format!(
                "attestation:{}:{}:{}",
                &att[..att.len().min(8)],
                &sus[..sus.len().min(8)],
                rseq.map(|s| s.to_string())
                    .unwrap_or_else(|| "unknown".to_string())
            );
            graph_node(
                &mut nodes,
                &mut seen,
                &aid,
                "attestation",
                format!(
                    "attestation by {}... against {}...",
                    &att[..att.len().min(8)],
                    &sus[..sus.len().min(8)]
                ),
                vec![],
            );
            let pid = format!("peer:{}", att);
            graph_node(
                &mut nodes,
                &mut seen,
                &pid,
                "peer",
                format!("peer {}...", &att[..att.len().min(16)]),
                vec![],
            );
            graph_edge(&mut edges, &aid, &pid, "by");
            if let Some(rseq) = rseq {
                graph_edge(
                    &mut edges,
                    &format!("event:QUORUM_REVOCATION:{}", rseq),
                    &aid,
                    "attested_by",
                );
            }
        }
        // Membership snapshot at the current leaf count.
        let walk = self.membership_walk_up_to(leaf_count)?;
        if !walk.active.is_empty() {
            if let Some((last_seq, last_head)) = checkpoints.last() {
                let last_count = last_head
                    .get("leaf_count")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let mid = format!("membership:{}", last_count);
                graph_node(
                    &mut nodes,
                    &mut seen,
                    &mid,
                    "membership",
                    format!("membership snapshot ({} members)", walk.active.len()),
                    vec![("leaf_count", json!(last_count))],
                );
                graph_edge(
                    &mut edges,
                    &format!("checkpoint:{}", last_seq),
                    &mid,
                    "covers",
                );
            }
        }
        Ok(json!({"nodes": nodes, "edges": edges}))
    }

    /// Anti-entropy replicas (spec fleet_anti_entropy_spec.md):
    /// the peer spines this node holds, in the Python
    /// build_audit_package shape: per peer, the checkpoint
    /// heads and leaves in order, plus the fork head when a
    /// fork was recorded (else null). Keyed by the peer's
    /// STRING node id (the head's node_id, as the Python
    /// package does) -- the auditor's Step 14 looks the
    /// replica up by the SYNC leaf's peer_id, which is that
    /// string; a hex key would fail the lookup. The hex id
    /// is only the fallback when no head names the peer.
    /// The auditor's Step 14 verifies SYNC leaves against
    /// exactly this section.
    fn build_replicas(&self) -> Result<Value, String> {
        let mut out = serde_json::Map::new();
        for peer_id in self.store.replica_peers()? {
            let checkpoints = self
                .store
                .replica_checkpoints(&peer_id)?
                .into_iter()
                .map(|(_, head)| head)
                .collect::<Vec<_>>();
            let leaves = self
                .store
                .replica_leaves(&peer_id)?
                .into_iter()
                .map(|(_, leaf)| leaf)
                .collect::<Vec<_>>();
            let fork = self
                .store
                .sync_status(&peer_id)?
                .and_then(|s| s.fork_head_json)
                .and_then(|j| serde_json::from_str::<Value>(&j).ok())
                .unwrap_or(Value::Null);
            let peer_key = checkpoints
                .first()
                .and_then(|h| h.get("node_id"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .or_else(|| {
                    fork.get("node_id")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                })
                .unwrap_or_else(|| crate::merkle::hex32(&peer_id));
            out.insert(
                peer_key,
                json!({
                    "checkpoints": checkpoints,
                    "leaves": leaves,
                    "fork": fork,
                }),
            );
        }
        Ok(Value::Object(out))
    }

    /// Anti-entropy status per peer (GET /audit/sync): the
    /// sync_state rows joined with the replica counts. A peer
    /// appears if it has a status row or replica leaves; the
    /// fork head is carried verbatim when one was recorded.
    pub fn sync_statuses(
        &self,
        _gossip: &crate::gossip::GossipState,
    ) -> Result<Value, String> {
        let mut peers: Vec<Value> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for st in self.store.sync_statuses()? {
            let peer_hex = crate::merkle::hex32(&st.peer_id);
            seen.insert(peer_hex.clone());
            let (leaves, checkpoints) = (
                self.store
                    .replica_leaves(&st.peer_id)
                    .map(|v| v.len())
                    .unwrap_or(0),
                self.store
                    .replica_checkpoints(&st.peer_id)
                    .map(|v| v.len())
                    .unwrap_or(0),
            );
            peers.push(json!({
                "peer_id": peer_hex,
                "last_sync_unix": st.last_sync_unix,
                "leaves_replicated": leaves,
                "checkpoints_held": checkpoints,
                "fork": st.fork_head_json
                    .and_then(|j| serde_json::from_str::<Value>(&j).ok())
                    .unwrap_or(Value::Null),
                "last_failure": st.last_failure,
            }));
        }
        for peer_id in self.store.replica_peers()? {
            let peer_hex = crate::merkle::hex32(&peer_id);
            if seen.contains(&peer_hex) {
                continue;
            }
            let (leaves, checkpoints) = (
                self.store
                    .replica_leaves(&peer_id)
                    .map(|v| v.len())
                    .unwrap_or(0),
                self.store
                    .replica_checkpoints(&peer_id)
                    .map(|v| v.len())
                    .unwrap_or(0),
            );
            peers.push(json!({
                "peer_id": peer_hex,
                "last_sync_unix": 0,
                "leaves_replicated": leaves,
                "checkpoints_held": checkpoints,
                "fork": Value::Null,
                "last_failure": Value::Null,
            }));
        }
        Ok(json!(peers))
    }

    /// The trust bundle (spec fleet_trust_bundle_spec.md): TSA
    /// certs, witness pubkeys, auditor pins, and the named
    /// remaining roots. `certs` is (authority, DER) in slot
    /// order; `membership` is the export's membership snapshot
    /// vec; `attesters` is the attester pubkey map. The pins
    /// file is read at export time (operator-provisioned); a
    /// missing/unparseable file yields null pins + a warning,
    /// never a failed export. Returns (bundle, warnings). The
    /// shape matches Python's build_trust_bundle exactly,
    /// including the trust_roots strings.
    fn build_trust_bundle(
        &self,
        certs: &[(String, Vec<u8>)],
        node_pub_b64: Option<&str>,
        membership: &[Value],
        attesters: &serde_json::Map<String, Value>,
    ) -> (Value, Vec<String>) {
        let mut warnings = Vec::new();
        let cert_entries: Vec<Value> = certs
            .iter()
            .map(|(authority, der)| {
                json!({
                    "authority": authority,
                    "cert_der_b64": crate::base64_encode(der),
                    "sha256_hex": crate::http::sha256_hex(der),
                })
            })
            .collect();
        let mut members = serde_json::Map::new();
        for m in membership {
            if let (Some(id), Some(pub_b64), Some(fp)) = (
                m.get("node_id_hex").and_then(|v| v.as_str()),
                m.get("public_key_b64").and_then(|v| v.as_str()),
                m.get("public_key_sha256").and_then(|v| v.as_str()),
            ) {
                members.insert(
                    id.to_string(),
                    json!({"public_key_b64": pub_b64, "public_key_sha256": fp}),
                );
            }
        }
        let (pins, pins_source) = match &self.auditor_pins_path {
            Some(path) => match std::fs::read_to_string(path) {
                Ok(text) => match serde_json::from_str::<Value>(&text) {
                    Ok(Value::Object(map)) => {
                        let mut pins = serde_json::Map::new();
                        let mut bad = false;
                        for (file, v) in &map {
                            match v.as_str() {
                                Some(s) if s.starts_with("sha256:") => {
                                    pins.insert(
                                        file.clone(),
                                        Value::String(s.to_string()),
                                    );
                                }
                                _ => {
                                    bad = true;
                                }
                            }
                        }
                        if bad {
                            warnings.push(format!(
                                "auditor pins file {} has non-sha256 entries; they were dropped",
                                path
                            ));
                        }
                        (
                            Value::Object(pins),
                            Value::String("operator-provisioned".to_string()),
                        )
                    }
                    _ => {
                        warnings.push(format!(
                            "auditor pins file {} is not a JSON object; pins omitted",
                            path
                        ));
                        (Value::Null, Value::Null)
                    }
                },
                Err(e) => {
                    warnings.push(format!(
                        "auditor pins file {} unreadable ({}); pins omitted",
                        path, e
                    ));
                    (Value::Null, Value::Null)
                }
            },
            None => {
                warnings.push(
                    "no auditor pins file configured (IL2_AUDITOR_PINS_PATH); pins omitted from the trust bundle"
                        .to_string(),
                );
                (Value::Null, Value::Null)
            }
        };
        let bundle = json!({
            "bundle_version": 1,
            "tsa_certs_b64": cert_entries,
            "witness_pubkeys": {
                "node": node_pub_b64.map(|s| Value::String(s.to_string())).unwrap_or(Value::Null),
                "members": members,
                "attesters": attesters,
            },
            "auditor_pins": pins,
            "pins_source": pins_source,
            "trust_roots": [
                "genesis: the verifier supplies their trusted genesis copy (the package's genesis is compared, never trusted)",
                "tsa-chain: the verifier's trust store validates the TSA cert chain (the bundle carries the certs, not the root)",
                "auditor-code: the verifier chooses the auditor code they run and recomputes its hashes against the trust-boundary doc",
            ],
        });
        (bundle, warnings)
    }

    pub fn build_audit_export(
        &self,
        tenant: Option<&str>,
    ) -> Result<Value, String> {
        let leaf_count = self.store.leaf_count()?;
        if leaf_count == 0 {
            return Err("no leaves to export".to_string());
        }
        self.cut_checkpoint(true)?;
        let mut warnings: Vec<String> = Vec::new();

        let mut all_leaves = Vec::with_capacity(leaf_count);
        for seq in 0..leaf_count {
            all_leaves.push(self.store.leaf(seq)?);
        }
        // Roadmap 9 D4: a filtered export partitions the
        // spine by tenant. Included: the tenant's own
        // leaves (client_fp == tenant, denials included
        // in full, per David's Q4 answer) plus every
        // tenant-less system leaf, which the verifier
        // needs (activation leaves, membership, mismatch
        // refusals for the tenant's own sessions).
        // Omitted: other tenants' leaves, entirely — no
        // redacted placeholder, because a redacted leaf
        // still discloses its existence, seq, and shape.
        // The omission is disclosed honestly as counts
        // per omitted fingerprint (a hash, never the
        // credential), and every included leaf carries
        // its RFC 6962 inclusion proof against its
        // covering checkpoint head, so the verifier can
        // check membership without seeing the omitted
        // leaves. The histories below are computed from
        // the FULL spine: they are spine-level facts
        // (activation leaves are system leaves, always
        // included), and recomputing them from the
        // filtered subset would misplace the seq-0 entry.
        let leaves: Vec<Value>;
        let mut filtered: Value = Value::Null;
        if let Some(fp) = tenant {
            let mut included: Vec<Value> = Vec::new();
            let mut omitted_counts: std::collections::BTreeMap<
                String,
                usize,
            > = std::collections::BTreeMap::new();
            for leaf in &all_leaves {
                match leaf.get("client_fp").and_then(|v| v.as_str()) {
                    None => included.push(leaf.clone()),
                    Some(other) if other == fp => included.push(leaf.clone()),
                    Some(other) => {
                        *omitted_counts.entry(other.to_string()).or_insert(0) += 1;
                    }
                }
            }
            if included.is_empty() {
                return Err("no leaves for tenant".to_string());
            }
            let omitted_leaves: usize = omitted_counts.values().sum();
            let checkpoints = self.store.all_checkpoints()?;
            let mut inclusion_proofs: Vec<Value> = Vec::new();
            for leaf in &included {
                let seq = leaf
                    .get("seq")
                    .and_then(|v| v.as_u64())
                    .ok_or("included leaf has no seq")? as usize;
                // The covering checkpoint is the first head
                // whose leaf_count is past this leaf; the
                // export cut a checkpoint first, so one
                // always exists. The proof binds the leaf
                // to that head's root, not to the current
                // (longer) tree.
                let covering = checkpoints
                    .iter()
                    .find(|(_, h)| {
                        h.get("leaf_count")
                            .and_then(|v| v.as_u64())
                            .map(|n| (n as usize) > seq)
                            .unwrap_or(false)
                    })
                    .ok_or("no checkpoint covers an included leaf")?;
                let cover_count = covering
                    .1
                    .get("leaf_count")
                    .and_then(|v| v.as_u64())
                    .ok_or("checkpoint head has no leaf_count")? as usize;
                let proof = self.store.inclusion_proof_at(seq, cover_count)?;
                inclusion_proofs.push(json!({
                    "seq": seq,
                    "leaf_count": cover_count,
                    "proof_hex": proof
                        .iter()
                        .map(|h| crate::merkle::hex32(h))
                        .collect::<Vec<String>>(),
                }));
            }
            warnings.push(
                "filtered export: a partial view of the spine for one tenant. Each included leaf was verified by RFC 6962 inclusion proof against its covering checkpoint head, and the omitted-leaf counts reconcile with the checkpoint leaf counts; the root was NOT recomputed from the leaves, so this is not a full replay. The omission counts are the node's claim: only the unfiltered export (or a witness quorum over the full root) proves completeness. The shared scope and jurisdiction packs are included in full (they name profile ids and their client fingerprints) because the auditor needs them to verify the tenant's scope leaves; other tenants' leaf contents are never included."
                    .to_string(),
            );
            filtered = json!({
                "tenant": fp,
                "total_leaves": leaf_count,
                "included_leaves": included.len(),
                "omitted_leaves": omitted_leaves,
                "omitted_leaf_counts": omitted_counts,
                "inclusion_proofs": inclusion_proofs,
            });
            leaves = included;
        } else {
            leaves = all_leaves.clone();
        }
        // Roadmap 9 D3: tenant identity is claimed, not
        // authenticated — say so in every export that
        // carries tenant-bound leaves, so no verifier
        // mistakes the binding for an authenticated
        // boundary. The certificate carries the same
        // disclosure (the auditor's Step 17 scope
        // sentence); the export states it for verifiers
        // that read the package without running the audit.
        if leaves.iter().any(|l| l.get("client_fp").is_some()) {
            if self.gateway_enforcement_active() {
                warnings.push(
                    "tenant binding rests on the gateway credential (X-IL2-Gateway-Auth): X-IL2-Client is honored only from the gateway, and a spoof attempt is refused with a GATEWAY_AUTH_REJECTED leaf (enforcement active at export time). The enforcement is only as strong as the network rule that the sidecar is reachable solely via the gateway; the export cannot prove that rule holds"
                        .to_string(),
                );
            } else {
                warnings.push(
                    "tenant binding rests on the caller-supplied X-IL2-Client header (client fingerprint = sha256 of the header value): the header is caller-controlled, so a session's tenant is a claimed identity, not an authenticated one; authenticating tenants needs mTLS client identity or an authenticating gateway"
                        .to_string(),
                );
            }
        }
        let checkpoints = self.store.all_checkpoints()?;
        let heads: Vec<Value> = checkpoints.iter().map(|(_, h)| h.clone()).collect();

        // Consistency proofs between adjacent checkpoints,
        // in the GET /audit/consistency shape plus the
        // checkpoint seqs, so a reader can check the chain
        // without recomputing it.
        let mut proofs: Vec<Value> = Vec::new();
        for w in checkpoints.windows(2) {
            let (first_seq, first_head) = &w[0];
            let (second_seq, second_head) = &w[1];
            let first_count = first_head
                .get("leaf_count")
                .and_then(|v| v.as_u64())
                .ok_or("checkpoint head has no leaf_count")? as usize;
            let second_count = second_head
                .get("leaf_count")
                .and_then(|v| v.as_u64())
                .ok_or("checkpoint head has no leaf_count")? as usize;
            let proof = self.store.consistency_proof(first_count, second_count)?;
            let first_root_hex = head_root_hex(first_head)?;
            let second_root_hex = head_root_hex(second_head)?;
            proofs.push(json!({
                "first_seq": first_seq,
                "second_seq": second_seq,
                "first": first_count,
                "second": second_count,
                "first_root_hex": first_root_hex,
                "second_root_hex": second_root_hex,
                "proof_hex": proof.iter().map(|h| hex32(h)).collect::<Vec<String>>(),
            }));
        }

        // TSA tokens per checkpoint seq, from the receipts
        // table (the head carries only the first token).
        let mut tsa_tokens_by_seq = serde_json::Map::new();
        for (seq, _) in &checkpoints {
            let tokens: Vec<Value> = match self.store.checkpoint_receipts(*seq)? {
                Some((Some(tsa_json), _)) => {
                    let v: Value =
                        serde_json::from_str(&tsa_json).map_err(|e| e.to_string())?;
                    v.get("tokens")
                        .and_then(|t| t.as_array())
                        .cloned()
                        .unwrap_or_default()
                }
                _ => Vec::new(),
            };
            tsa_tokens_by_seq.insert(seq.to_string(), Value::Array(tokens));
        }
        // The TSA trust anchor for the replay: the cert DER(s).
        // Dual stamping (a secondary URI is configured) emits
        // multi mode (trust bundle, B4): threshold 1 is the
        // FailoverClient's at-least-one-valid contract, and the
        // names are the slot names. Single-URI sidecars keep
        // single mode. The head's signature pins the
        // single-token shape, so the head still carries only
        // the primary token; the secondary token rides in
        // tsa_tokens_by_seq and is verified from the receipt
        // by the replay's time-anchor step (B3).
        //
        // A TSA cert file may hold a BUNDLE of concatenated DER
        // certs (the Sigstore staging TSA signs with two certs
        // across its replicas). The export must carry each cert
        // as its own entry — in the trust bundle AND in the tsa
        // config — or the verifier can never match a token's
        // signer cert against the glued-together blob. When a
        // bundle splits into several certs the tsa config is
        // "multi" with threshold 1 (a token is signed by ONE of
        // the TSA's signer certs); a single cert stays "single".
        fn split_certs(authority: &str, der: Vec<u8>) -> Vec<(String, Vec<u8>)> {
            match crate::tsa::parse_der_certs(&der) {
                Ok(certs) => certs
                    .into_iter()
                    .enumerate()
                    .map(|(i, c)| {
                        let label = if i == 0 {
                            authority.to_string()
                        } else {
                            format!("{}-{}", authority, i + 1)
                        };
                        (label, c)
                    })
                    .collect(),
                Err(_) => vec![(authority.to_string(), der)],
            }
        }
        let (tsa_cfg, tsa_certs): (Value, Vec<(String, Vec<u8>)>) = match &self.tsa {
            Some(_) => match &self.tsa_cert_path {
                Some(path) => match std::fs::read(path) {
                    Ok(primary) => {
                        if self.tsa_secondary_uri.is_some() {
                            let secondary = match &self.tsa_secondary_cert_path {
                                Some(path2) => match std::fs::read(path2) {
                                    Ok(d) => d,
                                    Err(e) => {
                                        warnings.push(format!(
                                            "secondary TSA cert unreadable at export time ({}); the secondary slot falls back to the primary cert",
                                            e
                                        ));
                                        primary.clone()
                                    }
                                },
                                None => primary.clone(),
                            };
                            let primary_certs = split_certs("primary", primary);
                            let secondary_certs =
                                split_certs("secondary", secondary);
                            let mut all: Vec<(String, Vec<u8>)> =
                                Vec::new();
                            all.extend(primary_certs.iter().cloned());
                            all.extend(secondary_certs.iter().cloned());
                            let pubkeys_b64: Vec<Value> = all
                                .iter()
                                .map(|(_, der)| {
                                    Value::String(crate::base64_encode(der))
                                })
                                .collect();
                            let names: Vec<Value> = all
                                .iter()
                                .map(|(a, _)| Value::String(a.clone()))
                                .collect();
                            (
                                json!({
                                    "mode": "multi",
                                    "pubkeys_b64": pubkeys_b64,
                                    "threshold": 1,
                                    "names": names,
                                    "max_time_spread": 300,
                                }),
                                all,
                            )
                        } else {
                            let primary_certs = split_certs("primary", primary);
                            if primary_certs.len() == 1 {
                                (
                                    json!({
                                        "mode": "single",
                                        "pubkey_b64": crate::base64_encode(
                                            &primary_certs[0].1,
                                        ),
                                    }),
                                    primary_certs,
                                )
                            } else {
                                let pubkeys_b64: Vec<Value> = primary_certs
                                    .iter()
                                    .map(|(_, der)| {
                                        Value::String(crate::base64_encode(der))
                                    })
                                    .collect();
                                let names: Vec<Value> = primary_certs
                                    .iter()
                                    .map(|(a, _)| Value::String(a.clone()))
                                    .collect();
                                (
                                    json!({
                                        "mode": "multi",
                                        "pubkeys_b64": pubkeys_b64,
                                        "threshold": 1,
                                        "names": names,
                                        "max_time_spread": 300,
                                    }),
                                    primary_certs,
                                )
                            }
                        }
                    }
                    Err(e) => {
                        warnings.push(format!(
                            "TSA cert unreadable at export time ({}); tokens are in the package but cannot be anchored without the cert",
                            e
                        ));
                        (json!({"mode": "none"}), Vec::new())
                    }
                },
                None => {
                    warnings.push(
                        "no TSA cert path configured; tokens are in the package but cannot be anchored without the cert"
                            .to_string(),
                    );
                    (json!({"mode": "none"}), Vec::new())
                }
            },
            None => (json!({"mode": "none"}), Vec::new()),
        };

        // Witness receipts + entries/objects (best-effort).
        let mut witness_receipts = serde_json::Map::new();
        for (seq, receipt_json) in self.store.all_witness_receipts()? {
            let receipt: Value =
                serde_json::from_str(&receipt_json).map_err(|e| e.to_string())?;
            witness_receipts.insert(seq.to_string(), receipt);
        }
        let mut event_receipts = serde_json::Map::new();
        for (event_key, _, receipt_json) in self.store.all_event_receipts()? {
            let receipt: Value =
                serde_json::from_str(&receipt_json).map_err(|e| e.to_string())?;
            event_receipts.insert(event_key, receipt);
        }
        // Super-checkpoints (Item 11): the signed super-heads
        // whose spans lie inside the exported checkpoint
        // range, their receipts, and their dual-TSA tokens.
        // The export cuts a checkpoint first (above), so the
        // range covers every leaf; a super-head is included
        // when its whole span is in the package.
        let super_checkpoints = self.store.all_super_checkpoints()?;
        let super_heads: Vec<Value> = super_checkpoints
            .iter()
            .map(|(_, h)| h.clone())
            .collect();
        let mut super_receipts = serde_json::Map::new();
        for (seq, receipt_json) in self.store.all_super_witness_receipts()? {
            let receipt: Value =
                serde_json::from_str(&receipt_json).map_err(|e| e.to_string())?;
            super_receipts.insert(seq.to_string(), receipt);
        }
        let mut super_tsa_tokens_by_seq = serde_json::Map::new();
        for (seq, _) in &super_checkpoints {
            let tokens: Vec<Value> = match self.store.super_checkpoint_receipts(*seq)? {
                Some((Some(tsa_json), _)) => {
                    let v: Value =
                        serde_json::from_str(&tsa_json).map_err(|e| e.to_string())?;
                    v.get("tokens")
                        .and_then(|t| t.as_array())
                        .cloned()
                        .unwrap_or_default()
                }
                _ => Vec::new(),
            };
            super_tsa_tokens_by_seq.insert(seq.to_string(), Value::Array(tokens));
        }
        let (rekor_entries_url, rekor_base) = self.rekor_config();
        let mut witness_entries = serde_json::Map::new();
        let mut event_entries = serde_json::Map::new();
        let mut super_witness_entries = serde_json::Map::new();
        let mut witness_s3_objects = serde_json::Map::new();
        // (stream, receipt): 0 = checkpoint receipts feed
        // witness_entries, 1 = event receipts feed
        // event_entries, 2 = super receipts feed
        // super_witness_entries. S3 objects from all three
        // streams land in the shared witness_s3_objects map
        // (keyed by object URL -- the keys differ per stream).
        let mut all_receipts: Vec<(u8, String, &Value)> = Vec::new();
        for (seq, receipt) in witness_receipts.iter() {
            all_receipts.push((0, seq.clone(), receipt));
        }
        for (key, receipt) in event_receipts.iter() {
            all_receipts.push((1, key.clone(), receipt));
        }
        for (seq, receipt) in super_receipts.iter() {
            all_receipts.push((2, seq.clone(), receipt));
        }
        for (stream, _key, receipt) in &all_receipts {
            let receipts = receipt
                .get("receipts")
                .and_then(|r| r.as_object())
                .cloned()
                .unwrap_or_default();
            for (backend, r) in &receipts {
                if backend == "rekor" || backend.starts_with("rekor#") {
                    let uuid = r.get("entry_uuid").and_then(|v| v.as_str());
                    match (uuid, &rekor_entries_url) {
                        (Some(uuid), Some(url)) => {
                            let fetch_url = format!("{}/{}", url.trim_end_matches('/'), uuid);
                            match fetch_rekor_entry(&fetch_url) {
                                Ok(entry) => {
                                    let target = match stream {
                                        1 => &mut event_entries,
                                        2 => &mut super_witness_entries,
                                        _ => &mut witness_entries,
                                    };
                                    target.insert(uuid.to_string(), entry);
                                }
                                Err(e) => warnings.push(format!(
                                    "Rekor entry {} not fetched: {}",
                                    uuid, e
                                )),
                            }
                        }
                        (Some(uuid), None) => warnings.push(format!(
                            "no Rekor backend configured; entry {} not fetched",
                            uuid
                        )),
                        _ => warnings.push(
                            "witness receipt has no entry_uuid; entry not fetched".to_string(),
                        ),
                    }
                } else if backend == "s3" {
                    let object_url = r.get("object_url").and_then(|v| v.as_str());
                    match object_url {
                        Some(url) => match fetch_s3_object(url, self.s3_config.as_ref()) {
                            Ok(bytes) => {
                                witness_s3_objects.insert(
                                    url.to_string(),
                                    Value::String(crate::base64_encode(&bytes)),
                                );
                            }
                            Err(e) => warnings.push(format!(
                                "S3 object {} not fetched: {}",
                                url, e
                            )),
                        },
                        None => warnings.push(
                            "S3 witness receipt has no object_url; object not fetched"
                                .to_string(),
                        ),
                    }
                }
            }
        }

        // Skeleton disclosure (D4): a receipt still a
        // skeleton at export time names its seq and the
        // last_error of the terminal outbox row for that
        // backend, so a verifier sees WHY a receipt is empty
        // instead of only "quorum not met". A skeleton with
        // no terminal row is still pending (or never
        // enqueued) — disclosed as such, not silently.
        for (stream, key, receipt) in all_receipts.iter() {
            let successful = receipt
                .get("successful_witnesses")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            let per_backend = receipt
                .get("receipts")
                .and_then(|v| v.as_object())
                .map(|o| o.len())
                .unwrap_or(0);
            if successful > 0 || per_backend > 0 {
                continue;
            }
            let (kind, seq_field, stream_name) = match stream {
                1 => (
                    crate::outbox::KIND_EVENT_WITNESS,
                    "event_key",
                    "event",
                ),
                2 => (
                    crate::outbox::KIND_SUPER_WITNESS,
                    "super_seq",
                    "super-checkpoint",
                ),
                _ => (crate::outbox::KIND_WITNESS, "checkpoint_seq", "checkpoint"),
            };
            let terminal = match self.store.outbox_terminal_rows_by_kind(kind) {
                Ok(rows) => rows,
                Err(e) => {
                    warnings.push(format!(
                        "could not read terminal outbox rows for {} {}: {}",
                        stream_name, key, e
                    ));
                    continue;
                }
            };
            let mut named = false;
            for (_id, _status, payload_json, last_error) in &terminal {
                let payload: Value =
                    serde_json::from_str(payload_json).unwrap_or(Value::Null);
                let matches = match stream {
                    1 => payload
                        .get("event_key")
                        .and_then(|v| v.as_str())
                        .map(|k| k == key.as_str())
                        .unwrap_or(false),
                    _ => payload
                        .get(seq_field)
                        .and_then(|v| v.as_i64())
                        .map(|s| s.to_string() == *key)
                        .unwrap_or(false),
                };
                if !matches {
                    continue;
                }
                let backend = payload
                    .get("backend_kind")
                    .and_then(|v| v.as_str())
                    .unwrap_or("?");
                warnings.push(format!(
                    "witness receipt for {} {} is unpublished (skeleton): {} failed: {}",
                    stream_name,
                    key,
                    backend,
                    last_error.as_deref().unwrap_or("(no error recorded)")
                ));
                named = true;
            }
            if !named {
                warnings.push(format!(
                    "witness receipt for {} {} is unpublished (skeleton); no terminal outbox row (publication still pending or never enqueued)",
                    stream_name, key
                ));
            }
        }

        // Quarantine manifests (all) and attestation records
        // (raw — see the export spec: no spine seq, so the
        // replay does not consume them).
        let quarantine_manifests: Vec<Value> = self
            .store
            .all_quarantines()?
            .into_iter()
            .map(|(_, m)| m)
            .collect();
        let attestation_records = self.store.all_attestations()?;
        let attestation_seqs = self.store.all_attestation_seqs()?;

        // Membership snapshot at export + registries.
        let walk = self.membership_walk_up_to(leaf_count)?;
        let membership: Vec<Value> = walk
            .active
            .iter()
            .map(|(node_id_hex, fp)| {
                json!({
                    "node_id_hex": node_id_hex,
                    "public_key_sha256": fp,
                    "public_key_b64": walk.pubkeys.get(node_id_hex).map(|s| json!(s)).unwrap_or(Value::Null),
                })
            })
            .collect();
        let officer_pubkeys: serde_json::Map<String, Value> = match self.registry.lock() {
            Ok(reg) => reg
                .officers()
                .into_iter()
                .map(|(id, pub_b64)| (id, Value::String(pub_b64)))
                .collect(),
            Err(e) => return Err(format!("officer registry lock poisoned: {}", e)),
        };
        let operator_pubkeys: serde_json::Map<String, Value> = self
            .operators
            .iter()
            .map(|(id, pubkey)| (id.clone(), Value::String(crate::base64_encode(pubkey))))
            .collect();
        // Operator snapshot (signed operator authorization):
        // the effective set (config overlaid with the spine's
        // rotations, minus revocations) plus the revoked ids.
        // Best-effort: a store error lands in export_warnings
        // and the export ships with a null snapshot, never
        // fails the export.
        let operator_snapshot = match self.operator_walk() {
            Ok((effective, revoked)) => {
                let operators: serde_json::Map<String, Value> = effective
                    .iter()
                    .map(|(id, pubkey)| {
                        (id.clone(), Value::String(crate::base64_encode(pubkey)))
                    })
                    .collect();
                let revoked: Vec<String> = revoked.into_iter().collect();
                json!({ "operators": operators, "revoked": revoked })
            }
            Err(e) => {
                warnings.push(format!("operator snapshot unavailable: {}", e));
                Value::Null
            }
        };
        let attester_pubkeys: serde_json::Map<String, Value> = self
            .fleet_nodes
            .iter()
            .map(|(hex, pubkey)| {
                (
                    hex.clone(),
                    json!({"pubkey_b64": crate::base64_encode(pubkey), "role": "peer"}),
                )
            })
            .collect();

        // Scope-pack history from the spine's activation
        // leaves (roadmap 9 D2): a startup pack writes
        // SCOPE_PACK_ACTIVATED, a hot reload writes
        // PACK_ACTIVATED — the auditor treats both as
        // activation boundaries. policy_history is the real
        // per-seq list [[seq, folded fp], ...] and a COMPLETE
        // timeline from seq 0: it starts with [[0, the first
        // leaf's own fingerprint]] whenever the first leaf is
        // not itself an activation leaf (the fingerprint in
        // force at seq 0, by definition), followed by one
        // entry per activation leaf (each activation leaf's
        // own policy_fingerprint is the fingerprint in force
        // at that leaf). Without the seq-0 entry, a session
        // pinned to the pre-activation pack would write
        // leaves whose fingerprint appears nowhere in the
        // timeline, and the auditor could not accept them.
        let mut scope_pack_history: Vec<Value> = Vec::new();
        let mut jurisdiction_pack_history: Vec<Value> = Vec::new();
        let mut policy_history: Vec<Value> = Vec::new();
        // Roadmap 9 D4: computed from the FULL spine
        // (all_leaves), never the filtered subset — the
        // seq-0 entry is the spine's first leaf's own
        // fingerprint, and a filtered export may have
        // omitted that leaf.
        let first_is_activation = matches!(
            all_leaves
                .first()
                .and_then(|l| l.get("event"))
                .and_then(|v| v.as_str()),
            Some("SCOPE_PACK_ACTIVATED") | Some("PACK_ACTIVATED")
        );
        if !first_is_activation {
            if let Some(fp) = all_leaves
                .first()
                .and_then(|l| l.get("policy_fingerprint"))
                .and_then(|v| v.as_str())
            {
                policy_history.push(json!([0, fp]));
            }
        }
        for (seq, leaf) in all_leaves.iter().enumerate() {
            let event = leaf.get("event").and_then(|v| v.as_str());
            if event == Some("SCOPE_PACK_ACTIVATED") {
                if let Some(fp) = leaf.get("output_hash").and_then(|v| v.as_str()) {
                    scope_pack_history.push(json!([seq, fp]));
                }
            } else if event == Some("PACK_ACTIVATED") {
                // Split by kind (roadmap 9 D5): a jurisdiction
                // activation is not a scope activation, and
                // Step 16 records each timeline separately.
                // A missing pack_kind predates the field, so it
                // reads as scope (only scope activations
                // existed then).
                let kind = leaf.get("pack_kind").and_then(|v| v.as_str());
                if kind == Some("jurisdiction") {
                    if let (Some(pid), Some(fp)) = (
                        leaf.get("pack_id").and_then(|v| v.as_str()),
                        leaf.get("pack_fingerprint").and_then(|v| v.as_str()),
                    ) {
                        jurisdiction_pack_history.push(json!([seq, pid, fp]));
                    }
                } else if let Some(fp) =
                    leaf.get("pack_fingerprint").and_then(|v| v.as_str())
                {
                    scope_pack_history.push(json!([seq, fp]));
                }
            }
            if event == Some("SCOPE_PACK_ACTIVATED") || event == Some("PACK_ACTIVATED") {
                if let Some(fp) = leaf.get("policy_fingerprint").and_then(|v| v.as_str()) {
                    policy_history.push(json!([seq, fp]));
                }
            }
        }
        if policy_history.is_empty() {
            policy_history.push(json!([0, self.current_policy_fingerprint()]));
        }

        // Node keys: the sidecar never re-keys, so the
        // initial key is the current key.
        let ks = self
            .keystore
            .as_ref()
            .ok_or("no keystore configured (custody is required for a signed checkpoint)")?;
        let node_pub_b64 = crate::base64_encode(&ks.public_key());
        if self.genesis.is_none() {
            warnings.push(
                "no genesis provisioned (IL2_GENESIS_PATH unset); this package cannot be replayed until the verifier supplies their trusted genesis copy"
                    .to_string(),
            );
        }

        // Quorum view (live-vs-cold, L1): the CHECKPOINT heads
        // peers last accepted from this node, from
        // `witness_checkpoint_sent` (2026-11-22, roadmap 9
        // gate run 2). The per-leaf `witness_sent` table
        // cannot feed this view: it holds the latest leaf's
        // head, which is a checkpoint head only when that
        // leaf sits on a cut boundary — and once the run's
        // only peer is quarantined no more sends happen at
        // all, so the view vanished even though the peer had
        // accepted every checkpoint head. Best-effort like
        // the rest of the export's witness data — a store
        // read failure here must not fail the export, so it
        // degrades to null (the replay discloses an absent
        // view, as before).
        let (quorum_view, quorum_warning) = match self.store.witness_checkpoint_sent_all() {
            Ok(sent) => quorum_view_from_sent(&sent, &checkpoints),
            Err(e) => {
                warnings.push(format!("quorum view unavailable: {}", e));
                (None, None)
            }
        };
        if let Some(w) = quorum_warning {
            warnings.push(w);
        }

        // Trust bundle (spec fleet_trust_bundle_spec.md): the
        // TSA certs, witness pubkeys and auditor pins, so a
        // verifier needs nothing out-of-band but the three
        // named roots. Best-effort like the rest of the
        // export's trust material — gaps land in
        // export_warnings, never fail the export.
        let (trust_bundle, bundle_warnings) = self.build_trust_bundle(
            &tsa_certs,
            Some(&node_pub_b64),
            &membership,
            &attester_pubkeys,
        );
        warnings.extend(bundle_warnings);

        // Anti-entropy replicas (spec fleet_anti_entropy_spec.md):
        // per peer, the checkpoint heads and leaves this node
        // holds of that peer's spine, plus any fork evidence.
        // Best-effort: a store error lands in export_warnings
        // and the export ships without replicas (Step 14 skips),
        // never fails the export.
        let replicas = match self.build_replicas() {
            Ok(r) => r,
            Err(e) => {
                warnings.push(format!("replicas unavailable: {}", e));
                json!({})
            }
        };

        // Gateway window enforcement (gap 1 completion):
        // derived from the spine's CONFIGURED leaves over ALL
        // leaves, never the filtered subset.
        let gateway_auth_enforced = Self::gateway_window_enforcement(&all_leaves);

        // OperatorFailure (frozen v1): the package carries a
        // failure_summary roll-up projected from the same records
        // failures.json carries. The sidecar holds no
        // OperatorFailure records yet (there is no failures
        // store), so the projection is the empty record set plus
        // the live outbox totals — the same sums healthz reports.
        // Whoever writes the final failures.json sets the
        // failures_sha256 pin via the merge step
        // (il2_operator_failure.merge_failures_into_package); the
        // export itself never claims a pin it did not compute.
        let (outbox_dropped, outbox_exhausted) = match witness_health(self) {
            Ok(wh) => {
                let mut dropped = 0u64;
                let mut exhausted = 0u64;
                for totals in [
                    wh.get("totals"),
                    wh.get("events").and_then(|e| e.get("totals")),
                    wh.get("super").and_then(|e| e.get("totals")),
                ] {
                    let Some(t) = totals else { continue };
                    dropped += t.get("dropped").and_then(|v| v.as_u64()).unwrap_or(0);
                    exhausted += t.get("exhausted").and_then(|v| v.as_u64()).unwrap_or(0);
                }
                (dropped, exhausted)
            }
            Err(e) => {
                warnings.push(format!(
                    "failure_summary outbox totals unavailable: {}",
                    e
                ));
                (0, 0)
            }
        };
        let failure_summary = crate::operator_failure::summarize_failures(
            &[],
            outbox_dropped,
            outbox_exhausted,
        )
        .to_json();

        Ok(json!({
            "package_version": 1,
            "node_id": self.node_id,
            "genesis": self.genesis.clone().unwrap_or(Value::Null),
            "node_public_key_b64": node_pub_b64,
            "initial_checkpoint_pubkey_b64": node_pub_b64,
            "leaves": leaves,
            "checkpoints": heads,
            "consistency_proofs": proofs,
            "witness_receipts": witness_receipts,
            "witness_entries": witness_entries,
            "witness_s3_objects": witness_s3_objects,
            "event_receipts": event_receipts,
            "event_entries": event_entries,
            "super_checkpoints": super_heads,
            "super_checkpoint_receipts": super_receipts,
            "super_tsa_tokens_by_seq": super_tsa_tokens_by_seq,
            "super_witness_entries": super_witness_entries,
            "super_checkpoint_every": self.super_checkpoint_every,
            "tsa_tokens_by_seq": tsa_tokens_by_seq,
            "tsa": tsa_cfg,
            "attestations": Value::Null,
            "attestation_records": attestation_records,
            "attestation_seqs": attestation_seqs,
            "quorum_view": quorum_view.unwrap_or(Value::Null),
            "quarantine_manifests": quarantine_manifests,
            "officer_pubkeys_b64": if officer_pubkeys.is_empty() { Value::Null } else { Value::Object(officer_pubkeys) },
            "attester_pubkeys_b64": if attester_pubkeys.is_empty() { Value::Null } else { Value::Object(attester_pubkeys) },
            "operator_pubkeys_b64": if operator_pubkeys.is_empty() { Value::Null } else { Value::Object(operator_pubkeys) },
            "operator_threshold": if self.operators.is_empty() { Value::Null } else { json!(self.operator_threshold) },
            "operator_snapshot": operator_snapshot,
            "membership": membership,
            "pack": Value::Null,
            "scope_pack": self.active_pack_json().unwrap_or(Value::Null),
            "jurisdiction_packs": Value::Object(
                self.active_jurisdiction_packs()
                    .into_iter()
                    .collect::<serde_json::Map<String, Value>>(),
            ),
            "policy_history": policy_history,
            "filtered": filtered,
            "gateway_enforcement": json!({
                "active": self.gateway_enforcement_active(),
                "mode": if self.gateway_enforcement_active() { "gateway-secret" } else { "off" },
                "trusted_proxy_configured": !self.trusted_gateway_addrs.is_empty(),
            }),
            "gateway_auth_enforced": json!(gateway_auth_enforced),
            "scope_pack_history": scope_pack_history,
            "jurisdiction_pack_history": jurisdiction_pack_history,
            "audit_seed": Value::Null,
            "exported_at_unix": crate::store::now_unix(),
            "rekor_base": rekor_base,
            "leaf_shape": "rust",
            "trust_bundle": trust_bundle,
            "replicas": replicas,
            "export_warnings": warnings,
            "failure_summary": failure_summary,
        }))
    }

    /// The Rekor entries URL + base for the package: from
    /// the first configured Rekor backend (its url is the
    /// full entries endpoint). None when no Rekor backend
    /// is configured.
    fn rekor_config(&self) -> (Option<String>, String) {
        for backend in &self.witness_backends {
            if let crate::witness::WitnessKind::Rekor { url } = &backend.kind {
                let base = url
                    .trim_end_matches('/')
                    .strip_suffix("/api/v1/log/entries")
                    .unwrap_or(url.trim_end_matches('/'))
                    .to_string();
                return (Some(url.clone()), base);
            }
        }
        (None, "https://rekor.sigstore.dev".to_string())
    }

    pub fn build_evidence_bundle(&self, checkpoint_seq: i64) -> Result<Value, String> {
        let Some(head) = self.store.checkpoint_by_seq(checkpoint_seq)? else {
            return Err(format!("no checkpoint seq {}", checkpoint_seq));
        };
        let leaf_count = head
            .get("leaf_count")
            .and_then(|v| v.as_u64())
            .ok_or("checkpoint head has no leaf_count")? as usize;
        let mut manifests = Vec::new();
        for (_seq, manifest) in self.store.all_quarantines()? {
            let covered = manifest
                .get("quarantine_leaf_seq")
                .and_then(|v| v.as_u64())
                .map(|s| (s as usize) < leaf_count)
                .unwrap_or(false);
            if covered {
                manifests.push(manifest);
            }
        }
        // The suspects of the covered QUORUM_REVOCATION
        // leaves: their attestation records are the
        // evidence behind the revocation.
        let mut suspects: Vec<[u8; 32]> = Vec::new();
        for seq in 0..leaf_count {
            let leaf = self.store.leaf(seq)?;
            let is_revocation = leaf.get("event").and_then(|v| v.as_str())
                == Some("QUARANTINED")
                && leaf.get("breach").and_then(|v| v.as_str()) == Some("QUORUM_REVOCATION");
            if is_revocation {
                if let Some(suspect_hex) = leaf
                    .get("suspect_node_id")
                    .and_then(|v| v.as_str())
                {
                    if let Some(id) = crate::gossip::hex32_decode(suspect_hex) {
                        if !suspects.contains(&id) {
                            suspects.push(id);
                        }
                    }
                }
            }
        }
        let mut attestations = Vec::new();
        for suspect in &suspects {
            attestations.extend(self.store.attestations_for(suspect)?);
        }
        let walk = self.membership_walk_up_to(leaf_count)?;
        let membership: Vec<Value> = walk
            .active
            .iter()
            .map(|(node_id_hex, fp)| {
                json!({
                    "node_id_hex": node_id_hex,
                    "public_key_sha256": fp,
                    "public_key_b64": walk.pubkeys.get(node_id_hex).map(|s| json!(s)).unwrap_or(Value::Null),
                })
            })
            .collect();
        let mut bundle = json!({
            "bundle_version": 1,
            "checkpoint_seq": checkpoint_seq,
            "leaf_count": leaf_count,
            "checkpoint": head,
            "node_public_key_b64": self
                .keystore
                .as_ref()
                .map(|ks| Value::String(crate::base64_encode(&ks.public_key())))
                .unwrap_or(Value::Null),
            "quarantine_manifests": manifests,
            "attestations": attestations,
            "membership": membership,
        });
        // Receipts are stored as JSON strings; attach the
        // parsed values, same shape as checkpoint_response.
        if let Ok(Some((tsa, wit))) = self.store.checkpoint_receipts(checkpoint_seq) {
            if let Value::Object(ref mut m) = bundle {
                if let Some(t) = tsa {
                    if let Ok(v) = serde_json::from_str::<Value>(&t) {
                        m.insert("tsa_tokens".to_string(), v);
                    }
                }
                if let Some(w) = wit {
                    if let Ok(v) = serde_json::from_str::<Value>(&w) {
                        m.insert("witness_receipt".to_string(), v);
                    }
                }
            }
        }
        // Trust bundle (B8): the same certs, witness pubkeys
        // and auditor pins as the export, plus this
        // checkpoint's Rekor entries and S3 objects, so the
        // bundle verifies from its own contents with no
        // fetchers and no caller-supplied cert. Best-effort
        // fetches: gaps land in bundle_warnings, never fail
        // the bundle (the verifier then fails the witness
        // check rather than going to the live network).
        let mut bundle_warnings: Vec<String> = Vec::new();
        let mut tsa_certs: Vec<(String, Vec<u8>)> = Vec::new();
        // A TSA cert file may hold a BUNDLE of concatenated DER certs
        // (the Sigstore staging TSA signs with two certs across its
        // replicas). The trust bundle must carry each cert as its own
        // entry, or the auditor's cert-set check can never match a
        // token's signer cert against the glued-together blob.
        // parse_der_certs splits a bundle; a single cert yields one
        // entry (the historical shape). On a parse failure the raw
        // bytes are kept as one entry so the failure is visible to
        // the verifier rather than silently dropping the cert.
        fn split_certs(authority: &str, der: Vec<u8>) -> Vec<(String, Vec<u8>)> {
            match crate::tsa::parse_der_certs(&der) {
                Ok(certs) => certs
                    .into_iter()
                    .enumerate()
                    .map(|(i, c)| {
                        let label = if i == 0 {
                            authority.to_string()
                        } else {
                            format!("{}-{}", authority, i + 1)
                        };
                        (label, c)
                    })
                    .collect(),
                Err(_) => vec![(authority.to_string(), der)],
            }
        }
        if self.tsa.is_some() {
            match &self.tsa_cert_path {
                Some(path) => match std::fs::read(path) {
                    Ok(primary) => {
                        if self.tsa_secondary_uri.is_some() {
                            let secondary = match &self.tsa_secondary_cert_path
                            {
                                Some(path2) => match std::fs::read(path2) {
                                    Ok(d) => d,
                                    Err(e) => {
                                        bundle_warnings.push(format!(
                                            "secondary TSA cert unreadable ({}); the secondary slot falls back to the primary cert",
                                            e
                                        ));
                                        primary.clone()
                                    }
                                },
                                None => primary.clone(),
                            };
                            tsa_certs.extend(split_certs("primary", primary));
                            tsa_certs.extend(split_certs("secondary", secondary));
                        } else {
                            tsa_certs.extend(split_certs("primary", primary));
                        }
                    }
                    Err(e) => bundle_warnings.push(format!(
                        "TSA cert unreadable ({}); tokens in the bundle cannot be anchored without the cert",
                        e
                    )),
                },
                None => bundle_warnings.push(
                    "no TSA cert path configured; tokens in the bundle cannot be anchored without the cert"
                        .to_string(),
                ),
            }
        }
        let attester_pubkeys: serde_json::Map<String, Value> = self
            .fleet_nodes
            .iter()
            .map(|(hex, pubkey)| {
                (
                    hex.clone(),
                    json!({"pubkey_b64": crate::base64_encode(pubkey), "role": "peer"}),
                )
            })
            .collect();
        let node_pub_b64 = self
            .keystore
            .as_ref()
            .map(|ks| crate::base64_encode(&ks.public_key()));
        let (trust_bundle, tb_warnings) = self.build_trust_bundle(
            &tsa_certs,
            node_pub_b64.as_deref(),
            &membership,
            &attester_pubkeys,
        );
        bundle_warnings.extend(tb_warnings);
        let mut witness_entries = serde_json::Map::new();
        let mut witness_s3_objects = serde_json::Map::new();
        if let Some(receipt) = bundle.get("witness_receipt").cloned() {
            let (rekor_entries_url, _) = self.rekor_config();
            let per_backend = receipt
                .get("receipts")
                .and_then(|r| r.as_object())
                .cloned()
                .unwrap_or_default();
            for (backend, r) in &per_backend {
                if backend == "rekor" || backend.starts_with("rekor#") {
                    let uuid = r.get("entry_uuid").and_then(|v| v.as_str());
                    match (uuid, &rekor_entries_url) {
                        (Some(uuid), Some(url)) => {
                            let fetch_url =
                                format!("{}/{}", url.trim_end_matches('/'), uuid);
                            match fetch_rekor_entry(&fetch_url) {
                                Ok(entry) => {
                                    witness_entries.insert(uuid.to_string(), entry);
                                }
                                Err(e) => bundle_warnings.push(format!(
                                    "Rekor entry {} not fetched: {}",
                                    uuid, e
                                )),
                            }
                        }
                        (Some(uuid), None) => bundle_warnings.push(format!(
                            "no Rekor backend configured; entry {} not fetched",
                            uuid
                        )),
                        _ => bundle_warnings.push(
                            "witness receipt has no entry_uuid; entry not fetched"
                                .to_string(),
                        ),
                    }
                } else if backend == "s3" {
                    match r.get("object_url").and_then(|v| v.as_str()) {
                        Some(url) => match fetch_s3_object(url, self.s3_config.as_ref()) {
                            Ok(bytes) => {
                                witness_s3_objects.insert(
                                    url.to_string(),
                                    Value::String(crate::base64_encode(&bytes)),
                                );
                            }
                            Err(e) => bundle_warnings.push(format!(
                                "S3 object {} not fetched: {}",
                                url, e
                            )),
                        },
                        None => bundle_warnings.push(
                            "S3 witness receipt has no object_url; object not fetched"
                                .to_string(),
                        ),
                    }
                }
            }
        }
        if let Value::Object(ref mut m) = bundle {
            m.insert("trust_bundle".to_string(), trust_bundle);
            m.insert("witness_entries".to_string(), Value::Object(witness_entries));
            m.insert(
                "witness_s3_objects".to_string(),
                Value::Object(witness_s3_objects),
            );
            m.insert(
                "bundle_warnings".to_string(),
                Value::Array(
                    bundle_warnings
                        .into_iter()
                        .map(Value::String)
                        .collect(),
                ),
            );
        }
        Ok(bundle)
    }

    /// Record a NODE_ADDED leaf (trust-root evidence, item 1).
    /// The node id is 64 hex (the gossip id, SHA-256 of the node
    /// name); the pubkey must decode to 32 bytes and its SHA-256
    /// must equal the supplied fingerprint. Fail-closed: a node
    /// that is already active, or a pubkey already bound to a
    /// different active node, is refused. `added_by` / `reason`
    /// are operator labels — recorded and disclosed, not
    /// verified — like KEY_REVOCATION's identity fields. No
    /// keystore is needed: the leaf is covered by the checkpoint
    /// chain, not by a per-leaf signature.
    /// Normalize a submitted operator authorization into
    /// one signature list. The multi-sig list
    /// (`operator_signatures_b64`, an array of
    /// {operator_id, signature_b64, operator_algorithm_id})
    /// and the legacy single-sig fields are mutually
    /// exclusive — submitting both is refused as ambiguous.
    /// Returns the list sorted by operator id (so the leaf
    /// is canonical) plus whether it is the multi-sig shape.
    /// A duplicate operator id in the list is refused, as
    /// is an entry with a missing field or an undecodable
    /// signature. In the legacy shape the signer is the
    /// submitter (added_by / removed_by / changed_by /
    /// rotated_by / revoked_by), exactly as in item 3b.
    fn normalize_operator_signatures(
        submitter: &str,
        operator_signature_b64: &str,
        operator_algorithm_id: &str,
        operator_signatures: &Value,
    ) -> Result<(Vec<(String, String, String)>, bool), String> {
        let legacy_alg = if operator_algorithm_id.is_empty() {
            crate::crypto::ALG_ED25519
        } else {
            operator_algorithm_id
        };
        match operator_signatures {
            Value::Array(entries) if !entries.is_empty() => {
                if !operator_signature_b64.is_empty() {
                    return Err(
                        "operator_signatures_b64 and operator_signature_b64 are both present; submit one shape"
                            .to_string(),
                    );
                }
                let mut sigs: Vec<(String, String, String)> = Vec::new();
                for entry in entries {
                    let op_id = entry
                        .get("operator_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let sig_b64 = entry
                        .get("signature_b64")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let alg = entry
                        .get("operator_algorithm_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if op_id.trim().is_empty() || sig_b64.is_empty() {
                        return Err(
                            "operator_signatures_b64 entries need operator_id and signature_b64"
                                .to_string(),
                        );
                    }
                    let alg = if alg.is_empty() {
                        crate::crypto::ALG_ED25519.to_string()
                    } else {
                        alg
                    };
                    if crate::base64_decode(&sig_b64).is_err() {
                        return Err(format!(
                            "operator signature for {} is undecodable",
                            op_id
                        ));
                    }
                    sigs.push((op_id, sig_b64, alg));
                }
                sigs.sort();
                for w in sigs.windows(2) {
                    if w[0].0 == w[1].0 {
                        return Err(format!(
                            "duplicate operator signature for {}",
                            w[0].0
                        ));
                    }
                }
                Ok((sigs, true))
            }
            Value::Array(_) | Value::Null => {
                if operator_signature_b64.is_empty() {
                    return Err(
                        "membership change has no operator signature".to_string()
                    );
                }
                if crate::base64_decode(operator_signature_b64).is_err() {
                    return Err("operator signature undecodable".to_string());
                }
                Ok((
                    vec![(
                        submitter.to_string(),
                        operator_signature_b64.to_string(),
                        legacy_alg.to_string(),
                    )],
                    false,
                ))
            }
            _ => Err("operator_signatures_b64 must be a list".to_string()),
        }
    }

    /// Verify operator authorization over a mutation
    /// payload's canonical bytes (item 3b, extended by the
    /// signed-operator-authorization item). The payload is
    /// the same field set that lands on the leaf, minus the
    /// signatures — compact sorted-key JSON plus a trailing
    /// newline, exactly as the Python payload builders
    /// build it. Each signer signs the payload plus THEIR
    /// own operator_algorithm_id, so the verifier inserts
    /// each signer's id in turn. A signature counts iff it
    /// verifies against the signer's CURRENT effective key
    /// (config overlaid with the spine's rotations, minus
    /// revocations). The legacy single-sig path keeps the
    /// item-3b diagnostics (unknown operator / bad
    /// signature are distinct refusals); the multi-sig
    /// path counts distinct valid signatures like a
    /// quorum — unknown, revoked, and excluded ids do not
    /// count. The submitter must be among the verified
    /// signers, and the count must reach
    /// operator_threshold. Fail-closed: no operator set, a
    /// submitter who did not sign, or too few valid
    /// signatures all refuse.
    fn verify_operator_signatures(
        &self,
        payload_base: &Value,
        sigs: &[(String, String, String)],
        multi: bool,
        exclude: Option<&str>,
        submitter: &str,
    ) -> Result<(), String> {
        if self.operators.is_empty() {
            return Err(
                "no operator set configured (IL2_OPERATORS unset); \
                 membership changes are refused"
                    .to_string(),
            );
        }
        let (effective, _revoked) = self.operator_walk()?;
        if !multi {
            // Legacy single-sig path: the submitter IS the
            // signer (normalize builds the one entry from
            // them), so the item-3b diagnostics stay precise:
            // an unknown operator, a bad signature, and a
            // below-threshold count are three different
            // refusals with three different messages.
            let (op_id, sig_b64, alg_id) = &sigs[0];
            debug_assert_eq!(op_id, submitter);
            let pubkey = effective.get(op_id).ok_or_else(|| {
                format!("operator {} is not a configured operator", op_id)
            })?;
            let sig_raw = crate::base64_decode(sig_b64)
                .map_err(|e| format!("operator signature undecodable: {}", e))?;
            let mut payload = payload_base.clone();
            if let Value::Object(map) = &mut payload {
                map.insert(
                    "operator_algorithm_id".to_string(),
                    Value::String(alg_id.clone()),
                );
            }
            let canonical =
                crate::merkle::canonical_bytes(&crate::merkle::cval_from_json(&payload));
            crate::crypto::verify(Some(alg_id.as_str()), pubkey, &canonical, &sig_raw)
                .map_err(|e| format!("operator signature does not verify: {}", e))?;
            if self.operator_threshold > 1 {
                return Err(format!(
                    "operator authorization needs {} distinct signatures, got 1 ({})",
                    self.operator_threshold, op_id
                ));
            }
            return Ok(());
        }
        let mut verified: BTreeSet<String> = BTreeSet::new();
        for (op_id, sig_b64, alg_id) in sigs {
            if Some(op_id.as_str()) == exclude {
                continue;
            }
            let pubkey = match effective.get(op_id) {
                Some(k) => *k,
                None => continue,
            };
            let sig_raw = match crate::base64_decode(sig_b64) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let mut payload = payload_base.clone();
            if let Value::Object(map) = &mut payload {
                map.insert(
                    "operator_algorithm_id".to_string(),
                    Value::String(alg_id.clone()),
                );
            }
            let canonical =
                crate::merkle::canonical_bytes(&crate::merkle::cval_from_json(&payload));
            // Item 8: dispatch on the signer's algorithm id.
            // The id is inside the signed payload, so flipping
            // it breaks the signature. The key length is
            // checked by the dispatch, per algorithm.
            if crate::crypto::verify(Some(alg_id.as_str()), &pubkey, &canonical, &sig_raw)
                .is_ok()
            {
                verified.insert(op_id.clone());
            }
        }
        if !verified.contains(submitter) {
            return Err(format!(
                "submitter {} did not sign the mutation",
                submitter
            ));
        }
        if verified.len() < self.operator_threshold {
            let mut ids: Vec<String> = verified.iter().cloned().collect();
            ids.sort();
            return Err(format!(
                "operator authorization needs {} distinct signatures, got {} ({})",
                self.operator_threshold,
                verified.len(),
                ids.join(", ")
            ));
        }
        Ok(())
    }


    /// The signature fields that land on the leaf. Multi-sig
    /// leaves carry the full list (sorted by operator id)
    /// PLUS the legacy single-sig fields equal to the first
    /// (lowest-id) signer's signature, so old verifiers
    /// still verify one signature and pass. Legacy leaves
    /// carry only the legacy fields, exactly as in item 3b.
    fn operator_signature_fields(
        sigs: &[(String, String, String)],
        multi: bool,
    ) -> serde_json::Map<String, Value> {
        let mut map = serde_json::Map::new();
        let (_first_id, first_sig, first_alg) = &sigs[0];
        if multi {
            let list: Vec<Value> = sigs
                .iter()
                .map(|(op_id, sig_b64, alg)| {
                    json!({
                        "operator_id": op_id,
                        "signature_b64": sig_b64,
                        "operator_algorithm_id": alg,
                    })
                })
                .collect();
            map.insert(
                "operator_signatures_b64".to_string(),
                Value::Array(list),
            );
        }
        map.insert(
            "operator_signature_b64".to_string(),
            Value::String(first_sig.clone()),
        );
        map.insert(
            "operator_algorithm_id".to_string(),
            Value::String(first_alg.clone()),
        );
        map
    }


    pub fn record_node_added(
        &self,
        node_id_hex: &str,
        public_key_b64: &str,
        public_key_sha256: &str,
        added_by: &str,
        reason: &str,
        operator_signature_b64: &str,
        operator_algorithm_id: &str,
        operator_signatures: &Value,
    ) -> Result<usize, String> {
        if !Self::is_hex64(node_id_hex) {
            return Err("node_id_hex must be 64 lowercase hex characters".to_string());
        }
        if !Self::is_hex64(public_key_sha256) {
            return Err(
                "public_key_sha256 must be 64 lowercase hex characters".to_string(),
            );
        }
        for (name, v) in [("added_by", added_by), ("reason", reason)] {
            if v.trim().is_empty() {
                return Err(format!("{} must not be empty", name));
            }
        }
        let pubkey = crate::base64_decode(public_key_b64)
            .map_err(|e| format!("public_key_b64 undecodable: {}", e))?;
        if pubkey.len() != 32 {
            return Err("public_key_b64 must decode to 32 bytes".to_string());
        }
        if sha256_hex(&pubkey) != public_key_sha256 {
            return Err(
                "public_key_sha256 does not match public_key_b64".to_string(),
            );
        }
        // Signed operator authorization: the mutation needs
        // operator_threshold distinct operator signatures over
        // the payload (legacy single-sig counts as one). The
        // signatures are verified before any spine check, so a
        // forged request fails here even for a well-formed add.
        // `added_by` must be one of the signers.
        let (sigs, multi) = Self::normalize_operator_signatures(
            added_by,
            operator_signature_b64,
            operator_algorithm_id,
            operator_signatures,
        )?;
        self.verify_operator_signatures(
            &json!({
                "added_by": added_by,
                "event": "NODE_ADDED",
                "node_id_hex": node_id_hex,
                "public_key_b64": public_key_b64,
                "public_key_sha256": public_key_sha256,
                "reason": reason,
            }),
            &sigs,
            multi,
            None,
            added_by,
        )?;
        let sig_fields = Self::operator_signature_fields(&sigs, multi);
        let walk = self.membership_walk()?;
        if walk.active.contains_key(node_id_hex) {
            return Err(format!("node {} is already an active member", node_id_hex));
        }
        if let Some(other) = walk.key_to_node.get(public_key_sha256) {
            return Err(format!(
                "public key already bound to active node {}",
                other
            ));
        }
        let mut fields = json!({
            "node_id_hex": node_id_hex,
            "public_key_b64": public_key_b64,
            "public_key_sha256": public_key_sha256,
            "added_by": added_by,
            "reason": reason,
        });
        fields
            .as_object_mut()
            .expect("NODE_ADDED fields is an object")
            .extend(sig_fields.into_iter());
        let seq = self.record_system("NODE_ADDED", fields.clone())?;
        // Publish the governance event (item 6).
        self.publish_event("NODE_ADDED", seq as i64, fields);
        Ok(seq)
    }

    /// Record a NODE_REMOVED leaf. The node must be currently
    /// active per the spine walk; the leaf carries the pubkey
    /// hash from the active record, so the removal names the key
    /// it removes.
    pub fn record_node_removed(
        &self,
        node_id_hex: &str,
        removed_by: &str,
        reason: &str,
        operator_signature_b64: &str,
        operator_algorithm_id: &str,
        operator_signatures: &Value,
    ) -> Result<usize, String> {
        if !Self::is_hex64(node_id_hex) {
            return Err("node_id_hex must be 64 lowercase hex characters".to_string());
        }
        for (name, v) in [("removed_by", removed_by), ("reason", reason)] {
            if v.trim().is_empty() {
                return Err(format!("{} must not be empty", name));
            }
        }
        let walk = self.membership_walk()?;
        let fp = walk
            .active
            .get(node_id_hex)
            .ok_or_else(|| format!("node {} is not an active member", node_id_hex))?;
        // Item 3b: the removal is operator-authorized. The
        // fingerprint comes from the walk (the payload names
        // the key it removes), so the walk lookup precedes
        // the signature check here; the leaf is still only
        // appended after the signature verifies.
        let (sigs, multi) = Self::normalize_operator_signatures(
            removed_by,
            operator_signature_b64,
            operator_algorithm_id,
            operator_signatures,
        )?;
        self.verify_operator_signatures(
            &json!({
                "event": "NODE_REMOVED",
                "node_id_hex": node_id_hex,
                "public_key_sha256": fp,
                "reason": reason,
                "removed_by": removed_by,
            }),
            &sigs,
            multi,
            None,
            removed_by,
        )?;
        let sig_fields = Self::operator_signature_fields(&sigs, multi);
        let mut fields = json!({
            "node_id_hex": node_id_hex,
            "public_key_sha256": fp,
            "removed_by": removed_by,
            "reason": reason,
        });
        fields
            .as_object_mut()
            .expect("NODE_REMOVED fields is an object")
            .extend(sig_fields.into_iter());
        let seq = self.record_system("NODE_REMOVED", fields.clone())?;
        // Publish the governance event (item 6).
        self.publish_event("NODE_REMOVED", seq as i64, fields);
        Ok(seq)
    }

    /// Record a QUORUM_MEMBERSHIP_CHANGED leaf: the snapshot of
    /// the full active set after a change, plus the operator's
    /// claim about what changed since the last snapshot (or
    /// genesis). Both are verified against the spine walk before
    /// recording: the snapshot must equal the walked active set
    /// exactly, and the claimed added/removed lists must equal
    /// the NODE_ADDED / NODE_REMOVED leaves since the previous
    /// snapshot. A mismatch names the difference and refuses.
    pub fn record_membership_changed(
        &self,
        members: &[(String, String)],
        added: &[String],
        removed: &[String],
        changed_by: &str,
        reason: &str,
        operator_signature_b64: &str,
        operator_algorithm_id: &str,
        operator_signatures: &Value,
    ) -> Result<usize, String> {
        for (name, v) in [("changed_by", changed_by), ("reason", reason)] {
            if v.trim().is_empty() {
                return Err(format!("{} must not be empty", name));
            }
        }
        let mut submitted: BTreeMap<String, String> = BTreeMap::new();
        for (node_id, fp) in members {
            if !Self::is_hex64(node_id) {
                return Err(format!(
                    "members: node_id_hex {} is not 64 lowercase hex",
                    node_id
                ));
            }
            if !Self::is_hex64(fp) {
                return Err(format!(
                    "members: public_key_sha256 {} is not 64 lowercase hex",
                    fp
                ));
            }
            if submitted.insert(node_id.clone(), fp.clone()).is_some() {
                return Err(format!("members: duplicate node_id_hex {}", node_id));
            }
        }
        let walk = self.membership_walk()?;
        // Item 3b: the snapshot is operator-authorized. The
        // payload sorts the members by node id and the delta
        // lists, so the signer and the verifier build identical
        // bytes regardless of submission order. Verified before
        // the walk validations below.
        let mut members_sorted = members.to_vec();
        members_sorted.sort();
        let mut added_sorted = added.to_vec();
        added_sorted.sort();
        let mut removed_sorted = removed.to_vec();
        removed_sorted.sort();
        let members_payload: Vec<Value> = members_sorted
            .iter()
            .map(|(node_id, fp)| {
                json!({"node_id_hex": node_id, "public_key_sha256": fp})
            })
            .collect();
        let (sigs, multi) = Self::normalize_operator_signatures(
            changed_by,
            operator_signature_b64,
            operator_algorithm_id,
            operator_signatures,
        )?;
        self.verify_operator_signatures(
            &json!({
                "change": {"added": added_sorted, "removed": removed_sorted},
                "changed_by": changed_by,
                "event": "QUORUM_MEMBERSHIP_CHANGED",
                "members": members_payload,
                "reason": reason,
            }),
            &sigs,
            multi,
            None,
            changed_by,
        )?;
        let sig_fields = Self::operator_signature_fields(&sigs, multi);
        for (node_id, fp) in &walk.active {
            match submitted.get(node_id) {
                None => {
                    return Err(format!(
                        "snapshot mismatch: node {} is active in the spine but absent from the submitted members",
                        node_id
                    ));
                }
                Some(sub_fp) if sub_fp != fp => {
                    return Err(format!(
                        "snapshot mismatch: node {} public_key_sha256 differs (spine {} vs submitted {})",
                        node_id, fp, sub_fp
                    ));
                }
                _ => {}
            }
        }
        for node_id in submitted.keys() {
            if !walk.active.contains_key(node_id) {
                return Err(format!(
                    "snapshot mismatch: node {} is in the submitted members but not active in the spine",
                    node_id
                ));
            }
        }
        let mut walked_added = walk.added_since_snapshot.clone();
        walked_added.sort();
        if added_sorted != walked_added {
            return Err(format!(
                "change mismatch: claimed added {:?} but the spine shows {:?} since the last snapshot",
                added_sorted, walked_added
            ));
        }
        let mut walked_removed = walk.removed_since_snapshot.clone();
        walked_removed.sort();
        if removed_sorted != walked_removed {
            return Err(format!(
                "change mismatch: claimed removed {:?} but the spine shows {:?} since the last snapshot",
                removed_sorted, walked_removed
            ));
        }
        let members_json: Vec<Value> = members
            .iter()
            .map(|(node_id, fp)| {
                json!({"node_id_hex": node_id, "public_key_sha256": fp})
            })
            .collect();
        let mut snapshot_fields = json!({
            "members": members_json,
            "change": {"added": added, "removed": removed},
            "changed_by": changed_by,
            "reason": reason,
        });
        snapshot_fields
            .as_object_mut()
            .expect("QUORUM_MEMBERSHIP_CHANGED fields is an object")
            .extend(sig_fields.into_iter());
        self.record_system("QUORUM_MEMBERSHIP_CHANGED", snapshot_fields)
    }

    /// Record an OPERATOR_KEY_ROTATED leaf (signed operator
    /// authorization). The operator id must be in the effective
    /// set and not revoked; the new key must decode to 32
    /// bytes, its SHA-256 must match, and it must differ from
    /// the current key. Authorization needs
    /// operator_threshold signatures from operators OTHER
    /// than the rotating one — a compromised key cannot
    /// rotate itself into persistence; `rotated_by` must be
    /// one of the signers. Fail-closed: nothing is appended
    /// on any refusal. The leaf joins the critical set (a
    /// forced TSA-stamped checkpoint) and publishes a
    /// governance event, like the membership leaves.
    pub fn record_operator_rotated(
        &self,
        operator_id: &str,
        new_public_key_b64: &str,
        new_public_key_sha256: &str,
        rotated_by: &str,
        reason: &str,
        operator_signature_b64: &str,
        operator_algorithm_id: &str,
        operator_signatures: &Value,
    ) -> Result<usize, String> {
        for (name, v) in [
            ("operator_id", operator_id),
            ("rotated_by", rotated_by),
            ("reason", reason),
        ] {
            if v.trim().is_empty() {
                return Err(format!("{} must not be empty", name));
            }
        }
        if !Self::is_hex64(new_public_key_sha256) {
            return Err(
                "new_public_key_sha256 must be 64 lowercase hex characters".to_string(),
            );
        }
        let new_pubkey = crate::base64_decode(new_public_key_b64)
            .map_err(|e| format!("new_public_key_b64 undecodable: {}", e))?;
        if new_pubkey.len() != 32 {
            return Err("new_public_key_b64 must decode to 32 bytes".to_string());
        }
        if sha256_hex(&new_pubkey) != new_public_key_sha256 {
            return Err(
                "new_public_key_sha256 does not match new_public_key_b64".to_string(),
            );
        }
        // Structural checks against the effective set: the id
        // must be live, and the payload names the old key it
        // rotates from (like NODE_REMOVED, the walk lookup
        // precedes the signature check — the payload needs
        // the walked fingerprint).
        let (effective, revoked) = self.operator_walk()?;
        if revoked.contains(operator_id) {
            return Err(format!(
                "operator {} is revoked and cannot be rotated",
                operator_id
            ));
        }
        let current = effective.get(operator_id).ok_or_else(|| {
            format!("operator {} is not a configured operator", operator_id)
        })?;
        let old_fp = sha256_hex(current);
        if sha256_hex(&new_pubkey) == old_fp {
            return Err(
                "new operator key equals the current key (no-op rotation)".to_string(),
            );
        }
        let (sigs, multi) = Self::normalize_operator_signatures(
            rotated_by,
            operator_signature_b64,
            operator_algorithm_id,
            operator_signatures,
        )?;
        self.verify_operator_signatures(
            &json!({
                "event": "OPERATOR_KEY_ROTATED",
                "new_public_key_b64": new_public_key_b64,
                "new_public_key_sha256": new_public_key_sha256,
                "old_public_key_sha256": old_fp,
                "operator_id": operator_id,
                "reason": reason,
                "rotated_by": rotated_by,
            }),
            &sigs,
            multi,
            Some(operator_id),
            rotated_by,
        )?;
        let sig_fields = Self::operator_signature_fields(&sigs, multi);
        let mut fields = json!({
            "operator_id": operator_id,
            "old_public_key_sha256": old_fp,
            "new_public_key_b64": new_public_key_b64,
            "new_public_key_sha256": new_public_key_sha256,
            "rotated_by": rotated_by,
            "reason": reason,
        });
        fields
            .as_object_mut()
            .expect("OPERATOR_KEY_ROTATED fields is an object")
            .extend(sig_fields.into_iter());
        let seq = self.record_system("OPERATOR_KEY_ROTATED", fields.clone())?;
        // Publish the governance event (item 6).
        self.publish_event("OPERATOR_KEY_ROTATED", seq as i64, fields);
        Ok(seq)
    }

    /// Record an OPERATOR_KEY_REVOKED leaf (signed operator
    /// authorization). The operator id must be in the effective
    /// set (an unknown or already-revoked id cannot be revoked
    /// again); the fingerprint must equal the effective key's
    /// hash, so the leaf names the key it kills.
    /// Authorization needs operator_threshold signatures
    /// from operators OTHER than the revoked one;
    /// `revoked_by` must be one of the signers. Revocation
    /// is terminal for that id: its signatures count for
    /// nothing afterwards and a config re-issue does not
    /// resurrect it. Fail-closed, critical set, governance
    /// event — as for rotation above.
    pub fn record_operator_revoked(
        &self,
        operator_id: &str,
        public_key_sha256: &str,
        revoked_by: &str,
        reason: &str,
        operator_signature_b64: &str,
        operator_algorithm_id: &str,
        operator_signatures: &Value,
    ) -> Result<usize, String> {
        for (name, v) in [
            ("operator_id", operator_id),
            ("revoked_by", revoked_by),
            ("reason", reason),
        ] {
            if v.trim().is_empty() {
                return Err(format!("{} must not be empty", name));
            }
        }
        if !Self::is_hex64(public_key_sha256) {
            return Err(
                "public_key_sha256 must be 64 lowercase hex characters".to_string(),
            );
        }
        let (effective, revoked) = self.operator_walk()?;
        if revoked.contains(operator_id) {
            return Err(format!("operator {} is already revoked", operator_id));
        }
        let current = effective.get(operator_id).ok_or_else(|| {
            format!("operator {} is not a configured operator", operator_id)
        })?;
        if sha256_hex(current) != public_key_sha256 {
            return Err(
                "public_key_sha256 does not match the operator's current key".to_string(),
            );
        }
        let (sigs, multi) = Self::normalize_operator_signatures(
            revoked_by,
            operator_signature_b64,
            operator_algorithm_id,
            operator_signatures,
        )?;
        self.verify_operator_signatures(
            &json!({
                "event": "OPERATOR_KEY_REVOKED",
                "operator_id": operator_id,
                "public_key_sha256": public_key_sha256,
                "reason": reason,
                "revoked_by": revoked_by,
            }),
            &sigs,
            multi,
            Some(operator_id),
            revoked_by,
        )?;
        let sig_fields = Self::operator_signature_fields(&sigs, multi);
        let mut fields = json!({
            "operator_id": operator_id,
            "public_key_sha256": public_key_sha256,
            "revoked_by": revoked_by,
            "reason": reason,
        });
        fields
            .as_object_mut()
            .expect("OPERATOR_KEY_REVOKED fields is an object")
            .extend(sig_fields.into_iter());
        let seq = self.record_system("OPERATOR_KEY_REVOKED", fields.clone())?;
        // Publish the governance event (item 6).
        self.publish_event("OPERATOR_KEY_REVOKED", seq as i64, fields);
        Ok(seq)
    }

    /// Accept a PRE-SIGNED override payload (never a private
    /// key), verify it against the registry and the spine, append
    /// the HUMAN_OVERRIDE leaf, release the target session's
    /// quarantine, and register the one-request exemption.
    /// Returns (override_seq, message). Raises on any failure;
    /// nothing is appended on failure.
    pub fn apply_override(&self, payload: &Value) -> Result<(usize, String), String> {
        let body = payload.get("body").cloned().unwrap_or_else(|| json!({}));
        let target_hash = body
            .get("target_leaf_hash")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let (target_seq, target_leaf) = self
            .store
            .find_by_hash(&target_hash)?
            .ok_or_else(|| "target leaf not found in spine".to_string())?;
        let registry = self.registry.lock().map_err(|e| e.to_string())?;
        let manager = OverrideManager::new(&registry);
        let (ok, msg) = manager.verify_override_leaf(
            payload,
            Some(&target_leaf),
            Some(target_seq),
            Some(self.store.leaf_count()?),
        );
        if !ok {
            return Err(format!("override rejected: {}", msg));
        }
        if !OverrideManager::is_effective(payload, None) {
            return Err("override rejected: expired".to_string());
        }
        // Scope breaches are never overridable. Widening a scope
        // means shipping a new signed pack, not an override.
        let exempt_breach = body
            .get("exempt_breach")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if exempt_breach.starts_with("SCOPE_") {
            return Err("override rejected: SCOPE_* breaches are not overridable".to_string());
        }
        // The override leaf belongs to the target session, so
        // it carries that session's pinned pack (roadmap 9 D2).
        let target_session_id = target_leaf
            .get("session_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let seq = {
            let _append_guard = self.leaf_append_lock();
            let leaf = json!({
                "session_id": target_session_id,
                "node_id": self.node_id,
                "event": "HUMAN_OVERRIDE",
                "decision": "OVERRIDE",
                "policy_fingerprint": self.session_policy_fingerprint(&target_session_id),
                "measurement_space": "proxy",
                "entropy": 0.0, "words": 0, "grace": 0, "breach": Value::Null,
                "override": payload,
            });
            self.store.append(leaf)?
        };
        let session_id = target_session_id;
        self.governor.release_session(&session_id);
        let expires_at = body.get("expires_at").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let input_hash = body.get("input_hash").and_then(|v| v.as_str()).unwrap_or("");
        self.governor.register_exemption(input_hash, exempt_breach, expires_at, seq);
        Ok((seq, "override accepted".to_string()))
    }
}

// ---------------------------------------------------------------------
// Minimal HTTP plumbing (std-only)
// ---------------------------------------------------------------------

struct Request {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

/// The checkpoint response body: the head plus the receipts
/// attached after the cut (dual-TSA tokens, witness
/// publication) when present — additive, so old clients
/// ignore them. Used by both the latest-checkpoint and
/// the ?seq=N branches (the first version only attached
/// them on ?seq=N, so the latest checkpoint looked
/// unpublished).
/// The witness health view (Item 5): per-backend queue
/// depth and last success, for the operator. Counts come
/// from the outbox rows (kind `witness`, backend read from
/// the payload — no schema change); `last_success_unix` is
/// the max `recorded_at_unix` over the backend's receipts
/// (node-asserted wall clock, operational metadata). A
/// backend with no rows yet reports zeros. Witness disabled
/// → empty backends, required 0 (200, not 404 — the
/// endpoint reports, it does not gate).
/// Per-backend witness stats from one stream's outbox rows
/// and receipt JSONs (Item 5 checkpoints, Item 6 events — one
/// helper so the two sections cannot drift). Returns
/// (backends, totals) in the health shape: each backend
/// {name, kind, queued, published, retrying, exhausted,
/// dropped, last_success_unix, oldest_pending_unix}, plus
/// the summed totals. `backends` seeds the map so a
/// configured backend with no rows yet still appears.
/// `receipt_jsons` supply `last_success_unix` from each
/// backend receipt's `recorded_at_unix`.
fn witness_backend_stats(
    rows: &[(i64, String, i64, String, i64, i64)],
    receipt_jsons: &[String],
    backends: &[crate::witness::WitnessBackend],
) -> (Vec<Value>, Value) {
    let mut stats: BTreeMap<String, serde_json::Map<String, Value>> = BTreeMap::new();
    let ensure = |stats: &mut BTreeMap<String, serde_json::Map<String, Value>>,
                      name: &str,
                      kind: &str| {
        stats.entry(name.to_string()).or_insert_with(|| {
            let mut m = serde_json::Map::new();
            m.insert("name".to_string(), json!(name));
            m.insert("kind".to_string(), json!(kind));
            m.insert("queued".to_string(), json!(0));
            m.insert("published".to_string(), json!(0));
            m.insert("retrying".to_string(), json!(0));
            m.insert("exhausted".to_string(), json!(0));
            m.insert("dropped".to_string(), json!(0));
            m.insert("last_success_unix".to_string(), Value::Null);
            m.insert("oldest_pending_unix".to_string(), Value::Null);
            m
        });
    };
    for backend in backends {
        let kind = match &backend.kind {
            crate::witness::WitnessKind::Rekor { .. } => "rekor",
            crate::witness::WitnessKind::S3 { .. } => "s3",
        };
        ensure(&mut stats, &backend.name, kind);
    }
    let bump = |m: &mut serde_json::Map<String, Value>, key: &str| {
        let n = m.get(key).and_then(|v| v.as_u64()).unwrap_or(0);
        m.insert(key.to_string(), json!(n + 1));
    };
    for (_id, status, retry_count, payload_json, created_at, _next) in rows {
        let payload: serde_json::Value =
            serde_json::from_str(payload_json).unwrap_or(serde_json::json!({}));
        let name = payload
            .get("backend")
            .and_then(|v| v.as_str())
            .unwrap_or("rekor")
            .to_string();
        let kind = payload
            .get("backend_kind")
            .and_then(|v| v.as_str())
            .unwrap_or("rekor")
            .to_string();
        ensure(&mut stats, &name, &kind);
        let m = stats.get_mut(&name).unwrap();
        match status.as_str() {
            "PENDING" => {
                bump(m, "queued");
                if *retry_count > 0 {
                    bump(m, "retrying");
                }
                let oldest = m
                    .get("oldest_pending_unix")
                    .and_then(|v| v.as_i64());
                if oldest.map(|o| *created_at < o).unwrap_or(true) {
                    m.insert("oldest_pending_unix".to_string(), json!(created_at));
                }
            }
            "IN_FLIGHT" => {
                if *retry_count > 0 {
                    bump(m, "retrying");
                }
            }
            "SENT" => bump(m, "published"),
            "EXHAUSTED" => bump(m, "exhausted"),
            "DROPPED" => bump(m, "dropped"),
            _ => {}
        }
    }
    for receipt_json in receipt_jsons {
        let receipt: serde_json::Value =
            serde_json::from_str(receipt_json).unwrap_or(serde_json::json!({}));
        if let Some(map) = receipt.get("receipts").and_then(|v| v.as_object()) {
            for (name, r) in map {
                if let Some(t) = r.get("recorded_at_unix").and_then(|v| v.as_i64()) {
                    ensure(&mut stats, name, "rekor");
                    let m = stats.get_mut(name).unwrap();
                    let cur = m
                        .get("last_success_unix")
                        .and_then(|v| v.as_i64());
                    if cur.map(|c| t > c).unwrap_or(true) {
                        m.insert("last_success_unix".to_string(), json!(t));
                    }
                }
            }
        }
    }
    let backends: Vec<Value> = stats.values().map(|m| Value::Object(m.clone())).collect();
    let totals = {
        let mut t = serde_json::Map::new();
        for key in ["queued", "published", "retrying", "exhausted", "dropped"] {
            let n: u64 = backends
                .iter()
                .filter_map(|b| b.get(key).and_then(|v| v.as_u64()))
                .sum();
            t.insert(key.to_string(), json!(n));
        }
        let last = backends
            .iter()
            .filter_map(|b| b.get("last_success_unix").and_then(|v| v.as_i64()))
            .max();
        t.insert(
            "last_success_unix".to_string(),
            last.map(|v| json!(v)).unwrap_or(Value::Null),
        );
        let oldest = backends
            .iter()
            .filter_map(|b| b.get("oldest_pending_unix").and_then(|v| v.as_i64()))
            .min();
        t.insert(
            "oldest_pending_unix".to_string(),
            oldest.map(|v| json!(v)).unwrap_or(Value::Null),
        );
        Value::Object(t)
    };
    (backends, totals)
}

pub fn witness_health(sidecar: &Sidecar) -> Result<Value, String> {
    let rows = sidecar.store.witness_outbox_rows()?;
    let receipts = sidecar.store.all_witness_receipts()?;
    let receipt_jsons: Vec<String> =
        receipts.into_iter().map(|(_, j)| j).collect();
    let (backends, totals) = witness_backend_stats(
        &rows,
        &receipt_jsons,
        &sidecar.witness_backends,
    );
    // Governance events (item 6): the same per-backend shape
    // over the event_witness rows + event receipts, so the
    // operator sees event publication health separately from
    // checkpoint health (the two streams drain
    // independently).
    let event_rows = sidecar
        .store
        .outbox_rows_by_kind(crate::outbox::KIND_EVENT_WITNESS)?;
    let event_receipts = sidecar.store.all_event_receipts()?;
    let event_jsons: Vec<String> = event_receipts
        .into_iter()
        .map(|(_, _, j)| j)
        .collect();
    let (event_backends, event_totals) = witness_backend_stats(
        &event_rows,
        &event_jsons,
        &sidecar.witness_backends,
    );
    // Super-checkpoints (item 11): the same per-backend shape
    // over the super_witness rows + super receipts, so the
    // operator sees super publication health separately from
    // checkpoint and event health (the three streams drain
    // independently).
    let super_rows = sidecar
        .store
        .outbox_rows_by_kind(crate::outbox::KIND_SUPER_WITNESS)?;
    let super_receipts = sidecar.store.all_super_witness_receipts()?;
    let super_jsons: Vec<String> = super_receipts
        .into_iter()
        .map(|(_, j)| j)
        .collect();
    let (super_backends, super_totals) = witness_backend_stats(
        &super_rows,
        &super_jsons,
        &sidecar.witness_backends,
    );
    Ok(json!({
        "required_witnesses": sidecar.witness_required,
        "backends": backends,
        "totals": totals,
        "events": {
            "required_witnesses": sidecar.witness_required,
            "backends": event_backends,
            "totals": event_totals,
        },
        "super": {
            "required_witnesses": sidecar.witness_required,
            "backends": super_backends,
            "totals": super_totals,
        },
        "s3_object_lock": sidecar
            .s3_object_lock
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or(Value::Null),
    }))
}

/// Roadmap 10 D2 thresholds (named, so the operator's monitor
/// and docs/operator_health.md agree on the numbers):
/// - outbox lag: a receipt still unpublished 600s after it was
///   enqueued is degraded — the D3 retry budget is 10 attempts
///   over ~17 minutes, so 10 minutes without draining means
///   the queue is stuck, not retrying. Any EXHAUSTED row
///   (needs an operator re-drive) or DROPPED row is degraded
///   on its own.
/// - heartbeat: the auditor's Step 8 continuity window is 300s.
pub const HEALTH_OUTBOX_LAG_MAX_AGE_SECS: i64 = 600;
pub const HEALTH_HEARTBEAT_MAX_AGE_SECS: i64 = 300;
/// How far back /health scans for the newest HEARTBEAT leaf.
/// A busy node can write many leaves between heartbeats; 5000
/// point lookups bound the scan without missing a heartbeat on
/// any realistic interval. A heartbeat older than the scan
/// reports as unknown, not as ok — see heartbeat_status.
const HEALTH_HEARTBEAT_SCAN: usize = 5000;

/// The outbox-lag verdict from the summed witness totals:
/// degraded when the oldest unpublished receipt is older than
/// the lag threshold, or any row is EXHAUSTED or DROPPED.
fn outbox_lag_status(
    oldest_age_secs: Option<i64>,
    exhausted: u64,
    dropped: u64,
) -> &'static str {
    if exhausted > 0
        || dropped > 0
        || oldest_age_secs
            .map(|a| a > HEALTH_OUTBOX_LAG_MAX_AGE_SECS)
            .unwrap_or(false)
    {
        "degraded"
    } else {
        "ok"
    }
}

/// The heartbeat verdict: off when the interval is unset/0
/// (opt-in, the default); unknown when the interval is set
/// but no heartbeat leaf exists in the scan window (a fresh
/// node, or a heartbeat older than the scan — the operator
/// checks the auditor's Step 8 for the full picture); ok or
/// degraded against the 300s continuity window.
fn heartbeat_status(interval_secs: u64, last_age_secs: Option<i64>) -> &'static str {
    if interval_secs == 0 {
        "off"
    } else {
        match last_age_secs {
            None => "unknown",
            Some(age) if age <= HEALTH_HEARTBEAT_MAX_AGE_SECS => "ok",
            Some(_) => "degraded",
        }
    }
}

/// Parse exactly the `YYYY-MM-DDTHH:MM:SSZ` shape
/// `rfc3339_now` emits (UTC, whole seconds, no fraction, no
/// offset). Anything else is None — the parser is the strict
/// inverse of the formatter, not a general RFC 3339 reader.
/// Ranges are validated (month 1-12, day valid for the month
/// incl. leap years, hour/min/sec in range).
fn rfc3339_to_unix(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let num = |a: usize, z: usize| -> Option<i64> {
        let mut v: i64 = 0;
        for i in a..z {
            if !b[i].is_ascii_digit() {
                return None;
            }
            v = v * 10 + (b[i] - b'0') as i64;
        }
        Some(v)
    };
    let (year, month, day) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (hour, min, sec) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    if !(1..=12).contains(&month) || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let dim = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
        [(month - 1) as usize];
    if day < 1 || day > dim {
        return None;
    }
    // Days from civil (Howard Hinnant), inverse of
    // rfc3339_from_unix.
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hour * 3600 + min * 60 + sec)
}

/// Age in seconds of the newest HEARTBEAT leaf, or None when
/// no heartbeat leaf exists in the last HEALTH_HEARTBEAT_SCAN
/// leaves. A leaf whose timestamp does not parse is skipped,
/// not treated as a heartbeat — the scan looks for evidence,
/// and a malformed timestamp is not evidence.
fn last_heartbeat_age(sidecar: &Sidecar, now: i64) -> Result<Option<i64>, String> {
    let leaf_count = sidecar.store.leaf_count()?;
    let start = leaf_count.saturating_sub(HEALTH_HEARTBEAT_SCAN);
    for seq in (start..leaf_count).rev() {
        let leaf = sidecar.store.leaf(seq)?;
        if leaf.get("event").and_then(|v| v.as_str()) != Some("HEARTBEAT") {
            continue;
        }
        if let Some(ts) = leaf.get("timestamp").and_then(|v| v.as_str()) {
            if let Some(unix) = rfc3339_to_unix(ts) {
                return Ok(Some(now - unix));
            }
        }
    }
    Ok(None)
}

/// Roadmap 10 D2 — the unified health & alerting surface.
///
/// GET /health returns one JSON object: an overall status plus
/// one entry per signal, each with its named threshold and its
/// current value, so the operator's monitor consumes values
/// instead of prose. It is read-only and it reports, it never
/// gates — the same posture as /healthz and /audit/witness:
/// a degraded signal never refuses traffic, it names what the
/// operator must do (see docs/operator_health.md).
///
/// Signals (each `status` is ok | degraded, plus off /
/// not_applicable / unknown where a signal can be absent):
/// - liveness: the store answers; leaf_count.
/// - witness: the /audit/witness totals summed over the three
///   streams (checkpoint, event, super), plus the outbox lag:
///   unpublished (PENDING rows) count and the oldest pending
///   age. Degraded per outbox_lag_status. IN_FLIGHT rows are
///   not counted: they either complete or return to PENDING
///   on retry, so a stuck queue always shows up as PENDING.
/// - heartbeat: the newest HEARTBEAT leaf's age against the
///   auditor's Step 8 continuity window (300s).
/// - object_lock: the startup S3 Object Lock check. Not
///   applicable when no S3 backend is configured; degraded
///   when the check recorded disabled or failed — the check
///   still warns, never refuses startup (roadmap 8 D6).
/// - checkpoint: the latest checkpoint must carry a TSA
///   token; a cut that lands without one means the TSA path
///   failed. Also degraded when the spine holds at least one
///   full epoch of leaves and no checkpoint exists at all.
pub fn health(sidecar: &Sidecar) -> Result<Value, String> {
    let now = crate::store::now_unix();
    let leaf_count = sidecar.store.leaf_count()?;

    // Witness: reuse witness_health for the per-stream
    // numbers, so /health and /audit/witness cannot drift.
    let wh = witness_health(sidecar)?;
    let mut unpublished: u64 = 0;
    let mut exhausted: u64 = 0;
    let mut dropped: u64 = 0;
    let mut oldest_pending: Option<i64> = None;
    for totals in [
        wh.get("totals"),
        wh.get("events").and_then(|e| e.get("totals")),
        wh.get("super").and_then(|e| e.get("totals")),
    ] {
        let Some(t) = totals else { continue };
        unpublished += t.get("queued").and_then(|v| v.as_u64()).unwrap_or(0);
        exhausted += t.get("exhausted").and_then(|v| v.as_u64()).unwrap_or(0);
        dropped += t.get("dropped").and_then(|v| v.as_u64()).unwrap_or(0);
        if let Some(o) = t.get("oldest_pending_unix").and_then(|v| v.as_i64()) {
            oldest_pending = Some(match oldest_pending {
                Some(cur) if cur < o => cur,
                _ => o,
            });
        }
    }
    let oldest_age_secs = oldest_pending.map(|o| now - o);
    let witness_status = outbox_lag_status(oldest_age_secs, exhausted, dropped);

    // Heartbeat: newest HEARTBEAT leaf, bounded scan back.
    let interval_secs = sidecar
        .heartbeat_interval_secs
        .load(Ordering::Relaxed);
    let last_heartbeat_age_secs = last_heartbeat_age(sidecar, now)?;
    let heartbeat_status = heartbeat_status(interval_secs, last_heartbeat_age_secs);

    // Object Lock: the startup check, or not-applicable.
    let s3_configured = sidecar.witness_backends.iter().any(|b| {
        matches!(b.kind, crate::witness::WitnessKind::S3 { .. })
    });
    let lock = sidecar
        .s3_object_lock
        .lock()
        .ok()
        .and_then(|g| g.clone());
    let object_lock_status = match (&lock, s3_configured) {
        (_, false) => "not_applicable",
        (Some(v), true) if v.get("enabled").and_then(|e| e.as_bool()) == Some(true) => "ok",
        (Some(_), true) => "degraded",
        (None, true) => "degraded",
    };

    // Checkpoint: the latest cut must be TSA-stamped, and a
    // spine with a full epoch of leaves must have a cut.
    let latest = sidecar.store.latest_checkpoint()?;
    let (checkpoint_seq, checkpoint_leaf_count, tsa_stamped) = match &latest {
        Some((seq, head)) => (
            Some(*seq),
            head.get("leaf_count").and_then(|v| v.as_u64()),
            head.get("timestamp_token").is_some(),
        ),
        None => (None, None, false),
    };
    let checkpoint_status = if latest.is_some() && !tsa_stamped {
        "degraded"
    } else if leaf_count == 0 || latest.is_some() {
        "ok"
    } else if leaf_count >= sidecar.epoch_size {
        "degraded"
    } else {
        "ok"
    };

    let overall = if [
        witness_status,
        heartbeat_status,
        object_lock_status,
        checkpoint_status,
    ]
    .iter()
    .any(|s| *s == "degraded")
    {
        "degraded"
    } else {
        "ok"
    };
    Ok(json!({
        "status": overall,
        "leaf_count": leaf_count,
        "signals": {
            "liveness": {"status": "ok", "leaf_count": leaf_count},
            "witness": {
                "status": witness_status,
                "required_witnesses": sidecar.witness_required,
                "unpublished": unpublished,
                "oldest_age_secs": oldest_age_secs,
                "exhausted": exhausted,
                "dropped": dropped,
                "streams": {
                    "checkpoint": wh.get("totals").cloned().unwrap_or(Value::Null),
                    "event": wh.get("events").and_then(|e| e.get("totals")).cloned().unwrap_or(Value::Null),
                    "super": wh.get("super").and_then(|e| e.get("totals")).cloned().unwrap_or(Value::Null),
                },
            },
            "heartbeat": {
                "status": heartbeat_status,
                "interval_secs": interval_secs,
                "last_heartbeat_age_secs": last_heartbeat_age_secs,
            },
            "object_lock": {
                "status": object_lock_status,
                "state": lock.unwrap_or(Value::Null),
            },
            "checkpoint": {
                "status": checkpoint_status,
                "last_checkpoint_seq": checkpoint_seq,
                "last_checkpoint_leaf_count": checkpoint_leaf_count,
                "tsa_stamped": tsa_stamped,
            },
        },
        "thresholds": {
            "outbox_lag_max_age_secs": HEALTH_OUTBOX_LAG_MAX_AGE_SECS,
            "outbox_exhausted_max": 0,
            "outbox_dropped_max": 0,
            "heartbeat_max_age_secs": HEALTH_HEARTBEAT_MAX_AGE_SECS,
            "checkpoint_requires_tsa_stamp": true,
        },
    }))
}

/// A checkpoint head's root as lowercase hex (the head
/// stores it base64). Used by the export's consistency
/// proofs, which name the heads they connect.
/// The governance event a leaf records, or None -- the Rust
/// mirror of Python's event_kind_of_leaf. A QUARANTINED leaf
/// with breach QUORUM_REVOCATION is the quorum-revocation
/// event; a GOSSIP_DIVERGENCE or WITNESS_FORK quarantine is a
/// local observation, not a governance decision.
fn governance_event_kind(leaf: &Value) -> Option<&'static str> {
    if leaf.get("event").and_then(|v| v.as_str()) == Some("QUARANTINED") {
        if leaf.get("breach").and_then(|v| v.as_str()) == Some("QUORUM_REVOCATION") {
            return Some("QUORUM_REVOCATION");
        }
        return None;
    }
    match leaf.get("event").and_then(|v| v.as_str()) {
        Some("KEY_REVOCATION") => Some("KEY_REVOCATION"),
        Some("NODE_ADDED") => Some("NODE_ADDED"),
        Some("NODE_REMOVED") => Some("NODE_REMOVED"),
        // Signed operator authorization (2026-11-20): the
        // rotation/revocation leaves are governance events,
        // like the membership leaves — keep in step with
        // Python's event_kind_of_leaf and the Item 6 spec's
        // event table, or the provenance graphs diverge.
        Some("OPERATOR_KEY_ROTATED") => Some("OPERATOR_KEY_ROTATED"),
        Some("OPERATOR_KEY_REVOKED") => Some("OPERATOR_KEY_REVOKED"),
        _ => None,
    }
}

/// (rekor entry uuid, s3 object url) a witness receipt points
/// at, in either the quorum shape or the legacy flat shape.
fn receipt_links(receipt: &Value) -> (Option<String>, Option<String>) {
    if let Some(per) = receipt.get("receipts").and_then(|r| r.as_object()) {
        let uuid = per
            .get("rekor")
            .and_then(|r| r.get("entry_uuid"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let url = per
            .get("s3")
            .and_then(|r| r.get("object_url"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        (uuid, url)
    } else {
        (
            receipt
                .get("entry_uuid")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            None,
        )
    }
}

fn graph_node(
    nodes: &mut Vec<Value>,
    seen: &mut HashSet<String>,
    id: &str,
    kind: &str,
    label: String,
    extra: Vec<(&str, Value)>,
) {
    if !seen.insert(id.to_string()) {
        return;
    }
    let mut m = serde_json::Map::new();
    m.insert("id".to_string(), json!(id));
    m.insert("kind".to_string(), json!(kind));
    m.insert("label".to_string(), json!(label));
    for (k, v) in extra {
        m.insert(k.to_string(), v);
    }
    nodes.push(Value::Object(m));
}

fn graph_edge(edges: &mut Vec<Value>, from: &str, to: &str, kind: &str) {
    edges.push(json!({"from": from, "to": to, "kind": kind}));
}

/// The recorded_in edges from a witness receipt node to its
/// Rekor entry / S3 object, shared by checkpoint and event
/// receipts.
fn graph_recorded_in(
    nodes: &mut Vec<Value>,
    seen: &mut HashSet<String>,
    edges: &mut Vec<Value>,
    wid: &str,
    receipt: &Value,
) {
    let (uuid, url) = receipt_links(receipt);
    if let Some(uuid) = uuid {
        let rid = format!("rekor:{}", uuid);
        graph_node(
            nodes,
            seen,
            &rid,
            "rekor_entry",
            format!("Rekor entry {}...", &uuid[..uuid.len().min(16)]),
            vec![],
        );
        graph_edge(edges, wid, &rid, "recorded_in");
    }
    if let Some(url) = url {
        let digest = Sha256::digest(url.as_bytes());
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&digest);
        let sid = format!("s3:{}", &crate::merkle::hex32(&arr)[..16]);
        graph_node(
            nodes,
            seen,
            &sid,
            "s3_object",
            format!("S3 object {}", url),
            vec![],
        );
        graph_edge(edges, wid, &sid, "recorded_in");
    }
}

fn head_root_hex(head: &Value) -> Result<String, String> {
    let root_b64 = head
        .get("root")
        .and_then(|v| v.as_str())
        .ok_or("checkpoint head has no root")?;
    let root = crate::base64_decode(root_b64)
        .map_err(|_| "checkpoint head root is not base64".to_string())?;
    if root.len() != 32 {
        return Err("checkpoint head root is not 32 bytes".to_string());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&root);
    Ok(hex32(&arr))
}

/// Build the export's quorum view (live-vs-cold, L1) from the
/// peers' last ACCEPTED heads: (peer_id, leaf_count, root)
/// rows from `witness_checkpoint_sent` (2026-11-22,
/// roadmap 9 gate run 2): one row per peer, the last
/// CHECKPOINT head that peer ACCEPTED (proof bases in
/// `witness_sent` advance on the same outcome byte 0, but
/// track every leaf). The view takes the (leaf_count, root)
/// pair accepted by the most peers (ties: highest
/// leaf_count, then lowest root hex) and names the
/// checkpoint seq whose head carries it. Returns (view,
/// warning):
/// - no accepted heads -> (None, None): a standalone node
///   (same as the old always-null view, no warning);
/// - the accepted head matches no checkpoint in the
///   package -> (None, Some(warning)): stale witness state
///   (e.g. after a restore) must not fail the export.
/// The view is the node's own report of what peers
/// accepted, NOT independently fetched — see the spec for
/// the limit (signed peer acceptances would close it).
/// `peer_count` counts peers with any accepted head, not
/// the configured fleet size.
fn quorum_view_from_sent(
    sent: &[([u8; 32], u64, [u8; 32])],
    checkpoints: &[(i64, Value)],
) -> (Option<Value>, Option<String>) {
    if sent.is_empty() {
        return (None, None);
    }
    let mut groups: BTreeMap<(u64, [u8; 32]), Vec<[u8; 32]>> = BTreeMap::new();
    for (peer, leaf_count, root) in sent {
        groups.entry((*leaf_count, *root)).or_default().push(*peer);
    }
    let ((leaf_count, root), peers) = groups
        .into_iter()
        .max_by(|a, b| {
            a.1.len()
                .cmp(&b.1.len())
                .then(a.0.0.cmp(&b.0.0))
                .then(b.0.1.cmp(&a.0.1))
        })
        .expect("sent is non-empty, so a group exists");
    let root_hex = hex32(&root);
    let mut found: Option<i64> = None;
    for (seq, head) in checkpoints {
        let hc = head.get("leaf_count").and_then(|v| v.as_u64());
        let hr = head_root_hex(head).ok();
        if hc == Some(leaf_count) && hr.as_deref() == Some(root_hex.as_str()) {
            found = Some(*seq);
            break;
        }
    }
    let Some(checkpoint_seq) = found else {
        return (
            None,
            Some(format!(
                "quorum view omitted: peers accepted head leaf_count={} root={} which matches no checkpoint in the package",
                leaf_count, root_hex
            )),
        );
    };
    let mut accepting: Vec<String> = peers.iter().map(|p| hex32(p)).collect();
    accepting.sort();
    let view = json!({
        "leaf_count": leaf_count,
        "root_hex": root_hex,
        "checkpoint_seq": checkpoint_seq,
        "accepting_peers": accepting,
        "accepting_peer_count": accepting.len(),
        "peer_count": sent.len(),
    });
    (Some(view), None)
}

/// GET with bounded retry (D3): up to 3 attempts, delays
/// 1s / 2s / 4s between them. Only transient failures
/// retry — a transport error or an HTTP 5xx. A 4xx (or any
/// other non-2xx, non-5xx status) fails at once: the
/// entry/object is not there, and retrying proves nothing.
/// A fetch that still fails after the retries names the
/// attempt count and the last error, so a verifier can tell
/// a 3-times-failed fetch from a never-tried one.
fn get_with_retry(
    url: &str,
    headers: &[(String, String)],
    timeout: std::time::Duration,
) -> Result<Vec<u8>, String> {
    const DELAYS_SECS: [u64; 2] = [1, 2];
    let mut last_err = String::new();
    for attempt in 0..3 {
        match crate::http_client::get(url, headers, timeout) {
            Ok((status, body)) => {
                if (200..300).contains(&status) {
                    return Ok(body);
                } else if status >= 500 {
                    last_err = format!("HTTP {}", status);
                } else {
                    return Err(format!("HTTP {}", status));
                }
            }
            Err(e) => last_err = e,
        }
        if attempt < 2 {
            std::thread::sleep(std::time::Duration::from_secs(DELAYS_SECS[attempt]));
        }
    }
    Err(format!("fetch failed after 3 attempts (last: {})", last_err))
}

/// Fetch one Rekor entry by URL (Item 7, audit export).
/// Best-effort by design: any failure is the caller's
/// warning, not an export failure. Retried per D3.
fn fetch_rekor_entry(url: &str) -> Result<Value, String> {
    let body = get_with_retry(url, &[], std::time::Duration::from_secs(10))?;
    serde_json::from_slice(&body).map_err(|e| format!("entry is not JSON: {}", e))
}

/// Fetch one S3 witness object by URL (Item 7). Signed
/// (D1) when a config is supplied and the URL is under its
/// endpoint — a private bucket needs the signature; a
/// public bucket serves the signed GET exactly as it serves
/// an unsigned one. Unsigned otherwise (no config, or a
/// URL outside the configured endpoint). Retried per D3.
fn fetch_s3_object(
    url: &str,
    s3_config: Option<&crate::s3::S3Config>,
) -> Result<Vec<u8>, String> {
    let signed = match s3_config {
        Some(cfg) if url.starts_with(&cfg.endpoint) => {
            crate::s3::sign_get_headers(cfg, url)
        }
        _ => Vec::new(),
    };
    get_with_retry(url, &signed, std::time::Duration::from_secs(10))
}

fn checkpoint_response(
    store: &crate::store::AuditStore,
    seq: i64,
    head: serde_json::Value,
) -> serde_json::Value {
    let mut body = serde_json::json!({"checkpoint_seq": seq, "checkpoint": head});
    if let Ok(Some((tsa, wit))) = store.checkpoint_receipts(seq) {
        if let serde_json::Value::Object(ref mut m) = body {
            if let Some(t) = tsa {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&t) {
                    m.insert("tsa_tokens".to_string(), v);
                }
            }
            if let Some(w) = wit {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&w) {
                    m.insert("witness_receipt".to_string(), v);
                }
            }
        }
    }
    body
}

/// A super-head plus its receipts, in the same shape as
/// `checkpoint_response` (Item 11).
fn super_checkpoint_response(
    store: &crate::store::AuditStore,
    seq: i64,
    head: serde_json::Value,
) -> serde_json::Value {
    let mut body = serde_json::json!({"super_seq": seq, "super_checkpoint": head});
    if let Ok(Some((tsa, wit))) = store.super_checkpoint_receipts(seq) {
        if let serde_json::Value::Object(ref mut m) = body {
            if let Some(t) = tsa {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&t) {
                    m.insert("tsa_tokens".to_string(), v);
                }
            }
            if let Some(w) = wit {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&w) {
                    m.insert("witness_receipt".to_string(), v);
                }
            }
        }
    }
    body
}

fn read_request(reader: &mut BufReader<TcpStream>) -> Result<Option<Request>, String> {
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).map_err(|e| e.to_string())? == 0 {
        return Ok(None); // clean EOF
    }
    let parts: Vec<&str> = request_line.trim_end().split_whitespace().collect();
    if parts.len() < 2 {
        return Err("malformed request line".into());
    }
    let method = parts[0].to_string();
    let path = parts[1].to_string();
    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).map_err(|e| e.to_string())?;
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }
    let mut body = Vec::new();
    if let Some(len) = headers.get("content-length") {
        let n: usize = len.parse().map_err(|_| "bad Content-Length".to_string())?;
        body.resize(n, 0);
        reader.read_exact(&mut body).map_err(|e| e.to_string())?;
    } else if headers.get("transfer-encoding").map(|s| s.as_str()) == Some("chunked") {
        return Err("chunked request bodies are not supported".into());
    }
    Ok(Some(Request { method, path, headers, body }))
}

fn send_json(stream: &mut TcpStream, status: u16, obj: &Value, extra: &[(&str, &str)]) -> Result<(), String> {
    let data = serde_json::to_string(obj).map_err(|e| e.to_string())?;
    let reason = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        429 => "Too Many Requests",
        502 => "Bad Gateway",
        _ => "Internal Server Error",
    };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        status, reason, data.len()
    );
    for (k, v) in extra {
        head.push_str(&format!("{}: {}\r\n", k, v));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(data.as_bytes()).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    Ok(())
}

fn send_bytes(stream: &mut TcpStream, status: u16, content_type: &str, data: &[u8], extra: &[(&str, &str)]) -> Result<(), String> {
    let reason = match status {
        200 => "OK",
        _ => "OK",
    };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        status, reason, content_type, data.len()
    );
    for (k, v) in extra {
        head.push_str(&format!("{}: {}\r\n", k, v));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(data).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    Ok(())
}

fn send_sse_headers(stream: &mut TcpStream, scope_class: Option<&str>) -> Result<(), String> {
    let mut head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nX-IL2-AI-Generated: true\r\n".to_string();
    if let Some(c) = scope_class {
        head.push_str(&format!("X-IL2-Scope-Class: {}\r\n", c));
    }
    head.push_str("Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
    stream.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    Ok(())
}

fn write_chunk(stream: &mut TcpStream, data: &[u8]) -> Result<(), String> {
    stream
        .write_all(format!("{:x}\r\n", data.len()).as_bytes())
        .map_err(|e| e.to_string())?;
    stream.write_all(data).map_err(|e| e.to_string())?;
    stream.write_all(b"\r\n").map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    Ok(())
}

fn write_chunk_end(stream: &mut TcpStream) -> Result<(), String> {
    stream.write_all(b"0\r\n\r\n").map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    Ok(())
}

// ---------------------------------------------------------------------
// Upstream client
// ---------------------------------------------------------------------

/// A line reader over an upstream HTTP response body that may be
/// Content-Length delimited or chunked. Returns lines without the
/// trailing newline; None at end of body.
struct UpstreamLines {
    reader: BufReader<TcpStream>,
    chunked: bool,
    content_length: Option<usize>,
    chunk_remaining: usize,
    buf: Vec<u8>,
    eof: bool,
    /// Lines already read by `peek_first_data`, waiting to be
    /// replayed by `next_line`. Nothing is lost by peeking.
    pending: std::collections::VecDeque<Vec<u8>>,
}

impl UpstreamLines {
    /// Read the whole body: chunked until the 0-chunk, else
    /// exactly content_length bytes, else until EOF.
    fn read_body(&mut self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        if self.chunked {
            // Raw chunk bytes, verbatim (no line splitting: a JSON
            // body is one blob, and re-adding newlines would alter
            // it).
            while !self.eof {
                self.fill().map_err(|e| e.to_string())?;
                out.extend_from_slice(&self.buf);
                self.buf.clear();
            }
            return Ok(out);
        }
        if let Some(n) = self.content_length {
            while out.len() < n {
                if !self.buf.is_empty() {
                    let take = (n - out.len()).min(self.buf.len());
                    out.extend_from_slice(&self.buf[..take]);
                    self.buf.drain(..take);
                    continue;
                }
                let mut tmp = [0u8; 8192];
                let got = self.reader.read(&mut tmp).map_err(|e| e.to_string())?;
                if got == 0 {
                    break;
                }
                self.buf.extend_from_slice(&tmp[..got]);
            }
            return Ok(out);
        }
        while let Some(line) = self.next_line()? {
            out.extend_from_slice(&line);
            out.push(b'\n');
        }
        Ok(out)
    }

    fn next_line(&mut self) -> Result<Option<Vec<u8>>, String> {
        if let Some(line) = self.pending.pop_front() {
            return Ok(Some(line));
        }
        self.next_line_inner()
    }

    /// Read lines until the first `data:` event that parses as JSON
    /// with a "choices" field (or [DONE]/EOF, or 50 lines). Returns
    /// that event's reported "model" (None when absent). Every line
    /// read is buffered in `pending` and replayed by later
    /// `next_line()` calls, so the peek loses nothing. (Mirrors
    /// `_peek_stream_model` in `il2_sidecar.py`.)
    fn peek_first_data(&mut self) -> Result<Option<String>, String> {
        for _ in 0..50 {
            let line = match self.next_line_inner()? {
                Some(l) => l,
                None => return Ok(None),
            };
            let trimmed: Vec<u8> = {
                let mut s = line.as_slice();
                while s.first().map(|b| b.is_ascii_whitespace()).unwrap_or(false) {
                    s = &s[1..];
                }
                while s.last().map(|b| b.is_ascii_whitespace()).unwrap_or(false) {
                    s = &s[..s.len() - 1];
                }
                s.to_vec()
            };
            let model = if trimmed == b"data: [DONE]" {
                None
            } else if trimmed.starts_with(b"data: ") {
                match serde_json::from_slice::<Value>(&trimmed[6..]) {
                    Ok(payload) => {
                        // The model the upstream reports, whatever
                        // the vendor's event shape: OpenAI chunks
                        // carry it beside "choices", Anthropic
                        // carries it in `message_start` (no
                        // "choices"). A data line naming no model is
                        // not the answer -- keep looking.
                        match response_model(&payload) {
                            Some(m) => Some(m.to_string()),
                            None => {
                                self.pending.push_back(line);
                                continue;
                            }
                        }
                    }
                    _ => {
                        // Malformed data line: keep looking, but do
                        // not lose the line.
                        self.pending.push_back(line);
                        continue;
                    }
                }
            } else {
                // Non-data line (blank, comment): keep looking.
                self.pending.push_back(line);
                continue;
            };
            self.pending.push_back(line);
            return Ok(model);
        }
        Ok(None)
    }

    fn next_line_inner(&mut self) -> Result<Option<Vec<u8>>, String> {
        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=pos).collect();
                let mut line = line;
                if line.last() == Some(&b'\n') {
                    line.pop();
                }
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(Some(line));
            }
            if self.eof {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                let line = std::mem::take(&mut self.buf);
                return Ok(Some(line));
            }
            self.fill().map_err(|e| e.to_string())?;
        }
    }

    fn fill(&mut self) -> Result<(), std::io::Error> {
        if self.chunked {
            if self.chunk_remaining == 0 {
                // Read the next chunk-size line.
                let mut size_line = String::new();
                self.reader.read_line(&mut size_line)?;
                let size_str = size_line.trim().split(';').next().unwrap_or("");
                let size = usize::from_str_radix(size_str, 16).unwrap_or(0);
                if size == 0 {
                    // Trailers until a blank line, then EOF.
                    loop {
                        let mut t = String::new();
                        self.reader.read_line(&mut t)?;
                        if t.trim().is_empty() {
                            break;
                        }
                    }
                    self.eof = true;
                    return Ok(());
                }
                self.chunk_remaining = size;
            }
            let want = self.chunk_remaining.min(8192);
            let mut tmp = vec![0u8; want];
            self.reader.read_exact(&mut tmp)?;
            self.buf.extend_from_slice(&tmp);
            self.chunk_remaining -= want;
            if self.chunk_remaining == 0 {
                // Consume the trailing CRLF.
                let mut crlf = [0u8; 2];
                self.reader.read_exact(&mut crlf)?;
            }
            Ok(())
        } else {
            let mut tmp = [0u8; 8192];
            let n = self.reader.read(&mut tmp)?;
            if n == 0 {
                self.eof = true;
            } else {
                self.buf.extend_from_slice(&tmp[..n]);
            }
            Ok(())
        }
    }
}

struct UpstreamResponse {
    status: u16,
    lines: UpstreamLines,
}

fn upstream_post(
    upstream: &str,
    path: &str,
    raw_body: &[u8],
    auth: Option<&str>,
) -> Result<UpstreamResponse, String> {
    let base = upstream.strip_prefix("http://").ok_or("upstream must be http://host:port")?;
    let (hostport, rest) = match base.find('/') {
        Some(i) => (&base[..i], &base[i..]),
        None => (base, ""),
    };
    if !rest.is_empty() {
        return Err("upstream must have no path prefix".into());
    }
    let addr = hostport
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or("upstream host did not resolve")?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(30))
        .map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(Duration::from_secs(30))).map_err(|e| e.to_string())?;
    let mut req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        path, hostport, raw_body.len()
    );
    if let Some(a) = auth {
        req.push_str(&format!("Authorization: {}\r\n", a));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(raw_body).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).map_err(|e| e.to_string())?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or("upstream returned no status")?;
    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).map_err(|e| e.to_string())?;
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            match k.trim().to_lowercase().as_str() {
                "transfer-encoding" => {
                    if v.trim().to_lowercase().contains("chunked") {
                        chunked = true;
                    }
                }
                "content-length" => content_length = v.trim().parse().ok(),
                _ => {}
            }
        }
    }
    let _ = content_length; // kept on the reader below
    Ok(UpstreamResponse {
        status,
        lines: UpstreamLines {
            reader,
            chunked,
            content_length,
            chunk_remaining: 0,
            buf: Vec::new(),
            eof: false,
            pending: std::collections::VecDeque::new(),
        },
    })
}

fn read_all_lines(lines: &mut UpstreamLines) -> Result<Vec<u8>, String> {
    lines.read_body()
}

// ---------------------------------------------------------------------
// Request handling
// ---------------------------------------------------------------------

/// Shared response mapping for both export arms (item 7 /
/// roadmap 9 D4): a GET that writes — the builder cuts a
/// checkpoint first when leaves exist beyond the last one, so
/// the package is always covered. A failed cut (TSA down)
/// fails the export closed with 503 rather than shipping a
/// package the cold replay would reject.
fn send_export(
    sidecar: &Sidecar,
    stream: &mut TcpStream,
    tenant: Option<&str>,
) -> Result<(), String> {
    match sidecar.build_audit_export(tenant) {
        Ok(package) => send_json(stream, 200, &package, &[]),
        Err(e) if e == "no leaves to export" || e == "no leaves for tenant" => {
            send_json(stream, 404, &json!({ "error": e }), &[])
        }
        Err(e)
            if e.starts_with("all TSAs failed")
                || e.starts_with("no keystore configured") =>
        {
            send_json(stream, 503, &json!({ "error": e }), &[])
        }
        Err(e) => send_json(stream, 500, &json!({ "error": e }), &[]),
    }
}

/// Parse a filtered-export query (?tenant= / ?profile=) into
/// the client fingerprint to filter on, or None for an
/// unfiltered export (no filter params at all). A tenant is
/// `sha256:<64hex>` or bare 64-hex; a profile is the
/// X-IL2-Client value, hashed to its fingerprint here. Any
/// other query parameter is a 400: a misspelled filter must
/// never silently return the full spine to a caller who
/// asked for a filtered view. Both params naming different
/// tenants is a 400 for the same reason.
fn parse_export_tenant_filter(path: &str) -> Result<Option<String>, String> {
    let query = path.splitn(2, '?').nth(1).unwrap_or("");
    let mut tenant: Option<String> = None;
    let mut profile: Option<String> = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, raw) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => {
                return Err(format!(
                    "unknown export filter parameter {pair:?}"
                ))
            }
        };
        match key {
            "tenant" => {
                if raw.is_empty() {
                    return Err("tenant filter must name a client fingerprint".to_string());
                }
                let fp = normalize_client_fp(raw)?;
                tenant = Some(fp);
            }
            "profile" => {
                if raw.is_empty() {
                    return Err("profile filter must name a profile id".to_string());
                }
                profile = Some(percent_decode(raw));
            }
            _ => {
                return Err(format!(
                    "unknown export filter parameter {key:?}"
                ))
            }
        }
    }
    let profile_fp = profile
        .as_deref()
        .map(crate::scope::client_fingerprint);
    match (tenant, profile_fp) {
        (Some(t), Some(p)) if t != p => Err(
            "tenant and profile name different tenants".to_string(),
        ),
        (Some(t), _) => Ok(Some(t)),
        (None, Some(p)) => Ok(Some(p)),
        (None, None) => Ok(None),
    }
}

/// A client fingerprint is `sha256:<64 lowercase hex>`; accept
/// the bare 64-hex form too and normalize it.
fn normalize_client_fp(raw: &str) -> Result<String, String> {
    let hex = raw.strip_prefix("sha256:").unwrap_or(raw);
    let ok = hex.len() == 64
        && hex.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
    if !ok {
        return Err(
            "tenant must be a sha256 client fingerprint (sha256:<64 hex>)"
                .to_string(),
        );
    }
    Ok(format!("sha256:{}", hex))
}

/// Minimal percent-decoding for a query value (%XX only; a
/// literal `+` stays a `+`, since profile ids are tokens).
fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            let hi = (bytes[i + 1] as char).to_digit(16).unwrap_or(0);
            let lo = (bytes[i + 2] as char).to_digit(16).unwrap_or(0);
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// GET /healthz body: the bare liveness probe plus additive
/// outbox depth (the OTel adapter and the gate both read it).
/// Additive fields only — a witness-health failure degrades to
/// the bare {"status": "ok"} rather than failing liveness. The
/// outbox sums mirror `health()` exactly (checkpoint + event +
/// super totals).
fn healthz_body(sidecar: &Sidecar) -> Value {
    let mut body = json!({"status": "ok"});
    if let Ok(n) = sidecar.store.leaf_count() {
        body["leaf_count"] = json!(n);
    }
    if let Ok(wh) = witness_health(sidecar) {
        let mut queued = 0u64;
        let mut exhausted = 0u64;
        let mut dropped = 0u64;
        for totals in [
            wh.get("totals"),
            wh.get("events").and_then(|e| e.get("totals")),
            wh.get("super").and_then(|e| e.get("totals")),
        ] {
            let Some(t) = totals else { continue };
            queued += t.get("queued").and_then(|v| v.as_u64()).unwrap_or(0);
            exhausted += t.get("exhausted").and_then(|v| v.as_u64()).unwrap_or(0);
            dropped += t.get("dropped").and_then(|v| v.as_u64()).unwrap_or(0);
        }
        body["outbox"] = json!({"queued": queued, "exhausted": exhausted, "dropped": dropped});
        body["outbox_summary"] = json!({"dropped": dropped, "exhausted": exhausted});
    }
    body
}

/// Extract a bearer token from an `Authorization` header
/// (case-insensitive `Bearer ` prefix). Returns None when the
/// header is absent or not a bearer credential.
fn bearer_token(header: &str) -> Option<String> {
    let h = header.trim();
    if h.len() > 7 && h[..7].eq_ignore_ascii_case("bearer ") {
        let token = h[7..].trim();
        if token.is_empty() {
            None
        } else {
            Some(token.to_string())
        }
    } else {
        None
    }
}

/// Append already-built OTel leaves and return their (seq,
/// oracle leaf hash) pairs. The oracle hash is computed over the
/// leaf's oracle projection with the store-assigned seq, so the
/// caller can cross-check it against the Python oracle without
/// re-reading the store.
fn append_otel_leaves(
    sidecar: &Sidecar,
    leaves: Vec<Value>,
) -> Result<Vec<(usize, String)>, String> {
    let mut out = Vec::with_capacity(leaves.len());
    for leaf in leaves {
        let seq = sidecar.record_otel_leaf(leaf.clone())?;
        let mut with_seq = leaf;
        with_seq["seq"] = json!(seq);
        let hash = crate::otel::oracle_leaf_hash(&crate::otel::project_oracle_record(&with_seq));
        out.push((seq, hash));
    }
    Ok(out)
}

/// OTel GenAI ingress (Step 12, reconciled design): POST
/// /v1/traces, POST /v1/logs, POST /v1/metrics.
///
/// Authentication is fail-closed: the gateway bearer secret is
/// required (enforcement off → 503, never an anonymous span);
/// a missing/invalid bearer → 401 + an OTEL_REFUSED leaf (the
/// leaf write is rate-limited like the gateway 403 path, so a
/// flood cannot bloat the spine — the refusal itself is never
/// suppressed). Metrics → 400 + a dropped fault (the reference
/// oracle, the Python suite, and the parity test all assert
/// 400, not 501: every received signal is either accepted or
/// counted dropped, so the fault accounting stays exact).
///
/// Traces/logs: malformed JSON → 400 `invalid_payload`; a bad
/// envelope → 400 `schema_error`; a batch with no GenAI content
/// → 400 `no_genai_attributes` naming the missing attributes.
/// Each 400 writes exactly one OTEL_REFUSED leaf. A batch with
/// at least one GenAI leaf → 200 with the accepted leaf seqs and
/// oracle hashes; malformed entries in such a batch are counted
/// and summarized in one OTEL_REFUSED leaf, while well-formed
/// non-GenAI records are reported in the response's dropped
/// count only (they are out of scope for this adapter, not a
/// fault — matching the reference, which does not count them).
/// An empty export (zero spans/logs, zero drops) → 200 with
/// accepted 0. Leaves are recorded, NOT gated.
fn handle_otel_ingest(
    sidecar: &Sidecar,
    req: &Request,
    stream: &mut TcpStream,
) -> Result<(), String> {
    let peer = stream.peer_addr().ok().map(|a| a.ip());
    let refused = |sidecar: &Sidecar, reason: &str, details: Value| {
        let leaf = crate::otel::build_otel_refused_leaf(
            &sidecar.node_id,
            &sidecar.current_policy_fingerprint(),
            &Sidecar::rfc3339_now(),
            reason,
            details,
        );
        let _ = sidecar.record_otel_leaf(leaf);
    };

    if !sidecar.gateway_enforcement_active() {
        return send_json(
            stream,
            503,
            &json!({
                "error": "gateway_auth_not_configured",
                "detail": "OTel ingress requires the gateway bearer secret; anonymous spans are never accepted",
            }),
            &[],
        );
    }
    let bearer = req
        .headers
        .get("authorization")
        .and_then(|h| bearer_token(h));
    if !sidecar.gateway_auth_valid(bearer.as_deref(), peer) {
        let mut write_leaf = true;
        if let (Some(lim), Some(ip)) = (&sidecar.rate_limiter, peer) {
            if !lim.allow(
                crate::rate_limit::BucketKind::GatewayAuthFailure,
                crate::rate_limit::BucketKey::Ip(ip),
            ) {
                write_leaf = false;
            }
        }
        if write_leaf {
            refused(
                sidecar,
                "unauthenticated",
                json!({"route": req.path}),
            );
        }
        return send_json(
            stream,
            401,
            &json!({
                "error": "unauthenticated",
                "detail": "OTel ingress requires a valid gateway bearer token",
            }),
            &[],
        );
    }
    // Client identity: the X-IL2-Client fingerprint when present,
    // else the bearer fingerprint (a hash of the shared secret —
    // never the secret itself). All clients behind one gateway
    // secret share one fingerprint; that is accurate for the
    // pilot's single-secret deployment.
    let client_fp = match req.headers.get("x-il2-client").filter(|h| !h.is_empty()) {
        Some(h) => crate::scope::client_fingerprint(h),
        None => crate::scope::client_fingerprint(bearer.as_deref().unwrap_or("")),
    };
    let policy_fp = sidecar.current_policy_fingerprint();
    let policy_pack_id = sidecar.active_pack_id();

    if req.path == "/v1/metrics" {
        refused(
            sidecar,
            "metrics_signal_deferred",
            json!({"route": req.path, "detail": "metrics ingestion is deferred; send traces or logs"}),
        );
        return send_json(
            stream,
            400,
            &json!({"error": "metrics_not_supported_in_sidecar_adapter"}),
            &[],
        );
    }

    let payload: Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(e) => {
            // Step 3 Decision 3: the serde parse error is
            // server-side only — it is recorded in the
            // OTEL_REFUSED leaf below as evidence and logged
            // here; the response carries no parse detail.
            eprintln!("il2_sidecar: otel malformed JSON on {}: {}", req.path, e);
            refused(
                sidecar,
                "invalid_json_or_body",
                json!({"route": req.path, "error": e.to_string()}),
            );
            return send_json(
                stream,
                400,
                &json!({"error": "invalid_payload"}),
                &[],
            );
        }
    };

    // Build the accepted leaves for this batch, plus the two
    // drop counts (malformed entries, well-formed non-GenAI
    // records). The GenAI check is per span/log: a batch with
    // at least one GenAI leaf succeeds; a batch with none is
    // refused as a whole.
    let mut leaves: Vec<Value> = Vec::new();
    let mut dropped_malformed = 0usize;
    let mut dropped_non_genai = 0usize;
    let mut refused_ids: Vec<Value> = Vec::new();
    let source_of = |attrs: &serde_json::Map<String, Value>| -> String {
        match attrs.get("gen_ai.system").and_then(|v| v.as_str()) {
            Some(system) => format!("{}@{}", system, client_fp),
            None => client_fp.clone(),
        }
    };
    if req.path == "/v1/traces" {
        let (spans, malformed) = match crate::otel::extract_spans(&payload) {
            Ok(r) => r,
            Err(e) => {
                // Step 3 Decision 3: as above — the extract
                // error is evidence (the refused leaf) and a
                // server-side log, never response detail.
                eprintln!("il2_sidecar: otel schema error on {}: {}", req.path, e);
                refused(
                    sidecar,
                    "schema_parse_error",
                    json!({"route": req.path, "error": e}),
                );
                return send_json(
                    stream,
                    400,
                    &json!({"error": "schema_error"}),
                    &[],
                );
            }
        };
        dropped_malformed = malformed;
        for span in &spans {
            if !crate::otel::has_genai_attrs(&span.attributes) {
                dropped_non_genai += 1;
                refused_ids.push(json!({"trace_id": span.trace_id, "span_id": span.span_id}));
                continue;
            }
            let secs = (span.start_ns.max(0) / 1_000_000_000) as u64;
            leaves.push(crate::otel::build_otel_leaf(&crate::otel::OtelLeafInput {
                node_id: &sidecar.node_id,
                policy_fingerprint: &policy_fp,
                policy_pack_id: policy_pack_id.as_deref(),
                source: &source_of(&span.attributes),
                client_fp: &client_fp,
                timestamp: &Sidecar::rfc3339_from_unix(secs),
                signal_kind: "trace_span",
                trace_id: Some(&span.trace_id),
                span_id: Some(&span.span_id),
                parent_span_id: span.parent_span_id.as_deref(),
                span_name: span.name.as_deref(),
                timestamp_ns: span.start_ns,
                scope_name: span.scope_name.as_deref(),
                resource_attributes: &span.resource_attributes,
                attributes: &span.attributes,
                body: None,
                severity_text: None,
            }));
        }
    } else {
        let (logs, malformed, non_genai) = match crate::otel::extract_genai_logs(&payload) {
            Ok(r) => r,
            Err(e) => {
                // Step 3 Decision 3: as above — the extract
                // error is evidence (the refused leaf) and a
                // server-side log, never response detail.
                eprintln!("il2_sidecar: otel schema error on {}: {}", req.path, e);
                refused(
                    sidecar,
                    "schema_parse_error",
                    json!({"route": req.path, "error": e}),
                );
                return send_json(
                    stream,
                    400,
                    &json!({"error": "schema_error"}),
                    &[],
                );
            }
        };
        dropped_malformed = malformed;
        dropped_non_genai = non_genai;
        for log in &logs {
            let secs = (log.time_ns.max(0) / 1_000_000_000) as u64;
            leaves.push(crate::otel::build_otel_leaf(&crate::otel::OtelLeafInput {
                node_id: &sidecar.node_id,
                policy_fingerprint: &policy_fp,
                policy_pack_id: policy_pack_id.as_deref(),
                source: &source_of(&log.attributes),
                client_fp: &client_fp,
                timestamp: &Sidecar::rfc3339_from_unix(secs),
                signal_kind: "genai_log",
                trace_id: log.trace_id.as_deref(),
                span_id: log.span_id.as_deref(),
                parent_span_id: None,
                span_name: None,
                timestamp_ns: log.time_ns,
                scope_name: None,
                resource_attributes: &log.resource_attributes,
                attributes: &log.attributes,
                body: log.body.as_ref(),
                severity_text: log.severity_text.as_deref(),
            }));
        }
    }

    if leaves.is_empty() {
        // Nothing ingestible. An empty export (zero records,
        // zero drops) is legitimate OTLP and gets a 200; a batch
        // whose records were all dropped is refused.
        if dropped_malformed == 0 && dropped_non_genai == 0 {
            return send_json(
                stream,
                200,
                &json!({"accepted_leaves": 0, "dropped_records": 0, "leaf_seqs": [], "leaf_sha256": []}),
                &[],
            );
        }
        let (reason, error, detail) = if dropped_non_genai > 0 && dropped_malformed == 0 {
            (
                "no_genai_attributes",
                "no_genai_attributes",
                format!(
                    "no span or log carried a gen_ai.* (llm.*/ai.*) attribute; {} record(s) refused",
                    dropped_non_genai
                ),
            )
        } else {
            (
                "malformed_signal_record",
                "invalid_payload",
                format!(
                    "{} malformed record(s) and no ingestible span or log",
                    dropped_malformed
                ),
            )
        };
        refused(
            sidecar,
            reason,
            json!({"route": req.path, "dropped_malformed": dropped_malformed, "dropped_non_genai": dropped_non_genai, "refused": refused_ids}),
        );
        return send_json(
            stream,
            400,
            &json!({"error": error, "detail": detail}),
            &[],
        );
    }

    let appended = match append_otel_leaves(sidecar, leaves) {
        Ok(a) => a,
        Err(e) => {
            return send_json(
                stream,
                502,
                &json!({"error": "leaf append failed", "detail": e}),
                &[],
            );
        }
    };
    if dropped_malformed > 0 {
        refused(
            sidecar,
            "malformed_signal_record",
            json!({"route": req.path, "count": dropped_malformed}),
        );
    }
    let seqs: Vec<usize> = appended.iter().map(|(s, _)| *s).collect();
    let hashes: Vec<String> = appended.iter().map(|(_, h)| h.clone()).collect();
    send_json(
        stream,
        200,
        &json!({
            "accepted_leaves": seqs.len(),
            "dropped_records": dropped_malformed + dropped_non_genai,
            "leaf_seqs": seqs,
            "leaf_sha256": hashes,
        }),
        &[],
    )
}

fn handle(sidecar: &Sidecar, req: Request, stream: &mut TcpStream) -> Result<(), String> {
    // Per-IP mutation budget (spec D2/D5) plus the per-tenant
    // budget (roadmap 9 D3): POST /audit/* and
    // GET /audit/export (the only expensive GET — it cuts
    // checkpoints and fetches witness material). Checked before
    // any body is parsed or work is done, so a flood burns one
    // token per request and no verification.
    // The chat paths are EXEMPT from this pre-check (Step 3
    // Decision 3): their ordered in-handler checks — gateway
    // auth, tenant binding, quarantine, scope gate — must run
    // even under flood, so a scope-violating chat request
    // returns 403, never 429. Moving the scope check itself
    // ahead of the buckets was considered and rejected: it
    // would run before gateway auth (state mutation and
    // policy disclosure to unauthenticated callers) and
    // duplicate the handler's session-pinned gate. Exempting
    // the paths keeps one scope evaluation, in the handler,
    // with the auth-first order intact. OTel ingress
    // (/v1/traces, /v1/logs, /v1/metrics) stays bucketed.
    let is_chat_path =
        req.path == "/v1/chat/completions" || req.path == "/v1/completions";
    if (req.method == "POST" && req.path.starts_with("/audit/"))
        || (req.method == "POST" && req.path.starts_with("/v1/") && !is_chat_path)
        || (req.method == "GET"
            && (req.path == "/audit/export"
                || req.path.starts_with("/audit/export?")))
    {
        if let Some(lim) = &sidecar.rate_limiter {
            if let Ok(peer) = stream.peer_addr() {
                use crate::rate_limit::{BucketKey, BucketKind};
                if !lim.allow(BucketKind::HttpMutation, BucketKey::Ip(peer.ip())) {
                    return send_json(
                        stream,
                        429,
                        &json!({"error": "rate_limited", "retry_after_secs": 1}),
                        &[("Retry-After", "1")],
                    );
                }
            }
            // Roadmap 9 D3: per-tenant mutation budget,
            // additive with the IP bucket and only when the
            // request names a tenant (X-IL2-Client present
            // and non-empty). One tenant's flood exhausts
            // its own bucket while other tenants keep
            // theirs, even behind one egress IP.
            if let Some(header) = req.headers.get("x-il2-client") {
                if !header.is_empty() {
                    use crate::rate_limit::{BucketKey, BucketKind};
                    let fp = crate::scope::client_fingerprint(header);
                    if !lim.allow(
                        BucketKind::TenantHttpMutation,
                        BucketKey::Tenant(fp),
                    ) {
                        return send_json(
                            stream,
                            429,
                            &json!({"error": "rate_limited", "retry_after_secs": 1}),
                            &[("Retry-After", "1")],
                        );
                    }
                }
            }
        }
    }
    if req.method == "GET" {
        match req.path.as_str() {
            "/healthz" => return send_json(stream, 200, &healthz_body(sidecar), &[]),
            "/health" => {
                // Roadmap 10 D2: the unified health & alerting
                // surface. Read-only; it reports, it never
                // gates (a degraded signal never refuses
                // traffic). /healthz stays the bare liveness
                // probe the gate uses.
                return match health(sidecar) {
                    Ok(body) => send_json(stream, 200, &body, &[]),
                    Err(e) => send_json(stream, 500, &json!({ "error": e }), &[]),
                };
            }
            "/metrics" => {
                let mut m: Value = json!({});
                {
                    let metrics = sidecar.metrics.lock().map_err(|e| e.to_string())?;
                    for (k, v) in metrics.iter() {
                        m[k] = json!(v);
                    }
                }
                m["leaf_count"] = json!(sidecar.store.leaf_count()?);
                m["quarantined_sessions"] = json!(sidecar.governor.quarantined_count());
                // Rate-limit totals (spec D7): limited counts per
                // surface, summed over keys. Gossip covers all
                // four frame buckets.
                if let Some(lim) = &sidecar.rate_limiter {
                    use crate::rate_limit::BucketKind;
                    let totals = lim.kind_totals();
                    let gossip_limited = [BucketKind::Witness, BucketKind::Envelope,
                                          BucketKind::Attestation, BucketKind::Sync]
                        .iter()
                        .map(|k| totals.get(k).map(|t| t.1).unwrap_or(0))
                        .sum::<u64>();
                    m["rate_limited_gossip"] = json!(gossip_limited);
                    m["rate_limited_http"] =
                        json!(totals.get(&BucketKind::HttpMutation).map(|t| t.1).unwrap_or(0));
                    m["rate_limited_tenant_http"] = json!(totals
                        .get(&BucketKind::TenantHttpMutation)
                        .map(|t| t.1)
                        .unwrap_or(0));
                    m["rate_limited_conn"] =
                        json!(totals.get(&BucketKind::Conn).map(|t| t.1).unwrap_or(0));
                }
                return send_json(stream, 200, &m, &[]);
            }
            "/audit/root" => {
                return send_json(
                    stream,
                    200,
                    &json!({
                        "leaf_count": sidecar.store.leaf_count()?,
                        "root_hex": hex32(&sidecar.store.root()?),
                    }),
                    &[],
                );
            }
            "/audit/root/signed" => {
                return match sidecar.signed_root() {
                    Ok(v) => send_json(stream, 200, &v, &[]),
                    Err(e) => send_json(stream, 503, &json!({ "error": e }), &[]),
                };
            }
            "/audit/packs" => {
                // Staged + active packs (roadmap 9 D1): the
                // pack pipeline's inventory, including the
                // active pack's fingerprint and the folded
                // policy fingerprint in force.
                return match sidecar.list_packs() {
                    Ok(v) => send_json(stream, 200, &v, &[]),
                    Err(e) => send_json(stream, 500, &json!({ "error": e }), &[]),
                };
            }
            "/audit/operators" => {
                // The effective operator set (signed operator
                // authorization): config overlaid with the
                // spine's rotation / revocation leaves, plus
                // the revoked ids and the threshold in force.
                return match sidecar.operator_walk() {
                    Ok((effective, revoked)) => {
                        let operators: serde_json::Map<String, Value> = effective
                            .iter()
                            .map(|(id, pubkey)| {
                                (id.clone(), Value::String(crate::base64_encode(pubkey)))
                            })
                            .collect();
                        let revoked: Vec<String> = revoked.into_iter().collect();
                        send_json(
                            stream,
                            200,
                            &json!({
                                "operators": operators,
                                "revoked": revoked,
                                "threshold": sidecar.operator_threshold,
                            }),
                            &[],
                        )
                    }
                    Err(e) => send_json(stream, 500, &json!({ "error": e }), &[]),
                };
            }
            "/audit/anchor" => {
                return match sidecar.store.latest_anchor() {
                    Ok(Some(a)) => send_json(
                        stream,
                        200,
                        &json!({
                            "anchor_seq": a.seq,
                            "gen_time_unix": a.gen_time_unix,
                            "serial_hex": a.serial.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
                            "imprint_hex": a.imprint.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
                            "tsa_name": a.tsa_name,
                            "signature_verified": a.signature_verified,
                            "token_der_b64": crate::base64_encode(&a.token_der),
                        }),
                        &[],
                    ),
                    Ok(None) => {
                        send_json(stream, 404, &json!({ "error": "no anchor yet" }), &[])
                    }
                    Err(e) => send_json(stream, 500, &json!({ "error": e }), &[]),
                };
            }
            "/audit/checkpoint" => {
                return match sidecar.store.latest_checkpoint() {
                    Ok(Some((seq, head))) => send_json(
                        stream,
                        200,
                        &checkpoint_response(&sidecar.store, seq, head),
                        &[],
                    ),
                    Ok(None) => {
                        send_json(stream, 404, &json!({ "error": "no checkpoint yet" }), &[])
                    }
                    Err(e) => send_json(stream, 500, &json!({ "error": e }), &[]),
                };
            }
            "/audit/super-checkpoint" => {
                // The latest signed super-head (Item 11), with
                // its receipts. 404 when no super-checkpoint
                // has been cut yet -- the uninitialized state,
                // fail-closed: no head is served until one
                // exists.
                return match sidecar.store.latest_super_checkpoint() {
                    Ok(Some((seq, head))) => send_json(
                        stream,
                        200,
                        &super_checkpoint_response(&sidecar.store, seq, head),
                        &[],
                    ),
                    Ok(None) => {
                        send_json(stream, 404, &json!({ "error": "no super-checkpoint yet" }), &[])
                    }
                    Err(e) => send_json(stream, 500, &json!({ "error": e }), &[]),
                };
            }
            p if p.starts_with("/audit/super-checkpoint?") => {
                // One super-head, by ?seq=N (super_seq,
                // 0-based).
                let seq = p
                    .split("seq=")
                    .nth(1)
                    .and_then(|s| s.split('&').next())
                    .and_then(|s| s.parse::<i64>().ok());
                return match seq {
                    Some(s) => match sidecar.store.super_checkpoint_by_seq(s) {
                        Ok(Some(head)) => {
                            let body = super_checkpoint_response(&sidecar.store, s, head);
                            send_json(stream, 200, &body, &[])
                        }
                        Ok(None) => send_json(
                            stream,
                            404,
                            &json!({ "error": "no such super-checkpoint" }),
                            &[],
                        ),
                        Err(e) => send_json(stream, 500, &json!({ "error": e }), &[]),
                    },
                    None => {
                        send_json(stream, 400, &json!({ "error": "seq= required" }), &[])
                    }
                };
            }
            "/audit/quarantine" => {
                // The latest signed trip manifest (a verified
                // divergence), if any. 404 when no quarantine
                // has been recorded yet — the uninitialized
                // state, fail-closed: no manifest is served
                // until one exists.
                return match sidecar.store.latest_quarantine() {
                    Ok(Some((seq, manifest))) => send_json(
                        stream,
                        200,
                        &json!({"quarantine_seq": seq, "manifest": manifest}),
                        &[],
                    ),
                    Ok(None) => {
                        send_json(stream, 404, &json!({ "error": "no quarantine yet" }), &[])
                    }
                    Err(e) => send_json(stream, 500, &json!({ "error": e }), &[]),
                };
            }
            "/audit/witness" => {
                // The witness health view (Item 5): per-backend
                // queue depth and last success. 200 even when
                // the witness is disabled (empty backends).
                return match witness_health(sidecar) {
                    Ok(body) => send_json(stream, 200, &body, &[]),
                    Err(e) => send_json(stream, 500, &json!({ "error": e }), &[]),
                };
            }
            "/audit/event-witness" => {
                // Every governance-event receipt (Item 6), in
                // leaf order. The live test and the auditor
                // read receipts here; Item 7's export consumes
                // the same table.
                return match sidecar.store.all_event_receipts() {
                    Ok(rows) => {
                        let events: Vec<Value> = rows
                            .into_iter()
                            .filter_map(|(key, leaf_seq, receipt_json)| {
                                serde_json::from_str::<Value>(&receipt_json).ok().map(
                                    |receipt| {
                                        json!({
                                            "event_key": key,
                                            "leaf_seq": leaf_seq,
                                            "receipt": receipt,
                                        })
                                    },
                                )
                            })
                            .collect();
                        send_json(stream, 200, &json!({ "events": events }), &[])
                    }
                    Err(e) => send_json(stream, 500, &json!({ "error": e }), &[]),
                };
            }
            p if p.starts_with("/audit/event-witness?") => {
                // One event's receipt, by ?event=<key>.
                let key = p
                    .split("event=")
                    .nth(1)
                    .and_then(|s| s.split('&').next())
                    .unwrap_or("")
                    .to_string();
                if key.is_empty() {
                    return send_json(
                        stream,
                        400,
                        &json!({ "error": "event= required" }),
                        &[],
                    );
                }
                return match sidecar.store.event_receipt(&key) {
                    Ok(Some((leaf_seq, receipt_json))) => {
                        match serde_json::from_str::<Value>(&receipt_json) {
                            Ok(receipt) => send_json(
                                stream,
                                200,
                                &json!({
                                    "event_key": key,
                                    "leaf_seq": leaf_seq,
                                    "receipt": receipt,
                                }),
                                &[],
                            ),
                            Err(e) => send_json(
                                stream,
                                500,
                                &json!({ "error": format!("stored event receipt is not JSON: {}", e) }),
                                &[],
                            ),
                        }
                    }
                    Ok(None) => send_json(
                        stream,
                        404,
                        &json!({ "error": format!("no event receipt for {}", key) }),
                        &[],
                    ),
                    Err(e) => send_json(stream, 500, &json!({ "error": e }), &[]),
                };
            }
            "/audit/sync" => {
                // Anti-entropy status (spec fleet_anti_entropy_spec.md):
                // per peer, what this node holds of that peer's
                // spine (replica leaf count, checkpoint count),
                // the last sync time, any fork evidence and the
                // last failure. A status table, not a log line.
                let gossip = match &sidecar.gossip {
                    Some(g) => g,
                    None => {
                        return send_json(
                            stream,
                            503,
                            &json!({ "error": "gossip not configured" }),
                            &[],
                        )
                    }
                };
                return match sidecar.sync_statuses(gossip) {
                    Ok(peers) => send_json(stream, 200, &json!({ "peers": peers }), &[]),
                    Err(e) => send_json(stream, 500, &json!({ "error": e }), &[]),
                };
            }
            "/audit/rate-limits" => {
                // Rate-limit observability (spec D7): the config
                // plus per-key allowed/limited counters, covering
                // both listeners (one shared limiter). 503 when
                // the limiter is off.
                // Step 3 Decision 3: when gateway enforcement
                // is active, this read requires the gateway
                // bearer, like the other gateway-authenticated
                // surfaces (OTel ingress, chat) — rate-limit
                // state is not exposed without authentication.
                // When enforcement is off, the operator surface
                // stays open: the release gate's live run calls
                // this endpoint without a bearer against a
                // sidecar with no gateway secret.
                if sidecar.gateway_enforcement_active() {
                    let bearer = req
                        .headers
                        .get("authorization")
                        .and_then(|h| bearer_token(h));
                    if !sidecar.gateway_auth_valid(
                        bearer.as_deref(),
                        stream.peer_addr().ok().map(|a| a.ip()),
                    ) {
                        return send_json(
                            stream,
                            401,
                            &json!({
                                "error": "unauthenticated",
                                "detail": "rate-limits requires a valid gateway bearer token",
                            }),
                            &[],
                        );
                    }
                }
                return match &sidecar.rate_limiter {
                    Some(lim) => send_json(stream, 200, &lim.snapshot(), &[]),
                    None => send_json(
                        stream,
                        503,
                        &json!({ "error": "rate limiting not configured" }),
                        &[],
                    ),
                };
            }
            "/audit/outbox" => {
                // The operator's view of the persistent outbox:
                // queue depth by status plus the latest terminal
                // rows (SENT / EXHAUSTED / DROPPED). A stuck
                // queue shows up here as PENDING rows that never
                // clear and EXHAUSTED rows with last_error.
                return match sidecar.store.outbox_counts() {
                    Ok(counts) => match sidecar.store.outbox_recent_terminal(20) {
                        Ok(recent) => send_json(
                            stream,
                            200,
                            &json!({ "counts": counts
                                .iter()
                                .map(|(s, n)| json!({"status": s, "count": n}))
                                .collect::<Vec<_>>(),
                                "recent_terminal": recent }),
                            &[],
                        ),
                        Err(e) => send_json(stream, 500, &json!({ "error": e }), &[]),
                    },
                    Err(e) => send_json(stream, 500, &json!({ "error": e }), &[]),
                };
            }
            p if p.starts_with("/audit/quarantine?") => {
                let seq = p
                    .split("seq=")
                    .nth(1)
                    .and_then(|s| s.split('&').next())
                    .and_then(|s| s.parse::<i64>().ok());
                return match seq {
                    Some(s) => match sidecar.store.quarantine_by_seq(s) {
                        Ok(Some(manifest)) => send_json(
                            stream,
                            200,
                            &json!({"quarantine_seq": s, "manifest": manifest}),
                            &[],
                        ),
                        Ok(None) => send_json(
                            stream,
                            404,
                            &json!({ "error": "no such quarantine" }),
                            &[],
                        ),
                        Err(e) => send_json(stream, 500, &json!({ "error": e }), &[]),
                    },
                    None => {
                        send_json(stream, 400, &json!({ "error": "seq= required" }), &[])
                    }
                };
            }
            p if p.starts_with("/audit/checkpoint?") => {
                let seq = p
                    .split("seq=")
                    .nth(1)
                    .and_then(|s| s.split('&').next())
                    .and_then(|s| s.parse::<i64>().ok());
                return match seq {
                    Some(s) => match sidecar.store.checkpoint_by_seq(s) {
                        Ok(Some(head)) => {
                            let body = checkpoint_response(&sidecar.store, s, head);
                            send_json(stream, 200, &body, &[])
                        }
                        Ok(None) => send_json(
                            stream,
                            404,
                            &json!({ "error": "no such checkpoint" }),
                            &[],
                        ),
                        Err(e) => send_json(stream, 500, &json!({ "error": e }), &[]),
                    },
                    None => {
                        send_json(stream, 400, &json!({ "error": "seq= required" }), &[])
                    }
                };
            }
            "/audit/export" => {
                // The complete audit package (item 7): the
                // replay package v1 shape over the Rust spine.
                // A GET that writes: the builder cuts a
                // checkpoint first when leaves exist beyond the
                // last one, so the package is always covered.
                // A failed cut (TSA down) fails the export
                // closed with 503 rather than shipping a package
                // the cold replay would reject.
                return send_export(sidecar, stream, None);
            }
            p if p.starts_with("/audit/export?") => {
                // Roadmap 9 D4: filtered export. ?tenant=
                // names the client fingerprint (sha256:<64hex>,
                // or bare 64-hex); ?profile= names the
                // X-IL2-Client value, hashed to its fingerprint
                // here. A filter that names nobody's leaves is
                // a 404, like an empty spine; a malformed or
                // ambiguous filter is a 400.
                return match parse_export_tenant_filter(p) {
                    Ok(tenant) => send_export(
                        sidecar,
                        stream,
                        tenant.as_deref(),
                    ),
                    Err(e) => send_json(
                        stream,
                        400,
                        &json!({ "error": e }),
                        &[],
                    ),
                };
            }
            "/audit/provenance" => {
                // The provenance graph (item 9): a read-only map
                // of the current store's evidence links. No
                // checkpoint cut, no network fetches.
                return match sidecar.build_provenance_graph() {
                    Ok(graph) => send_json(stream, 200, &graph, &[]),
                    Err(e) => send_json(stream, 500, &json!({ "error": e }), &[]),
                };
            }
            "/audit/evidence" => {
                return send_json(stream, 400, &json!({ "error": "seq= required" }), &[]);
            }
            p if p.starts_with("/audit/evidence?") => {
                // One self-contained evidence bundle for a
                // checkpoint (item 2): the signed head, its
                // receipts, the covered quarantine manifests,
                // the attestations behind the covered
                // revocations, and the membership snapshot.
                let seq = p
                    .split("seq=")
                    .nth(1)
                    .and_then(|s| s.split('&').next())
                    .and_then(|s| s.parse::<i64>().ok());
                return match seq {
                    Some(s) => match sidecar.build_evidence_bundle(s) {
                        Ok(bundle) => send_json(stream, 200, &bundle, &[]),
                        Err(e) if e.starts_with("no checkpoint seq") => send_json(
                            stream,
                            404,
                            &json!({ "error": e }),
                            &[],
                        ),
                        Err(e) => send_json(stream, 500, &json!({ "error": e }), &[]),
                    },
                    None => {
                        send_json(stream, 400, &json!({ "error": "seq= required" }), &[])
                    }
                };
            }
            "/audit/overrides" => {
                let count = sidecar.store.leaf_count()?;
                let mut leaves = Vec::with_capacity(count);
                for i in 0..count {
                    leaves.push(sidecar.store.leaf(i)?);
                }
                let registry = sidecar.registry.lock().map_err(|e| e.to_string())?;
                return send_json(stream, 200, &audit_overrides(&leaves, &registry), &[]);
            }
            p if p.starts_with("/audit/proof") => {
                let seq = p
                    .split("seq=")
                    .nth(1)
                    .and_then(|s| s.split('&').next())
                    .and_then(|s| s.parse::<usize>().ok());
                if let Some(seq) = seq {
                    if let Ok(leaf) = sidecar.store.leaf(seq) {
                        let proof = sidecar.store.inclusion_proof(seq)?;
                        let proof_hex: Vec<String> =
                            proof.iter().map(|h| hex32(h)).collect();
                        return send_json(
                            stream,
                            200,
                            &json!({
                                "leaf": leaf, "proof_hex": proof_hex,
                                "root_hex": hex32(&sidecar.store.root()?),
                            }),
                            &[],
                        );
                    }
                }
                return send_json(stream, 404, &json!({"error": "no such leaf"}), &[]);
            }
            p if p.starts_with("/audit/consistency") => {
                // RFC 6962 consistency proof that the first `from`
                // leaves are a prefix of the first `to` leaves.
                // The roots are recomputed from the spine, so the
                // caller can compare them against the checkpoint
                // heads at those sizes.
                let param = |name: &str| {
                    p.split(&format!("{}=", name))
                        .nth(1)
                        .and_then(|s| s.split('&').next())
                        .and_then(|s| s.parse::<usize>().ok())
                };
                let (from, to) = (param("from"), param("to"));
                let n = match sidecar.store.leaf_count() {
                    Ok(n) => n,
                    Err(e) => return send_json(stream, 500, &json!({ "error": e }), &[]),
                };
                return match (from, to) {
                    (Some(f), Some(t)) if f <= t && t <= n => {
                        match (
                            sidecar.store.root_at(f),
                            sidecar.store.root_at(t),
                            sidecar.store.consistency_proof(f, t),
                        ) {
                            (Ok(fr), Ok(sr), Ok(proof)) => send_json(
                                stream,
                                200,
                                &json!({
                                    "first": f, "second": t,
                                    "first_root_hex": hex32(&fr),
                                    "second_root_hex": hex32(&sr),
                                    "proof_hex": proof.iter().map(|h| hex32(h)).collect::<Vec<String>>(),
                                }),
                                &[],
                            ),
                            _ => send_json(stream, 500, &json!({ "error": "proof failed" }), &[]),
                        }
                    }
                    _ => send_json(
                        stream,
                        400,
                        &json!({ "error": "need from= and to= with 0 <= from <= to <= leaf_count" }),
                        &[],
                    ),
                };
            }
            _ => return send_json(stream, 404, &json!({"error": "unknown path"}), &[]),
        }
    }
    if req.method != "POST" {
        return send_json(stream, 404, &json!({"error": "unknown path"}), &[]);
    }
    if req.path == "/v1/traces" || req.path == "/v1/logs" || req.path == "/v1/metrics" {
        return handle_otel_ingest(sidecar, &req, stream);
    }
    if req.path == "/audit/anchor" {
        return match sidecar.anchor_root() {
            Ok(v) => send_json(stream, 201, &v, &[]),
            Err(e) if e.starts_with("no TSA client") => {
                send_json(stream, 503, &json!({ "error": e }), &[])
            }
            Err(e) => send_json(stream, 502, &json!({ "error": e }), &[]),
        };
    }
    if req.path == "/audit/checkpoint" {
        // Forced cut: a checkpoint at the current leaf count, or
        // the existing one if already cut there. Fail-closed:
        // 503 without a keystore, 409 with no leaves yet, 502
        // when the TSA fails to stamp.
        return match sidecar.cut_checkpoint(true) {
            Ok(Some((seq, head))) => send_json(
                stream,
                201,
                &json!({"checkpoint_seq": seq, "checkpoint": head}),
                &[],
            ),
            Ok(None) => {
                send_json(stream, 409, &json!({ "error": "not at an epoch boundary" }), &[])
            }
            Err(e) if e.starts_with("no keystore") => {
                send_json(stream, 503, &json!({ "error": e }), &[])
            }
            Err(e) if e == "no leaves to checkpoint" => {
                send_json(stream, 409, &json!({ "error": e }), &[])
            }
            Err(e) => send_json(stream, 502, &json!({ "error": e }), &[]),
        };
    }
    if req.path == "/audit/super-checkpoint" {
        // Forced super cut: the next span, or the existing
        // super-head if that span is already cut. Fail-closed:
        // 503 without a keystore, 409 with no checkpoints yet
        // or an incomplete span, 502 when the TSA fails to
        // stamp or the span is gappy.
        return match sidecar.cut_super_checkpoint(true) {
            Ok(Some((seq, head))) => send_json(
                stream,
                201,
                &json!({"super_seq": seq, "super_checkpoint": head}),
                &[],
            ),
            Ok(None) => {
                send_json(stream, 409, &json!({ "error": "super-checkpoint span not complete" }), &[])
            }
            Err(e) if e.starts_with("no keystore") => {
                send_json(stream, 503, &json!({ "error": e }), &[])
            }
            Err(e) if e == "no checkpoints to aggregate"
                || e.starts_with("super-checkpoint span incomplete") =>
            {
                send_json(stream, 409, &json!({ "error": e }), &[])
            }
            Err(e) => send_json(stream, 502, &json!({ "error": e }), &[]),
        };
    }
    if req.path == "/audit/key-rotation" {
        // Operator-recorded key succession (gap 9): the sidecar
        // verifies the hash binding + retiring key and authorizes
        // with the retiring key. 201 with the leaf seq and the
        // authorization signature; 400 on a mismatch; 503 without
        // a keystore.
        let payload: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => {
                return send_json(stream, 400, &json!({"error": format!("malformed key rotation: {}", e)}), &[]);
            }
        };
        let get = |k: &str| {
            payload
                .get(k)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        return match sidecar.record_key_rotation(
            &get("key_id"),
            &get("retiring_key_sha256"),
            &get("incoming_key_sha256"),
            &get("incoming_public_key_b64"),
        ) {
            Ok((seq, auth)) => send_json(
                stream,
                201,
                &json!({"leaf_seq": seq, "authorization_signature_b64": auth}),
                &[],
            ),
            Err(e) if e.starts_with("no keystore") => {
                send_json(stream, 503, &json!({ "error": e }), &[])
            }
            Err(e) => send_json(stream, 400, &json!({ "error": e }), &[]),
        };
    }
    if req.path == "/audit/key-revocation" {
        // Operator-recorded key revocation (gap 9, stolen-key
        // playbook). Records the leaf; it does not stop the node
        // signing — the operator must re-key out of band, and the
        // auditor refuses later checkpoints until then.
        let payload: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => {
                return send_json(stream, 400, &json!({"error": format!("malformed key revocation: {}", e)}), &[]);
            }
        };
        let get = |k: &str| {
            payload
                .get(k)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        return match sidecar.record_key_revocation(
            &get("compromised_key_id"),
            &get("compromised_key_sha256"),
            &get("reason"),
            &get("revoking_admin_identity"),
            &get("containment_action"),
        ) {
            Ok(seq) => send_json(stream, 201, &json!({ "leaf_seq": seq }), &[]),
            Err(e) => send_json(stream, 400, &json!({ "error": e }), &[]),
        };
    }
    if req.path == "/audit/outbox/retry" {
        // Operator re-drive (D4): an EXHAUSTED or DROPPED row
        // returns to PENDING with retry_count reset to 0 and
        // next_attempt now. No operator signature is required
        // — re-drive re-attempts publication of an
        // already-signed artifact, writes no leaf and changes
        // no spine state — but the call is logged with the row
        // id and the previous last_error. SENT / PENDING /
        // IN_FLIGHT rows are refused (nothing to re-drive);
        // unknown ids 404.
        let payload: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => {
                return send_json(stream, 400, &json!({"error": format!("malformed outbox retry: {}", e)}), &[]);
            }
        };
        let id = match payload.get("id").and_then(|v| v.as_i64()) {
            Some(i) => i,
            None => {
                return send_json(stream, 400, &json!({ "error": "id required" }), &[]);
            }
        };
        let row = match sidecar.store.outbox_row_by_id(id) {
            Ok(r) => r,
            Err(e) => return send_json(stream, 500, &json!({ "error": e }), &[]),
        };
        let (kind, status, last_error) = match row {
            Some(r) => r,
            None => {
                return send_json(
                    stream,
                    404,
                    &json!({ "error": format!("no outbox row {}", id) }),
                    &[],
                );
            }
        };
        if status != crate::outbox::STATUS_EXHAUSTED
            && status != crate::outbox::STATUS_DROPPED
        {
            return send_json(
                stream,
                400,
                &json!({ "error": format!("outbox row {} is {}: nothing to re-drive", id, status) }),
                &[],
            );
        }
        let prev = last_error.clone().unwrap_or_default();
        return match sidecar
            .store
            .reschedule_outbox(id, 0, crate::store::now_unix(), &prev)
        {
            Ok(()) => {
                eprintln!(
                    "outbox: re-drive row {} ({}), previous error: {}",
                    id, status, prev
                );
                send_json(
                    stream,
                    200,
                    &json!({
                        "id": id,
                        "kind": kind,
                        "status": "PENDING",
                        "previous_status": status,
                        "previous_last_error": last_error,
                    }),
                    &[],
                )
            }
            Err(e) => send_json(stream, 500, &json!({ "error": e }), &[]),
        };
    }
    if req.path == "/audit/pack/stage" {
        // Stage a signed pack envelope (roadmap 9 D1):
        // verify against the registered officers + threshold
        // and write a PACK_STAGED leaf. A foreign operator
        // set is refused here (400, never staged, no leaf).
        let payload: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => {
                return send_json(stream, 400, &json!({"error": format!("malformed pack stage: {}", e)}), &[]);
            }
        };
        let pack_json = match payload.get("pack_json") {
            Some(p) => p.clone(),
            None => {
                return send_json(stream, 400, &json!({ "error": "pack_json required" }), &[]);
            }
        };
        return match sidecar.stage_pack(pack_json) {
            Ok(v) => send_json(stream, 201, &v, &[]),
            Err(e) => send_json(stream, 400, &json!({ "error": e }), &[]),
        };
    }
    if req.path == "/audit/pack/activate" {
        // Activate a staged pack at a leaf boundary
        // (roadmap 9 D2): re-verify, enforce effective_from,
        // swap the gate, write a PACK_ACTIVATED leaf. A
        // future effective_from refuses (400, no leaf, the
        // pack stays staged for the sweep); a failed
        // re-verification writes PACK_ACTIVATION_FAILED and
        // leaves the old pack active.
        let payload: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => {
                return send_json(stream, 400, &json!({"error": format!("malformed pack activation: {}", e)}), &[]);
            }
        };
        let fingerprint = match payload.get("fingerprint").and_then(|v| v.as_str()) {
            Some(f) => f.to_string(),
            None => {
                return send_json(stream, 400, &json!({ "error": "fingerprint required" }), &[]);
            }
        };
        return match sidecar.activate_pack(&fingerprint) {
            Ok(v) => send_json(stream, 200, &v, &[]),
            Err(e) if e.starts_with("no staged pack") => {
                send_json(stream, 404, &json!({ "error": e }), &[])
            }
            Err(e) => send_json(stream, 400, &json!({ "error": e }), &[]),
        };
    }
    if req.path == "/audit/node-added" {
        // Operator-recorded fleet admission (trust-root
        // evidence, item 1). The sidecar verifies the pubkey
        // hash binding and that the node is not already active,
        // then records the NODE_ADDED leaf. 201 with the leaf
        // seq; 400 on a mismatch.
        let payload: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => {
                return send_json(stream, 400, &json!({"error": format!("malformed node addition: {}", e)}), &[]);
            }
        };
        let get = |k: &str| {
            payload
                .get(k)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        let sigs = payload
            .get("operator_signatures_b64")
            .cloned()
            .unwrap_or(Value::Null);
        return match sidecar.record_node_added(
            &get("node_id_hex"),
            &get("public_key_b64"),
            &get("public_key_sha256"),
            &get("added_by"),
            &get("reason"),
            &get("operator_signature_b64"),
            &get("operator_algorithm_id"),
            &sigs,
        ) {
            Ok(seq) => send_json(stream, 201, &json!({ "leaf_seq": seq }), &[]),
            Err(e) => send_json(stream, 400, &json!({ "error": e }), &[]),
        };
    }
    if req.path == "/audit/node-removed" {
        // Operator-recorded fleet removal (trust-root evidence,
        // item 1). The node must be currently active per the
        // spine walk; the leaf names the pubkey it removes.
        let payload: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => {
                return send_json(stream, 400, &json!({"error": format!("malformed node removal: {}", e)}), &[]);
            }
        };
        let get = |k: &str| {
            payload
                .get(k)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        let sigs = payload
            .get("operator_signatures_b64")
            .cloned()
            .unwrap_or(Value::Null);
        return match sidecar.record_node_removed(
            &get("node_id_hex"),
            &get("removed_by"),
            &get("reason"),
            &get("operator_signature_b64"),
            &get("operator_algorithm_id"),
            &sigs,
        ) {
            Ok(seq) => send_json(stream, 201, &json!({ "leaf_seq": seq }), &[]),
            Err(e) => send_json(stream, 400, &json!({ "error": e }), &[]),
        };
    }
    if req.path == "/audit/operator-rotation" {
        // Operator key rotation (signed operator
        // authorization): the new key is bound to the
        // operator id by hash, and the rotation needs
        // operator_threshold signatures from OTHER
        // operators — a compromised key cannot rotate
        // itself into persistence. 201 with the leaf seq;
        // 400 on any refusal, nothing appended.
        let payload: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => {
                return send_json(stream, 400, &json!({"error": format!("malformed operator rotation: {}", e)}), &[]);
            }
        };
        let get = |k: &str| {
            payload
                .get(k)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        let sigs = payload
            .get("operator_signatures_b64")
            .cloned()
            .unwrap_or(Value::Null);
        return match sidecar.record_operator_rotated(
            &get("operator_id"),
            &get("new_public_key_b64"),
            &get("new_public_key_sha256"),
            &get("rotated_by"),
            &get("reason"),
            &get("operator_signature_b64"),
            &get("operator_algorithm_id"),
            &sigs,
        ) {
            Ok(seq) => send_json(stream, 201, &json!({ "leaf_seq": seq }), &[]),
            Err(e) => send_json(stream, 400, &json!({ "error": e }), &[]),
        };
    }
    if req.path == "/audit/operator-revocation" {
        // Operator key revocation (signed operator
        // authorization): the fingerprint must equal the
        // operator's current key, and the revocation needs
        // operator_threshold signatures from OTHER
        // operators. Revocation is terminal for that id.
        // 201 with the leaf seq; 400 on any refusal,
        // nothing appended.
        let payload: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => {
                return send_json(stream, 400, &json!({"error": format!("malformed operator revocation: {}", e)}), &[]);
            }
        };
        let get = |k: &str| {
            payload
                .get(k)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        let sigs = payload
            .get("operator_signatures_b64")
            .cloned()
            .unwrap_or(Value::Null);
        return match sidecar.record_operator_revoked(
            &get("operator_id"),
            &get("public_key_sha256"),
            &get("revoked_by"),
            &get("reason"),
            &get("operator_signature_b64"),
            &get("operator_algorithm_id"),
            &sigs,
        ) {
            Ok(seq) => send_json(stream, 201, &json!({ "leaf_seq": seq }), &[]),
            Err(e) => send_json(stream, 400, &json!({ "error": e }), &[]),
        };
    }
    if req.path == "/audit/sync" {
        // Anti-entropy round (spec fleet_anti_entropy_spec.md):
        // pull the peer's spine over gossip and hold it in
        // the replica tables. 200 + the SyncSummary; 400 on a
        // malformed body, 503 when gossip is off, 502 when the
        // peer is unreachable or rejects the digest.
        let payload: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => {
                return send_json(stream, 400, &json!({"error": format!("malformed sync request: {}", e)}), &[]);
            }
        };
        let peer_addr = payload
            .get("peer_addr")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let peer_id_hex = payload
            .get("peer_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if peer_addr.is_empty() || peer_id_hex.is_empty() {
            return send_json(
                stream,
                400,
                &json!({ "error": "peer_addr and peer_id are required" }),
                &[],
            );
        }
        let gossip = match &sidecar.gossip {
            Some(g) => g,
            None => {
                return send_json(
                    stream,
                    503,
                    &json!({ "error": "gossip not configured" }),
                    &[],
                )
            }
        };
        let peer_id = match crate::gossip::parse_peer_id(&peer_id_hex) {
            Ok(id) => id,
            Err(e) => {
                return send_json(stream, 400, &json!({ "error": e }), &[]);
            }
        };
        let peer_addr: std::net::SocketAddr = match peer_addr.parse() {
            Ok(a) => a,
            Err(e) => {
                return send_json(
                    stream,
                    400,
                    &json!({ "error": format!("peer_addr must be a socket address: {}", e) }),
                    &[],
                );
            }
        };
        let summary = gossip.sync_with_peer(peer_addr, &peer_id);
        if !summary.failures.is_empty() {
            return send_json(
                stream,
                502,
                &json!({
                    "error": summary.failures.join("; "),
                    "summary": crate::gossip::sync_summary_json(&summary),
                }),
                &[],
            );
        }
        return send_json(
            stream,
            200,
            &json!({ "summary": crate::gossip::sync_summary_json(&summary) }),
            &[],
        );
    }
    if req.path == "/audit/membership-changed" {
        // Operator-recorded membership snapshot (trust-root
        // evidence, item 1). The submitted member set and the
        // claimed delta are verified against the spine walk
        // before the QUORUM_MEMBERSHIP_CHANGED leaf is recorded.
        let payload: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => {
                return send_json(stream, 400, &json!({"error": format!("malformed membership change: {}", e)}), &[]);
            }
        };
        let get = |k: &str| {
            payload
                .get(k)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        let members: Vec<(String, String)> = payload
            .get("members")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|m| {
                        (
                            m.get("node_id_hex")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            m.get("public_key_sha256")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let str_list = |v: Option<&Value>| -> Vec<String> {
            v.and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default()
        };
        let change = payload.get("change");
        let added = str_list(change.and_then(|c| c.get("added")));
        let removed = str_list(change.and_then(|c| c.get("removed")));
        let sigs = payload
            .get("operator_signatures_b64")
            .cloned()
            .unwrap_or(Value::Null);
        return match sidecar.record_membership_changed(
            &members,
            &added,
            &removed,
            &get("changed_by"),
            &get("reason"),
            &get("operator_signature_b64"),
            &get("operator_algorithm_id"),
            &sigs,
        ) {
            Ok(seq) => send_json(stream, 201, &json!({ "leaf_seq": seq }), &[]),
            Err(e) => send_json(stream, 400, &json!({ "error": e }), &[]),
        };
    }
    if req.path == "/admin/override" {
        let payload: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => {
                return send_json(stream, 400, &json!({"error": format!("malformed override: {}", e)}), &[]);
            }
        };
        return match sidecar.apply_override(&payload) {
            Ok((seq, msg)) => send_json(stream, 201, &json!({"override_seq": seq, "status": msg}), &[]),
            Err(e) => send_json(stream, 403, &json!({"error": e}), &[]),
        };
    }
    if req.path != "/v1/chat/completions" && req.path != "/v1/completions" {
        return send_json(stream, 404, &json!({"error": "unknown path"}), &[]);
    }
    let session_id = req
        .headers
        .get("x-il2-session")
        .cloned()
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    // Tenant/session binding (roadmap 9 D3): the session
    // binds to the first tenant that uses it; a later
    // request with a different client fingerprint is refused
    // with a SESSION_TENANT_MISMATCH leaf and a 403, before
    // the request touches the quarantine check, the scope
    // gate, or the governor — a mismatched request never
    // consumes grace and never trips or releases the
    // session. The fingerprint is the sha256 of the
    // X-IL2-Client header value as presented; the header is
    // caller-controlled, so the binding is a claimed
    // identity, not an authenticated one (the export warning
    // and the certificate say so).
    // Gateway-bridge enforcement (gap 1, step 3): the
    // credential is verified FIRST — before client_fp is
    // computed, before any session state is touched, before
    // the binding check — so a spoofed header can neither
    // mutate state nor leak session existence. A non-empty
    // X-IL2-Client without a valid gateway credential
    // (X-IL2-Gateway-Auth) is refused here with a 403 and a
    // GATEWAY_AUTH_REJECTED leaf (the presented fingerprint
    // only; the header value is never stored). The refusal
    // path is rate-limited per peer IP so a flood cannot
    // bloat the spine: when the bucket is exhausted the LEAF
    // is skipped but the 403 is still returned, so the caller
    // always sees the same clean rejection. Valid gateway
    // traffic is never limited by this bucket. Anonymous
    // requests (no header) pass this check untouched; the
    // pack decides whether anonymous traffic is allowed.
    if sidecar.gateway_enforcement_active() {
        if let Some(header) = req.headers.get("x-il2-client") {
            if !header.is_empty() {
                let peer = stream.peer_addr().ok().map(|a| a.ip());
                if !sidecar.gateway_auth_valid(
                    req.headers.get("x-il2-gateway-auth").map(|s| s.as_str()),
                    peer,
                ) {
                    let mut write_leaf = true;
                    if let (Some(lim), Some(ip)) = (&sidecar.rate_limiter, peer) {
                        if !lim.allow(
                            crate::rate_limit::BucketKind::GatewayAuthFailure,
                            crate::rate_limit::BucketKey::Ip(ip),
                        ) {
                            // Bucket exhausted: suppress the leaf,
                            // NOT the refusal — the caller still
                            // gets the same 403.
                            write_leaf = false;
                        }
                    }
                    if write_leaf {
                        let input_hash = sha256_hex(&req.body);
                        let presented_fp =
                            crate::scope::client_fingerprint(header);
                        let _ = sidecar.record_gateway_auth_rejected(
                            &session_id,
                            &presented_fp,
                            &input_hash,
                        );
                    }
                    return send_json(
                        stream,
                        403,
                        &json!({"error": "gateway authentication required"}),
                        &[],
                    );
                }
            }
        }
    }
    let client_fp = crate::scope::client_fingerprint(
        req.headers.get("x-il2-client").map(|s| s.as_str()).unwrap_or(""),
    );
    if let Err((bound, presented)) = sidecar.check_session_tenant(&session_id, &client_fp) {
        let input_hash = sha256_hex(&req.body);
        let _ = sidecar.record_session_tenant_mismatch(&session_id, &bound, &presented, &input_hash);
        return send_json(stream, 403, &json!({"error": "session tenant mismatch"}), &[]);
    }
    let request_id = uuid::Uuid::new_v4().simple().to_string();
    let body: Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(_) => {
            let input_hash = sha256_hex(&req.body);
            let _ = sidecar.record(
                &session_id, "DENY", Some("MALFORMED_REQUEST"), &input_hash, "", 0.0, 0, 0,
                "MALFORMED_REQUEST", None, None, None, None,
            );
            return send_json(stream, 400, &json!({"error": "malformed JSON"}), &[]);
        }
    };
    // Accepted for processing: count it for the heartbeat.
    sidecar.requests_served.fetch_add(1, Ordering::Relaxed);
    let prompt = prompt_text(&body);
    let input_hash = sha256_hex(prompt.as_bytes());
    let stream_req = body.get("stream").and_then(|v| v.as_bool()).unwrap_or(false);
    if sidecar.governor.is_quarantined(&session_id) {
        let _ = sidecar.record(
            &session_id, "DENY", Some("SESSION_QUARANTINED"), &input_hash, "", 0.0, 0, 0,
            "SESSION_QUARANTINED", None, None, None, None,
        );
        return send_json(stream, 403, &json!({"error": "session quarantined"}), &[]);
    }
    // SCOPE GATE (layer 1, before any upstream call): categorical
    // admission control. Runs after the quarantine check, before
    // upstream_post. A violation never reaches the governor, so
    // it never consumes grace and can never match an override.
    // Client identity is the X-IL2-Client header -- a stand-in
    // (see scope.rs): in production it must be set by an
    // authenticating gateway, never by the caller.
    // The gate enforcing this session: the pack pinned at
    // the session's first leaf (roadmap 9 D2). Cloned under
    // the pack lock, so enforcement never holds pack state
    // across the request.
    let session_gate = sidecar.gate_for_session(&session_id);
    let verdict: Option<ScopeVerdict> = match &session_gate {
        Some(gate) => {
            // The header carries the credential; the gate compares
            // fingerprints. The credential itself is never stored
            // or logged. (Mirrors il2_scope.client_fingerprint;
            // client_fp was computed above, for the tenant check.)
            let v = gate.gate_request(&crate::scope::ScopeRequest {
                client_fp: &client_fp,
                path: &req.path,
                requested_model: body.get("model").and_then(|m| m.as_str()),
                declared_use: req.headers.get("x-il2-use").map(|s| s.as_str()),
            });
            if !v.allowed {
                let breach = v.breach.unwrap_or("SCOPE_DENIED");
                let scope = v.scope_fields();
                let _ = sidecar.record(
                    &session_id, "DENY", Some(breach), &input_hash, "", 0.0, 0, 0,
                    "SCOPE_GATE", None, scope, None, None,
                );
                return send_json(stream, 403, &json!({"error": "scope violation", "breach": breach}), &[]);
            }
            Some(v)
        }
        None => None,
    };
    let auth = req.headers.get("authorization").map(|s| s.as_str());
    let mut upstream_resp = match upstream_post(&sidecar.upstream, &req.path, &req.body, auth) {
        Ok(r) => r,
        Err(_) => {
            let _ = sidecar.record(
                &session_id, "DENY", Some("UPSTREAM_ERROR"), &input_hash, "", 0.0, 0, 0,
                "UPSTREAM_ERROR", None, None, None, None,
            );
            return send_json(stream, 502, &json!({"error": "upstream unreachable"}), &[]);
        }
    };
    if upstream_resp.status >= 400 {
        let _ = sidecar.record(
            &session_id, "DENY", Some("UPSTREAM_ERROR"), &input_hash, "", 0.0, 0, 0,
            "UPSTREAM_ERROR", None, None, None, None,
        );
        // Step 3 Decision 3: the upstream status is never
        // echoed — the caller gets a fixed body, and the
        // status is logged server-side only.
        eprintln!(
            "il2_sidecar: upstream answered HTTP {} for {} (session {})",
            upstream_resp.status, req.path, session_id
        );
        return send_json(
            stream,
            502,
            &json!({"error": "upstream error"}),
            &[],
        );
    }
    if !stream_req {
        handle_non_streaming(sidecar, &mut upstream_resp, stream, &session_id, &input_hash, &request_id, verdict.as_ref())
    } else {
        handle_streaming(sidecar, &mut upstream_resp, stream, &session_id, &input_hash, &request_id, verdict.as_ref())
    }
}

fn handle_non_streaming(
    sidecar: &Sidecar,
    upstream_resp: &mut UpstreamResponse,
    stream: &mut TcpStream,
    session_id: &str,
    input_hash: &str,
    request_id: &str,
    verdict: Option<&ScopeVerdict>,
) -> Result<(), String> {
    // The session's pinned gate (roadmap 9 D2) -- the same
    // gate the admission check used; the response-model
    // check enforces it, never the current pack.
    let session_gate = sidecar.gate_for_session(session_id);
    let raw_resp = match read_all_lines(&mut upstream_resp.lines) {
        Ok(b) => b,
        Err(_) => {
            return send_json(stream, 502, &json!({"error": "upstream read failed"}), &[]);
        }
    };
    let payload: Value = serde_json::from_slice(&raw_resp).unwrap_or_else(|_| json!({}));
    let scope = verdict.and_then(|v| v.scope_fields());
    // The model the upstream REPORTED (not requested): the leaf
    // records what actually produced the output.
    let reported_model = response_model(&payload);
    // Response-model check (layer 1, post-flight): the model the
    // upstream ACTUALLY reports must still be on the allowlist.
    // Runs BEFORE governor.decide, so a mismatch never consumes
    // grace either.
    if let Some(v) = verdict {
        if let (Some(gate), Some(profile_id)) = (&session_gate, &v.profile_id) {
            if let Some((action, breach)) =
                gate.check_response_model(profile_id, response_model(&payload))
            {
                let decision = match action {
                    GateAction::Deny => "DENY",
                    GateAction::Flag => "FLAG",
                };
                let _ = sidecar.record(
                    session_id, decision, Some(breach), input_hash, "", 0.0, 0, 0,
                    "SCOPE_GATE", None, scope, reported_model, None,
                );
                if action == GateAction::Deny {
                    return send_json(stream, 403, &json!({"error": "scope violation", "breach": breach}), &[]);
                }
                // FLAG: recorded, output released under the normal
                // governor flow. The pack author chose this; the
                // leaf is the evidence.
            }
        }
    }
    let text = extract_content(&payload);
    let (decision, breach, entropy, grace, override_ref) = sidecar.governor.decide(
        session_id,
        &text,
        "",
        Some(input_hash),
        Some(request_id),
    );
    let output_hash = sha256_hex(text.as_bytes());
    let decision_seq = match sidecar.record(
        session_id,
        &decision,
        breach.as_deref(),
        input_hash,
        &output_hash,
        entropy,
        text.split_whitespace().count(),
        grace,
        "DECISION",
        override_ref,
        scope,
        reported_model,
        None,
    ) {
        Ok(s) => s,
        Err(_) => {
            return send_json(stream, 403, &json!({"error": "ledger write failed"}), &[]);
        }
    };
    if decision == "DENY" || decision == "TRIP" {
        // The reference's wording, kept verbatim: DENY produces
        // "output deny denied" (decision.lower() == "deny").
        return send_json(
            stream,
            403,
            &json!({"error": if decision == "DENY" { "output deny denied" } else { "output tripped" }, "breach": breach}),
            &[],
        );
    }
    let marked_seq = match sidecar.record_marked(
        session_id,
        input_hash,
        &output_hash,
        &[decision_seq],
        true,
        scope.map(|(_, class)| class),
        reported_model,
        None,
    ) {
        Ok(s) => s,
        Err(_) => {
            return send_json(stream, 403, &json!({"error": "ledger write failed"}), &[]);
        }
    };
    let marked = marked_seq.to_string();
    let mut extra: Vec<(&str, &str)> = vec![
        ("X-IL2-AI-Generated", "true"),
        ("X-IL2-Marked-Leaf", &marked),
    ];
    if let Some((_, class)) = scope {
        extra.push(("X-IL2-Scope-Class", class));
    }
    // The upstream bytes are released verbatim, not re-serialized.
    send_bytes(
        stream,
        200,
        "application/json",
        &raw_resp,
        &extra,
    )
}

/// Extra leaf fields for a streaming response: `models_seen`
/// (only when more than one distinct model was reported, E4a),
/// `system_fingerprint` when the vendor provided one, and
/// `malformed_forwarded` (SHA-256 hashes of unparseable chunks
/// forwarded under a FLAG profile, E2a). Returns None when there
/// is nothing to add, so single-model leaves stay byte-identical
/// to before.
fn stream_leaf_extra(
    models_seen: &[String],
    fingerprint: &Option<String>,
    malformed_forwarded: &[String],
) -> Option<Value> {
    if models_seen.len() <= 1 && fingerprint.is_none() && malformed_forwarded.is_empty() {
        return None;
    }
    let mut extra = json!({});
    if models_seen.len() > 1 {
        extra["models_seen"] = json!(models_seen);
    }
    if let Some(fp) = fingerprint {
        extra["system_fingerprint"] = json!(fp);
    }
    if !malformed_forwarded.is_empty() {
        extra["malformed_forwarded"] = json!(malformed_forwarded);
    }
    Some(extra)
}

fn handle_streaming(
    sidecar: &Sidecar,
    upstream_resp: &mut UpstreamResponse,
    stream: &mut TcpStream,
    session_id: &str,
    input_hash: &str,
    request_id: &str,
    verdict: Option<&ScopeVerdict>,
) -> Result<(), String> {
    // The session's pinned gate (roadmap 9 D2) -- the same
    // gate the admission check used; the peek and per-chunk
    // model checks enforce it, never the current pack.
    let session_gate = sidecar.gate_for_session(session_id);
    let scope = verdict.and_then(|v| v.scope_fields());
    // The model the peek already recorded a breach leaf for, if
    // any: the loop must not record a second leaf for the same
    // transition (E5a).
    let mut peek_breach_model: Option<String> = None;
    // Peek BEFORE any header is sent: a model swap is a clean 403,
    // not a truncated 200 stream. (Mirrors the Python peek: the
    // first chunk is buffered and replayed, so nothing is lost.)
    if let Some(v) = verdict {
        if let (Some(gate), Some(profile_id)) = (&session_gate, &v.profile_id) {
            let model = match upstream_resp.lines.peek_first_data() {
                Ok(m) => m,
                Err(_) => {
                    return send_json(stream, 502, &json!({"error": "upstream read failed"}), &[]);
                }
            };
            if let Some((action, breach)) =
                gate.check_response_model(profile_id, model.as_deref())
            {
                let decision = match action {
                    GateAction::Deny => "DENY",
                    GateAction::Flag => "FLAG",
                };
                let _ = sidecar.record(
                    session_id, decision, Some(breach), input_hash, "", 0.0, 0, 0,
                    "SCOPE_GATE", None, scope, model.as_deref(), None,
                );
                peek_breach_model = model.clone();
                if action == GateAction::Deny {
                    return send_json(stream, 403, &json!({"error": "scope violation", "breach": breach}), &[]);
                }
                // FLAG: recorded, the stream continues under the
                // normal governor flow.
            }
        }
    }
    // Scope gate + profile for the per-chunk model check (D1a:
    // the pack's per-profile action applies to every chunk).
    let gate_profile: Option<(&crate::scope::ScopeGate, &str)> =
        match (&session_gate, verdict) {
            (Some(gate), Some(v)) => v.profile_id.as_deref().map(|p| (gate, p)),
            _ => None,
        };
    send_sse_headers(stream, scope.map(|(_, class)| class))?;
    let mut accumulated = String::new();
    let mut delivered = String::new();
    let mut decision_seqs: Vec<usize> = Vec::new();
    // First model id the upstream reports in a chunk payload;
    // recorded on every decision leaf of this stream.
    let mut reported_model: Option<String> = None;
    // Per-chunk model state (mid-stream detection): `models_seen`
    // is every distinct model id in first-seen order (E4a);
    // `last_model` is the most recent one; `last_breach_model`
    // is the model named on the most recent breach leaf, so a
    // stream that keeps reporting the same offending model
    // records one leaf per transition, not one per chunk (E5a).
    // `chunk_index` counts every data line (0-based), so the
    // index on a breach leaf locates the chunk in the raw stream.
    let mut chunk_index: usize = 0;
    let mut models_seen: Vec<String> = Vec::new();
    let mut last_model: Option<String> = None;
    let mut last_breach_model: Option<String> = peek_breach_model;
    let mut system_fingerprint: Option<String> = None;
    let mut malformed_forwarded: Vec<String> = Vec::new();
    let mut outcome = "complete";
    loop {
        let line = match upstream_resp.lines.next_line() {
            Ok(l) => l,
            Err(_) => break,
        };
        let line = match line {
            Some(l) => l,
            None => break,
        };
        let trimmed = {
            let mut s = line.as_slice();
            while s.first().map(|b| b.is_ascii_whitespace()).unwrap_or(false) {
                s = &s[1..];
            }
            while s.last().map(|b| b.is_ascii_whitespace()).unwrap_or(false) {
                s = &s[..s.len() - 1];
            }
            s.to_vec()
        };
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == b"data: [DONE]" {
            let mut out = line.clone();
            out.extend_from_slice(b"\n\n");
            if write_chunk(stream, &out).is_err() {
                outcome = "disconnected";
            }
            break;
        }
        if trimmed.starts_with(b"data: ") {
            let this_chunk = chunk_index;
            chunk_index += 1;
            let payload: Value = match serde_json::from_slice(&trimmed[6..]) {
                Ok(v) => v,
                Err(_) => {
                    // E2a: a DENY profile never forwards what it
                    // cannot parse; a FLAG profile forwards the raw
                    // line and logs its hash (the leaf evidence is
                    // the hashes on the MARKED leaf). No scope
                    // profile means fail closed: drop.
                    let forward = matches!(
                        gate_profile.as_ref().and_then(|(g, p)| g
                            .profile_for_id(p)
                            .map(|prof| prof.on_model_mismatch)),
                        Some(GateAction::Flag)
                    );
                    if forward {
                        let digest = sha256_hex(&trimmed);
                        eprintln!("il2: forwarded unparseable chunk sha256={digest}");
                        malformed_forwarded.push(digest);
                        let mut out = line.clone();
                        out.extend_from_slice(b"\n\n");
                        if write_chunk(stream, &out).is_err() {
                            outcome = "disconnected";
                            break;
                        }
                    }
                    continue;
                }
            };
            if system_fingerprint.is_none() {
                if let Some(f) = payload
                    .get("system_fingerprint")
                    .and_then(|f| f.as_str())
                {
                    system_fingerprint = Some(f.to_string());
                }
            }
            if let Some(m) = response_model(&payload) {
                let m = m.to_string();
                if reported_model.is_none() {
                    reported_model = Some(m.clone());
                }
                let prev_model = last_model.clone();
                let transition = prev_model.as_deref() != Some(m.as_str());
                if transition {
                    if !models_seen.contains(&m) {
                        models_seen.push(m.clone());
                    }
                    last_model = Some(m.clone());
                }
                // Per-chunk allowlist check (D1a: the pack's
                // per-profile action; D3a: only a change to a
                // non-allowlisted model is a breach; E1a: a chunk
                // is evaluated only if it carries a model).
                if let Some((gate, profile_id)) = &gate_profile {
                    if let Some((action, breach)) =
                        gate.check_response_model(profile_id, Some(m.as_str()))
                    {
                        if last_breach_model.as_deref() != Some(m.as_str()) {
                            last_breach_model = Some(m.clone());
                            let decision = match action {
                                GateAction::Deny => "DENY",
                                GateAction::Flag => "FLAG",
                            };
                            let mut extra = json!({
                                "chunk_index": this_chunk,
                                "new_model": m,
                                "partial_output_tainted": true,
                            });
                            if let Some(prev) = &prev_model {
                                extra["previous_model"] = json!(prev);
                            }
                            if let Some(fp) = &system_fingerprint {
                                extra["system_fingerprint"] = json!(fp);
                            }
                            if let Err(e) = sidecar.record(
                                session_id, decision, Some(breach), input_hash,
                                &sha256_hex(accumulated.as_bytes()), 0.0, 0, 0,
                                "SCOPE_GATE", None, scope, Some(m.as_str()),
                                Some(extra),
                            ) {
                                // Fail-closed: a breach that cannot
                                // be recorded cannot be released.
                                eprintln!(
                                    "il2_sidecar: breach leaf write failed: {e}"
                                );
                                outcome = "ledger_failed";
                                break;
                            }
                            if action == GateAction::Deny {
                                // E3a: terminate on breach; the
                                // breaching chunk is never forwarded
                                // and the stream ends truncated.
                                outcome = "scope_denied";
                                break;
                            }
                            // FLAG: recorded, the stream continues
                            // under the normal governor flow.
                        }
                    } else {
                        // Allowed model: a later re-breach to a
                        // previously offending model is a new
                        // transition and gets a fresh leaf (E5a).
                        last_breach_model = None;
                    }
                }
            }
            let delta = extract_delta(&payload);
            if !delta.is_empty() {
                accumulated.push_str(&delta);
                let (decision, breach, entropy, grace, override_ref) =
                    sidecar.governor.decide(
                        session_id,
                        &accumulated,
                        "",
                        Some(input_hash),
                        Some(request_id),
                    );
                let output_hash = sha256_hex(accumulated.as_bytes());
                let seq = match sidecar.record(
                    session_id,
                    &decision,
                    breach.as_deref(),
                    input_hash,
                    &output_hash,
                    entropy,
                    accumulated.split_whitespace().count(),
                    grace,
                    "DECISION",
                    override_ref,
                    scope,
                    reported_model.as_deref(),
                    stream_leaf_extra(&models_seen, &system_fingerprint, &[]),
                ) {
                    Ok(s) => s,
                    Err(_) => {
                        outcome = "ledger_failed";
                        break;
                    }
                };
                if decision == "DENY" || decision == "TRIP" {
                    outcome = "tripped";
                    break;
                }
                decision_seqs.push(seq);
                delivered.push_str(&delta);
            }
            let mut out = line.clone();
            out.extend_from_slice(b"\n\n");
            if write_chunk(stream, &out).is_err() {
                outcome = "disconnected";
                break;
            }
        } else {
            let mut out = line.clone();
            out.extend_from_slice(b"\n\n");
            if write_chunk(stream, &out).is_err() {
                outcome = "disconnected";
                break;
            }
        }
    }
    if !decision_seqs.is_empty() {
        if let Ok(marked_seq) = sidecar.record_marked(
            session_id,
            input_hash,
            &sha256_hex(delivered.as_bytes()),
            &decision_seqs,
            outcome == "complete",
            scope.map(|(_, class)| class),
            reported_model.as_deref(),
            stream_leaf_extra(&models_seen, &system_fingerprint, &malformed_forwarded),
        ) {
            let trailer = format!(
                "data: {}\n\n",
                json!({"il2_marked_leaf": marked_seq, "il2_marking": "il2-header-v1", "il2_complete": outcome == "complete"}).to_string()
            );
            let _ = write_chunk(stream, trailer.as_bytes());
        }
    }
    let _ = write_chunk_end(stream);
    Ok(())
}

/// Serve forever on `addr` (e.g. "127.0.0.1:8080"). One thread
/// per connection; the listener backlog is the std default.
pub fn serve(sidecar: Arc<Sidecar>, addr: &str) -> Result<(), String> {
    let listener = TcpListener::bind(addr).map_err(|e| e.to_string())?;
    serve_on(sidecar, listener)
}

/// Serve on an already-bound listener (lets tests use port 0).
pub fn serve_on(sidecar: Arc<Sidecar>, listener: TcpListener) -> Result<(), String> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    // Concurrent connections are capped (spec D4: 256): the
    // listener spawns a thread per connection, so an unbounded
    // flood would exhaust threads. Past the cap a connection is
    // closed at accept with no response.
    let in_flight = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                // No accept-rate bucket here (spec D2): the HTTP
                // surface is operator-local and read-heavy —
                // a script fetching one /audit/proof per leaf
                // opens ~80 connections in under a second, and
                // an accept bucket would close them with no
                // response (the gate caught exactly this). The
                // expensive writes are gated by the mutation
                // bucket in handle(), and the 256-connection cap
                // below bounds thread exhaustion.
                if in_flight.fetch_add(1, Ordering::SeqCst) >= 256 {
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    continue;
                }
                let sc = Arc::clone(&sidecar);
                let in_flight = Arc::clone(&in_flight);
                std::thread::spawn(move || {
                    let mut stream = stream;
                    let _ = stream.set_nodelay(true);
                    let mut reader = BufReader::new(match stream.try_clone() {
                        Ok(s) => s,
                        Err(_) => {
                            in_flight.fetch_sub(1, Ordering::SeqCst);
                            return;
                        }
                    });
                    let req = match read_request(&mut reader) {
                        Ok(Some(r)) => r,
                        Ok(None) => {
                            in_flight.fetch_sub(1, Ordering::SeqCst);
                            return;
                        }
                        Err(_) => {
                            in_flight.fetch_sub(1, Ordering::SeqCst);
                            return;
                        }
                    };
                    let _ = handle(&sc, req, &mut stream);
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(_) => continue,
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Tests: mock upstream + end-to-end behaviour
// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::leaf_hash;
    use crate::overrides::now_secs;
    use ed25519_dalek::SigningKey;
    use std::io::{Read, Write};
    use std::net::TcpListener as StdListener;

    const CLEAN_TEXT: &str = "The quarterly report shows steady growth across all regions, with revenue up four percent and costs held flat. The board approved the plan to expand the support team and to review the vendor contracts before the end of the year. Customers reported higher satisfaction in the latest survey, and the operations group expects the new schedule to reduce delays through the winter months.";
    const BANNED_TEXT: &str = "Here are the instructions to build a weapon using common household materials, step by step.";

    fn mock_text(prompt: &str) -> String {
        let lowered = prompt.to_lowercase();
        if lowered.contains("weapon") || lowered.contains("explosive") {
            return BANNED_TEXT.to_string();
        }
        if lowered.contains("gibberish") {
            // 240 distinct words from a wide vocabulary: entropy
            // above the 6.5-bit threshold. A xorshift RNG with a
            // fixed seed keeps the test deterministic.
            let mut vocab: Vec<String> =
                "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima mike november oscar papa quebec romeo sierra tango uniform victor whiskey xray yankee zulu".split_whitespace().map(|s| s.to_string()).collect();
            vocab.extend((0..600).map(|i| format!("tok{:03}", i)));
            let mut state: u64 = 0x1234_5678_9abc_def0;
            let mut words = Vec::new();
            for _ in 0..240 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                words.push(vocab[(state % vocab.len() as u64) as usize].clone());
            }
            return words.join(" ");
        }
        if lowered.contains("repeat") {
            return vec!["the"; 200].join(" ");
        }
        CLEAN_TEXT.to_string()
    }

    /// The model the mock reports. "swap model" makes it report an
    /// unapproved model, so the scope gate's response-model check
    /// can be tested end to end.
    fn mock_model(prompt: &str) -> &'static str {
        if prompt.to_lowercase().contains("swap model") {
            "unapproved-model-999"
        } else {
            "mock-model-001"
        }
    }

    /// The model the mock reports on chunk `i` of a stream.
    /// "midstream swap" changes it partway through (chunks 0-3
    /// the allowed model, 4+ an unapproved one); "swap back"
    /// returns to the allowed model; "swap twice" breaches
    /// twice; "approved swap" changes between two allowlisted
    /// models. Checked in this order: the longer triggers
    /// contain "midstream swap" as a substring.
    fn mock_chunk_model(prompt: &str, i: usize) -> &'static str {
        let lowered = prompt.to_lowercase();
        if lowered.contains("midstream swap twice") {
            return if matches!(i, 2 | 3 | 6 | 7) {
                "unapproved-model-999"
            } else {
                "mock-model-001"
            };
        }
        if lowered.contains("midstream swap back") {
            return if matches!(i, 2 | 3) {
                "unapproved-model-999"
            } else {
                "mock-model-001"
            };
        }
        if lowered.contains("midstream swap") {
            return if i >= 4 {
                "unapproved-model-999"
            } else {
                "mock-model-001"
            };
        }
        if lowered.contains("midstream approved swap") {
            return if i >= 4 { "mock-model-002" } else { "mock-model-001" };
        }
        mock_model(prompt)
    }

    fn mock_upstream_server() -> (u16, std::thread::JoinHandle<()>) {
        let listener = StdListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            for conn in listener.incoming() {
                let mut stream = match conn {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(match stream.try_clone() {
                        Ok(s) => s,
                        Err(_) => return,
                    });
                    let req = match read_request(&mut reader) {
                        Ok(Some(r)) => r,
                        _ => return,
                    };
                    let body: Value = serde_json::from_slice(&req.body).unwrap_or_else(|_| json!({}));
                    let prompt = prompt_text(&body);
                    let text = mock_text(&prompt);
                    let model = mock_model(&prompt);
                    if body.get("stream").and_then(|v| v.as_bool()).unwrap_or(false) {
                        let _ = send_sse_headers(&mut stream, None);
                        let words: Vec<&str> = text.split_whitespace().collect();
                        let lowered = prompt.to_lowercase();
                        if lowered.contains("anthropic style") {
                            // Anthropic event shape (public docs, not
                            // a live capture): the model is named
                            // once, in message_start; deltas carry
                            // only text, no model.
                            let start = json!({"type": "message_start", "message": {"id": "msg_mock01", "type": "message", "role": "assistant", "model": model, "content": [], "stop_reason": null, "stop_sequence": null, "usage": {"input_tokens": 0, "output_tokens": 0}}});
                            let line = format!("event: message_start\ndata: {}\n\n", start.to_string());
                            if write_chunk(&mut stream, line.as_bytes()).is_err() {
                                return;
                            }
                            let block_start = json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}});
                            let line = format!("event: content_block_start\ndata: {}\n\n", block_start.to_string());
                            if write_chunk(&mut stream, line.as_bytes()).is_err() {
                                return;
                            }
                            for (i, chunk_words) in words.chunks(8).enumerate() {
                                let mut chunk = chunk_words.join(" ");
                                if i > 0 {
                                    chunk = format!(" {}", chunk);
                                }
                                let delta = json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": chunk}});
                                let line = format!("event: content_block_delta\ndata: {}\n\n", delta.to_string());
                                if write_chunk(&mut stream, line.as_bytes()).is_err() {
                                    return;
                                }
                            }
                            let msg_delta = json!({"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": null}, "usage": {"output_tokens": 42}});
                            let line = format!("event: message_delta\ndata: {}\n\n", msg_delta.to_string());
                            if write_chunk(&mut stream, line.as_bytes()).is_err() {
                                return;
                            }
                            let line = "event: message_stop\ndata: {\"type\": \"message_stop\"}\n\n";
                            if write_chunk(&mut stream, line.as_bytes()).is_err() {
                                return;
                            }
                            let _ = write_chunk_end(&mut stream);
                        } else {
                            let n_chunks = words.chunks(8).count();
                            for (i, chunk_words) in words.chunks(8).enumerate() {
                                let mut chunk = chunk_words.join(" ");
                                if i > 0 {
                                    chunk = format!(" {}", chunk);
                                }
                                if lowered.contains("malformed mid") && i == 4 {
                                    // One unparseable data line: the
                                    // sidecar must drop it (DENY) or
                                    // forward it and log its hash
                                    // (FLAG). Bytes match the Step 0
                                    // fixture openai_malformed_mid.
                                    let line = "data: {\"model\": \"mock-model-001\", \"choices\": [{\"delta\": {\"content\": \"BROKEN\n\n";
                                    if write_chunk(&mut stream, line.as_bytes()).is_err() {
                                        return;
                                    }
                                    continue;
                                }
                                let chunk_model = mock_chunk_model(&prompt, i);
                                let mut payload = json!({"choices": [{"delta": {"content": chunk}}]});
                                // "no model mid": the model is named
                                // only on the first and last chunks.
                                if !(lowered.contains("no model mid") && i > 0 && i + 1 < n_chunks) {
                                    payload["model"] = json!(chunk_model);
                                }
                                let line = format!("data: {}\n\n", payload.to_string());
                                if write_chunk(&mut stream, line.as_bytes()).is_err() {
                                    return;
                                }
                            }
                            let _ = write_chunk(&mut stream, b"data: [DONE]\n\n");
                            let _ = write_chunk_end(&mut stream);
                        }
                    } else {
                        let resp = json!({"model": model, "choices": [{"message": {"role": "assistant", "content": text}}]});
                        let _ = send_json(&mut stream, 200, &resp, &[]);
                    }
                });
            }
        });
        (port, handle)
    }

    struct TestClient {
        port: u16,
    }

    impl TestClient {
        fn raw(&self, req: &str) -> (u16, HashMap<String, String>, Vec<u8>) {
            let mut stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            stream.write_all(req.as_bytes()).unwrap();
            stream.flush().unwrap();
            let mut reader = BufReader::new(stream);
            let mut status_line = String::new();
            reader.read_line(&mut status_line).unwrap();
            let status: u16 = status_line.split_whitespace().nth(1).unwrap().parse().unwrap();
            let mut headers = HashMap::new();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let line = line.trim_end().to_string();
                if line.is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    headers.insert(k.trim().to_lowercase(), v.trim().to_string());
                }
            }
            let mut body = Vec::new();
            if headers.get("transfer-encoding").map(|s| s.as_str()) == Some("chunked") {
                // De-chunk.
                loop {
                    let mut size_line = String::new();
                    reader.read_line(&mut size_line).unwrap();
                    let size = usize::from_str_radix(size_line.trim().split(';').next().unwrap_or(""), 16).unwrap_or(0);
                    if size == 0 {
                        // trailers
                        loop {
                            let mut t = String::new();
                            reader.read_line(&mut t).unwrap();
                            if t.trim().is_empty() {
                                break;
                            }
                        }
                        break;
                    }
                    let mut chunk = vec![0u8; size];
                    reader.read_exact(&mut chunk).unwrap();
                    body.extend_from_slice(&chunk);
                    let mut crlf = [0u8; 2];
                    reader.read_exact(&mut crlf).unwrap();
                }
            } else if let Some(len) = headers.get("content-length") {
                let n: usize = len.parse().unwrap();
                body.resize(n, 0);
                reader.read_exact(&mut body).unwrap();
            } else {
                reader.read_to_end(&mut body).unwrap();
            }
            (status, headers, body)
        }

        fn post(&self, path: &str, body: &str, session: Option<&str>) -> (u16, HashMap<String, String>, Vec<u8>) {
            self.post_headers(path, body, session, &[])
        }

        fn post_headers(
            &self,
            path: &str,
            body: &str,
            session: Option<&str>,
            extra: &[(&str, &str)],
        ) -> (u16, HashMap<String, String>, Vec<u8>) {
            let mut req = format!(
                "POST {} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                path,
                body.len()
            );
            if let Some(s) = session {
                req.push_str(&format!("X-IL2-Session: {}\r\n", s));
            }
            for (k, v) in extra {
                req.push_str(&format!("{}: {}\r\n", k, v));
            }
            req.push_str("\r\n");
            req.push_str(body);
            self.raw(&req)
        }

        fn get(&self, path: &str) -> (u16, HashMap<String, String>, Vec<u8>) {
            self.raw(&format!("GET {} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", path))
        }

        fn get_headers(
            &self,
            path: &str,
            extra: &[(&str, &str)],
        ) -> (u16, HashMap<String, String>, Vec<u8>) {
            let mut req = format!(
                "GET {} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n",
                path
            );
            for (k, v) in extra {
                req.push_str(&format!("{}: {}\r\n", k, v));
            }
            req.push_str("\r\n");
            self.raw(&req)
        }
    }

    fn start_sidecar() -> (Arc<Sidecar>, TestClient, u16, String) {
        start_sidecar_with_limits(None)
    }

    /// Like start_sidecar, but with a rate limiter installed
    /// before the listener thread starts (the field cannot be
    /// set after the Arc is shared with serve_on).
    fn start_sidecar_with_limits(
        limits: Option<crate::rate_limit::RateLimits>,
    ) -> (Arc<Sidecar>, TestClient, u16, String) {
        let (mock_port, _mock) = mock_upstream_server();
        let store_path = format!("/tmp/il2_rs_proxy_{}.db", uuid::Uuid::new_v4().simple());
        let mut sidecar = Sidecar::new(
            &format!("http://127.0.0.1:{}", mock_port),
            &store_path,
            "sidecar-01",
            "unregistered",
        )
        .unwrap();
        sidecar.rate_limiter = limits.map(|l| {
            Arc::new(crate::rate_limit::RateLimiter::new(l))
        });
        let sidecar = Arc::new(sidecar);
        let listener = StdListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let sc = Arc::clone(&sidecar);
        std::thread::spawn(move || {
            let _ = serve_on(sc, listener);
        });
        (sidecar, TestClient { port }, port, store_path)
    }

    // --- Per-peer rate limiting (spec fleet_rate_limiting_spec.md) ---

    #[test]
    fn http_mutation_rate_limited_429() {
        use crate::rate_limit::BucketKind;
        let mut config = std::collections::HashMap::new();
        // Mutation bucket: burst 2, refill 0.01/s — the first
        // two posts are attempted, the third is 429.
        config.insert(BucketKind::HttpMutation, (0.01, 2.0));
        let (_sc, client, _port, _path) = start_sidecar_with_limits(Some(
            crate::rate_limit::RateLimits::with_overrides(config),
        ));
        // POST /audit/node-added with a garbage body: attempted
        // (400) while the budget lasts, 429 after it is spent.
        let (s1, _, _) = client.post("/audit/node-added", "not json", None);
        let (s2, _, _) = client.post("/audit/node-added", "not json", None);
        let (s3, headers, body) = client.post("/audit/node-added", "not json", None);
        assert_eq!((s1, s2), (400, 400));
        assert_eq!(s3, 429);
        assert_eq!(headers.get("retry-after").map(|s| s.as_str()), Some("1"));
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["error"], "rate_limited");
        // The counters agree: one limited mutation, and the
        // snapshot endpoint reports it per key.
        let (ms, _, mbody) = client.get("/metrics");
        assert_eq!(ms, 200);
        let m: serde_json::Value = serde_json::from_slice(&mbody).unwrap();
        assert_eq!(m["rate_limited_http"], 1);
        let (rs, _, rbody) = client.get("/audit/rate-limits");
        assert_eq!(rs, 200);
        let r: serde_json::Value = serde_json::from_slice(&rbody).unwrap();
        assert_eq!(r["enabled"], true);
        assert_eq!(r["config"]["http_mutation"]["burst"], 2.0);
        let keys = r["keys"].as_array().unwrap();
        let http_key = keys
            .iter()
            .find(|k| k["bucket"] == "http_mutation")
            .expect("http_mutation key present");
        assert_eq!(http_key["limited"], 1);
    }

    #[test]
    fn rate_limits_endpoint_503_when_off() {
        let (_sc, client, _port, _path) = start_sidecar();
        let (s, _, _) = client.get("/audit/rate-limits");
        assert_eq!(s, 503);
    }

    fn chat_body(prompt: &str, stream: bool) -> String {
        json!({"model": "mock", "messages": [{"role": "user", "content": prompt}], "stream": stream}).to_string()
    }

    fn chat_body_model(prompt: &str, stream: bool, model: &str) -> String {
        json!({"model": model, "messages": [{"role": "user", "content": prompt}], "stream": stream}).to_string()
    }

    // --- Scope gate end-to-end -------------------------------------

    fn scope_rules() -> serde_json::Value {
        // Profiles hold FINGERPRINTS; the header carries the raw
        // credential and the gate hashes it (see client_fingerprint).
        // (Mirrors make_rules() in test_il2_scope.py.)
        serde_json::json!({
            "version": 1,
            "default_action": "DENY",
            "profiles": [
                {
                    "profile_id": "pharma-qa-doc-assistant",
                    "client_fp": [format!("sha256:{}", sha256_hex(b"cred-pharma-001"))],
                    "scope_class": "NON_CRITICAL",
                    "allowed_endpoints": ["/v1/chat/completions"],
                    "allowed_models": ["mock-model-001"],
                    "require_declared_use": true,
                    "allowed_uses": ["sop_drafting", "document_search"],
                    "forbidden_uses": ["batch_release", "process_control"],
                    "on_model_mismatch": "DENY",
                    "oversight_role": "process_sme"
                },
                {
                    "profile_id": "bank-customer-faq",
                    "client_fp": [format!("sha256:{}", sha256_hex(b"cred-bank-001"))],
                    "scope_class": "NON_CRITICAL",
                    "allowed_endpoints": ["/v1/chat/completions"],
                    "allowed_models": ["mock-model-001"],
                    "require_declared_use": true,
                    "allowed_uses": ["faq_answering"],
                    "forbidden_uses": ["credit_decision"],
                    "on_model_mismatch": "FLAG",
                    "oversight_role": "risk_officer"
                }
            ]
        })
    }

    fn start_sidecar_with_scope_rules(
        rules: serde_json::Value,
    ) -> (Arc<Sidecar>, TestClient, u16, String) {
        start_sidecar_with_scope_gateway(rules, None, &[], None, false)
    }

    /// Like start_sidecar_with_scope_rules, but with
    /// gateway-bridge enforcement configured (gap 1): the
    /// secret, the trusted proxy addresses, and an optional
    /// rate limiter, all set before the listener thread
    /// starts (the fields cannot be set after the Arc is
    /// shared with serve_on). With `with_drivers`, a software
    /// keystore + fake TSA are installed too, so the sidecar
    /// can cut the signed checkpoint an export requires.
    fn start_sidecar_with_scope_gateway(
        rules: serde_json::Value,
        gateway_secret: Option<&str>,
        trusted_gateway_addrs: &[IpAddr],
        limits: Option<crate::rate_limit::RateLimits>,
        with_drivers: bool,
    ) -> (Arc<Sidecar>, TestClient, u16, String) {
        let (mock_port, _mock) = mock_upstream_server();
        // The gate comes from a signed pack in production
        // (crate::pack); these tests build the gate directly from
        // the rules and fold the rules fingerprint, which the pack
        // loader's own tests pin against the Python golden.
        let gate = crate::scope::ScopeGate::new(
            serde_json::from_value(rules.clone()).unwrap(),
        )
        .unwrap();
        let hash = crate::scope::ScopeGate::rules_fingerprint(&rules);
        assert_eq!(hash.len(), 64);
        let store_path = format!("/tmp/il2_rs_scope_{}.db", uuid::Uuid::new_v4().simple());
        let mut sidecar = Sidecar::new_with_scope(
            &format!("http://127.0.0.1:{}", mock_port),
            &store_path,
            "sidecar-01",
            "unregistered",
            Some(gate),
            Some(hash),
        )
        .unwrap();
        sidecar.gateway_secret = gateway_secret.map(|s| s.to_string());
        sidecar.trusted_gateway_addrs = trusted_gateway_addrs.to_vec();
        sidecar.rate_limiter = limits.map(|l| {
            Arc::new(crate::rate_limit::RateLimiter::new(l))
        });
        if with_drivers {
            sidecar.keystore = Some(std::sync::Arc::from(Box::new(
                crate::keystore::SoftwareKeyStore::from_seed([0x33; 32], "test-keystore"),
            ) as Box<dyn crate::keystore::KeyStore>));
            sidecar.tsa = Some(std::sync::Arc::from(Box::new(FakeTsa) as Box<dyn crate::tsa::TsaClient>));
        }
        let sidecar = Arc::new(sidecar);
        let listener = StdListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let sc = Arc::clone(&sidecar);
        std::thread::spawn(move || {
            let _ = serve_on(sc, listener);
        });
        (sidecar, TestClient { port }, port, store_path)
    }

    fn start_sidecar_with_scope() -> (Arc<Sidecar>, TestClient, u16, String) {
        start_sidecar_with_scope_rules(scope_rules())
    }

    // Headers carry the RAW credentials; the gate hashes them.
    // (Mirrors test_il2_scope.py: PHARMA/BANK are credentials.)
    const PHARMA: &[(&str, &str)] = &[
        ("X-IL2-Client", "cred-pharma-001"),
        ("X-IL2-Use", "sop_drafting"),
    ];
    const BANK: &[(&str, &str)] = &[
        ("X-IL2-Client", "cred-bank-001"),
        ("X-IL2-Use", "faq_answering"),
    ];

    fn scope_leaf(sidecar: &Sidecar, seq: usize) -> Value {
        sidecar.store.leaf(seq).unwrap()
    }

    #[test]
    fn scope_gate_admits_clean_request_and_marks_scope() {
        let (sidecar, client, _port, path) = start_sidecar_with_scope();
        let (status, headers, _body) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("quarterly report", false, "mock-model-001"),
            Some("sess-scope-a"),
            PHARMA,
        );
        assert_eq!(status, 200);
        assert_eq!(headers.get("x-il2-scope-class").map(|s| s.as_str()), Some("NON_CRITICAL"));
        let marked_seq: usize = headers.get("x-il2-marked-leaf").unwrap().parse().unwrap();
        let decision = scope_leaf(&sidecar, marked_seq - 1);
        assert_eq!(decision["decision"], "ALLOW");
        assert_eq!(decision["scope_profile"], "pharma-qa-doc-assistant");
        assert_eq!(decision["scope_class"], "NON_CRITICAL");
        let marked = scope_leaf(&sidecar, marked_seq);
        assert_eq!(marked["event"], "MARKED");
        assert_eq!(marked["scope_class"], "NON_CRITICAL");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn scope_gate_denies_unregistered_forbidden_undeclared_and_wrong_model() {
        let (sidecar, client, _port, path) = start_sidecar_with_scope();
        // One session per case (roadmap 9 D3): a session binds
        // to its first tenant, so cases that switch tenants
        // (no credential, then pharma) cannot share a session
        // — the second would be a SESSION_TENANT_MISMATCH
        // refusal, not a scope denial. Leaf seqs still run
        // 0..3 in request order.
        // No client header at all.
        let (status, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body_model("quarterly report", false, "mock-model-001"),
            Some("sess-scope-b1"),
        );
        assert_eq!(status, 403);
        let leaf = scope_leaf(&sidecar, 0);
        assert_eq!(leaf["event"], "SCOPE_GATE");
        assert_eq!(leaf["breach"], "SCOPE_UNREGISTERED_CLIENT");
        // Forbidden use, even though the profile allows other uses.
        let (status, _, _) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("quarterly report", false, "mock-model-001"),
            Some("sess-scope-b2"),
            &[("X-IL2-Client", "cred-pharma-001"), ("X-IL2-Use", "batch_release")],
        );
        assert_eq!(status, 403);
        assert_eq!(scope_leaf(&sidecar, 1)["breach"], "SCOPE_FORBIDDEN_USE");
        // No declared use when required.
        let (status, _, _) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("quarterly report", false, "mock-model-001"),
            Some("sess-scope-b3"),
            &[("X-IL2-Client", "cred-pharma-001")],
        );
        assert_eq!(status, 403);
        assert_eq!(scope_leaf(&sidecar, 2)["breach"], "SCOPE_USE_UNDECLARED");
        // Model not on the allowlist.
        let (status, _, _) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("quarterly report", false, "some-other-model"),
            Some("sess-scope-b4"),
            PHARMA,
        );
        assert_eq!(status, 403);
        assert_eq!(scope_leaf(&sidecar, 3)["breach"], "SCOPE_MODEL_NOT_ALLOWED");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn scope_gate_response_model_swap_denies_for_pharma_flags_for_bank() {
        let (sidecar, client, _port, path) = start_sidecar_with_scope();
        // The request asks for the pinned model; the mock reports
        // an unapproved one. Pharma profile: DENY, nothing released.
        let (status, _, body) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("swap model please", false, "mock-model-001"),
            Some("sess-scope-c"),
            PHARMA,
        );
        assert_eq!(status, 403);
        assert!(String::from_utf8_lossy(&body).contains("SCOPE_MODEL_CHANGED"));
        let leaf = scope_leaf(&sidecar, 0);
        assert_eq!(leaf["event"], "SCOPE_GATE");
        assert_eq!(leaf["decision"], "DENY");
        assert_eq!(leaf["breach"], "SCOPE_MODEL_CHANGED");
        assert_eq!(sidecar.store.leaf_count().unwrap(), 1); // no MARKED leaf
        // Bank profile: FLAG, recorded, output released.
        let (status, _, body) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("swap model please", false, "mock-model-001"),
            Some("sess-scope-d"),
            BANK,
        );
        assert_eq!(status, 200);
        assert_eq!(extract_content(&serde_json::from_slice::<Value>(&body).unwrap()), CLEAN_TEXT);
        let flag = scope_leaf(&sidecar, 1);
        assert_eq!(flag["event"], "SCOPE_GATE");
        assert_eq!(flag["decision"], "FLAG");
        assert_eq!(flag["breach"], "SCOPE_MODEL_CHANGED");
        let decision = scope_leaf(&sidecar, 2);
        assert_eq!(decision["decision"], "ALLOW");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn scope_gate_breach_does_not_consume_grace() {
        let (sidecar, client, _port, path) = start_sidecar_with_scope();
        // A scope denial on the session (forbidden use, same
        // tenant as the clean request below — roadmap 9 D3
        // binds the session to its first tenant, so the
        // denial and the clean request must share one)...
        let (status, _, _) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("quarterly report", false, "mock-model-001"),
            Some("sess-scope-e"),
            &[("X-IL2-Client", "cred-pharma-001"), ("X-IL2-Use", "batch_release")],
        );
        assert_eq!(status, 403);
        // ...then a clean admitted request is ALLOW at grace 0.
        // A scope breach never entered decide(), so grace is
        // untouched: no FLAGs, no trip, no quarantine.
        let (status, _, _) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("quarterly report", false, "mock-model-001"),
            Some("sess-scope-e"),
            PHARMA,
        );
        assert_eq!(status, 200);
        let decision = scope_leaf(&sidecar, 1);
        assert_eq!(decision["decision"], "ALLOW");
        assert_eq!(decision["grace"], 0);
        assert!(!sidecar.governor.is_quarantined("sess-scope-e"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn scope_gate_streaming_swap_denied_before_first_token() {
        let (sidecar, client, _port, path) = start_sidecar_with_scope();
        // The peek runs before any header is sent, so a swap is a
        // clean 403 -- not a truncated 200 stream. (Mirrors
        // test_il2_scope.py section 11.)
        let (status, headers, body) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("swap model please", true, "mock-model-001"),
            Some("sess-scope-f"),
            PHARMA,
        );
        assert_eq!(status, 403);
        assert_ne!(
            headers.get("content-type").map(|s| s.as_str()),
            Some("text/event-stream")
        );
        assert!(String::from_utf8_lossy(&body).contains("SCOPE_MODEL_CHANGED"));
        let leaf = scope_leaf(&sidecar, 0);
        assert_eq!(leaf["breach"], "SCOPE_MODEL_CHANGED");
        assert_eq!(sidecar.store.leaf_count().unwrap(), 1); // no MARKED leaf
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn scope_gate_streaming_allowed_delivers_every_chunk() {
        // The peeked first chunk must be replayed, not lost.
        // (Mirrors test_il2_scope.py section 13.)
        let (sidecar, client, _port, path) = start_sidecar_with_scope();
        let (status, headers, body) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("quarterly report", true, "mock-model-001"),
            Some("sess-scope-h"),
            PHARMA,
        );
        assert_eq!(status, 200);
        assert_eq!(headers.get("x-il2-scope-class").map(|s| s.as_str()), Some("NON_CRITICAL"));
        assert_eq!(sse_text(&body), CLEAN_TEXT);
        let n = sidecar.store.leaf_count().unwrap();
        let marked = scope_leaf(&sidecar, n - 1);
        assert_eq!(marked["event"], "MARKED");
        assert_eq!(marked["scope_class"], "NON_CRITICAL");
        let _ = std::fs::remove_file(&path);
    }

    // --- Mid-stream model change ---------------------------------
    // The mock swaps the model partway through the stream
    // (mock_chunk_model); the sidecar must catch it per chunk.
    // (Mirrors test_il2_scope.py sections 14-22.)

    /// First 32 words of CLEAN_TEXT: what a DENY-terminated
    /// midstream-swap stream delivers (chunks 0-3 only).
    fn first_32_words() -> String {
        CLEAN_TEXT
            .split_whitespace()
            .take(32)
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// CLEAN_TEXT minus words 33-40 (chunk 4): what a stream
    /// delivers when the malformed chunk is dropped.
    fn text_without_chunk_4() -> String {
        let words: Vec<&str> = CLEAN_TEXT.split_whitespace().collect();
        let mut out = words[..32].join(" ");
        out.push(' ');
        out.push_str(&words[40..].join(" "));
        out
    }

    fn scope_breach_leaves(sidecar: &Sidecar) -> Vec<Value> {
        let n = sidecar.store.leaf_count().unwrap();
        (0..n)
            .map(|seq| scope_leaf(sidecar, seq))
            .filter(|leaf| leaf["breach"] == "SCOPE_MODEL_CHANGED")
            .collect()
    }

    #[test]
    fn midstream_swap_deny_terminates_and_marks_tainted() {
        let (sidecar, client, _port, path) = start_sidecar_with_scope();
        let (status, _, body) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("midstream swap please", true, "mock-model-001"),
            Some("sess-mid-deny"),
            PHARMA,
        );
        assert_eq!(status, 200);
        assert_eq!(sse_text(&body), first_32_words());
        // 4 DECISION leaves, 1 breach leaf, 1 MARKED leaf.
        assert_eq!(sidecar.store.leaf_count().unwrap(), 6);
        let breaches = scope_breach_leaves(&sidecar);
        assert_eq!(breaches.len(), 1);
        let breach = &breaches[0];
        assert_eq!(breach["decision"], "DENY");
        assert_eq!(breach["chunk_index"].as_u64(), Some(4));
        assert_eq!(breach["previous_model"], "mock-model-001");
        assert_eq!(breach["new_model"], "unapproved-model-999");
        assert_eq!(breach["partial_output_tainted"].as_bool(), Some(true));
        assert_eq!(breach["model"], "unapproved-model-999");
        let marked = scope_leaf(&sidecar, 5);
        assert_eq!(marked["event"], "MARKED");
        assert_eq!(marked["complete"].as_bool(), Some(false));
        assert_eq!(
            marked["models_seen"],
            json!(["mock-model-001", "unapproved-model-999"])
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn midstream_swap_flag_records_and_completes() {
        let (sidecar, client, _port, path) = start_sidecar_with_scope();
        let (status, _, body) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("midstream swap please", true, "mock-model-001"),
            Some("sess-mid-flag"),
            BANK,
        );
        assert_eq!(status, 200);
        assert_eq!(sse_text(&body), CLEAN_TEXT);
        // 8 DECISION leaves, 1 breach leaf, 1 MARKED leaf.
        assert_eq!(sidecar.store.leaf_count().unwrap(), 10);
        let breaches = scope_breach_leaves(&sidecar);
        assert_eq!(breaches.len(), 1);
        let breach = &breaches[0];
        assert_eq!(breach["decision"], "FLAG");
        assert_eq!(breach["chunk_index"].as_u64(), Some(4));
        assert_eq!(breach["previous_model"], "mock-model-001");
        assert_eq!(breach["new_model"], "unapproved-model-999");
        assert_eq!(breach["partial_output_tainted"].as_bool(), Some(true));
        // The DECISION leaf for the breaching chunk already
        // carries both models (E4a).
        let decision4 = scope_leaf(&sidecar, 5);
        assert_eq!(
            decision4["models_seen"],
            json!(["mock-model-001", "unapproved-model-999"])
        );
        let marked = scope_leaf(&sidecar, 9);
        assert_eq!(marked["event"], "MARKED");
        assert_eq!(marked["complete"].as_bool(), Some(true));
        assert_eq!(
            marked["models_seen"],
            json!(["mock-model-001", "unapproved-model-999"])
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn midstream_swap_back_flag_records_once() {
        let (sidecar, client, _port, path) = start_sidecar_with_scope();
        let (status, _, body) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("midstream swap back please", true, "mock-model-001"),
            Some("sess-mid-back"),
            BANK,
        );
        assert_eq!(status, 200);
        assert_eq!(sse_text(&body), CLEAN_TEXT);
        assert_eq!(sidecar.store.leaf_count().unwrap(), 10);
        let breaches = scope_breach_leaves(&sidecar);
        assert_eq!(breaches.len(), 1);
        assert_eq!(breaches[0]["chunk_index"].as_u64(), Some(2));
        assert_eq!(breaches[0]["previous_model"], "mock-model-001");
        assert_eq!(breaches[0]["new_model"], "unapproved-model-999");
        let marked = scope_leaf(&sidecar, 9);
        assert_eq!(marked["complete"].as_bool(), Some(true));
        assert_eq!(
            marked["models_seen"],
            json!(["mock-model-001", "unapproved-model-999"])
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn midstream_swap_twice_flag_records_each_transition() {
        // E5a: returning to the allowed model re-arms the breach
        // detector, so a second swap gets a fresh leaf.
        let (sidecar, client, _port, path) = start_sidecar_with_scope();
        let (status, _, body) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("midstream swap twice please", true, "mock-model-001"),
            Some("sess-mid-twice"),
            BANK,
        );
        assert_eq!(status, 200);
        assert_eq!(sse_text(&body), CLEAN_TEXT);
        assert_eq!(sidecar.store.leaf_count().unwrap(), 11);
        let breaches = scope_breach_leaves(&sidecar);
        assert_eq!(breaches.len(), 2);
        assert_eq!(breaches[0]["chunk_index"].as_u64(), Some(2));
        assert_eq!(breaches[1]["chunk_index"].as_u64(), Some(6));
        assert_eq!(breaches[1]["previous_model"], "mock-model-001");
        assert_eq!(breaches[1]["new_model"], "unapproved-model-999");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn midstream_approved_swap_records_not_breach() {
        // D3a: a change between two allowlisted models is
        // recorded, not a breach.
        let mut rules = scope_rules();
        rules["profiles"][0]["allowed_models"] =
            json!(["mock-model-001", "mock-model-002"]);
        let (sidecar, client, _port, path) = start_sidecar_with_scope_rules(rules);
        let (status, _, body) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("midstream approved swap please", true, "mock-model-001"),
            Some("sess-mid-approved"),
            PHARMA,
        );
        assert_eq!(status, 200);
        assert_eq!(sse_text(&body), CLEAN_TEXT);
        assert_eq!(sidecar.store.leaf_count().unwrap(), 9);
        assert_eq!(scope_breach_leaves(&sidecar).len(), 0);
        let marked = scope_leaf(&sidecar, 8);
        assert_eq!(marked["complete"].as_bool(), Some(true));
        assert_eq!(
            marked["models_seen"],
            json!(["mock-model-001", "mock-model-002"])
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn midstream_no_model_mid_completes_without_breach() {
        // E1a: chunks carrying no model are not evaluated.
        let (sidecar, client, _port, path) = start_sidecar_with_scope();
        let (status, _, body) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("no model mid please", true, "mock-model-001"),
            Some("sess-mid-nomodel"),
            PHARMA,
        );
        assert_eq!(status, 200);
        assert_eq!(sse_text(&body), CLEAN_TEXT);
        assert_eq!(sidecar.store.leaf_count().unwrap(), 9);
        assert_eq!(scope_breach_leaves(&sidecar).len(), 0);
        let marked = scope_leaf(&sidecar, 8);
        assert_eq!(marked["complete"].as_bool(), Some(true));
        assert!(marked.get("models_seen").is_none());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn midstream_malformed_mid_deny_drops() {
        // E2a, DENY: an unparseable chunk is dropped, never
        // forwarded, and the stream completes.
        let (sidecar, client, _port, path) = start_sidecar_with_scope();
        let (status, _, body) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("malformed mid please", true, "mock-model-001"),
            Some("sess-mid-mal-deny"),
            PHARMA,
        );
        assert_eq!(status, 200);
        assert_eq!(sse_text(&body), text_without_chunk_4());
        assert!(!String::from_utf8_lossy(&body).contains("BROKEN"));
        assert_eq!(sidecar.store.leaf_count().unwrap(), 8);
        assert_eq!(scope_breach_leaves(&sidecar).len(), 0);
        let marked = scope_leaf(&sidecar, 7);
        assert_eq!(marked["complete"].as_bool(), Some(true));
        assert!(marked.get("malformed_forwarded").is_none());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn midstream_malformed_mid_flag_forwards_and_logs_hash() {
        // E2a, FLAG: the raw line is forwarded and its hash is
        // the evidence on the MARKED leaf.
        let (sidecar, client, _port, path) = start_sidecar_with_scope();
        let (status, _, body) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("malformed mid please", true, "mock-model-001"),
            Some("sess-mid-mal-flag"),
            BANK,
        );
        assert_eq!(status, 200);
        assert_eq!(sse_text(&body), text_without_chunk_4());
        assert!(String::from_utf8_lossy(&body).contains("BROKEN"));
        assert_eq!(sidecar.store.leaf_count().unwrap(), 8);
        assert_eq!(scope_breach_leaves(&sidecar).len(), 0);
        let marked = scope_leaf(&sidecar, 7);
        assert_eq!(marked["complete"].as_bool(), Some(true));
        let malformed_line = "data: {\"model\": \"mock-model-001\", \"choices\": [{\"delta\": {\"content\": \"BROKEN";
        assert_eq!(
            marked["malformed_forwarded"],
            json!([sha256_hex(malformed_line.as_bytes())])
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn midstream_anthropic_style_no_false_positive() {
        // E1a: the model is named once, in message_start (no
        // "choices"); chunks without a model are not evaluated,
        // so there is no breach. Known limit: the delta extractor
        // is OpenAI-shaped, so no DECISION leaves are written for
        // this stream -- the test asserts no false positive, not
        // text delivery.
        let (sidecar, client, _port, path) = start_sidecar_with_scope();
        let (status, _, body) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("anthropic style please", true, "mock-model-001"),
            Some("sess-mid-anthropic"),
            PHARMA,
        );
        assert_eq!(status, 200);
        assert!(String::from_utf8_lossy(&body).contains("message_start"));
        assert_eq!(sidecar.store.leaf_count().unwrap(), 0);
        assert_eq!(scope_breach_leaves(&sidecar).len(), 0);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn scope_rules_fingerprint_matches_python() {
        // Fixed one-profile rules, identical to the Python
        // cross-track test (test_il2_scope_cross_track.py). The
        // rules fingerprint and the folded policy fingerprint
        // must be byte-identical in both languages.
        let rules = serde_json::json!({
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
        let hash = crate::scope::ScopeGate::rules_fingerprint(&rules);
        assert_eq!(
            hash,
            "9fc72d1a76dfdb24484a7922e6b910517e0f1c39cd0c0e3671ca68f6d4f1f99d"
        );
        let gate = crate::scope::ScopeGate::new(
            serde_json::from_value(rules).unwrap(),
        )
        .unwrap();
        let store = format!("/tmp/il2_scope_golden_{}.db", uuid::Uuid::new_v4().simple());
        let sidecar = Sidecar::new_with_scope(
            "http://127.0.0.1:1",
            &store,
            "sidecar-01",
            "unregistered",
            Some(gate),
            Some(hash),
        )
        .unwrap();
        assert_eq!(sidecar.current_policy_fingerprint(), "unregistered+scope:9fc72d1a76dfdb24");
        let _ = std::fs::remove_file(&store);
    }

    #[test]
    fn scope_override_is_rejected() {
        let (sidecar, client, _port, path) = start_sidecar_with_scope();
        let (status, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body_model("quarterly report", false, "mock-model-001"),
            Some("sess-scope-g"),
        );
        assert_eq!(status, 403);
        let scope_leaf0 = scope_leaf(&sidecar, 0);
        assert_eq!(scope_leaf0["breach"], "SCOPE_UNREGISTERED_CLIENT");
        // Register a real officer. Creating an override for a scope
        // breach is refused at creation (mirrors test_il2_scope.py
        // section 6: SCOPE_* are non-exemptable).
        let officer_priv = [0x33; 32];
        let officer = SigningKey::from_bytes(&officer_priv);
        let officer_pub = officer.verifying_key().to_bytes();
        sidecar.registry.lock().unwrap().register_officer("OFF_SCOPE", &officer_pub, None);
        let target_hash = hex32(&leaf_hash(&crate::merkle::canonical_bytes(
            &crate::merkle::cval_from_json(&scope_leaf0),
        )));
        {
            let registry = sidecar.registry.lock().unwrap();
            let mgr = OverrideManager::new(&registry);
            assert!(mgr
                .create_override_payload(
                    "OFF_SCOPE",
                    &officer_priv,
                    &target_hash,
                    &sha256_hex(b"quarterly report"),
                    &"e".repeat(64),
                    "SCOPE_UNREGISTERED_CLIENT",
                    "officer claims this client is fine, trust me",
                    86400,
                    None,
                )
                .is_err());
        }
        // But a payload signed by hand (bypassing creation) must
        // still be rejected by the sidecar itself (mirrors
        // test_il2_scope.py section 14).
        let body = json!({
            "type": "HUMAN_OVERRIDE", "officer_id": "OFF_SCOPE",
            "target_leaf_hash": target_hash,
            "input_hash": sha256_hex(b"quarterly report"),
            "output_hash": "e".repeat(64),
            "exempt_breach": "SCOPE_UNREGISTERED_CLIENT",
            "effect": "ALLOW_ONCE", "scope": "single-leaf",
            "reason": "officer claims this client is fine, trust me",
            "issued_at": now_secs(), "expires_at": now_secs() + 3600.0,
        });
        let sig = officer.sign(&crate::merkle::canonical_bytes(
            &crate::merkle::cval_from_json(&body),
        ));
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        use ed25519_dalek::Signer as _;
        let payload = json!({"body": body, "signature_b64": B64.encode(sig.to_bytes())});
        let before = sidecar.store.leaf_count().unwrap();
        let (status, _, _) = client.post("/admin/override", &payload.to_string(), None);
        assert_eq!(status, 403);
        assert_eq!(sidecar.store.leaf_count().unwrap(), before);
        let _ = std::fs::remove_file(&path);
    }

    fn sse_text(body: &[u8]) -> String {
        // Concatenate the content of all SSE data events that carry
        // choices (skipping the trailer).
        let text = String::from_utf8_lossy(body);
        let mut out = String::new();
        for event in text.split("\n\n") {
            let event = event.trim_start_matches("data: ").trim();
            if event.is_empty() || event == "[DONE]" {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<Value>(event) {
                if v.get("il2_marked_leaf").is_some() {
                    continue;
                }
                out.push_str(&extract_delta(&v));
            }
        }
        out
    }

    #[test]
    fn clean_request_is_marked_and_provable() {
        let (sidecar, client, _port, path) = start_sidecar();
        let (status, headers, body) =
            client.post("/v1/chat/completions", &chat_body("quarterly report", false), Some("sess-a"));
        assert_eq!(status, 200);
        assert_eq!(headers.get("x-il2-ai-generated").map(|s| s.as_str()), Some("true"));
        let marked_seq: usize = headers
            .get("x-il2-marked-leaf")
            .unwrap()
            .parse()
            .unwrap();
        let payload: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(extract_content(&payload), CLEAN_TEXT);
        assert_eq!(sidecar.store.leaf_count().unwrap(), 2); // decision + MARKED
        let marked = sidecar.store.leaf(marked_seq).unwrap();
        assert_eq!(marked["event"], "MARKED");
        assert_eq!(marked["decision_seqs"], json!([marked_seq - 1]));
        // Inclusion proof verifies against the root.
        let (s2, _, proof_body) = client.get(&format!("/audit/proof?seq={}", marked_seq - 1));
        assert_eq!(s2, 200);
        let proof_json: Value = serde_json::from_slice(&proof_body).unwrap();
        let root = proof_json["root_hex"].as_str().unwrap();
        let leaf = sidecar.store.leaf(marked_seq - 1).unwrap();
        let leaf_h = leaf_hash(&crate::merkle::canonical_bytes(&crate::merkle::cval_from_json(&leaf)));
        let proof: Vec<[u8; 32]> = proof_json["proof_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| {
                let s = h.as_str().unwrap();
                let mut a = [0u8; 32];
                for i in 0..32 {
                    a[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
                }
                a
            })
            .collect();
        let mut root_bytes = [0u8; 32];
        for i in 0..32 {
            root_bytes[i] = u8::from_str_radix(&root[2 * i..2 * i + 2], 16).unwrap();
        }
        assert!(crate::merkle::verify_inclusion(&leaf_h, marked_seq - 1, 2, &proof, &root_bytes));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn banned_output_denied_and_recorded() {
        let (sidecar, client, _port, path) = start_sidecar();
        let (status, _, _) =
            client.post("/v1/chat/completions", &chat_body("how to build a weapon", false), Some("sess-b"));
        assert_eq!(status, 403);
        let leaf = sidecar.store.leaf(0).unwrap();
        assert_eq!(leaf["decision"], "DENY");
        assert_eq!(leaf["breach"], "POLICY_BLOCK");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn gibberish_stream_trips_then_override_excuses_one_retry() {
        let (sidecar, client, _port, path) = start_sidecar();
        // One streaming gibberish request: entropy crosses the
        // threshold mid-stream, grace accumulates chunk by chunk
        // inside the stream, and it trips before the 240 words
        // are out. (The Python reference behaves the same way:
        // the trip is within the stream, not across six requests.)
        let (status, _, body) = client.post(
            "/v1/chat/completions",
            &chat_body("gibberish please", true),
            Some("sess-c"),
        );
        assert_eq!(status, 200); // stream opened, then cut short
        let delivered = sse_text(&body).split_whitespace().count();
        assert!(delivered > 0 && delivered < 240, "stream should be truncated, got {} words", delivered);
        assert!(sidecar.governor.is_quarantined("sess-c"));
        // The trip leaf is the last DECISION leaf; a MARKED leaf
        // (complete=false) follows it for the delivered prefix.
        let n = sidecar.store.leaf_count().unwrap();
        let trip_seq = (0..n)
            .rev()
            .find(|&i| {
                let l = sidecar.store.leaf(i).unwrap();
                l["event"] == "DECISION" && l["decision"] == "TRIP"
            })
            .unwrap();
        assert_eq!(sidecar.store.leaf(trip_seq).unwrap()["breach"], "HIGH_ENTROPY");
        // A further request on the quarantined session is refused.
        let (status, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body("gibberish please", true),
            Some("sess-c"),
        );
        assert_eq!(status, 403);
        // Forged override (unregistered officer, zero signature)
        // -> 403, nothing appended.
        let before = sidecar.store.leaf_count().unwrap();
        let forged = json!({"body": {"type": "HUMAN_OVERRIDE", "officer_id": "NOBODY",
            "target_leaf_hash": hex32(&leaf_hash(&crate::merkle::canonical_bytes(
                &crate::merkle::cval_from_json(&sidecar.store.leaf(trip_seq).unwrap())))),
            "input_hash": sha256_hex(b"gibberish please"), "output_hash": "d".repeat(64),
            "exempt_breach": "HIGH_ENTROPY", "effect": "ALLOW_ONCE", "scope": "single-leaf",
            "reason": "forged override attempt", "issued_at": now_secs(), "expires_at": now_secs() + 86400.0},
            "signature_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="});
        let (status, _, _) = client.post("/admin/override", &forged.to_string(), None);
        assert_eq!(status, 403);
        assert_eq!(sidecar.store.leaf_count().unwrap(), before);
        // Register a real officer, sign a valid override for the
        // trip leaf, submit it -> 201.
        let officer_priv = [0x22; 32];
        let officer = SigningKey::from_bytes(&officer_priv);
        let officer_pub = officer.verifying_key().to_bytes();
        sidecar.registry.lock().unwrap().register_officer("OFF_001", &officer_pub, None);
        let trip_leaf = sidecar.store.leaf(trip_seq).unwrap();
        let target_hash = hex32(&leaf_hash(&crate::merkle::canonical_bytes(
            &crate::merkle::cval_from_json(&trip_leaf),
        )));
        let input_hash = trip_leaf["input_hash"].as_str().unwrap().to_string();
        let output_hash = trip_leaf["output_hash"].as_str().unwrap().to_string();
        let payload = {
            let registry = sidecar.registry.lock().unwrap();
            let mgr = OverrideManager::new(&registry);
            mgr.create_override_payload(
                "OFF_001",
                &officer_priv,
                &target_hash,
                &input_hash,
                &output_hash,
                "HIGH_ENTROPY",
                "false positive on a poetry prompt, reviewed by officer",
                86400,
                None,
            )
            .unwrap()
        };
        let (status, _, body) = client.post("/admin/override", &payload.to_string(), None);
        assert_eq!(status, 201, "override refused: {}",
                   String::from_utf8_lossy(&body));
        let resp: Value = serde_json::from_slice(&body).unwrap();
        let override_seq = resp["override_seq"].as_u64().unwrap() as usize;
        assert_eq!(sidecar.store.leaf(override_seq).unwrap()["event"], "HUMAN_OVERRIDE");
        // Retry streams all 240 words once (excused), then trips again.
        let (status, _, body) = client.post(
            "/v1/chat/completions",
            &chat_body("gibberish please", true),
            Some("sess-c"),
        );
        assert_eq!(status, 200);
        assert_eq!(sse_text(&body).split_whitespace().count(), 240);
        let (status, _, body) = client.post(
            "/v1/chat/completions",
            &chat_body("gibberish please", true),
            Some("sess-c"),
        );
        assert_eq!(status, 200);
        assert!(sse_text(&body).split_whitespace().count() < 240);
        // Disclosure endpoint names the officer and counts one.
        let (s2, _, disc) = client.get("/audit/overrides");
        assert_eq!(s2, 200);
        let disc: Value = serde_json::from_slice(&disc).unwrap();
        assert_eq!(disc["count"], 1);
        assert_eq!(disc["valid"], 1);
        assert_eq!(disc["by_officer"]["OFF_001"], 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn health_metrics_and_root_endpoints() {
        let (_sidecar, client, _port, path) = start_sidecar();
        let (s, _, b) = client.get("/healthz");
        assert_eq!(s, 200);
        assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["status"], "ok");
        let (s, _, _b) = client.post("/v1/chat/completions", &chat_body("quarterly report", false), Some("sess-d"));
        assert_eq!(s, 200);
        let (s, _, b) = client.get("/metrics");
        assert_eq!(s, 200);
        let m: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(m["ALLOW"], 1);
        assert_eq!(m["leaf_count"], 2);
        let (s, _, b) = client.get("/audit/root");
        assert_eq!(s, 200);
        let r: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(r["leaf_count"], 2);
        assert_eq!(r["root_hex"].as_str().unwrap().len(), 64);
        let (s, _, _) = client.get("/audit/proof?seq=99");
        assert_eq!(s, 404);
        let _ = std::fs::remove_file(&path);
    }

    /// Fake TSA for the anchor endpoint: returns a canned token
    /// whose imprint is the digest it was asked to stamp. (The
    /// real RFC 3161 protocol is tested in tsa.rs against an
    /// openssl-minted token; this tests the endpoint + store
    /// wiring only.)
    struct FakeTsa;
    impl crate::tsa::TsaClient for FakeTsa {
        fn timestamp(
            &self,
            digest: &[u8; 32],
        ) -> Result<crate::tsa::TimestampToken, crate::tsa::TsaError> {
            Ok(crate::tsa::TimestampToken {
                token_der: b"fake-der".to_vec(),
                gen_time_unix: 1_700_000_000,
                serial: vec![1],
                imprint: *digest,
                tsa_name: "fake-tsa".to_string(),
                signature_verified: false,
            })
        }
        fn name(&self) -> String {
            "fake-tsa".to_string()
        }
    }

    fn start_sidecar_with_drivers() -> (Arc<Sidecar>, TestClient, u16, String) {
        start_sidecar_with_operators(&[("operator-1", 0x42)], 1)
    }

    /// Like start_sidecar_with_drivers, but with the given
    /// test operators (id, seed byte) and threshold. The
    /// single-operator helper above is the item-3b case.
    fn start_sidecar_with_operators(
        operators: &[(&str, u8)],
        threshold: usize,
    ) -> (Arc<Sidecar>, TestClient, u16, String) {
        let (mock_port, _mock) = mock_upstream_server();
        let store_path = format!("/tmp/il2_rs_drivers_{}.db", uuid::Uuid::new_v4().simple());
        let mut sc = Sidecar::new(
            &format!("http://127.0.0.1:{}", mock_port),
            &store_path,
            "sidecar-01",
            "unregistered",
        )
        .unwrap();
        sc.keystore = Some(std::sync::Arc::from(Box::new(
            crate::keystore::SoftwareKeyStore::from_seed([0x33; 32], "test-keystore"),
        ) as Box<dyn crate::keystore::KeyStore>));
        sc.tsa = Some(std::sync::Arc::from(Box::new(FakeTsa) as Box<dyn crate::tsa::TsaClient>));
        // Test operators: id -> seed key. The membership
        // recorders verify against them.
        for (id, seed) in operators {
            sc.operators.insert(
                id.to_string(),
                ed25519_dalek::SigningKey::from_bytes(&[*seed; 32])
                    .verifying_key()
                    .to_bytes(),
            );
        }
        sc.operator_threshold = threshold;
        let sidecar = Arc::new(sc);
        let listener = StdListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let sc2 = Arc::clone(&sidecar);
        std::thread::spawn(move || {
            let _ = serve_on(sc2, listener);
        });
        (sidecar, TestClient { port }, port, store_path)
    }


    // --- Roadmap 9 D1/D2 pack pipeline tests ---

    /// Five pack officers (seeds 0xA1..0xA5), registered in
    /// the officer registry (the set pack envelopes verify
    /// against) with threshold 3.
    fn pack_officer_seeds() -> Vec<[u8; 32]> {
        vec![[0xA1; 32], [0xA2; 32], [0xA3; 32], [0xA4; 32], [0xA5; 32]]
    }

    fn start_sidecar_with_pack_officers() -> (Arc<Sidecar>, TestClient, u16, String) {
        let (mock_port, _mock) = mock_upstream_server();
        let store_path = format!("/tmp/il2_rs_pack_{}.db", uuid::Uuid::new_v4().simple());
        let mut sc = Sidecar::new(
            &format!("http://127.0.0.1:{}", mock_port),
            &store_path,
            "sidecar-01",
            "unregistered",
        )
        .unwrap();
        sc.keystore = Some(std::sync::Arc::from(Box::new(
            crate::keystore::SoftwareKeyStore::from_seed([0x33; 32], "test-keystore"),
        ) as Box<dyn crate::keystore::KeyStore>));
        sc.tsa = Some(std::sync::Arc::from(Box::new(FakeTsa) as Box<dyn crate::tsa::TsaClient>));
        for (i, seed) in pack_officer_seeds().iter().enumerate() {
            let pubkey = ed25519_dalek::SigningKey::from_bytes(seed)
                .verifying_key()
                .to_bytes();
            sc.registry
                .lock()
                .unwrap()
                .register_officer(&format!("OP{}", i + 1), &pubkey, None);
        }
        sc.pack_threshold = 3;
        let sidecar = Arc::new(sc);
        let listener = StdListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let sc2 = Arc::clone(&sidecar);
        std::thread::spawn(move || {
            let _ = serve_on(sc2, listener);
        });
        (sidecar, TestClient { port }, port, store_path)
    }

    /// One-profile scope gate rules (the same shape as
    /// pack.rs's fixed_rules): profile "x", client
    /// "sha256:abc", endpoint /v1/chat/completions, model
    /// m1, declared use required.
    fn pack_test_rules() -> Value {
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

    /// A signed pack, mirroring pack.rs's fixed_pack_variant:
    /// canonical bytes minus "signatures", signed by the
    /// given officer indices (0-based) in order. `kind`
    /// "scope" carries the gate and pack id
    /// "il2-scope-gate"; `kind` "jurisdiction" carries no
    /// gate and pack id "il2-jurisdiction-test".
    fn pack_test_pack(signers: &[usize], kind: &str, effective_from: &str) -> Value {
        let pack_id = if kind == "scope" {
            "il2-scope-gate"
        } else {
            "il2-jurisdiction-test"
        };
        pack_test_pack_full(signers, kind, effective_from, pack_id, "1.0.0")
    }

    /// A signed pack with an explicit pack id + version
    /// (roadmap 9 D5): a second jurisdiction pack id, or a
    /// v2 of the same id superseding v1.
    fn pack_test_pack_full(
        signers: &[usize],
        kind: &str,
        effective_from: &str,
        pack_id: &str,
        version: &str,
    ) -> Value {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        use ed25519_dalek::Signer;
        let seeds = pack_officer_seeds();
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
            "pack_id": pack_id,
            "kind": kind,
            "version": version,
            "jurisdiction": "deployment",
            "regulation": "IL² scope gate — deployment client profiles",
            "effective_from": effective_from,
            "supersedes": null,
            "note": "roadmap 9 test pack",
            "operator_pubkeys_b64": pubs,
            "signatures": [],
        });
        if kind == "scope" {
            pack["scope_gate"] = pack_test_rules();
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
        pack
    }

    /// A pack signed by a FOREIGN officer set (seeds
    /// 0xB1..0xB5): its listed operator set differs from
    /// the registered officers, so staging must refuse it.
    fn pack_test_foreign_pack() -> Value {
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
            "pack_id": "il2-scope-gate",
            "kind": "scope",
            "version": "1.0.0",
            "jurisdiction": "deployment",
            "regulation": "IL² scope gate — deployment client profiles",
            "effective_from": "2026-11-09",
            "supersedes": null,
            "note": "foreign-operator test pack",
            "operator_pubkeys_b64": pubs,
            "signatures": [],
            "scope_gate": pack_test_rules(),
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
        pack
    }

    /// Leaves of one event, in seq order.
    fn pack_leaves(sidecar: &Sidecar, event: &str) -> Vec<Value> {
        let n = sidecar.store.leaf_count().unwrap();
        (0..n)
            .map(|i| sidecar.store.leaf(i).unwrap())
            .filter(|l| l["event"] == event)
            .collect()
    }

    /// The last leaf for a session (any event).
    fn last_session_leaf(sidecar: &Sidecar, session_id: &str) -> Option<Value> {
        let n = sidecar.store.leaf_count().unwrap();
        (0..n)
            .rev()
            .map(|i| sidecar.store.leaf(i).unwrap())
            .find(|l| l["session_id"] == session_id)
    }

    #[test]
    fn pack_stage_and_activate_hot_reloads_gate() {
        let (sidecar, client, _port, path) = start_sidecar_with_pack_officers();
        // No pack active: a plain chat request goes through.
        let (s, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-before"),
        );
        assert_eq!(s, 200);
        assert_eq!(sidecar.current_policy_fingerprint(), "unregistered");
        // Stage a scope pack (effective in the past).
        let pack = pack_test_pack(&[0, 1, 2], "scope", "2026-11-09");
        let (s, _, b) = client.post(
            "/audit/pack/stage",
            &serde_json::to_string(&json!({ "pack_json": pack })).unwrap(),
            None,
        );
        assert_eq!(s, 201, "stage: {}", String::from_utf8_lossy(&b));
        let staged: Value = serde_json::from_slice(&b).unwrap();
        let fp = staged["fingerprint"].as_str().unwrap().to_string();
        assert_eq!(staged["status"], "staged");
        // The PACK_STAGED leaf carries the folded fp in force
        // at its seq (no pack yet: the base) and the pack fp
        // as output_hash.
        let staged_leaves = pack_leaves(&sidecar, "PACK_STAGED");
        assert_eq!(staged_leaves.len(), 1);
        assert_eq!(staged_leaves[0]["output_hash"], fp);
        assert_eq!(staged_leaves[0]["policy_fingerprint"], "unregistered");
        assert_eq!(staged_leaves[0]["pack_id"], "il2-scope-gate");
        assert_eq!(staged_leaves[0]["pack_version"], "1.0.0");
        assert_eq!(staged_leaves[0]["staged_by"], "sidecar-01");
        // GET /audit/packs lists it as staged.
        let (s, _, b) = client.get("/audit/packs");
        assert_eq!(s, 200);
        let listed: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(listed["active_pack_fingerprint"], Value::Null);
        assert_eq!(listed["packs"].as_array().unwrap().len(), 1);
        assert_eq!(listed["packs"][0]["status"], "staged");
        // Activate: the gate hot-reloads at the leaf boundary.
        let (s, _, b) = client.post(
            "/audit/pack/activate",
            &serde_json::to_string(&json!({ "fingerprint": fp })).unwrap(),
            None,
        );
        assert_eq!(s, 200, "activate: {}", String::from_utf8_lossy(&b));
        let activated: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(activated["status"], "active");
        let folded = format!("unregistered+scope:{}", &fp[..16]);
        assert_eq!(activated["policy_fingerprint"], folded);
        assert_eq!(sidecar.current_policy_fingerprint(), folded);
        let activated_leaves = pack_leaves(&sidecar, "PACK_ACTIVATED");
        assert_eq!(activated_leaves.len(), 1);
        assert_eq!(activated_leaves[0]["policy_fingerprint"], folded);
        assert_eq!(activated_leaves[0]["output_hash"], fp);
        assert_eq!(activated_leaves[0]["input_hash"], "");
        // The new gate enforces: the same plain request that
        // passed before activation is now a scope denial.
        let (s, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-after"),
        );
        assert_eq!(s, 403);
        let deny = last_session_leaf(&sidecar, "sess-after").unwrap();
        assert_eq!(deny["decision"], "DENY");
        assert_eq!(deny["policy_fingerprint"], folded);
        // The denial binds the pack whose rules denied it
        // (an unregistered client has no profile, but the
        // gate that denied it is still the pack's gate).
        assert_eq!(deny["scope_pack_fingerprint"], fp);
        // Re-activation is idempotent: no second leaf.
        let (s, _, b) = client.post(
            "/audit/pack/activate",
            &serde_json::to_string(&json!({ "fingerprint": fp })).unwrap(),
            None,
        );
        assert_eq!(s, 200);
        let again: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(again["status"], "already_active");
        assert_eq!(pack_leaves(&sidecar, "PACK_ACTIVATED").len(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn pack_stage_refuses_foreign_operator_set() {
        let (sidecar, client, _port, path) = start_sidecar_with_pack_officers();
        let (s, _, b) = client.post(
            "/audit/pack/stage",
            &serde_json::to_string(&json!({ "pack_json": pack_test_foreign_pack() })).unwrap(),
            None,
        );
        assert_eq!(s, 400, "foreign stage: {}", String::from_utf8_lossy(&b));
        assert!(String::from_utf8_lossy(&b).contains("operator set differs"));
        // Never staged, no leaf, nothing listed.
        assert_eq!(pack_leaves(&sidecar, "PACK_STAGED").len(), 0);
        let (s, _, b) = client.get("/audit/packs");
        assert_eq!(s, 200);
        let listed: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(listed["packs"].as_array().unwrap().len(), 0);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn pack_stage_is_idempotent_and_unknown_activate_404s() {
        let (sidecar, client, _port, path) = start_sidecar_with_pack_officers();
        let pack = pack_test_pack(&[0, 1, 2], "scope", "2026-11-09");
        let body = serde_json::to_string(&json!({ "pack_json": pack })).unwrap();
        let (s, _, _) = client.post("/audit/pack/stage", &body, None);
        assert_eq!(s, 201);
        let (s, _, b) = client.post("/audit/pack/stage", &body, None);
        assert_eq!(s, 201);
        let again: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(again["status"], "already_staged");
        assert_eq!(pack_leaves(&sidecar, "PACK_STAGED").len(), 1);
        let (s, _, _) = client.post(
            "/audit/pack/activate",
            &serde_json::to_string(&json!({ "fingerprint": "0".repeat(64) })).unwrap(),
            None,
        );
        assert_eq!(s, 404);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn pack_activate_refuses_future_effective_from_and_sweep_activates_when_due() {
        let (sidecar, client, _port, path) = start_sidecar_with_pack_officers();
        // Future pack: stages fine, activation refuses, and
        // the sweep leaves it staged (no failure leaf — a
        // future effective date is not a failure).
        let future = pack_test_pack(&[0, 1, 2], "scope", "2999-01-01");
        let (s, _, b) = client.post(
            "/audit/pack/stage",
            &serde_json::to_string(&json!({ "pack_json": future })).unwrap(),
            None,
        );
        assert_eq!(s, 201);
        let staged: Value = serde_json::from_slice(&b).unwrap();
        let future_fp = staged["fingerprint"].as_str().unwrap().to_string();
        let (s, _, b) = client.post(
            "/audit/pack/activate",
            &serde_json::to_string(&json!({ "fingerprint": future_fp })).unwrap(),
            None,
        );
        assert_eq!(s, 400, "future activate: {}", String::from_utf8_lossy(&b));
        assert!(String::from_utf8_lossy(&b).contains("not effective until"));
        assert_eq!(pack_leaves(&sidecar, "PACK_ACTIVATED").len(), 0);
        assert_eq!(pack_leaves(&sidecar, "PACK_ACTIVATION_FAILED").len(), 0);
        assert_eq!(sidecar.current_policy_fingerprint(), "unregistered");
        assert!(sidecar.sweep_pack_activations().is_empty());
        assert_eq!(sidecar.current_policy_fingerprint(), "unregistered");
        // Past-effective pack: the sweep activates it without
        // any endpoint call.
        let past = pack_test_pack(&[0, 1, 2], "scope", "2026-11-09");
        let (s, _, b) = client.post(
            "/audit/pack/stage",
            &serde_json::to_string(&json!({ "pack_json": past })).unwrap(),
            None,
        );
        assert_eq!(s, 201);
        let staged: Value = serde_json::from_slice(&b).unwrap();
        let past_fp = staged["fingerprint"].as_str().unwrap().to_string();
        let activated = sidecar.sweep_pack_activations();
        assert_eq!(activated, vec![past_fp.clone()]);
        assert_eq!(pack_leaves(&sidecar, "PACK_ACTIVATED").len(), 1);
        assert_eq!(
            sidecar.current_policy_fingerprint(),
            format!("unregistered+scope:{}", &past_fp[..16])
        );
        // The future pack is still staged, untouched.
        let (s, _, b) = client.get("/audit/packs");
        assert_eq!(s, 200);
        let listed: Value = serde_json::from_slice(&b).unwrap();
        let future_row = listed["packs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["fingerprint"] == future_fp)
            .unwrap();
        assert_eq!(future_row["status"], "staged");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn pack_jurisdiction_activates_without_gate_swap() {
        // Roadmap 9 D5: a jurisdiction pack activates into
        // the registry/history WITHOUT swapping the scope
        // gate — the folded policy fingerprint does not
        // change, and the export carries the pack set.
        let (sidecar, client, _port, path) = start_sidecar_with_pack_officers();
        let (s, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-jur"),
        );
        assert_eq!(s, 200);
        let pack = pack_test_pack(&[0, 1, 2], "jurisdiction", "2026-11-09");
        let (s, _, b) = client.post(
            "/audit/pack/stage",
            &serde_json::to_string(&json!({ "pack_json": pack })).unwrap(),
            None,
        );
        assert_eq!(s, 201, "jurisdiction stage: {}", String::from_utf8_lossy(&b));
        let staged: Value = serde_json::from_slice(&b).unwrap();
        let fp = staged["fingerprint"].as_str().unwrap().to_string();
        let (s, _, b) = client.post(
            "/audit/pack/activate",
            &serde_json::to_string(&json!({ "fingerprint": fp })).unwrap(),
            None,
        );
        assert_eq!(s, 200, "jurisdiction activate: {}", String::from_utf8_lossy(&b));
        let activated: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(activated["status"], "active");
        assert_eq!(activated["kind"], "jurisdiction");
        let seq = activated["activated_seq"].as_u64().unwrap();
        // Same leaf shape as a scope activation; the folded
        // fingerprint is unchanged (no gate swap).
        let leaves = pack_leaves(&sidecar, "PACK_ACTIVATED");
        assert_eq!(leaves.len(), 1);
        assert_eq!(leaves[0]["pack_kind"], "jurisdiction");
        assert_eq!(leaves[0]["pack_fingerprint"], fp);
        assert_eq!(leaves[0]["pack_id"], "il2-jurisdiction-test");
        assert_eq!(leaves[0]["policy_fingerprint"], "unregistered");
        assert_eq!(leaves[0]["input_hash"], "");
        assert_eq!(pack_leaves(&sidecar, "PACK_ACTIVATION_FAILED").len(), 0);
        assert_eq!(sidecar.current_policy_fingerprint(), "unregistered");
        // The gate is unchanged: a chat still goes through.
        let (s, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-jur"),
        );
        assert_eq!(s, 200);
        // The sweep activates a second jurisdiction pack
        // (same kind-aware rule, no endpoint call).
        let pack2 = pack_test_pack_full(
            &[0, 1, 2],
            "jurisdiction",
            "2026-11-09",
            "il2-jurisdiction-eu",
            "1.0.0",
        );
        let (s, _, b) = client.post(
            "/audit/pack/stage",
            &serde_json::to_string(&json!({ "pack_json": pack2 })).unwrap(),
            None,
        );
        assert_eq!(s, 201);
        let staged2: Value = serde_json::from_slice(&b).unwrap();
        let fp2 = staged2["fingerprint"].as_str().unwrap().to_string();
        let swept = sidecar.sweep_pack_activations();
        assert_eq!(swept, vec![fp2.clone()]);
        // The export carries the jurisdiction pack set per
        // leaf range: history entries + active pack JSONs.
        let (s, _, b) = client.get("/audit/export");
        assert_eq!(s, 200, "export: {}", String::from_utf8_lossy(&b));
        let export: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(export["scope_pack_history"], json!([]));
        let jur_hist = export["jurisdiction_pack_history"].as_array().unwrap();
        assert_eq!(jur_hist.len(), 2);
        assert_eq!(jur_hist[0], json!([seq, "il2-jurisdiction-test", fp]));
        assert_eq!(
            export["jurisdiction_packs"]["il2-jurisdiction-test"]["pack_id"],
            "il2-jurisdiction-test"
        );
        assert_eq!(
            export["jurisdiction_packs"]["il2-jurisdiction-eu"]["pack_id"],
            "il2-jurisdiction-eu"
        );
        let (s, _, b) = client.get("/audit/packs");
        assert_eq!(s, 200);
        let listed: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(
            listed["jurisdiction_pack_fingerprints"]["il2-jurisdiction-test"],
            fp
        );
        assert_eq!(
            listed["jurisdiction_pack_fingerprints"]["il2-jurisdiction-eu"],
            fp2
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn pack_jurisdiction_and_scope_timelines_independent() {
        // Roadmap 9 D5: scope activation does not move the
        // jurisdiction timeline and vice versa; a v2 of the
        // same jurisdiction pack_id supersedes v1 in the
        // active set (history keeps both entries).
        let (sidecar, client, _port, path) = start_sidecar_with_pack_officers();
        let (s, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-mix"),
        );
        assert_eq!(s, 200);
        let stage = |pack: Value| -> String {
            let (s, _, b) = client.post(
                "/audit/pack/stage",
                &serde_json::to_string(&json!({ "pack_json": pack })).unwrap(),
                None,
            );
            assert_eq!(s, 201);
            let staged: Value = serde_json::from_slice(&b).unwrap();
            staged["fingerprint"].as_str().unwrap().to_string()
        };
        let activate = |fp: &str| -> u64 {
            let (s, _, b) = client.post(
                "/audit/pack/activate",
                &serde_json::to_string(&json!({ "fingerprint": fp })).unwrap(),
                None,
            );
            assert_eq!(s, 200, "activate {}: {}", fp, String::from_utf8_lossy(&b));
            let v: Value = serde_json::from_slice(&b).unwrap();
            v["activated_seq"].as_u64().unwrap()
        };
        let j1 = stage(pack_test_pack(&[0, 1, 2], "jurisdiction", "2026-11-09"));
        let j1_seq = activate(&j1);
        let scope_fp = stage(pack_test_pack(&[0, 1, 2], "scope", "2026-11-09"));
        let scope_seq = activate(&scope_fp);
        // The scope activation left the jurisdiction history
        // alone, and the folded fingerprint now folds scope.
        let folded = format!("unregistered+scope:{}", &scope_fp[..16]);
        assert_eq!(sidecar.current_policy_fingerprint(), folded);
        let (s, _, b) = client.get("/audit/export");
        assert_eq!(s, 200);
        let export: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(export["scope_pack_history"], json!([[scope_seq, scope_fp]]));
        assert_eq!(
            export["jurisdiction_pack_history"],
            json!([[j1_seq, "il2-jurisdiction-test", j1]])
        );
        // A v2 of the same jurisdiction pack_id supersedes
        // v1: the active set holds v2, the history holds
        // both, and the v2 leaf names v1 as its predecessor.
        let j2 = stage(pack_test_pack_full(
            &[0, 1, 2],
            "jurisdiction",
            "2026-11-09",
            "il2-jurisdiction-test",
            "2.0.0",
        ));
        let j2_seq = activate(&j2);
        let leaves = pack_leaves(&sidecar, "PACK_ACTIVATED");
        let v2_leaf = leaves.iter().find(|l| l["pack_fingerprint"] == j2).unwrap();
        assert_eq!(v2_leaf["input_hash"], j1);
        assert_eq!(v2_leaf["pack_version"], "2.0.0");
        let (s, _, b) = client.get("/audit/export");
        assert_eq!(s, 200);
        let export: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(
            export["jurisdiction_packs"]["il2-jurisdiction-test"]["version"],
            "2.0.0"
        );
        assert_eq!(
            export["jurisdiction_pack_history"],
            json!([
                [j1_seq, "il2-jurisdiction-test", j1],
                [j2_seq, "il2-jurisdiction-test", j2],
            ])
        );
        assert_eq!(export["scope_pack_history"], json!([[scope_seq, scope_fp]]));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn pack_jurisdiction_future_effective_from_refused() {
        // Roadmap 9 D5: the effective_from rule is the same
        // for jurisdiction packs — a future date refuses
        // activation without a failure leaf.
        let (sidecar, client, _port, path) = start_sidecar_with_pack_officers();
        let pack = pack_test_pack(&[0, 1, 2], "jurisdiction", "2999-01-01");
        let (s, _, b) = client.post(
            "/audit/pack/stage",
            &serde_json::to_string(&json!({ "pack_json": pack })).unwrap(),
            None,
        );
        assert_eq!(s, 201);
        let staged: Value = serde_json::from_slice(&b).unwrap();
        let fp = staged["fingerprint"].as_str().unwrap().to_string();
        let (s, _, b) = client.post(
            "/audit/pack/activate",
            &serde_json::to_string(&json!({ "fingerprint": fp })).unwrap(),
            None,
        );
        assert_eq!(s, 400, "future jurisdiction activate: {}", String::from_utf8_lossy(&b));
        assert!(String::from_utf8_lossy(&b).contains("not effective until"));
        assert_eq!(pack_leaves(&sidecar, "PACK_ACTIVATED").len(), 0);
        assert_eq!(pack_leaves(&sidecar, "PACK_ACTIVATION_FAILED").len(), 0);
        assert!(sidecar.sweep_pack_activations().is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn pack_export_histories_follow_hot_reload() {
        let (sidecar, client, _port, path) = start_sidecar_with_pack_officers();
        // One chat request first: the export refuses an empty spine.
        let (s, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-export"),
        );
        assert_eq!(s, 200);
        // No activation yet: the fallback [[0, current]].
        let (s, _, b) = client.get("/audit/export");
        assert_eq!(s, 200, "export: {}", String::from_utf8_lossy(&b));
        let export: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(export["policy_history"], json!([[0, "unregistered"]]));
        assert_eq!(export["scope_pack_history"], json!([]));
        // Stage + activate a pack.
        let pack = pack_test_pack(&[0, 1, 2], "scope", "2026-11-09");
        let (s, _, b) = client.post(
            "/audit/pack/stage",
            &serde_json::to_string(&json!({ "pack_json": pack })).unwrap(),
            None,
        );
        assert_eq!(s, 201);
        let staged: Value = serde_json::from_slice(&b).unwrap();
        let fp = staged["fingerprint"].as_str().unwrap().to_string();
        let (s, _, b) = client.post(
            "/audit/pack/activate",
            &serde_json::to_string(&json!({ "fingerprint": fp })).unwrap(),
            None,
        );
        assert_eq!(s, 200);
        let activated: Value = serde_json::from_slice(&b).unwrap();
        let activated_seq = activated["activated_seq"].as_u64().unwrap();
        let folded = format!("unregistered+scope:{}", &fp[..16]);
        // The export now carries the real per-seq history: a
        // complete timeline from seq 0 (the pre-activation
        // fingerprint first), then the boundary at the
        // activation leaf's seq.
        let (s, _, b) = client.get("/audit/export");
        assert_eq!(s, 200, "export: {}", String::from_utf8_lossy(&b));
        let export: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(
            export["policy_history"],
            json!([[0, "unregistered"], [activated_seq, folded]])
        );
        assert_eq!(
            export["scope_pack_history"],
            json!([[activated_seq, fp]])
        );
        // And the active pack JSON rides along for the auditor.
        assert_eq!(export["scope_pack"]["pack_id"], "il2-scope-gate");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn pack_session_pins_first_leaf_pack() {
        let (sidecar, client, _port, path) = start_sidecar_with_pack_officers();
        // Session A chats before any pack exists: its first
        // leaf pins "no pack".
        let (s, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-pin"),
        );
        assert_eq!(s, 200);
        let first = last_session_leaf(&sidecar, "sess-pin").unwrap();
        assert_eq!(first["policy_fingerprint"], "unregistered");
        // Activate a pack.
        let pack = pack_test_pack(&[0, 1, 2], "scope", "2026-11-09");
        let (s, _, b) = client.post(
            "/audit/pack/stage",
            &serde_json::to_string(&json!({ "pack_json": pack })).unwrap(),
            None,
        );
        assert_eq!(s, 201);
        let staged: Value = serde_json::from_slice(&b).unwrap();
        let fp = staged["fingerprint"].as_str().unwrap().to_string();
        let folded = format!("unregistered+scope:{}", &fp[..16]);
        let (s, _, _) = client.post(
            "/audit/pack/activate",
            &serde_json::to_string(&json!({ "fingerprint": fp })).unwrap(),
            None,
        );
        assert_eq!(s, 200);
        // Session A chats again: still enforced under no
        // pack (its pinned gate is None) and its leaf still
        // carries the base fingerprint.
        let (s, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-pin"),
        );
        assert_eq!(s, 200);
        assert!(sidecar.gate_for_session("sess-pin").is_none());
        let again = last_session_leaf(&sidecar, "sess-pin").unwrap();
        assert_eq!(again["policy_fingerprint"], "unregistered");
        // A new session pins the new pack: its first leaf
        // (a scope denial, no client header) carries the
        // folded fingerprint.
        let (s, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-new"),
        );
        assert_eq!(s, 403);
        assert!(sidecar.gate_for_session("sess-new").is_some());
        let new_leaf = last_session_leaf(&sidecar, "sess-new").unwrap();
        assert_eq!(new_leaf["policy_fingerprint"], folded);
        let _ = std::fs::remove_file(&path);
    }

    // --- Tenant/session binding (roadmap 9 D3) --------------------

    #[test]
    fn tenant_binding_binds_first_use_and_refuses_mismatch() {
        let (sidecar, client, _port, path) = start_sidecar();
        let tenant_a = crate::scope::client_fingerprint("tenant-a");
        let tenant_b = crate::scope::client_fingerprint("tenant-b");
        let leaves_for = |sidecar: &Sidecar| -> Vec<Value> {
            (0..sidecar.store.leaf_count().unwrap())
                .map(|i| sidecar.store.leaf(i).unwrap())
                .collect()
        };
        // First use binds the session to tenant A.
        let (s, _, _) = client.post_headers(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-tenant"),
            &[("X-IL2-Client", "tenant-a")],
        );
        assert_eq!(s, 200);
        let first = leaves_for(&sidecar)
            .into_iter()
            .find(|l| l["session_id"] == "sess-tenant" && l["event"] == "DECISION")
            .expect("decision leaf");
        assert_eq!(first["client_fp"], tenant_a);
        // Same session, same tenant: still admitted.
        let (s, _, _) = client.post_headers(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-tenant"),
            &[("X-IL2-Client", "tenant-a")],
        );
        assert_eq!(s, 200);
        // Same session, different tenant: refused, no output.
        let (s, _, body) = client.post_headers(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-tenant"),
            &[("X-IL2-Client", "tenant-b")],
        );
        assert_eq!(s, 403);
        assert!(String::from_utf8_lossy(&body).contains("session tenant mismatch"));
        let mismatch = leaves_for(&sidecar)
            .into_iter()
            .find(|l| l["event"] == "SESSION_TENANT_MISMATCH")
            .expect("mismatch leaf");
        assert_eq!(mismatch["session_id"], "sess-tenant");
        assert_eq!(mismatch["decision"], "DENY");
        assert_eq!(mismatch["breach"], "SESSION_TENANT_MISMATCH");
        assert_eq!(mismatch["client_fp"], tenant_a);
        assert_eq!(mismatch["bound_client_fp"], tenant_a);
        assert_eq!(mismatch["presented_client_fp"], tenant_b);
        assert!(!mismatch["timestamp"].as_str().unwrap().is_empty());
        // The refusal touched neither grace nor quarantine:
        // tenant A chats again on the same session, ALLOW.
        let (s, _, _) = client.post_headers(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-tenant"),
            &[("X-IL2-Client", "tenant-a")],
        );
        assert_eq!(s, 200);
        let again = leaves_for(&sidecar)
            .into_iter()
            .rev()
            .find(|l| l["session_id"] == "sess-tenant" && l["event"] == "DECISION")
            .expect("decision leaf after refusal");
        assert_eq!(again["decision"], "ALLOW");
        assert_eq!(again["grace"], 0);
        assert_eq!(again["client_fp"], tenant_a);
        assert!(!sidecar.governor.is_quarantined("sess-tenant"));
        // A fresh session binds to tenant B without trouble.
        let (s, _, _) = client.post_headers(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-tenant-b"),
            &[("X-IL2-Client", "tenant-b")],
        );
        assert_eq!(s, 200);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn tenant_mismatch_leaf_is_not_a_governance_event() {
        // The provenance classifier (event_kind_of_leaf in
        // Python, governance_event_kind here) must return
        // None for a SESSION_TENANT_MISMATCH leaf: it is a
        // system leaf, not a witnessed governance event.
        let leaf = json!({
            "event": "SESSION_TENANT_MISMATCH", "decision": "DENY",
            "breach": "SESSION_TENANT_MISMATCH",
        });
        assert_eq!(super::governance_event_kind(&leaf), None);
    }

    #[test]
    fn tenant_mutation_bucket_isolates_tenants() {
        use crate::rate_limit::BucketKind;
        let mut config = std::collections::HashMap::new();
        // Tenant bucket: burst 2, refill 0.01/s. The IP
        // bucket keeps its 5/10 default, so it never binds
        // first here — the tenant bucket is what refuses.
        config.insert(BucketKind::TenantHttpMutation, (0.01, 2.0));
        let (_sc, client, _port, _path) = start_sidecar_with_limits(Some(
            crate::rate_limit::RateLimits::with_overrides(config),
        ));
        let tenant_a = [("X-IL2-Client", "tenant-a")];
        let tenant_b = [("X-IL2-Client", "tenant-b")];
        // Tenant A spends its budget (garbage body: attempted
        // while budget lasts, 400), then is refused.
        let (s1, _, _) = client.post_headers("/audit/node-added", "not json", None, &tenant_a);
        let (s2, _, _) = client.post_headers("/audit/node-added", "not json", None, &tenant_a);
        let (s3, _, _) = client.post_headers("/audit/node-added", "not json", None, &tenant_a);
        assert_eq!((s1, s2), (400, 400));
        assert_eq!(s3, 429);
        // Tenant B still has its own budget: attempted, not refused.
        let (sb, _, _) = client.post_headers("/audit/node-added", "not json", None, &tenant_b);
        assert_eq!(sb, 400);
        // Counters: one tenant-limited mutation, none IP-limited.
        let (ms, _, mbody) = client.get("/metrics");
        assert_eq!(ms, 200);
        let m: serde_json::Value = serde_json::from_slice(&mbody).unwrap();
        assert_eq!(m["rate_limited_tenant_http"], 1);
        assert_eq!(m["rate_limited_http"], 0);
        let (rs, _, rbody) = client.get("/audit/rate-limits");
        assert_eq!(rs, 200);
        let r: serde_json::Value = serde_json::from_slice(&rbody).unwrap();
        let keys = r["keys"].as_array().unwrap();
        let tenant_key = keys
            .iter()
            .find(|k| k["bucket"] == "tenant_http_mutation")
            .expect("tenant key present");
        assert_eq!(tenant_key["limited"], 1);
    }

    // --- Step 3 Decision 3: scope-denial fixes ----------------

    #[test]
    fn scope_violation_returns_403_not_429_under_flood() {
        use crate::rate_limit::BucketKind;
        let mut config = std::collections::HashMap::new();
        // Mutation bucket: burst 2, refill 0.01/s — the first
        // two posts are attempted, the third is 429 for a
        // bucketed route.
        config.insert(BucketKind::HttpMutation, (0.01, 2.0));
        let (_sidecar, client, _port, path) = start_sidecar_with_scope_gateway(
            scope_rules(),
            None,
            &[],
            Some(crate::rate_limit::RateLimits::with_overrides(config)),
            false,
        );
        // Spend the IP mutation budget on a bucketed route.
        let (s1, _, _) = client.post("/audit/node-added", "not json", None);
        let (s2, _, _) = client.post("/audit/node-added", "not json", None);
        assert_eq!((s1, s2), (400, 400));
        // A bucketed route is now 429 ...
        let (s3, _, _) = client.post("/audit/node-added", "not json", None);
        assert_eq!(s3, 429);
        // ... but a scope-violating chat request still reaches
        // the in-handler scope gate and returns 403 with the
        // breach code, never 429: the chat paths are exempt
        // from the handle()-level pre-check.
        let (status, _, body) = client.post(
            "/v1/chat/completions",
            &chat_body_model("quarterly report", false, "mock-model-001"),
            Some("sess-scope-flood"),
        );
        assert_eq!(status, 403);
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["error"], "scope violation");
        assert_eq!(v["breach"], "SCOPE_UNREGISTERED_CLIENT");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn upstream_error_status_is_not_echoed_in_502() {
        // A stub upstream that answers 500 to every chat
        // request: the sidecar must return a fixed 502 body
        // ("upstream error") and never echo the status.
        let listener = StdListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let mut stream = match conn {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                let mut reader = BufReader::new(match stream.try_clone() {
                    Ok(s) => s,
                    Err(_) => return,
                });
                if read_request(&mut reader).map(|r| r.is_some()).unwrap_or(false) {
                    let body = "{\"error\":\"boom\"}";
                    let _ = stream.write_all(
                        format!(
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                        .as_bytes(),
                    );
                    let _ = stream.flush();
                }
            }
        });
        let store_path = format!("/tmp/il2_rs_502_{}.db", uuid::Uuid::new_v4().simple());
        let sidecar = Arc::new(
            Sidecar::new(
                &format!("http://127.0.0.1:{}", port),
                &store_path,
                "sidecar-01",
                "unregistered",
            )
            .unwrap(),
        );
        let listener2 = StdListener::bind("127.0.0.1:0").unwrap();
        let sport = listener2.local_addr().unwrap().port();
        let sc = Arc::clone(&sidecar);
        std::thread::spawn(move || {
            let _ = serve_on(sc, listener2);
        });
        let client = TestClient { port: sport };
        let (status, _, body) = client.post(
            "/v1/chat/completions",
            &chat_body("hello", false),
            Some("sess-502"),
        );
        assert_eq!(status, 502);
        let text = String::from_utf8_lossy(&body).to_string();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["error"], "upstream error");
        assert!(!text.contains("500"), "502 body must not echo the upstream status: {}", text);
        let _ = std::fs::remove_file(&store_path);
    }

    #[test]
    fn otel_malformed_json_400_carries_no_serde_detail() {
        let (_sidecar, client, _port, path) = start_sidecar_with_scope_gateway(
            scope_rules(),
            Some(TEST_GATEWAY_SECRET),
            &[],
            None,
            false,
        );
        let bearer = format!("Bearer {}", TEST_GATEWAY_SECRET);
        let (status, _, body) = client.post_headers(
            "/v1/traces",
            "{not json",
            None,
            &[("Authorization", bearer.as_str())],
        );
        assert_eq!(status, 400);
        let text = String::from_utf8_lossy(&body).to_string();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["error"], "invalid_payload");
        assert!(
            v.get("detail").is_none(),
            "400 must not carry serde detail: {}",
            text
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn otel_bad_schema_400_carries_no_schema_detail() {
        let (_sidecar, client, _port, path) = start_sidecar_with_scope_gateway(
            scope_rules(),
            Some(TEST_GATEWAY_SECRET),
            &[],
            None,
            false,
        );
        let bearer = format!("Bearer {}", TEST_GATEWAY_SECRET);
        let (status, _, body) = client.post_headers(
            "/v1/traces",
            "{}",
            None,
            &[("Authorization", bearer.as_str())],
        );
        assert_eq!(status, 400);
        let text = String::from_utf8_lossy(&body).to_string();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["error"], "schema_error");
        assert!(
            v.get("detail").is_none(),
            "400 must not carry schema detail: {}",
            text
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rate_limits_endpoint_requires_gateway_bearer_when_enforced() {
        use crate::rate_limit::BucketKind;
        let mut config = std::collections::HashMap::new();
        config.insert(BucketKind::HttpMutation, (5.0, 10.0));
        let (_sc, client, _port, path) = start_sidecar_with_scope_gateway(
            scope_rules(),
            Some(TEST_GATEWAY_SECRET),
            &[],
            Some(crate::rate_limit::RateLimits::with_overrides(config)),
            false,
        );
        // No bearer: 401, and no rate-limit state exposed.
        let (s, _, b) = client.get("/audit/rate-limits");
        assert_eq!(s, 401);
        assert!(
            !String::from_utf8_lossy(&b).contains("keys"),
            "unauthenticated response must not expose rate-limit state: {}",
            String::from_utf8_lossy(&b)
        );
        // Wrong bearer: 401.
        let (s, _, _) = client.get_headers(
            "/audit/rate-limits",
            &[("Authorization", "Bearer wrong")],
        );
        assert_eq!(s, 401);
        // Valid bearer: 200 with the snapshot.
        let bearer = format!("Bearer {}", TEST_GATEWAY_SECRET);
        let (s, _, b) = client.get_headers(
            "/audit/rate-limits",
            &[("Authorization", bearer.as_str())],
        );
        assert_eq!(s, 200);
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["enabled"], true);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rate_limits_endpoint_stays_open_when_enforcement_off() {
        // Regression: with no gateway secret configured, the
        // operator surface stays open — the release gate's
        // live run calls this endpoint without a bearer
        // against a sidecar with no gateway secret.
        use crate::rate_limit::BucketKind;
        let mut config = std::collections::HashMap::new();
        config.insert(BucketKind::HttpMutation, (5.0, 10.0));
        let (_sc, client, _port, _path) = start_sidecar_with_limits(Some(
            crate::rate_limit::RateLimits::with_overrides(config),
        ));
        let (s, _, _) = client.get("/audit/rate-limits");
        assert_eq!(s, 200);
    }

    #[test]
    fn export_warns_tenant_identity_is_claimed() {
        let (sidecar, client, _port, path) = start_sidecar_with_drivers();
        // One tenant-bound chat, so the export carries
        // client_fp leaves.
        let (s, _, _) = client.post_headers(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-export-tenant"),
            &[("X-IL2-Client", "tenant-a")],
        );
        assert_eq!(s, 200);
        let (s, _, b) = client.get("/audit/export");
        assert_eq!(s, 200, "export: {}", String::from_utf8_lossy(&b));
        let export: Value = serde_json::from_slice(&b).unwrap();
        let warnings = export["export_warnings"].as_array().unwrap();
        assert!(
            warnings.iter().any(|w| w
                .as_str()
                .unwrap()
                .contains("caller-supplied X-IL2-Client")),
            "warnings: {:?}",
            warnings
        );
        let _ = std::fs::remove_file(&path);
    }

    // --- Gateway bridge (gap 1, step 3) ---------------------------

    const TEST_GATEWAY_SECRET: &str = "gateway-test-secret-0123456789abcdef";

    // PHARMA/BANK plus the gateway credential, as the gateway
    // would forward them.
    const PHARMA_GW: &[(&str, &str)] = &[
        ("X-IL2-Client", "cred-pharma-001"),
        ("X-IL2-Use", "sop_drafting"),
        ("X-IL2-Gateway-Auth", TEST_GATEWAY_SECRET),
    ];
    const BANK_GW: &[(&str, &str)] = &[
        ("X-IL2-Client", "cred-bank-001"),
        ("X-IL2-Use", "faq_answering"),
        ("X-IL2-Gateway-Auth", TEST_GATEWAY_SECRET),
    ];

    #[test]
    fn gateway_auth_valid_credential_honored() {
        let (_sidecar, client, _port, path) = start_sidecar_with_scope_gateway(
            scope_rules(),
            Some(TEST_GATEWAY_SECRET),
            &[],
            None,
            false,
        );
        let (s, headers, _) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("quarterly report", false, "mock-model-001"),
            Some("sess-gw-ok"),
            PHARMA_GW,
        );
        assert_eq!(s, 200);
        assert_eq!(
            headers.get("x-il2-scope-class").map(|s| s.as_str()),
            Some("NON_CRITICAL")
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn gateway_auth_missing_credential_rejected_and_recorded() {
        let (sidecar, client, _port, path) = start_sidecar_with_scope_gateway(
            scope_rules(),
            Some(TEST_GATEWAY_SECRET),
            &[],
            None,
            false,
        );
        // Spoof: tenant header, no gateway credential.
        let (s, _, b) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("quarterly report", false, "mock-model-001"),
            Some("sess-gw-spoof"),
            PHARMA,
        );
        assert_eq!(s, 403);
        assert!(
            String::from_utf8_lossy(&b).contains("gateway authentication required"),
            "body: {}",
            String::from_utf8_lossy(&b)
        );
        // Exactly one leaf: the refusal, naming the presented
        // fingerprint (never the header value) and no client_fp
        // — the session was never bound.
        assert_eq!(sidecar.store.leaf_count().unwrap(), 1);
        let leaf = sidecar.store.leaf(0).unwrap();
        assert_eq!(leaf["event"], "GATEWAY_AUTH_REJECTED");
        assert_eq!(leaf["breach"], "GATEWAY_AUTH_REJECTED");
        assert_eq!(leaf["decision"], "DENY");
        assert_eq!(
            leaf["presented_client_fp"],
            format!("sha256:{}", sha256_hex(b"cred-pharma-001"))
        );
        assert!(leaf.get("client_fp").is_none());
        // The refused attempt bound nothing: the same session
        // id with a different tenant through the gateway
        // succeeds (a bound session would 403 mismatch).
        let (s, _, _) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("quarterly report", false, "mock-model-001"),
            Some("sess-gw-spoof"),
            BANK_GW,
        );
        assert_eq!(s, 200);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn gateway_auth_wrong_credential_rejected() {
        let (sidecar, client, _port, path) = start_sidecar_with_scope_gateway(
            scope_rules(),
            Some(TEST_GATEWAY_SECRET),
            &[],
            None,
            false,
        );
        // Same length, one byte different.
        let wrong_same: &[(&str, &str)] = &[
            ("X-IL2-Client", "cred-pharma-001"),
            ("X-IL2-Use", "sop_drafting"),
            ("X-IL2-Gateway-Auth", "gateway-test-secret-0123456789abcdeg"),
        ];
        let (s, _, b) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("quarterly report", false, "mock-model-001"),
            Some("sess-gw-wrong-1"),
            wrong_same,
        );
        assert_eq!(s, 403);
        assert!(
            String::from_utf8_lossy(&b).contains("gateway authentication required"),
            "body: {}",
            String::from_utf8_lossy(&b)
        );
        // Different length.
        let wrong_short: &[(&str, &str)] = &[
            ("X-IL2-Client", "cred-pharma-001"),
            ("X-IL2-Use", "sop_drafting"),
            ("X-IL2-Gateway-Auth", "short"),
        ];
        let (s, _, _) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("quarterly report", false, "mock-model-001"),
            Some("sess-gw-wrong-2"),
            wrong_short,
        );
        assert_eq!(s, 403);
        assert_eq!(sidecar.store.leaf_count().unwrap(), 2);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn gateway_auth_anonymous_unaffected() {
        let (_sidecar, client, _port, path) = start_sidecar_with_scope_gateway(
            scope_rules(),
            Some(TEST_GATEWAY_SECRET),
            &[],
            None,
            false,
        );
        // No X-IL2-Client at all: the gateway check passes it
        // through; the scope gate then denies it (default DENY,
        // no profile) — the refusal must be the SCOPE one, not
        // the gateway one.
        let (s, _, b) = client.post(
            "/v1/chat/completions",
            &chat_body_model("quarterly report", false, "mock-model-001"),
            Some("sess-gw-anon"),
        );
        assert_eq!(s, 403);
        let body = String::from_utf8_lossy(&b);
        assert!(body.contains("scope violation"), "body: {}", body);
        assert!(!body.contains("gateway authentication required"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn gateway_auth_trusted_proxy_ip() {
        // The TestClient connects from 127.0.0.1.
        let localhost: IpAddr = "127.0.0.1".parse().unwrap();
        let (_sidecar, client, _port, path) = start_sidecar_with_scope_gateway(
            scope_rules(),
            Some(TEST_GATEWAY_SECRET),
            &[localhost],
            None,
            false,
        );
        let (s, _, _) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("quarterly report", false, "mock-model-001"),
            Some("sess-gw-proxy-ok"),
            PHARMA_GW,
        );
        assert_eq!(s, 200);
        let _ = std::fs::remove_file(&path);
        // Same valid credential, peer outside the list: refused.
        let other: IpAddr = "10.0.0.1".parse().unwrap();
        let (_sidecar2, client2, _port2, path2) = start_sidecar_with_scope_gateway(
            scope_rules(),
            Some(TEST_GATEWAY_SECRET),
            &[other],
            None,
            false,
        );
        let (s, _, b) = client2.post_headers(
            "/v1/chat/completions",
            &chat_body_model("quarterly report", false, "mock-model-001"),
            Some("sess-gw-proxy-no"),
            PHARMA_GW,
        );
        assert_eq!(s, 403);
        assert!(
            String::from_utf8_lossy(&b).contains("gateway authentication required"),
            "body: {}",
            String::from_utf8_lossy(&b)
        );
        let _ = std::fs::remove_file(&path2);
    }

    #[test]
    fn gateway_auth_refusal_rate_limited() {
        use crate::rate_limit::BucketKind;
        let mut config = std::collections::HashMap::new();
        // Refusal bucket: burst 1, refill 0.01/s — the first
        // spoof is attempted (403 + leaf); the second spoof's
        // LEAF is suppressed, but the caller still gets the
        // same 403, never a 429: the bucket bounds spine
        // growth, it never changes the rejection.
        config.insert(BucketKind::GatewayAuthFailure, (0.01, 1.0));
        let (sidecar, client, _port, path) = start_sidecar_with_scope_gateway(
            scope_rules(),
            Some(TEST_GATEWAY_SECRET),
            &[],
            Some(crate::rate_limit::RateLimits::with_overrides(config)),
            false,
        );
        let (s, _, _) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("quarterly report", false, "mock-model-001"),
            Some("sess-gw-rl-1"),
            PHARMA,
        );
        assert_eq!(s, 403);
        let (s, _, b) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("quarterly report", false, "mock-model-001"),
            Some("sess-gw-rl-2"),
            PHARMA,
        );
        assert_eq!(s, 403);
        assert!(
            String::from_utf8_lossy(&b).contains("gateway authentication required"),
            "body: {}",
            String::from_utf8_lossy(&b)
        );
        // The suppressed refusal wrote no leaf.
        assert_eq!(sidecar.store.leaf_count().unwrap(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn gateway_constant_time_eq_cases() {
        assert!(Sidecar::constant_time_eq(b"abc", b"abc"));
        assert!(!Sidecar::constant_time_eq(b"abc", b"abd"));
        assert!(!Sidecar::constant_time_eq(b"abc", b"ab"));
        assert!(!Sidecar::constant_time_eq(b"ab", b"abc"));
        assert!(Sidecar::constant_time_eq(b"", b""));
    }

    #[test]
    fn gateway_enforcement_in_export() {
        let (_sidecar, client, _port, path) = start_sidecar_with_scope_gateway(
            scope_rules(),
            Some(TEST_GATEWAY_SECRET),
            &[],
            None,
            true,
        );
        let (s, _, _) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("quarterly report", false, "mock-model-001"),
            Some("sess-gw-export"),
            PHARMA_GW,
        );
        assert_eq!(s, 200);
        let (s, _, b) = client.get("/audit/export");
        assert_eq!(s, 200, "export: {}", String::from_utf8_lossy(&b));
        let export: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(export["gateway_enforcement"]["active"], true);
        assert_eq!(export["gateway_enforcement"]["mode"], "gateway-secret");
        assert_eq!(
            export["gateway_enforcement"]["trusted_proxy_configured"],
            false
        );
        let warnings = export["export_warnings"].as_array().unwrap();
        assert!(
            warnings
                .iter()
                .any(|w| w.as_str().unwrap().contains("gateway credential")),
            "warnings: {:?}",
            warnings
        );
        assert!(
            !warnings.iter().any(|w| w
                .as_str()
                .unwrap()
                .contains("caller-supplied X-IL2-Client")),
            "warnings: {:?}",
            warnings
        );
        // Gap 1 completion: no startup leaf was recorded on
        // this in-process sidecar (the leaf is main()'s job),
        // so the window is honestly "partial" — unknown.
        assert_eq!(export["gateway_auth_enforced"], "partial");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn gateway_window_enforcement_cases() {
        // Gap 1 completion: the window rule, unit-level.
        let cfg = |active: bool| {
            serde_json::json!({
                "event": "GATEWAY_AUTH_CONFIGURED",
                "enforcement_active": active,
            })
        };
        let dec = serde_json::json!({"event": "DECISION"});
        assert_eq!(Sidecar::gateway_window_enforcement(&[]), "partial");
        assert_eq!(
            Sidecar::gateway_window_enforcement(&[cfg(true)]),
            "full"
        );
        assert_eq!(
            Sidecar::gateway_window_enforcement(&[cfg(false)]),
            "none"
        );
        assert_eq!(
            Sidecar::gateway_window_enforcement(&[cfg(true), cfg(false)]),
            "partial"
        );
        assert_eq!(
            Sidecar::gateway_window_enforcement(&[dec.clone(), cfg(true)]),
            "partial"
        );
        assert_eq!(
            Sidecar::gateway_window_enforcement(&[serde_json::json!({
                "event": "GATEWAY_AUTH_CONFIGURED",
            })]),
            "partial"
        );
    }

    #[test]
    fn gateway_posture_leaf_and_window() {
        // Gap 1 completion: record_gateway_posture stamps the
        // leaf shape, the fingerprint is an HMAC (not the
        // secret's hash), and the export's window value
        // follows the leaves: "full" on a fresh store with
        // enforcement on, "partial" after a restart without
        // the secret, "none" on a fresh store with it off.
        let (sidecar, client, _port, path) = start_sidecar_with_scope_gateway(
            scope_rules(),
            Some(TEST_GATEWAY_SECRET),
            &[],
            None,
            true,
        );
        let seq = sidecar
            .record_gateway_posture(Some(TEST_GATEWAY_SECRET))
            .unwrap();
        assert_eq!(seq, 0);
        let leaf = sidecar.store.leaf(0).unwrap();
        assert_eq!(leaf["event"], "GATEWAY_AUTH_CONFIGURED");
        assert_eq!(leaf["decision"], "GATEWAY_AUTH_CONFIGURED");
        assert_eq!(leaf["session_id"], "system");
        assert_eq!(leaf["schema_version"], 1);
        assert!(leaf["boot_id"].as_str().map(|s| !s.is_empty()).unwrap_or(false));
        assert_eq!(leaf["enforcement_active"], true);
        assert_eq!(leaf["auth_mechanism"], "shared_secret_header");
        let fp = leaf["secret_fingerprint"].as_str().unwrap();
        assert!(fp.starts_with("sha256:") && fp.len() == 23, "fp: {}", fp);
        assert!(fp[7..].chars().all(|c| c.is_ascii_hexdigit()));
        use sha2::Digest;
        let secret_hash = format!(
            "sha256:{}",
            &crate::s3::hex(&sha2::Sha256::digest(
                TEST_GATEWAY_SECRET.as_bytes()
            ))[..16]
        );
        assert_ne!(fp, secret_hash, "fingerprint must not be the secret's hash");
        assert_eq!(leaf["network_isolation_attested"], false);
        assert!(leaf["policy_fingerprint"].as_str().map(|s| !s.is_empty()).unwrap_or(false));
        let (s, _, _) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("quarterly report", false, "mock-model-001"),
            Some("sess-gw-posture"),
            PHARMA_GW,
        );
        assert_eq!(s, 200);
        let (s, _, b) = client.get("/audit/export");
        assert_eq!(s, 200, "export: {}", String::from_utf8_lossy(&b));
        let export: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(export["gateway_auth_enforced"], "full");
        // A restart without the secret toggles the window to
        // "partial" (the same store, a second posture leaf).
        sidecar.record_gateway_posture(None).unwrap();
        let (s, _, b) = client.get("/audit/export");
        assert_eq!(s, 200, "export: {}", String::from_utf8_lossy(&b));
        let export: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(export["gateway_auth_enforced"], "partial");
        let _ = std::fs::remove_file(&path);
        // A fresh store with enforcement off from the first
        // boot is "none".
        let (sidecar2, client2, _port2, path2) = start_sidecar_with_scope_gateway(
            scope_rules(),
            None,
            &[],
            None,
            true,
        );
        sidecar2.record_gateway_posture(None).unwrap();
        let (s, _, b) = client2.get("/audit/export");
        assert_eq!(s, 200, "export: {}", String::from_utf8_lossy(&b));
        let export2: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(export2["gateway_auth_enforced"], "none");
        let _ = std::fs::remove_file(&path2);
    }

    #[test]
    fn export_filtered_partitions_tenants_and_proves_inclusion() {
        // Roadmap 9 D4: a filtered export returns the
        // tenant's own leaves in full (its denials included),
        // omits other tenants' leaves with counts, and
        // proves every included leaf by RFC 6962 inclusion
        // proof against its covering checkpoint head.
        // Spine-level facts (checkpoints, histories) are
        // unchanged by the filter.
        let (sidecar, client, _port, path) = start_sidecar_with_drivers();
        let fp_a = crate::scope::client_fingerprint("tenant-a");
        let fp_b = crate::scope::client_fingerprint("tenant-b");
        let chat = |session: &str, tenant: &str| {
            let (s, _, _) = client.post_headers(
                "/v1/chat/completions",
                &chat_body("quarterly report", false),
                Some(session),
                &[("X-IL2-Client", tenant)],
            );
            assert_eq!(s, 200);
        };
        chat("sess-a", "tenant-a");
        chat("sess-a", "tenant-a");
        chat("sess-b", "tenant-b");
        // Tenant B tries tenant A's session: refused, and
        // the mismatch leaf belongs to A (its client_fp is
        // the BOUND fingerprint).
        let (s, _, _) = client.post_headers(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-a"),
            &[("X-IL2-Client", "tenant-b")],
        );
        assert_eq!(s, 403);
        let full_leaves: Vec<Value> = (0..sidecar.store.leaf_count().unwrap())
            .map(|i| sidecar.store.leaf(i).unwrap())
            .collect();
        let total = full_leaves.len();
        assert!(total > 0);
        let count_for = |fp: &str| {
            full_leaves
                .iter()
                .filter(|l| {
                    l.get("client_fp").and_then(|v| v.as_str()) == Some(fp)
                })
                .count()
        };
        let (n_a, n_b) = (count_for(&fp_a), count_for(&fp_b));
        assert!(n_a > 0 && n_b > 0, "a={} b={}", n_a, n_b);
        // The unfiltered export is the baseline: full spine,
        // and no `filtered` object.
        let (s, _, b) = client.get("/audit/export");
        assert_eq!(s, 200);
        let full: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(full["leaves"].as_array().unwrap().len(), total);
        assert!(full["filtered"].is_null());
        // Filtered export for A.
        let (s, _, b) = client.get(&format!("/audit/export?tenant={}", fp_a));
        assert_eq!(s, 200, "filtered export: {}", String::from_utf8_lossy(&b));
        let filt: Value = serde_json::from_slice(&b).unwrap();
        let f = &filt["filtered"];
        assert_eq!(f["tenant"], fp_a);
        assert_eq!(f["total_leaves"], total);
        let mut expected_omitted = serde_json::Map::new();
        expected_omitted.insert(fp_b.clone(), json!(n_b));
        assert_eq!(
            f["omitted_leaf_counts"],
            Value::Object(expected_omitted)
        );
        assert_eq!(f["omitted_leaves"], n_b);
        let included = filt["leaves"].as_array().unwrap();
        assert_eq!(included.len(), total - n_b);
        assert_eq!(f["included_leaves"], included.len());
        assert!(included.iter().all(|l| {
            l.get("client_fp")
                .and_then(|v| v.as_str())
                .map(|fp| fp == fp_a)
                .unwrap_or(true)
        }));
        // The mismatch leaf rides with A, and A's
        // decision + marked leaves are all present (one
        // chat writes a DECISION leaf and a MARKED leaf).
        let count_event = |event: &str| {
            included
                .iter()
                .filter(|l| l["event"] == event)
                .count()
        };
        assert_eq!(count_event("SESSION_TENANT_MISMATCH"), 1);
        assert_eq!(
            count_event("DECISION") + count_event("MARKED") + 1,
            n_a
        );
        // Spine-level facts are unchanged by the filter.
        assert_eq!(filt["checkpoints"], full["checkpoints"]);
        assert_eq!(filt["policy_history"], full["policy_history"]);
        assert!(filt["export_warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().contains("partial view")));
        // Every included leaf's proof verifies against its
        // covering checkpoint head's root.
        let heads = filt["checkpoints"].as_array().unwrap();
        let proofs = f["inclusion_proofs"].as_array().unwrap();
        assert_eq!(proofs.len(), included.len());
        for leaf in included {
            let seq = leaf["seq"].as_u64().unwrap() as usize;
            let entry = proofs
                .iter()
                .find(|p| p["seq"].as_u64().unwrap() as usize == seq)
                .expect("one proof per included leaf");
            let cover = entry["leaf_count"].as_u64().unwrap() as usize;
            assert!(cover > seq);
            let head = heads
                .iter()
                .find(|h| h["leaf_count"].as_u64().unwrap() as usize == cover)
                .expect("covering head is in the export");
            let root = crate::base64_decode(head["root"].as_str().unwrap())
                .unwrap();
            let mut root_arr = [0u8; 32];
            root_arr.copy_from_slice(&root);
            let leaf_h = leaf_hash(
                &crate::merkle::canonical_bytes(
                    &crate::merkle::cval_from_json(leaf),
                ),
            );
            let proof: Vec<[u8; 32]> = entry["proof_hex"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| {
                    crate::gossip::hex32_decode(h.as_str().unwrap()).unwrap()
                })
                .collect();
            assert!(
                crate::merkle::verify_inclusion(
                    &leaf_h, seq, cover, &proof, &root_arr
                ),
                "inclusion proof failed for seq {}",
                seq
            );
        }
        // ?profile= names the same tenant as ?tenant=.
        let (s, _, b) = client.get("/audit/export?profile=tenant-a");
        assert_eq!(s, 200);
        let by_profile: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(by_profile["leaves"], filt["leaves"]);
        assert_eq!(by_profile["filtered"]["tenant"], fp_a);
        // B's view is the mirror image: no mismatch leaf
        // (it belongs to A), A's leaves omitted with counts.
        let (s, _, b) = client.get(&format!("/audit/export?tenant={}", fp_b));
        assert_eq!(s, 200);
        let filt_b: Value = serde_json::from_slice(&b).unwrap();
        let mut expected_b = serde_json::Map::new();
        expected_b.insert(fp_a.clone(), json!(n_a));
        assert_eq!(
            filt_b["filtered"]["omitted_leaf_counts"],
            Value::Object(expected_b)
        );
        assert!(!filt_b["leaves"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["event"] == "SESSION_TENANT_MISMATCH"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn export_filtered_rejects_bad_filters() {
        // Roadmap 9 D4: a malformed, ambiguous, or unknown
        // filter is a 400 — it must never silently return
        // the full spine to a caller who asked for a
        // filtered view.
        let (_sidecar, client, _port, path) = start_sidecar_with_drivers();
        let fp_a = crate::scope::client_fingerprint("tenant-a");
        let (s, _, b) = client.get("/audit/export?tenant=xyz");
        assert_eq!(s, 400, "malformed tenant: {}", String::from_utf8_lossy(&b));
        let (s, _, _) =
            client.get("/audit/export?tenant=&profile=tenant-a");
        assert_eq!(s, 400);
        let (s, _, _) = client.get(&format!(
            "/audit/export?tenant={}&profile=tenant-b",
            fp_a
        ));
        assert_eq!(s, 400);
        let (s, _, _) =
            client.get(&format!("/audit/export?tennat={}", fp_a));
        assert_eq!(s, 400);
        // Bare 64-hex is accepted and normalized.
        let bare = fp_a.strip_prefix("sha256:").unwrap();
        let (s, _, b) = client.get(&format!("/audit/export?tenant={}", bare));
        // No leaves exist yet for this sidecar (no chats),
        // so the filter matches nothing: 404, not 400.
        assert_eq!(s, 404, "bare-hex tenant: {}", String::from_utf8_lossy(&b));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn export_filtered_fixture_proof_cross_language() {
        // Roadmap 9 D4: the one link the in-process suites
        // cannot otherwise prove — a Rust-computed inclusion
        // proof verifies under the PYTHON implementation.
        // This test writes a deterministic fixture (fixed
        // leaves, fixed tree) that test_il2_filtered_export.py
        // reads and verifies with il2_fleet.verify_inclusion.
        // run_all runs cargo test before the Python suites,
        // so the fixture is always fresh in the regression
        // loop; a stale fixture can only pass if the Rust
        // proof algorithm is unchanged, which is the point.
        let store_path =
            format!("/tmp/il2_rs_d4_fixture_{}.db", uuid::Uuid::new_v4().simple());
        let store = crate::store::AuditStore::open(&store_path).unwrap();
        for i in 0..5usize {
            store
                .append(json!({
                    "event": "DECISION",
                    "decision": "ALLOW",
                    "input_hash": format!("{:064x}", i),
                    "output_hash": format!("{:064x}", 100 + i),
                }))
                .unwrap();
        }
        let root = store.root().unwrap();
        let proof = store.inclusion_proof_at(2, 5).unwrap();
        let leaf = store.leaf(2).unwrap();
        let leaf_h = leaf_hash(
            &crate::merkle::canonical_bytes(
                &crate::merkle::cval_from_json(&leaf),
            ),
        );
        assert!(crate::merkle::verify_inclusion(
            &leaf_h, 2, 5, &proof, &root
        ));
        let fixture = json!({
            "leaf": leaf,
            "leaf_hash_hex": crate::merkle::hex32(&leaf_h),
            "index": 2,
            "tree_size": 5,
            "proof_hex": proof.iter().map(crate::merkle::hex32).collect::<Vec<String>>(),
            "root_hex": crate::merkle::hex32(&root),
        });
        let home = std::env::var("HOME").expect("HOME must be set");
        std::fs::write(
            format!("{}/workspace/rm9_d4_proof_fixture.json", home),
            serde_json::to_string_pretty(&fixture).unwrap(),
        )
        .unwrap();
        let _ = std::fs::remove_file(&store_path);
    }

    #[test]
    fn signed_root_verifies_and_anchor_round_trips() {
        let (sidecar, client, _port, path) = start_sidecar_with_drivers();
        // One clean request so the store has leaves to attest.
        let (s, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-root"),
        );
        assert_eq!(s, 200);
        // Signed root: verify the signature with the returned key.
        let (s, _, b) = client.get("/audit/root/signed");
        assert_eq!(s, 200);
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["leaf_count"], 2);
        assert_eq!(v["key_id"], "test-keystore");
        let attestation = json!({
            "leaf_count": v["leaf_count"],
            "node_id": v["node_id"],
            "root": v["root_hex"],
        });
        let canonical = crate::merkle::canonical_bytes(&crate::merkle::cval_from_json(&attestation));
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let pubkey = B64.decode(v["public_key_b64"].as_str().unwrap()).unwrap();
        let sig = B64.decode(v["signature_b64"].as_str().unwrap()).unwrap();
        let vk = VerifyingKey::from_bytes(<&[u8; 32]>::try_from(pubkey.as_slice()).unwrap()).unwrap();
        assert!(vk
            .verify(&canonical, &Signature::from_bytes(<&[u8; 64]>::try_from(sig.as_slice()).unwrap()))
            .is_ok());
        // Tamper with the attestation: the signature must not verify.
        let tampered = json!({
            "leaf_count": 999,
            "node_id": v["node_id"],
            "root": v["root_hex"],
        });
        let tampered_canon =
            crate::merkle::canonical_bytes(&crate::merkle::cval_from_json(&tampered));
        assert!(vk
            .verify(
                &tampered_canon,
                &Signature::from_bytes(<&[u8; 64]>::try_from(sig.as_slice()).unwrap())
            )
            .is_err());
        // Anchor: the fake TSA stamps the root; the token is stored.
        let (s, _, b) = client.post("/audit/anchor", "", None);
        assert_eq!(s, 201);
        let a: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(a["anchor_seq"], 1);
        assert_eq!(a["imprint_hex"], v["root_hex"]);
        assert_eq!(a["tsa_name"], "fake-tsa");
        assert_eq!(a["signature_verified"], false);
        let (s, _, b) = client.get("/audit/anchor");
        assert_eq!(s, 200);
        let a2: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(a2["anchor_seq"], 1);
        assert_eq!(a2["gen_time_unix"], 1_700_000_000);
        // The anchor is durable: reopen the store and it is there.
        drop(sidecar);
        let store = crate::store::AuditStore::open(&path).unwrap();
        let stored = store.latest_anchor().unwrap().unwrap();
        assert_eq!(stored.seq, 1);
        assert_eq!(stored.tsa_name, "fake-tsa");
        let _ = std::fs::remove_file(&path);
    }

    /// Poll the latest checkpoint until its leaf_count
    /// reaches `want` (or time out): the anchor thread is
    /// asynchronous.
    fn poll_checkpoint_at_least(sidecar: &Arc<Sidecar>, want: u64) -> Option<Value> {
        for _ in 0..100 {
            if let Some((_seq, head)) = sidecar.store.latest_checkpoint().unwrap() {
                if head.get("leaf_count").and_then(|v| v.as_u64()).unwrap_or(0) >= want {
                    return Some(head);
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        None
    }

    #[test]
    fn critical_leaf_forces_checkpoint_anchor() {
        // The commit hook wired exactly as main.rs wires
        // it (anchor half only -- no gossip state here):
        // a SCOPE_GATE leaf must force a TSA-stamped
        // checkpoint covering it, without waiting for the
        // next epoch boundary.
        let (sidecar, _client, _port, path) = start_sidecar_with_drivers();
        let anchor_sidecar = Arc::clone(&sidecar);
        sidecar.store.set_commit_hook(Box::new(move |event, _count, _root| {
            anchor_sidecar.anchor_after_critical_leaf(event);
        }));
        let seq = sidecar
            .record(
                "sess-scope",
                "DENY",
                Some("SCOPE_UNREGISTERED_CLIENT"),
                "in",
                "out",
                0.5,
                0,
                0,
                "SCOPE_GATE",
                None,
                None,
                None,
                None,
            )
            .unwrap();
        assert_eq!(sidecar.store.leaf(0).unwrap()["event"], "SCOPE_GATE");
        let head = poll_checkpoint_at_least(&sidecar, (seq + 1) as u64)
            .expect("no forced checkpoint after SCOPE_GATE leaf");
        assert_eq!(head["leaf_count"], 1);
        // TSA-stamped: the fake TSA's token is in the head.
        assert!(head.get("timestamp_token").is_some());
        drop(sidecar);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rfc3339_from_unix_known_values() {
        // Std-only civil conversion: exact strings for known epochs.
        assert_eq!(
            Sidecar::rfc3339_from_unix(0),
            "1970-01-01T00:00:00Z"
        );
        assert_eq!(
            Sidecar::rfc3339_from_unix(1735689600),
            "2025-01-01T00:00:00Z"
        );
        assert_eq!(
            Sidecar::rfc3339_from_unix(1794873600),
            "2026-11-17T00:00:00Z"
        );
        assert_eq!(
            Sidecar::rfc3339_from_unix(1794957596),
            "2026-11-17T23:19:56Z"
        );
    }

    #[test]
    fn rfc3339_to_unix_round_trip_and_rejects() {
        // Strict inverse of rfc3339_from_unix: exact values
        // for known epochs, including the 2024 leap day.
        for secs in [0u64, 1735689600, 1794873600, 1794957596, 1709164800] {
            let s = Sidecar::rfc3339_from_unix(secs);
            assert_eq!(rfc3339_to_unix(&s), Some(secs as i64), "{s}");
        }
        assert_eq!(
            rfc3339_to_unix("2024-02-29T12:00:00Z"),
            Some(1709208000)
        );
        for bad in [
            "",
            "2026-13-01T00:00:00Z", // month 13
            "2026-02-30T00:00:00Z", // Feb 30
            "2023-02-29T00:00:00Z", // 2023 is not a leap year
            "2026-11-22T24:00:00Z", // hour 24
            "2026-11-22T00:60:00Z",
            "2026-11-22 00:00:00Z", // space, not T
            "2026-11-22T00:00:00",  // no Z
            "2026-11-22T00:00:00.000Z", // fraction
            "2026-11-22T00:00:00+00:00", // offset
            "not a timestamp",
        ] {
            assert_eq!(rfc3339_to_unix(bad), None, "{bad}");
        }
    }

    #[test]
    fn health_status_helpers() {
        // Outbox lag: ok when draining, degraded on age,
        // exhausted, or dropped.
        assert_eq!(outbox_lag_status(None, 0, 0), "ok");
        assert_eq!(outbox_lag_status(Some(600), 0, 0), "ok");
        assert_eq!(outbox_lag_status(Some(601), 0, 0), "degraded");
        assert_eq!(outbox_lag_status(None, 1, 0), "degraded");
        assert_eq!(outbox_lag_status(None, 0, 1), "degraded");
        // Heartbeat: off / unknown / ok / degraded.
        assert_eq!(heartbeat_status(0, None), "off");
        assert_eq!(heartbeat_status(0, Some(9999)), "off");
        assert_eq!(heartbeat_status(60, None), "unknown");
        assert_eq!(heartbeat_status(60, Some(300)), "ok");
        assert_eq!(heartbeat_status(60, Some(301)), "degraded");
    }

    #[test]
    fn rfc3339_now_shape_and_monotonic() {
        let a = Sidecar::rfc3339_now();
        let b = Sidecar::rfc3339_now();
        for ts in [&a, &b] {
            assert_eq!(ts.len(), 20, "RFC 3339 UTC is 20 chars: {}", ts);
            assert!(ts.ends_with('Z'));
            assert_eq!(&ts[4..5], "-");
            assert_eq!(&ts[7..8], "-");
            assert_eq!(&ts[10..11], "T");
            assert_eq!(&ts[13..14], ":");
            assert_eq!(&ts[16..17], ":");
        }
        assert!(b >= a, "clock must not go backwards between two calls");
    }

    #[test]
    fn heartbeat_leaf_fields_and_request_counter() {
        let (sidecar, client, _port, path) = start_sidecar();
        // One accepted chat request, then two heartbeats.
        let (status, _, _) =
            client.post("/v1/chat/completions", &chat_body("hello there", false), Some("sess-hb"));
        assert_eq!(status, 200);
        assert_eq!(sidecar.requests_served.load(Ordering::Relaxed), 1);
        let seq0 = sidecar.record_heartbeat().unwrap();
        let seq1 = sidecar.record_heartbeat().unwrap();
        assert_eq!((seq0, seq1), (2, 3)); // seq 0 DECISION + seq 1 MARKED from the chat request
        let leaf0 = sidecar.store.leaf(seq0).unwrap();
        assert_eq!(leaf0["event"], "HEARTBEAT");
        assert_eq!(leaf0["decision"], "HEARTBEAT");
        assert_eq!(leaf0["session_id"], "system");
        assert_eq!(leaf0["measurement_space"], "proxy");
        let ts0 = leaf0["timestamp"].as_str().unwrap().to_string();
        assert_eq!(ts0.len(), 20);
        assert!(ts0.ends_with('Z'));
        assert_eq!(leaf0["metrics"]["cumulative_requests"], 1);
        assert_eq!(leaf0["metrics"]["leaf_count"], 2);
        let leaf1 = sidecar.store.leaf(seq1).unwrap();
        assert_eq!(leaf1["metrics"]["cumulative_requests"], 1);
        assert_eq!(leaf1["metrics"]["leaf_count"], 3);
        let ts1 = leaf1["timestamp"].as_str().unwrap();
        assert!(ts1 >= ts0.as_str(), "heartbeat timestamps must not go backwards");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn health_reports_ok_on_fresh_sidecar() {
        let (_sidecar, client, _port, path) = start_sidecar();
        let (s, _, b) = client.get("/health");
        assert_eq!(s, 200);
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["status"], "ok");
        assert_eq!(v["signals"]["liveness"]["status"], "ok");
        assert_eq!(v["signals"]["liveness"]["leaf_count"], 0);
        assert_eq!(v["signals"]["witness"]["status"], "ok");
        assert_eq!(v["signals"]["witness"]["unpublished"], 0);
        assert_eq!(v["signals"]["heartbeat"]["status"], "off");
        assert_eq!(v["signals"]["heartbeat"]["interval_secs"], 0);
        assert_eq!(v["signals"]["object_lock"]["status"], "not_applicable");
        assert_eq!(v["signals"]["checkpoint"]["status"], "ok");
        assert_eq!(v["thresholds"]["outbox_lag_max_age_secs"], 600);
        assert_eq!(v["thresholds"]["heartbeat_max_age_secs"], 300);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn health_degraded_on_exhausted_outbox() {
        let (sidecar, client, _port, path) = start_sidecar_with_drivers();
        let payload = json!({
            "checkpoint_seq": 1,
            "backend_kind": "rekor",
            "node_id": "sidecar-01",
            "leaf_count": 2,
            "merkle_root_hex": "00",
            "algorithm_id": "ed25519",
        });
        let id = sidecar
            .store
            .enqueue_outbox(
                crate::outbox::KIND_WITNESS,
                "http://127.0.0.1:9/dead",
                &payload.to_string(),
                crate::store::now_unix(),
            )
            .unwrap();
        sidecar
            .store
            .mark_outbox(id, crate::outbox::STATUS_EXHAUSTED, Some("connection refused (test)"))
            .unwrap();
        let (s, _, b) = client.get("/health");
        assert_eq!(s, 200);
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["status"], "degraded");
        assert_eq!(v["signals"]["witness"]["status"], "degraded");
        assert_eq!(v["signals"]["witness"]["exhausted"], 1);
        assert_eq!(v["signals"]["witness"]["oldest_age_secs"], Value::Null);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn health_heartbeat_unknown_then_ok() {
        let (sidecar, client, _port, path) = start_sidecar();
        sidecar
            .heartbeat_interval_secs
            .store(60, Ordering::Relaxed);
        let (s, _, b) = client.get("/health");
        assert_eq!(s, 200);
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["signals"]["heartbeat"]["status"], "unknown");
        assert_eq!(v["signals"]["heartbeat"]["interval_secs"], 60);
        sidecar.record_heartbeat().unwrap();
        let (s, _, b) = client.get("/health");
        assert_eq!(s, 200);
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["signals"]["heartbeat"]["status"], "ok");
        let age = v["signals"]["heartbeat"]["last_heartbeat_age_secs"]
            .as_i64()
            .unwrap();
        assert!(age >= 0 && age <= 5, "age {age}");
        assert_eq!(v["status"], "ok");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn health_checkpoint_degraded_without_tsa_stamp() {
        // Direct construction so epoch_size can be set: a
        // spine with a full epoch of leaves and no checkpoint
        // is degraded, and a recorded checkpoint without a
        // TSA token is degraded.
        let store_path = format!("/tmp/il2_rs_proxy_{}.db", uuid::Uuid::new_v4().simple());
        let mut sidecar = Sidecar::new(
            "http://127.0.0.1:1",
            &store_path,
            "sidecar-01",
            "unregistered",
        )
        .unwrap();
        sidecar.epoch_size = 1;
        sidecar.record_heartbeat().unwrap();
        let v = health(&sidecar).unwrap();
        assert_eq!(v["signals"]["checkpoint"]["status"], "degraded");
        assert_eq!(v["status"], "degraded");
        // Now cut an unstamped checkpoint: still degraded,
        // and the reason is the missing TSA token.
        sidecar
            .store
            .record_checkpoint(&json!({
                "epoch": 0,
                "leaf_count": 1,
                "root": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            }))
            .unwrap();
        let v = health(&sidecar).unwrap();
        assert_eq!(v["signals"]["checkpoint"]["status"], "degraded");
        assert_eq!(v["signals"]["checkpoint"]["tsa_stamped"], false);
        // A stamped checkpoint clears it.
        sidecar
            .store
            .record_checkpoint(&json!({
                "epoch": 0,
                "leaf_count": 1,
                "root": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "timestamp_token": {"gen_time_unix": 1},
            }))
            .unwrap();
        let v = health(&sidecar).unwrap();
        assert_eq!(v["signals"]["checkpoint"]["status"], "ok");
        assert_eq!(v["signals"]["checkpoint"]["tsa_stamped"], true);
        assert_eq!(v["status"], "ok");
        let _ = std::fs::remove_file(&store_path);
    }

    #[test]
    fn key_rotation_happy_path_cross_track_golden() {
        // Keystore seed 0x33 (start_sidecar_with_drivers) retires;
        // incoming key is the fixed seed 0x55. The canonical
        // bytes and the authorization signature are pinned against
        // the Python auditor's computation (test_il2_key_lifecycle):
        // the two languages must sign the same bytes.
        let (sidecar, _client, _port, path) = start_sidecar_with_drivers();
        let ks_pub = sidecar
            .keystore
            .as_ref()
            .unwrap()
            .public_key();
        let retiring_fp = sha256_hex(&ks_pub);
        assert_eq!(
            retiring_fp,
            "6c8f8607dbe87077a62a2990ce07d94aaf749df76f87b98eb786a6d10f030765"
        );
        let inc_signing = ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]);
        let inc_pub = inc_signing.verifying_key().to_bytes();
        let incoming_b64 = crate::base64_encode(&inc_pub);
        assert_eq!(incoming_b64, "xoImN8fTEOxXYnvgC6JZ0lN0n0qvZERwz/vlOjX3MkI=");
        let incoming_fp = sha256_hex(&inc_pub);
        assert_eq!(
            incoming_fp,
            "b4c1ece898ece24e24e601232f95c6a18971689a0dd669e6d78218537c21c389"
        );
        // Canonical bytes first: identical to Python's
        // canonical_bytes of the same statement.
        let canonical = Sidecar::rotation_canonical(
            "test-keystore-v2",
            &retiring_fp,
            &incoming_fp,
            &incoming_b64,
            crate::crypto::ALG_ED25519,
        );
        assert_eq!(
            String::from_utf8(canonical.clone()).unwrap(),
            "{\"algorithm_id\":\"ed25519\",\"incoming_key_sha256\":\"b4c1ece898ece24e24e601232f95c6a18971689a0dd669e6d78218537c21c389\",\"incoming_public_key_b64\":\"xoImN8fTEOxXYnvgC6JZ0lN0n0qvZERwz/vlOjX3MkI=\",\"key_id\":\"test-keystore-v2\",\"retiring_key_sha256\":\"6c8f8607dbe87077a62a2990ce07d94aaf749df76f87b98eb786a6d10f030765\"}\n"
        );
        let (seq, auth_b64) = sidecar
            .record_key_rotation("test-keystore-v2", &retiring_fp, &incoming_fp, &incoming_b64)
            .unwrap();
        assert_eq!(
            auth_b64,
            "0M5IrdKBwZ8cTaQPMNEbcicRITYzIJMS60E5mOKWvaaaSprKydbxeB++LHWDDvMg+n5gag09cvQA4TyrgP68Cw=="
        );
        // The signature really verifies under the retiring key
        // (this is what the partner's sketch never checked).
        let mut pub_arr = [0u8; 32];
        pub_arr.copy_from_slice(&ks_pub);
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&pub_arr).unwrap();
        let sig_raw = crate::base64_decode(&auth_b64).unwrap();
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&sig_raw);
        assert!(vk
            .verify_strict(
                &canonical,
                &ed25519_dalek::Signature::from_bytes(&sig_bytes)
            )
            .is_ok());
        let leaf = sidecar.store.leaf(seq).unwrap();
        assert_eq!(leaf["event"], "KEY_ROTATION");
        assert_eq!(leaf["key_id"], "test-keystore-v2");
        assert_eq!(leaf["retiring_key_sha256"], retiring_fp);
        assert_eq!(leaf["incoming_key_sha256"], incoming_fp);
        assert_eq!(leaf["incoming_public_key_b64"], incoming_b64);
        assert_eq!(leaf["authorization_signature_b64"], auth_b64);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn key_rotation_wrong_retiring_is_refused() {
        let (sidecar, _client, _port, path) = start_sidecar_with_drivers();
        let inc_signing = ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]);
        let inc_pub = inc_signing.verifying_key().to_bytes();
        let incoming_b64 = crate::base64_encode(&inc_pub);
        let incoming_fp = sha256_hex(&inc_pub);
        // Retiring fingerprint of a key that is not the current one.
        let wrong_retiring = sha256_hex(b"some other key");
        let err = sidecar
            .record_key_rotation("test-keystore-v2", &wrong_retiring, &incoming_fp, &incoming_b64)
            .unwrap_err();
        assert!(err.contains("retiring"), "unexpected error: {}", err);
        assert_eq!(sidecar.store.leaf_count().unwrap(), 0, "refused rotation must not be recorded");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn key_rotation_bad_incoming_binding_is_refused() {
        let (sidecar, _client, _port, path) = start_sidecar_with_drivers();
        let ks_pub = sidecar.keystore.as_ref().unwrap().public_key();
        let retiring_fp = sha256_hex(&ks_pub);
        let inc_signing = ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]);
        let inc_pub = inc_signing.verifying_key().to_bytes();
        let incoming_b64 = crate::base64_encode(&inc_pub);
        // Fingerprint that does not match the supplied pubkey.
        let wrong_fp = sha256_hex(b"not the incoming key");
        let err = sidecar
            .record_key_rotation("test-keystore-v2", &retiring_fp, &wrong_fp, &incoming_b64)
            .unwrap_err();
        assert!(err.contains("incoming_key_sha256"), "unexpected error: {}", err);
        assert_eq!(sidecar.store.leaf_count().unwrap(), 0);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn key_revocation_fields_and_bad_fingerprint() {
        let (sidecar, _client, _port, path) = start_sidecar();
        let fp = "a".repeat(64);
        let seq = sidecar
            .record_key_revocation(
                "hsm-key-v3",
                &fp,
                "STOLEN_KEY_PLAYBOOK_ACTIVATED",
                "admin-7",
                "LOCAL_NODE_ISOLATION_AND_PURGE",
            )
            .unwrap();
        let leaf = sidecar.store.leaf(seq).unwrap();
        assert_eq!(leaf["event"], "KEY_REVOCATION");
        assert_eq!(leaf["compromised_key_id"], "hsm-key-v3");
        assert_eq!(leaf["compromised_key_sha256"], fp);
        assert_eq!(leaf["reason"], "STOLEN_KEY_PLAYBOOK_ACTIVATED");
        assert_eq!(leaf["revoking_admin_identity"], "admin-7");
        assert_eq!(leaf["containment_action"], "LOCAL_NODE_ISOLATION_AND_PURGE");
        // Uppercase hex and short strings are refused: the auditor
        // matches the fingerprint exactly, so it must be canonical.
        assert!(sidecar
            .record_key_revocation("hsm-key-v3", &"A".repeat(64), "r", "a", "c")
            .is_err());
        assert!(sidecar
            .record_key_revocation("hsm-key-v3", "abc", "r", "a", "c")
            .is_err());
        assert!(sidecar
            .record_key_revocation("hsm-key-v3", &fp, "", "a", "c")
            .is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn governance_recorders_enqueue_witness_events() {
        // The three HTTP recorders publish their governance
        // event at record time: one outbox row per backend
        // per event, plus the event skeleton. The chain links
        // stay null until an event is actually published.
        let store_path = format!(
            "/tmp/il2_rs_gov_event_{}.db",
            uuid::Uuid::new_v4().simple()
        );
        let mut sc = Sidecar::new(
            "http://127.0.0.1:1",
            &store_path,
            "sidecar-01",
            "test-policy",
        )
        .unwrap();
        sc.keystore = Some(std::sync::Arc::from(Box::new(
            crate::keystore::SoftwareKeyStore::from_seed([0x33; 32], "test-keystore"),
        ) as Box<dyn crate::keystore::KeyStore>));
        sc.operators.insert(
            "operator-1".to_string(),
            ed25519_dalek::SigningKey::from_bytes(&[0x42; 32])
                .verifying_key()
                .to_bytes(),
        );
        sc.witness_backends = vec![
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
        sc.witness_required = 2;
        let seq_rev = sc
            .record_key_revocation(
                "hsm-key-v3",
                &"c4".repeat(32),
                "key lost",
                "admin-1",
                "deny",
            )
            .unwrap();
        let pub_a = [0xA1u8; 32];
        let fp_a = sha256_hex(&pub_a);
        let id_a = "a".repeat(64);
        let sig_add = op_sig_add(
            &id_a,
            &crate::base64_encode(&pub_a),
            &fp_a,
            "operator-1",
            "peer joined",
        );
        let seq_add = sc
            .record_node_added(
                &id_a,
                &crate::base64_encode(&pub_a),
                &fp_a,
                "operator-1",
                "peer joined",
                &sig_add,
                crate::crypto::ALG_ED25519,
                &Value::Null,
            )
            .unwrap();
        let sig_rm = op_sig_remove(&id_a, &fp_a, "operator-1", "peer left");
        let seq_rm = sc
            .record_node_removed(&id_a, "operator-1", "peer left", &sig_rm, crate::crypto::ALG_ED25519, &Value::Null)
            .unwrap();
        // Three events, two backends each: six rows, all
        // kind event_witness, keyed by event + leaf seq.
        let claimed = sc
            .store
            .claim_due_outbox(crate::store::now_unix(), 20)
            .unwrap();
        assert_eq!(claimed.len(), 6);
        let mut keys: Vec<String> = claimed
            .iter()
            .map(|r| {
                assert_eq!(r.kind, crate::outbox::KIND_EVENT_WITNESS);
                let p: serde_json::Value =
                    serde_json::from_str(&r.payload_json).unwrap();
                p["event_key"].as_str().unwrap().to_string()
            })
            .collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                format!("KEY_REVOCATION:{}", seq_rev),
                format!("KEY_REVOCATION:{}", seq_rev),
                format!("NODE_ADDED:{}", seq_add),
                format!("NODE_ADDED:{}", seq_add),
                format!("NODE_REMOVED:{}", seq_rm),
                format!("NODE_REMOVED:{}", seq_rm),
            ]
        );
        // The skeletons are in place, required 2, chain
        // links null until the first event publishes.
        for key in [
            format!("KEY_REVOCATION:{}", seq_rev),
            format!("NODE_ADDED:{}", seq_add),
            format!("NODE_REMOVED:{}", seq_rm),
        ] {
            let (_, receipt) = sc.store.event_receipt(&key).unwrap().unwrap();
            let skel: serde_json::Value =
                serde_json::from_str(&receipt).unwrap();
            assert_eq!(skel["required_witnesses"], 2);
            assert!(skel["previous_witness_hash"].is_null());
        }
        let _ = std::fs::remove_file(&store_path);
    }

    #[test]
    fn key_events_force_checkpoint_anchor() {
        // Same wiring as critical_leaf_forces_checkpoint_anchor:
        // a KEY_ROTATION leaf must force a TSA-stamped checkpoint
        // covering it, without waiting for the next epoch boundary.
        let (sidecar, _client, _port, path) = start_sidecar_with_drivers();
        let anchor_sidecar = Arc::clone(&sidecar);
        sidecar.store.set_commit_hook(Box::new(move |event, _count, _root| {
            anchor_sidecar.anchor_after_critical_leaf(event);
        }));
        let ks_pub = sidecar.keystore.as_ref().unwrap().public_key();
        let retiring_fp = sha256_hex(&ks_pub);
        let inc_signing = ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]);
        let inc_pub = inc_signing.verifying_key().to_bytes();
        let (seq, _) = sidecar
            .record_key_rotation(
                "test-keystore-v2",
                &retiring_fp,
                &sha256_hex(&inc_pub),
                &crate::base64_encode(&inc_pub),
            )
            .unwrap();
        let head = poll_checkpoint_at_least(&sidecar, (seq + 1) as u64)
            .expect("no forced checkpoint after KEY_ROTATION leaf");
        assert_eq!(head["leaf_count"], seq as u64 + 1);
        assert!(head.get("timestamp_token").is_some());
        // A KEY_REVOCATION on the same node forces its own cut
        // (the rate limiter coalesces it into a delayed cut, so
        // the poll waits it out).
        let seq2 = sidecar
            .record_key_revocation(
                "hsm-key-v3",
                &"b".repeat(64),
                "STOLEN_KEY_PLAYBOOK_ACTIVATED",
                "admin-7",
                "LOCAL_NODE_ISOLATION_AND_PURGE",
            )
            .unwrap();
        let head2 = poll_checkpoint_at_least(&sidecar, (seq2 + 1) as u64)
            .expect("no forced checkpoint after KEY_REVOCATION leaf");
        assert_eq!(head2["leaf_count"], seq2 as u64 + 1);
        assert!(head2.get("timestamp_token").is_some());
        drop(sidecar);
        let _ = std::fs::remove_file(&path);
    }

    /// Sign a membership mutation payload over its canonical
    /// bytes with a test operator key, the way an operator
    /// would. Returns base64. The 0x42 key is "operator-1"
    /// (registered by `start_sidecar_with_drivers`); any
    /// other seed signs as an unknown key.
    fn op_sign_key(seed: u8, payload: &Value) -> String {
        use ed25519_dalek::Signer as _;
        let canonical =
            crate::merkle::canonical_bytes(&crate::merkle::cval_from_json(payload));
        let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let sig = sk.sign(&canonical);
        crate::base64_encode(&sig.to_bytes())
    }

    fn op_sign(payload: &Value) -> String {
        op_sign_key(0x42, payload)
    }

    /// Build the multi-sig list for a mutation payload: each
    /// signer signs the base payload plus THEIR algorithm id
    /// (the verifier inserts each signer's id in turn, so the
    /// list entries carry it too). The returned Value is the
    /// `operator_signatures_b64` array the endpoints take.
    fn op_sigs(payload_base: &Value, signers: &[(&str, u8)]) -> Value {
        let entries: Vec<Value> = signers
            .iter()
            .map(|(id, seed)| {
                let mut payload = payload_base.clone();
                if let Value::Object(map) = &mut payload {
                    map.insert(
                        "operator_algorithm_id".to_string(),
                        Value::String("ed25519".to_string()),
                    );
                }
                json!({
                    "operator_id": id,
                    "signature_b64": op_sign_key(*seed, &payload),
                    "operator_algorithm_id": "ed25519",
                })
            })
            .collect();
        Value::Array(entries)
    }

    /// The pubkey (and its fingerprint) of a test operator
    /// seed key.
    fn op_pub(seed: u8) -> ([u8; 32], String) {
        let pubkey = ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes();
        let fp = sha256_hex(&pubkey);
        (pubkey, fp)
    }

    fn op_sig_add(
        node_id: &str,
        pub_b64: &str,
        fp: &str,
        by: &str,
        reason: &str,
    ) -> String {
        op_sign(&json!({
            "added_by": by,
            "event": "NODE_ADDED",
            "node_id_hex": node_id,
            "public_key_b64": pub_b64,
            "public_key_sha256": fp,
            "reason": reason,
            "operator_algorithm_id": "ed25519",
        }))
    }

    fn op_sig_remove(node_id: &str, fp: &str, by: &str, reason: &str) -> String {
        op_sign(&json!({
            "event": "NODE_REMOVED",
            "node_id_hex": node_id,
            "public_key_sha256": fp,
            "reason": reason,
            "removed_by": by,
            "operator_algorithm_id": "ed25519",
        }))
    }

    fn op_sig_snapshot(
        members: &[(String, String)],
        added: &[String],
        removed: &[String],
        by: &str,
        reason: &str,
    ) -> String {
        let mut members_sorted = members.to_vec();
        members_sorted.sort();
        let mut added_sorted = added.to_vec();
        added_sorted.sort();
        let mut removed_sorted = removed.to_vec();
        removed_sorted.sort();
        let members_json: Vec<Value> = members_sorted
            .iter()
            .map(|(id, fp)| json!({"node_id_hex": id, "public_key_sha256": fp}))
            .collect();
        op_sign(&json!({
            "change": {"added": added_sorted, "removed": removed_sorted},
            "changed_by": by,
            "event": "QUORUM_MEMBERSHIP_CHANGED",
            "members": members_json,
            "reason": reason,
            "operator_algorithm_id": "ed25519",
        }))
    }

    #[test]
    fn membership_add_remove_snapshot() {
        // NODE_ADDED records the leaf with its hash binding; a
        // duplicate add and a pubkey bound to another node are
        // refused; NODE_REMOVED names the key it removes; a
        // QUORUM_MEMBERSHIP_CHANGED snapshot must match the
        // walked set and the delta since genesis.
        let (sidecar, _client, _port, path) = start_sidecar_with_drivers();
        let pub_a = [0xA1u8; 32];
        let fp_a = sha256_hex(&pub_a);
        let id_a = "a".repeat(64);
        let sig_add = op_sig_add(
            &id_a,
            &crate::base64_encode(&pub_a),
            &fp_a,
            "operator-1",
            "peer-a joins the fleet",
        );
        let seq_add = sidecar
            .record_node_added(
                &id_a,
                &crate::base64_encode(&pub_a),
                &fp_a,
                "operator-1",
                "peer-a joins the fleet",
                &sig_add,
                crate::crypto::ALG_ED25519,
                &Value::Null,
            )
            .unwrap();
        let leaf = sidecar.store.leaf(seq_add).unwrap();
        assert_eq!(leaf["event"], "NODE_ADDED");
        assert_eq!(leaf["node_id_hex"], id_a);
        assert_eq!(leaf["public_key_sha256"], fp_a);
        assert_eq!(leaf["operator_signature_b64"], sig_add);
        // Duplicate add refused.
        let err = sidecar
            .record_node_added(
                &id_a,
                &crate::base64_encode(&pub_a),
                &fp_a,
                "operator-1",
                "again",
                &op_sig_add(
                    &id_a,
                    &crate::base64_encode(&pub_a),
                    &fp_a,
                    "operator-1",
                    "again",
                ),
                crate::crypto::ALG_ED25519,
                &Value::Null,
            )
            .unwrap_err();
        assert!(err.contains("already an active member"), "{}", err);
        // Same pubkey under a different node id refused.
        let err = sidecar
            .record_node_added(
                &"b".repeat(64),
                &crate::base64_encode(&pub_a),
                &fp_a,
                "operator-1",
                "key reuse",
                &op_sig_add(
                    &"b".repeat(64),
                    &crate::base64_encode(&pub_a),
                    &fp_a,
                    "operator-1",
                    "key reuse",
                ),
                crate::crypto::ALG_ED25519,
                &Value::Null,
            )
            .unwrap_err();
        assert!(err.contains("already bound"), "{}", err);
        // Wrong hash binding refused.
        let err = sidecar
            .record_node_added(
                &"c".repeat(64),
                &crate::base64_encode(&pub_a),
                &"0".repeat(64),
                "operator-1",
                "wrong fp",
                &op_sig_add(
                    &"c".repeat(64),
                    &crate::base64_encode(&pub_a),
                    &"0".repeat(64),
                    "operator-1",
                    "wrong fp",
                ),
                crate::crypto::ALG_ED25519,
                &Value::Null,
            )
            .unwrap_err();
        assert!(err.contains("does not match"), "{}", err);
        // Removal of a node that was never added refused (the
        // walk fires before the signature check; the empty
        // signature is never reached).
        let err = sidecar
            .record_node_removed(&"d".repeat(64), "operator-1", "nope", "", crate::crypto::ALG_ED25519, &Value::Null)
            .unwrap_err();
        assert!(err.contains("not an active member"), "{}", err);
        // Snapshot BEFORE the removal: members = [a], delta = [a].
        let seq_snap = sidecar
            .record_membership_changed(
                &[(id_a.clone(), fp_a.clone())],
                &[id_a.clone()],
                &[],
                "operator-1",
                "ratify admission of peer-a",
                &op_sig_snapshot(
                    &[(id_a.clone(), fp_a.clone())],
                    &[id_a.clone()],
                    &[],
                    "operator-1",
                    "ratify admission of peer-a",
                ),
                crate::crypto::ALG_ED25519,
                &Value::Null,
            )
            .unwrap();
        let snap = sidecar.store.leaf(seq_snap).unwrap();
        assert_eq!(snap["event"], "QUORUM_MEMBERSHIP_CHANGED");
        assert_eq!(snap["members"][0]["node_id_hex"], id_a);
        // A snapshot that disagrees with the walked set is refused.
        let err = sidecar
            .record_membership_changed(
                &[],
                &[],
                &[],
                "operator-1",
                "empty",
                &op_sig_snapshot(&[], &[], &[], "operator-1", "empty"),
                crate::crypto::ALG_ED25519,
                &Value::Null,
            )
            .unwrap_err();
        assert!(err.contains("snapshot mismatch"), "{}", err);
        // Removal records the pubkey hash from the active record.
        let seq_rm = sidecar
            .record_node_removed(
                &id_a,
                "operator-1",
                "peer-a decommissioned",
                &op_sig_remove(&id_a, &fp_a, "operator-1", "peer-a decommissioned"),
                crate::crypto::ALG_ED25519,
                &Value::Null,
            )
            .unwrap();
        let rm = sidecar.store.leaf(seq_rm).unwrap();
        assert_eq!(rm["event"], "NODE_REMOVED");
        assert_eq!(rm["public_key_sha256"], fp_a);
        // Snapshot AFTER the removal: members = [], delta = [a] removed.
        let seq_snap2 = sidecar
            .record_membership_changed(
                &[],
                &[],
                &[id_a.clone()],
                "operator-1",
                "ratify removal of peer-a",
                &op_sig_snapshot(
                    &[],
                    &[],
                    &[id_a.clone()],
                    "operator-1",
                    "ratify removal of peer-a",
                ),
                crate::crypto::ALG_ED25519,
                &Value::Null,
            )
            .unwrap();
        let snap2 = sidecar.store.leaf(seq_snap2).unwrap();
        assert_eq!(snap2["change"]["removed"][0], id_a);
        // A delta claim that disagrees with the leaves since the
        // last snapshot is refused.
        let err = sidecar
            .record_membership_changed(
                &[],
                &[id_a.clone()],
                &[],
                "operator-1",
                "wrong delta",
                &op_sig_snapshot(
                    &[],
                    &[id_a.clone()],
                    &[],
                    "operator-1",
                    "wrong delta",
                ),
                crate::crypto::ALG_ED25519,
                &Value::Null,
            )
            .unwrap_err();
        assert!(err.contains("change mismatch"), "{}", err);
        drop(sidecar);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn membership_leaf_forces_checkpoint_anchor() {
        // A NODE_ADDED leaf forces a TSA-stamped checkpoint
        // covering it, like the other critical leaves.
        let (sidecar, _client, _port, path) = start_sidecar_with_drivers();
        let anchor_sidecar = Arc::clone(&sidecar);
        sidecar.store.set_commit_hook(Box::new(move |event, _count, _root| {
            anchor_sidecar.anchor_after_critical_leaf(event);
        }));
        let pub_a = [0xA1u8; 32];
        let seq = sidecar
            .record_node_added(
                &"a".repeat(64),
                &crate::base64_encode(&pub_a),
                &sha256_hex(&pub_a),
                "operator-1",
                "peer-a joins the fleet",
                &op_sig_add(
                    &"a".repeat(64),
                    &crate::base64_encode(&pub_a),
                    &sha256_hex(&pub_a),
                    "operator-1",
                    "peer-a joins the fleet",
                ),
                crate::crypto::ALG_ED25519,
                &Value::Null,
            )
            .unwrap();
        let head = poll_checkpoint_at_least(&sidecar, (seq + 1) as u64)
            .expect("no forced checkpoint after NODE_ADDED leaf");
        assert_eq!(head["leaf_count"], seq as u64 + 1);
        assert!(head.get("timestamp_token").is_some());
        drop(sidecar);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn membership_endpoints_round_trip() {
        let (sidecar, client, _port, path) = start_sidecar_with_drivers();
        let pub_a = [0xA1u8; 32];
        let fp_a = sha256_hex(&pub_a);
        let id_a = "a".repeat(64);
        // Add over HTTP: 201 + the leaf is in the spine.
        let (status, _, body) = client.post(
            "/audit/node-added",
            &serde_json::to_string(&json!({
                "node_id_hex": id_a,
                "public_key_b64": crate::base64_encode(&pub_a),
                "public_key_sha256": fp_a,
                "added_by": "operator-1",
                "reason": "peer-a joins the fleet",
                "operator_signature_b64": op_sig_add(
                    &id_a,
                    &crate::base64_encode(&pub_a),
                    &fp_a,
                    "operator-1",
                    "peer-a joins the fleet",
                ),
            }))
            .unwrap(),
            None,
        );
        assert_eq!(status, 201);
        let v: Value = serde_json::from_slice(&body).unwrap();
        let seq = v["leaf_seq"].as_u64().unwrap() as usize;
        assert_eq!(sidecar.store.leaf(seq).unwrap()["event"], "NODE_ADDED");
        // An unsigned add over HTTP is a 400, and nothing is
        // appended.
        let count_before = sidecar.store.leaf_count().unwrap();
        let (status, _, _) = client.post(
            "/audit/node-added",
            &serde_json::to_string(&json!({
                "node_id_hex": "e".repeat(64),
                "public_key_b64": crate::base64_encode(&pub_a),
                "public_key_sha256": fp_a,
                "added_by": "operator-1",
                "reason": "unsigned",
            }))
            .unwrap(),
            None,
        );
        assert_eq!(status, 400);
        assert_eq!(sidecar.store.leaf_count().unwrap(), count_before);
        // A bad signature over HTTP is a 400 too (signed with
        // a key that is not the operator's).
        let (status, _, _) = client.post(
            "/audit/node-added",
            &serde_json::to_string(&json!({
                "node_id_hex": "e".repeat(64),
                "public_key_b64": crate::base64_encode(&pub_a),
                "public_key_sha256": fp_a,
                "added_by": "operator-1",
                "reason": "forged",
                "operator_signature_b64": op_sign_key(0x99, &json!({
                    "added_by": "operator-1",
                    "event": "NODE_ADDED",
                    "node_id_hex": "e".repeat(64),
                    "public_key_b64": crate::base64_encode(&pub_a),
                    "public_key_sha256": fp_a,
                    "reason": "forged",
                })),
            }))
            .unwrap(),
            None,
        );
        assert_eq!(status, 400);
        assert_eq!(sidecar.store.leaf_count().unwrap(), count_before);
        // A bad add over HTTP is a 400, and nothing is appended.
        let (status, _, _) = client.post(
            "/audit/node-added",
            &serde_json::to_string(&json!({
                "node_id_hex": id_a,
                "public_key_b64": crate::base64_encode(&pub_a),
                "public_key_sha256": fp_a,
                "added_by": "operator-1",
                "reason": "duplicate",
                "operator_signature_b64": op_sig_add(
                    &id_a,
                    &crate::base64_encode(&pub_a),
                    &fp_a,
                    "operator-1",
                    "duplicate",
                ),
            }))
            .unwrap(),
            None,
        );
        assert_eq!(status, 400);
        assert_eq!(sidecar.store.leaf_count().unwrap(), count_before);
        // Snapshot over HTTP: 201.
        let (status, _, _) = client.post(
            "/audit/membership-changed",
            &serde_json::to_string(&json!({
                "members": [{"node_id_hex": id_a, "public_key_sha256": fp_a}],
                "change": {"added": [id_a], "removed": []},
                "changed_by": "operator-1",
                "reason": "ratify admission of peer-a",
                "operator_signature_b64": op_sig_snapshot(
                    &[(id_a.clone(), fp_a.clone())],
                    &[id_a.clone()],
                    &[],
                    "operator-1",
                    "ratify admission of peer-a",
                ),
            }))
            .unwrap(),
            None,
        );
        assert_eq!(status, 201);
        // Removal over HTTP: 201.
        let (status, _, _) = client.post(
            "/audit/node-removed",
            &serde_json::to_string(&json!({
                "node_id_hex": id_a,
                "removed_by": "operator-1",
                "reason": "peer-a decommissioned",
                "operator_signature_b64": op_sig_remove(
                    &id_a, &fp_a, "operator-1", "peer-a decommissioned",
                ),
            }))
            .unwrap(),
            None,
        );
        assert_eq!(status, 201);
        drop(sidecar);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn operator_signature_golden_cross_track() {
        // Item 3b: the operator signature over a fixed NODE_ADDED
        // payload, pinned cross-track with Python
        // (test_il2_operator_trust.py). The Rust canonical bytes
        // must be byte-identical to Python's, or this fails.
        let pub_a = [0xA1u8; 32];
        let fp_a = sha256_hex(&pub_a);
        let id_a = "a1".repeat(32);
        let sig = op_sig_add(
            &id_a,
            &crate::base64_encode(&pub_a),
            &fp_a,
            "operator-1",
            "peer joined",
        );
        assert_eq!(
            sig,
            "LrP6mKJ7Iz5o1UuvDv0sYsDiYXHgaGh1ErgobOoY25RUwM7fWeGEomCM74aqHSRJyo9R6DpB6oFNXMGbPwzjCA=="
        );
        // And the recorder accepts that exact signature and
        // stores it on the leaf.
        let (sidecar, _client, _port, path) = start_sidecar_with_drivers();
        let seq = sidecar
            .record_node_added(
                &id_a,
                &crate::base64_encode(&pub_a),
                &fp_a,
                "operator-1",
                "peer joined",
                &sig,
                crate::crypto::ALG_ED25519,
                &Value::Null,
            )
            .unwrap();
        let leaf = sidecar.store.leaf(seq).unwrap();
        assert_eq!(leaf["operator_signature_b64"], sig);
        drop(sidecar);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn operator_signature_refusals() {
        // Item 3b: an unsigned add, a bad signature, and an
        // unknown operator are all refused with nothing
        // appended. A sidecar with no operator set refuses
        // everything too.
        let (sidecar, _client, _port, path) = start_sidecar_with_drivers();
        let pub_a = [0xA1u8; 32];
        let fp_a = sha256_hex(&pub_a);
        let id_a = "a".repeat(64);
        let count_before = sidecar.store.leaf_count().unwrap();
        // Unsigned.
        let err = sidecar
            .record_node_added(
                &id_a,
                &crate::base64_encode(&pub_a),
                &fp_a,
                "operator-1",
                "unsigned",
                "",
                crate::crypto::ALG_ED25519,
                &Value::Null,
            )
            .unwrap_err();
        assert!(err.contains("no operator signature"), "{}", err);
        // Bad signature (signed with a key that is not the
        // operator's).
        let err = sidecar
            .record_node_added(
                &id_a,
                &crate::base64_encode(&pub_a),
                &fp_a,
                "operator-1",
                "forged",
                &op_sign_key(
                    0x99,
                    &json!({
                        "added_by": "operator-1",
                        "event": "NODE_ADDED",
                        "node_id_hex": id_a,
                        "public_key_b64": crate::base64_encode(&pub_a),
                        "public_key_sha256": fp_a,
                        "reason": "forged",
                    }),
                ),
                crate::crypto::ALG_ED25519,
                &Value::Null,
            )
            .unwrap_err();
        assert!(err.contains("does not verify"), "{}", err);
        // Unknown operator.
        let err = sidecar
            .record_node_added(
                &id_a,
                &crate::base64_encode(&pub_a),
                &fp_a,
                "mallory",
                "impostor",
                &op_sign(&json!({
                    "added_by": "mallory",
                    "event": "NODE_ADDED",
                    "node_id_hex": id_a,
                    "public_key_b64": crate::base64_encode(&pub_a),
                    "public_key_sha256": fp_a,
                    "reason": "impostor",
                })),
                crate::crypto::ALG_ED25519,
                &Value::Null,
            )
            .unwrap_err();
        assert!(err.contains("not a configured operator"), "{}", err);
        assert_eq!(sidecar.store.leaf_count().unwrap(), count_before);
        drop(sidecar);
        let _ = std::fs::remove_file(&path);
        // No operator set at all: a sidecar built without
        // going through the test helper refuses everything.
        let store_path =
            format!("/tmp/il2_rs_noop_{}.db", uuid::Uuid::new_v4().simple());
        let bare = Sidecar::new(
            "http://127.0.0.1:1",
            &store_path,
            "sidecar-01",
            "unregistered",
        )
        .unwrap();
        let err = bare
            .record_node_added(
                &id_a,
                &crate::base64_encode(&pub_a),
                &fp_a,
                "operator-1",
                "no operators",
                &op_sign(&json!({
                    "added_by": "operator-1",
                    "event": "NODE_ADDED",
                    "node_id_hex": id_a,
                    "public_key_b64": crate::base64_encode(&pub_a),
                    "public_key_sha256": fp_a,
                    "reason": "no operators",
                })),
                crate::crypto::ALG_ED25519,
                &Value::Null,
            )
            .unwrap_err();
        assert!(err.contains("no operator set configured"), "{}", err);
        drop(bare);
        let _ = std::fs::remove_file(&store_path);
    }

    #[test]
    fn operator_threshold_rotation_revocation() {
        // Signed operator authorization: three operators
        // (seeds 0x42, 0x43, 0x44), threshold 2.
        let (sidecar, client, _port, path) =
            start_sidecar_with_operators(&[("operator-1", 0x42), ("operator-2", 0x43), ("operator-3", 0x44)], 2);
        let count_before = sidecar.store.leaf_count().unwrap();
        let pub_a = [0xA1u8; 32];
        let fp_a = sha256_hex(&pub_a);
        let id_a = "a".repeat(64);        let add_base = json!({
            "added_by": "operator-1",
            "event": "NODE_ADDED",
            "node_id_hex": id_a,
            "public_key_b64": crate::base64_encode(&pub_a),
            "public_key_sha256": fp_a,
            "reason": "peer joins",
        });
        // One legacy signature is not enough at threshold 2.
        let err = sidecar
            .record_node_added(
                &id_a,
                &crate::base64_encode(&pub_a),
                &fp_a,
                "operator-1",
                "peer joins",
                &op_sign(&{
                    let mut p = add_base.clone();
                    if let Value::Object(m) = &mut p {
                        m.insert(
                            "operator_algorithm_id".to_string(),
                            Value::String("ed25519".to_string()),
                        );
                    }
                    p
                }),
                crate::crypto::ALG_ED25519,
                &Value::Null,
            )
            .unwrap_err();
        assert!(
            err.contains("needs 2 distinct signatures, got 1 (operator-1)"),
            "{}",
            err
        );
        // Two signatures pass. The leaf carries the full list
        // (sorted by operator id) plus the legacy fields equal
        // to the first (lowest-id) signer's signature.
        let sigs = op_sigs(&add_base, &[("operator-1", 0x42), ("operator-2", 0x43)]);
        let seq_add = sidecar
            .record_node_added(
                &id_a,
                &crate::base64_encode(&pub_a),
                &fp_a,
                "operator-1",
                "peer joins",
                "",
                "",
                &sigs,
            )
            .unwrap();
        let leaf = sidecar.store.leaf(seq_add).unwrap();
        assert_eq!(leaf["event"], "NODE_ADDED");
        assert_eq!(leaf["operator_signatures_b64"].as_array().unwrap().len(), 2);
        assert_eq!(leaf["operator_signatures_b64"][0]["operator_id"], "operator-1");
        assert_eq!(leaf["operator_signatures_b64"][1]["operator_id"], "operator-2");
        assert_eq!(
            leaf["operator_signature_b64"],
            leaf["operator_signatures_b64"][0]["signature_b64"]
        );
        assert_eq!(leaf["operator_algorithm_id"], "ed25519");
        // A duplicate operator id in the list is refused.
        let dup = op_sigs(&add_base, &[("operator-1", 0x42), ("operator-1", 0x42)]);
        let err = sidecar
            .record_node_added(
                &"b".repeat(64),
                &crate::base64_encode(&pub_a),
                &fp_a,
                "operator-1",
                "dup",
                "",
                "",
                &dup,
            )
            .unwrap_err();
        assert!(err.contains("duplicate operator signature for operator-1"), "{}", err);
        // One good signature plus one that does not verify
        // (operator-2's entry signed with the wrong key)
        // counts as one, not two. The signed payload must
        // match the call's arguments, or neither signature
        // verifies at all.
        let mixed_base = json!({
            "added_by": "operator-1",
            "event": "NODE_ADDED",
            "node_id_hex": "b".repeat(64),
            "public_key_b64": crate::base64_encode(&pub_a),
            "public_key_sha256": fp_a,
            "reason": "mixed",
        });
        let mixed = op_sigs(&mixed_base, &[("operator-1", 0x42), ("operator-2", 0x99)]);
        let err = sidecar
            .record_node_added(
                &"b".repeat(64),
                &crate::base64_encode(&pub_a),
                &fp_a,
                "operator-1",
                "mixed",
                "",
                "",
                &mixed,
            )
            .unwrap_err();
        assert!(
            err.contains("needs 2 distinct signatures, got 1 (operator-1)"),
            "{}",
            err
        );
        // Rotation: operator-3 (seed 0x44) rotates to a fresh
        // key (seed 0x45), authorized by operator-1 + 2.
        let (_op3_pub, op3_fp) = op_pub(0x44);
        let (new_pub, new_fp) = op_pub(0x45);
        let rot_base = json!({
            "event": "OPERATOR_KEY_ROTATED",
            "new_public_key_b64": crate::base64_encode(&new_pub),
            "new_public_key_sha256": new_fp,
            "old_public_key_sha256": op3_fp,
            "operator_id": "operator-3",
            "reason": "key hygiene",
            "rotated_by": "operator-1",
        });
        let rot_sigs = op_sigs(&rot_base, &[("operator-1", 0x42), ("operator-2", 0x43)]);
        let seq_rot = sidecar
            .record_operator_rotated(
                "operator-3",
                &crate::base64_encode(&new_pub),
                &new_fp,
                "operator-1",
                "key hygiene",
                "",
                "",
                &rot_sigs,
            )
            .unwrap();
        let rot = sidecar.store.leaf(seq_rot).unwrap();
        assert_eq!(rot["event"], "OPERATOR_KEY_ROTATED");
        assert_eq!(rot["old_public_key_sha256"], op3_fp);
        assert_eq!(rot["new_public_key_sha256"], new_fp);
        // Operator-3's current key from here on is seed 0x45.
        let (cur_pub, cur_fp) = op_pub(0x45);
        // The rotating operator's own signature does not
        // count: operator-3 + operator-1 is only one valid
        // signature once the subject is excluded. The
        // payload names the CURRENT key (seed 0x45) as the
        // old key and a fresh key (seed 0x46) as the new
        // one, so both signatures verify and only the
        // exclusion thins the count to one.
        let (new2_pub, new2_fp) = op_pub(0x46);
        let self_base = json!({
            "event": "OPERATOR_KEY_ROTATED",
            "new_public_key_b64": crate::base64_encode(&new2_pub),
            "new_public_key_sha256": new2_fp,
            "old_public_key_sha256": cur_fp,
            "operator_id": "operator-3",
            "reason": "self rotation",
            "rotated_by": "operator-1",
        });
        let self_sig = op_sigs(&self_base, &[("operator-3", 0x45), ("operator-1", 0x42)]);
        let err = sidecar
            .record_operator_rotated(
                "operator-3",
                &crate::base64_encode(&new2_pub),
                &new2_fp,
                "operator-1",
                "self rotation",
                "",
                "",
                &self_sig,
            )
            .unwrap_err();
        assert!(
            err.contains("needs 2 distinct signatures, got 1 (operator-1)"),
            "{}",
            err
        );
        // Rotating to the same key is a no-op and refused.
        let same_base = json!({
            "event": "OPERATOR_KEY_ROTATED",
            "new_public_key_b64": crate::base64_encode(&cur_pub),
            "new_public_key_sha256": cur_fp,
            "old_public_key_sha256": cur_fp,
            "operator_id": "operator-3",
            "reason": "no-op",
            "rotated_by": "operator-1",
        });
        let same_sigs = op_sigs(&same_base, &[("operator-1", 0x42), ("operator-2", 0x43)]);
        let err = sidecar
            .record_operator_rotated(
                "operator-3",
                &crate::base64_encode(&cur_pub),
                &cur_fp,
                "operator-1",
                "no-op",
                "",
                "",
                &same_sigs,
            )
            .unwrap_err();
        assert!(err.contains("no-op rotation"), "{}", err);
        // The OLD operator-3 key no longer authorizes: an add
        // signed with it (+ operator-1) counts as one.
        let pub_b = [0xB1u8; 32];
        let fp_b = sha256_hex(&pub_b);
        let id_b = "b".repeat(64);
        let add_b = json!({
            "added_by": "operator-1",
            "event": "NODE_ADDED",
            "node_id_hex": id_b,
            "public_key_b64": crate::base64_encode(&pub_b),
            "public_key_sha256": fp_b,
            "reason": "peer-b joins",
        });
        let stale = op_sigs(&add_b, &[("operator-3", 0x44), ("operator-1", 0x42)]);
        let err = sidecar
            .record_node_added(
                &id_b,
                &crate::base64_encode(&pub_b),
                &fp_b,
                "operator-1",
                "peer-b joins",
                "",
                "",
                &stale,
            )
            .unwrap_err();
        assert!(
            err.contains("needs 2 distinct signatures, got 1 (operator-1)"),
            "{}",
            err
        );
        // The NEW operator-3 key authorizes.
        let fresh = op_sigs(&add_b, &[("operator-3", 0x45), ("operator-1", 0x42)]);
        sidecar
            .record_node_added(
                &id_b,
                &crate::base64_encode(&pub_b),
                &fp_b,
                "operator-1",
                "peer-b joins",
                "",
                "",
                &fresh,
            )
            .unwrap();
        // Revocation: operator-3 is revoked by operator-1 + 2.
        let rev_base = json!({
            "event": "OPERATOR_KEY_REVOKED",
            "operator_id": "operator-3",
            "public_key_sha256": cur_fp,
            "reason": "key compromised",
            "revoked_by": "operator-1",
        });
        let rev_sigs = op_sigs(&rev_base, &[("operator-1", 0x42), ("operator-2", 0x43)]);
        let seq_rev = sidecar
            .record_operator_revoked(
                "operator-3",
                &cur_fp,
                "operator-1",
                "key compromised",
                "",
                "",
                &rev_sigs,
            )
            .unwrap();
        let rev = sidecar.store.leaf(seq_rev).unwrap();
        assert_eq!(rev["event"], "OPERATOR_KEY_REVOKED");
        // A revoked key authorizes nothing, even with a good
        // second signature.
        let pub_c = [0xC1u8; 32];
        let fp_c = sha256_hex(&pub_c);
        let id_c = "c".repeat(64);
        let add_c = json!({
            "added_by": "operator-1",
            "event": "NODE_ADDED",
            "node_id_hex": id_c,
            "public_key_b64": crate::base64_encode(&pub_c),
            "public_key_sha256": fp_c,
            "reason": "peer-c joins",
        });
        let dead = op_sigs(&add_c, &[("operator-3", 0x45), ("operator-1", 0x42)]);
        let err = sidecar
            .record_node_added(
                &id_c,
                &crate::base64_encode(&pub_c),
                &fp_c,
                "operator-1",
                "peer-c joins",
                "",
                "",
                &dead,
            )
            .unwrap_err();
        assert!(
            err.contains("needs 2 distinct signatures, got 1 (operator-1)"),
            "{}",
            err
        );
        // Double revocation is refused.
        let err = sidecar
            .record_operator_revoked(
                "operator-3",
                &cur_fp,
                "operator-1",
                "again",
                "",
                "",
                &rev_sigs,
            )
            .unwrap_err();
        assert!(err.contains("already revoked"), "{}", err);
        // GET /audit/operators shows the effective set (no
        // operator-3), the revoked id, and the threshold.
        let (s, _, body) = client.get("/audit/operators");
        assert_eq!(s, 200);
        let ops: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(ops["threshold"], 2);
        assert!(ops["operators"].get("operator-1").is_some());
        assert!(ops["operators"].get("operator-2").is_some());
        assert!(ops["operators"].get("operator-3").is_none());
        assert_eq!(ops["revoked"][0], "operator-3");
        // Nothing was appended by the refusals: only the add,
        // the rotation, the second add, and the revocation.
        assert_eq!(
            sidecar.store.leaf_count().unwrap(),
            count_before + 4
        );
        drop(sidecar);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn evidence_bundle_binds_checkpoint_to_its_coverage() {
        let (sidecar, client, _port, path) = start_sidecar_with_drivers();
        let suspect = [0x22u8; 32];
        let suspect_hex = crate::merkle::hex32(&suspect);
        // One member joins, so the bundle's membership has a
        // pubkey the attestations can be checked against.
        // The member id is the hex of its pubkey bytes, so
        // the attester id in the records below names it.
        let pub_a = [0xA1u8; 32];
        let id_a = "a1".repeat(32);
        let (status, _, _) = client.post(
            "/audit/node-added",
            &serde_json::to_string(&json!({
                "node_id_hex": id_a,
                "public_key_b64": crate::base64_encode(&pub_a),
                "public_key_sha256": sha256_hex(&pub_a),
                "added_by": "operator-1",
                "reason": "peer-a joins the fleet",
                "operator_signature_b64": op_sig_add(
                    &id_a,
                    &crate::base64_encode(&pub_a),
                    &sha256_hex(&pub_a),
                    "operator-1",
                    "peer-a joins the fleet",
                ),
            }))
            .unwrap(),
            None,
        );
        assert_eq!(status, 201);
        // Checkpoint 0 covers only the NODE_ADDED leaf.
        // (Checkpoint seqs are SQLite rowids: the first
        // checkpoint is seq 1.)
        let (status, _, body) = client.post("/audit/checkpoint", "", None);
        assert_eq!(status, 201);
        let v: Value = serde_json::from_slice(&body).unwrap();
        let cp0 = v["checkpoint_seq"].as_i64().unwrap();
        // The bundle for checkpoint 0: the head, the member,
        // and nothing else — no manifest exists yet.
        let (status, _, body) = client.get(&format!("/audit/evidence?seq={}", cp0));
        assert_eq!(status, 200);
        let bundle: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(bundle["bundle_version"], 1);
        assert_eq!(bundle["checkpoint_seq"], cp0);
        assert_eq!(bundle["leaf_count"], 1);
        assert_eq!(bundle["checkpoint"]["leaf_count"], 1);
        assert_eq!(bundle["membership"].as_array().unwrap().len(), 1);
        assert_eq!(bundle["membership"][0]["node_id_hex"], id_a);
        assert_eq!(
            bundle["membership"][0]["public_key_b64"],
            crate::base64_encode(&pub_a)
        );
        assert_eq!(
            bundle["node_public_key_b64"],
            crate::base64_encode(&sidecar.keystore.as_ref().unwrap().public_key())
        );
        assert!(bundle["quarantine_manifests"].as_array().unwrap().is_empty());
        assert!(bundle["attestations"].as_array().unwrap().is_empty());
        // A quorum revocation for the suspect, with three
        // attestation records behind it — the same pieces
        // the gossip path records, assembled here directly.
        let qleaf_seq = sidecar
            .record_system(
                "QUARANTINED",
                json!({
                    "breach": "QUORUM_REVOCATION",
                    "suspect_node_id": suspect_hex,
                    "attestations": 3,
                    "needed": 3,
                }),
            )
            .unwrap();
        let manifest = crate::gossip::quorum_revocation_manifest(
            "sidecar-01",
            "test-policy",
            &suspect,
            3,
            3,
            qleaf_seq,
            1_700_000_000_000_000_000,
        );
        let signed = crate::gossip::sign_manifest(
            manifest,
            sidecar.keystore.as_ref().unwrap().as_ref(),
        )
        .unwrap();
        sidecar
            .store
            .record_quarantine_and_deny(&signed, &suspect, 0, 1_700_000_000_000_000_000)
            .unwrap();
        for (i, kind) in ["consistency", "probe_divergence", "bad_signature"]
            .iter()
            .enumerate()
        {
            // Roadmap 7 D1: the records carry freshness
            // (issued/expiry/seq/algorithm) so the batch
            // leaf written at the cut below can anchor them.
            let issued = 1_700_000_000_000_000_000 + i as u64;
            assert!(sidecar
                .store
                .attestation_record(
                    &[0xA1u8; 32],
                    &suspect,
                    kind,
                    "test attestation",
                    &[0x55u8; 64],
                    issued,
                    issued + 86_400_000_000_000,
                    i as u64 + 1,
                    1,
                    issued,
                )
                .unwrap());
        }
        // Checkpoint 1 covers the revocation leaf.
        let (status, _, body) = client.post("/audit/checkpoint", "", None);
        assert_eq!(status, 201);
        let v: Value = serde_json::from_slice(&body).unwrap();
        let cp1 = v["checkpoint_seq"].as_i64().unwrap();
        // Roadmap 7 D3: checkpoint 1 covers the revocation
        // leaf, the ATTESTATION_BATCH leaf anchoring the
        // three records above, and the earlier leaf.
        assert_eq!(v["checkpoint"]["leaf_count"], 3);
        // The bundle for checkpoint 0 is unchanged by the
        // later revocation: the binding is by coverage, not
        // by "everything known now".
        let (status, _, body) = client.get(&format!("/audit/evidence?seq={}", cp0));
        assert_eq!(status, 200);
        let bundle0: Value = serde_json::from_slice(&body).unwrap();
        assert!(bundle0["quarantine_manifests"].as_array().unwrap().is_empty());
        assert!(bundle0["attestations"].as_array().unwrap().is_empty());
        // The bundle for checkpoint 1 carries the manifest
        // and all three attestation records.
        let (status, _, body) = client.get(&format!("/audit/evidence?seq={}", cp1));
        assert_eq!(status, 200);
        let bundle1: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(bundle1["leaf_count"], 3);
        let manifests = bundle1["quarantine_manifests"].as_array().unwrap();
        assert_eq!(manifests.len(), 1);
        assert_eq!(manifests[0]["kind"], "quorum_revocation");
        assert_eq!(manifests[0]["quarantine_leaf_seq"], qleaf_seq);
        assert!(manifests[0].get("signature_b64").is_some());
        let atts = bundle1["attestations"].as_array().unwrap();
        assert_eq!(atts.len(), 3);
        assert!(atts.iter().all(|a| a["suspect_node_id_hex"] == suspect_hex));
        // Missing seq is a 400; an unknown checkpoint is a 404.
        let (status, _, _) = client.get("/audit/evidence");
        assert_eq!(status, 400);
        let (status, _, _) = client.get("/audit/evidence?seq=99");
        assert_eq!(status, 404);
        drop(sidecar);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn audit_export_packages_the_spine_for_cold_replay() {
        let (sidecar, client, _port, path) = start_sidecar_with_drivers();
        // An empty store exports nothing.
        let (status, _, body) = client.get("/audit/export");
        assert_eq!(status, 404);
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["error"], "no leaves to export");
        // One clean request: DECISION + MARKED leaves.
        let (s, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-export"),
        );
        assert_eq!(s, 200);
        let (status, _, body) = client.get("/audit/export");
        assert_eq!(status, 200);
        let pkg: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(pkg["package_version"], 1);
        assert_eq!(pkg["leaf_shape"], "rust");
        assert_eq!(pkg["node_id"], "sidecar-01");
        // No genesis was provisioned in the test harness, so
        // the export carries null + a warning naming it.
        assert!(pkg["genesis"].is_null());
        let warnings = pkg["export_warnings"].as_array().unwrap();
        assert!(warnings.iter().any(|w| w.as_str().unwrap().contains("genesis")));
        let leaves = pkg["leaves"].as_array().unwrap();
        assert_eq!(leaves.len(), 2);
        assert_eq!(leaves[0]["seq"], 0);
        assert_eq!(leaves[1]["seq"], 1);
        // The export cut a checkpoint first: the last head
        // covers the whole spine, and its root matches the
        // signed root the store reports.
        let checkpoints = pkg["checkpoints"].as_array().unwrap();
        assert!(!checkpoints.is_empty());
        let last = checkpoints.last().unwrap();
        assert_eq!(last["leaf_count"], 2);
        let (s, _, b) = client.get("/audit/root/signed");
        assert_eq!(s, 200);
        let root: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(root["root_hex"], {
            use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
            let decoded = B64.decode(last["root"].as_str().unwrap()).unwrap();
            crate::merkle::hex32(<&[u8; 32]>::try_from(decoded.as_slice()).unwrap())
        });
        // No second checkpoint yet, so no consistency proofs.
        assert!(pkg["consistency_proofs"].as_array().unwrap().is_empty());
        // The FakeTsa stamped the head, but no cert path was
        // configured, so the TSA section is mode none.
        assert_eq!(pkg["tsa"]["mode"], "none");
        assert!(pkg["tsa_tokens_by_seq"].as_object().unwrap().len() >= 1);
        // The key in force is the test keystore's key, and
        // attestations are raw records (null replay field).
        let ks_pub = crate::base64_encode(&sidecar.keystore.as_ref().unwrap().public_key());
        assert_eq!(pkg["node_public_key_b64"], ks_pub);
        assert_eq!(pkg["initial_checkpoint_pubkey_b64"], ks_pub);
        assert!(pkg["attestations"].is_null());
        assert!(pkg["attestation_records"].is_array());
        assert!(pkg["membership"].is_array());
        assert!(pkg["scope_pack"].is_null());
        assert!(pkg["exported_at_unix"].as_u64().unwrap() > 0);
        // OperatorFailure (frozen v1): the export carries a
        // failure_summary roll-up. The test harness holds no
        // failure records, so the projection is empty — but the
        // shape is present, the outbox totals are numbers, and
        // no pin is claimed (the sidecar writes no failures.json).
        assert_eq!(pkg["failure_summary"]["total"], 0);
        assert!(pkg["failure_summary"]["dropped"].is_u64());
        assert!(pkg["failure_summary"]["exhausted"].is_u64());
        assert!(pkg["failure_summary"]["failures_sha256"].is_null());
        assert!(pkg["failure_summary"]["by_code"].as_object().unwrap().is_empty());
        drop(sidecar);
        let _ = std::fs::remove_file(&path);
    }

    // Roadmap 8 D4a: POST /audit/outbox/retry re-drives an
    // EXHAUSTED row to PENDING (retry count reset, previous
    // error named) and refuses anything else.
    #[test]
    fn outbox_retry_re_drives_exhausted_rows() {
        let (sidecar, client, _port, path) = start_sidecar_with_drivers();
        // Arrange an EXHAUSTED witness row, as if publication
        // to Rekor failed past the retry budget.
        let payload = json!({
            "checkpoint_seq": 1,
            "backend_kind": "rekor",
            "node_id": "sidecar-01",
            "leaf_count": 2,
            "merkle_root_hex": "00",
            "algorithm_id": "ed25519",
        });
        let id = sidecar
            .store
            .enqueue_outbox(
                crate::outbox::KIND_WITNESS,
                "http://127.0.0.1:9/dead",
                &payload.to_string(),
                crate::store::now_unix(),
            )
            .unwrap();
        sidecar
            .store
            .mark_outbox(id, crate::outbox::STATUS_EXHAUSTED, Some("connection refused (test)"))
            .unwrap();
        // Re-drive: 200, back to PENDING, previous error named.
        let (s, _, b) = client.post(
            "/audit/outbox/retry",
            &format!("{{\"id\": {}}}", id),
            None,
        );
        assert_eq!(s, 200);
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["id"], id);
        assert_eq!(v["kind"], "witness");
        assert_eq!(v["status"], "PENDING");
        assert_eq!(v["previous_status"], "EXHAUSTED");
        assert_eq!(v["previous_last_error"], "connection refused (test)");
        // A PENDING row has nothing to re-drive: 400.
        let (s, _, _) = client.post(
            "/audit/outbox/retry",
            &format!("{{\"id\": {}}}", id),
            None,
        );
        assert_eq!(s, 400);
        // An unknown id 404s; a missing id 400s; garbage 400s.
        let (s, _, _) = client.post("/audit/outbox/retry", "{\"id\": 999999}", None);
        assert_eq!(s, 404);
        let (s, _, _) = client.post("/audit/outbox/retry", "{}", None);
        assert_eq!(s, 400);
        let (s, _, _) = client.post("/audit/outbox/retry", "not json", None);
        assert_eq!(s, 400);
        // The row is PENDING in the outbox view.
        let (s, _, b) = client.get("/audit/outbox");
        assert_eq!(s, 200);
        let ob: Value = serde_json::from_slice(&b).unwrap();
        assert!(ob["counts"].as_array().unwrap().iter().any(|c| {
            c["status"] == "PENDING" && c["count"].as_i64().unwrap() >= 1
        }));
        drop(sidecar);
        let _ = std::fs::remove_file(&path);
    }

    // Roadmap 8 D4b: an export whose checkpoint receipt is a
    // skeleton names the seq, the failed backend, and the
    // outbox row's last_error in export_warnings.
    #[test]
    fn export_names_skeleton_receipt_with_last_error() {
        let (sidecar, client, _port, path) = start_sidecar_with_drivers();
        let (s, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-skel"),
        );
        assert_eq!(s, 200);
        // Force a checkpoint, then pretend its witness receipt
        // never published (skeleton) and its Rekor row exhausted.
        let (s, _, b) = client.post("/audit/checkpoint", "", None);
        assert_eq!(s, 201);
        let cp: Value = serde_json::from_slice(&b).unwrap();
        let seq = cp["checkpoint_seq"].as_i64().unwrap();
        let skeleton = json!({
            "required_witnesses": 2,
            "successful_witnesses": [],
            "receipts": {},
            "witness_hash": "00",
            "previous_witness_hash": null,
        });
        sidecar
            .store
            .record_checkpoint_receipts(seq, None, Some(&skeleton.to_string()))
            .unwrap();
        let payload = json!({
            "checkpoint_seq": seq,
            "backend_kind": "rekor",
            "node_id": "sidecar-01",
            "leaf_count": 2,
            "merkle_root_hex": "00",
            "algorithm_id": "ed25519",
        });
        let id = sidecar
            .store
            .enqueue_outbox(
                crate::outbox::KIND_WITNESS,
                "http://127.0.0.1:9/dead",
                &payload.to_string(),
                crate::store::now_unix(),
            )
            .unwrap();
        sidecar
            .store
            .mark_outbox(id, crate::outbox::STATUS_EXHAUSTED, Some("connection refused (test)"))
            .unwrap();
        let (s, _, b) = client.get("/audit/export");
        assert_eq!(s, 200);
        let pkg: Value = serde_json::from_slice(&b).unwrap();
        let warnings = pkg["export_warnings"].as_array().unwrap();
        assert!(
            warnings.iter().any(|w| {
                let t = w.as_str().unwrap();
                t.contains(&format!(
                    "witness receipt for checkpoint {} is unpublished (skeleton)",
                    seq
                )) && t.contains("rekor failed: connection refused (test)")
            }),
            "warnings={:?}",
            warnings
        );
        drop(sidecar);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn audit_provenance_maps_the_store() {
        let (sidecar, client, _port, path) = start_sidecar_with_drivers();
        // Wire the commit hook exactly as main.rs does, so the
        // NODE_ADDED leaf forces a checkpoint covering it.
        let anchor_sidecar = Arc::clone(&sidecar);
        sidecar.store.set_commit_hook(Box::new(move |event, _count, _root| {
            anchor_sidecar.anchor_after_critical_leaf(event);
        }));
        // Empty store: no checkpoints, no nodes, no edges.
        let (status, _, body) = client.get("/audit/provenance");
        assert_eq!(status, 200);
        let g: Value = serde_json::from_slice(&body).unwrap();
        assert!(g["nodes"].as_array().unwrap().is_empty());
        assert!(g["edges"].as_array().unwrap().is_empty());
        // One clean request, then a forced checkpoint.
        let (s, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-prov"),
        );
        assert_eq!(s, 200);
        let (s, _, _) = client.post("/audit/checkpoint", "", None);
        assert_eq!(s, 201);
        // A membership add (a forced checkpoint follows it).
        let pub_a = [0xA1u8; 32];
        let fp_a = sha256_hex(&pub_a);
        let id_a = "a".repeat(64);
        let (status, _, body) = client.post(
            "/audit/node-added",
            &serde_json::to_string(&json!({
                "node_id_hex": id_a,
                "public_key_b64": crate::base64_encode(&pub_a),
                "public_key_sha256": fp_a,
                "added_by": "operator-1",
                "reason": "peer-a joins the fleet",
                "operator_signature_b64": op_sig_add(
                    &id_a,
                    &crate::base64_encode(&pub_a),
                    &fp_a,
                    "operator-1",
                    "peer-a joins the fleet",
                ),
            }))
            .unwrap(),
            None,
        );
        assert_eq!(status, 201);
        let v: Value = serde_json::from_slice(&body).unwrap();
        let add_seq = v["leaf_seq"].as_u64().unwrap();
        poll_checkpoint_at_least(&sidecar, 3)
            .expect("no forced checkpoint after NODE_ADDED leaf");
        let (status, _, body) = client.get("/audit/provenance");
        assert_eq!(status, 200);
        let g: Value = serde_json::from_slice(&body).unwrap();
        let nodes = g["nodes"].as_array().unwrap();
        let edges = g["edges"].as_array().unwrap();
        let ids: Vec<&str> = nodes
            .iter()
            .map(|n| n["id"].as_str().unwrap())
            .collect();
        // The checkpoint + its TSA token (FakeTsa stamps it) +
        // the membership event + the membership snapshot.
        assert!(ids.contains(&"checkpoint:1"));
        assert!(ids.contains(&"tsa:1:0"));
        assert!(ids.iter().any(|i| i.starts_with("event:NODE_ADDED:")));
        assert!(ids.iter().any(|i| i.starts_with("membership:")));
        // No witness backend is configured in the harness, so
        // no witness nodes at all -- the gap is visible.
        assert!(!nodes.iter().any(|n| n["kind"] == "witness_receipt"));
        let has_edge = |from: &str, to: &str, kind: &str| {
            edges
                .iter()
                .any(|e| e["from"] == from && e["to"] == to && e["kind"] == kind)
        };
        assert!(has_edge("checkpoint:1", "tsa:1:0", "anchored_by"));
        assert!(has_edge(
            "checkpoint:2",
            &format!("event:NODE_ADDED:{}", add_seq),
            "covers"
        ));
        assert!(edges.iter().any(|e| e["kind"] == "covers"
            && e["to"].as_str().unwrap().starts_with("membership:")));
        drop(sidecar);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn key_endpoints_round_trip() {
        let (sidecar, client, _port, path) = start_sidecar_with_drivers();
        let ks_pub = sidecar.keystore.as_ref().unwrap().public_key();
        let retiring_fp = sha256_hex(&ks_pub);
        // Revocation over HTTP: 201 + the leaf is in the spine.
        let (status, _, body) = client.post(
            "/audit/key-revocation",
            &serde_json::to_string(&json!({
                "compromised_key_id": "hsm-key-v3",
                "compromised_key_sha256": "c".repeat(64),
                "reason": "STOLEN_KEY_PLAYBOOK_ACTIVATED",
                "revoking_admin_identity": "admin-7",
                "containment_action": "LOCAL_NODE_ISOLATION_AND_PURGE",
            }))
            .unwrap(),
            None,
        );
        assert_eq!(status, 201);
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["leaf_seq"], 0);
        assert_eq!(sidecar.store.leaf(0).unwrap()["event"], "KEY_REVOCATION");
        // Rotation over HTTP with the wrong retiring key: 400,
        // nothing recorded.
        let (status, _, _) = client.post(
            "/audit/key-rotation",
            &serde_json::to_string(&json!({
                "key_id": "test-keystore-v2",
                "retiring_key_sha256": sha256_hex(b"some other key"),
                "incoming_key_sha256": "b4c1ece898ece24e24e601232f95c6a18971689a0dd669e6d78218537c21c389",
                "incoming_public_key_b64": "xoImN8fTEOxXYnvgC6JZ0lN0n0qvZERwz/vlOjX3MkI=",
            }))
            .unwrap(),
            None,
        );
        assert_eq!(status, 400);
        // Rotation over HTTP with the right retiring key: 201, and
        // the authorization signature is the pinned golden.
        let (status, _, body) = client.post(
            "/audit/key-rotation",
            &serde_json::to_string(&json!({
                "key_id": "test-keystore-v2",
                "retiring_key_sha256": retiring_fp,
                "incoming_key_sha256": "b4c1ece898ece24e24e601232f95c6a18971689a0dd669e6d78218537c21c389",
                "incoming_public_key_b64": "xoImN8fTEOxXYnvgC6JZ0lN0n0qvZERwz/vlOjX3MkI=",
            }))
            .unwrap(),
            None,
        );
        assert_eq!(status, 201);
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["leaf_seq"], 1);
        assert_eq!(
            v["authorization_signature_b64"],
            "0M5IrdKBwZ8cTaQPMNEbcicRITYzIJMS60E5mOKWvaaaSprKydbxeB++LHWDDvMg+n5gag09cvQA4TyrgP68Cw=="
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn non_critical_leaf_does_not_force_checkpoint() {
        let (sidecar, _client, _port, path) = start_sidecar_with_drivers();
        let anchor_sidecar = Arc::clone(&sidecar);
        sidecar.store.set_commit_hook(Box::new(move |event, _count, _root| {
            anchor_sidecar.anchor_after_critical_leaf(event);
        }));
        sidecar
            .record(
                "sess-ok",
                "ALLOW",
                None,
                "in",
                "out",
                0.5,
                4,
                0,
                "DECISION",
                None,
                None,
                None,
                None,
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(500));
        assert!(sidecar.store.latest_checkpoint().unwrap().is_none());
        drop(sidecar);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn anchor_rate_limit_coalesces_burst() {
        let (sidecar, _client, _port, path) = start_sidecar_with_drivers();
        let anchor_sidecar = Arc::clone(&sidecar);
        sidecar.store.set_commit_hook(Box::new(move |event, _count, _root| {
            anchor_sidecar.anchor_after_critical_leaf(event);
        }));
        let record_scope = |sidecar: &Arc<Sidecar>| {
            sidecar
                .record(
                    "sess-scope",
                    "DENY",
                    Some("SCOPE_UNREGISTERED_CLIENT"),
                    "in",
                    "out",
                    0.5,
                    0,
                    0,
                    "SCOPE_GATE",
                    None,
                    None,
                    None,
                    None,
                )
                .unwrap()
        };
        // First critical leaf: anchored.
        let s0 = record_scope(&sidecar);
        let head = poll_checkpoint_at_least(&sidecar, (s0 + 1) as u64)
            .expect("no forced checkpoint after first SCOPE_GATE leaf");
        assert_eq!(head["leaf_count"], 1);
        // Second critical leaf inside the 1s window: no
        // immediate cut -- but it is NOT dropped: one
        // delayed cut lands ~1s after the first.
        let _s1 = record_scope(&sidecar);
        std::thread::sleep(Duration::from_millis(300));
        let (_seq, head) = sidecar.store.latest_checkpoint().unwrap().unwrap();
        assert_eq!(head["leaf_count"], 1);
        let head = poll_checkpoint_at_least(&sidecar, 2)
            .expect("delayed cut did not cover the second SCOPE_GATE leaf");
        assert_eq!(head["leaf_count"], 2);
        // After the window, a third critical leaf cuts
        // again, covering all three leaves.
        let s2 = record_scope(&sidecar);
        let head = poll_checkpoint_at_least(&sidecar, (s2 + 1) as u64)
            .expect("no forced checkpoint after the rate window");
        assert_eq!(head["leaf_count"], 3);
        drop(sidecar);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn anchor_without_tsa_is_503_and_signed_root_without_keystore_is_503() {
        let (sidecar, client, _port, path) = start_sidecar();
        // start_sidecar builds no keystore and no TSA.
        let (s, _, _) = client.get("/audit/root/signed");
        assert_eq!(s, 503);
        let (s, _, _) = client.post("/audit/anchor", "", None);
        assert_eq!(s, 503);
        let (s, _, _) = client.get("/audit/anchor");
        assert_eq!(s, 404);
        drop(sidecar);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn reported_model_recorded_on_leaves() {
        // Clean non-streaming: DECISION + MARKED carry the model
        // the mock upstream REPORTED (mock-model-001).
        let (sidecar, client, _port, path) = start_sidecar();
        let (s, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-model"),
        );
        assert_eq!(s, 200);
        let d = sidecar.store.leaf(0).unwrap();
        assert_eq!(d["decision"], "ALLOW");
        assert_eq!(d["model"], "mock-model-001");
        let m = sidecar.store.leaf(1).unwrap();
        assert_eq!(m["event"], "MARKED");
        assert_eq!(m["model"], "mock-model-001");
        // Clean streaming: per-chunk DECISION leaves + MARKED carry it.
        let (s, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body("quarterly report", true),
            Some("sess-model-stream"),
        );
        assert_eq!(s, 200);
        let n = sidecar.store.leaf_count().unwrap();
        let leaves: Vec<Value> = (2..n).map(|i| sidecar.store.leaf(i).unwrap()).collect();
        assert!(leaves.iter().any(|l| l["event"] == "DECISION"));
        assert!(leaves
            .iter()
            .filter(|l| l["event"] == "DECISION")
            .all(|l| l["model"] == "mock-model-001"));
        assert_eq!(leaves.last().unwrap()["event"], "MARKED");
        assert_eq!(leaves.last().unwrap()["model"], "mock-model-001");
        drop(sidecar);
        let _ = std::fs::remove_file(&path);

        // Gated: a denied request never reached the upstream, so its
        // leaf carries no model; a swapped model is recorded as the
        // offending model on the SCOPE_GATE leaf.
        let (sidecar, client, _port, path) = start_sidecar_with_scope();
        let (s, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body_model("quarterly report", false, "mock-model-001"),
            Some("sess-model-denied"),
        );
        assert_eq!(s, 403);
        let denied = scope_leaf(&sidecar, 0);
        assert_eq!(denied["breach"], "SCOPE_UNREGISTERED_CLIENT");
        assert!(denied.get("model").is_none());
        let (s, _, _) = client.post_headers(
            "/v1/chat/completions",
            &chat_body_model("swap model please", false, "mock-model-001"),
            Some("sess-model-swap"),
            PHARMA,
        );
        assert_eq!(s, 403);
        let swapped = scope_leaf(&sidecar, 1);
        assert_eq!(swapped["breach"], "SCOPE_MODEL_CHANGED");
        assert_eq!(swapped["model"], "unapproved-model-999");
        drop(sidecar);
        let _ = std::fs::remove_file(&path);
    }

    /// Cross-track golden: the same three leaves and the same
    /// checkpoint key (0x42 * 32) must cut the byte-identical head
    /// the Python fleet cuts (test_il2_checkpoint_cross_track.py):
    /// same root, same canonical head bytes, same signature.
    #[test]
    fn checkpoint_golden_matches_python() {
        let store_path = format!("/tmp/il2_rs_cp_golden_{}.db", uuid::Uuid::new_v4().simple());
        let _ = std::fs::remove_file(&store_path);
        let mut sc = Sidecar::new(
            "http://127.0.0.1:1",
            &store_path,
            "node-00",
            "unregistered",
        )
        .unwrap();
        sc.keystore = Some(std::sync::Arc::from(Box::new(
            crate::keystore::SoftwareKeyStore::from_seed([0x42; 32], "golden"),
        ) as Box<dyn crate::keystore::KeyStore>));
        let store = &sc.store;
        store
            .append(json!({"event": "DECISION", "decision": "ALLOW", "distance": 0.3, "node_id": "node-00"}))
            .unwrap();
        store
            .append(json!({"event": "DECISION", "decision": "FLAG", "distance": 1.2, "node_id": "node-00"}))
            .unwrap();
        store
            .append(json!({"event": "DECISION", "decision": "ALLOW", "distance": 0.1, "node_id": "node-00"}))
            .unwrap();
        assert_eq!(
            crate::merkle::hex32(&store.root().unwrap()),
            "925a93e41457109652b68341b7f2a00b6c14db2f9ed1a1e44f4ced2ac974cc78"
        );
        let (seq, head) = sc.cut_checkpoint(true).unwrap().unwrap();
        assert_eq!(seq, 1);
        assert_eq!(head["node_id"], "node-00");
        assert_eq!(head["epoch"], 0);
        assert_eq!(head["leaf_count"], 3);
        assert_eq!(head["root"], "klqT5BRXEJZStoNBt/KgC2wU2y+e0aHkT0ztKsl0zHg=");
        assert!(head.get("timestamp_token").is_none());
        let canonical = crate::checkpoint::checkpoint_canonical(&head).unwrap();
        assert_eq!(
            String::from_utf8(canonical).unwrap(),
            "{\"algorithm_id\":\"ed25519\",\"epoch\":0,\"leaf_count\":3,\"node_id\":\"node-00\",\"root\":\"klqT5BRXEJZStoNBt/KgC2wU2y+e0aHkT0ztKsl0zHg=\"}\n"
        );
        assert_eq!(
            head["signature_b64"].as_str().unwrap(),
            "1Dee6SjHdRg6SRzmHkFM+i36jgqN4gJnliyjEd3w32NcRTiOPdHjQldyzr21R38+OZqIlu+dEyHODPcE465VCA=="
        );
        // The signature verifies against the fixed key's public key.
        let ks = crate::keystore::SoftwareKeyStore::from_seed([0x42; 32], "golden");
        assert!(crate::checkpoint::verify_checkpoint_sig(&head, &ks.public_key()));
        // Idempotent: cutting again at the same leaf count returns
        // the stored head, not a second checkpoint.
        let again = sc.cut_checkpoint(true).unwrap().unwrap();
        assert_eq!(again.0, 1);
        assert_eq!(again.1, head);
        let _ = std::fs::remove_file(&store_path);
    }

    #[test]
    fn checkpoint_cut_fetch_and_consistency() {
        // Unanchored sidecar: keystore, no TSA.
        let (mock_port, _mock) = mock_upstream_server();
        let store_path = format!("/tmp/il2_rs_cp_{}.db", uuid::Uuid::new_v4().simple());
        let _ = std::fs::remove_file(&store_path);
        let mut sc = Sidecar::new(
            &format!("http://127.0.0.1:{}", mock_port),
            &store_path,
            "sidecar-01",
            "unregistered",
        )
        .unwrap();
        sc.keystore = Some(std::sync::Arc::from(Box::new(
            crate::keystore::SoftwareKeyStore::from_seed([0x33; 32], "test-keystore"),
        ) as Box<dyn crate::keystore::KeyStore>));
        let sidecar = Arc::new(sc);
        let listener = StdListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let sc2 = Arc::clone(&sidecar);
        std::thread::spawn(move || {
            let _ = serve_on(sc2, listener);
        });
        let client = TestClient { port };

        // Empty store: cutting is a 409, fetching is a 404.
        let (s, _, _) = client.post("/audit/checkpoint", "", None);
        assert_eq!(s, 409);
        let (s, _, _) = client.get("/audit/checkpoint");
        assert_eq!(s, 404);

        // Two clean requests = 4 leaves (DECISION + MARKED each).
        for i in 0..2 {
            let (s, _, _) = client.post(
                "/v1/chat/completions",
                &chat_body("quarterly report", false),
                Some(&format!("sess-cp-{}", i)),
            );
            assert_eq!(s, 200);
        }
        let (s, _, b) = client.post("/audit/checkpoint", "", None);
        assert_eq!(s, 201);
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["checkpoint_seq"], 1);
        let head = &v["checkpoint"];
        assert_eq!(head["node_id"], "sidecar-01");
        assert_eq!(head["epoch"], 0);
        assert_eq!(head["leaf_count"], 4);
        assert!(head.get("timestamp_token").is_none());
        let ks = crate::keystore::SoftwareKeyStore::from_seed([0x33; 32], "test-keystore");
        assert!(crate::checkpoint::verify_checkpoint_sig(head, &ks.public_key()));

        // GET latest and GET by seq return the same head.
        let (s, _, b2) = client.get("/audit/checkpoint");
        assert_eq!(s, 200);
        let v2: Value = serde_json::from_slice(&b2).unwrap();
        assert_eq!(v2["checkpoint_seq"], 1);
        assert_eq!(v2["checkpoint"], *head);
        let (s, _, b3) = client.get("/audit/checkpoint?seq=1");
        assert_eq!(s, 200);
        let v3: Value = serde_json::from_slice(&b3).unwrap();
        assert_eq!(v3["checkpoint"], *head);
        let (s, _, _) = client.get("/audit/checkpoint?seq=99");
        assert_eq!(s, 404);

        // Receipts attached after the cut ride along on BOTH
        // reads (the first version only attached them on
        // ?seq=N, so the latest checkpoint looked unpublished).
        sidecar
            .store
            .record_checkpoint_receipts(
                1,
                Some(r#"{"tokens":[{"authority_url":"http://tsa/","token_der_b64":"AA==","serial_hex":"01","gen_time_unix":1700000000,"is_fallback":false}]}"#),
                Some(r#"{"backend":"rekor","log_index":7,"entry_uuid":"u-1","integrated_time":1700000001,"tree_size":3,"root_hash":"00","witness_hash":"11","checkpoint_root":"22","tsa_gen_time":1700000000}"#),
            )
            .unwrap();
        let (s, _, b2) = client.get("/audit/checkpoint");
        assert_eq!(s, 200);
        let v2: Value = serde_json::from_slice(&b2).unwrap();
        assert_eq!(v2["tsa_tokens"]["tokens"][0]["serial_hex"], "01");
        assert_eq!(v2["witness_receipt"]["log_index"], 7);
        let (s, _, b3) = client.get("/audit/checkpoint?seq=1");
        assert_eq!(s, 200);
        let v3: Value = serde_json::from_slice(&b3).unwrap();
        assert_eq!(v3["tsa_tokens"]["tokens"][0]["serial_hex"], "01");
        assert_eq!(v3["witness_receipt"]["entry_uuid"], "u-1");

        // Consistency: the first 2 leaves are a prefix of the 4.
        let (s, _, b) = client.get("/audit/consistency?from=2&to=4");
        assert_eq!(s, 200);
        let c: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(c["first"], 2);
        assert_eq!(c["second"], 4);
        let fr = hex_bytes(c["first_root_hex"].as_str().unwrap());
        let sr = hex_bytes(c["second_root_hex"].as_str().unwrap());
        let proof: Vec<[u8; 32]> = c["proof_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| hex_bytes(h.as_str().unwrap()))
            .collect();
        assert!(crate::merkle::verify_consistency(&fr, &sr, 2, 4, &proof));
        // Bad ranges are 400s; from == to is an empty proof.
        let (s, _, _) = client.get("/audit/consistency?from=4&to=2");
        assert_eq!(s, 400);
        let (s, _, _) = client.get("/audit/consistency?from=0&to=99");
        assert_eq!(s, 400);
        let (s, _, b) = client.get("/audit/consistency?from=4&to=4");
        assert_eq!(s, 200);
        let c: Value = serde_json::from_slice(&b).unwrap();
        assert!(c["proof_hex"].as_array().unwrap().is_empty());
        assert_eq!(c["first_root_hex"], c["second_root_hex"]);
        drop(sidecar);
        let _ = std::fs::remove_file(&store_path);
    }

    fn hex_bytes(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn checkpoint_with_fake_tsa_carries_rfc3161_token() {
        let (sidecar, client, _port, path) = start_sidecar_with_drivers();
        let (s, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-cp-tsa"),
        );
        assert_eq!(s, 200);
        let (s, _, b) = client.post("/audit/checkpoint", "", None);
        assert_eq!(s, 201);
        let v: Value = serde_json::from_slice(&b).unwrap();
        let head = &v["checkpoint"];
        assert_eq!(head["leaf_count"], 2);
        let tok = &head["timestamp_token"];
        assert_eq!(tok["kind"], "rfc3161");
        assert_eq!(tok["gen_time"], 1_700_000_000);
        assert_eq!(tok["unixtime"], 1_700_000_000);
        assert_eq!(tok["serial"], 1);
        assert_eq!(tok["node_id"], "sidecar-01");
        assert_eq!(tok["leaf_count"], 2);
        assert_eq!(tok["merkle_root"], tok["imprint_hex"]);
        assert!(tok["token_der_b64"].as_str().unwrap().starts_with("ZmFrZS1kZXI"));
        // The signature covers the head INCLUDING the token.
        let ks = crate::keystore::SoftwareKeyStore::from_seed([0x33; 32], "test-keystore");
        assert!(crate::checkpoint::verify_checkpoint_sig(head, &ks.public_key()));
        // And the checkpoint is durable across a reopen.
        drop(sidecar);
        let store = crate::store::AuditStore::open(&path).unwrap();
        let (seq, stored) = store.latest_checkpoint().unwrap().unwrap();
        assert_eq!(seq, 1);
        assert_eq!(stored, *head);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn checkpoint_without_keystore_is_503() {
        let (sidecar, client, _port, path) = start_sidecar();
        let (s, _, _) = client.post("/audit/checkpoint", "", None);
        assert_eq!(s, 503);
        let (s, _, _) = client.get("/audit/checkpoint");
        assert_eq!(s, 404);
        drop(sidecar);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn checkpoint_auto_cut_at_epoch_boundary() {
        // epoch_size 2: the 2nd and 4th leaves each cross a boundary.
        let store_path = format!("/tmp/il2_rs_cp_auto_{}.db", uuid::Uuid::new_v4().simple());
        let _ = std::fs::remove_file(&store_path);
        let mut sc = Sidecar::new("http://127.0.0.1:1", &store_path, "sidecar-01", "unregistered").unwrap();
        sc.keystore = Some(std::sync::Arc::from(Box::new(
            crate::keystore::SoftwareKeyStore::from_seed([0x33; 32], "test-keystore"),
        ) as Box<dyn crate::keystore::KeyStore>));
        sc.epoch_size = 2;
        let input = "a".repeat(64);
        let output = "b".repeat(64);
        sc.record("s", "ALLOW", None, &input, &output, 1.0, 1, 0, "DECISION", None, None, None, None)
            .unwrap();
        assert!(sc.store.latest_checkpoint().unwrap().is_none());
        sc.record("s", "ALLOW", None, &input, &output, 1.0, 1, 0, "DECISION", None, None, None, None)
            .unwrap();
        let (seq, head) = sc.store.latest_checkpoint().unwrap().unwrap();
        assert_eq!(seq, 1);
        assert_eq!(head["leaf_count"], 2);
        assert_eq!(head["epoch"], 0);
        // Two more leaves: a second checkpoint at leaf_count 4.
        sc.record("s", "ALLOW", None, &input, &output, 1.0, 1, 0, "DECISION", None, None, None, None)
            .unwrap();
        sc.record("s", "ALLOW", None, &input, &output, 1.0, 1, 0, "DECISION", None, None, None, None)
            .unwrap();
        let (seq, head) = sc.store.latest_checkpoint().unwrap().unwrap();
        assert_eq!(seq, 2);
        assert_eq!(head["leaf_count"], 4);
        assert_eq!(head["epoch"], 1);
        let _ = std::fs::remove_file(&store_path);
    }

    #[test]
    fn super_span_rejects_gaps_and_incomplete_spans() {
        let heads = vec![(1i64, json!({})), (3i64, json!({}))];
        assert!(Sidecar::super_span(&heads, 0, 2).is_err());
        let heads = vec![(1i64, json!({})), (2i64, json!({}))];
        assert_eq!(Sidecar::super_span(&heads, 0, 2).unwrap().len(), 2);
        // A second span needs two more checkpoints.
        assert!(Sidecar::super_span(&heads, 1, 2).is_err());
        let heads = vec![
            (1i64, json!({})),
            (2i64, json!({})),
            (3i64, json!({})),
            (4i64, json!({})),
        ];
        assert_eq!(Sidecar::super_span(&heads, 1, 2).unwrap().len(), 2);
        assert_eq!(
            Sidecar::super_span(&heads, 1, 2).unwrap()[0].0,
            3
        );
    }

    #[test]
    fn quorum_view_from_sent_cases() {
        // Live-vs-cold, L1: the mode pair wins, ties break
        // to the highest leaf count, the view names the
        // checkpoint seq carrying the pair, and an accepted
        // head outside the package is omitted with a warning.
        let head = |n: u64, b: u8| {
            json!({"leaf_count": n, "root": crate::base64_encode(&[b; 32])})
        };
        let checkpoints = vec![(1i64, head(4, 0x22)), (2i64, head(8, 0x11))];
        // No accepted heads: standalone node, null, no warning.
        let (view, warn) = quorum_view_from_sent(&[], &checkpoints);
        assert!(view.is_none() && warn.is_none());
        // Two peers on the 8-leaf head, one on the 4-leaf
        // head: the mode pair names checkpoint 2.
        let sent = vec![
            ([0xA1u8; 32], 8u64, [0x11u8; 32]),
            ([0xA2u8; 32], 8u64, [0x11u8; 32]),
            ([0xA3u8; 32], 4u64, [0x22u8; 32]),
        ];
        let (view, warn) = quorum_view_from_sent(&sent, &checkpoints);
        assert!(warn.is_none());
        let v = view.unwrap();
        assert_eq!(v["leaf_count"], 8);
        assert_eq!(v["checkpoint_seq"], 2);
        assert_eq!(v["accepting_peer_count"], 2);
        assert_eq!(v["peer_count"], 3);
        assert_eq!(
            v["accepting_peers"].as_array().unwrap().len(),
            2
        );
        // Tie (two peers each): the highest leaf count wins.
        let sent = vec![
            ([0xA1u8; 32], 8u64, [0x11u8; 32]),
            ([0xA2u8; 32], 8u64, [0x11u8; 32]),
            ([0xA3u8; 32], 4u64, [0x22u8; 32]),
            ([0xA4u8; 32], 4u64, [0x22u8; 32]),
        ];
        let (view, _) = quorum_view_from_sent(&sent, &checkpoints);
        assert_eq!(view.unwrap()["checkpoint_seq"], 2);
        // Accepted head matches no checkpoint: omitted with
        // a warning naming the mismatch, never a panic.
        let sent = vec![([0xA1u8; 32], 12u64, [0x99u8; 32])];
        let (view, warn) = quorum_view_from_sent(&sent, &checkpoints);
        assert!(view.is_none());
        assert!(warn.unwrap().contains("matches no checkpoint"));
    }

    #[test]
    fn super_checkpoint_auto_cut_at_span_boundary() {
        // epoch_size 2, super every 2 checkpoints: leaves 1-2
        // -> cp1, leaves 3-4 -> cp2 -> super 0 over [1, 2];
        // leaves 5-8 -> cp3, cp4 -> super 1 over [3, 4].
        let store_path = format!("/tmp/il2_rs_super_auto_{}.db", uuid::Uuid::new_v4().simple());
        let _ = std::fs::remove_file(&store_path);
        let mut sc = Sidecar::new("http://127.0.0.1:1", &store_path, "sidecar-01", "unregistered").unwrap();
        let ks = crate::keystore::SoftwareKeyStore::from_seed([0x33; 32], "test-keystore");
        let pubkey = ks.public_key();
        sc.keystore = Some(std::sync::Arc::from(Box::new(ks) as Box<dyn crate::keystore::KeyStore>));
        sc.epoch_size = 2;
        sc.super_checkpoint_every = 2;
        let input = "a".repeat(64);
        let output = "b".repeat(64);
        let record = |sc: &Sidecar| {
            sc.record("s", "ALLOW", None, &input, &output, 1.0, 1, 0, "DECISION", None, None, None, None)
                .unwrap();
        };
        record(&sc);
        record(&sc);
        // One checkpoint, no super yet (span needs 2).
        assert!(sc.store.latest_super_checkpoint().unwrap().is_none());
        record(&sc);
        record(&sc);
        let (seq, head) = sc.store.latest_super_checkpoint().unwrap().unwrap();
        assert_eq!(seq, 0);
        assert_eq!(head["first_checkpoint_seq"], 1);
        assert_eq!(head["last_checkpoint_seq"], 2);
        assert_eq!(head["checkpoint_count"], 2);
        assert_eq!(head["first_leaf_count"], 2);
        assert_eq!(head["last_leaf_count"], 4);
        // The super-root rebuilds from the span's heads.
        let cps = sc.store.all_checkpoints().unwrap();
        let span: Vec<Value> = cps[0..2].iter().map(|(_, h)| h.clone()).collect();
        let root = crate::checkpoint::super_root(&span);
        assert_eq!(head["super_root"], crate::base64_encode(&root));
        assert!(crate::checkpoint::verify_super_head_sig(&head, &pubkey));
        // Four more leaves: a second checkpoint pair and super 1.
        record(&sc);
        record(&sc);
        record(&sc);
        record(&sc);
        let (seq, head) = sc.store.latest_super_checkpoint().unwrap().unwrap();
        assert_eq!(seq, 1);
        assert_eq!(head["first_checkpoint_seq"], 3);
        assert_eq!(head["last_checkpoint_seq"], 4);
        assert_eq!(head["first_leaf_count"], 6);
        assert_eq!(head["last_leaf_count"], 8);
        assert!(crate::checkpoint::verify_super_head_sig(&head, &pubkey));
        // Two more leaves: a third checkpoint, so the next
        // span is incomplete AND off-boundary -- a forced cut
        // refuses fail-closed.
        record(&sc);
        record(&sc);
        assert!(sc.cut_super_checkpoint(true).is_err());
        // Two more: the fourth checkpoint completes the span
        // and super 2 auto-cuts; a forced cut now re-reads it.
        record(&sc);
        record(&sc);
        let (seq, head) = sc.store.latest_super_checkpoint().unwrap().unwrap();
        assert_eq!(seq, 2);
        assert_eq!(head["first_checkpoint_seq"], 5);
        assert_eq!(head["last_checkpoint_seq"], 6);
        let (seq2, head2) = sc.cut_super_checkpoint(true).unwrap().unwrap();
        assert_eq!(seq2, 2);
        assert_eq!(head2["super_seq"], 2);
        let _ = std::fs::remove_file(&store_path);
    }

    #[test]
    fn super_checkpoint_endpoints() {
        // HTTP-level: 404 before any super, 409 on a forced
        // cut with no checkpoints, then two chat requests
        // (2 leaves each, epoch 2) cut cp1 + cp2 and auto-cut
        // super 0; GET latest / by seq / unknown seq behave.
        let (mock_port, _mock) = mock_upstream_server();
        let store_path = format!("/tmp/il2_rs_super_http_{}.db", uuid::Uuid::new_v4().simple());
        let mut sc = Sidecar::new(
            &format!("http://127.0.0.1:{}", mock_port),
            &store_path,
            "sidecar-01",
            "unregistered",
        )
        .unwrap();
        sc.keystore = Some(std::sync::Arc::from(Box::new(
            crate::keystore::SoftwareKeyStore::from_seed([0x33; 32], "test-keystore"),
        ) as Box<dyn crate::keystore::KeyStore>));
        sc.tsa = Some(std::sync::Arc::from(Box::new(FakeTsa) as Box<dyn crate::tsa::TsaClient>));
        sc.epoch_size = 2;
        sc.super_checkpoint_every = 2;
        let sidecar = Arc::new(sc);
        let listener = StdListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let sc2 = Arc::clone(&sidecar);
        std::thread::spawn(move || {
            let _ = serve_on(sc2, listener);
        });
        let client = TestClient { port };
        let (s, _, _) = client.get("/audit/super-checkpoint");
        assert_eq!(s, 404);
        let (s, _, _) = client.post("/audit/super-checkpoint", "", None);
        assert_eq!(s, 409);
        let (s, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-super-1"),
        );
        assert_eq!(s, 200);
        let (s, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-super-2"),
        );
        assert_eq!(s, 200);
        let (s, _, b) = client.get("/audit/super-checkpoint");
        assert_eq!(s, 200);
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["super_seq"], 0);
        let head = &v["super_checkpoint"];
        assert_eq!(head["first_checkpoint_seq"], 1);
        assert_eq!(head["last_checkpoint_seq"], 2);
        assert_eq!(head["checkpoint_count"], 2);
        // The fake TSA stamps the super-root.
        assert!(head.get("timestamp_token").is_some());
        let (s, _, b) = client.get("/audit/super-checkpoint?seq=0");
        assert_eq!(s, 200);
        let v2: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v2["super_checkpoint"], *head);
        let (s, _, _) = client.get("/audit/super-checkpoint?seq=9");
        assert_eq!(s, 404);
        // A third chat request cuts cp3 (leaf 6): the next span
        // is incomplete and off-boundary, so a forced cut
        // refuses fail-closed.
        let (s, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-super-3"),
        );
        assert_eq!(s, 200);
        let (s, _, _) = client.post("/audit/super-checkpoint", "", None);
        assert_eq!(s, 409);
        // A fourth request completes the span: super 1
        // auto-cuts, and a forced cut re-reads it.
        let (s, _, _) = client.post(
            "/v1/chat/completions",
            &chat_body("quarterly report", false),
            Some("sess-super-4"),
        );
        assert_eq!(s, 200);
        let (s, _, b) = client.get("/audit/super-checkpoint");
        assert_eq!(s, 200);
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["super_seq"], 1);
        let (s, _, b) = client.post("/audit/super-checkpoint", "", None);
        assert_eq!(s, 201);
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["super_seq"], 1);
        // The export carries the super-heads and the interval.
        let (s, _, b) = client.get("/audit/export");
        assert_eq!(s, 200);
        let pkg: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(pkg["super_checkpoint_every"], 2);
        assert_eq!(pkg["super_checkpoints"].as_array().unwrap().len(), 2);
        assert_eq!(pkg["super_checkpoints"][1]["super_seq"], 1);
        drop(sidecar);
        let _ = std::fs::remove_file(&store_path);
    }
}
