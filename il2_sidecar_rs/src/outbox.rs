// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! Persistent fleet outbox (2026-11-17): deliveries that must
//! not be silently lost when a peer or a witness endpoint is
//! down — attestation broadcasts (one row per recipient) and
//! Rekor publications (one row per checkpoint).
//!
//! Stack truth: rusqlite + `std::thread` + `std::time`. No
//! tokio, no sqlx, no chrono, no rand, no reqwest. Jitter is
//! hash-based (SHA-256), so it is deterministic and testable
//! with no new crate. The gossip witness stream (per-leaf
//! RootWitness frames) is NOT queued — it is already
//! self-healing and latency-sensitive; the outbox covers the
//! two things that must not be lost: attestation broadcasts
//! and witness publications.
//!
//! One worker thread per node claims due rows atomically
//! (single UPDATE ... RETURNING), dispatches each, and
//! retries with jittered exponential backoff. Rows are never
//! deleted: SENT / EXHAUSTED / DROPPED rows stay for the
//! operator (GET /audit/outbox).

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use crate::gossip::send_gossip_frame_outcomes;
use crate::http_client;
use crate::store::{now_unix, AuditStore, OutboxItem};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// Delivery kinds in `fleet_outbox.kind`.
pub const KIND_WITNESS: &str = "witness";
pub const KIND_EVENT_WITNESS: &str = "event_witness";
pub const KIND_SUPER_WITNESS: &str = "super_witness";
pub const KIND_ATTESTATION: &str = "attestation";
/// A staged pack envelope queued for gossip delivery
/// (roadmap 9 D1): the same durable frame path as an
/// attestation — one row per recipient, retried by the
/// worker until the peer answers or exhausts.
pub const KIND_PACK: &str = "pack";

/// Terminal + in-flight statuses in `fleet_outbox.status`.
pub const STATUS_SENT: &str = "SENT";
pub const STATUS_EXHAUSTED: &str = "EXHAUSTED";
pub const STATUS_DROPPED: &str = "DROPPED";

/// How many due rows one worker pass claims at most.
pub const CLAIM_BATCH: i64 = 50;

/// Jittered exponential backoff: base 2s, doubling, capped
/// at 300s, 10 retries (~17 min window). The numbers are the
/// sketch's — they are sound, so they stay.
#[derive(Debug, Clone, Copy)]
pub struct OutboxRetryPolicy {
    pub base_delay_secs: u64,
    pub max_delay_secs: u64,
    pub max_retries: u32,
}

impl Default for OutboxRetryPolicy {
    fn default() -> Self {
        Self {
            base_delay_secs: 2,
            max_delay_secs: 300,
            max_retries: 10,
        }
    }
}

/// Retry policy from the environment (D4): unset
/// `IL2_OUTBOX_MAX_RETRIES` = the default 10. A set value
/// must parse as a u32 >= 1; anything else refuses startup
/// (same posture as the other outbox env vars) — a
/// misconfigured budget must never silently become 0 (which
/// would exhaust on the first failure) or unbounded.
pub fn retry_policy_from_env() -> Result<OutboxRetryPolicy, String> {
    let mut policy = OutboxRetryPolicy::default();
    if let Some(raw) = std::env::var("IL2_OUTBOX_MAX_RETRIES")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
    {
        let n: u32 = raw.parse().map_err(|_| {
            format!(
                "IL2_OUTBOX_MAX_RETRIES is not a positive integer: '{}'",
                raw
            )
        })?;
        if n < 1 {
            return Err(
                "IL2_OUTBOX_MAX_RETRIES must be >= 1 (0 would exhaust on the first failure)"
                    .to_string(),
            );
        }
        policy.max_retries = n;
    }
    Ok(policy)
}

impl OutboxRetryPolicy {
    /// Unix time of the next attempt for `retry_count` (the
    /// count AFTER this failure: 1 = first retry). The delay
    /// is capped exponential backoff multiplied by a
    /// hash-derived fraction in [0, 1): full jitter, but
    /// deterministic — the same (row, retry, cap) always
    /// yields the same delay, so tests can pin it.
    pub fn next_attempt_unix(&self, id: i64, retry_count: u32, now: i64) -> i64 {
        let shift = retry_count.min(6);
        let exponential = self
            .base_delay_secs
            .saturating_mul(1u64 << shift);
        let capped = exponential.min(self.max_delay_secs);
        let mut h = Sha256::new();
        h.update(id.to_le_bytes());
        h.update(retry_count.to_le_bytes());
        h.update(capped.to_le_bytes());
        let digest = h.finalize();
        let frac = u64::from_le_bytes(digest[0..8].try_into().unwrap()) % 1000;
        let jittered = capped.saturating_mul(frac) / 1000;
        now + jittered as i64
    }

    /// The capped (pre-jitter) delay for a retry count, in
    /// seconds. Exposed for tests: the jitter never pushes a
    /// delay past this cap.
    pub fn capped_delay_secs(&self, retry_count: u32) -> u64 {
        let shift = retry_count.min(6);
        self.base_delay_secs
            .saturating_mul(1u64 << shift)
            .min(self.max_delay_secs)
    }
}

/// What one dispatch decided. The worker maps it onto the
/// row: Sent -> SENT, Dropped -> DROPPED (terminal, never
/// retried), Retry -> reschedule with backoff, or
/// EXHAUSTED once `max_retries` is reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchOutcome {
    Sent,
    Dropped(String),
    Retry(String),
}

/// The outbox worker: one thread, one store, one poll
/// interval. Peer addresses are the gossip config (for
/// attestation dispatch); the Rekor URL is the witness
/// backend (for publication dispatch); `s3_config` is the S3
/// witness backend's config (None when S3 is not configured
/// — the secret lives here, in memory, never in a row).
pub struct OutboxDispatcher {
    pub store: Arc<AuditStore>,
    pub peer_addrs: HashMap<[u8; 32], SocketAddr>,
    pub rekor_url: String,
    pub s3_config: Option<crate::s3::S3Config>,
    pub poll_secs: u64,
    pub policy: OutboxRetryPolicy,
    /// Step 3 Decision 2: production Rekor dispatch is
    /// refused unless this is true (env
    /// `IL2_WITNESS_PRODUCTION_APPROVED=1`, read once in
    /// `new()`; tests override with
    /// `with_production_approved`).
    pub production_approved: bool,
}

impl OutboxDispatcher {
    pub fn new(
        store: Arc<AuditStore>,
        peer_addrs: HashMap<[u8; 32], SocketAddr>,
        rekor_url: String,
        s3_config: Option<crate::s3::S3Config>,
        poll_secs: u64,
    ) -> Self {
        Self {
            store,
            peer_addrs,
            rekor_url,
            s3_config,
            poll_secs,
            policy: OutboxRetryPolicy::default(),
            production_approved: production_approved_from_env(),
        }
    }

    /// Override the production-approval flag (tests;
    /// main() leaves the env-derived value in place).
    /// The flag gates production Rekor dispatch in
    /// `dispatch_rekor`.
    pub fn with_production_approved(mut self, approved: bool) -> Self {
        self.production_approved = approved;
        self
    }

    /// Replace the retry policy (D4): main() reads the env
    /// policy (refusing startup on a bad value) and injects
    /// it here. Tests use the default unless they inject.
    pub fn with_policy(mut self, policy: OutboxRetryPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Crash recovery, once, before the loop starts: rows
    /// left IN_FLIGHT by a dead process go back to PENDING.
    pub fn recover(&self) -> Result<usize, String> {
        self.store.reset_inflight_outbox()
    }

    /// One worker pass: claim the due rows and dispatch each.
    /// Returns how many rows were claimed. A dispatch error
    /// never fails the pass — the row is rescheduled,
    /// exhausted, or dropped, and the pass continues.
    pub fn run_once(&self) -> Result<usize, String> {
        let now = now_unix();
        let claimed = self.store.claim_due_outbox(now, CLAIM_BATCH)?;
        let n = claimed.len();
        for item in claimed {
            self.dispatch_claimed(item);
        }
        Ok(n)
    }

    /// The worker loop: recover, then claim + dispatch every
    /// `poll_secs`. Runs until the process exits. A store
    /// failure in one pass is logged and the loop continues —
    /// a dead queue must never take the sidecar down.
    pub fn run_loop(&self) {
        match self.recover() {
            Ok(0) => {}
            Ok(n) => eprintln!("outbox: re-queued {} interrupted rows", n),
            Err(e) => eprintln!("outbox: crash recovery failed (logged): {}", e),
        }
        loop {
            if let Err(e) = self.run_once() {
                eprintln!("outbox: worker pass failed (logged): {}", e);
            }
            std::thread::sleep(Duration::from_secs(self.poll_secs));
        }
    }

    /// Dispatch one claimed row and record the outcome on it.
    fn dispatch_claimed(&self, item: OutboxItem) {
        let outcome = self.dispatch(&item);
        let now = now_unix();
        match outcome {
            DispatchOutcome::Sent => {
                if let Err(e) = self.store.mark_outbox(item.id, STATUS_SENT, None) {
                    eprintln!("outbox: cannot mark row {} SENT: {}", item.id, e);
                }
            }
            DispatchOutcome::Dropped(reason) => {
                if let Err(e) =
                    self.store
                        .mark_outbox(item.id, STATUS_DROPPED, Some(&reason))
                {
                    eprintln!("outbox: cannot mark row {} DROPPED: {}", item.id, e);
                }
            }
            DispatchOutcome::Retry(reason) => {
                let new_retry = (item.retry_count + 1) as u32;
                if new_retry >= self.policy.max_retries {
                    if let Err(e) = self.store.mark_outbox(
                        item.id,
                        STATUS_EXHAUSTED,
                        Some(&format!("exhausted after {} retries: {}", new_retry, reason)),
                    ) {
                        eprintln!("outbox: cannot mark row {} EXHAUSTED: {}", item.id, e);
                    }
                } else {
                    let next = self.policy.next_attempt_unix(item.id, new_retry, now);
                    if let Err(e) = self.store.reschedule_outbox(
                        item.id,
                        new_retry as i64,
                        next,
                        &reason,
                    ) {
                        eprintln!("outbox: cannot reschedule row {}: {}", item.id, e);
                    }
                }
            }
        }
    }

    /// Dispatch one row, without touching the store. Pure
    /// decision function, so tests can drive it directly.
    pub fn dispatch(&self, item: &OutboxItem) -> DispatchOutcome {
        match item.kind.as_str() {
            KIND_WITNESS | KIND_EVENT_WITNESS | KIND_SUPER_WITNESS => {
                self.dispatch_witness(item)
            }
            KIND_ATTESTATION => self.dispatch_gossip_frame(item, "attestation"),
            KIND_PACK => self.dispatch_gossip_frame(item, "pack"),
            other => DispatchOutcome::Dropped(format!("unknown outbox kind '{}'", other)),
        }
    }

    /// Dispatch one witness row: route on the backend kind
    /// named in the payload ("rekor" for old rows, which
    /// predate the field). One artifact, one hash — the
    /// backends differ only in where the artifact goes.
    fn dispatch_witness(&self, item: &OutboxItem) -> DispatchOutcome {
        let payload: serde_json::Value = match serde_json::from_str(&item.payload_json) {
            Ok(v) => v,
            Err(e) => {
                return DispatchOutcome::Dropped(format!(
                    "witness payload is not JSON: {}",
                    e
                ));
            }
        };
        let kind = payload
            .get("backend_kind")
            .and_then(|v| v.as_str())
            .unwrap_or("rekor");
        match kind {
            "s3" => self.dispatch_s3(item, &payload),
            _ => self.dispatch_rekor(item, &payload),
        }
    }

    /// PUT the artifact to S3 (Item 5): the object body is
    /// the artifact's canonical bytes. 2xx is SENT and the
    /// receipt — bucket, key, object URL, witness hash,
    /// checkpoint root, TSA genTime, recorded time — is
    /// merged into the checkpoint's quorum receipt; 4xx is
    /// DROPPED (retrying a refused object helps no one);
    /// anything else is a retry. A receipt-record failure
    /// after a successful PUT is log-only, never a retry —
    /// a re-PUT would overwrite the object. Event rows
    /// (Item 6, `event_key` present) PUT to the event object
    /// key and merge into `event_receipts` instead, with
    /// `event_key` + `leaf_seq` in place of the checkpoint
    /// fields.
    fn dispatch_s3(&self, item: &OutboxItem, payload: &serde_json::Value) -> DispatchOutcome {
        let cfg = match &self.s3_config {
            Some(c) => c.clone(),
            None => {
                return DispatchOutcome::Dropped(
                    "s3 witness row with no S3 config on the worker".to_string(),
                )
            }
        };
        let checkpoint_seq = payload
            .get("checkpoint_seq")
            .and_then(|v| v.as_i64())
            .unwrap_or(-1);
        let event_key = payload
            .get("event_key")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let leaf_seq = payload
            .get("leaf_seq")
            .and_then(|v| v.as_i64())
            .unwrap_or(-1);
        let node_id = payload
            .get("node_id")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let backend_name = payload
            .get("backend")
            .and_then(|v| v.as_str())
            .unwrap_or("s3");
        let artifact = match payload.get("artifact_json").and_then(|v| v.as_str()) {
            Some(a) => a.to_string(),
            None => {
                return DispatchOutcome::Dropped(
                    "witness payload has no artifact_json".to_string(),
                )
            }
        };
        // Super rows (Item 11, `super_seq` present) PUT to the
        // super object key; event rows to the event key; the
        // rest are checkpoint rows.
        let super_seq = payload
            .get("super_seq")
            .and_then(|v| v.as_i64());
        let put = match (&super_seq, &event_key) {
            (Some(seq), _) => crate::s3::put_object_super(
                &cfg,
                node_id,
                *seq,
                artifact.as_bytes(),
                Duration::from_secs(10),
            ),
            (None, Some(key)) => crate::s3::put_object_event(
                &cfg,
                node_id,
                key,
                artifact.as_bytes(),
                Duration::from_secs(10),
            ),
            (None, None) => crate::s3::put_object(
                &cfg,
                node_id,
                checkpoint_seq,
                artifact.as_bytes(),
                Duration::from_secs(10),
            ),
        };
        let (status, _) = match put {
            Ok(r) => r,
            Err(e) => return DispatchOutcome::Retry(format!("s3 PUT failed: {}", e)),
        };
        if (400..500).contains(&status) {
            return DispatchOutcome::Dropped(format!(
                "s3 refused the object (HTTP {})",
                status
            ));
        }
        if !(200..300).contains(&status) {
            return DispatchOutcome::Retry(format!(
                "s3 answered HTTP {} (want 2xx)",
                status
            ));
        }
        if let Some(seq) = &super_seq {
            let receipt = serde_json::json!({
                "backend": "s3",
                "bucket": cfg.bucket,
                "key": crate::s3::object_key_super(&cfg, node_id, *seq),
                "object_url": crate::s3::object_url_super(&cfg, node_id, *seq),
                "witness_hash": payload.get("witness_hash").and_then(|v| v.as_str()).unwrap_or(""),
                "super_seq": seq,
                "super_root": payload.get("super_root_hex").and_then(|v| v.as_str()).unwrap_or(""),
                "tsa_gen_time": payload.get("tsa_gen_time").and_then(|v| v.as_i64()).unwrap_or(0),
                "recorded_at_unix": now_unix(),
            });
            if let Err(e) = self.store.record_super_witness_receipt(
                *seq,
                backend_name,
                &receipt.to_string(),
            ) {
                // The object IS in the bucket; the receipt
                // row is derived evidence. Log it, do not
                // retry the publish.
                eprintln!(
                    "outbox: s3 super receipt for super {} not recorded (logged): {}",
                    seq, e
                );
            }
        } else if let Some(key) = &event_key {
            let receipt = serde_json::json!({
                "backend": "s3",
                "bucket": cfg.bucket,
                "key": crate::s3::object_key_event(&cfg, node_id, key),
                "object_url": crate::s3::object_url_event(&cfg, node_id, key),
                "witness_hash": payload.get("witness_hash").and_then(|v| v.as_str()).unwrap_or(""),
                "event_key": key,
                "leaf_seq": leaf_seq,
                "recorded_at_unix": now_unix(),
            });
            if let Err(e) = self.store.record_event_receipt(
                key,
                backend_name,
                &receipt.to_string(),
            ) {
                // The object IS in the bucket; the receipt
                // row is derived evidence. Log it, do not
                // retry the publish.
                eprintln!(
                    "outbox: s3 event receipt for {} not recorded (logged): {}",
                    key, e
                );
            }
        } else if checkpoint_seq >= 0 {
            let receipt = serde_json::json!({
                "backend": "s3",
                "bucket": cfg.bucket,
                "key": crate::s3::object_key(&cfg, node_id, checkpoint_seq),
                "object_url": crate::s3::object_url(&cfg, node_id, checkpoint_seq),
                "witness_hash": payload.get("witness_hash").and_then(|v| v.as_str()).unwrap_or(""),
                "checkpoint_root": payload.get("checkpoint_root_hex").and_then(|v| v.as_str()).unwrap_or(""),
                "tsa_gen_time": payload.get("tsa_gen_time").and_then(|v| v.as_i64()).unwrap_or(0),
                "recorded_at_unix": now_unix(),
            });
            if let Err(e) = self.store.record_witness_receipt(
                checkpoint_seq,
                backend_name,
                &receipt.to_string(),
            ) {
                // The object IS in the bucket; the receipt
                // row is derived evidence. Log it, do not
                // retry the publish.
                eprintln!(
                    "outbox: s3 witness receipt for checkpoint {} not recorded (logged): {}",
                    checkpoint_seq, e
                );
            }
        }
        let _ = item;
        DispatchOutcome::Sent
    }

    /// Publish one checkpoint to Rekor: POST the DSSE JSON
    /// the enqueue site stored in the payload. The
    /// create-entry response is a MAP keyed by entry UUID
    /// (not a flat entry object): {uuid: entry}, where entry
    /// carries logIndex, integratedTime, and the inclusion
    /// proof under verification.inclusionProof. 201 with a
    /// parseable entry is SENT and the receipt — log index,
    /// uuid, integrated time, tree size, root hash, witness
    /// hash, checkpoint root, TSA genTime, recorded time,
    /// all from the response or the payload, never invented
    /// — is merged into the checkpoint's quorum receipt;
    /// 4xx is DROPPED (retrying a refused entry helps no
    /// one); anything else — 5xx, timeout, transport
    /// failure, or a 201 whose body cannot be read as a real
    /// entry — is a retry (a re-submit is harmless: the
    /// entry is content-addressed).
    /// Extract the UUID from a Rekor 409 message body:
    /// `{"code":409,"message":"an equivalent entry already exists
    /// in the transparency log with UUID <hex>"}`.
    /// Rekor UUIDs are 80 hex chars; take the full contiguous
    /// hex run, not a fixed length — a fixed 64 truncated the
    /// UUID and the follow-up GET 404'd on an entry that exists.
    fn extract_rekor_uuid(resp: &[u8]) -> Option<String> {
        let msg = serde_json::from_slice::<serde_json::Value>(resp)
            .ok()?
            .get("message")?
            .as_str()?
            .to_string();
        let marker = "with UUID ";
        let start = msg.find(marker)? + marker.len();
        let uuid: String = msg[start..]
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .collect();
        if !uuid.is_empty() {
            Some(uuid)
        } else {
            None
        }
    }

    /// Fetch an existing Rekor entry by UUID (the 409 resolution
    /// path). Returns the (uuid, entry) pair in the same
    /// {uuid: entry} shape the 201 path yields, or a
    /// DispatchOutcome for the caller to return.
    fn fetch_rekor_entry(
        post_url: &str,
        uuid: &str,
    ) -> Result<(String, serde_json::Value), DispatchOutcome> {
        let base = post_url.strip_suffix("/api/v1/log/entries").ok_or_else(
            || {
                DispatchOutcome::Dropped(format!(
                    "rekor URL does not end in /api/v1/log/entries: {}",
                    post_url
                ))
            },
        )?;
        let url = format!("{}/api/v1/log/entries/{}", base, uuid);
        let (status, body) =
            http_client::get(&url, &[], Duration::from_secs(10)).map_err(
                |e| {
                    DispatchOutcome::Retry(format!(
                        "rekor entry fetch failed: {}",
                        e
                    ))
                },
            )?;
        if status == 404 {
            // The 409 proves the entry exists; a 404 on the
            // read is a recoverable inconsistency, not a
            // missing entry. The live cause for rows 7/9/12
            // was UUID truncation: extract_rekor_uuid took
            // 64 chars, Rekor UUIDs are 80, so the GET
            // named an entry that does not exist (fixed by
            // taking the full hex run). Retry so a later
            // attempt can fetch the entry; a genuinely
            // missing entry exhausts the bounded retries
            // with this error instead of being silently
            // dropped.
            let body_txt = String::from_utf8_lossy(&body);
            let snippet: String = body_txt.chars().take(200).collect();
            return Err(DispatchOutcome::Retry(format!(
                "rekor 409 named entry {} but GET returned 404 (recoverable read inconsistency; url {} body {})",
                uuid, url, snippet
            )));
        }
        if status != 200 {
            return Err(DispatchOutcome::Retry(format!(
                "rekor entry fetch HTTP {} (want 200)",
                status
            )));
        }
        let entry_json: serde_json::Value =
            serde_json::from_slice(&body).map_err(|e| {
                DispatchOutcome::Retry(format!(
                    "rekor entry fetch unreadable: {}",
                    e
                ))
            })?;
        match entry_json.as_object().and_then(|m| m.iter().next()) {
            Some((u, e)) => Ok((u.clone(), e.clone())),
            None => Err(DispatchOutcome::Retry(
                "rekor entry fetch without an entry".to_string(),
            )),
        }
    }

    /// Verify a fetched Rekor entry is the artifact this row
    /// expected: decode the entry's base64 body, read
    /// spec.payloadHash.value, and compare it to the row's
    /// witness_hash (both are the hex SHA-256 of the artifact
    /// canonical bytes). A mismatch, an undecodable body, or
    /// a missing payloadHash is DROPPED — fail closed, never
    /// record a receipt for an entry that is not this row's
    /// artifact.
    fn verify_rekor_entry_matches(
        entry: &serde_json::Value,
        witness_hash: &str,
    ) -> Result<(), DispatchOutcome> {
        let body_b64 = match entry.get("body").and_then(|v| v.as_str()) {
            Some(b) => b,
            None => {
                return Err(DispatchOutcome::Dropped(
                    "rekor 409 entry has no body (cannot verify artifact match)"
                        .to_string(),
                ));
            }
        };
        let body_bytes = match B64.decode(body_b64) {
            Ok(b) => b,
            Err(_) => {
                return Err(DispatchOutcome::Dropped(
                    "rekor 409 entry body is not base64 (cannot verify artifact match)"
                        .to_string(),
                ));
            }
        };
        let body: serde_json::Value = match serde_json::from_slice(&body_bytes)
        {
            Ok(b) => b,
            Err(_) => {
                return Err(DispatchOutcome::Dropped(
                    "rekor 409 entry body does not decode (cannot verify artifact match)"
                        .to_string(),
                ));
            }
        };
        let payload_hash = body
            .get("spec")
            .and_then(|s| s.get("payloadHash"))
            .and_then(|p| p.get("value"))
            .and_then(|v| v.as_str());
        match payload_hash {
            Some(h) if h == witness_hash => Ok(()),
            Some(h) => Err(DispatchOutcome::Dropped(format!(
                "rekor 409 entry payloadHash {} does not match row witness_hash {}",
                h, witness_hash
            ))),
            None => Err(DispatchOutcome::Dropped(
                "rekor 409 entry has no spec.payloadHash (cannot verify artifact match)"
                    .to_string(),
            )),
        }
    }

    /// Step 3 Decision 2 gate, as a pure decision (no
    /// network): Err(reason) when `url` is the production
    /// Rekor host and the approval flag is not set; Ok(())
    /// otherwise. `dispatch_rekor` turns the Err into a
    /// terminal DROPPED row.
    fn production_gate(&self, url: &str) -> Result<(), String> {
        if is_production_rekor_url(url) && !self.production_approved {
            Err("rekor production witness refused: IL2_WITNESS_PRODUCTION_APPROVED=1 is not set (production Rekor requires separate explicit approval)".to_string())
        } else {
            Ok(())
        }
    }

    fn dispatch_rekor(&self, item: &OutboxItem, payload: &serde_json::Value) -> DispatchOutcome {
        let checkpoint_seq = payload
            .get("checkpoint_seq")
            .and_then(|v| v.as_i64())
            .unwrap_or(-1);
        let body = match payload.get("rekor_body") {
            Some(b) => serde_json::to_string(b).unwrap_or_default(),
            None => {
                return DispatchOutcome::Dropped(
                    "witness payload has no rekor_body".to_string(),
                );
            }
        };
        // The LIVE configured Rekor URL wins over the destination
        // stored at enqueue time. The stored value is a snapshot
        // of the config, and a URL change (failover, or a
        // corrected IL2_WITNESS_REKOR_URL) must rescue stuck
        // rows: a row pinned to a dead URL can never be
        // re-driven otherwise — the worker and the
        // /audit/outbox/retry endpoint both dispatch through
        // here, and the retry endpoint only resets the count.
        // (Found live 2026-11-27, Rekor D3: rows enqueued
        // under https://127.0.0.1:9 stayed EXHAUSTED after the
        // sidecar restarted with the good staging URL, because
        // dispatch kept posting to the stored dead URL.)
        // The stored destination is only a fallback when the
        // worker has no configured URL. This matches
        // dispatch_s3, which already uses the live S3 config
        // and ignores the stored destination.
        let url = if !self.rekor_url.is_empty() {
            self.rekor_url.clone()
        } else {
            item.destination.clone()
        };
        // Step 3 Decision 2 — fail-closed production gate:
        // a dispatch to the production Rekor host is refused
        // unless IL2_WITNESS_PRODUCTION_APPROVED=1 is
        // explicitly set. The row is DROPPED (terminal, never
        // retried into a production POST) with the missing
        // approval named. Staging and private instances are
        // unaffected, and the gate reads the EFFECTIVE url —
        // the live configured URL wins over the stored
        // destination above, so a stale stored production
        // destination cannot bypass it.
        if let Err(reason) = self.production_gate(&url) {
            return DispatchOutcome::Dropped(reason);
        }
        let (status, resp) = match http_client::post(
            &url,
            &[],
            "application/json",
            body.as_bytes(),
            Duration::from_secs(10),
        ) {
            Ok(r) => r,
            Err(e) => return DispatchOutcome::Retry(format!("rekor POST failed: {}", e)),
        };
        // A 409 is NOT a refusal: Rekor says "an equivalent
        // entry already exists in the transparency log with
        // UUID <uuid>" — publication already succeeded, and
        // the receipt was lost (the worker dropped the row
        // before recording it). Resolve the existing entry
        // (the UUID is in the 409 message body) and build
        // the receipt from it, exactly as the 201 path does.
        // A 409 whose UUID cannot be extracted, or whose
        // entry cannot be fetched, is a genuine refusal
        // (Dropped); a network failure on the fetch is
        // transient (Retry). Found live 2026-11-27: three
        // rows (checkpoint seq 6, seq 8, super_seq 1)
        // DROPPED on 409 while their entries were in the
        // staging log — publication true, receipt false.
        let (entry_uuid, entry) = if status == 201 {
            let resp_json: serde_json::Value =
                match serde_json::from_slice(&resp) {
                    Ok(v) => v,
                    Err(e) => {
                        return DispatchOutcome::Retry(format!(
                            "rekor 201 with unreadable body: {}",
                            e
                        ));
                    }
                };
            // Real Rekor shape: {uuid: entry}. The entry's
            // own fields are the receipt — a log index or
            // uuid from anywhere else would be fabricated
            // metadata.
            match resp_json.as_object().and_then(|m| m.iter().next()) {
                Some((u, e)) => (u.clone(), e.clone()),
                None => {
                    return DispatchOutcome::Retry(
                        "rekor 201 without an entry".to_string(),
                    );
                }
            }
        } else if status == 409 {
            let uuid = match Self::extract_rekor_uuid(&resp) {
                Some(u) => u,
                None => {
                    return DispatchOutcome::Dropped(
                        "rekor 409 without a UUID in the message"
                            .to_string(),
                    );
                }
            };
            let (u, e) = match Self::fetch_rekor_entry(&url, &uuid) {
                Ok((u, e)) => (u, e),
                Err(outcome) => return outcome,
            };
            // Verify the fetched entry is THIS row's artifact
            // before recording a receipt for it: decode the
            // entry's base64 body and compare
            // spec.payloadHash.value to the row's witness_hash
            // (both are the hex SHA-256 of the artifact
            // canonical bytes). A mismatch, an undecodable
            // body, or a missing payloadHash is DROPPED — fail
            // closed, never record a receipt for an entry
            // that is not this row's artifact. (Edge case
            // raised 2026-11-27: a collision or stale
            // response must never write a mismatched receipt.)
            let witness_hash = payload
                .get("witness_hash")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if let Err(outcome) =
                Self::verify_rekor_entry_matches(&e, witness_hash)
            {
                return outcome;
            }
            (u, e)
        } else if (400..500).contains(&status) {
            return DispatchOutcome::Dropped(format!(
                "rekor refused the entry (HTTP {})",
                status
            ));
        } else {
            return DispatchOutcome::Retry(format!(
                "rekor answered HTTP {} (want 201)",
                status
            ));
        };
        let log_index = entry.get("logIndex").and_then(|v| v.as_u64());
        // integratedTime is a string of unix seconds in the
        // real API; accept a bare number too.
        let integrated_time = entry
            .get("integratedTime")
            .and_then(|v| {
                v.as_u64().or_else(|| {
                    v.as_str().and_then(|s| s.parse::<u64>().ok())
                })
            });
        let proof = entry
            .get("verification")
            .and_then(|v| v.get("inclusionProof"));
        let root_hash = proof
            .and_then(|p| p.get("rootHash"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let tree_size = proof
            .and_then(|p| p.get("treeSize"))
            .and_then(|v| v.as_u64());
        let (Some(log_index), Some(integrated_time), Some(root_hash), Some(tree_size)) =
            (log_index, integrated_time, root_hash, tree_size)
        else {
            return DispatchOutcome::Retry(
                "rekor 201 entry is missing logIndex/integratedTime/inclusionProof"
                    .to_string(),
            );
        };
        // Event rows (Item 6) merge into `event_receipts`
        // instead, with `event_key` + `leaf_seq` in place of
        // the checkpoint fields.
        let event_key = payload
            .get("event_key")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let leaf_seq = payload
            .get("leaf_seq")
            .and_then(|v| v.as_i64())
            .unwrap_or(-1);
        let witness_hash = payload
            .get("witness_hash")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let backend_name = payload
            .get("backend")
            .and_then(|v| v.as_str())
            .unwrap_or("rekor");
        // The artifact's own signature, for the auditor: the
        // DSSE entry carries the DSSE signature (over the
        // PAE), not the artifact's signature, so the receipt
        // must carry it — without it the auditor cannot
        // rebuild the artifact bytes to check payloadHash,
        // the PAE, or the envelopeHash. The row's
        // artifact_json is the source; a row without one
        // records null and the auditor fails that receipt
        // closed rather than guessing.
        let artifact_signature_b64: Option<String> = payload
            .get("artifact_json")
            .and_then(|v| v.as_str())
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
            .and_then(|a| {
                a.get("signature_b64")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            });
        // Super rows (Item 11) merge into
        // `super_checkpoint_receipts` instead, with
        // `super_seq` + `super_root` in place of the
        // checkpoint fields.
        let super_seq = payload
            .get("super_seq")
            .and_then(|v| v.as_i64());
        if let Some(seq) = &super_seq {
            let receipt = serde_json::json!({
                "backend": "rekor",
                "log_index": log_index,
                "entry_uuid": entry_uuid,
                "integrated_time": integrated_time,
                "tree_size": tree_size,
                "root_hash": root_hash,
                "witness_hash": witness_hash,
                "artifact_signature_b64": artifact_signature_b64,
                "super_seq": seq,
                "super_root": payload.get("super_root_hex").and_then(|v| v.as_str()).unwrap_or(""),
                "tsa_gen_time": payload.get("tsa_gen_time").and_then(|v| v.as_i64()).unwrap_or(0),
                "recorded_at_unix": now_unix(),
            });
            if let Err(e) = self.store.record_super_witness_receipt(
                *seq,
                backend_name,
                &receipt.to_string(),
            ) {
                // The entry IS in the log; the receipt row is
                // derived evidence. Log it, do not retry the
                // publish — a re-submit would mint a second
                // entry for the same hash.
                eprintln!(
                    "outbox: super receipt for super {} not recorded (logged): {}",
                    seq, e
                );
            }
        } else if let Some(key) = &event_key {
            let receipt = serde_json::json!({
                "backend": "rekor",
                "log_index": log_index,
                "entry_uuid": entry_uuid,
                "integrated_time": integrated_time,
                "tree_size": tree_size,
                "root_hash": root_hash,
                "witness_hash": witness_hash,
                "artifact_signature_b64": artifact_signature_b64,
                "event_key": key,
                "leaf_seq": leaf_seq,
                "recorded_at_unix": now_unix(),
            });
            if let Err(e) = self.store.record_event_receipt(
                key,
                backend_name,
                &receipt.to_string(),
            ) {
                // The entry IS in the log; the receipt row is
                // derived evidence. Log it, do not retry the
                // publish — a re-submit would mint a second
                // entry for the same hash.
                eprintln!(
                    "outbox: event receipt for {} not recorded (logged): {}",
                    key, e
                );
            }
        } else if checkpoint_seq >= 0 {
            let tsa_gen_time = payload
                .get("tsa_gen_time")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let checkpoint_root = payload
                .get("checkpoint_root_hex")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let receipt = serde_json::json!({
                "backend": "rekor",
                "log_index": log_index,
                "entry_uuid": entry_uuid,
                "integrated_time": integrated_time,
                "tree_size": tree_size,
                "root_hash": root_hash,
                "witness_hash": witness_hash,
                "artifact_signature_b64": artifact_signature_b64,
                "checkpoint_root": checkpoint_root,
                "tsa_gen_time": tsa_gen_time,
                "recorded_at_unix": now_unix(),
            });
            if let Err(e) = self.store.record_witness_receipt(
                checkpoint_seq,
                backend_name,
                &receipt.to_string(),
            ) {
                // The entry IS in the log; the receipt row is
                // derived evidence. Log it, do not retry the
                // publish — a re-submit would mint a second
                // entry for the same hash.
                eprintln!(
                    "outbox: witness receipt for checkpoint {} not recorded (logged): {}",
                    checkpoint_seq, e
                );
            }
        }
        DispatchOutcome::Sent
    }

    /// Send one attestation frame to one peer over the
    /// existing gossip transport and honour the outcome byte
    /// the broadcast used to ignore: ACCEPTED (0) is SENT,
    /// REJECTED (1) or QUARANTINE (2) is DROPPED (the peer
    /// got it and refused — a re-send is a duplicate the
    /// receiver dedupes, or a peer that quarantined us),
    /// no byte back is a retry.
    /// Dispatch one gossip-frame row (attestation or pack):
    /// decode the framed bytes from the payload and send
    /// them to the peer, mapping the outcome byte. The
    /// `label` names the frame in the row's last_error.
    fn dispatch_gossip_frame(&self, item: &OutboxItem, label: &str) -> DispatchOutcome {
        let payload: serde_json::Value = match serde_json::from_str(&item.payload_json) {
            Ok(v) => v,
            Err(e) => {
                return DispatchOutcome::Dropped(format!(
                    "{} payload is not JSON: {}",
                    label, e
                ));
            }
        };
        let frame_b64 = payload
            .get("frame_b64")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let peer_hex = payload
            .get("peer_node_id_hex")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let frame = match crate::base64_decode(frame_b64) {
            Ok(f) => f,
            Err(e) => {
                return DispatchOutcome::Dropped(format!(
                    "{} frame_b64 does not decode: {}",
                    label, e
                ));
            }
        };
        let peer_id: [u8; 32] = match hex_to_id(peer_hex) {
            Some(id) => id,
            None => {
                return DispatchOutcome::Dropped(format!(
                    "{} peer_node_id_hex is not 64 hex: {}",
                    label, peer_hex
                ));
            }
        };
        let addr: SocketAddr = match item.destination.parse() {
            Ok(a) => a,
            Err(e) => {
                return DispatchOutcome::Dropped(format!(
                    "{} destination is not a socket addr: {}",
                    label, e
                ));
            }
        };
        let outcomes = send_gossip_frame_outcomes(
            &frame,
            &[(peer_id, addr)],
            &format!("outbox {}", label),
        );
        match outcomes.into_iter().next() {
            Some((_, Some(0))) => DispatchOutcome::Sent,
            Some((_, Some(1))) => {
                DispatchOutcome::Dropped(format!("peer rejected the {}", label))
            }
            Some((_, Some(2))) => {
                DispatchOutcome::Dropped("peer quarantined this node".to_string())
            }
            Some((_, Some(other))) => DispatchOutcome::Retry(format!(
                "peer answered unknown outcome byte {}",
                other
            )),
            Some((_, None)) => {
                DispatchOutcome::Retry("no outcome byte back from peer".to_string())
            }
            None => DispatchOutcome::Retry("no outcome from send".to_string()),
        }
    }
}

/// Poll interval from the environment, in seconds.
/// `IL2_OUTBOX_POLL_SECS` unset, 0, or unparseable = 2s.
pub fn poll_secs_from_env() -> u64 {
    std::env::var("IL2_OUTBOX_POLL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|v| *v > 0)
        .unwrap_or(2)
}

/// Default Rekor submission URL. Overridden by
/// `IL2_WITNESS_REKOR_URL` (the witness module owns the
/// env name; the dispatcher only carries the value).
pub fn rekor_url_from_env() -> String {
    std::env::var("IL2_WITNESS_REKOR_URL")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "https://rekor.sigstore.dev/api/v1/log/entries".to_string())
}

/// Whether production Rekor witnessing is explicitly
/// approved. `IL2_WITNESS_PRODUCTION_APPROVED=1` is the
/// only approving value (matches tools/il2_doctor.py) —
/// unset, empty, or anything else means NOT approved.
pub fn production_approved_from_env() -> bool {
    std::env::var("IL2_WITNESS_PRODUCTION_APPROVED")
        .map(|v| v == "1")
        .unwrap_or(false)
}

/// The production Rekor host. A dispatch to this host is a
/// production witness publication and needs the explicit
/// approval flag (Step 3 Decision 2). Staging
/// (rekor.sigstage.dev) and private instances are unaffected.
pub const PRODUCTION_REKOR_HOST: &str = "rekor.sigstore.dev";

/// True when `url` names the production Rekor host. The host
/// is extracted from the authority (after "://" up to the
/// next '/', ':', '?', or '#') and compared
/// case-insensitively, so a production host smuggled into a
/// query string or path does not match — and a staging or
/// private host never does. Userinfo is stripped first: the
/// host is the part after the LAST '@' (the proxy parser in
/// http_client.rs uses the same rule, and a percent-encoded
/// '@' (%40) inside userinfo is not a separator) — without
/// this, "user:pass@rekor.sigstore.dev" would parse as host
/// "user" and evade the gate. (The HTTP client would fail
/// such a URL at DNS resolution before any POST, since it
/// resolves the whole userinfo-laden hostport — but the gate
/// must be right on its own terms, not depend on that.)
pub fn is_production_rekor_url(url: &str) -> bool {
    let after_scheme = match url.find("://") {
        Some(i) => &url[i + 3..],
        None => url,
    };
    let authority = after_scheme
        .split(|c| c == '/' || c == '?' || c == '#')
        .next()
        .unwrap_or("");
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let host = hostport.split(':').next().unwrap_or("");
    host.eq_ignore_ascii_case(PRODUCTION_REKOR_HOST)
}

fn hex_to_id(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
        out[i] = b;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::hex32;
    use crate::store::AuditStore;

    fn mem_store() -> Arc<AuditStore> {
        Arc::new(AuditStore::open(":memory:").unwrap())
    }

    fn dispatcher(store: Arc<AuditStore>) -> OutboxDispatcher {
        OutboxDispatcher::new(store, HashMap::new(), rekor_url_from_env(), None, 2)
    }

    fn dispatcher_with_s3(
        store: Arc<AuditStore>,
        cfg: crate::s3::S3Config,
    ) -> OutboxDispatcher {
        OutboxDispatcher::new(store, HashMap::new(), rekor_url_from_env(), Some(cfg), 2)
    }

    #[test]
    fn extract_rekor_uuid_takes_full_80_char_uuid() {
        // Real staging-Rekor UUIDs are 80 hex chars. A fixed 64-char
        // take truncated the UUID and the follow-up GET 404'd on an
        // entry that exists (rows 7/9/12, 2026-11-27).
        let real = "71d46696179fcd5d2acb1b494a8ac1eb18f8547443d85655eca57ed620cdc7f84460e9697177afa3";
        assert_eq!(real.len(), 80);
        let body = serde_json::json!({
            "code": 409,
            "message": format!("an equivalent entry already exists in the transparency log with UUID {}", real)
        });
        assert_eq!(
            OutboxDispatcher::extract_rekor_uuid(serde_json::to_vec(&body).unwrap().as_slice()),
            Some(real.to_string())
        );
        // A trailing non-hex char (e.g. punctuation) ends the run.
        let body2 = serde_json::json!({
            "code": 409,
            "message": format!("an equivalent entry already exists in the transparency log with UUID {}.", real)
        });
        assert_eq!(
            OutboxDispatcher::extract_rekor_uuid(serde_json::to_vec(&body2).unwrap().as_slice()),
            Some(real.to_string())
        );
        // No UUID at all -> None.
        let body3 = serde_json::json!({"code": 409, "message": "conflict"});
        assert_eq!(
            OutboxDispatcher::extract_rekor_uuid(serde_json::to_vec(&body3).unwrap().as_slice()),
            None
        );
    }

    #[test]
    fn rekor_dispatch_resolves_409_to_existing_entry() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        // A stub Rekor: the POST is a duplicate (409 naming
        // the existing entry), the GET serves that entry. The
        // dispatch must resolve the 409 and return Sent with
        // the fetched entry's receipt — not drop the row.
        // (Live 2026-11-27: three rows DROPPED on 409 while
        // their entries were in the staging log.)
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut tcp, _) = match listener.accept() {
                    Ok(c) => c,
                    Err(_) => break,
                };
                let mut reader = BufReader::new(tcp.try_clone().unwrap());
                let mut line = String::new();
                let mut content_length = 0usize;
                let mut request_line = String::new();
                loop {
                    line.clear();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    if request_line.is_empty() {
                        request_line = line.trim_end().to_string();
                    }
                    if line.trim_end().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; content_length];
                if content_length > 0 {
                    let _ = reader.read_exact(&mut body);
                }
                seen2.lock().unwrap().push(request_line.clone());
                let uuid = "aa".repeat(40);  // realistic Rekor UUID: 80 hex chars
                let (status, body) = if request_line.starts_with("POST ") {
                    (
                        409,
                        serde_json::json!({
                            "code": 409,
                            "message": format!(
                                "an equivalent entry already exists in the transparency log with UUID {}",
                                uuid
                            ),
                        })
                        .to_string(),
                    )
                } else {
                    // The fetched entry must carry a body whose
                    // spec.payloadHash.value matches the row's
                    // witness_hash ("ab" * 32), or the 409 path
                    // drops it as a mismatched artifact.
                    let body_json = serde_json::json!({
                        "kind": "dsse",
                        "apiVersion": "0.0.1",
                        "spec": {
                            "payloadHash": {"algorithm": "sha256",
                                "value": "ab".repeat(32)},
                            "envelopeHash": {"algorithm": "sha256",
                                "value": "00".repeat(32)},
                            "signatures": [{"signature": "c2ln",
                                "verifier": "cHVi"}],
                        },
                    });
                    let body_b64 = {
                        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
                        B64.encode(serde_json::to_string(&body_json).unwrap())
                    };
                    let entry = serde_json::json!({
                        uuid.clone(): {
                            "body": body_b64,
                            "logIndex": 7,
                            "integratedTime": "1700000000",
                            "verification": {"inclusionProof": {
                                "rootHash": "00".repeat(32),
                                "treeSize": 1,
                                "logIndex": 7,
                                "hashes": [],
                            }},
                        }
                    });
                    (200, serde_json::to_string(&entry).unwrap())
                };
                let reason = if status == 409 { "Conflict" } else { "OK" };
                let _ = tcp.write_all(format!(
                    "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status, reason, body.len(), body
                ).as_bytes());
                let _ = tcp.flush();
            }
        });
        let store = mem_store();
        let d = OutboxDispatcher::new(
            Arc::clone(&store),
            HashMap::new(),
            format!("http://127.0.0.1:{}/api/v1/log/entries", port),
            None,
            2,
        );
        let item = OutboxItem {
            id: 1,
            kind: KIND_WITNESS.to_string(),
            destination: format!("http://127.0.0.1:{}/api/v1/log/entries", port),
            payload_json: serde_json::json!({
                "checkpoint_seq": 42,
                "backend": "rekor",
                "backend_kind": "rekor",
                "node_id": "node-00",
                "artifact_json": "{\"payload\":{},\"signature_b64\":\"c2ln\"}",
                "witness_hash": "ab".repeat(32),
                "previous_witness_hash": serde_json::Value::Null,
                "checkpoint_root_hex": "00".repeat(32),
                "tsa_gen_time": 1700000000,
                "rekor_body": {"kind": "dsse", "apiVersion": "0.0.1",
                    "spec": {"proposedContent": {"envelope": "e30=",
                        "verifiers": ["cHVi"]}}},
            })
            .to_string(),
            retry_count: 9,
        };
        assert!(matches!(d.dispatch(&item), DispatchOutcome::Sent));
        // The stub saw the POST (409) and then the GET that
        // resolved the existing entry.
        let reqs = seen.lock().unwrap();
        assert_eq!(reqs.len(), 2, "stub saw: {:?}", *reqs);
        assert!(reqs[0].starts_with("POST /api/v1/log/entries "),
            "first request: {}", reqs[0]);
        assert!(reqs[1].starts_with(
            &format!("GET /api/v1/log/entries/{} ", "aa".repeat(40))),
            "second request: {}", reqs[1]);
    }

    #[test]
    fn rekor_dispatch_drops_409_entry_with_mismatched_payload_hash() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        // Same stub as above, but the fetched entry's
        // payloadHash ("cd" * 32) does NOT match the row's
        // witness_hash ("ab" * 32): the dispatch must DROP
        // the row, never record a receipt for an entry that
        // is not this row's artifact.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut tcp, _) = match listener.accept() {
                    Ok(c) => c,
                    Err(_) => break,
                };
                let mut reader = BufReader::new(tcp.try_clone().unwrap());
                let mut line = String::new();
                let mut content_length = 0usize;
                let mut request_line = String::new();
                loop {
                    line.clear();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    if request_line.is_empty() {
                        request_line = line.trim_end().to_string();
                    }
                    if line.trim_end().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; content_length];
                if content_length > 0 {
                    let _ = reader.read_exact(&mut body);
                }
                let uuid = "aa".repeat(40);  // realistic Rekor UUID: 80 hex chars
                let (status, body) = if request_line.starts_with("POST ") {
                    (
                        409,
                        serde_json::json!({
                            "code": 409,
                            "message": format!(
                                "an equivalent entry already exists in the transparency log with UUID {}",
                                uuid
                            ),
                        })
                        .to_string(),
                    )
                } else {
                    let body_json = serde_json::json!({
                        "kind": "dsse",
                        "apiVersion": "0.0.1",
                        "spec": {
                            "payloadHash": {"algorithm": "sha256",
                                "value": "cd".repeat(32)},
                            "envelopeHash": {"algorithm": "sha256",
                                "value": "00".repeat(32)},
                            "signatures": [{"signature": "c2ln",
                                "verifier": "cHVi"}],
                        },
                    });
                    let body_b64 = {
                        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
                        B64.encode(serde_json::to_string(&body_json).unwrap())
                    };
                    let entry = serde_json::json!({
                        uuid.clone(): {
                            "body": body_b64,
                            "logIndex": 7,
                            "integratedTime": "1700000000",
                            "verification": {"inclusionProof": {
                                "rootHash": "00".repeat(32),
                                "treeSize": 1,
                                "logIndex": 7,
                                "hashes": [],
                            }},
                        }
                    });
                    (200, serde_json::to_string(&entry).unwrap())
                };
                let reason = if status == 409 { "Conflict" } else { "OK" };
                let _ = tcp.write_all(format!(
                    "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status, reason, body.len(), body
                ).as_bytes());
                let _ = tcp.flush();
            }
        });
        let store = mem_store();
        let d = OutboxDispatcher::new(
            Arc::clone(&store),
            HashMap::new(),
            format!("http://127.0.0.1:{}/api/v1/log/entries", port),
            None,
            2,
        );
        let item = OutboxItem {
            id: 1,
            kind: KIND_WITNESS.to_string(),
            destination: format!("http://127.0.0.1:{}/api/v1/log/entries", port),
            payload_json: serde_json::json!({
                "checkpoint_seq": 42,
                "backend": "rekor",
                "backend_kind": "rekor",
                "node_id": "node-00",
                "artifact_json": "{\"payload\":{},\"signature_b64\":\"c2ln\"}",
                "witness_hash": "ab".repeat(32),
                "previous_witness_hash": serde_json::Value::Null,
                "checkpoint_root_hex": "00".repeat(32),
                "tsa_gen_time": 1700000000,
                "rekor_body": {"kind": "dsse", "apiVersion": "0.0.1",
                    "spec": {"proposedContent": {"envelope": "e30=",
                        "verifiers": ["cHVi"]}}},
            })
            .to_string(),
            retry_count: 9,
        };
        assert!(matches!(
            d.dispatch(&item),
            DispatchOutcome::Dropped(_)
        ));
    }

    #[test]
    fn rekor_dispatch_retries_409_entry_when_fetch_404s() {
        // The 409 proves the entry exists; a 404 on the
        // read is a recoverable inconsistency (the live
        // cause for rows 7/9/12 was UUID truncation — the
        // extractor took 64 chars, Rekor UUIDs are 80 —
        // not a replica problem). The dispatch must RETRY,
        // never DROP a recoverable entry — a genuinely
        // missing entry exhausts the bounded retries with
        // this error instead of being silently dropped.
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut tcp, _) = match listener.accept() {
                    Ok(c) => c,
                    Err(_) => break,
                };
                let mut reader = BufReader::new(tcp.try_clone().unwrap());
                let mut line = String::new();
                let mut content_length = 0usize;
                let mut request_line = String::new();
                loop {
                    line.clear();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    if request_line.is_empty() {
                        request_line = line.trim_end().to_string();
                    }
                    if line.trim_end().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; content_length];
                if content_length > 0 {
                    let _ = reader.read_exact(&mut body);
                }
                let uuid = "aa".repeat(40);  // realistic Rekor UUID: 80 hex chars
                let (status, body) = if request_line.starts_with("POST ") {
                    (
                        409,
                        serde_json::json!({
                            "code": 409,
                            "message": format!(
                                "an equivalent entry already exists in the transparency log with UUID {}",
                                uuid
                            ),
                        })
                        .to_string(),
                    )
                } else {
                    // Empty-body 404, as the staging read
                    // path returns it.
                    (404, String::new())
                };
                let reason = if status == 409 { "Conflict" } else { "Not Found" };
                let _ = tcp.write_all(format!(
                    "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status, reason, body.len(), body
                ).as_bytes());
                let _ = tcp.flush();
            }
        });
        let store = mem_store();
        let d = OutboxDispatcher::new(
            Arc::clone(&store),
            HashMap::new(),
            format!("http://127.0.0.1:{}/api/v1/log/entries", port),
            None,
            2,
        );
        let item = OutboxItem {
            id: 1,
            kind: KIND_WITNESS.to_string(),
            destination: format!("http://127.0.0.1:{}/api/v1/log/entries", port),
            payload_json: serde_json::json!({
                "checkpoint_seq": 42,
                "backend": "rekor",
                "backend_kind": "rekor",
                "node_id": "node-00",
                "artifact_json": "{\\\"payload\\\":{},\\\"signature_b64\\\":\\\"c2ln\\\"}",
                "witness_hash": "ab".repeat(32),
                "previous_witness_hash": serde_json::Value::Null,
                "checkpoint_root_hex": "00".repeat(32),
                "tsa_gen_time": 1700000000,
                "rekor_body": {"kind": "dsse", "apiVersion": "0.0.1",
                    "spec": {"proposedContent": {"envelope": "e30=",
                        "verifiers": ["cHVi"]}}},
            })
            .to_string(),
            retry_count: 0,
        };
        assert!(matches!(
            d.dispatch(&item),
            DispatchOutcome::Retry(_)
        ));
    }

    #[test]
    fn policy_capped_delay_doubles_then_caps() {
        let p = OutboxRetryPolicy::default();
        assert_eq!(p.capped_delay_secs(1), 4);
        assert_eq!(p.capped_delay_secs(2), 8);
        assert_eq!(p.capped_delay_secs(6), 128);
        // The shift caps at 6, so the delay plateaus at
        // 128s — the 300s cap only binds if the base ever
        // grows. Every value stays under the cap.
        assert_eq!(p.capped_delay_secs(7), 128);
        assert_eq!(p.capped_delay_secs(8), 128);
        assert_eq!(p.capped_delay_secs(100), 128);
    }

    #[test]
    fn policy_next_attempt_is_deterministic_and_inside_cap() {
        let p = OutboxRetryPolicy::default();
        for retry in 1..=10u32 {
            let a = p.next_attempt_unix(42, retry, 1_000_000);
            let b = p.next_attempt_unix(42, retry, 1_000_000);
            assert_eq!(a, b, "same inputs must give the same delay");
            assert!(a >= 1_000_000, "never in the past");
            assert!(
                a <= 1_000_000 + p.capped_delay_secs(retry) as i64,
                "jitter never exceeds the cap"
            );
        }
        // Different rows jitter differently (the hash mixes
        // the row id in), so a reconnecting fleet does not
        // thundering-herd on the same second.
        let a = p.next_attempt_unix(1, 3, 1_000_000);
        let b = p.next_attempt_unix(2, 3, 1_000_000);
        assert_ne!(a, b);
    }

    #[test]
    fn claim_is_atomic_and_disjoint() {
        let store = mem_store();
        let now = 1_000_000;
        for _ in 0..5 {
            store
                .enqueue_outbox("attestation", "127.0.0.1:1", "{}", now)
                .unwrap();
        }
        let first = store.claim_due_outbox(now, 3).unwrap();
        assert_eq!(first.len(), 3);
        let second = store.claim_due_outbox(now, 3).unwrap();
        assert_eq!(second.len(), 2);
        let third = store.claim_due_outbox(now, 3).unwrap();
        assert_eq!(third.len(), 0);
        let ids: Vec<i64> = first
            .iter()
            .chain(second.iter())
            .map(|r| r.id)
            .collect();
        let mut sorted = ids.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), 5, "no row claimed twice");
    }

    #[test]
    fn claim_skips_not_yet_due_rows() {
        let store = mem_store();
        store
            .enqueue_outbox("witness", "https://example.invalid", "{}", 1_000_000)
            .unwrap();
        store
            .enqueue_outbox("witness", "https://example.invalid", "{}", 2_000_000)
            .unwrap();
        let claimed = store.claim_due_outbox(1_500_000, 10).unwrap();
        assert_eq!(claimed.len(), 1);
    }

    #[test]
    fn crash_reset_requeues_inflight() {
        let store = mem_store();
        let now = 1_000_000;
        store
            .enqueue_outbox("witness", "https://example.invalid", "{}", now)
            .unwrap();
        let claimed = store.claim_due_outbox(now, 10).unwrap();
        assert_eq!(claimed.len(), 1);
        assert_eq!(store.claim_due_outbox(now, 10).unwrap().len(), 0);
        let n = store.reset_inflight_outbox().unwrap();
        assert_eq!(n, 1);
        assert_eq!(store.claim_due_outbox(now, 10).unwrap().len(), 1);
    }

    #[test]
    fn retry_policy_from_env_override_and_refusal() {
        let saved = std::env::var("IL2_OUTBOX_MAX_RETRIES").ok();
        std::env::remove_var("IL2_OUTBOX_MAX_RETRIES");
        assert_eq!(retry_policy_from_env().unwrap().max_retries, 10);
        std::env::set_var("IL2_OUTBOX_MAX_RETRIES", "3");
        assert_eq!(retry_policy_from_env().unwrap().max_retries, 3);
        std::env::set_var("IL2_OUTBOX_MAX_RETRIES", "0");
        assert!(retry_policy_from_env().is_err());
        std::env::set_var("IL2_OUTBOX_MAX_RETRIES", "abc");
        assert!(retry_policy_from_env().is_err());
        match saved {
            Some(v) => std::env::set_var("IL2_OUTBOX_MAX_RETRIES", v),
            None => std::env::remove_var("IL2_OUTBOX_MAX_RETRIES"),
        }
    }

    #[test]
    fn retry_exhausts_after_max_retries() {
        let store = mem_store();
        let d = dispatcher(Arc::clone(&store));
        let now = 1_000_000;
        // An unreachable attestation peer: connect fails,
        // so every attempt is a retry until the cap.
        let id = store
            .enqueue_outbox(
                "attestation",
                "127.0.0.1:1",
                &serde_json::json!({
                    "frame_b64": crate::base64_encode(&[0u8; 4]),
                    "peer_node_id_hex": "00".repeat(32),
                })
                .to_string(),
                now,
            )
            .unwrap();
        for _ in 0..10 {
            // Drive the worker pass with a due row: the
            // reschedule sets next_attempt in the future,
            // so force it due again by hand (a test-only
            // shortcut — the clock does not move here).
            let claimed = store.claim_due_outbox(i64::MAX, 10).unwrap();
            assert_eq!(claimed.len(), 1);
            d.dispatch_claimed(claimed.into_iter().next().unwrap());
        }
        let counts = store.outbox_counts().unwrap();
        let exhausted = counts
            .iter()
            .find(|(s, _)| s == "EXHAUSTED")
            .map(|(_, n)| *n)
            .unwrap_or(0);
        assert_eq!(exhausted, 1, "row {:?} must exhaust", id);
    }

    #[test]
    fn unknown_kind_is_dropped_not_retried() {
        let store = mem_store();
        let d = dispatcher(store);
        let item = OutboxItem {
            id: 1,
            kind: "smoke-signal".to_string(),
            destination: String::new(),
            payload_json: "{}".to_string(),
            retry_count: 0,
        };
        assert!(matches!(
            d.dispatch(&item),
            DispatchOutcome::Dropped(_)
        ));
    }

    #[test]
    fn malformed_witness_payload_is_dropped() {
        let store = mem_store();
        let d = dispatcher(store);
        let item = OutboxItem {
            id: 1,
            kind: KIND_WITNESS.to_string(),
            destination: "https://example.invalid".to_string(),
            payload_json: "not json".to_string(),
            retry_count: 0,
        };
        assert!(matches!(
            d.dispatch(&item),
            DispatchOutcome::Dropped(_)
        ));
    }

    #[test]
    fn s3_dispatch_puts_the_artifact_and_merges_the_quorum_receipt() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        // A stub S3: records the request, answers 200.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(tcp.try_clone().unwrap());
            let mut req = Vec::new();
            let mut line = String::new();
            let mut content_length = 0usize;
            loop {
                line.clear();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                req.extend_from_slice(line.as_bytes());
                if line.trim_end().is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; content_length];
            reader.read_exact(&mut body).unwrap();
            req.extend_from_slice(&body);
            *seen2.lock().unwrap() = req;
            let _ = tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
            let _ = tcp.flush();
        });
        let cfg = crate::s3::S3Config {
            endpoint: format!("http://127.0.0.1:{}", port),
            bucket: "il2-live-witness".to_string(),
            key_prefix: "il2-witness/".to_string(),
            region: "us-east-1".to_string(),
            access_key: "test".to_string(),
            secret_key: "test-secret".to_string(),
        };
        let store = mem_store();
        let d = dispatcher_with_s3(Arc::clone(&store), cfg);
        let artifact = "{\"payload\":{\"node_id\":\"node-00\"}}";
        let item = OutboxItem {
            id: 1,
            kind: KIND_WITNESS.to_string(),
            destination: format!("http://127.0.0.1:{}", port),
            payload_json: serde_json::json!({
                "checkpoint_seq": 1,
                "backend": "s3",
                "backend_kind": "s3",
                "node_id": "node-00",
                "artifact_json": artifact,
                "witness_hash": "ab".repeat(32),
                "checkpoint_root_hex": "00".repeat(32),
                "tsa_gen_time": 0,
            })
            .to_string(),
            retry_count: 0,
        };
        assert!(matches!(d.dispatch(&item), DispatchOutcome::Sent));
        let req = String::from_utf8(seen.lock().unwrap().clone()).unwrap();
        assert!(req.starts_with(
            "PUT /il2-live-witness/il2-witness/node-00/checkpoint-1.json HTTP/1.1"
        ));
        assert!(req.contains("Authorization: AWS4-HMAC-SHA256 Credential=test/"));
        assert!(req.ends_with(artifact));
        // The S3 receipt merged into the quorum shape.
        let (_, wit) = store.checkpoint_receipts(1).unwrap().unwrap();
        let quorum: serde_json::Value = serde_json::from_str(&wit.unwrap()).unwrap();
        assert_eq!(quorum["successful_witnesses"], serde_json::json!(["s3"]));
        assert_eq!(
            quorum["receipts"]["s3"]["object_url"],
            format!(
                "http://127.0.0.1:{}/il2-live-witness/il2-witness/node-00/checkpoint-1.json",
                port
            )
        );
        assert_eq!(quorum["receipts"]["s3"]["witness_hash"], "ab".repeat(32));
        // A Rekor receipt arriving afterwards merges in
        // (out-of-order arrival is normal: the backends
        // drain independently).
        store
            .record_witness_receipt(
                1,
                "rekor",
                &serde_json::json!({"backend": "rekor", "witness_hash": "ab".repeat(32)})
                    .to_string(),
            )
            .unwrap();
        let (_, wit) = store.checkpoint_receipts(1).unwrap().unwrap();
        let quorum: serde_json::Value = serde_json::from_str(&wit.unwrap()).unwrap();
        assert_eq!(
            quorum["successful_witnesses"],
            serde_json::json!(["rekor", "s3"])
        );
        // A legacy flat receipt migrates into the quorum
        // shape when a second backend's receipt lands.
        store
            .record_checkpoint_receipts(
                2,
                None,
                Some(
                    &serde_json::json!({"backend": "rekor", "witness_hash": "cd".repeat(32)})
                        .to_string(),
                ),
            )
            .unwrap();
        store
            .record_witness_receipt(
                2,
                "s3",
                &serde_json::json!({"backend": "s3", "witness_hash": "cd".repeat(32)})
                    .to_string(),
            )
            .unwrap();
        let (_, wit) = store.checkpoint_receipts(2).unwrap().unwrap();
        let quorum: serde_json::Value = serde_json::from_str(&wit.unwrap()).unwrap();
        assert_eq!(quorum["required_witnesses"], 1);
        assert_eq!(
            quorum["successful_witnesses"],
            serde_json::json!(["rekor", "s3"])
        );
        assert_eq!(quorum["receipts"]["rekor"]["witness_hash"], "cd".repeat(32));
    }

    #[test]
    fn s3_dispatch_without_config_is_dropped() {
        let store = mem_store();
        let d = dispatcher(store);
        let item = OutboxItem {
            id: 1,
            kind: KIND_WITNESS.to_string(),
            destination: "http://127.0.0.1:1".to_string(),
            payload_json: serde_json::json!({
                "checkpoint_seq": 1,
                "backend": "s3",
                "backend_kind": "s3",
                "node_id": "node-00",
                "artifact_json": "{}",
            })
            .to_string(),
            retry_count: 0,
        };
        assert!(matches!(
            d.dispatch(&item),
            DispatchOutcome::Dropped(_)
        ));
    }

    #[test]
    fn event_dispatch_publishes_to_both_backends_and_merges_into_event_receipts() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        // A stub S3: records the request, answers 200.
        let s3_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let s3_port = s3_listener.local_addr().unwrap().port();
        let s3_seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let s3_seen2 = s3_seen.clone();
        std::thread::spawn(move || {
            let (mut tcp, _) = s3_listener.accept().unwrap();
            let mut reader = BufReader::new(tcp.try_clone().unwrap());
            let mut req = Vec::new();
            let mut line = String::new();
            let mut content_length = 0usize;
            loop {
                line.clear();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                req.extend_from_slice(line.as_bytes());
                if line.trim_end().is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; content_length];
            reader.read_exact(&mut body).unwrap();
            req.extend_from_slice(&body);
            *s3_seen2.lock().unwrap() = req;
            let _ = tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
            let _ = tcp.flush();
        });
        // A stub Rekor: answers 201 with the real entry-map
        // shape (one uuid key, proof under
        // verification.inclusionProof).
        let rekor_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let rekor_port = rekor_listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut tcp, _) = rekor_listener.accept().unwrap();
            let mut reader = BufReader::new(tcp.try_clone().unwrap());
            let mut line = String::new();
            let mut content_length = 0usize;
            loop {
                line.clear();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if line.trim_end().is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; content_length];
            reader.read_exact(&mut body).unwrap();
            let entry = serde_json::json!({
                "entry-1": {
                    "logIndex": 7,
                    "integratedTime": "1700000000",
                    "verification": {"inclusionProof": {
                        "rootHash": "00".repeat(32),
                        "treeSize": 1,
                        "logIndex": 7,
                        "hashes": [],
                    }},
                }
            });
            let body = serde_json::to_string(&entry).unwrap();
            let _ = tcp.write_all(format!(
                "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(), body
            ).as_bytes());
            let _ = tcp.flush();
        });
        let cfg = crate::s3::S3Config {
            endpoint: format!("http://127.0.0.1:{}", s3_port),
            bucket: "il2-live-witness".to_string(),
            key_prefix: "il2-witness/".to_string(),
            region: "us-east-1".to_string(),
            access_key: "test".to_string(),
            secret_key: "test-secret".to_string(),
        };
        let store = mem_store();
        // The quorum skeleton first (required 2): the
        // per-backend receipts must merge into it, not
        // invent required 1.
        store
            .init_event_receipt("QUORUM_REVOCATION:42", 42, 2, &"ab".repeat(32), None)
            .unwrap();
        let d = OutboxDispatcher::new(
            Arc::clone(&store),
            HashMap::new(),
            format!("http://127.0.0.1:{}/api/v1/log/entries", rekor_port),
            Some(cfg),
            2,
        );
        let artifact = "{\"payload\":{\"event\":\"QUORUM_REVOCATION\"}}";
        let s3_item = OutboxItem {
            id: 1,
            kind: KIND_EVENT_WITNESS.to_string(),
            destination: format!("http://127.0.0.1:{}", s3_port),
            payload_json: serde_json::json!({
                "event_key": "QUORUM_REVOCATION:42",
                "event": "QUORUM_REVOCATION",
                "leaf_seq": 42,
                "backend": "s3",
                "backend_kind": "s3",
                "node_id": "node-00",
                "artifact_json": artifact,
                "witness_hash": "ab".repeat(32),
                "previous_witness_hash": serde_json::Value::Null,
            })
            .to_string(),
            retry_count: 0,
        };
        assert!(matches!(d.dispatch(&s3_item), DispatchOutcome::Sent));
        let req = String::from_utf8(s3_seen.lock().unwrap().clone()).unwrap();
        assert!(req.starts_with(
            "PUT /il2-live-witness/il2-witness/node-00/event-QUORUM_REVOCATION-42.json HTTP/1.1"
        ));
        assert!(req.ends_with(artifact));
        // The Rekor row carries a DSSE body (the mock, like the
        // real log, accepts dsse only now): the envelope payload
        // is the artifact bytes; the signature/verifier are
        // placeholders — the mock checks shape, not signatures.
        let dsse_envelope = serde_json::json!({
            "payloadType": "application/vnd.il2.witness+json",
            "payload": crate::base64_encode(artifact.as_bytes()),
            "signatures": [{ "keyid": "", "sig": "c2ln" }],
        });
        let dsse_body = serde_json::json!({
            "kind": "dsse",
            "apiVersion": "0.0.1",
            "spec": {
                "proposedContent": {
                    "envelope": dsse_envelope.to_string(),
                    "verifiers": ["cHVi"],
                },
            },
        });
        let rekor_item = OutboxItem {
            id: 2,
            kind: KIND_EVENT_WITNESS.to_string(),
            destination: format!("http://127.0.0.1:{}/api/v1/log/entries", rekor_port),
            payload_json: serde_json::json!({
                "event_key": "QUORUM_REVOCATION:42",
                "event": "QUORUM_REVOCATION",
                "leaf_seq": 42,
                "backend": "rekor",
                "backend_kind": "rekor",
                "node_id": "node-00",
                "artifact_json": artifact,
                "witness_hash": "ab".repeat(32),
                "previous_witness_hash": serde_json::Value::Null,
                "rekor_body": dsse_body,
            })
            .to_string(),
            retry_count: 0,
        };
        assert!(matches!(d.dispatch(&rekor_item), DispatchOutcome::Sent));
        // Both receipts merged into the event's quorum
        // receipt, required 2 preserved from the skeleton.
        let (_, receipt) = store
            .event_receipt("QUORUM_REVOCATION:42")
            .unwrap()
            .unwrap();
        let quorum: serde_json::Value = serde_json::from_str(&receipt).unwrap();
        assert_eq!(quorum["required_witnesses"], 2);
        assert_eq!(
            quorum["successful_witnesses"],
            serde_json::json!(["rekor", "s3"])
        );
        assert_eq!(quorum["receipts"]["rekor"]["log_index"], 7);
        assert_eq!(quorum["receipts"]["rekor"]["entry_uuid"], "entry-1");
        assert_eq!(quorum["receipts"]["rekor"]["leaf_seq"], 42);
        assert_eq!(
            quorum["receipts"]["s3"]["key"],
            "il2-witness/node-00/event-QUORUM_REVOCATION-42.json"
        );
        assert_eq!(quorum["receipts"]["s3"]["leaf_seq"], 42);
        // No checkpoint receipt was touched by either event
        // dispatch.
        assert!(store.checkpoint_receipts(42).unwrap().is_none());
    }

    /// A Rekor row whose stored destination is a dead URL
    /// must still publish when the worker is configured with
    /// a live URL: the live config wins over the snapshot
    /// stored at enqueue time (Rekor D3, 2026-11-27 — rows
    /// enqueued under https://127.0.0.1:9 stayed EXHAUSTED
    /// after the sidecar restarted with the good staging URL).
    #[test]
    fn rekor_dispatch_uses_live_config_url_over_stale_stored_destination() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        // A stub Rekor: records the request, answers 201 with
        // the real entry-map shape.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(tcp.try_clone().unwrap());
            let mut line = String::new();
            let mut content_length = 0usize;
            let mut req = Vec::new();
            loop {
                line.clear();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                req.extend_from_slice(line.as_bytes());
                if line.trim_end().is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; content_length];
            reader.read_exact(&mut body).unwrap();
            req.extend_from_slice(&body);
            *seen2.lock().unwrap() = req;
            let entry = serde_json::json!({
                "entry-1": {
                    "logIndex": 7,
                    "integratedTime": "1700000000",
                    "verification": {"inclusionProof": {
                        "rootHash": "00".repeat(32),
                        "treeSize": 1,
                        "logIndex": 7,
                        "hashes": [],
                    }},
                }
            });
            let body = serde_json::to_string(&entry).unwrap();
            let _ = tcp.write_all(format!(
                "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(), body
            ).as_bytes());
            let _ = tcp.flush();
        });
        let store = mem_store();
        let d = OutboxDispatcher::new(
            Arc::clone(&store),
            HashMap::new(),
            format!("http://127.0.0.1:{}/api/v1/log/entries", port),
            None,
            2,
        );
        // The row was enqueued while the sidecar ran with a
        // dead URL, so its stored destination is stale.
        let item = OutboxItem {
            id: 1,
            kind: KIND_WITNESS.to_string(),
            destination: "https://127.0.0.1:9/api/v1/log/entries".to_string(),
            payload_json: serde_json::json!({
                "checkpoint_seq": 42,
                "backend": "rekor",
                "backend_kind": "rekor",
                "node_id": "node-00",
                "artifact_json": "{\"payload\":{},\"signature_b64\":\"c2ln\"}",
                "witness_hash": "ab".repeat(32),
                "previous_witness_hash": serde_json::Value::Null,
                "checkpoint_root_hex": "00".repeat(32),
                "tsa_gen_time": 1700000000,
                "rekor_body": {"kind": "dsse", "apiVersion": "0.0.1",
                    "spec": {"proposedContent": {"envelope": "e30=",
                        "verifiers": ["cHVi"]}}},
            })
            .to_string(),
            retry_count: 9,
        };
        assert!(matches!(d.dispatch(&item), DispatchOutcome::Sent));
        // The stub (live config URL) saw the POST — the dead
        // stored destination was not used.
        let req = seen.lock().unwrap();
        assert!(
            String::from_utf8_lossy(&req).starts_with("POST /api/v1/log/entries "),
            "stub saw: {}",
            String::from_utf8_lossy(&req)
        );
    }

    #[test]
    fn hex_to_id_roundtrip() {
        let id = [0xabu8; 32];
        assert_eq!(hex_to_id(&hex32(&id)).unwrap(), id);
        assert!(hex_to_id("zz").is_none());
        assert!(hex_to_id(&"00".repeat(31)).is_none());
    }

    // --- Step 3 Decision 2: fail-closed production-Rekor flag gate ---

    const PROD_URL: &str = "https://rekor.sigstore.dev/api/v1/log/entries";
    const STAGING_URL: &str = "https://rekor.sigstage.dev/api/v1/log/entries";
    const PRIVATE_URL: &str = "https://rekor.internal.example/api/v1/log/entries";

    fn rekor_witness_item(destination: &str) -> OutboxItem {
        OutboxItem {
            id: 1,
            kind: KIND_WITNESS.to_string(),
            destination: destination.to_string(),
            payload_json: serde_json::json!({
                "checkpoint_seq": 42,
                "backend": "rekor",
                "backend_kind": "rekor",
                "node_id": "node-00",
                "artifact_json": "{\"payload\":{},\"signature_b64\":\"c2ln\"}",
                "witness_hash": "ab".repeat(32),
                "previous_witness_hash": serde_json::Value::Null,
                "checkpoint_root_hex": "00".repeat(32),
                "tsa_gen_time": 1700000000,
                "rekor_body": {"kind": "dsse", "apiVersion": "0.0.1",
                    "spec": {"proposedContent": {"envelope": "e30=",
                        "verifiers": ["cHVi"]}}},
            })
            .to_string(),
            retry_count: 0,
        }
    }

    fn gate_dispatcher(rekor_url: &str, approved: bool) -> OutboxDispatcher {
        OutboxDispatcher::new(
            Arc::new(AuditStore::open(":memory:").unwrap()),
            HashMap::new(),
            rekor_url.to_string(),
            None,
            2,
        )
        .with_production_approved(approved)
    }

    #[test]
    fn production_rekor_url_detection() {
        // The production host itself, with path, port, or
        // uppercase host spelling.
        assert!(is_production_rekor_url(PROD_URL));
        assert!(is_production_rekor_url(
            "https://rekor.sigstore.dev:443/api/v1/log/entries"
        ));
        assert!(is_production_rekor_url(
            "https://REKOR.SIGSTORE.DEV/api/v1/log/entries"
        ));
        assert!(is_production_rekor_url("rekor.sigstore.dev/api/v1/log/entries"));
        // Staging and private hosts never match.
        assert!(!is_production_rekor_url(STAGING_URL));
        assert!(!is_production_rekor_url(PRIVATE_URL));
        assert!(!is_production_rekor_url(
            "http://127.0.0.1:9000/api/v1/log/entries"
        ));
        // A production host smuggled into a path, query, or
        // subdomain does not match: only the authority host
        // counts.
        assert!(!is_production_rekor_url(
            "https://evil.example/api/v1/log/entries?x=rekor.sigstore.dev"
        ));
        assert!(!is_production_rekor_url(
            "https://rekor.sigstore.dev.evil.example/api/v1/log/entries"
        ));
        assert!(!is_production_rekor_url(
            "https://evil.example/rekor.sigstore.dev"
        ));
        // Userinfo is stripped before the host is read: the
        // true host of "user:pass@rekor.sigstore.dev" is the
        // production host, not "user".
        assert!(is_production_rekor_url(
            "https://user:pass@rekor.sigstore.dev/api/v1/log/entries"
        ));
        assert!(is_production_rekor_url(
            "https://user@rekor.sigstore.dev:443/api/v1/log/entries"
        ));
        assert!(!is_production_rekor_url(
            "https://user:pass@rekor.sigstage.dev/api/v1/log/entries"
        ));
    }

    #[test]
    fn production_flag_env_values() {
        // Only the exact value "1" approves — the same
        // comparison tools/il2_doctor.py makes, so the
        // doctor's verdict and the sidecar's behavior can
        // never disagree. "0", "true", "", and unset all
        // refuse (fail closed). No trimming: a padded value
        // is not an explicit approval.
        let saved = std::env::var("IL2_WITNESS_PRODUCTION_APPROVED").ok();
        std::env::remove_var("IL2_WITNESS_PRODUCTION_APPROVED");
        assert!(!production_approved_from_env());
        std::env::set_var("IL2_WITNESS_PRODUCTION_APPROVED", "1");
        assert!(production_approved_from_env());
        std::env::set_var("IL2_WITNESS_PRODUCTION_APPROVED", "0");
        assert!(!production_approved_from_env());
        std::env::set_var("IL2_WITNESS_PRODUCTION_APPROVED", "true");
        assert!(!production_approved_from_env());
        std::env::set_var("IL2_WITNESS_PRODUCTION_APPROVED", "");
        assert!(!production_approved_from_env());
        std::env::set_var("IL2_WITNESS_PRODUCTION_APPROVED", "1 ");
        assert!(!production_approved_from_env());
        match saved {
            Some(v) => std::env::set_var("IL2_WITNESS_PRODUCTION_APPROVED", v),
            None => std::env::remove_var("IL2_WITNESS_PRODUCTION_APPROVED"),
        }
    }

    #[test]
    fn production_gate_decisions() {
        // Production without the flag: refused.
        let d = gate_dispatcher(PROD_URL, false);
        let err = d.production_gate(PROD_URL).unwrap_err();
        assert!(
            err.contains("IL2_WITNESS_PRODUCTION_APPROVED=1"),
            "reason names the flag: {}",
            err
        );
        // Production with the flag: allowed.
        let d = gate_dispatcher(PROD_URL, true);
        assert!(d.production_gate(PROD_URL).is_ok());
        // Staging and private instances need no flag.
        let d = gate_dispatcher(STAGING_URL, false);
        assert!(d.production_gate(STAGING_URL).is_ok());
        assert!(d.production_gate(PRIVATE_URL).is_ok());
        assert!(d
            .production_gate("http://127.0.0.1:9000/api/v1/log/entries")
            .is_ok());
    }

    #[test]
    fn production_dispatch_refused_without_flag() {
        // End to end: a Rekor row aimed at production with
        // the flag off is DROPPED with the approval named —
        // and the gate fires before any POST, so no network
        // is attempted (the test would otherwise try to
        // reach the production log).
        let d = gate_dispatcher(PROD_URL, false);
        let item = rekor_witness_item(PROD_URL);
        match d.dispatch(&item) {
            DispatchOutcome::Dropped(reason) => assert!(
                reason.contains("IL2_WITNESS_PRODUCTION_APPROVED=1"),
                "reason names the flag: {}",
                reason
            ),
            other => panic!("expected Dropped, got {:?}", other),
        }
    }

    #[test]
    fn production_gate_applies_to_stored_destination() {
        // The gate reads the EFFECTIVE url: with no live
        // configured URL, the stored destination wins — and
        // a stored production destination is gated too.
        let d = gate_dispatcher("", false);
        let item = rekor_witness_item(PROD_URL);
        match d.dispatch(&item) {
            DispatchOutcome::Dropped(reason) => assert!(
                reason.contains("IL2_WITNESS_PRODUCTION_APPROVED=1"),
                "reason names the flag: {}",
                reason
            ),
            other => panic!("expected Dropped, got {:?}", other),
        }
        // (A stored staging destination passes the gate —
        // that decision is covered by
        // production_gate_decisions, and the existing stub
        // tests prove staging dispatch works end to end
        // with the flag off. No live POST is attempted
        // here.)
    }

    #[test]
    fn s3_dispatch_unaffected_by_production_gate() {
        // An S3 row routes to dispatch_s3 before any Rekor
        // logic: with the dispatcher pointed at production
        // and the flag off, the row is still refused for the
        // S3 reason (no S3 config), never the production
        // reason.
        let d = gate_dispatcher(PROD_URL, false);
        let item = OutboxItem {
            id: 1,
            kind: KIND_WITNESS.to_string(),
            destination: "http://127.0.0.1:1".to_string(),
            payload_json: serde_json::json!({
                "checkpoint_seq": 1,
                "backend": "s3",
                "backend_kind": "s3",
                "node_id": "node-00",
                "artifact_json": "{}",
            })
            .to_string(),
            retry_count: 0,
        };
        match d.dispatch(&item) {
            DispatchOutcome::Dropped(reason) => {
                assert!(reason.contains("no S3 config"), "reason: {}", reason);
                assert!(
                    !reason.contains("IL2_WITNESS_PRODUCTION_APPROVED"),
                    "S3 must not trip the production gate: {}",
                    reason
                );
            }
            other => panic!("expected Dropped, got {:?}", other),
        }
    }
}
