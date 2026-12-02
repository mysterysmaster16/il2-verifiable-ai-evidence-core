// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! Per-peer rate limiting (spec fleet_rate_limiting_spec.md).
//!
//! Token buckets, one per (bucket kind, key). A key is a peer id
//! (gossip frames, sync) or a source IP (connection accepts, HTTP
//! mutations) — or a tenant's client fingerprint (roadmap 9 D3:
//! the tenant mutation bucket, so one tenant's flood cannot
//! consume another tenant's budget behind a shared egress IP).
//! Buckets refill continuously at `rate` tokens/sec up
//! to `burst`. Refused work is dropped and counted, never queued
//! and never logged per-drop (a log line per drop under flood is
//! a second DoS). State is in-memory only: a restart refills
//! every bucket (the spec's honest limits).
//!
//! Enforcement is opt-in: `RateLimits::from_env` returns `None`
//! (limiter off) unless at least one `IL2_RATE_*` var is set.
//! A malformed var refuses startup — fail-closed config, the
//! same posture as the gossip config.

use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

/// The eight bucket kinds (spec D4, plus the roadmap 9 D3
/// tenant mutation bucket and the gap 1 gateway-auth bucket).
/// Defaults are the spec's table;
/// the witness bucket is the generous one because the witness
/// stream is the highest legitimate volume (soak peak ~300/s).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BucketKind {
    Witness,
    Envelope,
    Attestation,
    Sync,
    HttpMutation,
    Conn,
    /// Roadmap 9 D3: the HTTP-mutation surface keyed by
    /// tenant (client fingerprint) instead of source IP.
    /// Same defaults as HttpMutation, independently
    /// configurable (IL2_RATE_TENANT_HTTP_MUTATION) — the
    /// independence is what makes the isolation real: a
    /// tenant's flood exhausts its own bucket while other
    /// tenants keep theirs, even behind one egress IP.
    /// Consulted additively with HttpMutation, never instead
    /// of it, and only when the request carries an
    /// X-IL2-Client header (operators without one keep the
    /// IP bucket only).
    TenantHttpMutation,
    /// Gap 1 (step 3): the gateway-bridge refusal path —
    /// a spoof attempt (X-IL2-Client presented without a
    /// valid gateway credential) is rate-limited per peer
    /// IP, so a flood cannot bloat the spine with refusal
    /// leaves. Same defaults as HttpMutation, independently
    /// configurable (IL2_RATE_GATEWAY_AUTH_FAILURE). Consulted
    /// only on the refusal path, never for valid gateway
    /// traffic — a legitimate gateway is never limited by
    /// this bucket.
    GatewayAuthFailure,
}

impl BucketKind {
    pub fn name(&self) -> &'static str {
        match self {
            BucketKind::Witness => "witness",
            BucketKind::Envelope => "envelope",
            BucketKind::Attestation => "attestation",
            BucketKind::Sync => "sync",
            BucketKind::HttpMutation => "http_mutation",
            BucketKind::Conn => "conn",
            BucketKind::TenantHttpMutation => "tenant_http_mutation",
            BucketKind::GatewayAuthFailure => "gateway_auth_failure",
        }
    }

    /// The env var that configures this bucket (spec D6).
    pub fn env_var(&self) -> &'static str {
        match self {
            BucketKind::Witness => "IL2_RATE_WITNESS",
            BucketKind::Envelope => "IL2_RATE_ENVELOPE",
            BucketKind::Attestation => "IL2_RATE_ATTESTATION",
            BucketKind::Sync => "IL2_RATE_SYNC",
            BucketKind::HttpMutation => "IL2_RATE_HTTP_MUTATION",
            BucketKind::Conn => "IL2_RATE_CONN",
            BucketKind::TenantHttpMutation => "IL2_RATE_TENANT_HTTP_MUTATION",
            BucketKind::GatewayAuthFailure => "IL2_RATE_GATEWAY_AUTH_FAILURE",
        }
    }

    /// (rate tokens/sec, burst tokens) — the spec D4 defaults.
    /// Conn is the gossip listener's accept bucket only: the
    /// HTTP listener does not consult it (spec D2 — a script
    /// fetching one /audit/proof per leaf opens ~80 connections
    /// in under a second, and an accept bucket there would
    /// close legitimate reads with no response). Roadmap 9 D3:
    /// the tenant key does not apply to Conn — a gossip
    /// connection carries no tenant identity, so there is
    /// nothing to key on; the tenant bucket covers the
    /// HTTP-mutation surface only.
    pub fn default_config(&self) -> (f64, f64) {
        match self {
            BucketKind::Witness => (600.0, 1200.0),
            BucketKind::Envelope => (5.0, 10.0),
            BucketKind::Attestation => (5.0, 10.0),
            BucketKind::Sync => (0.2, 2.0),
            BucketKind::HttpMutation => (5.0, 10.0),
            BucketKind::Conn => (20.0, 40.0),
            BucketKind::TenantHttpMutation => (5.0, 10.0),
            BucketKind::GatewayAuthFailure => (5.0, 10.0),
        }
    }
}

/// A bucket key: a peer's gossip id, a source IP, or a
/// tenant's client fingerprint (roadmap 9 D3).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum BucketKey {
    Peer([u8; 32]),
    Ip(IpAddr),
    Tenant(String),
}

impl BucketKey {
    fn label(&self) -> String {
        match self {
            BucketKey::Peer(id) => crate::merkle::hex32(id),
            BucketKey::Ip(ip) => ip.to_string(),
            BucketKey::Tenant(fp) => fp.clone(),
        }
    }
}

/// One continuous-refill token bucket.
#[derive(Debug)]
pub struct TokenBucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Option<Instant>,
    pub allowed: u64,
    pub limited: u64,
}

impl TokenBucket {
    pub fn new(rate: f64, burst: f64) -> Result<Self, String> {
        if !(rate > 0.0) || !(burst >= 1.0) {
            return Err(format!(
                "token bucket needs rate > 0 and burst >= 1 (got rate={} burst={})",
                rate, burst
            ));
        }
        Ok(TokenBucket {
            rate,
            burst,
            tokens: burst,
            last: None,
            allowed: 0,
            limited: 0,
        })
    }

    pub fn allow(&mut self) -> bool {
        let now = Instant::now();
        match self.last {
            None => self.last = Some(now),
            Some(last) => {
                let dt = now.duration_since(last).as_secs_f64();
                self.tokens = (self.tokens + dt * self.rate).min(self.burst);
                self.last = Some(now);
            }
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            self.allowed += 1;
            true
        } else {
            self.limited += 1;
            false
        }
    }
}

/// The configured limits: one (rate, burst) per bucket kind.
#[derive(Clone, Debug)]
pub struct RateLimits {
    pub config: HashMap<BucketKind, (f64, f64)>,
}

const ALL_KINDS: [BucketKind; 8] = [
    BucketKind::Witness,
    BucketKind::Envelope,
    BucketKind::Attestation,
    BucketKind::Sync,
    BucketKind::HttpMutation,
    BucketKind::Conn,
    BucketKind::TenantHttpMutation,
    BucketKind::GatewayAuthFailure,
];

impl RateLimits {
    /// Defaults for every kind (spec D4).
    pub fn defaults() -> Self {
        RateLimits {
            config: ALL_KINDS
                .iter()
                .map(|k| (*k, k.default_config()))
                .collect(),
        }
    }

    /// Defaults with per-kind overrides (tests and callers that
    /// only retune some buckets). The map stays total, so
    /// `allow` and `snapshot` never hit a missing kind.
    pub fn with_overrides(overrides: HashMap<BucketKind, (f64, f64)>) -> Self {
        let mut limits = Self::defaults();
        for (k, v) in overrides {
            limits.config.insert(k, v);
        }
        limits
    }

    /// Parse one `rate/burst` value (`"600"`, `"600/1200"`,
    /// `"0.2/2"`). Burst defaults to 2× rate.
    pub fn parse_value(var: &str, raw: &str) -> Result<(f64, f64), String> {
        let parts: Vec<&str> = raw.split('/').collect();
        if parts.len() > 2 || parts.is_empty() {
            return Err(format!(
                "{}: expected \"rate\" or \"rate/burst\", got {:?}",
                var, raw
            ));
        }
        let rate: f64 = parts[0].parse().map_err(|_| {
            format!("{}: rate {:?} is not a number", var, parts[0])
        })?;
        let burst: f64 = if parts.len() == 2 {
            parts[1].parse().map_err(|_| {
                format!("{}: burst {:?} is not a number", var, parts[1])
            })?
        } else {
            2.0 * rate
        };
        if !(rate > 0.0) || !(burst >= 1.0) {
            return Err(format!(
                "{}: need rate > 0 and burst >= 1 (got rate={} burst={})",
                var, rate, burst
            ));
        }
        Ok((rate, burst))
    }

    /// Read the `IL2_RATE_*` vars. Returns `Ok(None)` (limiter
    /// off) when none is set; `Ok(Some(_))` with the D4 defaults
    /// for the unset kinds when at least one is set; `Err` naming
    /// the bad var on a malformed value (fail-closed startup).
    pub fn from_env() -> Result<Option<Self>, String> {
        let mut limits = Self::defaults();
        let mut any_set = false;
        for kind in ALL_KINDS {
            if let Ok(raw) = std::env::var(kind.env_var()) {
                any_set = true;
                let (rate, burst) = Self::parse_value(kind.env_var(), raw.trim())?;
                limits.config.insert(kind, (rate, burst));
            }
        }
        Ok(if any_set { Some(limits) } else { None })
    }
}

/// The live limiter: per-(kind, key) buckets plus per-kind
/// totals for `/metrics`.
pub struct RateLimiter {
    limits: RateLimits,
    buckets: Mutex<HashMap<(BucketKind, BucketKey), TokenBucket>>,
}

impl RateLimiter {
    pub fn new(limits: RateLimits) -> Self {
        RateLimiter {
            limits,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Take one token for (kind, key). `false` = over budget;
    /// the caller drops the work and counts nothing itself.
    pub fn allow(&self, kind: BucketKind, key: BucketKey) -> bool {
        let (rate, burst) = self.limits.config[&kind];
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let bucket = buckets
            .entry((kind, key))
            .or_insert_with(|| TokenBucket::new(rate, burst).expect("validated config"));
        bucket.allow()
    }

    /// Per-kind totals across all keys: (allowed, limited).
    pub fn kind_totals(&self) -> HashMap<BucketKind, (u64, u64)> {
        let buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: HashMap<BucketKind, (u64, u64)> = HashMap::new();
        for ((kind, _), b) in buckets.iter() {
            let e = out.entry(*kind).or_insert((0, 0));
            e.0 += b.allowed;
            e.1 += b.limited;
        }
        out
    }

    /// The snapshot `GET /audit/rate-limits` serves: config plus
    /// per-key counters and totals.
    pub fn snapshot(&self) -> Value {
        let buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let mut per_key = Vec::new();
        for ((kind, key), b) in buckets.iter() {
            per_key.push(json!({
                "bucket": kind.name(),
                "key": key.label(),
                "allowed": b.allowed,
                "limited": b.limited,
            }));
        }
        per_key.sort_by(|a, b| {
            (a["bucket"].as_str(), a["key"].as_str())
                .cmp(&(b["bucket"].as_str(), b["key"].as_str()))
        });
        let mut config = serde_json::Map::new();
        for kind in ALL_KINDS {
            let (rate, burst) = self.limits.config[&kind];
            config.insert(
                kind.name().to_string(),
                json!({"rate": rate, "burst": burst}),
            );
        }
        json!({
            "enabled": true,
            "config": config,
            "keys": per_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_refill_and_cap() {
        let mut b = TokenBucket::new(2.0, 3.0).unwrap();
        assert!(b.allow());
        assert!(b.allow());
        assert!(b.allow());
        assert!(!b.allow());
        std::thread::sleep(std::time::Duration::from_millis(600));
        assert!(b.allow());
        assert!(!b.allow());
        assert_eq!((b.allowed, b.limited), (4, 2));
    }

    #[test]
    fn tenant_buckets_are_per_tenant() {
        // Roadmap 9 D3: the tenant bucket is keyed by
        // client fingerprint, so one tenant exhausting its
        // budget leaves another tenant's budget untouched.
        let mut config = HashMap::new();
        config.insert(BucketKind::TenantHttpMutation, (0.01, 1.0));
        let lim = RateLimiter::new(RateLimits::with_overrides(config));
        let a = BucketKey::Tenant("sha256:aaa".to_string());
        let b = BucketKey::Tenant("sha256:bbb".to_string());
        assert!(lim.allow(BucketKind::TenantHttpMutation, a.clone()));
        assert!(!lim.allow(BucketKind::TenantHttpMutation, a));
        assert!(lim.allow(BucketKind::TenantHttpMutation, b));
    }

    #[test]
    fn bucket_rejects_bad_config() {
        assert!(TokenBucket::new(0.0, 2.0).is_err());
        assert!(TokenBucket::new(1.0, 0.0).is_err());
        assert!(TokenBucket::new(-1.0, 2.0).is_err());
    }

    #[test]
    fn parse_value_forms() {
        assert_eq!(
            RateLimits::parse_value("IL2_RATE_SYNC", "0.2/2").unwrap(),
            (0.2, 2.0)
        );
        assert_eq!(
            RateLimits::parse_value("IL2_RATE_SYNC", "5").unwrap(),
            (5.0, 10.0)
        );
        assert!(RateLimits::parse_value("IL2_RATE_SYNC", "0").is_err());
        assert!(RateLimits::parse_value("IL2_RATE_SYNC", "5/0").is_err());
        assert!(RateLimits::parse_value("IL2_RATE_SYNC", "abc").is_err());
        assert!(RateLimits::parse_value("IL2_RATE_SYNC", "1/2/3").is_err());
    }

    #[test]
    fn limiter_is_per_key() {
        let lim = RateLimiter::new(RateLimits::with_overrides(
            [(BucketKind::Sync, (1.0, 2.0))].into_iter().collect(),
        ));
        let a = BucketKey::Peer([0xA0; 32]);
        let b = BucketKey::Peer([0xB0; 32]);
        assert!(lim.allow(BucketKind::Sync, a.clone()));
        assert!(lim.allow(BucketKind::Sync, a.clone()));
        assert!(!lim.allow(BucketKind::Sync, a.clone()));
        assert!(lim.allow(BucketKind::Sync, b.clone()));
        assert_eq!(lim.kind_totals()[&BucketKind::Sync], (3, 1));
    }
}
