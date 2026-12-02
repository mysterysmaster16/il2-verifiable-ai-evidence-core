// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! Binary entry point: load the production config, then serve
//! the HTTP governance proxy.
//!
//! The config interlock (dev stand-ins refused on production
//! server targets) runs first: a misconfigured or
//! dev-configured production binary never reaches the point of
//! governing anything.
//!
//! Runtime environment (all optional except the upstream):
//! - `IL2_UPSTREAM_URL` (required): e.g. http://127.0.0.1:11434
//! - `IL2_LISTEN_ADDR` (default 127.0.0.1:8080)
//! - `IL2_STORE_PATH` (default il2_sidecar.db)
//! - `IL2_NODE_ID` (default sidecar-01)
//! - `IL2_POLICY_FINGERPRINT` (default unregistered)
//! - `IL2_CHECKPOINT_EPOCH` (default 10000 leaves per epoch)
//! - `IL2_TLS_CA_FILE` (optional): PEM file with extra CA
//!   certificates the TLS transport trusts alongside the
//!   system store (private or EU-qualified chains). A file
//!   that is unreadable or holds no valid certificates
//!   refuses to start, hard.
//! - `IL2_GOSSIP_ADDR` (optional): when set (e.g.
//!   127.0.0.1:19090), the fleet gossip listener binds
//!   there and verifies incoming VaccineEnvelopes
//!   (verify-then-quarantine). Unset = no listener.
//! - `IL2_FLEET_AUTHORITIES` (required with gossip):
//!   comma-separated base64 32-byte authority pubkeys
//!   (the quorum set; threshold is 3).
//! - `IL2_FLEET_NODES` (required with gossip):
//!   comma-separated node_id_hex:base64_pubkey pairs, the
//!   node key registry the checkpoint signatures are
//!   verified against.
//! - `IL2_FLEET_PEER_ADDRS` (optional with gossip):
//!   comma-separated node_id_hex:host:port pairs (IP
//!   literal), giving peers a gossip address for the
//!   automatic attestation broadcast on divergence.
//!   Every id must be in `IL2_FLEET_NODES` or startup
//!   refuses. Unset = no broadcast (manual delivery).

//! - `IL2_OFFICERS` (optional): comma-separated
//!   `officer_id:base64_pubkey` pairs, registered at startup.
//!   These are the deployment's genesis operators: the scope
//!   pack's signatures are verified against them, and the pack
//!   must list exactly this set. Revocation is not yet wired
//!   to a CLI: revoke by restarting without the officer, and
//!   record the OFFICER_REVOKED spine event through the
//!   auditor's tooling (follow-up).
//! - `IL2_OPERATORS` (optional): comma-separated
//!   `operator_id:base64_pubkey` pairs (item 3b). These are
//!   the operators authorized to record fleet membership
//!   changes: each NODE_ADDED / NODE_REMOVED /
//!   QUORUM_MEMBERSHIP_CHANGED leaf must carry that
//!   operator's Ed25519 signature over the mutation payload.
//!   Unset = no operator set = every membership change is
//!   refused (fail-closed). Rotate by restarting with a new
//!   set; there is no in-spine operator rotation yet.
//! - `IL2_WITNESS_BACKENDS` (optional, item 5): comma-separated
//!   witness backends, each `kind` or `kind=url` (`rekor`,
//!   `s3`). Unset falls back to the legacy single
//!   `IL2_WITNESS_BACKEND` (`rekor` or unset = off). A second
//!   Rekor endpoint is a second `rekor=<url>` backend.
//!   `IL2_WITNESS_REQUIRED` (default = all backends) is the
//!   quorum: how many backends must confirm a checkpoint for
//!   the auditor's witness step to pass. S3 needs
//!   `IL2_WITNESS_S3_ENDPOINT`, `IL2_WITNESS_S3_BUCKET`,
//!   `IL2_WITNESS_S3_ACCESS_KEY_ID`,
//!   `IL2_WITNESS_S3_SECRET_ACCESS_KEY` (plus optional
//!   `IL2_WITNESS_S3_KEY_PREFIX`, default `il2-witness/`, and
//!   `IL2_WITNESS_S3_REGION`, default `us-east-1`).
//! - `IL2_GENESIS_PATH` (optional, item 7): path to the
//!   signed genesis manifest JSON (the `genesis_to_dict`
//!   shape from il2_auditor.py). The trust root is
//!   operator-provisioned, never node-asserted: the file is
//!   shape-checked and its operator signatures verified
//!   against the threshold at startup, and a bad genesis
//!   refuses to start, hard. Its policy fingerprint must
//!   equal the sidecar's (folded with the scope pack when
//!   one is loaded). The export carries it verbatim; without
//!   it the export still works but carries genesis null and
//!   cannot be replayed until the verifier supplies their
//!   trusted copy.
//! - `IL2_SCOPE_PACK_PATH` (optional): path to a signed scope
//!   pack JSON file (see packs/il2_scope_gate_v1.json). When
//!   set, the gate is active and default-deny: unregistered
//!   clients get nothing. The pack must be signed by the
//!   operator quorum (see `IL2_PACK_THRESHOLD`); a pack that
//!   fails verification refuses to start, hard. The retired
//!   `IL2_SCOPE_GATE_PATH` (unsigned rules file) is an error,
//!   not a fallback: an unsigned file path would bypass the
//!   signed pack.
//! - `IL2_PACK_THRESHOLD` (optional): signatures required on
//!   the scope pack. Defaults to a majority of the registered
//!   officers (3 of 5). Must be between 1 and the officer
//!   count; a threshold above the officer count refuses to
//!   start. The same threshold verifies staged packs and
//!   gossip pack envelopes (roadmap 9 D1/D2).
//! - `IL2_PACK_SWEEP_INTERVAL_SECS` (optional): how often the
//!   background sweep activates staged packs whose
//!   effective_from has arrived. Default 30s; 0 disables
//!   the sweep (explicit activation only).

use std::collections::BTreeMap;
use std::process::ExitCode;
use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use il2_sidecar::config::SidecarConfig;
use il2_sidecar::http::{serve, Sidecar};
use il2_sidecar::pack::load_scope_pack;

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

fn main() -> ExitCode {
    let cfg = match SidecarConfig::from_env() {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("il2_sidecar: refusing to start: {}", e);
            return ExitCode::FAILURE;
        }
    };
    println!("{}", cfg.summary());

    let upstream = match std::env::var("IL2_UPSTREAM_URL") {
        Ok(u) => u,
        Err(_) => {
            eprintln!("il2_sidecar: refusing to start: IL2_UPSTREAM_URL is required");
            return ExitCode::FAILURE;
        }
    };
    let listen = env_or("IL2_LISTEN_ADDR", "127.0.0.1:8080");
    let store_path = env_or("IL2_STORE_PATH", "il2_sidecar.db");
    let node_id = env_or("IL2_NODE_ID", "sidecar-01");
    let policy_fingerprint = env_or("IL2_POLICY_FINGERPRINT", "unregistered");

    // Officers first: the scope pack's signatures are verified
    // against them, so they must be parsed before the pack loads.
    let mut officers: Vec<(String, Vec<u8>)> = Vec::new();
    if let Ok(spec) = std::env::var("IL2_OFFICERS") {
        for pair in spec.split(',') {
            let pair = pair.trim();
            if pair.is_empty() {
                continue;
            }
            let (id, key_b64) = match pair.split_once(':') {
                Some((a, b)) => (a.trim(), b.trim()),
                None => {
                    eprintln!("il2_sidecar: refusing to start: bad IL2_OFFICERS entry {:?}", pair);
                    return ExitCode::FAILURE;
                }
            };
            let pubkey = match B64.decode(key_b64) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("il2_sidecar: refusing to start: bad officer key for {}: {}", id, e);
                    return ExitCode::FAILURE;
                }
            };
            officers.push((id.to_string(), pubkey));
        }
    }

    // Membership operators (item 3b): id -> Ed25519 pubkey, the
    // same `id:base64pubkey` format as IL2_OFFICERS. The
    // membership recorders verify the operator's signature
    // against this set; an empty set refuses every membership
    // change (fail-closed). A bad entry refuses to start,
    // like the officers.
    let mut operators: BTreeMap<String, [u8; 32]> = BTreeMap::new();
    if let Ok(spec) = std::env::var("IL2_OPERATORS") {
        for pair in spec.split(',') {
            let pair = pair.trim();
            if pair.is_empty() {
                continue;
            }
            let (id, key_b64) = match pair.split_once(':') {
                Some((a, b)) => (a.trim(), b.trim()),
                None => {
                    eprintln!("il2_sidecar: refusing to start: bad IL2_OPERATORS entry {:?}", pair);
                    return ExitCode::FAILURE;
                }
            };
            let pubkey = match B64.decode(key_b64) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("il2_sidecar: refusing to start: bad operator key for {}: {}", id, e);
                    return ExitCode::FAILURE;
                }
            };
            if pubkey.len() != 32 {
                eprintln!(
                    "il2_sidecar: refusing to start: operator key for {} decodes to {} bytes, not 32",
                    id,
                    pubkey.len()
                );
                return ExitCode::FAILURE;
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&pubkey);
            operators.insert(id.to_string(), key);
        }
    }

    // Operator threshold (signed operator authorization):
    // how many distinct operator signatures a mutation needs,
    // from IL2_OPERATOR_THRESHOLD (default 1: the single-sig
    // behaviour). Valid range 1..=operator count; out of range
    // refuses to start, like a malformed operator entry. With
    // no operators configured the threshold is inert (every
    // membership change is already refused).
    let operator_threshold = match std::env::var("IL2_OPERATOR_THRESHOLD") {
        Ok(raw) => {
            let raw = raw.trim();
            match raw.parse::<usize>() {
                Ok(t) if t >= 1 && t <= operators.len().max(1) => t,
                _ => {
                    eprintln!(
                        "il2_sidecar: refusing to start: IL2_OPERATOR_THRESHOLD {:?} is out of range 1..={}",
                        raw,
                        operators.len().max(1)
                    );
                    return ExitCode::FAILURE;
                }
            }
        }
        Err(_) => 1,
    };

    // Witness backends (item 5): the publication targets for
    // each checkpoint, from IL2_WITNESS_BACKENDS (or the
    // legacy single IL2_WITNESS_BACKEND). A bad kind, a
    // missing S3 endpoint/bucket/keys, or a required count
    // out of range refuses to start — a misconfigured
    // witness must never silently publish nowhere.
    let witness_backends = match il2_sidecar::witness::witness_backends_from_env() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("il2_sidecar: refusing to start: {}", e);
            return ExitCode::FAILURE;
        }
    };
    let witness_required =
        match il2_sidecar::witness::witness_required_from_env(&witness_backends) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("il2_sidecar: refusing to start: {}", e);
                return ExitCode::FAILURE;
            }
        };
    let s3_config = match il2_sidecar::s3::S3Config::from_env() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("il2_sidecar: refusing to start: {}", e);
            return ExitCode::FAILURE;
        }
    };
    if witness_backends
        .iter()
        .any(|b| matches!(b.kind, il2_sidecar::witness::WitnessKind::S3 { .. }))
        && s3_config.is_none()
    {
        eprintln!(
            "il2_sidecar: refusing to start: an s3 witness backend is configured but no S3 credentials are set"
        );
        return ExitCode::FAILURE;
    }
    if !witness_backends.is_empty() {
        println!(
            "il2_sidecar: witness backends: {} (required {})",
            witness_backends
                .iter()
                .map(|b| b.name.clone())
                .collect::<Vec<_>>()
                .join(", "),
            witness_required
        );
    }

    // Scope gate (optional, default-deny when present). The rules
    // come from a SIGNED scope pack; the retired unsigned file
    // path is an error, not a fallback.
    if std::env::var("IL2_SCOPE_GATE_PATH").is_ok() {
        eprintln!(
            "il2_sidecar: refusing to start: IL2_SCOPE_GATE_PATH is retired. \
             Scope rules now load from a signed pack via IL2_SCOPE_PACK_PATH."
        );
        return ExitCode::FAILURE;
    }
    let threshold = match std::env::var("IL2_PACK_THRESHOLD") {
        Ok(t) => match t.parse::<usize>() {
            Ok(n) => n,
            Err(_) => {
                eprintln!("il2_sidecar: refusing to start: bad IL2_PACK_THRESHOLD {:?}", t);
                return ExitCode::FAILURE;
            }
        },
        // Majority of the registered officers (3 of 5).
        Err(_) => officers.len() / 2 + 1,
    };
    let (scope, scope_fingerprint) = match std::env::var("IL2_SCOPE_PACK_PATH") {
        Ok(path) => match load_scope_pack(&path, &officers, threshold) {
            Ok((gate, fp)) => {
                println!(
                    "il2_sidecar: scope gate active: {} profile(s), pack {} ({} of {} signatures)",
                    gate.profile_count(),
                    &fp[..16],
                    threshold,
                    officers.len()
                );
                (Some(gate), Some(fp))
            }
            Err(e) => {
                eprintln!("il2_sidecar: refusing to start: {}", e);
                return ExitCode::FAILURE;
            }
        },
        Err(_) => (None, None),
    };

    // Keystore: the signing custodian (config's IL2_CUSTODY_*).
    // A missing PIN / credential / unreachable HSM refuses to
    // start -- the sidecar must not run with a signing key it
    // cannot reach.
    let keystore = match il2_sidecar::keystore::open_keystore(&cfg) {
        Ok(ks) => {
            println!("il2_sidecar: keystore open: {}", ks.key_id());
            Some(std::sync::Arc::from(ks) as std::sync::Arc<dyn il2_sidecar::keystore::KeyStore>)
        }
        Err(e) => {
            eprintln!("il2_sidecar: refusing to start: keystore: {}", e);
            return ExitCode::FAILURE;
        }
    };

    // TSA client: only for the RFC 3161 modes. The local-clock
    // stand-in has no client (POST /audit/anchor answers 503).
    let tsa = match &cfg.tsa {
        il2_sidecar::config::TsaMode::Rfc3161 {
            primary_uri,
            secondary_uri,
            timeout_ms,
            strict_verification,
            ..
        } => {
            let cert_path = std::env::var("IL2_TSA_CERT_PATH").ok();
            let secondary_cert_path =
                std::env::var("IL2_TSA_SECONDARY_CERT_PATH").ok();
            match il2_sidecar::tsa::open_tsa_client(
                primary_uri,
                secondary_uri.as_deref(),
                *timeout_ms,
                *strict_verification,
                cert_path.as_deref(),
                secondary_cert_path.as_deref(),
            ) {
                Ok(c) => {
                    println!("il2_sidecar: TSA client open: {}", c.name());
                    Some(std::sync::Arc::from(c) as std::sync::Arc<dyn il2_sidecar::tsa::TsaClient>)
                }
                Err(e) => {
                    eprintln!("il2_sidecar: refusing to start: TSA client: {}", e);
                    return ExitCode::FAILURE;
                }
            }
        }
        il2_sidecar::config::TsaMode::LocalSystemClockUnverified => None,
    };

    // TLS trust override: IL2_TLS_CA_FILE is validated now so
    // a bad file refuses to start instead of failing the
    // first KMS/Vault/TSA call over https://.
    if let Ok(path) = std::env::var("IL2_TLS_CA_FILE") {
        if !path.trim().is_empty() {
            if let Err(e) = il2_sidecar::http_client::validate_ca_file(path.trim()) {
                eprintln!("il2_sidecar: refusing to start: {}", e);
                return ExitCode::FAILURE;
            }
            println!("il2_sidecar: TLS CA file accepted: {}", path.trim());
        }
    }

    // Genesis manifest (Item 7): the trust root is
    // operator-provisioned as a file. Shape + signature
    // threshold are verified here; the policy-fingerprint
    // match against the sidecar's (folded) policy is
    // checked after construction, when the folded value
    // exists. A bad genesis refuses to start, hard.
    let genesis: Option<serde_json::Value> = match std::env::var("IL2_GENESIS_PATH") {
        Ok(path) if !path.trim().is_empty() => {
            let text = match std::fs::read_to_string(path.trim()) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("il2_sidecar: refusing to start: cannot read IL2_GENESIS_PATH: {}", e);
                    return ExitCode::FAILURE;
                }
            };
            let parsed: serde_json::Value = match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("il2_sidecar: refusing to start: IL2_GENESIS_PATH is not JSON: {}", e);
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = il2_sidecar::genesis::validate_genesis(&parsed) {
                eprintln!("il2_sidecar: refusing to start: bad genesis manifest: {}", e);
                return ExitCode::FAILURE;
            }
            println!("il2_sidecar: genesis manifest accepted (IL2_GENESIS_PATH)");
            Some(parsed)
        }
        _ => None,
    };

    // Fleet gossip config (Item 7): parsed before the
    // Sidecar is built so the node registry can ride on it
    // (the export names the attestation signers). The
    // listener block below consumes the parsed config.
    let gossip_cfg = match il2_sidecar::gossip::gossip_config_from_env() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("il2_sidecar: refusing to start: {}", e);
            return ExitCode::FAILURE;
        }
    };

    let sidecar = match Sidecar::new_with_scope(
        &upstream,
        &store_path,
        &node_id,
        &policy_fingerprint,
        scope,
        scope_fingerprint,
    ) {
        Ok(mut s) => {
            s.keystore = keystore;
            s.tsa = tsa;
            s.operators = operators;
            s.operator_threshold = operator_threshold;
            // Pack quorum (roadmap 9 D1): the same threshold
            // the startup pack was verified against. 0 here
            // would refuse every stage/activate (the verifier
            // requires 1 <= threshold <= officers).
            s.pack_threshold = threshold;
            s.witness_backends = witness_backends;
            s.witness_required = witness_required;
            s.s3_config = s3_config.clone();
            s.tsa_cert_path = std::env::var("IL2_TSA_CERT_PATH")
                .ok()
                .filter(|p| !p.trim().is_empty());
            s.tsa_secondary_cert_path =
                std::env::var("IL2_TSA_SECONDARY_CERT_PATH")
                    .ok()
                    .filter(|p| !p.trim().is_empty());
            // The secondary URI decides the export's TSA mode
            // (trust bundle, B4): Some = dual stamping.
            s.tsa_secondary_uri = match &cfg.tsa {
                il2_sidecar::config::TsaMode::Rfc3161 {
                    secondary_uri, ..
                } => secondary_uri.clone(),
                _ => None,
            };
            s.auditor_pins_path = std::env::var("IL2_AUDITOR_PINS_PATH")
                .ok()
                .filter(|p| !p.trim().is_empty());
            // Scope pack JSON beside the gate (Item 7): the
            // file was just verified by load_scope_pack; a
            // re-read failure means it changed mid-startup.
            if let Ok(path) = std::env::var("IL2_SCOPE_PACK_PATH") {
                if !path.trim().is_empty() {
                    match std::fs::read_to_string(path.trim())
                        .map_err(|e| e.to_string())
                        .and_then(|text| serde_json::from_str(&text).map_err(|e| e.to_string()))
                    {
                        Ok(v) => {
                            // Keep the pack JSON beside the gate
                            // so the export can hand the auditor
                            // the pack in force (roadmap 9 D2:
                            // PackState owns it now).
                            if let Ok(mut packs) = s.packs.lock() {
                                packs.pack_json = Some(v);
                            }
                        }
                        Err(e) => {
                            eprintln!(
                                "il2_sidecar: refusing to start: scope pack re-read failed: {}",
                                e
                            );
                            return ExitCode::FAILURE;
                        }
                    }
                }
            }
            // Fleet node registry for the export (Item 7).
            if let Some(gcfg) = &gossip_cfg {
                for (id, pubkey) in &gcfg.node_keys {
                    s.fleet_nodes
                        .insert(il2_sidecar::merkle::hex32(id), *pubkey);
                }
            }
            // Genesis: its policy fingerprint must equal the
            // sidecar's folded policy (a mismatch is a
            // configuration error, not an export-time surprise).
            if let Some(g) = genesis {
                let gfp = g
                    .get("policy_fingerprint")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if gfp != s.current_policy_fingerprint() {
                    eprintln!(
                        "il2_sidecar: refusing to start: genesis policy_fingerprint {:?} != sidecar policy {:?}",
                        gfp, s.current_policy_fingerprint()
                    );
                    return ExitCode::FAILURE;
                }
                s.genesis = Some(g);
            }
            // Checkpoint epoch: leaves per epoch (parity default
            // 10,000, the fleet's epoch_size). Must be positive.
            match std::env::var("IL2_CHECKPOINT_EPOCH") {
                Ok(raw) => match raw.trim().parse::<usize>() {
                    Ok(n) if n > 0 => s.epoch_size = n,
                    _ => {
                        eprintln!(
                            "il2_sidecar: refusing to start: bad IL2_CHECKPOINT_EPOCH {:?}",
                            raw
                        );
                        return ExitCode::FAILURE;
                    }
                },
                Err(_) => {}
            }
            // Super-checkpoint interval (Item 11): checkpoint
            // cuts per super-checkpoint span (default 100).
            // Must be positive.
            match std::env::var("IL2_SUPER_CHECKPOINT_EVERY") {
                Ok(raw) => match raw.trim().parse::<usize>() {
                    Ok(n) if n > 0 => s.super_checkpoint_every = n,
                    _ => {
                        eprintln!(
                            "il2_sidecar: refusing to start: bad IL2_SUPER_CHECKPOINT_EVERY {:?}",
                            raw
                        );
                        return ExitCode::FAILURE;
                    }
                },
                Err(_) => {}
            }
            Arc::new(s)
        }
        Err(e) => {
            eprintln!("il2_sidecar: refusing to start: {}", e);
            return ExitCode::FAILURE;
        }
    };
    let mut sidecar = sidecar;

    // Gateway-bridge enforcement (gap 1, step 3): the shared
    // secret the authenticating gateway sends as
    // X-IL2-Gateway-Auth. Unset = enforcement off (today's
    // behavior). Set = enforcement on; a secret shorter than
    // 32 characters refuses to start (a short bearer secret
    // is not worth enforcing with). The trusted-proxy list is
    // an optional second factor: when set, the credential is
    // honored only from one of those peer addresses.
    let gateway_secret: Option<String> = match std::env::var("IL2_GATEWAY_SECRET") {
        // Gap 1 completion (C4): an explicitly set but empty
        // secret is a misconfiguration, not an intentional off
        // — unset is the only valid way to run with
        // enforcement off. A short secret already refuses.
        Ok(v) if v.trim().is_empty() => {
            eprintln!("il2_sidecar: refusing to start: IL2_GATEWAY_SECRET is set but empty (unset it to run with enforcement off)");
            return ExitCode::FAILURE;
        }
        Ok(v) => {
            let s = v.trim().to_string();
            if s.len() < 32 {
                eprintln!("il2_sidecar: refusing to start: IL2_GATEWAY_SECRET must be at least 32 characters");
                return ExitCode::FAILURE;
            }
            Some(s)
        }
        _ => None,
    };
    let trusted_gateway_addrs: Vec<std::net::IpAddr> =
        match std::env::var("IL2_TRUSTED_GATEWAY_ADDRS") {
            Ok(v) if !v.trim().is_empty() => {
                let mut addrs = Vec::new();
                for part in v.split(',') {
                    match part.trim().parse::<std::net::IpAddr>() {
                        Ok(ip) => addrs.push(ip),
                        Err(_) => {
                            eprintln!("il2_sidecar: refusing to start: IL2_TRUSTED_GATEWAY_ADDRS has an unparsable address {:?}", part.trim());
                            return ExitCode::FAILURE;
                        }
                    }
                }
                addrs
            }
            _ => Vec::new(),
        };

    // Per-peer rate limiting (spec fleet_rate_limiting_spec.md,
    // D6): opt-in — off unless at least one IL2_RATE_* var is
    // set. A malformed var refuses startup (fail-closed config,
    // the same posture as the gossip config). One limiter is
    // shared by the gossip listener and the HTTP sidecar, so
    // GET /audit/rate-limits reports a single set of buckets.
    // Exception (gap 1): when gateway enforcement is on and
    // no limiter was configured, a full-defaults limiter is
    // installed anyway — the gateway-auth refusal bucket is
    // part of the enforcement (it bounds spoof floods), not
    // an optional extra.
    let rate_limiter: Option<std::sync::Arc<il2_sidecar::rate_limit::RateLimiter>> =
        match il2_sidecar::rate_limit::RateLimits::from_env() {
            Ok(None) => {
                if gateway_secret.is_some() {
                    eprintln!("il2_sidecar: gateway enforcement on with no rate limiter configured: installing default limits so the gateway-auth refusal bucket bounds spoof floods");
                    Some(std::sync::Arc::new(
                        il2_sidecar::rate_limit::RateLimiter::new(
                            il2_sidecar::rate_limit::RateLimits::defaults(),
                        ),
                    ))
                } else {
                    None
                }
            },
            Ok(Some(limits)) => {
                eprintln!("il2_sidecar: per-peer rate limiting on");
                Some(std::sync::Arc::new(
                    il2_sidecar::rate_limit::RateLimiter::new(limits),
                ))
            }
            Err(e) => {
                eprintln!("il2_sidecar: refusing to start: {}", e);
                return ExitCode::FAILURE;
            }
        };
    Arc::get_mut(&mut sidecar)
        .expect("sidecar uniquely owned at startup")
        .rate_limiter = rate_limiter.clone();
    Arc::get_mut(&mut sidecar)
        .expect("sidecar uniquely owned at startup")
        .gateway_secret = gateway_secret;
    Arc::get_mut(&mut sidecar)
        .expect("sidecar uniquely owned at startup")
        .trusted_gateway_addrs = trusted_gateway_addrs;

    // Officers registered into the sidecar's registry.
    for (id, pubkey) in &officers {
        sidecar.registry.lock().unwrap().register_officer(id, pubkey, None);
        println!("il2_sidecar: officer registered: {}", id);
    }

    // Scope-pack activation leaf (Item 7): the pack's
    // activation becomes spine evidence, so the export's
    // scope-pack history — and the auditor's Step 7 — can
    // see it. Appended on every startup with a pack (a
    // restart IS a new activation event). A failed append
    // refuses to start: the gate is active but the ledger
    // cannot record that it is.
    if let Some(fp) = sidecar.active_pack_fingerprint() {
        match sidecar.record_system(
            "SCOPE_PACK_ACTIVATED",
            serde_json::json!({"decision": null, "input_hash": "", "output_hash": fp}),
        ) {
            Ok(seq) => println!(
                "il2_sidecar: scope pack activated on the spine (leaf {})",
                seq
            ),
            Err(e) => {
                eprintln!(
                    "il2_sidecar: refusing to start: scope pack activation leaf failed: {}",
                    e
                );
                return ExitCode::FAILURE;
            }
        }
    }

    // Gateway-enforcement startup leaf (gap 1 completion):
    // the boot posture is spine evidence, so the export's
    // gateway_auth_enforced window value — and the auditor's
    // Step 17 — can see it. Appended on every startup, before
    // the gossip listener binds and the HTTP listener binds.
    // A failed append refuses to start: the gate is active but
    // the ledger cannot record that it is.
    match sidecar.record_gateway_posture(sidecar.gateway_secret.as_deref()) {
        Ok(seq) => println!(
            "il2_sidecar: gateway enforcement posture recorded on the spine (leaf {})",
            seq
        ),
        Err(e) => {
            eprintln!(
                "il2_sidecar: refusing to start: gateway posture leaf failed: {}",
                e
            );
            return ExitCode::FAILURE;
        }
    }

    // Fleet gossip listener (opt-in): binds only when
    // IL2_GOSSIP_ADDR is set. Bad authority/node config
    // refuses to start, fail-closed. The listener signs
    // quarantine manifests with the node's KeyStore key, so
    // gossip without a keystore also refuses to start.
    // The config was parsed before the Sidecar was built
    // (Item 7); this block consumes it.
    let gossip_state: Option<Arc<il2_sidecar::gossip::GossipState>> =
        if let Some(gcfg) = gossip_cfg {
            let Some(keystore) = sidecar.keystore.clone() else {
                eprintln!(
                    "il2_sidecar: refusing to start: gossip requires a keystore (quarantine manifests are KeyStore-signed)"
                );
                return ExitCode::FAILURE;
            };
            let state = Arc::new(il2_sidecar::gossip::GossipState {
                store: Arc::clone(&sidecar.store),
                node_id: node_id.clone(),
                policy_fingerprint: policy_fingerprint.clone(),
                node_keys: gcfg.node_keys,
                authority_keys: gcfg.authority_keys,
                peer_addrs: gcfg.peer_addrs,
                quorum: il2_sidecar::gossip::QUORUM_THRESHOLD,
                keystore: Some(keystore),
                witness_sent: std::sync::Arc::new(std::sync::Mutex::new(
                    std::collections::HashMap::new(),
                )),
                quarantined: std::sync::Mutex::new(false),
                quarantine_manifest: std::sync::Mutex::new(None),
                quarantines: std::sync::Mutex::new(vec![]),
                membership_cache: std::sync::Mutex::new(None),
                // Governance-event publication (item 6): the
                // gossip receiver revokes, so it carries the
                // same witness config as the Sidecar.
                witness_backends: sidecar.witness_backends.clone(),
                witness_required: sidecar.witness_required,
                rate_limiter: rate_limiter.clone(),
                // Pack distribution (roadmap 9 D1/D2): the
                // gossip receiver verifies envelopes against
                // the same officers + threshold as the startup
                // pack, and writes PACK_STAGED leaves with the
                // folded fingerprint in force (which the
                // Sidecar keeps current on activation).
                pack_officers: officers.clone(),
                pack_threshold: threshold,
                leaf_policy_fingerprint: std::sync::Mutex::new(
                    sidecar.current_policy_fingerprint(),
                ),
            });
            // Restart persistence: a quarantine recorded before
            // the restart restores the flag and the manifest.
            // A store that cannot be read refuses the listener.
            if let Err(e) = state.restore_from_store() {
                eprintln!("il2_sidecar: refusing to start: {}", e);
                return ExitCode::FAILURE;
            }
            let addr = gcfg.addr.clone();
            println!("il2_sidecar: gossip listener starting on {}", addr);
            let listener_state = Arc::clone(&state);
            std::thread::spawn(move || {
                if let Err(e) = il2_sidecar::gossip::serve_gossip(listener_state, &addr) {
                    eprintln!("il2_sidecar: gossip listener failed: {}", e);
                }
            });
            Some(state)
        } else {
            None
        };

    // Anti-entropy (spec fleet_anti_entropy_spec.md, D7): the
    // HTTP sync endpoints share the listener's gossip state.
    // Arc::get_mut works here because no other clone exists
    // yet (the heartbeat/outbox clones come later).
    if let Some(state) = &gossip_state {
        if let Some(sc) = Arc::get_mut(&mut sidecar) {
            sc.gossip = Some(Arc::clone(state));
        }
    }

    // Anti-entropy timer (spec fleet_anti_entropy_spec.md, D7):
    // opt-in like the heartbeat. IL2_SYNC_INTERVAL_SECS unset,
    // 0 or unparseable = off. When on, a detached thread pulls
    // every known peer once per interval; a failed round is
    // logged and the thread keeps going — a down peer must
    // never take the sidecar down with it.
    let sync_secs: u64 = std::env::var("IL2_SYNC_INTERVAL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if sync_secs > 0 {
        if let Some(state) = &gossip_state {
            println!("il2_sidecar: anti-entropy sync every {}s", sync_secs);
            let sync_state = Arc::clone(state);
            std::thread::spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(sync_secs));
                for (peer_id, addr) in sync_state.peer_addrs.clone() {
                    let summary = sync_state.sync_with_peer(addr, &peer_id);
                    if !summary.failures.is_empty() {
                        eprintln!(
                            "il2_sidecar: anti-entropy sync with {} failed: {}",
                            summary.peer_id,
                            summary.failures.join("; ")
                        );
                    }
                }
            });
        } else {
            eprintln!(
                "il2_sidecar: IL2_SYNC_INTERVAL_SECS is set but gossip is off; sync timer not started"
            );
        }
    }

    // Persistent outbox worker (2026-11-17): one thread that
    // drains fleet_outbox with retry. Started whenever
    // gossip is configured (attestation broadcasts queue
    // here) or the witness backend is enabled (Rekor
    // publications queue here). The queue is empty until
    // something enqueues, so the thread is cheap when
    // idle. A worker failure never stops the sidecar — the
    // loop logs and continues, and the rows persist.
    // Outbox retry budget (D4): IL2_OUTBOX_MAX_RETRIES, default
    // 10. A bad value refuses startup — a misconfigured budget
    // must never silently become 0 or unbounded.
    let retry_policy = match il2_sidecar::outbox::retry_policy_from_env() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("il2_sidecar: refusing to start: {}", e);
            return ExitCode::FAILURE;
        }
    };
    // Object Lock startup check (D6): when an S3 witness
    // backend is configured, verify the bucket has Object
    // Lock enabled and record the result in witness health.
    // Warn, never refuse startup — a bucket-policy slip must
    // not brick the governor; the auditor still catches an
    // unverified object. Advisory only: a lock disabled after
    // startup stays undetected until restart.
    if let Some(cfg) = &s3_config {
        if sidecar
            .witness_backends
            .iter()
            .any(|b| matches!(b.kind, il2_sidecar::witness::WitnessKind::S3 { .. }))
        {
            let checked_at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            match il2_sidecar::s3::get_object_lock_configuration(
                cfg,
                std::time::Duration::from_secs(10),
            ) {
                Ok(true) => {
                    if let Ok(mut g) = sidecar.s3_object_lock.lock() {
                        *g = Some(
                            serde_json::json!({"enabled": true, "checked_at": checked_at}),
                        );
                    }
                }
                Ok(false) => {
                    eprintln!(
                        "il2_sidecar: WARNING: S3 bucket {} does not have Object Lock enabled (witness objects are not WORM)",
                        cfg.bucket
                    );
                    if let Ok(mut g) = sidecar.s3_object_lock.lock() {
                        *g = Some(serde_json::json!({
                            "enabled": false,
                            "checked_at": checked_at
                        }));
                    }
                }
                Err(e) => {
                    eprintln!(
                        "il2_sidecar: WARNING: S3 Object Lock check failed (logged): {}",
                        e
                    );
                    if let Ok(mut g) = sidecar.s3_object_lock.lock() {
                        *g = Some(serde_json::json!({
                            "enabled": false,
                            "checked_at": checked_at,
                            "error": e,
                        }));
                    }
                }
            }
        }
    }
    let witness_on = !sidecar.witness_backends.is_empty();
    if gossip_state.is_some() || witness_on {
        let peer_addrs = gossip_state
            .as_ref()
            .map(|s| s.peer_addrs.clone())
            .unwrap_or_default();
        let dispatcher = Arc::new(
            il2_sidecar::outbox::OutboxDispatcher::new(
                Arc::clone(&sidecar.store),
                peer_addrs,
                il2_sidecar::outbox::rekor_url_from_env(),
                s3_config,
                il2_sidecar::outbox::poll_secs_from_env(),
            )
            .with_policy(retry_policy),
        );
        println!(
            "il2_sidecar: outbox worker starting (poll {}s)",
            dispatcher.poll_secs
        );
        std::thread::spawn(move || dispatcher.run_loop());
    }

    // Heartbeat (2026-11-17, gap 8): opt-in liveness leaves.
    // IL2_HEARTBEAT_INTERVAL_SECS unset, 0 or unparseable = off
    // (the default), so the live run's exact leaf counts and all
    // existing tests are unaffected. When on, a detached thread
    // records one HEARTBEAT leaf per interval; a store failure is
    // logged and the thread keeps going — a dead heartbeat must
    // never take the sidecar down with it.
    let heartbeat_secs: u64 = std::env::var("IL2_HEARTBEAT_INTERVAL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    // Roadmap 10 D2: record the interval on the Sidecar so
    // GET /health can report whether heartbeat continuity is
    // even expected (0 = off, the opt-in default).
    sidecar
        .heartbeat_interval_secs
        .store(heartbeat_secs, std::sync::atomic::Ordering::Relaxed);
    if heartbeat_secs > 0 {
        println!("il2_sidecar: heartbeat every {}s", heartbeat_secs);
        let hb_sidecar = Arc::clone(&sidecar);
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(heartbeat_secs));
            if let Err(e) = hb_sidecar.record_heartbeat() {
                eprintln!("il2_sidecar: heartbeat leaf failed (logged): {}", e);
            }
        });
    }

    // Pack activation sweep (roadmap 9 D2): staged packs
    // whose effective_from has arrived activate on the next
    // leaf boundary. IL2_PACK_SWEEP_INTERVAL_SECS default
    // 30s, 0 disables; an unparseable value warns and falls
    // back to the default. A detached thread, like the
    // heartbeat — a sweep round never takes the sidecar down
    // with it, and it never blocks the request path.
    let sweep_secs: u64 = match std::env::var("IL2_PACK_SWEEP_INTERVAL_SECS") {
        Ok(v) => match v.parse() {
            Ok(n) => n,
            Err(_) => {
                eprintln!(
                    "il2_sidecar: bad IL2_PACK_SWEEP_INTERVAL_SECS {:?}, using 30s",
                    v
                );
                30
            }
        },
        Err(_) => 30,
    };
    if sweep_secs > 0 {
        println!(
            "il2_sidecar: pack activation sweep every {}s",
            sweep_secs
        );
        let sweep_sidecar = Arc::clone(&sidecar);
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(sweep_secs));
            let activated = sweep_sidecar.sweep_pack_activations();
            for fp in activated {
                println!("il2_sidecar: pack activated by sweep: {}", fp);
            }
        });
    }

    // Commit hook (2026-11-16): after every leaf append,
    // (a) witness this node's chain head to peers, when
    // gossip is configured (per-leaf root witness stream);
    // (b) force an out-of-band checkpoint cut for critical
    // leaves (scope denial, override, quarantine), always
    // -- the anchor does not depend on gossip. Both halves
    // only queue work in detached threads, so a slow
    // KeyStore/TSA or a down peer can never stall a commit.
    // (The hook lives in the store and captures state that
    // holds the store: a reference cycle, harmless in a
    // server process -- reclaimed at exit.)
    let anchor_sidecar = Arc::clone(&sidecar);
    sidecar.store.set_commit_hook(Box::new(
        move |event, leaf_count, root| {
            if let Some(gs) = gossip_state.as_ref() {
                gs.witness(leaf_count, root);
            }
            anchor_sidecar.anchor_after_critical_leaf(event);
        },
    ));

    println!(
        "il2_sidecar: listening on {} (upstream {}, store {})",
        listen, upstream, store_path
    );
    match serve(sidecar, &listen) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("il2_sidecar: server error: {}", e);
            ExitCode::FAILURE
        }
    }
}
