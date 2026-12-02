// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! S3 witness backend (2026-11-18, Item 5): store the signed
//! witness artifact as an object in a bucket with Object Lock
//! enabled. The object body is the artifact's canonical bytes;
//! the key is `<prefix><node_id>/checkpoint-<seq>.json`. A PUT
//! to a bucket with Object Lock Compliance enabled is WORM by
//! bucket policy — the default retention carries the lock, no
//! per-object retention header is sent. But S3 still requires
//! a checksum on such a PUT: a PutObject to an Object Lock
//! bucket is refused with 400 InvalidRequest ("Content-MD5 OR
//! x-amz-checksum- HTTP header is required") unless the request
//! carries one, and the checksum header must itself be SIGNED
//! (an unsigned one is refused with 403 HeadersNotSigned).
//! So every PUT signs and sends `x-amz-checksum-sha256`
//! (base64 SHA-256 of the body). Found live in the D2 drill
//! 2026-11-28 — the mock never enforced it, so the PUT path
//! shipped without a checksum until staging S3 refused it.
//!
//! The client is hand-rolled SigV4 (HMAC-SHA256, no AWS SDK),
//! following the same pattern as the KMS driver (`kms.rs`):
//! the canonical request signs `host`, `x-amz-content-sha256`
//! and `x-amz-date` only. The auditor verifies an S3 receipt
//! by fetching the object URL and hashing its bytes against
//! the witness hash — stronger than the ETag, which is why the
//! receipt carries no ETag (the HTTP client returns status +
//! body only, and the content hash is the check that matters).
//!
//! Credentials come from the environment
//! (`IL2_WITNESS_S3_ACCESS_KEY_ID` /
//! `IL2_WITNESS_S3_SECRET_ACCESS_KEY`) and live in the
//! dispatcher's memory only — they never enter the outbox
//! table. The live fixtures use the test values `test` /
//! `test-secret` against the mock S3 in
//! `live-fixtures/s3_mock.py`.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The S3 backend configuration, from the environment.
#[derive(Debug, Clone)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub key_prefix: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
}

impl S3Config {
    /// Read the S3 config from the environment. Returns
    /// `Ok(None)` when no S3 endpoint is configured (the
    /// backend is not in use); `Err` when it is partially
    /// configured (endpoint without bucket, or keys missing).
    pub fn from_env() -> Result<Option<S3Config>, String> {
        let endpoint = std::env::var("IL2_WITNESS_S3_ENDPOINT")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let Some(endpoint) = endpoint else {
            return Ok(None);
        };
        let bucket = std::env::var("IL2_WITNESS_S3_BUCKET")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                "IL2_WITNESS_S3_ENDPOINT is set but IL2_WITNESS_S3_BUCKET is not".to_string()
            })?;
        let key_prefix = std::env::var("IL2_WITNESS_S3_KEY_PREFIX")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "il2-witness/".to_string());
        let region = std::env::var("IL2_WITNESS_S3_REGION")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "us-east-1".to_string());
        let access_key = std::env::var("IL2_WITNESS_S3_ACCESS_KEY_ID")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                "IL2_WITNESS_S3_ENDPOINT is set but IL2_WITNESS_S3_ACCESS_KEY_ID is not"
                    .to_string()
            })?;
        let secret_key = std::env::var("IL2_WITNESS_S3_SECRET_ACCESS_KEY")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                "IL2_WITNESS_S3_ENDPOINT is set but IL2_WITNESS_S3_SECRET_ACCESS_KEY is not"
                    .to_string()
            })?;
        Ok(Some(S3Config {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            bucket,
            key_prefix,
            region,
            access_key,
            secret_key,
        }))
    }
}

/// The object key for one checkpoint's artifact.
pub fn object_key(cfg: &S3Config, node_id: &str, checkpoint_seq: i64) -> String {
    let prefix = if cfg.key_prefix.ends_with('/') || cfg.key_prefix.is_empty() {
        cfg.key_prefix.clone()
    } else {
        format!("{}/", cfg.key_prefix)
    };
    format!("{}{}/checkpoint-{}.json", prefix, node_id, checkpoint_seq)
}

/// The full object URL (path-style): endpoint / bucket / key.
pub fn object_url(cfg: &S3Config, node_id: &str, checkpoint_seq: i64) -> String {
    format!(
        "{}/{}/{}",
        cfg.endpoint,
        cfg.bucket,
        object_key(cfg, node_id, checkpoint_seq)
    )
}

/// The object key for a governance event artifact (Item 6):
/// `<prefix><node_id>/event-<slug>.json`, where the slug is
/// the event key (`<EVENT>:<leaf_seq>`) with `:` → `-`.
/// A colon is legal in an S3 key but ugly in logs and in the
/// mock's path routing; the dash form is unambiguous (event
/// names contain no dashes).
pub fn object_key_event(cfg: &S3Config, node_id: &str, event_key: &str) -> String {
    let prefix = if cfg.key_prefix.ends_with('/') || cfg.key_prefix.is_empty() {
        cfg.key_prefix.clone()
    } else {
        format!("{}/", cfg.key_prefix)
    };
    let slug = event_key.replace(':', "-");
    format!("{}{}/event-{}.json", prefix, node_id, slug)
}

/// The full object URL (path-style) for an event artifact.
pub fn object_url_event(cfg: &S3Config, node_id: &str, event_key: &str) -> String {
    format!(
        "{}/{}/{}",
        cfg.endpoint,
        cfg.bucket,
        object_key_event(cfg, node_id, event_key)
    )
}

/// The object key for a super-checkpoint artifact (Item 11):
/// `<prefix><node_id>/super-<super_seq>.json`.
pub fn object_key_super(cfg: &S3Config, node_id: &str, super_seq: i64) -> String {
    let prefix = if cfg.key_prefix.ends_with('/') || cfg.key_prefix.is_empty() {
        cfg.key_prefix.clone()
    } else {
        format!("{}/", cfg.key_prefix)
    };
    format!("{}{}/super-{}.json", prefix, node_id, super_seq)
}

/// The full object URL (path-style) for a super-checkpoint artifact.
pub fn object_url_super(cfg: &S3Config, node_id: &str, super_seq: i64) -> String {
    format!(
        "{}/{}/{}",
        cfg.endpoint,
        cfg.bucket,
        object_key_super(cfg, node_id, super_seq)
    )
}

/// The bare host (with port when present) of an endpoint URL,
/// for the SigV4 `host` header and the canonical request.
pub fn endpoint_host(endpoint: &str) -> String {
    let rest = endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("http://"))
        .unwrap_or(endpoint);
    rest.split('/').next().unwrap_or(rest).to_string()
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// HMAC-SHA256, direct (no `hmac` crate): the `sha2` crate
/// gives SHA-256; the HMAC construction is the standard
/// ipad/opad one. Same shape as the KMS driver's helper.
pub(crate) fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut k = key.to_vec();
    if k.len() > 64 {
        k = Sha256::digest(&k).to_vec();
    }
    k.resize(64, 0);
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(inner_hash);
    outer.finalize().to_vec()
}

fn hmac(key: &[u8], msg: &[u8]) -> Vec<u8> {
    hmac_sha256(key, msg)
}

/// Days since the Unix epoch → (year, month, day), civil
/// calendar (Howard Hinnant's algorithm). std has no date
/// formatting, so the SigV4 timestamps are built here.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// A SystemTime as SigV4's (date_stamp, amz_datetime):
/// ("20130524", "20130524T000000Z").
pub fn amz_timestamps(now: SystemTime) -> (String, String) {
    let secs = now
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(0))
        .as_secs() as i64;
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let (hh, mm, ss) = (tod / 3600, (tod % 3600) / 60, tod % 60);
    (
        format!("{:04}{:02}{:02}", y, m, d),
        format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            y, m, d, hh, mm, ss
        ),
    )
}

/// Canonicalize a raw URL query string for SigV4: split on
/// '&', sort by (name, value), `name=value` (a valueless
/// parameter gets an empty value, so `object-lock` becomes
/// `object-lock=` — the form AWS and the mock verify
/// against). Mirrors Python's `_sigv4_canonical_query`.
/// Idempotent on already-canonical input.
pub fn canonical_query(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }
    let mut parts: Vec<(String, String)> = query
        .split('&')
        .filter(|item| !item.is_empty())
        .map(|item| {
            let (name, value) = match item.split_once('=') {
                Some((n, v)) => (n, v),
                None => (item, ""),
            };
            (
                encode_query_component(name),
                encode_query_component(value),
            )
        })
        .collect();
    parts.sort();
    parts
        .iter()
        .map(|(n, v)| format!("{}={}", n, v))
        .collect::<Vec<_>>()
        .join("&")
}

/// Percent-encode a query component per RFC 3986: the
/// unreserved set (A-Z a-z 0-9 - _ . ~) passes through,
/// everything else becomes %XX uppercase hex.
fn encode_query_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// The SigV4 canonical request for an S3 method (PUT or GET).
/// Public so the test pins it against the independently
/// computed Python value. `query` is the raw query string
/// ("" when the URL has none); it is canonicalized here, so
/// the valueless Object Lock query signs as "object-lock="
/// (D6) rather than the raw "object-lock" `url_parts`
/// returns. The gate caught the raw form signing a 403.
/// `checksum_b64` is Some(base64 SHA-256 of the body) for a
/// PUT: S3 requires a checksum header on a PutObject to an
/// Object Lock bucket, and it must be SIGNED, so the header
/// line and the SignedHeaders list both carry it (sorted:
/// host, x-amz-checksum-sha256, x-amz-content-sha256,
/// x-amz-date). None for a GET, which carries no checksum.
pub fn canonical_request(
    method: &str,
    host: &str,
    path: &str,
    query: &str,
    payload_hash: &str,
    amz_datetime: &str,
    checksum_b64: Option<&str>,
) -> String {
    let query = canonical_query(query);
    let mut lines = vec![
        method.to_string(),
        path.to_string(),
        query,
        format!("host:{}", host),
    ];
    if let Some(c) = checksum_b64 {
        lines.push(format!("x-amz-checksum-sha256:{}", c));
    }
    lines.push(format!("x-amz-content-sha256:{}", payload_hash));
    lines.push(format!("x-amz-date:{}", amz_datetime));
    lines.push(String::new());
    lines.push(
        if checksum_b64.is_some() {
            "host;x-amz-checksum-sha256;x-amz-content-sha256;x-amz-date"
        } else {
            "host;x-amz-content-sha256;x-amz-date"
        }
        .to_string(),
    );
    lines.push(payload_hash.to_string());
    lines.join("\n")
}

/// The SigV4 Authorization header value for an S3 request.
/// `now` is the request time (tests pass a fixed time so the
/// signature is pinned). A GET signs the empty-body payload
/// hash; a PUT signs the body's hash. `checksum_b64` is the
/// base64 SHA-256 of the body for a PUT (signed, per the
/// Object Lock checksum rule); None for a GET.
pub fn authorization_header(
    cfg: &S3Config,
    method: &str,
    host: &str,
    path: &str,
    query: &str,
    body: &[u8],
    now: SystemTime,
    checksum_b64: Option<&str>,
) -> String {
    let payload_hash = hex(&Sha256::digest(body));
    let (date_stamp, amz_datetime) = amz_timestamps(now);
    let canon = canonical_request(
        method, host, path, query, &payload_hash, &amz_datetime, checksum_b64,
    );
    let scope = format!("{}/{}/s3/aws4_request", date_stamp, cfg.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        amz_datetime,
        scope,
        hex(&Sha256::digest(canon.as_bytes()))
    );
    let k_date = hmac(format!("AWS4{}", cfg.secret_key).as_bytes(), date_stamp.as_bytes());
    let k_region = hmac(&k_date, cfg.region.as_bytes());
    let k_service = hmac(&k_region, b"s3");
    let k_signing = hmac(&k_service, b"aws4_request");
    let signature = hex(&hmac(&k_signing, string_to_sign.as_bytes()));
    let signed_headers = if checksum_b64.is_some() {
        "host;x-amz-checksum-sha256;x-amz-content-sha256;x-amz-date"
    } else {
        "host;x-amz-content-sha256;x-amz-date"
    };
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        cfg.access_key, scope, signed_headers, signature
    )
}

/// PUT the artifact bytes to the object URL, SigV4-signed.
/// Returns (status, response body). A 2xx status is the
/// server's acknowledgement — the receipt's integrity check
/// is the auditor's content hash, not this response.
pub fn put_object(
    cfg: &S3Config,
    node_id: &str,
    checkpoint_seq: i64,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    put_object_key(cfg, &object_url(cfg, node_id, checkpoint_seq),
                   &object_key(cfg, node_id, checkpoint_seq), body, timeout)
}

/// PUT the artifact bytes for a governance event (Item 6),
/// to the event object key.
pub fn put_object_event(
    cfg: &S3Config,
    node_id: &str,
    event_key: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    put_object_key(cfg, &object_url_event(cfg, node_id, event_key),
                   &object_key_event(cfg, node_id, event_key), body, timeout)
}

/// PUT the artifact bytes for a super-checkpoint (Item 11),
/// to the super object key.
pub fn put_object_super(
    cfg: &S3Config,
    node_id: &str,
    super_seq: i64,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    put_object_key(cfg, &object_url_super(cfg, node_id, super_seq),
                   &object_key_super(cfg, node_id, super_seq), body, timeout)
}

/// PUT bytes to an explicit object URL + key, SigV4-signed.
/// Shared by the checkpoint and event paths so the signing
/// cannot drift between them.
fn put_object_key(
    cfg: &S3Config,
    url: &str,
    key: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    let path = format!("/{}/{}", cfg.bucket, key);
    let host = endpoint_host(&cfg.endpoint);
    let now = SystemTime::now();
    let payload_hash = hex(&Sha256::digest(body));
    // Object Lock checksum (D2): S3 refuses a PutObject to an
    // Object Lock bucket without a checksum header (400
    // InvalidRequest), and refuses an UNSIGNED checksum header
    // (403 HeadersNotSigned) — so it is computed, signed, and
    // sent. Base64 SHA-256 of the body.
    let checksum_b64 = B64.encode(Sha256::digest(body));
    let (_, amz_datetime) = amz_timestamps(now);
    let auth = authorization_header(cfg, "PUT", &host, &path, "", body, now, Some(&checksum_b64));
    let headers: Vec<(String, String)> = vec![
        ("Authorization".to_string(), auth),
        ("x-amz-date".to_string(), amz_datetime),
        ("x-amz-content-sha256".to_string(), payload_hash),
        ("x-amz-checksum-sha256".to_string(), checksum_b64),
    ];
    crate::http_client::put(url, &headers, "application/json", body, timeout)
}

/// Split a full object URL into (host, path, query): the
/// endpoint is the scheme + host, the rest is the path, and
/// anything after '?' is the query string ("" when absent).
fn url_parts(url: &str) -> (String, String, String) {
    let after_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let (host, rest) = match after_scheme.split_once('/') {
        Some((h, r)) => (h.to_string(), format!("/{}", r)),
        None => (after_scheme.to_string(), "/".to_string()),
    };
    match rest.split_once('?') {
        Some((p, q)) => (host, p.to_string(), q.to_string()),
        None => (host, rest, String::new()),
    }
}

/// The SigV4 headers for a signed GET of `url` (D1): the
/// Authorization header plus x-amz-date and the empty-body
/// payload hash. The caller sends them with http_client::get.
pub fn sign_get_headers(
    cfg: &S3Config,
    url: &str,
) -> Vec<(String, String)> {
    let (host, path, query) = url_parts(url);
    let now = SystemTime::now();
    let empty_hash = hex(&Sha256::digest([]));
    let (_, amz_datetime) = amz_timestamps(now);
    let auth = authorization_header(cfg, "GET", &host, &path, &query, &[], now, None);
    vec![
        ("Authorization".to_string(), auth),
        ("x-amz-date".to_string(), amz_datetime),
        ("x-amz-content-sha256".to_string(), empty_hash),
    ]
}

/// GET the object at `url`, SigV4-signed (D1). Returns
/// (status, body). The caller decides what a non-2xx status
/// means; the export treats it as a fetch failure warning.
pub fn get_object_signed(
    cfg: &S3Config,
    url: &str,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    let headers = sign_get_headers(cfg, url);
    crate::http_client::get(url, &headers, timeout)
}

/// Query the bucket's Object Lock configuration (D6):
/// GET `/{bucket}?object-lock`, signed. Returns Ok(true)
/// when the bucket reports ObjectLockEnabled, Ok(false)
/// when it reports otherwise (or the element is absent),
/// Err on a transport failure or a non-2xx status.
pub fn get_object_lock_configuration(
    cfg: &S3Config,
    timeout: Duration,
) -> Result<bool, String> {
    let url = format!("{}/{}?object-lock", cfg.endpoint, cfg.bucket);
    let (status, body) = get_object_signed(cfg, &url, timeout)?;
    if status != 200 {
        return Err(format!("HTTP {}", status));
    }
    let text = String::from_utf8_lossy(&body);
    Ok(text.contains("<ObjectLockEnabled>Enabled</ObjectLockEnabled>"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    fn test_config() -> S3Config {
        S3Config {
            endpoint: "https://s3.us-east-1.amazonaws.com".to_string(),
            bucket: "il2-live-witness".to_string(),
            key_prefix: "il2-witness/".to_string(),
            region: "us-east-1".to_string(),
            // The AWS SigV4 documentation's example key pair:
            // the test pins the signature against the Python
            // computation over the same inputs, not against
            // any real account.
            access_key: "AKIDEXAMPLE".to_string(),
            secret_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_string(),
        }
    }

    #[test]
    fn civil_dates_are_right() {
        // 2013-05-24 00:00:00 UTC = 1369353600.
        let (d, dt) = amz_timestamps(UNIX_EPOCH + Duration::from_secs(1_369_353_600));
        assert_eq!(d, "20130524");
        assert_eq!(dt, "20130524T000000Z");
        // 2026-11-18 11:20:00 UTC.
        let (d, dt) = amz_timestamps(UNIX_EPOCH + Duration::from_secs(1_795_000_800));
        assert_eq!(d, "20261118");
        assert_eq!(dt, "20261118T112000Z");
    }

    #[test]
    fn sigv4_canonical_request_and_signature_golden() {
        // Fixed inputs; the canonical request and the
        // signature were computed independently in Python
        // (hashlib/hmac) during the build. The PUT carries
        // the Object Lock checksum header (D2): S3 refuses
        // a PutObject to an Object Lock bucket without a
        // checksum (400) and refuses an unsigned one (403),
        // so x-amz-checksum-sha256 is signed and sent.
        let cfg = test_config();
        let body = b"{\"artifact\":true}";
        let payload_hash = hex(&Sha256::digest(body));
        assert_eq!(
            payload_hash,
            "aac16c16ea8208d4477ea5e36201e989029e6a41f7a0ea9ffe7081524a6ffd2e"
        );
        let checksum_b64 = B64.encode(Sha256::digest(body));
        assert_eq!(
            checksum_b64,
            "qsFsFuqCCNRHfqXjYgHpiQKeakH3oOqf/nCBUkpv/S4="
        );
        let host = "s3.us-east-1.amazonaws.com";
        let path = "/il2-live-witness/il2-witness/sidecar-01/checkpoint-1.json";
        let canon = canonical_request("PUT", host, path, "", &payload_hash, "20130524T000000Z", Some(&checksum_b64));
        assert_eq!(
            canon,
            "PUT\n/il2-live-witness/il2-witness/sidecar-01/checkpoint-1.json\n\n\
             host:s3.us-east-1.amazonaws.com\n\
             x-amz-checksum-sha256:qsFsFuqCCNRHfqXjYgHpiQKeakH3oOqf/nCBUkpv/S4=\n\
             x-amz-content-sha256:aac16c16ea8208d4477ea5e36201e989029e6a41f7a0ea9ffe7081524a6ffd2e\n\
             x-amz-date:20130524T000000Z\n\n\
             host;x-amz-checksum-sha256;x-amz-content-sha256;x-amz-date\n\
             aac16c16ea8208d4477ea5e36201e989029e6a41f7a0ea9ffe7081524a6ffd2e"
        );
        let now = UNIX_EPOCH + Duration::from_secs(1_369_353_600);
        let auth = authorization_header(&cfg, "PUT", host, path, "", body, now, Some(&checksum_b64));
        assert!(
            auth.ends_with("Signature=6bc03566f844c1c1e64174d4448caa64bc55b042fa8bcbe0737ceacf92d933ca"),
            "unexpected Authorization header: {}",
            auth
        );
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-checksum-sha256;x-amz-content-sha256;x-amz-date, "
        ));
    }

    #[test]
    fn sigv4_get_and_object_lock_goldens() {
        // The GET canonical request and signature, computed
        // independently in Python (hashlib/hmac) over the
        // same inputs as the PUT golden above: empty body,
        // same config, same fixed time. The lock query's
        // canonical query string is "object-lock=".
        let cfg = test_config();
        let host = "s3.us-east-1.amazonaws.com";
        let path = "/il2-live-witness/il2-witness/sidecar-01/checkpoint-1.json";
        let empty_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let canon = canonical_request("GET", host, path, "", empty_hash, "20130524T000000Z", None);
        assert_eq!(
            canon,
            "GET\n/il2-live-witness/il2-witness/sidecar-01/checkpoint-1.json\n\n\
             host:s3.us-east-1.amazonaws.com\n\
             x-amz-content-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n\
             x-amz-date:20130524T000000Z\n\n\
             host;x-amz-content-sha256;x-amz-date\n\
             e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let now = UNIX_EPOCH + Duration::from_secs(1_369_353_600);
        let auth = authorization_header(&cfg, "GET", host, path, "", &[], now, None);
        assert!(
            auth.ends_with("Signature=c37a6d3d1acb1db8d8620bd9182dc8e5d3ae18db65c6ae1e1e7461dee3139bcd"),
            "unexpected GET Authorization header: {}",
            auth
        );
        let lock_auth = authorization_header(
            &cfg,
            "GET",
            host,
            "/il2-live-witness",
            "object-lock=",
            &[],
            now,
            None,
        );
        assert!(
            lock_auth.ends_with("Signature=2bf9e5c9da0ff2045b9ee684743074e48644fa066fb02d1fa2385b93e0f9b7ce"),
            "unexpected lock-query Authorization header: {}",
            lock_auth
        );
        // The raw form, as the URL carries it and url_parts
        // returns it: the same signature. The first gate run
        // caught this — the test only pinned the already-
        // canonical form, so the live lock check signed a
        // 403. Also the canonicalizer itself.
        let lock_auth_raw = authorization_header(
            &cfg,
            "GET",
            host,
            "/il2-live-witness",
            "object-lock",
            &[],
            now,
            None,
        );
        assert!(
            lock_auth_raw.ends_with("Signature=2bf9e5c9da0ff2045b9ee684743074e48644fa066fb02d1fa2385b93e0f9b7ce"),
            "unexpected raw lock-query Authorization header: {}",
            lock_auth_raw
        );
        assert_eq!(canonical_query("object-lock"), "object-lock=");
        assert_eq!(canonical_query("object-lock="), "object-lock=");
        assert_eq!(canonical_query("b=2&a=1"), "a=1&b=2");
        assert_eq!(canonical_query(""), "");
        // url_parts splits host / path / query.
        assert_eq!(
            url_parts("http://127.0.0.1:18082/il2-live-witness/il2-witness/x.json"),
            (
                "127.0.0.1:18082".to_string(),
                "/il2-live-witness/il2-witness/x.json".to_string(),
                String::new()
            )
        );
        assert_eq!(
            url_parts("http://127.0.0.1:18082/il2-live-witness?object-lock"),
            (
                "127.0.0.1:18082".to_string(),
                "/il2-live-witness".to_string(),
                "object-lock".to_string()
            )
        );
    }

    #[test]
    fn get_object_signed_round_trips_against_a_stub() {
        // A stub that records the request line + headers and
        // answers 200 with a body. Mirrors the PUT stub test.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(tcp.try_clone().unwrap());
            let mut req = Vec::new();
            let mut line = String::new();
            loop {
                line.clear();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                req.extend_from_slice(line.as_bytes());
                if line.trim_end().is_empty() {
                    break;
                }
            }
            *seen2.lock().unwrap() = req;
            let _ = tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody");
            let _ = tcp.flush();
        });
        let mut cfg = test_config();
        cfg.endpoint = format!("http://127.0.0.1:{}", port);
        let url = format!(
            "{}/il2-live-witness/il2-witness/sidecar-01/checkpoint-1.json",
            cfg.endpoint
        );
        let (status, body) =
            get_object_signed(&cfg, &url, Duration::from_secs(5)).expect("GET should succeed");
        assert_eq!(status, 200);
        assert_eq!(body, b"body");
        let req = String::from_utf8(seen.lock().unwrap().clone()).unwrap();
        assert!(req.starts_with(
            "GET /il2-live-witness/il2-witness/sidecar-01/checkpoint-1.json HTTP/1.1"
        ));
        assert!(req.contains("Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"));
        assert!(req.contains("x-amz-date: "));
        assert!(req.contains("x-amz-content-sha256: e3b0c442"));
    }

    #[test]
    fn object_lock_configuration_parses_enabled_and_disabled() {
        // One stub per case: the enabled XML parses true,
        // the disabled XML parses false.
        for (xml, expected) in [
            (
                "<ObjectLockConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>",
                true,
            ),
            (
                "<ObjectLockConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><ObjectLockEnabled>Disabled</ObjectLockEnabled></ObjectLockConfiguration>",
                false,
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let body = xml.to_string();
            std::thread::spawn(move || {
                let (mut tcp, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(tcp.try_clone().unwrap());
                let mut line = String::new();
                loop {
                    line.clear();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    if line.trim_end().is_empty() {
                        break;
                    }
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = tcp.write_all(resp.as_bytes());
                let _ = tcp.flush();
            });
            let mut cfg = test_config();
            cfg.endpoint = format!("http://127.0.0.1:{}", port);
            let got = get_object_lock_configuration(&cfg, Duration::from_secs(5))
                .expect("lock query should succeed");
            assert_eq!(got, expected, "for XML {}", xml);
        }
    }

    #[test]
    fn object_key_and_url() {
        let cfg = test_config();
        assert_eq!(
            object_key(&cfg, "sidecar-01", 1),
            "il2-witness/sidecar-01/checkpoint-1.json"
        );
        assert_eq!(
            object_url(&cfg, "sidecar-01", 1),
            "https://s3.us-east-1.amazonaws.com/il2-live-witness/il2-witness/sidecar-01/checkpoint-1.json"
        );
        assert_eq!(
            endpoint_host("http://127.0.0.1:18082"),
            "127.0.0.1:18082"
        );
        assert_eq!(
            endpoint_host("https://s3.us-east-1.amazonaws.com"),
            "s3.us-east-1.amazonaws.com"
        );
    }

    #[test]
    fn put_object_round_trips_against_a_stub() {
        // A stub server that records the request line and
        // headers and answers 200. The mock S3 in the live
        // fixtures is the same shape with real storage.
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
        let mut cfg = test_config();
        cfg.endpoint = format!("http://127.0.0.1:{}", port);
        let body = b"{\"artifact\":true}";
        let (status, _) = put_object(&cfg, "sidecar-01", 1, body, Duration::from_secs(5))
            .expect("PUT should succeed");
        assert_eq!(status, 200);
        let req = String::from_utf8(seen.lock().unwrap().clone()).unwrap();
        assert!(req.starts_with(
            "PUT /il2-live-witness/il2-witness/sidecar-01/checkpoint-1.json HTTP/1.1"
        ));
        assert!(req.contains("Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"));
        assert!(req.contains("x-amz-date: "));
        assert!(req.contains("x-amz-content-sha256: aac16c16"));
        // D2: the Object Lock checksum header is sent (and
        // signed) on every PUT — S3 refuses a PutObject to
        // an Object Lock bucket without it.
        assert!(req.contains("x-amz-checksum-sha256: qsFsFuqCCNRHfqXjYgHpiQKeakH3oOqf/nCBUkpv/S4="));
        assert!(req.ends_with("{\"artifact\":true}"));
    }
}
