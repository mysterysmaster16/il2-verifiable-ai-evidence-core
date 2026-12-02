// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! TSA CLIENT -- RFC 3161 timestamping.
//!
//! A `TsaClient` timestamps a SHA-256 digest: it asks a
//! timestamp authority to bind "this digest existed by this
//! time" and returns the token. Two clients:
//!
//! - `Rfc3161Client`: the real one. It builds a TimeStampReq
//!   (DER, hand-rolled -- the crate has no ASN.1 dependency),
//!   POSTs it to the TSA URI, parses the TimeStampResp, and
//!   verifies it: status granted, messageImprint equal to the
//!   requested digest, genTime within skew, and -- in strict
//!   mode -- the CMS signature verified against a
//!   caller-supplied TSA certificate (never the certificate
//!   embedded in the response alone: a token that verifies
//!   against its own embedded key proves nothing, the same
//!   circularity the bundle verifier was fixed for).
//! - The tests use a local mock TSA: an HTTP server whose
//!   responses are minted by `openssl ts -reply` (the ground
//!   truth for the DER), so the parser is tested against
//!   real-world bytes, not its own output.
//!
//! Honest limits:
//! - The transport is https:// via rustls (`http_client.rs`,
//!   system certificate store plus `IL2_TLS_CA_FILE`). The
//!   production TSAs (DigiCert, freetsa) are HTTPS; live
//!   verification against them still waits on the endpoint
//!   choice and real egress (the sandbox gave 403/timeout),
//!   so tests here run against a local mock TSA.
//! - Strict verification requires the caller's TSA
//!   certificate. Non-strict mode verifies status, imprint
//!   and time only, and the token records
//!   `signature_verified: false` -- it does not claim the
//!   signature was checked.

use crate::http_client;
use crate::keystore::KeyStoreError;
use sha2::{Digest, Sha256};
use std::time::Duration;

// ---------------------------------------------------------------------
// DER (minimal, hand-rolled)
// ---------------------------------------------------------------------

/// One TLV: tag byte, whether constructed, content bytes, and
/// the total encoded length (tag + length + content).
#[derive(Debug, Clone)]
struct Tlv<'a> {
    tag: u8,
    constructed: bool,
    content: &'a [u8],
    total_len: usize,
}

fn read_tlv(b: &[u8]) -> Result<Tlv<'_>, String> {
    if b.len() < 2 {
        return Err("DER: truncated TLV".into());
    }
    let tag = b[0];
    let constructed = tag & 0x20 != 0;
    let mut pos = 1usize;
    let first_len = b[pos] as usize;
    pos += 1;
    let len = if first_len & 0x80 == 0 {
        first_len
    } else {
        let n = first_len & 0x7f;
        if n == 0 || n > 4 || b.len() < pos + n {
            return Err("DER: bad long-form length".into());
        }
        let mut v = 0usize;
        for i in 0..n {
            v = (v << 8) | b[pos + i] as usize;
        }
        pos += n;
        v
    };
    if b.len() < pos + len {
        return Err("DER: content overruns input".into());
    }
    Ok(Tlv {
        tag,
        constructed,
        content: &b[pos..pos + len],
        total_len: pos + len,
    })
}

/// Split a SEQUENCE/SET content into its child TLVs.
fn children(content: &[u8]) -> Result<Vec<Tlv<'_>>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < content.len() {
        let t = read_tlv(&content[pos..])?;
        out.push(t.clone());
        pos += t.total_len;
    }
    Ok(out)
}

fn expect_tag<'a>(b: &'a [u8], tag: u8) -> Result<Tlv<'a>, String> {
    let t = read_tlv(b)?;
    if t.tag != tag {
        return Err(format!("DER: expected tag {:#04x}, got {:#04x}", tag, t.tag));
    }
    Ok(t)
}

/// The content of a top-level SEQUENCE.
fn seq_content(b: &[u8]) -> Result<&[u8], String> {
    Ok(expect_tag(b, 0x30)?.content)
}

fn parse_int(content: &[u8]) -> Result<i64, String> {
    if content.is_empty() || content.len() > 8 {
        return Err("DER: INTEGER out of range for i64".into());
    }
    let mut v: i64 = 0;
    for &c in content {
        v = (v << 8) | c as i64;
    }
    // Sign-extend from the content width.
    let bits = content.len() * 8;
    if bits < 64 && content[0] & 0x80 != 0 {
        v -= 1i64 << bits;
    }
    Ok(v)
}

fn parse_oid(content: &[u8]) -> Result<Vec<u64>, String> {
    if content.is_empty() {
        return Err("DER: empty OID".into());
    }
    let mut out = vec![(content[0] / 40) as u64, (content[0] % 40) as u64];
    let mut v: u64 = 0;
    for &c in &content[1..] {
        v = (v << 7) | (c & 0x7f) as u64;
        if c & 0x80 == 0 {
            out.push(v);
            v = 0;
        }
    }
    Ok(out)
}

fn oid_str(oid: &[u64]) -> String {
    oid.iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

/// GeneralizedTime "YYYYMMDDHHMMSSZ" (fraction + offset
/// accepted, Z required to be UTC or an explicit offset).
fn parse_generalized_time(content: &[u8]) -> Result<i64, String> {
    let s = std::str::from_utf8(content).map_err(|_| "DER: bad GeneralizedTime".to_string())?;
    // Strip a fractional part and an offset; keep the Z case exact.
    let (main, offset_secs) = if let Some(pos) = s.find(['+', '-']) {
        // Offset like +0200 / -0530 (never the leading '-'; the
        // date has no '-' at position 0, so find is safe here
        // because the date digits come first).
        let (m, off) = s.split_at(pos);
        let sign = if off.starts_with('+') { 1i64 } else { -1i64 };
        let hh: i64 = off[1..3].parse().map_err(|_| "DER: bad tz hour".to_string())?;
        let mm: i64 = off[3..5].parse().map_err(|_| "DER: bad tz minute".to_string())?;
        (m, sign * (hh * 3600 + mm * 60))
    } else {
        (s.trim_end_matches('Z'), 0i64)
    };
    let main = main.split('.').next().unwrap_or(main);
    if main.len() != 14 {
        return Err("DER: GeneralizedTime must be YYYYMMDDHHMMSS".into());
    }
    let n = |a: usize, b: usize| -> Result<i64, String> {
        main[a..b]
            .parse()
            .map_err(|_| "DER: bad GeneralizedTime field".to_string())
    };
    let (y, mo, d, h, mi, sec) = (n(0, 4)?, n(4, 6)?, n(6, 8)?, n(8, 10)?, n(10, 12)?, n(12, 14)?);
    Ok(days_since_epoch(y, mo, d) * 86400 + h * 3600 + mi * 60 + sec - offset_secs)
}

fn days_since_epoch(y: i64, m: i64, d: i64) -> i64 {
    // Howard Hinnant's days-from-civil.
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

// --- DER writing ---

fn der_len(n: usize) -> Vec<u8> {
    if n < 128 {
        vec![n as u8]
    } else {
        let mut bytes = Vec::new();
        let mut v = n;
        while v > 0 {
            bytes.push((v & 0xff) as u8);
            v >>= 8;
        }
        bytes.reverse();
        let mut out = vec![0x80 | bytes.len() as u8];
        out.extend_from_slice(&bytes);
        out
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_int_bytes(v: &[u8]) -> Vec<u8> {
    // Minimal two's-complement for a non-negative integer.
    let mut b: Vec<u8> = v.to_vec();
    while b.len() > 1 && b[0] == 0 && b[1] & 0x80 == 0 {
        b.remove(0);
    }
    if b[0] & 0x80 != 0 {
        b.insert(0, 0);
    }
    der_tlv(0x02, &b)
}

fn der_int(v: i64) -> Vec<u8> {
    der_int_bytes(&v.to_be_bytes())
}

fn der_oid(oid: &[u64]) -> Vec<u8> {
    let mut body = vec![(oid[0] * 40 + oid[1]) as u8];
    for &n in &oid[2..] {
        let mut stack = vec![(n & 0x7f) as u8];
        let mut v = n >> 7;
        while v > 0 {
            stack.push(((v & 0x7f) as u8) | 0x80);
            v >>= 7;
        }
        stack.reverse();
        body.extend_from_slice(&stack);
    }
    der_tlv(0x06, &body)
}

fn der_octet_string(b: &[u8]) -> Vec<u8> {
    der_tlv(0x04, b)
}

fn der_null() -> Vec<u8> {
    der_tlv(0x05, &[])
}

fn der_bool(v: bool) -> Vec<u8> {
    der_tlv(0x01, &[if v { 0xff } else { 0x00 }])
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut content = Vec::new();
    for p in parts {
        content.extend_from_slice(p);
    }
    der_tlv(0x30, &content)
}

const OID_SHA256: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 1];
const OID_SIGNED_DATA: &[u64] = &[1, 2, 840, 113549, 1, 7, 2];
const OID_TST_INFO: &[u64] = &[1, 2, 840, 113549, 1, 9, 16, 1, 4];
const OID_MESSAGE_DIGEST: &[u64] = &[1, 2, 840, 113549, 1, 9, 4];
const OID_RSA_ENCRYPTION: &[u64] = &[1, 2, 840, 113549, 1, 1, 1];
const OID_SHA256_WITH_RSA: &[u64] = &[1, 2, 840, 113549, 1, 1, 11];
const OID_SHA384_WITH_RSA: &[u64] = &[1, 2, 840, 113549, 1, 1, 12];
const OID_SHA512_WITH_RSA: &[u64] = &[1, 2, 840, 113549, 1, 1, 13];
const OID_EC_PUBLIC_KEY: &[u64] = &[1, 2, 840, 10045, 2, 1];
const OID_P256: &[u64] = &[1, 2, 840, 10045, 3, 1, 7];
const OID_P384: &[u64] = &[1, 2, 840, 10045, 3, 1, 11];
// SECG (Certicom) aliases for the NIST named-curve OIDs. Real TSAs name
// the same curve by either form: the Sigstore staging TSA's signer cert
// carries the SECG OID 1.3.132.0.34 for P-384, and a client that only
// recognises the NIST form refuses a valid token (hit 2026-11-28, D4
// staging run 1: "unsupported EC curve Some(\"1.3.132.0.34\")").
// P-521 has no SECG alias here because the crate has no p521 dependency
// and no P-521 verification path in either OID form; a P-521 signer is
// still refused with "unsupported EC curve", which is accurate.
const OID_SECG_P256: &str = "1.3.132.0.10";
const OID_SECG_P384: &str = "1.3.132.0.34";
const OID_ED25519: &[u64] = &[1, 3, 101, 112];

/// Build a TimeStampReq (RFC 3161 §2.4) for a SHA-256 digest.
/// Deterministic given (digest, nonce): the cross-language
/// golden pins the bytes for a fixed pair.
pub fn build_timestamp_request(digest: &[u8; 32], nonce: u64) -> Vec<u8> {
    let alg_id = der_seq(&[der_oid(OID_SHA256), der_null()]);
    let imprint = der_seq(&[alg_id, der_octet_string(digest)]);
    // RFC 3161 §2.4: nonce is a plain INTEGER (not [1]) and
    // certReq a plain BOOLEAN (not [2]); only `extensions`
    // is context-tagged ([0]). (openssl's own queries encode
    // them exactly this way; the [1]/[2] tagging is a
    // misreading of the ASN.1.)
    let nonce_tlv = der_int(nonce as i64);
    let cert_req = der_bool(true);
    der_seq(&[der_int(1), imprint, nonce_tlv, cert_req])
}

fn random_nonce() -> u64 {
    use std::io::Read;
    let mut b = [0u8; 8];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .is_err()
    {
        // Fall back to time+pid mixed (still unpredictable
        // enough for a nonce; the nonce is not a secret).
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        return (t ^ (std::process::id() as u64) << 32) & 0x7fff_ffff_ffff_ffff;
    }
    u64::from_be_bytes(b) & 0x7fff_ffff_ffff_ffff
}

// ---------------------------------------------------------------------
// Token + client trait
// ---------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct TimestampToken {
    /// Raw TimeStampResp bytes (DER), as received.
    pub token_der: Vec<u8>,
    /// genTime from the TSTInfo, seconds since epoch.
    pub gen_time_unix: i64,
    /// Serial number bytes from the TSTInfo.
    pub serial: Vec<u8>,
    /// messageImprint hash (must equal the requested digest).
    pub imprint: [u8; 32],
    /// Which TSA issued it (base URL or mock name).
    pub tsa_name: String,
    /// True only when the CMS signature was verified against
    /// a caller-supplied TSA certificate.
    pub signature_verified: bool,
}

#[derive(Debug)]
pub enum TsaError {
    Transport(String),
    Rejected(String),
    InvalidToken(String),
}

impl std::fmt::Display for TsaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TsaError::Transport(m) => write!(f, "transport: {}", m),
            TsaError::Rejected(m) => write!(f, "TSA rejected the request: {}", m),
            TsaError::InvalidToken(m) => write!(f, "invalid token: {}", m),
        }
    }
}

impl std::error::Error for TsaError {}

pub trait TsaClient: Send + Sync {
    fn timestamp(&self, digest: &[u8; 32]) -> Result<TimestampToken, TsaError>;
    fn name(&self) -> String;

    /// Stamp `digest` at every authority this client
    /// knows, in parallel, and return one attempt per
    /// authority, primary first. The default is a single
    /// attempt (this client is one authority); the
    /// failover client overrides it to stamp both. The
    /// caller applies the at-least-one-valid rule: the
    /// cut advances on any valid token and fails closed
    /// only when every authority failed.
    fn timestamp_all(&self, digest: &[u8; 32]) -> Vec<TsaStampAttempt> {
        vec![TsaStampAttempt {
            authority_url: self.name(),
            is_fallback: false,
            result: self.timestamp(digest),
        }]
    }
}

/// One authority's answer to a dual stamp: which authority,
/// whether it is the fallback (any authority that is not
/// the primary), and its token or its failure.
#[derive(Debug)]
pub struct TsaStampAttempt {
    pub authority_url: String,
    pub is_fallback: bool,
    pub result: Result<TimestampToken, TsaError>,
}

/// The stored receipt for one valid dual-stamp token.
/// The serial is hex of the token's ASN.1 INTEGER content
/// bytes (faithful — an i64 can overflow a long serial),
/// and genTime comes from the token itself, never from the
/// local clock.
pub fn tsa_receipt_json(token: &TimestampToken, is_fallback: bool) -> serde_json::Value {
    serde_json::json!({
        "authority_url": token.tsa_name,
        "token_der_b64": crate::base64_encode(&token.token_der),
        "serial_hex": token.serial.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
        "gen_time_unix": token.gen_time_unix,
        "is_fallback": is_fallback,
    })
}

// ---------------------------------------------------------------------
// Response parsing + verification
// ---------------------------------------------------------------------

/// Parsed TimeStampResp, before signature verification.
struct ParsedResp {
    status: i64,
    tst_info_der: Vec<u8>,
    gen_time_unix: i64,
    serial: Vec<u8>,
    imprint: [u8; 32],
    imprint_alg: String,
    signer_cert_der: Option<Vec<u8>>,
    signer_info_der: Option<Vec<u8>>,
}

fn parse_timestamp_response(bytes: &[u8]) -> Result<ParsedResp, String> {
    let top = seq_content(bytes)?;
    let kids = children(top)?;
    if kids.is_empty() {
        return Err("TimeStampResp: empty".into());
    }
    let status_seq = children(kids[0].content)?;
    if status_seq.is_empty() {
        return Err("PKIStatusInfo: empty".into());
    }
    let status = parse_int(status_seq[0].content)?;
    if status != 0 && status != 1 {
        let detail = if status_seq.len() > 1 {
            String::from_utf8_lossy(status_seq[1].content).into_owned()
        } else {
            String::new()
        };
        return Err(format!("TSA status {} (rejected): {}", status, detail));
    }
    if kids.len() < 2 {
        return Err("TimeStampResp: granted but no token".into());
    }
    // TimeStampToken = ContentInfo SEQUENCE.
    let token_seq = children(kids[1].content)?;
    if token_seq.len() < 2 {
        return Err("ContentInfo: truncated".into());
    }
    let content_type = parse_oid(token_seq[0].content)?;
    if oid_str(&content_type) != "1.2.840.113549.1.7.2" {
        return Err(format!(
            "ContentInfo is not signedData: {}",
            oid_str(&content_type)
        ));
    }
    // [0] EXPLICIT wrapping SignedData.
    let explicit = &token_seq[1];
    if explicit.tag != 0xa0 {
        return Err("ContentInfo: expected [0] EXPLICIT".into());
    }
    let signed_data = seq_content(explicit.content)?;
    let sd = children(signed_data)?;
    if sd.len() < 4 {
        return Err("SignedData: truncated".into());
    }
    // sd[2] = contentInfo (EncapsulatedContentInfo).
    let encap = children(sd[2].content)?;
    if encap.len() < 2 {
        return Err("EncapsulatedContentInfo: truncated".into());
    }
    let econtent_type = parse_oid(encap[0].content)?;
    if oid_str(&econtent_type) != "1.2.840.113549.1.9.16.1.4" {
        return Err(format!(
            "encapsulated content is not tstInfo: {}",
            oid_str(&econtent_type)
        ));
    }
    // encap[1] = [0] EXPLICIT OCTET STRING holding the TSTInfo.
    let e0 = &encap[1];
    if e0.tag != 0xa0 {
        return Err("EncapsulatedContentInfo: expected [0]".into());
    }
    let octet = expect_tag(e0.content, 0x04)?;
    let tst_info_der = octet.content.to_vec();
    // Parse the TSTInfo.
    let tst = children(seq_content(&tst_info_der)?)?;
    if tst.len() < 5 {
        return Err("TSTInfo: truncated".into());
    }
    // tst[2] = messageImprint SEQUENCE.
    let imprint_kids = children(tst[2].content)?;
    if imprint_kids.len() != 2 {
        return Err("messageImprint: expected algorithm + hash".into());
    }
    let alg_kids = children(imprint_kids[0].content)?;
    if alg_kids.is_empty() {
        return Err("messageImprint: no algorithm".into());
    }
    let imprint_alg = oid_str(&parse_oid(alg_kids[0].content)?);
    let hash_bytes = imprint_kids[1].content;
    if hash_bytes.len() != 32 {
        return Err(format!(
            "messageImprint hash is {} bytes, expected 32 (sha256)",
            hash_bytes.len()
        ));
    }
    let mut imprint = [0u8; 32];
    imprint.copy_from_slice(hash_bytes);
    let serial = tst[3].content.to_vec();
    let gen_time_unix = parse_generalized_time(tst[4].content)?;
    // Certificates [0] (tag 0xa0) if present: first cert is the
    // signer (openssl puts the signer first).
    let mut signer_cert_der = None;
    for kid in &sd {
        if kid.tag == 0xa0 && !kid.content.is_empty() {
            let cert_tlv = read_tlv(kid.content)?;
            signer_cert_der = Some(kid.content[..cert_tlv.total_len].to_vec());
            break;
        }
    }
    // signerInfos SET is the last element; keep the first
    // SignerInfo's raw TLV (tag + length + content).
    let signer_info_raw = sd
        .last()
        .filter(|t| t.tag == 0x31)
        .and_then(|set| {
            let infos = children(set.content).ok()?;
            infos.first().map(|i| set.content[..i.total_len].to_vec())
        });
    Ok(ParsedResp {
        status,
        tst_info_der,
        gen_time_unix,
        serial,
        imprint,
        imprint_alg,
        signer_cert_der,
        signer_info_der: signer_info_raw,
    })
}

/// Verify a TimeStampResp against the requested digest.
/// `tsa_certs`: the pinned TSA signer certificates (the accepted set).
/// When `strict` is true the token's signer cert must match ANY cert in
/// the set (byte equality) and the CMS signature MUST verify against
/// that certificate; when false, only status/imprint/time are checked
/// and `signature_verified` is false.
pub fn verify_timestamp_response(
    bytes: &[u8],
    expected_digest: &[u8; 32],
    tsa_certs: &[Vec<u8>],
    strict: bool,
    max_future_skew_secs: i64,
    now_unix: i64,
) -> Result<TimestampToken, String> {
    let parsed = parse_timestamp_response(bytes)?;
    if parsed.imprint_alg != "2.16.840.1.101.3.4.2.1" {
        return Err(format!(
            "messageImprint algorithm is {}, expected sha256",
            parsed.imprint_alg
        ));
    }
    if parsed.imprint != *expected_digest {
        return Err("messageImprint does not match the requested digest".into());
    }
    if parsed.gen_time_unix > now_unix + max_future_skew_secs {
        return Err(format!(
            "genTime {} is more than {}s ahead of now {}",
            parsed.gen_time_unix, max_future_skew_secs, now_unix
        ));
    }
    let mut signature_verified = false;
    if strict {
        if tsa_certs.is_empty() {
            return Err(
                "strict verification requires at least one pinned TSA certificate"
                    .to_string(),
            );
        }
        let signer_cert = parsed
            .signer_cert_der
            .as_ref()
            .ok_or_else(|| "token carries no signer certificate".to_string())?;
        if !tsa_certs.iter().any(|c| c.as_slice() == signer_cert.as_slice()) {
            return Err(
                "signer certificate does not match any pinned TSA certificate"
                    .into(),
            );
        }
        let signer_info = parsed
            .signer_info_der
            .as_ref()
            .ok_or_else(|| "token carries no signerInfo".to_string())?;
        verify_cms_signature(signer_cert, signer_info, &parsed.tst_info_der)?;
        signature_verified = true;
    }
    Ok(TimestampToken {
        token_der: bytes.to_vec(),
        gen_time_unix: parsed.gen_time_unix,
        serial: parsed.serial,
        imprint: parsed.imprint,
        tsa_name: String::new(),
        signature_verified,
    })
}

/// Parse a DER subjectPublicKeyInfo and return the raw
/// 32-byte Ed25519 public key. Errors unless the algorithm
/// is Ed25519 (OID 1.3.101.112). Used by the KMS driver
/// (GetPublicKey returns a DER SPKI).
pub fn spki_ed25519_key(spki_der: &[u8]) -> Result<[u8; 32], KeyStoreError> {
    let spki = parse_spki_content(seq_content(spki_der).map_err(KeyStoreError::Backend)?)
        .map_err(KeyStoreError::Backend)?;
    if spki.alg_oid != "1.3.101.112" {
        return Err(KeyStoreError::Config(format!(
            "public key algorithm is {}, expected Ed25519 (1.3.101.112)",
            spki.alg_oid
        )));
    }
    if spki.key_bytes.len() != 32 {
        return Err(KeyStoreError::Backend(format!(
            "Ed25519 public key is {} bytes, expected 32",
            spki.key_bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&spki.key_bytes);
    Ok(out)
}

/// Verify the CMS signature on a TimeStampToken. `signer_cert_der`
/// is the DER certificate; `signer_info_der` is the raw SignerInfo
/// TLV (tag + length + content); `tst_info_der` is the DER of the
/// encapsulated TSTInfo.
fn verify_cms_signature(
    signer_cert_der: &[u8],
    signer_info_der: &[u8],
    tst_info_der: &[u8],
) -> Result<(), String> {
    // --- SignerInfo fields ---
    let info_content = seq_content(signer_info_der)?;
    let fields = children(info_content)?;
    if fields.len() < 5 {
        return Err("SignerInfo: truncated".into());
    }
    // fields: 0 version, 1 sid, 2 digestAlgorithm,
    // 3 signedAttrs [0]? (present when tag == 0xa0),
    // then signatureAlgorithm, signature.
    let mut idx = 3usize;
    let mut signed_attrs = None;
    if fields.len() > 3 && fields[3].tag == 0xa0 {
        signed_attrs = Some(fields[3].content);
        idx = 4;
    }
    if fields.len() < idx + 2 {
        return Err("SignerInfo: truncated".into());
    }
    let sig_alg = {
        let alg_kids = children(fields[idx].content)?;
        if alg_kids.is_empty() {
            return Err("SignerInfo: no signature algorithm".into());
        }
        oid_str(&parse_oid(alg_kids[0].content)?)
    };
    let digest_alg = {
        let alg_kids = children(fields[2].content)?;
        if alg_kids.is_empty() {
            return Err("SignerInfo: no digest algorithm".into());
        }
        oid_str(&parse_oid(alg_kids[0].content)?)
    };
    let signature = fields[idx + 1].content.to_vec();
    // --- Signed content + messageDigest check ---
    let signed_content: Vec<u8> = match signed_attrs {
        Some(attrs) => {
            // The signature is over the DER of the SET OF
            // signedAttrs: tag 0x31 + length + the raw content
            // of the [0] wrapper (IMPLICIT replaces the SET tag).
            let mut v = vec![0x31];
            v.extend_from_slice(&der_len(attrs.len()));
            v.extend_from_slice(attrs);
            // messageDigest attribute must equal SHA-256(TSTInfo).
            let want = Sha256::digest(tst_info_der);
            let mut found = false;
            for attr_tlv in children(attrs)? {
                let attr = children(attr_tlv.content)?;
                if attr.len() >= 2 {
                    let oid = oid_str(&parse_oid(attr[0].content)?);
                    if oid == "1.2.840.113549.1.9.4" {
                        let set = children(attr[1].content)?;
                        if let Some(digest_tlv) = set.first() {
                            if digest_tlv.content == &want[..] {
                                found = true;
                            }
                        }
                    }
                }
            }
            if !found {
                return Err("signedAttrs messageDigest does not match SHA-256(TSTInfo)".into());
            }
            v
        }
        None => tst_info_der.to_vec(),
    };
    // --- Signer public key from the certificate ---
    let spki = extract_spki(signer_cert_der)?;
    verify_with_spki(&spki, &sig_alg, &digest_alg, &signed_content, &signature)
}

#[derive(Clone)]
struct Spki {
    alg_oid: String,
    params_oid: Option<String>,
    key_bytes: Vec<u8>, // BIT STRING contents minus the unused-bits byte
}

/// TBSCertificate -> subjectPublicKeyInfo.
fn extract_spki(cert_der: &[u8]) -> Result<Spki, String> {
    let cert = children(seq_content(cert_der)?)?;
    if cert.is_empty() {
        return Err("certificate: empty".into());
    }
    // TBSCertificate is the first element; if it has an explicit
    // [0] version, the SPKI is still found by walking for the
    // SEQUENCE whose first child is a SEQUENCE (the algorithm)
    // followed by a BIT STRING -- but the robust way: the SPKI is
    // the element after issuer + validity + subject.
    let tbs_kids = children(cert[0].content)?;
    // Layout: [0] version?, serial INTEGER, signature SEQ,
    // issuer SEQ, validity SEQ, subject SEQ, subjectPublicKeyInfo SEQ.
    let mut i = 0usize;
    if tbs_kids[0].tag == 0xa0 {
        i = 1;
    }
    // serial(1) signature(1) issuer(1) validity(1) subject(1) = 5 more
    let spki_idx = i + 5;
    if tbs_kids.len() <= spki_idx {
        return Err("certificate: no subjectPublicKeyInfo".into());
    }
    parse_spki_content(tbs_kids[spki_idx].content)
}

/// Parse the content of a subjectPublicKeyInfo SEQUENCE
/// (algorithm + BIT STRING). Shared by the certificate path
/// and by a bare SPKI DER (KMS GetPublicKey).
fn parse_spki_content(content: &[u8]) -> Result<Spki, String> {
    let spki_kids = children(content)?;
    if spki_kids.len() != 2 {
        return Err("subjectPublicKeyInfo: expected algorithm + key".into());
    }
    let alg_kids = children(spki_kids[0].content)?;
    if alg_kids.is_empty() {
        return Err("subjectPublicKeyInfo: no algorithm".into());
    }
    let alg_oid = oid_str(&parse_oid(alg_kids[0].content)?);
    let params_oid = if alg_kids.len() > 1 && alg_kids[1].tag == 0x06 {
        Some(oid_str(&parse_oid(alg_kids[1].content)?))
    } else {
        None
    };
    let bit_string = spki_kids[1].content;
    if bit_string.is_empty() || bit_string[0] != 0 {
        return Err("subjectPublicKeyInfo: unexpected BIT STRING".into());
    }
    Ok(Spki {
        alg_oid,
        params_oid,
        key_bytes: bit_string[1..].to_vec(),
    })
}

fn verify_with_spki(
    spki: &Spki,
    sig_alg: &str,
    digest_alg: &str,
    signed_content: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    match spki.alg_oid.as_str() {
        "1.2.840.113549.1.1.1" => {
            // RSA: BIT STRING holds RSAPublicKey SEQUENCE.
            let rk = children(seq_content(&spki.key_bytes)?)?;
            if rk.len() != 2 {
                return Err("RSA public key: expected modulus + exponent".into());
            }
            let modulus = rsa::BigUint::from_bytes_be(rk[0].content);
            let exponent = rsa::BigUint::from_bytes_be(rk[1].content);
            let pubkey = rsa::RsaPublicKey::new(modulus, exponent)
                .map_err(|e| format!("RSA public key: {}", e))?;
            // openssl's ts -reply (and CMS generally) may name
            // plain rsaEncryption as the signature algorithm,
            // with the hash carried by the digestAlgorithm.
            let hash_oid = match sig_alg {
                "1.2.840.113549.1.1.11" => "2.16.840.1.101.3.4.2.1",
                "1.2.840.113549.1.1.12" => "2.16.840.1.101.3.4.2.2",
                "1.2.840.113549.1.1.13" => "2.16.840.1.101.3.4.2.3",
                "1.2.840.113549.1.1.1" => digest_alg,
                other => return Err(format!("unsupported RSA signature algorithm {}", other)),
            };
            let scheme = match hash_oid {
                "2.16.840.1.101.3.4.2.1" => rsa::pkcs1v15::Pkcs1v15Sign::new::<Sha256>(),
                "2.16.840.1.101.3.4.2.2" => {
                    rsa::pkcs1v15::Pkcs1v15Sign::new::<sha2::Sha384>()
                }
                "2.16.840.1.101.3.4.2.3" => {
                    rsa::pkcs1v15::Pkcs1v15Sign::new::<sha2::Sha512>()
                }
                other => return Err(format!("unsupported RSA digest algorithm {}", other)),
            };
            // rsa 0.9's verify() takes the pre-hashed digest,
            // not the raw message.
            let digest: Vec<u8> = match hash_oid {
                "2.16.840.1.101.3.4.2.1" => Sha256::digest(signed_content).to_vec(),
                "2.16.840.1.101.3.4.2.2" => sha2::Sha384::digest(signed_content).to_vec(),
                _ => sha2::Sha512::digest(signed_content).to_vec(),
            };
            pubkey
                .verify(scheme, &digest, signature)
                .map_err(|e| format!("RSA signature verification failed: {}", e))
        }
        "1.2.840.10045.2.1" => {
            // ECDSA: params name the curve; key is the SEC1 point.
            // Each curve is accepted under both its NIST OID and its
            // SECG alias (see OID_SECG_* above).
            //
            // The digest is NOT the curve's default: it is the digest
            // named by the signature algorithm. A P-384 key is usually
            // paired with ecdsa-with-SHA384, but the Sigstore staging
            // TSA signs its CMS tokens with ecdsa-with-SHA256 over a
            // P-384 key (found 2026-11-28: the SignerInfo names
            // 1.2.840.10045.4.3.2 while the cert's SPKI names
            // secp384r1). Using the curve default (SHA-384) there
            // rejects a valid token, so the digest is hashed
            // explicitly per sig_alg and verified as a pre-hash.
            // (DigestVerifier cannot do this: it requires the digest
            // output size to equal the curve field size, which a
            // SHA-256 digest over a P-384 key does not satisfy.
            // PrehashVerifier takes raw digest bytes of any length
            // and reduces them per ECDSA, which is exactly the
            // cross-digest case.)
            use sha2::Digest as _;
            let digest: Vec<u8> = match sig_alg {
                "1.2.840.10045.4.3.2" => Sha256::digest(signed_content).to_vec(),
                "1.2.840.10045.4.3.3" => {
                    sha2::Sha384::digest(signed_content).to_vec()
                }
                "1.2.840.10045.4.3.4" => {
                    sha2::Sha512::digest(signed_content).to_vec()
                }
                other => {
                    return Err(format!(
                        "unsupported ECDSA signature algorithm {}",
                        other
                    ))
                }
            };
            match spki.params_oid.as_deref() {
                Some("1.2.840.10045.3.1.7") | Some(OID_SECG_P256) => {
                    use p256::ecdsa::{
                        signature::hazmat::PrehashVerifier, Signature, VerifyingKey,
                    };
                    let vk = VerifyingKey::from_sec1_bytes(&spki.key_bytes)
                        .map_err(|e| format!("P-256 public key: {}", e))?;
                    let sig = Signature::from_der(signature)
                        .map_err(|e| format!("ECDSA signature: {}", e))?;
                    vk.verify_prehash(&digest, &sig)
                        .map_err(|e| format!("P-256 signature verification failed: {}", e))
                }
                Some("1.2.840.10045.3.1.11") | Some(OID_SECG_P384) => {
                    use p384::ecdsa::{
                        signature::hazmat::PrehashVerifier, Signature, VerifyingKey,
                    };
                    let vk = VerifyingKey::from_sec1_bytes(&spki.key_bytes)
                        .map_err(|e| format!("P-384 public key: {}", e))?;
                    let sig = Signature::from_der(signature)
                        .map_err(|e| format!("ECDSA signature: {}", e))?;
                    vk.verify_prehash(&digest, &sig)
                        .map_err(|e| format!("P-384 signature verification failed: {}", e))
                }
                other => Err(format!("unsupported EC curve {:?}", other)),
            }
        }
        "1.3.101.112" => {
            use ed25519_dalek::{Signature, Verifier, VerifyingKey};
            if spki.key_bytes.len() != 32 || signature.len() != 64 {
                return Err("Ed25519 key/signature length mismatch".into());
            }
            let vk = VerifyingKey::from_bytes(
                <&[u8; 32]>::try_from(spki.key_bytes.as_slice())
                    .map_err(|_| "Ed25519 key length".to_string())?,
            )
            .map_err(|e| format!("Ed25519 public key: {}", e))?;
            let sig = Signature::from_bytes(
                <&[u8; 64]>::try_from(signature).map_err(|_| "Ed25519 signature length".to_string())?,
            );
            vk.verify(signed_content, &sig)
                .map_err(|e| format!("Ed25519 signature verification failed: {}", e))
        }
        other => Err(format!("unsupported public key algorithm {}", other)),
    }
}

// ---------------------------------------------------------------------
// RFC 3161 client
// ---------------------------------------------------------------------

pub struct Rfc3161Client {
    base_url: String,
    timeout: Duration,
    strict: bool,
    /// Pinned TSA signer certificates (the accepted set). A TSA may sign
    /// with more than one certificate (the Sigstore staging TSA has two
    /// signer certs across its replicas); strict verification accepts a
    /// token whose signer cert matches ANY cert in this set. Empty means
    /// no pinning (non-strict only).
    tsa_certs: Vec<Vec<u8>>,
}

impl Rfc3161Client {
    pub fn new(
        base_url: &str,
        timeout_ms: u64,
        strict: bool,
        tsa_certs: Vec<Vec<u8>>,
    ) -> Result<Self, TsaError> {
        if !base_url.starts_with("http://") && !base_url.starts_with("https://") {
            return Err(TsaError::Transport(format!(
                "TSA URL must be http(s)://, got {:?}",
                base_url
            )));
        }
        Ok(Rfc3161Client {
            base_url: base_url.to_string(),
            timeout: Duration::from_millis(timeout_ms),
            strict,
            tsa_certs,
        })
    }
}

impl TsaClient for Rfc3161Client {
    fn timestamp(&self, digest: &[u8; 32]) -> Result<TimestampToken, TsaError> {
        let nonce = random_nonce();
        let req = build_timestamp_request(digest, nonce);
        let (status, body) = http_client::post(
            &self.base_url,
            &[],
            "application/timestamp-query",
            &req,
            self.timeout,
        )
        .map_err(TsaError::Transport)?;
        if status != 200 {
            return Err(TsaError::Rejected(format!(
                "TSA HTTP status {}: {}",
                status,
                String::from_utf8_lossy(&body)
            )));
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let mut token = verify_timestamp_response(
            &body,
            digest,
            &self.tsa_certs,
            self.strict,
            300,
            now,
        )
        .map_err(|e| {
            if e.starts_with("TSA status") {
                TsaError::Rejected(e)
            } else {
                TsaError::InvalidToken(e)
            }
        })?;
        token.tsa_name = self.base_url.clone();
        Ok(token)
    }

    fn name(&self) -> String {
        format!("rfc3161:{}", self.base_url)
    }
}

/// Build the client the config names. `primary`/`secondary`
/// are the URIs from config.rs; strict comes from the config.
/// The TSA certificate must be supplied by the caller (a file
/// path is read here); strict mode without it refuses to build.
/// Open the TSA client for the configured mode. `secondary_uri`
/// is the failover authority (dual stamp); `tsa_cert_path` is the
/// primary authority's certificate, `secondary_cert_path` the
/// secondary's — unset, the secondary shares the primary cert
/// (trust bundle, B5: honest for the live env, where one mock TSA
/// stands in for both authorities; production dual-TSA sets both).
/// Split a file holding one or more concatenated DER certificates into
/// the individual cert DERs. A single-cert file yields a one-element vec
/// (the historical shape). A TSA with several signer certs (the Sigstore
/// staging TSA has two across its replicas, found 2026-11-28) is pinned
/// by concatenating their DERs into one bundle file.
pub fn parse_der_certs(bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let t = read_tlv(&bytes[pos..])?;
        if t.tag != 0x30 {
            return Err(format!(
                "TSA certificate bundle: expected a DER certificate (SEQUENCE), got tag {:#04x} at offset {}",
                t.tag, pos
            ));
        }
        out.push(bytes[pos..pos + t.total_len].to_vec());
        pos += t.total_len;
    }
    if out.is_empty() {
        return Err("TSA certificate bundle is empty".into());
    }
    Ok(out)
}

pub fn open_tsa_client(
    primary_uri: &str,
    secondary_uri: Option<&str>,
    timeout_ms: u64,
    strict: bool,
    tsa_cert_path: Option<&str>,
    secondary_cert_path: Option<&str>,
) -> Result<Box<dyn TsaClient>, TsaError> {
    let certs = match tsa_cert_path {
        Some(p) => {
            let bytes = std::fs::read(p).map_err(|e| {
                TsaError::Transport(format!("cannot read TSA certificate {:?}: {}", p, e))
            })?;
            Some(parse_der_certs(&bytes).map_err(TsaError::Transport)?)
        }
        None => None,
    };
    if strict && certs.as_ref().map(|c| c.is_empty()).unwrap_or(true) {
        return Err(TsaError::Transport(
            "strict TSA verification requires the TSA certificate (IL2_TSA_CERT_PATH)".into(),
        ));
    }
    // The secondary URI is the failover: the client tries the
    // primary first and the secondary on transport failure.
    // (FailoverClient wraps two Rfc3161Clients.)
    let primary_certs = certs.clone().unwrap_or_default();
    let primary = Rfc3161Client::new(primary_uri, timeout_ms, strict, primary_certs)?;
    match secondary_uri {
        Some(sec) => {
            let secondary_certs = match secondary_cert_path {
                Some(p) => {
                    let bytes = std::fs::read(p).map_err(|e| {
                        TsaError::Transport(format!(
                            "cannot read secondary TSA certificate {:?}: {}", p, e
                        ))
                    })?;
                    parse_der_certs(&bytes).map_err(TsaError::Transport)?
                }
                None => certs.unwrap_or_default(),
            };
            let secondary =
                Rfc3161Client::new(sec, timeout_ms, strict, secondary_certs)?;
            Ok(Box::new(FailoverClient { primary, secondary }))
        }
        None => Ok(Box::new(primary)),
    }
}

struct FailoverClient {
    primary: Rfc3161Client,
    secondary: Rfc3161Client,
}

impl TsaClient for FailoverClient {
    fn timestamp(&self, digest: &[u8; 32]) -> Result<TimestampToken, TsaError> {
        match self.primary.timestamp(digest) {
            Ok(t) => Ok(t),
            Err(TsaError::Transport(e)) => {
                // Transport failure on the primary: try the
                // secondary once. A rejection or an invalid token
                // is an answer, not a transport failure, so it
                // is returned as-is (no failover).
                self.secondary.timestamp(digest).map_err(|e2| match e2 {
                    TsaError::Transport(e2) => TsaError::Transport(format!(
                        "primary transport failed: {}; secondary transport failed: {}",
                        e, e2
                    )),
                    other => other,
                })
            }
            Err(other) => Err(other),
        }
    }

    fn name(&self) -> String {
        format!("failover({} | {})", self.primary.name(), self.secondary.name())
    }

    /// Dual stamp: both authorities in parallel, one
    /// thread each, joined before returning. A slow or
    /// dead authority never blocks the other — the
    /// threads are independent and each carries its own
    /// timeout. Order is stable: primary first, secondary
    /// second, so the caller prefers the primary token
    /// for the checkpoint head.
    fn timestamp_all(&self, digest: &[u8; 32]) -> Vec<TsaStampAttempt> {
        std::thread::scope(|s| {
            let primary = s.spawn(|| self.primary.timestamp(digest));
            let secondary = s.spawn(|| self.secondary.timestamp(digest));
            let primary = primary.join().unwrap_or_else(|_| {
                Err(TsaError::Transport(
                    "primary TSA thread panicked".to_string(),
                ))
            });
            let secondary = secondary.join().unwrap_or_else(|_| {
                Err(TsaError::Transport(
                    "secondary TSA thread panicked".to_string(),
                ))
            });
            vec![
                TsaStampAttempt {
                    authority_url: self.primary.base_url.clone(),
                    is_fallback: false,
                    result: primary,
                },
                TsaStampAttempt {
                    authority_url: self.secondary.base_url.clone(),
                    is_fallback: true,
                    result: secondary,
                },
            ]
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn tmp_dir() -> std::path::PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!("il2_tsa_test_{}_{}", std::process::id(), n));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn run(cmd: &str, args: &[&str]) {
        let out = std::process::Command::new(cmd)
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("failed to run {}: {}", cmd, e));
        assert!(
            out.status.success(),
            "{} {:?} failed: {}",
            cmd,
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// A TSA key + cert + openssl ts config in `dir`. Returns the cert DER.
    fn make_tsa(dir: &std::path::Path) -> Vec<u8> {
        let key = dir.join("tsa_key.pem");
        let cert = dir.join("tsa_cert.pem");
        run(
            "openssl",
            &[
                "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", key.to_str().unwrap(),
                "-out", cert.to_str().unwrap(),
                "-days", "365", "-nodes",
                "-subj", "/CN=Test TSA",
                "-addext", "extendedKeyUsage=critical,timeStamping",
            ],
        );
        // DER copy of the cert (the caller-supplied TSA certificate).
        let cert_der = dir.join("tsa_cert.der");
        run(
            "openssl",
            &[
                "x509", "-in", cert.to_str().unwrap(),
                "-outform", "DER", "-out", cert_der.to_str().unwrap(),
            ],
        );
        let serial = dir.join("serial.txt");
        std::fs::write(&serial, "01").unwrap();
        let cfg = format!(
            "[ tsa ]\ndefault_tsa = test_tsa\n[ test_tsa ]\ndefault_policy = 1.2.3.4.1\ndigests = sha256\nserial = {}\ncrypto_device = builtin\nsigner_cert = {}\nsigner_key = {}\nsigner_digest = sha256\n",
            serial.to_str().unwrap(),
            cert.to_str().unwrap(),
            key.to_str().unwrap()
        );
        std::fs::write(dir.join("tsa.cnf"), cfg).unwrap();
        std::fs::read(cert_der).unwrap()
    }

    /// Mint a TimeStampResp for `req_der` via `openssl ts -reply`.
    fn mint_response(dir: &std::path::Path, req_der: &[u8]) -> Vec<u8> {
        let q = dir.join("q.der");
        let r = dir.join("r.der");
        std::fs::write(&q, req_der).unwrap();
        run(
            "openssl",
            &[
                "ts", "-reply",
                "-config", dir.join("tsa.cnf").to_str().unwrap(),
                "-queryfile", q.to_str().unwrap(),
                "-out", r.to_str().unwrap(),
            ],
        );
        std::fs::read(r).unwrap()
    }

    /// Mock TSA: HTTP server that mints a real openssl response per request.
    fn mock_tsa_server(dir: std::path::PathBuf) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = match stream {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    use std::io::BufRead;
                    if reader.read_line(&mut line).is_err() || line.trim_end().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; content_length];
                let _ = reader.read_exact(&mut body);
                let resp = mint_response(&dir, &body);
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/timestamp-response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&resp);
                let _ = stream.flush();
            }
        });
        port
    }

    #[test]
    fn timestamp_request_is_deterministic_and_parses_under_openssl() {
        let digest = Sha256::digest(b"hello world");
        let mut d = [0u8; 32];
        d.copy_from_slice(&digest);
        let req1 = build_timestamp_request(&d, 123456789);
        let req2 = build_timestamp_request(&d, 123456789);
        assert_eq!(req1, req2, "request must be deterministic given (digest, nonce)");
        // Cross-language golden: the Python client pins these same
        // bytes for this digest + nonce.
        let hex: String = req1.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(
            hex,
            "303f0201013031300d060960864801650304020105000420b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde90204075bcd150101ff"
        );
        // openssl must parse it as a TimeStampReq naming sha256.
        let dir = tmp_dir();
        let q = dir.join("q.der");
        std::fs::write(&q, &req1).unwrap();
        let out = std::process::Command::new("openssl")
            .args(["ts", "-query", "-in", q.to_str().unwrap(), "-text"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.to_lowercase().contains("sha256"), "{}", text);
        assert!(text.contains("0x075BCD15"), "{}", text);
    }

    #[test]
    fn rfc3161_client_happy_path_and_strict_verification() {
        let dir = tmp_dir();
        let cert_der = make_tsa(&dir);
        let port = mock_tsa_server(dir.clone());
        let client = Rfc3161Client::new(
            &format!("http://127.0.0.1:{}", port),
            5000,
            true,
            vec![cert_der.clone()],
        )
        .unwrap();
        let digest = Sha256::digest(b"checkpoint root bytes");
        let mut d = [0u8; 32];
        d.copy_from_slice(&digest);
        let tok = client.timestamp(&d).unwrap();
        assert_eq!(tok.imprint, d);
        assert!(tok.signature_verified, "strict mode must verify the CMS signature");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!((now - tok.gen_time_unix).abs() < 120, "genTime must be ~now");
        assert!(!tok.serial.is_empty());
        assert!(!tok.token_der.is_empty());
        // Re-verification of the raw bytes agrees.
        let tok2 = verify_timestamp_response(&tok.token_der, &d, std::slice::from_ref(&cert_der), true, 300, now)
            .unwrap();
        assert!(tok2.signature_verified);
    }

    #[test]
    fn rfc3161_client_rejects_wrong_cert_and_tampered_token() {
        let dir = tmp_dir();
        let cert_der = make_tsa(&dir);
        let port = mock_tsa_server(dir.clone());
        // A different TSA cert: strict verification must refuse.
        let dir2 = tmp_dir();
        let other_cert = make_tsa(&dir2);
        assert_ne!(cert_der, other_cert);
        let client = Rfc3161Client::new(
            &format!("http://127.0.0.1:{}", port),
            5000,
            true,
            vec![other_cert],
        )
        .unwrap();
        let digest = Sha256::digest(b"checkpoint root bytes");
        let mut d = [0u8; 32];
        d.copy_from_slice(&digest);
        assert!(client.timestamp(&d).is_err());
        // Tampered token: flip a byte inside the TSTInfo.
        let good = Rfc3161Client::new(
            &format!("http://127.0.0.1:{}", port),
            5000,
            true,
            vec![cert_der.clone()],
        )
        .unwrap();
        let tok = good.timestamp(&d).unwrap();
        let mut bad = tok.token_der.clone();
        // Flip a byte near the end (inside the signature / TSTInfo).
        let n = bad.len();
        bad[n - 10] ^= 0x01;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!(verify_timestamp_response(&bad, &d, std::slice::from_ref(&cert_der), true, 300, now).is_err());
        // Wrong digest: imprint mismatch.
        let mut other = [0u8; 32];
        other.copy_from_slice(&Sha256::digest(b"something else"));
        assert!(verify_timestamp_response(&tok.token_der, &other, std::slice::from_ref(&cert_der), true, 300, now)
            .is_err());
    }

    #[test]
    fn rfc3161_client_non_strict_reports_unverified_signature() {
        let dir = tmp_dir();
        let _ = make_tsa(&dir);
        let port = mock_tsa_server(dir.clone());
        let client = Rfc3161Client::new(
            &format!("http://127.0.0.1:{}", port),
            5000,
            false,
            vec![],
        )
        .unwrap();
        let digest = Sha256::digest(b"checkpoint root bytes");
        let mut d = [0u8; 32];
        d.copy_from_slice(&digest);
        let tok = client.timestamp(&d).unwrap();
        assert_eq!(tok.imprint, d);
        assert!(!tok.signature_verified, "non-strict must not claim verification");
    }

    #[test]
    fn failover_client_uses_secondary_when_primary_is_down() {
        let dir = tmp_dir();
        let cert_der = make_tsa(&dir);
        let port = mock_tsa_server(dir.clone());
        let client = FailoverClient {
            primary: Rfc3161Client::new("http://127.0.0.1:1", 500, true, vec![cert_der.clone()])
                .unwrap(),
            secondary: Rfc3161Client::new(
                &format!("http://127.0.0.1:{}", port),
                5000,
                true,
                vec![cert_der],
            )
            .unwrap(),
        };
        let digest = Sha256::digest(b"failover");
        let mut d = [0u8; 32];
        d.copy_from_slice(&digest);
        let tok = client.timestamp(&d).unwrap();
        assert_eq!(tok.imprint, d);
        assert!(tok.signature_verified);
        // Both down: transport error.
        let dead = FailoverClient {
            primary: Rfc3161Client::new("http://127.0.0.1:1", 200, true, vec![]).unwrap(),
            secondary: Rfc3161Client::new("http://127.0.0.1:2", 200, true, vec![]).unwrap(),
        };
        assert!(matches!(dead.timestamp(&d), Err(TsaError::Transport(_))));
    }

    #[test]
    fn dual_stamp_stamps_both_and_marks_the_fallback() {
        let dir = tmp_dir();
        let cert_der = make_tsa(&dir);
        let port = mock_tsa_server(dir.clone());
        let url = format!("http://127.0.0.1:{}", port);
        // Both authorities are the same mock here (a test
        // artifact — the real second authority has its own
        // cert); what matters is that both attempts run
        // and the secondary is marked fallback.
        let client = FailoverClient {
            primary: Rfc3161Client::new(&url, 5000, true, vec![cert_der.clone()]).unwrap(),
            secondary: Rfc3161Client::new(&url, 5000, true, vec![cert_der]).unwrap(),
        };
        let digest = Sha256::digest(b"dual stamp");
        let mut d = [0u8; 32];
        d.copy_from_slice(&digest);
        let attempts = client.timestamp_all(&d);
        assert_eq!(attempts.len(), 2);
        assert!(!attempts[0].is_fallback);
        assert!(attempts[1].is_fallback);
        for a in &attempts {
            let tok = a.result.as_ref().unwrap();
            assert_eq!(tok.imprint, d);
            assert!(tok.signature_verified);
            let receipt = tsa_receipt_json(tok, a.is_fallback);
            assert_eq!(receipt["authority_url"], url);
            assert_eq!(receipt["gen_time_unix"], tok.gen_time_unix);
            assert!(!receipt["serial_hex"].as_str().unwrap().is_empty());
            assert!(!receipt["token_der_b64"].as_str().unwrap().is_empty());
        }
    }

    #[test]
    fn dual_stamp_advances_when_only_the_secondary_answers() {
        let dir = tmp_dir();
        let cert_der = make_tsa(&dir);
        let port = mock_tsa_server(dir.clone());
        let client = FailoverClient {
            primary: Rfc3161Client::new("http://127.0.0.1:1", 200, true, vec![]).unwrap(),
            secondary: Rfc3161Client::new(
                &format!("http://127.0.0.1:{}", port),
                5000,
                true,
                vec![cert_der],
            )
            .unwrap(),
        };
        let digest = Sha256::digest(b"primary down");
        let mut d = [0u8; 32];
        d.copy_from_slice(&digest);
        let attempts = client.timestamp_all(&d);
        assert!(attempts[0].result.is_err(), "primary is a dead port");
        let tok = attempts[1].result.as_ref().unwrap();
        assert_eq!(tok.imprint, d);
        assert!(attempts[1].is_fallback);
        let receipt = tsa_receipt_json(tok, true);
        assert_eq!(receipt["is_fallback"], true);
    }

    #[test]
    fn dual_stamp_reports_both_failures_when_both_are_down() {
        let client = FailoverClient {
            primary: Rfc3161Client::new("http://127.0.0.1:1", 200, true, vec![]).unwrap(),
            secondary: Rfc3161Client::new("http://127.0.0.1:2", 200, true, vec![]).unwrap(),
        };
        let digest = Sha256::digest(b"both down");
        let mut d = [0u8; 32];
        d.copy_from_slice(&digest);
        let attempts = client.timestamp_all(&d);
        assert_eq!(attempts.len(), 2);
        assert!(attempts.iter().all(|a| a.result.is_err()));
    }

    /// SECG curve OIDs are accepted as aliases for the NIST OIDs.
    /// Regression: the Sigstore staging TSA's signer cert names P-384 by
    /// its SECG OID (1.3.132.0.34), and strict verification refused the
    /// token with "unsupported EC curve" (D4 staging run 1, 2026-11-28).
    /// A fixed secret key makes the test deterministic (no RNG needed).
    #[test]
    fn secg_curve_oids_are_accepted_as_nist_aliases() {
        use p384::ecdsa::signature::Signer as _;
        // --- P-384 under the SECG OID (the Sigstore case) ---
        let secret384 = [0x42u8; 48];
        let sk384 = p384::ecdsa::SigningKey::from_bytes(
            &p384::FieldBytes::from(secret384),
        )
        .expect("fixed P-384 secret");
        let msg = b"il2 secg p-384 regression";
        let sig384: p384::ecdsa::Signature = sk384.sign(msg);
        let spki_secg384 = Spki {
            alg_oid: "1.2.840.10045.2.1".to_string(),
            params_oid: Some("1.3.132.0.34".to_string()),
            key_bytes: sk384
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
        };
        verify_with_spki(
            &spki_secg384,
            "1.2.840.10045.4.3.3",
            "2.16.840.1.101.3.4.2.2",
            msg,
            sig384.to_der().as_bytes(),
        )
        .expect("SECG P-384 OID must verify");
        // --- P-384 under the NIST OID still verifies (no regression) ---
        let spki_nist384 = Spki {
            params_oid: Some("1.2.840.10045.3.1.11".to_string()),
            ..spki_secg384.clone()
        };
        verify_with_spki(
            &spki_nist384,
            "1.2.840.10045.4.3.3",
            "2.16.840.1.101.3.4.2.2",
            msg,
            sig384.to_der().as_bytes(),
        )
        .expect("NIST P-384 OID must still verify");
        // --- P-256 under the SECG OID ---
        use p256::ecdsa::signature::Signer as _;
        let secret256 = [0x24u8; 32];
        let sk256 = p256::ecdsa::SigningKey::from_bytes(
            &p256::FieldBytes::from(secret256),
        )
        .expect("fixed P-256 secret");
        let sig256: p256::ecdsa::Signature = sk256.sign(msg);
        let spki_secg256 = Spki {
            alg_oid: "1.2.840.10045.2.1".to_string(),
            params_oid: Some("1.3.132.0.10".to_string()),
            key_bytes: sk256
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
        };
        verify_with_spki(
            &spki_secg256,
            "1.2.840.10045.4.3.2",
            "2.16.840.1.101.3.4.2.1",
            msg,
            sig256.to_der().as_bytes(),
        )
        .expect("SECG P-256 OID must verify");
        // --- An unknown curve is still refused (the error path is intact) ---
        let spki_unknown = Spki {
            params_oid: Some("1.3.132.0.35".to_string()),
            ..spki_secg384.clone()
        };
        let err = verify_with_spki(
            &spki_unknown,
            "1.2.840.10045.4.3.3",
            "2.16.840.1.101.3.4.2.2",
            msg,
            sig384.to_der().as_bytes(),
        )
        .expect_err("P-521 (SECG 1.3.132.0.35) must still be refused");
        assert!(
            err.contains("unsupported EC curve"),
            "unexpected error for P-521: {}",
            err
        );
    }

    /// A P-384 key signed under ecdsa-with-SHA256 verifies, and the same
    /// signature is refused under ecdsa-with-SHA384. Regression: the
    /// Sigstore staging TSA signs its CMS tokens with ecdsa-with-SHA256
    /// over a P-384 key, and the old code always used the curve default
    /// (SHA-384), rejecting a valid token (D4 staging run 4, 2026-11-28).
    #[test]
    fn p384_key_with_sha256_signature_algorithm_verifies() {
        use p384::ecdsa::signature::DigestSigner;
        use sha2::Digest as _;
        let msg = b"cross-digest: P-384 key, SHA-256 signature algorithm";
        // Fixed P-384 secret (deterministic, no RNG).
        let secret = [0x42u8; 48];
        let sk = p384::ecdsa::SigningKey::from_bytes(&secret.into()).unwrap();
        let vk = sk.verifying_key();
        let sec1 = vk.to_sec1_bytes().to_vec();
        // Sign the message with SHA-256 (not the P-384 default SHA-384).
        let (sig256, _recovery): (p384::ecdsa::Signature, _) =
            sk.sign_digest(Sha256::new_with_prefix(msg));
        let spki = Spki {
            alg_oid: "1.2.840.10045.2.1".to_string(),
            params_oid: Some("1.2.840.10045.3.1.11".to_string()),
            key_bytes: sec1,
        };
        // ecdsa-with-SHA256 (1.2.840.10045.4.3.2): must verify.
        verify_with_spki(
            &spki,
            "1.2.840.10045.4.3.2",
            "2.16.840.1.101.3.4.2.1",
            msg,
            sig256.to_der().as_bytes(),
        )
        .expect("P-384 key + ecdsa-with-SHA256 must verify");
        // ecdsa-with-SHA384 (1.2.840.10045.4.3.3) on the same bytes:
        // must fail, proving the digest comes from sig_alg.
        let err = verify_with_spki(
            &spki,
            "1.2.840.10045.4.3.3",
            "2.16.840.1.101.3.4.2.2",
            msg,
            sig256.to_der().as_bytes(),
        )
        .expect_err("SHA-256 signature must not verify as SHA-384");
        assert!(
            err.contains("signature verification failed"),
            "unexpected error: {}",
            err
        );
    }

    /// A concatenated DER bundle splits into its individual certs.
    /// Regression support for the cert-set pinning (Sigstore staging TSA
    /// has two signer certs across its replicas, found 2026-11-28).
    #[test]
    fn parse_der_certs_splits_a_concatenated_bundle() {
        let dir = tmp_dir();
        let cert1 = make_tsa(&dir);
        let dir2 = tmp_dir();
        let cert2 = make_tsa(&dir2);
        assert_ne!(cert1, cert2);
        let mut bundle = cert1.clone();
        bundle.extend_from_slice(&cert2);
        let parsed = parse_der_certs(&bundle).expect("bundle must parse");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], cert1);
        assert_eq!(parsed[1], cert2);
        // A single-cert file is a one-element set (the historical shape).
        let single = parse_der_certs(&cert1).expect("single cert must parse");
        assert_eq!(single.len(), 1);
        assert_eq!(single[0], cert1);
        // Empty and garbage bundles are refused.
        assert!(parse_der_certs(&[]).is_err());
        assert!(parse_der_certs(&[0x02, 0x01, 0x01]).is_err());
    }

    /// Strict verification accepts a token whose signer cert is ANY cert
    /// in the pinned set, and refuses one whose signer is in no set.
    /// Regression: the Sigstore staging TSA signs with two certs across
    /// its replicas, so a single-cert pin fails intermittently (D4 staging
    /// run 3, 2026-11-28).
    #[test]
    fn strict_verification_accepts_any_cert_in_the_pinned_set() {
        let dir = tmp_dir();
        let cert_der = make_tsa(&dir);
        let port = mock_tsa_server(dir.clone());
        // A different TSA cert (not the signer).
        let dir2 = tmp_dir();
        let other_cert = make_tsa(&dir2);
        assert_ne!(cert_der, other_cert);
        let url = format!("http://127.0.0.1:{}", port);
        let digest = Sha256::digest(b"cert set");
        let mut d = [0u8; 32];
        d.copy_from_slice(&digest);
        // The real signer cert is second in the bundle: must succeed.
        let client = Rfc3161Client::new(
            &url,
            5000,
            true,
            vec![other_cert.clone(), cert_der.clone()],
        )
        .unwrap();
        let tok = client.timestamp(&d).unwrap();
        assert!(tok.signature_verified);
        // The signer cert is absent from the bundle: must fail.
        let client2 =
            Rfc3161Client::new(&url, 5000, true, vec![other_cert]).unwrap();
        assert!(client2.timestamp(&d).is_err());
    }
}
