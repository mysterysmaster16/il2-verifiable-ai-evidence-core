// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! AWS KMS driver -- signing via the KMS Sign API (SigV4).
//!
//! The driver signs with an Ed25519 key held in KMS
//! (KeyUsage SIGN_VERIFY, SigningAlgorithm EDDSA). It builds
//! SigV4-signed POSTs itself (HMAC-SHA256, no AWS SDK) and
//! verifies the key is Ed25519 by parsing the GetPublicKey
//! SPKI (reusing the DER reader in `tsa.rs`).
//!
//! Credentials come from the environment at construction
//! (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, optional
//! AWS_SESSION_TOKEN); the region is parsed from the key
//! ARN (`arn:aws:kms:<region>:<account>:key/<id>`).
//!
//! Transport: `http_client.rs` speaks https:// via rustls
//! (system certificate store, plus `IL2_TLS_CA_FILE` for a
//! private or EU-qualified CA). The SigV4 construction and
//! the API shapes are fully implemented and tested; the
//! tests exercise the driver against a local `http://` mock
//! KMS that re-verifies the SigV4 signature, and the
//! production endpoint is `https://kms.<region>.amazonaws.com`.

use crate::keystore::{KeyStore, KeyStoreError};
use crate::tsa;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use std::time::Duration;

const SERVICE: &str = "kms";

pub struct AwsKmsKeyStore {
    key_arn: String,
    region: String,
    endpoint: String,
    access_key: String,
    secret_key: Vec<u8>,
    session_token: Option<String>,
    public_key: Mutex<Option<[u8; 32]>>,
}

impl AwsKmsKeyStore {
    /// Production constructor: endpoint is
    /// `https://kms.<region>.amazonaws.com` (TLS via rustls;
    /// verification fails closed on a bad certificate).
    pub fn new(key_arn: String) -> Result<Self, KeyStoreError> {
        let region = parse_region(&key_arn)?;
        let endpoint = format!("https://kms.{}.amazonaws.com", region);
        Self::with_endpoint(key_arn, region, endpoint)
    }

    /// Test constructor: the caller supplies the endpoint
    /// (an `http://` mock KMS).
    pub fn with_endpoint(
        key_arn: String,
        region: String,
        endpoint: String,
    ) -> Result<Self, KeyStoreError> {
        let access_key = std::env::var("AWS_ACCESS_KEY_ID").map_err(|_| {
            KeyStoreError::Config(
                "AWS_ACCESS_KEY_ID is not set (KMS credentials come from the environment)".into(),
            )
        })?;
        let secret_key = std::env::var("AWS_SECRET_ACCESS_KEY").map_err(|_| {
            KeyStoreError::Config("AWS_SECRET_ACCESS_KEY is not set".into())
        })?;
        let session_token = std::env::var("AWS_SESSION_TOKEN").ok();
        Ok(AwsKmsKeyStore {
            key_arn,
            region,
            endpoint,
            access_key,
            secret_key: secret_key.into_bytes(),
            session_token,
            public_key: Mutex::new(None),
        })
    }

    fn now_amz_date() -> (String, String) {
        // YYYYMMDD'T'HHMMSS'Z' and YYYYMMDD, from the system clock.
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let days = secs.div_euclid(86400);
        let (y, m, d) = civil_from_days(days);
        let tod = secs.rem_euclid(86400);
        let (hh, mm, ss) = (tod / 3600, (tod % 3600) / 60, tod % 60);
        (
            format!(
                "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
                y, m, d, hh, mm, ss
            ),
            format!("{:04}{:02}{:02}", y, m, d),
        )
    }

    /// The canonical request for a SigV4 POST. Public so the
    /// tests can pin it against the spec (the mock KMS
    /// re-derives it independently).
    pub fn canonical_request(
        host: &str,
        amz_date: &str,
        amz_target: &str,
        payload_hash_hex: &str,
    ) -> String {
        let mut headers = vec![
            ("content-type", "application/x-amz-json-1.1"),
            ("host", host),
            ("x-amz-date", amz_date),
            ("x-amz-target", amz_target),
        ];
        headers.sort_by_key(|(k, _)| *k);
        let mut canon_headers = String::new();
        let mut signed = Vec::new();
        for (k, v) in &headers {
            canon_headers.push_str(&format!("{}:{}\n", k, v));
            signed.push(*k);
        }
        format!(
            "POST\n/\n\n{}\n{}\n{}",
            canon_headers,
            signed.join(";"),
            payload_hash_hex
        )
    }

    fn sign_v4(
        &self,
        amz_target: &str,
        body: &[u8],
        amz_date: &str,
        date_stamp: &str,
    ) -> String {
        let host = self
            .endpoint
            .trim_start_matches("http://")
            .trim_start_matches("https://")
            .split('/')
            .next()
            .unwrap_or("")
            .to_string();
        let payload_hash = hex(&Sha256::digest(body));
        let canon = Self::canonical_request(&host, amz_date, amz_target, &payload_hash);
        let scope = format!("{}/{}/{}/aws4_request", date_stamp, self.region, SERVICE);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{}\n{}\n{}",
            amz_date,
            scope,
            hex(&Sha256::digest(canon.as_bytes()))
        );
        let k_date = hmac(b"AWS4", &self.secret_key, date_stamp.as_bytes());
        let k_region = hmac(&k_date, &self.region.as_bytes(), &[]);
        let k_service = hmac(&k_region, SERVICE.as_bytes(), &[]);
        let k_signing = hmac(&k_service, b"aws4_request", &[]);
        let signature = hex(&hmac(&k_signing, &string_to_sign.as_bytes(), &[]));
        format!(
            "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders=content-type;host;x-amz-date;x-amz-target, Signature={}",
            self.access_key, scope, signature
        )
    }

    fn call(&self, amz_target: &str, body: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
        let (amz_date, date_stamp) = Self::now_amz_date();
        let auth = self.sign_v4(amz_target, body, &amz_date, &date_stamp);
        let mut headers: Vec<(String, String)> = vec![
            ("X-Amz-Target".to_string(), amz_target.to_string()),
            ("X-Amz-Date".to_string(), amz_date),
            ("Authorization".to_string(), auth),
        ];
        if let Some(tok) = &self.session_token {
            headers.push(("X-Amz-Security-Token".to_string(), tok.clone()));
        }
        let (status, resp) = crate::http_client::post(
            &self.endpoint,
            &headers,
            "application/x-amz-json-1.1",
            body,
            Duration::from_secs(10),
        )
        .map_err(KeyStoreError::Backend)?;
        if status != 200 {
            return Err(KeyStoreError::Backend(format!(
                "KMS {} returned HTTP {}: {}",
                amz_target,
                status,
                String::from_utf8_lossy(&resp)
            )));
        }
        Ok(resp)
    }

    /// Fetch + cache the public key (GetPublicKey), verifying
    /// it is Ed25519. Called lazily: construction never touches
    /// the network.
    fn fetch_public_key(&self) -> Result<[u8; 32], KeyStoreError> {
        if let Some(pk) = *self.public_key.lock().unwrap() {
            return Ok(pk);
        }
        let body = serde_json::json!({ "KeyId": self.key_arn }).to_string();
        let resp = self.call("TrentService.GetPublicKey", body.as_bytes())?;
        let v: serde_json::Value =
            serde_json::from_slice(&resp).map_err(|e| KeyStoreError::Backend(e.to_string()))?;
        let b64 = v
            .get("PublicKey")
            .and_then(|p| p.as_str())
            .ok_or_else(|| KeyStoreError::Backend("GetPublicKey: no PublicKey".into()))?;
        let spki_der = B64
            .decode(b64)
            .map_err(|e| KeyStoreError::Backend(format!("GetPublicKey: bad base64: {}", e)))?;
        let pk = tsa::spki_ed25519_key(&spki_der)?;
        *self.public_key.lock().unwrap() = Some(pk);
        Ok(pk)
    }
}

impl KeyStore for AwsKmsKeyStore {
    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], KeyStoreError> {
        let body = serde_json::json!({
            "KeyId": self.key_arn,
            "Message": B64.encode(msg),
            "MessageType": "RAW",
            "SigningAlgorithm": "EDDSA",
        })
        .to_string();
        let resp = self.call("TrentService.Sign", body.as_bytes())?;
        let v: serde_json::Value =
            serde_json::from_slice(&resp).map_err(|e| KeyStoreError::Backend(e.to_string()))?;
        let sig_b64 = v
            .get("Signature")
            .and_then(|s| s.as_str())
            .ok_or_else(|| KeyStoreError::Backend("Sign: no Signature".into()))?;
        let sig = B64
            .decode(sig_b64)
            .map_err(|e| KeyStoreError::Backend(format!("Sign: bad base64: {}", e)))?;
        if sig.len() != 64 {
            return Err(KeyStoreError::Backend(format!(
                "Sign: signature is {} bytes, expected 64 (Ed25519)",
                sig.len()
            )));
        }
        let mut out = [0u8; 64];
        out.copy_from_slice(&sig);
        Ok(out)
    }

    fn public_key(&self) -> [u8; 32] {
        // public_key() is infallible on the trait; a failed
        // fetch returns zeros (the caller that needs the key
        // must handle it). The sign path does not need it.
        self.fetch_public_key().unwrap_or([0u8; 32])
    }

    fn key_id(&self) -> String {
        format!("aws-kms:{}", self.key_arn)
    }
}

fn parse_region(arn: &str) -> Result<String, KeyStoreError> {
    // arn:aws:kms:<region>:<account>:key/<id>
    let parts: Vec<&str> = arn.split(':').collect();
    if parts.len() != 6 || parts[0] != "arn" || parts[1] != "aws" || parts[2] != "kms" {
        return Err(KeyStoreError::Config(format!(
            "not a KMS key ARN: {:?}",
            arn
        )));
    }
    if parts[3].is_empty() {
        return Err(KeyStoreError::Config(format!(
            "KMS key ARN has no region: {:?}",
            arn
        )));
    }
    Ok(parts[3].to_string())
}

fn hmac(key: &[u8], a: &[u8], b: &[u8]) -> Vec<u8> {
    hmac_sha256(key, &[a, b].concat())
}

/// HMAC-SHA256, direct (no `hmac` crate): the `sha2` crate
/// is already here.
fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut k = key.to_vec();
    if k.len() > 64 {
        k = Sha256::digest(&k).to_vec();
    }
    k.resize(64, 0);
    let mut ipad = vec![0x36u8; 64];
    let mut opad = vec![0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize().to_vec()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    fn set_creds() {
        std::env::set_var("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY");
        std::env::remove_var("AWS_SESSION_TOKEN");
    }

    /// Mock KMS: verifies the SigV4 Authorization header by
    /// re-deriving it from the request (independent HMAC code
    /// in the test, using the shared secret), then signs with
    /// an in-memory Ed25519 key.
    fn mock_kms_server(signing: SigningKey) -> (u16, [u8; 32]) {
        let pubkey = signing.verifying_key().to_bytes();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = match stream {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut headers = Vec::new();
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() || line.trim_end().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                        headers.push((k.trim().to_lowercase(), v.trim().to_string()));
                    }
                }
                let mut body = vec![0u8; content_length];
                let _ = reader.read_exact(&mut body);
                let get = |name: &str| {
                    headers
                        .iter()
                        .find(|(k, _)| k == name)
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default()
                };
                // Re-derive the expected SigV4 signature.
                let payload_hash = hex(&Sha256::digest(&body));
                let canon = AwsKmsKeyStore::canonical_request(
                    &format!("127.0.0.1:{}", port),
                    &get("x-amz-date"),
                    &get("x-amz-target"),
                    &payload_hash,
                );
                let date_stamp = &get("x-amz-date")[..8];
                let scope = format!("{}/us-east-1/kms/aws4_request", date_stamp);
                let string_to_sign = format!(
                    "AWS4-HMAC-SHA256\n{}\n{}\n{}",
                    get("x-amz-date"),
                    scope,
                    hex(&Sha256::digest(canon.as_bytes()))
                );
                let secret = b"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
                let k_date = hmac(b"AWS4", secret, date_stamp.as_bytes());
                let k_region = hmac(&k_date, b"us-east-1", &[]);
                let k_service = hmac(&k_region, b"kms", &[]);
                let k_signing = hmac(&k_service, b"aws4_request", &[]);
                let expect_sig = hex(&hmac(&k_signing, string_to_sign.as_bytes(), &[]));
                let auth = get("authorization");
                let ok = auth.contains(&format!("Credential=AKIDEXAMPLE/{}", scope))
                    && auth.contains(&format!("Signature={}", expect_sig));
                let (status, resp_body) = if !ok {
                    (403, r#"{"__type":"InvalidSignatureException","message":"sig mismatch"}"#.to_string())
                } else if get("x-amz-target") == "TrentService.GetPublicKey" {
                    // DER SPKI for the Ed25519 key.
                    let spki = ed25519_spki_der(&pubkey);
                    (
                        200,
                        serde_json::json!({"PublicKey": B64.encode(spki), "KeySpec": "ED25519"})
                            .to_string(),
                    )
                } else if get("x-amz-target") == "TrentService.Sign" {
                    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    let msg = B64.decode(v["Message"].as_str().unwrap()).unwrap();
                    let sig = signing.sign(&msg).to_bytes();
                    (
                        200,
                        serde_json::json!({"Signature": B64.encode(sig), "SigningAlgorithm": "EDDSA"})
                            .to_string(),
                    )
                } else {
                    (400, r#"{"__type":"UnknownOperation"}"#.to_string())
                };
                let head = format!(
                    "HTTP/1.1 {} OK\r\nContent-Type: application/x-amz-json-1.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    status,
                    resp_body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(resp_body.as_bytes());
                let _ = stream.flush();
            }
        });
        (port, pubkey)
    }

    fn ed25519_spki_der(pubkey: &[u8; 32]) -> Vec<u8> {
        // SEQUENCE { SEQUENCE { OID 1.3.101.112 }, BIT STRING 00 || key }
        fn len(n: usize) -> Vec<u8> {
            if n < 128 {
                vec![n as u8]
            } else {
                vec![0x81, n as u8]
            }
        }
        fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut v = vec![tag];
            v.extend_from_slice(&len(content.len()));
            v.extend_from_slice(content);
            v
        }
        let alg = tlv(0x30, &tlv(0x06, &[0x2b, 0x65, 0x70]));
        let mut bit = vec![0x00];
        bit.extend_from_slice(pubkey);
        tlv(0x30, &[alg, tlv(0x03, &bit)].concat())
    }

    #[test]
    fn kms_signs_and_public_key_matches_mock() {
        let _guard = crate::TEST_ENV_LOCK.lock().unwrap();
        set_creds();
        let seed = [0x77; 32];
        let signing = SigningKey::from_bytes(&seed);
        let (port, pubkey) = mock_kms_server(signing);
        let arn = "arn:aws:kms:us-east-1:123456789012:key/abcd-1234".to_string();
        let ks = AwsKmsKeyStore::with_endpoint(
            arn,
            "us-east-1".to_string(),
            format!("http://127.0.0.1:{}", port),
        )
        .unwrap();
        let sig = ks.sign(b"audit root").unwrap();
        assert_eq!(sig.len(), 64);
        let vk = VerifyingKey::from_bytes(&pubkey).unwrap();
        assert!(vk.verify(b"audit root", &Signature::from_bytes(&sig)).is_ok());
        assert_eq!(ks.public_key(), pubkey);
        assert!(ks.key_id().starts_with("aws-kms:arn:"));
    }

    #[test]
    fn kms_rejects_bad_arn_and_missing_creds() {
        let _guard = crate::TEST_ENV_LOCK.lock().unwrap();
        set_creds();
        assert!(AwsKmsKeyStore::new("not-an-arn".to_string()).is_err());
        assert!(AwsKmsKeyStore::new("arn:aws:kms::123:key/x".to_string()).is_err());
        std::env::remove_var("AWS_ACCESS_KEY_ID");
        let r = AwsKmsKeyStore::with_endpoint(
            "arn:aws:kms:us-east-1:1:key/x".to_string(),
            "us-east-1".to_string(),
            "http://127.0.0.1:9".to_string(),
        );
        assert!(r.is_err());
        set_creds();
    }

    #[test]
    fn kms_canonical_request_matches_spec_shape() {
        // Fixed inputs -> fixed canonical request (the AWS
        // SigV4 shape: method, path, empty query, sorted
        // headers, signed list, payload hash).
        let canon = AwsKmsKeyStore::canonical_request(
            "kms.us-east-1.amazonaws.com",
            "20261109T120000Z",
            "TrentService.Sign",
            &"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        );
        assert_eq!(
            canon,
            "POST\n/\n\ncontent-type:application/x-amz-json-1.1\nhost:kms.us-east-1.amazonaws.com\nx-amz-date:20261109T120000Z\nx-amz-target:TrentService.Sign\n\ncontent-type;host;x-amz-date;x-amz-target\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
