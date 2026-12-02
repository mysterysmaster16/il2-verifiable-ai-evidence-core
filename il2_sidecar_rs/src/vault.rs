// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! HashiCorp Vault Transit driver -- signing via the Transit
//! secrets engine (`POST /v1/transit/sign/:key`).
//!
//! The token comes from the `VAULT_TOKEN` environment variable
//! at construction (never logged; zeroized on drop). The
//! public key is fetched lazily from
//! `GET /v1/transit/keys/:key` and must name an Ed25519 key
//! (`"type": "ed25519"`); anything else is a configuration
//! error, not a silent fallback.
//!
//! Transport: `http_client.rs` speaks https:// via rustls
//! (system certificate store, plus `IL2_TLS_CA_FILE` for a
//! private or EU-qualified CA). The tests exercise the
//! driver against a local `http://` mock Vault; an https://
//! address to a plaintext server fails closed in the
//! handshake (see
//! vault_https_to_plain_server_fails_closed_on_tls).

use crate::keystore::{KeyStore, KeyStoreError};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use std::sync::Mutex;
use std::time::Duration;
use zeroize::Zeroize;

pub struct VaultTransitKeyStore {
    address: String,
    key_name: String,
    token: String,
    public_key: Mutex<Option<[u8; 32]>>,
}

impl VaultTransitKeyStore {
    pub fn new(address: String, key_name: String) -> Result<Self, KeyStoreError> {
        let token = std::env::var("VAULT_TOKEN").map_err(|_| {
            KeyStoreError::Config(
                "VAULT_TOKEN is not set (Vault Transit auth comes from the environment)".into(),
            )
        })?;
        if token.trim().is_empty() {
            return Err(KeyStoreError::Config("VAULT_TOKEN is empty".into()));
        }
        Ok(VaultTransitKeyStore {
            address: address.trim_end_matches('/').to_string(),
            key_name,
            token,
            public_key: Mutex::new(None),
        })
    }

    fn headers(&self) -> Vec<(String, String)> {
        vec![("X-Vault-Token".to_string(), self.token.clone())]
    }

    /// Fetch + cache the public key, verifying the key is
    /// Ed25519. Public so tests can assert the type check.
    pub fn refresh_public_key(&self) -> Result<[u8; 32], KeyStoreError> {
        if let Some(pk) = *self.public_key.lock().unwrap() {
            return Ok(pk);
        }
        let url = format!("{}/v1/transit/keys/{}", self.address, self.key_name);
        let (status, resp) = crate::http_client::get(
            &url,
            &self.headers(),
            Duration::from_secs(10),
        )
        .map_err(KeyStoreError::Backend)?;
        if status != 200 {
            return Err(KeyStoreError::Backend(format!(
                "Vault GET keys returned HTTP {}: {}",
                status,
                String::from_utf8_lossy(&resp)
            )));
        }
        let v: serde_json::Value =
            serde_json::from_slice(&resp).map_err(|e| KeyStoreError::Backend(e.to_string()))?;
        let data = v
            .get("data")
            .ok_or_else(|| KeyStoreError::Backend("Vault keys: no data".into()))?;
        let ktype = data.get("type").and_then(|t| t.as_str()).unwrap_or("");
        if ktype != "ed25519" {
            return Err(KeyStoreError::Config(format!(
                "Vault key {} is type {:?}, expected ed25519",
                self.key_name, ktype
            )));
        }
        let keys = data
            .get("keys")
            .and_then(|k| k.as_object())
            .ok_or_else(|| KeyStoreError::Backend("Vault keys: no keys map".into()))?;
        let first = keys
            .values()
            .next()
            .and_then(|k| k.as_str())
            .ok_or_else(|| KeyStoreError::Backend("Vault keys: empty keys map".into()))?;
        let pk_bytes = B64
            .decode(first)
            .map_err(|e| KeyStoreError::Backend(format!("Vault keys: bad base64: {}", e)))?;
        if pk_bytes.len() != 32 {
            return Err(KeyStoreError::Backend(format!(
                "Vault public key is {} bytes, expected 32 (Ed25519)",
                pk_bytes.len()
            )));
        }
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&pk_bytes);
        *self.public_key.lock().unwrap() = Some(pk);
        Ok(pk)
    }
}

impl Drop for VaultTransitKeyStore {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

impl KeyStore for VaultTransitKeyStore {
    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], KeyStoreError> {
        let url = format!("{}/v1/transit/sign/{}", self.address, self.key_name);
        let body = serde_json::json!({ "input": B64.encode(msg) }).to_string();
        let (status, resp) = crate::http_client::post(
            &url,
            &self.headers(),
            "application/json",
            body.as_bytes(),
            Duration::from_secs(10),
        )
        .map_err(KeyStoreError::Backend)?;
        if status != 200 {
            return Err(KeyStoreError::Backend(format!(
                "Vault sign returned HTTP {}: {}",
                status,
                String::from_utf8_lossy(&resp)
            )));
        }
        let v: serde_json::Value =
            serde_json::from_slice(&resp).map_err(|e| KeyStoreError::Backend(e.to_string()))?;
        let sig = v
            .get("data")
            .and_then(|d| d.get("signature"))
            .and_then(|s| s.as_str())
            .ok_or_else(|| KeyStoreError::Backend("Vault sign: no data.signature".into()))?;
        let b64 = sig
            .strip_prefix("vault:v1:")
            .ok_or_else(|| KeyStoreError::Backend(format!("Vault signature has no vault:v1: prefix: {:?}", sig)))?;
        let sig_bytes = B64
            .decode(b64)
            .map_err(|e| KeyStoreError::Backend(format!("Vault signature: bad base64: {}", e)))?;
        if sig_bytes.len() != 64 {
            return Err(KeyStoreError::Backend(format!(
                "Vault signature is {} bytes, expected 64 (Ed25519)",
                sig_bytes.len()
            )));
        }
        let mut out = [0u8; 64];
        out.copy_from_slice(&sig_bytes);
        Ok(out)
    }

    fn public_key(&self) -> [u8; 32] {
        // public_key() is infallible on the trait; a failed
        // fetch returns zeros (the sign path does not need it).
        self.refresh_public_key().unwrap_or([0u8; 32])
    }

    fn key_id(&self) -> String {
        format!("vault-transit:{}/{}", self.address, self.key_name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    /// Mock Vault: checks X-Vault-Token, serves the keys and
    /// sign endpoints with an in-memory Ed25519 key.
    fn mock_vault_server(signing: SigningKey, key_type: &'static str) -> u16 {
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
                let mut first_line = String::new();
                let _ = reader.read_line(&mut first_line);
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
                let token = headers
                    .iter()
                    .find(|(k, _)| k == "x-vault-token")
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                let (status, resp_body) = if token != "hvs.test-token-123" {
                    (403, r#"{"errors":["permission denied"]}"#.to_string())
                } else if first_line.starts_with("GET /v1/transit/keys/") {
                    (
                        200,
                        serde_json::json!({
                            "data": {
                                "type": key_type,
                                "keys": { "1": B64.encode(pubkey) },
                            }
                        })
                        .to_string(),
                    )
                } else if first_line.starts_with("POST /v1/transit/sign/") {
                    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    let msg = B64.decode(v["input"].as_str().unwrap()).unwrap();
                    let sig = signing.sign(&msg).to_bytes();
                    (
                        200,
                        serde_json::json!({
                            "data": { "signature": format!("vault:v1:{}", B64.encode(sig)) }
                        })
                        .to_string(),
                    )
                } else {
                    (404, r#"{"errors":["not found"]}"#.to_string())
                };
                let head = format!(
                    "HTTP/1.1 {} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    status,
                    resp_body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(resp_body.as_bytes());
                let _ = stream.flush();
            }
        });
        port
    }

    #[test]
    fn vault_signs_and_public_key_matches_mock() {
        let _guard = crate::TEST_ENV_LOCK.lock().unwrap();
        std::env::set_var("VAULT_TOKEN", "hvs.test-token-123");
        let signing = SigningKey::from_bytes(&[0x55; 32]);
        let pubkey = signing.verifying_key().to_bytes();
        let port = mock_vault_server(signing, "ed25519");
        let ks = VaultTransitKeyStore::new(
            format!("http://127.0.0.1:{}", port),
            "il2-signing".to_string(),
        )
        .unwrap();
        let sig = ks.sign(b"audit root").unwrap();
        assert_eq!(sig.len(), 64);
        let vk = VerifyingKey::from_bytes(&pubkey).unwrap();
        assert!(vk.verify(b"audit root", &Signature::from_bytes(&sig)).is_ok());
        assert_eq!(ks.public_key(), pubkey);
        assert!(ks.key_id().contains("il2-signing"));
    }

    #[test]
    fn vault_wrong_token_and_wrong_key_type_and_missing_token() {
        let _guard = crate::TEST_ENV_LOCK.lock().unwrap();
        std::env::set_var("VAULT_TOKEN", "wrong-token");
        let signing = SigningKey::from_bytes(&[0x55; 32]);
        let port = mock_vault_server(signing, "ed25519");
        let ks = VaultTransitKeyStore::new(
            format!("http://127.0.0.1:{}", port),
            "il2-signing".to_string(),
        )
        .unwrap();
        assert!(matches!(ks.sign(b"x"), Err(KeyStoreError::Backend(_))));
        // Non-Ed25519 key type: refresh_public_key refuses.
        std::env::set_var("VAULT_TOKEN", "hvs.test-token-123");
        let port2 = mock_vault_server(SigningKey::from_bytes(&[0x55; 32]), "rsa-2048");
        let ks2 = VaultTransitKeyStore::new(
            format!("http://127.0.0.1:{}", port2),
            "il2-signing".to_string(),
        )
        .unwrap();
        assert!(matches!(
            ks2.refresh_public_key(),
            Err(KeyStoreError::Config(_))
        ));
        // Missing token: construction refuses.
        std::env::remove_var("VAULT_TOKEN");
        assert!(VaultTransitKeyStore::new(
            "http://127.0.0.1:9".to_string(),
            "k".to_string()
        )
        .is_err());
        std::env::set_var("VAULT_TOKEN", "hvs.test-token-123");
    }

    #[test]
    fn vault_https_to_plain_server_fails_closed_on_tls() {
        let _guard = crate::TEST_ENV_LOCK.lock().unwrap();
        std::env::set_var("VAULT_TOKEN", "hvs.test-token-123");
        // A server that answers in plain HTTP. The driver
        // speaks TLS to it over https://, so the handshake
        // must fail — a plaintext server is never mistaken
        // for a TLS one, and there is no plaintext fallback.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                let _ = stream.flush();
            }
        });
        let ks = VaultTransitKeyStore::new(
            format!("https://127.0.0.1:{}", port),
            "il2-signing".to_string(),
        )
        .unwrap();
        let err = ks.sign(b"x").unwrap_err();
        assert!(err.to_string().contains("TLS"), "{}", err);
    }
}
