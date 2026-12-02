// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! KEYSTORE -- signing keys held outside the process's own files.
//!
//! The sidecar signs things (its audit-root attestation; any
//! future checkpoint signature) with a key it must never hold
//! as a file on disk. The `KeyStore` trait is the seam: one
//! method to sign, one to report the public key, one to name
//! the key for logs. Drivers:
//!
//! - Software (dev stand-in, in-memory Ed25519; the config
//!   interlock refuses it on production targets, and the
//!   factory below refuses to build it when the config says
//!   the target is a production server target).
//! - PKCS#11 (HSM, via cryptoki; see `pkcs11.rs`).
//! - AWS KMS (SigV4-signed API; see `kms.rs`).
//! - Vault Transit (token-authenticated API; see `vault.rs`).
//!
//! The factory `open_keystore(config)` builds the driver the
//! config names. Secrets (HSM PIN, Vault token, AWS keys)
//! are read from the environment at open time, used once,
//! and never logged. Every driver signs Ed25519 (64-byte
//! signatures, 32-byte public keys): the whole IL² system
//! signs Ed25519, and the HSM/KMS drivers must hold an
//! Ed25519 key (a P-256 or RSA key in the HSM is a
//! configuration error, not a silent fallback).

use crate::config::{CustodyProvider, SidecarConfig};
use ed25519_dalek::{Signer, SigningKey};
use std::fmt;
use zeroize::Zeroize;

#[derive(Debug)]
pub enum KeyStoreError {
    /// The driver is not usable in this build/environment
    /// (e.g. PKCS#11 FFI not linked, TLS transport missing).
    Unsupported(String),
    /// Configuration problem (missing env var, wrong key type).
    Config(String),
    /// The backend refused the operation (HSM/KMS/Vault error).
    Backend(String),
}

impl fmt::Display for KeyStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyStoreError::Unsupported(m) => write!(f, "unsupported: {}", m),
            KeyStoreError::Config(m) => write!(f, "config: {}", m),
            KeyStoreError::Backend(m) => write!(f, "backend: {}", m),
        }
    }
}

impl std::error::Error for KeyStoreError {}

/// A signing key held by a custodian. All drivers sign
/// Ed25519; `sign` returns the 64-byte signature.
pub trait KeyStore: Send + Sync {
    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], KeyStoreError>;
    fn public_key(&self) -> [u8; 32];
    /// The signature algorithm this keystore signs with
    /// (Item 8): the id the signer stamps on every record it
    /// signs. Every driver in this crate is Ed25519; the
    /// default keeps that true without touching each driver.
    fn algorithm_id(&self) -> &'static str {
        crate::crypto::ALG_ED25519
    }
    /// Human-readable identity for logs (key label, ARN, key
    /// name). Never a secret.
    fn key_id(&self) -> String;
}

/// Build the driver the config names. The production interlock
/// in `config.rs` already refused dev stand-ins on production
/// server targets at load time; the factory enforces it again
/// here (defence in depth: a config built by hand in a test
/// that names the dev provider on a production target still
/// refuses).
pub fn open_keystore(config: &SidecarConfig) -> Result<Box<dyn KeyStore>, KeyStoreError> {
    match &config.custody {
        CustodyProvider::DevSoftwareKeystoreInsecure => {
            if config.target_platform.is_production_server() {
                return Err(KeyStoreError::Config(
                    "dev_software_keystore_insecure is forbidden on a production server target"
                        .into(),
                ));
            }
            Ok(Box::new(SoftwareKeyStore::generate(
                "dev-software-keystore (INSECURE, dev only)",
            )))
        }
        CustodyProvider::Pkcs11 {
            module_path,
            slot_label,
            pin_env_var,
        } => {
            let pin = std::env::var(pin_env_var).map_err(|_| {
                KeyStoreError::Config(format!(
                    "HSM PIN env var {} is not set (the var name comes from the config; the value is never logged)",
                    pin_env_var
                ))
            })?;
            let mut pin_bytes = pin.into_bytes();
            let store = crate::pkcs11::Pkcs11KeyStore::open(module_path, slot_label, &pin_bytes);
            pin_bytes.zeroize();
            store.map(|s| Box::new(s) as Box<dyn KeyStore>)
        }
        CustodyProvider::AwsKms { key_arn } => {
            crate::kms::AwsKmsKeyStore::new(key_arn.clone()).map(|s| Box::new(s) as Box<dyn KeyStore>)
        }
        CustodyProvider::VaultTransit { address, key_name } => {
            crate::vault::VaultTransitKeyStore::new(address.clone(), key_name.clone())
                .map(|s| Box::new(s) as Box<dyn KeyStore>)
        }
    }
}

/// In-memory Ed25519 key. DEV STAND-IN ONLY: the key lives in
/// this process's memory and (in `generate`) is random per
/// process, so nothing it signs survives a restart as a stable
/// identity. Production must use a real custodian.
pub struct SoftwareKeyStore {
    signing: SigningKey,
    label: String,
}

impl SoftwareKeyStore {
    pub fn generate(label: &str) -> Self {
        // Random 32 bytes from the OS (Linux-only, like the
        // sidecar's deployment targets). No RNG crate needed.
        use std::io::Read;
        let mut seed = [0u8; 32];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut seed))
            .expect("cannot read /dev/urandom");
        SoftwareKeyStore::from_seed(seed, label)
    }

    /// Deterministic key from a 32-byte seed (tests only).
    pub fn from_seed(seed: [u8; 32], label: &str) -> Self {
        SoftwareKeyStore {
            signing: SigningKey::from_bytes(&seed),
            label: label.to_string(),
        }
    }
}

impl KeyStore for SoftwareKeyStore {
    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], KeyStoreError> {
        Ok(self.signing.sign(msg).to_bytes())
    }

    fn public_key(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    fn key_id(&self) -> String {
        self.label.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const DEV_TRIPLE: &str = "x86_64-unknown-linux-musl"; // not a production server target
    const PROD_TRIPLE: &str = "x86_64-unknown-linux-gnu";

    fn dev_config() -> SidecarConfig {
        let mut vars = HashMap::new();
        vars.insert("IL2_TARGET_PLATFORM".to_string(), DEV_TRIPLE.to_string());
        vars.insert("IL2_CONTAINER_RUNTIME".to_string(), "docker".to_string());
        vars.insert(
            "IL2_CUSTODY_PROVIDER".to_string(),
            "dev_software_keystore_insecure".to_string(),
        );
        vars.insert(
            "IL2_TSA_MODE".to_string(),
            "local_system_clock_unverified".to_string(),
        );
        // A dev triple: the interlock allows the stand-in here.
        SidecarConfig::from_map(&vars, DEV_TRIPLE).unwrap()
    }

    fn prod_config_with(custody: &str, extra: &[(&str, &str)]) -> SidecarConfig {
        let mut vars = HashMap::new();
        vars.insert("IL2_TARGET_PLATFORM".to_string(), PROD_TRIPLE.to_string());
        vars.insert("IL2_CONTAINER_RUNTIME".to_string(), "docker".to_string());
        vars.insert("IL2_CUSTODY_PROVIDER".to_string(), custody.to_string());
        vars.insert("IL2_TSA_MODE".to_string(), "rfc3161_commercial".to_string());
        vars.insert(
            "IL2_TSA_PRIMARY_URI".to_string(),
            "https://timestamp.digicert.com".to_string(),
        );
        for (k, v) in extra {
            vars.insert(k.to_string(), v.to_string());
        }
        SidecarConfig::from_map(&vars, PROD_TRIPLE).unwrap()
    }

    #[test]
    fn software_keystore_signs_and_verifies() {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let ks = SoftwareKeyStore::from_seed([0x42; 32], "test");
        let sig = ks.sign(b"audit root").unwrap();
        assert_eq!(sig.len(), 64);
        let vk = VerifyingKey::from_bytes(&ks.public_key()).unwrap();
        assert!(vk.verify(b"audit root", &Signature::from_bytes(&sig)).is_ok());
        assert!(vk.verify(b"other", &Signature::from_bytes(&sig)).is_err());
        assert_eq!(ks.key_id(), "test");
    }

    #[test]
    fn factory_builds_dev_store_and_refuses_it_on_production() {
        // Dev triple: the factory builds the stand-in.
        let cfg = dev_config();
        let ks = open_keystore(&cfg).map_err(|e| e.to_string()).unwrap();
        assert_eq!(ks.key_id(), "dev-software-keystore (INSECURE, dev only)");
        // Production triple with the dev provider: the config
        // layer already refuses, and the factory refuses too.
        let mut vars = HashMap::new();
        vars.insert("IL2_TARGET_PLATFORM".to_string(), PROD_TRIPLE.to_string());
        vars.insert("IL2_CONTAINER_RUNTIME".to_string(), "docker".to_string());
        vars.insert(
            "IL2_CUSTODY_PROVIDER".to_string(),
            "dev_software_keystore_insecure".to_string(),
        );
        vars.insert(
            "IL2_TSA_MODE".to_string(),
            "local_system_clock_unverified".to_string(),
        );
        let prod = SidecarConfig::from_map(&vars, PROD_TRIPLE);
        assert!(prod.is_err(), "config must refuse dev custody on production");
    }

    #[test]
    fn factory_missing_pin_is_a_config_error() {
        let cfg = prod_config_with(
            "pkcs11",
            &[
                ("IL2_HSM_MODULE_PATH", "/usr/lib/softhsm/libsofthsm2.so"),
                ("IL2_HSM_SLOT_LABEL", "il2"),
                ("IL2_HSM_PIN_ENV_VAR", "IL2_TEST_PIN_THAT_DOES_NOT_EXIST"),
            ],
        );
        match open_keystore(&cfg) {
            Err(KeyStoreError::Config(_)) => {}
            Err(e) => panic!("expected a Config error, got {}", e),
            Ok(_) => panic!("factory must fail without the PIN env var"),
        }
    }
}
