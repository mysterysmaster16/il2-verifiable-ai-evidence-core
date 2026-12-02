// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! PKCS#11 driver -- signing keys held in a hardware security
//! module (YubiHSM2, Thales Luna, SoftHSM for tests).
//!
//! The sidecar never holds the signing key as a file: `open`
//! loads the PKCS#11 module, finds the token by its label,
//! logs in as User, and keeps a logged-in RW session open for
//! the life of the store. Every `sign` is one `C_Sign` with
//! CKM_EDDSA (pure Ed25519) inside the module; the private key
//! never leaves the token.
//!
//! KEY-LABEL CONVENTION: the private key object and the public
//! key object are both found by `CKA_LABEL == slot_label` --
//! the label of the token is the label of its Ed25519 keypair.
//! One token holds one IL² signing keypair; a deployment that
//! needs several keys uses several tokens (several slot
//! labels). There is no separate "-key" suffix: the slot label
//! is the key label, so the config names one string for both.
//!
//! KEY TYPE: only Ed25519. At open time the private key's
//! `CKA_KEY_TYPE` must be `CKK_EC_EDWARDS` and the matching
//! public key's `CKA_EC_PARAMS` must be the Ed25519 curve OID
//! (1.3.101.112, DER `06 03 2B 65 70`); anything else -- a
//! P-256 key, an RSA key, an Ed448 key -- is a `Config`
//! error, never a silent fallback. (The params are read from
//! the public key, not the private one: SoftHSM rejects
//! `CKA_EC_PARAMS` in the private-key generation template
//! with `CKR_ATTRIBUTE_READ_ONLY` and does not mirror it
//! onto the private object. See `open`.) The public key is
//! read from the matching public-key object: `CKA_EC_POINT`
//! is a DER OCTET STRING wrapping the 32 raw bytes, and the
//! wrapper is stripped here (a malformed point is a `Config`
//! error).
//!
//! ERRORS: missing module / missing token (no slot with the
//! label) / missing key are `Config`; cryptoki failures
//! (initialise, session, login, sign) are `Backend`.
//! A wrong PIN is a login failure, hence `Backend`.
//!
//! PIN HANDLING: the PIN arrives as bytes, is copied into a
//! `Vec` for the login call, and that copy is zeroized with
//! the `zeroize` crate right after login. The factory in
//! `keystore.rs` zeroizes the caller's PIN bytes after `open`
//! returns, so no PIN bytes survive the open call in any
//! buffer this code owns.
//!
//! THREADING: cryptoki's `Session` is `Send` but not `Sync`,
//! so the session is held behind a `Mutex` -- the `KeyStore`
//! trait requires `Send + Sync`. The module context rides
//! inside the session (cryptoki clones it there); when the
//! last clone drops, `C_Finalize` runs. There is no explicit
//! logout/close in cryptoki 0.9: the logged-in session lives
//! for the store's lifetime and is torn down by finalisation.
//!
//! ENVIRONMENT: the module reads its configuration from the
//! process environment at `C_Initialize` time -- for SoftHSM
//! that is `SOFTHSM2_CONF` pointing at a `softhsm2.conf`
//! with a `directories.tokendir`. The sidecar's operator
//! sets that variable in the process environment; this driver
//! does not read config files itself.

use crate::keystore::{KeyStore, KeyStoreError};
use cryptoki::context::{CInitializeArgs, Pkcs11};
use cryptoki::mechanism::eddsa::{EddsaParams, EddsaSignatureScheme};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::types::RawAuthPin;
use std::sync::Mutex;
use zeroize::Zeroize;

/// DER encoding of the Ed25519 curve OID (1.3.101.112), as
/// stored in `CKA_EC_PARAMS` for an Edwards key.
const ED25519_OID_DER: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];

pub struct Pkcs11KeyStore {
    session: Mutex<Session>,
    priv_key: ObjectHandle,
    public_key: [u8; 32],
    label: String,
}

impl Pkcs11KeyStore {
    pub fn open(
        module_path: &str,
        slot_label: &str,
        pin: &[u8],
    ) -> Result<Self, KeyStoreError> {
        // 1. Load the module and initialise it.
        let ctx = Pkcs11::new(module_path).map_err(|e| {
            KeyStoreError::Config(format!(
                "cannot load PKCS#11 module {:?}: {}",
                module_path, e
            ))
        })?;
        ctx.initialize(CInitializeArgs::OsThreads).map_err(|e| {
            KeyStoreError::Backend(format!("PKCS#11 C_Initialize failed: {}", e))
        })?;

        // 2. Find the slot whose token carries our label.
        let slots = ctx.get_slots_with_token().map_err(|e| {
            KeyStoreError::Backend(format!("PKCS#11 C_GetSlotList failed: {}", e))
        })?;
        let mut slot = None;
        for s in slots {
            let info = ctx.get_token_info(s).map_err(|e| {
                KeyStoreError::Backend(format!("PKCS#11 C_GetTokenInfo failed: {}", e))
            })?;
            // Token labels are 32-byte space-padded fields;
            // cryptoki hands back the string, trimmed here
            // defensively.
            if info.label().trim_end() == slot_label {
                slot = Some(s);
                break;
            }
        }
        let slot = slot.ok_or_else(|| {
            KeyStoreError::Config(format!(
                "no PKCS#11 token with label {:?}",
                slot_label
            ))
        })?;

        // 3. Open a read/write session and log in as User.
        let session = ctx.open_rw_session(slot).map_err(|e| {
            KeyStoreError::Backend(format!("PKCS#11 C_OpenSession failed: {}", e))
        })?;
        let mut pin_copy = pin.to_vec();
        let auth = RawAuthPin::new(pin_copy.clone());
        let logged_in = session.login_with_raw(UserType::User, &auth);
        pin_copy.zeroize();
        drop(auth);
        logged_in.map_err(|e| {
            KeyStoreError::Backend(format!("HSM login failed: {}", e))
        })?;

        // 4. Find the private key by label and prove it is
        //    Ed25519 -- a non-Ed25519 key is a Config error
        //    here, never a silent fallback at sign time.
        let label_attr = Attribute::Label(slot_label.as_bytes().to_vec());
        let priv_key = find_one(
            &session,
            &[
                Attribute::Class(ObjectClass::PRIVATE_KEY),
                Attribute::KeyType(KeyType::EC_EDWARDS),
                label_attr.clone(),
            ],
        )?
        .ok_or_else(|| {
            KeyStoreError::Config(format!(
                "no Ed25519 private key labelled {:?} on token {:?}",
                slot_label, slot_label
            ))
        })?;
        let attrs = session
            .get_attributes(priv_key, &[AttributeType::KeyType])
            .map_err(|e| {
                KeyStoreError::Backend(format!("PKCS#11 C_GetAttributeValue failed: {}", e))
            })?;
        let key_type_ok = attrs.iter().any(|a| match a {
            Attribute::KeyType(kt) => *kt == KeyType::EC_EDWARDS,
            _ => false,
        });
        if !key_type_ok {
            return Err(KeyStoreError::Config(format!(
                "private key labelled {:?} is not an EC Edwards key",
                slot_label
            )));
        }

        // 5. Find the matching public-key object. Its
        //    CKA_EC_PARAMS names the curve: SoftHSM does not
        //    store CKA_EC_PARAMS on the private key object (it
        //    rejects the attribute in the generation template
        //    with CKR_ATTRIBUTE_READ_ONLY and does not mirror
        //    it), so the curve check reads the public key's
        //    params -- the same keypair, the object that
        //    carries them. A non-Ed25519 curve is a Config
        //    error here, never a silent fallback at sign time.
        let pub_key = find_one(
            &session,
            &[
                Attribute::Class(ObjectClass::PUBLIC_KEY),
                Attribute::KeyType(KeyType::EC_EDWARDS),
                label_attr,
            ],
        )?
        .ok_or_else(|| {
            KeyStoreError::Config(format!(
                "no Ed25519 public key labelled {:?} on token {:?}",
                slot_label, slot_label
            ))
        })?;
        let attrs = session
            .get_attributes(pub_key, &[AttributeType::EcParams, AttributeType::EcPoint])
            .map_err(|e| {
                KeyStoreError::Backend(format!("PKCS#11 C_GetAttributeValue failed: {}", e))
            })?;
        let params_ok = attrs.iter().any(|a| match a {
            Attribute::EcParams(p) => p.as_slice() == ED25519_OID_DER,
            _ => false,
        });
        if !params_ok {
            return Err(KeyStoreError::Config(format!(
                "key labelled {:?} is not Ed25519 (unexpected CKA_EC_PARAMS)",
                slot_label
            )));
        }

        // 6. The public key itself: CKA_EC_POINT is a DER
        //    OCTET STRING wrapping the 32 raw bytes.
        let point = attrs.iter().find_map(|a| match a {
            Attribute::EcPoint(b) => Some(b),
            _ => None,
        });
        let public_key = match point {
            Some(b) => strip_ec_point(b).ok_or_else(|| {
                KeyStoreError::Config(format!(
                    "public key labelled {:?} has a malformed CKA_EC_POINT ({} bytes)",
                    slot_label,
                    b.len()
                ))
            })?,
            None => {
                return Err(KeyStoreError::Config(format!(
                    "public key labelled {:?} has no CKA_EC_POINT",
                    slot_label
                )))
            }
        };

        Ok(Pkcs11KeyStore {
            session: Mutex::new(session),
            priv_key,
            public_key,
            label: slot_label.to_string(),
        })
    }
}

/// First object matching the template, or `None` if the token
/// holds none. A search failure is a `Backend` error.
fn find_one(
    session: &Session,
    template: &[Attribute],
) -> Result<Option<ObjectHandle>, KeyStoreError> {
    let found = session.find_objects(template).map_err(|e| {
        KeyStoreError::Backend(format!("PKCS#11 C_FindObjects failed: {}", e))
    })?;
    Ok(found.into_iter().next())
}

/// Strip the DER OCTET STRING wrapper from a `CKA_EC_POINT`
/// value: `04 20 <32 raw bytes>`. Anything else is malformed.
fn strip_ec_point(point: &[u8]) -> Option<[u8; 32]> {
    if point.len() != 34 || point[0] != 0x04 || point[1] != 0x20 {
        return None;
    }
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&point[2..34]);
    Some(raw)
}

impl KeyStore for Pkcs11KeyStore {
    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], KeyStoreError> {
        let session = self.session.lock().map_err(|_| {
            KeyStoreError::Backend("PKCS#11 session lock poisoned".into())
        })?;
        let mechanism = Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Ed25519));
        let sig = session.sign(&mechanism, self.priv_key, msg).map_err(|e| {
            KeyStoreError::Backend(format!("HSM sign failed: {}", e))
        })?;
        let len = sig.len();
        sig.try_into().map_err(|_| {
            KeyStoreError::Backend(format!(
                "HSM returned a {}-byte signature, expected 64",
                len
            ))
        })
    }

    fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    fn key_id(&self) -> String {
        format!("pkcs11:{}", self.label)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    use std::path::PathBuf;
    use std::process::Command;

    /// All PKCS#11 tests share one process, one SoftHSM library
    /// image, and one process-wide `SOFTHSM2_CONF`: `C_Initialize`
    /// / `C_Finalize` is process-global state in SoftHSM, so the
    /// tests run serially behind this lock and each test sets the
    /// config to its own token before opening anything.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn lock() -> std::sync::MutexGuard<'static, ()> {
        TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A SoftHSM token in a throwaway directory, with an Ed25519
    /// keypair generated through cryptoki itself (no pkcs11-tool
    /// in this VM). Deleted on drop.
    struct TestToken {
        dir: PathBuf,
        label: String,
    }

    impl TestToken {
        const MODULE: &'static str = "/usr/lib/softhsm/libsofthsm2.so";
        const PIN: &'static str = "1234";
        const SO_PIN: &'static str = "12345678";

        fn create(label: &str) -> TestToken {
            let dir = std::env::temp_dir()
                .join(format!("il2-pkcs11-{}", uuid::Uuid::new_v4().simple()));
            std::fs::create_dir_all(dir.join("tokens")).expect("create token dir");
            let conf = format!(
                "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = INFO\n",
                dir.join("tokens").display()
            );
            std::fs::write(dir.join("softhsm2.conf"), conf).expect("write softhsm conf");
            let status = Command::new("softhsm2-util")
                .args([
                    "--init-token",
                    "--slot",
                    "0",
                    "--label",
                    label,
                    "--pin",
                    Self::PIN,
                    "--so-pin",
                    Self::SO_PIN,
                ])
                .env("SOFTHSM2_CONF", dir.join("softhsm2.conf"))
                .status()
                .expect("run softhsm2-util");
            assert!(status.success(), "softhsm2-util --init-token failed");
            let token = TestToken {
                dir,
                label: label.to_string(),
            };
            token.generate_keypair();
            token
        }

        fn conf_path(&self) -> PathBuf {
            self.dir.join("softhsm2.conf")
        }

        /// Generate the Ed25519 keypair inside the token with
        /// CKM_EC_EDWARDS_KEY_PAIR_GEN. SoftHSM 2.6 supports
        /// Edwards keys; the private key is token-resident,
        /// sensitive, and sign-only, the public key verifiable.
        /// Both objects carry CKA_LABEL == the slot label, the
        /// convention `open` looks up.
        fn generate_keypair(&self) {
            std::env::set_var("SOFTHSM2_CONF", self.conf_path());
            let ctx = Pkcs11::new(Self::MODULE).expect("load module");
            ctx.initialize(CInitializeArgs::OsThreads)
                .expect("C_Initialize");
            let slots = ctx.get_slots_with_token().expect("slot list");
            let slot = slots
                .into_iter()
                .find(|s| {
                    ctx.get_token_info(*s)
                        .map(|i| i.label().trim_end() == self.label)
                        .unwrap_or(false)
                })
                .expect("token slot");
            let session = ctx.open_rw_session(slot).expect("open session");
            let pin = RawAuthPin::new(Self::PIN.as_bytes().to_vec());
            session
                .login_with_raw(UserType::User, &pin)
                .expect("login as User");
            let oid = ED25519_OID_DER.to_vec();
            let label = Attribute::Label(self.label.as_bytes().to_vec());
            let pub_template = [
                Attribute::Class(ObjectClass::PUBLIC_KEY),
                Attribute::KeyType(KeyType::EC_EDWARDS),
                label.clone(),
                Attribute::Token(true),
                Attribute::Verify(true),
                Attribute::EcParams(oid.clone()),
            ];
            // CKA_EC_PARAMS belongs ONLY on the public template:
            // SoftHSM (per PKCS#11 v3.0 §2.3.5) derives the
            // private key's params from the public key and
            // rejects the attribute in the private template
            // with CKR_ATTRIBUTE_READ_ONLY.
            let priv_template = [
                Attribute::Class(ObjectClass::PRIVATE_KEY),
                Attribute::KeyType(KeyType::EC_EDWARDS),
                label,
                Attribute::Token(true),
                Attribute::Private(true),
                Attribute::Sensitive(true),
                Attribute::Sign(true),
            ];
            let (_pub_h, _priv_h) = session
                .generate_key_pair(
                    &Mechanism::EccEdwardsKeyPairGen,
                    &pub_template,
                    &priv_template,
                )
                .expect("generate Ed25519 keypair (CKM_EC_EDWARDS_KEY_PAIR_GEN)");
        }

        fn open(&self) -> Pkcs11KeyStore {
            std::env::set_var("SOFTHSM2_CONF", self.conf_path());
            Pkcs11KeyStore::open(Self::MODULE, &self.label, Self::PIN.as_bytes())
                .expect("open the test token")
        }
    }

    impl Drop for TestToken {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn pkcs11_open_sign_verify() {
        let _g = lock();
        let token = TestToken::create("il2-test-a");
        let ks = token.open();
        assert_eq!(ks.key_id(), format!("pkcs11:{}", token.label));
        let msg = b"il2 audit root";
        let sig = ks.sign(msg).unwrap();
        assert_eq!(sig.len(), 64);
        let vk = VerifyingKey::from_bytes(&ks.public_key()).unwrap();
        assert!(vk.verify(msg, &Signature::from_bytes(&sig)).is_ok());
        assert!(vk
            .verify(b"other message", &Signature::from_bytes(&sig))
            .is_err());
    }

    #[test]
    fn pkcs11_wrong_pin_refused() {
        let _g = lock();
        let token = TestToken::create("il2-test-b");
        std::env::set_var("SOFTHSM2_CONF", token.conf_path());
        match Pkcs11KeyStore::open(TestToken::MODULE, &token.label, b"9999") {
            Err(KeyStoreError::Backend(_)) => {}
            Err(e) => panic!("expected a Backend error for the wrong PIN, got {}", e),
            Ok(_) => panic!("a wrong PIN must be refused"),
        }
    }

    #[test]
    fn pkcs11_missing_module_refused() {
        let _g = lock();
        match Pkcs11KeyStore::open("/nonexistent/libsofthsm2.so", "il2-test-c", b"1234") {
            Err(KeyStoreError::Config(_)) => {}
            Err(e) => panic!("expected a Config error for a missing module, got {}", e),
            Ok(_) => panic!("a missing module must be refused"),
        }
    }

    #[test]
    fn pkcs11_unknown_slot_label_refused() {
        let _g = lock();
        let token = TestToken::create("il2-test-d");
        std::env::set_var("SOFTHSM2_CONF", token.conf_path());
        match Pkcs11KeyStore::open(TestToken::MODULE, "no-such-token", b"1234") {
            Err(KeyStoreError::Config(_)) => {}
            Err(e) => panic!("expected a Config error for an unknown slot label, got {}", e),
            Ok(_) => panic!("an unknown slot label must be refused"),
        }
    }

    #[test]
    fn pkcs11_two_messages_two_signatures() {
        let _g = lock();
        let token = TestToken::create("il2-test-e");
        let ks = token.open();
        let s1 = ks.sign(b"first").unwrap();
        let s2 = ks.sign(b"second").unwrap();
        assert_ne!(s1, s2, "distinct messages must give distinct signatures");
        let vk = VerifyingKey::from_bytes(&ks.public_key()).unwrap();
        assert!(vk.verify(b"first", &Signature::from_bytes(&s1)).is_ok());
        assert!(vk.verify(b"second", &Signature::from_bytes(&s2)).is_ok());
    }

    #[test]
    fn pkcs11_reopen_same_public_key() {
        let _g = lock();
        let token = TestToken::create("il2-test-f");
        let pk1 = {
            let ks = token.open();
            ks.public_key()
        };
        // The first store dropped (and finalised the library);
        // reopening must re-initialise and find the same key.
        let pk2 = {
            let ks = token.open();
            ks.public_key()
        };
        assert_eq!(pk1, pk2, "the same token key must report the same public key");
        assert_ne!(pk1, [0u8; 32]);
    }
}
