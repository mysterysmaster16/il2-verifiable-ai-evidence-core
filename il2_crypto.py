# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""IL2 cryptographic agility: one dispatch table for signature algorithms.

Ed25519 was implicit everywhere in the ledger: checkpoint heads, witness
artifacts, event payloads, manifests, membership leaves, rotation
statements, override bodies, packs and genesis entries were all signed
Ed25519 without ever naming the algorithm. That made a future algorithm
migration a format change instead of a configuration change, and it made
a verifier unable to tell what it was checking.

This module is the single dispatch point. Every record carries an
``algorithm_id`` ("ed25519", "ed448", ...) and every verifier routes
through :func:`verify_signature`. Missing ids default to "ed25519", so
pre-agility records verify unchanged. An unknown id fails closed and
names itself; it never falls back to another algorithm.

Algorithms registered here:

- ``ed25519`` — Ed25519, 32-byte public keys, 64-byte signatures.
  Implemented in both languages (Rust ``src/crypto.rs``).
- ``ed448`` — Ed448, 57-byte public keys, 114-byte signatures.
  Implemented in Python only: the Rust build cannot fetch the
  ``ed448-goldilocks`` crate from this VM (crates.io returns 403), so
  the Rust sidecar recognises the id and fails closed with a message
  saying so. A Python verifier CAN verify an Ed448-signed record, and
  a Python node CAN sign one.

"future-pq" is not an algorithm name. A future algorithm registers here
(and in ``src/crypto.rs``) with its key/signature lengths and its
verify/sign entry points; no record format changes.

Wire discriminants (binary gossip frames only): ed25519 = 1, ed448 = 2,
appended as a trailing varint to the unsigned views of FleetCheckpoint,
PeerAttestationMsg and RootWitness.
"""

import base64

from il2_system.keys import Ed25519Signer

ALG_ED25519 = "ed25519"
ALG_ED448 = "ed448"

ALG_ED25519_U8 = 1
ALG_ED448_U8 = 2

PUBLIC_KEY_LEN = {ALG_ED25519: 32, ALG_ED448: 57}
SIGNATURE_LEN = {ALG_ED25519: 64, ALG_ED448: 114}

_U8_TO_ID = {ALG_ED25519_U8: ALG_ED25519, ALG_ED448_U8: ALG_ED448}
_ID_TO_U8 = {ALG_ED25519: ALG_ED25519_U8, ALG_ED448: ALG_ED448_U8}


def algorithm_for_key_length(n: int):
    """The algorithm a raw public key of this length names, or None.
    Used where a record names no algorithm but the key does: a
    32-byte key is Ed25519, a 57-byte key Ed448."""
    if n == PUBLIC_KEY_LEN[ALG_ED25519]:
        return ALG_ED25519
    if n == PUBLIC_KEY_LEN[ALG_ED448]:
        return ALG_ED448
    return None


def algorithm_id_or_default(algorithm_id):
    """The id to verify under: a missing/empty id means the legacy default."""
    return algorithm_id or ALG_ED25519


def id_from_discriminant(discriminant):
    """Wire discriminant (1/2) -> algorithm id, or None when unknown."""
    return _U8_TO_ID.get(discriminant)


def discriminant_from_id(algorithm_id):
    """Algorithm id -> wire discriminant, or None when unknown."""
    return _ID_TO_U8.get(algorithm_id_or_default(algorithm_id))


def verify_signature(algorithm_id, pubkey_bytes, message, signature):
    """Verify a signature under the named algorithm.

    Returns ``(True, "")`` on success, ``(False, reason)`` on failure.
    ``algorithm_id`` None/"" means "ed25519" (legacy records carry no
    id). An unknown id fails closed and names the id; a key or
    signature of the wrong length for the named algorithm fails closed
    with the expected length. The id is part of the decision, never a
    fallback: a record that names ed448 is never verified as ed25519.
    """
    alg = algorithm_id_or_default(algorithm_id)
    if alg not in PUBLIC_KEY_LEN:
        return False, f"unknown signature algorithm '{alg}'"
    if len(pubkey_bytes) != PUBLIC_KEY_LEN[alg]:
        return (
            False,
            f"wrong public key length for {alg}: "
            f"got {len(pubkey_bytes)}, expected {PUBLIC_KEY_LEN[alg]}",
        )
    if len(signature) != SIGNATURE_LEN[alg]:
        return (
            False,
            f"wrong signature length for {alg}: "
            f"got {len(signature)}, expected {SIGNATURE_LEN[alg]}",
        )
    if alg == ALG_ED25519:
        try:
            ok = Ed25519Signer(public_key_bytes=pubkey_bytes).verify(
                message, base64.b64encode(signature).decode()
            )
        except Exception as exc:  # malformed key material
            return False, f"ed25519 verification error: {exc}"
        return (True, "") if ok else (False, "ed25519 signature invalid")
    # ed448. A missing `cryptography` package is a missing
    # dependency, not a bad signature: name it, and fail
    # closed either way.
    try:
        from cryptography.hazmat.primitives.asymmetric.ed448 import (
            Ed448PublicKey,
        )
        from cryptography.exceptions import InvalidSignature

        Ed448PublicKey.from_public_bytes(pubkey_bytes).verify(signature, message)
    except ImportError:
        return (
            False,
            "ed448 verification requires the cryptography package "
            "(not installed)",
        )
    except InvalidSignature:
        return False, "ed448 signature invalid"
    except Exception as exc:
        return False, f"ed448 verification error: {exc}"
    return True, ""


def sign_with(algorithm_id, priv_bytes, message):
    """Sign ``message`` under the named algorithm; returns raw bytes."""
    alg = algorithm_id_or_default(algorithm_id)
    if alg == ALG_ED25519:
        b64 = Ed25519Signer(private_key_bytes=priv_bytes).sign(message)
        return base64.b64decode(b64)
    if alg == ALG_ED448:
        try:
            from cryptography.hazmat.primitives.asymmetric.ed448 import (
                Ed448PrivateKey,
            )
        except ImportError:
            raise ValueError(
                "ed448 signing requires the cryptography package "
                "(not installed)"
            )
        return Ed448PrivateKey.from_private_bytes(priv_bytes).sign(message)
    raise ValueError(f"unknown signature algorithm '{alg}'")


def public_key_from_private(algorithm_id, priv_bytes):
    """Derive the raw public key bytes from raw private key bytes."""
    alg = algorithm_id_or_default(algorithm_id)
    if alg == ALG_ED25519:
        return Ed25519Signer(private_key_bytes=priv_bytes)._public_bytes
    if alg == ALG_ED448:
        try:
            from cryptography.hazmat.primitives.asymmetric.ed448 import (
                Ed448PrivateKey,
            )
            from cryptography.hazmat.primitives import serialization
        except ImportError:
            raise ValueError(
                "ed448 key derivation requires the cryptography "
                "package (not installed)"
            )
        return Ed448PrivateKey.from_private_bytes(
            priv_bytes).public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    raise ValueError(f"unknown signature algorithm '{alg}'")


def generate_keypair(algorithm_id):
    """Generate a fresh keypair; returns (private_bytes, public_bytes)."""
    alg = algorithm_id_or_default(algorithm_id)
    if alg == ALG_ED25519:
        from il2_system.keys import generate_ed25519_keypair

        return generate_ed25519_keypair()
    if alg == ALG_ED448:
        try:
            from cryptography.hazmat.primitives.asymmetric.ed448 import (
                Ed448PrivateKey,
            )
            from cryptography.hazmat.primitives import serialization
        except ImportError:
            raise ValueError(
                "ed448 key generation requires the cryptography "
                "package (not installed)"
            )
        priv = Ed448PrivateKey.generate()
        pub = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return (
            priv.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            ),
            pub,
        )
    raise ValueError(f"unknown signature algorithm '{alg}'")
