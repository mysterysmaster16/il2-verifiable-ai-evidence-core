# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""
IL² Key Management

Two signer types:
- HmacSigner:    shared-secret HMAC-SHA256. Internal integrity only.
- Ed25519Signer: public-key Ed25519. Required for third-party verification.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from typing import Any, Dict, Optional, Tuple


class KeyManagementError(RuntimeError):
    pass


class HmacSigner:
    algo = "HMAC-SHA256"

    def __init__(self, secret: bytes) -> None:
        if not secret:
            raise KeyManagementError("HMAC secret must be non-empty")
        self._secret = secret

    def sign(self, body: bytes) -> str:
        return hmac.new(self._secret, body, hashlib.sha256).hexdigest()

    def verify(self, body: bytes, signature_hex: str) -> bool:
        return hmac.compare_digest(self.sign(body), signature_hex)

    def public_material(self) -> Dict[str, Any]:
        return {
            "algo": self.algo,
            "fingerprint": self.fingerprint(),
            "note": "HMAC requires a shared secret distributed out of band.",
        }

    def fingerprint(self) -> str:
        return hashlib.sha256(self._secret).hexdigest()


class Ed25519Signer:
    algo = "Ed25519"

    def __init__(
        self,
        private_key_bytes: Optional[bytes] = None,
        public_key_bytes: Optional[bytes] = None,
    ) -> None:
        # The `cryptography` package is the primary implementation.
        # When it is not installed, fall back to the pure-Python
        # RFC 8032 implementation in pure25519 (stdlib only), so
        # the cold auditor verifies Ed25519 records with nothing
        # installed. The fallback is behaviour-identical (same
        # deterministic signatures); it is only slower.
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PrivateKey, Ed25519PublicKey,
            )
            from cryptography.hazmat.primitives import serialization
            self._pure = False
        except ImportError:
            # keys.py is imported both as a top-level module
            # (il2_system on sys.path) and as il2_system.keys;
            # the pure module must resolve in both contexts.
            try:
                from . import pure25519 as _pure25519
            except ImportError:
                import pure25519 as _pure25519
            Ed25519PrivateKey = None  # type: ignore
            Ed25519PublicKey = None  # type: ignore
            serialization = None  # type: ignore
            self._pure = True
            self._pure25519 = _pure25519

        self._serialization = serialization
        self._Ed25519PrivateKey = Ed25519PrivateKey
        self._Ed25519PublicKey = Ed25519PublicKey

        if private_key_bytes is not None:
            if self._pure:
                if len(private_key_bytes) != 32:
                    raise KeyManagementError(
                        "Ed25519 private key must be 32 bytes")
                self._private = private_key_bytes
                self._public_bytes = self._pure25519.public_key_from_private(
                    private_key_bytes)
            else:
                self._private = Ed25519PrivateKey.from_private_bytes(
                    private_key_bytes)
                self._public_bytes = self._private.public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
        elif public_key_bytes is not None:
            self._private = None
            self._public_bytes = public_key_bytes
        else:
            raise KeyManagementError(
                "Provide private_key_bytes (signing) or public_key_bytes (verifying)"
            )

    def sign(self, body: bytes) -> str:
        if self._private is None:
            raise KeyManagementError("Cannot sign without a private key")
        if self._pure:
            return base64.b64encode(
                self._pure25519.sign(self._private, body)).decode("ascii")
        return base64.b64encode(self._private.sign(body)).decode("ascii")

    def verify(self, body: bytes, signature_b64: str) -> bool:
        try:
            sig = base64.b64decode(signature_b64, validate=True)
        except Exception:
            return False
        if self._pure:
            return self._pure25519.verify(
                self._public_bytes, body, sig)
        try:
            pub = self._Ed25519PublicKey.from_public_bytes(self._public_bytes)
            pub.verify(sig, body)
            return True
        except Exception:
            return False

    def public_material(self) -> Dict[str, Any]:
        return {
            "algo": self.algo,
            "public_key_b64": base64.b64encode(self._public_bytes).decode("ascii"),
            "fingerprint": self.fingerprint(),
        }

    def fingerprint(self) -> str:
        return hashlib.sha256(self._public_bytes).hexdigest()


def generate_ed25519_keypair() -> Tuple[bytes, bytes]:
    """Returns (private_key_bytes, public_key_bytes), both raw 32 bytes.
    Falls back to os.urandom + the pure-Python implementation when
    `cryptography` is not installed."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
    except ImportError:
        import os
        try:
            from . import pure25519 as _pure25519
        except ImportError:
            import pure25519 as _pure25519
        priv = os.urandom(32)
        return priv, _pure25519.public_key_from_private(priv)

    priv = Ed25519PrivateKey.generate()
    private_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private_bytes, public_bytes
