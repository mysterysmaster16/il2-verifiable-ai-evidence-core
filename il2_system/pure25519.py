# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Pure-Python Ed25519 (RFC 8032), stdlib only.

The library wrapper in keys.py (Ed25519Signer) uses the
`cryptography` package when it is installed and falls back to
this module when it is not, so the cold auditor verifies
Ed25519 records with nothing installed. This module is the
fallback, not the primary: where `cryptography` is present
the wrapper uses it, and nothing in the normal test or live
environment changes speed or behaviour.

Implementation: the standard twisted-Edwards arithmetic
(q = 2**255 - 19, d = -121665/121666), deterministic nonce
(RFC 8032 section 5.1.6). Verified against the `cryptography`
package as an oracle in test_il2_standalone_verifier.py:
pure signatures are byte-identical to the library's, and
pure verification accepts exactly the library's signatures
(including the pinned checkpoint-head golden).
"""
import hashlib

_q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_d = (-121665 * pow(121666, _q - 2, _q)) % _q
_I = pow(2, (_q - 1) // 4, _q)


def _inv(x):
    return pow(x, _q - 2, _q)


def _xrecover(y):
    """Recover x from y; raises ValueError when no point exists."""
    if y >= _q:
        raise ValueError("non-canonical y coordinate")
    xx = (y * y - 1) * _inv(_d * y * y + 1) % _q
    x = pow(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q != 0:
        x = x * _I % _q
    if (x * x - xx) % _q != 0:
        raise ValueError("not a curve point")
    if x % 2 != 0:
        x = _q - x
    return x


_By = 4 * _inv(5) % _q
_Bx = _xrecover(_By)
_B = (_Bx, _By)


def _encode_point(P):
    x, y = P
    return ((y | ((x & 1) << 255)).to_bytes(32, "little"))


def _decode_point(s):
    if len(s) != 32:
        raise ValueError("bad point length")
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    sign = (s[31] >> 7) & 1
    x = _xrecover(y)
    if (x & 1) != sign:
        x = _q - x
    return (x, y)


def _to_extended(P):
    x, y = P
    return (x, y, x * y % _q, 1)


def _from_extended(P):
    X, Y, _T, Z = P
    inv_z = _inv(Z)
    return (X * inv_z % _q, Y * inv_z % _q)


def _add_extended(P, Q):
    # Hisil et al. add-2008-hwcd, a = -1.
    X1, Y1, T1, Z1 = P
    X2, Y2, T2, Z2 = Q
    A = (Y1 - X1) * (Y2 - X2) % _q
    B = (Y1 + X1) * (Y2 + X2) % _q
    C = T1 * (2 * _d % _q) * T2 % _q
    D = Z1 * 2 * Z2 % _q
    E = (B - A) % _q
    F = (D - C) % _q
    G = (D + C) % _q
    H = (B + A) % _q
    return (E * F % _q, G * H % _q, E * H % _q, F * G % _q)


def _dbl_extended(P):
    # Hisil et al. dbl-2008-hwcd, a = -1.
    X1, Y1, _T1, Z1 = P
    A = X1 * X1 % _q
    B = Y1 * Y1 % _q
    C = 2 * Z1 * Z1 % _q
    D = (-A) % _q
    E = ((X1 + Y1) * (X1 + Y1) - A - B) % _q
    G = (D + B) % _q
    F = (G - C) % _q
    H = (D - B) % _q
    return (E * F % _q, G * H % _q, E * H % _q, F * G % _q)


def _scalarmult(P, e):
    """Affine point P times scalar e, via extended coordinates
    (one inversion per multiplication instead of one per
    addition). Iterative double-and-add, LSB first."""
    e %= _L
    R = (0, 1, 0, 1)  # identity in extended coordinates
    Q = _to_extended(P)
    while e:
        if e & 1:
            R = _add_extended(R, Q)
        Q = _dbl_extended(Q)
        e >>= 1
    return _from_extended(R)


def _hint(m):
    h = hashlib.sha512(m).digest()
    return int.from_bytes(h, "little")


def _clamp(h):
    a = 2 ** 254 + sum(2 ** i * ((h[i // 8] >> (i % 8)) & 1)
                       for i in range(3, 254))
    return a


def public_key_from_private(priv):
    """Raw 32-byte public key for a raw 32-byte private key."""
    if len(priv) != 32:
        raise ValueError("private key must be 32 bytes")
    h = hashlib.sha512(priv).digest()
    a = _clamp(h)
    return _encode_point(_scalarmult(_B, a))


def sign(priv, msg):
    """Deterministic RFC 8032 signature (64 raw bytes)."""
    if len(priv) != 32:
        raise ValueError("private key must be 32 bytes")
    h = hashlib.sha512(priv).digest()
    a = _clamp(h)
    prefix = h[32:]
    r = _hint(prefix + msg) % _L
    R = _scalarmult(_B, r)
    R_enc = _encode_point(R)
    A_enc = public_key_from_private(priv)
    S = (r + _hint(R_enc + A_enc + msg) * a) % _L
    return R_enc + S.to_bytes(32, "little")


def verify(pub, msg, sig):
    """True iff `sig` (64 raw bytes) is a valid Ed25519
    signature on `msg` under `pub` (32 raw bytes). Never
    raises on malformed input."""
    try:
        if len(pub) != 32 or len(sig) != 64:
            return False
        S = int.from_bytes(sig[32:], "little")
        if S >= _L:
            return False
        A = _decode_point(pub)
        R = _decode_point(sig[:32])
        h = _hint(sig[:32] + pub + msg) % _L
        SB = _scalarmult(_B, S)
        hA = _scalarmult(A, h)
        lhs = _from_extended(
            _add_extended(_to_extended(R), _to_extended(hA)))
        return SB == lhs
    except Exception:
        return False
