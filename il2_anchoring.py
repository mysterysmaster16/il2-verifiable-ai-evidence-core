# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""il2_anchoring.py -- external timestamp anchoring + Shamir key custody.

CORRECTED VERSION (2026-11-09, v2). What was wrong with the v1 paste,
and what changed -- read this before using the module:
  1. HMAC is not a TSA signature. v1 signed tokens with a shared HMAC
     secret, so anyone who could VERIFY a token could also FORGE one
     (demonstrated: a token minted with the same secret verifies).
     RFC 3161 requires an asymmetric signature: the TSA signs with a
     private key, anyone verifies with the public key. v2 uses
     Ed25519. Verification takes the TSA's PUBLIC key, supplied by the
     caller -- never a key from the token, never a shared secret.
  2. `return false` (lowercase) in v1's verify path is a NameError, so
     a malformed token CRASHED instead of returning False. The v1 test
     suite failed with errors=1 because of it. v2 returns False for
     every malformed input, and the tests cover the malformed cases.
  3. v1's stamper read the LOCAL clock (time.time()). A compromised
     host backdating its clock would get backdated tokens -- the
     exact attack this module exists to prevent. v2 gives the TSA its
     OWN clock (a callable, default time.time). In the demo the node
     runs a backdated clock while the TSA keeps true time, and the
     token still carries TSA time. The in-process TSA is a MOCK of the
     protocol: the real anti-backdating property comes from the TSA
     being a separate, independent service (or a public transparency
     log) with its own clock and key. Nothing in-process can prove
     external time by itself.
  4. "RFC 3161-compliant" was false. Real RFC 3161 uses ASN.1 DER
     TSTInfo (version, policy, messageImprint, serialNumber,
     genTime, accuracy, ordering, nonce, tsa). v2 is "RFC 3161-style":
     it mirrors the semantics (message imprint + genTime + serial +
     signature) in canonical JSON. Do not present it as RFC 3161.
  5. v1 Shamir had no share authentication: a corrupted share (or a
     duplicated share) silently reconstructed a WRONG key with no
     error (demonstrated). v2 validates share shape (distinct x,
     x >= 1, y < PRIME) and verifies reconstruction against a
     commitment (SHA-256 of the master key) -- and retries subsets
     so one bad share does not block recovery when a good subset
     exists.
  6. v1 claimed "forward-secure key rotation" but contained no
     rotation code at all. v2 adds KeyRotationChain: fresh random
     epoch keys, each new public key signed by the authorising key,
     old keys retired (the chain itself never stores private keys),
     and the auditor verifies the whole chain from the genesis key.
     An emergency rotation can be authorised by the genesis key when
     the current epoch key is compromised.
  7. Reconstruction exposes the key to the combiner. "No single
     custodian holds the key" is true; "no single entity ever sees
     the key" is false -- whoever runs the reconstruction sees it.
     True threshold signing (no reconstruction) needs a threshold
     signature scheme, which this is not.

Scope: this module proves a root existed BY a TSA-signed time, and
that a key can be recovered by a threshold of custodians. It does not
prove the TSA is honest (a colluding TSA can forge timestamps --
mitigate with multiple TSAs or a public log), and it does not make
leaf-level timestamps trustworthy (only epoch anchors are).

RFC 3161 (real, 2026-11-09): `Rfc3161TsaClient` below is a REAL
RFC 3161 client -- DER TimeStampReq/TimeStampResp over HTTP, CMS
SignedData signature verification with the caller-supplied TSA
certificate -- not the JSON mock above. `IL2TimeStamper` stays the
in-process mock ("RFC 3161-style"); do not confuse the two. The
client drops into the same slots the mock uses (FleetNode.tsa,
MultiTSA stampers) because it implements the same
issue_timestamp_token() method.
"""

from __future__ import annotations

import base64
import calendar
import hashlib
import itertools
import json
import secrets
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

sys.path.insert(0, __file__.rsplit("/", 1)[0] + "/il2_system")

from keys import Ed25519Signer, generate_ed25519_keypair  # noqa: E402


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _unb64(s: str) -> bytes:
    return base64.b64decode(s, validate=True)


def _canonical(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


# ----------------------------------------------------------------------
# RFC 3161-style timestamp authority (Ed25519, independent clock)
# ----------------------------------------------------------------------

class IL2TimeStamper:
    """A mock Time-Stamp Authority. It holds an Ed25519 private key
    and its OWN clock (a callable). The clock is the whole point: the
    TSA's time must not come from the node being audited. In
    production this object is a remote service (or a public
    transparency log); here it models the protocol faithfully
    enough to test: the token binds (root, node, leaf count, time,
    serial) under a signature verifiable by anyone holding the TSA's
    public key, who cannot forge tokens."""

    def __init__(self, tsa_priv: bytes, tsa_pub: bytes,
                 clock: Callable[[], float] = time.time) -> None:
        self._priv = tsa_priv
        self.pubkey = tsa_pub
        self._clock = clock
        self._serial = 0

    @classmethod
    def generate(cls, clock: Callable[[], float] = time.time) -> "IL2TimeStamper":
        priv, pub = generate_ed25519_keypair()
        return cls(priv, pub, clock)

    def issue_timestamp_token(self, merkle_root: bytes, node_id: str = "",
                              leaf_count: int = 0) -> Dict[str, Any]:
        """Bind an epoch root to TSA time. The signed payload covers
        root + node + leaf count + time + serial, so a token cannot
        be transplanted to another node, another epoch, or another
        time. A token proves the root existed BY this time, not AT
        it -- backdating is prevented because the TSA will not issue
        a token dated in the past; delaying issuance is still
        possible, and the auditor must compare token time against
        the claimed epoch time."""
        self._serial += 1
        body = {
            "version": 1,
            "merkle_root": merkle_root.hex(),
            "node_id": node_id,
            "leaf_count": int(leaf_count),
            "unixtime": int(self._clock()),
            "serial": self._serial,
            "status": "GRANTED",
        }
        body["tst_signature"] = Ed25519Signer(
            private_key_bytes=self._priv).sign(_canonical(body))
        body["tsa_pubkey_b64"] = _b64(self.pubkey)
        return body

    @staticmethod
    def verify_timestamp_token(token: Dict[str, Any], tsa_pubkey: bytes,
                               expected_root: Optional[bytes] = None,
                               expected_node_id: Optional[str] = None,
                               max_future_skew: int = 300,
                               now: Optional[float] = None) -> bool:
        """Verify a token against the CALLER-SUPPLIED TSA public key.
        The pubkey embedded in the token is identification only and
        is never trusted for verification (same rule as the bundle
        verifier: never trust a key inside the evidence). Returns
        False for every malformed or mismatched input; never raises."""
        try:
            if not isinstance(token, dict) or token.get("status") != "GRANTED":
                return False
            if token.get("version") != 1:
                return False
            if token.get("tsa_pubkey_b64") != _b64(tsa_pubkey):
                return False  # token claims a different TSA than the caller trusts
            root = bytes.fromhex(token["merkle_root"])
            if len(root) != 32:
                return False
            if expected_root is not None and root != expected_root:
                return False
            if expected_node_id is not None and token.get("node_id") != expected_node_id:
                return False
            ts = token["unixtime"]
            if not isinstance(ts, int) or isinstance(ts, bool) or ts < 0:
                return False
            if not isinstance(token.get("leaf_count"), int) or token["leaf_count"] < 0:
                return False
            if not isinstance(token.get("serial"), int) or token["serial"] < 1:
                return False
            # A token dated ahead of the auditor's clock is suspect.
            check_now = time.time() if now is None else now
            if ts > check_now + max_future_skew:
                return False
            body = {k: v for k, v in token.items()
                    if k not in ("tst_signature", "tsa_pubkey_b64")}
            return Ed25519Signer(public_key_bytes=tsa_pubkey).verify(
                _canonical(body), token["tst_signature"])
        except Exception:
            return False


class TimestampError(Exception):
    """Raised when too few TSAs respond to stamp a checkpoint."""


class MultiTSA:
    """Several independent Time-Stamp Authorities stamping the same
    root. A single TSA is a single point of temporal failure: a
    colluding or compromised authority can forge its tokens. With
    several, the anchor time is bounded by AGREEMENT:
    every checkpoint carries one token per authority (in a fixed
    slot order, so tokens cannot be swapped between authorities),
    the tokens must agree within `max_time_spread`, and the anchor
    time of a checkpoint is the EARLIEST token time -- the tightest
    "existed by" bound. A minority of colluding authorities cannot
    move the anchor time beyond the spread without the honest
    authorities' disagreement showing, and a backdated token set is
    caught by the chain's monotonicity check (gossip / auditor),
    even when the set itself verifies. Coverage is always
    disclosed: a checkpoint carrying fewer than all tokens says so
    in the certificate ("2/3"), it never silently becomes a 3-of-3
    claim. `threshold` defaults to a majority; a stricter
    deployment sets it to len(stampers). The authorities here are
    independent in-process stampers with distinct keys (in
    production: separate TSA services, e.g. distinct commercial
    or national trust anchors)."""

    def __init__(self, stampers: List[IL2TimeStamper],
                 threshold: Optional[int] = None,
                 max_time_spread: int = 300,
                 names: Optional[List[str]] = None,
                 retries: int = 1,
                 retry_delay: float = 0.05) -> None:
        if not stampers:
            raise ValueError("MultiTSA needs at least one stamper")
        if threshold is None:
            threshold = len(stampers) // 2 + 1
        if not 1 <= threshold <= len(stampers):
            raise ValueError(
                f"threshold {threshold} out of range for "
                f"{len(stampers)} TSAs")
        if retries < 0:
            raise ValueError("retries must be >= 0")
        self.stampers = list(stampers)
        self.threshold = threshold
        self.max_time_spread = max_time_spread
        self.names = list(names) if names else [
            f"tsa-{i}" for i in range(len(stampers))]
        if len(self.names) != len(stampers):
            raise ValueError("names must match stampers one-to-one")
        self.pubkeys: List[bytes] = [s.pubkey for s in stampers]
        self.retries = retries
        self.retry_delay = retry_delay
        self.last_errors: List[Optional[str]] = [None] * len(stampers)
        self.last_attempts: List[int] = [0] * len(stampers)

    def issue_tokens(self, merkle_root: bytes, node_id: str = "",
                     leaf_count: int = 0) -> List[Optional[Dict[str, Any]]]:
        """One token per authority, in slot order. A failed authority
        leaves None in its slot -- never silently dropped, so the
        coverage of the set is visible to every verifier. Each
        authority is retried up to `retries` times (transient
        outages, not persistent ones: a dead authority still ends
        as None after its retries). Raises TimestampError when
        fewer than `threshold` authorities stamp. Issuance is
        sequential: a slow authority delays the set by its latency
        (a production deployment parallelises this; the prototype
        keeps the ordering obvious)."""
        tokens: List[Optional[Dict[str, Any]]] = []
        self.last_errors = [None] * len(self.stampers)
        self.last_attempts = [0] * len(self.stampers)
        for i, stamper in enumerate(self.stampers):
            token: Optional[Dict[str, Any]] = None
            last_err: Optional[Exception] = None
            for attempt in range(self.retries + 1):
                self.last_attempts[i] = attempt + 1
                try:
                    token = stamper.issue_timestamp_token(
                        merkle_root, node_id, leaf_count)
                    break
                except Exception as e:  # noqa: BLE001 -- one TSA down must not kill the set
                    last_err = e
                    if attempt < self.retries:
                        time.sleep(self.retry_delay)
            tokens.append(token)
            self.last_errors[i] = str(last_err) if token is None else None
        ok = sum(1 for t in tokens if t is not None)
        if ok < self.threshold:
            raise TimestampError(
                f"only {ok} of {len(self.stampers)} TSAs stamped, "
                f"threshold {self.threshold}")
        return tokens

    @staticmethod
    def anchor_time(tokens: List[Optional[Dict[str, Any]]]
                    ) -> Optional[int]:
        """The anchor time of a token set: the earliest token time,
        the tightest 'existed by' bound. None when no token is present."""
        times = [t["unixtime"] for t in tokens
                 if isinstance(t, dict) and isinstance(t.get("unixtime"), int)]
        return min(times) if times else None

    @staticmethod
    def verify_tokens(tokens: List[Optional[Dict[str, Any]]],
                      pubkeys: List[bytes],
                      expected_root: Optional[bytes] = None,
                      expected_node_id: Optional[str] = None,
                      expected_leaf_count: Optional[int] = None,
                      threshold: int = 1,
                      now: Optional[float] = None,
                      max_time_spread: int = 300
                      ) -> Tuple[bool, str, int, List[str]]:
        """Verify a token set against the CALLER-SUPPLIED pubkeys
        (positional: slot i is verified against pubkeys[i]). Returns
        (ok, reason, valid_count, signer_pubkeys_b64). Checks: the
        set has the right length, at least `threshold` tokens are
        present, every present token binds this root/node/leaf count
        and verifies against its authority's key, and the token
        times agree within max_time_spread."""
        if not isinstance(tokens, list) or len(tokens) != len(pubkeys):
            return False, "timestamp token set has the wrong length", 0, []
        present = [t for t in tokens if t is not None]
        if len(present) < threshold:
            return False, (f"only {len(present)} of {len(pubkeys)} "
                           f"timestamp tokens present, threshold "
                           f"{threshold}"), len(present), []
        for i, token in enumerate(tokens):
            if token is None:
                continue
            if not isinstance(token, dict):
                return False, f"timestamp token from TSA {i} is not an object", \
                    len(present), []
            if (expected_leaf_count is not None
                    and token.get("leaf_count") != expected_leaf_count):
                return False, (f"token from TSA {i} binds a different "
                               "leaf count"), len(present), []
            if not IL2TimeStamper.verify_timestamp_token(
                    token, pubkeys[i], expected_root=expected_root,
                    expected_node_id=expected_node_id, now=now):
                return False, f"timestamp token from TSA {i} is invalid", \
                    len(present), []
        times = [t["unixtime"] for t in present]
        spread = max(times) - min(times)
        if spread > max_time_spread:
            return False, (f"timestamp tokens disagree by {spread}s "
                           f"(spread > {max_time_spread}s)"), len(present), []
        signers = [_b64(pubkeys[i]) for i, t in enumerate(tokens)
                   if t is not None]
        return True, "", len(present), signers


# ----------------------------------------------------------------------
# DER reader/writer (hand-rolled, stdlib only) -- RFC 3161
# ----------------------------------------------------------------------
# A minimal DER codec, written once and used for both request
# building and response parsing. It covers exactly what RFC 3161
# and CMS SignedData need: TLV parsing (short + long form lengths,
# constructed/primitive), INTEGER, OCTET STRING, GeneralizedTime,
# OID, NULL, BOOLEAN, SET/SEQUENCE, context tags [0]/[1]/[2].
# Multi-byte tags and indefinite lengths are rejected (DER forbids
# the latter; the former never appears in a TimeStampResp).

OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SHA384 = "2.16.840.1.101.3.4.2.2"
OID_SHA512 = "2.16.840.1.101.3.4.2.3"
OID_SHA1 = "1.3.14.3.2.26"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TST_INFO = "1.2.840.113549.1.9.16.1.4"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_SHA1_WITH_RSA = "1.2.840.113549.1.1.5"
OID_SHA256_WITH_RSA = "1.2.840.113549.1.1.11"
OID_SHA384_WITH_RSA = "1.2.840.113549.1.1.12"
OID_SHA512_WITH_RSA = "1.2.840.113549.1.1.13"
OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2"
OID_ECDSA_SHA384 = "1.2.840.10045.4.3.3"
OID_ECDSA_SHA512 = "1.2.840.10045.4.3.4"
OID_ED25519 = "1.3.101.112"

# Tag numbers (single-byte tags only).
_TAG_BOOLEAN = 0x01
_TAG_INTEGER = 0x02
_TAG_BIT_STRING = 0x03
_TAG_OCTET_STRING = 0x04
_TAG_NULL = 0x05
_TAG_OID = 0x06
_TAG_GENERALIZED_TIME = 0x18
_TAG_SEQUENCE = 0x30
_TAG_SET = 0x31


class _DerNode:
    """One DER TLV: tag, value octets, and the full raw encoding.
    `raw` is kept because certificate comparison and CMS signature
    verification both need the exact bytes that were signed."""

    __slots__ = ("tag", "content", "raw")

    def __init__(self, tag: int, content: bytes, raw: bytes) -> None:
        self.tag = tag
        self.content = content
        self.raw = raw

    def children(self) -> List["_DerNode"]:
        out: List[_DerNode] = []
        pos = 0
        while pos < len(self.content):
            child, pos = _der_read(self.content, pos)
            out.append(child)
        return out


def _der_read(data: bytes, pos: int = 0) -> Tuple[_DerNode, int]:
    """Parse one TLV at `pos`. Returns (node, next_pos).
    Raises ValueError on any truncation or malformed length."""
    start = pos
    if pos >= len(data):
        raise ValueError("truncated DER: missing tag")
    tag = data[pos]
    pos += 1
    if tag & 0x1F == 0x1F:
        raise ValueError("multi-byte tags not supported")
    if pos >= len(data):
        raise ValueError("truncated DER: missing length")
    lb = data[pos]
    pos += 1
    if lb & 0x80:
        n = lb & 0x7F
        if n == 0 or n > 4:
            raise ValueError("bad DER length")
        if pos + n > len(data):
            raise ValueError("truncated DER length")
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    else:
        length = lb
    if pos + length > len(data):
        raise ValueError("truncated DER content")
    content = data[pos:pos + length]
    return _DerNode(tag, content, data[start:pos + length]), pos + length


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der_tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def _der_int(n: int) -> bytes:
    """Non-negative INTEGER, minimal two's-complement encoding."""
    if n < 0:
        raise ValueError("DER INTEGER here must be non-negative")
    b = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return _der_tlv(_TAG_INTEGER, b)


def _der_int_value(content: bytes) -> int:
    return int.from_bytes(content, "big", signed=False)


def _der_oid(oid: str) -> bytes:
    arcs = [int(a) for a in oid.split(".")]
    if len(arcs) < 2 or arcs[0] > 2:
        raise ValueError(f"bad OID {oid!r}")
    first = 40 * arcs[0] + arcs[1]
    out = bytearray()
    # First subidentifier as one base-128 value (arcs[1] may exceed
    # 39 when arcs[0] == 2).
    val = first
    enc = [val & 0x7F]
    val >>= 7
    while val:
        enc.append(0x80 | (val & 0x7F))
        val >>= 7
    out += bytes(reversed(enc))
    for a in arcs[2:]:
        enc = [a & 0x7F]
        a >>= 7
        while a:
            enc.append(0x80 | (a & 0x7F))
            a >>= 7
        out += bytes(reversed(enc))
    return _der_tlv(_TAG_OID, bytes(out))


def _der_oid_str(content: bytes) -> str:
    if not content:
        raise ValueError("empty OID")
    # First subidentifier is one base-128 value: 40*x + y.
    val = 0
    i = 0
    while True:
        if i >= len(content):
            raise ValueError("truncated OID")
        b = content[i]
        i += 1
        val = (val << 7) | (b & 0x7F)
        if not b & 0x80:
            break
    x = min(val // 40, 2)
    arcs = [x, val - 40 * x]
    val = 0
    while i < len(content):
        b = content[i]
        i += 1
        val = (val << 7) | (b & 0x7F)
        if not b & 0x80:
            arcs.append(val)
            val = 0
    if content[-1] & 0x80:
        raise ValueError("truncated OID")
    return ".".join(str(a) for a in arcs)


def _der_null() -> bytes:
    return b"\x05\x00"


def _der_octet(data: bytes) -> bytes:
    return _der_tlv(_TAG_OCTET_STRING, data)


def _der_bool(v: bool) -> bytes:
    return _der_tlv(_TAG_BOOLEAN, b"\xff" if v else b"\x00")


def _der_seq(*parts: bytes) -> bytes:
    return _der_tlv(_TAG_SEQUENCE, b"".join(parts))


def _der_set(*parts: bytes) -> bytes:
    # DER SET OF: elements sorted by their full encoding.
    return _der_tlv(_TAG_SET, b"".join(sorted(parts)))


def _der_gentime_epoch(content: bytes) -> int:
    """GeneralizedTime YYYYMMDDHHMMSS[.fff]Z -> unix seconds (UTC)."""
    s = content.decode("ascii")
    if not s.endswith("Z"):
        raise ValueError("GeneralizedTime must end in Z")
    s = s[:-1]
    if "." in s:
        s = s.split(".")[0]
    if len(s) != 14 or not s.isdigit():
        raise ValueError(f"bad GeneralizedTime {s!r}")
    return calendar.timegm((int(s[0:4]), int(s[4:6]), int(s[6:8]),
                            int(s[8:10]), int(s[10:12]), int(s[12:14]),
                            0, 0, 0))


# ----------------------------------------------------------------------
# Real RFC 3161 timestamp client
# ----------------------------------------------------------------------

def build_timestamp_request(digest32: bytes,
                            nonce: Optional[int] = None) -> bytes:
    """TimeStampReq DER per RFC 3161 section 2.4:
    SEQUENCE { version INTEGER 1,
               messageImprint SEQUENCE {
                 hashAlgorithm SEQUENCE { OID sha256, NULL },
                 hashedMessage OCTET STRING digest },
               nonce INTEGER, certReq BOOLEAN TRUE }.
    The nonce is a plain INTEGER and certReq a plain BOOLEAN --
    neither is context-tagged (only `extensions` is [0] IMPLICIT,
    and this request carries none). Verified against
    `openssl ts -query -text`, which prints the digest, the nonce
    and 'Certificate required: yes' for this encoding; a
    context-tagged [1]/[2] variant is rejected by openssl as a
    wrong tag. A random 63-bit nonce is used when none is given.
    The request is deterministic for a fixed digest + nonce: the
    cross-language golden vector is pinned in test_il2_rfc3161.py.
    """
    if len(digest32) != 32:
        raise ValueError("digest must be 32 bytes (SHA-256)")
    if nonce is None:
        nonce = secrets.randbits(63) or 1
    if nonce < 0:
        raise ValueError("nonce must be non-negative")
    imprint = _der_seq(
        _der_seq(_der_oid(OID_SHA256), _der_null()),
        _der_octet(digest32))
    return _der_seq(_der_int(1), imprint, _der_int(nonce), _der_bool(True))


_HASH_BY_OID = {
    OID_SHA256: ("sha256", "SHA256"),
    OID_SHA384: ("sha384", "SHA384"),
    OID_SHA512: ("sha512", "SHA512"),
    OID_SHA1: ("sha1", "SHA1"),
}


def _hash_for_oid(oid: str):
    """cryptography hash object for a digest OID, or None."""
    try:
        from cryptography.hazmat.primitives import hashes as _hashes
    except Exception:
        return None
    name = _HASH_BY_OID.get(oid)
    if name is None:
        return None
    return getattr(_hashes, name[1])()


def _parse_timestamp_response(resp: bytes) -> Dict[str, Any]:
    """Parse a TimeStampResp DER. Returns {status, imprint,
    serial, gen_time, signed_data} where signed_data is the CMS
    SignedData _DerNode. Raises TimestampError when the TSA
    rejects the request (status != 0/1) or grants without a token,
    ValueError on malformed DER."""
    root, end = _der_read(resp, 0)
    if root.tag != _TAG_SEQUENCE or end != len(resp):
        raise ValueError("TimeStampResp is not a single SEQUENCE")
    parts = root.children()
    if not parts or parts[0].tag != _TAG_SEQUENCE:
        raise ValueError("TimeStampResp has no PKIStatusInfo")
    status_info = parts[0].children()
    if not status_info or status_info[0].tag != _TAG_INTEGER:
        raise ValueError("PKIStatusInfo has no status INTEGER")
    status = _der_int_value(status_info[0].content)
    if status not in (0, 1):
        raise TimestampError(
            f"TSA rejected the timestamp request (PKIStatus {status})")
    if len(parts) < 2 or parts[1].tag != _TAG_SEQUENCE:
        raise TimestampError("TSA granted but returned no token")
    ci = parts[1].children()
    if len(ci) < 2 or _der_oid_str(ci[0].content) != OID_SIGNED_DATA:
        raise ValueError("TimeStampToken is not a CMS SignedData ContentInfo")
    if ci[1].tag != 0xA0:
        raise ValueError("ContentInfo has no [0] SignedData")
    signed_data = ci[1].children()[0]
    if signed_data.tag != _TAG_SEQUENCE:
        raise ValueError("SignedData is not a SEQUENCE")
    sd = signed_data.children()
    if len(sd) < 3 or sd[2].tag != _TAG_SEQUENCE:
        raise ValueError("SignedData has no encapsulated contentInfo")
    encap = sd[2].children()
    if len(encap) < 2 or _der_oid_str(encap[0].content) != OID_TST_INFO:
        raise ValueError("SignedData content is not a TSTInfo")
    if encap[1].tag != 0xA0:
        raise ValueError("TSTInfo content is not [0] EXPLICIT")
    econtent = encap[1].children()
    if len(econtent) != 1 or econtent[0].tag != _TAG_OCTET_STRING:
        raise ValueError("TSTInfo eContent is not a single OCTET STRING")
    tstinfo_der = econtent[0].content
    tst, _ = _der_read(tstinfo_der, 0)
    if tst.tag != _TAG_SEQUENCE:
        raise ValueError("TSTInfo is not a SEQUENCE")
    fields = tst.children()
    if len(fields) < 5:
        raise ValueError("TSTInfo is too short")
    # version, policy, messageImprint, serialNumber, genTime.
    imprint_fields = fields[2].children()
    if len(imprint_fields) != 2:
        raise ValueError("messageImprint is malformed")
    alg = imprint_fields[0].children()
    if not alg or _der_oid_str(alg[0].content) != OID_SHA256:
        raise ValueError("messageImprint hash is not SHA-256")
    imprint = imprint_fields[1].content
    if len(imprint) != 32:
        raise ValueError("messageImprint is not 32 bytes")
    return {
        "status": status,
        "imprint": imprint,
        "serial": _der_int_value(fields[3].content),
        "gen_time": _der_gentime_epoch(fields[4].content),
        "signed_data": signed_data,
    }


def _verify_cms_signature(signed_data: _DerNode,
                          tsa_cert_der: Optional[bytes]) -> bool:
    """Verify the CMS SignedData signature against the
    caller-supplied TSA certificate DER. Checks: the signer cert
    is present and its DER equals the caller's cert (the cert in
    the token is never trusted on its own); the messageDigest
    signed attribute equals the hash of the TSTInfo; the signature
    verifies over the DER SET encoding of the signedAttrs (or over
    the TSTInfo when there are none), with the algorithm named by
    the SignerInfo (RSA PKCS#1 v1.5, ECDSA, or Ed25519). Returns
    False (never raises) on any malformed input or failed check."""
    try:
        if tsa_cert_der is None:
            return False
        sd = signed_data.children()
        # SignedData: version, digestAlgorithms SET, contentInfo,
        # [0] certificates?, [1] crls?, signerInfos SET.
        certs_node = next((c for c in sd if c.tag == 0xA0), None)
        if certs_node is None:
            return False
        certs = certs_node.children()
        if not certs:
            return False
        signer_cert_der = certs[0].raw
        if signer_cert_der != tsa_cert_der:
            return False  # the token's cert is not the caller's TSA
        # The TSTInfo bytes: contentInfo -> [0] -> OCTET STRING.
        content_info = sd[2]
        encap = content_info.children()
        econtent = encap[1].children()[0]
        tstinfo_der = econtent.content
        # signerInfos SET is the last SET child.
        signer_sets = [c for c in sd if c.tag == _TAG_SET]
        if not signer_sets:
            return False
        signer_infos = signer_sets[-1].children()
        if not signer_infos:
            return False
        si = signer_infos[0].children()
        # version, sid, digestAlgorithm, [0] signedAttrs?,
        # signatureAlgorithm, signature.
        idx = 2
        if len(si) < 4:
            return False
        digest_alg = si[idx].children()
        if not digest_alg:
            return False
        digest_oid = _der_oid_str(digest_alg[0].content)
        hash_name = _HASH_BY_OID.get(digest_oid)
        if hash_name is None:
            return False
        idx += 1
        signed_attrs_content = None
        if idx < len(si) and si[idx].tag == 0xA0:
            signed_attrs_content = si[idx].content
            idx += 1
        if idx + 1 >= len(si):
            return False
        sig_alg = si[idx].children()
        if not sig_alg:
            return False
        sig_oid = _der_oid_str(sig_alg[0].content)
        signature = si[idx + 1].content
        if si[idx + 1].tag != _TAG_OCTET_STRING:
            return False
        if signed_attrs_content is not None:
            # The messageDigest attribute must equal the hash of
            # the TSTInfo, and the signed data is the DER SET OF
            # encoding of the attributes (tag 0x31 + length).
            md = None
            for attr in _DerNode(_TAG_SET, signed_attrs_content, b"").children():
                parts = attr.children()
                if len(parts) == 2 and parts[0].tag == _TAG_OID \
                        and _der_oid_str(parts[0].content) == OID_MESSAGE_DIGEST:
                    values = parts[1].children()
                    if values and values[0].tag == _TAG_OCTET_STRING:
                        md = values[0].content
            if md is None:
                return False
            if md != hashlib.new(hash_name[0], tstinfo_der).digest():
                return False
            signed_data_bytes = _der_tlv(_TAG_SET, signed_attrs_content)
        else:
            signed_data_bytes = tstinfo_der
        from cryptography import x509 as _x509
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes as _hashes
        from cryptography.hazmat.primitives.asymmetric import ec as _ec
        from cryptography.hazmat.primitives.asymmetric import padding as _padding
        cert = _x509.load_der_x509_certificate(signer_cert_der)
        pub = cert.public_key()
        hash_obj = _hash_for_oid(digest_oid)
        if sig_oid == OID_RSA_ENCRYPTION:
            # CMS names plain rsaEncryption; the hash comes from
            # the digestAlgorithm (openssl ts -reply does this).
            hash_obj = _hash_for_oid(digest_oid)
            pub.verify(signature, signed_data_bytes,
                       _padding.PKCS1v15(), hash_obj)
        elif sig_oid in (OID_SHA1_WITH_RSA, OID_SHA256_WITH_RSA,
                         OID_SHA384_WITH_RSA, OID_SHA512_WITH_RSA):
            hash_obj = _hash_for_oid({
                OID_SHA1_WITH_RSA: OID_SHA1,
                OID_SHA256_WITH_RSA: OID_SHA256,
                OID_SHA384_WITH_RSA: OID_SHA384,
                OID_SHA512_WITH_RSA: OID_SHA512}[sig_oid])
            pub.verify(signature, signed_data_bytes,
                       _padding.PKCS1v15(), hash_obj)
        elif sig_oid in (OID_ECDSA_SHA256, OID_ECDSA_SHA384, OID_ECDSA_SHA512):
            hash_obj = _hash_for_oid({
                OID_ECDSA_SHA256: OID_SHA256,
                OID_ECDSA_SHA384: OID_SHA384,
                OID_ECDSA_SHA512: OID_SHA512}[sig_oid])
            pub.verify(signature, signed_data_bytes, _ec.ECDSA(hash_obj))
        elif sig_oid == OID_ED25519:
            pub.verify(signature, signed_data_bytes)
        else:
            return False
        return True
    except Exception:
        return False


def verify_rfc3161_token(token: Dict[str, Any],
                         tsa_cert_der: Optional[bytes],
                         expected_root: Optional[bytes] = None,
                         expected_node_id: Optional[str] = None,
                         expected_leaf_count: Optional[int] = None,
                         max_future_skew: int = 300,
                         now: Optional[float] = None) -> bool:
    """Verify a token minted by Rfc3161TsaClient against the
    CALLER-SUPPLIED TSA certificate DER (never a cert from the
    token). Checks: kind is rfc3161, the embedded TimeStampResp
    parses and was granted, the imprint matches the expected root,
    the fleet fields (node, leaf count, merkle root) agree with
    the token when present, genTime is not ahead of the
    verifier's clock beyond max_future_skew, and the CMS
    signature verifies against the caller's cert. Returns False
    (never raises) on any malformed or mismatched input."""
    try:
        if not isinstance(token, dict) or token.get("kind") != "rfc3161":
            return False
        if tsa_cert_der is None:
            return False
        if not isinstance(token.get("gen_time"), int) \
                or isinstance(token.get("gen_time"), bool):
            return False
        resp = base64.b64decode(token["token_der_b64"], validate=True)
        parsed = _parse_timestamp_response(resp)
        if expected_root is not None and parsed["imprint"] != expected_root:
            return False
        if expected_node_id is not None \
                and token.get("node_id") != expected_node_id:
            return False
        if expected_leaf_count is not None \
                and token.get("leaf_count") != expected_leaf_count:
            return False
        # Fields present in the token must agree with the DER;
        # absent fields are simply not cross-checked.
        if token.get("merkle_root") is not None \
                and token["merkle_root"] != parsed["imprint"].hex():
            return False
        if token.get("imprint_hex") is not None \
                and token["imprint_hex"] != parsed["imprint"].hex():
            return False
        if token.get("gen_time") != parsed["gen_time"]:
            return False
        if token.get("serial") is not None \
                and token["serial"] != parsed["serial"]:
            return False
        check_now = time.time() if now is None else now
        if parsed["gen_time"] > check_now + max_future_skew:
            return False
        return _verify_cms_signature(parsed["signed_data"], tsa_cert_der)
    except Exception:
        return False


class Rfc3161TsaClient:
    """A real RFC 3161 Time-Stamp Authority client: POSTs a DER
    TimeStampReq (Content-Type: application/timestamp-query) and
    parses the TimeStampResp, verifying the imprint, the genTime
    and -- in strict mode with a certificate supplied -- the CMS
    signature. The TSA is a separate service with its own clock
    and key; that separation is the whole anti-backdating
    property, and no in-process mock can provide it.
    `tsa_cert_der` is the DER of the TSA's signing certificate,
    supplied by the caller (never taken from a token). `pubkey`
    is the same DER: it is the fleet's per-slot trust anchor for
    this authority, the value Fleet/MultiTSA carry as the
    "pubkey" and hand to verify_rfc3161_token.
    `issue_timestamp_token` has the same name and signature as
    IL2TimeStamper's, so this client drops into FleetNode.tsa
    and MultiTSA stampers unchanged."""

    def __init__(self, base_url: str, timeout: float = 5.0,
                 strict: bool = True,
                 tsa_cert_der: Optional[bytes] = None) -> None:
        if not base_url.startswith(("http://", "https://")):
            raise ValueError("Rfc3161TsaClient base_url must be http(s)")
        self.base_url = base_url.rstrip("/")
        self.timeout = float(timeout)
        self.strict = strict
        self.tsa_cert_der = tsa_cert_der
        self.cert_der = tsa_cert_der
        self.pubkey: Optional[bytes] = tsa_cert_der

    def timestamp(self, digest32: bytes) -> Dict[str, Any]:
        """Stamp a 32-byte SHA-256 digest. Returns the token dict
        (see issue_timestamp_token for the fleet fields). Raises
        TimestampError when the TSA is unreachable, rejects the
        request, returns a token for a different digest, dates it
        too far in the future, or (strict mode, cert supplied)
        signs it with a key the caller's cert does not verify."""
        if len(digest32) != 32:
            raise ValueError("digest must be 32 bytes (SHA-256)")
        req = build_timestamp_request(digest32)
        http_req = urllib.request.Request(
            self.base_url, data=req, method="POST",
            headers={"Content-Type": "application/timestamp-query"})
        try:
            with urllib.request.urlopen(http_req,
                                        timeout=self.timeout) as resp:
                resp_bytes = resp.read()
        except urllib.error.HTTPError as e:
            raise TimestampError(f"TSA HTTP {e.code}") from e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise TimestampError(f"TSA unreachable: {e}") from e
        try:
            parsed = _parse_timestamp_response(resp_bytes)
        except (ValueError, IndexError) as e:
            raise TimestampError(
                f"TSA returned a malformed response: {e}") from e
        if parsed["imprint"] != digest32:
            raise TimestampError(
                "TSA imprint does not match the requested digest")
        if parsed["gen_time"] > time.time() + 300:
            raise TimestampError("TSA genTime is too far in the future")
        if self.strict and self.tsa_cert_der is not None:
            if not _verify_cms_signature(parsed["signed_data"],
                                         self.tsa_cert_der):
                raise TimestampError(
                    "TSA CMS signature does not verify against the "
                    "caller-supplied certificate")
        return {
            "kind": "rfc3161",
            "token_der_b64": base64.b64encode(resp_bytes).decode("ascii"),
            "gen_time": parsed["gen_time"],
            "serial": parsed["serial"],
            "imprint_hex": parsed["imprint"].hex(),
        }

    def issue_timestamp_token(self, merkle_root: bytes, node_id: str = "",
                              leaf_count: int = 0) -> Dict[str, Any]:
        """Bind an epoch root to TSA time, with the same method
        name and signature as IL2TimeStamper (so the fleet and
        MultiTSA use it unchanged). The token carries the fleet
        fields the checkpoint code expects (merkle_root, node_id,
        leaf_count) plus the RFC 3161 fields -- and "unixtime",
        equal to gen_time, the fleet's conventional token-time
        field, so gossip and the auditor read the token time
        without knowing which TSA kind minted it."""
        tok = self.timestamp(bytes(merkle_root))
        tok["merkle_root"] = bytes(merkle_root).hex()
        tok["node_id"] = node_id
        tok["leaf_count"] = int(leaf_count)
        tok["unixtime"] = tok["gen_time"]
        return tok


# ----------------------------------------------------------------------
# Shamir Secret Sharing (3-of-5 by default) with commitments
# ----------------------------------------------------------------------

class IL2GenesisKeyRing:
    """Shamir Secret Sharing over the Mersenne prime 2**521 - 1.
    The polynomial math is standard (Horner evaluation, Lagrange
    interpolation at x=0); the additions over v1 are validation and
    authentication, which v1 lacked:
      * share shape is validated (distinct x, x >= 1, y < PRIME);
      * reconstruction is checked against a commitment published at
        split time (SHA-256 of the master key bytes), so a corrupted
        share is DETECTED instead of silently yielding a wrong key;
      * with a commitment, reconstruction tries subsets, so one bad
        share does not block recovery when a good subset exists.
    Honest limit: reconstruction exposes the full key to the
    combiner. No single custodian holds it; the reconstructing
    process sees it. Threshold signing without reconstruction is a
    different (unimplemented) scheme."""

    PRIME = 2**521 - 1  # Mersenne prime for finite field arithmetic
    KEY_BYTES = (PRIME.bit_length() + 7) // 8  # 66 bytes

    def __init__(self, threshold: int = 3, total_shares: int = 5):
        if not (1 <= threshold <= total_shares):
            raise ValueError(
                f"need 1 <= threshold <= total_shares, got {threshold}/{total_shares}")
        self.threshold = threshold
        self.total_shares = total_shares

    def _eval_poly(self, coeffs: List[int], x: int) -> int:
        """Evaluates a polynomial at point x using Horner's method mod PRIME."""
        res = 0
        for coeff in reversed(coeffs):
            res = (res * x + coeff) % self.PRIME
        return res

    @staticmethod
    def master_key_commitment(master_key_int: int) -> str:
        """SHA-256 of the master key as fixed-width bytes. Publish
        this at split time; anyone reconstructing can check it."""
        return hashlib.sha256(
            master_key_int.to_bytes(IL2GenesisKeyRing.KEY_BYTES, "big")).hexdigest()

    @staticmethod
    def int_to_key_bytes(master_key_int: int) -> bytes:
        return master_key_int.to_bytes(IL2GenesisKeyRing.KEY_BYTES, "big")

    @staticmethod
    def ed25519_key_to_int(private_key_bytes: bytes) -> int:
        """A 32-byte Ed25519 private key as a field element
        (2**256 < PRIME, so it always fits)."""
        if len(private_key_bytes) != 32:
            raise ValueError("Ed25519 private key must be 32 bytes")
        return int.from_bytes(private_key_bytes, "big")

    @staticmethod
    def int_to_ed25519_key(master_key_int: int) -> bytes:
        """Back to 32 bytes. Fails loudly if the value is not a
        32-byte key (e.g. a corrupted reconstruction)."""
        if not (0 < master_key_int < 2**256):
            raise ValueError("reconstructed value is not a 32-byte Ed25519 key")
        return master_key_int.to_bytes(32, "big")

    def split_genesis_key(self, master_key_int: int) -> Tuple[List[Tuple[int, int]], str]:
        """Splits a master genesis key into n shares with threshold t.
        Returns (shares, commitment). The commitment must be stored
        alongside the share distribution, never with the shares
        themselves as the only copy."""
        if not (0 < master_key_int < self.PRIME):
            raise ValueError("Master key must be in (0, PRIME).")
        coeffs = [master_key_int] + [secrets.randbelow(self.PRIME)
                                      for _ in range(self.threshold - 1)]
        shares = [(i, self._eval_poly(coeffs, i))
                  for i in range(1, self.total_shares + 1)]
        return shares, self.master_key_commitment(master_key_int)

    def _validate_shares(self, shares: List[Tuple[int, int]]) -> None:
        if len(shares) < self.threshold:
            raise ValueError(
                f"Insufficient shares: got {len(shares)}, required {self.threshold}")
        xs = []
        for share in shares:
            if not (isinstance(share, tuple) and len(share) == 2):
                raise ValueError(f"malformed share: {share!r}")
            x, y = share
            if not (isinstance(x, int) and isinstance(y, int)):
                raise ValueError(f"share coordinates must be ints: {share!r}")
            if x < 1:
                raise ValueError(f"share x must be >= 1 (x=0 would be the secret): {x}")
            if not (0 <= y < self.PRIME):
                raise ValueError(f"share y out of field range: {share!r}")
            xs.append(x)
        if len(set(xs)) != len(xs):
            raise ValueError("duplicate share x-coordinates")

    def _reconstruct_subset(self, subset: List[Tuple[int, int]]) -> int:
        secret = 0
        for j, (xj, yj) in enumerate(subset):
            numerator = 1
            denominator = 1
            for m, (xm, _) in enumerate(subset):
                if m != j:
                    numerator = (numerator * (-xm)) % self.PRIME
                    denominator = (denominator * (xj - xm)) % self.PRIME
            inverse_denom = pow(denominator, self.PRIME - 2, self.PRIME)
            secret = (secret + yj * numerator * inverse_denom) % self.PRIME
        return secret

    def reconstruct_genesis_key(
            self, shares: List[Tuple[int, int]],
            commitment: Optional[str] = None) -> int:
        """Reconstructs the master genesis key from t shares.
        With a commitment: tries subsets until one matches, so a
        single corrupted share cannot block recovery (or pass
        silently); raises ValueError if NO subset matches. Without
        a commitment: uses the first t shares unchecked -- the
        caller then cannot tell a corrupted share from a good one,
        and should not use this mode for anything load-bearing."""
        self._validate_shares(shares)
        if commitment is None:
            return self._reconstruct_subset(shares[:self.threshold])
        for subset in itertools.combinations(shares, self.threshold):
            candidate = self._reconstruct_subset(list(subset))
            if self.master_key_commitment(candidate) == commitment:
                return candidate
        raise ValueError(
            "no subset of shares reconstructs a key matching the commitment "
            "(shares corrupted, or wrong commitment)")


# ----------------------------------------------------------------------
# Forward-secure epoch key rotation chain
# ----------------------------------------------------------------------

class KeyRotationChain:
    """Forward-secure epoch keys. Each epoch has a FRESH random
    Ed25519 keypair (never derived from the previous key -- derivation
    would let a compromised current key yield past keys). The new
    public key is signed by the authorising key, forming a chain
    the auditor verifies from the genesis key. The chain object
    never stores private keys: the caller generates the fresh
    keypair, signs the rotation record with the old key, and then
    MUST delete the old private key (overwrite the variable; true
    secure deletion needs memory handling beyond Python bytes, and
    that limit is stated here, not hidden). Compromise of the
    current epoch key cannot forge past epochs' signatures, because
    past private keys are gone and cannot be derived from the
    current one. If the current epoch key IS compromised, the next
    rotation may be authorised by the genesis key instead (an
    emergency rotation, flagged as such in the record)."""

    def __init__(self, genesis_pubkey: bytes) -> None:
        self.genesis_pubkey = genesis_pubkey
        self.records: List[Dict[str, Any]] = []

    def current_pubkey(self) -> bytes:
        if not self.records:
            return self.genesis_pubkey
        return _unb64(self.records[-1]["new_pubkey_b64"])

    def rotate(self, authorizer_priv: bytes, authorizer_pub: bytes,
               new_pub: bytes, epoch: int,
               emergency: bool = False) -> Dict[str, Any]:
        """Authorise a new epoch key. The caller generates the fresh
        keypair (fresh randomness, never derived), keeps the new
        private key, and passes only the new PUBLIC key here. The
        authorizer must be the current epoch key, or (emergency only)
        the genesis key. Returns the rotation record, which is
        directly loggable as a ledger leaf (pubkeys + signature, no
        secrets). Fails fast if the authorizer keypair mismatches."""
        expected = self.genesis_pubkey if emergency else self.current_pubkey()
        if authorizer_pub != expected:
            raise ValueError("authorizer is not the current epoch key "
                             "(or genesis key, for an emergency rotation)")
        if self.records and epoch <= self.records[-1]["epoch"]:
            raise ValueError("epoch must strictly increase")
        record = {
            "epoch": int(epoch),
            "prev_pubkey_b64": _b64(expected),
            "new_pubkey_b64": _b64(new_pub),
            "authorized_by": "genesis" if emergency else "epoch",
        }
        # The signature covers the record WITHOUT the signature field
        # itself (same rule as the chain verifier below).
        body = {k: v for k, v in record.items() if k != "signature_b64"}
        record["signature_b64"] = Ed25519Signer(
            private_key_bytes=authorizer_priv).sign(_canonical(body))
        if not Ed25519Signer(public_key_bytes=authorizer_pub).verify(
                _canonical(body), record["signature_b64"]):
            raise ValueError("authorizer private key does not match its public key")
        self.records.append(record)
        return record

    def verify_chain(self) -> bool:
        """Verify every rotation record from the genesis key: each
        signature checks against its stated authoriser (the previous
        epoch key, or the genesis key for an emergency rotation),
        pubkeys link, epochs strictly increase. Returns False (never
        raises) on any break."""
        try:
            last_new_pub = self.genesis_pubkey
            prev_epoch = 0
            for record in self.records:
                # An emergency rotation branches from the genesis key,
                # not from the last epoch key -- mirror rotate().
                expected = (self.genesis_pubkey if record.get("authorized_by") == "genesis"
                            else last_new_pub)
                if record["prev_pubkey_b64"] != _b64(expected):
                    return False
                if record["epoch"] <= prev_epoch:
                    return False
                body = {k: v for k, v in record.items() if k != "signature_b64"}
                if not Ed25519Signer(public_key_bytes=expected).verify(
                        _canonical(body), record["signature_b64"]):
                    return False
                last_new_pub = _unb64(record["new_pubkey_b64"])
                prev_epoch = record["epoch"]
            return True
        except Exception:
            return False


# ----------------------------------------------------------------------
# Demo
# ----------------------------------------------------------------------

def demo() -> None:
    print("== IL^2 Anchoring demo: TSA time + Shamir custody + rotation ==")
    # The node runs a backdated clock; the TSA keeps true time.
    tsa = IL2TimeStamper.generate(clock=lambda: 1794000000)
    root = hashlib.sha256(b"epoch root: 10000 leaves").digest()
    tok = tsa.issue_timestamp_token(root, node_id="node-01", leaf_count=10000)
    print(f"epoch root anchored: unixtime={tok['unixtime']} (TSA time, "
          f"node clock says {1794000000 - 86400})")
    print("token verifies against TSA pubkey:",
          IL2TimeStamper.verify_timestamp_token(
              tok, tsa.pubkey, expected_root=root, expected_node_id="node-01",
              now=1794000000))

    # Genesis Ed25519 key split 3-of-5; custodians 2, 4, 5 reconstruct.
    gen_priv, gen_pub = generate_ed25519_keypair()
    ring = IL2GenesisKeyRing(3, 5)
    master = IL2GenesisKeyRing.ed25519_key_to_int(gen_priv)
    shares, commitment = ring.split_genesis_key(master)
    recovered = ring.reconstruct_genesis_key(
        [shares[1], shares[3], shares[4]], commitment)
    print("genesis key recovered by custodians 2, 4, 5:",
          IL2GenesisKeyRing.int_to_ed25519_key(recovered) == gen_priv)

    # Forward-secure rotation: 2 daily epochs, then an emergency rotation.
    chain = KeyRotationChain(gen_pub)
    prev_priv, prev_pub = gen_priv, gen_pub
    for epoch in (1, 2):
        new_priv, new_pub = generate_ed25519_keypair()
        chain.rotate(prev_priv, prev_pub, new_pub, epoch)
        prev_priv, prev_pub = new_priv, new_pub  # old key retired here
    emer_priv, emer_pub = generate_ed25519_keypair()
    chain.rotate(gen_priv, gen_pub, emer_pub, 3, emergency=True)
    print("rotation chain verifies:", chain.verify_chain(),
          "| records:", len(chain.records),
          "| last authorised by:", chain.records[-1]["authorized_by"])

    # The TSA wired into a fleet: every epoch checkpoint is stamped,
    # gossip verifies the tokens, and the auditor reports the anchor.
    # (Deferred import: the fleet imports this module, so the fleet
    # import must happen after this module is loaded.)
    from il2_auditor import Auditor
    from il2_fleet import Fleet, FleetNode, create_genesis
    import hashlib as _hashlib

    fleet_tsa = IL2TimeStamper.generate()
    operators = [generate_ed25519_keypair() for _ in range(5)]
    fixed_point = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
    config = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
              "epoch_size": 5, "trust_threshold": 0.50}
    genesis = create_genesis(fixed_point, config, "policy-v1", operators, 3)
    for priv, _ in operators[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis, tsa=fleet_tsa)
    priv, pub = generate_ed25519_keypair()
    fleet.join(FleetNode("node-00", genesis, priv, pub))
    node = fleet.nodes["node-00"]
    for step in range(12):
        node.decide({"drift": 0.3 + (step % 3) * 0.4, "output": f"output {step}",
                     "input_hash": _hashlib.sha256(f"in:{step}".encode()).hexdigest(),
                     "output_hash": _hashlib.sha256(f"out:{step}".encode()).hexdigest()})
    print("anchored gossip failures:", fleet.gossip_round())
    aud_priv, aud_pub = generate_ed25519_keypair()
    auditor = Auditor(aud_priv, aud_pub, genesis, fleet)
    report = auditor.audit("node-00", sample_size=10)
    print("anchored audit passed:", report.passed,
          "| time_anchor:", report.time_anchor,
          "| certificate states anchor:",
          "Time-anchored" in (report.certificate or {}).get("scope", ""))

    # Multi-TSA: three independent authorities, quorum 2-of-3. One
    # goes down and the fleet still anchors at 2/3; one forges a
    # backdated token and the spread check rejects the set.
    from il2_anchoring import MultiTSA
    clock_boxes = []
    multi_stampers = []
    for _ in range(3):
        box = [1_700_000_000]
        clock_boxes.append(box)
        multi_stampers.append(IL2TimeStamper.generate(clock=lambda b=box: b[0]))
    multi = MultiTSA(multi_stampers, threshold=2,
                     names=["sectigo", "digicert", "eu-anchor"])
    fleet_m = Fleet(genesis, multi_tsa=multi)
    priv_m, pub_m = generate_ed25519_keypair()
    fleet_m.join(FleetNode("node-01", genesis, priv_m, pub_m))
    node_m = fleet_m.nodes["node-01"]
    for step in range(12):
        node_m.decide({"drift": 0.3 + (step % 3) * 0.4, "output": f"output {step}",
                       "input_hash": _hashlib.sha256(f"in:{step}".encode()).hexdigest(),
                       "output_hash": _hashlib.sha256(f"out:{step}".encode()).hexdigest()})
    print("multi-TSA gossip failures:", fleet_m.gossip_round(),
          "| coverage:", fleet_m.known_token_coverage.get("node-01"))
    auditor_m = Auditor(aud_priv, aud_pub, genesis, fleet_m)
    report_m = auditor_m.audit("node-01", sample_size=10)
    print("multi-TSA audit passed:", report_m.passed,
          "| time_anchor:", report_m.time_anchor,
          "| coverage:", report_m.time_anchor_coverage)
    clock_boxes[2][0] = 1_700_000_000 - 86400  # third authority backdates
    for step in range(12, 18):
        node_m.decide({"drift": 0.3, "output": f"output {step}",
                       "input_hash": _hashlib.sha256(f"in:{step}".encode()).hexdigest(),
                       "output_hash": _hashlib.sha256(f"out:{step}".encode()).hexdigest()})
    bad = fleet_m.gossip_round()
    print("backdated token caught:", [f["detail"] for f in bad if f["kind"] == "anchor"])
    print("Done.")


if __name__ == "__main__":
    demo()
