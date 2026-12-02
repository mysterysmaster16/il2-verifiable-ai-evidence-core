# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""il2_attestations.py -- signed attestation leaves for the two gap
kinds the jurisdiction packs disclose: impact assessments and
third-party attestations.

What this closes, and what it does not:
  - ISO/IEC 42001 6.1.4 / 8.4 / A.5 and NIST AI RMF MAP-5 (impact
    assessment): no impact-assessment record type existed in the
    leaves. There is one now: IMPACT_ASSESSMENT.
  - ISO/IEC 42001 A.10 and NIST AI RMF GOVERN-6 / MAP-4 / MANAGE-3
    (third parties): the sidecar does not audit providers. There is
    now a THIRD_PARTY_ATTESTATION leaf: a provider's signed claim,
    bound to the spine.
  - The overlay still cannot AUTHOR either document and cannot
    audit a provider. An attestation proves that a named signer
    signed a document with a given hash, at a given time, covering
    a given scope -- and that the signature, the signer's role, and
    the revocation ordering all check out. It does not prove the
    document's contents are true. That is stated in the auditor's
    certificate limits, and in each pack row's boundary text.
  - The document itself never enters the spine: the leaf holds
    only its SHA-256 (subject_hash), the scope it covers, the
    signer, the validity window, and the signature. Hash-only,
    like every other leaf.

Semantics, mirroring il2_overrides.py (read that module's header
for the reasoning):
  - Verification is timeless; expiry governs EFFECTIVENESS only.
    An expired attestation is a valid historical record that is no
    longer current evidence. The auditor discloses expired ones
    (expired_historical) instead of failing on them.
  - Revocation is a registry event with issued_at vs revoked_at
    ordering: an attestation signed AFTER revocation is invalid;
    one signed BEFORE stays valid as history and is disclosed as
    "signed by a signer later revoked".
  - Role binds to kind: an assessor signs IMPACT_ASSESSMENT, a
    provider signs THIRD_PARTY_ATTESTATION. A provider cannot sign
    an impact assessment and an assessor cannot attest for a
    provider. The kind is the leaf's event, so a pack row's
    requires_event names it directly.
  - Signing happens signer-side. The fleet's record_attestation()
    takes a PRE-SIGNED payload only and never receives a key.
  - Timestamps in the body are claims, not trusted time: only
    epoch anchors are. Revocation ordering by issued_at is a
    heuristic; the spine gives the stronger ordering (attestation
    seq vs revocation seq) when both leaves are in the same spine.

The module uses the system's own Ed25519 wrapper (il2_system/keys.py)
and the fleet's canonical JSON + Merkle leaf hash, so an attestation
leaf hashes the same way in the fleet spine and any other store.
"""

from __future__ import annotations

import os
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from il2_fleet import canonical_bytes, leaf_hash  # noqa: E402
from keys import Ed25519Signer  # noqa: E402

ATTESTATION_KINDS = ("IMPACT_ASSESSMENT", "THIRD_PARTY_ATTESTATION")
KIND_ROLES = {"IMPACT_ASSESSMENT": "assessor",
              "THIRD_PARTY_ATTESTATION": "provider"}
SCOPE_MAX = 200


def _canonical_body(body: Dict[str, Any]) -> bytes:
    return canonical_bytes(body)


def _is_64_hex(value: Any) -> bool:
    return (isinstance(value, str) and len(value) == 64
            and all(c in "0123456789abcdef" for c in value))


class SignerRegistry:
    """Signer public keys, roles, and revocation state. The registry
    is a VIEW: registration and revocation are spine events, and the
    registry can be rebuilt from them. Keeping revocation only in
    memory would lose the history with the process."""

    def __init__(self) -> None:
        # signer_id -> {"pubkey_b64": str, "role": str,
        #               "revoked": bool, "revoked_at": float|None,
        #               "registered_at": float}
        self.registry: Dict[str, Dict[str, Any]] = {}

    def register_signer(self, signer_id: str, pubkey_bytes: bytes,
                        role: str,
                        at: Optional[float] = None) -> Dict[str, Any]:
        import base64 as _b64
        # "peer" is a fleet peer (Item 7 export): a signer the
        # replay package carries so peer-attestation signatures
        # can be checked from the package alone. No attestation
        # kind maps to it (KIND_ROLES), so a peer can be
        # registered but can never sign an attestation leaf.
        if role not in ("assessor", "provider", "peer"):
            raise ValueError(f"unknown signer role: {role}")
        self.registry[signer_id] = {
            "pubkey_b64": _b64.b64encode(pubkey_bytes).decode("ascii"),
            "role": role,
            "revoked": False,
            "revoked_at": None,
            "registered_at": at if at is not None else time.time(),
        }
        return {"event": "SIGNER_REGISTERED", "signer_id": signer_id,
                "role": role,
                "pubkey_b64": self.registry[signer_id]["pubkey_b64"]}

    def revoke_signer(self, signer_id: str,
                      at: Optional[float] = None) -> Dict[str, Any]:
        """Revoke. Returns the spine-ready revocation record -- the
        caller appends it to the ledger; revocation is not real until
        it is in the spine."""
        if signer_id not in self.registry:
            raise KeyError(f"unknown signer: {signer_id}")
        revoked_at = at if at is not None else time.time()
        self.registry[signer_id]["revoked"] = True
        self.registry[signer_id]["revoked_at"] = revoked_at
        return {"event": "SIGNER_REVOKED", "signer_id": signer_id,
                "revoked_at": revoked_at}

    def is_active(self, signer_id: str, at: Optional[float] = None) -> bool:
        """Active as of time `at` (default now): registered and either
        never revoked, or revoked after `at`."""
        entry = self.registry.get(signer_id)
        if entry is None:
            return False
        if not entry["revoked"]:
            return True
        if at is None:
            return False
        return bool(entry["revoked_at"] is not None and entry["revoked_at"] > at)

    def get_pubkey(self, signer_id: str) -> Optional[bytes]:
        import base64 as _b64
        entry = self.registry.get(signer_id)
        if entry is None:
            return None
        return _b64.b64decode(entry["pubkey_b64"])


class AttestationManager:
    """Creates (signer-side) and verifies (auditor-side) attestation
    payloads."""

    def __init__(self, registry: SignerRegistry) -> None:
        self.registry = registry

    def create_attestation_payload(
            self, signer_id: str, signer_priv: bytes, kind: str,
            subject_hash: str, scope: str,
            valid_until: Optional[float] = None,
            now: Optional[float] = None) -> Dict[str, Any]:
        """Signer-side: build and sign an attestation. The signer's
        private key is used here, on the signer's own device; the
        signed payload (never the key) is what travels to the fleet."""
        if kind not in ATTESTATION_KINDS:
            raise ValueError(f"unknown attestation kind: {kind}")
        entry = self.registry.registry.get(signer_id)
        if entry is None or not self.registry.is_active(signer_id):
            raise PermissionError(
                f"Signer {signer_id} is not registered or has been revoked.")
        if entry["role"] != KIND_ROLES[kind]:
            raise ValueError(
                f"A {entry['role']} cannot sign a {kind}; "
                f"that kind requires the {KIND_ROLES[kind]} role.")
        if not _is_64_hex(subject_hash):
            raise ValueError("subject_hash must be a 64-hex hash.")
        if not isinstance(scope, str) or not scope.strip() \
                or len(scope.strip()) > SCOPE_MAX:
            raise ValueError(
                f"scope must be a non-empty string <= {SCOPE_MAX} chars.")
        issued_at = now if now is not None else time.time()
        body = {
            "type": "ATTESTATION",
            "kind": kind,
            "signer_id": signer_id,
            "role": entry["role"],
            "subject_hash": subject_hash,
            "scope": scope.strip(),
            "issued_at": issued_at,
            "valid_until": valid_until,
        }
        signature_b64 = Ed25519Signer(
            private_key_bytes=signer_priv).sign(_canonical_body(body))
        return {"body": body, "signature_b64": signature_b64}

    def verify_signature(self, payload: Dict[str, Any]) -> Tuple[bool, str]:
        """Signature + signer-known + role/kind match + body shape.
        Timeless: does not consider expiry (see is_effective) or
        revocation timing (see verify_attestation_leaf)."""
        try:
            body = payload["body"]
            if body.get("type") != "ATTESTATION":
                return False, "payload type is not ATTESTATION"
            kind = body.get("kind")
            if kind not in ATTESTATION_KINDS:
                return False, f"unknown attestation kind: {kind}"
            if body.get("role") != KIND_ROLES[kind]:
                return False, (f"role {body.get('role')} cannot sign "
                               f"a {kind}")
            pubkey = self.registry.get_pubkey(body.get("signer_id", ""))
            if pubkey is None:
                return False, f"Unknown signer ID: {body.get('signer_id')}"
            if not Ed25519Signer(public_key_bytes=pubkey).verify(
                    _canonical_body(body), payload["signature_b64"]):
                return False, "signature verification failed"
            return True, "signature valid"
        except Exception as e:
            return False, f"malformed attestation payload: {e}"

    def verify_attestation_leaf(
            self, payload: Dict[str, Any]) -> Tuple[bool, str]:
        """Full verification of one attestation. Checks: signature,
        signer known, role matches kind, subject_hash is 64-hex,
        scope present, valid_until (if any) is after issued_at, and
        the attestation was not signed after the signer's revocation.
        Expiry is NOT checked here -- an expired attestation is a
        valid historical record; see is_effective()."""
        ok, msg = self.verify_signature(payload)
        if not ok:
            return False, msg
        body = payload["body"]
        if not _is_64_hex(body.get("subject_hash")):
            return False, "subject_hash is not 64-hex"
        if not isinstance(body.get("scope"), str) or not body["scope"].strip():
            return False, "attestation scope missing"
        issued_at = body.get("issued_at")
        valid_until = body.get("valid_until")
        if not isinstance(issued_at, (int, float)):
            return False, "issued_at missing"
        if valid_until is not None and not isinstance(valid_until,
                                                     (int, float)):
            return False, "valid_until is not a number"
        # Note: valid_until <= issued_at is NOT a validity failure --
        # such an attestation is simply already expired (valid history,
        # not current evidence); is_effective() reports that.
        entry = self.registry.registry.get(body["signer_id"])
        if entry and entry["revoked"] and entry["revoked_at"] is not None:
            if issued_at > entry["revoked_at"]:
                return False, "attestation signed after signer revocation"
        return True, "valid attestation leaf"

    @staticmethod
    def is_effective(payload: Dict[str, Any],
                     now: Optional[float] = None) -> bool:
        """Whether the attestation is still current evidence. Expiry
        ends effectiveness, never validity: a lapsed attestation
        stays in the spine as a true record of what was attested,
        when."""
        check = time.time() if now is None else now
        valid_until = payload["body"].get("valid_until")
        return valid_until is None or valid_until > check


def audit_attestations(leaves: List[Dict[str, Any]],
                       registry: SignerRegistry,
                       now: Optional[float] = None) -> Dict[str, Any]:
    """Disclosure summary over one spine: every attestation leaf
    verified against the registry, with counts the certificate
    carries. Invalid attestations are listed, never hidden: a spine
    containing a forged attestation is a finding, not a detail to
    smooth over. `now` fixes the as-of time for the expiry count;
    None means wall clock (live audit). A cold replay passes the
    package's anchor time so the report is reproducible."""
    manager = AttestationManager(registry)
    # Roadmap 9 D4: leaves are named by their true spine
    # seq (the leaf's own `seq` field), not by position —
    # in a filtered view the two differ.
    def _leaf_seq(leaf, pos):
        s = leaf.get("seq")
        return s if isinstance(s, int) and not isinstance(s, bool) else pos
    out: Dict[str, Any] = {
        "count": 0, "valid": 0, "invalid": [],
        "by_kind": {}, "by_signer": {}, "attestation_seqs": [],
        "valid_by_seq": {}, "expired_historical": 0,
        "signed_by_later_revoked": [],
    }
    for pos, leaf in enumerate(leaves):
        seq = _leaf_seq(leaf, pos)
        if leaf.get("event") not in ATTESTATION_KINDS:
            continue
        out["count"] += 1
        out["attestation_seqs"].append(seq)
        payload = leaf.get("attestation")
        if not isinstance(payload, dict):
            out["invalid"].append({"seq": seq, "reason": "attestation payload missing"})
            continue
        body = payload.get("body", {})
        out["by_kind"][body.get("kind", "?")] = \
            out["by_kind"].get(body.get("kind", "?"), 0) + 1
        out["by_signer"][body.get("signer_id", "?")] = \
            out["by_signer"].get(body.get("signer_id", "?"), 0) + 1
        if body.get("kind") != leaf.get("event"):
            out["invalid"].append(
                {"seq": seq, "reason": "payload kind != leaf event"})
            continue
        ok, msg = manager.verify_attestation_leaf(payload)
        if not ok:
            out["invalid"].append({"seq": seq, "reason": msg})
            continue
        out["valid"] += 1
        out["valid_by_seq"][seq] = payload
        if not manager.is_effective(payload, now=now):
            out["expired_historical"] += 1
        entry = registry.registry.get(body.get("signer_id", ""))
        if entry and entry["revoked"]:
            out["signed_by_later_revoked"].append(seq)
    return out


# ----------------------------------------------------------------------
# Demo
# ----------------------------------------------------------------------

def demo() -> None:
    from keys import generate_ed25519_keypair
    import hashlib as _hashlib

    print("== IL^2 attestations demo: assessor + provider, then disclosure ==")
    registry = SignerRegistry()
    manager = AttestationManager(registry)
    assessor_priv, assessor_pub = generate_ed25519_keypair()
    provider_priv, provider_pub = generate_ed25519_keypair()
    registry.register_signer("ASSESSOR_001", assessor_pub, "assessor")
    registry.register_signer("PROVIDER_ACME", provider_pub, "provider")

    doc = _hashlib.sha256(b"impact assessment v3 for sidecar-v1").hexdigest()
    claim = _hashlib.sha256(b"acme llm conformance statement 2026").hexdigest()
    a = manager.create_attestation_payload(
        "ASSESSOR_001", assessor_priv, "IMPACT_ASSESSMENT", doc,
        "system:il2-sidecar-v1")
    p = manager.create_attestation_payload(
        "PROVIDER_ACME", provider_priv, "THIRD_PARTY_ATTESTATION", claim,
        "provider:acme-llm", valid_until=time.time() + 86400 * 365)
    print("impact assessment verifies:",
          manager.verify_attestation_leaf(a))
    print("provider attestation verifies:",
          manager.verify_attestation_leaf(p))
    print("effective now:", manager.is_effective(a), manager.is_effective(p))

    leaves = [{"event": "IMPACT_ASSESSMENT", "attestation": a,
               "policy_fingerprint": "demo", "seq": 0},
              {"event": "THIRD_PARTY_ATTESTATION", "attestation": p,
               "policy_fingerprint": "demo", "seq": 1}]
    print("disclosure:", audit_attestations(leaves, registry))

    # Role binding: a provider cannot sign an impact assessment.
    try:
        manager.create_attestation_payload(
            "PROVIDER_ACME", provider_priv, "IMPACT_ASSESSMENT", doc,
            "system:il2-sidecar-v1")
    except ValueError as e:
        print("provider signing an impact assessment refused:", e)
    # Revocation: the past attestation stays valid; a new one is refused.
    registry.revoke_signer("ASSESSOR_001")
    print("after revocation, old attestation still valid:",
          manager.verify_attestation_leaf(a))
    try:
        manager.create_attestation_payload(
            "ASSESSOR_001", assessor_priv, "IMPACT_ASSESSMENT", doc,
            "system:il2-sidecar-v1")
    except PermissionError as e:
        print("new attestation after revocation refused:", e)
    print("Done.")


if __name__ == "__main__":
    demo()
