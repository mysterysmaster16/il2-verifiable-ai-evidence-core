# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""il2_overrides.py -- append-only human override leaves (Article 14).

CORRECTED VERSION (2026-11-09, v2). What was wrong with the v1 paste,
and what changed -- read this before using the module:
  1. v1 did not import: `Tuple` was used in an annotation but never
     imported, so the module raised NameError at class-definition
     time and ZERO tests ran. Fixed.
  2. `len(reason.strip() < 10)` is a TypeError on every valid call
     (compares str < int). The paren was misplaced; it is now
     `len(reason.strip()) < 10`, with a 1000-char cap.
  3. v1 never checked revocation at verify time. A revoked officer's
     override verified True (demonstrated). Fixed: an override signed
     AFTER revocation is invalid; one signed BEFORE revocation stays
     valid as history and is disclosed as "signed by an officer later
     revoked". Revocation itself returns a spine-ready record
     (OFFICER_REVOKED leaf) -- revocation history must live in the
     append-only spine, not only in process memory.
  4. v1 conflated expiry with validity: verify() rejected expired
     overrides outright. That makes an auditor replaying history a
     year later reject every 24h override as invalid. Fixed:
     verification (signature / registry / target) is timeless;
     expiry governs EFFECTIVENESS only (is_effective()). An expired
     override is a valid historical record that no longer permits
     anything. The v1 test asserting expired -> invalid encoded the
     wrong semantics and is corrected.
  5. v1 had no target binding: an override could name a nonexistent
     leaf. Fixed: verify takes the target leaf (or a leaf list) and
     checks it exists, precedes the override, is a DECISION leaf
     with an overridable decision (TRIP/DENY/FLAG), and that
     exempt_breach matches the target's breach.
  6. v1's body did not say what the override DOES. Fixed: the body
     carries effect ALLOW_ONCE, scope single-leaf, exempt_breach,
     input_hash and output_hash. One override excuses exactly one
     retry of one incident. It never exempts a POLICY_BLOCK: a
     policy denial is a hard content rule, not a telemetry finding,
     and no officer signature can lift it.
  7. Signing happens officer-side. The manager takes a private key
     only in the officer-side flow. The sidecar's /admin/override
     endpoint accepts PRE-SIGNED payloads only and never receives a
     private key.
  8. Timestamps in the body are claims, not trusted time: leaf-level
     timestamps are untrusted (only epoch anchors are). Revocation
     ordering by issued_at vs revoked_at is therefore a heuristic;
     the spine gives the stronger ordering (override seq vs
     revocation seq), and the auditor prefers seq order when both
     leaves are in the same spine.

The module uses the system's own Ed25519 wrapper (il2_system/keys.py)
and the fleet's canonical JSON + Merkle leaf hash, so an override
leaf hashes the same way in the fleet spine and the sidecar store.
"""

from __future__ import annotations

import hashlib
import os
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from il2_fleet import canonical_bytes, leaf_hash  # noqa: E402
from keys import Ed25519Signer  # noqa: E402
import base64 as _b64
import il2_crypto  # noqa: E402

REASON_MIN = 10
REASON_MAX = 1000
OVERRIDABLE_DECISIONS = ("TRIP", "DENY", "FLAG")
NON_EXEMPTABLE_BREACHES = (
    "POLICY_BLOCK", "SESSION_QUARANTINED",
    # Scope-gate breaches are categorical: widening a scope is a new
    # signed rule set (new policy fingerprint), never a one-shot override.
    "SCOPE_UNREGISTERED_CLIENT", "SCOPE_ENDPOINT_NOT_ALLOWED",
    "SCOPE_MODEL_NOT_ALLOWED", "SCOPE_USE_UNDECLARED",
    "SCOPE_FORBIDDEN_USE", "SCOPE_USE_NOT_ALLOWED", "SCOPE_MODEL_CHANGED",
)


def _canonical_body(body: Dict[str, Any]) -> bytes:
    return canonical_bytes(body)


class OfficerRegistry:
    """Officer public keys and revocation state. The registry is a
    VIEW: registration and revocation are spine events
    (OFFICER_REGISTERED / OFFICER_REVOKED leaves), and the registry
    can be rebuilt from them. Keeping revocation only in memory
    would lose the history with the process."""

    def __init__(self) -> None:
        # officer_id -> {"pubkey_b64": str, "revoked": bool,
        #                "revoked_at": float|None, "registered_at": float}
        self.registry: Dict[str, Dict[str, Any]] = {}

    def register_officer(self, officer_id: str, pubkey_bytes: bytes,
                         at: Optional[float] = None) -> Dict[str, Any]:
        import base64 as _b64
        self.registry[officer_id] = {
            "pubkey_b64": _b64.b64encode(pubkey_bytes).decode("ascii"),
            "revoked": False,
            "revoked_at": None,
            "registered_at": at if at is not None else time.time(),
        }
        return {"event": "OFFICER_REGISTERED", "officer_id": officer_id,
                "pubkey_b64": self.registry[officer_id]["pubkey_b64"]}

    def revoke_officer(self, officer_id: str,
                       at: Optional[float] = None) -> Dict[str, Any]:
        """Revoke. Returns the spine-ready revocation record -- the
        caller appends it to the ledger; revocation is not real until
        it is in the spine."""
        if officer_id not in self.registry:
            raise KeyError(f"unknown officer: {officer_id}")
        revoked_at = at if at is not None else time.time()
        self.registry[officer_id]["revoked"] = True
        self.registry[officer_id]["revoked_at"] = revoked_at
        return {"event": "OFFICER_REVOKED", "officer_id": officer_id,
                "revoked_at": revoked_at}

    def is_active(self, officer_id: str, at: Optional[float] = None) -> bool:
        """Active as of time `at` (default now): registered and either
        never revoked, or revoked after `at`."""
        entry = self.registry.get(officer_id)
        if entry is None:
            return False
        if not entry["revoked"]:
            return True
        if at is None:
            return False
        return bool(entry["revoked_at"] is not None and entry["revoked_at"] > at)

    def get_pubkey(self, officer_id: str) -> Optional[bytes]:
        import base64 as _b64
        entry = self.registry.get(officer_id)
        if entry is None:
            return None
        return _b64.b64decode(entry["pubkey_b64"])


class OverrideManager:
    """Creates (officer-side) and verifies (auditor/sidecar-side)
    override payloads."""

    def __init__(self, registry: OfficerRegistry) -> None:
        self.registry = registry

    def create_override_payload(
            self, officer_id: str, officer_priv: bytes,
            target_leaf_hash: str, input_hash: str, output_hash: str,
            exempt_breach: str, reason: str, ttl_seconds: int = 86400,
            now: Optional[float] = None) -> Dict[str, Any]:
        """Officer-side: build and sign an override. The officer's
        private key is used here, on the officer's own device; the
        signed payload (never the key) is what travels to the sidecar."""
        if not self.registry.is_active(officer_id):
            raise PermissionError(
                f"Officer {officer_id} is not registered or has been revoked.")
        if not reason or len(reason.strip()) < REASON_MIN:
            raise ValueError(
                f"A substantive reason (>= {REASON_MIN} chars) is required.")
        if len(reason.strip()) > REASON_MAX:
            raise ValueError(f"Reason must be <= {REASON_MAX} chars.")
        if exempt_breach in NON_EXEMPTABLE_BREACHES:
            raise ValueError(
                f"{exempt_breach} cannot be exempted by an override.")
        for name, value in (("target_leaf_hash", target_leaf_hash),
                            ("input_hash", input_hash),
                            ("output_hash", output_hash)):
            if not (isinstance(value, str) and len(value) == 64
                    and all(c in "0123456789abcdef" for c in value)):
                raise ValueError(f"{name} must be a 64-hex hash.")
        # Timestamps are whole seconds, never floats. A
        # full-precision float timestamp can change by ~1 ulp
        # across a JSON serialize/parse round-trip (the Rust
        # float parser is not correctly rounded for values near
        # a tie), and the canonicalizer's round6 then renders a
        # different string -- so the signature fails on
        # verification whenever the value sits near a 6-decimal
        # boundary. Integers round-trip exactly. (Caught by the
        # release gate 2026-11-20: the Rust gibberish-override
        # test flaked on "ed25519 signature verification
        # failed".) The Rust side (overrides.rs) emits integer
        # seconds too.
        issued_at = int(now) if now is not None else int(time.time())
        # The algorithm follows the officer's registered key:
        # a 57-byte key signs Ed448, a 32-byte key Ed25519.
        _officer_pub = self.registry.get_pubkey(officer_id)
        _alg = (il2_crypto.ALG_ED448
                if _officer_pub is not None and len(_officer_pub) == 57
                else il2_crypto.ALG_ED25519)
        body = {
            "type": "HUMAN_OVERRIDE",
            "algorithm_id": _alg,
            "officer_id": officer_id,
            "target_leaf_hash": target_leaf_hash,
            "input_hash": input_hash,
            "output_hash": output_hash,
            "exempt_breach": exempt_breach,
            "effect": "ALLOW_ONCE",
            "scope": "single-leaf",
            "reason": reason.strip(),
            "issued_at": issued_at,
            "expires_at": issued_at + int(ttl_seconds),
        }
        signature_b64 = _b64.b64encode(il2_crypto.sign_with(
            _alg, officer_priv,
            _canonical_body(body))).decode()
        return {"body": body, "signature_b64": signature_b64}

    def verify_signature(self, payload: Dict[str, Any]) -> Tuple[bool, str]:
        """Signature + officer-known + body shape. Timeless: does not
        consider expiry (see is_effective) or revocation timing (see
        verify_override_leaf)."""
        try:
            body = payload["body"]
            if body.get("type") != "HUMAN_OVERRIDE":
                return False, "payload type is not HUMAN_OVERRIDE"
            pubkey = self.registry.get_pubkey(body.get("officer_id", ""))
            if pubkey is None:
                return False, f"Unknown officer ID: {body.get('officer_id')}"
            try:
                sig_bytes = _b64.b64decode(
                    payload["signature_b64"], validate=True)
            except Exception:
                return False, "signature is not valid base64"
            ok, reason = il2_crypto.verify_signature(
                body.get("algorithm_id"), pubkey,
                _canonical_body(body), sig_bytes)
            if not ok:
                return False, f"signature verification failed ({reason})"
            return True, "signature valid"
        except Exception as e:
            return False, f"malformed override payload: {e}"

    def verify_override_leaf(
            self, payload: Dict[str, Any],
            target_leaf: Optional[Dict[str, Any]] = None,
            target_seq: Optional[int] = None,
            override_seq: Optional[int] = None) -> Tuple[bool, str]:
        """Full verification of one override against its target.
        Checks: signature, officer known, reason present, target
        exists and precedes the override, target is an overridable
        DECISION, exempt_breach matches the target's breach, and the
        override was not signed after the officer's revocation.
        Expiry is NOT checked here -- an expired override is a valid
        historical record; see is_effective()."""
        ok, msg = self.verify_signature(payload)
        if not ok:
            return False, msg
        body = payload["body"]
        reason = body.get("reason", "")
        if not isinstance(reason, str) or len(reason.strip()) < REASON_MIN:
            return False, "override reason missing or too short"
        if body.get("scope") != "single-leaf" or body.get("effect") != "ALLOW_ONCE":
            return False, "override scope/effect is not single-leaf ALLOW_ONCE"
        if body.get("exempt_breach") in NON_EXEMPTABLE_BREACHES:
            return False, f"{body.get('exempt_breach')} cannot be exempted"
        entry = self.registry.registry.get(body["officer_id"])
        if entry and entry["revoked"] and entry["revoked_at"] is not None:
            if body.get("issued_at", 0) > entry["revoked_at"]:
                return False, "override signed after officer revocation"
        if target_leaf is None:
            return True, "valid (target not supplied; binding unchecked)"
        if target_leaf.get("event") != "DECISION":
            return False, "target leaf is not a DECISION"
        if target_leaf.get("decision") not in OVERRIDABLE_DECISIONS:
            return False, (f"target decision {target_leaf.get('decision')} "
                           "is not overridable")
        if target_leaf.get("breach") != body.get("exempt_breach"):
            return False, (f"exempt_breach {body.get('exempt_breach')} does not "
                           f"match target breach {target_leaf.get('breach')}")
        if target_seq is not None and override_seq is not None \
                and target_seq >= override_seq:
            return False, "target leaf does not precede the override"
        return True, "valid override leaf"

    @staticmethod
    def is_effective(payload: Dict[str, Any], now: Optional[float] = None) -> bool:
        """Whether the override still permits anything. Expiry ends
        effectiveness, never validity: a lapsed override stays in
        the spine as a true record of what was permitted, when."""
        check = time.time() if now is None else now
        return bool(payload["body"].get("expires_at", 0) > check)


def audit_overrides(leaves: List[Dict[str, Any]],
                    registry: OfficerRegistry,
                    now: Optional[float] = None) -> Dict[str, Any]:
    """Disclosure summary over one spine: every HUMAN_OVERRIDE leaf
    verified against the registry and its target, with counts the
    certificate carries. Invalid overrides are listed, never hidden:
    a spine containing a forged override is a finding, not a detail
    to smooth over. `now` fixes the as-of time for the expiry count;
    None means wall clock (live audit). A cold replay passes the
    package's anchor time so the report is reproducible."""
    manager = OverrideManager(registry)
    # Roadmap 9 D4: leaves are named by their true spine
    # seq (the leaf's own `seq` field), not by position —
    # in a filtered view the two differ, and the grace walk
    # looks valid_by_seq up by true seq.
    def _leaf_seq(leaf, pos):
        s = leaf.get("seq")
        return s if isinstance(s, int) and not isinstance(s, bool) else pos
    by_hash: Dict[str, Tuple[int, Dict[str, Any]]] = {}
    for pos, leaf in enumerate(leaves):
        by_hash[leaf_hash(canonical_bytes(leaf)).hex()] = (
            _leaf_seq(leaf, pos), leaf)
    out: Dict[str, Any] = {
        "count": 0, "valid": 0, "invalid": [],
        "by_officer": {}, "override_seqs": [], "valid_by_seq": {},
        "expired_historical": 0, "signed_by_later_revoked": [],
    }
    for pos, leaf in enumerate(leaves):
        seq = _leaf_seq(leaf, pos)
        if leaf.get("event") != "HUMAN_OVERRIDE":
            continue
        out["count"] += 1
        out["override_seqs"].append(seq)
        payload = leaf.get("override")
        if not isinstance(payload, dict):
            out["invalid"].append({"seq": seq, "reason": "override payload missing"})
            continue
        body = payload.get("body", {})
        out["by_officer"][body.get("officer_id", "?")] = \
            out["by_officer"].get(body.get("officer_id", "?"), 0) + 1
        target = by_hash.get(body.get("target_leaf_hash", ""))
        if target is None:
            out["invalid"].append({"seq": seq, "reason": "target leaf not found in spine"})
            continue
        target_leaf, target_seq = target[1], target[0]
        ok, msg = manager.verify_override_leaf(
            payload, target_leaf=target_leaf,
            target_seq=target_seq, override_seq=seq)
        if not ok:
            out["invalid"].append({"seq": seq, "reason": msg})
            continue
        out["valid"] += 1
        out["valid_by_seq"][seq] = payload
        if not manager.is_effective(payload, now=now):
            out["expired_historical"] += 1
        entry = registry.registry.get(body.get("officer_id", ""))
        if entry and entry["revoked"]:
            out["signed_by_later_revoked"].append(seq)
    return out


# ----------------------------------------------------------------------
# Demo
# ----------------------------------------------------------------------

def demo() -> None:
    import base64 as _b64
    from keys import generate_ed25519_keypair
    from il2_fleet import leaf_hash as _lh

    print("== IL^2 overrides demo: trip -> officer override -> retry -> disclosure ==")
    registry = OfficerRegistry()
    manager = OverrideManager(registry)
    priv, pub = generate_ed25519_keypair()
    registry.register_officer("ARNP_JOANNE_001", pub)

    # A trip leaf, as the sidecar/fleet would have recorded it.
    trip_leaf = {"event": "DECISION", "decision": "TRIP", "breach": "HIGH_ENTROPY",
                 "input_hash": "a" * 64, "output_hash": "b" * 64,
                 "policy_fingerprint": "demo", "node_id": "sidecar-01"}
    target_hash = _lh(canonical_bytes({**trip_leaf, "seq": 0, "node_id": "sidecar-01"})).hex()
    leaves = [{**trip_leaf, "seq": 0}]

    payload = manager.create_override_payload(
        "ARNP_JOANNE_001", priv, target_hash, "a" * 64, "b" * 64,
        "HIGH_ENTROPY",
        "Output flagged for edge-case jargon; reviewed and verified clinically safe.")
    print("override created; signature verifies:",
          manager.verify_override_leaf(payload, target_leaf=trip_leaf,
                                       target_seq=0, override_seq=1))
    print("effective now:", manager.is_effective(payload))

    leaves.append({"event": "HUMAN_OVERRIDE", "override": payload,
                   "policy_fingerprint": "demo", "node_id": "sidecar-01", "seq": 1})
    print("disclosure:", audit_overrides(leaves, registry))

    # Revocation: the past override stays valid; a new one is refused.
    registry.revoke_officer("ARNP_JOANNE_001")
    print("after revocation, old override still valid:",
          manager.verify_override_leaf(payload, target_leaf=trip_leaf,
                                       target_seq=0, override_seq=1))
    try:
        manager.create_override_payload(
            "ARNP_JOANNE_001", priv, target_hash, "a" * 64, "b" * 64,
            "HIGH_ENTROPY", "Trying to override post-revocation.")
    except PermissionError as e:
        print("new override after revocation refused:", e)
    print("Done.")


if __name__ == "__main__":
    demo()
