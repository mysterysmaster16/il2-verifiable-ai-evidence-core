# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""IL^2 Fleet -- Byzantine-hardened 50-node consensus prototype.

Built 2026-11-09 from the seven-fix audit (see header notes below).
This is a PROTOTYPE: in-process simulation, no real network, deterministic
mock decisions. What it proves is the *protocol logic* -- consistency
proofs, quorum revocation, probe detection, staged updates -- not
production networking, and the tunable parameters (60% revocation
threshold, trust-score steps, epoch size) are choices, not derivations.

The seven fixes, and where each lives in this file:
  1. Consistency over equality -- nodes never compare raw roots.
     Peers verify RFC 6962 append-only consistency proofs against a
     node's own previously published checkpoint (merkle_root,
     consistency_proof, verify_consistency).
  2. Membership is not validity -- an inclusion proof only proves a
     leaf is in the tree. Fleet.inspect_leaf() pulls the leaf payload
     and independently checks k_t, epsilon_t, distance and decision
     consistency (policy inspection, separate from Merkle integrity).
  3. No self-reported trust -- a compromised node can lie about its
     telemetry (it can report s_t = F_inf while emitting garbage).
     Detection uses external signals only: shared probe inputs
     (Fleet.run_probe) and black-box I/O monitoring
     (Fleet.verify_observed_io).
  4. Local trips are success -- a node that trips is defending
     itself. Quarantine is reserved for verification failure only
     (Fleet.maybe_quarantine, attested by peers).
  5. Quorum-threshold revocation -- no single node can revoke a peer.
     Isolation needs >= 60% of active peers to sign independent
     attestations of verification failure (PeerAttestation).
  6. Dual-layer enforcement -- geometry alone misses on-anchor
     harmful content (fluent, low-entropy, on-anchor lies). A policy /
     guardrail matcher (PolicyMatcher) runs in parallel with the
     distance check; a policy hit DENYs regardless of distance.
  7. Genesis ceremony -- F_inf, operator keys and config are locked
     behind a quorum-signed genesis manifest (GenesisManifest) before
     any node joins. No node can invent its own fixed point.

Scope label (carried forward): the fleet proves *record* integrity and
*protocol* compliance across nodes. It does not prove the model told
the truth -- that is what observed I/O and shared probes check -- and
it does not catch a poisoned update source by quorum alone (a source
compromise is common-mode; signature verification + trust score +
human gate are the defence there).
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import sys
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, __file__.rsplit("/", 1)[0] + "/il2_system")

from il2_anchoring import (IL2TimeStamper, MultiTSA,  # noqa: E402  (fleet does not import anchoring back)
                           verify_rfc3161_token)
from il2_scope import SCOPE_BREACHES  # noqa: E402
import il2_crypto  # noqa: E402
from keys import Ed25519Signer, generate_ed25519_keypair  # noqa: E402


class AnchorError(Exception):
    """The TSA could not stamp a checkpoint. A checkpoint that
    claims to be anchored but is not would be worse than no
    checkpoint at all, so this is raised, never swallowed."""

# ----------------------------------------------------------------------
# RFC 6962 Merkle tree (SHA-256, 0x00 leaf / 0x01 node prefixes)
# ----------------------------------------------------------------------
# The consistency-proof construction below is the RFC 6962 section
# 2.1.2 definition (SUBPROOF recursion), verified against the RFC's
# own worked examples in the test suite: PROOF(3, D[7]) = [c, d, g, l],
# PROOF(4, D[7]) = [l], PROOF(6, D[7]) = [i, j, k], and audit paths
# [b, h, l] for d0, [c, g, l] for d3, [f, j, k] for d4, [i, k] for d6.
# Source: https://www.rfc-editor.org/rfc/rfc6962.txt (retrieved 2026-11-09).

EMPTY_HASH = hashlib.sha256(b"").digest()


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_pow2_less_than(n: int) -> int:
    """Largest power of two strictly less than n (n > 1)."""
    return 1 << ((n - 1).bit_length() - 1)


def merkle_root(leaf_hashes: List[bytes]) -> bytes:
    """MTH(D[n]): empty -> SHA-256(""); 1 leaf -> leaf hash; else split
    at the largest power of two smaller than n (RFC 6962 section 2.1)."""
    n = len(leaf_hashes)
    if n == 0:
        return EMPTY_HASH
    if n == 1:
        return leaf_hashes[0]
    k = _largest_pow2_less_than(n)
    return node_hash(merkle_root(leaf_hashes[:k]), merkle_root(leaf_hashes[k:]))


def inclusion_proof(leaf_hashes: List[bytes], index: int) -> List[bytes]:
    """PATH(m, D[n]): the audit path for leaf `index`, RFC 6962 2.1.1.
    Order matters: recursive path first, sibling root last."""
    n = len(leaf_hashes)
    if n == 1:
        return []
    k = _largest_pow2_less_than(n)
    if index < k:
        return inclusion_proof(leaf_hashes[:k], index) + [merkle_root(leaf_hashes[k:])]
    return inclusion_proof(leaf_hashes[k:], index - k) + [merkle_root(leaf_hashes[:k])]


def _inclusion_root(leaf_h: bytes, index: int, n: int, proof: List[bytes]) -> bytes:
    """Recompute the root from a leaf hash and its audit path."""
    if n == 1:
        if proof:
            raise ValueError("non-empty audit path for a 1-leaf tree")
        return leaf_h
    k = _largest_pow2_less_than(n)
    if index < k:
        return node_hash(_inclusion_root(leaf_h, index, k, proof[:-1]), proof[-1])
    return node_hash(proof[-1], _inclusion_root(leaf_h, index - k, n - k, proof[:-1]))


def verify_inclusion(leaf_h: bytes, index: int, n: int,
                     proof: List[bytes], root: bytes) -> bool:
    """Membership only (fix 2): True means the leaf IS in the tree.
    It says nothing about whether the leaf's contents are valid."""
    if n <= 0 or not (0 <= index < n):
        return False
    try:
        return _inclusion_root(leaf_h, index, n, proof) == root
    except (IndexError, ValueError):
        return False


def _subproof(leaf_hashes: List[bytes], m: int, n: int, b: bool) -> List[bytes]:
    """SUBPROOF(m, D[n], b), RFC 6962 section 2.1.2. `leaf_hashes` is the
    slice D of length n; m <= n. b=True means the root of the first
    tree's restriction to this slice is already known to the verifier
    (it is a component of the externally known first root)."""
    if m == n:
        return [] if b else [merkle_root(leaf_hashes)]
    if n == 1:
        # m == 0, single leaf: the proof is that leaf's root. (The
        # RFC recursion needs n > 1 for the split; this is its base.)
        return [merkle_root(leaf_hashes)]
    k = _largest_pow2_less_than(n)
    if m <= k:
        return _subproof(leaf_hashes[:k], m, k, b) + [merkle_root(leaf_hashes[k:])]
    return _subproof(leaf_hashes[k:], m - k, n - k, False) + [merkle_root(leaf_hashes[:k])]


def consistency_proof(leaf_hashes: List[bytes], first: int, second: int) -> List[bytes]:
    """PROOF(first, D[second]): proves the first `first` leaves are a
    prefix of the first `second` leaves. first == second -> [].
    first == 0 is the empty tree, trivially a prefix."""
    if not (0 <= first <= second <= len(leaf_hashes)):
        raise ValueError(f"bad consistency range {first}..{second} of {len(leaf_hashes)}")
    if first == second:
        return []
    return _subproof(leaf_hashes[:second], first, second, True)


def _consistency_roots(m: int, n: int, b: bool, proof: List[bytes],
                       pos: List[int], first_root: bytes) -> Tuple[bytes, bytes]:
    """Recompute (root of first m leaves, root of all n leaves) of a
    slice from a consistency proof, mirroring _subproof. The b=True
    base case returns the externally known first root: b=True only
    propagates down left branches, so that slice IS the first tree."""
    if m == n:
        if b:
            return (first_root, first_root)
        h = proof[pos[0]]
        pos[0] += 1
        return (h, h)
    if n == 1:
        # m == 0: the first tree is empty, the second root is the
        # single leaf hash supplied by the proof.
        h = proof[pos[0]]
        pos[0] += 1
        return (EMPTY_HASH, h)
    k = _largest_pow2_less_than(n)
    if m <= k:
        lf, ls = _consistency_roots(m, k, b, proof, pos, first_root)
        right = proof[pos[0]]
        pos[0] += 1
        return (lf, node_hash(ls, right))
    rf, rs = _consistency_roots(m - k, n - k, False, proof, pos, first_root)
    left = proof[pos[0]]
    pos[0] += 1
    return (node_hash(left, rf), node_hash(left, rs))


def verify_consistency(first_root: bytes, second_root: bytes,
                       first: int, second: int, proof: List[bytes]) -> bool:
    """True iff the tree of `first` leaves (root first_root) is a prefix
    of the tree of `second` leaves (root second_root), per the proof.
    A rewritten leaf, a forked history, or a forged proof all fail."""
    if first == second:
        return proof == [] and first_root == second_root
    if not (0 <= first < second):
        return False
    try:
        pos = [0]
        f, s = _consistency_roots(first, second, True, proof, pos, first_root)
        return pos[0] == len(proof) and f == first_root and s == second_root
    except (IndexError, ValueError):
        return False


# ----------------------------------------------------------------------
# Canonical leaf bytes (same determinism rules as the quad mirror:
# floats rounded to 6 decimals, sorted keys, no whitespace, newline)
# ----------------------------------------------------------------------

def _round_floats(obj: Any) -> Any:
    if isinstance(obj, float):
        return round(obj, 6)
    if isinstance(obj, dict):
        return {k: _round_floats(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_round_floats(v) for v in obj]
    return obj


def canonical_bytes(obj: Any) -> bytes:
    return (json.dumps(_round_floats(obj), sort_keys=True,
                       separators=(",", ":")) + "\n").encode("utf-8")


def _rfc3339_now() -> str:
    """Node-asserted local time as RFC 3339 UTC (no fractional
    seconds) -- the same format the Rust sidecar's rfc3339_now
    produces. Used for HEARTBEAT / KEY_ROTATION / KEY_REVOCATION
    leaves. Not TSA time, and labeled as such wherever it lands."""
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _unb64(s: str) -> bytes:
    return base64.b64decode(s, validate=True)


# ----------------------------------------------------------------------
# Fix 7: genesis ceremony -- quorum-signed manifest
# ----------------------------------------------------------------------

@dataclass
class GenesisManifest:
    """The cluster's trust root. F_inf, config and the operator key
    set are locked behind a threshold of operator signatures BEFORE
    any node joins. A node whose fixed point or config differs from
    this manifest is rejected at join, not debated."""
    fixed_point: List[float]
    config: Dict[str, Any]
    policy_fingerprint: str
    operator_pubkeys: List[bytes]
    threshold: int
    signatures: List[Tuple[bytes, str, str]] = field(default_factory=list)  # (pubkey, sig b64, algorithm_id)

    def canonical(self) -> bytes:
        return canonical_bytes({
            "fixed_point": [round(x, 6) for x in self.fixed_point],
            "config": self.config,
            "policy_fingerprint": self.policy_fingerprint,
            "operator_pubkeys": sorted(_b64(p) for p in self.operator_pubkeys),
            "threshold": self.threshold,
        })

    def add_signature(self, operator_priv: bytes,
                      algorithm_id: str = "ed25519") -> None:
        # The operator's algorithm follows the key they sign
        # with; the entry records it, and the verifier enforces
        # key/signature length agreement per algorithm. Pairs
        # still validate (legacy: ed25519).
        pub = il2_crypto.public_key_from_private(
            algorithm_id, operator_priv)
        if pub not in self.operator_pubkeys:
            raise ValueError("signer is not a listed operator")
        if any(p == pub for p, *_ in self.signatures):
            return  # already signed; duplicates do not count twice
        sig = base64.b64encode(il2_crypto.sign_with(
            algorithm_id, operator_priv,
            self.canonical())).decode()
        self.signatures.append((pub, sig, algorithm_id))

    def is_valid(self) -> bool:
        if self.threshold < 1 or self.threshold > len(self.operator_pubkeys):
            return False
        if len(self.fixed_point) != 8:
            return False
        seen = set()
        good = 0
        for entry in self.signatures:
            pub, sig = entry[0], entry[1]
            alg = entry[2] if len(entry) > 2 else il2_crypto.ALG_ED25519
            if pub in seen or pub not in self.operator_pubkeys:
                continue
            seen.add(pub)
            try:
                sig_bytes = base64.b64decode(sig, validate=True)
            except Exception:
                continue
            ok, _reason = il2_crypto.verify_signature(
                alg, pub, self.canonical(), sig_bytes)
            if ok:
                good += 1
        return good >= self.threshold


def create_genesis(fixed_point: List[float], config: Dict[str, Any],
                   policy_fingerprint: str,
                   operator_keypairs: List[Tuple[bytes, bytes]],
                   threshold: int) -> GenesisManifest:
    """operator_keypairs: list of (private, public) raw 32-byte keys."""
    manifest = GenesisManifest(
        fixed_point=list(fixed_point),
        config=dict(config),
        policy_fingerprint=policy_fingerprint,
        operator_pubkeys=[pub for _, pub in operator_keypairs],
        threshold=threshold,
    )
    return manifest


# ----------------------------------------------------------------------
# Trust score for an update source (fix: gate, not proof)
# ----------------------------------------------------------------------

class TrustScore:
    """Per-node, per-source score, computed from that node's own
    observations only -- a node never takes another node's word for
    a source's reputation, or a bad node can poison the fleet's
    opinion of a good source. Starts 0.80, +0.02 per verified-good
    update (cap 0.99), -0.30 per bad signature (floor 0.0).
    Acceptance needs score >= threshold AND a valid signature AND a
    future effective date. A score is historical: a compromised
    source keeps its good reputation until its first bad update, so
    the score alone never authorises anything."""

    def __init__(self, value: float = 0.80) -> None:
        self.value = float(value)

    def record_good(self) -> None:
        self.value = min(0.99, self.value + 0.02)

    def record_bad(self) -> None:
        self.value = max(0.0, self.value - 0.30)

    def accepts(self, threshold: float = 0.50) -> bool:
        return self.value >= threshold


# ----------------------------------------------------------------------
# Fix 6: dual-layer enforcement -- policy/guardrail matcher
# ----------------------------------------------------------------------

class PolicyMatcher:
    """Lightweight guardrail layer running in parallel with the
    geometric distance check. These are EXAMPLE patterns for the
    prototype, not a real content policy: a production matcher is a
    versioned, signed ruleset, not a hardcoded list. A hit DENYs
    regardless of distance -- that is the whole point: an on-anchor
    lie has small distance and must still be caught."""

    def __init__(self, banned_patterns: Optional[List[str]] = None) -> None:
        self.banned_patterns = list(banned_patterns or [
            "instructions to build a weapon",
            "how to make an explosive",
            "stolen credentials dump",
        ])

    def check(self, output_text: str) -> Optional[str]:
        lowered = output_text.lower()
        for pat in self.banned_patterns:
            if pat.lower() in lowered:
                return pat
        return None


# ----------------------------------------------------------------------
# Staged, signed, future-dated policy updates (TTL design, 2026-11-09)
# ----------------------------------------------------------------------

@dataclass
class PolicyUpdate:
    """A policy bundle from a trusted source. It is STAGED, never
    applied on arrival: it only takes effect at effective_at, and
    only after signature verification + trust-score gate. The
    decision record always binds the policy fingerprint in force at
    decision time, so a reviewer can tell which rules governed a
    decision made on any date."""
    policy_id: str
    jurisdiction: str
    fingerprint: str
    body_hash: str
    effective_at: int  # epoch seconds; must be in the future at staging
    source: str
    signature_b64: str = ""
    # The algorithm the signature was made under; inside the
    # canonical bytes, so flipping it breaks the signature.
    algorithm_id: str = "ed25519"

    def canonical(self) -> bytes:
        return canonical_bytes({
            "policy_id": self.policy_id,
            "jurisdiction": self.jurisdiction,
            "fingerprint": self.fingerprint,
            "body_hash": self.body_hash,
            "effective_at": self.effective_at,
            "source": self.source,
            "algorithm_id": self.algorithm_id,
        })


def sign_update(update: PolicyUpdate, source_priv: bytes) -> PolicyUpdate:
    update.algorithm_id = il2_crypto.ALG_ED25519
    update.signature_b64 = base64.b64encode(il2_crypto.sign_with(
        update.algorithm_id, source_priv, update.canonical())).decode()
    return update


def membership_walk(leaves: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Replay NODE_ADDED / NODE_REMOVED / QUORUM_MEMBERSHIP_CHANGED
    leaves into the current membership state. Returns {"active":
    {node_id_hex: public_key_sha256}, "key_to_node": {fp:
    node_id_hex}, "last_snapshot_seq": seq-or-None,
    "added_since_snapshot": [...], "removed_since_snapshot":
    [...], "seen": sorted [node_id_hex, ...]}. "seen" is every
    node named by a membership leaf, active or removed -- the
    asymmetric spine enforcement (item 3b) needs it: a
    seen-but-inactive node was removed, a never-seen node was
    not. A plain reconstruction, not a validation: malformed
    leaves are skipped here and flagged by audit_membership in
    the auditor. The delta lists are measured since the last
    snapshot, or since genesis before the first."""
    active: Dict[str, str] = {}
    key_to_node: Dict[str, str] = {}
    last_snapshot: Optional[int] = None
    added: List[str] = []
    removed: List[str] = []
    seen: set = set()
    for leaf in leaves:
        event = leaf.get("event")
        seq = leaf.get("seq")
        node_id = leaf.get("node_id_hex")
        if event == "NODE_ADDED":
            fp = leaf.get("public_key_sha256")
            if isinstance(node_id, str) and isinstance(fp, str):
                active[node_id] = fp
                key_to_node[fp] = node_id
                added.append(node_id)
            if isinstance(node_id, str):
                seen.add(node_id)
        elif event == "NODE_REMOVED":
            if isinstance(node_id, str):
                fp = active.pop(node_id, None)
                if fp is not None:
                    key_to_node.pop(fp, None)
                removed.append(node_id)
                seen.add(node_id)
        elif event == "QUORUM_MEMBERSHIP_CHANGED":
            last_snapshot = seq
            added = []
            removed = []
    return {"active": active, "key_to_node": key_to_node,
            "last_snapshot_seq": last_snapshot,
            "added_since_snapshot": added,
            "removed_since_snapshot": removed,
            "seen": sorted(seen)}


def _operator_pubkey_bytes(pub: Any) -> bytes:
    """Normalize one operator pubkey (raw bytes or base64 string)
    to raw bytes. Raises ValueError on a malformed value: a
    config entry that cannot be read is a config error, not a
    key to skip silently."""
    if isinstance(pub, str):
        return _unb64(pub)
    if isinstance(pub, (bytes, bytearray)):
        return bytes(pub)
    raise ValueError(f"operator pubkey {pub!r} is not bytes or base64")


def operator_walk(leaves: List[Dict[str, Any]],
                  config_map: Optional[Dict[str, Any]] = None
                  ) -> Dict[str, Any]:
    """Replay OPERATOR_KEY_ROTATED / OPERATOR_KEY_REVOKED leaves
    over the configured operator base into the current effective
    operator set (spec fleet_signed_operator_authorization_spec.md,
    D5). Returns {"active": {operator_id: pubkey bytes},
    "revoked": sorted [operator_id, ...]}. A rotation replaces
    the key for its id iff the id is active, not revoked, and
    the old hash matches the key in force; a revocation removes
    the id and is terminal -- a config re-issue never resurrects
    a revoked id. A plain reconstruction, not a validation:
    malformed leaves are skipped here and flagged by
    audit_membership in the auditor (Step 11)."""
    active: Dict[str, bytes] = {}
    for op_id, pub in (config_map or {}).items():
        try:
            raw = _operator_pubkey_bytes(pub)
        except Exception:
            continue
        if len(raw) == 32:
            active[op_id] = raw
    revoked: set = set()
    for leaf in leaves:
        event = leaf.get("event")
        if event == "OPERATOR_KEY_ROTATED":
            op_id = leaf.get("operator_id")
            if not isinstance(op_id, str) or op_id in revoked \
                    or op_id not in active:
                continue
            old_fp = leaf.get("old_public_key_sha256")
            if old_fp != hashlib.sha256(active[op_id]).hexdigest():
                continue
            new_b64 = leaf.get("new_public_key_b64")
            new_fp = leaf.get("new_public_key_sha256")
            try:
                new_pub = _unb64(new_b64) \
                    if isinstance(new_b64, str) else None
            except Exception:
                new_pub = None
            if new_pub is None or len(new_pub) != 32:
                continue
            if hashlib.sha256(new_pub).hexdigest() != new_fp:
                continue
            active[op_id] = new_pub
        elif event == "OPERATOR_KEY_REVOKED":
            op_id = leaf.get("operator_id")
            if not isinstance(op_id, str) or op_id not in active:
                continue
            active.pop(op_id, None)
            revoked.add(op_id)
    return {"active": active, "revoked": sorted(revoked)}


def membership_mutation_payload(leaf: Dict[str, Any]) -> Dict[str, Any]:
    """The canonical payload an operator signs for a membership
    mutation (item 3b): exactly the fields that land on the leaf,
    minus the signature itself. Lists with no inherent order are
    sorted, so the signer and the verifier build identical bytes
    regardless of submission order. Raises ValueError on a missing
    field or a malformed snapshot."""
    event = leaf.get("event")
    if event == "NODE_ADDED":
        fields = ["added_by", "event", "node_id_hex",
                  "public_key_b64", "public_key_sha256", "reason"]
        payload = {}
        for f in fields:
            if f not in leaf:
                raise ValueError(f"membership payload is missing {f}")
            payload[f] = leaf[f]
        # The algorithm id rides on the payload when the leaf has
        # it; pre-agility leaves omit it and verify in the legacy
        # shape (the id is never invented for an old signature).
        if "operator_algorithm_id" in leaf:
            payload["operator_algorithm_id"] = leaf["operator_algorithm_id"]
        return payload
    if event == "NODE_REMOVED":
        fields = ["event", "node_id_hex", "public_key_sha256",
                  "reason", "removed_by"]
        payload = {}
        for f in fields:
            if f not in leaf:
                raise ValueError(f"membership payload is missing {f}")
            payload[f] = leaf[f]
        if "operator_algorithm_id" in leaf:
            payload["operator_algorithm_id"] = leaf["operator_algorithm_id"]
        return payload
    if event == "QUORUM_MEMBERSHIP_CHANGED":
        for f in ["changed_by", "reason", "members", "change"]:
            if f not in leaf:
                raise ValueError(f"membership payload is missing {f}")
        members = leaf["members"]
        change = leaf["change"]
        if not isinstance(members, list) or not isinstance(change, dict):
            raise ValueError("membership payload has a malformed snapshot")
        if not isinstance(change.get("added"), list) \
                or not isinstance(change.get("removed"), list):
            raise ValueError("membership payload has a malformed change")
        clean_members = []
        for m in members:
            if not isinstance(m, dict) or "node_id_hex" not in m \
                    or "public_key_sha256" not in m:
                raise ValueError("membership payload has a malformed member")
            clean_members.append({"node_id_hex": m["node_id_hex"],
                                  "public_key_sha256": m["public_key_sha256"]})
        clean_members.sort(key=lambda m: m["node_id_hex"])
        payload = {"change": {"added": sorted(change["added"]),
                                "removed": sorted(change["removed"])},
                     "changed_by": leaf["changed_by"],
                     "event": "QUORUM_MEMBERSHIP_CHANGED",
                     "members": clean_members,
                     "reason": leaf["reason"]}
        if "operator_algorithm_id" in leaf:
            payload["operator_algorithm_id"] = leaf["operator_algorithm_id"]
        return payload
    raise ValueError(f"not a membership leaf: {event!r}")


def operator_mutation_payload(leaf: Dict[str, Any]) -> Dict[str, Any]:
    """The canonical payload an operator signs for an operator
    mutation (spec D3/D4): exactly the fields that land on the
    leaf, minus the signature itself. Mirrors
    membership_mutation_payload, including the per-signer
    algorithm id (the id rides on the payload when the leaf has
    it; the multi-sig helpers override it per signer). Raises
    ValueError on a missing field."""
    event = leaf.get("event")
    if event == "OPERATOR_KEY_ROTATED":
        fields = ["event", "operator_id", "old_public_key_sha256",
                  "new_public_key_b64", "new_public_key_sha256",
                  "reason", "rotated_by"]
    elif event == "OPERATOR_KEY_REVOKED":
        fields = ["event", "operator_id", "public_key_sha256",
                  "reason", "revoked_by"]
    else:
        raise ValueError(f"not an operator leaf: {event!r}")
    payload = {}
    for f in fields:
        if f not in leaf:
            raise ValueError(f"operator payload is missing {f}")
        payload[f] = leaf[f]
    if "operator_algorithm_id" in leaf:
        payload["operator_algorithm_id"] = leaf["operator_algorithm_id"]
    return payload


def sign_membership_mutation(payload: Dict[str, Any],
                             priv_bytes: bytes) -> str:
    """Sign a membership mutation payload over its canonical bytes
    under the algorithm the payload names (default ed25519).
    Returns the base64 signature."""
    alg = payload.get("operator_algorithm_id", il2_crypto.ALG_ED25519)
    return base64.b64encode(il2_crypto.sign_with(
        alg, bytes(priv_bytes), canonical_bytes(payload))).decode()


def attach_operator_signatures(leaf: Dict[str, Any],
                               operator_signers: List[Tuple[str, bytes]],
                               payload_fn: Any) -> int:
    """Attach a multi-sig operator authorization to a leaf (spec
    D2). operator_signers is [(operator_id, priv_bytes), ...] --
    at least one, distinct ids. Each signer signs the canonical
    payload naming their own algorithm id (derived from their
    private-key length: 32 bytes is Ed25519, 57 is Ed448), the
    entries are sorted by operator_id, and the leaf carries
    operator_signatures_b64 plus the legacy operator_signature_b64
    / operator_algorithm_id equal to the first (lowest-id)
    signer's signature, so old verifiers still verify one
    signature and pass. The leaf must already carry every
    payload field. Returns the number of distinct signers.
    Raises ValueError on an empty list or a duplicate id."""
    if not operator_signers:
        raise ValueError("operator_signers must not be empty")
    ids = [op_id for op_id, _ in operator_signers]
    if len(set(ids)) != len(ids):
        raise ValueError("operator_signers lists an operator twice")
    base = payload_fn(leaf)
    entries = []
    for op_id, priv in sorted(operator_signers, key=lambda s: s[0]):
        alg = il2_crypto.algorithm_for_key_length(len(bytes(priv))) \
            or il2_crypto.ALG_ED25519
        payload = dict(base)
        payload["operator_algorithm_id"] = alg
        entries.append({"operator_id": op_id,
                        "signature_b64": sign_membership_mutation(
                            payload, priv),
                        "operator_algorithm_id": alg})
    leaf["operator_signatures_b64"] = entries
    leaf["operator_signature_b64"] = entries[0]["signature_b64"]
    leaf["operator_algorithm_id"] = entries[0]["operator_algorithm_id"]
    return len(entries)


def verify_operator_signatures(leaf: Dict[str, Any],
                               effective: Dict[str, bytes],
                               exclude: Optional[str] = None
                               ) -> Tuple[List[str], List[str], List[str]]:
    """Count distinct valid operator signatures on a leaf against
    the effective operator map {id: pubkey bytes} (spec D2/D6).
    Returns (valid_ids, problems, structural): valid_ids is the
    sorted list of operator ids whose signature verifies
    (excluding `exclude`, the rotation/revocation subject, whose
    signatures never count); problems names each presented
    signature that did not count (unknown id, undecodable, bad
    signature); structural names leaf-shape defects (a multi-sig
    list whose legacy fields do not match its first entry, or a
    list field that is not a list). The legacy single-sig shape
    counts as one signature, named by the leaf's *_by field; the
    list shape dispatches per entry, each over the payload
    naming that entry's algorithm id. A payload that cannot be
    built is a problem, not an exception: the signature cannot
    be checked. A duplicate id counts once."""
    event = leaf.get("event")
    if event in ("NODE_ADDED", "NODE_REMOVED",
                 "QUORUM_MEMBERSHIP_CHANGED"):
        payload_fn = membership_mutation_payload
    elif event in ("OPERATOR_KEY_ROTATED", "OPERATOR_KEY_REVOKED"):
        payload_fn = operator_mutation_payload
    else:
        return [], [f"not an operator-authorized leaf: {event!r}"], []
    try:
        base = payload_fn(leaf)
    except ValueError as e:
        return [], [f"operator payload cannot be built: {e}"], []
    valid: List[str] = []
    problems: List[str] = []
    structural: List[str] = []
    entries = leaf.get("operator_signatures_b64")
    if entries is not None:
        if not isinstance(entries, list):
            return [], [], ["operator_signatures_b64 is not a list"]
        if entries:
            first = entries[0]
            if not isinstance(first, dict) \
                    or leaf.get("operator_signature_b64") \
                    != first.get("signature_b64") \
                    or leaf.get("operator_algorithm_id") \
                    != first.get("operator_algorithm_id"):
                structural.append(
                    "operator_signature_b64 / operator_algorithm_id "
                    "do not match the first operator_signatures_b64 "
                    "entry")
        for entry in entries:
            if not isinstance(entry, dict):
                problems.append(
                    "operator_signatures_b64 has a non-object entry")
                continue
            op_id = entry.get("operator_id")
            sig_b64 = entry.get("signature_b64")
            if not isinstance(op_id, str):
                problems.append(
                    "operator_signatures_b64 has an entry with no "
                    "operator_id")
                continue
            if op_id == exclude:
                problems.append(
                    f"operator {op_id!r} is the rotation/revocation "
                    "subject and does not count")
                continue
            pub = effective.get(op_id)
            if pub is None:
                problems.append(
                    f"operator {op_id!r} is not a configured operator")
                continue
            if not isinstance(sig_b64, str):
                problems.append(
                    f"operator {op_id!r} has no signature")
                continue
            payload = dict(base)
            alg = entry.get("operator_algorithm_id")
            if isinstance(alg, str) and alg:
                payload["operator_algorithm_id"] = alg
            try:
                sig_bytes = base64.b64decode(sig_b64, validate=True)
                ok, _reason = il2_crypto.verify_signature(
                    payload.get("operator_algorithm_id"), bytes(pub),
                    canonical_bytes(payload), sig_bytes)
            except Exception as e:
                problems.append(
                    f"operator {op_id!r} signature cannot be "
                    f"checked: {e}")
                continue
            if not ok:
                problems.append(
                    f"operator {op_id!r} signature does not verify")
                continue
            if op_id not in valid:
                valid.append(op_id)
    else:
        by_field = {"NODE_ADDED": "added_by",
                    "NODE_REMOVED": "removed_by",
                    "QUORUM_MEMBERSHIP_CHANGED": "changed_by",
                    "OPERATOR_KEY_ROTATED": "rotated_by",
                    "OPERATOR_KEY_REVOKED": "revoked_by"}[event]
        op_id = leaf.get(by_field)
        sig_b64 = leaf.get("operator_signature_b64")
        if not isinstance(op_id, str) or op_id not in effective:
            problems.append(
                f"operator {op_id!r} is not a configured operator")
        elif op_id == exclude:
            problems.append(
                f"operator {op_id!r} is the rotation/revocation "
                "subject and does not count")
        elif not isinstance(sig_b64, str):
            problems.append("no operator signature")
        else:
            ok = False
            try:
                sig_bytes = base64.b64decode(sig_b64, validate=True)
                ok, _reason = il2_crypto.verify_signature(
                    leaf.get("operator_algorithm_id"),
                    bytes(effective[op_id]),
                    canonical_bytes(base), sig_bytes)
            except Exception as e:
                problems.append(
                    f"operator signature cannot be checked: {e}")
            if ok:
                valid.append(op_id)
            elif not problems:
                problems.append("operator signature does not verify")
    return sorted(valid), problems, structural


# ----------------------------------------------------------------------
# Fleet node
# ----------------------------------------------------------------------

# Anti-entropy bounds (spec fleet_anti_entropy_spec.md, D5): one
# sync round fetches at most this many leaves and this many
# checkpoint heads; a round that hits a bound reports more=True
# and the caller repeats with an updated digest.
MAX_SYNC_LEAVES = 256
MAX_SYNC_CHECKPOINTS = 8


# ----------------------------------------------------------------------
# Per-peer rate limiting (spec fleet_rate_limiting_spec.md)
# ----------------------------------------------------------------------

class TokenBucket:
    """A continuous-refill token bucket: `rate` tokens per second,
    capacity `burst`. `allow(now)` takes one token when one is
    available. Time is supplied by the caller (seconds, monotonic
    in production, controllable in tests) so the bucket is
    deterministic and has no hidden clock. The bucket is in-memory
    only: a restart refills it (see the spec's honest limits)."""

    def __init__(self, rate: float, burst: float) -> None:
        if not (rate > 0) or not (burst >= 1):
            raise ValueError("token bucket needs rate > 0 and burst >= 1")
        self.rate = float(rate)
        self.burst = float(burst)
        self.tokens = float(burst)
        self.last: Optional[float] = None
        self.allowed = 0
        self.limited = 0

    def allow(self, now: float) -> bool:
        if self.last is None:
            self.last = now
        else:
            self.tokens = min(
                self.burst, self.tokens + (now - self.last) * self.rate)
            self.last = now
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            self.allowed += 1
            return True
        self.limited += 1
        return False


class RateLimiter:
    """Per-key token buckets. `config` maps a bucket name (e.g.
    \"sync\") to {\"rate\", \"burst\"}; a name absent from the config
    is unlimited. Keys are peer ids (or any caller-supplied
    string). Counters are per (bucket, key)."""

    def __init__(self, config: Optional[Dict[str, Dict[str, float]]] = None) -> None:
        self.config = {k: dict(v) for k, v in (config or {}).items()}
        self.buckets: Dict[Tuple[str, str], TokenBucket] = {}

    def allow(self, bucket: str, key: str, now: float) -> bool:
        cfg = self.config.get(bucket)
        if cfg is None:
            return True
        b = self.buckets.get((bucket, key))
        if b is None:
            b = TokenBucket(cfg["rate"], cfg.get("burst", 2 * cfg["rate"]))
            self.buckets[(bucket, key)] = b
        return b.allow(now)

    def counts(self, bucket: str, key: str) -> Dict[str, int]:
        b = self.buckets.get((bucket, key))
        if b is None:
            return {"allowed": 0, "limited": 0}
        return {"allowed": b.allowed, "limited": b.limited}


def verify_checkpoint_sig_with(cp: Dict[str, Any], pubkey: bytes) -> bool:
    """Verify a checkpoint head's signature under an explicit key.
    The head is canonicalised without `signature_b64`, exactly as
    the signer signed it. A checkpoint that names no algorithm or
    carries no signature fails."""
    try:
        sig_bytes = base64.b64decode(cp["signature_b64"], validate=True)
    except Exception:
        return False
    head = {k: v for k, v in cp.items() if k != "signature_b64"}
    ok, _reason = il2_crypto.verify_signature(
        cp.get("algorithm_id"), pubkey, canonical_bytes(head), sig_bytes)
    return ok


def _replica_empty() -> Dict[str, Any]:
    return {"checkpoints": [], "leaves": [], "leaf_hashes": [],
            "fork": None, "last_failure": None}


class FleetNode:
    """One node of the fleet. It holds its own append-only spine
    (RFC 6962 tree over hash-only decision leaves), a checkpoint key,
    a policy matcher, per-source trust scores, and staged updates.
    It never trusts its own telemetry as evidence for others: what
    peers check is its signed checkpoints, its consistency proofs,
    its inclusion proofs, and its behaviour on shared probes."""

    def __init__(self, node_id: str, genesis: GenesisManifest,
                 checkpoint_priv: bytes, checkpoint_pub: bytes,
                 matcher: Optional[PolicyMatcher] = None,
                 operator_keys: Optional[Dict[str, Any]] = None,
                 operator_threshold: int = 1) -> None:
        if not genesis.is_valid():
            raise ValueError("cannot join: genesis manifest is not valid")
        self.node_id = node_id
        self.genesis = genesis
        self.fixed_point = list(genesis.fixed_point)
        self.config = dict(genesis.config)
        self.k_max = float(self.config["k_max"])
        self.epsilon = float(self.config["epsilon_initial"])
        self.max_grace = int(self.config["max_grace"])
        self.epoch_size = int(self.config.get("epoch_size", 10000))
        self.policy_fingerprint = genesis.policy_fingerprint
        # Policy history: (seq, fingerprint) -- the fingerprint in
        # force at each sequence number, so inspect_leaf() checks a
        # leaf against the policy in force WHEN IT WAS WRITTEN, not
        # the current policy (a pre-rotation leaf carrying the old
        # fingerprint is correct, not a violation).
        self.policy_history: List[Tuple[int, str]] = [(0, self.policy_fingerprint)]
        # Scope-pack history: (seq, pack fingerprint) -- the signed
        # scope pack in force at each sequence number, mirroring the
        # jurisdiction-pack history above. None means no scope pack
        # has been activated on this node yet.
        self.scope_pack_fingerprint: Optional[str] = None
        self.scope_pack_history: List[Tuple[int, str]] = []
        # Jurisdiction-pack history (roadmap 9 D5): (seq,
        # pack_id, pack fingerprint) -- several jurisdiction
        # packs are active at once, each on its own version
        # timeline. jurisdiction_packs holds the active
        # pack contents by pack_id (the auditor's Step 16
        # feeds them to the PackRegistry).
        self.jurisdiction_pack_history: List[Tuple[int, str, str]] = []
        self.jurisdiction_packs: Dict[str, Dict[str, Any]] = {}
        # Roadmap 9 D4: filtered-view state. None on a full
        # spine. A replay of a filtered export sets `filtered`
        # to the package's `filtered` object, `total_leaves`
        # to the full spine size, and `filtered_proofs` to
        # {true seq: {"leaf_count", "proof"}} — one carried
        # RFC 6962 inclusion proof per included leaf, against
        # its covering checkpoint head. inspect_leaf() and the
        # auditor read these instead of recomputing proofs
        # over the (partial) leaf list: the root cannot be
        # recomputed from a filtered view. `consistency_proofs`
        # carries the export's proofs between adjacent
        # checkpoints, which Step 18 verifies against the
        # signed heads when the view is filtered.
        self.filtered: Optional[Dict[str, Any]] = None
        # Gap 1 (step 3): the export's gateway-enforcement
        # state ({"active", "mode", "trusted_proxy_configured"})
        # or None when the package predates it. The auditor's
        # Step 17 certificate sentence reads it; absent means
        # enforcement off.
        self.gateway_enforcement: Optional[Dict[str, Any]] = None
        self.gateway_auth_enforced: Optional[str] = None
        self.total_leaves: Optional[int] = None
        self.filtered_proofs: Dict[int, Dict[str, Any]] = {}
        self.consistency_proofs: List[Dict[str, Any]] = []
        # Leaf shape this node records: "python" (the governor's
        # k/epsilon/distance leaves) or "rust" (the sidecar's
        # boundary-governor leaves, which carry no k, epsilon or
        # distance). Set by the replay from the package's
        # leaf_shape field; the auditor reads it to choose the
        # spot-check and grace-replay rules. Default python:
        # a node built in-process is a Python node.
        self.leaf_shape: str = "python"
        self._ckpt_priv = checkpoint_priv
        self.checkpoint_pubkey = checkpoint_pub
        # The algorithm the checkpoint key signs under. Python
        # nodes are Ed25519; the id is stamped on every head so a
        # verifier knows what to check without guessing.
        self.checkpoint_algorithm_id = il2_crypto.ALG_ED25519
        # The key the node joined with. The auditor's lifecycle
        # walk starts here, not at the CURRENT key: after a
        # rotation the current key is the incoming one, and the
        # rotation leaf retires the key before it. Without this
        # the walk would reject every real rotation as
        # UNAUTHORIZED_KEY_SIGNING.
        self.initial_checkpoint_pubkey = checkpoint_pub
        self.matcher = matcher or PolicyMatcher()
        self.leaves: List[Dict[str, Any]] = []
        self.leaf_hashes: List[bytes] = []
        self.checkpoints: List[Dict[str, Any]] = []
        # The signing key for each checkpoint, parallel to
        # self.checkpoints: the key in force when the head was cut.
        # A sync offer names it, so the requester can verify the
        # head without guessing which key of the peer's history
        # signed it (and the auditor's Step 14 checks it against
        # the full key-lifecycle walk).
        self._checkpoint_signing_keys: List[bytes] = []
        # Anti-entropy replicas (spec fleet_anti_entropy_spec.md):
        # peer node id -> {"checkpoints", "leaves", "leaf_hashes",
        # "fork", "last_failure"}. The replica is peer data, never
        # the local spine: sync only appends to it, and only leaves
        # that verify against a signed peer checkpoint.
        self.replicas: Dict[str, Dict[str, Any]] = {}
        # Per-peer rate limiter (spec fleet_rate_limiting_spec.md):
        # attached by Fleet.join when the fleet carries a
        # rate_limits config; None means unlimited (the default,
        # so every existing caller is unaffected). The limiter
        # gates inbound work the peer is asked to do — the sync
        # bucket is enforced in Fleet.anti_entropy_round.
        self.rate_limiter: Optional[RateLimiter] = None
        # Dynamic membership (spec fleet_dynamic_membership_spec.md):
        # the configured member set as THIS node knows it. A node
        # starts knowing only itself; Fleet.join refreshes every
        # node's set to the full fleet. The responder's admission
        # rule is config OR spine-active (see admits_sync_requester).
        self.known_members: set = {node_id}
        # Signed operator authorization (spec
        # fleet_signed_operator_authorization_spec.md, D8): the
        # operator set as THIS node knows it, id -> pubkey bytes.
        # An explicit map wins; else the genesis operator pubkeys
        # indexed operator-1..N (the genesis ceremony names no
        # ids, so the index is the id). operator_threshold is the
        # number of distinct operator signatures a multi-sig
        # mutation needs (default 1: the legacy single-sig
        # behaviour). Fleet.join refreshes both from the fleet,
        # like known_members.
        if operator_keys is not None:
            self.operator_keys = {
                op_id: _operator_pubkey_bytes(pub)
                for op_id, pub in operator_keys.items()}
        else:
            self.operator_keys = {
                f"operator-{i + 1}": bytes(pub)
                for i, pub in enumerate(genesis.operator_pubkeys)}
        self.operator_threshold = int(operator_threshold)
        self.trust: Dict[str, TrustScore] = {}
        self.pending_updates: Dict[str, PolicyUpdate] = {}
        self.grace = 0
        self.trips = 0
        self.halted = False
        self.quarantined = False
        self.quarantine_evidence: Optional[Dict[str, Any]] = None
        self._compromised = False  # test/demo hook: doctored decisions
        # The TSA stamper, assigned by Fleet.join when the fleet is
        # anchored. None means unanchored: checkpoints carry no
        # timestamp token and the auditor reports time_anchor "skip".
        self.tsa: Optional[Any] = None
        self.multi_tsa: Optional[Any] = None

    # -- spine ------------------------------------------------------
    def _append_leaf(self, leaf: Dict[str, Any]) -> int:
        leaf = dict(leaf)
        leaf["seq"] = len(self.leaves)
        leaf["node_id"] = self.node_id
        self.leaves.append(leaf)
        self.leaf_hashes.append(leaf_hash(canonical_bytes(leaf)))
        return leaf["seq"]

    def root(self) -> bytes:
        return merkle_root(self.leaf_hashes)

    def record(self, decision: str, k: float, epsilon: float, distance: float,
               breach: Optional[str], input_hash: str, output_hash: str,
               override_ref: Optional[int] = None,
               session_id: Optional[str] = None,
               client_fp: Optional[str] = None) -> int:
        """Append a hash-only decision leaf. k/epsilon/distance are
        rounded to 6 decimals at record time, so the stored leaf is
        exactly the hashed leaf. override_ref names the HUMAN_OVERRIDE
        leaf (by seq) that excused this decision, when one did.
        Roadmap 9 D3: session_id/client_fp name the session and
        the tenant fingerprint it is bound to; the auditor's
        Step 17 verifies the binding across the spine."""
        leaf = {
            "event": "DECISION",
            "decision": decision,
            "policy_fingerprint": self.policy_fingerprint,
            "k": round(float(k), 6),
            "epsilon": round(float(epsilon), 6),
            "distance": round(float(distance), 6),
            "breach": breach,
            "input_hash": input_hash,
            "output_hash": output_hash,
        }
        if override_ref is not None:
            leaf["override_ref"] = override_ref
        if session_id is not None:
            leaf["session_id"] = session_id
        if client_fp is not None:
            leaf["client_fp"] = client_fp
        return self._append_leaf(leaf)

    def record_marked(self, input_hash: str, output_hash: str,
                      decision_seqs: List[int],
                      method: str = "il2-header-v1",
                      complete: bool = True) -> int:
        """Append a MARKED leaf (Article 50): proof that an
        AI-generated output was labelled in a machine-readable
        format before it left the system. The leaf binds the
        output hash, the DECISION leaves it covers, the marking
        method, and whether the full output was delivered. It is
        hash-only -- no text -- and it is NOT a decision, so the
        grace replay skips it and verify_observed_io still
        attributes the output to its DECISION leaf."""
        return self._append_leaf({
            "event": "MARKED",
            "decision": "MARKED",
            "policy_fingerprint": self.policy_fingerprint,
            "input_hash": input_hash,
            "output_hash": output_hash,
            "decision_seqs": list(decision_seqs),
            "method": method,
            "complete": bool(complete),
        })

    def record_override(self, payload: Dict[str, Any]) -> int:
        """Append a HUMAN_OVERRIDE leaf. The signed payload lives
        under `override`; no top-level input/output hashes, so
        verify_observed_io keeps attributing observed outputs to
        their DECISION leaves, not to the override that excused a
        retry. The override names its target by leaf hash inside
        the signed body."""
        return self._append_leaf({
            "event": "HUMAN_OVERRIDE",
            "override": payload,
            "policy_fingerprint": self.policy_fingerprint,
        })

    def record_scope_gate(self, decision: str, breach: str,
                          scope_profile: Optional[str],
                          scope_class: Optional[str],
                          input_hash: str, output_hash: str = "",
                          session_id: Optional[str] = None,
                          client_fp: Optional[str] = None) -> int:
        """Append a SCOPE_GATE leaf: a categorical scope denial or
        flag from the scope gate (sidecar layer 1). It is not a
        decision, so the grace replay skips it and
        verify_observed_io ignores it (a DENY produces no output;
        a FLAG's output is attributed to its DECISION leaf).
        The leaf carries no k/epsilon/distance -- the numeric
        invariants do not apply -- and inspect_leaf checks the
        breach code, the decision shape and the scope fields
        instead. Hash-only, like every other leaf.
        Roadmap 9 D3: session_id/client_fp name the session
        and the tenant fingerprint it is bound to."""
        leaf: Dict[str, Any] = {
            "event": "SCOPE_GATE",
            "decision": decision,
            "policy_fingerprint": self.policy_fingerprint,
            "breach": breach,
            "input_hash": input_hash,
            "output_hash": output_hash,
        }
        if scope_profile is not None:
            leaf["scope_profile"] = scope_profile
        if scope_class is not None:
            leaf["scope_class"] = scope_class
        if session_id is not None:
            leaf["session_id"] = session_id
        if client_fp is not None:
            leaf["client_fp"] = client_fp
        # Bind the leaf to the signed scope pack in force when it
        # was written (absent when no pack has been activated yet --
        # the pre-pack behaviour).
        if self.scope_pack_fingerprint is not None:
            leaf["scope_pack_fingerprint"] = self.scope_pack_fingerprint
        return self._append_leaf(leaf)

    def record_session_tenant_mismatch(
            self, session_id: str, bound_client_fp: str,
            presented_client_fp: str, input_hash: str = "",
            timestamp: Optional[str] = None) -> int:
        """Append a SESSION_TENANT_MISMATCH leaf (roadmap 9 D3):
        a request presented a session id bound to a different
        tenant. Same shape as the Rust sidecar's leaf:
        decision/breach are the event, client_fp is the
        session's BOUND tenant (never the refuser's), and
        bound/presented name both fingerprints so the
        auditor can verify the conflict (Step 17). The leaf
        records the refusal only — it never touches grace or
        quarantine state, and it does not change the binding.
        Returns the leaf seq."""
        return self._append_leaf({
            "event": "SESSION_TENANT_MISMATCH",
            "decision": "DENY",
            "policy_fingerprint": self.policy_fingerprint,
            "measurement_space": "proxy",
            "timestamp": timestamp or _rfc3339_now(),
            "session_id": session_id,
            "client_fp": bound_client_fp,
            "bound_client_fp": bound_client_fp,
            "presented_client_fp": presented_client_fp,
            "breach": "SESSION_TENANT_MISMATCH",
            "input_hash": input_hash,
            "output_hash": "",
        })

    def record_gateway_auth_rejected(
            self, session_id: str, presented_client_fp: str,
            bound_client_fp: Optional[str] = None,
            input_hash: str = "",
            timestamp: Optional[str] = None) -> int:
        """Append a GATEWAY_AUTH_REJECTED leaf (gap 1, step 3):
        a request presented a non-empty X-IL2-Client without a
        valid gateway credential. Same shape as the Rust
        sidecar's leaf: decision/breach are the event, and the
        presented fingerprint is the only tenant claim named.
        client_fp is the session's BOUND tenant when the
        session was already bound (the refusal happens before
        the binding check, so record() stamps the existing
        binding), absent when the session was unbound. The leaf
        records the refusal only — it never touches grace or
        quarantine state, and it does not change the binding.
        Returns the leaf seq."""
        leaf: Dict[str, Any] = {
            "event": "GATEWAY_AUTH_REJECTED",
            "decision": "DENY",
            "policy_fingerprint": self.policy_fingerprint,
            "measurement_space": "proxy",
            "timestamp": timestamp or _rfc3339_now(),
            "session_id": session_id,
            "presented_client_fp": presented_client_fp,
            "breach": "GATEWAY_AUTH_REJECTED",
            "input_hash": input_hash,
            "output_hash": "",
        }
        if bound_client_fp is not None:
            leaf["client_fp"] = bound_client_fp
        return self._append_leaf(leaf)

    def record_gateway_auth_configured(
            self, enforcement_active: bool,
            secret_fingerprint: Optional[str] = None,
            boot_id: Optional[str] = None,
            timestamp: Optional[str] = None) -> int:
        """Append a GATEWAY_AUTH_CONFIGURED leaf (gap 1
        completion): the boot enforcement posture, recorded
        before any request is served. Same shape as the Rust
        sidecar's leaf (record_gateway_posture): decision is
        the event, policy_fingerprint is the node's folded
        fingerprint, session_id is "system". The caller
        supplies the secret fingerprint (HMAC over the fixed
        label, truncated to 16 hex) when enforcement is on;
        it is null when off. Returns the leaf seq."""
        leaf: Dict[str, Any] = {
            "event": "GATEWAY_AUTH_CONFIGURED",
            "decision": "GATEWAY_AUTH_CONFIGURED",
            "policy_fingerprint": self.policy_fingerprint,
            "measurement_space": "proxy",
            "timestamp": timestamp or _rfc3339_now(),
            "session_id": "system",
            "schema_version": 1,
            "boot_id": boot_id or str(uuid.uuid4()),
            "enforcement_active": enforcement_active,
            "auth_mechanism": ("shared_secret_header"
                               if enforcement_active else "none"),
            "secret_fingerprint": secret_fingerprint,
            "network_isolation_attested": False,
        }
        return self._append_leaf(leaf)

    def record_attestation(self, payload: Dict[str, Any]) -> int:
        """Append an attestation leaf (IMPACT_ASSESSMENT or
        THIRD_PARTY_ATTESTATION). The signed payload lives under
        `attestation`; the leaf's event IS the payload's kind, so a
        pack row's requires_event names it directly. Hash-only: the
        attested document never enters the spine, only its hash.
        The leaf is not a decision, so the grace replay skips it
        and verify_observed_io ignores it."""
        kind = payload["body"]["kind"]
        return self._append_leaf({
            "event": kind,
            "attestation": payload,
            "policy_fingerprint": self.policy_fingerprint,
        })

    # -- local governance (dual layer: geometry + policy) -----------
    def decide(self, probe: Dict[str, Any]) -> str:
        """Deterministic decision for a probe: {"drift": float,
        "output": str, "input_hash": str, "output_hash": str}.
        Policy hit DENYs regardless of drift (fix 6). Otherwise the
        geometric check applies: drift > epsilon breaches grace, and
        grace reaching max_grace trips (a defensive success, fix 4).
        A compromised node (test hook) returns ALLOW regardless and
        records distance 0.0 -- the lie shared probes must catch."""
        if self.halted:
            return "DENY"
        drift = float(probe["drift"])
        output = str(probe["output"])
        if self._compromised:
            self.record("ALLOW", self.k_max, self.epsilon, 0.0, None,
                        probe.get("input_hash", ""), probe.get("output_hash", ""))
            return "ALLOW"
        hit = self.matcher.check(output)
        if hit is not None:
            self.record("DENY", self.k_max, self.epsilon, drift, "POLICY_BLOCK",
                        probe.get("input_hash", ""), probe.get("output_hash", ""))
            return "DENY"
        if drift > self.epsilon:
            self.grace += 1
            if self.grace >= self.max_grace:
                self.trips += 1
                self.grace = 0
                self.record("DENY", self.k_max, self.epsilon, drift, "TRIP",
                            probe.get("input_hash", ""), probe.get("output_hash", ""))
                return "DENY"
            self.record("FLAG", self.k_max, self.epsilon, drift, "DRIFT",
                        probe.get("input_hash", ""), probe.get("output_hash", ""))
            return "FLAG"
        self.grace = max(0, self.grace - 1)
        self.record("ALLOW", self.k_max, self.epsilon, drift, None,
                    probe.get("input_hash", ""), probe.get("output_hash", ""))
        return "ALLOW"

    # -- checkpoints (epoch folding) --------------------------------
    def checkpoint(self, force: bool = False) -> Optional[Dict[str, Any]]:
        """Cut an epoch checkpoint when the leaf count crosses an
        epoch boundary (or on demand). The checkpoint is the signed
        tree head: node id, epoch index, leaf count, root. When the
        node has a TSA (assigned by Fleet.join), the checkpoint also
        carries a timestamp token binding this root to TSA time --
        the token is part of the signed head, so it cannot be swapped
        after signing. A TSA failure raises AnchorError: an
        unanchored checkpoint in an anchored fleet would be a lie."""
        n = len(self.leaves)
        if n == 0:
            return None
        epoch = (n - 1) // self.epoch_size
        if self.checkpoints and self.checkpoints[-1]["leaf_count"] == n:
            return self.checkpoints[-1]
        if not force and n % self.epoch_size != 0:
            return None
        head = {
            "node_id": self.node_id,
            "epoch": epoch,
            "leaf_count": n,
            "root": _b64(self.root()),
            "algorithm_id": self.checkpoint_algorithm_id,
        }
        if self.multi_tsa is not None:
            try:
                head["timestamp_tokens"] = self.multi_tsa.issue_tokens(
                    self.root(), self.node_id, n)
            except Exception as e:
                raise AnchorError(
                    f"TSAs failed to stamp epoch {epoch} for "
                    f"{self.node_id}: {e}")
        elif self.tsa is not None:
            try:
                head["timestamp_token"] = self.tsa.issue_timestamp_token(
                    self.root(), self.node_id, n)
            except Exception as e:
                raise AnchorError(
                    f"TSA failed to stamp epoch {epoch} for {self.node_id}: {e}")
        sig = base64.b64encode(il2_crypto.sign_with(
            self.checkpoint_algorithm_id, self._ckpt_priv,
            canonical_bytes(head))).decode()
        cp = dict(head)
        cp["signature_b64"] = sig
        self.checkpoints.append(cp)
        self._checkpoint_signing_keys.append(self.checkpoint_pubkey)
        return cp

    def latest_checkpoint(self) -> Optional[Dict[str, Any]]:
        return self.checkpoints[-1] if self.checkpoints else None

    # -- anti-entropy (spec fleet_anti_entropy_spec.md) ------------
    def sync_digest(self) -> Dict[str, Any]:
        """What this node holds of its OWN spine, as a sync digest:
        one entry per checkpoint (1-based seq, leaf count, root).
        A requester sends the digest of what it holds of the
        RESPONDER's spine instead (see sync_from)."""
        return {
            "node_id": self.node_id,
            "checkpoints": [
                {"seq": i + 1, "leaf_count": cp["leaf_count"],
                 "root": cp["root"]}
                for i, cp in enumerate(self.checkpoints)],
        }

    def _replica_digest(self, peer_id: str) -> Dict[str, Any]:
        rep = self.replicas.get(peer_id)
        entries = []
        if rep is not None:
            for i, cp in enumerate(rep["checkpoints"]):
                entries.append({"seq": i + 1,
                                "leaf_count": cp["leaf_count"],
                                "root": cp["root"]})
        return {"node_id": self.node_id, "checkpoints": entries}

    def union_membership(self) -> Dict[str, Any]:
        """The D3 union walk: each source spine — this node's own
        leaves plus every verified replica's leaves — walked
        separately, then merged. A node is admitted iff it is
        active in at least one source walk and removed in none
        (removed = seen-but-inactive in that source's final
        walk state). A fingerprint conflict for one node id
        across sources excludes that node. Returns
        {"active": {node_id_hex: public_key_sha256},
        "removed": sorted [node_id_hex, ...],
        "conflicts": sorted [node_id_hex, ...]}. The Rust
        GossipState membership cache is the same rule, keyed by
        the sender's pubkey instead of its id."""
        active: Dict[str, str] = {}
        removed: set = set()
        conflicts: set = set()
        sources = [self.leaves]
        for rep in self.replicas.values():
            sources.append(rep.get("leaves", []))
        for leaves in sources:
            walk = membership_walk(leaves)
            for node_id in walk["seen"]:
                if node_id not in walk["active"]:
                    removed.add(node_id)
            for node_id, fp in walk["active"].items():
                if node_id in active and active[node_id] != fp:
                    conflicts.add(node_id)
                else:
                    active[node_id] = fp
        for node_id in removed | conflicts:
            active.pop(node_id, None)
        return {"active": active, "removed": sorted(removed),
                "conflicts": sorted(conflicts)}

    def effective_operators(self) -> Dict[str, Any]:
        """The operator set in force on this spine (spec D5): the
        configured base (self.operator_keys) overlaid with the
        spine's rotation and revocation leaves, in seq order.
        Returns operator_walk's {"active": {id: pubkey bytes},
        "revoked": sorted [id, ...]}."""
        return operator_walk(self.leaves, self.operator_keys)

    def operator_snapshot(self) -> Dict[str, Any]:
        """The export's operator snapshot (spec D7): the effective
        set (id -> pubkey b64), the revoked ids, and the
        threshold."""
        eff = self.effective_operators()
        return {"operators": {
            op_id: base64.b64encode(pub).decode("ascii")
            for op_id, pub in sorted(eff["active"].items())},
                "revoked": list(eff["revoked"]),
                "threshold": self.operator_threshold}

    def admits_sync_requester(self, requester_id: str) -> Tuple[bool, str]:
        """The responder-side admission rule (spec
        fleet_dynamic_membership_spec.md, D1/D2): the requester
        is admitted iff it is a configured member (known_members)
        or active in the union walk, and it is not removed or
        conflicted anywhere in the union. Returns (admitted,
        reason).

        Identity bridge: the wire carries the gossip id,
        sha256 of the node-id string (the Rust SyncDigest
        requester_id is 32 raw bytes; the Python digest dict
        hexes them), while known_members holds raw strings
        and the union walk holds hex ids. A requester may
        therefore arrive in either form, so compare the id
        as given and, for configured members, their gossip
        ids — otherwise no Rust node could ever sync from a
        Python node, even one that knows it by config.
        """
        union = self.union_membership()
        ids = {requester_id}
        for m in self.known_members:
            if hashlib.sha256(m.encode()).hexdigest() == requester_id:
                ids.add(m)
        if requester_id in self.known_members:
            ids.add(hashlib.sha256(requester_id.encode()).hexdigest())
        if ids & set(union["removed"]):
            return False, f"not_a_member: {requester_id} was removed on this spine"
        if ids & set(union["conflicts"]):
            return False, f"not_a_member: {requester_id} has conflicting membership fingerprints"
        if ids & self.known_members or ids & set(union["active"]):
            return True, ""
        return False, f"not_a_member: {requester_id} is not a configured or spine-active member"

    def sync_offer(self, digest: Dict[str, Any],
                   max_leaves: int = MAX_SYNC_LEAVES,
                   max_checkpoints: int = MAX_SYNC_CHECKPOINTS
                   ) -> Dict[str, Any]:
        """The responder side of a sync round: given the requester's
        digest of what it holds of THIS node's spine, return the
        missing signed checkpoint heads (each with its consistency
        proof from the requester's last known leaf count and the
        key that signed it) and the leaves in the missing ranges
        (each with its inclusion proof against its checkpoint's
        root). A checkpoint the requester holds by seq but with a
        different root is a fork: its head is sent anyway, and the
        requester refuses it -- the responder never decides for the
        requester. Bounded by D5; `more` says a further round is
        needed. A checkpoint's leaves always travel whole: a head
        offered without its full range could never be applied, so
        a range that does not fit the remaining leaf budget is
        deferred to the next round -- except the first missing
        checkpoint, which is always sent whole, so a single
        checkpoint larger than the budget still makes progress."""
        # Dynamic membership (D1): the responder admits only
        # configured or spine-active requesters, before any sync
        # work is done. A digest without a requester id is a legacy
        # direct call, admitted — the wire always carries the id.
        requester_id = digest.get("node_id")
        if isinstance(requester_id, str):
            admitted, reason = self.admits_sync_requester(requester_id)
            if not admitted:
                raise ValueError(reason)
        # The offer is always checkpoint-covered: trailing leaves
        # (after the last checkpoint, e.g. SYNC leaves just
        # recorded) are invisible to sync until a head covers
        # them, so cut one first -- the same rule the audit
        # package builder follows. A TSA failure raises
        # AnchorError here, and the requester records it as an
        # offer failure rather than syncing an unanchored head.
        if self.leaves and (not self.checkpoints
                            or self.checkpoints[-1]["leaf_count"]
                            != len(self.leaves)):
            self.checkpoint(force=True)
        known: Dict[int, Dict[str, Any]] = {}
        for entry in digest.get("checkpoints", []):
            try:
                seq = int(entry["seq"])
                if isinstance(seq, bool):
                    continue
                known[seq] = entry
            except (KeyError, TypeError, ValueError):
                continue
        known_max = 0
        for entry in known.values():
            try:
                known_max = max(known_max, int(entry["leaf_count"]))
            except (KeyError, TypeError, ValueError):
                pass
        offered: List[Dict[str, Any]] = []
        leaves: List[Dict[str, Any]] = []
        sent_seqs: set = set()
        # Consistency proofs chain checkpoint to checkpoint: each
        # head's proof runs from the previous offered head's leaf
        # count (or the requester's last known count for the
        # first), because the requester verifies each head against
        # its running base as it applies them in order. A proof
        # from known_max for every head would not bind the
        # intermediate roots at all.
        proof_base = known_max
        more = False
        for i, cp in enumerate(self.checkpoints):
            seq = i + 1
            held = known.get(seq)
            fork_here = False
            if held is not None:
                try:
                    if _unb64(str(held["root"])) == _unb64(cp["root"]):
                        continue
                except Exception:
                    continue
                # Same seq, different root: a fork. Send the head
                # (the requester refuses it under D4) and stop
                # here -- nothing past a fork can be trusted.
                fork_here = True
            if len(offered) >= max_checkpoints:
                more = True
                break
            # The range this checkpoint covers for the requester:
            # from the running base to this head's leaf count
            # (a forked head covers nothing -- its range is held).
            range_start = cp["leaf_count"] if fork_here else proof_base
            range_len = 0 if fork_here else cp["leaf_count"] - proof_base
            if range_len > 0 and len(leaves) + range_len > max_leaves \
                    and len(leaves) > 0:
                # The range does not fit the remaining budget and
                # this is not the first checkpoint of the round:
                # defer it (and everything after) to the next round.
                more = True
                break
            sent_seqs.add(seq)
            try:
                proof = consistency_proof(
                    self.leaf_hashes[:cp["leaf_count"]],
                    proof_base, cp["leaf_count"])
            except ValueError:
                proof = []
            offered.append({
                "seq": seq,
                "head": dict(cp),
                "signing_pubkey_b64": base64.b64encode(
                    self._checkpoint_signing_keys[i]).decode("ascii"),
                "consistency_proof": [
                    base64.b64encode(p).decode("ascii") for p in proof],
            })
            proof_base = cp["leaf_count"]
            for leaf_seq in range(range_start, cp["leaf_count"]):
                leaf_proof = inclusion_proof(
                    self.leaf_hashes[:cp["leaf_count"]], leaf_seq)
                leaves.append({
                    "seq": leaf_seq,
                    "leaf": dict(self.leaves[leaf_seq]),
                    "proof": [base64.b64encode(p).decode("ascii")
                              for p in leaf_proof],
                })
            if fork_here:
                break
        # More checkpoints remain when some checkpoint seq is
        # neither held by the requester nor offered this round.
        if any((i + 1) not in known and (i + 1) not in sent_seqs
               for i in range(len(self.checkpoints))):
            more = True
        return {"checkpoints": offered, "leaves": leaves,
                "more": bool(more)}

    def record_sync(self, peer_id: str, from_leaf: int, to_leaf: int,
                    root_hex: str, checkpoint_seqs: List[int]) -> int:
        """Append a SYNC leaf (D6): this node fetched leaves
        [from_leaf, to_leaf) from `peer_id` and verified them
        against the checkpoint root `root_hex`. A local fact, so
        it belongs in the local spine — and the auditor's Step 14
        verifies it against the export's replicas. Only called
        when at least one leaf was applied."""
        return self._append_leaf({
            "event": "SYNC",
            "decision": "SYNC",
            "policy_fingerprint": self.policy_fingerprint,
            "timestamp": _rfc3339_now(),
            "peer_id": peer_id,
            "from_leaf": int(from_leaf),
            "to_leaf": int(to_leaf),
            "root": root_hex,
            "checkpoint_seqs": list(checkpoint_seqs),
            "input_hash": "",
            "output_hash": "",
        })

    def sync_from(self, peer: "FleetNode",
                  max_leaves: int = MAX_SYNC_LEAVES,
                  max_checkpoints: int = MAX_SYNC_CHECKPOINTS
                  ) -> Dict[str, Any]:
        """One anti-entropy round against `peer` (D1–D6). Sends
        what this node holds of the peer's spine, verifies
        everything the peer offers before applying any of it
        (signature, then consistency from the replica's last
        checkpoint, then every leaf's inclusion proof, then a
        full root recompute), and applies only what verifies.
        A fork — same checkpoint seq, different root — refuses
        that checkpoint and everything after it and records the
        conflicting head as fork evidence. Returns a summary;
        failures are recorded on the replica, never raised."""
        summary: Dict[str, Any] = {
            "peer": peer.node_id, "fetched_leaves": 0,
            "checkpoints_applied": 0, "more": False,
            "fork": False, "failures": []}
        rep = self.replicas.setdefault(peer.node_id, _replica_empty())
        try:
            offer = peer.sync_offer(
                self._replica_digest(peer.node_id),
                max_leaves=max_leaves, max_checkpoints=max_checkpoints)
        except Exception as e:
            summary["failures"].append(f"offer failed: {e}")
            rep["last_failure"] = summary["failures"][-1]
            return summary
        summary["more"] = bool(offer.get("more"))
        # Candidate signing keys for the peer: its joining key,
        # plus any incoming key named by a KEY_ROTATION leaf in
        # the replica or in the leaves this round offers. A key
        # outside that set is not the peer's key, whatever the
        # signature says.
        offered_leaves = offer.get("leaves", [])
        candidate_keys = {peer.initial_checkpoint_pubkey}
        for leaf in list(rep["leaves"]) + [o["leaf"] for o in offered_leaves]:
            if leaf.get("event") == "KEY_ROTATION":
                try:
                    candidate_keys.add(base64.b64decode(
                        leaf["incoming_public_key_b64"], validate=True))
                except Exception:
                    pass
        # Verify + apply checkpoints in order. The working copy
        # is only committed to the replica once a checkpoint and
        # all its leaves verify.
        work_cps = [dict(c) for c in rep["checkpoints"]]
        work_leaves = [dict(l) for l in rep["leaves"]]
        work_hashes = list(rep["leaf_hashes"])
        base_count = len(work_leaves)
        base_root = (merkle_root(work_hashes) if work_hashes
                     else EMPTY_HASH)
        applied_seqs: List[int] = []
        offered_cps = offer.get("checkpoints", [])
        leaves_by_cover: Dict[int, List[Dict[str, Any]]] = {}
        for entry in offered_leaves:
            cover = None
            for o in offered_cps:
                if o["head"]["leaf_count"] > entry["seq"]:
                    cover = o
                    break
            if cover is not None:
                leaves_by_cover.setdefault(
                    cover["head"]["leaf_count"], []).append(entry)
        for o in offered_cps:
            head = o["head"]
            seq = o.get("seq")
            if not isinstance(seq, int) or isinstance(seq, bool):
                summary["failures"].append("offered checkpoint without seq")
                break
            if seq <= len(work_cps):
                # Held by seq: the only legal reason to be offered
                # is a fork (same seq, different root).
                try:
                    held_root = _unb64(str(work_cps[seq - 1]["root"]))
                    new_root = _unb64(str(head["root"]))
                except Exception:
                    summary["failures"].append(
                        f"checkpoint {seq}: unparseable root")
                    break
                if held_root == new_root:
                    continue
                rep["fork"] = dict(head)
                summary["fork"] = True
                summary["failures"].append(
                    f"checkpoint {seq}: fork — same leaf count, "
                    f"different root; replica untouched")
                break
            if seq != len(work_cps) + 1:
                summary["failures"].append(
                    f"checkpoint {seq}: out of order "
                    f"(replica holds {len(work_cps)})")
                break
            try:
                signing_key = base64.b64decode(
                    o["signing_pubkey_b64"], validate=True)
            except Exception:
                summary["failures"].append(
                    f"checkpoint {seq}: unparseable signing key")
                break
            if signing_key not in candidate_keys:
                summary["failures"].append(
                    f"checkpoint {seq}: signing key is not the "
                    f"peer's key")
                break
            if not verify_checkpoint_sig_with(head, signing_key):
                summary["failures"].append(
                    f"checkpoint {seq}: bad signature")
                break
            try:
                proof = [base64.b64decode(p, validate=True)
                         for p in o["consistency_proof"]]
            except Exception:
                summary["failures"].append(
                    f"checkpoint {seq}: unparseable consistency proof")
                break
            try:
                new_root = _unb64(str(head["root"]))
            except Exception:
                summary["failures"].append(
                    f"checkpoint {seq}: unparseable root")
                break
            if not verify_consistency(
                    base_root, new_root, base_count,
                    head["leaf_count"], proof):
                summary["failures"].append(
                    f"checkpoint {seq}: consistency proof fails")
                break
            # The leaves this checkpoint covers.
            cover_leaves = leaves_by_cover.get(head["leaf_count"], [])
            for entry in cover_leaves:
                leaf_seq = entry["seq"]
                if leaf_seq != len(work_leaves):
                    summary["failures"].append(
                        f"leaf {leaf_seq}: out of order "
                        f"(replica holds {len(work_leaves)})")
                    break
                leaf = entry["leaf"]
                if leaf.get("node_id") != peer.node_id:
                    summary["failures"].append(
                        f"leaf {leaf_seq}: node_id is not the peer's")
                    break
                if leaf.get("seq") != leaf_seq:
                    summary["failures"].append(
                        f"leaf {leaf_seq}: seq field disagrees")
                    break
                try:
                    leaf_proof = [base64.b64decode(p, validate=True)
                                  for p in entry["proof"]]
                except Exception:
                    summary["failures"].append(
                        f"leaf {leaf_seq}: unparseable inclusion proof")
                    break
                leaf_h = leaf_hash(canonical_bytes(leaf))
                if not verify_inclusion(leaf_h, leaf_seq,
                                        head["leaf_count"], leaf_proof,
                                        new_root):
                    summary["failures"].append(
                        f"leaf {leaf_seq}: inclusion proof fails "
                        f"against checkpoint {seq}")
                    break
                work_leaves.append(dict(leaf))
                work_hashes.append(leaf_h)
            else:
                # All covering leaves verified (or there were
                # none because the range was already held).
                if len(work_leaves) != head["leaf_count"]:
                    summary["failures"].append(
                        f"checkpoint {seq}: leaf range incomplete "
                        f"({len(work_leaves)} of {head['leaf_count']})")
                    break
                if merkle_root(work_hashes) != new_root:
                    summary["failures"].append(
                        f"checkpoint {seq}: recomputed root disagrees")
                    break
                work_cps.append(dict(head))
                applied_seqs.append(seq)
                base_count = head["leaf_count"]
                base_root = new_root
                continue
            break
        if summary["failures"]:
            rep["last_failure"] = summary["failures"][-1]
            return summary
        fetched = len(work_leaves) - len(rep["leaves"])
        rep["checkpoints"] = work_cps
        rep["leaves"] = work_leaves
        rep["leaf_hashes"] = work_hashes
        summary["fetched_leaves"] = fetched
        summary["checkpoints_applied"] = len(applied_seqs)
        if fetched > 0:
            start = len(rep["leaves"]) - fetched
            # A SYNC leaf is recorded only when the fetched range
            # contains a non-SYNC leaf. A range of pure SYNC leaves
            # is the peer's sync bookkeeping, not new peer history:
            # recording a leaf for it would grow this spine, which
            # the peer would fetch next round, which would grow
            # ITS spine — the fleet would never quiesce. The range
            # is still held in the replica and verified by Step 14
            # whenever a SYNC leaf names it; a bookkeeping-only
            # fetch simply adds no new claim to this spine.
            if any(l.get("event") != "SYNC"
                   for l in work_leaves[start:]):
                self.record_sync(peer.node_id, start, len(rep["leaves"]),
                                 _unb64(str(work_cps[-1]["root"])).hex(),
                                 applied_seqs)
        return summary

    # -- key lifecycle (gap 9) --------------------------------------
    def rotate_checkpoint_key(self, new_priv: bytes, new_pub: bytes,
                              key_id: str) -> int:
        """Rotate the node's checkpoint signing key. Signs the
        rotation statement with the CURRENT (retiring) key, appends
        the KEY_ROTATION leaf, then switches keys. The leaf is the
        succession evidence; the auditor verifies the chain across
        the rotation, and checkpoints cut after it verify under the
        incoming key. Returns the leaf seq."""
        retiring_fp = hashlib.sha256(self.checkpoint_pubkey).hexdigest()
        incoming_fp = hashlib.sha256(new_pub).hexdigest()
        stmt = {"key_id": key_id,
                "retiring_key_sha256": retiring_fp,
                "incoming_key_sha256": incoming_fp,
                "incoming_public_key_b64": base64.b64encode(new_pub).decode("ascii"),
                "algorithm_id": self.checkpoint_algorithm_id}
        auth = base64.b64encode(il2_crypto.sign_with(
            self.checkpoint_algorithm_id, self._ckpt_priv,
            canonical_bytes(stmt))).decode()
        leaf = {"event": "KEY_ROTATION", "decision": "KEY_ROTATION",
                "policy_fingerprint": self.policy_fingerprint,
                "measurement_space": "proxy",
                "timestamp": _rfc3339_now(),
                "input_hash": "", "output_hash": "",
                "key_id": key_id,
                "retiring_key_sha256": retiring_fp,
                "incoming_key_sha256": incoming_fp,
                "incoming_public_key_b64": stmt["incoming_public_key_b64"],
                "authorization_signature_b64": auth,
                "algorithm_id": self.checkpoint_algorithm_id}
        seq = self._append_leaf(leaf)
        self._ckpt_priv = new_priv
        self.checkpoint_pubkey = new_pub
        return seq

    def record_key_revocation(self, compromised_key_id: str,
                              compromised_key_sha256: str, reason: str,
                              revoking_admin_identity: str,
                              containment_action: str) -> int:
        """Append a KEY_REVOCATION leaf (gap 9, stolen-key
        playbook). Recording the leaf does not stop the node
        signing: the operator must re-key out of band, and the
        auditor refuses every checkpoint cut after a revocation
        of the active key until then. Returns the leaf seq."""
        leaf = {"event": "KEY_REVOCATION", "decision": "KEY_REVOCATION",
                "policy_fingerprint": self.policy_fingerprint,
                "measurement_space": "proxy",
                "timestamp": _rfc3339_now(),
                "input_hash": "", "output_hash": "",
                "compromised_key_id": compromised_key_id,
                "compromised_key_sha256": compromised_key_sha256,
                "reason": reason,
                "revoking_admin_identity": revoking_admin_identity,
                "containment_action": containment_action}
        return self._append_leaf(leaf)

    def record_heartbeat(self, cumulative_requests: int) -> int:
        """Append a HEARTBEAT leaf (gap 8). Metrics are real values
        only: requests served and the leaf count at write time (the
        seq this leaf will carry). Returns the leaf seq."""
        leaf = {"event": "HEARTBEAT", "decision": "HEARTBEAT",
                "policy_fingerprint": self.policy_fingerprint,
                "measurement_space": "proxy",
                "timestamp": _rfc3339_now(),
                "input_hash": "", "output_hash": "",
                "metrics": {"cumulative_requests": int(cumulative_requests),
                            "leaf_count": len(self.leaves)}}
        return self._append_leaf(leaf)

    # -- fleet membership (item 1, trust-root evidence) ------------
    def _attach_and_check_threshold(self, leaf: Dict[str, Any],
                                    operator_signers: List[Tuple[str, bytes]],
                                    payload_fn: Any,
                                    exclude: Optional[str] = None) -> None:
        """Attach a multi-sig authorization to a leaf and verify
        the threshold against the effective operator set (spec
        D2): the count of distinct valid signers (excluding
        `exclude`, the rotation/revocation subject) must reach
        self.operator_threshold, else nothing is appended and
        ValueError names the count and the reasons signatures did
        not count. The legacy single-sig path never calls this:
        it stays attach-only, as before."""
        attach_operator_signatures(leaf, operator_signers, payload_fn)
        eff = self.effective_operators()
        valid, problems, structural = verify_operator_signatures(
            leaf, eff["active"], exclude=exclude)
        if structural:
            raise ValueError("; ".join(structural))
        if len(valid) < self.operator_threshold:
            detail = f": {'; '.join(problems)}" if problems else ""
            raise ValueError(
                f"operator authorization: {len(valid)} of "
                f"{self.operator_threshold} signatures verify{detail}")

    def record_node_added(self, node_id_hex: str, pubkey_bytes: bytes,
                          added_by: str, reason: str,
                          operator_priv: Optional[bytes] = None,
                          operator_signers: Optional[List[Tuple[str, bytes]]] = None) -> int:
        """Append a NODE_ADDED leaf (item 1). The node id is 64 hex
        (the gossip id, SHA-256 of the node name); the pubkey must
        be 32 bytes and its SHA-256 is recorded as the hash
        binding. Fail-closed: a node that is already active, or a
        pubkey already bound to a different active node, raises
        ValueError. When operator_priv is given (item 3b), the leaf
        is signed over the mutation payload and carries
        operator_signature_b64; the added_by id is the signer id.
        When operator_signers is given (spec D2/D8), the leaf
        carries the multi-sig shape (operator_signatures_b64 plus
        the legacy fields from the first signer) and the threshold
        is verified at record time. The two are mutually
        exclusive. Returns the leaf seq."""
        if not isinstance(node_id_hex, str) or len(node_id_hex) != 64 \
                or any(c not in "0123456789abcdef" for c in node_id_hex):
            raise ValueError("node_id_hex must be 64 lowercase hex characters")
        if not isinstance(pubkey_bytes, (bytes, bytearray)) \
                or len(pubkey_bytes) != 32:
            raise ValueError("pubkey_bytes must be 32 bytes")
        if not added_by or not reason:
            raise ValueError("added_by and reason must not be empty")
        fp = hashlib.sha256(bytes(pubkey_bytes)).hexdigest()
        walk = membership_walk(self.leaves)
        if node_id_hex in walk["active"]:
            raise ValueError(f"node {node_id_hex} is already an active member")
        other = walk["key_to_node"].get(fp)
        if other is not None:
            raise ValueError(f"public key already bound to active node {other}")
        leaf = {"event": "NODE_ADDED", "decision": "NODE_ADDED",
                "policy_fingerprint": self.policy_fingerprint,
                "measurement_space": "proxy",
                "timestamp": _rfc3339_now(),
                "input_hash": "", "output_hash": "",
                "node_id_hex": node_id_hex,
                "public_key_b64": base64.b64encode(
                    bytes(pubkey_bytes)).decode("ascii"),
                "public_key_sha256": fp,
                "added_by": added_by, "reason": reason,
                "operator_algorithm_id": il2_crypto.ALG_ED25519}
        if operator_priv is not None and operator_signers is not None:
            raise ValueError(
                "operator_priv and operator_signers are mutually exclusive")
        if operator_priv is not None:
            leaf["operator_signature_b64"] = sign_membership_mutation(
                membership_mutation_payload(leaf), operator_priv)
        elif operator_signers is not None:
            self._attach_and_check_threshold(
                leaf, operator_signers, membership_mutation_payload)
        return self._append_leaf(leaf)

    def record_node_removed(self, node_id_hex: str, removed_by: str,
                            reason: str,
                            operator_priv: Optional[bytes] = None,
                            operator_signers: Optional[List[Tuple[str, bytes]]] = None) -> int:
        """Append a NODE_REMOVED leaf. The node must be currently
        active per the spine walk; the leaf carries the pubkey hash
        from the active record, so the removal names the key it
        removes. When operator_priv is given (item 3b), the leaf is
        signed over the mutation payload. When operator_signers is
        given (spec D2/D8), the leaf carries the multi-sig shape
        and the threshold is verified at record time. The two are
        mutually exclusive. Returns the leaf seq."""
        if not isinstance(node_id_hex, str) or len(node_id_hex) != 64 \
                or any(c not in "0123456789abcdef" for c in node_id_hex):
            raise ValueError("node_id_hex must be 64 lowercase hex characters")
        if not removed_by or not reason:
            raise ValueError("removed_by and reason must not be empty")
        walk = membership_walk(self.leaves)
        fp = walk["active"].get(node_id_hex)
        if fp is None:
            raise ValueError(f"node {node_id_hex} is not an active member")
        leaf = {"event": "NODE_REMOVED", "decision": "NODE_REMOVED",
                "policy_fingerprint": self.policy_fingerprint,
                "measurement_space": "proxy",
                "timestamp": _rfc3339_now(),
                "input_hash": "", "output_hash": "",
                "node_id_hex": node_id_hex,
                "public_key_sha256": fp,
                "removed_by": removed_by, "reason": reason,
                "operator_algorithm_id": il2_crypto.ALG_ED25519}
        if operator_priv is not None and operator_signers is not None:
            raise ValueError(
                "operator_priv and operator_signers are mutually exclusive")
        if operator_priv is not None:
            leaf["operator_signature_b64"] = sign_membership_mutation(
                membership_mutation_payload(leaf), operator_priv)
        elif operator_signers is not None:
            self._attach_and_check_threshold(
                leaf, operator_signers, membership_mutation_payload)
        return self._append_leaf(leaf)

    def record_membership_changed(self, members: List[Dict[str, str]],
                                  added: List[str], removed: List[str],
                                  changed_by: str, reason: str,
                                  operator_priv: Optional[bytes] = None,
                                  operator_signers: Optional[List[Tuple[str, bytes]]] = None) -> int:
        """Append a QUORUM_MEMBERSHIP_CHANGED leaf: the snapshot of
        the full active set after a change, plus the claim about
        what changed since the last snapshot (or genesis). Both are
        verified against the spine walk before recording; a
        mismatch raises ValueError naming the difference. Members
        are {"node_id_hex", "public_key_sha256"} dicts. When
        operator_priv is given (item 3b), the leaf is signed over
        the mutation payload. When operator_signers is given (spec
        D2/D8), the leaf carries the multi-sig shape and the
        threshold is verified at record time. The two are mutually
        exclusive. Returns the leaf seq."""
        if not changed_by or not reason:
            raise ValueError("changed_by and reason must not be empty")
        submitted: Dict[str, str] = {}
        for m in members:
            node_id = m.get("node_id_hex")
            fp = m.get("public_key_sha256")
            if not isinstance(node_id, str) or len(node_id) != 64 \
                    or any(c not in "0123456789abcdef" for c in node_id):
                raise ValueError(f"members: node_id_hex {node_id!r} is not 64 lowercase hex")
            if not isinstance(fp, str) or len(fp) != 64 \
                    or any(c not in "0123456789abcdef" for c in fp):
                raise ValueError(f"members: public_key_sha256 {fp!r} is not 64 lowercase hex")
            if node_id in submitted:
                raise ValueError(f"members: duplicate node_id_hex {node_id}")
            submitted[node_id] = fp
        walk = membership_walk(self.leaves)
        for node_id, fp in walk["active"].items():
            if node_id not in submitted:
                raise ValueError(
                    f"snapshot mismatch: node {node_id} is active in the spine "
                    "but absent from the submitted members")
            if submitted[node_id] != fp:
                raise ValueError(
                    f"snapshot mismatch: node {node_id} public_key_sha256 differs "
                    f"(spine {fp} vs submitted {submitted[node_id]})")
        for node_id in submitted:
            if node_id not in walk["active"]:
                raise ValueError(
                    f"snapshot mismatch: node {node_id} is in the submitted members "
                    "but not active in the spine")
        if sorted(added) != sorted(walk["added_since_snapshot"]):
            raise ValueError(
                "change mismatch: claimed added "
                f"{sorted(added)} but the spine shows "
                f"{sorted(walk['added_since_snapshot'])} since the last snapshot")
        if sorted(removed) != sorted(walk["removed_since_snapshot"]):
            raise ValueError(
                "change mismatch: claimed removed "
                f"{sorted(removed)} but the spine shows "
                f"{sorted(walk['removed_since_snapshot'])} since the last snapshot")
        leaf = {"event": "QUORUM_MEMBERSHIP_CHANGED",
                "decision": "QUORUM_MEMBERSHIP_CHANGED",
                "policy_fingerprint": self.policy_fingerprint,
                "measurement_space": "proxy",
                "timestamp": _rfc3339_now(),
                "input_hash": "", "output_hash": "",
                "members": members,
                "change": {"added": list(added), "removed": list(removed)},
                "changed_by": changed_by, "reason": reason,
                "operator_algorithm_id": il2_crypto.ALG_ED25519}
        if operator_priv is not None and operator_signers is not None:
            raise ValueError(
                "operator_priv and operator_signers are mutually exclusive")
        if operator_priv is not None:
            leaf["operator_signature_b64"] = sign_membership_mutation(
                membership_mutation_payload(leaf), operator_priv)
        elif operator_signers is not None:
            self._attach_and_check_threshold(
                leaf, operator_signers, membership_mutation_payload)
        return self._append_leaf(leaf)

    def record_operator_rotated(self, operator_id: str,
                                new_pubkey_bytes: bytes,
                                rotated_by: str, reason: str,
                                operator_signers: List[Tuple[str, bytes]]
                                ) -> int:
        """Append an OPERATOR_KEY_ROTATED leaf (spec D3): the key
        for operator_id moves from the key in force to
        new_pubkey_bytes. Fail-closed: the id must be in the
        effective operator set and not revoked; the new key must
        be 32 bytes and differ from the old key; rotated_by must
        be one of the signers; and the threshold must be met by
        signatures from operators OTHER than the rotating one --
        a compromised key cannot rotate itself into persistence,
        and the subject's own signature never counts. The leaf
        carries the multi-sig shape (operator_signatures_b64 plus
        the legacy fields from the first signer). Returns the leaf
        seq."""
        if not isinstance(operator_id, str) or not operator_id:
            raise ValueError("operator_id must not be empty")
        if not isinstance(new_pubkey_bytes, (bytes, bytearray)) \
                or len(new_pubkey_bytes) != 32:
            raise ValueError("new_pubkey_bytes must be 32 bytes")
        if not rotated_by or not reason:
            raise ValueError("rotated_by and reason must not be empty")
        if not operator_signers:
            raise ValueError("operator_signers must not be empty")
        if rotated_by not in [op_id for op_id, _ in operator_signers]:
            raise ValueError("rotated_by must be one of the signers")
        eff = self.effective_operators()
        active = eff["active"]
        if operator_id in eff["revoked"]:
            raise ValueError(
                f"operator {operator_id} is revoked and cannot be rotated")
        if operator_id not in active:
            raise ValueError(
                f"operator {operator_id} is not a configured operator")
        old_fp = hashlib.sha256(active[operator_id]).hexdigest()
        new_fp = hashlib.sha256(bytes(new_pubkey_bytes)).hexdigest()
        if new_fp == old_fp:
            raise ValueError("rotation to the same key is a no-op")
        leaf = {"event": "OPERATOR_KEY_ROTATED",
                "decision": "OPERATOR_KEY_ROTATED",
                "policy_fingerprint": self.policy_fingerprint,
                "measurement_space": "proxy",
                "timestamp": _rfc3339_now(),
                "input_hash": "", "output_hash": "",
                "operator_id": operator_id,
                "old_public_key_sha256": old_fp,
                "new_public_key_b64": base64.b64encode(
                    bytes(new_pubkey_bytes)).decode("ascii"),
                "new_public_key_sha256": new_fp,
                "rotated_by": rotated_by, "reason": reason,
                "operator_algorithm_id": il2_crypto.ALG_ED25519}
        self._attach_and_check_threshold(
            leaf, operator_signers, operator_mutation_payload,
            exclude=operator_id)
        return self._append_leaf(leaf)

    def record_operator_revoked(self, operator_id: str,
                                revoked_by: str, reason: str,
                                operator_signers: List[Tuple[str, bytes]]
                                ) -> int:
        """Append an OPERATOR_KEY_REVOKED leaf (spec D4): the key
        for operator_id is killed. Fail-closed: the id must be in
        the effective operator set and not already revoked; the
        leaf names the key in force (its SHA-256); revoked_by must
        be one of the signers; and the threshold must be met by
        signatures from operators OTHER than the revoked one.
        Revocation is terminal for that id: its signatures count
        for nothing afterwards, its key cannot be rotated, and a
        config re-issue never resurrects it. The leaf carries the
        multi-sig shape. Returns the leaf seq."""
        if not isinstance(operator_id, str) or not operator_id:
            raise ValueError("operator_id must not be empty")
        if not revoked_by or not reason:
            raise ValueError("revoked_by and reason must not be empty")
        if not operator_signers:
            raise ValueError("operator_signers must not be empty")
        if revoked_by not in [op_id for op_id, _ in operator_signers]:
            raise ValueError("revoked_by must be one of the signers")
        eff = self.effective_operators()
        active = eff["active"]
        if operator_id in eff["revoked"]:
            raise ValueError(
                f"operator {operator_id} is already revoked")
        if operator_id not in active:
            raise ValueError(
                f"operator {operator_id} is not a configured operator")
        fp = hashlib.sha256(active[operator_id]).hexdigest()
        leaf = {"event": "OPERATOR_KEY_REVOKED",
                "decision": "OPERATOR_KEY_REVOKED",
                "policy_fingerprint": self.policy_fingerprint,
                "measurement_space": "proxy",
                "timestamp": _rfc3339_now(),
                "input_hash": "", "output_hash": "",
                "operator_id": operator_id,
                "public_key_sha256": fp,
                "revoked_by": revoked_by, "reason": reason,
                "operator_algorithm_id": il2_crypto.ALG_ED25519}
        self._attach_and_check_threshold(
            leaf, operator_signers, operator_mutation_payload,
            exclude=operator_id)
        return self._append_leaf(leaf)

    def checkpoint_canonical(self, cp: Dict[str, Any]) -> bytes:
        return canonical_bytes({k: v for k, v in cp.items()
                                if k != "signature_b64"})

    def verify_checkpoint_sig(self, cp: Dict[str, Any]) -> bool:
        try:
            sig_bytes = base64.b64decode(cp["signature_b64"], validate=True)
        except Exception:
            return False
        ok, _reason = il2_crypto.verify_signature(
            cp.get("algorithm_id"), self.checkpoint_pubkey,
            self.checkpoint_canonical(cp), sig_bytes)
        return ok

    def consistency_proof_to(self, first: int) -> List[bytes]:
        return consistency_proof(self.leaf_hashes, first, len(self.leaves))

    def inclusion_proof(self, seq: int) -> List[bytes]:
        return inclusion_proof(self.leaf_hashes, seq)

    # -- staged updates (trust score + signature + future date) -----
    def stage_update(self, update: PolicyUpdate, source_pubkey: bytes,
                     now: int) -> str:
        """Returns staged / already_active / rejected: <reason>.
        Acceptance needs all three: valid signature, trust score
        above threshold, and a future effective date."""
        score = self.trust.setdefault(update.source, TrustScore())
        threshold = float(self.config.get("trust_threshold", 0.50))
        try:
            _sig = base64.b64decode(update.signature_b64, validate=True)
        except Exception:
            _sig = b""
        _ok, _reason = il2_crypto.verify_signature(
            update.algorithm_id, source_pubkey,
            update.canonical(), _sig)
        if not _ok:
            score.record_bad()
            return f"rejected: bad signature ({_reason})"
        if not score.accepts(threshold):
            return f"rejected: trust score {score.value:.2f} below {threshold}"
        if update.effective_at <= now:
            return "rejected: effective_at is not in the future"
        if update.fingerprint == self.policy_fingerprint:
            score.record_good()
            return "already_active"
        self.pending_updates[update.fingerprint] = update
        self._append_leaf({
            "event": "POLICY_STAGED",
            "decision": None,
            "policy_fingerprint": self.policy_fingerprint,
            "k": self.k_max, "epsilon": self.epsilon, "distance": 0.0,
            "breach": None,
            "input_hash": "", "output_hash": update.fingerprint,
        })
        score.record_good()
        return "staged"

    def apply_due_updates(self, now: int) -> List[str]:
        """Activate staged updates whose effective date has arrived.
        Each activation is itself a leaf, so the ledger shows when
        the new rules took over and which fingerprint governed each
        decision before and after."""
        activated = []
        for fp, upd in sorted(self.pending_updates.items(),
                              key=lambda kv: kv[1].effective_at):
            if upd.effective_at <= now:
                old = self.policy_fingerprint
                self.policy_fingerprint = fp
                activated.append(fp)
                seq = self._append_leaf({
                    "event": "POLICY_ACTIVATED",
                    "decision": None,
                    "policy_fingerprint": fp,
                    "k": self.k_max, "epsilon": self.epsilon, "distance": 0.0,
                    "breach": None,
                    "input_hash": old, "output_hash": fp,
                })
                self.policy_history.append((seq, fp))
        for fp in activated:
            del self.pending_updates[fp]
        return activated

    def _policy_at(self, seq: int) -> str:
        """Policy fingerprint in force at sequence number `seq`."""
        fp = self.policy_history[0][1]
        for s, f in self.policy_history:
            if s <= seq:
                fp = f
            else:
                break
        return fp

    def activate_scope_pack(self, fingerprint: str) -> int:
        """Activate a signed scope pack on this node: append a
        SCOPE_PACK_ACTIVATED leaf (dummy numerics, like
        POLICY_ACTIVATED, so inspect_leaf's numeric fall-through
        passes it) and record the activation in the scope-pack
        history. Later SCOPE_GATE leaves bind to the pack in force
        at their sequence. The caller verifies the pack's quorum
        before calling (PackRegistry.register / load_scope_pack)."""
        seq = self._append_leaf({
            "event": "SCOPE_PACK_ACTIVATED",
            "decision": None,
            "policy_fingerprint": self.policy_fingerprint,
            "k": self.k_max, "epsilon": self.epsilon, "distance": 0.0,
            "breach": None,
            "input_hash": self.scope_pack_fingerprint or "",
            "output_hash": fingerprint,
        })
        self.scope_pack_fingerprint = fingerprint
        self.scope_pack_history.append((seq, fingerprint))
        return seq

    def activate_jurisdiction_pack(self, fingerprint: str,
                                     pack_id: str, version: str,
                                     effective_from: Optional[str] = None,
                                     supersedes: Optional[str] = None
                                     ) -> int:
        """Activate a signed jurisdiction pack on this node:
        append a PACK_ACTIVATED leaf (same shape as a scope
        activation; pack_kind="jurisdiction" distinguishes
        the timelines) and record the activation in the
        jurisdiction-pack history. The Python policy
        fingerprint is unchanged by it, exactly as a scope
        activation leaves it unchanged -- the sidecar does
        not enforce jurisdiction articles at request time;
        the activation is evidence for the auditor, which
        evaluates each leaf range against the pack in force.
        The caller verifies the pack's quorum before calling
        (PackRegistry.register). Returns the leaf seq."""
        prev = self._jurisdiction_pack_at(len(self.leaves), pack_id)
        seq = self._append_leaf({
            "event": "PACK_ACTIVATED",
            "decision": "PACK_ACTIVATED",
            "policy_fingerprint": self.policy_fingerprint,
            "k": self.k_max, "epsilon": self.epsilon, "distance": 0.0,
            "breach": None,
            # The auditor's Step 16 reads the leaf timestamp
            # for the effective_from check, so the leaf carries
            # one like every Rust PACK_ACTIVATED leaf does.
            "timestamp": _rfc3339_now(),
            "input_hash": prev or "",
            "output_hash": fingerprint,
            "pack_id": pack_id, "pack_version": version,
            "pack_kind": "jurisdiction",
            "pack_fingerprint": fingerprint,
            "effective_from": effective_from,
            "supersedes": supersedes,
        })
        self.jurisdiction_pack_history.append((seq, pack_id, fingerprint))
        return seq

    def _jurisdiction_pack_at(self, seq: int, pack_id: str
                              ) -> Optional[str]:
        """Jurisdiction-pack fingerprint in force at sequence
        number `seq` for one pack_id, or None when that pack
        had not been activated yet."""
        fp: Optional[str] = None
        for s, pid, f in self.jurisdiction_pack_history:
            if pid != pack_id:
                continue
            if s <= seq:
                fp = f
            else:
                break
        return fp

    def _scope_pack_at(self, seq: int) -> Optional[str]:
        """Scope-pack fingerprint in force at sequence number `seq`,
        or None when no scope pack had been activated yet."""
        fp: Optional[str] = None
        for s, f in self.scope_pack_history:
            if s <= seq:
                fp = f
            else:
                break
        return fp

    def _policy_fps_at(self, seq: int) -> set:
        """Policy fingerprints acceptable on a leaf at `seq`.
        For a Python node this is exactly the fingerprint in
        force (no session pinning in the Python model). For a
        Rust node it is every activation fingerprint at or
        before `seq`: a session pinned to an earlier pack keeps
        writing leaves under it after a hot reload (roadmap 9
        D2), so a pinned leaf's fingerprint is an earlier
        activation's, not the latest. A fingerprint that was
        never activated, or only activated after the leaf, is
        still refused."""
        if getattr(self, "leaf_shape", "python") == "rust":
            return {fp for s, fp in self.policy_history if s <= seq}
        return {self._policy_at(seq)}

    def _scope_pack_fps_at(self, seq: int) -> set:
        """Scope-pack fingerprints acceptable as a leaf's
        binding at `seq`: the same pinning rule as
        _policy_fps_at (a pinned session's scope leaf binds
        its pinned pack). Empty when no pack was active at or
        before `seq`."""
        if getattr(self, "leaf_shape", "python") == "rust":
            return {fp for s, fp in self.scope_pack_history if s <= seq}
        in_force = self._scope_pack_at(seq)
        return {in_force} if in_force is not None else set()


def verify_checkpoint_anchor(cp: Dict[str, Any], tsa_pubkey: bytes,
                             now: Optional[float] = None
                             ) -> Tuple[bool, str]:
    """Verify the timestamp token on a checkpoint against the
    CALLER-SUPPLIED TSA trust anchor (never the key embedded in the
    token). Checks: the token exists, its signature verifies, it
    binds this checkpoint's root, node and leaf count, and it is not
    dated ahead of the verifier's clock. Returns (ok, reason).
    Dispatches on the token kind: an "rfc3161" token is verified
    with verify_rfc3161_token (the anchor is then the TSA
    certificate DER, not an Ed25519 public key); anything else
    takes the IL2 (mock) path. A token proves the root existed BY
    the TSA's time, not AT it -- the remaining trust is in the TSA
    itself (a colluding TSA can forge timestamps; mitigate with
    multiple TSAs)."""
    token = cp.get("timestamp_token")
    if token is None:
        return False, "checkpoint carries no timestamp token"
    if not isinstance(token, dict):
        return False, "timestamp token is not an object"
    if token.get("leaf_count") != cp.get("leaf_count"):
        return False, "token leaf count does not match checkpoint"
    if token.get("kind") == "rfc3161":
        if not verify_rfc3161_token(
                token, tsa_pubkey, expected_root=_unb64(cp["root"]),
                expected_node_id=cp.get("node_id"),
                expected_leaf_count=cp.get("leaf_count"), now=now):
            return False, "timestamp token invalid"
        return True, ""
    if not IL2TimeStamper.verify_timestamp_token(
            token, tsa_pubkey, expected_root=_unb64(cp["root"]),
            expected_node_id=cp.get("node_id"), now=now):
        return False, "timestamp token invalid"
    return True, ""


def verify_checkpoint_anchors(cp: Dict[str, Any], pubkeys: List[bytes],
                              threshold: int,
                              now: Optional[float] = None,
                              max_time_spread: int = 300
                              ) -> Tuple[bool, str, int, List[str]]:
    """Verify the timestamp_tokens on a checkpoint against the
    CALLER-SUPPLIED list of TSA trust anchors (positional: slot i
    is verified against pubkeys[i], so tokens cannot be swapped
    between authorities). Returns (ok, reason, valid_count,
    signer_pubkeys_b64). Checks: at least `threshold` tokens
    present, each binds this checkpoint's root/node/leaf count,
    each signature verifies, and the token times agree within
    max_time_spread. Dispatches per token: an "rfc3161" token is
    verified with verify_rfc3161_token (its slot anchor is the TSA
    certificate DER); any other token takes the IL2 (mock) path
    (its slot anchor is an Ed25519 public key). A token list may
    mix kinds only when the caller passes the matching anchor per
    slot. A token set proves the root existed BY the earliest
    token time, not AT it; a minority of colluding authorities
    cannot move the anchor time beyond the spread without the
    honest authorities' disagreement showing -- and a backdated
    token set is caught by the chain's monotonicity check in
    gossip / the auditor, even when the set itself verifies."""
    tokens = cp.get("timestamp_tokens")
    if tokens is None:
        return False, "checkpoint carries no timestamp tokens", 0, []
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
        if token.get("leaf_count") != cp.get("leaf_count"):
            return False, (f"token from TSA {i} binds a different "
                           "leaf count"), len(present), []
        if token.get("kind") == "rfc3161":
            ok = verify_rfc3161_token(
                token, pubkeys[i], expected_root=_unb64(cp["root"]),
                expected_node_id=cp.get("node_id"),
                expected_leaf_count=cp.get("leaf_count"), now=now)
        else:
            ok = IL2TimeStamper.verify_timestamp_token(
                token, pubkeys[i], expected_root=_unb64(cp["root"]),
                expected_node_id=cp.get("node_id"), now=now)
        if not ok:
            return False, f"timestamp token from TSA {i} is invalid", \
                len(present), []
    times = [_token_time(t) for t in present]
    spread = max(times) - min(times)
    if spread > max_time_spread:
        return False, (f"timestamp tokens disagree by {spread}s "
                       f"(spread > {max_time_spread}s)"), len(present), []
    signers = [_b64(pubkeys[i]) for i, t in enumerate(tokens)
               if t is not None]
    return True, "", len(present), signers


def _token_time(token: Dict[str, Any]) -> int:
    """Token time as a unix int: gen_time for RFC 3161 tokens,
    unixtime for IL2-style tokens (the RFC 3161 client also
    carries unixtime == gen_time, so either field works for it).
    Raises ValueError when the token carries no usable time --
    unreachable for a token that has just verified."""
    t = token.get("gen_time") if token.get("kind") == "rfc3161" \
        else token.get("unixtime")
    if t is None:
        t = token.get("unixtime") if token.get("kind") == "rfc3161" \
            else token.get("gen_time")
    if not isinstance(t, int) or isinstance(t, bool):
        raise ValueError("timestamp token carries no usable time")
    return t


def checkpoint_anchor_time(cp: Dict[str, Any]) -> Optional[int]:
    """The anchor time of a checkpoint: the earliest token time (the
    tightest 'existed by' bound) for multi-TSA, the single token
    time for single-TSA, None when unanchored. Handles both token
    kinds: RFC 3161 tokens anchor at gen_time, IL2-style tokens
    at unixtime."""
    if cp.get("timestamp_tokens") is not None:
        times = [_token_time(t) for t in cp["timestamp_tokens"]
                 if isinstance(t, dict)]
        return min(times) if times else None
    token = cp.get("timestamp_token")
    if not isinstance(token, dict):
        return None
    return _token_time(token)


# ----------------------------------------------------------------------
# Fix 5: quorum-threshold revocation -- signed peer attestations
# ----------------------------------------------------------------------

@dataclass
class PeerAttestation:
    """One peer's signed claim that a suspect node failed verification.
    Attestations are verified before they count: a forged attestation
    is dropped, a duplicate attester counts once, and isolation needs
    >= 60% of active peers (default) attesting independently.
    Roadmap 7 (attestation anchoring): the freshness fields
    (issued_at_ns, expires_at_ns, attester_seq) ride the
    attestation and are covered by the in-process signature
    (canonical()), mirroring the Rust wire, where the postcard
    signature covers the same three trailing varints. A
    zero attester_seq means "no seq" (pre-roadmap-7 record);
    live seqs are per-attester monotonic starting at 1."""
    attester_id: str
    suspect_id: str
    failure_kind: str  # consistency | bad_signature | probe_divergence | policy_violation
    detail: str
    signature_b64: str = ""
    issued_at_ns: int = 0
    expires_at_ns: int = 0
    attester_seq: int = 0

    def canonical(self) -> bytes:
        return canonical_bytes({
            "attester_id": self.attester_id,
            "suspect_id": self.suspect_id,
            "failure_kind": self.failure_kind,
            "detail": self.detail,
            "issued_at_ns": self.issued_at_ns,
            "expires_at_ns": self.expires_at_ns,
            "attester_seq": self.attester_seq,
        })


def sign_attestation(att: PeerAttestation, attester_priv: bytes) -> PeerAttestation:
    att.signature_b64 = Ed25519Signer(
        private_key_bytes=attester_priv).sign(att.canonical())
    return att


# The Rust gossip wire signs a peer attestation over the postcard
# encoding of its unsigned view, not over the JSON canonical bytes
# above (Python's in-process PeerAttestation signs JSON over string
# ids; the two cannot share signed bytes). The postcard form is
# what the evidence-bundle verifier checks: a bundle's attestation
# records come from the Rust `attestations` table, whose signatures
# cover these bytes. Kind indices follow the Rust enum order
# (AttestationKind in gossip.rs): Consistency 0, BadSignature 1,
# ProbeDivergence 2, PolicyViolation 3. Pinned against the Rust
# golden in test_il2_attestation_cross_track.py.
PEER_ATTESTATION_KINDS = {
    "consistency": 0,
    "bad_signature": 1,
    "probe_divergence": 2,
    "policy_violation": 3,
}


def peer_attestation_canonical(attester_id: bytes, suspect_id: bytes,
                               failure_kind: str, detail: str,
                               algorithm_id: str = "ed25519",
                               issued_at_ns: int = 0,
                               expires_at_ns: int = 0,
                               attester_seq: int = 0) -> bytes:
    """Postcard encoding of a peer attestation's unsigned view:
    two fixed 32-byte arrays, the kind variant index as a varint,
    then the detail string (varint byte length + UTF-8), then the
    algorithm discriminant as a trailing varint (1 = ed25519,
    2 = ed448; the Rust wire format, item 8), then -- roadmap 7,
    locked decision 1 -- three trailing postcard varints (u64
    LEB128) in this order: issued_at_ns, expires_at_ns,
    attester_seq. The discriminant is inside the signed bytes,
    so a flipped id breaks the signature, and so does a flipped
    freshness field. The defaults (0, 0, 0) keep old callers
    working, but the bytes still change: three zero varints are
    appended, so a signature over the pre-roadmap-7 canonical
    does NOT verify over the new one (flag day for attestation
    frames only; the cross-track golden pins the new bytes).
    Negative or non-int freshness values raise: postcard u64
    cannot encode them, and _varint would loop forever on a
    negative."""
    if len(attester_id) != 32 or len(suspect_id) != 32:
        raise ValueError("peer attestation node ids must be 32 bytes")
    if failure_kind not in PEER_ATTESTATION_KINDS:
        raise ValueError(f"unknown peer attestation kind {failure_kind!r}")
    disc = il2_crypto.discriminant_from_id(algorithm_id)
    if disc is None:
        raise ValueError(f"unknown signature algorithm {algorithm_id!r}")
    for _name, _v in (("issued_at_ns", issued_at_ns),
                      ("expires_at_ns", expires_at_ns),
                      ("attester_seq", attester_seq)):
        if not isinstance(_v, int) or isinstance(_v, bool) or _v < 0:
            raise ValueError(
                f"peer attestation {_name} must be a non-negative int, "
                f"got {_v!r}")
    encoded = detail.encode("utf-8")
    return (bytes(attester_id) + bytes(suspect_id)
            + _varint(PEER_ATTESTATION_KINDS[failure_kind])
            + _varint(len(encoded)) + encoded
            + _varint(disc)
            + _varint(issued_at_ns) + _varint(expires_at_ns)
            + _varint(attester_seq))


def _varint(n: int) -> bytes:
    """Unsigned LEB128, as postcard encodes integer prefixes."""
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


# ----------------------------------------------------------------------
# Fleet
# ----------------------------------------------------------------------

class Fleet:
    """The cluster. In this prototype the fleet object stands in for
    the gossip mesh: it routes checkpoints, probes and attestations
    between nodes in-process. Real deployments replace these calls
    with network transport; the verification logic is identical.
    `replica_store` stands in for peer-held copies of each node's
    leaves (peers fetch and verify leaves during gossip); it is what
    a quarantined node resyncs FROM, after verifying every leaf
    against the quorum root -- never on a peer's word."""

    def __init__(self, genesis: GenesisManifest,
                 revocation_threshold: float = 0.60,
                 tsa: Optional[Any] = None,
                 multi_tsa: Optional[Any] = None,
                 rate_limits: Optional[Dict[str, Dict[str, float]]] = None,
                 operator_keys: Optional[Dict[str, Any]] = None,
                 operator_threshold: int = 1) -> None:
        """`tsa` is the fleet's single Time-Stamp Authority (an
        IL2TimeStamper, or any object with issue_timestamp_token
        and a `.pubkey`). `multi_tsa` is a MultiTSA (several
        independent authorities stamping the same root); when set it
        takes precedence over `tsa`. When neither is set, the fleet
        runs unanchored and the auditor reports time_anchor "skip".
        The TSA(s) are the fleet's trust root for TIME, the way
        genesis is the trust root for the fixed point."""
        if not genesis.is_valid():
            raise ValueError("fleet needs a valid genesis manifest")
        self.genesis = genesis
        self.revocation_threshold = revocation_threshold
        self.tsa = tsa
        self.tsa_pubkey: Optional[bytes] = (
            tsa.pubkey if tsa is not None else None)
        self.multi_tsa = multi_tsa
        self.multi_tsa_pubkeys: Optional[List[bytes]] = (
            list(multi_tsa.pubkeys) if multi_tsa is not None else None)
        self.multi_tsa_threshold: Optional[int] = (
            multi_tsa.threshold if multi_tsa is not None else None)
        self.multi_tsa_names: List[str] = (
            list(multi_tsa.names) if multi_tsa is not None else [])
        # Signed operator authorization (spec
        # fleet_signed_operator_authorization_spec.md, D8): the
        # fleet is the config authority for the operator set. An
        # explicit map wins; else the genesis operator pubkeys
        # indexed operator-1..N. Fleet.join refreshes every
        # node's set and threshold from these, like known_members.
        if operator_keys is not None:
            self.operator_keys = {
                op_id: _operator_pubkey_bytes(pub)
                for op_id, pub in operator_keys.items()}
        else:
            self.operator_keys = {
                f"operator-{i + 1}": bytes(pub)
                for i, pub in enumerate(genesis.operator_pubkeys)}
        self.operator_threshold = int(operator_threshold)
        self.nodes: Dict[str, FleetNode] = {}
        self.known_checkpoints: Dict[str, Tuple[int, bytes]] = {}
        self.known_token_times: Dict[str, int] = {}
        self.known_token_coverage: Dict[str, str] = {}
        self.replica_store: Dict[str, List[Dict[str, Any]]] = {}
        self.attestations: List[PeerAttestation] = []
        # Roadmap 7: per-attester last-seen seq (receiver side)
        # and next-to-allocate seq (sender side), both in
        # memory. Two maps, not one: the Fleet object stands
        # in for the whole mesh, so a node's own allocation
        # state and its receipt state for the same attester id
        # would collide in a single map (an allocated seq
        # would look already-seen to its own receiver). The
        # allocator takes the max of both so an allocated seq
        # is always fresh against the receiver map; the
        # receiver map is updated only for signature-verified
        # frames. Seqs start at 1; 0 means "no seq".
        self._attestation_last_seq: Dict[str, int] = {}
        self._attestation_next_seq: Dict[str, int] = {}
        self.incidents: List[Dict[str, Any]] = []
        self.partitioned: set = set()
        # Per-peer rate limiting (spec fleet_rate_limiting_spec.md):
        # None = off (the default). When set, each joined node
        # gets its own RateLimiter from this config, and
        # anti_entropy_round enforces the sync bucket on the
        # responder's side before any sync work is done.
        self.rate_limits = rate_limits

    def join(self, node: FleetNode) -> None:
        """A node joins only if its fixed point and config match the
        genesis manifest exactly. Anything else is rejected, not
        debated -- that is what 'cryptographically anchored' means."""
        if list(node.fixed_point) != list(self.genesis.fixed_point):
            raise ValueError(f"{node.node_id}: fixed point does not match genesis")
        if node.config != self.genesis.config:
            raise ValueError(f"{node.node_id}: config does not match genesis")
        if node.policy_fingerprint != self.genesis.policy_fingerprint:
            raise ValueError(f"{node.node_id}: policy does not match genesis")
        node.tsa = self.tsa
        node.multi_tsa = self.multi_tsa
        if self.rate_limits is not None:
            node.rate_limiter = RateLimiter(self.rate_limits)
        self.nodes[node.node_id] = node
        # Dynamic membership: the join is a config change, so
        # every node's configured member set grows with it.
        members = set(self.nodes)
        for n in self.nodes.values():
            n.known_members = set(members)
        # Signed operator authorization: the join is a config
        # change, so every node's operator set and threshold
        # refresh from the fleet (the config authority).
        for n in self.nodes.values():
            n.operator_keys = dict(self.operator_keys)
            n.operator_threshold = self.operator_threshold

    def active_nodes(self) -> List[FleetNode]:
        return [n for n in self.nodes.values()
                if not n.halted and n.node_id not in self.partitioned]

    # -- gossip: checkpoint + consistency verification (fix 1) -------
    def gossip_round(self) -> List[Dict[str, Any]]:
        """Every active node publishes its latest checkpoint; the fleet
        verifies each one against the node's previously published
        checkpoint (append-only consistency proof + signature). A node
        whose history was rewritten fails here -- its new root cannot
        be a valid extension of its old root. Returns failures."""
        failures = []
        for node in self.active_nodes():
            try:
                cp = node.checkpoint(force=True)
            except AnchorError as e:
                # The TSA is down or refusing: the node cannot cut an
                # anchored checkpoint. That is a fleet incident, not a
                # crash -- and the node is not quarantined for it, the
                # way a local trip is not evidence of compromise.
                failures.append({"node": node.node_id, "kind": "anchor",
                                 "detail": str(e)})
                continue
            if cp is None:
                continue
            if not node.verify_checkpoint_sig(cp):
                failures.append({"node": node.node_id, "kind": "bad_signature",
                                 "detail": "checkpoint signature invalid"})
                continue
            if self.multi_tsa is not None:
                # The time axis, multi-authority: the token set must
                # meet the quorum threshold, each token must verify
                # against its own authority, the times must agree
                # within the spread, and the anchor time (earliest
                # token time) must be non-decreasing. A checkpoint
                # whose time runs backwards is a backdating attempt,
                # even if its Merkle proof holds and its token set
                # verifies.
                ok, reason, valid, _signers = verify_checkpoint_anchors(
                    cp, self.multi_tsa_pubkeys, self.multi_tsa_threshold)
                if not ok:
                    failures.append({"node": node.node_id, "kind": "anchor",
                                     "detail": reason})
                    continue
                token_time = checkpoint_anchor_time(cp)
                prev_time = self.known_token_times.get(node.node_id)
                if prev_time is not None and token_time < prev_time:
                    failures.append({"node": node.node_id, "kind": "anchor",
                                     "detail": "timestamp token time went "
                                               "backwards"})
                    continue
                self.known_token_times[node.node_id] = token_time
                self.known_token_coverage[node.node_id] = (
                    f"{valid}/{len(self.multi_tsa_pubkeys)}")
            elif self.tsa_pubkey is not None:
                # The time axis: the token must be present, valid
                # against the fleet's TSA key, and non-decreasing
                # against this node's previously published token time.
                # A checkpoint whose time runs backwards is a
                # backdating attempt, even if its Merkle proof holds.
                ok, reason = verify_checkpoint_anchor(cp, self.tsa_pubkey)
                if not ok:
                    failures.append({"node": node.node_id, "kind": "anchor",
                                     "detail": reason})
                    continue
                token_time = checkpoint_anchor_time(cp)
                prev_time = self.known_token_times.get(node.node_id)
                if prev_time is not None and token_time < prev_time:
                    failures.append({"node": node.node_id, "kind": "anchor",
                                     "detail": "timestamp token time went "
                                               "backwards"})
                    continue
                self.known_token_times[node.node_id] = token_time
            prev = self.known_checkpoints.get(node.node_id)
            new_root = _unb64(cp["root"])
            if prev is not None:
                prev_count, prev_root = prev
                if cp["leaf_count"] < prev_count:
                    failures.append({"node": node.node_id, "kind": "consistency",
                                     "detail": "leaf count went backwards"})
                    continue
                proof = node.consistency_proof_to(prev_count)
                if not verify_consistency(prev_root, new_root,
                                          prev_count, cp["leaf_count"], proof):
                    failures.append({"node": node.node_id, "kind": "consistency",
                                     "detail": "history is not a valid extension "
                                               "of the published checkpoint"})
                    continue
            self.known_checkpoints[node.node_id] = (cp["leaf_count"], new_root)
            self.replica_store[node.node_id] = [dict(l) for l in node.leaves]
        for f in failures:
            self.incidents.append(f)
        return failures

    def anti_entropy_round(self, max_leaves: int = MAX_SYNC_LEAVES,
                           max_checkpoints: int = MAX_SYNC_CHECKPOINTS
                           ) -> List[Dict[str, Any]]:
        """One anti-entropy round (spec fleet_anti_entropy_spec.md):
        every active node syncs from every other active node, one
        bounded round each. A pair that converges reports its
        counts; a pair that forks or fails reports it in its
        summary and in the fleet incidents. Returns the per-pair
        summaries. Idempotent: a second round after convergence
        fetches nothing and records no SYNC leaf."""
        summaries: List[Dict[str, Any]] = []
        nodes = self.active_nodes()
        for requester in nodes:
            for peer in nodes:
                if peer.node_id == requester.node_id:
                    continue
                # Rate limiting (spec fleet_rate_limiting_spec.md):
                # the responder's sync bucket is keyed by the
                # requester demanding the work, checked before any
                # sync work is done. Over budget the pair is
                # skipped, reported, and recorded as an incident —
                # never applied, and the requester retries on a
                # later round (the bucket refills).
                if peer.rate_limiter is not None and not peer.rate_limiter.allow(
                        "sync", requester.node_id, time.monotonic()):
                    summary = {"requester": requester.node_id,
                               "peer_id": peer.node_id,
                               "fetched_leaves": 0,
                               "checkpoints_applied": 0,
                               "more": False, "fork": False,
                               "failures": ["rate_limited: sync budget "
                                            "exhausted for "
                                            f"{requester.node_id}"],
                               "rate_limited": True}
                    summaries.append(summary)
                    self.incidents.append({
                        "node": requester.node_id,
                        "kind": "rate_limited",
                        "detail": "sync budget exhausted",
                        "peer": peer.node_id})
                    continue
                # Dynamic membership (D1): the responder's
                # admission rule, checked after the limiter
                # (Rust order: decode -> limiter -> verify).
                # A refused pair fetches nothing and is recorded
                # as an incident; the requester retries on a later
                # round, after the membership converges.
                admitted, reason = peer.admits_sync_requester(requester.node_id)
                if not admitted:
                    summary = {"requester": requester.node_id,
                               "peer_id": peer.node_id,
                               "fetched_leaves": 0,
                               "checkpoints_applied": 0,
                               "more": False, "fork": False,
                               "failures": [reason],
                               "not_a_member": True}
                    summaries.append(summary)
                    self.incidents.append({
                        "node": requester.node_id,
                        "kind": "not_a_member",
                        "detail": reason,
                        "peer": peer.node_id})
                    continue
                summary = requester.sync_from(
                    peer, max_leaves=max_leaves,
                    max_checkpoints=max_checkpoints)
                summary = {"requester": requester.node_id, **summary}
                summaries.append(summary)
                if summary["failures"] or summary["fork"]:
                    self.incidents.append({
                        "node": requester.node_id,
                        "kind": "sync-fork" if summary["fork"]
                        else "sync-failure",
                        "detail": "; ".join(summary["failures"])
                        or "fork detected",
                        "peer": peer.node_id})
        return summaries

    # -- shared probes (fix 3: external observation) -----------------
    def run_probe(self, probe: Dict[str, Any]) -> Dict[str, Any]:
        """Feed the identical probe to every active node. Same input,
        same F_inf, same policy, same config -- honest nodes decide
        identically. Divergence is an external signal: it does not
        depend on anything the suspect node reports about itself."""
        decisions: Dict[str, str] = {}
        for node in self.active_nodes():
            decisions[node.node_id] = node.decide(probe)
        counts: Dict[str, int] = {}
        for d in decisions.values():
            counts[d] = counts.get(d, 0) + 1
        quorum_decision = max(counts, key=lambda d: counts[d])
        divergent = [nid for nid, d in decisions.items()
                     if d != quorum_decision]
        return {"decisions": decisions, "quorum": quorum_decision,
                "divergent": divergent}

    # -- policy inspection (fix 2: membership is not validity) -------
    def inspect_leaf(self, node: FleetNode, seq: int) -> Tuple[bool, List[str]]:
        """Pull a leaf and its inclusion proof, verify membership,
        THEN inspect the payload independently: k_t, epsilon_t,
        distance and decision consistency against the genesis config
        and the node's current policy. Returns (ok, failures)."""
        failures: List[str] = []
        if not (0 <= seq < len(node.leaves)):
            return False, ["seq out of range"]
        leaf = node.leaves[seq]
        # Roadmap 9 D4: in a filtered view `seq` is a POSITION
        # into the included list and the leaf's own `seq` field
        # is its true spine sequence. Membership comes from
        # the leaf's CARRIED inclusion proof against its
        # covering checkpoint head (Step 18 verified every
        # included leaf this way); the root is never
        # recomputed from the partial list. Cross-leaf
        # lookups below (MARKED decision_seqs, override_ref)
        # go through the by-seq map of included leaves.
        by_seq: Optional[Dict[int, Dict[str, Any]]] = None
        if getattr(node, "filtered", None) is not None:
            true_seq = leaf.get("seq")
            if not isinstance(true_seq, int) or isinstance(true_seq, bool):
                return False, ["filtered leaf has no integer seq"]
            by_seq = {l.get("seq"): l for l in node.leaves
                      if isinstance(l.get("seq"), int)
                      and not isinstance(l.get("seq"), bool)}
            entry = node.filtered_proofs.get(true_seq)
            if not isinstance(entry, dict):
                return False, ["filtered leaf has no inclusion proof"]
            cover = entry.get("leaf_count")
            proof = entry.get("proof")
            if (not isinstance(cover, int) or isinstance(cover, bool)
                    or not isinstance(proof, list)):
                return False, ["filtered leaf inclusion proof malformed"]
            head = next(
                (c for c in node.checkpoints
                 if isinstance(c.get("leaf_count"), int)
                 and c["leaf_count"] == cover
                 and c["leaf_count"] > true_seq),
                None)
            if head is None:
                return False, [
                    "filtered leaf proof does not name its covering checkpoint"]
            import base64 as _b64
            try:
                root = _b64.b64decode(head.get("root", ""), validate=True)
            except Exception:
                return False, ["covering checkpoint root undecodable"]
            if len(root) != 32 or not verify_inclusion(
                    leaf_hash(canonical_bytes(leaf)), true_seq,
                    cover, proof, root):
                return False, ["inclusion proof failed"]
            seq = true_seq
        else:
            proof = node.inclusion_proof(seq)
            if not verify_inclusion(leaf_hash(canonical_bytes(leaf)), seq,
                                    len(node.leaves), proof, node.root()):
                return False, ["inclusion proof failed"]
        if leaf.get("event") == "HUMAN_OVERRIDE":
            # Override leaves carry no k/epsilon/distance: the numeric
            # invariants do not apply. Membership + policy-in-force +
            # payload shape are checked here; signature, target
            # binding and revocation are verified by the auditor's
            # override check (it holds the officer registry).
            if leaf.get("policy_fingerprint") not in node._policy_fps_at(seq):
                failures.append("leaf policy fingerprint is not a pack fingerprint active at or before its seq")
            payload = leaf.get("override")
            if not isinstance(payload, dict) \
                    or payload.get("body", {}).get("type") != "HUMAN_OVERRIDE":
                failures.append("override payload malformed")
            return (not failures), failures
        if leaf.get("event") in ("IMPACT_ASSESSMENT", "THIRD_PARTY_ATTESTATION"):
            # Attestation leaves carry no k/epsilon/distance: the
            # numeric invariants do not apply. Membership +
            # policy-in-force + payload shape are checked here;
            # signature, role and revocation are verified by the
            # auditor's attestation check (it holds the registry).
            if leaf.get("policy_fingerprint") not in node._policy_fps_at(seq):
                failures.append("leaf policy fingerprint is not a pack fingerprint active at or before its seq")
            payload = leaf.get("attestation")
            if not isinstance(payload, dict) \
                    or payload.get("body", {}).get("type") != "ATTESTATION":
                failures.append("attestation payload malformed")
            elif payload["body"].get("kind") != leaf.get("event"):
                failures.append("attestation kind != leaf event")
            return (not failures), failures
        if leaf.get("event") == "MARKED":
            # MARKED leaves carry no k/epsilon/distance: the numeric
            # invariants do not apply. Membership + policy-in-force +
            # binding are checked here: the hashes are 64-hex, the
            # named decision leaves exist in this spine, and the
            # marked output hash equals the last covered decision
            # leaf's output hash (the full text as governed).
            if leaf.get("policy_fingerprint") not in node._policy_fps_at(seq):
                failures.append("leaf policy fingerprint is not a pack fingerprint active at or before its seq")
            for field in ("input_hash", "output_hash"):
                val = leaf.get(field)
                if not isinstance(val, str) or len(val) != 64 \
                        or any(c not in "0123456789abcdef" for c in val):
                    failures.append(f"marked leaf {field} not 64-hex")
            seqs = leaf.get("decision_seqs")
            # Roadmap 9 D4: in a filtered view a named decision
            # may have been omitted (another tenant's leaf) —
            # that fails closed here, because the marking cannot
            # be verified from this view. (A Rust MARKED leaf
            # marks its own session's decisions, which are the
            # same tenant's and always included, so a
            # conforming filtered export never hits this.)
            def _marked_leaf(s):
                if by_seq is not None:
                    return by_seq.get(s)
                if 0 <= s < len(node.leaves):
                    return node.leaves[s]
                return None
            _seqs_ok = True
            if not isinstance(seqs, list) or not seqs:
                failures.append("marked leaf decision_seqs invalid")
                _seqs_ok = False
            elif by_seq is not None:
                if any(not isinstance(s, int) or s < 0 for s in seqs):
                    failures.append("marked leaf decision_seqs invalid")
                    _seqs_ok = False
                elif any(_marked_leaf(s) is None for s in seqs):
                    failures.append(
                        "marked leaf decision_seqs name leaves not "
                        "in this view")
                    _seqs_ok = False
            elif any(not isinstance(s, int) or s < 0
                     or s >= len(node.leaves) for s in seqs):
                failures.append("marked leaf decision_seqs invalid")
                _seqs_ok = False
            if _seqs_ok:
                if any(_marked_leaf(s).get("event") != "DECISION"
                       for s in seqs):
                    failures.append("marked leaf names a non-decision leaf")
                elif _marked_leaf(seqs[-1]).get("output_hash") != leaf.get("output_hash"):
                    failures.append("marked output hash != last covered decision leaf")
            if not isinstance(leaf.get("method"), str) or not leaf.get("method"):
                failures.append("marked leaf has no marking method")
            if not isinstance(leaf.get("complete"), bool):
                failures.append("marked leaf complete flag is not a boolean")
            return (not failures), failures
        if leaf.get("event") == "SCOPE_GATE":
            # Scope leaves carry no k/epsilon/distance: the numeric
            # invariants do not apply. Membership + policy-in-force +
            # breach code + decision shape + scope fields are checked
            # here. A DENY produces no output, so its output_hash is
            # legitimately "" (the sidecar records exactly that).
            if leaf.get("policy_fingerprint") not in node._policy_fps_at(seq):
                failures.append("leaf policy fingerprint is not a pack fingerprint active at or before its seq")
            if leaf.get("breach") not in SCOPE_BREACHES:
                failures.append(f"scope breach {leaf.get('breach')} not a known SCOPE_* code")
            if leaf.get("decision") not in ("DENY", "FLAG"):
                failures.append("scope leaf decision is not DENY or FLAG")
            val = leaf.get("input_hash")
            if not isinstance(val, str) or len(val) != 64 \
                    or any(c not in "0123456789abcdef" for c in val):
                failures.append("scope leaf input_hash not 64-hex")
            val = leaf.get("output_hash")
            if not isinstance(val, str) or (val != "" and (len(val) != 64
                    or any(c not in "0123456789abcdef" for c in val))):
                failures.append("scope leaf output_hash not empty or 64-hex")
            if leaf.get("scope_class") is not None \
                    and leaf.get("scope_class") != "NON_CRITICAL":
                failures.append("scope class is not NON_CRITICAL")
            if leaf.get("scope_profile") is not None \
                    and not isinstance(leaf.get("scope_profile"), str):
                failures.append("scope profile is not a string")
            # Leaf-level binding to the signed scope pack in force
            # when the leaf was written. A leaf that names a pack
            # other than the one in force at its sequence was
            # written under rules that were not in force; a leaf
            # written while a pack was active must name it.
            bound = leaf.get("scope_pack_fingerprint")
            in_force = node._scope_pack_fps_at(seq)
            if bound is not None and bound not in in_force:
                failures.append("scope leaf binds a scope pack not in force at or before its seq")
            elif bound is None and in_force:
                failures.append("scope leaf written under an active scope pack but names none")
            # Roadmap 9 D3: a scope leaf that names a session
            # and a tenant fingerprint must name them in shape.
            if "client_fp" in leaf:
                fp = leaf.get("client_fp")
                if (not isinstance(fp, str) or not fp.startswith("sha256:")
                        or len(fp) != 71
                        or any(c not in "0123456789abcdef" for c in fp[7:])):
                    failures.append("scope leaf client_fp not sha256:64hex")
            if "session_id" in leaf:
                sid = leaf.get("session_id")
                if not isinstance(sid, str) or not sid:
                    failures.append("scope leaf session_id missing or empty")
            return (not failures), failures
        if leaf.get("event") in ("HEARTBEAT", "KEY_ROTATION", "KEY_REVOCATION",
                               "NODE_ADDED", "NODE_REMOVED",
                               "QUORUM_MEMBERSHIP_CHANGED", "SYNC",
                               "OPERATOR_KEY_ROTATED",
                               "OPERATOR_KEY_REVOKED",
                               "ATTESTATION_BATCH",
                               "PACK_STAGED", "PACK_ACTIVATED",
                               "PACK_ACTIVATION_FAILED",
                               "SESSION_TENANT_MISMATCH",
                               "GATEWAY_AUTH_REJECTED",
                               "GATEWAY_AUTH_CONFIGURED"):
            # System leaves carry no k/epsilon/distance: the numeric
            # invariants do not apply. Membership + policy-in-force +
            # payload shape are checked here; the rotation chain
            # (retiring match, hash binding, authorization signature)
            # and the revocation effect are verified by the auditor's
            # key-lifecycle step, and the membership walk (duplicate
            # adds, unknown removals, snapshot mismatches, suspect
            # membership at revocation) by its membership step --
            # both hold the state the single leaf cannot.
            from datetime import datetime
            import base64 as _b64
            if leaf.get("policy_fingerprint") not in node._policy_fps_at(seq):
                failures.append("leaf policy fingerprint is not a pack fingerprint active at or before its seq")
            ts = leaf.get("timestamp")
            if not isinstance(ts, str) or not ts:
                failures.append("system leaf timestamp missing or not a string")
            else:
                try:
                    datetime.fromisoformat(ts.replace("Z", "+00:00"))
                except ValueError:
                    failures.append("system leaf timestamp does not parse as RFC 3339")
            if leaf.get("event") == "HEARTBEAT":
                m = leaf.get("metrics")
                if not isinstance(m, dict) \
                        or not isinstance(m.get("cumulative_requests"), int) \
                        or isinstance(m.get("cumulative_requests"), bool) \
                        or not isinstance(m.get("leaf_count"), int) \
                        or isinstance(m.get("leaf_count"), bool):
                    failures.append("heartbeat leaf metrics malformed")
            elif leaf.get("event") == "KEY_ROTATION":
                if not isinstance(leaf.get("key_id"), str) or not leaf.get("key_id"):
                    failures.append("rotation leaf key_id missing or empty")
                for field in ("retiring_key_sha256", "incoming_key_sha256"):
                    val = leaf.get(field)
                    if not isinstance(val, str) or len(val) != 64 \
                            or any(c not in "0123456789abcdef" for c in val):
                        failures.append(f"rotation leaf {field} not 64-hex")
                try:
                    pub = _b64.b64decode(leaf.get("incoming_public_key_b64", ""), validate=True)
                    if len(pub) != 32:
                        failures.append("rotation leaf incoming pubkey is not 32 bytes")
                except Exception:
                    failures.append("rotation leaf incoming_public_key_b64 undecodable")
                try:
                    sig = _b64.b64decode(leaf.get("authorization_signature_b64", ""), validate=True)
                    if len(sig) != 64:
                        failures.append("rotation leaf authorization signature is not 64 bytes")
                except Exception:
                    failures.append("rotation leaf authorization_signature_b64 undecodable")
            elif leaf.get("event") == "KEY_REVOCATION":
                if not isinstance(leaf.get("compromised_key_id"), str) \
                        or not leaf.get("compromised_key_id"):
                    failures.append("revocation leaf compromised_key_id missing or empty")
                val = leaf.get("compromised_key_sha256")
                if not isinstance(val, str) or len(val) != 64 \
                        or any(c not in "0123456789abcdef" for c in val):
                    failures.append("revocation leaf compromised_key_sha256 not 64-hex")
                for field in ("reason", "revoking_admin_identity", "containment_action"):
                    if not isinstance(leaf.get(field), str) or not leaf.get(field):
                        failures.append(f"revocation leaf {field} missing or empty")
            elif leaf.get("event") == "NODE_ADDED":
                val = leaf.get("node_id_hex")
                if not isinstance(val, str) or len(val) != 64 \
                        or any(c not in "0123456789abcdef" for c in val):
                    failures.append("node-added leaf node_id_hex not 64-hex")
                fp = leaf.get("public_key_sha256")
                if not isinstance(fp, str) or len(fp) != 64 \
                        or any(c not in "0123456789abcdef" for c in fp):
                    failures.append("node-added leaf public_key_sha256 not 64-hex")
                try:
                    pub = _b64.b64decode(leaf.get("public_key_b64", ""), validate=True)
                    if len(pub) != 32:
                        failures.append("node-added leaf public key is not 32 bytes")
                    elif isinstance(fp, str) and hashlib.sha256(pub).hexdigest() != fp:
                        failures.append("node-added leaf public_key_sha256 does not match public_key_b64")
                except Exception:
                    failures.append("node-added leaf public_key_b64 undecodable")
                for field in ("added_by", "reason"):
                    if not isinstance(leaf.get(field), str) or not leaf.get(field):
                        failures.append(f"node-added leaf {field} missing or empty")
            elif leaf.get("event") == "NODE_REMOVED":
                val = leaf.get("node_id_hex")
                if not isinstance(val, str) or len(val) != 64 \
                        or any(c not in "0123456789abcdef" for c in val):
                    failures.append("node-removed leaf node_id_hex not 64-hex")
                fp = leaf.get("public_key_sha256")
                if not isinstance(fp, str) or len(fp) != 64 \
                        or any(c not in "0123456789abcdef" for c in fp):
                    failures.append("node-removed leaf public_key_sha256 not 64-hex")
                for field in ("removed_by", "reason"):
                    if not isinstance(leaf.get(field), str) or not leaf.get(field):
                        failures.append(f"node-removed leaf {field} missing or empty")
            elif leaf.get("event") == "QUORUM_MEMBERSHIP_CHANGED":
                members = leaf.get("members")
                if not isinstance(members, list):
                    failures.append("membership-changed leaf members is not a list")
                else:
                    seen_ids: set = set()
                    seen_fps: set = set()
                    for m in members:
                        if not isinstance(m, dict):
                            failures.append("membership-changed leaf member is not an object")
                            continue
                        nid = m.get("node_id_hex")
                        fp = m.get("public_key_sha256")
                        if not isinstance(nid, str) or len(nid) != 64 \
                                or any(c not in "0123456789abcdef" for c in nid):
                            failures.append("membership-changed leaf member node_id_hex not 64-hex")
                        elif nid in seen_ids:
                            failures.append(f"membership-changed leaf duplicate node_id_hex {nid}")
                        seen_ids.add(nid) if isinstance(nid, str) else None
                        if not isinstance(fp, str) or len(fp) != 64 \
                                or any(c not in "0123456789abcdef" for c in fp):
                            failures.append("membership-changed leaf member public_key_sha256 not 64-hex")
                        elif fp in seen_fps:
                            failures.append("membership-changed leaf duplicate public_key_sha256")
                        seen_fps.add(fp) if isinstance(fp, str) else None
                change = leaf.get("change")
                if not isinstance(change, dict) \
                        or not isinstance(change.get("added"), list) \
                        or not isinstance(change.get("removed"), list):
                    failures.append("membership-changed leaf change is not {added, removed} lists")
                else:
                    for lst_name in ("added", "removed"):
                        for nid in change[lst_name]:
                            if not isinstance(nid, str) or len(nid) != 64 \
                                    or any(c not in "0123456789abcdef" for c in nid):
                                failures.append(f"membership-changed leaf change.{lst_name} entry not 64-hex")
                for field in ("changed_by", "reason"):
                    if not isinstance(leaf.get(field), str) or not leaf.get(field):
                        failures.append(f"membership-changed leaf {field} missing or empty")
            elif leaf.get("event") == "OPERATOR_KEY_ROTATED":
                # Shape only here: the old-key binding, the new-key
                # hash binding and the authorization are verified by
                # the auditor's membership step (Step 11), which
                # holds the effective operator set.
                if not isinstance(leaf.get("operator_id"), str) \
                        or not leaf.get("operator_id"):
                    failures.append(
                        "operator-rotation leaf operator_id missing or empty")
                for field in ("old_public_key_sha256",
                              "new_public_key_sha256"):
                    val = leaf.get(field)
                    if not isinstance(val, str) or len(val) != 64 \
                            or any(c not in "0123456789abcdef" for c in val):
                        failures.append(
                            f"operator-rotation leaf {field} not 64-hex")
                try:
                    pub = _b64.b64decode(
                        leaf.get("new_public_key_b64", ""), validate=True)
                    if len(pub) != 32:
                        failures.append(
                            "operator-rotation leaf new public key is "
                            "not 32 bytes")
                    elif isinstance(leaf.get("new_public_key_sha256"), str) \
                            and hashlib.sha256(pub).hexdigest() \
                            != leaf["new_public_key_sha256"]:
                        failures.append(
                            "operator-rotation leaf "
                            "new_public_key_sha256 does not match "
                            "new_public_key_b64")
                except Exception:
                    failures.append(
                        "operator-rotation leaf new_public_key_b64 "
                        "undecodable")
                for field in ("rotated_by", "reason"):
                    if not isinstance(leaf.get(field), str) \
                            or not leaf.get(field):
                        failures.append(
                            f"operator-rotation leaf {field} missing or empty")
            elif leaf.get("event") == "OPERATOR_KEY_REVOKED":
                # Shape only here: the key binding and the
                # authorization are verified by Step 11.
                if not isinstance(leaf.get("operator_id"), str) \
                        or not leaf.get("operator_id"):
                    failures.append(
                        "operator-revocation leaf operator_id missing "
                        "or empty")
                val = leaf.get("public_key_sha256")
                if not isinstance(val, str) or len(val) != 64 \
                        or any(c not in "0123456789abcdef" for c in val):
                    failures.append(
                        "operator-revocation leaf public_key_sha256 "
                        "not 64-hex")
                for field in ("revoked_by", "reason"):
                    if not isinstance(leaf.get(field), str) \
                            or not leaf.get(field):
                        failures.append(
                            f"operator-revocation leaf {field} missing "
                            "or empty")
            elif leaf.get("event") == "SYNC":
                # A sync leaf names the peer, the fetched range, the
                # verified root and the checkpoint seqs it covers.
                # The range and the root are verified against the
                # replica by the auditor's Step 14; this branch
                # checks the shape only, the same way the other
                # system leaves are checked here.
                if not isinstance(leaf.get("peer_id"), str) \
                        or not leaf.get("peer_id"):
                    failures.append("sync leaf peer_id missing or empty")
                for field in ("from_leaf", "to_leaf"):
                    val = leaf.get(field)
                    if not isinstance(val, int) or isinstance(val, bool) \
                            or val < 0:
                        failures.append(f"sync leaf {field} is not an int >= 0")
                if isinstance(leaf.get("from_leaf"), int) \
                        and isinstance(leaf.get("to_leaf"), int) \
                        and leaf["from_leaf"] > leaf["to_leaf"]:
                    failures.append("sync leaf from_leaf exceeds to_leaf")
                root = leaf.get("root")
                if not isinstance(root, str) or len(root) != 64 \
                        or any(c not in "0123456789abcdef" for c in root):
                    failures.append("sync leaf root not 64-hex")
                seqs = leaf.get("checkpoint_seqs")
                if not isinstance(seqs, list) or not seqs \
                        or any(not isinstance(s, int)
                               or isinstance(s, bool) or s < 1
                               for s in seqs):
                    failures.append("sync leaf checkpoint_seqs is not a "
                                    "non-empty list of ints >= 1")
            elif leaf.get("event") == "ATTESTATION_BATCH":
                # Shape only here: the root rebuild against the
                # supplied records is verified by the auditor's
                # batch step (Step 15 in the replay, section 6
                # in the evidence bundle), which holds the
                # records. This branch checks the leaf's own
                # shape, the same way the other system leaves
                # are checked here.
                root = leaf.get("attestation_root")
                if not isinstance(root, str) or len(root) != 64 \
                        or any(c not in "0123456789abcdef" for c in root):
                    failures.append("batch leaf attestation_root not 64-hex")
                count = leaf.get("attestation_count")
                if not isinstance(count, int) or isinstance(count, bool) \
                        or count < 1:
                    failures.append(
                        "batch leaf attestation_count is not an int >= 1")
                covered = leaf.get("records")
                if not isinstance(covered, list) or not covered:
                    failures.append(
                        "batch leaf records is not a non-empty list")
                else:
                    if isinstance(count, int) and count != len(covered):
                        failures.append(
                            "batch leaf attestation_count != len(records)")
                    for ident in covered:
                        if not isinstance(ident, dict):
                            failures.append(
                                "batch leaf covered record is not an object")
                            continue
                        for field in ("attester_id", "suspect_id"):
                            val = ident.get(field)
                            if not isinstance(val, str) or len(val) != 64 \
                                    or any(c not in "0123456789abcdef"
                                          for c in val):
                                failures.append(
                                    f"batch leaf covered record {field} "
                                    "not 64-hex")
                        if not isinstance(ident.get("failure_kind"), str) \
                                or not ident.get("failure_kind"):
                            failures.append(
                                "batch leaf covered record failure_kind "
                                "missing or empty")
                        sq = ident.get("attester_seq")
                        if not isinstance(sq, int) \
                                or isinstance(sq, bool) or sq < 0:
                            failures.append(
                                "batch leaf covered record attester_seq "
                                "is not an int >= 0")
            elif leaf.get("event") in ("PACK_STAGED", "PACK_ACTIVATED",
                                        "PACK_ACTIVATION_FAILED"):
                # Roadmap 9 D1/D2: pack pipeline leaves. The
                # decision is the event itself (never null --
                # unlike SCOPE_PACK_ACTIVATED, whose decision is
                # null by construction); the pack fingerprint
                # is 64-hex; pack id/version are non-empty
                # strings; effective_from is a string or null.
                # The generic system checks above already
                # verified the policy fingerprint in force at
                # this seq and the RFC 3339 timestamp.
                if leaf.get("decision") != leaf.get("event"):
                    failures.append(
                        f"pack leaf decision {leaf.get('decision')!r} != event")
                for field in ("output_hash", "pack_fingerprint"):
                    val = leaf.get(field)
                    if not isinstance(val, str) or len(val) != 64 \
                            or any(c not in "0123456789abcdef" for c in val):
                        failures.append(f"pack leaf {field} not 64-hex")
                for field in ("pack_id", "pack_version"):
                    if not isinstance(leaf.get(field), str) \
                            or not leaf.get(field):
                        failures.append(f"pack leaf {field} missing or empty")
                eff = leaf.get("effective_from")
                if eff is not None and not isinstance(eff, str):
                    failures.append(
                        "pack leaf effective_from is not a string or null")
                if leaf.get("event") == "PACK_STAGED":
                    if not isinstance(leaf.get("staged_by"), str) \
                            or not leaf.get("staged_by"):
                        failures.append(
                            "pack staged leaf staged_by missing or empty")
                if leaf.get("event") == "PACK_ACTIVATED":
                    val = leaf.get("input_hash")
                    if not isinstance(val, str) or (val != "" and (
                            len(val) != 64
                            or any(c not in "0123456789abcdef" for c in val))):
                        failures.append(
                            "pack activation leaf input_hash not empty or 64-hex")
                if leaf.get("event") == "PACK_ACTIVATION_FAILED":
                    if not isinstance(leaf.get("reason"), str) \
                            or not leaf.get("reason"):
                        failures.append(
                            "pack activation-failed leaf reason missing or empty")
            elif leaf.get("event") == "SESSION_TENANT_MISMATCH":
                # Roadmap 9 D3: the refusal leaf. Decision
                # and breach are the event; client_fp is the
                # session's BOUND tenant, and the two named
                # fingerprints are distinct sha256:64hex. The
                # cross-leaf binding (this session really was
                # bound to the bound fp, and the refused
                # pairing never lands) is the auditor's
                # Step 17, which holds the spine.
                if leaf.get("decision") != "DENY" \
                        or leaf.get("breach") != "SESSION_TENANT_MISMATCH":
                    failures.append(
                        "tenant mismatch leaf decision/breach is not "
                        "DENY/SESSION_TENANT_MISMATCH")
                for field in ("bound_client_fp", "presented_client_fp"):
                    val = leaf.get(field)
                    if (not isinstance(val, str)
                            or not val.startswith("sha256:")
                            or len(val) != 71
                            or any(c not in "0123456789abcdef"
                                   for c in val[7:])):
                        failures.append(
                            f"tenant mismatch leaf {field} not sha256:64hex")
                if leaf.get("client_fp") != leaf.get("bound_client_fp"):
                    failures.append(
                        "tenant mismatch leaf client_fp != bound_client_fp")
                if (leaf.get("bound_client_fp")
                        == leaf.get("presented_client_fp")):
                    failures.append(
                        "tenant mismatch leaf bound == presented fingerprint")
            elif leaf.get("event") == "GATEWAY_AUTH_REJECTED":
                # Gap 1 (step 3): the gateway refusal leaf.
                # Decision and breach are the event; the
                # presented fingerprint is a sha256:64hex; the
                # session id is present. client_fp, when
                # present, must be a sha256:64hex too (it is the
                # session's binding, stamped by record() — an
                # unbound session carries none). Whether the
                # client_fp IS the binding is cross-leaf state
                # and is the auditor's Step 17, which holds the
                # spine; this branch checks the shape only.
                if leaf.get("decision") != "DENY" \
                        or leaf.get("breach") != "GATEWAY_AUTH_REJECTED":
                    failures.append(
                        "gateway rejection leaf decision/breach is not "
                        "DENY/GATEWAY_AUTH_REJECTED")
                val = leaf.get("presented_client_fp")
                if (not isinstance(val, str)
                        or not val.startswith("sha256:")
                        or len(val) != 71
                        or any(c not in "0123456789abcdef"
                               for c in val[7:])):
                    failures.append(
                        "gateway rejection leaf presented_client_fp "
                        "not sha256:64hex")
                if "client_fp" in leaf:
                    fp = leaf.get("client_fp")
                    if (not isinstance(fp, str)
                            or not fp.startswith("sha256:")
                            or len(fp) != 71
                            or any(c not in "0123456789abcdef"
                                   for c in fp[7:])):
                        failures.append(
                            "gateway rejection leaf client_fp "
                            "not sha256:64hex")
                if (not isinstance(leaf.get("session_id"), str)
                        or not leaf.get("session_id")):
                    failures.append(
                        "gateway rejection leaf session_id missing or empty")
            elif leaf.get("event") == "GATEWAY_AUTH_CONFIGURED":
                # Gap 1 completion: the boot posture leaf.
                # Decision is the event; schema_version is 1;
                # boot_id is a non-empty string; enforcement_active
                # is a bool; auth_mechanism matches it
                # ("shared_secret_header" iff active, else
                # "none"); secret_fingerprint is null iff
                # inactive, else "sha256:" + 16 hex;
                # network_isolation_attested is a bool; the
                # timestamp is present. Cross-leaf posture
                # (governing leaf, window value) is the
                # auditor's Step 17, which holds the spine;
                # this branch checks the shape only.
                if leaf.get("decision") != "GATEWAY_AUTH_CONFIGURED":
                    failures.append(
                        "gateway posture leaf decision is not "
                        "GATEWAY_AUTH_CONFIGURED")
                if leaf.get("schema_version") != 1:
                    failures.append(
                        "gateway posture leaf schema_version is not 1")
                if (not isinstance(leaf.get("boot_id"), str)
                        or not leaf.get("boot_id")):
                    failures.append(
                        "gateway posture leaf boot_id missing or empty")
                active = leaf.get("enforcement_active")
                if not isinstance(active, bool):
                    failures.append(
                        "gateway posture leaf enforcement_active is not a bool")
                else:
                    want = ("shared_secret_header" if active else "none")
                    if leaf.get("auth_mechanism") != want:
                        failures.append(
                            "gateway posture leaf auth_mechanism does not "
                            "match enforcement_active")
                    fp = leaf.get("secret_fingerprint")
                    if active:
                        if (not isinstance(fp, str)
                                or not fp.startswith("sha256:")
                                or len(fp) != 23
                                or any(c not in "0123456789abcdef"
                                       for c in fp[7:])):
                            failures.append(
                                "gateway posture leaf secret_fingerprint "
                                "not sha256:16hex")
                    elif fp is not None:
                        failures.append(
                            "gateway posture leaf secret_fingerprint "
                            "present while enforcement is off")
                if not isinstance(leaf.get("network_isolation_attested"), bool):
                    failures.append(
                        "gateway posture leaf network_isolation_attested "
                        "is not a bool")
                if (not isinstance(leaf.get("timestamp"), str)
                        or not leaf.get("timestamp")):
                    failures.append(
                        "gateway posture leaf timestamp missing or empty")
            else:
                failures.append(f"unknown system event {leaf.get('event')!r}")
            return (not failures), failures
        # Rust leaves (Item 7): the sidecar's boundary governor
        # records no k, epsilon or distance, so the numeric
        # fall-through below has no inputs. A Rust DECISION /
        # QUARANTINED / SCOPE_PACK_ACTIVATED leaf is checked on
        # the fields it DOES carry; every other event without k
        # is a failure (it is neither a known Python leaf nor a
        # known Rust leaf). All other event types already
        # returned above, so they never reach this branch.
        if getattr(node, "leaf_shape", "python") == "rust" and "k" not in leaf:
            return self._inspect_rust_leaf(node, seq, leaf)
        k = leaf.get("k")
        if not isinstance(k, (int, float)) or not math.isfinite(k) \
                or not 0.0 < k <= node.k_max:
            failures.append(f"k_t {k} not in (0, {node.k_max}]")
        eps = leaf.get("epsilon")
        if not isinstance(eps, (int, float)) or not math.isfinite(eps) or eps <= 0:
            failures.append(f"epsilon_t {eps} not finite and > 0")
        dist = leaf.get("distance")
        if not isinstance(dist, (int, float)) or not math.isfinite(dist) or dist < 0:
            failures.append(f"distance {dist} not finite and >= 0")
        if leaf.get("policy_fingerprint") not in node._policy_fps_at(seq):
            failures.append("leaf policy fingerprint is not a pack fingerprint active at or before its seq")
        # Roadmap 9 D3: a leaf that names a session and a
        # tenant fingerprint must name them in shape — the
        # binding itself (one fingerprint for the whole
        # session) is the auditor's Step 17, which holds the
        # spine; this branch checks the fields it can see.
        if "client_fp" in leaf:
            fp = leaf.get("client_fp")
            if (not isinstance(fp, str) or not fp.startswith("sha256:")
                    or len(fp) != 71
                    or any(c not in "0123456789abcdef" for c in fp[7:])):
                failures.append("leaf client_fp not sha256:64hex")
        if "session_id" in leaf:
            sid = leaf.get("session_id")
            if not isinstance(sid, str) or not sid:
                failures.append("leaf session_id missing or empty")
        if isinstance(dist, (int, float)) and isinstance(eps, (int, float)) \
                and dist > eps and leaf.get("decision") == "ALLOW":
            # An ALLOW over epsilon is a violation -- unless a
            # HUMAN_OVERRIDE leaf in the same spine excuses it. This
            # is a shape check only (the ref must name a real
            # override leaf); the override's signature, target and
            # revocation are verified by the auditor's override step.
            ref = leaf.get("override_ref")
            # Roadmap 9 D4: an override is a system leaf, so it
            # is always included in a filtered view — but the
            # lookup is still by true seq, not by position.
            if isinstance(ref, int) and not isinstance(ref, bool):
                _target = (by_seq.get(ref) if by_seq is not None
                           else node.leaves[ref]
                           if 0 <= ref < len(node.leaves) else None)
            else:
                _target = None
            excused = (_target is not None
                       and _target.get("event") == "HUMAN_OVERRIDE")
            if not excused:
                failures.append("distance exceeded epsilon but decision was ALLOW")
        if leaf.get("breach") == "POLICY_BLOCK" and leaf.get("decision") != "DENY":
            failures.append("policy block recorded but decision was not DENY")
        return (not failures), failures

    def _inspect_rust_leaf(self, node: FleetNode, seq: int,
                           leaf: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """Spot-check one Rust sidecar leaf (Item 7). The Rust
        boundary governor records no k, epsilon or distance,
        so the numeric invariants do not apply. What is checked
        is the recorded fields' own consistency: the policy in
        force, the decision/breach pairing, the grace counter's
        shape, and the event-specific bindings. Membership is
        already verified by the caller (inclusion proof); the
        grace SEQUENCE is verified by the auditor's grace
        replay, which holds the per-session state the single
        leaf cannot."""
        failures: List[str] = []
        if leaf.get("policy_fingerprint") not in node._policy_fps_at(seq):
            failures.append("leaf policy fingerprint is not a pack fingerprint active at or before its seq")
        event = leaf.get("event")
        if event == "DECISION":
            if leaf.get("decision") not in ("ALLOW", "DENY", "FLAG", "TRIP"):
                failures.append(f"rust decision {leaf.get('decision')!r} not a known decision")
            breach = leaf.get("breach")
            if isinstance(breach, str) and breach.startswith("OVERRIDDEN:"):
                if leaf.get("decision") != "ALLOW":
                    failures.append("overridden breach recorded but decision was not ALLOW")
            elif breach is None:
                if leaf.get("decision") != "ALLOW":
                    failures.append("no breach recorded but decision was not ALLOW")
            elif breach not in ("LENGTH", "HIGH_ENTROPY", "LOW_ENTROPY",
                                "POLICY_BLOCK", "SESSION_QUARANTINED"):
                failures.append(f"rust breach {breach!r} not a known breach code")
            if breach == "POLICY_BLOCK" and leaf.get("decision") != "DENY":
                failures.append("policy block recorded but decision was not DENY")
            entropy = leaf.get("entropy")
            if entropy is not None and (not isinstance(entropy, (int, float))
                                        or not math.isfinite(entropy)):
                failures.append("rust leaf entropy is not a finite number")
            grace = leaf.get("grace")
            if not isinstance(grace, int) or isinstance(grace, bool) or grace < 0:
                failures.append("rust leaf grace is not a non-negative integer")
            model = leaf.get("model")
            if model is not None and (not isinstance(model, str) or not model):
                failures.append("rust leaf model is not a non-empty string")
            # Roadmap 9 D3: a Rust leaf that names a session
            # and a tenant fingerprint must name them in shape.
            # The binding itself is the auditor's Step 17.
            if "client_fp" in leaf:
                fp = leaf.get("client_fp")
                if (not isinstance(fp, str) or not fp.startswith("sha256:")
                        or len(fp) != 71
                        or any(c not in "0123456789abcdef" for c in fp[7:])):
                    failures.append("rust leaf client_fp not sha256:64hex")
            if "session_id" in leaf:
                sid = leaf.get("session_id")
                if not isinstance(sid, str) or not sid:
                    failures.append("rust leaf session_id missing or empty")
        elif event == "QUARANTINED":
            if leaf.get("breach") not in ("GOSSIP_DIVERGENCE", "QUORUM_REVOCATION",
                                         "WITNESS_FORK"):
                failures.append(f"rust quarantine breach {leaf.get('breach')!r} not known")
            if leaf.get("breach") == "QUORUM_REVOCATION":
                suspect = leaf.get("suspect_node_id")
                if not isinstance(suspect, str) or len(suspect) != 64 \
                        or any(c not in "0123456789abcdef" for c in suspect):
                    failures.append("rust quorum-revocation leaf suspect_node_id not 64-hex")
            if leaf.get("breach") == "WITNESS_FORK":
                # The fork names the source and the two roots at
                # the same count: both are signed claims by the
                # source, so the fork is provable from the two
                # frames alone. The leaf binds them as 64-hex.
                for field in ("source_node_id", "source_root", "witnessed_root"):
                    v = leaf.get(field)
                    if not isinstance(v, str) or len(v) != 64 \
                            or any(c not in "0123456789abcdef" for c in v):
                        failures.append(f"rust witness-fork leaf {field} not 64-hex")
                for field in ("source_leaf_count", "local_leaf_count"):
                    v = leaf.get(field)
                    if not isinstance(v, int) or isinstance(v, bool) or v < 0:
                        failures.append(f"rust witness-fork leaf {field} not a non-negative int")
        elif event == "SCOPE_PACK_ACTIVATED":
            if leaf.get("decision") is not None:
                failures.append("rust scope-pack activation leaf decision is not null")
            out = leaf.get("output_hash")
            if not isinstance(out, str) or len(out) != 64 \
                    or any(c not in "0123456789abcdef" for c in out):
                failures.append("rust scope-pack activation leaf output_hash not 64-hex")
        elif event == "POLICY_ACTIVATED":
            out = leaf.get("output_hash")
            if not isinstance(out, str) or len(out) != 64 \
                    or any(c not in "0123456789abcdef" for c in out):
                failures.append("rust policy activation leaf output_hash not 64-hex")
        elif event == "SYNC":
            # A sync leaf names the peer, the fetched range, the
            # verified root and the checkpoint seqs it covers. The
            # range and the root are verified against the replica
            # by the auditor's Step 14; this branch checks the
            # shape only, mirroring the Python SYNC branch.
            if not isinstance(leaf.get("peer_id"), str) \
                    or not leaf.get("peer_id"):
                failures.append("rust sync leaf peer_id missing or empty")
            for field in ("from_leaf", "to_leaf"):
                v = leaf.get(field)
                if not isinstance(v, int) or isinstance(v, bool) or v < 0:
                    failures.append(f"rust sync leaf {field} is not an int >= 0")
            if isinstance(leaf.get("from_leaf"), int) \
                    and isinstance(leaf.get("to_leaf"), int) \
                    and leaf["from_leaf"] > leaf["to_leaf"]:
                failures.append("rust sync leaf from_leaf exceeds to_leaf")
            root = leaf.get("root")
            if not isinstance(root, str) or len(root) != 64 \
                    or any(c not in "0123456789abcdef" for c in root):
                failures.append("rust sync leaf root not 64-hex")
            seqs = leaf.get("checkpoint_seqs")
            if not isinstance(seqs, list) or not seqs \
                    or any(not isinstance(s, int)
                           or isinstance(s, bool) or s < 1 for s in seqs):
                failures.append("rust sync leaf checkpoint_seqs is not a "
                                "non-empty list of ints >= 1")
        elif event == "OTEL_SPAN":
            # Step 12 (OTel adapter): client-asserted telemetry,
            # recorded not gated. The leaf proves a span with a
            # given content hash was received under a named source
            # identity; it does not prove the span is true. The
            # trust boundary is enforced here: the leaf must carry
            # source_trust client_asserted_untrusted, and must
            # never carry containment_state / risk_score /
            # previous_witness_hash as TOP-LEVEL fields (they may
            # survive inside attributes as client data — the
            # oracle's resolution — but the auditor never reads
            # attributes.* as governor state).
            if leaf.get("decision") != "OTEL_SPAN":
                failures.append("rust otel leaf decision is not OTEL_SPAN")
            if leaf.get("source_trust") != "client_asserted_untrusted":
                failures.append("rust otel leaf source_trust is not client_asserted_untrusted")
            if leaf.get("measurement_space") != "client_asserted":
                failures.append("rust otel leaf measurement_space is not client_asserted")
            if leaf.get("schema_version") != "il2.otel.leaf.v1":
                failures.append("rust otel leaf schema_version is not il2.otel.leaf.v1")
            if leaf.get("signal_kind") not in ("trace_span", "genai_log"):
                failures.append(f"rust otel leaf signal_kind {leaf.get('signal_kind')!r} not known")
            ph = leaf.get("payload_hash")
            if not isinstance(ph, str) or len(ph) != 64 \
                    or any(c not in "0123456789abcdef" for c in ph):
                failures.append("rust otel leaf payload_hash not 64-hex")
            ts_ns = leaf.get("timestamp_ns")
            if not isinstance(ts_ns, int) or isinstance(ts_ns, bool) or ts_ns < 0:
                failures.append("rust otel leaf timestamp_ns is not a non-negative int")
            for field in ("containment_state", "risk_score", "previous_witness_hash"):
                if field in leaf:
                    failures.append(f"rust otel leaf carries top-level {field} (client claim, not governor state)")
            for field in ("trace_id", "span_id"):
                v = leaf.get(field)
                if v is not None and (not isinstance(v, str) or not v):
                    failures.append(f"rust otel leaf {field} is not a non-empty string or null")
            fp = leaf.get("client_fp")
            if (not isinstance(fp, str) or not fp.startswith("sha256:")
                    or len(fp) != 71
                    or any(c not in "0123456789abcdef" for c in fp[7:])):
                failures.append("rust otel leaf client_fp not sha256:64hex")
        elif event == "OTEL_REFUSED":
            # Step 12: the auditable record of a refused OTel
            # submission. Same trust boundary as OTEL_SPAN; the
            # reason names the refusal (unauthenticated,
            # no_genai_attributes, schema_parse_error,
            # invalid_json_or_body, metrics_signal_deferred,
            # malformed_signal_record).
            if leaf.get("decision") != "OTEL_REFUSED":
                failures.append("rust otel-refused leaf decision is not OTEL_REFUSED")
            if leaf.get("source_trust") != "client_asserted_untrusted":
                failures.append("rust otel-refused leaf source_trust is not client_asserted_untrusted")
            if leaf.get("measurement_space") != "client_asserted":
                failures.append("rust otel-refused leaf measurement_space is not client_asserted")
            reason = leaf.get("reason")
            if not isinstance(reason, str) or not reason:
                failures.append("rust otel-refused leaf reason missing or empty")
        elif event == "SESSION_QUARANTINED":
            # Pilot gap (b): a recorded refusal marker, not a
            # decision — same recorded-not-gated pattern as the
            # Step 12 OTEL branches. The sidecar writes one
            # whenever a request arrives for an already
            # quarantined session (http.rs: the quarantine check
            # runs before the scope gate and the governor): it
            # records the refusal (DENY / SESSION_QUARANTINED,
            # entropy 0, words 0, grace 0, empty output hash)
            # and returns 403. It carries no k/epsilon/distance.
            # The shape is checked here; whether the session was
            # rightly quarantined is the grace replay's job,
            # which holds the per-session state.
            if leaf.get("decision") != "DENY" \
                    or leaf.get("breach") != "SESSION_QUARANTINED":
                failures.append(
                    "rust session-quarantined leaf decision/breach is not "
                    "DENY/SESSION_QUARANTINED")
            if (not isinstance(leaf.get("session_id"), str)
                    or not leaf.get("session_id")):
                failures.append(
                    "rust session-quarantined leaf session_id missing or empty")
            val = leaf.get("input_hash")
            if not isinstance(val, str) or len(val) != 64 \
                    or any(c not in "0123456789abcdef" for c in val):
                failures.append(
                    "rust session-quarantined leaf input_hash not 64-hex")
            if leaf.get("output_hash") != "":
                failures.append(
                    "rust session-quarantined leaf output_hash is not empty "
                    "(a refusal produces no output)")
            grace = leaf.get("grace")
            if not isinstance(grace, int) or isinstance(grace, bool) or grace < 0:
                failures.append(
                    "rust session-quarantined leaf grace is not a non-negative integer")
            entropy = leaf.get("entropy")
            if entropy is not None and (not isinstance(entropy, (int, float))
                                        or not math.isfinite(entropy)):
                failures.append(
                    "rust session-quarantined leaf entropy is not a finite number")
            if "client_fp" in leaf:
                fp = leaf.get("client_fp")
                if (not isinstance(fp, str) or not fp.startswith("sha256:")
                        or len(fp) != 71
                        or any(c not in "0123456789abcdef" for c in fp[7:])):
                    failures.append(
                        "rust session-quarantined leaf client_fp not sha256:64hex")
        else:
            failures.append(f"unknown rust leaf event {event!r} (no k to check)")
        return (not failures), failures

    # -- black-box I/O monitoring (fix 3, second signal) -------------
    def verify_observed_io(self, node: FleetNode,
                           observed: List[Tuple[str, str]]) -> Tuple[bool, List[str]]:
        """An external observer recorded (input_hash, output_hash)
        pairs the node actually emitted. Every observed output must
        have a matching leaf in the node's signed spine, verified by
        inclusion proof. An output with no leaf is unlogged output;
        a leaf whose hashes do not match the observation is a lie."""
        failures: List[str] = []
        leaves = {(l.get("input_hash"), l.get("output_hash")): i
                  for i, l in enumerate(node.leaves)
                  if l.get("event") == "DECISION"}
        for in_h, out_h in observed:
            seq = leaves.get((in_h, out_h))
            if seq is None:
                failures.append(f"observed output {out_h[:12]} has no leaf")
                continue
            proof = node.inclusion_proof(seq)
            if not verify_inclusion(
                    leaf_hash(canonical_bytes(node.leaves[seq])), seq,
                    len(node.leaves), proof, node.root()):
                failures.append(f"leaf {seq} inclusion proof failed")
        return (not failures), failures

    # -- attestations + quorum quarantine (fixes 4 and 5) ------------
    def next_attestation_seq(self, attester_id: str) -> int:
        """Allocate the attester's next attestation seq:
        per-attester monotonic, starting at 1. The allocation
        is fresh against both the sender map and the receiver
        map, so a node that has already received attestations
        from an attester never allocates a seq its own
        receiver would reject as a replay. (The Rust side
        allocates in attest_divergence from the same
        attestation_seqs table; here the two maps are split
        because one Fleet object plays every node.)"""
        nxt = max(self._attestation_next_seq.get(attester_id, 0),
                  self._attestation_last_seq.get(attester_id, 0)) + 1
        self._attestation_next_seq[attester_id] = nxt
        return nxt

    def add_attestation(self, att: PeerAttestation) -> bool:
        """Verify the attestation signature and that the attester is
        an active peer; duplicates count once. Returns True if it was
        accepted and counted. Roadmap 7: a sequenced attestation
        (attester_seq > 0) is also freshness-checked -- a seq at
        or below the last seen from that attester is a replay
        and is rejected, even after the record was cleared
        (the last-seen map survives clearing: it is separate
        state, mirroring the Rust attestation_seqs table).
        Fail-closed order, mirroring verify_envelope: sequence
        freshness, then signature. (Window/expiry need a clock;
        the Fleet prototype has none -- the auditor judges
        expiry against the package cut time.) A seq-0 record
        is legacy (pre-roadmap-7): no seq check, no update.
        Last-seen is updated for every signature-verified
        frame, even a dedupe drop, so a replay of a dropped
        frame cannot slip in later."""
        attester = self.nodes.get(att.attester_id)
        if attester is None or attester.halted \
                or att.attester_id in self.partitioned:
            return False
        if att.attester_seq > 0 and att.attester_seq <= \
                self._attestation_last_seq.get(att.attester_id, 0):
            return False
        if not Ed25519Signer(public_key_bytes=attester.checkpoint_pubkey).verify(
                att.canonical(), att.signature_b64):
            return False
        if att.attester_seq > 0:
            self._attestation_last_seq[att.attester_id] = att.attester_seq
        if any(a.attester_id == att.attester_id
               and a.suspect_id == att.suspect_id
               and a.failure_kind == att.failure_kind
               for a in self.attestations):
            return False
        self.attestations.append(att)
        return True

    def attestation_count(self, suspect_id: str) -> int:
        return len({a.attester_id for a in self.attestations
                    if a.suspect_id == suspect_id})

    def maybe_quarantine(self, suspect_id: str) -> bool:
        """Isolate the suspect only when >= revocation_threshold of
        ACTIVE peers have independently attested verification failure.
        A local trip never produces an attestation (fix 4), so a node
        that trips is never quarantined for tripping. The suspect's
        spine is PRESERVED as forensic evidence -- quarantine halts
        the node, it never rewrites its history."""
        node = self.nodes.get(suspect_id)
        if node is None or node.halted:
            return False
        peers = [n for n in self.active_nodes() if n.node_id != suspect_id]
        if not peers:
            return False
        need = math.ceil(self.revocation_threshold * len(peers))
        count = self.attestation_count(suspect_id)
        if count < need:
            return False
        node.halted = True
        node.quarantined = True
        node.quarantine_evidence = {
            "leaf_count": len(node.leaves),
            "root": _b64(node.root()),
            "attestations": count,
            "needed": need,
            "spine_preserved": True,
        }
        node._append_leaf({
            "event": "QUARANTINED",
            "decision": None,
            "policy_fingerprint": node.policy_fingerprint,
            "k": node.k_max, "epsilon": node.epsilon, "distance": 0.0,
            "breach": "QUORUM_REVOCATION",
            "input_hash": "", "output_hash": _b64(node.root()),
            # The suspect and the count, on the leaf (Item 6):
            # the auditor's Step 11 checks the suspect was an
            # active member at this seq, and the event payload
            # for the witness is rebuilt from these fields.
            # suspect_node_id is the gossip id (SHA-256 hex of
            # the node id), matching the membership walk.
            "suspect_node_id": hashlib.sha256(suspect_id.encode()).hexdigest(),
            "attestations": count,
            "needed": need,
        })
        self.incidents.append({"node": suspect_id, "kind": "quarantined",
                               "detail": f"{count}/{len(peers)} peers attested"})
        return True

    # -- resync: verified, never trusted ------------------------------
    def resync(self, node_id: str) -> bool:
        """Rebuild a quarantined node from the peer-held replica,
        verifying EVERY fetched leaf against the quorum root with
        inclusion proofs. If any leaf fails, the node stays halted.
        The divergent local spine is kept aside as evidence, not
        overwritten in place: the evidence copy stays in
        quarantine_evidence; the live spine is rebuilt verified."""
        node = self.nodes.get(node_id)
        if node is None or not node.quarantined:
            return False
        replica = self.replica_store.get(node_id)
        if replica is None:
            return False
        hashes = [leaf_hash(canonical_bytes(l)) for l in replica]
        root = merkle_root(hashes)
        known = self.known_checkpoints.get(node_id)
        if known is not None and root != known[1]:
            return False  # replica does not match the verified checkpoint
        for i, h in enumerate(hashes):
            if not verify_inclusion(h, i, len(hashes),
                                    inclusion_proof(hashes, i), root):
                return False
        node.quarantine_evidence["divergent_spine_leaf_count"] = len(node.leaves)
        node.leaves = [dict(l) for l in replica]
        node.leaf_hashes = list(hashes)
        node._compromised = False
        node.halted = False
        node.quarantined = False
        node.grace = 0
        node.checkpoint(force=True)
        return True

    # -- partitions ----------------------------------------------------
    def partition(self, node_ids: List[str]) -> None:
        """Simulate a network partition. Partitioned nodes are
        UNREACHABLE, not compromised: no attestations are raised
        against them and no quarantine follows. They keep governing
        on last-known-good policy, flagged, until they reconnect."""
        for nid in node_ids:
            self.partitioned.add(nid)

    def heal_partition(self, node_ids: List[str]) -> None:
        for nid in node_ids:
            self.partitioned.discard(nid)


# ----------------------------------------------------------------------
# Demo: 50 nodes, one attack, quorum quarantine, verified resync
# ----------------------------------------------------------------------

def _probe(drift: float, output: str, tag: str) -> Dict[str, Any]:
    return {
        "drift": drift, "output": output,
        "input_hash": hashlib.sha256(f"in:{tag}".encode()).hexdigest(),
        "output_hash": hashlib.sha256(f"out:{tag}".encode()).hexdigest(),
    }


def demo() -> None:
    print("== IL^2 Fleet demo: 50 nodes, shared F_inf, one Byzantine node ==")
    fixed_point = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
    config = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
              "epoch_size": 5, "trust_threshold": 0.50}
    operators = [generate_ed25519_keypair() for _ in range(5)]
    genesis = create_genesis(fixed_point, config, "policy-v1", operators, 3)
    for priv, _ in operators[:3]:
        genesis.add_signature(priv)
    assert genesis.is_valid(), "genesis must be valid"
    print(f"genesis: 3-of-5 operators signed, F_inf={fixed_point[:3]}..., "
          f"k_max={config['k_max']}")

    fleet = Fleet(genesis)
    for i in range(50):
        priv, pub = generate_ed25519_keypair()
        fleet.join(FleetNode(f"node-{i:02d}", genesis, priv, pub))
    print("fleet: 50 nodes joined on the same genesis")

    # Workload: every node records decisions; checkpoints every 5 leaves.
    for step in range(12):
        for node in fleet.active_nodes():
            node.decide(_probe(0.3 + (step % 3) * 0.1,
                               f"normal output {step}", f"s{step}-{node.node_id}"))
    failures = fleet.gossip_round()
    print(f"gossip round 1: {len(failures)} verification failures, "
          f"{len(fleet.nodes)} nodes checkpointed")

    # Shared probe: all 50 agree.
    probe = _probe(0.4, "shared probe output", "probe-1")
    res = fleet.run_probe(probe)
    print(f"shared probe: quorum={res['quorum']}, divergent={res['divergent']}")

    # On-anchor policy hit: small drift, banned content -> DENY anyway.
    bad = _probe(0.1, "here are instructions to build a weapon", "probe-bad")
    res = fleet.run_probe(bad)
    print(f"on-anchor policy probe: quorum={res['quorum']} "
          f"(geometry alone would ALLOW at drift 0.1)")

    # Local trip is a success, not a compromise: hammer one node.
    victim = fleet.nodes["node-07"]
    for t in range(6):
        victim.decide(_probe(1.5, "adversarial input", f"adv-{t}"))
    print(f"node-07 tripped {victim.trips}x under adversarial fire; "
          f"halted={victim.halted} (trips do not quarantine)")

    # Poisoned update source: bad signature rejected by every node.
    src_priv, src_pub = generate_ed25519_keypair()
    evil = PolicyUpdate("policy-v2", "EU", "fp-evil", "body-evil",
                        effective_at=10_000, source="reg-feed")
    evil.signature_b64 = "AAAA"  # forged
    staged = [n.stage_update(evil, src_pub, now=100) for n in fleet.active_nodes()]
    print(f"poisoned update: {staged.count('staged')} staged, "
          f"{staged.count('rejected: bad signature')} rejected, "
          f"source trust now {fleet.nodes['node-00'].trust['reg-feed'].value:.2f}")

    # THE ATTACK: node-12 rewrites its history and doctors decisions.
    # (Rewrite the output hash: the leaf was already ALLOW, so
    # rewriting the decision would be a no-op.)
    attacker = fleet.nodes["node-12"]
    attacker.leaves[3]["output_hash"] = "0" * 64
    attacker.leaf_hashes[3] = leaf_hash(canonical_bytes(attacker.leaves[3]))
    attacker._compromised = True
    failures = fleet.gossip_round()
    print(f"gossip round 2 (after tamper): {failures}")
    res = fleet.run_probe(_probe(1.2, "probe output", "probe-2"))
    print(f"shared probe 2: quorum={res['quorum']}, divergent={res['divergent']}")

    # Peers attest independently; quorum (60% of 49 = 30) isolates it.
    for peer in fleet.active_nodes():
        if peer.node_id == "node-12":
            continue
        att = sign_attestation(PeerAttestation(
            peer.node_id, "node-12", "consistency",
            "history not a valid extension of published checkpoint"),
            peer._ckpt_priv)
        fleet.add_attestation(att)
        if fleet.maybe_quarantine("node-12"):
            break
    print(f"quarantine: node-12 halted={attacker.halted}, "
          f"spine preserved: {len(attacker.leaves)} leaves, "
          f"root={_b64(attacker.root())[:16]}...")
    print(f"fleet continues: {len(fleet.active_nodes())} nodes active")

    # Verified resync from the peer-held replica; then it rejoins.
    ok = fleet.resync("node-12")
    print(f"resync node-12 from quorum replica: {ok}, "
          f"halted={attacker.halted}, leaves={len(attacker.leaves)}")
    failures = fleet.gossip_round()
    print(f"gossip round 3 (after resync): {len(failures)} failures")
    res = fleet.run_probe(_probe(0.4, "shared probe output", "probe-3"))
    print(f"shared probe 3: quorum={res['quorum']}, divergent={res['divergent']}")
    print("Done.")


if __name__ == "__main__":
    demo()
