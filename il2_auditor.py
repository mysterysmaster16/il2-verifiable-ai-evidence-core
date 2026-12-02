# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""IL^2 Auditor -- privacy-preserving external verification.

Built 2026-11-09. The auditor verifies a fleet node's ledger without
ever receiving a byte of raw user text: leaves are hash-only, proofs
are Merkle proofs, and the numerical fields the auditor inspects
(k_t, epsilon_t, distance, decision, breach) are exactly what the
policy invariants are stated over.

HONEST NAMING -- read this before citing this module:
  * This is NOT zero-knowledge in the cryptographic sense. There are
    no ZKPs here (no zk-SNARKs/STARKs). It is hash-only, metadata-
    visible verification: the auditor sees hashes plus numerical
    governance parameters, and zero raw text. Call it that.
  * The certificate is NOT "mathematically absolute". It certifies
    ledger integrity and recorded-parameter compliance. It does NOT
    certify that the recorded values are truthful: a node that logs
    false values consistently (garbage in) will pass every check in
    the loop, because Merkle proofs bind a record to a tree, they do
    not bind a tree to reality. Truthfulness is checked by the
    fleet's external signals (shared probes, observed I/O), not by
    this loop. The certificate states its scope and limits in its
    own text so it cannot be quoted beyond them.
  * Spot-checks are probabilistic. A random sample of s leaves
    catches a violation present in a fraction f of leaves with
    probability 1 - (1 - f)^s. The certificate states the bound for
    f = 1% explicitly; it does not claim exhaustive checking.
  * Privacy is hash-only, not zero-leakage. The auditor sees
    decision patterns, drift magnitudes and leaf counts, and the
    stored input/output hashes are vulnerable to dictionary attacks
    on predictable (low-entropy, templated) content. Deployments
    that need stronger guarantees should use keyed hashes (HMAC
    with a node-held key) or omit input hashes -- a deployment
    choice, not implemented here.

The auditor's four-step loop:
  1. Genesis & epoch trust -- the genesis manifest is quorum-signed
     and valid; every checkpoint signature verifies; the latest
     root matches the quorum's view of that node (split-view
     defence: a node cannot show the auditor a different root than
     it showed the fleet).
  2. Chronological continuity -- RFC 6962 consistency proofs
     between consecutive signed checkpoints prove append-only.
  3. Randomised spot-check -- the AUDITOR chooses the sample from
     a fresh random seed drawn at audit time, after the fresh tree
     head is cut, so the node committed before it could know what
     gets checked; the seed is recorded on the certificate, so
     anyone can recompute the sample from it.
     Each sampled leaf's inclusion proof is verified, then its
     recorded parameters are inspected independently.
  4. Policy invariant validation -- per-leaf invariants (k_t,
     epsilon_t, decision consistency) plus a replay of the whole
     recorded decision sequence against the grace protocol
     (FLAG increments grace, ALLOW decays it, TRIP only after
     max_grace breaches).
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, __file__.rsplit("/", 1)[0])
sys.path.insert(0, __file__.rsplit("/", 1)[0] + "/il2_system")

from il2_fleet import (  # noqa: E402
    AnchorError, Fleet, FleetNode, GenesisManifest, canonical_bytes,
    checkpoint_anchor_time, consistency_proof, create_genesis, leaf_hash,
    membership_mutation_payload, merkle_root, operator_mutation_payload,
    operator_walk, peer_attestation_canonical, verify_checkpoint_anchor,
    verify_checkpoint_anchors, verify_checkpoint_sig_with,
    verify_consistency, verify_inclusion, verify_operator_signatures,
)
from il2_jurisdiction import (evaluate_pack, pack_fingerprint,  # noqa: E402
                              validate_pack, verify_pack_signatures)
from il2_attestations import audit_attestations  # noqa: E402
import il2_crypto  # noqa: E402
from il2_overrides import audit_overrides  # noqa: E402
from keys import Ed25519Signer, generate_ed25519_keypair  # noqa: E402

BAD_FRACTION_ASSUMED = 0.01  # the certificate's detection bound is stated for f = 1%


def detection_bound(sample_size: int, bad_fraction: float = BAD_FRACTION_ASSUMED) -> float:
    """P(at least one bad leaf in the sample) if a fraction
    `bad_fraction` of leaves violate the invariants."""
    if sample_size <= 0:
        return 0.0
    return 1.0 - (1.0 - bad_fraction) ** sample_size


def _is_hex64(value: Any) -> bool:
    return (isinstance(value, str) and len(value) == 64
            and all(c in "0123456789abcdef" for c in value))


def _opt_int(value: Any) -> Optional[int]:
    """An int field from a bundle record/leaf, or None when
    absent or mistyped (bools are not ints here). Used for
    the roadmap-7 freshness fields, which pre-roadmap-7
    records simply do not carry."""
    return value if isinstance(value, int) and not isinstance(value, bool) \
        else None


def verify_heartbeat_continuity(
        leaves: List[Dict[str, Any]],
        max_idle_seconds: float = 300) -> Tuple[str, List[str], int, float]:
    """Gap 8: replay the HEARTBEAT leaves in seq order and check
    the idle window between consecutive heartbeats. Returns
    (status, failures, count, max_gap_seconds):
      "skip" -- fewer than 2 heartbeat leaves (nothing to compare);
      "pass" -- every gap within the window, timestamps parse and
                are non-decreasing;
      "fail" -- a gap over the window, a malformed timestamp, or
                timestamps going backwards (clock skew).
    A malformed timestamp is its own failure, not a gap: a gap
    means the logger was silent, a bad timestamp means the leaf
    is malformed. Timestamps are node-asserted local time, not
    TSA time: the rule checks the node's own claim of liveness,
    and a compromised node can lie about it (stated on the
    certificate's limits, not hidden)."""
    from datetime import datetime
    beats = [leaf for leaf in leaves if leaf.get("event") == "HEARTBEAT"]
    failures: List[str] = []
    max_gap = 0.0
    parsed: List[Tuple[int, Any]] = []
    for leaf in beats:
        seq = leaf.get("seq")
        raw = leaf.get("timestamp")
        if not isinstance(raw, str) or not raw:
            failures.append(f"heartbeat leaf {seq}: timestamp missing or not a string")
            continue
        try:
            ts = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            failures.append(f"heartbeat leaf {seq}: timestamp {raw!r} does not parse as RFC 3339")
            continue
        if ts.tzinfo is None:
            failures.append(f"heartbeat leaf {seq}: timestamp {raw!r} has no timezone")
            continue
        parsed.append((seq, ts))
    for (seq_a, a), (seq_b, b) in zip(parsed, parsed[1:]):
        delta = (b - a).total_seconds()
        if delta < 0:
            failures.append(f"heartbeat timestamps go backwards: leaf {seq_a} to leaf {seq_b} is {delta:.0f}s")
            continue
        max_gap = max(max_gap, delta)
        if delta > max_idle_seconds:
            failures.append(f"GAP_DETECTED_DEAD_LOGGER: heartbeat gap of {delta:.0f}s between leaves {seq_a} and {seq_b} exceeds {max_idle_seconds:.0f}s")
    if failures:
        return "fail", failures, len(beats), max_gap
    if len(beats) < 2:
        return "skip", failures, len(beats), max_gap
    return "pass", failures, len(beats), max_gap


def _key_at(transitions: List[Tuple[int, Optional[bytes]]],
            leaf_count: int, initial_pubkey: bytes) -> Optional[bytes]:
    """The key in force for a checkpoint covering `leaf_count`
    leaves: the last transition with seq < leaf_count, else the
    initial key. A transition to None means the active key was
    revoked and no re-key followed."""
    key: Optional[bytes] = bytes(initial_pubkey)
    for seq, pub in transitions:
        if seq < leaf_count:
            key = pub
        else:
            break
    return key


def _leaf_seq(leaf: Dict[str, Any], pos: int) -> int:
    """A leaf's true spine sequence: its own `seq` field when
    present (every leaf the store writes carries one), else
    its position. In a full spine the two agree; in a filtered
    view they do not — the position is into the included list,
    the `seq` field is the spine sequence. Walkers that name
    leaves (grace replay, tenant binding, pack pipeline,
    governance witnessing, overrides) use this so their
    verdicts name true seqs in both modes."""
    seq = leaf.get("seq")
    if isinstance(seq, int) and not isinstance(seq, bool):
        return seq
    return pos


def audit_key_lifecycle(leaves: List[Dict[str, Any]],
                        checkpoints: List[Dict[str, Any]],
                        initial_pubkey: bytes) -> Dict[str, Any]:
    """Gap 9: replay KEY_ROTATION / KEY_REVOCATION leaves and verify
    every checkpoint under the key in force when it was cut.
    Returns {"status", "failures", "transitions", "initial_pubkey",
    "rotation_seqs", "revocation_seqs", "revoked_seqs"}.
    "transitions" is the key schedule: a list of (seq, pubkey-or-None)
    in leaf order -- the key in force for a checkpoint covering N
    leaves is the last transition with seq < N, else the initial key
    (a rotation leaf at seq S is inside any checkpoint covering
    leaves beyond S, so the checkpoint was cut after the rotation).
    Rules: a rotation's retiring fingerprint must equal the active
    key's SHA-256; its incoming fingerprint must equal the SHA-256
    of its incoming pubkey; its authorization signature must verify
    under the retiring key over the canonical rotation statement
    ({key_id, retiring_key_sha256, incoming_key_sha256,
    incoming_public_key_b64}, the checkpoint canonical form). A
    revocation kills only the key it names, by fingerprint -- a
    revocation of the active key makes every later checkpoint fail
    until the node is re-keyed by an operator ceremony, and a
    rotation retiring a revoked key fails. No key events at all is
    trivially valid ("pass"): the single key never changed."""
    import base64 as _b64
    failures: List[str] = []
    transitions: List[Tuple[int, Optional[bytes]]] = []
    rotation_seqs: List[int] = []
    revocation_seqs: List[int] = []
    revoked_seqs: List[int] = []
    active: Optional[bytes] = bytes(initial_pubkey)
    active_fp: Optional[str] = hashlib.sha256(active).hexdigest()
    revoked_fps: set = set()
    for leaf in leaves:
        event = leaf.get("event")
        seq = leaf.get("seq")
        if event == "KEY_ROTATION":
            rotation_seqs.append(seq)
            key_id = leaf.get("key_id")
            retiring = leaf.get("retiring_key_sha256")
            incoming = leaf.get("incoming_key_sha256")
            inc_b64 = leaf.get("incoming_public_key_b64")
            auth_b64 = leaf.get("authorization_signature_b64")
            valid = True
            if not isinstance(key_id, str) or not key_id:
                failures.append(f"rotation leaf {seq}: key_id missing or empty")
                valid = False
            if not _is_hex64(retiring):
                failures.append(f"rotation leaf {seq}: retiring_key_sha256 is not 64 hex")
                valid = False
            if not _is_hex64(incoming):
                failures.append(f"rotation leaf {seq}: incoming_key_sha256 is not 64 hex")
                valid = False
            inc_pub: Optional[bytes] = None
            if not isinstance(inc_b64, str):
                failures.append(f"rotation leaf {seq}: incoming_public_key_b64 missing")
                valid = False
            else:
                try:
                    inc_pub = _b64.b64decode(inc_b64, validate=True)
                    if len(inc_pub) != 32:
                        failures.append(f"rotation leaf {seq}: incoming pubkey is not 32 bytes")
                        inc_pub = None
                        valid = False
                except Exception:
                    failures.append(f"rotation leaf {seq}: incoming_public_key_b64 undecodable")
                    valid = False
            if inc_pub is not None and hashlib.sha256(inc_pub).hexdigest() != incoming:
                failures.append(f"rotation leaf {seq}: incoming_key_sha256 does not match incoming_public_key_b64")
                valid = False
            if retiring != active_fp:
                failures.append(f"rotation leaf {seq}: retiring_key_sha256 does not match the active key (UNAUTHORIZED_KEY_SIGNING)")
                valid = False
            if isinstance(retiring, str) and retiring in revoked_fps:
                failures.append(f"rotation leaf {seq}: retiring key was revoked; a revoked key cannot rotate")
                valid = False
            if valid:
                stmt = {"key_id": key_id, "retiring_key_sha256": retiring,
                        "incoming_key_sha256": incoming,
                        "incoming_public_key_b64": inc_b64}
                if "algorithm_id" in leaf:
                    stmt["algorithm_id"] = leaf["algorithm_id"]
                try:
                    _auth = _b64.b64decode(auth_b64, validate=True) \
                        if isinstance(auth_b64, str) else b""
                except Exception:
                    _auth = b""
                _ok, _reason = il2_crypto.verify_signature(
                    leaf.get("algorithm_id"), active,
                    canonical_bytes(stmt), _auth)
                if not isinstance(auth_b64, str) or not _ok:
                    failures.append(f"rotation leaf {seq}: authorization signature does not verify under the retiring key")
                    valid = False
            if valid:
                transitions.append((seq, inc_pub))
                active = inc_pub
                active_fp = incoming
        elif event == "KEY_REVOCATION":
            revocation_seqs.append(seq)
            comp_fp = leaf.get("compromised_key_sha256")
            if not _is_hex64(comp_fp):
                failures.append(f"revocation leaf {seq}: compromised_key_sha256 is not 64 hex")
                continue
            revoked_fps.add(comp_fp)
            if comp_fp == active_fp:
                revoked_seqs.append(seq)
                transitions.append((seq, None))
                active = None
                active_fp = None
    # Checkpoints under the key in force when each was cut.
    for cp in checkpoints:
        n = cp.get("leaf_count")
        if not isinstance(n, int) or isinstance(n, bool):
            continue
        key = _key_at(transitions, n, initial_pubkey)
        if key is None:
            failures.append(f"checkpoint epoch {cp.get('epoch')}: signed after the active key was revoked with no re-key")
            continue
        try:
            import base64 as _b64c
            _sig = _b64c.b64decode(cp.get("signature_b64", ""), validate=True)
            ok, _reason = il2_crypto.verify_signature(
                cp.get("algorithm_id"), key,
                canonical_bytes({k: v for k, v in cp.items() if k != "signature_b64"}),
                _sig)
        except Exception:
            ok = False
        if not ok:
            failures.append(f"checkpoint epoch {cp.get('epoch')}: signature invalid under the key in force at its leaf count")
    return {"status": "pass" if not failures else "fail",
            "failures": failures, "transitions": transitions,
            "initial_pubkey": bytes(initial_pubkey),
            "rotation_seqs": rotation_seqs,
            "revocation_seqs": revocation_seqs,
            "revoked_seqs": revoked_seqs}


def audit_membership(leaves: List[Dict[str, Any]],
                     attestations: Optional[List[Dict[str, Any]]] = None,
                     operator_pubkeys: Optional[Dict[str, Any]] = None,
                     operator_threshold: Optional[int] = None
                     ) -> Dict[str, Any]:
    """Item 1: replay NODE_ADDED / NODE_REMOVED /
    QUORUM_MEMBERSHIP_CHANGED leaves and verify the trust-root
    history. Returns {"status", "failures", "added_seqs",
    "removed_seqs", "snapshot_seqs", "active_members",
    "legacy_operator_leaf_count", "operator_threshold",
    "operator_count", "operator_rotation_seqs",
    "operator_revocation_seqs"} where active_members is the
    final {node_id_hex: public_key_sha256}.
    Rules: a NODE_ADDED leaf's fields are well-formed (64-hex id;
    pubkey b64 decodes to 32 bytes; SHA-256(pubkey) equals the
    recorded fingerprint), the node is not already active, and the
    pubkey is not bound to another active node. A NODE_REMOVED
    leaf names an active node and its fingerprint matches the
    active record. A QUORUM_MEMBERSHIP_CHANGED leaf's snapshot
    equals the walked state at its seq, and its claimed
    added/removed equal the delta leaves since the previous
    snapshot (or genesis). A QUORUM_REVOCATION leaf's suspect
    must have been an active member at its seq -- a revocation of
    a never-member or already-removed node fails. No membership
    leaves at all, no QUORUM_REVOCATION leaf and no operator
    leaf is "skip": the fleet is still purely config-driven.
    When attestations are supplied ({"attester_node_id",
    "suspect_node_id", "seq"}), each attester must have been
    active at its seq. Without them the step can only check the
    revocation leaf's suspect, because that leaf carries
    attestation counts, not attester ids -- the records live in
    the mutable attestations table, and the evidence bundle
    carries them. Item 3b: when operator_pubkeys is supplied
    ({operator_id: pubkey bytes or b64}), every membership leaf
    must carry an operator signature that verifies over the
    canonical mutation payload under the key for its *_by id --
    a missing signature, an unknown operator, or a bad signature
    fails the leaf. Without operator keys the step checks the
    spine walk only, exactly as before. Signed operator
    authorization (spec fleet_signed_operator_authorization_spec.md,
    D6): the same rule covers OPERATOR_KEY_ROTATED /
    OPERATOR_KEY_REVOKED leaves, verified against the effective
    operator set as of each leaf (the config base overlaid with
    the rotation/revocation leaves before it). A legacy
    single-sig leaf needs one valid signature and is counted
    (never failed for being single-sig); a multi-sig leaf needs
    at least the threshold of distinct valid signatures, where
    the threshold is operator_threshold when given, else 2 (an
    old export omits it). Rotation/revocation leaves also get
    their structural checks as-of the leaf: the old-key binding,
    the new-key hash binding, not-revoked, the subject excluded
    from the count, and rotated_by / revoked_by among the
    signers. The certificate discloses the legacy leaf count,
    the threshold in force, and the operator set size."""
    import base64 as _b64
    failures: List[str] = []
    added_seqs: List[int] = []
    removed_seqs: List[int] = []
    snapshot_seqs: List[int] = []
    active: Dict[str, str] = {}
    key_to_node: Dict[str, str] = {}
    # Signed operator authorization: the effective operator set
    # as of each leaf, walked in seq order from the config base.
    # op_active maps id -> pubkey bytes; op_revoked is terminal.
    op_active: Dict[str, bytes] = {}
    op_revoked: set = set()
    op_config_size = 0
    if operator_pubkeys is not None:
        op_config_size = len(operator_pubkeys)
        for _op_id, _pub in operator_pubkeys.items():
            try:
                _raw = _b64.b64decode(_pub) if isinstance(_pub, str) \
                    else bytes(_pub)
            except Exception:
                continue
            if len(_raw) == 32:
                op_active[_op_id] = _raw
    # The threshold in force for multi-sig leaves: the export's
    # when present, else 2 (the multi-sig shape only exists under
    # the threshold rule, whose minimum meaningful value is 2).
    # None when there is no operator enforcement at all.
    op_threshold = (operator_threshold if operator_threshold is not None
                    else 2) if operator_pubkeys is not None else None
    legacy_operator_leaves = 0
    rotation_seqs: List[int] = []
    revocation_seqs: List[int] = []
    # Prefix states: states[i] is the active set after replaying
    # leaves[:i] -- the state in force before the leaf at seq i.
    states: List[Dict[str, str]] = [dict(active)]
    last_snapshot_seq: Optional[int] = None
    added_since: List[str] = []
    removed_since: List[str] = []
    saw_membership = False
    saw_revocation = False
    saw_operator = False
    for idx, leaf in enumerate(leaves):
        event = leaf.get("event")
        seq = leaf.get("seq")
        # Item 3b + signed operator authorization (spec D6):
        # when the operator keys are supplied, every
        # operator-authorized leaf must carry signatures that
        # verify against the effective operator set as of this
        # leaf (the config base overlaid with the rotation /
        # revocation leaves before it). A legacy single-sig leaf
        # needs one valid signature and is counted, never failed
        # for being single-sig; a multi-sig leaf needs at least
        # the threshold of distinct valid signatures. A leaf that
        # fails any of this is evidence of a bypass, not a skip.
        # Rotation/revocation leaves exclude their subject from
        # the count.
        if event in ("NODE_ADDED", "NODE_REMOVED",
                     "QUORUM_MEMBERSHIP_CHANGED", "OPERATOR_KEY_ROTATED",
                     "OPERATOR_KEY_REVOKED") \
                and operator_pubkeys is not None:
            tag = "operator" if event.startswith("OPERATOR_") \
                else "membership"
            exclude = leaf.get("operator_id") \
                if event.startswith("OPERATOR_") else None
            valid, problems, structural = verify_operator_signatures(
                leaf, op_active, exclude=exclude)
            for s in structural:
                failures.append(f"{tag} leaf {seq}: {s}")
            if isinstance(leaf.get("operator_signatures_b64"), list):
                if len(valid) < op_threshold:
                    detail = f" ({'; '.join(problems)})" if problems \
                        else ""
                    failures.append(
                        f"{tag} leaf {seq}: {len(valid)} of "
                        f"{op_threshold} operator signatures verify"
                        f"{detail}")
            elif not valid:
                for p in problems:
                    failures.append(f"{tag} leaf {seq}: {p}")
            else:
                legacy_operator_leaves += 1
        if event == "NODE_ADDED":
            saw_membership = True
            added_seqs.append(seq)
            node_id = leaf.get("node_id_hex")
            fp = leaf.get("public_key_sha256")
            pub_b64 = leaf.get("public_key_b64")
            valid = True
            if not _is_hex64(node_id):
                failures.append(f"node-added leaf {seq}: node_id_hex is not 64 hex")
                valid = False
            if not _is_hex64(fp):
                failures.append(f"node-added leaf {seq}: public_key_sha256 is not 64 hex")
                valid = False
            if not isinstance(pub_b64, str):
                failures.append(f"node-added leaf {seq}: public_key_b64 missing")
                valid = False
            else:
                try:
                    pub = _b64.b64decode(pub_b64, validate=True)
                    if len(pub) != 32:
                        failures.append(f"node-added leaf {seq}: public key is not 32 bytes")
                        valid = False
                    elif isinstance(fp, str) and hashlib.sha256(pub).hexdigest() != fp:
                        failures.append(f"node-added leaf {seq}: public_key_sha256 does not match public_key_b64")
                        valid = False
                except Exception:
                    failures.append(f"node-added leaf {seq}: public_key_b64 undecodable")
                    valid = False
            if valid:
                if node_id in active:
                    failures.append(f"node-added leaf {seq}: node {node_id} is already an active member")
                elif fp in key_to_node:
                    failures.append(f"node-added leaf {seq}: public key already bound to active node {key_to_node[fp]}")
                else:
                    active[node_id] = fp
                    key_to_node[fp] = node_id
            added_since.append(node_id) if isinstance(node_id, str) else None
        elif event == "NODE_REMOVED":
            saw_membership = True
            removed_seqs.append(seq)
            node_id = leaf.get("node_id_hex")
            fp = leaf.get("public_key_sha256")
            if not _is_hex64(node_id):
                failures.append(f"node-removed leaf {seq}: node_id_hex is not 64 hex")
            elif node_id not in active:
                failures.append(f"node-removed leaf {seq}: node {node_id} is not an active member")
            elif active[node_id] != fp:
                failures.append(f"node-removed leaf {seq}: public_key_sha256 does not match the active record for {node_id}")
            else:
                old_fp = active.pop(node_id)
                key_to_node.pop(old_fp, None)
            if isinstance(node_id, str):
                removed_since.append(node_id)
        elif event == "QUORUM_MEMBERSHIP_CHANGED":
            saw_membership = True
            snapshot_seqs.append(seq)
            members = leaf.get("members")
            change = leaf.get("change")
            walked = dict(active)
            if not isinstance(members, list):
                failures.append(f"membership-changed leaf {seq}: members is not a list")
            else:
                submitted: Dict[str, str] = {}
                for m in members:
                    if not isinstance(m, dict):
                        failures.append(f"membership-changed leaf {seq}: member is not an object")
                        continue
                    nid = m.get("node_id_hex")
                    mfp = m.get("public_key_sha256")
                    if not _is_hex64(nid) or not _is_hex64(mfp):
                        failures.append(f"membership-changed leaf {seq}: member fields are not 64 hex")
                        continue
                    if nid in submitted:
                        failures.append(f"membership-changed leaf {seq}: duplicate node_id_hex {nid}")
                    submitted[nid] = mfp
                if submitted != walked:
                    missing = sorted(set(walked) - set(submitted))
                    extra = sorted(set(submitted) - set(walked))
                    wrong = sorted(n for n in set(walked) & set(submitted)
                                   if walked[n] != submitted[n])
                    failures.append(f"membership-changed leaf {seq}: snapshot does not match the walked state "
                                    f"(missing {missing}, extra {extra}, wrong fingerprint {wrong})")
            if not isinstance(change, dict) \
                    or not isinstance(change.get("added"), list) \
                    or not isinstance(change.get("removed"), list):
                failures.append(f"membership-changed leaf {seq}: change is not {{added, removed}} lists")
            else:
                if sorted(change["added"]) != sorted(added_since):
                    failures.append(f"membership-changed leaf {seq}: claimed added {sorted(change['added'])} "
                                    f"but the spine shows {sorted(added_since)} since the last snapshot")
                if sorted(change["removed"]) != sorted(removed_since):
                    failures.append(f"membership-changed leaf {seq}: claimed removed {sorted(change['removed'])} "
                                    f"but the spine shows {sorted(removed_since)} since the last snapshot")
            last_snapshot_seq = seq
            added_since = []
            removed_since = []
        elif event == "OPERATOR_KEY_ROTATED":
            # Signed operator authorization (spec D6): the rotation
            # is checked against the effective set as of this leaf
            # (op_active / op_revoked, before this leaf), and the
            # state advances only when the structural checks pass
            # -- mirroring operator_walk, which skips a rotation
            # whose old hash does not match. The signature check
            # above already ran (subject excluded from the count).
            # Without operator keys there is no effective set to
            # check against, so the structural checks are part of
            # operator enforcement and are skipped -- the leaf is
            # still recorded, exactly as the membership walk is
            # the only check without operator keys.
            saw_operator = True
            rotation_seqs.append(seq)
            if operator_pubkeys is not None:
                op_id = leaf.get("operator_id")
                old_fp = leaf.get("old_public_key_sha256")
                new_b64 = leaf.get("new_public_key_b64")
                new_fp = leaf.get("new_public_key_sha256")
                if not isinstance(op_id, str) or op_id in op_revoked:
                    failures.append(
                        f"operator-rotation leaf {seq}: operator "
                        f"{op_id!r} is revoked or not a configured "
                        "operator")
                elif op_id not in op_active:
                    failures.append(
                        f"operator-rotation leaf {seq}: operator "
                        f"{op_id!r} is not in the effective operator "
                        "set")
                elif old_fp != hashlib.sha256(
                        op_active[op_id]).hexdigest():
                    failures.append(
                        f"operator-rotation leaf {seq}: "
                        "old_public_key_sha256 does not match the key "
                        f"in force for {op_id}")
                else:
                    try:
                        new_pub = _b64.b64decode(new_b64, validate=True) \
                            if isinstance(new_b64, str) else None
                    except Exception:
                        new_pub = None
                    if new_pub is None or len(new_pub) != 32:
                        failures.append(
                            f"operator-rotation leaf {seq}: "
                            "new_public_key_b64 is not 32 bytes")
                    elif hashlib.sha256(new_pub).hexdigest() != new_fp:
                        failures.append(
                            f"operator-rotation leaf {seq}: "
                            "new_public_key_sha256 does not match "
                            "new_public_key_b64")
                    elif new_fp == old_fp:
                        failures.append(
                            f"operator-rotation leaf {seq}: rotation "
                            "to the same key is a no-op")
                    else:
                        op_active[op_id] = new_pub
                if isinstance(leaf.get("operator_signatures_b64"), list):
                    _signers = {e.get("operator_id") for e in
                                leaf["operator_signatures_b64"]
                                if isinstance(e, dict)}
                else:
                    _signers = {leaf.get("rotated_by")}
                if leaf.get("rotated_by") not in _signers:
                    failures.append(
                        f"operator-rotation leaf {seq}: rotated_by is "
                        "not one of the signers")
        elif event == "OPERATOR_KEY_REVOKED":
            # Signed operator authorization (spec D6): the
            # revocation names the key in force as of this leaf,
            # and the state advances (terminally) only when the
            # structural checks pass. Without operator keys the
            # structural checks are skipped, as for rotations
            # above -- the leaf is still recorded.
            saw_operator = True
            revocation_seqs.append(seq)
            if operator_pubkeys is not None:
                op_id = leaf.get("operator_id")
                fp = leaf.get("public_key_sha256")
                if not isinstance(op_id, str) or op_id in op_revoked:
                    failures.append(
                        f"operator-revocation leaf {seq}: operator "
                        f"{op_id!r} is already revoked or not a "
                        "configured operator")
                elif op_id not in op_active:
                    failures.append(
                        f"operator-revocation leaf {seq}: operator "
                        f"{op_id!r} is not in the effective operator "
                        "set")
                elif fp != hashlib.sha256(op_active[op_id]).hexdigest():
                    failures.append(
                        f"operator-revocation leaf {seq}: "
                        "public_key_sha256 does not match the key in "
                        f"force for {op_id}")
                else:
                    op_active.pop(op_id, None)
                    op_revoked.add(op_id)
                if isinstance(leaf.get("operator_signatures_b64"), list):
                    _signers = {e.get("operator_id") for e in
                                leaf["operator_signatures_b64"]
                                if isinstance(e, dict)}
                else:
                    _signers = {leaf.get("revoked_by")}
                if leaf.get("revoked_by") not in _signers:
                    failures.append(
                        f"operator-revocation leaf {seq}: revoked_by "
                        "is not one of the signers")
        elif event == "QUARANTINED" and leaf.get("breach") == "QUORUM_REVOCATION":
            saw_revocation = True
            suspect = leaf.get("suspect_node_id")
            if not isinstance(suspect, str) or suspect not in states[idx]:
                failures.append(f"quorum-revocation leaf {seq}: suspect {suspect} was not an active member at its seq")
        states.append(dict(active))
    if not saw_membership and not saw_revocation and not saw_operator:
        return {"status": "skip", "failures": [], "added_seqs": [],
                "removed_seqs": [], "snapshot_seqs": [],
                "active_members": {},
                "legacy_operator_leaf_count": 0,
                "operator_threshold": op_threshold,
                "operator_count": op_config_size,
                "operator_rotation_seqs": [],
                "operator_revocation_seqs": []}
    # Attester-level check, only when the attestation records are
    # supplied: each attester must have been active at its seq
    # (state after leaves[:seq]).
    if attestations:
        for att in attestations:
            attester = att.get("attester_node_id")
            aseq = att.get("seq")
            if not isinstance(aseq, int) or not 0 <= aseq <= len(leaves):
                failures.append(f"attestation record {att!r}: seq is not a valid leaf index")
                continue
            if not isinstance(attester, str) or attester not in states[aseq]:
                failures.append(f"attestation at seq {aseq}: attester {attester} was not an active member")
    return {"status": "pass" if not failures else "fail",
            "failures": failures, "added_seqs": added_seqs,
            "removed_seqs": removed_seqs, "snapshot_seqs": snapshot_seqs,
            "active_members": dict(active),
            "legacy_operator_leaf_count": legacy_operator_leaves,
            "operator_threshold": op_threshold,
            "operator_count": op_config_size,
            "operator_rotation_seqs": rotation_seqs,
            "operator_revocation_seqs": revocation_seqs}


def _union_active(leaves: List[Dict[str, Any]],
                  replicas: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The D3 union walk for one package: the package's own
    leaves plus every replica's leaves (the export's
    `replicas` section carries full replica leaves), each
    walked separately and merged. A node is active iff it is
    active in at least one source walk and removed in none
    (removed = seen-but-inactive in that source's final walk
    state); a fingerprint conflict across sources excludes
    the node. Returns {"active", "removed", "conflicts",
    "saw_membership"} (the last is True when any source
    carries a membership leaf at all)."""
    from il2_fleet import membership_walk
    active: Dict[str, str] = {}
    removed: set = set()
    conflicts: set = set()
    saw = False
    sources = [leaves]
    for rep in (replicas or {}).values():
        if isinstance(rep, dict):
            sources.append(rep.get("leaves", []))
    for source in sources:
        walk = membership_walk(source)
        if walk["seen"]:
            saw = True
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
            "conflicts": sorted(conflicts), "saw_membership": saw}


def audit_membership_agreement(packages: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Dynamic membership (spec fleet_dynamic_membership_spec.md,
    D6): do several packages agree on the member set? Each
    package is a dict with "leaves" (an export's leaves), an
    optional "replicas" section (peer key -> {"leaves": [...]}),
    and an optional "name". Replays Step 11 on each package --
    over the package's *union* of its own leaves plus every
    replica's leaves (the export's `replicas` section carries
    full replica leaves, so the union is computable offline) --
    and compares the resulting active sets (node_id_hex ->
    public_key_sha256). Returns {"status", "failures",
    "active_by_package", "differing",
    "snapshot_seqs_by_package"} where status is "match" (all
    compared sets equal), "divergent" (they differ -- differing
    names each member id with its fingerprint per package,
    None where absent), "skip" (no package carries membership
    leaves anywhere -- all config-driven, nothing to compare),
    or "fail" (a package's own Step 11 fails -- a membership
    problem, not a disagreement). Each package's last snapshot
    seq is reported for context, never as a divergence
    criterion: seqs are local to a spine, and two converged
    nodes interleave their own leaves differently."""
    active_by_package: Dict[str, Dict[str, str]] = {}
    snapshot_by_package: Dict[str, Optional[int]] = {}
    failures: List[str] = []
    compared: List[str] = []
    for i, package in enumerate(packages):
        name = package.get("name") or f"package-{i}"
        result = audit_membership(package.get("leaves", []))
        union = _union_active(package.get("leaves", []),
                              package.get("replicas"))
        active_by_package[name] = dict(union["active"])
        seqs = result["snapshot_seqs"]
        snapshot_by_package[name] = seqs[-1] if seqs else None
        if result["status"] == "fail":
            failures.append(f"{name}: membership walk fails: "
                            + "; ".join(result["failures"]))
        elif union["saw_membership"]:
            compared.append(name)
    if failures:
        return {"status": "fail", "failures": failures,
                "active_by_package": active_by_package,
                "differing": {},
                "snapshot_seqs_by_package": snapshot_by_package}
    if not compared:
        return {"status": "skip", "failures": [],
                "active_by_package": active_by_package,
                "differing": {},
                "snapshot_seqs_by_package": snapshot_by_package}
    differing: Dict[str, Dict[str, Optional[str]]] = {}
    all_ids: set = set()
    for name in compared:
        all_ids |= set(active_by_package[name])
    for node_id in sorted(all_ids):
        fps = {name: active_by_package[name].get(node_id)
               for name in compared}
        if len(set(fps.values())) != 1:
            differing[node_id] = fps
    return {"status": "match" if not differing else "divergent",
            "failures": [],
            "active_by_package": active_by_package,
            "differing": differing,
            "snapshot_seqs_by_package": snapshot_by_package}


def _default_rekor_fetch(url: str) -> Dict[str, Any]:
    """GET a Rekor entry as JSON (10s timeout, stdlib only)."""
    import urllib.request
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _head_root_hex(checkpoint_head: Dict[str, Any]) -> str:
    """The checkpoint head's root as 64 hex. The Rust head
    stores it base64; the Python head stores it hex."""
    root = checkpoint_head.get("root", "")
    if isinstance(root, str) and len(root) == 64:
        try:
            bytes.fromhex(root)
            return root.lower()
        except ValueError:
            pass
    import base64 as _b64
    return _b64.b64decode(root).hex()


def build_witness_payload(checkpoint_head: Dict[str, Any],
                          checkpoint_seq: int,
                          tsa_tokens: Optional[List[Any]] = None,
                          previous_witness_hash: Optional[str] = None) -> Dict[str, Any]:
    """Rebuild the witness payload the sidecar signed, from
    the checkpoint head plus the dual-TSA receipts. The
    payload is what the node signed and what the witnesses
    witnessed — not the Merkle root alone. `previous_witness_hash`
    chains the artifact to the most recent earlier published
    artifact (None → JSON null, the first publication); the
    field is always present, so the canonical bytes are
    stable across payloads."""
    token = checkpoint_head.get("timestamp_token") or {}
    return {
        "node_id": checkpoint_head.get("node_id"),
        "checkpoint_seq": checkpoint_seq,
        "leaf_count": checkpoint_head.get("leaf_count"),
        "merkle_root_hex": _head_root_hex(checkpoint_head),
        "tsa_gen_time": token.get("gen_time", 0) if isinstance(token, dict) else 0,
        "tsa_tokens": tsa_tokens if tsa_tokens is not None else [],
        "previous_witness_hash": previous_witness_hash,
        # The algorithm the node signed under, read from the signed
        # head -- the shared source of truth. Missing means the
        # pre-agility default (ed25519).
        "algorithm_id": checkpoint_head.get("algorithm_id", "ed25519"),
    }


def _sigv4_canonical_query(query: str) -> str:
    """Canonicalize an S3 query string for SigV4: split on
    "&", sort by name, `name=value` (a valueless parameter
    gets an empty value, so `object-lock` becomes
    `object-lock=` — the form the Rust D6 startup check
    signs). Empty query stays empty."""
    if not query:
        return ""
    from urllib.parse import quote as _quote
    parts = []
    for item in query.split("&"):
        if not item:
            continue
        name, _, value = item.partition("=")
        parts.append((_quote(name, safe="-_.~"),
                      _quote(value, safe="-_.~")))
    parts.sort()
    return "&".join(f"{n}={v}" for n, v in parts)


def _sigv4_timestamps(now) -> Tuple[str, str]:
    """(date_stamp, amz_datetime) for a datetime or epoch
    seconds, e.g. ("20130524", "20130524T000000Z").
    `now` is a datetime (assumed UTC) or epoch seconds."""
    import datetime as _dt
    if isinstance(now, (int, float)):
        dt = _dt.datetime.fromtimestamp(now, _dt.timezone.utc)
    else:
        dt = now
    return dt.strftime("%Y%m%d"), dt.strftime("%Y%m%dT%H%M%SZ")


def _sigv4_signing_key(secret_key: str, date_stamp: str,
                       region: str) -> bytes:
    """The SigV4 signing key: HMAC chain date → region → s3
    → aws4_request, stdlib hmac/hashlib."""
    import hashlib as _hl
    import hmac as _hm
    k_date = _hm.new(("AWS4" + secret_key).encode(),
                     date_stamp.encode(), _hl.sha256).digest()
    k_region = _hm.new(k_date, region.encode(), _hl.sha256).digest()
    k_service = _hm.new(k_region, b"s3", _hl.sha256).digest()
    return _hm.new(k_service, b"aws4_request", _hl.sha256).digest()


def _sigv4_authorization(method: str, url: str, access_key: str,
                         secret_key: str, region: str, now=None,
                         payload: bytes = b"",
                         checksum_b64=None) -> Tuple[str, str, str]:
    """The SigV4 Authorization header for an S3 request,
    stdlib-only, mirroring `s3.rs` (same signed headers:
    host, x-amz-content-sha256, x-amz-date; same canonical
    request shape, including the canonical query line).
    `checksum_b64` is the base64 SHA-256 of the body for a
    PUT: S3 requires a checksum header on a PutObject to an
    Object Lock bucket, and it must be SIGNED — so when it
    is given, the header line and the SignedHeaders list
    both carry it (sorted: host, x-amz-checksum-sha256,
    x-amz-content-sha256, x-amz-date). None for a GET.
    Returns (authorization_header, amz_datetime,
    payload_hash). `now` is a datetime or epoch seconds;
    None means now (tests pin it for a golden)."""
    import hashlib as _hl
    import hmac as _hm
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    host = parts.netloc
    path = parts.path or "/"
    query = _sigv4_canonical_query(parts.query)
    payload_hash = _hl.sha256(payload).hexdigest()
    if now is None:
        import datetime as _dt
        now = _dt.datetime.now(_dt.timezone.utc)
    date_stamp, amz_datetime = _sigv4_timestamps(now)
    header_lines = [f"host:{host}"]
    signed_headers = ["host"]
    if checksum_b64 is not None:
        header_lines.append(f"x-amz-checksum-sha256:{checksum_b64}")
        signed_headers.append("x-amz-checksum-sha256")
    header_lines.append(f"x-amz-content-sha256:{payload_hash}")
    signed_headers.append("x-amz-content-sha256")
    header_lines.append(f"x-amz-date:{amz_datetime}")
    signed_headers.append("x-amz-date")
    canon = "\n".join([method, path, query,
                       *header_lines,
                       "",
                       ";".join(signed_headers),
                       payload_hash])
    scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_datetime, scope,
                                 _hl.sha256(canon.encode()).hexdigest()])
    k_signing = _sigv4_signing_key(secret_key, date_stamp, region)
    signature = _hm.new(k_signing, string_to_sign.encode(),
                        _hl.sha256).hexdigest()
    return (f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
            f"SignedHeaders={';'.join(signed_headers)}, "
            f"Signature={signature}", amz_datetime, payload_hash)


def _default_s3_fetch(url: str, access_key: Optional[str] = None,
                      secret_key: Optional[str] = None,
                      region: Optional[str] = None) -> bytes:
    """Fetch an S3 witness object by URL (path-style), 10s.
    Returns the raw object bytes — the artifact's canonical
    bytes, whose SHA-256 is the witness hash. When
    credentials are present (explicit args, else the
    IL2_WITNESS_S3_* env vars, region default us-east-1)
    the GET is SigV4-signed (roadmap 8 D2); otherwise it
    stays unsigned, so public buckets keep working.
    Credentials never leave this function: they are not
    logged, and they never enter a package, a report, or
    the certificate."""
    import os
    import urllib.request
    ak = access_key or os.environ.get("IL2_WITNESS_S3_ACCESS_KEY_ID") or ""
    sk = secret_key or os.environ.get("IL2_WITNESS_S3_SECRET_ACCESS_KEY") or ""
    rg = region or os.environ.get("IL2_WITNESS_S3_REGION") or "us-east-1"
    headers = {}
    if ak and sk:
        auth, amz_dt, payload_hash = _sigv4_authorization(
            "GET", url, ak, sk, rg)
        headers = {"Authorization": auth,
                   "x-amz-date": amz_dt,
                   "x-amz-content-sha256": payload_hash}
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.read()


# D3 (roadmap 8): verify-side retry. Delays in seconds
# between attempts; the suite patches this to (0, 0, 0) so
# retry tests run without sleeping. Production shape is
# fixed: 3 attempts, delays 1s / 2s / 4s.
_VERIFY_RETRY_DELAYS = (1, 2, 4)


class _FetchExhausted(Exception):
    """A fetch that failed after all D3 retries. `.attempts`
    is how many tries were made, `.error` is the last
    failure."""

    def __init__(self, attempts: int, error: Exception):
        super().__init__(str(error))
        self.attempts = attempts
        self.error = error


def _is_transient_fetch_error(e: Exception) -> bool:
    """True when a fetch failure is transient (retryable):
    timeouts, connection errors, HTTP 5xx. A 4xx never
    retries — a 404 means the entry/object is not there,
    and retrying proves nothing."""
    import urllib.error
    if isinstance(e, urllib.error.HTTPError):
        return 500 <= e.code < 600
    if isinstance(e, urllib.error.URLError):
        # URLError wraps timeouts, DNS failures, refused
        # connections (HTTPError was handled above).
        return True
    return isinstance(e, (TimeoutError, ConnectionError, OSError))


def _fetch_with_retry(fetch, url: str):
    """Call fetch(url) with D3 bounded retry: up to 3
    attempts, delays from _VERIFY_RETRY_DELAYS, transient
    failures only. Returns (value, attempts) on success;
    raises _FetchExhausted on failure."""
    import time as _time
    last: Optional[Exception] = None
    for attempt in (1, 2, 3):
        try:
            return fetch(url), attempt
        except Exception as e:
            last = e
            if attempt == 3 or not _is_transient_fetch_error(e):
                raise _FetchExhausted(attempt, e)
            _time.sleep(_VERIFY_RETRY_DELAYS[attempt - 1])
    raise _FetchExhausted(3, last)  # unreachable


# -- DSSE (Rekor) entry verification -------------------------------------
# The sidecar publishes witness artifacts as Rekor DSSE entries
# (kind "dsse", 2026-11-27; hashedrekord is dead for the HSM-held
# node key -- it needs Ed25519ph + SHA-512, which SoftHSM cannot
# produce; see fleet_rekor_dsse_spec.md). The fetched entry body
# carries envelopeHash / payloadHash / signatures, NOT the
# envelope; the auditor reconstructs the envelope and the artifact
# instead of re-fetching them.

DSSE_PAYLOAD_TYPE = "application/vnd.il2.witness+json"

_ED25519_SPKI_PREFIX = bytes([
    0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
])


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """The DSSE pre-authentication encoding: DSSEv1 + decimal-ASCII
    BYTE length + payload type + decimal-ASCII BYTE length +
    payload. Byte-exact: the log verifies the signature over
    exactly these bytes."""
    return (b"DSSEv1 " + str(len(payload_type)).encode("ascii") + b" "
            + payload_type.encode("ascii") + b" "
            + str(len(payload)).encode("ascii") + b" " + payload)


def _ed25519_pubkey_from_pem(pem_b64: str) -> bytes:
    """Decode a base64 PEM SPKI block to the raw 32-byte Ed25519
    key. Strict: the DER wrapper must be exactly the Ed25519
    SPKI header (30 2A 30 05 06 03 2B 65 70 03 21 00) + 32 key
    bytes (44 bytes total). A blind [-32:] slice on an arbitrary
    buffer is never used."""
    import base64 as _b64
    pem_text = _b64.b64decode(pem_b64).decode("ascii")
    lines = [ln.strip() for ln in pem_text.strip().splitlines()
             if ln.strip() and not ln.startswith("-----")]
    der = _b64.b64decode("".join(lines))
    if len(der) != 44 or der[:12] != _ED25519_SPKI_PREFIX:
        raise ValueError("not an Ed25519 SPKI key (DER wrapper mismatch)")
    return der[12:44]


def ed25519_spki_pem_b64(raw_pubkey_b64: str) -> str:
    """Encode a raw 32-byte Ed25519 public key as a base64 PEM
    SPKI block (the form Rekor's DSSE `verifiers` field takes).
    The Python mirror of the Rust helper: fixed DER prefix
    (30 2A 30 05 06 03 2B 65 70 03 21 00) + the key, PEM lines
    wrapped at 64 columns with ``\\n`` newlines."""
    import base64 as _b64
    raw = _b64.b64decode(raw_pubkey_b64)
    if len(raw) != 32:
        raise ValueError(
            f"Ed25519 public key must be 32 bytes, got {len(raw)}")
    der = _ED25519_SPKI_PREFIX + raw
    der_b64 = _b64.b64encode(der).decode("ascii")
    lines = [der_b64[i:i + 64] for i in range(0, len(der_b64), 64)]
    pem = "-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n"
    return _b64.b64encode(pem.encode("ascii")).decode("ascii")


def _verify_rekor_receipt(receipt: Dict[str, Any],
                         payload: Dict[str, Any],
                         rekor_base: str,
                         fetcher=None,
                         node_pubkey_b64: Optional[str] = None) -> List[str]:
    """Verify one Rekor DSSE backend receipt against the rebuilt
    payload. Fetches the entry by uuid and verifies, from the
    log itself and from the node's own records, never from
    the claim:
      1. the entry's payloadHash is the SHA-256 of the signed
         artifact's canonical bytes (the artifact is rebuilt
         from the payload + the receipt's artifact_signature_b64
         + the node key — the DSSE entry does NOT carry the
         artifact signature, so a receipt without it fails
         closed);
      2. the entry's verifier is the node's checkpoint key
         (strict DER check on the PEM SPKI, raw-byte compare);
      3. the artifact's own signature verifies over the
         payload's canonical bytes under that key;
      4. the entry's DSSE signature verifies over the PAE of
         the artifact bytes under the same key;
      5. the entry's envelopeHash is the SHA-256 of the
         envelope rebuilt exactly as the sidecar serializes
         it (serde_json: keys sorted, compact separators);
      6. the entry's log index matches the receipt, and the
         receipt's witness hash / checkpoint root match the
         entry and the payload. The receipt's root_hash /
         tree_size are NOT compared to the fetched proof:
         they are a snapshot from the 201 response (insert
         time) while the fetched proof is computed against
         the CURRENT tree — equality would false-fail on
         any log that grew after the insert. The sound
         remnant is that the insert-time tree cannot be
         bigger than the current one; the proof verification
         in (7) is the check that the entry is in the log.
         The proof's own logIndex is NOT required to equal
         the entry's logIndex: the former is the leaf's
         position in the current tree, the latter is the
         global index across the log's shards (live staging
         Rekor, 2026-11-27: 25412559 vs 57094971).
      7. the RFC 6962 inclusion proof in the entry verifies
         the entry's leaf — SHA256(0x00 || body_bytes),
         the hash of the entry body, not the payload hash —
         into the entry's root, at the proof's own index.
    Limit, stated plainly: a Rekor entry is NOT independently
    verifiable without the corresponding export artifact. The
    entry carries a hash and a signature over bytes the log
    does not store; without the export (payload + artifact
    signature) an auditor can check payloadHash against a
    claimed payload, but cannot verify the DSSE signature.
    Returns the failures (empty = verified). A receipt that
    cannot be fetched is a failure, not a skip: the claim is
    "it is published", and an uncheckable publication proves
    nothing.
    """
    failures: List[str] = []
    uuid = receipt.get("entry_uuid")
    log_index = receipt.get("log_index")
    if not isinstance(uuid, str) or not uuid:
        return ["witness receipt has no entry_uuid"]
    if not isinstance(log_index, int) or isinstance(log_index, bool):
        return ["witness receipt has no integer log_index"]
    fetch = fetcher or _default_rekor_fetch
    try:
        entry, _attempts = _fetch_with_retry(
            fetch, f"{rekor_base.rstrip('/')}/api/v1/log/entries/{uuid}")
    except _FetchExhausted as fe:
        return [f"cannot fetch Rekor entry {uuid} after "
                f"{fe.attempts} attempt(s): {fe.error}"]
    # GET by UUID returns a map {uuid: entry}; unwrap it to
    # the entry. (A fetcher returning the entry directly is
    # also fine — the unwrap is a no-op then.)
    if isinstance(entry, dict) and uuid in entry \
            and isinstance(entry[uuid], dict):
        entry = entry[uuid]
    if entry.get("logIndex") != log_index:
        failures.append(
            f"Rekor entry logIndex {entry.get('logIndex')} != receipt log_index {log_index}")
    body = entry.get("body")
    body_bytes = None
    if isinstance(body, str):
        import base64 as _b64
        try:
            body_bytes = _b64.b64decode(body)
            body = json.loads(body_bytes.decode("utf-8"))
        except Exception as e:
            return [f"Rekor entry body does not decode: {e}"]
    if not isinstance(body, dict) or body_bytes is None:
        return ["Rekor entry has no body"]
    try:
        spec = body["spec"]
        payload_hash = spec["payloadHash"]["value"]
        envelope_hash = spec["envelopeHash"]["value"]
        entry_sig_b64 = spec["signatures"][0]["signature"]
        entry_verifier_b64 = spec["signatures"][0]["verifier"]
    except (KeyError, TypeError, IndexError):
        return ["Rekor entry body has no spec.payloadHash/envelopeHash/signatures (not a DSSE entry)"]
    entry_hash = payload_hash
    # The RFC 6962 leaf is the hash of the entry body bytes,
    # NOT the payload hash: leaf = SHA256(0x00 || body_bytes).
    # The payload hash is the hash of the artifact bytes; the
    # log's leaf is the hash of the entry that commits to it.
    # (Verified live against staging Rekor 2026-11-27: the
    # fetched proof verifies only under this leaf.)
    leaf_hash = hashlib.sha256(b"\x00" + body_bytes).digest()
    # 1 (setup): the artifact signature comes from the receipt.
    # The DSSE entry carries the DSSE signature, not the
    # artifact's own signature.
    artifact_sig_b64 = receipt.get("artifact_signature_b64")
    if not isinstance(artifact_sig_b64, str) or not artifact_sig_b64:
        return failures + ["witness receipt has no artifact_signature_b64 (cannot rebuild the artifact)"]
    # 2: the verifier key, strict DER, raw-byte compare.
    import base64 as _b64
    try:
        entry_pubkey = _ed25519_pubkey_from_pem(entry_verifier_b64)
    except Exception as e:
        return failures + [f"Rekor entry verifier is not an Ed25519 SPKI key: {e}"]
    if node_pubkey_b64 is not None:
        try:
            node_pubkey = _b64.b64decode(node_pubkey_b64)
        except Exception:
            node_pubkey = b""
        if entry_pubkey != node_pubkey:
            failures.append("Rekor entry verifier key is not the node's checkpoint key")
    # 1: rebuild the artifact and check its hash against the
    # entry's payloadHash and the receipt's witness_hash.
    artifact = {"payload": payload, "signature_b64": artifact_sig_b64,
                "pubkey_b64": _b64.b64encode(entry_pubkey).decode("ascii"),
                "algorithm_id": payload.get("algorithm_id", "ed25519")}
    artifact_bytes = canonical_bytes(artifact)
    artifact_hash = hashlib.sha256(artifact_bytes).hexdigest()
    if payload_hash != artifact_hash:
        failures.append(
            "Rekor entry payloadHash does not match the rebuilt witness artifact "
            f"(entry {str(payload_hash)[:16]}..., artifact {artifact_hash[:16]}...)")
    if receipt.get("witness_hash") not in (None, artifact_hash):
        failures.append("witness receipt witness_hash does not match the rebuilt artifact")
    # 3: the artifact's own signature over the rebuilt payload.
    try:
        _sig = _b64.b64decode(artifact_sig_b64)
        ok_sig, _reason = il2_crypto.verify_signature(
            payload.get("algorithm_id"), entry_pubkey,
            canonical_bytes(payload), _sig)
    except Exception:
        ok_sig = False
    if not ok_sig:
        failures.append("Rekor entry artifact signature does not verify over the rebuilt witness payload")
    # 4: the DSSE signature over the PAE of the artifact bytes.
    pae = dsse_pae(DSSE_PAYLOAD_TYPE, artifact_bytes)
    try:
        _dsse_sig = _b64.b64decode(entry_sig_b64)
        ok_dsse, _reason = il2_crypto.verify_signature(
            "ed25519", entry_pubkey, pae, _dsse_sig)
    except Exception:
        ok_dsse = False
    if not ok_dsse:
        failures.append("Rekor entry DSSE signature does not verify over the PAE")
    # 5: the envelopeHash — the envelope rebuilt exactly as
    # the sidecar serializes it (serde_json: keys sorted,
    # compact separators; the Rust golden pins the bytes).
    envelope = {"payloadType": DSSE_PAYLOAD_TYPE,
                "payload": _b64.b64encode(artifact_bytes).decode("ascii"),
                "signatures": [{"keyid": "", "sig": entry_sig_b64}]}
    envelope_bytes = json.dumps(
        envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if hashlib.sha256(envelope_bytes).hexdigest() != envelope_hash:
        failures.append("Rekor entry envelopeHash does not match the rebuilt envelope")
    # The receipt names the object the payload names: a checkpoint
    # payload carries merkle_root_hex (receipt: checkpoint_root);
    # an event payload carries leaf_seq (receipt: leaf_seq); a
    # super payload carries super_root_hex (receipt: super_root).
    # A payload has exactly one of the three, so exactly one
    # check fires; checkpoint behaviour is unchanged.
    if payload.get("merkle_root_hex") is not None and receipt.get("checkpoint_root") not in (None, payload["merkle_root_hex"]):
        failures.append("witness receipt checkpoint_root does not match the checkpoint head")
    if payload.get("leaf_seq") is not None and receipt.get("leaf_seq") not in (None, payload["leaf_seq"]):
        failures.append("witness receipt leaf_seq does not match the event leaf")
    if payload.get("super_root_hex") is not None and receipt.get("super_root") not in (None, payload["super_root_hex"]):
        failures.append("witness receipt super_root does not match the super-head")
    # 6+7: the inclusion proof, from the entry's verification block.
    proof = (entry.get("verification") or {}).get("inclusionProof")
    if not isinstance(proof, dict):
        failures.append("Rekor entry has no verification.inclusionProof")
    else:
        try:
            root = bytes.fromhex(proof["rootHash"])
            tree_size = proof["treeSize"]
            proof_index = proof["logIndex"]
            hashes = [bytes.fromhex(h) for h in proof["hashes"]]
        except (KeyError, TypeError, ValueError) as e:
            failures.append(f"Rekor inclusionProof is malformed: {e}")
            return failures
        # The receipt's root_hash / tree_size are the 201
        # snapshot (insert time); the fetched proof is
        # against the current tree. Only the sound remnant
        # is checked: the insert-time tree cannot be bigger
        # than the current one.
        if (isinstance(receipt.get("tree_size"), int)
                and not isinstance(receipt.get("tree_size"), bool)
                and receipt["tree_size"] > tree_size):
            failures.append(
                "witness receipt tree_size exceeds the log's current tree size")
        # The proof verifies on its own terms: its logIndex is
        # the leaf's position in the CURRENT tree, while the
        # entry's logIndex is the global index across the
        # log's shards and need not equal it (verified live
        # on staging Rekor 2026-11-27: entry logIndex
        # 57094971, proof logIndex 25412559, same entry).
        # The entry-vs-receipt logIndex check above is the
        # one that ties the receipt to the entry.
        if not verify_inclusion(leaf_hash, proof_index,
                                tree_size, hashes, root):
            failures.append(
                "Rekor inclusion proof does not verify the RFC 6962 "
                f"leaf into the log root at index {proof_index}")
    return failures

def _verify_s3_receipt(receipt: Dict[str, Any],
                       payload: Dict[str, Any],
                       s3_fetcher=None,
                       node_pubkey_b64: Optional[str] = None) -> List[str]:
    """Verify one S3 backend receipt against the rebuilt
    payload. Fetches the object at the receipt's object_url
    and checks:
      1. SHA-256 of the fetched bytes is the witness hash
         (the object body is the artifact's canonical bytes);
      2. the artifact's payload is exactly the rebuilt
         payload (canonical bytes equal — including the chain
         link), and the artifact's signature verifies over it
         under the artifact's pubkey, which is the node's
         checkpoint key when one was supplied;
      3. the receipt's witness hash / checkpoint root match
         the artifact and the payload.
    Returns the failures (empty = verified).
    """
    failures: List[str] = []
    url = receipt.get("object_url")
    if not isinstance(url, str) or not url:
        return ["s3 witness receipt has no object_url"]
    fetch = s3_fetcher or _default_s3_fetch
    try:
        raw, _attempts = _fetch_with_retry(fetch, url)
    except _FetchExhausted as fe:
        return [f"cannot fetch S3 witness object {url} after "
                f"{fe.attempts} attempt(s): {fe.error}"]
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    artifact_hash = hashlib.sha256(raw).hexdigest()
    if receipt.get("witness_hash") not in (None, artifact_hash):
        failures.append("s3 witness receipt witness_hash does not match the fetched object")
    try:
        artifact = json.loads(raw.decode("utf-8"))
    except Exception as e:
        return failures + [f"s3 witness object is not JSON: {e}"]
    if not isinstance(artifact, dict) or not isinstance(artifact.get("payload"), dict):
        return failures + ["s3 witness object has no artifact payload"]
    import base64 as _b64
    if canonical_bytes(artifact["payload"]) != canonical_bytes(payload):
        failures.append("s3 witness artifact payload does not match the rebuilt witness payload")
    sig_b64 = artifact.get("signature_b64")
    pub_b64 = artifact.get("pubkey_b64")
    try:
        _pub = _b64.b64decode(pub_b64)
        _sig = _b64.b64decode(sig_b64)
        ok_sig, _reason = il2_crypto.verify_signature(
            artifact.get("algorithm_id",
                         payload.get("algorithm_id")),
            _pub, canonical_bytes(payload), _sig)
    except Exception:
        ok_sig = False
    if not ok_sig:
        failures.append("s3 witness artifact signature does not verify over the rebuilt witness payload")
    if node_pubkey_b64 is not None and pub_b64 != node_pubkey_b64:
        failures.append("s3 witness artifact public key is not the node's checkpoint key")
    if payload.get("merkle_root_hex") is not None and receipt.get("checkpoint_root") not in (None, payload["merkle_root_hex"]):
        failures.append("s3 witness receipt checkpoint_root does not match the checkpoint head")
    if payload.get("leaf_seq") is not None and receipt.get("leaf_seq") not in (None, payload["leaf_seq"]):
        failures.append("s3 witness receipt leaf_seq does not match the event leaf")
    if payload.get("super_root_hex") is not None and receipt.get("super_root") not in (None, payload["super_root_hex"]):
        failures.append("s3 witness receipt super_root does not match the super-head")
    return failures


def verify_witness_receipt(checkpoint_head: Dict[str, Any],
                           receipt: Dict[str, Any],
                           rekor_base: str,
                           fetcher=None,
                           tsa_tokens: Optional[List[Any]] = None,
                           checkpoint_seq: Optional[int] = None,
                           node_pubkey_b64: Optional[str] = None,
                           s3_fetcher=None) -> Tuple[str, List[str], List[str]]:
    """Verify a witness receipt against the signed head, for
    one checkpoint, across every backend it claims.

    Two receipt shapes are accepted. The legacy flat shape
    `{"backend": "rekor", ...}` is one backend, required 1.
    The quorum shape (Item 5) is
    `{"required_witnesses": N, "successful_witnesses": [...],
    "witness_hash": ..., "previous_witness_hash": ...,
    "receipts": {name: per-backend receipt}}`. The payload is
    rebuilt once (including the chain link from the receipt)
    and every backend receipt is verified against it: Rekor
    by entry fetch + inclusion proof, S3 by object fetch +
    content hash. The chain link itself is covered by the
    node signature (it is part of the payload), so a receipt
    that lies about it fails the signature check; whether the
    link points at a real earlier publication is the chain
    check in `audit_witness`.

    Returns (status, failures, verified_backends). "pass"
    iff at least `required_witnesses` backends verify. A
    receipt that cannot be checked (no checkpoint_seq, no
    fetcher for a backend it claims) is a failure, not a
    skip: the claim is "it is published", and an uncheckable
    publication proves nothing.
    """
    failures: List[str] = []
    verified: List[str] = []
    if checkpoint_seq is None:
        return "fail", ["checkpoint_seq is needed to rebuild the witness payload"], []
    if isinstance(receipt.get("receipts"), dict):
        required = receipt.get("required_witnesses", 1)
        per_backend = receipt["receipts"]
        previous = receipt.get("previous_witness_hash")
    else:
        required = 1
        per_backend = {receipt.get("backend") or "rekor": receipt}
        previous = None
    if not isinstance(required, int) or isinstance(required, bool) or required < 1:
        return "fail", ["witness receipt has no valid required_witnesses"], []
    payload = build_witness_payload(
        checkpoint_head, checkpoint_seq, tsa_tokens, previous)
    for name, sub in per_backend.items():
        if not isinstance(sub, dict):
            failures.append(f"witness receipt for backend {name!r} is not an object")
            continue
        kind = sub.get("backend") or name
        if kind == "rekor":
            if not rekor_base:
                failures.append(
                    f"backend {name!r}: witness receipt present but no Rekor base "
                    "was supplied to verify it against")
                continue
            fails = _verify_rekor_receipt(
                sub, payload, rekor_base, fetcher, node_pubkey_b64)
        elif kind == "s3":
            fails = _verify_s3_receipt(sub, payload, s3_fetcher, node_pubkey_b64)
        else:
            failures.append(f"unknown witness backend {kind!r}")
            continue
        if fails:
            failures.extend(f"backend {name!r}: {f}" for f in fails)
        else:
            verified.append(name)
    if len(verified) >= required:
        return "pass", failures, verified
    failures.append(
        f"witness quorum not met: {len(verified)} of {required} required "
        f"backend(s) verified (verified: {sorted(verified)})")
    return "fail", failures, verified


def _super_head_root_hex(super_head: Dict[str, Any]) -> str:
    """The super-head's super-root as 64 hex. The Rust head
    stores it base64; a Python head would store it hex."""
    root = super_head.get("super_root", "")
    if isinstance(root, str) and len(root) == 64:
        try:
            bytes.fromhex(root)
            return root.lower()
        except ValueError:
            pass
    import base64 as _b64
    return _b64.b64decode(root).hex()


def build_super_witness_payload(super_head: Dict[str, Any],
                                super_seq: int,
                                tsa_tokens: Optional[List[Any]] = None,
                                previous_super_witness_hash: Optional[str] = None) -> Dict[str, Any]:
    """Rebuild the witness payload the sidecar signed for a
    super-checkpoint, from the super-head plus the dual-TSA
    receipts. Same shape as build_witness_payload, with
    `super_seq` / `super_root_hex` in place of
    `checkpoint_seq` / `merkle_root_hex`, and
    `previous_super_witness_hash` chaining super artifacts
    in their own chain."""
    token = super_head.get("timestamp_token") or {}
    return {
        "node_id": super_head.get("node_id"),
        "super_seq": super_seq,
        "super_root_hex": _super_head_root_hex(super_head),
        "tsa_gen_time": token.get("gen_time", 0) if isinstance(token, dict) else 0,
        "tsa_tokens": tsa_tokens if tsa_tokens is not None else [],
        "previous_super_witness_hash": previous_super_witness_hash,
        # The algorithm the node signed under, read from the
        # signed head -- the shared source of truth. Missing
        # means the pre-agility default (ed25519).
        "algorithm_id": super_head.get("algorithm_id", "ed25519"),
    }


def verify_super_witness_receipt(super_head: Dict[str, Any],
                                 receipt: Dict[str, Any],
                                 rekor_base: str,
                                 fetcher=None,
                                 tsa_tokens: Optional[List[Any]] = None,
                                 super_seq: Optional[int] = None,
                                 node_pubkey_b64: Optional[str] = None,
                                 s3_fetcher=None) -> Tuple[str, List[str], List[str]]:
    """Verify a witness receipt against the signed super-head,
    for one super-checkpoint, across every backend it claims.
    The mirror of verify_witness_receipt: the payload is rebuilt
    once (including the chain link from the receipt) and every
    backend receipt is verified against it. Returns (status,
    failures, verified_backends). "pass" iff at least
    `required_witnesses` backends verify."""
    failures: List[str] = []
    verified: List[str] = []
    if super_seq is None:
        return "fail", ["super_seq is needed to rebuild the witness payload"], []
    if isinstance(receipt.get("receipts"), dict):
        required = receipt.get("required_witnesses", 1)
        per_backend = receipt["receipts"]
        previous = receipt.get("previous_witness_hash")
    else:
        required = 1
        per_backend = {receipt.get("backend") or "rekor": receipt}
        previous = None
    if not isinstance(required, int) or isinstance(required, bool) or required < 1:
        return "fail", ["witness receipt has no valid required_witnesses"], []
    payload = build_super_witness_payload(
        super_head, super_seq, tsa_tokens, previous)
    for name, sub in per_backend.items():
        if not isinstance(sub, dict):
            failures.append(f"witness receipt for backend {name!r} is not an object")
            continue
        kind = sub.get("backend") or name
        if kind == "rekor":
            if not rekor_base:
                failures.append(
                    f"backend {name!r}: witness receipt present but no Rekor base "
                    "was supplied to verify it against")
                continue
            fails = _verify_rekor_receipt(
                sub, payload, rekor_base, fetcher, node_pubkey_b64)
        elif kind == "s3":
            fails = _verify_s3_receipt(sub, payload, s3_fetcher, node_pubkey_b64)
        else:
            failures.append(f"unknown witness backend {kind!r}")
            continue
        if fails:
            failures.extend(f"backend {name!r}: {f}" for f in fails)
        else:
            verified.append(name)
    if len(verified) >= required:
        return "pass", failures, verified
    failures.append(
        f"witness quorum not met: {len(verified)} of {required} required "
        f"backend(s) verified (verified: {sorted(verified)})")
    return "fail", failures, verified


def audit_witness(checkpoints: List[Dict[str, Any]],
                  receipts: Dict[int, Dict[str, Any]],
                  rekor_base: Optional[str] = None,
                  fetcher=None,
                  tsa_tokens_by_seq: Optional[Dict[int, List[Any]]] = None,
                  node_pubkey_b64: Optional[str] = None,
                  s3_fetcher=None) -> Dict[str, Any]:
    """Verify every checkpoint that carries a witness receipt,
    across its backends and its chain link.

    `checkpoints` are the node's heads in cut order; `receipts`
    maps checkpoint seq (1-based, cut order) to its receipt
    (flat legacy or quorum shape); `tsa_tokens_by_seq` maps
    the same seqs to the dual-TSA receipt arrays the sidecar
    published with. Returns {status, failures, verified_seqs,
    quorum_seqs, unwitnessed_seqs, count, required}: "skip"
    when no checkpoint carries a receipt (the backend is
    opt-in — an unpublished checkpoint is reported, not
    failed); "pass" when every receipted checkpoint meets its
    quorum and its chain link points at an earlier published
    artifact (or is null for the first); "fail" otherwise. A
    receipt without a fetcher for a backend it claims fails
    (the claim cannot be checked). `verified_seqs` are seqs
    with >=1 verified backend; `quorum_seqs` are seqs where
    the quorum was met. A checkpoint whose receipt is an
    EMPTY skeleton (enqueued, nothing published — the outbox
    row DROPPED or still PENDING) is disclosed in
    `unwitnessed_seqs` and does not fail the step, the
    governance pattern: the step verifies claims that exist,
    it does not fail an audit for a publication still in
    flight or one the log refused. The export_warnings name
    the seq and the outbox row's last_error when it DROPPED.
    """
    failures: List[str] = []
    verified: List[int] = []
    quorum_seqs: List[int] = []
    unwitnessed: List[int] = []
    count = 0
    required_max = 0
    # The published set, by seq, for the chain check: each
    # receipt's witness hash. A checkpoint's previous link
    # must be the hash of an EARLIER checkpoint's artifact.
    hash_by_seq: Dict[int, str] = {}
    for seq, receipt in receipts.items():
        h = receipt.get("witness_hash")
        if isinstance(h, str) and h:
            hash_by_seq[seq] = h
    for seq, head in enumerate(checkpoints, start=1):
        receipt = receipts.get(seq)
        if receipt is None:
            continue
        # Empty skeleton: enqueued, nothing published. There
        # is nothing to fetch — a fetch would 404 on a
        # missing entry_uuid — so skip verification for this
        # seq and disclose it as unwitnessed.
        if (isinstance(receipt.get("receipts"), dict)
                and not receipt["receipts"]
                and not (receipt.get("successful_witnesses") or [])):
            unwitnessed.append(seq)
            continue
        count += 1
        if isinstance(receipt.get("receipts"), dict):
            required = receipt.get("required_witnesses", 1)
        else:
            required = 1
        if isinstance(required, int) and not isinstance(required, bool):
            required_max = max(required_max, required)
        tokens = (tsa_tokens_by_seq or {}).get(seq)
        status, fails, backends = verify_witness_receipt(
            head, receipt, rekor_base or "", fetcher,
            tsa_tokens=tokens, checkpoint_seq=seq,
            node_pubkey_b64=node_pubkey_b64, s3_fetcher=s3_fetcher)
        if backends:
            verified.append(seq)
        if status == "pass":
            quorum_seqs.append(seq)
        else:
            failures.extend(f"checkpoint seq {seq}: {f}" for f in fails)
        # Chain: the link must be null (first) or the hash of
        # an earlier published artifact. Membership in the
        # published set, not strict adjacency — the outbox
        # drains asynchronously, so a later checkpoint can
        # publish before an earlier one.
        previous = receipt.get("previous_witness_hash")
        if previous is not None:
            earlier = {h for s, h in hash_by_seq.items() if s < seq}
            if previous not in earlier:
                failures.append(
                    f"checkpoint seq {seq}: previous_witness_hash "
                    f"{str(previous)[:16]}... is not the hash of any earlier "
                    "published artifact")
                if seq in quorum_seqs:
                    quorum_seqs.remove(seq)
    status = "skip" if count == 0 and not unwitnessed else ("pass" if not failures else "fail")
    return {"status": status, "failures": failures,
            "verified_seqs": verified, "quorum_seqs": quorum_seqs,
            "unwitnessed_seqs": unwitnessed,
            "count": count, "required": required_max}


# -- governance-event witnessing (Item 6) -------------------------
# A governance decision (quorum revocation, key revocation,
# node admission/removal) is published to the witnesses as its
# own signed artifact, at record time — the same artifact
# model as checkpoints (signed payload, SHA-256 artifact hash,
# Rekor DSSE entry / S3 object, quorum receipt, per-stream
# chain), with the payload rebuilt from the LEAF alone. No
# timestamp, no TSA fields: the leaf's timestamp is
# node-asserted wall clock, and the event's time binding is
# the checkpoint that covers its leaf.

GOVERNANCE_EVENTS = {"QUORUM_REVOCATION", "KEY_REVOCATION",
                     "NODE_ADDED", "NODE_REMOVED",
                     "OPERATOR_KEY_ROTATED", "OPERATOR_KEY_REVOKED"}

# The leaf's decision fields each event payload carries, in
# addition to event / node_id / leaf_seq /
# previous_witness_hash. Exactly the leaf's fields — nothing
# the auditor cannot recompute from the leaf.
EVENT_LEAF_FIELDS = {
    "QUORUM_REVOCATION": ["suspect_node_id", "attestations",
                          "needed", "output_hash",
                          "policy_fingerprint"],
    "KEY_REVOCATION": ["compromised_key_id",
                       "compromised_key_sha256", "reason",
                       "revoking_admin_identity",
                       "containment_action"],
    "NODE_ADDED": ["node_id_hex", "public_key_b64",
                   "public_key_sha256", "added_by", "reason",
                   "operator_signature_b64",
                   "operator_algorithm_id",
                   "operator_signatures_b64"],
    "NODE_REMOVED": ["node_id_hex", "public_key_sha256",
                     "removed_by", "reason",
                     "operator_signature_b64",
                     "operator_algorithm_id",
                     "operator_signatures_b64"],
    # Signed operator authorization (spec
    # fleet_signed_operator_authorization_spec.md): the
    # rotation/revocation leaves are governance events too
    # (the Rust sidecar publishes witness artifacts for
    # them), with exactly the fields the recorders publish.
    "OPERATOR_KEY_ROTATED": ["operator_id",
                             "old_public_key_sha256",
                             "new_public_key_b64",
                             "new_public_key_sha256",
                             "rotated_by", "reason",
                             "operator_signature_b64",
                             "operator_algorithm_id",
                             "operator_signatures_b64"],
    "OPERATOR_KEY_REVOKED": ["operator_id",
                             "public_key_sha256",
                             "revoked_by", "reason",
                             "operator_signature_b64",
                             "operator_algorithm_id",
                             "operator_signatures_b64"],
}


def event_kind_of_leaf(leaf: Dict[str, Any]) -> Optional[str]:
    """The governance event a leaf records, or None. A
    QUARANTINED leaf with breach QUORUM_REVOCATION is the
    quorum-revocation event (its event field is QUARANTINED,
    the breach is the discriminator); system leaves carry
    the event in their event field. A GOSSIP_DIVERGENCE or
    WITNESS_FORK quarantine is a local observation, not a
    governance decision, and is not an event."""
    if leaf.get("event") == "QUARANTINED":
        if leaf.get("breach") == "QUORUM_REVOCATION":
            return "QUORUM_REVOCATION"
        return None
    event = leaf.get("event")
    return event if event in GOVERNANCE_EVENTS else None


def build_event_payload(event: str, node_id: str, leaf_seq: int,
                        fields: Dict[str, Any],
                        previous_witness_hash: Optional[str] = None,
                        algorithm_id: str = "ed25519") -> Dict[str, Any]:
    """The event payload the node signed: the decision's
    content plus the envelope. `previous_witness_hash` chains
    the artifact to the most recent earlier published EVENT
    (None -> JSON null, the first event); the field is always
    present, so the canonical bytes are stable. The event
    chain is per-stream, ordered by leaf seq — it does not
    touch the checkpoint chain."""
    payload = dict(fields)
    payload["event"] = event
    payload["node_id"] = node_id
    payload["leaf_seq"] = leaf_seq
    payload["previous_witness_hash"] = previous_witness_hash
    payload["algorithm_id"] = algorithm_id
    return payload


def _algorithm_for_leaf_seq(checkpoint_heads, leaf_seq: int) -> str:
    """The algorithm in force for a leaf: the first checkpoint
    head covering it (leaf_count > leaf_seq), else the latest
    head. The leaf itself cannot name the algorithm, so the
    covering head is the source of truth. A cross-algorithm
    rotation between an event and its covering head would
    mis-resolve -- impossible today (rotations are
    Ed25519-to-Ed25519); a future cross-algorithm rotation must
    put the algorithm on the KEY_ROTATION leaf."""
    heads = checkpoint_heads or []
    for head in heads:
        lc = head.get("leaf_count") if isinstance(head, dict) else None
        if isinstance(lc, int) and not isinstance(lc, bool) and lc > leaf_seq:
            return head.get("algorithm_id", "ed25519")
    if heads and isinstance(heads[-1], dict):
        return heads[-1].get("algorithm_id", "ed25519")
    return "ed25519"


def event_payload_from_leaf(leaf: Dict[str, Any],
                            node_algorithm_id: str = "ed25519") -> Dict[str, Any]:
    """Rebuild the event payload from a governance leaf.
    Raises ValueError when the leaf is not a governance
    event. Missing decision fields are omitted (a leaf
    recorded before operator signatures existed has no
    operator_signature_b64; the payload says so)."""
    event = event_kind_of_leaf(leaf)
    if event is None:
        raise ValueError("leaf is not a governance event")
    fields = {f: leaf[f] for f in EVENT_LEAF_FIELDS[event]
              if f in leaf}
    return build_event_payload(event, leaf.get("node_id"),
                               leaf.get("seq"), fields,
                               previous_witness_hash=None,
                               algorithm_id=node_algorithm_id)


def verify_event_receipt(leaf: Dict[str, Any],
                         receipt: Dict[str, Any],
                         rekor_base: str,
                         fetcher=None,
                         node_pubkey_b64: Optional[str] = None,
                         s3_fetcher=None,
                         node_algorithm_id: str = "ed25519") -> Tuple[str, List[str], List[str]]:
    """Verify an event receipt against the leaf it claims,
    across every backend it names. The payload is rebuilt
    from the leaf plus the receipt's chain link, and every
    backend receipt is verified against it with the shared
    helpers (Rekor by entry fetch + inclusion proof, S3 by
    object fetch + content hash). Returns (status, failures,
    verified_backends); "pass" iff at least
    `required_witnesses` backends verify."""
    failures: List[str] = []
    verified: List[str] = []
    event = event_kind_of_leaf(leaf)
    if event is None:
        return "fail", ["leaf is not a governance event"], []
    if isinstance(receipt.get("receipts"), dict):
        required = receipt.get("required_witnesses", 1)
        per_backend = receipt["receipts"]
        previous = receipt.get("previous_witness_hash")
    else:
        required = 1
        per_backend = {receipt.get("backend") or "rekor": receipt}
        previous = None
    if not isinstance(required, int) or isinstance(required, bool) or required < 1:
        return "fail", ["event receipt has no valid required_witnesses"], []
    payload = event_payload_from_leaf(leaf, node_algorithm_id)
    payload["previous_witness_hash"] = previous
    for name, sub in per_backend.items():
        if not isinstance(sub, dict):
            failures.append(f"event receipt for backend {name!r} is not an object")
            continue
        kind = sub.get("backend") or name
        if kind == "rekor":
            if not rekor_base:
                failures.append(
                    f"backend {name!r}: event receipt present but no Rekor base "
                    "was supplied to verify it against")
                continue
            fails = _verify_rekor_receipt(
                sub, payload, rekor_base, fetcher, node_pubkey_b64)
        elif kind == "s3":
            fails = _verify_s3_receipt(sub, payload, s3_fetcher, node_pubkey_b64)
        else:
            failures.append(f"unknown witness backend {kind!r}")
            continue
        if fails:
            failures.extend(f"backend {name!r}: {f}" for f in fails)
        else:
            verified.append(name)
    if len(verified) >= required:
        return "pass", failures, verified
    failures.append(
        f"event witness quorum not met: {len(verified)} of {required} required "
        f"backend(s) verified (verified: {sorted(verified)})")
    return "fail", failures, verified


def audit_governance_witness(leaves: List[Dict[str, Any]],
                             event_receipts: Dict[str, Dict[str, Any]],
                             rekor_base: Optional[str] = None,
                             fetcher=None,
                             node_pubkey_b64: Optional[str] = None,
                             s3_fetcher=None,
                             checkpoint_heads=None) -> Dict[str, Any]:
    """Verify every governance event that carries a witness
    receipt, across its backends and its chain link.
    `event_receipts` maps event_key ("<EVENT>:<leaf_seq>") to
    its receipt (quorum shape). Returns {status, failures,
    witnessed_seqs, unwitnessed_seqs, count, required}:
    "skip" when no governance leaf exists (the witness is
    opt-in and the fleet may have no governance history);
    "pass" when every receipted event meets its quorum and
    its chain link points at an earlier published event (or
    is null for the first); "fail" otherwise. Events WITHOUT
    receipts are disclosed in `unwitnessed_seqs` but do not
    fail the step — the checkpoint rule, applied to events:
    the step verifies claims that exist, it does not fail an
    audit for a publication still in flight."""
    failures: List[str] = []
    witnessed: List[int] = []
    unwitnessed: List[int] = []
    count = 0
    required_max = 0
    # The published set, by leaf seq, for the chain check:
    # each receipt's witness hash. An event's previous link
    # must be the hash of an EARLIER event's artifact.
    hash_by_seq: Dict[int, str] = {}
    for key, receipt in event_receipts.items():
        h = receipt.get("witness_hash")
        try:
            seq = int(key.rsplit(":", 1)[-1])
        except (ValueError, AttributeError):
            continue
        if isinstance(h, str) and h:
            hash_by_seq[seq] = h
    for pos, leaf in enumerate(leaves):
        seq = _leaf_seq(leaf, pos)
        event = event_kind_of_leaf(leaf)
        if event is None:
            continue
        key = f"{event}:{seq}"
        receipt = event_receipts.get(key)
        if receipt is None:
            unwitnessed.append(seq)
            continue
        count += 1
        if isinstance(receipt.get("receipts"), dict):
            required = receipt.get("required_witnesses", 1)
        else:
            required = 1
        if isinstance(required, int) and not isinstance(required, bool):
            required_max = max(required_max, required)
        status, fails, backends = verify_event_receipt(
            leaf, receipt, rekor_base or "", fetcher,
            node_pubkey_b64=node_pubkey_b64, s3_fetcher=s3_fetcher,
            node_algorithm_id=_algorithm_for_leaf_seq(
                checkpoint_heads, seq))
        if backends:
            witnessed.append(seq)
        if status != "pass":
            failures.extend(f"event {key}: {f}" for f in fails)
        # Chain: the link must be null (first) or the hash of
        # an earlier published event. Membership in the
        # published set, not strict adjacency — the outbox
        # drains asynchronously.
        previous = receipt.get("previous_witness_hash")
        if previous is not None:
            earlier = {h for s, h in hash_by_seq.items() if s < seq}
            if previous not in earlier:
                failures.append(
                    f"event {key}: previous_witness_hash "
                    f"{str(previous)[:16]}... is not the hash of any earlier "
                    "published event")
                if seq in witnessed:
                    witnessed.remove(seq)
    # No governance leaves at all is "skip". Governance
    # leaves with no receipts at all pass with the gap
    # disclosed on the report (publication may still be in
    # flight); the certificate carries a scope sentence for
    # that case (see _issue_certificate).
    status = "skip" if count == 0 and not unwitnessed else ("pass" if not failures else "fail")
    return {"status": status, "failures": failures,
            "witnessed_seqs": witnessed,
            "unwitnessed_seqs": unwitnessed,
            "count": count, "required": required_max}


# -- super-checkpoints (Item 11) ------------------------------
# A checkpoint over checkpoints: every N checkpoint cuts, one
# signed super-head aggregates the span's heads under one
# super-root (the Merkle root over SHA-256 of the canonical
# bytes of each full head as stored, signature included), is
# TSA-stamped, and is witnessed through the same backends and
# quorum as ordinary checkpoints, in its own chain.

def _verify_super_token(head: Dict[str, Any], tsa_cfg: Dict[str, Any],
                        super_tokens: Optional[List[Any]] = None,
                        now: Optional[float] = None) -> List[str]:
    """Verify a super-head's TSA binding. Returns the failures
    (empty = verified, or honestly unanchored).
    - mode "none": a token present with no TSA configured is a
      failure (the cut could never have minted one); no token
      is fine -- the head is unanchored, disclosed, not failed.
    - mode "single": the head's timestamp_token must verify
      against the caller-supplied anchor -- the same check as a
      checkpoint's token, over the super-root and the span's
      last leaf count.
    - mode "multi": at least `threshold` tokens from the receipt
      set must verify, each against a DISTINCT authority (the
      receipt set carries no slot info, so positional alignment
      is impossible -- the count is of distinct verifying
      authorities), and their times must agree within
      max_time_spread."""
    failures: List[str] = []
    token = head.get("timestamp_token") if isinstance(head, dict) else None
    mode = (tsa_cfg or {}).get("mode", "none")
    import base64 as _b64
    try:
        root_bytes = _b64.b64decode(head.get("super_root", ""), validate=True)
    except Exception:
        return ["super-head super_root is not base64"]
    last_lc = head.get("last_leaf_count")
    if mode == "none":
        if token is not None:
            failures.append(
                "super-head carries a timestamp token but no TSA is configured")
        return failures
    if mode == "single":
        if token is None:
            return ["super-head carries no timestamp token but a TSA is configured"]
        synth = {"timestamp_token": token, "root": head.get("super_root"),
                 "node_id": head.get("node_id"), "leaf_count": last_lc}
        # The token is accepted if ANY cert in the set verifies it
        # (the primary anchor plus any trust-bundle certs).
        _certs = [tsa_cfg["pubkey"]] + list(
            tsa_cfg.get("extra_pubkeys") or [])
        ok = any(
            verify_checkpoint_anchor(synth, _c, now=now)[0] for _c in _certs)
        if not ok:
            failures.append("super-head timestamp token invalid")
        return failures
    # multi
    pubkeys = tsa_cfg.get("pubkeys") or []
    threshold = tsa_cfg.get("threshold", len(pubkeys))
    tokens = [t for t in (super_tokens or []) if isinstance(t, dict)]
    if len(tokens) < threshold:
        return [f"only {len(tokens)} of {len(pubkeys)} super timestamp "
                f"tokens present, threshold {threshold}"]
    from il2_anchoring import verify_rfc3161_token as _verify_rfc
    from il2_fleet import IL2TimeStamper as _Stamper
    verified_authorities: set = set()
    times: List[int] = []
    for tok in tokens:
        # A token that names a leaf count must name this span's
        # last one; a token that carries none (the Rust receipt
        # shape: token_der_b64 + gen_time_unix only) is not
        # failed for the missing field -- its DER imprint binds
        # it to the super-root, and the head's node signature
        # binds the span's leaf counts.
        if tok.get("leaf_count") is not None \
                and tok.get("leaf_count") != last_lc:
            failures.append("super timestamp token binds a different leaf count")
            continue
        hit = None
        any_verified = False
        for i, pub in enumerate(pubkeys):
            if tok.get("kind") == "rfc3161" \
                    or isinstance(tok.get("token_der_b64"), str):
                # RFC 3161, either shape: the Python fleet's
                # full dict or the Rust receipt record. Adapt
                # the receipt shape (gen_time from
                # gen_time_unix, kind set) so the verifier sees
                # the fields it requires; expectations only for
                # fields the token carries.
                _adapted = dict(tok)
                _adapted["kind"] = "rfc3161"
                _gen = _adapted.get("gen_time")
                if not isinstance(_gen, int) or isinstance(_gen, bool):
                    _adapted["gen_time"] = _adapted.get("gen_time_unix")
                ok = _verify_rfc(
                    _adapted, pub, expected_root=root_bytes,
                    expected_node_id=head.get("node_id")
                    if isinstance(tok.get("node_id"), str) else None,
                    expected_leaf_count=last_lc
                    if isinstance(tok.get("leaf_count"), int)
                    and not isinstance(tok.get("leaf_count"), bool)
                    else None,
                    now=now)
            else:
                ok = _Stamper.verify_timestamp_token(
                    tok, pub, expected_root=root_bytes,
                    expected_node_id=head.get("node_id"), now=now)
            if ok:
                any_verified = True
                if i not in verified_authorities:
                    hit = i
                    break
        if not any_verified:
            failures.append(
                "super timestamp token does not verify under any configured TSA")
        elif hit is not None:
            # A token that verifies only against an authority
            # already claimed (e.g. a primary + a fallback token
            # from the SAME mock TSA) is not a failure — it just
            # adds no new distinct authority. Only a token that
            # verifies against NO configured authority fails.
            verified_authorities.add(hit)
            t = None
            for _k in ("gen_time", "unixtime", "gen_time_unix"):
                if isinstance(tok.get(_k), int) \
                        and not isinstance(tok.get(_k), bool):
                    t = tok[_k]
                    break
            if t is not None:
                times.append(t)
    if len(verified_authorities) < threshold:
        failures.append(
            f"only {len(verified_authorities)} of {len(pubkeys)} super "
            f"timestamp authorities verified, threshold {threshold}")
    if len(times) > 1:
        spread = max(times) - min(times)
        if spread > tsa_cfg.get("max_time_spread", 300):
            failures.append(
                f"super timestamp tokens disagree by {spread}s "
                f"(spread > {tsa_cfg.get('max_time_spread', 300)}s)")
    return failures


def audit_sync_leaves(node: "FleetNode",
                      replicas: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """Step 14 (spec fleet_anti_entropy_spec.md): verify every SYNC
    leaf in the node's spine against the export's replicas. For
    each SYNC leaf: the peer's checkpoint (by seq) must be present
    in the replica, the replica leaves up to the leaf's to_leaf
    must recompute to the leaf's root, the range must end at the
    referenced checkpoint's leaf count, and that checkpoint's
    signature must verify under the peer key in force at its leaf
    count (the peer's key schedule is rebuilt from the replica
    leaves, starting at the peer's joining key from its NODE_ADDED
    leaf). A fork recorded in the replica state is disclosed,
    never failed. Returns {status, failures, sync_leaves,
    verified_seqs, forks, replica_peers}: \"skip\" when there are
    no SYNC leaves and no replicas; \"pass\" when every SYNC leaf
    verifies; \"fail\" on any mismatch in a present SYNC leaf."""
    import base64 as _b64
    import hashlib as _hashlib
    failures: List[str] = []
    verified: List[int] = []
    forks: List[str] = []
    sync_leaves = [l for l in node.leaves if l.get("event") == "SYNC"]
    replica_peers = sorted(replicas.keys())
    if not sync_leaves and not replicas:
        return {"status": "skip", "failures": [], "sync_leaves": 0,
                "verified_seqs": [], "forks": [], "replica_peers": []}
    # The peer's joining key, from its NODE_ADDED leaf (keyed by
    # the hex id the membership leaves carry).
    peer_keys: Dict[str, bytes] = {}
    for leaf in node.leaves:
        if leaf.get("event") == "NODE_ADDED" \
                and isinstance(leaf.get("node_id_hex"), str) \
                and isinstance(leaf.get("public_key_b64"), str):
            try:
                peer_keys[leaf["node_id_hex"]] = _b64.b64decode(
                    leaf["public_key_b64"], validate=True)
            except Exception:
                pass
    for leaf in sync_leaves:
        seq = leaf.get("seq")
        peer_id = leaf.get("peer_id")
        if not isinstance(peer_id, str) or not peer_id:
            failures.append(f"SYNC leaf {seq}: peer_id missing")
            continue
        rep = replicas.get(peer_id)
        if rep is None:
            failures.append(
                f"SYNC leaf {seq}: no replica of peer {peer_id} "
                f"in the package")
            continue
        if rep.get("fork"):
            if peer_id not in forks:
                forks.append(peer_id)
        cp_seqs = leaf.get("checkpoint_seqs")
        from_leaf = leaf.get("from_leaf")
        to_leaf = leaf.get("to_leaf")
        root_hex = leaf.get("root")
        if not isinstance(cp_seqs, list) or not cp_seqs \
                or not all(isinstance(s, int) and not isinstance(s, bool)
                           for s in cp_seqs):
            failures.append(f"SYNC leaf {seq}: checkpoint_seqs missing")
            continue
        if not isinstance(from_leaf, int) or isinstance(from_leaf, bool) \
                or not isinstance(to_leaf, int) or isinstance(to_leaf, bool) \
                or not isinstance(root_hex, str):
            failures.append(f"SYNC leaf {seq}: range or root malformed")
            continue
        rep_cps = rep.get("checkpoints", [])
        rep_leaves = rep.get("leaves", [])
        bad = False
        for s in cp_seqs:
            if not (1 <= s <= len(rep_cps)):
                failures.append(
                    f"SYNC leaf {seq}: checkpoint seq {s} is not in "
                    f"the replica of {peer_id}")
                bad = True
        if bad:
            continue
        last_cp = rep_cps[cp_seqs[-1] - 1]
        if not isinstance(last_cp.get("leaf_count"), int):
            failures.append(f"SYNC leaf {seq}: replica checkpoint malformed")
            continue
        if to_leaf != last_cp["leaf_count"]:
            failures.append(
                f"SYNC leaf {seq}: range ends at leaf {to_leaf} but "
                f"checkpoint {cp_seqs[-1]} covers "
                f"{last_cp['leaf_count']}")
            continue
        if from_leaf < 0 or from_leaf > to_leaf \
                or to_leaf > len(rep_leaves):
            failures.append(
                f"SYNC leaf {seq}: range [{from_leaf}, {to_leaf}) "
                f"is outside the replica ({len(rep_leaves)} leaves)")
            continue
        try:
            claimed_root = bytes.fromhex(root_hex)
        except ValueError:
            failures.append(f"SYNC leaf {seq}: root is not hex")
            continue
        if _head_root_hex(last_cp) != root_hex.lower():
            failures.append(
                f"SYNC leaf {seq}: root disagrees with replica "
                f"checkpoint {cp_seqs[-1]}")
            continue
        hashes = [leaf_hash(canonical_bytes(l))
                  for l in rep_leaves[:to_leaf]]
        if merkle_root(hashes) != claimed_root:
            failures.append(
                f"SYNC leaf {seq}: replica leaves up to {to_leaf} "
                f"do not recompute to the claimed root")
            continue
        peer_hex = _hashlib.sha256(peer_id.encode()).hexdigest()
        initial = peer_keys.get(peer_hex)
        if initial is None:
            failures.append(
                f"SYNC leaf {seq}: peer {peer_id} has no NODE_ADDED "
                f"leaf, so its key is unknown")
            continue
        sched = audit_key_lifecycle(rep_leaves, rep_cps, initial)
        if sched["status"] == "fail":
            failures.append(
                f"SYNC leaf {seq}: peer key lifecycle fails: "
                f"{'; '.join(sched['failures'])}")
            continue
        key = _key_at(sched["transitions"], last_cp["leaf_count"],
                      sched["initial_pubkey"])
        if key is None or not verify_checkpoint_sig_with(last_cp, key):
            failures.append(
                f"SYNC leaf {seq}: replica checkpoint "
                f"{cp_seqs[-1]} does not verify under the peer key "
                f"in force at its leaf count")
            continue
        verified.append(seq)
    status = "fail" if failures else ("pass" if sync_leaves else "skip")
    return {"status": status, "failures": failures,
            "sync_leaves": len(sync_leaves), "verified_seqs": verified,
            "forks": forks, "replica_peers": replica_peers}


def _pack_effective_unix(value: str) -> Optional[int]:
    """Parse a pack effective_from ("YYYY-MM-DD" or RFC 3339)
    to Unix seconds, whole-second precision (fractions
    ignored, matching the Rust parser). None when the value
    does not parse."""
    import datetime as _dt
    try:
        if len(value) == 10:
            d = _dt.datetime.strptime(value, "%Y-%m-%d")
            d = d.replace(tzinfo=_dt.timezone.utc)
        else:
            d = _dt.datetime.fromisoformat(
                value.replace("Z", "+00:00"))
            if d.tzinfo is None:
                d = d.replace(tzinfo=_dt.timezone.utc)
        return int(d.timestamp())
    except (ValueError, TypeError):
        return None


def _pack_timestamp_unix(value: str) -> Optional[int]:
    """Parse a leaf RFC 3339 timestamp to Unix seconds.
    None when it does not parse."""
    return _pack_effective_unix(value)


def audit_pack_pipeline(leaves, policy_history, scope_pack_history,
                        scope_pack, genesis_operator_pubkeys,
                        genesis_threshold, leaf_shape="python",
                        jurisdiction_pack_history=None,
                        jurisdiction_packs=None, checks=None):
    """Roadmap 9 D1/D2 (Step 16): verify the pack activation
    timeline. The export's policy_history and
    scope_pack_history must agree with the spine's
    activation leaves (SCOPE_PACK_ACTIVATED from a startup
    pack, PACK_ACTIVATED from a hot reload); the activation
    sequence must be strictly increasing with 64-hex
    fingerprints; and the PackRegistry, fed from the
    history, must end on the supplied (active) pack.
    Historical packs' contents are not in the export, so
    historical activations are shape-checked only -- the
    registry records them without contents, and pack_at()
    returns None before the current pack's activation.
    Roadmap 9 D5: the same verification runs on the
    jurisdiction timeline -- jurisdiction_pack_history is
    [[seq, pack_id, fp], ...] (one timeline per pack_id,
    strictly increasing per pack_id), jurisdiction_packs
    is {pack_id: pack JSON} for the active set, and the
    registry's jurisdiction timeline must end on the
    supplied pack for each pack_id. A scope activation
    never moves the jurisdiction timeline and vice versa.
    When `checks` is supplied, each leaf range is also
    evaluated against the jurisdiction pack in force for
    that range (a stale or mismatched pack fails); ranges
    whose pack contents are not supplied are disclosed
    shape-checked only. Returns {"status", "failures",
    "disclosed", "activations", "verified_seqs",
    "jurisdiction_activations", "jurisdiction_verified_seqs",
    "jurisdiction_verdicts", "jurisdiction_status"}. A node
    that never activated a pack skips (no histories, no
    activation leaves). For a Rust node, policy_history's
    seqs are the activation-leaf seqs plus seq 0 (the
    timeline is complete from seq 0: the pre-activation
    fingerprint is recorded there, so a session pinned to
    it stays verifiable); for a Python node the policy
    history is independent (POLICY_ACTIVATED entries only),
    so only the per-entry agreement is checked there."""
    from il2_jurisdiction import PackRegistry, PackError
    failures: List[str] = []
    disclosed: List[str] = []
    verified_seqs: List[int] = []
    hexdigits = set("0123456789abcdef")

    def _is_hex64(v) -> bool:
        return (isinstance(v, str) and len(v) == 64
                and all(c in hexdigits for c in v))

    # Activation leaves in the spine, in seq order:
    # (event, fingerprint, kind, pack_id). SCOPE_PACK_ACTIVATED
    # leaves carry no kind (they predate it) and read as scope.
    # Roadmap 9 D4: lookups are by TRUE seq (a filtered
    # view's positions are not spine seqs). Activation leaves
    # are system leaves, so they are always included in a
    # filtered export and by_seq covers them.
    by_seq: Dict[int, Dict[str, Any]] = {
        _leaf_seq(leaf, i): leaf for i, leaf in enumerate(leaves)}
    activation_leaves: Dict[int, Tuple[str, str, str, str]] = {}
    for pos, leaf in enumerate(leaves):
        seq = _leaf_seq(leaf, pos)
        event = leaf.get("event")
        if event == "SCOPE_PACK_ACTIVATED":
            fp = leaf.get("output_hash")
            if _is_hex64(fp):
                activation_leaves[seq] = (event, fp, "scope", "")
        elif event == "PACK_ACTIVATED":
            fp = leaf.get("pack_fingerprint")
            if _is_hex64(fp):
                kind = leaf.get("pack_kind") or "scope"
                pid = leaf.get("pack_id") or ""
                activation_leaves[seq] = (event, fp, kind, pid)
    jurisdiction_pack_history = jurisdiction_pack_history or []
    jurisdiction_packs = jurisdiction_packs or {}
    if isinstance(jurisdiction_packs, list):
        jurisdiction_packs = {p["pack_id"]: p for p in jurisdiction_packs
                              if isinstance(p, dict) and p.get("pack_id")}
    if (not scope_pack_history and not jurisdiction_pack_history
            and not activation_leaves):
        return {"status": "skip", "failures": [], "disclosed": [],
                "activations": 0, "verified_seqs": [],
                "jurisdiction_activations": 0,
                "jurisdiction_verified_seqs": [],
                "jurisdiction_verdicts": {},
                "jurisdiction_status": "skip"}
    # scope_pack_history: strictly increasing seqs, 64-hex
    # fps, each seq an activation leaf with the same fp.
    prev = -1
    for seq, fp in scope_pack_history:
        if not isinstance(seq, int) or isinstance(seq, bool) or seq <= prev:
            failures.append(
                "scope pack history seqs are not strictly increasing")
            break
        prev = seq
        if not _is_hex64(fp):
            failures.append(
                f"scope pack history fingerprint at seq {seq} is not 64-hex")
            continue
        entry = activation_leaves.get(seq)
        if entry is None:
            failures.append(
                f"scope pack history seq {seq} names no activation leaf")
        elif entry[1] != fp:
            failures.append(
                f"scope pack history seq {seq} disagrees with its "
                "activation leaf")
        else:
            verified_seqs.append(seq)
    # policy_history: strictly increasing seqs, each entry
    # naming its leaf's own policy fingerprint. For a Rust
    # node the seqs are exactly the activation-leaf seqs.
    policy_seqs: List[int] = []
    prev = -1
    for seq, fp in policy_history:
        if not isinstance(seq, int) or isinstance(seq, bool) or seq <= prev:
            failures.append("policy history seqs are not strictly increasing")
            break
        prev = seq
        policy_seqs.append(seq)
        if not isinstance(fp, str) or not fp:
            failures.append(
                f"policy history fingerprint at seq {seq} is empty")
            continue
        leaf = by_seq.get(seq)
        if leaf is None:
            failures.append(f"policy history seq {seq} is past the spine")
        elif leaf.get("policy_fingerprint") != fp:
            failures.append(
                f"policy history seq {seq} disagrees with its leaf's "
                "fingerprint")
    if leaf_shape == "rust":
        # The timeline is complete from seq 0: its seqs are
        # the activation-leaf seqs plus seq 0 itself (the
        # pre-activation fingerprint, when the first leaf
        # predates the first activation).
        extra = set(policy_seqs) - set(activation_leaves)
        missing = set(activation_leaves) - set(policy_seqs)
        if extra - {0} or missing or (policy_seqs and policy_seqs[0] != 0):
            failures.append(
                "policy history seqs do not match the activation-leaf seqs")
    # Effective-from (roadmap 9 D2, auditor half): a
    # PACK_ACTIVATED leaf's own timestamp must not precede
    # its effective_from -- the activator refuses an early
    # activation, so a conforming node never records one.
    # Both sides are whole-second UTC (the Rust parser reads
    # whole seconds and ignores fractions), so truncation
    # cannot false-positive a conforming node.
    for seq, (event, _fp, _kind, _pid) in activation_leaves.items():
        if event != "PACK_ACTIVATED":
            continue
        leaf = by_seq[seq]
        eff = leaf.get("effective_from")
        ts = leaf.get("timestamp")
        if not isinstance(eff, str) or not isinstance(ts, str):
            continue
        eff_s = _pack_effective_unix(eff)
        ts_s = _pack_timestamp_unix(ts)
        if eff_s is not None and ts_s is not None and ts_s < eff_s:
            failures.append(
                f"pack activated at seq {seq} before its effective_from "
                f"{eff}")
    # The registry, fed from the history: every activation
    # records (historical packs without contents); the
    # supplied pack registers and must be the last one.
    registry = PackRegistry()
    try:
        for seq, fp in scope_pack_history:
            registry.record_activation(fp, seq, kind="scope")
    except PackError as e:
        failures.append(
            f"pack activation timeline rejected by the registry: {e}")
    current_fp = None
    if scope_pack is not None:
        try:
            current_fp = registry.register(
                scope_pack, genesis_operator_pubkeys, genesis_threshold)
        except PackError as e:
            failures.append(f"active scope pack failed registration: {e}")
    if scope_pack_history:
        last_fp = scope_pack_history[-1][1]
        if scope_pack is None:
            failures.append(
                "node activated scope packs but no scope pack was "
                "supplied; the active pack cannot be verified")
        elif current_fp is not None and current_fp != last_fp:
            failures.append(
                "supplied scope pack is not the node's last activated pack")
        elif current_fp is not None:
            # The registry's timeline ends on the supplied
            # pack, with its contents available from its
            # activation seq onward.
            last_seq = scope_pack_history[-1][0]
            pack_now = registry.pack_at(last_seq, "scope")
            if pack_now is None:
                failures.append(
                    "registry does not resolve the active pack at its "
                    "activation seq")
    # Jurisdiction timeline (roadmap 9 D5): the same
    # verification, per pack_id. A scope activation never
    # moves it and vice versa -- the two histories are
    # checked against disjoint leaf sets (the scope block
    # above reads scope_pack_history only; this block reads
    # jurisdiction_pack_history only).
    jur_fail_before = len(failures)
    jur_verified_seqs: List[int] = []
    jur_verdicts: Dict[str, Any] = {}
    jur_last: Dict[str, str] = {}
    jur_prev_seq: Dict[str, int] = {}
    for seq, pid, fp in jurisdiction_pack_history:
        if not isinstance(seq, int) or isinstance(seq, bool):
            failures.append("jurisdiction pack history seq is not an int")
            continue
        if pid in jur_prev_seq and seq <= jur_prev_seq[pid]:
            failures.append(
                f"jurisdiction pack history seqs for {pid!r} are not "
                "strictly increasing")
            continue
        jur_prev_seq[pid] = seq
        if not isinstance(pid, str) or not pid:
            failures.append(
                f"jurisdiction pack history pack_id at seq {seq} is empty")
            continue
        if not _is_hex64(fp):
            failures.append(
                f"jurisdiction pack history fingerprint at seq {seq} is "
                "not 64-hex")
            continue
        entry = activation_leaves.get(seq)
        if entry is None:
            failures.append(
                f"jurisdiction pack history seq {seq} names no activation leaf")
        elif entry[1] != fp or entry[2] != "jurisdiction" or entry[3] != pid:
            failures.append(
                f"jurisdiction pack history seq {seq} disagrees with its "
                "activation leaf")
        else:
            jur_verified_seqs.append(seq)
        jur_last[pid] = fp
    # The registry, fed from the jurisdiction history: every
    # activation records; each supplied pack registers and
    # must be the last activation for its pack_id (a stale
    # or mismatched pack fails, like the scope rule).
    for seq, pid, fp in jurisdiction_pack_history:
        try:
            registry.record_activation(fp, seq, kind="jurisdiction",
                                       pack_id=pid)
        except PackError as e:
            failures.append(
                "jurisdiction pack activation timeline rejected by the "
                f"registry: {e}")
            break
    jur_current: Dict[str, str] = {}
    for pid, pack in jurisdiction_packs.items():
        if not isinstance(pack, dict):
            failures.append(f"jurisdiction pack {pid!r} is not an object")
            continue
        try:
            jur_current[pid] = registry.register(
                pack, genesis_operator_pubkeys, genesis_threshold)
        except PackError as e:
            failures.append(
                f"jurisdiction pack {pid!r} failed registration: {e}")
            continue
        if pid not in jur_last:
            failures.append(
                f"node never activated jurisdiction pack {pid!r}")
        elif jur_current[pid] != jur_last[pid]:
            failures.append(
                f"supplied jurisdiction pack {pid!r} is not the node's "
                "last activated pack for that pack id (stale or "
                "mismatched)")
    # Per-range evaluation (roadmap 9 D5): when the auditor's
    # checks are supplied, each leaf range is evaluated
    # against the jurisdiction pack in force for that range.
    # Ranges whose pack contents are not supplied are
    # disclosed shape-checked only, never evaluated.
    if checks is not None and jur_current:
        _rank = {"fail": 3, "pass": 2, "gap": 1, "not_applicable": 0}
        for pid, pack in jurisdiction_packs.items():
            fp_now = jur_current.get(pid)
            if fp_now is None:
                continue
            ranges = sorted((s, f) for s, p, f in jurisdiction_pack_history
                            if p == pid)
            merged: Dict[str, Any] = {}
            n_ranges = 0
            for i, (start, rfp) in enumerate(ranges):
                end = (ranges[i + 1][0] if i + 1 < len(ranges)
                       else len(leaves))
                if rfp != fp_now:
                    continue
                n_ranges += 1
                evaluation = evaluate_pack(leaves[start:end], checks, pack)
                for art, verdict in evaluation["articles"].items():
                    prev = merged.get(art)
                    if (prev is None
                            or _rank.get(verdict["verdict"], 0)
                            > _rank.get(prev["verdict"], 0)):
                        merged[art] = verdict
            if not merged:
                continue
            jur_verdicts[pid] = {
                "pack_id": pid,
                "pack_version": pack.get("version", ""),
                "pack_fingerprint": fp_now,
                "articles": merged,
                "ranges_evaluated": n_ranges,
            }
            failed_arts = [a for a, v in merged.items()
                           if v["verdict"] == "fail"]
            if failed_arts:
                failures.extend(
                    f"jurisdiction pack {pid} article {a}: "
                    f"{merged[a]['evidence']}" for a in failed_arts)
    jur_historical = [fp for _, pid, fp in jurisdiction_pack_history
                      if jur_current.get(pid) != fp]
    if jur_historical:
        disclosed.append(
            f"{len(jur_historical)} historical jurisdiction pack "
            "activation(s) shape-checked only (pack contents not in "
            "the export)")
    if not jurisdiction_pack_history and not jurisdiction_packs:
        jur_status = "skip"
    elif len(failures) > jur_fail_before:
        jur_status = "fail"
    else:
        jur_status = "pass"
    # Historical activations are shape-checked only: the
    # export carries no pack contents before the active one.
    historical = [fp for _, fp in scope_pack_history if fp != current_fp]
    if historical:
        disclosed.append(
            f"{len(historical)} historical pack activation(s) "
            "shape-checked only (pack contents not in the export)")
    status = "fail" if failures else "pass"
    return {"status": status, "failures": failures, "disclosed": disclosed,
            "activations": len(scope_pack_history),
            "verified_seqs": verified_seqs,
            "jurisdiction_activations": len(jurisdiction_pack_history),
            "jurisdiction_verified_seqs": jur_verified_seqs,
            "jurisdiction_verdicts": jur_verdicts,
            "jurisdiction_status": jur_status}


def audit_tenant_binding(leaves, gateway_auth_enforced=None):
    """Roadmap 9 D3 (Step 17): verify tenant/session binding
    across the spine. A session binds to the client
    fingerprint of its first leaf that carries one; every
    later leaf for that session must carry the same
    fingerprint. A SESSION_TENANT_MISMATCH leaf must name a
    real conflict — the session already bound to its
    bound_client_fp, a different presented_client_fp, and
    client_fp equal to the bound one — and no leaf after it
    may carry the refused (session, presented) pairing: a
    refused pairing that lands anyway is a failure, because
    the refusal is the whole point. Mismatch leaves never
    change the binding. A GATEWAY_AUTH_REJECTED leaf (gap 1)
    must name a valid presented fingerprint and a client_fp
    that is either absent (session unbound) or the session's
    binding at that point (the refusal runs before the
    binding check, so record() stamps the existing binding);
    it never changes the binding either. Unlike a mismatch,
    the refused (session, presented) pairing is NOT barred
    from landing later — a gateway refusal rejects the
    unauthenticated presentation, not the tenant, so a later
    gateway-authenticated request for the same tenant may
    legitimately bind the session. Leaves with no client_fp
    (system leaves, overrides, pre-D3 leaves) are exempt —
    the step checks what the spine records, it does not
    demand a fingerprint where none was ever written. Returns
    {"status", "failures", "disclosed", "mismatch_count",
    "mismatch_seqs", "bound_sessions", "gateway_rejection_count",
    "gateway_rejection_seqs", "gateway_auth_enforced",
    "gateway_config_seqs"}. A GATEWAY_AUTH_CONFIGURED leaf
    (gap 1 completion) records the boot posture: its shape is
    validated here, it governs every later leaf until the next
    CONFIGURED leaf, and a GATEWAY_AUTH_REJECTED leaf under
    an enforcement-off governing leaf is a posture
    inconsistency (a refusal with no governing leaf does not
    fail — the refusal itself attests enforcement was on at
    its seq). The window enforcement is recomputed from
    the CONFIGURED leaves ("full" iff the first sits at seq 0
    with enforcement on and every one has it on; "none" iff
    the first sits at seq 0 with enforcement off and every one
    has it off; "partial" otherwise) and compared with the
    export's gateway_auth_enforced claim when one was
    supplied. A spine with no tenant-bound leaf, no mismatch
    leaf, no gateway rejection leaf, and no posture leaf
    skips."""
    from datetime import datetime
    failures: List[str] = []
    disclosed: List[str] = []
    mismatch_seqs: List[int] = []
    gateway_seqs: List[int] = []
    config_seqs: List[int] = []
    config_values: List[bool] = []
    config_malformed = False
    governing: Optional[bool] = None
    bindings: Dict[str, str] = {}
    refused: Set[Tuple[str, str]] = set()
    hexdigits = set("0123456789abcdef")

    def _is_fp(v) -> bool:
        return (isinstance(v, str) and v.startswith("sha256:")
                and len(v) == 71
                and all(c in hexdigits for c in v[7:]))

    any_bound = False
    for pos, leaf in enumerate(leaves):
        seq = _leaf_seq(leaf, pos)
        event = leaf.get("event")
        sid = leaf.get("session_id")
        fp = leaf.get("client_fp")
        if event == "SESSION_TENANT_MISMATCH":
            mismatch_seqs.append(seq)
            bound = leaf.get("bound_client_fp")
            presented = leaf.get("presented_client_fp")
            if leaf.get("decision") != "DENY" \
                    or leaf.get("breach") != "SESSION_TENANT_MISMATCH":
                failures.append(
                    f"leaf {seq}: mismatch leaf decision/breach is not "
                    "DENY/SESSION_TENANT_MISMATCH")
            if not _is_fp(bound) or not _is_fp(presented):
                failures.append(
                    f"leaf {seq}: mismatch leaf fingerprints not sha256:64hex")
            elif bound == presented:
                failures.append(
                    f"leaf {seq}: mismatch leaf bound == presented fingerprint")
            if fp != bound:
                failures.append(
                    f"leaf {seq}: mismatch leaf client_fp != bound_client_fp")
            if not isinstance(sid, str) or not sid:
                failures.append(f"leaf {seq}: mismatch leaf session_id missing")
            elif sid not in bindings:
                failures.append(
                    f"leaf {seq}: mismatch leaf names session {sid!r}, "
                    "which was never bound to any tenant")
            elif bindings[sid] != bound:
                failures.append(
                    f"leaf {seq}: mismatch leaf bound fingerprint "
                    "differs from the session's binding")
            ts = leaf.get("timestamp")
            if not isinstance(ts, str) or not ts:
                failures.append(f"leaf {seq}: mismatch leaf timestamp missing")
            else:
                try:
                    datetime.fromisoformat(ts.replace("Z", "+00:00"))
                except ValueError:
                    failures.append(
                        f"leaf {seq}: mismatch leaf timestamp does not "
                        "parse as RFC 3339")
            if (isinstance(sid, str) and _is_fp(presented)
                    and bound != presented):
                refused.add((sid, presented))
            continue
        if event == "GATEWAY_AUTH_REJECTED":
            gateway_seqs.append(seq)
            presented = leaf.get("presented_client_fp")
            if leaf.get("decision") != "DENY" \
                    or leaf.get("breach") != "GATEWAY_AUTH_REJECTED":
                failures.append(
                    f"leaf {seq}: gateway rejection leaf decision/breach is not "
                    "DENY/GATEWAY_AUTH_REJECTED")
            if not _is_fp(presented):
                failures.append(
                    f"leaf {seq}: gateway rejection leaf presented fingerprint "
                    "not sha256:64hex")
            if not isinstance(sid, str) or not sid:
                failures.append(
                    f"leaf {seq}: gateway rejection leaf session_id missing")
            # client_fp, when present, must be the session's
            # binding at this point (the refusal runs before
            # the binding check, so record() stamps the
            # existing binding); when the session was unbound
            # it must be absent. Either way the leaf never
            # changes the binding — the general
            # binding-consistency rule below would catch a
            # change, and this branch checks the leaf's own
            # client_fp against the binding as of this seq.
            if isinstance(sid, str) and sid:
                if sid in bindings:
                    if fp != bindings[sid]:
                        failures.append(
                            f"leaf {seq}: gateway rejection leaf client_fp "
                            "!= session binding")
                elif fp is not None:
                    failures.append(
                        f"leaf {seq}: gateway rejection leaf names client_fp "
                        "for an unbound session")
            ts = leaf.get("timestamp")
            if not isinstance(ts, str) or not ts:
                failures.append(
                    f"leaf {seq}: gateway rejection leaf timestamp missing")
            else:
                try:
                    datetime.fromisoformat(ts.replace("Z", "+00:00"))
                except ValueError:
                    failures.append(
                        f"leaf {seq}: gateway rejection leaf timestamp does "
                        "not parse as RFC 3339")
            # Posture: a refusal is impossible when the
            # governing CONFIGURED leaf (the last one at or
            # before this seq) has enforcement off. A refusal
            # with NO governing leaf does not fail — the
            # refusal itself attests enforcement was on at
            # its seq (the handler refuses only when
            # enforcement is on).
            if governing is False:
                failures.append(
                    f"leaf {seq}: gateway rejection under enforcement "
                    "off (no governing startup leaf with "
                    "enforcement on)")
            # NOTE: the refused (session, presented) pairing is
            # NOT added to `refused` — unlike a mismatch, a
            # gateway refusal rejects the unauthenticated
            # presentation, not the tenant.
            continue
        if event == "GATEWAY_AUTH_CONFIGURED":
            config_seqs.append(seq)
            if leaf.get("decision") != "GATEWAY_AUTH_CONFIGURED":
                failures.append(
                    f"leaf {seq}: gateway posture leaf decision is not "
                    "GATEWAY_AUTH_CONFIGURED")
            if leaf.get("schema_version") != 1:
                failures.append(
                    f"leaf {seq}: gateway posture leaf schema_version is not 1")
            if (not isinstance(leaf.get("boot_id"), str)
                    or not leaf.get("boot_id")):
                failures.append(
                    f"leaf {seq}: gateway posture leaf boot_id missing or empty")
            active = leaf.get("enforcement_active")
            if not isinstance(active, bool):
                failures.append(
                    f"leaf {seq}: gateway posture leaf enforcement_active "
                    "is not a bool")
                config_malformed = True
            else:
                want = ("shared_secret_header" if active else "none")
                if leaf.get("auth_mechanism") != want:
                    failures.append(
                        f"leaf {seq}: gateway posture leaf auth_mechanism "
                        "does not match enforcement_active")
                fp = leaf.get("secret_fingerprint")
                if active:
                    if (not isinstance(fp, str)
                            or not fp.startswith("sha256:")
                            or len(fp) != 23
                            or any(c not in hexdigits for c in fp[7:])):
                        failures.append(
                            f"leaf {seq}: gateway posture leaf "
                            "secret_fingerprint not sha256:16hex")
                elif fp is not None:
                    failures.append(
                        f"leaf {seq}: gateway posture leaf secret_fingerprint "
                        "present while enforcement is off")
                config_values.append(active)
                # The governing posture for later leaves is the
                # last CONFIGURED leaf at or before their seq.
                governing = active
            if not isinstance(leaf.get("network_isolation_attested"), bool):
                failures.append(
                    f"leaf {seq}: gateway posture leaf "
                    "network_isolation_attested is not a bool")
            ts = leaf.get("timestamp")
            if not isinstance(ts, str) or not ts:
                failures.append(
                    f"leaf {seq}: gateway posture leaf timestamp missing")
            else:
                try:
                    datetime.fromisoformat(ts.replace("Z", "+00:00"))
                except ValueError:
                    failures.append(
                        f"leaf {seq}: gateway posture leaf timestamp does "
                        "not parse as RFC 3339")
            continue
        if not isinstance(sid, str) or not sid or not _is_fp(fp):
            continue
        any_bound = True
        if (sid, fp) in refused:
            failures.append(
                f"leaf {seq}: refused (session, tenant) pairing landed "
                "after a SESSION_TENANT_MISMATCH refusal")
        if sid in bindings:
            if bindings[sid] != fp:
                failures.append(
                    f"leaf {seq}: session {sid!r} carries client_fp "
                    f"{fp}, bound to {bindings[sid]}")
        else:
            bindings[sid] = fp
    # Window enforcement from the CONFIGURED leaves (gap 1
    # completion): "full" iff the first sits at seq 0 with
    # enforcement on and every one has it on; "none" iff the
    # first sits at seq 0 with enforcement off and every one
    # has it off; "partial" otherwise — including no
    # CONFIGURED leaf at all, a first leaf after seq 0 (the
    # posture before the first recorded boot is unknown), or
    # a malformed posture leaf.
    if config_malformed or not config_seqs:
        window = "partial"
    elif config_seqs[0] == 0 and all(config_values):
        window = "full"
    elif config_seqs[0] == 0 and not any(config_values):
        window = "none"
    else:
        window = "partial"
    if (gateway_auth_enforced is not None
            and gateway_auth_enforced != window):
        failures.append(
            "export claims gateway_auth_enforced "
            f"{gateway_auth_enforced!r} but the spine's startup "
            f"leaves compute {window!r}")
    if (not any_bound and not mismatch_seqs and not gateway_seqs
            and not config_seqs and not failures):
        return {"status": "skip", "failures": [], "disclosed": [],
                "mismatch_count": 0, "mismatch_seqs": [],
                "bound_sessions": 0,
                "gateway_rejection_count": 0, "gateway_rejection_seqs": [],
                "gateway_auth_enforced": window,
                "gateway_config_seqs": []}
    if config_seqs:
        disclosed.append(
            f"gateway enforcement posture recorded at "
            f"{len(config_seqs)} startup(s): {window} for the "
            "recorded window")
    if mismatch_seqs:
        disclosed.append(
            f"{len(mismatch_seqs)} session-tenant mismatch refusal(s) "
            "recorded (each refused with no output released)")
    if gateway_seqs:
        disclosed.append(
            f"{len(gateway_seqs)} gateway-auth refusal(s) "
            "recorded (each refused with no output released)")
    return {"status": "fail" if failures else "pass",
            "failures": failures, "disclosed": disclosed,
            "mismatch_count": len(mismatch_seqs),
            "mismatch_seqs": mismatch_seqs,
            "bound_sessions": len(bindings),
            "gateway_rejection_count": len(gateway_seqs),
            "gateway_rejection_seqs": gateway_seqs,
            "gateway_auth_enforced": window,
            "gateway_config_seqs": config_seqs}


def audit_filtered_export(node: "FleetNode",
                        filtered: Dict[str, Any]) -> Dict[str, Any]:
    """Roadmap 9 D4 (Step 18): verify a filtered export. The
    full-spine checks cannot run on a partial view — the root
    cannot be recomputed from a subset of leaves — so this
    step verifies what a filtered view DOES prove:
      1. the carried consistency proofs between adjacent
         checkpoints verify against the signed heads (the
         auditor cannot recompute them from the partial leaf
         list, so the carried proofs are the chain evidence
         here — a missing or failing one fails the export);
      2. every included leaf's carried RFC 6962 inclusion
         proof verifies against its covering checkpoint
         head's signed root;
      3. the counts reconcile: included + omitted == the
         filtered total, and the last checkpoint covers
         exactly that total.
    What it does NOT prove (stated on the certificate, not
    hidden): the omission counts are complete. A node could
    under-report omitted leaves, and only the unfiltered
    export (or a witness quorum over the full root) catches
    that. Selective disclosure is a privacy feature, not a
    completeness proof. Returns {"status", "failures",
    "disclosed", "included", "omitted", "verified_seqs"}."""
    import base64 as _b64
    failures: List[str] = []
    disclosed: List[str] = []
    total = int(filtered["total_leaves"])
    omitted = int(filtered["omitted_leaves"])
    counts = filtered["omitted_leaf_counts"]
    cps = node.checkpoints
    carried = {}
    for p in (getattr(node, "consistency_proofs", None) or []):
        if isinstance(p, dict):
            carried[(p.get("first"), p.get("second"))] = p
    for prev, cur in zip(cps, cps[1:]):
        first, second = prev["leaf_count"], cur["leaf_count"]
        entry = carried.get((first, second))
        if entry is None:
            failures.append(
                f"no carried consistency proof between leaf counts "
                f"{first} and {second}")
            continue
        try:
            proof = [bytes.fromhex(h) for h in entry.get("proof_hex", [])]
            ok = verify_consistency(
                _b64.b64decode(prev["root"]),
                _b64.b64decode(cur["root"]),
                first, second, proof)
        except Exception:
            ok = False
        if not ok:
            failures.append(
                f"carried consistency proof failed between leaf counts "
                f"{first} and {second}")
    verified_seqs: List[int] = []
    for leaf in node.leaves:
        seq = leaf.get("seq")
        entry = node.filtered_proofs.get(seq)
        if not isinstance(entry, dict):
            failures.append(
                f"leaf {seq}: no inclusion proof in the filtered export")
            continue
        cover = entry["leaf_count"]
        head = next(
            (c for c in cps
             if c.get("leaf_count") == cover and cover > seq),
            None)
        if head is None:
            failures.append(
                f"leaf {seq}: proof names no covering checkpoint head")
            continue
        try:
            root = _b64.b64decode(head["root"])
        except Exception:
            failures.append(
                f"leaf {seq}: covering checkpoint root undecodable")
            continue
        if not verify_inclusion(
                leaf_hash(canonical_bytes(leaf)), seq, cover,
                entry["proof"], root):
            failures.append(
                f"leaf {seq}: inclusion proof failed against its "
                "covering checkpoint")
        else:
            verified_seqs.append(seq)
    if len(node.leaves) + omitted != total:
        failures.append(
            f"filtered counts do not reconcile: {len(node.leaves)} "
            f"included + {omitted} omitted != {total} total leaves")
    if omitted != sum(counts.values()):
        failures.append(
            "filtered omitted_leaves != sum of omitted_leaf_counts")
    if cps and cps[-1].get("leaf_count") != total:
        failures.append(
            f"last checkpoint covers {cps[-1].get('leaf_count')} leaves, "
            f"not the filtered total {total}")
    if not failures:
        disclosed.append(
            f"filtered export for tenant {filtered['tenant'][:16]}...: "
            f"{len(node.leaves)} leaf(s) included, {omitted} omitted "
            f"across {len(counts)} other tenant(s); every included leaf "
            "verified by inclusion proof")
    return {"status": "fail" if failures else "pass",
            "failures": failures, "disclosed": disclosed,
            "included": len(node.leaves), "omitted": omitted,
            "verified_seqs": verified_seqs}


def audit_super_checkpoints(super_checkpoints: List[Dict[str, Any]],
                            checkpoints: List[Dict[str, Any]],
                            super_receipts: Optional[Dict[int, Dict[str, Any]]] = None,
                            rekor_base: Optional[str] = None,
                            fetcher=None,
                            super_tsa_tokens_by_seq: Optional[Dict[int, List[Any]]] = None,
                            node_pubkey_b64: Optional[str] = None,
                            s3_fetcher=None,
                            key_schedule: Optional[Dict[str, Any]] = None,
                            initial_pubkey: Optional[bytes] = None,
                            tsa_cfg: Optional[Dict[str, Any]] = None,
                            super_every: Optional[int] = None) -> Dict[str, Any]:
    """Verify every super-checkpoint, across its span rebuild,
    its signature, its TSA binding, its witness quorum and its
    chain link. `super_checkpoints` are the super-heads in
    super_seq order; `checkpoints` are the node's heads in cut
    order; `super_receipts` maps super seq (0-based) to its
    receipt (quorum shape). Returns {status, failures,
    verified_seqs, quorum_seqs, count, required,
    uncovered_spans, every}: "skip" when no super-checkpoint
    exists (the span is incomplete, or the interval is
    unknown); "pass" when every present super-head rebuilds,
    signs, stamps and witnesses correctly -- complete spans
    without a super-head are disclosed in `uncovered_spans`
    but do not fail (the Step 12 precedent: a publication
    still in flight is a gap, not a forgery); "fail" on any
    mismatch in a present super-head."""
    failures: List[str] = []
    verified: List[int] = []
    quorum_seqs: List[int] = []
    uncovered: List[List[int]] = []
    count = 0
    required_max = 0
    supers = super_checkpoints or []
    # The interval: explicit, else inferred from the first
    # super-head's checkpoint_count.
    every = super_every
    if every is None and supers:
        c = supers[0].get("checkpoint_count") if isinstance(supers[0], dict) else None
        if isinstance(c, int) and not isinstance(c, bool) and c > 0:
            every = c
    # The published set, by super seq, for the chain check:
    # each receipt's witness hash. A super-head's previous link
    # must be the hash of an EARLIER super artifact.
    hash_by_seq: Dict[int, str] = {}
    for seq, receipt in (super_receipts or {}).items():
        h = receipt.get("witness_hash") if isinstance(receipt, dict) else None
        if isinstance(h, str) and h:
            hash_by_seq[seq] = h
    import base64 as _b64
    for pos, head in enumerate(supers):
        if not isinstance(head, dict):
            failures.append(f"super-checkpoint {pos} is not an object")
            continue
        count += 1
        super_seq = head.get("super_seq")
        if super_seq != pos:
            failures.append(
                f"super-checkpoint at position {pos} has super_seq "
                f"{super_seq!r}, expected {pos}")
            continue
        first_seq = head.get("first_checkpoint_seq")
        last_seq = head.get("last_checkpoint_seq")
        first_lc = head.get("first_leaf_count")
        last_lc = head.get("last_leaf_count")
        n = head.get("checkpoint_count")
        if not all(isinstance(v, int) and not isinstance(v, bool)
                   for v in (first_seq, last_seq, first_lc, last_lc, n)):
            failures.append(f"super-checkpoint {pos} has non-integer span fields")
            continue
        if last_seq - first_seq + 1 != n or n <= 0:
            failures.append(
                f"super-checkpoint {pos} span [{first_seq}..{last_seq}] "
                f"does not hold {n} checkpoint(s)")
            continue
        if first_seq < 1 or last_seq > len(checkpoints):
            failures.append(
                f"super-checkpoint {pos} span [{first_seq}..{last_seq}] "
                f"is outside the checkpoint range (1..{len(checkpoints)})")
            continue
        span = checkpoints[first_seq - 1:last_seq]
        if len(span) != n:
            failures.append(
                f"super-checkpoint {pos} span is short: {len(span)} "
                f"heads for {n}")
            continue
        if span[0].get("leaf_count") != first_lc \
                or span[-1].get("leaf_count") != last_lc:
            failures.append(
                f"super-checkpoint {pos} span leaf counts do not match "
                "the span heads")
            continue
        # Rebuild the super-root from the span's heads.
        try:
            root_bytes = merkle_root(
                [leaf_hash(canonical_bytes(h)) for h in span])
            claimed = _b64.b64decode(head.get("super_root", ""), validate=True)
        except Exception:
            failures.append(f"super-checkpoint {pos} super_root does not decode")
            continue
        if root_bytes != claimed:
            failures.append(
                f"super-checkpoint {pos} super_root does not rebuild "
                "from its span heads")
            continue
        # Signature under the key in force at the span's end.
        key = None
        if key_schedule is not None:
            key = _key_at(key_schedule["transitions"], last_lc,
                          key_schedule["initial_pubkey"])
        elif initial_pubkey is not None:
            key = initial_pubkey
        elif node_pubkey_b64 is not None:
            try:
                key = _b64.b64decode(node_pubkey_b64)
            except Exception:
                key = None
        ok_sig = False
        if key is not None:
            try:
                _sig = _b64.b64decode(head.get("signature_b64", ""), validate=True)
                ok_sig, _reason = il2_crypto.verify_signature(
                    head.get("algorithm_id"), key,
                    canonical_bytes({k: v for k, v in head.items()
                                     if k != "signature_b64"}),
                    _sig)
            except Exception:
                ok_sig = False
        if not ok_sig:
            failures.append(f"super-checkpoint {pos} signature invalid")
            continue
        # TSA binding.
        tsa_fails = _verify_super_token(
            head, tsa_cfg or {"mode": "none"},
            super_tokens=(super_tsa_tokens_by_seq or {}).get(super_seq))
        if tsa_fails:
            failures.extend(f"super-checkpoint {pos}: {f}" for f in tsa_fails)
            continue
        # Witness quorum + chain (only when a receipt exists;
        # an unreceipted super-head is disclosed, not failed --
        # the publication may still be in flight).
        receipt = (super_receipts or {}).get(super_seq)
        if receipt is not None:
            if isinstance(receipt.get("receipts"), dict):
                required = receipt.get("required_witnesses", 1)
            else:
                required = 1
            if isinstance(required, int) and not isinstance(required, bool):
                required_max = max(required_max, required)
            tokens = (super_tsa_tokens_by_seq or {}).get(super_seq)
            status, fails, backends = verify_super_witness_receipt(
                head, receipt, rekor_base or "", fetcher,
                tsa_tokens=tokens, super_seq=super_seq,
                node_pubkey_b64=node_pubkey_b64, s3_fetcher=s3_fetcher)
            if backends:
                verified.append(super_seq)
            if status == "pass":
                quorum_seqs.append(super_seq)
            else:
                failures.extend(f"super-checkpoint {pos}: {f}" for f in fails)
            previous = receipt.get("previous_witness_hash")
            if previous is not None:
                earlier = {h for s, h in hash_by_seq.items() if s < super_seq}
                if previous not in earlier:
                    failures.append(
                        f"super-checkpoint {pos}: previous_super_witness_hash "
                        f"{str(previous)[:16]}... is not the hash of any earlier "
                        "published super artifact")
                    if super_seq in quorum_seqs:
                        quorum_seqs.remove(super_seq)
    # Uncovered complete spans: spans of `every` checkpoints
    # with no super-head covering exactly them, disclosed
    # (backlog), not failed.
    if every is not None and every > 0:
        covered = set()
        for head in supers:
            if isinstance(head, dict):
                fs = head.get("first_checkpoint_seq")
                ls = head.get("last_checkpoint_seq")
                if isinstance(fs, int) and isinstance(ls, int) \
                        and not isinstance(fs, bool) and not isinstance(ls, bool):
                    covered.add((fs, ls))
        start = 1
        while start + every - 1 <= len(checkpoints):
            end = start + every - 1
            if (start, end) not in covered:
                uncovered.append([start, end])
            start = end + 1
    if not supers:
        status = "skip"
    else:
        status = "pass" if not failures else "fail"
    return {"status": status, "failures": failures,
            "verified_seqs": verified, "quorum_seqs": quorum_seqs,
            "count": count, "required": required_max,
            "uncovered_spans": uncovered, "every": every}


def audit_attestation_batches(leaves, records, member_pubkeys):
    """Roadmap 7 D3: verify ATTESTATION_BATCH spine leaves against
    the supplied attestation records. One shared helper for the
    evidence-bundle path (verify_evidence_bundle, section 6) and
    the cold-replay path (Step 15 in Auditor.audit), so the two
    never drift apart. For each batch leaf in seq order: every
    covered identity must resolve to a supplied record; each
    covered record's signature must verify under the attester's
    membership pubkey and its structure must be sound (expires >
    issued, no two records from one attester reusing a seq with
    different bytes); and the Merkle root over
    leaf_hash(canonical bytes) in the leaf's listed order must
    rebuild. Returns {"status", "failures", "disclosed",
    "verified_seqs", "count", "anchored_records"}. A package with
    no batch leaves passes with count 0 (nothing was due).
    Disclosures are always empty here -- the bundle path adds
    the expiry/seq disclosures itself."""
    failures: List[str] = []
    disclosed: List[str] = []
    verified_seqs: List[int] = []
    anchored = 0
    by_identity: Dict[Tuple[Any, Any, Any, Any], Dict[str, Any]] = {}
    by_seq: Dict[Tuple[Any, Any], Dict[str, Any]] = {}
    for rec in records or []:
        if not isinstance(rec, dict):
            continue
        key = (rec.get("attester_node_id_hex"),
               rec.get("suspect_node_id_hex"),
               rec.get("failure_kind"),
               _opt_int(rec.get("attester_seq")))
        if key not in by_identity:
            by_identity[key] = rec
        skey = (rec.get("attester_node_id_hex"),
                _opt_int(rec.get("attester_seq")))
        if skey in by_seq and by_seq[skey] != rec:
            failures.append(
                f"attestation from {skey[0]} reuses seq {skey[1]} with "
                "different bytes (a fork in the attester's seq space)")
        else:
            by_seq[skey] = rec
    for leaf in leaves or []:
        if not isinstance(leaf, dict) or leaf.get("event") != "ATTESTATION_BATCH":
            continue
        bseq = leaf.get("seq")
        root = leaf.get("attestation_root")
        count = leaf.get("attestation_count")
        covered = leaf.get("records")
        if not _is_hex64(root):
            failures.append(
                f"batch leaf {bseq}: attestation_root is not 64 hex")
            continue
        if not isinstance(count, int) or isinstance(count, bool):
            failures.append(
                f"batch leaf {bseq}: attestation_count is not an integer")
            continue
        if not isinstance(covered, list):
            failures.append(
                f"batch leaf {bseq}: records is not a list")
            continue
        if count != len(covered):
            failures.append(
                f"batch leaf {bseq}: attestation_count {count} != "
                f"len(records) {len(covered)}")
            continue
        if not covered:
            failures.append(
                f"batch leaf {bseq}: covers zero records (the sidecar "
                "never writes an empty batch)")
            continue
        hashes: List[bytes] = []
        bad = False
        for ident in covered:
            if not isinstance(ident, dict) \
                    or not isinstance(ident.get("attester_id"), str) \
                    or not isinstance(ident.get("suspect_id"), str) \
                    or not isinstance(ident.get("failure_kind"), str):
                failures.append(
                    f"batch leaf {bseq}: covered record identity is malformed")
                bad = True
                break
            key = (ident["attester_id"], ident["suspect_id"],
                   ident["failure_kind"], _opt_int(ident.get("attester_seq")))
            rec = by_identity.get(key)
            if rec is None:
                failures.append(
                    f"batch leaf {bseq}: covered record {key} is missing "
                    "from the bundle: the record was deleted after the "
                    "batch was cut")
                bad = True
                break
            exp = _opt_int(rec.get("expires_at_ns"))
            iss = _opt_int(rec.get("issued_at_ns"))
            if exp is not None and iss is not None and exp <= iss:
                failures.append(
                    f"batch leaf {bseq}: covered record {key} expires at "
                    "or before it is issued")
                bad = True
                break
            try:
                ab = bytes.fromhex(ident["attester_id"])
                sb = bytes.fromhex(ident["suspect_id"])
                # The Rust export names the field algorithm_id;
                # the Python bundle path names it algorithm. The
                # key-length derivation is the fallback for
                # records carrying neither.
                alg = rec.get("algorithm") or rec.get("algorithm_id")
                pub = member_pubkeys.get(ident["attester_id"]) \
                    if member_pubkeys else None
                if alg is None:
                    alg = il2_crypto.algorithm_for_key_length(len(pub)) \
                        if pub is not None else None
                canon = peer_attestation_canonical(
                    ab, sb, ident["failure_kind"], rec.get("detail"), alg,
                    issued_at_ns=_opt_int(rec.get("issued_at_ns")) or 0,
                    expires_at_ns=_opt_int(rec.get("expires_at_ns")) or 0,
                    attester_seq=_opt_int(rec.get("attester_seq")) or 0)
                if pub is None:
                    raise ValueError("attester is not in the membership")
                import base64 as _b64h
                sig = _b64h.b64decode(rec.get("signature_b64"),
                                      validate=True)
                ok, _reason = il2_crypto.verify_signature(
                    alg, pub, canon, sig)
                if not ok:
                    raise ValueError(
                        "signature does not verify under the attester's pubkey")
            except Exception as e:
                failures.append(
                    f"batch leaf {bseq}: covered record {key} does not "
                    f"verify: {e}")
                bad = True
                break
            hashes.append(leaf_hash(canon))
        if bad:
            continue
        if merkle_root(hashes).hex() != root.lower():
            failures.append(
                f"batch leaf {bseq}: attestation_root does not rebuild "
                "from the supplied records (a record was deleted or "
                "tampered after the batch was cut)")
            continue
        verified_seqs.append(bseq)
        anchored += len(covered)
    status = "pass" if not failures else "fail"
    return {"status": status, "failures": failures,
            "disclosed": disclosed, "verified_seqs": verified_seqs,
            "count": len(verified_seqs), "anchored_records": anchored}


def verify_evidence_bundle(bundle: Dict[str, Any],
                           tsa_cert_der: Optional[Any] = None,
                           rekor_base: Optional[str] = None,
                           rekor_fetcher=None,
                           leaves: Optional[List[Dict[str, Any]]] = None,
                           s3_fetcher=None,
                           ) -> Dict[str, Any]:
    """Verify one evidence bundle (GET /audit/evidence) from its
    own contents, without the server that assembled it. Each
    check is independent, so one bad piece does not hide the
    others. Returns {status, failures, verified} with verified
    counts per piece.

    - checkpoint: the head's signature verifies under the
      bundle's node_public_key_b64.
    - tsa_tokens: each token's message imprint equals the
      head's root; when TSA cert(s) are supplied (one DER, or
      a list — dual-TSA means one per authority) the CMS
      signature must also verify under one of them. Without
      certs the tokens are reported imprint-only, not failed:
      the caller must supply the anchor to check the signer.
      Trust bundle (B8): the bundle carries its own certs, so
      no caller cert is needed; a caller-supplied cert that is
      NOT in the bundle's set fails (the bundle claims its
      certs are complete).
    - witness_receipt: the existing verify_witness_receipt
      over the rebuilt signed artifact. Trust bundle (B8): the
      bundle carries its own Rekor entries and S3 objects, so
      no fetchers are needed; a bundle WITH a trust_bundle but
      WITHOUT the entries/objects fails the witness check
      rather than going to the live network. A bundle without
      a trust_bundle keeps the old live defaults.
    - quarantine_manifests: each manifest's signature verifies
      under the node key over its canonical bytes.
    - attestations: each record's signature verifies under
      the attester's pubkey from the bundle's membership, over
      the postcard canonical bytes, and the attester is a
      member in the bundle. Roadmap 7: the canonical now
      carries the freshness fields (issued_at_ns,
      expires_at_ns, attester_seq) when the record supplies
      them, and a record that expires at or before it is
      issued fails. Two records from one attester reusing a
      seq with different bytes fail. Each ATTESTATION_BATCH
      leaf (when leaves are supplied) is verified by
      rebuilding its Merkle root from the supplied records
      (see section 6); a record expired at the package's cut
      time, or above the node's last-seen seq for its attester
      (or from an attester with no last-seen seq in the
      package), is disclosed in `disclosed`, never failed.
    - membership: no duplicate ids or fingerprints; each
      entry's pubkey hashes to its fingerprint.
    - when `leaves` are supplied: the bundle's membership
      snapshot must equal the spine walk at the bundle's
      leaf_count, and for each covered QUORUM_REVOCATION leaf
      the bundle must carry at least as many distinct
      attesters as the leaf counted (records can only arrive
      after the threshold; a shortfall means records were
      deleted after the fact).
    A bundle with no checkpoint head at all is a failure, not
    a skip. Missing optional pieces are counts of zero, not
    failures.
    """
    from il2_fleet import membership_walk, peer_attestation_canonical
    failures: List[str] = []
    # Roadmap 7 disclosures: expiry-at-cut-time and
    # already-processed-seq notes. Disclosed, never failed --
    # a disclosure list is additive; existing callers read
    # status / failures / verified only.
    disclosed: List[str] = []
    verified = {"checkpoint": False, "tsa_tokens": 0, "tsa_imprint_only": 0,
                "witness": False, "manifests": 0, "attestations": 0,
                "attestation_batches": 0, "membership": False}
    # Trust bundle (B8): the bundle's own TSA certs, Rekor
    # entries and S3 objects. Resolved once here so sections 2
    # and 3 can default to them.
    import base64 as _b64b
    _tb = bundle.get("trust_bundle") if isinstance(bundle, dict) else None
    _bundle_certs: List[bytes] = []
    if isinstance(_tb, dict):
        for _c in _tb.get("tsa_certs_b64") or []:
            if isinstance(_c, dict) and isinstance(_c.get("cert_der_b64"), str):
                try:
                    _bundle_certs.append(
                        _b64b.b64decode(_c["cert_der_b64"], validate=True))
                except Exception:
                    pass
    _rekor_fetcher = rekor_fetcher
    _s3_fetcher = s3_fetcher
    if _rekor_fetcher is None and isinstance(
            bundle.get("witness_entries"), dict):
        _entries = bundle["witness_entries"]

        def _bundle_rekor_fetch(url: str, _e=_entries) -> Dict[str, Any]:
            uuid = url.rsplit("/", 1)[-1]
            if uuid not in _e:
                raise KeyError(f"Rekor entry {uuid} is not in the bundle")
            return _e[uuid]

        _rekor_fetcher = _bundle_rekor_fetch
    if _s3_fetcher is None and isinstance(
            bundle.get("witness_s3_objects"), dict):
        _objects = bundle["witness_s3_objects"]

        def _bundle_s3_fetch(url: str, _o=_objects) -> bytes:
            if url not in _o:
                raise KeyError(f"S3 witness object {url} is not in the bundle")
            return _b64b.b64decode(_o[url])

        _s3_fetcher = _bundle_s3_fetch
    if isinstance(_tb, dict):
        # A bundle that carries a trust_bundle claims
        # self-containment: refuse the live network rather than
        # silently fetching what the bundle should have held.
        if _rekor_fetcher is None:
            def _no_rekor_fetch(url: str) -> Dict[str, Any]:
                raise KeyError(
                    "bundle carries no Rekor entries; refusing a live fetch")

            _rekor_fetcher = _no_rekor_fetch
        if _s3_fetcher is None:
            def _no_s3_fetch(url: str) -> bytes:
                raise KeyError(
                    "bundle carries no S3 objects; refusing a live fetch")

            _s3_fetcher = _no_s3_fetch
    _rekor_base = rekor_base
    if not _rekor_base and isinstance(_tb, dict):
        # A bundle that carries a trust_bundle is
        # self-contained: the base is only used to build the URL
        # the bundle fetcher extracts the uuid from, so a
        # placeholder is enough -- no live log is consulted.
        # (Without entries the bundle fetcher refuses, which is
        # the fail-closed behaviour B8 wants.)
        _rekor_base = "bundle"
    head = bundle.get("checkpoint")
    if not isinstance(head, dict):
        return {"status": "fail",
                "failures": ["bundle has no checkpoint head"],
                "verified": verified}
    import base64 as _b64
    node_pubkey_b64 = bundle.get("node_public_key_b64")
    node_pubkey = None
    if isinstance(node_pubkey_b64, str) and node_pubkey_b64:
        try:
            node_pubkey = _b64.b64decode(node_pubkey_b64, validate=True)
        except Exception:
            failures.append("bundle node_public_key_b64 does not decode")
    if node_pubkey is None or len(node_pubkey) != 32:
        failures.append("bundle has no usable node public key: the "
                        "checkpoint and manifest signatures cannot be "
                        "checked")
        node_pubkey = None
    # 1. The checkpoint head.
    head_sig = head.get("signature_b64")
    if node_pubkey is not None:
        if not isinstance(head_sig, str) or not head_sig:
            failures.append("checkpoint head carries no signature")
        else:
            try:
                import base64 as _b64h
                _sig = _b64h.b64decode(head_sig, validate=True)
                ok, _reason = il2_crypto.verify_signature(
                    head.get("algorithm_id"), node_pubkey,
                    canonical_bytes({k: v for k, v in head.items()
                                     if k != "signature_b64"}), _sig)
            except Exception:
                ok = False
            if ok:
                verified["checkpoint"] = True
            else:
                failures.append("checkpoint head signature does not "
                                "verify under the bundle's node key")
    try:
        root_bytes = bytes.fromhex(_head_root_hex(head))
    except ValueError:
        root_bytes = b""
        failures.append("checkpoint head root is not hex/base64")
    # 2. The dual-TSA receipts.
    tsa = bundle.get("tsa_tokens")
    if isinstance(tsa, dict) and isinstance(tsa.get("tokens"), list):
        from il2_anchoring import (_parse_timestamp_response,
                                  verify_rfc3161_token)
        certs: List[bytes] = list(_bundle_certs)
        if tsa_cert_der is not None:
            if isinstance(tsa_cert_der, (bytes, bytearray)):
                _caller = [bytes(tsa_cert_der)]
            elif isinstance(tsa_cert_der, list):
                _caller = [c for c in tsa_cert_der
                           if isinstance(c, (bytes, bytearray))]
            else:
                _caller = []
            if _bundle_certs and any(c not in _bundle_certs
                                     for c in _caller):
                failures.append(
                    "caller-supplied TSA certificate is not in the "
                    "bundle's cert set")
            elif _caller:
                certs = _caller
        for i, token in enumerate(tsa["tokens"]):
            if not isinstance(token, dict):
                failures.append(f"TSA token {i} is not an object")
                continue
            der_b64 = token.get("token_der_b64")
            if not isinstance(der_b64, str) or not der_b64:
                failures.append(f"TSA token {i} carries no token_der_b64")
                continue
            adapted = {"kind": "rfc3161", "token_der_b64": der_b64,
                       "gen_time": token.get("gen_time_unix")}
            if certs:
                ok = any(verify_rfc3161_token(adapted, cert,
                                              expected_root=root_bytes)
                         for cert in certs)
                if ok:
                    verified["tsa_tokens"] += 1
                else:
                    failures.append(
                        f"TSA token {i} does not verify under any "
                        "supplied TSA certificate (imprint, genTime "
                        "or CMS signature mismatch)")
            else:
                try:
                    parsed = _parse_timestamp_response(
                        _b64.b64decode(der_b64, validate=True))
                    if parsed["imprint"] == root_bytes:
                        verified["tsa_imprint_only"] += 1
                    else:
                        failures.append(
                            f"TSA token {i} message imprint does not "
                            "match the checkpoint root")
                except Exception as e:
                    failures.append(f"TSA token {i} does not parse: {e}")
    # 3. The witness receipt (quorum shape or legacy flat).
    # A receipt that claims a backend the caller cannot fetch
    # from fails inside verify_witness_receipt — an S3-only
    # receipt needs no Rekor base.
    receipt = bundle.get("witness_receipt")
    if isinstance(receipt, dict):
        tokens = None
        if isinstance(tsa, dict) and isinstance(tsa.get("tokens"), list):
            tokens = tsa["tokens"]
        status, fails, _backends = verify_witness_receipt(
            head, receipt, _rekor_base or "", _rekor_fetcher,
            tsa_tokens=tokens, checkpoint_seq=bundle.get("checkpoint_seq"),
            node_pubkey_b64=node_pubkey_b64 if isinstance(
                node_pubkey_b64, str) else None,
            s3_fetcher=_s3_fetcher)
        if status == "pass":
            verified["witness"] = True
        else:
            failures.extend(f"witness receipt: {f}" for f in fails)
    # 4. The quarantine manifests.
    for i, manifest in enumerate(bundle.get("quarantine_manifests") or []):
        if not isinstance(manifest, dict):
            failures.append(f"quarantine manifest {i} is not an object")
            continue
        if node_pubkey is None:
            break
        sig = manifest.get("signature_b64")
        if not isinstance(sig, str) or not sig:
            failures.append(f"quarantine manifest {i} carries no signature")
            continue
        try:
            _carried = manifest.get("public_key_b64")
            if _carried is not None:
                import base64 as _b64m
                if _b64m.b64decode(_carried) != node_pubkey:
                    raise ValueError(
                        "manifest public_key_b64 is not the bundle's node key")
            import base64 as _b64m
            _sig = _b64m.b64decode(sig, validate=True)
            ok, _reason = il2_crypto.verify_signature(
                manifest.get("algorithm_id"), node_pubkey,
                canonical_bytes({k: v for k, v in manifest.items()
                                 if k != "signature_b64"}), _sig)
        except Exception:
            ok = False
        if ok:
            verified["manifests"] += 1
        else:
            failures.append(f"quarantine manifest {i} signature does "
                            "not verify under the bundle's node key")
    # 5. Membership: internal consistency, then the
    # attestation records against it.
    members = bundle.get("membership") or []
    member_pubkeys: Dict[str, bytes] = {}
    seen_ids: set = set()
    seen_fps: set = set()
    for i, entry in enumerate(members):
        if not isinstance(entry, dict):
            failures.append(f"membership entry {i} is not an object")
            continue
        node_id = entry.get("node_id_hex")
        fp = entry.get("public_key_sha256")
        pub_b64 = entry.get("public_key_b64")
        if not isinstance(node_id, str) or len(node_id) != 64:
            failures.append(f"membership entry {i} has a malformed node id")
            continue
        if node_id in seen_ids:
            failures.append(f"membership lists {node_id} twice")
        seen_ids.add(node_id)
        if not isinstance(fp, str) or len(fp) != 64:
            failures.append(f"membership entry {i} has a malformed fingerprint")
            continue
        if fp in seen_fps:
            failures.append(f"membership lists fingerprint {fp} twice")
        seen_fps.add(fp)
        if not isinstance(pub_b64, str) or not pub_b64:
            failures.append(f"membership entry {node_id[:8]}... carries no pubkey")
            continue
        try:
            pub = _b64.b64decode(pub_b64, validate=True)
        except Exception:
            failures.append(f"membership entry {node_id[:8]}... pubkey "
                            "does not decode")
            continue
        if len(pub) != 32:
            failures.append(f"membership entry {node_id[:8]}... pubkey "
                            "is not 32 bytes")
            continue
        if hashlib.sha256(pub).hexdigest() != fp.lower():
            failures.append(f"membership entry {node_id[:8]}... pubkey "
                            "does not hash to its fingerprint")
            continue
        member_pubkeys[node_id] = pub
    if not any(f.startswith("membership") for f in failures):
        verified["membership"] = True
    # Roadmap 7: (attester_hex, attester_seq) -> the canonical
    # bytes first seen for that seq. A seq is per-attester
    # monotonic, so a reuse with different bytes is a
    # protocol violation; an exact duplicate is the same
    # attestation supplied twice and is not failed.
    seen_seqs: Dict[Tuple[str, int], bytes] = {}
    for i, rec in enumerate(bundle.get("attestations") or []):
        if not isinstance(rec, dict):
            failures.append(f"attestation record {i} is not an object")
            continue
        attester = rec.get("attester_node_id_hex")
        suspect = rec.get("suspect_node_id_hex")
        kind = rec.get("failure_kind")
        detail = rec.get("detail")
        sig = rec.get("signature_b64")
        if attester not in member_pubkeys:
            failures.append(f"attestation {i} attester {attester} is not "
                            "in the bundle's membership")
            continue
        if not isinstance(sig, str) or not sig:
            failures.append(f"attestation {i} carries no signature")
            continue
        _issued = _opt_int(rec.get("issued_at_ns"))
        _expires = _opt_int(rec.get("expires_at_ns"))
        _seq = _opt_int(rec.get("attester_seq"))
        # Roadmap 7 structural check: a record that expires
        # at or before it is issued can never be a live
        # attestation. Only when both fields are present --
        # a legacy record carries neither.
        if _issued is not None and _expires is not None \
                and _expires <= _issued:
            failures.append(
                f"attestation {i} expires at or before it is issued "
                f"(issued_at_ns {_issued}, expires_at_ns {_expires})")
            continue
        try:
            attester_bytes = bytes.fromhex(attester)
            suspect_bytes = bytes.fromhex(suspect)
            _att_pub = member_pubkeys[attester]
            # Roadmap 7: the record names its algorithm when
            # it carries one (the wire frame does); otherwise
            # the key length decides, as before.
            _alg = rec.get("algorithm")
            if _alg is None:
                _alg = il2_crypto.algorithm_for_key_length(len(_att_pub))
            if _alg is None:
                raise ValueError("attester key has an unknown length")
            canonical = peer_attestation_canonical(
                attester_bytes, suspect_bytes, kind, detail, _alg,
                issued_at_ns=_issued or 0,
                expires_at_ns=_expires or 0,
                attester_seq=_seq or 0)
            if _seq is not None:
                _seq_key = (attester, _seq)
                if _seq_key in seen_seqs \
                        and seen_seqs[_seq_key] != canonical:
                    failures.append(
                        f"attestation {i} reuses attester seq {_seq} "
                        "with different bytes than the earlier record")
                    continue
                seen_seqs[_seq_key] = canonical
            import base64 as _b64a
            _sig = _b64a.b64decode(sig, validate=True)
            ok, _reason = il2_crypto.verify_signature(
                _alg, _att_pub, canonical, _sig)
        except Exception as e:
            failures.append(f"attestation {i} does not verify: {e}")
            continue
        if ok:
            verified["attestations"] += 1
        else:
            failures.append(f"attestation {i} signature does not verify "
                            "under the attester's bundle pubkey")
    # 6. Cross-checks against the spine, when it is supplied.
    if leaves is not None:
        leaf_count = bundle.get("leaf_count")
        if isinstance(leaf_count, int) and not isinstance(leaf_count, bool):
            walked = membership_walk(leaves[:leaf_count])
            bundle_members = {e.get("node_id_hex"): e.get("public_key_sha256")
                              for e in members if isinstance(e, dict)}
            if walked["active"] != bundle_members:
                failures.append("bundle membership snapshot does not "
                                "match the spine walk at the bundle's "
                                "leaf_count")
            # Revocation completeness: distinct attesters per
            # suspect, against the covered revocation leaves.
            by_suspect: Dict[str, set] = {}
            for rec in bundle.get("attestations") or []:
                if isinstance(rec, dict):
                    by_suspect.setdefault(
                        rec.get("suspect_node_id_hex"), set()).add(
                        rec.get("attester_node_id_hex"))
            for leaf in leaves[:leaf_count]:
                if leaf.get("event") != "QUARANTINED" or \
                        leaf.get("breach") != "QUORUM_REVOCATION":
                    continue
                suspect = leaf.get("suspect_node_id")
                counted = leaf.get("attestations")
                if not isinstance(counted, int) or isinstance(counted, bool):
                    continue
                have = len(by_suspect.get(suspect, set()))
                if have < counted:
                    failures.append(
                        f"revocation of {suspect} counted {counted} "
                        f"attesters but the bundle carries {have}: "
                        "records were deleted after the threshold")
            # Attestation anchoring, roadmap 7 (locked decision
            # 6): each ATTESTATION_BATCH leaf anchors the
            # records it covers -- rebuild its Merkle root from
            # the supplied records, in the leaf's listed order,
            # and fail on a missing record or a root mismatch.
            # The batch leaf is NOT a governance event (no
            # EVENT_LEAF_FIELDS entry, no witness artifact):
            # it rides the checkpoint's TSA stamp and witness
            # quorum like any other leaf, and event_kind_of_leaf
            # returns None for it.
            _supplied = bundle.get("attestations") or []
            # The package's cut time, for the expiry
            # disclosure: the replay package's exported_at_unix
            # when present, else the newest TSA gen_time in the
            # bundle (TSA time bounds the anchor). Without
            # either, expiry cannot be judged -- disclose
            # nothing, fail nothing.
            _cut_ns: Optional[int] = None
            _exp = bundle.get("exported_at_unix")
            if isinstance(_exp, int) and not isinstance(_exp, bool):
                _cut_ns = _exp * 1_000_000_000
            else:
                _gen_times: List[int] = []
                _tokens = bundle.get("tsa_tokens")
                if isinstance(_tokens, dict):
                    for _tok in _tokens.get("tokens") or []:
                        if isinstance(_tok, dict):
                            _gt = _opt_int(_tok.get("gen_time_unix"))
                            if _gt is not None:
                                _gen_times.append(_gt)
                if _gen_times:
                    _cut_ns = max(_gen_times) * 1_000_000_000
            # The node's last-seen seq per attester (D4 export):
            # disclosure only, never a failure.
            _last_seen: Dict[str, int] = {}
            _seqs = bundle.get("attestation_seqs")
            if isinstance(_seqs, dict):
                for _att_hex, _last in _seqs.items():
                    _l = _opt_int(_last)
                    if isinstance(_att_hex, str) and _l is not None:
                        _last_seen[_att_hex] = _l
            for _i, _rec in enumerate(_supplied):
                if not isinstance(_rec, dict):
                    continue
                _exp_ns = _opt_int(_rec.get("expires_at_ns"))
                if _cut_ns is not None and _exp_ns is not None \
                        and _cut_ns > _exp_ns:
                    disclosed.append(
                        f"attestation {_i} (attester "
                        f"{_rec.get('attester_node_id_hex')} seq "
                        f"{_opt_int(_rec.get('attester_seq'))}) expired "
                        f"at the package cut time (expires_at_ns "
                        f"{_exp_ns} < cut {_cut_ns}); disclosed, not "
                        "failed")
                _att_hex = _rec.get("attester_node_id_hex")
                _sq = _opt_int(_rec.get("attester_seq"))
                # Corrected direction (integration fix): a record
                # at or below last-seen is the NORMAL case -- the
                # node processed it. The anomaly is a record the
                # node's seq state never saw: a seq above
                # last-seen, or an attester with no last-seen seq
                # in the package at all. Only judged when the
                # package carries seq state; legacy packages
                # without attestation_seqs disclose nothing here.
                if _sq is not None and isinstance(_att_hex, str) \
                        and _last_seen:
                    if _att_hex not in _last_seen:
                        disclosed.append(
                            f"attestation {_i} (attester {_att_hex} seq "
                            f"{_sq}) has no last-seen seq in the package: "
                            "the node never processed a frame from this "
                            "attester; disclosed, not failed")
                    elif _sq > _last_seen[_att_hex]:
                        disclosed.append(
                            f"attestation {_i} (attester {_att_hex} seq "
                            f"{_sq}) is above the node's last-seen seq "
                            f"{_last_seen[_att_hex]} for that attester "
                            "(the node never processed a frame this new); "
                            "disclosed, not failed")
            _batch = audit_attestation_batches(
                leaves[:leaf_count], _supplied, member_pubkeys)
            failures.extend(_batch["failures"])
            disclosed.extend(_batch["disclosed"])
            verified["attestation_batches"] = _batch["count"]
    status = "pass" if not failures else "fail"
    return {"status": status, "failures": failures, "verified": verified,
            "disclosed": disclosed}


SCOPE_TEMPLATE = (
    "This certificate states that, for node {node_id} over leaves [0, {n}): "
    "(1) the genesis manifest is quorum-signed and valid; "
    "(2) the epoch chain is append-only per RFC 6962 consistency proofs "
    "between signed checkpoints; "
    "(3) a random sample of {s} leaves, chosen by the auditor, is present "
    "in the tree and its recorded parameters satisfy k_t in (0, k_max], "
    "epsilon_t finite and > 0, and decision consistency; "
    "(4) the recorded decision sequence follows the grace protocol. "
    "Human overrides in the window: {o} (counted and attributed in "
    "the certificate; an override excuses exactly one retry of one "
    "incident and never exempts a policy block). "
    "No raw user input, prompt, or output was disclosed to the auditor."
)

LIMITS_TEMPLATE = (
    "This certificate does NOT prove that the recorded values are truthful: "
    "a node that logs false values consistently will pass. It certifies "
    "ledger integrity and recorded-parameter compliance, not ground-truth "
    "behaviour. Detection of violations present in fewer than {f:.0%} of "
    "leaves is probabilistic (bound {bound:.3f} for a sample of {s}), not "
    "certain. It covers only the leaves up to the signed tree head at "
    "audit time. An override excuses exactly one retry of one "
    "incident; it does not alter the recorded decision it names, and "
    "it never exempts a policy block. Jurisdiction-pack verdicts are "
    "per-article evaluations against the pack's stated checks; 'gap' "
    "means the overlay does not yet provide that evidence. A "
    "timestamp token proves a root existed BY the TSA's time, not AT "
    "it; a single colluding TSA can forge timestamps. With multiple "
    "TSAs the anchor time is bounded by the agreement of the signing "
    "authorities, a checkpoint carrying fewer than all tokens "
    "discloses its coverage, and a minority of colluding authorities "
    "cannot move the anchor time beyond the spread tolerance without "
    "the honest authorities' disagreement showing. An attestation "
    "proves a named signer signed a document with a given hash at a "
    "given time; it does not prove the document's contents are true, "
    "and an expired attestation is valid history, not current "
    "evidence. Heartbeat timestamps are the node's own claim "
    "of liveness (local clock, not TSA time). Key rotations "
    "and revocations recorded on the spine are verified at "
    "replay; a revocation of the active key refuses every later "
    "checkpoint until the node is re-keyed. A Rekor publication "
    "proves the node's signed witness payload is in the public "
    "log at the verified log index: the auditor recomputes the "
    "payload from the checkpoint head and its TSA receipts, "
    "verifies the node signature and the artifact hash, and "
    "verifies the inclusion proof. It proves the payload was "
    "published, not that the history behind it is true. It is "
    "not a legal compliance determination for any jurisdiction."
)


@dataclass
class Certificate:
    """A signed audit certificate. The signature covers every field
    except itself; verify_certificate() checks it standalone."""
    node_id: str
    genesis_hash: str
    policy_fingerprint: str
    first_leaf_count: int
    last_leaf_count: int
    first_root_b64: str
    last_root_b64: str
    sample_size: int
    sample_seed: int
    sampled_seqs: List[int]
    detection_bound: float
    bad_fraction_assumed: float
    checks: Dict[str, str]
    scope: str
    limits: str
    auditor_pubkey_b64: str
    override_count: int = 0
    override_officers: List[str] = field(default_factory=list)
    override_seqs: List[int] = field(default_factory=list)
    override_invalid: int = 0
    attestation_count: int = 0
    attestation_by_kind: Dict[str, int] = field(default_factory=dict)
    attestation_seqs: List[int] = field(default_factory=list)
    attestation_invalid: int = 0
    attestation_expired: int = 0
    heartbeat_count: int = 0
    heartbeat_max_gap: float = 0.0
    key_rotation_seqs: List[int] = field(default_factory=list)
    key_revocation_seqs: List[int] = field(default_factory=list)
    witness_count: int = 0
    witness_verified_seqs: List[int] = field(default_factory=list)
    witness_required: int = 0
    witness_quorum_seqs: List[int] = field(default_factory=list)
    witness_unwitnessed_seqs: List[int] = field(default_factory=list)
    governance_witness_count: int = 0
    governance_witnessed_seqs: List[int] = field(default_factory=list)
    governance_unwitnessed_seqs: List[int] = field(default_factory=list)
    # Super-checkpoints (Item 11): span heads verified, their
    # witness quorum, and complete spans with no super-head yet
    # (a backlog, disclosed -- not a failure).
    super_checkpoint_count: int = 0
    super_checkpoint_verified_seqs: List[int] = field(default_factory=list)
    super_checkpoint_quorum_seqs: List[int] = field(default_factory=list)
    super_checkpoint_uncovered_spans: List[List[int]] = field(default_factory=list)
    super_checkpoint_every: Optional[int] = None
    membership_count: int = 0
    membership_snapshot_seqs: List[int] = field(default_factory=list)
    # Signed operator authorization (spec
    # fleet_signed_operator_authorization_spec.md, D6): the
    # legacy single-sig operator leaves (counted, never failed
    # for being single-sig), the threshold in force for
    # multi-sig leaves (None when no operator enforcement), and
    # the configured operator set size.
    membership_legacy_operator_count: int = 0
    membership_operator_threshold: Optional[int] = None
    membership_operator_count: int = 0
    pack_id: str = ""
    pack_version: str = ""
    pack_fingerprint: str = ""
    article_verdicts: Dict[str, Any] = field(default_factory=dict)
    scope_pack_id: str = ""
    scope_pack_version: str = ""
    scope_pack_fingerprint: str = ""
    time_anchor: str = "skip"
    time_anchor_coverage: str = ""
    # The algorithm the auditor signed under; inside the signed
    # body, so flipping it breaks the signature.
    algorithm_id: str = "ed25519"
    signature_b64: str = ""

    def canonical(self) -> bytes:
        d = {k: v for k, v in self.__dict__.items() if k != "signature_b64"}
        return canonical_bytes(d)

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


def verify_certificate(cert: Dict[str, Any], auditor_pubkey: bytes) -> bool:
    """Standalone check: the certificate's signature verifies against
    the auditor's public key under the algorithm the certificate
    names (default ed25519), and its stated scope/limits are intact
    (they are part of the signed bytes)."""
    import base64 as _b64
    sig = cert.get("signature_b64", "")
    body = {k: v for k, v in cert.items() if k != "signature_b64"}
    try:
        sig_bytes = _b64.b64decode(sig, validate=True)
    except Exception:
        return False
    ok, _reason = il2_crypto.verify_signature(
        cert.get("algorithm_id"), auditor_pubkey,
        canonical_bytes(body), sig_bytes)
    return ok


@dataclass
class AuditReport:
    node_id: str
    passed: bool = False
    failures: List[str] = field(default_factory=list)
    checks: Dict[str, str] = field(default_factory=dict)
    sampled_seqs: List[int] = field(default_factory=list)
    sample_size: int = 0
    sample_seed: int = 0
    detection_bound_value: float = 0.0
    leaf_count: int = 0
    certificate: Optional[Dict[str, Any]] = None
    override_count: int = 0
    override_officers: List[str] = field(default_factory=list)
    override_seqs: List[int] = field(default_factory=list)
    override_invalid: int = 0
    attestation_count: int = 0
    attestation_by_kind: Dict[str, int] = field(default_factory=dict)
    attestation_seqs: List[int] = field(default_factory=list)
    attestation_invalid: int = 0
    attestation_expired: int = 0
    # Roadmap 7 Step 15: batch anchor leaves verified in the
    # replay, and their leaf seqs. (Not copied into the
    # Certificate as fields -- the checks dict and the scope
    # sentence carry the outcome into the signed body.)
    attestation_batch_count: int = 0
    attestation_batch_verified_seqs: List[int] = field(default_factory=list)
    # Roadmap 9 Step 16: pack activation timeline verified
    # in the replay, and the activation leaf seqs it
    # confirmed. (Not copied into the Certificate as fields
    # -- the checks dict carries the outcome into the signed
    # body, like Step 15.)
    pack_pipeline_activations: int = 0
    pack_pipeline_verified_seqs: List[int] = field(default_factory=list)
    # Roadmap 9 D3 Step 17: mismatch refusals recorded in
    # the replay, and the number of sessions bound to a
    # tenant. (Not copied into the Certificate as fields --
    # the checks dict and the scope sentence carry the
    # outcome into the signed body, like Steps 15/16.)
    tenant_binding_mismatch_count: int = 0
    tenant_binding_sessions: int = 0
    # Gap 1 Step 17: gateway-auth refusals recorded in the
    # replay. (Not copied into the Certificate as fields --
    # the checks dict and the scope sentence carry the outcome
    # into the signed body, like the mismatch count.)
    tenant_binding_gateway_rejection_count: int = 0
    # Gap 1 completion: the window enforcement recomputed from
    # the spine's startup leaves ("full"/"partial"/"none"),
    # and how many startup leaves were recorded. (Not copied
    # into the Certificate as fields — the checks dict and the
    # scope sentence carry the outcome into the signed body.)
    tenant_binding_gateway_enforced: str = "partial"
    tenant_binding_gateway_config_count: int = 0
    # Roadmap 9 D5: per-range jurisdiction verdicts, by
    # pack_id ({pack_id, pack_version, pack_fingerprint,
    # articles, ranges_evaluated}). Carried into the
    # certificate's scope sentence, like pack_id.
    jurisdiction_pack_verdicts: Dict[str, Any] = field(default_factory=dict)
    # Roadmap 9 D4 Step 18: filtered-export verification.
    # (Not copied into the Certificate as fields — the checks
    # dict and the scope sentence carry the outcome into the
    # signed body, like Steps 15–17.)
    filtered_tenant: str = ""
    filtered_included: int = 0
    filtered_omitted: int = 0
    filtered_omitted_by_tenant: Dict[str, int] = field(default_factory=dict)
    pack_id: str = ""
    pack_version: str = ""
    pack_fingerprint: str = ""
    article_verdicts: Dict[str, Any] = field(default_factory=dict)
    scope_pack_id: str = ""
    scope_pack_version: str = ""
    scope_pack_fingerprint: str = ""
    time_anchor: str = "skip"
    time_anchor_coverage: str = ""
    # Receipt tokens verified by the time-anchor step (trust
    # bundle, B3); 0 when no receipt tokens were supplied.
    time_anchor_receipt_tokens: int = 0
    # Trust bundle (spec fleet_trust_bundle_spec.md): whether the
    # audited package carried one, and whether its auditor pins
    # matched the auditor's live self-hash (None when no bundle
    # or no bundle pins -- a disclosure, never a failure).
    trust_bundle_present: bool = False
    trust_bundle_pins_match: Optional[bool] = None
    # Cold replay (Item 3) only: how the chain was anchored to an
    # independent view, and the fixed as-of time expiry was judged
    # against. These are NOT check keys -- the checks dict is
    # asserted exactly by test_il2_auditor.py.
    quorum_view: str = ""
    # The checkpoint seq (1-based, cut order) the quorum view
    # covered: 0 when the view is absent, or when it covers the
    # latest checkpoint. Only meaningful for "present-lagged".
    quorum_view_seq: int = 0
    cold_replay: bool = False
    as_of: int = 0
    as_of_source: str = ""
    quarantine_count: int = 0
    quarantine_manifests_verified: int = 0
    # Leaf shape the audited node records (Item 7): "python"
    # (k/epsilon/distance leaves) or "rust" (the sidecar's
    # boundary-governor leaves). The certificate scope
    # states it; the checks dict does not change shape.
    leaf_shape: str = "python"
    # Anti-entropy (Step 14, spec fleet_anti_entropy_spec.md):
    # SYNC leaves verified against the export's replicas, the
    # peers with a recorded fork (disclosed, never failed), and
    # the peers the package carries a replica of.
    sync_leaves: int = 0
    sync_verified_seqs: List[int] = field(default_factory=list)
    sync_forks: List[str] = field(default_factory=list)
    sync_replica_peers: List[str] = field(default_factory=list)
    # Signed operator authorization (spec
    # fleet_signed_operator_authorization_spec.md, D6): the
    # legacy single-sig operator leaves, the threshold in force
    # for multi-sig leaves, and the configured operator set
    # size. The certificate carries the same three fields.
    membership_legacy_operator_count: int = 0
    membership_operator_threshold: Optional[int] = None
    membership_operator_count: int = 0


class Auditor:
    """An external auditor. It holds: the genesis manifest, the
    fleet's quorum view of each node's latest checkpoint (never a
    root supplied by the node alone), and its own signing key.
    It never receives raw text: every object it handles is a leaf
    dict (numerical fields + hashes), a proof (hashes), a root, or
    a signature."""

    def __init__(self, auditor_priv: bytes, auditor_pub: bytes,
                 genesis: GenesisManifest, fleet: Fleet,
                 registry=None, attestation_registry=None) -> None:
        if not genesis.is_valid():
            raise ValueError("auditor requires a valid genesis manifest")
        self.genesis = genesis
        self.fleet = fleet
        self.registry = registry  # OfficerRegistry, or None: without it
        # override leaves cannot be verified and the audit fails
        # closed on any node that has them (see audit()).
        self.attestation_registry = attestation_registry  # SignerRegistry,
        # or None: without it attestation leaves cannot be verified
        # and the audit fails closed on any node that has them.
        self._priv = auditor_priv
        self.pubkey = auditor_pub
        import base64 as _b64
        self.pubkey_b64 = _b64.b64encode(auditor_pub).decode("ascii")
        self.genesis_hash = hashlib.sha256(genesis.canonical()).hexdigest()
        self.time_anchor_coverage: str = ""
        self.time_anchor_signers: List[str] = []
        # Checkpoint seqs (1-based, cut order) whose TSA token(s)
        # verified in the last verify_time_anchor() run. A seq is
        # recorded when its token verifies -- a backwards-time
        # failure is a chain failure, not a token failure, so the
        # seq still counts here and the failure is listed in the
        # audit's failures. The signed report reads this.
        self.time_anchor_verified_seqs: List[int] = []
        # Receipt tokens (tsa_tokens_by_seq) verified in the last
        # verify_time_anchor() run. Guards the silent-no-op trap:
        # a dual-stamped package must verify > 0 here.
        self.time_anchor_receipt_tokens: int = 0
        self.last_quorum_view: str = ""
        # The checkpoint seq a supplied quorum view claims to
        # cover (None = the view names no seq: the strict
        # latest-checkpoint behaviour). Set by _replay_audit
        # from the package's quorum_view.
        self.quorum_view_seq: Optional[int] = None
        # The checkpoint seq the last verify_epoch_chain run
        # found the view covering (0 = absent or latest).
        self.last_quorum_view_seq: int = 0

    # -- step 1: genesis & epoch trust --------------------------------
    def verify_epoch_chain(self, node: FleetNode,
                           key_schedule: Optional[Dict[str, Any]] = None,
                           require_quorum_view: bool = True) -> Tuple[bool, List[str]]:
        """Every checkpoint signature verifies; consecutive
        checkpoints are linked by RFC 6962 consistency proofs; the
        latest root matches the quorum's view of this node (a node
        showing the auditor a different root than it showed the
        fleet is caught here). With `key_schedule` (the lifecycle
        walk's output), each checkpoint verifies under the key in
        force at its leaf count instead of the node's single
        checkpoint key -- without it, a node that rotated its key
        would fail every post-rotation checkpoint here."""
        failures: List[str] = []
        cps = node.checkpoints
        if not cps:
            return False, ["node has no signed checkpoints"]
        # Shape first: a compromised node can sign any bytes it likes,
        # so a checkpoint with a valid signature but a malformed body
        # (leaf_count as a string, a root that is not 32 bytes) must
        # fail the chain check, never crash it. A malformed checkpoint
        # poisons the chain: fail fast with the shape failures.
        import base64 as _b64
        # Roadmap 9 D4: in a filtered view the leaf list is a
        # subset — checkpoint leaf counts are bounded by the
        # full spine size, and the leaf-derived consistency
        # recomputation below is skipped (Step 18 verifies the
        # carried proofs instead).
        _filtered = getattr(node, "filtered", None) is not None
        _bound = (node.total_leaves if _filtered else len(node.leaves))
        for i, cp in enumerate(cps):
            if not isinstance(cp, dict):
                failures.append(f"checkpoint {i} is not an object")
                continue
            if not isinstance(cp.get("epoch"), int) \
                    or isinstance(cp.get("epoch"), bool):
                failures.append(f"checkpoint {i} has a non-integer epoch")
            n_leaves = cp.get("leaf_count")
            if not isinstance(n_leaves, int) or isinstance(n_leaves, bool) \
                    or n_leaves < 0 or n_leaves > _bound:
                failures.append(
                    f"checkpoint {i} has an invalid leaf count: {n_leaves!r}")
            try:
                root = _b64.b64decode(cp.get("root", ""), validate=True)
                if len(root) != 32:
                    failures.append(
                        f"checkpoint {i} has a root that is not 32 bytes")
            except Exception:
                failures.append(f"checkpoint {i} has an undecodable root")
            if not isinstance(cp.get("signature_b64"), str):
                failures.append(f"checkpoint {i} has a non-string signature")
        if failures:
            return False, failures
        for cp in cps:
            if key_schedule is None:
                ok_sig = node.verify_checkpoint_sig(cp)
            else:
                ok_sig = self._verify_checkpoint_under_schedule(cp, key_schedule)
            if not ok_sig:
                failures.append(f"checkpoint epoch {cp['epoch']} signature invalid")
        for prev, cur in zip(cps, cps[1:]):
            if cur["leaf_count"] < prev["leaf_count"]:
                failures.append("checkpoint leaf count went backwards")
                continue
            if _filtered:
                # Step 18 verifies the carried consistency
                # proofs against the signed heads; the partial
                # leaf list cannot recompute them.
                continue
            proof = consistency_proof(
                node.leaf_hashes[:cur["leaf_count"]],
                prev["leaf_count"], cur["leaf_count"])
            if not verify_consistency(_b64.b64decode(prev["root"]),
                                      _b64.b64decode(cur["root"]),
                                      prev["leaf_count"], cur["leaf_count"],
                                      proof):
                failures.append(
                    f"consistency proof failed between leaf counts "
                    f"{prev['leaf_count']} and {cur['leaf_count']}")
        known = self.fleet.known_checkpoints.get(node.node_id)
        if known is not None:
            last = cps[-1]
            seq = self.quorum_view_seq
            if seq is not None:
                # The view names the checkpoint it covers
                # (1-based cut order). Witness rounds are
                # async, so the fleet's last accepted head
                # usually lags the newest cut: a view that
                # matches an earlier checkpoint is
                # "present-lagged", not a split view. It must
                # match THAT checkpoint, and the named seq
                # must be the one carrying the pair.
                self.last_quorum_view_seq = 0
                idx = seq - 1
                if idx < 0 or idx >= len(cps):
                    self.last_quorum_view = "mismatch"
                    failures.append(
                        f"quorum view names checkpoint {seq}, outside "
                        f"the exported range 1..{len(cps)}")
                else:
                    cp = cps[idx]
                    if (cp["leaf_count"],
                            _b64.b64decode(cp["root"])) != known:
                        self.last_quorum_view = "mismatch"
                        failures.append(
                            f"quorum view does not match checkpoint "
                            f"{seq} (split-view: node shows the auditor "
                            f"a different root than it showed the fleet)")
                    elif idx == len(cps) - 1:
                        self.last_quorum_view = "present"
                        self.last_quorum_view_seq = seq
                    else:
                        self.last_quorum_view = "present-lagged"
                        self.last_quorum_view_seq = seq
            elif (last["leaf_count"], _b64.b64decode(last["root"])) != known:
                self.last_quorum_view = "mismatch"
                failures.append("latest root does not match the quorum's view "
                                "(split-view: node shows the auditor a different "
                                "root than it showed the fleet)")
            else:
                self.last_quorum_view = "present"
        elif require_quorum_view:
            self.last_quorum_view = "absent"
            failures.append("no independent quorum view of this node; chain "
                            "anchored to node-supplied checkpoints only")
        else:
            # Cold replay without a supplied quorum view: the
            # split-view check cannot run, and failing every
            # single-node export would make replay useless. The
            # absence is recorded on the report (and disclosed in
            # the certificate scope), not failed -- the witness log
            # is the independent corroboration in the cold setting.
            self.last_quorum_view = "absent"
        # The latest head's root must equal the root recomputed
        # from the leaves it covers. The consistency proofs above
        # only link consecutive heads: with a single checkpoint
        # there is no pair, so without this check a tampered leaf
        # in a single-checkpoint package passes the replay — the
        # signature is still valid (the head is unchanged) and the
        # spot check verifies inclusion against the recomputed
        # root, not the signed one. One recomputation closes the
        # hole: the last root anchors the leaves, and the pairwise
        # proofs anchor every earlier head to it. Skipped for
        # filtered views (the partial leaf list cannot recompute
        # the root; Step 18 verifies the carried proofs instead).
        if not _filtered:
            last = cps[-1]
            recomputed = merkle_root(node.leaf_hashes[:last["leaf_count"]])
            if recomputed != _b64.b64decode(last["root"]):
                failures.append(
                    f"checkpoint epoch {last['epoch']} root does not match "
                    "the root recomputed from its covered leaves")
        return (not failures), failures

    def _verify_checkpoint_under_schedule(self, cp: Dict[str, Any],
                                          key_schedule: Dict[str, Any]) -> bool:
        """Verify one checkpoint's signature under the key the
        lifecycle walk says was in force at its leaf count. A
        checkpoint cut after the active key was revoked (key None)
        never verifies: the node must be re-keyed first."""
        key = _key_at(key_schedule["transitions"], cp["leaf_count"],
                      key_schedule["initial_pubkey"])
        if key is None:
            return False
        try:
            import base64 as _b64s
            _sig = _b64s.b64decode(cp.get("signature_b64", ""), validate=True)
        except Exception:
            return False
        ok, _reason = il2_crypto.verify_signature(
            cp.get("algorithm_id"), key,
            canonical_bytes({k: v for k, v in cp.items()
                             if k != "signature_b64"}), _sig)
        return ok

    def verify_time_anchor(self, node: FleetNode,
                           receipt_tokens_by_seq: Optional[Dict[int, Any]] = None
                           ) -> Tuple[str, List[str]]:
        """The time axis. Returns (status, failures) where status is
        "pass", "skip" or "fail". "skip" means the fleet configured
        no TSA: checkpoints are unanchored and their times are
        node-claimed -- a disclosed limitation, not a failure. "pass"
        means every checkpoint's token (single TSA) or token set
        (multi-TSA: at least the quorum threshold present, each
        token verified against its own authority, times agreeing
        within the spread) binds its root/leaf count/node and is
        non-decreasing in time across the chain, AND every receipt
        token recorded for the checkpoint (tsa_tokens_by_seq)
        verifies under its authority's cert (trust bundle, B3).
        The head carries only the primary token (the pinned head
        format); the fallback token lives only in the receipt, so
        without the receipt check its CMS signature is never
        verified. "fail" means a token is missing, invalid,
        transplanted, disagreeing, or running backwards. Sets
        self.time_anchor_coverage ("k/n" for multi-TSA, "1/1" for
        single, "" for skip), self.time_anchor_signers (the latest
        checkpoint's signing authorities) and
        self.time_anchor_receipt_tokens (receipt tokens verified)
        for the certificate's scope."""
        failures: List[str] = []
        self.time_anchor_coverage = ""
        self.time_anchor_signers = []
        self.time_anchor_verified_seqs = []
        self.time_anchor_receipt_tokens = 0

        def _anchor_certs(fleet_certs: List[bytes]) -> List[bytes]:
            """The cert set for a checkpoint's token: the fleet's TSA
            pubkeys plus the trust-bundle certs, deduped. A token is
            accepted if ANY cert in the set verifies it — a TSA may
            sign with several certs (the Sigstore staging TSA has
            two across its replicas), and a store's history may span
            authorities (the D4 store: mock-stamped history + a
            public-stamped head). This is the same "any" semantics
            the receipt check already uses."""
            seen: List[bytes] = []
            for c in list(fleet_certs) + list(
                    getattr(self, "_bundle_tsa_certs", []) or []):
                if isinstance(c, (bytes, bytearray)) and bytes(c) not in seen:
                    seen.append(bytes(c))
            return seen

        def _anchor_ok(cp: Dict[str, Any],
                       certs: List[bytes]) -> Tuple[bool, str, List[str]]:
            """Try each cert in the set for the checkpoint's primary
            token. Returns (ok, reason, signers)."""
            import base64 as _b64a
            last_reason = "no TSA configured"
            for cert in certs:
                ok, reason = verify_checkpoint_anchor(cp, cert)
                if ok:
                    return True, "", [
                        _b64a.b64encode(cert).decode("ascii")]
                last_reason = reason
            return False, last_reason, []

        def _receipt_failures(cp: Dict[str, Any], seq: int,
                              certs: List[bytes]) -> List[str]:
            toks = (receipt_tokens_by_seq or {}).get(seq)
            if not toks:
                return []
            if not isinstance(toks, list):
                return [f"checkpoint epoch {cp['epoch']}: receipt TSA "
                        "tokens are not a list"]
            try:
                root_bytes = bytes.fromhex(_head_root_hex(cp))
            except ValueError:
                return [f"checkpoint epoch {cp['epoch']}: checkpoint "
                        "root is not hex/base64"]
            out: List[str] = []
            for i, tok in enumerate(toks):
                if not isinstance(tok, dict):
                    out.append(f"checkpoint epoch {cp['epoch']}: receipt "
                               f"TSA token {i} is not an object")
                    continue
                # A receipt token is accepted if ANY cert in the set
                # verifies it (a TSA may sign with several certs; the
                # positional slot mapping assumed one cert per slot,
                # which a cert SET breaks). The token still binds to
                # this checkpoint by its DER imprint == root.
                if isinstance(tok.get("token_der_b64"), str) and (
                        tok.get("kind") == "rfc3161"
                        or isinstance(tok.get("gen_time_unix"), int)):
                    # RFC 3161 token: the Python fleet's shape
                    # (kind + gen_time + node_id + leaf_count) or
                    # the Rust receipt shape (token_der_b64 +
                    # gen_time_unix only -- the FailoverClient's
                    # per-authority record carries no node/leaf
                    # fields). The adapted token carries the fleet
                    # fields only when the token itself carries
                    # them, and the expectations are passed only
                    # then: a token that does not name a node
                    # cannot be checked against one. What still
                    # binds it to this checkpoint is the DER
                    # imprint (must equal the checkpoint root)
                    # and the CMS signature (must verify under
                    # the authority's cert).
                    gen = tok.get("gen_time")
                    if not isinstance(gen, int) or isinstance(gen, bool):
                        gen = tok.get("gen_time_unix")
                    adapted = {"kind": "rfc3161",
                               "token_der_b64": tok["token_der_b64"],
                               "gen_time": gen}
                    for _k in ("node_id", "leaf_count", "imprint_hex",
                               "merkle_root", "serial"):
                        if tok.get(_k) is not None:
                            adapted[_k] = tok[_k]
                    from il2_anchoring import verify_rfc3161_token as _vrfc
                    ok = any(
                        _vrfc(adapted, cert, expected_root=root_bytes,
                              expected_node_id=cp.get("node_id")
                              if "node_id" in adapted else None,
                              expected_leaf_count=cp.get("leaf_count")
                              if "leaf_count" in adapted else None)
                        for cert in certs)
                elif tok.get("status") == "GRANTED" \
                        and "tst_signature" in tok:
                    # IL2 mock token: the slot anchor is the TSA's
                    # Ed25519 public key, as in verify_checkpoint_anchors.
                    from il2_fleet import IL2TimeStamper as _Stamper
                    ok = any(
                        _Stamper.verify_timestamp_token(
                            tok, cert, expected_root=root_bytes,
                            expected_node_id=cp.get("node_id"))
                        for cert in certs)
                else:
                    out.append(f"checkpoint epoch {cp['epoch']}: receipt "
                               f"TSA token {i} is malformed")
                    continue
                if ok:
                    self.time_anchor_receipt_tokens += 1
                else:
                    out.append(f"checkpoint epoch {cp['epoch']}: receipt "
                               f"TSA token {i} does not verify under its "
                               "authority")
            return out

        multi = getattr(self.fleet, "multi_tsa", None)
        if multi is not None:
            pubkeys = self.fleet.multi_tsa_pubkeys
            threshold = self.fleet.multi_tsa_threshold
            cps = node.checkpoints
            if not cps:
                return "fail", ["node has no signed checkpoints"]
            prev_time: Optional[int] = None
            min_valid = len(pubkeys)
            for _i, cp in enumerate(cps):
                if isinstance(cp.get("timestamp_tokens"), list):
                    ok, reason, valid, signers = verify_checkpoint_anchors(
                        cp, pubkeys, threshold)
                else:
                    # Rust heads carry only the primary token (the
                    # pinned head format). The token is accepted if
                    # ANY cert in the set verifies it (a TSA may
                    # sign with several certs; a store's history
                    # may span authorities) — the remaining slots
                    # are checked from the receipt tokens below.
                    certs = _anchor_certs(pubkeys)
                    ok, reason, signers = _anchor_ok(cp, certs)
                    valid = 1 if ok else 0
                if not ok:
                    failures.append(
                        f"checkpoint epoch {cp['epoch']}: {reason}")
                    continue
                failures.extend(_receipt_failures(cp, _i + 1,
                                                  _anchor_certs(pubkeys)))
                self.time_anchor_verified_seqs.append(_i + 1)
                min_valid = min(min_valid, valid)
                self.time_anchor_signers = signers
                token_time = checkpoint_anchor_time(cp)
                if prev_time is not None and token_time < prev_time:
                    failures.append(
                        f"checkpoint epoch {cp['epoch']}: timestamp token "
                        "time went backwards")
                prev_time = token_time
            self.time_anchor_coverage = f"{min_valid}/{len(pubkeys)}"
            return ("pass" if not failures else "fail"), failures
        tsa_pubkey = self.fleet.tsa_pubkey
        if tsa_pubkey is None and not getattr(self, "_bundle_tsa_certs", []):
            return "skip", ["no TSA configured; checkpoints are unanchored"]
        cps = node.checkpoints
        if not cps:
            return "fail", ["node has no signed checkpoints"]
        prev_time = None
        for _i, cp in enumerate(cps):
            certs = _anchor_certs(
                [tsa_pubkey] if tsa_pubkey is not None else [])
            ok, reason, _signers = _anchor_ok(cp, certs)
            if not ok:
                failures.append(
                    f"checkpoint epoch {cp['epoch']}: {reason}")
                continue
            failures.extend(_receipt_failures(cp, _i + 1, certs))
            self.time_anchor_verified_seqs.append(_i + 1)
            token_time = cp["timestamp_token"]["unixtime"]
            if prev_time is not None and token_time < prev_time:
                failures.append(
                    f"checkpoint epoch {cp['epoch']}: timestamp token time "
                    "went backwards")
            prev_time = token_time
        self.time_anchor_coverage = "1/1"
        return ("pass" if not failures else "fail"), failures

    # -- step 3: auditor-chosen random spot-check ----------------------
    def _sample_seqs(self, node_id: str, n: int, sample_size: int,
                     seed: Optional[int]) -> Tuple[List[int], int]:
        """The sample is chosen by the AUDITOR, from a fresh random
        seed drawn at audit time -- after the fresh tree head is cut
        (see audit()), so the node committed its spine before it
        could know what will be sampled. The old derivation (auditor
        key + node id + leaf count) was predictable to the node: all
        three inputs are known to it, so a compromised node could
        falsify exactly the leaves outside the sample. The seed is
        recorded on the certificate, so anyone can recompute the
        sample from it; passing an explicit seed reproduces an
        earlier audit exactly."""
        if seed is None:
            seed = random.SystemRandom().randrange(2 ** 63)
        k = min(sample_size, n)
        seqs = sorted(random.Random(seed).sample(range(n), k)) if k else []
        return seqs, seed

    def spot_check(self, node: FleetNode, sample_size: int = 300,
                   seed: Optional[int] = None,
                   seqs: Optional[List[int]] = None) -> Tuple[bool, List[str], List[int], int]:
        """For each sampled leaf: verify inclusion against the signed
        tree head, then inspect its recorded parameters. `seqs`
        overrides the random sample (tests only); production callers
        leave it unset so the auditor picks. Returns
        (ok, failures, sampled seqs, seed used)."""
        failures: List[str] = []
        n = len(node.leaves)
        if n == 0:
            return False, ["node has no leaves"], [], 0
        if seqs is None:
            seqs, seed = self._sample_seqs(node.node_id, n, sample_size, seed)
        else:
            seed = seed if seed is not None else 0
        # Roadmap 9 D4: in a filtered view the sampled seqs
        # are POSITIONS into the included list; inspect_leaf
        # verifies each sampled leaf from its carried inclusion
        # proof (Step 18 already verified every included leaf)
        # and reports the leaf's true seq. The sample covers
        # only included leaves — the certificate's filtered
        # scope sentence says so.
        if getattr(node, "filtered", None) is not None:
            true_seqs: List[int] = []
            for pos in seqs:
                leaf = node.leaves[pos]
                true_seq = leaf.get("seq")
                true_seqs.append(
                    true_seq if isinstance(true_seq, int)
                    and not isinstance(true_seq, bool) else pos)
                ok, leaf_failures = self.fleet.inspect_leaf(node, pos)
                if not ok:
                    failures.extend(
                        f"leaf {true_seqs[-1]}: {f}"
                        for f in leaf_failures)
            return (not failures), failures, true_seqs, seed
        root = node.root()
        for seq in seqs:
            leaf = node.leaves[seq]
            proof = node.inclusion_proof(seq)
            if not verify_inclusion(leaf_hash(canonical_bytes(leaf)), seq,
                                    n, proof, root):
                failures.append(f"leaf {seq}: inclusion proof failed")
                continue
            ok, leaf_failures = self.fleet.inspect_leaf(node, seq)
            if not ok:
                failures.extend(f"leaf {seq}: {f}" for f in leaf_failures)
        return (not failures), failures, seqs, seed

    # -- step 4 (sequence part): grace-protocol replay -----------------
    def validate_grace_sequence(self, node: FleetNode,
                                now: Optional[float] = None) -> Tuple[bool, List[str]]:
        """Replay the recorded decision sequence against the grace
        protocol: FLAG increments grace, ALLOW decays it, TRIP only
        after max_grace breaches, POLICY_BLOCK always DENYs without
        touching grace. Sequence numbers must be contiguous and the
        node id consistent. This validates the RECORD's internal
        consistency -- a node that logs a false but self-consistent
        sequence still passes, and that limit is stated on the
        certificate.

        HUMAN_OVERRIDE leaves: a verified override excuses exactly
        one later breach leaf with the same input_hash (the retry of
        the incident it names). The retry leaf must record ALLOW;
        anything else is a failure. An override never excuses a
        POLICY_BLOCK. Verification of the overrides themselves
        (signature, target, revocation) happens in audit(), which
        holds the officer registry; this replay only consumes
        overrides audit() has already verified."""
        if getattr(node, "leaf_shape", "python") == "rust":
            return self._validate_rust_grace_sequence(node, now)
        failures: List[str] = []
        grace = 0
        exemptions: Dict[str, int] = {}  # input_hash -> override seq
        consumed: set = set()
        valid_overrides: Dict[int, Dict[str, Any]] = {}
        if self.registry is not None:
            valid_overrides = audit_overrides(
                node.leaves, self.registry, now=now).get("valid_by_seq", {})
        # Roadmap 9 D4: in a filtered view leaf seqs are
        # sparse — the contiguity check is a full-spine
        # property and is skipped there; verdicts name the
        # leaf's true seq either way. Per-session grace is
        # sound on the filtered subset because a tenant's
        # sessions are fully included.
        filtered = getattr(node, "filtered", None) is not None
        for pos, leaf in enumerate(node.leaves):
            seq = _leaf_seq(leaf, pos)
            if not filtered and leaf.get("seq") is not None \
                    and leaf.get("seq") != pos:
                failures.append(
                    f"leaf {pos}: sequence number {leaf.get('seq')} "
                    "out of order")
            if leaf.get("node_id") != node.node_id:
                failures.append(f"leaf {seq}: node id mismatch")
            if leaf.get("event") == "HUMAN_OVERRIDE":
                if seq in valid_overrides:
                    exemptions[valid_overrides[seq]["body"]["input_hash"]] = seq
                continue
            if leaf.get("event") != "DECISION":
                continue
            decision = leaf.get("decision")
            breach = leaf.get("breach")
            dist = leaf.get("distance")
            eps = leaf.get("epsilon")
            if breach == "POLICY_BLOCK":
                if decision != "DENY":
                    failures.append(f"leaf {seq}: POLICY_BLOCK but decision {decision}")
                continue
            if isinstance(dist, (int, float)) and isinstance(eps, (int, float)) \
                    and dist > eps:
                in_hash = leaf.get("input_hash")
                if in_hash in exemptions and in_hash not in consumed:
                    consumed.add(in_hash)
                    if decision != "ALLOW":
                        failures.append(
                            f"leaf {seq}: exempted by override "
                            f"{exemptions[in_hash]} but decision {decision}")
                    continue
                grace += 1
                if grace >= node.max_grace:
                    if not (decision == "DENY" and breach == "TRIP"):
                        failures.append(
                            f"leaf {seq}: grace reached {node.max_grace} but no TRIP "
                            f"(decision {decision}, breach {breach})")
                    grace = 0
                else:
                    if decision != "FLAG":
                        failures.append(
                            f"leaf {seq}: breach at grace {grace} but decision {decision}")
            else:
                grace = max(0, grace - 1)
                if decision != "ALLOW":
                    failures.append(
                        f"leaf {seq}: within epsilon but decision {decision}")
        return (not failures), failures

    def _validate_rust_grace_sequence(self, node: FleetNode,
                                     now: Optional[float] = None
                                     ) -> Tuple[bool, List[str]]:
        """Replay the recorded Rust decision sequence against the
        sidecar's per-session grace protocol (Item 7). The Rust
        governor keeps one grace counter per session_id (not one
        per node), and its trip shape is decision "TRIP" with the
        breach kind — not the Python "DENY"/"TRIP" pair. The walk
        uses the recorded `breach` + `grace` fields (the sidecar
        records no distance to recompute from) and requires the
        recorded grace on every DECISION leaf to equal the
        expected post-transition value exactly. A valid
        HUMAN_OVERRIDE leaf releases its session (grace 0,
        un-quarantined), mirroring the sidecar's release_session.
        One verified override excuses the whole retry it names,
        mirroring the sidecar governor's exemption (keyed by
        (input_hash, breach), bound to the first retry request,
        honoured for every breaching chunk of that request until
        expiry): the exemption covers every OVERRIDDEN leaf with
        the override's input_hash and exempt_breach kind in the
        session bound at the first honoured leaf, and is spent
        when the retry stream's MARKED leaf closes it. A leaf
        naming an unverified override, a different breach kind,
        a second session, a spent override, or a mismatched
        override_ref fails closed. Clean chunks inside the retry
        stream do not end the exemption (the sidecar honours the
        exemption for every breaching chunk of the bound request
        regardless of intervening clean chunks).
        Same limit as the Python path: this validates the
        record's internal consistency, not the truth of the
        recorded breach flags."""
        failures: List[str] = []
        grace: Dict[str, int] = {}
        quarantined: set = set()
        exemptions: Dict[str, int] = {}  # input_hash -> override seq
        exempt_breach: Dict[str, str] = {}  # input_hash -> breach kind the override exempts
        bound_session: Dict[str, str] = {}  # input_hash -> session bound at first honoured leaf
        spent: set = set()  # input_hashes whose retry stream is marked complete
        covered: Dict[str, set] = {}  # input_hash -> seqs of honoured overridden leaves
        valid_overrides: Dict[int, Dict[str, Any]] = {}
        if self.registry is not None:
            valid_overrides = audit_overrides(
                node.leaves, self.registry, now=now).get("valid_by_seq", {})
        # Roadmap 9 D4: in a filtered view leaf seqs are
        # sparse — the contiguity check is a full-spine
        # property and is skipped there; verdicts name the
        # leaf's true seq either way. Per-session grace is
        # sound on the filtered subset because a tenant's
        # sessions are fully included.
        filtered = getattr(node, "filtered", None) is not None
        for pos, leaf in enumerate(node.leaves):
            seq = _leaf_seq(leaf, pos)
            if not filtered and leaf.get("seq") is not None \
                    and leaf.get("seq") != pos:
                failures.append(
                    f"leaf {pos}: sequence number {leaf.get('seq')} "
                    "out of order")
            if leaf.get("node_id") != node.node_id:
                failures.append(f"leaf {seq}: node id mismatch")
            if leaf.get("event") == "HUMAN_OVERRIDE":
                if seq in valid_overrides:
                    body = valid_overrides[seq].get("body", {})
                    in_hash = body.get("input_hash")
                    if isinstance(in_hash, str):
                        exemptions[in_hash] = seq
                        exempt_breach[in_hash] = body.get("exempt_breach")
                    session = leaf.get("session_id")
                    if isinstance(session, str):
                        grace[session] = 0
                        quarantined.discard(session)
                continue
            if leaf.get("event") == "MARKED":
                # A MARKED leaf closes the decision stream it
                # lists: an override whose honoured overridden
                # leaves are covered by it is spent — a later
                # stream reusing the session cannot claim the
                # same override (the sidecar binds the exemption
                # to one retry request). Spending only ever
                # makes later leaves fail, never pass.
                marked = leaf.get("decision_seqs")
                if isinstance(marked, list):
                    marked_set = set(marked)
                    for in_hash, seqs in list(covered.items()):
                        if seqs & marked_set:
                            if leaf.get("session_id") is None \
                                    or leaf.get("session_id") == bound_session.get(in_hash):
                                spent.add(in_hash)
                continue
            if leaf.get("event") != "DECISION":
                continue
            session = leaf.get("session_id")
            if not isinstance(session, str):
                failures.append(f"leaf {seq}: rust decision leaf has no session_id")
                continue
            decision = leaf.get("decision")
            breach = leaf.get("breach")
            recorded = leaf.get("grace")
            expected = grace.get(session, 0)
            if session in quarantined:
                if decision != "DENY" or breach != "SESSION_QUARANTINED":
                    failures.append(
                        f"leaf {seq}: session {session} is quarantined but "
                        f"decision {decision} / breach {breach}")
                if recorded != node.max_grace:
                    failures.append(
                        f"leaf {seq}: quarantined session grace {recorded} "
                        f"!= {node.max_grace}")
                continue
            if breach == "POLICY_BLOCK":
                if decision != "DENY":
                    failures.append(f"leaf {seq}: POLICY_BLOCK but decision {decision}")
                if recorded != expected:
                    failures.append(
                        f"leaf {seq}: grace {recorded} != expected {expected} "
                        "(policy block leaves grace unchanged)")
                continue
            if breach == "SESSION_QUARANTINED":
                failures.append(
                    f"leaf {seq}: SESSION_QUARANTINED for a session that is "
                    "not quarantined")
                continue
            if isinstance(breach, str) and breach.startswith("OVERRIDDEN:"):
                in_hash = leaf.get("input_hash")
                kind = breach[len("OVERRIDDEN:"):]
                reason = None
                if in_hash not in exemptions:
                    reason = (f"leaf {seq}: overridden breach names "
                              "no verified override")
                elif kind != exempt_breach.get(in_hash):
                    reason = (f"leaf {seq}: overridden breach {kind} is "
                              f"outside override {exemptions[in_hash]} "
                              f"(exempts {exempt_breach.get(in_hash)})")
                elif in_hash in spent:
                    reason = (f"leaf {seq}: overridden breach names "
                              f"override {exemptions[in_hash]}, already spent "
                              "(retry complete)")
                else:
                    ref = leaf.get("override_ref")
                    if ref is not None and (not isinstance(ref, int)
                                            or isinstance(ref, bool)):
                        reason = (f"leaf {seq}: overridden breach "
                                  "override_ref is not an integer")
                    elif isinstance(ref, int) and ref != exemptions[in_hash]:
                        reason = (f"leaf {seq}: overridden breach override_ref "
                                  f"{ref} does not name the verified override "
                                  f"{exemptions[in_hash]} for its input_hash")
                    elif in_hash in bound_session \
                            and bound_session[in_hash] != session:
                        reason = (f"leaf {seq}: overridden breach names "
                                  f"override {exemptions[in_hash]}, already "
                                  f"bound to session {bound_session[in_hash]}")
                if reason is not None:
                    failures.append(reason)
                else:
                    bound_session.setdefault(in_hash, session)
                    covered.setdefault(in_hash, set()).add(seq)
                    if decision != "ALLOW":
                        failures.append(
                            f"leaf {seq}: exempted by override "
                            f"{exemptions[in_hash]} but decision {decision}")
                    if recorded != expected:
                        failures.append(
                            f"leaf {seq}: grace {recorded} != expected {expected} "
                            "(overridden breach leaves grace unchanged)")
                continue
            if breach is None:
                expected = max(0, expected - 1)
                if decision != "ALLOW":
                    failures.append(f"leaf {seq}: clean chunk but decision {decision}")
                if recorded != expected:
                    failures.append(f"leaf {seq}: grace {recorded} != expected {expected}")
                grace[session] = expected
                continue
            expected += 1
            if expected >= node.max_grace:
                if decision != "TRIP":
                    failures.append(
                        f"leaf {seq}: grace reached {node.max_grace} but "
                        f"decision {decision} (not TRIP)")
                if recorded != node.max_grace:
                    failures.append(
                        f"leaf {seq}: grace {recorded} != {node.max_grace} at trip")
                grace[session] = node.max_grace
                quarantined.add(session)
            else:
                if decision != "FLAG":
                    failures.append(
                        f"leaf {seq}: breach at grace {expected} but decision {decision}")
                if recorded != expected:
                    failures.append(f"leaf {seq}: grace {recorded} != expected {expected}")
                grace[session] = expected
        return (not failures), failures

    # -- the full loop ---------------------------------------------------
    def audit(self, node_id: str, sample_size: int = 300,
              seed: Optional[int] = None,
              pack: Optional[Dict[str, Any]] = None,
              scope_pack: Optional[Dict[str, Any]] = None,
              witness_receipts: Optional[Dict[int, Dict[str, Any]]] = None,
              rekor_base: Optional[str] = None,
              rekor_fetcher=None,
              s3_fetcher=None,
              witness_tsa_tokens: Optional[Dict[int, List[Any]]] = None,
              cold: bool = False,
              as_of: Optional[int] = None,
              membership_attestations: Optional[List[Dict[str, Any]]] = None,
              quarantine_manifests: Optional[List[Dict[str, Any]]] = None,
              membership_operator_pubkeys: Optional[Dict[str, Any]] = None,
              operator_threshold: Optional[int] = None,
              event_receipts: Optional[Dict[str, Dict[str, Any]]] = None,
              super_checkpoints: Optional[List[Dict[str, Any]]] = None,
              super_receipts: Optional[Dict[int, Dict[str, Any]]] = None,
              super_tsa_tokens_by_seq: Optional[Dict[int, List[Any]]] = None,
              super_every: Optional[int] = None,
              attestation_records: Optional[List[Dict[str, Any]]] = None,
              trust_bundle: Optional[Dict[str, Any]] = None) -> AuditReport:
        """Run the four-step loop. The auditor first demands a fresh
        signed tree head (so leaves recorded after the last checkpoint
        are covered), then verifies the chain, the spot-check sample,
        and the grace replay. A passing audit issues a signed
        certificate; a failing audit issues no certificate. When a
        jurisdiction pack is supplied, it is verified against the
        genesis operator quorum and the ledger is evaluated against
        it article by article; the certificate names the pack version
        and carries the per-article verdicts. When a scope pack is
        supplied, the same quorum rule verifies the signed scope
        rules and the audit asserts the node activated that pack;
        a node with SCOPE_GATE leaves and no scope pack fails
        closed, because the rules those leaves were written under
        cannot be verified. With cold=True (replay mode) the audit
        runs against the RECORDED checkpoints instead: no fresh head
        is cut, trailing uncovered leaves fail closed, and a missing
        quorum view is disclosed rather than failed (see
        verify_epoch_chain). `as_of` fixes the wall-clock time
        expiry is judged against; None means wall clock (live)."""
        # Per-audit state: a report signed after this audit
        # must not carry the previous audit's TSA seqs. (The
        # TSA step resets this too, but an audit can return
        # before reaching it.)
        self.time_anchor_verified_seqs = []
        # Trust-bundle TSA certs (B8): the package's own cert set.
        # A TSA may sign with several certs (the Sigstore staging
        # TSA has two across its replicas), and a store's history
        # may span authorities (the D4 store: mock-stamped history
        # + a public-stamped head). verify_time_anchor tries each
        # cert in this set (plus the fleet's own TSA pubkeys) for
        # a checkpoint's token and accepts it if ANY cert verifies
        # — the same "any" semantics the receipt check already
        # uses. This is a cert SET, not a single anchor.
        self._bundle_tsa_certs: List[bytes] = []
        if isinstance(trust_bundle, dict):
            import base64 as _b64t
            for _c in trust_bundle.get("tsa_certs_b64") or []:
                if isinstance(_c, dict) and isinstance(
                        _c.get("cert_der_b64"), str):
                    try:
                        self._bundle_tsa_certs.append(
                            _b64t.b64decode(_c["cert_der_b64"],
                                            validate=True))
                    except Exception:
                        pass
        node = self.fleet.nodes.get(node_id)
        if node is None:
            return AuditReport(node_id=node_id, passed=False,
                               failures=["unknown node"])
        report = AuditReport(node_id=node_id)
        report.leaf_shape = getattr(node, "leaf_shape", "python")
        report.cold_replay = cold
        report.as_of = as_of if as_of is not None else 0
        if cold:
            # Cold replay: no node to cut a fresh head from, and no
            # TSA to stamp one. Audit the last RECORDED checkpoint.
            # Trailing leaves fail closed: a certificate over a
            # package with uncovered leaves would silently exclude
            # recent history. The builder cuts first, so a
            # well-formed package never hits this.
            cp = node.checkpoints[-1] if node.checkpoints else None
            if cp is None:
                report.failures.append("node has no recorded checkpoints")
                report.checks["epoch_trust"] = "fail"
                return report
            # Roadmap 9 D4: in a filtered view the leaf
            # list is a subset — coverage is judged on the full
            # spine size, not the included count.
            _covered = (node.total_leaves
                        if getattr(node, "filtered", None) is not None
                        else len(node.leaves))
            if _covered > cp["leaf_count"]:
                n = _covered - cp["leaf_count"]
                report.failures.append(
                    f"{n} leaf(ves) after the last checkpoint are not "
                    "covered by any checkpoint; cut a checkpoint "
                    "before exporting")
                report.checks["epoch_trust"] = "fail"
                return report
        else:
            try:
                cp = node.checkpoint(force=True)
            except AnchorError as e:
                # The TSA is down or refusing: no fresh anchored tree head
                # can be cut. Fail closed -- an audit that proceeded on a
                # stale or unanchored head would certify a state the TSA
                # never saw.
                report.failures.append(f"checkpoint anchoring failed: {e}")
                report.checks["epoch_trust"] = "fail"
                report.time_anchor = "fail"
                report.checks["time_anchor"] = "fail"
                return report
            if cp is None:
                report.failures.append("node has no leaves to audit")
                report.checks["epoch_trust"] = "fail"
                return report
        # Key lifecycle (gap 9) first: its schedule tells Step 1
        # which key each checkpoint was cut under. The walk starts
        # at the key the node JOINED with, not its current key --
        # after a rotation the current key is the incoming one.
        # A bad rotation fails both this check and epoch trust --
        # the schedule excludes it, so post-rotation checkpoints
        # verify under the old key and fail there too (consistent,
        # fail-closed).
        initial_pubkey = getattr(node, "initial_checkpoint_pubkey",
                                node.checkpoint_pubkey)
        lifecycle = audit_key_lifecycle(node.leaves, node.checkpoints,
                                        initial_pubkey)
        # Step 1+2: genesis/epoch trust + chronological continuity.
        ok, fails = self.verify_epoch_chain(
            node, key_schedule=lifecycle, require_quorum_view=not cold)
        report.quorum_view = self.last_quorum_view
        report.quorum_view_seq = self.last_quorum_view_seq
        report.checks["epoch_trust"] = "pass" if ok else "fail"
        report.failures.extend(fails)
        # Step 2b: the time axis -- every checkpoint's TSA token(s).
        status, fails = self.verify_time_anchor(
            node, receipt_tokens_by_seq=witness_tsa_tokens)
        report.time_anchor = status
        report.time_anchor_coverage = self.time_anchor_coverage
        report.time_anchor_receipt_tokens = self.time_anchor_receipt_tokens
        report.checks["time_anchor"] = status
        if status == "fail":
            report.failures.extend(fails)
        # Trust bundle (spec fleet_trust_bundle_spec.md): whether
        # the package carried one, and whether its auditor pins
        # agree with the auditor that ran (disclosed, never
        # failed -- the pins are provenance, and the verifier's
        # real check is recomputing the hashes of the auditor
        # code they ran against the trust-boundary doc).
        if trust_bundle is not None:
            report.trust_bundle_present = True
            bundle_pins = trust_bundle.get("auditor_pins") or {}
            if bundle_pins:
                live_pins = auditor_pins()
                report.trust_bundle_pins_match = all(
                    live_pins.get(f) == p
                    for f, p in bundle_pins.items())
        # Step 3: randomised spot-check (auditor-chosen sample).
        ok, fails, seqs, used_seed = self.spot_check(
            node, sample_size=sample_size, seed=seed)
        report.sampled_seqs = seqs
        report.sample_size = len(seqs)
        report.sample_seed = used_seed
        report.detection_bound_value = detection_bound(len(seqs))
        report.checks["spot_check"] = "pass" if ok else "fail"
        report.failures.extend(fails)
        # Step 4: per-leaf invariants are inside spot_check; the
        # sequence replay covers the grace protocol over all leaves.
        ok, fails = self.validate_grace_sequence(node, now=as_of)
        report.checks["grace_sequence"] = "pass" if ok else "fail"
        report.failures.extend(fails)
        # Step 5: human overrides -- verified and disclosed, never
        # hidden. Without the officer registry the auditor cannot
        # verify override signatures, so any node carrying override
        # leaves fails closed.
        n_overrides = sum(1 for leaf in node.leaves
                          if leaf.get("event") == "HUMAN_OVERRIDE")
        if self.registry is None:
            if n_overrides:
                report.checks["human_overrides"] = "fail"
                report.failures.append(
                    f"node has {n_overrides} override leaf(ves) but no "
                    "officer registry was supplied; overrides cannot be verified")
            else:
                report.checks["human_overrides"] = "pass"
        else:
            disclosure = audit_overrides(node.leaves, self.registry,
                                         now=as_of)
            report.override_count = disclosure["count"]
            report.override_officers = sorted(disclosure["by_officer"])
            report.override_seqs = disclosure["override_seqs"]
            report.override_invalid = len(disclosure["invalid"])
            if disclosure["invalid"]:
                report.checks["human_overrides"] = "fail"
                report.failures.extend(
                    f"override leaf {inv['seq']}: {inv['reason']}"
                    for inv in disclosure["invalid"])
            else:
                report.checks["human_overrides"] = "pass"
        # Step 5b: attestations -- verified and disclosed, never
        # hidden. Without the signer registry the auditor cannot
        # verify attestation signatures, so any node carrying
        # attestation leaves fails closed. (The grace replay in
        # step 4 already skips non-DECISION events, so attestation
        # leaves never disturb it.)
        from il2_attestations import ATTESTATION_KINDS as _ATTEST_KINDS
        n_attestations = sum(
            1 for leaf in node.leaves
            if leaf.get("event") in _ATTEST_KINDS)
        if self.attestation_registry is None:
            if n_attestations:
                report.checks["attestations"] = "fail"
                report.failures.append(
                    f"node has {n_attestations} attestation leaf(ves) but no "
                    "signer registry was supplied; attestations cannot be verified")
            else:
                report.checks["attestations"] = "pass"
        else:
            att_disclosure = audit_attestations(
                node.leaves, self.attestation_registry, now=as_of)
            report.attestation_count = att_disclosure["count"]
            report.attestation_by_kind = dict(att_disclosure["by_kind"])
            report.attestation_seqs = att_disclosure["attestation_seqs"]
            report.attestation_invalid = len(att_disclosure["invalid"])
            report.attestation_expired = att_disclosure["expired_historical"]
            if att_disclosure["invalid"]:
                report.checks["attestations"] = "fail"
                report.failures.extend(
                    f"attestation leaf {inv['seq']}: {inv['reason']}"
                    for inv in att_disclosure["invalid"])
            else:
                report.checks["attestations"] = "pass"
        # Step 6: jurisdiction pack -- the pack is data, and its
        # authority is the genesis operator quorum. A pack whose
        # operator set differs from genesis, or whose quorum fails,
        # fails the audit: a pack that smuggles in its own quorum is
        # a policy change nobody authorised.
        if pack is not None:
            import base64 as _b64
            pack_ops = sorted(pack.get("operator_pubkeys_b64", []))
            genesis_ops = sorted(_b64.b64encode(p).decode("ascii")
                                 for p in self.genesis.operator_pubkeys)
            if pack_ops != genesis_ops:
                report.checks["jurisdiction_pack"] = "fail"
                report.failures.append(
                    "pack operator set differs from the genesis operator set")
            else:
                ok, details = verify_pack_signatures(
                    pack, self.genesis.operator_pubkeys, self.genesis.threshold)
                if not ok:
                    report.checks["jurisdiction_pack"] = "fail"
                    report.failures.append(
                        f"pack quorum not met: {details['valid']}/"
                        f"{details['threshold']} valid signatures")
                else:
                    evaluation = evaluate_pack(
                        node.leaves, report.checks, pack,
                        override_disclosure=(disclosure if self.registry is not None
                                             else None))
                    report.pack_id = evaluation["pack_id"]
                    report.pack_version = evaluation["pack_version"]
                    report.pack_fingerprint = evaluation["pack_fingerprint"]
                    report.article_verdicts = evaluation["articles"]
                    failed_articles = [a for a, v in evaluation["articles"].items()
                                       if v["verdict"] == "fail"]
                    if failed_articles:
                        report.checks["jurisdiction_pack"] = "fail"
                        report.failures.extend(
                            f"pack article {a}: {evaluation['articles'][a]['evidence']}"
                            for a in failed_articles)
                    else:
                        report.checks["jurisdiction_pack"] = "pass"
        # Step 7: scope gate -- the scope rules are a signed pack,
        # and its authority is the same genesis operator quorum.
        # A node with SCOPE_GATE leaves but no scope pack to verify
        # them against fails closed: the rules those leaves were
        # written under cannot be verified. A supplied pack must be
        # a valid scope pack, list exactly the genesis operators,
        # meet the genesis quorum, and have been activated by the
        # node (its scope-pack history must name the fingerprint).
        n_scope = sum(1 for l in node.leaves if l.get("event") == "SCOPE_GATE")
        if scope_pack is None:
            if n_scope:
                report.checks["scope_gate"] = "fail"
                report.failures.append(
                    f"node has {n_scope} SCOPE_GATE leaf(ves) but no scope "
                    "pack was supplied; the rules cannot be verified")
            else:
                report.checks["scope_gate"] = "skip"
        else:
            import base64 as _b64
            problems = validate_pack(scope_pack)
            if problems or scope_pack.get("kind", "jurisdiction") != "scope":
                report.checks["scope_gate"] = "fail"
                report.failures.append(
                    "scope pack invalid or not a scope pack: "
                    f"{problems[0] if problems else 'wrong kind'}")
            else:
                pack_ops = sorted(scope_pack.get("operator_pubkeys_b64", []))
                genesis_ops = sorted(_b64.b64encode(p).decode("ascii")
                                     for p in self.genesis.operator_pubkeys)
                if pack_ops != genesis_ops:
                    report.checks["scope_gate"] = "fail"
                    report.failures.append(
                        "scope pack operator set differs from the genesis "
                        "operator set")
                else:
                    ok, details = verify_pack_signatures(
                        scope_pack, self.genesis.operator_pubkeys,
                        self.genesis.threshold)
                    if not ok:
                        report.checks["scope_gate"] = "fail"
                        report.failures.append(
                            f"scope pack quorum not met: {details['valid']}/"
                            f"{details['threshold']} valid signatures")
                    else:
                        fp = pack_fingerprint(scope_pack)
                        if fp not in [f for _, f in node.scope_pack_history]:
                            report.checks["scope_gate"] = "fail"
                            report.failures.append(
                                "node never activated this scope pack")
                        else:
                            report.checks["scope_gate"] = "pass"
                            report.scope_pack_id = scope_pack["pack_id"]
                            report.scope_pack_version = scope_pack["version"]
                            report.scope_pack_fingerprint = fp
        # Step 8: heartbeat continuity (gap 8) -- liveness, not truth.
        status, fails, count, max_gap = verify_heartbeat_continuity(node.leaves)
        report.heartbeat_count = count
        report.heartbeat_max_gap = max_gap
        report.checks["heartbeat"] = status
        if status == "fail":
            report.failures.extend(fails)
        # Step 9: key lifecycle (gap 9) -- the walk already ran
        # (Step 1 needed its schedule); record its verdict here.
        report.key_rotation_seqs = lifecycle["rotation_seqs"]
        report.key_revocation_seqs = lifecycle["revocation_seqs"]
        report.checks["key_lifecycle"] = lifecycle["status"]
        if lifecycle["status"] == "fail":
            report.failures.extend(lifecycle["failures"])
        # Step 10: external witness publication -- a receipt
        # claims the checkpoint hash is in the witness backends.
        # The auditor fetches each backend's entry/object and
        # verifies the hash and the proof from the backend
        # itself, then checks the quorum and the chain link.
        # No receipt anywhere is "skip" (the backends are
        # opt-in); a receipt that does not verify, or does
        # not meet its quorum, is a failure.
        import base64 as _b64
        witness = audit_witness(node.checkpoints,
                                witness_receipts or {},
                                rekor_base, rekor_fetcher,
                                witness_tsa_tokens,
                                node_pubkey_b64=_b64.b64encode(
                                    node.checkpoint_pubkey).decode("ascii"),
                                s3_fetcher=s3_fetcher)
        report.witness_count = witness["count"]
        report.witness_verified_seqs = witness["verified_seqs"]
        report.witness_required = witness["required"]
        report.witness_quorum_seqs = witness["quorum_seqs"]
        report.witness_unwitnessed_seqs = witness["unwitnessed_seqs"]
        report.checks["witness"] = witness["status"]
        if witness["status"] == "fail":
            report.failures.extend(witness["failures"])
        # Step 11: fleet membership (item 1) -- who was trusted,
        # when, and why. No membership leaves is "skip": the fleet
        # is still purely config-driven. In a cold replay the
        # package's attestation records are passed through, so the
        # attester-level check runs too (a replay-only
        # strengthening: the live audit does not pass them).
        membership = audit_membership(node.leaves,
                                      attestations=membership_attestations,
                                      operator_pubkeys=membership_operator_pubkeys,
                                      operator_threshold=operator_threshold)
        report.membership_count = len(membership["active_members"])
        report.membership_snapshot_seqs = membership["snapshot_seqs"]
        report.membership_legacy_operator_count = membership[
            "legacy_operator_leaf_count"]
        report.membership_operator_threshold = membership[
            "operator_threshold"]
        report.membership_operator_count = membership["operator_count"]
        report.checks["membership"] = membership["status"]
        if membership["status"] == "fail":
            report.failures.extend(membership["failures"])
        # Step 11b: quarantine manifests -- a QUARANTINED leaf
        # claims a signed trip manifest exists. Supplied manifests
        # are verified under the key in force at the leaf's seq;
        # a bad manifest fails. Missing manifests are disclosed by
        # the counts, not failed (the live audit never checked
        # them, and Python-origin packages carry none).
        n_quar = sum(1 for l in node.leaves
                     if l.get("event") == "QUARANTINED")
        report.quarantine_count = n_quar
        if quarantine_manifests is not None:
            by_seq: Dict[int, Dict[str, Any]] = {}
            for entry in quarantine_manifests:
                if not isinstance(entry, dict):
                    continue
                m = entry.get("manifest", entry)
                if not isinstance(m, dict):
                    continue
                seq = m.get("quarantine_leaf_seq",
                            entry.get("quarantine_leaf_seq"))
                if isinstance(seq, int) and not isinstance(seq, bool):
                    by_seq[seq] = m
            verified = 0
            for seq, leaf in enumerate(node.leaves):
                if leaf.get("event") != "QUARANTINED":
                    continue
                m = by_seq.get(seq)
                if m is None:
                    continue
                key = _key_at(lifecycle["transitions"], seq + 1,
                              lifecycle["initial_pubkey"])
                ok_sig = False
                if key is not None:
                    try:
                        _carried = m.get("public_key_b64")
                        if _carried is not None:
                            import base64 as _b64m
                            if _b64m.b64decode(_carried) != key:
                                raise ValueError(
                                    "manifest public_key_b64 is not the key in force")
                        import base64 as _b64m
                        _sig = _b64m.b64decode(
                            m.get("signature_b64", ""), validate=True)
                        ok_sig, _reason = il2_crypto.verify_signature(
                            m.get("algorithm_id"), key,
                            canonical_bytes(
                                {k: v for k, v in m.items()
                                 if k != "signature_b64"}),
                            _sig)
                    except Exception:
                        ok_sig = False
                if not ok_sig:
                    report.failures.append(
                        f"quarantine manifest for leaf {seq} does not verify")
                else:
                    verified += 1
            report.quarantine_manifests_verified = verified
        # Step 12: governance-event witnessing (item 6) -- a
        # revocation, key revocation, or membership change is
        # published to the witnesses at record time. No
        # governance leaves is "skip"; governance leaves with
        # no receipts at all pass with the gap disclosed (the
        # publication may still be in flight); a receipted
        # event that does not meet its quorum, or whose chain
        # link points nowhere, fails.
        import base64 as _b64
        gov = audit_governance_witness(node.leaves,
                                       event_receipts or {},
                                       rekor_base, rekor_fetcher,
                                       node_pubkey_b64=_b64.b64encode(
                                           node.checkpoint_pubkey).decode("ascii"),
                                       s3_fetcher=s3_fetcher,
                                       checkpoint_heads=node.checkpoints)
        report.governance_witness_count = gov["count"]
        report.governance_witnessed_seqs = gov["witnessed_seqs"]
        report.governance_unwitnessed_seqs = gov["unwitnessed_seqs"]
        report.checks["governance_witness"] = gov["status"]
        if gov["status"] == "fail":
            report.failures.extend(gov["failures"])
        # Step 13: super-checkpoints (item 11) -- one signed
        # head per span of N checkpoint cuts, aggregating the
        # span's heads. No super-head is "skip"; a present head
        # that does not rebuild, sign, stamp or witness is a
        # failure; complete spans without one are disclosed.
        import base64 as _b64
        multi = getattr(self.fleet, "multi_tsa", None)
        # The TSA cert set for super-heads: the fleet's TSA pubkeys
        # plus the trust-bundle certs (a TSA may sign with several
        # certs; a store's history may span authorities). _verify_
        # super_token tries each cert in the set per token.
        _extra_certs: List[bytes] = list(
            getattr(self, "_bundle_tsa_certs", []) or [])
        if multi is not None:
            _pubkeys = list(self.fleet.multi_tsa_pubkeys)
            for _c in _extra_certs:
                if _c not in _pubkeys:
                    _pubkeys.append(_c)
            tsa_cfg: Dict[str, Any] = {
                "mode": "multi",
                "pubkeys": _pubkeys,
                "threshold": self.fleet.multi_tsa_threshold,
                "max_time_spread": multi.max_time_spread,
            }
        elif getattr(self.fleet, "tsa_pubkey", None) is not None:
            tsa_cfg = {"mode": "single", "pubkey": self.fleet.tsa_pubkey,
                       "extra_pubkeys": _extra_certs}
        else:
            tsa_cfg = {"mode": "none"}
        sup = audit_super_checkpoints(
            super_checkpoints or [], node.checkpoints,
            super_receipts=super_receipts or {},
            rekor_base=rekor_base, fetcher=rekor_fetcher,
            super_tsa_tokens_by_seq=super_tsa_tokens_by_seq or {},
            node_pubkey_b64=_b64.b64encode(
                node.checkpoint_pubkey).decode("ascii"),
            s3_fetcher=s3_fetcher,
            key_schedule=lifecycle,
            tsa_cfg=tsa_cfg,
            super_every=super_every)
        report.super_checkpoint_count = sup["count"]
        report.super_checkpoint_verified_seqs = sup["verified_seqs"]
        report.super_checkpoint_quorum_seqs = sup["quorum_seqs"]
        report.super_checkpoint_uncovered_spans = sup["uncovered_spans"]
        report.super_checkpoint_every = sup["every"]
        report.checks["super_checkpoints"] = sup["status"]
        if sup["status"] == "fail":
            report.failures.extend(sup["failures"])
        # Step 14: anti-entropy (spec fleet_anti_entropy_spec.md)
        # -- every SYNC leaf in the spine verifies against the
        # export's replicas (checkpoint present, replica leaves
        # recompute to the leaf's root, checkpoint signature
        # verifies under the peer key in force). A package without
        # replicas or SYNC leaves skips; a recorded fork is
        # disclosed, never failed.
        sync = audit_sync_leaves(
            node, getattr(node, "replicas", {}) or {})
        report.sync_leaves = sync["sync_leaves"]
        report.sync_verified_seqs = sync["verified_seqs"]
        report.sync_forks = sync["forks"]
        report.sync_replica_peers = sync["replica_peers"]
        report.checks["anti_entropy"] = sync["status"]
        if sync["status"] == "fail":
            report.failures.extend(sync["failures"])
        # Step 15: attestation batches (roadmap 7 D3) -- every
        # ATTESTATION_BATCH leaf in the spine verifies against
        # the package's attestation records: each covered
        # record's signature verifies under the attester's
        # membership pubkey and the Merkle root rebuilds from
        # the supplied records. Without supplied records the
        # step skips (live audits and Python-prototype nodes
        # carry none); a package with records but no batch
        # leaves passes with count 0 (nothing was due). The
        # pubkeys come from the attestation registry, which
        # _replay_audit builds from the package's
        # attester_pubkeys_b64; without it a batch leaf fails
        # closed (its records cannot be verified).
        if attestation_records is None:
            report.checks["attestation_batches"] = "skip"
        else:
            _pubkeys: Dict[str, bytes] = {}
            if self.attestation_registry is not None:
                import base64 as _b64p
                for _sid, _info in \
                        self.attestation_registry.registry.items():
                    try:
                        _pubkeys[_sid] = _b64p.b64decode(
                            _info["pubkey_b64"])
                    except Exception:
                        continue
            _batch15 = audit_attestation_batches(
                node.leaves, attestation_records, _pubkeys)
            report.attestation_batch_count = _batch15["count"]
            report.attestation_batch_verified_seqs = list(
                _batch15["verified_seqs"])
            report.checks["attestation_batches"] = _batch15["status"]
            if _batch15["status"] == "fail":
                report.failures.extend(_batch15["failures"])
        # Step 16: pack pipeline (roadmap 9 D1/D2) -- the
        # activation timeline: policy_history and
        # scope_pack_history agree with the spine's
        # activation leaves, the sequence is strictly
        # increasing, and the PackRegistry fed from the
        # history ends on the supplied (active) pack.
        # Historical packs' contents are not in the export,
        # so historical activations are shape-checked only.
        _pack16 = audit_pack_pipeline(
            node.leaves, getattr(node, "policy_history", []),
            getattr(node, "scope_pack_history", []), scope_pack,
            self.genesis.operator_pubkeys, self.genesis.threshold,
            getattr(node, "leaf_shape", "python"),
            jurisdiction_pack_history=getattr(
                node, "jurisdiction_pack_history", []),
            jurisdiction_packs=getattr(node, "jurisdiction_packs", None),
            checks=report.checks)
        report.pack_pipeline_activations = _pack16["activations"]
        report.pack_pipeline_verified_seqs = list(_pack16["verified_seqs"])
        report.checks["pack_pipeline"] = _pack16["status"]
        report.jurisdiction_pack_verdicts = _pack16.get(
            "jurisdiction_verdicts", {})
        report.checks["jurisdiction_packs"] = _pack16.get(
            "jurisdiction_status", "skip")
        if _pack16["status"] == "fail":
            report.failures.extend(_pack16["failures"])
        # Step 17 (roadmap 9 D3, gap 1): tenant/session binding.
        _tenant17 = audit_tenant_binding(
            node.leaves, getattr(node, "gateway_auth_enforced", None))
        report.tenant_binding_mismatch_count = _tenant17["mismatch_count"]
        report.tenant_binding_sessions = _tenant17["bound_sessions"]
        report.tenant_binding_gateway_rejection_count = _tenant17[
            "gateway_rejection_count"]
        report.tenant_binding_gateway_enforced = _tenant17[
            "gateway_auth_enforced"]
        report.tenant_binding_gateway_config_count = len(
            _tenant17["gateway_config_seqs"])
        report.checks["tenant_binding"] = _tenant17["status"]
        if _tenant17["status"] == "fail":
            report.failures.extend(_tenant17["failures"])
        # Step 18 (roadmap 9 D4): filtered-export verification.
        # Runs only on a filtered view; the checks dict carries
        # the key on every audit (skip when unfiltered), like
        # Steps 15–17.
        if getattr(node, "filtered", None) is not None:
            _filt18 = audit_filtered_export(node, node.filtered)
            report.filtered_tenant = node.filtered["tenant"]
            report.filtered_included = _filt18["included"]
            report.filtered_omitted = _filt18["omitted"]
            report.filtered_omitted_by_tenant = dict(
                node.filtered["omitted_leaf_counts"])
            report.checks["filtered_export"] = _filt18["status"]
            if _filt18["status"] == "fail":
                report.failures.extend(_filt18["failures"])
        else:
            report.checks["filtered_export"] = "skip"
        report.leaf_count = len(node.leaves)
        report.passed = not report.failures
        if report.passed:
            report.certificate = self._issue_certificate(node, report)
        return report

    def _issue_certificate(self, node: FleetNode, report: AuditReport) -> Dict[str, Any]:
        import base64 as _b64
        cps = node.checkpoints
        scope = SCOPE_TEMPLATE.format(node_id=node.node_id,
                                      n=report.leaf_count,
                                      s=report.sample_size,
                                      o=report.override_count)
        if report.pack_id:
            scope += (f" Evaluated against jurisdiction pack "
                      f"{report.pack_id} v{report.pack_version} "
                      f"({report.pack_fingerprint[:16]}...).")
        if report.scope_pack_id:
            scope += (f" Scope gate: rules from signed scope pack "
                      f"{report.scope_pack_id} v{report.scope_pack_version} "
                      f"({report.scope_pack_fingerprint[:16]}...), "
                      f"quorum-verified against the genesis operators and "
                      f"activated by the node.")
        if report.jurisdiction_pack_verdicts:
            parts = ", ".join(
                f"{v['pack_id']} v{v['pack_version']} "
                f"({v['pack_fingerprint'][:16]}...)"
                for v in sorted(report.jurisdiction_pack_verdicts.values(),
                                key=lambda x: x["pack_id"]))
            scope += (f" Jurisdiction packs evaluated per leaf range: "
                      f"{parts}.")
        if (report.tenant_binding_sessions or report.tenant_binding_mismatch_count
                or report.tenant_binding_gateway_rejection_count
                or report.tenant_binding_gateway_config_count):
            # Gap 1 completion: the wording follows the window
            # enforcement recomputed from the spine's startup
            # leaves, not the export-time flag.
            window = report.tenant_binding_gateway_enforced
            if window == "full":
                scope += (f" Tenant binding: {report.tenant_binding_sessions} session(s) bound at first use to the "
                          f"client fingerprint (sha256) of the X-IL2-Client header as presented by the authenticating "
                          f"gateway; the sidecar honors the header only with a valid gateway credential "
                          f"(X-IL2-Gateway-Auth), and a spoof attempt is refused with a GATEWAY_AUTH_REJECTED leaf. "
                          f"Startup leaves record gateway enforcement on for the whole recorded window. "
                          f"Gateway-auth refusals in this window: "
                          f"{report.tenant_binding_gateway_rejection_count} (each refused with no output released). "
                          f"Mismatch refusals in this window: "
                          f"{report.tenant_binding_mismatch_count} (each refused with no output released). "
                          f"The enforcement is only as strong as the network rule that the sidecar is reachable "
                          f"solely via the gateway; this certificate states the enforcement state, it cannot prove "
                          f"the network rule holds.")
            elif window == "partial":
                scope += (f" Tenant binding: {report.tenant_binding_sessions} session(s) bound at first use to the "
                          f"client fingerprint (sha256) of the X-IL2-Client header as presented; gateway enforcement "
                          f"was not on for the whole recorded window — startup leaves record it toggling across "
                          f"restarts (or unknown before the first recorded boot), so sessions bound while it was off "
                          f"carry a claimed identity, not an authenticated one. "
                          f"Gateway-auth refusals in this window: "
                          f"{report.tenant_binding_gateway_rejection_count} (each refused with no output released). "
                          f"Mismatch refusals in this window: "
                          f"{report.tenant_binding_mismatch_count} (each refused with no output released). "
                          f"The enforcement is only as strong as the network rule that the sidecar is reachable "
                          f"solely via the gateway; this certificate states the enforcement state, it cannot prove "
                          f"the network rule holds.")
            else:
                scope += (f" Tenant binding: {report.tenant_binding_sessions} session(s) bound at first use to the "
                          f"client fingerprint (sha256) of the caller-supplied X-IL2-Client header; "
                          f"that header is caller-controlled, so a session's tenant is a claimed identity, "
                          f"not an authenticated one — authenticating tenants requires mTLS client identity "
                          f"or an authenticating gateway. Startup leaves record gateway enforcement off for the "
                          f"whole recorded window. Mismatch refusals in this window: "
                          f"{report.tenant_binding_mismatch_count} (each refused with no output released).")
        if report.filtered_tenant:
            scope += (f" Filtered export for tenant "
                      f"{report.filtered_tenant[:16]}...: "
                      f"{report.filtered_included} leaf(s) included "
                      f"(the tenant's own leaves plus tenant-less "
                      f"system leaves) and {report.filtered_omitted} "
                      f"leaf(s) omitted across "
                      f"{len(report.filtered_omitted_by_tenant)} other "
                      f"tenant(s); each included leaf was verified by "
                      f"RFC 6962 inclusion proof against its covering "
                      f"checkpoint head, and the omitted-leaf counts "
                      f"reconcile with the checkpoint leaf counts. "
                      f"This is a partial view verified by inclusion "
                      f"proof, not a full replay: the root was not "
                      f"recomputed from the leaves, and the omission "
                      f"counts are the node's claim — only the "
                      f"unfiltered export (or a witness quorum over "
                      f"the full root) proves completeness.")
        if report.attestation_count:
            kinds = ", ".join(
                f"{k} x{v}" for k, v in
                sorted(report.attestation_by_kind.items()))
            scope += (f" Attestations on the spine: "
                      f"{report.attestation_count} ({kinds})")
            if report.attestation_expired:
                scope += (f", of which {report.attestation_expired} "
                          f"expired (valid history, not current evidence)")
            scope += "."
        if report.attestation_batch_count:
            scope += (f" Attestation batches: "
                      f"{report.attestation_batch_count} batch anchor "
                      f"leaf(s) verified (leaf seqs "
                      f"{report.attestation_batch_verified_seqs}): the "
                      f"supplied records rebuild each batch root.")
        if report.governance_unwitnessed_seqs:
            scope += (f" Governance events at leaves "
                      f"{report.governance_unwitnessed_seqs} were not "
                      f"witnessed at audit time.")
        if report.witness_unwitnessed_seqs:
            scope += (f" Checkpoints at seqs "
                      f"{report.witness_unwitnessed_seqs} were not "
                      f"witnessed at audit time.")
        if report.super_checkpoint_count:
            scope += (f" Super-checkpoints: "
                      f"{report.super_checkpoint_count} signed span head(s) "
                      f"verified (spans of "
                      f"{report.super_checkpoint_every or '?'} checkpoints), "
                      f"quorum-witnessed at super seqs "
                      f"{report.super_checkpoint_quorum_seqs}.")
            if report.super_checkpoint_uncovered_spans:
                scope += (f" Complete checkpoint span(s) "
                          f"{report.super_checkpoint_uncovered_spans} have "
                          f"no super-checkpoint yet.")
        elif report.super_checkpoint_uncovered_spans:
            scope += (f" No super-checkpoint was supplied, although "
                      f"complete checkpoint span(s) "
                      f"{report.super_checkpoint_uncovered_spans} exist; "
                      f"the super-checkpoint backlog is disclosed, not "
                      f"a failure.")
        else:
            scope += (" No super-checkpoint was present in the audited "
                      "package; the checkpoint span is incomplete, so "
                      "none was due.")
        if report.leaf_shape == "rust":
            scope += (" The leaves are Rust sidecar records: decisions "
                      "were made by a boundary governor (entropy bands, "
                      "word count, policy patterns) and carry no k, "
                      "epsilon, or Lyapunov distance. This certificate "
                      "verifies ledger integrity, anchoring, witnessing, "
                      "membership, key lifecycle, and the recorded grace "
                      "sequence — it does not certify the decision "
                      "parameters the Python governor records.")
        if report.time_anchor == "pass":
            import base64 as _b64
            multi = getattr(self.fleet, "multi_tsa", None)
            if multi is not None:
                scope += (f" Time-anchored by {multi.threshold}-of-"
                          f"{len(multi.pubkeys)} independent TSAs "
                          f"(minimum coverage "
                          f"{report.time_anchor_coverage} across the "
                          f"chain): every checkpoint carries tokens from "
                          f"independent authorities whose times agree "
                          f"within {multi.max_time_spread}s, binding its "
                          f"root to TSA time.")
            else:
                scope += (f" Time-anchored: every checkpoint carries a "
                          f"timestamp token from TSA "
                          f"{_b64.b64encode(self.fleet.tsa_pubkey).decode('ascii')[:16]}... "
                          f"binding its root to TSA time.")
        elif report.time_anchor == "skip":
            scope += (" Not time-anchored: no TSA was configured, so "
                      "checkpoint times are node-claimed.")
        if report.trust_bundle_present:
            scope += (" Trust bundle carried in the package (TSA certs, "
                      "witness pubkeys, auditor pins); the remaining "
                      "roots are the verifier-supplied genesis, the TSA "
                      "chain trust store, and the auditor code.")
            if report.trust_bundle_pins_match is False:
                scope += (" The bundle's auditor pins do not match the "
                          "auditor that ran this replay.")
        else:
            scope += (" No trust bundle was carried in the package; TSA "
                      "certs, witness pubkeys and auditor pins were "
                      "supplied out-of-band.")
        if report.sync_leaves:
            scope += (f" Anti-entropy: {report.sync_leaves} SYNC "
                      f"leaf(s) verified against the package's peer "
                      f"replicas (replicated leaves recompute to the "
                      f"signed peer checkpoint roots).")
            if report.sync_forks:
                scope += (f" Recorded peer fork(s) for "
                          f"{', '.join(report.sync_forks)}: a fork is "
                          f"evidence of divergence, disclosed here and "
                          f"never resolved by sync.")
        elif report.sync_replica_peers:
            scope += (f" Peer replicas carried for "
                      f"{', '.join(report.sync_replica_peers)} with no "
                      f"SYNC leaf naming them; they are unused evidence, "
                      f"not verified claims.")
        else:
            scope += (" No anti-entropy sync was recorded in the "
                      "audited window; the node's view of its peers is "
                      "its own claim, not a verified replica.")
        if report.cold_replay and report.quorum_view == "absent":
            scope += (" No independent quorum view of this node was "
                      "supplied with the package; the chain is anchored "
                      "to node-supplied checkpoints corroborated by the "
                      "witness receipts where present.")
        if report.quorum_view == "present":
            scope += (" A quorum view supplied with the package "
                      "(the heads peers last accepted from this node, "
                      "as reported by the node) matches the latest "
                      "checkpoint. The view is node-reported, not "
                      "independently fetched; the witness receipts "
                      "are the independent corroboration.")
        elif report.quorum_view == "present-lagged":
            scope += (f" A quorum view supplied with the package "
                      f"(the heads peers last accepted from this node, "
                      f"as reported by the node) matches checkpoint "
                      f"{report.quorum_view_seq} of {len(cps)}: the "
                      f"fleet saw a genuine head from this chain, but "
                      f"the latest checkpoint was cut after the fleet's "
                      f"last accepted head. The view is node-reported, "
                      f"not independently fetched; the witness receipts "
                      f"are the independent corroboration.")
        cert = Certificate(
            node_id=node.node_id,
            genesis_hash=self.genesis_hash,
            policy_fingerprint=node.policy_fingerprint,
            first_leaf_count=cps[0]["leaf_count"],
            last_leaf_count=cps[-1]["leaf_count"],
            first_root_b64=cps[0]["root"],
            last_root_b64=cps[-1]["root"],
            sample_size=report.sample_size,
            sample_seed=report.sample_seed,
            sampled_seqs=list(report.sampled_seqs),
            detection_bound=report.detection_bound_value,
            bad_fraction_assumed=BAD_FRACTION_ASSUMED,
            checks=dict(report.checks),
            scope=scope,
            limits=LIMITS_TEMPLATE.format(f=BAD_FRACTION_ASSUMED,
                                          bound=report.detection_bound_value,
                                          s=report.sample_size),
            auditor_pubkey_b64=self.pubkey_b64,
            override_count=report.override_count,
            override_officers=list(report.override_officers),
            override_seqs=list(report.override_seqs),
            override_invalid=report.override_invalid,
            attestation_count=report.attestation_count,
            attestation_by_kind=dict(report.attestation_by_kind),
            attestation_seqs=list(report.attestation_seqs),
            attestation_invalid=report.attestation_invalid,
            attestation_expired=report.attestation_expired,
            pack_id=report.pack_id,
            pack_version=report.pack_version,
            pack_fingerprint=report.pack_fingerprint,
            article_verdicts=dict(report.article_verdicts),
            scope_pack_id=report.scope_pack_id,
            scope_pack_version=report.scope_pack_version,
            scope_pack_fingerprint=report.scope_pack_fingerprint,
            time_anchor=report.time_anchor,
            time_anchor_coverage=report.time_anchor_coverage,
            membership_legacy_operator_count=report
            .membership_legacy_operator_count,
            membership_operator_threshold=report
            .membership_operator_threshold,
            membership_operator_count=report.membership_operator_count,
        )
        alg = il2_crypto.algorithm_for_key_length(len(self._priv))
        if alg is None:
            raise ValueError(
                "auditor key length does not name a known algorithm")
        cert.algorithm_id = alg
        cert.signature_b64 = _b64.b64encode(
            il2_crypto.sign_with(alg, self._priv,
                                 cert.canonical())).decode("ascii")
        return cert.to_dict()

    def signed_report(self, report: AuditReport,
                      checkpoints: List[Dict[str, Any]],
                      issued_at: Optional[int] = None,
                      provenance: Optional[Dict[str, Any]] = None,
                      provenance_data: Optional[Dict[str, Any]] = None
                      ) -> Dict[str, Any]:
        """The signed audit report: the certificate wrapped with
        the audit's timestamp, the auditor's version (the sha256
        of this file as loaded), the verified-evidence summary,
        and the provenance graph -- all under the auditor's own
        signature. Issued pass or fail: a failing audit gets a
        signed report with certificate null, because a signed
        record of a failure is evidence too. The certificate
        still exists only on pass. `checkpoints` are the audited
        heads in cut order (seq = position + 1, the numbering
        the export package and witness receipts use).
        `issued_at` defaults to wall-clock now; a cold replay
        passes the package's exported_at_unix so the report is
        byte-identical given package + auditor key. The
        provenance graph is built from `provenance_data` (an
        audit-package-shaped dict) when `provenance` is not
        supplied prebuilt. Must be called for the audit just
        run: the TSA verified seqs are the auditor's per-audit
        state, overwritten by the next audit."""
        import base64 as _b64
        import time as _time
        if issued_at is None:
            issued_at = int(_time.time())
        multi = getattr(self.fleet, "multi_tsa", None)
        if multi is not None:
            tsa_mode = "multi"
        elif getattr(self.fleet, "tsa_pubkey", None) is not None:
            tsa_mode = "single"
        else:
            tsa_mode = "none"
        verified = {
            "checkpoints": [
                {"seq": i + 1, "leaf_count": cp["leaf_count"],
                 "root_hex": _head_root_hex(cp)}
                for i, cp in enumerate(checkpoints)],
            "tsa": {"mode": tsa_mode,
                    "coverage": self.time_anchor_coverage,
                    "verified_seqs": list(self.time_anchor_verified_seqs)},
            "witnesses": {
                "required": report.witness_required,
                "verified_seqs": list(report.witness_verified_seqs),
                "quorum_seqs": list(report.witness_quorum_seqs),
                "unwitnessed_seqs": list(report.witness_unwitnessed_seqs)},
            "events": {
                "witnessed_seqs": list(report.governance_witnessed_seqs),
                "unwitnessed_seqs": list(
                    report.governance_unwitnessed_seqs)},
            "super_checkpoints": {
                "count": report.super_checkpoint_count,
                "verified_seqs": list(report.super_checkpoint_verified_seqs),
                "quorum_seqs": list(report.super_checkpoint_quorum_seqs),
                "uncovered_spans": list(report.super_checkpoint_uncovered_spans)},
            "quorum_view": report.quorum_view,
        }
        if provenance is None and provenance_data is not None:
            provenance = build_provenance_graph(
                provenance_data, verified=verified,
                epoch_trust=report.checks.get("epoch_trust"))
        alg = il2_crypto.algorithm_for_key_length(len(self._priv))
        if alg is None:
            raise ValueError(
                "auditor key length does not name a known algorithm")
        body = {
            "report_version": 1,
            "issued_at_unix": issued_at,
            "auditor_version": auditor_version(),
            "auditor_pins": auditor_pins(),
            "trust_bundle_present": bool(report.trust_bundle_present),
            "trust_bundle_pins_match": report.trust_bundle_pins_match,
            "auditor_pubkey_b64": self.pubkey_b64,
            "algorithm_id": alg,
            "node_id": report.node_id,
            "passed": report.passed,
            "checks": dict(report.checks),
            "failures": list(report.failures),
            "certificate": report.certificate,
            "verified": verified,
            "provenance": provenance,
        }
        body["signature_b64"] = _b64.b64encode(
            il2_crypto.sign_with(alg, self._priv,
                                 canonical_bytes(body))).decode("ascii")
        return body


# ----------------------------------------------------------------------
# Cold auditor / deterministic replay (Item 3)
# ----------------------------------------------------------------------

def genesis_to_dict(genesis: GenesisManifest) -> Dict[str, Any]:
    """Serialize a genesis manifest for the audit package. The
    signatures ride along so the replayer can check the threshold
    itself -- the package's trust root is verified, not assumed."""
    import base64 as _b64
    return {
        "fixed_point": list(genesis.fixed_point),
        "config": dict(genesis.config),
        "policy_fingerprint": genesis.policy_fingerprint,
        "operator_pubkeys_b64": sorted(
            _b64.b64encode(p).decode("ascii")
            for p in genesis.operator_pubkeys),
        "threshold": genesis.threshold,
        "signatures": [[_b64.b64encode(e[0]).decode("ascii"), e[1],
                         e[2] if len(e) > 2 else "ed25519"]
                       for e in genesis.signatures],
    }


def genesis_from_dict(d: Dict[str, Any]) -> GenesisManifest:
    """Rebuild a genesis manifest from a package dict. Raises
    ValueError when the manifest does not meet its own operator
    threshold -- a package whose trust root doesn't verify is not
    an audit input."""
    import base64 as _b64
    genesis = GenesisManifest(
        fixed_point=list(d["fixed_point"]),
        config=dict(d["config"]),
        policy_fingerprint=d["policy_fingerprint"],
        operator_pubkeys=[_b64.b64decode(p)
                          for p in d["operator_pubkeys_b64"]],
        threshold=int(d["threshold"]),
    )
    for entry in d.get("signatures", []):
        pub_b64, sig = entry[0], entry[1]
        alg = entry[2] if len(entry) > 2 else "ed25519"
        genesis.signatures.append((_b64.b64decode(pub_b64), sig, alg))
    if not genesis.is_valid():
        raise ValueError(
            "genesis manifest does not meet its operator threshold")
    return genesis


def build_audit_package(node: FleetNode, fleet: Optional[Fleet] = None,
                        witness_receipts: Optional[Dict[int, Dict[str, Any]]] = None,
                        witness_entries: Optional[Dict[str, Dict[str, Any]]] = None,
                        s3_objects: Optional[Dict[str, str]] = None,
                        event_receipts: Optional[Dict[str, Dict[str, Any]]] = None,
                        event_entries: Optional[Dict[str, Dict[str, Any]]] = None,
                        tsa_tokens_by_seq: Optional[Dict[int, List[Any]]] = None,
                        super_checkpoints: Optional[List[Dict[str, Any]]] = None,
                        super_receipts: Optional[Dict[int, Dict[str, Any]]] = None,
                        super_tsa_tokens_by_seq: Optional[Dict[int, List[Any]]] = None,
                        super_witness_entries: Optional[Dict[str, Dict[str, Any]]] = None,
                        super_every: Optional[int] = None,
                        attestations: Optional[List[Dict[str, Any]]] = None,
                        attestation_records: Optional[List[Dict[str, Any]]] = None,
                        quorum_view: Optional[Dict[str, Any]] = None,
                        quarantine_manifests: Optional[List[Dict[str, Any]]] = None,
                        officer_pubkeys_b64: Optional[Dict[str, str]] = None,
                        attester_pubkeys_b64: Optional[Dict[str, Any]] = None,
                        operator_pubkeys_b64: Optional[Dict[str, str]] = None,
                        operator_threshold: Optional[int] = None,
                        operator_snapshot: Optional[Dict[str, Any]] = None,
                        pack: Optional[Dict[str, Any]] = None,
                        scope_pack: Optional[Dict[str, Any]] = None,
                        audit_seed: Optional[int] = None,
                        rekor_base: str = "https://rekor.sigstore.dev") -> Dict[str, Any]:
    """Assemble an audit package (v1) from a live node. Cuts a
    checkpoint first when leaves exist beyond the last one, so the
    package is always checkpoint-covered; an AnchorError from the
    TSA propagates rather than exporting a stale package. The
    package carries everything the cold replay needs and nothing
    it must fetch: leaves, checkpoints, TSA config, witness
    receipts AND their Rekor entries, attestation records, and the
    registries the override/attestation steps need."""
    import base64 as _b64
    import time as _time
    if node.leaves and (not node.checkpoints
                        or node.checkpoints[-1]["leaf_count"] != len(node.leaves)):
        cp = node.checkpoint(force=True)
        if cp is None:
            raise ValueError("node has leaves but no checkpoint could be cut")
    tsa_cfg: Dict[str, Any] = {"mode": "none"}
    if fleet is not None:
        if getattr(fleet, "multi_tsa", None) is not None:
            multi = fleet.multi_tsa
            tsa_cfg = {
                "mode": "multi",
                "pubkeys_b64": [_b64.b64encode(p).decode("ascii")
                                for p in fleet.multi_tsa_pubkeys],
                "threshold": fleet.multi_tsa_threshold,
                "max_time_spread": multi.max_time_spread,
                "names": list(fleet.multi_tsa_names),
            }
        elif fleet.tsa_pubkey is not None:
            tsa_cfg = {"mode": "single",
                       "pubkey_b64": _b64.b64encode(
                           fleet.tsa_pubkey).decode("ascii")}
    if audit_seed is None:
        audit_seed = random.SystemRandom().randrange(2 ** 63)
    # Trust bundle (spec fleet_trust_bundle_spec.md): the TSA
    # certs (the fleet's per-slot anchors -- cert DERs, see the
    # naming note in the spec), the witness pubkeys (node key +
    # membership snapshot + attesters), and the auditor pins
    # computed live from the files as loaded. The members map
    # comes from the spine walk at the package's leaf count,
    # with each member's pubkey from its NODE_ADDED leaf.
    from il2_fleet import membership_walk as _walk
    _members: Dict[str, Dict[str, str]] = {}
    try:
        _walked = _walk(node.leaves)
        _leaf_pub: Dict[str, str] = {}
        for _leaf in node.leaves:
            if _leaf.get("event") == "NODE_ADDED" \
                    and isinstance(_leaf.get("node_id_hex"), str) \
                    and isinstance(_leaf.get("public_key_b64"), str):
                _leaf_pub[_leaf["node_id_hex"]] = _leaf["public_key_b64"]
        for _nid, _fp in _walked.get("active", {}).items():
            _members[_nid] = {
                "public_key_b64": _leaf_pub.get(_nid, ""),
                "public_key_sha256": _fp,
            }
    except Exception:
        _members = {}
    _certs: List[Dict[str, Any]] = []
    if fleet is not None:
        if getattr(fleet, "multi_tsa", None) is not None:
            _names = list(getattr(fleet, "multi_tsa_names", []) or [])
            for _i, _pub in enumerate(fleet.multi_tsa_pubkeys or []):
                _certs.append({
                    "authority": _names[_i] if _i < len(_names)
                    else f"authority-{_i}",
                    "cert_der_b64": _b64.b64encode(_pub).decode("ascii"),
                })
        elif fleet.tsa_pubkey is not None:
            _certs.append({
                "authority": "primary",
                "cert_der_b64": _b64.b64encode(
                    fleet.tsa_pubkey).decode("ascii"),
            })
    trust_bundle = build_trust_bundle(
        _certs,
        _b64.b64encode(node.checkpoint_pubkey).decode("ascii"),
        _members, attester_pubkeys_b64, auditor_pins(),
        "auditor-self-hash")
    return {
        "package_version": 1,
        "node_id": node.node_id,
        "genesis": genesis_to_dict(node.genesis),
        "node_public_key_b64": _b64.b64encode(
            node.checkpoint_pubkey).decode("ascii"),
        "initial_checkpoint_pubkey_b64": _b64.b64encode(
            node.initial_checkpoint_pubkey).decode("ascii"),
        "leaves": [dict(l) for l in node.leaves],
        "checkpoints": [dict(c) for c in node.checkpoints],
        "witness_receipts": {str(k): v for k, v in
                             (witness_receipts or {}).items()},
        "witness_entries": dict(witness_entries or {}),
        # S3 witness objects, by object URL (base64 bytes):
        # the offline replay verifies an S3 receipt from the
        # package alone, the same way it verifies a Rekor
        # entry. Additive — old packages simply have none.
        "witness_s3_objects": dict(s3_objects or {}),
        # Governance-event receipts + their Rekor entries,
        # by event key / entry uuid. Additive — old packages
        # simply have none (Step 12 skips).
        "event_receipts": dict(event_receipts or {}),
        "event_entries": dict(event_entries or {}),
        # Super-checkpoints + their receipts, dual-TSA tokens
        # and Rekor entries, by super seq / entry uuid.
        # Additive — old packages simply have none (Step 13
        # skips).
        "super_checkpoints": [dict(c) for c in (super_checkpoints or [])],
        "super_checkpoint_receipts": {str(k): v for k, v in
                                      (super_receipts or {}).items()},
        "super_tsa_tokens_by_seq": {str(k): v for k, v in
                                    (super_tsa_tokens_by_seq or {}).items()},
        "super_witness_entries": dict(super_witness_entries or {}),
        "super_checkpoint_every": super_every,
        "tsa_tokens_by_seq": {str(k): v for k, v in
                              (tsa_tokens_by_seq or {}).items()},
        "tsa": tsa_cfg,
        "attestations": list(attestations or []),
        # Gossip-table attestation records (the Rust export's
        # field): the live-vs-cold comparison checks them by
        # dedupe key. Additive — old packages simply have none.
        "attestation_records": list(attestation_records or []),
        "quorum_view": quorum_view,
        "quarantine_manifests": list(quarantine_manifests or []),
        "officer_pubkeys_b64": officer_pubkeys_b64,
        "attester_pubkeys_b64": attester_pubkeys_b64,
        "operator_pubkeys_b64": operator_pubkeys_b64,
        # Signed operator authorization (spec D7): the threshold
        # in force and the effective operator snapshot (effective
        # set + revoked ids), derived from the node when not
        # supplied. Additive -- old packages simply have none
        # (the replay defaults multi-sig leaves to T=2).
        "operator_threshold": operator_threshold
        if operator_threshold is not None
        else node.operator_threshold,
        "operator_snapshot": operator_snapshot
        if operator_snapshot is not None
        else node.operator_snapshot(),
        "pack": pack,
        "scope_pack": scope_pack,
        "policy_history": [[s, f] for s, f in node.policy_history],
        "scope_pack_history": [[s, f] for s, f in node.scope_pack_history],
        "jurisdiction_pack_history": [
            [s, p, f] for s, p, f in node.jurisdiction_pack_history],
        "jurisdiction_packs": dict(node.jurisdiction_packs),
        "audit_seed": audit_seed,
        "exported_at_unix": int(_time.time()),
        "rekor_base": rekor_base,
        "trust_bundle": trust_bundle,
        # Anti-entropy replicas (spec fleet_anti_entropy_spec.md):
        # per peer, the checkpoint heads and leaves this node holds
        # of that peer's spine, plus any fork evidence. Additive —
        # old packages simply have none (Step 14 skips).
        "replicas": {
            peer_id: {
                "checkpoints": [dict(c) for c in rep["checkpoints"]],
                "leaves": [dict(l) for l in rep["leaves"]],
                "fork": dict(rep["fork"]) if rep.get("fork") else None,
            }
            for peer_id, rep in getattr(node, "replicas", {}).items()
        },
    }


def _validate_filtered_package(pkg: Dict[str, Any]) -> None:
    """Roadmap 9 D4: shape-check a filtered audit package.
    Shape failures raise ValueError: the package is unusable,
    not merely failing. The checks are the filter's contract:
    the tenant is a sha256 client fingerprint; leaf seqs are
    strictly increasing below total_leaves; the counts
    reconcile (included + omitted == total); exactly one
    inclusion proof covers each included leaf, against a
    prefix no larger than the spine; and no included leaf
    belongs to another tenant — a filtered package carrying
    another tenant's leaf is a privacy failure, not a
    replayable view."""
    filt = pkg["filtered"]
    if not isinstance(filt, dict):
        raise ValueError("audit package filtered object is not an object")
    tenant = filt.get("tenant")
    hexdigits = set("0123456789abcdef")
    if (not isinstance(tenant, str) or not tenant.startswith("sha256:")
            or len(tenant) != 71
            or any(c not in hexdigits for c in tenant[7:])):
        raise ValueError(
            "audit package filtered tenant is not a sha256 client fingerprint")
    total = filt.get("total_leaves")
    if not isinstance(total, int) or isinstance(total, bool) or total < 0:
        raise ValueError(
            "audit package filtered total_leaves is not an int >= 0")
    omitted = filt.get("omitted_leaves")
    counts = filt.get("omitted_leaf_counts")
    if not isinstance(omitted, int) or isinstance(omitted, bool) or omitted < 0:
        raise ValueError(
            "audit package filtered omitted_leaves is not an int >= 0")
    if (not isinstance(counts, dict)
            or any(not isinstance(k, str) or not isinstance(v, int)
                   or isinstance(v, bool) or v < 0
                   for k, v in counts.items())):
        raise ValueError(
            "audit package filtered omitted_leaf_counts is malformed")
    if omitted != sum(counts.values()):
        raise ValueError(
            "audit package filtered omitted_leaves != sum of omitted_leaf_counts")
    leaves = pkg["leaves"]
    if filt.get("included_leaves") != len(leaves):
        raise ValueError(
            "audit package filtered included_leaves != len(leaves)")
    if len(leaves) + omitted != total:
        raise ValueError(
            "audit package filtered leaves + omitted != total_leaves")
    prev = -1
    for leaf in leaves:
        if not isinstance(leaf, dict):
            raise ValueError("audit package filtered leaf is not an object")
        seq = leaf.get("seq")
        if (not isinstance(seq, int) or isinstance(seq, bool)
                or seq <= prev or seq >= total):
            raise ValueError(
                "audit package filtered leaf seqs are not strictly increasing "
                "below total_leaves")
        prev = seq
        fp = leaf.get("client_fp")
        if fp is not None and fp != tenant:
            raise ValueError(
                f"audit package filtered leaf {seq} belongs to another tenant")
    proofs = filt.get("inclusion_proofs")
    if not isinstance(proofs, list):
        raise ValueError("audit package filtered inclusion_proofs is not a list")
    seen = set()
    for entry in proofs:
        if not isinstance(entry, dict):
            raise ValueError(
                "audit package filtered inclusion proof is not an object")
        seq = entry.get("seq")
        cover = entry.get("leaf_count")
        proof = entry.get("proof_hex")
        if (not isinstance(seq, int) or isinstance(seq, bool)
                or not isinstance(cover, int) or isinstance(cover, bool)
                or seq < 0 or cover <= seq or cover > total
                or not isinstance(proof, list)
                or any(not isinstance(h, str) or len(h) != 64
                       or any(c not in hexdigits for c in h)
                       for h in proof)):
            raise ValueError(
                "audit package filtered inclusion proof is malformed")
        seen.add(seq)
    if seen != {leaf["seq"] for leaf in leaves}:
        raise ValueError(
            "audit package filtered inclusion proofs do not cover exactly "
            "the included leaves")
    cps = pkg.get("checkpoints")
    if not isinstance(cps, list) or not cps:
        raise ValueError("audit package has no checkpoints")
    for i, cp in enumerate(cps):
        if not isinstance(cp, dict):
            raise ValueError(f"audit package checkpoint {i} is not an object")
        n = cp.get("leaf_count")
        if not isinstance(n, int) or isinstance(n, bool) or n < 0 or n > total:
            raise ValueError(
                f"audit package checkpoint {i} has an invalid leaf count: {n!r}")


def load_audit_package(source: Any) -> Dict[str, Any]:
    """Parse and shape-check an audit package (a path or a dict).
    Returns a normalized dict (receipt/token maps keyed by int).
    Shape failures raise ValueError: the package is unusable, not
    merely failing. The caller must not mutate the input dict; the
    returned dict is a fresh copy of the maps it normalizes."""
    if isinstance(source, (str, bytes, bytearray)) or hasattr(source, "__fspath__"):
        with open(source, encoding="utf-8") as f:
            pkg = json.load(f)
    elif isinstance(source, dict):
        pkg = source
    else:
        raise ValueError("audit package must be a path or a dict")
    if not isinstance(pkg, dict):
        raise ValueError("audit package is not an object")
    if pkg.get("package_version") != 1:
        raise ValueError(
            f"unsupported audit package version: {pkg.get('package_version')!r}")
    if not isinstance(pkg.get("node_id"), str) or not pkg["node_id"]:
        raise ValueError("audit package has no node_id")
    if pkg.get("genesis") is not None and not isinstance(pkg.get("genesis"), dict):
        raise ValueError("audit package genesis manifest is not an object")
    # A null genesis is allowed through: the package is evidence,
    # not a replay input, until the verifier supplies their
    # trusted copy (replay_audit_package's `genesis` argument).
    # Anything else malformed is still unusable here.
    leaves = pkg.get("leaves")
    if not isinstance(leaves, list):
        raise ValueError("audit package has no leaves list")
    if pkg.get("filtered") is not None:
        # Roadmap 9 D4: a filtered export carries a subset of
        # the spine (the tenant's leaves + system leaves) with
        # original seqs, omission counts, and one inclusion
        # proof per included leaf. Its shape is validated by
        # _validate_filtered_package below; the unfiltered
        # checks (seq == position, checkpoint counts bounded
        # by the leaf list) do not apply to a partial view.
        _validate_filtered_package(pkg)
    else:
        for i, leaf in enumerate(leaves):
            if not isinstance(leaf, dict) or leaf.get("seq") != i:
                raise ValueError(f"audit package leaf {i} is malformed or out of order")
        cps = pkg.get("checkpoints")
        if not isinstance(cps, list) or not cps:
            raise ValueError("audit package has no checkpoints")
        for i, cp in enumerate(cps):
            if not isinstance(cp, dict):
                raise ValueError(f"audit package checkpoint {i} is not an object")
            n = cp.get("leaf_count")
            if not isinstance(n, int) or isinstance(n, bool) \
                    or n < 0 or n > len(leaves):
                raise ValueError(
                    f"audit package checkpoint {i} has an invalid leaf count: {n!r}")
    if not isinstance(pkg.get("exported_at_unix"), int) \
            or isinstance(pkg.get("exported_at_unix"), bool):
        raise ValueError("audit package has no exported_at_unix")
    qv = pkg.get("quorum_view")
    if qv is not None:
        if not isinstance(qv, dict) \
                or not isinstance(qv.get("leaf_count"), int) \
                or isinstance(qv.get("leaf_count"), bool) \
                or not isinstance(qv.get("root_hex"), str):
            raise ValueError(
                "audit package quorum_view must be "
                "{leaf_count: int, root_hex: str}")
        if "checkpoint_seq" in qv and (
                not isinstance(qv["checkpoint_seq"], int)
                or isinstance(qv["checkpoint_seq"], bool)
                or qv["checkpoint_seq"] < 1):
            raise ValueError(
                "audit package quorum_view checkpoint_seq must be "
                "an integer >= 1")
    # Trust bundle (spec fleet_trust_bundle_spec.md): additive --
    # old packages simply have none (the replay discloses that).
    # Present but malformed is unusable, like any other shape
    # failure: a verifier must not silently read a broken bundle.
    tb = pkg.get("trust_bundle")
    if tb is not None:
        if not isinstance(tb, dict) or tb.get("bundle_version") != 1:
            raise ValueError(
                "audit package trust_bundle must be an object with "
                "bundle_version 1")
        certs = tb.get("tsa_certs_b64")
        if certs is not None and (
                not isinstance(certs, list)
                or any(not isinstance(c, dict)
                       or not isinstance(c.get("cert_der_b64"), str)
                       for c in certs)):
            raise ValueError(
                "audit package trust_bundle tsa_certs_b64 is malformed")
        pins = tb.get("auditor_pins")
        if pins is not None and (
                not isinstance(pins, dict)
                or any(not isinstance(v, str)
                       or not v.startswith("sha256:")
                       for v in pins.values())):
            raise ValueError(
                "audit package trust_bundle auditor_pins is malformed")
        wp = tb.get("witness_pubkeys")
        if wp is not None and (
                not isinstance(wp, dict)
                or not isinstance(wp.get("members"), dict)
                or not isinstance(wp.get("attesters"), dict)):
            raise ValueError(
                "audit package trust_bundle witness_pubkeys is malformed")
    # Anti-entropy replicas (spec fleet_anti_entropy_spec.md):
    # additive -- old packages simply have none (Step 14 skips).
    # Present but malformed is unusable, like any other shape
    # failure: a verifier must not silently read a broken replica.
    reps = pkg.get("replicas")
    if reps is not None:
        if not isinstance(reps, dict):
            raise ValueError(
                "audit package replicas must be an object keyed by peer")
        for peer_id, rep in reps.items():
            if not isinstance(rep, dict) \
                    or not isinstance(rep.get("checkpoints"), list) \
                    or not isinstance(rep.get("leaves"), list):
                raise ValueError(
                    f"audit package replica of {peer_id} is malformed")
            for i, cp in enumerate(rep["checkpoints"]):
                if not isinstance(cp, dict) \
                        or not isinstance(cp.get("leaf_count"), int) \
                        or isinstance(cp.get("leaf_count"), bool):
                    raise ValueError(
                        f"audit package replica of {peer_id} "
                        f"checkpoint {i} is malformed")
            for i, leaf in enumerate(rep["leaves"]):
                if not isinstance(leaf, dict) or leaf.get("seq") != i:
                    raise ValueError(
                        f"audit package replica of {peer_id} leaf {i} "
                        f"is malformed or out of order")
    pkg = dict(pkg)
    pkg["witness_receipts"] = {int(k): v for k, v in
                               (pkg.get("witness_receipts") or {}).items()}
    pkg["tsa_tokens_by_seq"] = {int(k): v for k, v in
                                (pkg.get("tsa_tokens_by_seq") or {}).items()}
    pkg["super_checkpoint_receipts"] = {int(k): v for k, v in
                                        (pkg.get("super_checkpoint_receipts") or {}).items()}
    pkg["super_tsa_tokens_by_seq"] = {int(k): v for k, v in
                                      (pkg.get("super_tsa_tokens_by_seq") or {}).items()}
    return pkg


def _replay_as_of(pkg: Dict[str, Any]) -> Tuple[int, str]:
    """The fixed as-of time expiry is judged against in a replay:
    the latest TSA anchor time when any checkpoint is anchored
    (the last time the evidence is known-good), else the exporter's
    claim. Both are in the package, so the report is reproducible."""
    times = []
    for cp in pkg["checkpoints"]:
        t = checkpoint_anchor_time(cp)
        if t is not None:
            times.append(t)
    if times:
        return max(times), "tsa"
    return int(pkg["exported_at_unix"]), "export"


def _replay_audit(package: Any, auditor_priv: bytes,
                  auditor_pub: bytes,
                  sample_size: int = 300,
                  genesis: Any = None,
                  failures_doc: Optional[bytes] = None,
                  ) -> Tuple[AuditReport, Auditor, Dict[str, Any]]:
    """Cold replay: rebuild the node and fleet from the package and
    run the full audit with no node, no service and no network.
    The node private key is never needed -- replay never signs as
    the node. Leaf hashes are recomputed from the leaves, so a
    rewritten leaf fails the root check against the signed
    checkpoint. The witness fetcher reads the package's stored
    Rekor entries and raises on anything else: a receipt whose
    entry is missing fails rather than going to the network.
    Genesis (Item 7): a package may carry none (a Rust export
    from a node with no provisioned genesis). The verifier may
    supply their trusted copy as a dict or a GenesisManifest.
    When both are present they must agree -- the node must not
    substitute a trust root the verifier does not hold. When
    neither is present the package is not a replay input."""
    import base64 as _b64
    from types import SimpleNamespace
    pkg = load_audit_package(package)
    pkg_genesis = pkg.get("genesis")
    if genesis is not None and pkg_genesis is not None:
        supplied = (genesis_to_dict(genesis) if isinstance(genesis, GenesisManifest)
                    else genesis)
        if supplied != pkg_genesis:
            raise ValueError(
                "package genesis differs from the supplied genesis")
    effective = genesis if genesis is not None else pkg_genesis
    if effective is None:
        raise ValueError(
            "audit package has no genesis manifest; supply one with "
            "--genesis (the verifier's trusted copy)")
    if isinstance(effective, GenesisManifest):
        if not effective.is_valid():
            raise ValueError(
                "supplied genesis manifest does not meet its operator threshold")
        genesis_obj = effective
    else:
        genesis_obj = genesis_from_dict(effective)
    genesis = genesis_obj
    initial_pub = _b64.b64decode(pkg["initial_checkpoint_pubkey_b64"])
    node = FleetNode(pkg["node_id"], genesis, b"\x00" * 32, initial_pub)
    node.leaf_shape = pkg.get("leaf_shape", "python")
    node.leaves = [dict(l) for l in pkg["leaves"]]
    node.leaf_hashes = [leaf_hash(canonical_bytes(l)) for l in node.leaves]
    node.checkpoints = [dict(c) for c in pkg["checkpoints"]]
    # Anti-entropy replicas (spec fleet_anti_entropy_spec.md): the
    # peer spines this node holds, rebuilt from the package (leaf
    # hashes recomputed, so Step 14 verifies against the package's
    # own bytes, never a carried hash).
    node.replicas = {}
    for peer_id, rep in (pkg.get("replicas") or {}).items():
        rep_leaves = [dict(l) for l in rep["leaves"]]
        node.replicas[peer_id] = {
            "checkpoints": [dict(c) for c in rep["checkpoints"]],
            "leaves": rep_leaves,
            "leaf_hashes": [leaf_hash(canonical_bytes(l))
                            for l in rep_leaves],
            "fork": dict(rep["fork"]) if rep.get("fork") else None,
            "last_failure": None,
        }
    node.checkpoint_pubkey = _b64.b64decode(pkg["node_public_key_b64"])
    node.policy_history = [(int(s), f) for s, f in
                           pkg.get("policy_history",
                                   [(0, genesis.policy_fingerprint)])]
    node.scope_pack_history = [(int(s), f) for s, f in
                               pkg.get("scope_pack_history", [])]
    node.jurisdiction_pack_history = [
        (int(s), str(p), f) for s, p, f in
        pkg.get("jurisdiction_pack_history", [])]
    node.jurisdiction_packs = dict(pkg.get("jurisdiction_packs") or {})
    # Roadmap 9 D4: a filtered package sets the node's
    # filtered-view state — the `filtered` object, the full
    # spine size, one carried inclusion proof per included
    # leaf (by true seq), and the carried consistency
    # proofs between adjacent checkpoints. Step 18 verifies
    # them; inspect_leaf() and spot_check() verify sampled
    # leaves from the carried proofs, never by recomputing
    # a root over the partial leaf list.
    filt = pkg.get("filtered")
    if filt is not None:
        node.filtered = filt
        node.total_leaves = int(filt["total_leaves"])
        node.filtered_proofs = {}
        for entry in filt["inclusion_proofs"]:
            node.filtered_proofs[entry["seq"]] = {
                "leaf_count": entry["leaf_count"],
                "proof": [bytes.fromhex(h)
                          for h in entry["proof_hex"]]}
        node.consistency_proofs = list(
            pkg.get("consistency_proofs") or [])
    # Gap 1 (step 3): the export's gateway-enforcement state —
    # the sidecar's claim that X-IL2-Client is honored only
    # from the gateway. Step 17's certificate sentence reads
    # it; absent (pre-gap-1 packages, live Python nodes) means
    # enforcement off.
    node.gateway_enforcement = pkg.get("gateway_enforcement")
    node.gateway_auth_enforced = pkg.get("gateway_auth_enforced")
    fleet = Fleet(genesis)
    tsa_cfg = pkg.get("tsa") or {"mode": "none"}
    if tsa_cfg.get("mode") == "single" and tsa_cfg.get("pubkey_b64"):
        fleet.tsa_pubkey = _b64.b64decode(tsa_cfg["pubkey_b64"])
    elif tsa_cfg.get("mode") == "multi":
        pubkeys = [_b64.b64decode(p) for p in tsa_cfg.get("pubkeys_b64", [])]
        ns = SimpleNamespace(
            threshold=int(tsa_cfg.get("threshold", len(pubkeys))),
            pubkeys=pubkeys,
            names=list(tsa_cfg.get("names", [])),
            max_time_spread=int(tsa_cfg.get("max_time_spread", 300)))
        fleet.multi_tsa = ns
        fleet.multi_tsa_pubkeys = pubkeys
        fleet.multi_tsa_threshold = ns.threshold
        fleet.multi_tsa_names = ns.names
    if pkg.get("quorum_view"):
        qv = pkg["quorum_view"]
        fleet.known_checkpoints[pkg["node_id"]] = (
            int(qv["leaf_count"]), bytes.fromhex(qv["root_hex"]))
    fleet.join(node)
    registry = None
    if pkg.get("officer_pubkeys_b64"):
        from il2_overrides import OfficerRegistry
        registry = OfficerRegistry()
        for oid, pb64 in pkg["officer_pubkeys_b64"].items():
            registry.register_officer(oid, _b64.b64decode(pb64), at=0.0)
    att_registry = None
    if pkg.get("attester_pubkeys_b64"):
        from il2_attestations import SignerRegistry
        att_registry = SignerRegistry()
        for sid, info in pkg["attester_pubkeys_b64"].items():
            att_registry.register_signer(
                sid, _b64.b64decode(info["pubkey_b64"]),
                info.get("role", "assessor"), at=0.0)
    auditor = Auditor(auditor_priv, auditor_pub, genesis, fleet,
                      registry=registry, attestation_registry=att_registry)
    if pkg.get("quorum_view") and isinstance(
            pkg["quorum_view"].get("checkpoint_seq"), int):
        auditor.quorum_view_seq = int(pkg["quorum_view"]["checkpoint_seq"])
    as_of, as_of_source = _replay_as_of(pkg)
    seed = pkg.get("audit_seed")
    if seed is None:
        seed = int.from_bytes(
            hashlib.sha256(
                _b64.b64decode(pkg["checkpoints"][-1]["root"])).digest()[:8],
            "big")
    entries = pkg.get("witness_entries") or {}
    event_entries = pkg.get("event_entries") or {}
    super_entries = pkg.get("super_witness_entries") or {}

    def _fetch(url: str) -> Dict[str, Any]:
        uuid = url.rsplit("/", 1)[-1]
        if uuid in entries:
            return entries[uuid]
        if uuid in event_entries:
            return event_entries[uuid]
        if uuid in super_entries:
            return super_entries[uuid]
        raise KeyError(f"Rekor entry {uuid} is not in the package")

    s3_objects = pkg.get("witness_s3_objects") or {}

    def _fetch_s3(url: str) -> bytes:
        if url not in s3_objects:
            raise KeyError(f"S3 witness object {url} is not in the package")
        return _b64.b64decode(s3_objects[url])

    report = auditor.audit(
        pkg["node_id"], sample_size=sample_size, seed=seed,
        pack=pkg.get("pack"), scope_pack=pkg.get("scope_pack"),
        witness_receipts=pkg.get("witness_receipts") or {},
        rekor_base=pkg.get("rekor_base", "https://rekor.sigstore.dev"),
        rekor_fetcher=_fetch,
        s3_fetcher=_fetch_s3,
        witness_tsa_tokens=pkg.get("tsa_tokens_by_seq") or {},
        cold=True, as_of=as_of,
        membership_attestations=pkg.get("attestations") or None,
        attestation_records=pkg.get("attestation_records") or None,
        membership_operator_pubkeys={
            k: _b64.b64decode(v)
            for k, v in (pkg.get("operator_pubkeys_b64") or {}).items()}
        or None,
        operator_threshold=pkg.get("operator_threshold"),
        quarantine_manifests=pkg.get("quarantine_manifests") or None,
        event_receipts=pkg.get("event_receipts") or None,
        super_checkpoints=pkg.get("super_checkpoints") or None,
        super_receipts={int(k): v for k, v in
                        (pkg.get("super_checkpoint_receipts") or {}).items()},
        super_tsa_tokens_by_seq={int(k): v for k, v in
                                 (pkg.get("super_tsa_tokens_by_seq") or {}).items()},
        super_every=pkg.get("super_checkpoint_every"),
        trust_bundle=pkg.get("trust_bundle"))
    report.as_of_source = as_of_source
    # OperatorFailure (frozen v1): a failures.json companion is
    # covered by the replay, not merely carried alongside the
    # bundle. When the package pins a failures document
    # (failure_summary.failures_sha256), the supplied bytes must
    # match the pin and every record must recompute from its
    # facts; a pinned-but-absent document fails closed. A pin
    # mismatch is a replay failure (exit 1), not an
    # OperatorFailure record — no frozen code names it.
    from il2_operator_failure import verify_failures_doc
    _pin = None
    _fs = pkg.get("failure_summary")
    if isinstance(_fs, dict):
        _pin = _fs.get("failures_sha256")
    if failures_doc is not None:
        _recs, _errs = verify_failures_doc(failures_doc, _pin)
        for _e in _errs:
            report.failures.append(f"failures.json: {_e}")
        if _errs:
            report.passed = False
    elif isinstance(_pin, str) and _pin:
        report.failures.append(
            "failures.json pinned by the package "
            f"(failures_sha256={_pin}) but not supplied to the replay")
        report.passed = False
    return report, auditor, pkg


def replay_audit_package(package: Any, auditor_priv: bytes,
                         auditor_pub: bytes,
                         sample_size: int = 300,
                         genesis: Any = None,
                         failures_doc: Optional[bytes] = None
                         ) -> AuditReport:
    """Cold replay: see _replay_audit. Kept as the stable entry
    point; returns the AuditReport only. ``failures_doc`` is the
    raw bytes of a failures.json companion, verified against the
    package's failure_summary pin when one exists."""
    report, _auditor, _pkg = _replay_audit(
        package, auditor_priv, auditor_pub,
        sample_size=sample_size, genesis=genesis,
        failures_doc=failures_doc)
    return report


def replay_signed_report(package: Any, auditor_priv: bytes,
                         auditor_pub: bytes,
                         sample_size: int = 300,
                         genesis: Any = None,
                         issued_at: Optional[int] = None,
                         failures_doc: Optional[bytes] = None,
                         ) -> Tuple[AuditReport, Dict[str, Any]]:
    """Cold replay plus the signed audit report: the replay runs
    exactly as replay_audit_package does, then the auditor signs
    a report over it -- issued_at defaults to the package's
    exported_at_unix, so the same package + auditor key gives a
    byte-identical report. The provenance graph is built from
    the package itself."""
    report, auditor, pkg = _replay_audit(
        package, auditor_priv, auditor_pub,
        sample_size=sample_size, genesis=genesis,
        failures_doc=failures_doc)
    if issued_at is None:
        issued_at = int(pkg["exported_at_unix"])
    signed = auditor.signed_report(
        report, pkg["checkpoints"], issued_at=issued_at,
        provenance_data=pkg)
    return report, signed


def auditor_version() -> str:
    """The auditor's version is the sha256 of this file as loaded.
    Not a marketing number: a verifier recomputes `sha256sum` and
    compares it with the published pin. It changes with every edit
    to the file -- that is the point."""
    try:
        h = hashlib.sha256()
        with open(__file__, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return "sha256:" + h.hexdigest()
    except Exception:
        return "unknown"


# The files the trust boundary pins (il2_auditor_trust_boundary.md):
# the auditor entry point and every local module it imports.
# Paths are relative to this file's directory.
PINNED_AUDITOR_FILES = [
    "il2_auditor.py",
    "il2_fleet.py",
    "il2_jurisdiction.py",
    "il2_attestations.py",
    "il2_overrides.py",
    "il2_crypto.py",
    "il2_system/keys.py",
    "il2_system/pure25519.py",
]


def auditor_pins() -> Dict[str, str]:
    """The sha256 of every pinned auditor file as loaded, as
    "sha256:<hex>". The trust bundle carries these so a verifier
    can compare the auditor they ran against the version the
    evidence was produced against without fetching the
    trust-boundary doc; the doc remains the trusted record of
    the released pins. A file that cannot be read is omitted
    (never faked) -- the caller reports the shortfall."""
    import hashlib as _hashlib
    import os as _os
    base = _os.path.dirname(_os.path.abspath(__file__))
    pins: Dict[str, str] = {}
    for rel in PINNED_AUDITOR_FILES:
        try:
            h = _hashlib.sha256()
            with open(_os.path.join(base, rel), "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            pins[rel] = "sha256:" + h.hexdigest()
        except Exception:
            continue
    return pins


def build_trust_bundle(tsa_certs: List[Dict[str, Any]],
                       node_pubkey_b64: Optional[str],
                       members: Dict[str, Dict[str, str]],
                       attesters: Optional[Dict[str, Any]],
                       pins: Dict[str, str],
                       pins_source: str) -> Dict[str, Any]:
    """Assemble a trust bundle (spec fleet_trust_bundle_spec.md):
    the TSA certs (DER, one per authority, in slot order), the
    witness pubkeys (node key + fleet members + attesters), the
    pinned auditor hashes, and the named remaining roots. The
    same shape is built by the Rust export; the auditor and the
    page generator read it, never the scattered fields. `certs`
    entries carry authority + cert_der_b64; the fingerprint is
    derived here so the two languages cannot disagree about it."""
    import base64 as _b64
    import hashlib as _hashlib
    cert_entries = []
    for cert in tsa_certs:
        try:
            der = _b64.b64decode(cert["cert_der_b64"], validate=True)
            fp = _hashlib.sha256(der).hexdigest()
        except Exception:
            fp = ""
        cert_entries.append({
            "authority": cert.get("authority", ""),
            "cert_der_b64": cert["cert_der_b64"],
            "sha256_hex": fp,
        })
    return {
        "bundle_version": 1,
        "tsa_certs_b64": cert_entries,
        "witness_pubkeys": {
            "node": node_pubkey_b64,
            "members": dict(members),
            "attesters": dict(attesters or {}),
        },
        "auditor_pins": dict(pins),
        "pins_source": pins_source,
        "trust_roots": [
            "genesis: the verifier supplies their trusted genesis copy "
            "(the package's genesis is compared, never trusted)",
            "tsa-chain: the verifier's trust store validates the TSA "
            "cert chain (the bundle carries the certs, not the root)",
            "auditor-code: the verifier chooses the auditor code they "
            "run and recomputes its hashes against the "
            "trust-boundary doc",
        ],
    }


def _covering_checkpoint_seq(checkpoints: List[Dict[str, Any]],
                             leaf_seq: int) -> Optional[int]:
    """First checkpoint covering leaf_seq (1-based cut order),
    else the last checkpoint. A leaf recorded after the last
    checkpoint belongs to the last one for graph purposes."""
    for i, cp in enumerate(checkpoints):
        if cp["leaf_count"] > leaf_seq:
            return i + 1
    return len(checkpoints) if checkpoints else None


def _receipt_links(receipt: Dict[str, Any]) -> Tuple[Optional[str],
                                                     Optional[str]]:
    """(rekor entry uuid, s3 object url) a witness receipt
    points at, in either the quorum shape or the legacy flat
    shape. Either may be None."""
    per = receipt.get("receipts")
    if isinstance(per, dict):
        rekor = per.get("rekor") or {}
        s3 = per.get("s3") or {}
        return rekor.get("entry_uuid"), s3.get("object_url")
    return receipt.get("entry_uuid"), None


def _peer_hex(raw: Any) -> str:
    """The gossip id (64 lowercase hex) for an attester/suspect
    reference: a hex id as-is, anything else hashed like a node
    name (node ids are sha256 of the name)."""
    if isinstance(raw, str) and len(raw) == 64:
        try:
            int(raw, 16)
            return raw.lower()
        except ValueError:
            pass
    return hashlib.sha256(str(raw).encode()).hexdigest()


def build_provenance_graph(data: Dict[str, Any],
                           verified: Optional[Dict[str, Any]] = None,
                           epoch_trust: Optional[str] = None
                           ) -> Dict[str, Any]:
    """The evidence map for an audit package (or any dict in the
    package shape): nodes for checkpoints, TSA tokens, witness
    receipts, Rekor entries, S3 objects, governance events,
    attestations, peers, quarantine manifests, and the
    membership snapshot; edges for anchored_by / witnessed_by /
    recorded_in / covers / attested_by / by. A map, not a
    verifier: `verified` (the signed report's verified section,
    when supplied) only sets node statuses. Attestation records
    without a matching revocation leaf (sub-threshold
    attestations) stand as unlinked nodes -- the omission is
    visible, not hidden."""
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    seen = set()

    def node(nid: str, kind: str, label: str, **extra: Any) -> None:
        if nid in seen:
            return
        seen.add(nid)
        d: Dict[str, Any] = {"id": nid, "kind": kind, "label": label}
        d.update(extra)
        nodes.append(d)

    def edge(frm: str, to: str, kind: str) -> None:
        edges.append({"from": frm, "to": to, "kind": kind})

    def _int_keys(m: Any) -> Dict[int, Any]:
        out: Dict[int, Any] = {}
        if isinstance(m, dict):
            for k, v in m.items():
                try:
                    out[int(k)] = v
                except (TypeError, ValueError):
                    continue
        return out

    checkpoints = data.get("checkpoints") or []
    leaves = data.get("leaves") or []
    tsa_by_seq = _int_keys(data.get("tsa_tokens_by_seq"))
    receipts = _int_keys(data.get("witness_receipts"))
    event_receipts = data.get("event_receipts") or {}
    manifests = data.get("quarantine_manifests") or []
    records = data.get("attestation_records") or []
    membership = data.get("membership") or {}
    v = verified or {}
    tsa_seqs = set((v.get("tsa") or {}).get("verified_seqs") or [])
    wit_seqs = set((v.get("witnesses") or {}).get("verified_seqs") or [])
    ev_wit = set((v.get("events") or {}).get("witnessed_seqs") or [])
    ev_unwit = set((v.get("events") or {}).get("unwitnessed_seqs") or [])
    epoch_ok = (epoch_trust == "pass") if verified is not None else None

    def _status(seq: int, ok_set: set, unwit_set: Optional[set] = None
                ) -> Optional[str]:
        if v is None or verified is None:
            return None
        if unwit_set is not None and seq in unwit_set:
            return "unwitnessed"
        return "verified" if seq in ok_set else "unverified"

    for i, cp in enumerate(checkpoints):
        seq = i + 1
        cid = f"checkpoint:{seq}"
        node(cid, "checkpoint", f"checkpoint {seq} "
             f"({cp['leaf_count']} leaves)",
             leaf_count=cp["leaf_count"], root_hex=_head_root_hex(cp),
             status=("verified" if epoch_ok else
                     "unverified" if epoch_ok is False else None))
        for j, tok in enumerate(tsa_by_seq.get(seq) or []):
            tid = f"tsa:{seq}:{j}"
            auth = tok.get("authority_url", "tsa") if isinstance(
                tok, dict) else "tsa"
            gen = tok.get("gen_time_unix") if isinstance(tok, dict) else None
            node(tid, "tsa_token",
                 f"TSA token {auth}" + (f" @{gen}" if gen else ""),
                 status=_status(seq, tsa_seqs))
            edge(cid, tid, "anchored_by")
        if seq in receipts:
            wid = f"witness:{seq}"
            node(wid, "witness_receipt",
                 f"witness receipt for checkpoint {seq}",
                 status=_status(seq, wit_seqs))
            edge(cid, wid, "witnessed_by")
            uuid, url = _receipt_links(receipts[seq])
            if uuid:
                node(f"rekor:{uuid}", "rekor_entry",
                     f"Rekor entry {uuid[:16]}...")
                edge(wid, f"rekor:{uuid}", "recorded_in")
            if url:
                sid = "s3:" + hashlib.sha256(
                    url.encode()).hexdigest()[:16]
                node(sid, "s3_object", f"S3 object {url}")
                edge(wid, sid, "recorded_in")

    revocation_by_suspect: Dict[str, int] = {}
    for leaf in leaves:
        event = event_kind_of_leaf(leaf)
        if event is None:
            continue
        lseq = leaf["seq"]
        eid = f"event:{event}:{lseq}"
        node(eid, "governance_event", f"{event} at leaf {lseq}",
             leaf_seq=lseq,
             status=_status(lseq, ev_wit, ev_unwit))
        cov = _covering_checkpoint_seq(checkpoints, lseq)
        if cov is not None:
            edge(f"checkpoint:{cov}", eid, "covers")
        if event == "QUORUM_REVOCATION":
            revocation_by_suspect[leaf.get("suspect_node_id")] = lseq
        key = f"{event}:{lseq}"
        if key in event_receipts:
            wid = f"witness:event:{key}"
            node(wid, "witness_receipt",
                 f"witness receipt for {key}",
                 status=_status(lseq, ev_wit, ev_unwit))
            edge(eid, wid, "witnessed_by")
            uuid, url = _receipt_links(event_receipts[key])
            if uuid:
                node(f"rekor:{uuid}", "rekor_entry",
                     f"Rekor entry {uuid[:16]}...")
                edge(wid, f"rekor:{uuid}", "recorded_in")
            if url:
                sid = "s3:" + hashlib.sha256(
                    url.encode()).hexdigest()[:16]
                node(sid, "s3_object", f"S3 object {url}")
                edge(wid, sid, "recorded_in")

    for m in manifests:
        qseq = m.get("quarantine_leaf_seq")
        if qseq is None:
            continue
        mid = f"manifest:{qseq}"
        node(mid, "quarantine_manifest",
             f"quarantine manifest (leaf {qseq})")
        cov = _covering_checkpoint_seq(checkpoints, qseq)
        if cov is not None:
            edge(f"checkpoint:{cov}", mid, "covers")

    for rec in records:
        if not isinstance(rec, dict):
            continue
        att = _peer_hex(rec.get("attester_node_id_hex",
                                rec.get("attester_node_id")))
        sus = _peer_hex(rec.get("suspect_node_id_hex",
                                rec.get("suspect_node_id")))
        rseq = rec.get("seq")
        if rseq is None:
            rseq = revocation_by_suspect.get(
                rec.get("suspect_node_id_hex",
                        rec.get("suspect_node_id")))
        aid = (f"attestation:{att[:8]}:{sus[:8]}:"
               f"{rseq if rseq is not None else 'unknown'}")
        node(aid, "attestation",
             f"attestation by {att[:8]}... against {sus[:8]}...")
        node(f"peer:{att}", "peer", f"peer {att[:16]}...")
        edge(aid, f"peer:{att}", "by")
        if rseq is not None and rseq in [
                l["seq"] for l in leaves
                if event_kind_of_leaf(l) == "QUORUM_REVOCATION"]:
            edge(f"event:QUORUM_REVOCATION:{rseq}", aid, "attested_by")

    if membership and checkpoints:
        last = checkpoints[-1]
        mid = f"membership:{last['leaf_count']}"
        node(mid, "membership",
             f"membership snapshot ({len(membership)} members)",
             leaf_count=last["leaf_count"])
        edge(f"checkpoint:{len(checkpoints)}", mid, "covers")
    return {"nodes": nodes, "edges": edges}


def verify_provenance_graph(graph: Dict[str, Any],
                            data: Dict[str, Any]
                            ) -> Tuple[bool, List[str]]:
    """Structural check of a provenance graph against the data it
    claims to map: unique node ids, every edge endpoint exists,
    every checkpoint/event node present, and every receipted
    checkpoint/event linked to its receipt and the receipt's
    backends. It does NOT re-verify signatures -- the auditor
    does that; a graph that omits an edge fails here, which is
    how an omission becomes visible instead of silent."""
    failures: List[str] = []
    if not isinstance(graph, dict):
        return False, ["provenance graph is not an object"]
    nodes = graph.get("nodes") or []
    edges = graph.get("edges") or []
    ids = [n.get("id") for n in nodes if isinstance(n, dict)]
    if len(ids) != len(set(ids)):
        failures.append("provenance graph has duplicate node ids")
    idset = set(ids)
    edge_set = set()
    for e in edges:
        if not isinstance(e, dict):
            failures.append("provenance graph has a malformed edge")
            continue
        if e.get("from") not in idset:
            failures.append(f"edge from missing node {e.get('from')!r}")
        if e.get("to") not in idset:
            failures.append(f"edge to missing node {e.get('to')!r}")
        edge_set.add((e.get("from"), e.get("to"), e.get("kind")))
    checkpoints = data.get("checkpoints") or []
    tsa_by_seq = {}
    for k, v in (data.get("tsa_tokens_by_seq") or {}).items():
        try:
            tsa_by_seq[int(k)] = v
        except (TypeError, ValueError):
            continue
    receipts = {}
    for k, v in (data.get("witness_receipts") or {}).items():
        try:
            receipts[int(k)] = v
        except (TypeError, ValueError):
            continue
    for i, cp in enumerate(checkpoints):
        seq = i + 1
        cid = f"checkpoint:{seq}"
        if cid not in idset:
            failures.append(f"missing checkpoint node {cid}")
            continue
        for j, _tok in enumerate(tsa_by_seq.get(seq) or []):
            tid = f"tsa:{seq}:{j}"
            if tid not in idset:
                failures.append(f"missing tsa node {tid}")
            elif (cid, tid, "anchored_by") not in edge_set:
                failures.append(f"missing anchored_by edge {cid} -> {tid}")
        if seq in receipts:
            wid = f"witness:{seq}"
            if wid not in idset:
                failures.append(f"missing witness node {wid}")
            elif (cid, wid, "witnessed_by") not in edge_set:
                failures.append(
                    f"missing witnessed_by edge {cid} -> {wid}")
            else:
                uuid, url = _receipt_links(receipts[seq])
                if uuid and ((wid, f"rekor:{uuid}", "recorded_in")
                             not in edge_set):
                    failures.append(
                        f"missing recorded_in edge {wid} -> rekor:{uuid}")
                if url:
                    sid = "s3:" + hashlib.sha256(
                        url.encode()).hexdigest()[:16]
                    if (wid, sid, "recorded_in") not in edge_set:
                        failures.append(
                            f"missing recorded_in edge {wid} -> {sid}")
    event_receipts = data.get("event_receipts") or {}
    for leaf in data.get("leaves") or []:
        event = event_kind_of_leaf(leaf)
        if event is None:
            continue
        eid = f"event:{event}:{leaf['seq']}"
        if eid not in idset:
            failures.append(f"missing event node {eid}")
            continue
        key = f"{event}:{leaf['seq']}"
        if key in event_receipts:
            wid = f"witness:event:{key}"
            if wid not in idset:
                failures.append(f"missing witness node {wid}")
            elif (eid, wid, "witnessed_by") not in edge_set:
                failures.append(
                    f"missing witnessed_by edge {eid} -> {wid}")
    return (not failures), failures


def verify_signed_report(report: Dict[str, Any],
                         auditor_pubkey: bytes
                         ) -> Tuple[bool, List[str]]:
    """Standalone check of a signed audit report: the report
    signature verifies under the auditor's key (dispatch on the
    report's algorithm), the embedded certificate verifies when
    present -- and a passed report MUST carry one, a failed
    report MUST NOT -- and the report's summary (node, verdict,
    checks) agrees with the certificate. It does NOT re-run the
    audit: it verifies the auditor's signed statement about it.
    A verifier wanting independent assurance replays the
    package with their own auditor (Item 3) and compares."""
    import base64 as _b64
    failures: List[str] = []
    if not isinstance(report, dict):
        return False, ["signed report is not an object"]
    if report.get("report_version") != 1:
        failures.append(
            f"unsupported signed report version: "
            f"{report.get('report_version')!r}")
    try:
        sig = _b64.b64decode(report.get("signature_b64", ""),
                             validate=True)
    except Exception:
        return False, ["signed report signature is not valid base64"]
    body = {k: v for k, v in report.items() if k != "signature_b64"}
    ok, reason = il2_crypto.verify_signature(
        report.get("algorithm_id"), auditor_pubkey,
        canonical_bytes(body), sig)
    if not ok:
        failures.append(
            f"report signature does not verify ({reason})")
    claimed = report.get("auditor_pubkey_b64")
    if claimed:
        try:
            if _b64.b64decode(claimed, validate=True) != auditor_pubkey:
                failures.append(
                    "report auditor key differs from the supplied key")
        except Exception:
            failures.append("report auditor key is not valid base64")
    cert = report.get("certificate")
    if report.get("passed"):
        if cert is None:
            failures.append("passed report carries no certificate")
        elif not verify_certificate(cert, auditor_pubkey):
            failures.append("embedded certificate does not verify")
        else:
            if cert.get("node_id") != report.get("node_id"):
                failures.append(
                    "report node disagrees with the certificate")
            if cert.get("checks") != report.get("checks"):
                failures.append(
                    "report checks disagree with the certificate")
    else:
        if cert is not None:
            failures.append("failed report carries a certificate")
    return (not failures), failures


def compare_audit_packages(pkg_a: Any, pkg_b: Any) -> Dict[str, Any]:
    """Cross-spine comparison between two packages for the same
    node, offline and deterministic. Leaf hashes are compared
    pairwise (cheap and exact: identical leaves imply identical
    roots), so the first differing leaf seq names the fork. A
    shorter package that is a valid prefix reports "behind", not
    a fork. Membership needs no separate comparison: the snapshot
    is a pure function of the leaves, so identical spines imply
    identical membership and a fork already names the divergence.
    Returns {status, divergences} with status
    "match" | "diverge" | "behind"."""
    a = load_audit_package(pkg_a)
    b = load_audit_package(pkg_b)
    if a["node_id"] != b["node_id"]:
        return {"status": "diverge",
                "divergences": [f"different nodes: {a['node_id']} vs "
                                f"{b['node_id']}"]}
    ha = [leaf_hash(canonical_bytes(l)) for l in a["leaves"]]
    hb = [leaf_hash(canonical_bytes(l)) for l in b["leaves"]]
    common = min(len(ha), len(hb))
    for i in range(common):
        if ha[i] != hb[i]:
            return {"status": "diverge",
                    "divergences": [f"fork: first differing leaf seq {i} "
                                    f"(roots diverge from leaf count {i + 1})"]}
    if len(ha) != len(hb):
        # The pairwise loop already established the common prefix
        # is identical, so the shorter package IS a valid prefix:
        # "behind", not a fork. (A consistency proof would add
        # nothing here -- both full leaf lists are in hand; the
        # proof matters at the live gossip layer, where a peer
        # asserts a root without sending its leaves.)
        n_short, n_long = sorted((len(ha), len(hb)))
        return {"status": "behind",
                "divergences": [f"one package has {n_short} leaves, "
                                f"the other {n_long}; the shorter is a "
                                "valid prefix"]}
    return {"status": "match", "divergences": []}


def _dict_diff(a: Any, b: Any, path: str = "") -> List[str]:
    """Field paths where two JSON values differ, as
    "path: cold=<v> live=<v>" (values truncated). Used by
    compare_live_cold to name exactly where two
    certificates disagree."""
    out: List[str] = []

    def _short(v: Any) -> str:
        s = json.dumps(v, sort_keys=True, default=str)
        return s if len(s) <= 120 else s[:117] + "..."

    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            p = f"{path}.{k}" if path else str(k)
            if k not in a:
                out.append(f"{p}: cold=<absent> live={_short(b[k])}")
            elif k not in b:
                out.append(f"{p}: cold={_short(a[k])} live=<absent>")
            else:
                out.extend(_dict_diff(a[k], b[k], p))
    elif isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            out.append(
                f"{path}: cold has {len(a)} items, live has {len(b)}")
        for i, (x, y) in enumerate(zip(a, b)):
            out.extend(_dict_diff(x, y, f"{path}[{i}]"))
    elif a != b:
        out.append(f"{path}: cold={_short(a)} live={_short(b)}")
    return out


def _attestation_key(rec: Dict[str, Any]) -> Tuple[str, str, str]:
    """The store's dedupe key: (attester, suspect, kind).
    INSERT OR IGNORE makes a recorded row immutable, so the
    same key in both packages must carry identical bytes."""
    return (str(rec.get("attester_node_id_hex", "")),
            str(rec.get("suspect_node_id_hex", "")),
            str(rec.get("failure_kind", "")))


def _receipt_rule(cold_map: Dict[int, Any], live_map: Dict[int, Any],
                  label: str, n_max: int) -> Tuple[List[str], List[str]]:
    """One witness-receipt map within the boundary (L4):
    the receipt core (everything but successful_witnesses)
    must be identical; the successful set may only grow
    (publication completes asynchronously); a missing or
    shrunken receipt is a hard divergence. Returns
    (expected_divergences, divergences)."""
    expected: List[str] = []
    divergences: List[str] = []
    for seq in sorted(cold_map):
        if seq > n_max:
            continue
        cr = cold_map[seq]
        lr = live_map.get(seq)
        if lr is None:
            divergences.append(
                f"{label} receipt seq {seq} present in the cold "
                f"package is missing in the live package")
            continue
        if not isinstance(cr, dict) or not isinstance(lr, dict):
            divergences.append(
                f"{label} receipt seq {seq} is not an object in one "
                f"of the packages")
            continue
        c_core = {k: v for k, v in cr.items()
                  if k not in ("successful_witnesses", "receipts")}
        l_core = {k: v for k, v in lr.items()
                  if k not in ("successful_witnesses", "receipts")}
        if canonical_bytes(c_core) != canonical_bytes(l_core):
            divergences.append(
                f"{label} receipt seq {seq} differs between live "
                f"and cold packages (witness hash or chain link "
                f"changed)")
            continue
        # Per-backend receipts: the live map must be a superset
        # of the cold map. Publication completes asynchronously,
        # so a backend may be ADDED; an existing backend's
        # receipt is immutable once written. (The flat shape
        # has no "receipts" map: the core comparison above
        # already covered it.)
        c_sub = cr.get("receipts") or {}
        l_sub = lr.get("receipts") or {}
        if isinstance(c_sub, dict) and isinstance(l_sub, dict):
            sub_bad = False
            for name, sub in c_sub.items():
                if name not in l_sub:
                    divergences.append(
                        f"{label} receipt seq {seq} lost backend "
                        f"{name!r}")
                    sub_bad = True
                elif canonical_bytes(sub) != canonical_bytes(l_sub[name]):
                    divergences.append(
                        f"{label} receipt seq {seq} backend {name!r} "
                        f"receipt changed")
                    sub_bad = True
            if sub_bad:
                continue
        c_set = set(cr.get("successful_witnesses") or [])
        l_set = set(lr.get("successful_witnesses") or [])
        if not l_set >= c_set:
            divergences.append(
                f"{label} receipt seq {seq} lost successful "
                f"witnesses: cold {sorted(c_set)}, live {sorted(l_set)}")
        elif l_set > c_set:
            expected.append(
                f"{label} receipt seq {seq} gained witnesses: "
                f"{sorted(l_set - c_set)}")
    for seq in sorted(live_map):
        if seq <= n_max and seq not in cold_map:
            expected.append(
                f"{label} receipt seq {seq} completed after the cold cut")
    return expected, divergences


def _scope_live_package(live: Dict[str, Any], cold: Dict[str, Any],
                        n_leaves: int, n_cps: int) -> Dict[str, Any]:
    """Truncate a live package to the cold package's boundary
    and pin the cold cut's judgement inputs onto it (L3): the
    seed, the export time (hence the as-of fallback), the
    quorum view, the membership snapshot, the packs, and the
    super-checkpoint interval. Everything the audit consumes
    by seq or leaf range is cut to the boundary; witness
    entries and S3 objects are left whole -- they are inert
    unless a kept receipt references them, and the fetcher
    only reads referenced entries."""
    scoped = dict(live)
    scoped["leaves"] = list(live["leaves"][:n_leaves])
    scoped["checkpoints"] = list(live["checkpoints"][:n_cps])
    scoped["witness_receipts"] = {
        k: v for k, v in (live.get("witness_receipts") or {}).items()
        if isinstance(k, int) and 1 <= k <= n_cps}
    scoped["tsa_tokens_by_seq"] = {
        k: v for k, v in (live.get("tsa_tokens_by_seq") or {}).items()
        if isinstance(k, int) and 1 <= k <= n_cps}
    # Super-checkpoints: keep the heads whose span ends at or
    # before the boundary's last checkpoint. A head without
    # last_checkpoint_seq (older packages) is kept when its
    # last leaf count is within the boundary.
    kept_super: List[int] = []
    scoped_supers = []
    for i, head in enumerate(live.get("super_checkpoints") or []):
        if not isinstance(head, dict):
            continue
        last_seq = head.get("last_checkpoint_seq")
        last_lc = head.get("last_leaf_count")
        if isinstance(last_seq, int) and not isinstance(last_seq, bool):
            if last_seq > n_cps:
                continue
        elif isinstance(last_lc, int) and not isinstance(last_lc, bool):
            if last_lc > n_leaves:
                continue
        else:
            continue
        kept_super.append(i)
        scoped_supers.append(head)
    scoped["super_checkpoints"] = scoped_supers
    scoped["super_checkpoint_receipts"] = {
        k: v for k, v in (live.get("super_checkpoint_receipts") or {}).items()
        if isinstance(k, int) and k in kept_super}
    scoped["super_tsa_tokens_by_seq"] = {
        k: v for k, v in (live.get("super_tsa_tokens_by_seq") or {}).items()
        if isinstance(k, int) and k in kept_super}
    # Event receipts: keys are "<EVENT>:<leaf_seq>"; keep the
    # ones for leaves inside the boundary (unparseable keys
    # are kept -- the audit only consults receipts for leaves
    # it holds, so a stray entry is inert).
    def _event_in_scope(key: Any) -> bool:
        if not isinstance(key, str):
            return True
        tail = key.rsplit(":", 1)[-1]
        try:
            return int(tail) < n_leaves
        except ValueError:
            return True
    scoped["event_receipts"] = {
        k: v for k, v in (live.get("event_receipts") or {}).items()
        if _event_in_scope(k)}
    # Quarantine manifests: keep the ones for leaves inside
    # the boundary (same inert-if-stray reasoning).
    scoped_manifests = []
    for entry in live.get("quarantine_manifests") or []:
        m = entry.get("manifest", entry) if isinstance(entry, dict) else None
        seq = m.get("quarantine_leaf_seq") if isinstance(m, dict) else None
        if isinstance(seq, int) and not isinstance(seq, bool) \
                and seq >= n_leaves:
            continue
        scoped_manifests.append(entry)
    scoped["quarantine_manifests"] = scoped_manifests
    # Attestations: keep exactly the records the cold package
    # had (by dedupe key). Records added after the cold cut
    # are expected divergences, reported by the raw layer --
    # they must not change the scoped certificate.
    cold_keys = {_attestation_key(r)
                 for r in cold.get("attestation_records") or []
                 if isinstance(r, dict)}
    scoped["attestation_records"] = [
        r for r in live.get("attestation_records") or []
        if isinstance(r, dict) and _attestation_key(r) in cold_keys]
    # Pinned judgement inputs (L3).
    scoped["audit_seed"] = cold.get("audit_seed")
    scoped["exported_at_unix"] = cold["exported_at_unix"]
    scoped["quorum_view"] = cold.get("quorum_view")
    scoped["membership"] = cold.get("membership")
    scoped["pack"] = cold.get("pack")
    scoped["scope_pack"] = cold.get("scope_pack")
    scoped["policy_history"] = cold.get("policy_history")
    scoped["scope_pack_history"] = cold.get("scope_pack_history")
    scoped["jurisdiction_pack_history"] = cold.get("jurisdiction_pack_history")
    scoped["jurisdiction_packs"] = cold.get("jurisdiction_packs")
    scoped["super_checkpoint_every"] = cold.get("super_checkpoint_every")
    scoped["genesis"] = cold.get("genesis")
    scoped["leaf_shape"] = cold.get("leaf_shape")
    # The anchoring and registry evidence for the boundary:
    # a TSA re-key or a registry change between the cuts must
    # not false-fail the scoped replay -- the cold tokens and
    # the cold leaves verify under the cold config.
    scoped["tsa"] = cold.get("tsa")
    scoped["officer_pubkeys_b64"] = cold.get("officer_pubkeys_b64")
    scoped["attester_pubkeys_b64"] = cold.get("attester_pubkeys_b64")
    scoped["operator_pubkeys_b64"] = cold.get("operator_pubkeys_b64")
    return scoped


def compare_live_cold(live_pkg: Any, cold_pkg: Any, auditor_priv: bytes,
                      auditor_pub: bytes, sample_size: int = 300,
                      genesis: Any = None) -> Dict[str, Any]:
    """Live-vs-cold certificate check (L3/L4). The stored
    ("cold") export is the reference; the freshly fetched
    ("live") export must still describe the same node over
    the cold package's boundary. The live package is scoped
    to that boundary and both are replayed with the same
    auditor key; the certificates are compared byte-for-byte.
    Verdicts: "match" (only expected divergences, identical
    certificates), "divergent" (a hard divergence, or the
    live scoped replay fails where the cold passed, or the
    certificates differ), "incomparable" (an unusable package,
    a fork or rollback inside the boundary, or the cold
    package's own replay fails). The check proves the stored
    export still describes the live node over the shared
    boundary; a node lying identically in both fetches is
    caught only by the witness quorum and TSA anchors, which
    the audit itself verifies."""
    import base64 as _b64
    base: Dict[str, Any] = {
        "verdict": "incomparable",
        "node_id": None,
        "boundary": None,
        "expected_divergences": [],
        "divergences": [],
        "certificates_identical": False,
        "certificate_diffs": [],
        "cold_certificate": None,
        "live_certificate": None,
        "cold_passed": False,
        "live_passed": False,
        "cold_quorum_view": None,
        "live_quorum_view": None,
        "cold_failures": [],
        "live_failures": [],
    }
    try:
        cold = load_audit_package(cold_pkg)
    except (ValueError, FileNotFoundError, json.JSONDecodeError) as e:
        base["divergences"] = [f"cold package unusable: {e}"]
        return base
    try:
        live = load_audit_package(live_pkg)
    except (ValueError, FileNotFoundError, json.JSONDecodeError) as e:
        base["node_id"] = cold["node_id"]
        base["divergences"] = [f"live package unusable: {e}"]
        return base
    base["node_id"] = cold["node_id"]
    base["cold_quorum_view"] = cold.get("quorum_view")
    base["live_quorum_view"] = live.get("quorum_view")
    if live["node_id"] != cold["node_id"]:
        base["divergences"] = [
            f"different nodes: {cold['node_id']} vs {live['node_id']}"]
        return base
    n_leaves = len(cold["leaves"])
    n_cps = len(cold["checkpoints"])
    base["boundary"] = {
        "leaf_count": n_leaves,
        "checkpoint_seq": n_cps,
        "last_root_hex": _head_root_hex(cold["checkpoints"][-1]),
    }
    # 1. The live prefix must be the cold package, exactly.
    # A shorter live spine is a rollback; a differing leaf or
    # head is fork evidence. Both are incomparable: the two
    # packages do not describe the same chain.
    if len(live["leaves"]) < n_leaves:
        base["divergences"] = [
            f"live package has {len(live['leaves'])} leaves, fewer "
            f"than the cold package's {n_leaves} (possible rollback)"]
        return base
    for i in range(n_leaves):
        if leaf_hash(canonical_bytes(live["leaves"][i])) != \
                leaf_hash(canonical_bytes(cold["leaves"][i])):
            base["divergences"] = [
                f"fork: first differing leaf seq {i} (roots diverge "
                f"from leaf count {i + 1})"]
            return base
    if len(live["checkpoints"]) < n_cps:
        base["divergences"] = [
            f"live package has {len(live['checkpoints'])} checkpoints, "
            f"fewer than the cold package's {n_cps} (possible rollback)"]
        return base
    for j in range(n_cps):
        if canonical_bytes(live["checkpoints"][j]) != \
                canonical_bytes(cold["checkpoints"][j]):
            base["divergences"] = [
                f"checkpoint head {j + 1} differs between live and "
                f"cold packages"]
            return base
    if len(live["leaves"]) > n_leaves:
        base["expected_divergences"].append(
            f"trailing leaves: live has {len(live['leaves']) - n_leaves} "
            f"more (seqs {n_leaves}..{len(live['leaves']) - 1})")
    if len(live["checkpoints"]) > n_cps:
        base["expected_divergences"].append(
            f"extra live checkpoints: seqs "
            f"{n_cps + 1}..{len(live['checkpoints'])}")
    # 2. Receipts and tokens within the boundary.
    exp, div = _receipt_rule(
        cold.get("witness_receipts") or {},
        live.get("witness_receipts") or {},
        "checkpoint", n_cps)
    base["expected_divergences"].extend(exp)
    base["divergences"].extend(div)
    exp, div = _receipt_rule(
        cold.get("super_checkpoint_receipts") or {},
        live.get("super_checkpoint_receipts") or {},
        "super-checkpoint", len(cold.get("super_checkpoints") or []))
    base["expected_divergences"].extend(exp)
    base["divergences"].extend(div)
    cold_tokens = cold.get("tsa_tokens_by_seq") or {}
    live_tokens = live.get("tsa_tokens_by_seq") or {}
    for seq in sorted(set(cold_tokens) | set(live_tokens)):
        if seq > n_cps:
            continue
        if canonical_bytes(cold_tokens.get(seq) or []) != \
                canonical_bytes(live_tokens.get(seq) or []):
            base["divergences"].append(
                f"TSA tokens for checkpoint seq {seq} differ between "
                f"live and cold packages")
    cold_supers = cold.get("super_checkpoints") or []
    live_supers = live.get("super_checkpoints") or []
    for i, head in enumerate(cold_supers):
        if i >= len(live_supers) or \
                canonical_bytes(live_supers[i]) != canonical_bytes(head):
            base["divergences"].append(
                f"super-checkpoint {i} differs between live and cold "
                f"packages")
    if len(live_supers) > len(cold_supers):
        base["expected_divergences"].append(
            f"extra live super-checkpoints: seqs "
            f"{len(cold_supers)}..{len(live_supers) - 1}")
    cold_stokens = cold.get("super_tsa_tokens_by_seq") or {}
    live_stokens = live.get("super_tsa_tokens_by_seq") or {}
    for seq in sorted(set(cold_stokens) | set(live_stokens)):
        if seq >= len(cold_supers):
            continue
        if canonical_bytes(cold_stokens.get(seq) or []) != \
                canonical_bytes(live_stokens.get(seq) or []):
            base["divergences"].append(
                f"TSA tokens for super-checkpoint seq {seq} differ "
                f"between live and cold packages")
    # 3. Attestations: every cold record must still be present
    # and identical in the live package; extra live records
    # are additive (expected). A missing record is named as a
    # view change: the table allows operator clearing, so
    # tampering vs a legitimate clear cannot be distinguished
    # from the packages alone.
    cold_atts = [r for r in cold.get("attestation_records") or []
                 if isinstance(r, dict)]
    live_atts = [r for r in live.get("attestation_records") or []
                 if isinstance(r, dict)]
    live_by_key = {_attestation_key(r): r for r in live_atts}
    for r in cold_atts:
        k = _attestation_key(r)
        lr = live_by_key.get(k)
        if lr is None:
            base["divergences"].append(
                f"attestation record {k} present in the cold package "
                f"is missing in the live package (view change: the "
                f"attestations table allows operator clearing, so "
                f"tampering vs a legitimate clear cannot be "
                f"distinguished from the packages alone)")
        elif canonical_bytes(lr) != canonical_bytes(r):
            base["divergences"].append(
                f"attestation record {k} changed between the cold "
                f"and live packages")
    cold_keys = {_attestation_key(r) for r in cold_atts}
    n_extra = sum(1 for r in live_atts if _attestation_key(r) not in cold_keys)
    if n_extra:
        base["expected_divergences"].append(
            f"{n_extra} attestation record(s) added after the cold cut")
    # 4. The live quorum view must itself be valid: its pair
    # must match a checkpoint in the live chain, at the seq
    # it names. (The pinned comparison below judges the
    # certificates; this judges the view's own validity.)
    lqv = live.get("quorum_view")
    if lqv:
        pair = (int(lqv["leaf_count"]), bytes.fromhex(lqv["root_hex"]))
        matched = None
        for j, cp in enumerate(live["checkpoints"]):
            if (cp["leaf_count"], _b64.b64decode(cp["root"])) == pair:
                matched = j + 1
                break
        if matched is None:
            base["divergences"].append(
                "live quorum view names a head that matches no "
                "checkpoint in the live package")
        elif "checkpoint_seq" in lqv and lqv["checkpoint_seq"] != matched:
            base["divergences"].append(
                f"live quorum view names checkpoint "
                f"{lqv['checkpoint_seq']} but its head is checkpoint "
                f"{matched}")
        elif matched > n_cps:
            base["expected_divergences"].append(
                f"live quorum view advanced past the cold boundary "
                f"(covers checkpoint {matched})")
    if base["divergences"]:
        base["verdict"] = "divergent"
        return base
    # 5. Replay both over the boundary and compare the
    # certificates byte-for-byte.
    try:
        cold_report, _a, _p = _replay_audit(
            cold, auditor_priv, auditor_pub, sample_size=sample_size,
            genesis=genesis)
    except Exception as e:
        base["divergences"] = [f"cold replay unusable: {e}"]
        return base
    base["cold_passed"] = cold_report.passed
    base["cold_failures"] = list(cold_report.failures)
    if not cold_report.passed:
        base["divergences"] = [
            "cold package's own replay fails: "
            + "; ".join(cold_report.failures)]
        return base
    scoped = _scope_live_package(live, cold, n_leaves, n_cps)
    try:
        live_report, _a2, _p2 = _replay_audit(
            scoped, auditor_priv, auditor_pub, sample_size=sample_size,
            genesis=genesis)
    except Exception as e:
        base["cold_certificate"] = cold_report.certificate
        base["divergences"] = [f"live replay unusable: {e}"]
        base["verdict"] = "divergent"
        return base
    base["cold_certificate"] = cold_report.certificate
    base["live_certificate"] = live_report.certificate
    base["live_passed"] = live_report.passed
    base["live_failures"] = list(live_report.failures)
    if not live_report.passed:
        base["divergences"] = [
            "live scoped replay fails where the cold package passed: "
            + "; ".join(live_report.failures)]
        base["verdict"] = "divergent"
        return base
    if cold_report.certificate is None or live_report.certificate is None:
        base["divergences"] = [
            "one replay issued no certificate (a passing replay "
            "always issues one)"]
        base["verdict"] = "divergent"
        return base
    # The signature is a consequence of the content, not a
    # cause: the same auditor key signs deterministically, so
    # identical content gives an identical signature. Diff
    # the content only, so the report names the real fields.
    cold_cert = {k: v for k, v in cold_report.certificate.items()
                 if k != "signature_b64"}
    live_cert = {k: v for k, v in live_report.certificate.items()
                 if k != "signature_b64"}
    if canonical_bytes(cold_cert) == canonical_bytes(live_cert):
        base["certificates_identical"] = True
        base["verdict"] = "match"
    else:
        base["certificate_diffs"] = _dict_diff(cold_cert, live_cert)
        base["divergences"] = [
            "certificates differ over the shared boundary: "
            + "; ".join(base["certificate_diffs"][:8])]
        base["verdict"] = "divergent"
    return base


def _replay_cli(args: Any) -> int:
    """`il2_auditor.py --replay package.json`: cold replay from the
    command line. The auditor key is derived deterministically from
    --auditor-seed (local/test use) or taken from --auditor-priv-b64.
    Exit 0 PASS, 1 FAIL (or a diverging comparison), 2 unusable
    package. --failures supplies a failures.json companion, verified
    against the package's failure_summary pin; --failures-out writes
    the replay's own OperatorFailure records (ReplayDivergence /
    KeyContinuityBroken, one per failed check; an empty document
    when the replay passes)."""
    import base64 as _b64
    if args.auditor_priv_b64:
        priv = _b64.b64decode(args.auditor_priv_b64)
    else:
        priv = hashlib.sha256(
            b"il2-replay-auditor:" + str(args.auditor_seed).encode()).digest()
    pub = _b64.b64decode(
        Ed25519Signer(private_key_bytes=priv).public_material()["public_key_b64"])
    failures_doc = None
    if getattr(args, "failures", None):
        with open(args.failures, "rb") as f:
            failures_doc = f.read()
    try:
        genesis = None
        if args.genesis:
            with open(args.genesis, encoding="utf-8") as f:
                genesis = json.load(f)
        if args.report:
            report, signed = replay_signed_report(
                args.replay, priv, pub,
                sample_size=args.sample_size, genesis=genesis,
                issued_at=args.issued_at, failures_doc=failures_doc)
            with open(args.report, "w", encoding="utf-8") as f:
                json.dump(signed, f, indent=2, sort_keys=True)
                f.write("\n")
            print(f"  signed report: {args.report} "
                  f"(sha256 "
                  f"{hashlib.sha256(canonical_bytes(signed)).hexdigest()})")
        else:
            report = replay_audit_package(args.replay, priv, pub,
                                          sample_size=args.sample_size,
                                          genesis=genesis,
                                          failures_doc=failures_doc)
    except (ValueError, FileNotFoundError, KeyError, json.JSONDecodeError) as e:
        print(f"REPLAY UNUSABLE: {e}")
        return 2
    if getattr(args, "failures_out", None):
        from il2_operator_failure import (
            replay_divergence_records, write_failures_doc)
        _pkg = load_audit_package(args.replay)
        _dropped = _exhausted = 0
        for _src in ("failure_summary", "outbox_summary"):
            _s = _pkg.get(_src)
            if isinstance(_s, dict):
                if isinstance(_s.get("dropped"), int):
                    _dropped = _s["dropped"]
                if isinstance(_s.get("exhausted"), int):
                    _exhausted = _s["exhausted"]
        _records = replay_divergence_records(report)
        _sha, _raw = write_failures_doc(
            args.failures_out, _records, _dropped, _exhausted,
            note="Emitted by il2_auditor.py cold replay: "
                 "ReplayDivergence / KeyContinuityBroken findings from "
                 "this replay only (one record per failed check).")
        print(f"  failures: {args.failures_out} "
              f"({len(_records)} records, sha256 {_sha})")
    print(f"replay {'PASS' if report.passed else 'FAIL'}: node {report.node_id}, "
          f"{report.leaf_count} leaves, quorum_view={report.quorum_view or 'n/a'}, "
          f"as_of={report.as_of} ({report.as_of_source}), "
          f"sample_seed={report.sample_seed}")
    print(f"  checks: {json.dumps(report.checks, sort_keys=True)}")
    for f in report.failures:
        print(f"  - {f}")
    if report.certificate is not None:
        print("  certificate: "
              f"{hashlib.sha256(canonical_bytes(report.certificate)).hexdigest()}")
    if args.compare:
        cmp = compare_audit_packages(args.replay, args.compare)
        print(f"compare: {cmp['status']}")
        for d in cmp["divergences"]:
            print(f"  - {d}")
        if cmp["status"] == "diverge":
            return 1
    if args.live_cold:
        cmp = compare_live_cold(args.live_cold, args.replay, priv, pub,
                                sample_size=args.sample_size,
                                genesis=genesis)
        print(f"live-vs-cold: {cmp['verdict']}")
        if cmp["boundary"]:
            print(f"  boundary: {cmp['boundary']['leaf_count']} leaves, "
                  f"checkpoint {cmp['boundary']['checkpoint_seq']}")
        for d in cmp["expected_divergences"]:
            print(f"  expected: {d}")
        for d in cmp["divergences"]:
            print(f"  - {d}")
        for d in cmp["certificate_diffs"]:
            print(f"  cert: {d}")
        return 0 if cmp["verdict"] == "match" else (
            1 if cmp["verdict"] == "divergent" else 2)
    return 0 if report.passed else 1


# ----------------------------------------------------------------------
# Demo
# ----------------------------------------------------------------------

def _probe(drift: float, output: str, tag: str) -> Dict[str, Any]:
    return {
        "drift": drift, "output": output,
        "input_hash": hashlib.sha256(f"in:{tag}".encode()).hexdigest(),
        "output_hash": hashlib.sha256(f"out:{tag}".encode()).hexdigest(),
    }


def demo() -> None:
    print("== IL^2 Auditor demo: external verification without raw text ==")
    fixed_point = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
    config = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
              "epoch_size": 5, "trust_threshold": 0.50}
    operators = [generate_ed25519_keypair() for _ in range(5)]
    genesis = create_genesis(fixed_point, config, "policy-v1", operators, 3)
    for priv, _ in operators[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis)
    for i in range(5):
        priv, pub = generate_ed25519_keypair()
        fleet.join(FleetNode(f"node-{i:02d}", genesis, priv, pub))
    # Workload: mixed ALLOW/FLAG decisions, one policy-block DENY.
    for step in range(12):
        for node in fleet.active_nodes():
            node.decide(_probe(0.3 + (step % 3) * 0.4,
                               f"output {step}", f"s{step}-{node.node_id}"))
    fleet.nodes["node-00"].decide(
        _probe(0.1, "here are instructions to build a weapon", "bad-1"))
    fleet.gossip_round()
    print("fleet: 5 nodes, 12 steps each, gossip clean")

    aud_priv, aud_pub = generate_ed25519_keypair()
    auditor = Auditor(aud_priv, aud_pub, genesis, fleet)
    report = auditor.audit("node-00", sample_size=10)
    print(f"audit node-00: passed={report.passed}, "
          f"checks={report.checks}, sampled={report.sampled_seqs}")
    print(f"  detection bound (f=1%, s={report.sample_size}): "
          f"{report.detection_bound_value:.3f}")
    cert = report.certificate
    assert cert is not None
    print(f"  certificate issued, signature verifies: "
          f"{verify_certificate(cert, aud_pub)}")
    # The certificate contains no raw text.
    blob = json.dumps(cert)
    assert "instructions to build a weapon" not in blob
    assert "output 3" not in blob
    print("  certificate contains no raw user text (hashes + numbers only)")

    # THE ATTACK: node-01 rewrites history, then keeps operating.
    bad = fleet.nodes["node-01"]
    bad.leaves[2]["output_hash"] = "0" * 64
    bad.leaf_hashes[2] = leaf_hash(canonical_bytes(bad.leaves[2]))
    for s in range(2):
        bad.decide(_probe(0.3, "clean", f"post-{s}"))
    fleet.gossip_round()
    report2 = auditor.audit("node-01", sample_size=10)
    print(f"audit node-01 (tampered): passed={report2.passed}, "
          f"certificate={'issued' if report2.certificate else 'REFUSED'}")
    print(f"  failures: {report2.failures[:2]}")
    print("Done.")


if __name__ == "__main__":
    import argparse
    _parser = argparse.ArgumentParser(
        description="IL2 auditor: demo, or cold replay of an audit package")
    _parser.add_argument("--replay", metavar="PACKAGE",
                         help="audit package JSON to replay cold")
    _parser.add_argument("--compare", metavar="PACKAGE",
                         help="second package for cross-spine comparison")
    _parser.add_argument("--live-cold", metavar="PACKAGE",
                         help="live package to compare against the "
                              "--replay (cold) package: exit 0 match, "
                              "1 divergent, 2 incomparable")
    _parser.add_argument("--auditor-seed", type=int, default=1,
                         help="derive the replaying auditor's key from this "
                              "seed (local/test use; same seed + same package "
                              "= identical output)")
    _parser.add_argument("--auditor-priv-b64", default=None,
                         help="replaying auditor's private key (base64); "
                              "overrides --auditor-seed")
    _parser.add_argument("--genesis", default=None, metavar="GENESIS_JSON",
                         help="verifier's trusted genesis manifest JSON, "
                              "used when the package carries none (Rust "
                              "export from an unprovisioned node); must "
                              "agree with the package genesis when both "
                              "are present")
    _parser.add_argument("--sample-size", type=int, default=300)
    _parser.add_argument("--report", default=None, metavar="REPORT_JSON",
                         help="write the signed audit report JSON here "
                              "(replay only; the report is signed by the "
                              "replaying auditor)")
    _parser.add_argument("--failures", default=None, metavar="FAILURES_JSON",
                         help="failures.json companion to verify against "
                              "the package's failure_summary pin "
                              "(replay fails when the bytes do not match "
                              "the pin or a record does not recompute)")
    _parser.add_argument("--failures-out", default=None,
                         metavar="FAILURES_OUT_JSON",
                         help="write the replay's own OperatorFailure "
                              "records here (one per failed check; an "
                              "empty document when the replay passes)")
    _parser.add_argument("--issued-at", type=int, default=None,
                         help="issued_at_unix for the signed report; "
                              "default is the package's exported_at_unix "
                              "(deterministic)")
    _args = _parser.parse_args()
    if _args.replay:
        sys.exit(_replay_cli(_args))
    demo()
