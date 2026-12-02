#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Attestation anchoring tests (roadmap 7, D2 + auditor batch step).

Covers, with no wall clock and no network:
  1. the postcard canonical gains the three trailing freshness
     varints (issued_at_ns, expires_at_ns, attester_seq) after
     the algorithm discriminant, preserving the old bytes as a
     prefix, and reproduces the Rust golden exactly;
  2. the auditor's ATTESTATION_BATCH step in
     verify_evidence_bundle: the root rebuilds from the
     supplied records; a deleted record, a tampered record, a
     wrong root, an expires<=issued window, a duplicate
     (attester, seq) with differing bytes, and an unknown kind
     all fail; a record expired at the package cut time is
     disclosed, not failed; an empty batch leaf fails; a
     record ABOVE the node's last-seen seq for its attester
     (or from an attester with no last-seen seq in the
     package) is disclosed, never failed -- a record at or
     below last-seen is the normal counted case and discloses
     nothing (integration correction to the literal contract);
  5. the shared batch helper (audit_attestation_batches)
     directly: a bad signature fails even though the root
     still rebuilds (the root is over canonical bytes, not
     signatures); an unknown attester fails; the Rust
     algorithm_id field name is honoured; no batch leaves
     passes with count 0;
  6. replay Step 15 through Auditor.audit: a batch leaf in
     the spine verifies against supplied records (pass, and
     the certificate scope names it); a deleted record fails
     the audit; without records the step skips;
  3. Fleet seq handling: a replayed seq is rejected, an older
     seq after a newer one is rejected, last-seen moves only
     on signature-verified frames, and legacy seq-0 records
     still count;
  4. the provenance classifier (event_kind_of_leaf) returns
     None for ATTESTATION_BATCH -- it is not a governance
     event, so no arm is added (symmetric with the Rust
     governance_event_kind).

Run with /home/hatch/workspace/il2venv/bin/python (plain asserts, house style).
"""
import base64
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey)

from il2_attestations import SignerRegistry
from il2_auditor import (Auditor, GOVERNANCE_EVENTS,
                         audit_attestation_batches, event_kind_of_leaf,
                         event_payload_from_leaf,
                         verify_evidence_bundle)
from il2_fleet import (Fleet, FleetNode, PeerAttestation,
                       canonical_bytes, create_genesis, leaf_hash,
                       merkle_root, peer_attestation_canonical,
                       sign_attestation)
from keys import generate_ed25519_keypair

# Fixed seeds, mirroring test_il2_evidence.py (deterministic).
NODE_SEED = bytes([0x33] * 32)
MEMBER_SEED = bytes([0xA1] * 32)
MEMBER2_SEED = bytes([0xA2] * 32)
MEMBER_ID = "a1" * 32
MEMBER2_ID = "a2" * 32
SUSPECT = bytes([0x22] * 32)
SUSPECT_HEX = SUSPECT.hex()

ISSUED = 1_700_000_000_000_000_000
EXPIRES = ISSUED + 86_400_000_000_000  # +24h
ISSUED_S = 1_700_000_000
CUT_FRESH_S = ISSUED_S + 3600
CUT_EXPIRED_S = ISSUED_S + 7200

# The Rust golden (roadmap 7): issued 1700000000000000000,
# expires +24h, seq 7, signed with the 0x42 key.
RUST_GOLDEN_CANONICAL_HEX = "111111111111111111111111111111111111111111111111111111111111111122222222222222222222222222222222222222222222222222222222222222220042393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393a32018080a8b1e39fe7cb178080e4bbacf2facb1707"

node_key = Ed25519PrivateKey.from_private_bytes(NODE_SEED)
node_pub_b64 = base64.b64encode(
    node_key.public_key().public_bytes_raw()).decode()
member_key = Ed25519PrivateKey.from_private_bytes(MEMBER_SEED)
member2_key = Ed25519PrivateKey.from_private_bytes(MEMBER2_SEED)
member_pub = member_key.public_key().public_bytes_raw()
member_pub_b64 = base64.b64encode(member_pub).decode()
member_fp = hashlib.sha256(member_pub).hexdigest()
member2_pub = member2_key.public_key().public_bytes_raw()
member2_pub_b64 = base64.b64encode(member2_pub).decode()
member2_fp = hashlib.sha256(member2_pub).hexdigest()


def _b64(b):
    return base64.b64encode(b).decode()


def _record(attester_hex, attester_key, kind, detail,
            issued=ISSUED, expires=EXPIRES, seq=1):
    """A D4-shaped bundle record, signed over the postcard
    canonical with the freshness fields."""
    canonical = peer_attestation_canonical(
        bytes.fromhex(attester_hex), SUSPECT, kind, detail, "ed25519",
        issued_at_ns=issued, expires_at_ns=expires, attester_seq=seq)
    return {"attester_node_id_hex": attester_hex,
            "suspect_node_id_hex": SUSPECT_HEX,
            "failure_kind": kind, "detail": detail,
            "signature_b64": _b64(attester_key.sign(canonical)),
            "received_at_ns": issued,
            "issued_at_ns": issued, "expires_at_ns": expires,
            "attester_seq": seq, "algorithm": "ed25519"}


def _batch_leaf(seq, records):
    """The batch leaf the sidecar writes at a checkpoint cut:
    the covered identities sorted by (attester, suspect, kind,
    seq) -- the root-computation order -- with the Merkle root
    over leaf_hash(canonical bytes) in that order."""
    pairs = sorted(
        [({"attester_id": r["attester_node_id_hex"],
           "suspect_id": r["suspect_node_id_hex"],
           "failure_kind": r["failure_kind"],
           "attester_seq": r["attester_seq"]}, r) for r in records],
        key=lambda p: (p[0]["attester_id"], p[0]["suspect_id"],
                       p[0]["failure_kind"], p[0]["attester_seq"]))
    hashes = []
    for _ident, _rec in pairs:
        hashes.append(leaf_hash(peer_attestation_canonical(
            bytes.fromhex(_rec["attester_node_id_hex"]),
            bytes.fromhex(_rec["suspect_node_id_hex"]),
            _rec["failure_kind"], _rec["detail"],
            _rec.get("algorithm", "ed25519"),
            issued_at_ns=_rec.get("issued_at_ns", 0),
            expires_at_ns=_rec.get("expires_at_ns", 0),
            attester_seq=_rec.get("attester_seq", 0))))
    return {"seq": seq, "event": "ATTESTATION_BATCH",
            "attestation_root": merkle_root(hashes).hex(),
            "attestation_count": len(pairs),
            "records": [p[0] for p in pairs]}


def _bundle(records, batch_leaf, exported_at_unix,
            attestation_seqs=None):
    """A minimal evidence bundle: signed head, two members,
    the records, and the spine (two NODE_ADDED leaves plus
    the batch leaf). No TSA tokens and no witness receipt --
    those sections are skip-or-zero, not failures."""
    leaves = [
        {"seq": 0, "event": "NODE_ADDED", "node_id_hex": MEMBER_ID,
         "public_key_b64": member_pub_b64,
         "public_key_sha256": member_fp},
        {"seq": 1, "event": "NODE_ADDED", "node_id_hex": MEMBER2_ID,
         "public_key_b64": member2_pub_b64,
         "public_key_sha256": member2_fp},
        batch_leaf,
    ]
    root = merkle_root(
        [leaf_hash(canonical_bytes(l)) for l in leaves]).hex()
    head = {"node_id": "sidecar-01", "leaf_count": 3, "root": root,
            "algorithm_id": "ed25519"}
    head["signature_b64"] = _b64(node_key.sign(canonical_bytes(head)))
    bundle = {"bundle_version": 1, "checkpoint_seq": 1, "leaf_count": 3,
              "checkpoint": head, "node_public_key_b64": node_pub_b64,
              "attestations": [dict(r) for r in records],
              "membership": [{"node_id_hex": MEMBER_ID,
                              "public_key_sha256": member_fp,
                              "public_key_b64": member_pub_b64},
                             {"node_id_hex": MEMBER2_ID,
                              "public_key_sha256": member2_fp,
                              "public_key_b64": member2_pub_b64}],
              "exported_at_unix": exported_at_unix}
    if attestation_seqs is not None:
        bundle["attestation_seqs"] = attestation_seqs
    return bundle, leaves


def _rec_a():
    return _record(MEMBER_ID, member_key, "consistency",
                   "root mismatch at leaf 9")


def _rec_b():
    return _record(MEMBER2_ID, member2_key, "probe_divergence",
                   "bad sig on checkpoint 1")


def main():
    # 1. Canonical encoding --------------------------------------
    attester = bytes([0x11] * 32)
    suspect = bytes([0x22] * 32)
    detail = "9" * 64 + ":2"
    old = (attester + suspect + b"\x00" + b"\x42"
           + detail.encode("utf-8") + b"\x01")
    new = peer_attestation_canonical(attester, suspect, "consistency",
                                     detail)
    assert new == old + b"\x00\x00\x00", (
        "new canonical is not the old bytes plus three zero varints")
    assert new[:len(old)] == old, "old field order is not a prefix"
    golden = peer_attestation_canonical(
        attester, suspect, "consistency", detail,
        issued_at_ns=1700000000000000000,
        expires_at_ns=1700086400000000000, attester_seq=7)
    assert golden.hex() == RUST_GOLDEN_CANONICAL_HEX, (
        "canonical does not reproduce the Rust golden")
    assert golden != new, "freshness fields must change the bytes"
    for bad in ({"issued_at_ns": -1}, {"expires_at_ns": -5},
                {"attester_seq": -1}, {"attester_seq": True},
                {"issued_at_ns": "1700000000000000000"}):
        try:
            peer_attestation_canonical(attester, suspect, "consistency",
                                       detail, **bad)
            raise AssertionError(f"accepted bad freshness value {bad}")
        except ValueError:
            pass
    print("1 canonical: old bytes are a prefix, Rust golden reproduces, "
          "bad freshness values raise")

    # 2. Auditor batch step ---------------------------------------
    # 2a. Good bundle: root rebuilds, both records verify.
    rec_a, rec_b = _rec_a(), _rec_b()
    bundle, leaves = _bundle(
        [rec_a, rec_b], _batch_leaf(2, [rec_a, rec_b]), CUT_FRESH_S,
        attestation_seqs={MEMBER_ID: 1, MEMBER2_ID: 1})
    result = verify_evidence_bundle(bundle, leaves=leaves)
    assert result["status"] == "pass", result["failures"]
    assert result["verified"]["attestations"] == 2, result["verified"]
    assert result["verified"]["attestation_batches"] == 1, \
        result["verified"]
    seq_disclosed = [d for d in result["disclosed"]
                     if "last-seen" in d]
    assert len(seq_disclosed) == 0, result["disclosed"]
    assert not any("expired" in d for d in result["disclosed"]), \
        result["disclosed"]
    print("2a batch: root rebuilds, 2 records verify, normally-counted "
          "records disclose nothing on seq")

    # 2a'. A record ABOVE last-seen is the anomaly: disclosed,
    # never failed, bundle still passes.
    rec_a2 = _record(MEMBER_ID, member_key, "consistency",
                     "root mismatch at leaf 9", seq=2)
    bundle, leaves = _bundle(
        [rec_a2, rec_b], _batch_leaf(2, [rec_a2, rec_b]), CUT_FRESH_S,
        attestation_seqs={MEMBER_ID: 1, MEMBER2_ID: 1})
    result = verify_evidence_bundle(bundle, leaves=leaves)
    assert result["status"] == "pass", result["failures"]
    assert result["verified"]["attestation_batches"] == 1
    seq_disclosed = [d for d in result["disclosed"]
                     if "last-seen" in d]
    assert len(seq_disclosed) == 1, result["disclosed"]
    assert "seq 2" in seq_disclosed[0] and "last-seen seq 1" in seq_disclosed[0], \
        seq_disclosed
    print("2a' batch: seq above last-seen disclosed (not failed), "
          "bundle still passes")

    # 2a''. An attester with no last-seen seq in the package at
    # all discloses the same way.
    bundle, leaves = _bundle(
        [rec_a, rec_b], _batch_leaf(2, [rec_a, rec_b]), CUT_FRESH_S,
        attestation_seqs={MEMBER2_ID: 1})
    result = verify_evidence_bundle(bundle, leaves=leaves)
    assert result["status"] == "pass", result["failures"]
    seq_disclosed = [d for d in result["disclosed"]
                     if "last-seen" in d]
    assert len(seq_disclosed) == 1, result["disclosed"]
    assert MEMBER_ID in seq_disclosed[0], seq_disclosed
    print("2a'' batch: attester with no last-seen seq disclosed "
          "(not failed), bundle still passes")

    # 2a'''. A legacy package with no attestation_seqs at all
    # discloses nothing on seq (no state to judge against).
    bundle, leaves = _bundle(
        [rec_a, rec_b], _batch_leaf(2, [rec_a, rec_b]), CUT_FRESH_S)
    result = verify_evidence_bundle(bundle, leaves=leaves)
    assert result["status"] == "pass", result["failures"]
    assert not any("last-seen" in d for d in result["disclosed"]), \
        result["disclosed"]
    print("2a''' batch: legacy package without attestation_seqs "
          "discloses nothing on seq")

    # 2b. Deleted record: the batch still lists it.
    bundle, leaves = _bundle(
        [rec_a], _batch_leaf(2, [rec_a, rec_b]), CUT_FRESH_S)
    result = verify_evidence_bundle(bundle, leaves=leaves)
    assert result["status"] == "fail", result
    assert any("missing from the bundle" in f
               for f in result["failures"]), result["failures"]
    print("2b batch: deleted record fails (missing from the bundle)")

    # 2c. Tampered record: same identity, different bytes. The
    # tamper breaks the signature, so the per-record loop (and
    # the helper's own signature check) fails it before the
    # root rebuild is even reached -- a tampered record cannot
    # pass the signature check with the attester's key.
    tampered = _rec_b()
    tampered["detail"] = "tampered detail"
    bundle, leaves = _bundle(
        [rec_a, tampered], _batch_leaf(2, [rec_a, _rec_b()]),
        CUT_FRESH_S)
    result = verify_evidence_bundle(bundle, leaves=leaves)
    assert result["status"] == "fail", result
    assert any("signature does not verify" in f
               for f in result["failures"]), result["failures"]
    print("2c batch: tampered record fails (signature does not verify)")

    # 2d. Wrong root, all records present.
    leaf = _batch_leaf(2, [rec_a, rec_b])
    leaf["attestation_root"] = "00" * 32
    bundle, leaves = _bundle([rec_a, rec_b], leaf, CUT_FRESH_S)
    result = verify_evidence_bundle(bundle, leaves=leaves)
    assert result["status"] == "fail", result
    assert any("does not rebuild" in f for f in result["failures"]), \
        result["failures"]
    print("2d batch: wrong root fails (does not rebuild)")

    # 2e. expires <= issued: correctly signed, structurally invalid.
    bad_window = _record(MEMBER_ID, member_key, "consistency",
                         "bad window", issued=ISSUED, expires=ISSUED,
                         seq=2)
    bundle, leaves = _bundle(
        [rec_a, bad_window], _batch_leaf(2, [rec_a, bad_window]),
        CUT_FRESH_S)
    result = verify_evidence_bundle(bundle, leaves=leaves)
    assert result["status"] == "fail", result
    assert any("expires at or before it is issued" in f
               for f in result["failures"]), result["failures"]
    print("2e batch: expires<=issued fails")

    # 2f. Duplicate (attester, seq) with differing bytes.
    dup = _record(MEMBER_ID, member_key, "probe_divergence",
                  "same seq, different claim", seq=1)
    bundle, leaves = _bundle(
        [rec_a, dup], _batch_leaf(2, [rec_a]), CUT_FRESH_S)
    result = verify_evidence_bundle(bundle, leaves=leaves)
    assert result["status"] == "fail", result
    assert any("reuses attester seq 1" in f
               for f in result["failures"]), result["failures"]
    print("2f batch: duplicate (attester, seq) with differing bytes fails")

    # 2g. Unknown failure kind.
    unknown = dict(_rec_a())
    unknown["failure_kind"] = "nope"
    bundle, leaves = _bundle(
        [unknown, rec_b], _batch_leaf(2, [rec_a, rec_b]), CUT_FRESH_S)
    result = verify_evidence_bundle(bundle, leaves=leaves)
    assert result["status"] == "fail", result
    assert any("does not verify" in f and "unknown peer attestation kind" in f
               for f in result["failures"]), result["failures"]
    print("2g batch: unknown failure kind fails")

    # 2h. Expired at cut time: disclosed, not failed.
    stale = _record(MEMBER2_ID, member2_key, "probe_divergence",
                    "bad sig on checkpoint 1",
                    issued=ISSUED, expires=ISSUED + 3_600_000_000_000,
                    seq=1)
    bundle, leaves = _bundle(
        [rec_a, stale], _batch_leaf(2, [rec_a, stale]), CUT_EXPIRED_S)
    result = verify_evidence_bundle(bundle, leaves=leaves)
    assert result["status"] == "pass", result["failures"]
    assert result["verified"]["attestation_batches"] == 1, \
        result["verified"]
    assert len(result["disclosed"]) == 1, result["disclosed"]
    assert "expired at the package cut time" in result["disclosed"][0], \
        result["disclosed"]
    print("2h batch: record expired at cut time disclosed, not failed")

    # 2i. Empty batch leaf: the sidecar never writes one.
    empty = {"seq": 2, "event": "ATTESTATION_BATCH",
             "attestation_root": merkle_root([]).hex(),
             "attestation_count": 0, "records": []}
    bundle, leaves = _bundle([rec_a], empty, CUT_FRESH_S)
    result = verify_evidence_bundle(bundle, leaves=leaves)
    assert result["status"] == "fail", result
    assert any("covers zero records" in f
               for f in result["failures"]), result["failures"]
    print("2i batch: empty batch leaf fails (sidecar never writes one)")

    # 2j. Seq above last-seen (corrected direction): the node
    # processed nothing from these attesters yet the bundle
    # supplies seq-1 records -- disclosed, never failed.
    bundle, leaves = _bundle(
        [rec_a, rec_b], _batch_leaf(2, [rec_a, rec_b]), CUT_FRESH_S,
        attestation_seqs={MEMBER_ID: 0, MEMBER2_ID: 0})
    result = verify_evidence_bundle(bundle, leaves=leaves)
    assert result["status"] == "pass", result["failures"]
    seq_disclosed = [d for d in result["disclosed"]
                     if "last-seen" in d]
    assert len(seq_disclosed) == 2, result["disclosed"]
    print("2j batch: seq above last-seen disclosed (not failed)")

    # 3. Fleet seq handling ---------------------------------------
    fixed_point = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
    config = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
              "epoch_size": 5, "trust_threshold": 0.50}
    ops = [generate_ed25519_keypair() for _ in range(5)]
    genesis = create_genesis(fixed_point, config, "policy-v1", ops, 3)
    for priv, _ in ops[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis)
    for i in range(3):
        priv, pub = generate_ed25519_keypair()
        fleet.join(FleetNode(f"node-{i:02d}", genesis, priv, pub))
    suspect = "node-02"
    peers = [n for n in fleet.active_nodes() if n.node_id != suspect]
    attester = peers[0]

    def _att(peer, seq, detail, kind="consistency"):
        return sign_attestation(PeerAttestation(
            peer.node_id, suspect, kind, detail,
            issued_at_ns=ISSUED, expires_at_ns=EXPIRES,
            attester_seq=seq), peer._ckpt_priv)

    assert fleet.next_attestation_seq(attester.node_id) == 1
    att1 = _att(attester, 1, "history check failed")
    assert fleet.add_attestation(att1) is True
    assert fleet.add_attestation(att1) is False  # exact replay
    assert fleet.next_attestation_seq(attester.node_id) == 2
    # A second attestation from the same attester needs a
    # different kind: the (attester, suspect, kind) dedupe
    # counts one attestation per kind, as before.
    att2 = _att(attester, 2, "history check failed again",
                kind="probe_divergence")
    assert fleet.add_attestation(att2) is True
    # An older seq after a newer one is a replay, even
    # re-signed and with a kind the dedupe would accept.
    att_old = _att(attester, 1, "history check failed (again)",
                   kind="bad_signature")
    assert fleet.add_attestation(att_old) is False
    # A forged high seq must not move last-seen: the next valid
    # seq still counts afterwards.
    forged = PeerAttestation(attester.node_id, suspect, "consistency",
                             "forged", issued_at_ns=ISSUED,
                             expires_at_ns=EXPIRES, attester_seq=99)
    forged.signature_b64 = sign_attestation(
        PeerAttestation(attester.node_id, suspect, "consistency",
                        "forged", issued_at_ns=ISSUED,
                        expires_at_ns=EXPIRES, attester_seq=99),
        generate_ed25519_keypair()[0]).signature_b64
    assert fleet.add_attestation(forged) is False
    att3 = _att(attester, 3, "history check failed a third time",
                kind="policy_violation")
    assert fleet.add_attestation(att3) is True
    assert fleet._attestation_last_seq[attester.node_id] == 3
    # A dedupe drop still moves last-seen (signature verified).
    dupe = _att(attester, 4, "different detail, same attester/suspect/kind")
    assert fleet.add_attestation(dupe) is False  # dedupe, not seq
    assert fleet._attestation_last_seq[attester.node_id] == 4
    # Legacy seq-0 records still count (no seq check). The
    # kind must be one this attester has not recorded yet --
    # bad_signature is free (the older-seq probe above was
    # rejected before recording).
    legacy = _att(attester, 0, "legacy, no seq",
                  kind="bad_signature")
    assert fleet.add_attestation(legacy) is True
    assert fleet._attestation_last_seq[attester.node_id] == 4
    # Quorum still works over sequenced attestations: the
    # second peer's seq 1 counts independently (per-attester).
    peer2 = peers[1]
    assert fleet.next_attestation_seq(peer2.node_id) == 1
    assert fleet.add_attestation(_att(peer2, 1, "history check failed")) \
        is True
    assert fleet.maybe_quarantine(suspect) is True
    print("3 fleet: replay/older-seq rejected, last-seen moves only on "
          "verified frames, legacy seq-0 counts, quorum still isolates")

    # 4. Provenance classifier ------------------------------------
    assert "ATTESTATION_BATCH" not in GOVERNANCE_EVENTS
    batch = {"seq": 2, "event": "ATTESTATION_BATCH",
             "attestation_root": "ab" * 32, "attestation_count": 1,
             "records": []}
    assert event_kind_of_leaf(batch) is None
    try:
        event_payload_from_leaf(batch)
        raise AssertionError("batch leaf classified as a governance event")
    except ValueError as e:
        assert "not a governance event" in str(e)
    assert event_kind_of_leaf(
        {"event": "QUARANTINED",
         "breach": "QUORUM_REVOCATION"}) == "QUORUM_REVOCATION"
    print("4 classifier: ATTESTATION_BATCH returns None "
          "(not a governance event), no arm added")

    # 5. Shared helper, direct -------------------------------------
    pubkeys = {MEMBER_ID: member_pub, MEMBER2_ID: member2_pub}
    rec_a, rec_b = _rec_a(), _rec_b()
    leaves5 = [{}, _batch_leaf(2, [rec_a, rec_b])]
    h = audit_attestation_batches(leaves5, [rec_a, rec_b], pubkeys)
    assert h["status"] == "pass", h["failures"]
    assert h["count"] == 1 and h["anchored_records"] == 2, h
    assert h["verified_seqs"] == [2], h
    # 5a. Bad signature: the root still rebuilds (it is over
    # canonical bytes, which carry no signature) -- the helper
    # must fail on the signature alone.
    bad_sig = _rec_b()
    bad_sig["signature_b64"] = rec_a["signature_b64"]
    h = audit_attestation_batches(leaves5, [rec_a, bad_sig], pubkeys)
    assert h["status"] == "fail", h
    assert any("does not verify" in f for f in h["failures"]), h["failures"]
    # 5b. Unknown attester: no membership pubkey, fail closed.
    h = audit_attestation_batches(leaves5, [rec_a, rec_b],
                                  {MEMBER_ID: member_pub})
    assert h["status"] == "fail", h
    assert any("not in the membership" in f for f in h["failures"]), \
        h["failures"]
    # 5c. The Rust algorithm_id field name is honoured.
    rec_id = _rec_a()
    rec_id["algorithm_id"] = rec_id.pop("algorithm")
    h = audit_attestation_batches(
        [{}, _batch_leaf(2, [rec_id, rec_b])], [rec_id, rec_b], pubkeys)
    assert h["status"] == "pass", h["failures"]
    # 5d. No batch leaves: nothing was due, pass with count 0.
    h = audit_attestation_batches([{}], [rec_a, rec_b], pubkeys)
    assert h["status"] == "pass" and h["count"] == 0, h
    print("5 helper: pass, bad-signature fails (root alone is not "
          "enough), unknown attester fails closed, algorithm_id "
          "honoured, no batches passes")

    # 6. Step 15 through Auditor.audit ------------------------------
    ops = [generate_ed25519_keypair() for _ in range(5)]
    genesis6 = create_genesis([0.10, 0.20, 0.30, 0.40, 0.50, 0.60,
                               0.70, 0.80],
                              {"k_max": 0.888, "epsilon_initial": 0.80,
                               "max_grace": 6, "epoch_size": 5,
                               "trust_threshold": 0.50},
                              "policy-v1", ops, 3)
    for priv, _ in ops[:3]:
        genesis6.add_signature(priv)
    fleet6 = Fleet(genesis6)
    npriv, npub = generate_ed25519_keypair()
    node6 = FleetNode("node-00", genesis6, npriv, npub)
    fleet6.join(node6)
    for _i in range(4):
        _p, _q = generate_ed25519_keypair()
        fleet6.join(FleetNode(f"node-0{_i + 1}", genesis6, _p, _q))
    for _step in range(6):
        for _node in fleet6.active_nodes():
            _node.decide({"drift": 0.3, "output": "output",
                          "input_hash": "a" * 64, "output_hash": "b" * 64})
    registry6 = SignerRegistry()
    registry6.register_signer(MEMBER_ID, member_pub, "peer", at=0.0)
    registry6.register_signer(MEMBER2_ID, member2_pub, "peer", at=0.0)
    apriv, apub = generate_ed25519_keypair()
    auditor6 = Auditor(apriv, apub, genesis6, fleet6,
                       attestation_registry=registry6)
    batch6 = _batch_leaf(len(node6.leaves), [rec_a, rec_b])
    # The system-leaf carve-out in inspect_leaf requires a
    # timestamp and the policy in force (the Rust store adds
    # both to system leaves); the batch leaf needs them too.
    batch6["timestamp"] = "2026-11-20T14:00:00+00:00"
    batch6["policy_fingerprint"] = "policy-v1"
    # It DOES need node_id: the auditor checks every leaf
    # names its node. Append through _append_leaf so the
    # node's cached leaf_hashes stays in step (a raw
    # leaves.append leaves the chain proof one leaf short).
    # And append BEFORE the gossip round, so the quorum view
    # covers the batch leaf -- appending after it reads as a
    # split view (the node shows the auditor a root the fleet
    # never saw).
    batch6["node_id"] = "node-00"
    node6._append_leaf(batch6)
    fleet6.gossip_round()
    report6 = auditor6.audit("node-00", sample_size=10,
                             attestation_records=[rec_a, rec_b])
    assert report6.passed, report6.failures
    assert report6.checks["attestation_batches"] == "pass", report6.checks
    assert report6.attestation_batch_count == 1, report6
    assert "Attestation batches:" in report6.certificate["scope"], \
        report6.certificate["scope"]
    print("6 Step 15: batch leaf in the spine verifies against "
          "supplied records; certificate scope names it")
    # 6a. Deleted record: the audit fails on the batch.
    report6b = auditor6.audit("node-00", sample_size=10,
                              attestation_records=[rec_a])
    assert not report6b.passed, report6b
    assert report6b.checks["attestation_batches"] == "fail", report6b.checks
    assert any("missing from the bundle" in f
               for f in report6b.failures), report6b.failures
    print("6a Step 15: deleted record fails the audit")
    # 6b. No records supplied: the step skips, the audit passes.
    report6c = auditor6.audit("node-00", sample_size=10)
    assert report6c.passed, report6c.failures
    assert report6c.checks["attestation_batches"] == "skip", report6c.checks
    print("6b Step 15: no records supplied, step skips")

    print("test_il2_attestation_anchoring: OK")


if __name__ == "__main__":
    main()
