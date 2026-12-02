# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Governance-event witnessing tests (2026-11-18, Item 6): the
four governance events (QUORUM_REVOCATION, KEY_REVOCATION,
NODE_ADDED, NODE_REMOVED) as signed witness artifacts with
quorum receipts and a per-stream chain, the auditor's Step 12,
and cold replay with event receipts. House style: plain
asserts, run directly."""

import base64
import hashlib
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from il2_auditor import (audit_governance_witness, audit_membership,
                         build_audit_package, build_event_payload,
                         event_kind_of_leaf, event_payload_from_leaf,
                         replay_audit_package, verify_event_receipt,
                         Auditor)
from il2_fleet import (canonical_bytes, create_genesis, Fleet, FleetNode,
                       inclusion_proof, leaf_hash, merkle_root,
                       PeerAttestation, sign_attestation, verify_inclusion)
from keys import generate_ed25519_keypair
from dsse_test_helpers import make_dsse_entry

seed_key = Ed25519PrivateKey.from_private_bytes(bytes([0x42]) * 32)
pubkey_b64 = base64.b64encode(seed_key.public_key().public_bytes_raw()).decode()


# DSSE entries come from dsse_test_helpers.make_dsse_entry (2026-11-27).




def quorum_receipt(witness_hash, previous, rekor=None, s3=None, required=2):
    receipts = {}
    if rekor is not None:
        receipts["rekor"] = rekor
    if s3 is not None:
        receipts["s3"] = s3
    return {"required_witnesses": required,
            "successful_witnesses": sorted(receipts),
            "witness_hash": witness_hash,
            "previous_witness_hash": previous,
            "receipts": receipts}


# --- fixtures: three governance leaves, chained artifacts ---

_pub_a = bytes([0xA1] * 32)
_pub_a_b64 = base64.b64encode(_pub_a).decode()
_fp_a = hashlib.sha256(_pub_a).hexdigest()

leaves = [
    {"event": "KEY_REVOCATION", "node_id": "node-00", "seq": 0,
     "compromised_key_id": "hsm-key-v3",
     "compromised_key_sha256": "c4" * 32,
     "reason": "key lost", "revoking_admin_identity": "admin-1",
     "containment_action": "deny"},
    {"event": "NODE_ADDED", "node_id": "node-00", "seq": 1,
     "node_id_hex": "a1" * 32, "public_key_b64": _pub_a_b64,
     "public_key_sha256": _fp_a, "added_by": "operator-1",
     "reason": "peer joined", "operator_signature_b64": None},
    {"event": "QUARANTINED", "breach": "QUORUM_REVOCATION",
     "node_id": "node-00", "seq": 2,
     "suspect_node_id": "b2" * 32, "attestations": 3, "needed": 3,
     "output_hash": base64.b64encode(bytes(32)).decode(),
     "policy_fingerprint": "test-policy"},
]

# Artifact 1: first event, previous null. Artifact 2:
# previous = hash of artifact 1. Artifact 3: previous = hash
# of artifact 1 too (event 2 was never published — the chain
# is membership, not adjacency).
artifacts = []
previous = None
for i, leaf in enumerate(leaves):
    payload = event_payload_from_leaf(leaf)
    payload["previous_witness_hash"] = previous
    s = seed_key.sign(canonical_bytes(payload))
    artifacts.append({"payload": payload,
                      "signature_b64": base64.b64encode(s).decode(),
                      "pubkey_b64": pubkey_b64,
                      "algorithm_id": payload["algorithm_id"]})
    previous = hashlib.sha256(canonical_bytes(artifacts[-1])).hexdigest()
    if i == 0:
        hash1 = previous
        previous = hash1
    elif i == 1:
        hash2 = previous
        previous = hash1  # artifact 3 links to 1, skipping 2
    else:
        hash3 = previous
artifact_hashes = [hashlib.sha256(canonical_bytes(a)).hexdigest()
                   for a in artifacts]
assert artifact_hashes[0] == hash1 and artifact_hashes[1] == hash2
assert artifacts[1]["payload"]["previous_witness_hash"] == hash1
assert artifacts[2]["payload"]["previous_witness_hash"] == hash1

entries = {}
for i, a in enumerate(artifacts):
    uuid = "entry-" + artifact_hashes[i][:16]
    entries[uuid] = make_dsse_entry(a, seed_key, i, artifact_hashes)


def fake_rekor(url):
    return entries[url.rsplit("/", 1)[-1]]


S3_BASE = "http://127.0.0.1:18082/il2-live-witness"
EVENT_KEYS = ["KEY_REVOCATION:0", "NODE_ADDED:1", "QUORUM_REVOCATION:2"]
s3_objects = {}
for i, a in enumerate(artifacts):
    slug = EVENT_KEYS[i].replace(":", "-")
    url = f"{S3_BASE}/il2-witness/node-00/event-{slug}.json"
    s3_objects[url] = canonical_bytes(a)


def fake_s3(url):
    if url not in s3_objects:
        raise KeyError(f"no such object {url}")
    return s3_objects[url]


def rekor_receipt_for(i):
    return {"backend": "rekor", "log_index": i,
            "entry_uuid": "entry-" + artifact_hashes[i][:16],
            "integrated_time": 1700000000, "tree_size": 3,
            "root_hash": merkle_root([bytes.fromhex(h) for h in artifact_hashes]).hex(),
            "witness_hash": artifact_hashes[i],
            "artifact_signature_b64": artifacts[i]["signature_b64"],
            "event_key": EVENT_KEYS[i], "leaf_seq": i}


def s3_receipt_for(i):
    slug = EVENT_KEYS[i].replace(":", "-")
    url = f"{S3_BASE}/il2-witness/node-00/event-{slug}.json"
    return {"backend": "s3", "bucket": "il2-live-witness",
            "key": f"il2-witness/node-00/event-{slug}.json",
            "object_url": url,
            "witness_hash": artifact_hashes[i],
            "event_key": EVENT_KEYS[i], "leaf_seq": i}


# --- section 1: the event golden (cross-track with Rust) ---

# The fixed QUORUM_REVOCATION payload the Rust test pins:
# node-00, leaf 42, suspect a1*32, 3 of 3, zero root.
golden_fields = {"suspect_node_id": "a1" * 32, "attestations": 3,
                 "needed": 3,
                 "output_hash": base64.b64encode(bytes(32)).decode(),
                 "policy_fingerprint": "test-policy"}
golden = build_event_payload("QUORUM_REVOCATION", "node-00", 42,
                             golden_fields, None)
sig = base64.b64encode(seed_key.sign(canonical_bytes(golden))).decode()
assert sig == ("pvBkAkwJ65nG3T+oJigXd44ze0oqBMYk1YmLNiJ4TYLbB5XShrhHcTjeHslqy5GEf3DspsfsmexiVL38MEtqCA=="), sig
artifact = {"payload": golden, "signature_b64": sig,
            "pubkey_b64": pubkey_b64,
            "algorithm_id": golden["algorithm_id"]}
assert hashlib.sha256(canonical_bytes(artifact)).hexdigest() == \
    "18b9ca89c0a2aee73960b3f3f4d8484e78d7e927eb6f4a1ee39698324e16a225"
# The same event with a predecessor signs differently.
chained = build_event_payload("QUORUM_REVOCATION", "node-00", 42,
                              golden_fields, "aa" * 32)
assert seed_key.sign(canonical_bytes(chained)) != \
    seed_key.sign(canonical_bytes(golden))
# A GOSSIP_DIVERGENCE quarantine is not a governance event.
assert event_kind_of_leaf({"event": "QUARANTINED",
                           "breach": "GOSSIP_DIVERGENCE"}) is None
assert event_kind_of_leaf(leaves[2]) == "QUORUM_REVOCATION"
print("section 1: event golden + chain link changes the signature OK")

# --- section 2: quorum pass (2/2, both backends, chained) ---

receipts = {
    EVENT_KEYS[0]: quorum_receipt(hash1, None, rekor_receipt_for(0),
                                  s3_receipt_for(0)),
    EVENT_KEYS[1]: quorum_receipt(hash2, hash1, rekor_receipt_for(1),
                                  s3_receipt_for(1)),
    EVENT_KEYS[2]: quorum_receipt(hash3, hash1, rekor_receipt_for(2),
                                  s3_receipt_for(2)),
}
status, fails, verified = verify_event_receipt(
    leaves[1], receipts[EVENT_KEYS[1]], "https://rekor.test", fake_rekor,
    node_pubkey_b64=pubkey_b64, s3_fetcher=fake_s3)
assert status == "pass" and sorted(verified) == ["rekor", "s3"], (status, fails)
res = audit_governance_witness(leaves, receipts, "https://rekor.test",
                               fake_rekor, pubkey_b64, s3_fetcher=fake_s3)
assert res["status"] == "pass", res
assert res["witnessed_seqs"] == [0, 1, 2] and res["unwitnessed_seqs"] == [], res
assert res["required"] == 2 and res["count"] == 3, res
print("section 2: quorum 2/2 pass OK")

# --- section 3: quorum fail (1/2) names the shortfall ---

one = {EVENT_KEYS[0]: quorum_receipt(hash1, None, rekor_receipt_for(0), None)}
status, fails, verified = verify_event_receipt(
    leaves[0], one[EVENT_KEYS[0]], "https://rekor.test", fake_rekor,
    node_pubkey_b64=pubkey_b64, s3_fetcher=fake_s3)
assert status == "fail" and verified == ["rekor"], (status, fails)
assert any("quorum not met" in f and "1 of 2" in f for f in fails), fails
res = audit_governance_witness(leaves, one, "https://rekor.test",
                               fake_rekor, pubkey_b64, s3_fetcher=fake_s3)
assert res["status"] == "fail" and res["witnessed_seqs"] == [0], res
assert res["unwitnessed_seqs"] == [1, 2], res
print("section 3: quorum 1/2 fails naming the shortfall OK")

# --- section 4: chain break — previous points nowhere published ---

# Only event 3's receipt is supplied: its link (hash1) is a
# real signature-covered value, but event 1 was never
# published in this view, so the chain check fails.
res = audit_governance_witness(
    leaves, {EVENT_KEYS[2]: receipts[EVENT_KEYS[2]]},
    "https://rekor.test", fake_rekor, pubkey_b64, s3_fetcher=fake_s3)
assert res["status"] == "fail", res
assert any("previous_witness_hash" in f for f in res["failures"]), res["failures"]
assert res["witnessed_seqs"] == [], res
print("section 4: chain break fails OK")

# --- section 5: chain membership, not adjacency ---

# Event 3 links to 1, skipping 2 (never published): the link
# is a member of the earlier published set, so it passes.
receipts3 = {
    EVENT_KEYS[0]: receipts[EVENT_KEYS[0]],
    EVENT_KEYS[2]: receipts[EVENT_KEYS[2]],
}
res = audit_governance_witness(leaves, receipts3, "https://rekor.test",
                               fake_rekor, pubkey_b64, s3_fetcher=fake_s3)
assert res["status"] == "pass", res
assert res["witnessed_seqs"] == [0, 2] and res["unwitnessed_seqs"] == [1], res
print("section 5: chain membership (skip unpublished) OK")

# --- section 6: S3 failure modes ---

# Tampered object bytes: the content hash no longer matches.
tampered = dict(s3_objects)
url1 = f"{S3_BASE}/il2-witness/node-00/event-KEY_REVOCATION-0.json"
tampered[url1] = b'{"payload": {"event": "forged"}}'
status, fails, verified = verify_event_receipt(
    leaves[0], receipts[EVENT_KEYS[0]], "https://rekor.test", fake_rekor,
    node_pubkey_b64=pubkey_b64,
    s3_fetcher=lambda u: tampered[u])
assert status == "fail" and verified == ["rekor"], (status, fails)
assert any("s3" in f.lower() for f in fails), fails

# Missing object: the S3 claim cannot be checked.
status, fails, verified = verify_event_receipt(
    leaves[0], receipts[EVENT_KEYS[0]], "https://rekor.test", fake_rekor,
    node_pubkey_b64=pubkey_b64,
    s3_fetcher=lambda u: (_ for _ in ()).throw(KeyError("gone")))
assert status == "fail" and verified == ["rekor"], (status, fails)
print("section 6: S3 tamper + missing object fail OK")

# --- section 7: payloads rebuilt from real FleetNode leaves ---

FIXED_POINT = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
CONFIG = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
          "epoch_size": 5, "trust_threshold": 0.50}
ops = [generate_ed25519_keypair() for _ in range(5)]
genesis = create_genesis(FIXED_POINT, CONFIG, "policy-v1", ops, 3)
for priv, _ in ops[:3]:
    genesis.add_signature(priv)
fleet = Fleet(genesis)
node_priv, node_pub = generate_ed25519_keypair()
node = FleetNode("node-00", genesis, node_priv, node_pub)
fleet.join(node)
op_priv, op_pub = generate_ed25519_keypair()
# Four decisions, then the three system-leaf events.
for step in range(4):
    node.decide({"drift": 0.3, "output": f"output {step}",
                 "input_hash": hashlib.sha256(f"in:{step}".encode()).hexdigest(),
                 "output_hash": hashlib.sha256(f"out:{step}".encode()).hexdigest()})
node.record_key_revocation("hsm-key-v3", "c4" * 32, "key lost",
                           "admin-1", "deny")
node.record_node_added(_fp_a, _pub_a, "operator-1", "peer joined",
                       operator_priv=op_priv)
node.record_node_removed(_fp_a, "operator-1", "peer left",
                         operator_priv=op_priv)
assert len(node.leaves) == 7, len(node.leaves)
for seq in (4, 5, 6):
    leaf = node.leaves[seq]
    assert event_kind_of_leaf(leaf) is not None, leaf
    payload = event_payload_from_leaf(leaf)
    assert payload["leaf_seq"] == seq and payload["node_id"] == "node-00"
    # The payload rebuilds from the leaf's own fields: the
    # operator signature rides along for membership leaves.
    if seq in (5, 6):
        assert payload["operator_signature_b64"], payload
# The fleet-quarantined leaf (the Item 3 deferred fix): the
# suspect, the count, and the threshold are ON the leaf now.
# NOTE: distinct ids — a second "node-00" here would replace
# the section-8 node in the fleet.
nodes = {}
for i in range(5):
    priv, pub = generate_ed25519_keypair()
    n = FleetNode(f"qnode-0{i}", genesis, priv, pub)
    fleet.join(n)
    nodes[f"qnode-0{i}"] = n
suspect = nodes["qnode-01"]
suspect_hex = hashlib.sha256(b"qnode-01").hexdigest()
suspect.record_node_added(suspect_hex, suspect.checkpoint_pubkey,
                          "operator-1", "peer joined")
for peer_id in ("qnode-00", "qnode-02", "qnode-03"):
    peer = nodes[peer_id]
    fleet.add_attestation(sign_attestation(
        PeerAttestation(peer.node_id, "qnode-01", "consistency",
                        "history check failed"), peer._ckpt_priv))
assert fleet.maybe_quarantine("qnode-01") is True
qleaf = suspect.leaves[-1]
assert qleaf["event"] == "QUARANTINED"
assert qleaf["breach"] == "QUORUM_REVOCATION"
assert qleaf["suspect_node_id"] == suspect_hex, qleaf
assert qleaf["attestations"] == 3 and qleaf["needed"] == 3, qleaf
assert event_kind_of_leaf(qleaf) == "QUORUM_REVOCATION"
payload = event_payload_from_leaf(qleaf)
assert payload["suspect_node_id"] == suspect_hex
# Step 11 passes for the quarantined node now that the
# suspect was an active member at the revocation seq.
mem = audit_membership(suspect.leaves)
assert mem["status"] == "pass", mem
print("section 7: real-leaf payloads + quarantine-leaf fix OK")

# --- section 8: auditor integration + cold replay ---

# The node from section 7, checkpointed, with both events
# witnessed (key revocation at seq 4, node added at seq 5).
node.checkpoint(force=True)
assert len(node.checkpoints) == 1, len(node.checkpoints)
node_key = Ed25519PrivateKey.from_private_bytes(node_priv)
pub0 = base64.b64encode(node_pub).decode()
live_entries = {}
live_s3 = {}
live_receipts = {}
prev = None
for leaf_seq in (4, 5):
    leaf = node.leaves[leaf_seq]
    payload = event_payload_from_leaf(leaf)
    payload["previous_witness_hash"] = prev
    sig = base64.b64encode(node_key.sign(canonical_bytes(payload))).decode()
    artifact = {"payload": payload, "signature_b64": sig, "pubkey_b64": pub0,
                "algorithm_id": payload["algorithm_id"]}
    h = hashlib.sha256(canonical_bytes(artifact)).hexdigest()
    prev = h
    uuid = "entry-" + h[:16]
    live_entries[uuid] = make_dsse_entry(artifact, node_key, 0, [h])
    key = f"{leaf['event']}:{leaf_seq}"
    slug = key.replace(":", "-")
    url = f"{S3_BASE}/il2-witness/node-00/event-{slug}.json"
    live_s3[url] = base64.b64encode(canonical_bytes(artifact)).decode()
    live_receipts[key] = quorum_receipt(
        h, payload["previous_witness_hash"],
        {"backend": "rekor", "log_index": 0, "entry_uuid": uuid,
         "integrated_time": 1700000000, "tree_size": 1, "root_hash": h,
         "witness_hash": h, "artifact_signature_b64": sig,
         "event_key": key, "leaf_seq": leaf_seq},
        {"backend": "s3", "bucket": "il2-live-witness",
         "key": f"il2-witness/node-00/event-{slug}.json",
         "object_url": url, "witness_hash": h,
         "event_key": key, "leaf_seq": leaf_seq})
# A gossip round so the fleet holds an independent quorum
# view of node-00's checkpoint (live audit requires one).
fleet.gossip_round()
aud_priv, aud_pub = generate_ed25519_keypair()
auditor = Auditor(aud_priv, aud_pub, genesis, fleet)
report = auditor.audit(
    "node-00", sample_size=4, event_receipts=live_receipts,
    rekor_base="https://rekor.test",
    rekor_fetcher=lambda u: live_entries[u.rsplit("/", 1)[-1]],
    s3_fetcher=lambda u: base64.b64decode(live_s3[u]))
assert report.checks["governance_witness"] == "pass", report.checks
assert report.governance_witnessed_seqs == [4, 5], report
# Seq 6 (the removal) has no receipt: disclosed, not failed.
assert report.governance_unwitnessed_seqs == [6], report
assert report.passed, report.failures
assert "not witnessed" in report.certificate["scope"], report.certificate["scope"]

# Cold replay from a package carrying the event receipts,
# the Rekor entries, and the S3 objects: offline,
# deterministic. A third event recorded afterwards with no
# receipt is disclosed, not failed, and the certificate says
# so.
pkg = build_audit_package(
    node, fleet, event_receipts=live_receipts,
    event_entries=live_entries, s3_objects=live_s3)
rep1 = replay_audit_package(pkg, aud_priv, aud_pub)
rep2 = replay_audit_package(pkg, aud_priv, aud_pub)
assert rep1.checks["governance_witness"] == "pass", rep1.checks
assert rep1.certificate == rep2.certificate, "replay must be deterministic"
assert rep1.governance_witnessed_seqs == [4, 5], rep1
assert rep1.governance_unwitnessed_seqs == [6], rep1
node.record_key_revocation("hsm-key-v4", "d5" * 32, "key rotated out",
                           "admin-1", "deny")
pkg2 = build_audit_package(
    node, fleet, event_receipts=live_receipts,
    event_entries=live_entries, s3_objects=live_s3)
rep3 = replay_audit_package(pkg2, aud_priv, aud_pub)
assert rep3.checks["governance_witness"] == "pass", rep3.checks
assert rep3.governance_unwitnessed_seqs == [6, 7], rep3
assert "not witnessed" in rep3.certificate["scope"], rep3.certificate["scope"]
print("section 8: auditor + cold replay with event receipts OK")

# --- section 9: the Item 8 event-payload rebuild ---
# A NODE_ADDED leaf recorded by the Item 8 Rust sidecar
# carries operator_algorithm_id, and the sidecar's published
# event payload carries it too -- so the auditor's rebuild
# must carry it, or the witness hash diverges (caught live
# 2026-11-18, run 18). A pre-Item-8 leaf without the field
# rebuilds WITHOUT the key (not null), matching the payload
# the old sidecar published.
leaf8 = dict(leaves[1])
leaf8["operator_algorithm_id"] = "ed25519"
p8 = event_payload_from_leaf(leaf8)
assert p8["operator_algorithm_id"] == "ed25519", p8
assert p8["operator_signature_b64"] is None, p8
p_legacy = event_payload_from_leaf(leaves[1])
assert "operator_algorithm_id" not in p_legacy, p_legacy
assert p_legacy["operator_signature_b64"] is None, p_legacy
print("section 9: operator_algorithm_id rebuild (Item 8 + legacy) OK")

print("ALL GOVERNANCE-WITNESS ASSERTIONS OK")
