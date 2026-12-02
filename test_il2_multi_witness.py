# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Multi-witness tests (2026-11-18, Item 5): quorum receipts
(Rekor + S3), the previous_witness_hash chain, and the
auditor's quorum + chain checks. House style: plain asserts,
run directly."""

import base64
import hashlib
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from il2_auditor import (audit_witness, build_audit_package,
                         build_witness_payload, replay_audit_package,
                         verify_witness_receipt, Auditor)
from il2_fleet import (canonical_bytes, create_genesis, Fleet, FleetNode,
                       inclusion_proof, leaf_hash, merkle_root, verify_inclusion)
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


# --- fixtures: two checkpoints, chained artifacts ---

heads = []
for i in range(3):
    heads.append({"node_id": "node-00", "epoch": i, "leaf_count": (i + 1) * 4,
                  "root": hashlib.sha256(f"root-{i}".encode()).hexdigest(),
                  "signature_b64": "c2ln"})

# Artifact 1: first publication, previous null. Artifact 2:
# previous = hash of artifact 1. Artifact 3: previous = hash
# of artifact 1 too (checkpoint 2 was never published — the
# chain is membership, not adjacency).
artifacts = []
previous = None
for i in range(3):
    payload = build_witness_payload(heads[i], i + 1, [], previous)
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
s3_objects = {}
for i, a in enumerate(artifacts):
    url = f"{S3_BASE}/il2-witness/node-00/checkpoint-{i + 1}.json"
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
            "checkpoint_root": heads[i]["root"],
            "tsa_gen_time": 0}


def s3_receipt_for(i):
    url = f"{S3_BASE}/il2-witness/node-00/checkpoint-{i + 1}.json"
    return {"backend": "s3", "bucket": "il2-live-witness",
            "key": f"il2-witness/node-00/checkpoint-{i + 1}.json",
            "object_url": url,
            "witness_hash": artifact_hashes[i],
            "checkpoint_root": heads[i]["root"],
            "tsa_gen_time": 0}


# --- section 1: the chain link is covered by the signature ---

# The same payload with a different previous signs differently:
# a reordered artifact cannot be passed off as the first.
payload_first = build_witness_payload(heads[0], 1, [], None)
payload_chained = build_witness_payload(heads[0], 1, [], hash1)
assert payload_first != payload_chained
assert seed_key.sign(canonical_bytes(payload_first)) != \
    seed_key.sign(canonical_bytes(payload_chained))
print("section 1: chain link changes the signature OK")

# --- section 2: quorum pass (2/2, both backends, chained) ---

receipts = {
    1: quorum_receipt(hash1, None, rekor_receipt_for(0), s3_receipt_for(0)),
    2: quorum_receipt(hash2, hash1, rekor_receipt_for(1), s3_receipt_for(1)),
}
status, fails, verified = verify_witness_receipt(
    heads[1], receipts[2], "https://rekor.test", fake_rekor,
    tsa_tokens=[], checkpoint_seq=2, node_pubkey_b64=pubkey_b64,
    s3_fetcher=fake_s3)
assert status == "pass" and sorted(verified) == ["rekor", "s3"], (status, fails)
res = audit_witness(heads[:2], receipts, "https://rekor.test", fake_rekor,
                    {1: [], 2: []}, pubkey_b64, s3_fetcher=fake_s3)
assert res["status"] == "pass", res
assert res["verified_seqs"] == [1, 2] and res["quorum_seqs"] == [1, 2], res
assert res["required"] == 2 and res["count"] == 2, res
print("section 2: quorum 2/2 pass OK")

# --- section 3: quorum fail (1/2) names the shortfall ---

one = {1: quorum_receipt(hash1, None, rekor_receipt_for(0), None)}
status, fails, verified = verify_witness_receipt(
    heads[0], one[1], "https://rekor.test", fake_rekor,
    tsa_tokens=[], checkpoint_seq=1, node_pubkey_b64=pubkey_b64,
    s3_fetcher=fake_s3)
assert status == "fail" and verified == ["rekor"], (status, fails)
assert any("quorum not met" in f and "1 of 2" in f for f in fails), fails
res = audit_witness(heads[:1], one, "https://rekor.test", fake_rekor,
                    {1: []}, pubkey_b64, s3_fetcher=fake_s3)
assert res["status"] == "fail" and res["quorum_seqs"] == [], res
assert res["verified_seqs"] == [1], res  # one backend verified, quorum not met
print("section 3: quorum 1/2 fails naming the shortfall OK")

# --- section 4: chain break — previous points nowhere published ---

# Only checkpoint 2's receipt is supplied: its link (hash1) is
# a real signature-covered value, but checkpoint 1 was never
# published in this view, so the chain check fails.
res = audit_witness(heads[:2], {2: receipts[2]}, "https://rekor.test",
                    fake_rekor, {2: []}, pubkey_b64, s3_fetcher=fake_s3)
assert res["status"] == "fail", res
assert any("previous_witness_hash" in f for f in res["failures"]), res["failures"]
assert res["quorum_seqs"] == [], res
print("section 4: chain break fails OK")

# --- section 5: chain membership, not adjacency ---

# Checkpoint 3 links to 1, skipping 2 (never published): the
# link is a member of the earlier published set, so it passes.
receipts3 = {
    1: quorum_receipt(hash1, None, rekor_receipt_for(0), s3_receipt_for(0)),
    3: quorum_receipt(hash3, hash1, rekor_receipt_for(2), s3_receipt_for(2)),
}
res = audit_witness(heads, receipts3, "https://rekor.test", fake_rekor,
                    {1: [], 3: []}, pubkey_b64, s3_fetcher=fake_s3)
assert res["status"] == "pass", res
assert res["quorum_seqs"] == [1, 3], res
print("section 5: chain membership (skip unpublished) OK")

# --- section 6: S3 failure modes ---

# Tampered object bytes: the content hash no longer matches.
tampered = dict(s3_objects)
url1 = f"{S3_BASE}/il2-witness/node-00/checkpoint-1.json"
tampered[url1] = b'{"payload": {"node_id": "forged"}}'
status, fails, verified = verify_witness_receipt(
    heads[0], receipts[1], "https://rekor.test", fake_rekor,
    tsa_tokens=[], checkpoint_seq=1, node_pubkey_b64=pubkey_b64,
    s3_fetcher=lambda u: tampered[u])
assert status == "fail" and verified == ["rekor"], (status, fails)
assert any("s3" in f.lower() for f in fails), fails

# Missing object: the S3 claim cannot be checked.
status, fails, verified = verify_witness_receipt(
    heads[0], receipts[1], "https://rekor.test", fake_rekor,
    tsa_tokens=[], checkpoint_seq=1, node_pubkey_b64=pubkey_b64,
    s3_fetcher=lambda u: (_ for _ in ()).throw(KeyError("gone")))
assert status == "fail" and verified == ["rekor"], (status, fails)
print("section 6: S3 tamper + missing object fail OK")

# --- section 7: legacy flat receipt still verifies ---

flat = rekor_receipt_for(0)
status, fails, verified = verify_witness_receipt(
    heads[0], flat, "https://rekor.test", fake_rekor,
    tsa_tokens=[], checkpoint_seq=1, node_pubkey_b64=pubkey_b64)
assert status == "pass" and verified == ["rekor"], (status, fails)
print("section 7: legacy flat receipt OK")

# --- section 8: auditor integration + cold replay with S3 ---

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
for step in range(4):
    node.decide({"drift": 0.3, "output": f"output {step}",
                 "input_hash": hashlib.sha256(f"in:{step}".encode()).hexdigest(),
                 "output_hash": hashlib.sha256(f"out:{step}".encode()).hexdigest()})
aud_priv, aud_pub = generate_ed25519_keypair()
auditor = Auditor(aud_priv, aud_pub, genesis, fleet)
report0 = auditor.audit("node-00", sample_size=4)
assert report0.checks["witness"] == "skip", report0.checks
assert len(node.checkpoints) == 1, len(node.checkpoints)
for step in range(4, 8):
    node.decide({"drift": 0.3, "output": f"output {step}",
                 "input_hash": hashlib.sha256(f"in:{step}".encode()).hexdigest(),
                 "output_hash": hashlib.sha256(f"out:{step}".encode()).hexdigest()})
# The first audit cut checkpoint 1 (leaf_count 4); cut the
# second directly (leaf_count 8).
node.checkpoint(force=True)
assert len(node.checkpoints) == 2, len(node.checkpoints)

# Sign both witness payloads with the node's key, chained.
node_key = Ed25519PrivateKey.from_private_bytes(node_priv)
pub0 = base64.b64encode(node_pub).decode()
live_entries = {}
live_s3 = {}
live_receipts = {}
prev = None
for seq, head in enumerate(node.checkpoints, start=1):
    payload = build_witness_payload(head, seq, [], prev)
    sig = base64.b64encode(node_key.sign(canonical_bytes(payload))).decode()
    artifact = {"payload": payload, "signature_b64": sig, "pubkey_b64": pub0,
                "algorithm_id": payload["algorithm_id"]}
    h = hashlib.sha256(canonical_bytes(artifact)).hexdigest()
    prev = h
    uuid = "entry-" + h[:16]
    live_entries[uuid] = make_dsse_entry(artifact, node_key, 0, [h])
    url = f"{S3_BASE}/il2-witness/node-00/checkpoint-{seq}.json"
    live_s3[url] = base64.b64encode(canonical_bytes(artifact)).decode()
    live_receipts[seq] = quorum_receipt(
        h, payload["previous_witness_hash"],
        {"backend": "rekor", "log_index": 0, "entry_uuid": uuid,
         "integrated_time": 1700000000, "tree_size": 1, "root_hash": h,
         "witness_hash": h, "artifact_signature_b64": sig,
         "checkpoint_root": payload["merkle_root_hex"],
         "tsa_gen_time": 0},
        {"backend": "s3", "bucket": "il2-live-witness",
         "key": f"il2-witness/node-00/checkpoint-{seq}.json",
         "object_url": url, "witness_hash": h,
         "checkpoint_root": payload["merkle_root_hex"], "tsa_gen_time": 0})
report = auditor.audit(
    "node-00", sample_size=4, witness_receipts=live_receipts,
    rekor_base="https://rekor.test",
    rekor_fetcher=lambda u: live_entries[u.rsplit("/", 1)[-1]],
    s3_fetcher=lambda u: base64.b64decode(live_s3[u]),
    witness_tsa_tokens={1: [], 2: []})
assert report.checks["witness"] == "pass", report.checks
assert report.witness_required == 2 and report.witness_quorum_seqs == [1, 2], report

# Cold replay from a package carrying the quorum receipts, the
# Rekor entries, and the S3 objects: offline, deterministic.
pkg = build_audit_package(
    node, fleet, witness_receipts=live_receipts,
    witness_entries=live_entries, s3_objects=live_s3,
    tsa_tokens_by_seq={1: [], 2: []})
rep1 = replay_audit_package(pkg, aud_priv, aud_pub)
rep2 = replay_audit_package(pkg, aud_priv, aud_pub)
assert rep1.checks["witness"] == "pass", rep1.checks
assert rep1.certificate == rep2.certificate, "replay must be deterministic"
assert rep1.witness_quorum_seqs == [1, 2], rep1
print("section 8: auditor + cold replay with quorum receipts OK")

print("ALL MULTI-WITNESS ASSERTIONS OK")
