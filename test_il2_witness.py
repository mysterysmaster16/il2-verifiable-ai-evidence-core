# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Witness publication tests (2026-11-17, artifact model 2026-11-18):
the signed witness artifact (cross-track golden with the Rust
witness test), RFC 6962 inclusion-proof verification of a
receipt, and the auditor's witness step. House style: plain
asserts, run directly."""

import base64
import hashlib
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from il2_auditor import (audit_witness, build_witness_payload,
                         ed25519_spki_pem_b64, verify_witness_receipt, Auditor)
from il2_fleet import (canonical_bytes, create_genesis, Fleet, FleetNode,
                       inclusion_proof, leaf_hash, merkle_root, verify_inclusion)
from keys import generate_ed25519_keypair
from dsse_test_helpers import make_dsse_entry

# --- section 1: signed-artifact golden (cross-track with Rust) ---

# The Rust witness test pins this exact input: a fixed payload
# signed with the 0x42 seed key. The signature and the artifact
# hash below are the Rust values; Python must reproduce both,
# which pins the canonicalization in both languages.
GOLDEN_PAYLOAD = {
    "node_id": "node-00",
    "checkpoint_seq": 1,
    "leaf_count": 4,
    "merkle_root_hex": "00" * 32,
    "tsa_gen_time": 1_700_000_000,
    "tsa_tokens": [],
    "previous_witness_hash": None,
    "algorithm_id": "ed25519",
}
GOLDEN_SIG = ("NAba1fpCCxyBmBvHDrv/cFb2SJP/14+R/RCQkb4WXvYJK2Rh1KhSskyA35SKe9CC35e6G5y7aMlQHBeFOmyVDw==")
GOLDEN_HASH = "da2f4b8e4d2b6779faf889e9d4d32848bce9015ab9c6ae96bd023d526d40c973"

seed_key = Ed25519PrivateKey.from_private_bytes(bytes([0x42]) * 32)
sig = seed_key.sign(canonical_bytes(GOLDEN_PAYLOAD))
assert base64.b64encode(sig).decode() == GOLDEN_SIG, \
    "Python signature must match the Rust golden (canonical bytes differ?)"
pubkey_b64 = base64.b64encode(seed_key.public_key().public_bytes_raw()).decode()
artifact = {"payload": GOLDEN_PAYLOAD, "signature_b64": GOLDEN_SIG,
            "pubkey_b64": pubkey_b64,
            "algorithm_id": GOLDEN_PAYLOAD["algorithm_id"]}
assert hashlib.sha256(canonical_bytes(artifact)).hexdigest() == GOLDEN_HASH, \
    "Python artifact hash must match the Rust golden"
print("section 1: signed-artifact golden OK (sig + hash match Rust)")


# DSSE entries come from dsse_test_helpers.make_dsse_entry (2026-11-27).


# --- section 2: inclusion proof verify (RFC 6962) ---

leaves = [leaf_hash(f"checkpoint-{i}".encode()) for i in range(5)]
root = merkle_root(leaves)
for i in range(5):
    proof = inclusion_proof(leaves, i)
    assert verify_inclusion(leaves[i], i, len(leaves), proof, root), \
        f"inclusion proof must verify for leaf {i}"
    assert not verify_inclusion(leaves[i], i, len(leaves), proof, b"\x00" * 32), \
        "tampered root must fail"
    assert not verify_inclusion(leaf_hash(b"other"), i, len(leaves), proof, root), \
        "tampered leaf must fail"
    assert not verify_inclusion(leaves[i], (i + 1) % 5, len(leaves), proof, root), \
        "wrong index must fail"
    if proof:
        bad = [bytes([proof[0][0] ^ 1]) + proof[0][1:]] + proof[1:]
        assert not verify_inclusion(leaves[i], i, len(leaves), bad, root), \
            "tampered proof must fail"
print("section 2: inclusion proof verify OK (5 leaves, all tamper cases fail)")

# --- section 3: verify_witness_receipt with a fake Rekor ---




# Three checkpoint heads, each with its own signed artifact,
# published as three log leaves.
heads = []
artifacts = []
for i in range(3):
    heads.append({"node_id": "node-00", "epoch": i, "leaf_count": (i + 1) * 4,
                  "root": hashlib.sha256(f"root-{i}".encode()).hexdigest(),
                  "signature_b64": "c2ln"})
    payload = build_witness_payload(heads[-1], i + 1, [])
    s = seed_key.sign(canonical_bytes(payload))
    artifacts.append({"payload": payload,
                      "signature_b64": base64.b64encode(s).decode(),
                      "pubkey_b64": pubkey_b64,
                      "algorithm_id": payload["algorithm_id"]})
artifact_hashes = [hashlib.sha256(canonical_bytes(a)).hexdigest() for a in artifacts]
entries = {}
for i, a in enumerate(artifacts):
    uuid = "entry-" + artifact_hashes[i][:16]
    entries[uuid] = make_dsse_entry(a, seed_key, i, artifact_hashes)


def fake_fetch(url):
    return entries[url.rsplit("/", 1)[-1]]


def receipt_for(i):
    return {"backend": "rekor", "log_index": i,
            "entry_uuid": "entry-" + artifact_hashes[i][:16],
            "integrated_time": 1700000000, "tree_size": 3,
            "root_hash": merkle_root([bytes.fromhex(h) for h in artifact_hashes]).hex(),
            "witness_hash": artifact_hashes[i],
            "artifact_signature_b64": artifacts[i]["signature_b64"],
            "checkpoint_root": heads[i]["root"],
            "tsa_gen_time": 0}


status, fails, _verified = verify_witness_receipt(
    heads[1], receipt_for(1), "https://rekor.test", fake_fetch,
    tsa_tokens=[], checkpoint_seq=2, node_pubkey_b64=pubkey_b64)
assert status == "pass", fails

# Tampered entry hash: the log's hash no longer matches the artifact.
bad = json.loads(json.dumps(entries[receipt_for(1)["entry_uuid"]]))
bad_body = json.loads(base64.b64decode(bad["body"]))
bad_body["spec"]["payloadHash"]["value"] = "00" * 32
bad["body"] = base64.b64encode(json.dumps(bad_body).encode()).decode()
status, fails, _verified = verify_witness_receipt(
    heads[1], receipt_for(1), "https://rekor.test", lambda url: bad,
    tsa_tokens=[], checkpoint_seq=2, node_pubkey_b64=pubkey_b64)
assert status == "fail" and any("does not match" in f for f in fails), fails

# Tampered proof: the hash matches but the proof no longer verifies.
bad2 = json.loads(json.dumps(entries[receipt_for(1)["entry_uuid"]]))
bad2["verification"]["inclusionProof"]["hashes"][0] = "ff" * 32
status, fails, _verified = verify_witness_receipt(
    heads[1], receipt_for(1), "https://rekor.test", lambda url: bad2,
    tsa_tokens=[], checkpoint_seq=2, node_pubkey_b64=pubkey_b64)
assert status == "fail" and any("inclusion proof" in f for f in fails), fails

# Wrong log index in the receipt.
status, fails, _verified = verify_witness_receipt(
    heads[1], {**receipt_for(1), "log_index": 2}, "https://rekor.test", fake_fetch,
    tsa_tokens=[], checkpoint_seq=2, node_pubkey_b64=pubkey_b64)
assert status == "fail", fails

# Unfetchable entry: a failure, not a skip.
status, fails, _verified = verify_witness_receipt(
    heads[1], receipt_for(1), "https://rekor.test",
    lambda url: (_ for _ in ()).throw(RuntimeError("boom")),
    tsa_tokens=[], checkpoint_seq=2, node_pubkey_b64=pubkey_b64)
assert status == "fail", fails

# Unknown backend.
status, fails, _verified = verify_witness_receipt(
    heads[1], {**receipt_for(1), "backend": "s3"}, "https://rekor.test", fake_fetch,
    tsa_tokens=[], checkpoint_seq=2, node_pubkey_b64=pubkey_b64)
assert status == "fail", fails

# Entry verified under a different key: the DSSE signature and
# the artifact signature do not verify under the wrong key, and
# the verifier is not the node's checkpoint key.
other_key = Ed25519PrivateKey.generate()
other_pub = base64.b64encode(other_key.public_key().public_bytes_raw()).decode()
bad3 = json.loads(json.dumps(entries[receipt_for(1)["entry_uuid"]]))
bad3_body = json.loads(base64.b64decode(bad3["body"]))
bad3_body["spec"]["signatures"][0]["verifier"] = ed25519_spki_pem_b64(other_pub)
bad3["body"] = base64.b64encode(json.dumps(bad3_body).encode()).decode()
status, fails, _verified = verify_witness_receipt(
    heads[1], receipt_for(1), "https://rekor.test", lambda url: bad3,
    tsa_tokens=[], checkpoint_seq=2, node_pubkey_b64=pubkey_b64)
assert status == "fail" and any("signature" in f or "public key" in f for f in fails), fails

# No checkpoint_seq: the payload cannot be rebuilt.
status, fails, _verified = verify_witness_receipt(
    heads[1], receipt_for(1), "https://rekor.test", fake_fetch,
    tsa_tokens=[], node_pubkey_b64=pubkey_b64)
assert status == "fail", fails
print("section 3: verify_witness_receipt OK (pass + all failure modes)")

# --- section 4: audit_witness ---

res = audit_witness(heads, {}, "https://rekor.test", fake_fetch)
assert res["status"] == "skip" and res["count"] == 0, res
res = audit_witness(heads, {2: receipt_for(1)}, "https://rekor.test", fake_fetch,
                    {2: []}, pubkey_b64)
assert res["status"] == "pass" and res["verified_seqs"] == [2] and res["count"] == 1, res
res = audit_witness(heads, {2: {**receipt_for(1), "log_index": 0}},
                    "https://rekor.test", fake_fetch, {2: []}, pubkey_b64)
assert res["status"] == "fail", res
res = audit_witness(heads, {2: receipt_for(1)}, None, fake_fetch, {2: []}, pubkey_b64)
assert res["status"] == "fail" and "no Rekor base" in res["failures"][0], res
print("section 4: audit_witness OK (skip/pass/fail)")

# --- section 5: auditor integration (Step 10) ---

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

# First audit cuts the checkpoint (seq 1). Sign its witness
# payload with the node's own key, publish it in the fake
# log, then audit again with the receipt attached.
report0 = auditor.audit("node-00", sample_size=4)
assert report0.checks["witness"] == "skip", report0.checks
head0 = dict(node.checkpoints[0])
payload0 = build_witness_payload(head0, 1, [])
node_key = Ed25519PrivateKey.from_private_bytes(node_priv)
sig0 = base64.b64encode(node_key.sign(canonical_bytes(payload0))).decode()
pub0 = base64.b64encode(node_pub).decode()
artifact0 = {"payload": payload0, "signature_b64": sig0, "pubkey_b64": pub0,
             "algorithm_id": payload0["algorithm_id"]}
hash0 = hashlib.sha256(canonical_bytes(artifact0)).hexdigest()
entries0 = {"entry-" + hash0[:16]: make_dsse_entry(artifact0, node_key, 0, [hash0])}
receipt0 = {"backend": "rekor", "log_index": 0, "entry_uuid": "entry-" + hash0[:16],
            "integrated_time": 1700000000, "tree_size": 1,
            "root_hash": hash0,
            "witness_hash": hash0, "artifact_signature_b64": sig0,
            "checkpoint_root": payload0["merkle_root_hex"],
            "tsa_gen_time": 0}
report = auditor.audit("node-00", sample_size=4, witness_receipts={1: receipt0},
                       rekor_base="https://rekor.test",
                       rekor_fetcher=lambda url: entries0[url.rsplit("/", 1)[-1]],
                       witness_tsa_tokens={1: []})
assert report.checks["witness"] == "pass", report.checks
assert report.witness_count == 1 and report.witness_verified_seqs == [1], report
print("section 5: auditor Step 10 OK (pass with receipt, skip without)")

print("ALL WITNESS ASSERTIONS OK")
