# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Super-checkpoint tests (2026-11-18, Item 11): one signed head
per span of N checkpoint cuts, aggregating the span's heads under
one super-root, TSA-stamped and witnessed through the same
backends and quorum as ordinary checkpoints, in its own chain --
and the auditor's Step 13, including cold replay of an export
containing a super-checkpoint. House style: plain asserts, run
directly."""

import base64
import copy
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import il2_crypto
from il2_auditor import (Auditor, audit_super_checkpoints,
                         build_audit_package, build_super_witness_payload,
                         replay_audit_package, verify_super_witness_receipt)
from il2_fleet import (canonical_bytes, create_genesis, Fleet, FleetNode,
                       inclusion_proof, leaf_hash, merkle_root)
from keys import generate_ed25519_keypair as gen_keypair
from dsse_test_helpers import make_dsse_entry

NODE_PRIV = bytes([0x42]) * 32
seed_key = Ed25519PrivateKey.from_private_bytes(NODE_PRIV)
NODE_PUB = seed_key.public_key().public_bytes_raw()
pubkey_b64 = base64.b64encode(NODE_PUB).decode()
AUD_PRIV, AUD_PUB = gen_keypair()


def _b64(b):
    return base64.b64encode(b).decode()


def _sign_head(head, priv=NODE_PRIV, alg="ed25519"):
    """Sign a head dict the way sign_head does: stamp the
    algorithm, sign the canonical bytes without the signature."""
    head = dict(head)
    head["algorithm_id"] = alg
    sig = il2_crypto.sign_with(alg, priv, canonical_bytes(
        {k: v for k, v in head.items() if k != "signature_b64"}))
    head["signature_b64"] = _b64(sig)
    return head


def _checkpoint_head(leaf_count, root_byte, epoch=0):
    return {"node_id": "node-00", "epoch": epoch,
            "leaf_count": leaf_count,
            "root": _b64(bytes([root_byte]) * 32)}


def _super_head(super_seq, first_seq, last_seq, first_lc, last_lc,
                count, root_bytes, token=None):
    head = {"node_id": "node-00", "super_seq": super_seq,
            "first_checkpoint_seq": first_seq,
            "last_checkpoint_seq": last_seq,
            "first_leaf_count": first_lc,
            "last_leaf_count": last_lc,
            "checkpoint_count": count,
            "super_root": _b64(root_bytes)}
    if token is not None:
        head["timestamp_token"] = token
    return head


def _super_root(heads):
    return merkle_root([leaf_hash(canonical_bytes(h)) for h in heads])


def _six_checkpoints():
    """Six signed checkpoint heads, leaf counts 4..24 step 4."""
    heads = []
    for i in range(6):
        heads.append(_sign_head(_checkpoint_head((i + 1) * 4, 0x11 + i)))
    return heads


def _three_supers(heads, every=2):
    """Super-heads over `heads` in spans of `every`, signed."""
    supers = []
    for pos in range(len(heads) // every):
        span = heads[pos * every:(pos + 1) * every]
        supers.append(_sign_head(_super_head(
            pos, pos * every + 1, (pos + 1) * every,
            span[0]["leaf_count"], span[-1]["leaf_count"], every,
            _super_root(span))))
    return supers


# --- section 1: the super golden (cross-track with Rust) ---

# The Rust test pins the same three heads (node-00, epoch 0,
# leaf counts 4/8/12, roots 0x11/0x22/0x33, no TSA token)
# under the 0x42 key: the super-root and the super-head
# signature must be byte-identical here.
_golden_heads = []
for _lc, _rb in [(4, 0x11), (8, 0x22), (12, 0x33)]:
    _golden_heads.append(_sign_head(_checkpoint_head(_lc, _rb)))
_golden_root = _super_root(_golden_heads)
assert _golden_root.hex() == \
    "a9cdd9e824d21db6021b5b24d8abeba7035a07e59dccc67d9636e2f7d4ce4285", \
    _golden_root.hex()
_golden_super = _sign_head(_super_head(
    0, 1, 3, 4, 12, 3, _golden_root))
assert _golden_super["signature_b64"] == \
    "b9prtoE1s50xY3VFEqf6AxDRJShN7VbuyKlj47p/l4ki5BSNuQmmzyumopuqPV9RvTY0SdEHVmb3dCgvJji6Dw==", \
    _golden_super["signature_b64"]
print("section 1: super golden matches Rust OK")

# --- section 2: a span of exactly N verifies ---

heads = _six_checkpoints()
supers = _three_supers(heads, every=2)
res = audit_super_checkpoints(supers, heads, super_every=2,
                              initial_pubkey=NODE_PUB)
assert res["status"] == "pass", res
assert res["count"] == 3 and res["verified_seqs"] == []
assert res["quorum_seqs"] == [] and res["uncovered_spans"] == []
assert res["every"] == 2
print("section 2: span of exactly N verifies OK")

# --- section 3: a tampered head fails the rebuild ---

bad_heads = copy.deepcopy(heads)
bad_heads[1]["root"] = _b64(bytes([0x99]) * 32)
res = audit_super_checkpoints(supers, bad_heads, super_every=2,
                              initial_pubkey=NODE_PUB)
assert res["status"] == "fail", res
assert any("super_root does not rebuild" in f for f in res["failures"]), res
print("section 3: tampered head fails the rebuild OK")

# --- section 4: a missing checkpoint in the span fails ---

short_heads = heads[:5]
res = audit_super_checkpoints(supers, short_heads, super_every=2,
                              initial_pubkey=NODE_PUB)
assert res["status"] == "fail", res
assert any("outside the checkpoint range" in f for f in res["failures"]), res
print("section 4: missing checkpoint in the span fails OK")

# --- section 5: a bad super signature fails ---

bad_supers = copy.deepcopy(supers)
bad_supers[1] = _sign_head(_super_head(
    1, 3, 4, 12, 16, 2, _super_root(heads[2:4])),
    priv=bytes([0x43]) * 32)
res = audit_super_checkpoints(bad_supers, heads, super_every=2,
                              initial_pubkey=NODE_PUB)
assert res["status"] == "fail", res
assert any("signature invalid" in f for f in res["failures"]), res
print("section 5: bad super signature fails OK")

# --- section 6: witness quorum + chain (Rekor + S3) ---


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


# Two super artifacts, chained: artifact 2 links to artifact 1.
super_artifacts = []
previous = None
for i, head in enumerate(supers[:2]):
    payload = build_super_witness_payload(head, i, [], previous)
    sig = seed_key.sign(canonical_bytes(payload))
    super_artifacts.append({"payload": payload,
                            "signature_b64": _b64(sig),
                            "pubkey_b64": pubkey_b64,
                            "algorithm_id": payload["algorithm_id"]})
    previous = hashlib.sha256(canonical_bytes(super_artifacts[-1])).hexdigest()
super_hashes = [hashlib.sha256(canonical_bytes(a)).hexdigest()
                for a in super_artifacts]
assert super_artifacts[1]["payload"]["previous_super_witness_hash"] == super_hashes[0]

entries = {}
for i, a in enumerate(super_artifacts):
    uuid = "entry-" + super_hashes[i][:16]
    entries[uuid] = make_dsse_entry(a, seed_key, i, super_hashes)


def fake_rekor(url):
    return entries[url.rsplit("/", 1)[-1]]


S3_BASE = "http://127.0.0.1:18082/il2-live-witness"
s3_objects = {}
for i, a in enumerate(super_artifacts):
    url = f"{S3_BASE}/il2-witness/node-00/super-{i}.json"
    s3_objects[url] = canonical_bytes(a)


def fake_s3(url):
    if url not in s3_objects:
        raise KeyError(f"no such object {url}")
    return s3_objects[url]


def rekor_receipt_for(i):
    return {"backend": "rekor", "log_index": i,
            "entry_uuid": "entry-" + super_hashes[i][:16],
            "integrated_time": 1700000000, "tree_size": 2,
            "root_hash": merkle_root(
                [bytes.fromhex(h) for h in super_hashes]).hex(),
            "witness_hash": super_hashes[i],
            "artifact_signature_b64": super_artifacts[i]["signature_b64"],
            "super_seq": i,
            "super_root": _super_head_root_hex(supers[i])}


def _super_head_root_hex(head):
    import base64 as _b64m
    return _b64m.b64decode(head["super_root"]).hex()


def s3_receipt_for(i):
    url = f"{S3_BASE}/il2-witness/node-00/super-{i}.json"
    return {"backend": "s3", "bucket": "il2-live-witness",
            "key": f"il2-witness/node-00/super-{i}.json",
            "object_url": url,
            "witness_hash": super_hashes[i],
            "super_seq": i,
            "super_root": _super_head_root_hex(supers[i])}


# 6a: both backends verify, quorum 2 met, chain links.
receipts = {0: quorum_receipt(super_hashes[0], None,
                              rekor=rekor_receipt_for(0),
                              s3=s3_receipt_for(0)),
            1: quorum_receipt(super_hashes[1], super_hashes[0],
                              rekor=rekor_receipt_for(1),
                              s3=s3_receipt_for(1))}
res = audit_super_checkpoints(supers[:2], heads, super_receipts=receipts,
                              rekor_base="https://rekor.test",
                              fetcher=fake_rekor, s3_fetcher=fake_s3,
                              node_pubkey_b64=pubkey_b64,
                              initial_pubkey=NODE_PUB, super_every=2)
assert res["status"] == "pass", res
assert res["verified_seqs"] == [0, 1] and res["quorum_seqs"] == [0, 1], res
# The third span [5, 6] has no super-head in this call: disclosed
# as uncovered, not failed.
assert res["uncovered_spans"] == [[5, 6]], res
print("section 6a: witness quorum + chain OK")

# 6b: quorum shortfall -- only Rekor, required 2 -- fails.
short = {0: quorum_receipt(super_hashes[0], None,
                           rekor=rekor_receipt_for(0), required=2)}
res = audit_super_checkpoints(supers[:1], heads, super_receipts=short,
                              rekor_base="https://rekor.test",
                              fetcher=fake_rekor, s3_fetcher=fake_s3,
                              node_pubkey_b64=pubkey_b64,
                              initial_pubkey=NODE_PUB, super_every=2)
assert res["status"] == "fail", res
assert any("quorum not met" in f for f in res["failures"]), res
print("section 6b: witness quorum shortfall fails OK")

# 6c: a chain link pointing nowhere fails.
bad_chain = {0: quorum_receipt(super_hashes[0], None,
                               rekor=rekor_receipt_for(0),
                               s3=s3_receipt_for(0)),
             1: quorum_receipt(super_hashes[1], "00" * 32,
                               rekor=rekor_receipt_for(1),
                               s3=s3_receipt_for(1))}
res = audit_super_checkpoints(supers[:2], heads, super_receipts=bad_chain,
                              rekor_base="https://rekor.test",
                              fetcher=fake_rekor, s3_fetcher=fake_s3,
                              node_pubkey_b64=pubkey_b64,
                              initial_pubkey=NODE_PUB, super_every=2)
assert res["status"] == "fail", res
assert any("previous_super_witness_hash" in f for f in res["failures"]), res
print("section 6c: broken super chain fails OK")

# --- section 7: replay of an export containing a super-checkpoint ---

FIXED = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
CONFIG = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
          "epoch_size": 5, "trust_threshold": 0.50}


def _decisions(node, phase):
    for i in range(6):
        dist = 0.3 + (i % 3) * 0.4
        flag = dist > 0.80
        node.record("FLAG" if flag else "ALLOW", 0.791, 0.80, dist,
                    "SEMANTIC_DRIFT" if flag else None,
                    hashlib.sha256(f"in:{phase}-{i}".encode()).hexdigest(),
                    hashlib.sha256(f"out:{phase}-{i}".encode()).hexdigest())


operators = [gen_keypair() for _ in range(5)]
genesis = create_genesis(FIXED, CONFIG, "policy-v1", operators, 3)
for priv, _ in operators[:3]:
    genesis.add_signature(priv)
fleet = Fleet(genesis)
priv, pub = gen_keypair()
node = FleetNode("node-00", genesis, priv, pub)
fleet.join(node)
_decisions(node, "a")
node.checkpoint(force=True)
new_priv, new_pub = gen_keypair()
node.rotate_checkpoint_key(new_priv, new_pub, "node-00-k2")
_decisions(node, "b")
node.record_heartbeat(12)
node.record_heartbeat(13)
pkg_heads = [dict(c) for c in node.checkpoints]
assert len(pkg_heads) == 1, pkg_heads  # second cut happens in the builder
pkg = build_audit_package(node, fleet=fleet)
assert len(pkg["checkpoints"]) == 2, pkg["checkpoints"]
cps = pkg["checkpoints"]
# The super-head spans both checkpoints, signed under the key
# in force at the span's end (the rotated key).
super_head = _sign_head(_super_head(
    0, 1, 2, cps[0]["leaf_count"], cps[1]["leaf_count"], 2,
    _super_root(cps)), priv=new_priv)
pkg2 = build_audit_package(
    node, fleet=fleet, super_checkpoints=[super_head], super_every=2)
assert pkg2["super_checkpoints"][0]["super_seq"] == 0
assert pkg2["super_checkpoint_every"] == 2
report = replay_audit_package(pkg2, AUD_PRIV, AUD_PUB)
assert report.passed, report.failures
assert report.checks["super_checkpoints"] == "pass", report.checks
assert report.super_checkpoint_count == 1
assert report.super_checkpoint_quorum_seqs == []
assert "Super-checkpoints: 1 signed span head(s)" in \
    report.certificate["scope"], report.certificate["scope"]
print("section 7: replay of an export containing a super-checkpoint OK")

# --- section 8: skip with disclosure ---

res = audit_super_checkpoints([], heads, super_every=2,
                              initial_pubkey=NODE_PUB)
assert res["status"] == "skip", res
# No super-heads at all but three complete spans: the spans
# are disclosed as uncovered, and the step still passes --
# a backlog is a gap, not a forgery (Step 12 precedent).
res = audit_super_checkpoints([], heads, super_every=2,
                              initial_pubkey=NODE_PUB)
assert res["uncovered_spans"] == [[1, 2], [3, 4], [5, 6]], res
print("section 8: skip with disclosure OK")

print("test_il2_super_checkpoints: ALL 8 SECTIONS OK")
