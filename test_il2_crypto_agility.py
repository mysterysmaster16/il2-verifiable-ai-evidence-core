#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Crypto agility tests (item 8, 2026-11-18).

Every signed record names its algorithm. Ed25519 was implicit
everywhere; now the id rides inside the signed object (checkpoint
heads, witness/event payloads and artifacts, manifests, membership
leaves and payloads, rotation statements, override bodies,
certificates) or on the signature entry where the signature array
is excluded from the signed bytes (packs, genesis). Missing ids
default to ed25519, so pre-agility records verify unchanged; an
unknown id fails closed and names itself; flipping the id on a
signed object breaks the signature.

Ed448 is real in Python (the `cryptography` package ships it) and
a recognized-but-unsupported id in the Rust sidecar (crates.io
returns 403 from this VM, so ed448-goldilocks cannot be fetched).
House style: plain asserts, run directly.
"""

import base64
import hashlib
import json
import sys

sys.path.insert(0, "/home/hatch/workspace")
sys.path.insert(0, "/home/hatch/workspace/il2_system")

import il2_crypto
from il2_auditor import (audit_key_lifecycle, audit_membership,
                         build_event_payload, build_witness_payload,
                         event_payload_from_leaf, verify_certificate,
                         verify_event_receipt, verify_witness_receipt,
                         Auditor, genesis_from_dict, genesis_to_dict)
from il2_fleet import (canonical_bytes, create_genesis, Fleet, FleetNode,
                       generate_ed25519_keypair, membership_mutation_payload,
                       peer_attestation_canonical, sign_membership_mutation)
from il2_jurisdiction import (build_scope_pack, sign_pack,
                              verify_pack_signatures)
from il2_overrides import OfficerRegistry, OverrideManager
from il2_system.keys import Ed25519Signer
from cryptography.hazmat.primitives.asymmetric.ed448 import (
    Ed448PrivateKey, Ed448PublicKey)
from cryptography.hazmat.primitives import serialization

FIXED_POINT = [0, 0, 0, 1, 1, 0.25, 0, 0]
CONFIG = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
          "epoch_size": 4, "trust_threshold": 0.50}


def _b64(b):
    return base64.b64encode(b).decode()


def _scope_rules():
    return {"version": 1, "default_action": "DENY",
            "profiles": [{
                "profile_id": "live", "client_fp": ["fp-live"],
                "scope_class": "NON_CRITICAL",
                "allowed_endpoints": ["/v1/chat/completions"],
                "allowed_models": ["mock-model-001"],
                "require_declared_use": False,
                "allowed_uses": [], "forbidden_uses": [],
                "on_model_mismatch": "DENY",
                "oversight_role": "process_sme"}]}


def _ed448_keypair(seed_byte=0xE4):
    priv = bytes([seed_byte] * 57)
    pub = il2_crypto.public_key_from_private("ed448", priv)
    return priv, pub


def _setup(ed448_node=False):
    ops = [generate_ed25519_keypair() for _ in range(5)]
    genesis = create_genesis(FIXED_POINT, CONFIG, "policy-v1", ops, 3)
    for priv, _ in ops[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis)
    if ed448_node:
        priv, pub = _ed448_keypair()
    else:
        priv, pub = generate_ed25519_keypair()
    node = FleetNode("node-00", genesis, priv, pub)
    if ed448_node:
        node.checkpoint_algorithm_id = "ed448"
    fleet.join(node)
    return genesis, fleet, node, priv, pub


def _decide(node, n=4):
    for step in range(n):
        node.decide({"drift": 0.3, "output": f"output {step}",
                     "input_hash": hashlib.sha256(
                         f"in:{step}".encode()).hexdigest(),
                     "output_hash": hashlib.sha256(
                         f"out:{step}".encode()).hexdigest()})


# --- section 1: the dispatch table ---

pub42 = il2_crypto.public_key_from_private(
    "ed25519", bytes([0x42] * 32))
ok, reason = il2_crypto.verify_signature(
    "ed25519", pub42, b"msg",
    il2_crypto.sign_with("ed25519", bytes([0x42] * 32), b"msg"))
assert ok, reason
priv448, pub448 = _ed448_keypair()
sig448 = il2_crypto.sign_with("ed448", priv448, b"msg")
assert len(pub448) == 57 and len(sig448) == 114
ok, reason = il2_crypto.verify_signature("ed448", pub448, b"msg", sig448)
assert ok, reason
ok, reason = il2_crypto.verify_signature("ed448", pub448, b"other", sig448)
assert not ok and "invalid" in reason, reason
# Unknown id fails closed and names itself; never falls back.
ok, reason = il2_crypto.verify_signature(
    "dilithium3", bytes(32), b"msg", bytes(64))
assert not ok and "dilithium3" in reason, reason
# A signature made by another key does not verify (a real
# wrong-key case -- all-zero key material is degenerate and
# must not be used as a fixture).
other_pub = il2_crypto.public_key_from_private(
    "ed25519", bytes([0x43] * 32))
ok, reason = il2_crypto.verify_signature(
    "ed25519", other_pub, b"msg",
    il2_crypto.sign_with("ed25519", bytes([0x42] * 32), b"msg"))
assert not ok and "invalid" in reason, reason
# Wrong lengths fail with the expected length named.
ok, reason = il2_crypto.verify_signature(
    "ed448", bytes(32), b"msg", bytes(114))
assert not ok and "57" in reason, reason
ok, reason = il2_crypto.verify_signature(
    "ed448", pub448, b"msg", bytes(64))
assert not ok and "114" in reason, reason
# Missing id defaults to ed25519; discriminants round-trip.
assert il2_crypto.algorithm_id_or_default(None) == "ed25519"
assert il2_crypto.algorithm_id_or_default("") == "ed25519"
assert il2_crypto.discriminant_from_id("ed25519") == 1
assert il2_crypto.discriminant_from_id("ed448") == 2
assert il2_crypto.id_from_discriminant(1) == "ed25519"
assert il2_crypto.id_from_discriminant(2) == "ed448"
assert il2_crypto.id_from_discriminant(9) is None
assert il2_crypto.algorithm_for_key_length(32) == "ed25519"
assert il2_crypto.algorithm_for_key_length(57) == "ed448"
assert il2_crypto.algorithm_for_key_length(48) is None
print("section 1: dispatch matrix OK")


# --- section 2: a flipped algorithm id breaks the signature ---

genesis, fleet, node, priv, pub = _setup()
_decide(node)
head = node.checkpoint(force=True)
assert head["algorithm_id"] == "ed25519", head
assert node.verify_checkpoint_sig(head)
flipped = dict(head)
flipped["algorithm_id"] = "ed448"
assert not node.verify_checkpoint_sig(flipped), \
    "flipping the id must fail (key length disagrees)"
flipped2 = dict(head)
flipped2["algorithm_id"] = "dilithium3"
assert not node.verify_checkpoint_sig(flipped2)
# The same flip on a witness payload: the artifact hash moves
# and the signature no longer verifies over the rebuilt bytes.
payload = build_witness_payload(head, 1, [])
assert payload["algorithm_id"] == "ed25519"
sig = il2_crypto.sign_with("ed25519", priv, canonical_bytes(payload))
artifact = {"payload": payload, "signature_b64": _b64(sig),
            "pubkey_b64": _b64(pub), "algorithm_id": "ed25519"}
h = hashlib.sha256(canonical_bytes(artifact)).hexdigest()
flipped_payload = dict(payload)
flipped_payload["algorithm_id"] = "ed448"
ok, _ = il2_crypto.verify_signature(
    flipped_payload["algorithm_id"], pub,
    canonical_bytes(flipped_payload), sig)
assert not ok, "flipped payload id must not verify"
assert hashlib.sha256(
    canonical_bytes({**artifact, "payload": flipped_payload})
    ).hexdigest() != h
print("section 2: tampered algorithm id fails OK")


# --- section 3: pre-agility records (no id) still verify ---

# A genesis whose entries are pairs, not triples.
ops = [generate_ed25519_keypair() for _ in range(5)]
import il2_fleet as _fleet_mod
legacy_genesis = _fleet_mod.GenesisManifest(
    fixed_point=list(FIXED_POINT), config=dict(CONFIG),
    policy_fingerprint="policy-v1",
    operator_pubkeys=[pub for _, pub in ops], threshold=3)
for priv_o, pub_o in ops[:3]:
    sig = Ed25519Signer(private_key_bytes=priv_o).sign(
        legacy_genesis.canonical())
    legacy_genesis.signatures.append((pub_o, sig))  # pair, no id
assert legacy_genesis.is_valid(), "legacy pair entries must validate"
d = genesis_to_dict(legacy_genesis)
assert all(len(entry) == 3 for entry in d["signatures"]), d
assert genesis_from_dict(d).is_valid()
# A checkpoint head signed without the field in its canonical bytes.
genesis, fleet, node, priv, pub = _setup()
_decide(node)
head = node.checkpoint(force=True)
legacy_head = {k: v for k, v in head.items() if k != "algorithm_id"}
legacy_head["signature_b64"] = _b64(il2_crypto.sign_with(
    "ed25519", priv, canonical_bytes(
        {k: v for k, v in legacy_head.items() if k != "signature_b64"})))
assert node.verify_checkpoint_sig(legacy_head)
# A rotation leaf without the field verifies in the legacy shape.
res = audit_key_lifecycle(node.leaves, node.checkpoints, pub)
assert res["status"] == "pass", res
# A membership leaf without operator_algorithm_id verifies.
leaf = {"event": "NODE_ADDED", "node_id_hex": "a1" * 32,
        "public_key_b64": _b64(bytes([0xA1] * 32)),
        "public_key_sha256": hashlib.sha256(bytes([0xA1] * 32)).hexdigest(),
        "added_by": "operator-1", "reason": "peer joined", "seq": 0}
op_priv = bytes([0x42] * 32)
op_pub = il2_crypto.public_key_from_private("ed25519", op_priv)
leaf["operator_signature_b64"] = sign_membership_mutation(
    membership_mutation_payload(leaf), op_priv)
res = audit_membership([leaf], operator_pubkeys={"operator-1": op_pub})
assert res["status"] == "pass", res
# A pack entry without the id verifies as ed25519 (on-disk packs
# are not re-signed).
pack = build_scope_pack([_b64(op_pub)], _scope_rules(), version="1.0.0")
pack = sign_pack(pack, op_priv)
assert pack["signatures"][0]["algorithm_id"] == "ed25519"
legacy_pack = dict(pack)
legacy_pack["signatures"] = [
    {k: v for k, v in pack["signatures"][0].items()
     if k != "algorithm_id"}]
ok, details = verify_pack_signatures(legacy_pack, [op_pub], 1)
assert ok, details
# An override body without the id verifies as ed25519.
reg = OfficerRegistry()
reg.register_officer("officer-1", op_pub)
mgr = OverrideManager(reg)
payload = mgr.create_override_payload(
    "officer-1", op_priv, "ab" * 32, "cd" * 32, "ef" * 32,
    "HIGH_ENTROPY", "override reason for testing", now=1_700_000_000)
assert payload["body"]["algorithm_id"] == "ed25519"
legacy_body = {k: v for k, v in payload["body"].items()
               if k != "algorithm_id"}
legacy_sig = Ed25519Signer(private_key_bytes=op_priv).sign(
    canonical_bytes(legacy_body))
ok, msg = mgr.verify_signature(
    {"body": legacy_body, "signature_b64": legacy_sig})
assert ok, msg
print("section 3: legacy records without ids still verify OK")


# --- section 4: Ed448 end to end in Python ---

# Genesis: three Ed448 operators meet a threshold of 2.
ops448 = [_ed448_keypair(i) for i in (0xE1, 0xE2, 0xE3)]
genesis448 = create_genesis(
    FIXED_POINT, CONFIG, "policy-v1",
    [(priv, pub) for priv, pub in ops448], 2)
for priv_o, _ in ops448[:2]:
    genesis448.add_signature(priv_o, "ed448")
assert genesis448.is_valid(), "Ed448 genesis must meet its threshold"
assert all(e[2] == "ed448" for e in genesis448.signatures)
# Checkpoint: an Ed448 node cuts and verifies its own head, and
# the auditor's key-lifecycle walk verifies it too.
fleet448 = Fleet(genesis448)
npriv, npub = _ed448_keypair(0xE4)
node448 = FleetNode("node-00", genesis448, npriv, npub)
node448.checkpoint_algorithm_id = "ed448"
fleet448.join(node448)
_decide(node448)
head448 = node448.checkpoint(force=True)
assert head448["algorithm_id"] == "ed448", head448
assert node448.verify_checkpoint_sig(head448)
res = audit_key_lifecycle(node448.leaves, node448.checkpoints, npub)
assert res["status"] == "pass", res
# Witness artifact: the payload carries ed448. Rekor DSSE is
# Ed25519-only (the DSSE verifier pins an Ed25519 SPKI), so the
# Ed448 artifact verifies through the S3 backend instead: the
# object IS the artifact, and its Ed448 signature verifies
# end to end.
payload448 = build_witness_payload(head448, 1, [])
assert payload448["algorithm_id"] == "ed448"
sig448 = il2_crypto.sign_with(
    "ed448", npriv, canonical_bytes(payload448))
artifact448 = {"payload": payload448, "signature_b64": _b64(sig448),
               "pubkey_b64": _b64(npub), "algorithm_id": "ed448"}
h448 = hashlib.sha256(canonical_bytes(artifact448)).hexdigest()
url448 = "https://s3.example/bucket/node-00/cp1.json"
receipt448 = {"backend": "s3", "object_url": url448,
              "witness_hash": h448,
              "checkpoint_root": payload448["merkle_root_hex"],
              "tsa_gen_time": 0}
status, fails, verified = verify_witness_receipt(
    head448, receipt448, "https://rekor.test",
    s3_fetcher=lambda u: canonical_bytes(artifact448),
    checkpoint_seq=1, node_pubkey_b64=_b64(npub))
assert status == "pass" and verified == ["s3"], (status, fails)
# And the boundary: an Ed448 key offered as a Rekor DSSE
# verifier fails closed — the DSSE verifier pins Ed25519 SPKI.
bad_body = {"kind": "dsse", "apiVersion": "0.0.1",
            "spec": {"payloadHash": {"algorithm": "sha256", "value": h448},
                     "envelopeHash": {"algorithm": "sha256",
                                      "value": "00" * 32},
                     "signatures": [{"signature": _b64(sig448),
                                     "verifier": _b64(b"not a pem spki")}]}}
bad_entry = {"logIndex": 0, "integratedTime": "1700000000",
             "body": _b64(json.dumps(bad_body).encode()),
             "verification": {"inclusionProof": {
                 "logIndex": 0, "rootHash": h448, "treeSize": 1,
                 "hashes": []}}}
bad_receipt = {"backend": "rekor", "log_index": 0,
               "entry_uuid": "entry-" + h448[:16],
               "integrated_time": "1700000000", "tree_size": 1,
               "root_hash": h448, "witness_hash": h448,
               "artifact_signature_b64": _b64(sig448),
               "checkpoint_root": payload448["merkle_root_hex"],
               "tsa_gen_time": 0}
status, fails, verified = verify_witness_receipt(
    head448, bad_receipt, "https://rekor.test",
    fetcher=lambda u: bad_entry, checkpoint_seq=1,
    node_pubkey_b64=_b64(npub))
assert status == "fail" and verified == [], (status, fails)
assert any("SPKI" in f for f in fails), fails
# Pack: an Ed448 operator signs a scope pack; it counts.
pack448 = build_scope_pack([_b64(ops448[0][1])], _scope_rules(),
                           version="1.0.0")
pack448 = sign_pack(pack448, ops448[0][0], "ed448")
assert pack448["signatures"][0]["algorithm_id"] == "ed448"
ok, details = verify_pack_signatures(pack448, [ops448[0][1]], 1)
assert ok, details
# Override: an Ed448 officer's override signs and verifies.
reg448 = OfficerRegistry()
reg448.register_officer("officer-448", ops448[0][1])
mgr448 = OverrideManager(reg448)
pay448 = mgr448.create_override_payload(
    "officer-448", ops448[0][0], "ab" * 32, "cd" * 32, "ef" * 32,
    "HIGH_ENTROPY", "override reason for testing", now=1_700_000_000)
assert pay448["body"]["algorithm_id"] == "ed448", pay448["body"]
ok, msg = mgr448.verify_signature(pay448)
assert ok, msg
print("section 4: Ed448 checkpoint + genesis + witness + pack + override OK")


# --- section 5: unknown ids fail closed everywhere ---

genesis, fleet, node, priv, pub = _setup()
_decide(node)
head = node.checkpoint(force=True)
bad = dict(head)
bad["algorithm_id"] = "dilithium3"
assert not node.verify_checkpoint_sig(bad)
res = audit_key_lifecycle(node.leaves, [bad], pub)
assert res["status"] == "fail", res
# A genesis whose only signatures name an unknown algorithm
# never meets its threshold.
ops = [generate_ed25519_keypair() for _ in range(5)]
g = create_genesis(FIXED_POINT, CONFIG, "policy-v1", ops, 1)
sig = Ed25519Signer(private_key_bytes=ops[0][0]).sign(g.canonical())
g.signatures.append((ops[0][1], sig, "dilithium3"))
assert not g.is_valid()
# A pack entry naming an unknown algorithm does not count.
pack = build_scope_pack([_b64(op_pub)], _scope_rules(), version="1.0.0")
pack = sign_pack(pack, op_priv)
pack["signatures"][0]["algorithm_id"] = "dilithium3"
ok, details = verify_pack_signatures(pack, [op_pub], 1)
assert not ok and details["valid"] == 0, details
# An override body naming an unknown algorithm does not verify.
reg = OfficerRegistry()
reg.register_officer("officer-1", op_pub)
mgr = OverrideManager(reg)
pay = mgr.create_override_payload(
    "officer-1", op_priv, "ab" * 32, "cd" * 32, "ef" * 32,
    "HIGH_ENTROPY", "override reason for testing", now=1_700_000_000)
pay["body"]["algorithm_id"] = "dilithium3"
ok, msg = mgr.verify_signature(pay)
assert not ok, msg
print("section 5: unknown algorithm ids fail closed OK")


# --- section 6: Rust cross-track goldens (rotation) ---

# The Rust key-rotation test pins the 0x33 -> 0x55 rotation
# under the 0x42 operator key: the statement now carries
# algorithm_id, so the authorization signature is the new
# value, identical in both languages.
genesis, fleet, node, _, _ = _setup()
node._ckpt_priv = bytes([0x33] * 32)
node.checkpoint_pubkey = il2_crypto.public_key_from_private(
    "ed25519", bytes([0x33] * 32))
node.initial_checkpoint_pubkey = node.checkpoint_pubkey
seq = node.rotate_checkpoint_key(
    bytes([0x55] * 32),
    il2_crypto.public_key_from_private("ed25519", bytes([0x55] * 32)),
    "test-keystore-v2")
leaf = node.leaves[seq]
assert leaf["algorithm_id"] == "ed25519", leaf
assert leaf["authorization_signature_b64"] == (
    "0M5IrdKBwZ8cTaQPMNEbcicRITYzIJMS60E5mOKWvaaaSprKydbxeB++LHWDDvMg+n5gag09cvQA4TyrgP68Cw=="), \
    leaf["authorization_signature_b64"]
res = audit_key_lifecycle(node.leaves, node.checkpoints,
                          node.initial_checkpoint_pubkey)
assert res["status"] == "pass", res
print("section 6: rotation cross-track golden OK")


# --- section 7: certificate names its algorithm ---

genesis, fleet, node, priv, pub = _setup()
_decide(node)
fleet.gossip_round()
aud_priv, aud_pub = generate_ed25519_keypair()
auditor = Auditor(aud_priv, aud_pub, genesis, fleet)
report = auditor.audit("node-00", sample_size=4)
assert report.passed, report.failures
assert report.certificate["algorithm_id"] == "ed25519"
assert verify_certificate(report.certificate, aud_pub)
tampered = dict(report.certificate)
tampered["algorithm_id"] = "ed448"
assert not verify_certificate(tampered, aud_pub), \
    "flipping the certificate id must break its signature"
print("section 7: certificate algorithm id OK")

print("ALL CRYPTO-AGILITY ASSERTIONS OK")
