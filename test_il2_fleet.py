# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Tests for il2_fleet.py -- the seven-fix Byzantine-hardened prototype.

Run: python3 test_il2_fleet.py
"""

import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

import il2_fleet as fl
from il2_fleet import (
    Fleet, FleetNode, GenesisManifest, PeerAttestation, PolicyMatcher,
    PolicyUpdate, TrustScore, canonical_bytes, consistency_proof,
    create_genesis, inclusion_proof, leaf_hash, merkle_root, node_hash,
    sign_attestation, sign_update, verify_consistency, verify_inclusion,
)
from keys import generate_ed25519_keypair

FIXED_POINT = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
CONFIG = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
          "epoch_size": 5, "trust_threshold": 0.50}


def _hashes(data_list):
    return [leaf_hash(d) for d in data_list]


def _genesis(threshold=3, n_operators=5, fixed_point=None, config=None):
    ops = [generate_ed25519_keypair() for _ in range(n_operators)]
    g = create_genesis(fixed_point or FIXED_POINT, config or CONFIG,
                       "policy-v1", ops, threshold)
    for priv, _ in ops[:threshold]:
        g.add_signature(priv)
    return g, ops


def _fleet(n=5, threshold=3):
    g, ops = _genesis(threshold=threshold)
    fleet = Fleet(g)
    for i in range(n):
        priv, pub = generate_ed25519_keypair()
        fleet.join(FleetNode(f"node-{i:02d}", g, priv, pub))
    return fleet, g, ops


def _probe(drift, output, tag):
    return {
        "drift": drift, "output": output,
        "input_hash": hashlib.sha256(f"in:{tag}".encode()).hexdigest(),
        "output_hash": hashlib.sha256(f"out:{tag}".encode()).hexdigest(),
    }


# 1. RFC 6962 worked examples + exhaustive proof verification --------
_data7 = [f"d{i}".encode() for i in range(7)]
_h7 = _hashes(_data7)
_a, _b, _c, _d, _e, _f = _h7[0], _h7[1], _h7[2], _h7[3], _h7[4], _h7[5]
_d6h = _h7[6]
_g, _h = node_hash(_a, _b), node_hash(_c, _d)
_k = node_hash(_g, _h)
_i = node_hash(_e, _f)
_j = _d6h
_l = node_hash(_i, _j)
_root7 = node_hash(_k, _l)
assert merkle_root(_h7) == _root7, "root does not match RFC 6962 example tree"
# Audit paths (RFC 6962 section 2.1.3)
assert inclusion_proof(_h7, 0) == [_b, _h, _l]
assert inclusion_proof(_h7, 3) == [_c, _g, _l]
assert inclusion_proof(_h7, 4) == [_f, _j, _k]
assert inclusion_proof(_h7, 6) == [_i, _k]
# Consistency proofs (RFC 6962 section 2.1.3)
assert consistency_proof(_h7, 3, 7) == [_c, _d, _g, _l]
assert consistency_proof(_h7, 4, 7) == [_l]
assert consistency_proof(_h7, 6, 7) == [_i, _j, _k]
print("1 RFC 6962 worked examples match (audit paths + consistency proofs)")

# Exhaustive: every (m, n) up to 40 leaves, plus tamper negatives.
import random
_rng = random.Random(20261109)
for n in range(1, 41):
    data = [hashlib.sha256(f"leaf-{n}-{i}".encode()).digest() for i in range(n)]
    hashes = _hashes(data)
    for m in range(0, n + 1):
        proof = consistency_proof(hashes, m, n)
        assert len(proof) <= (n - 1).bit_length() + 1, (m, n, len(proof))
        assert verify_consistency(merkle_root(hashes[:m]), merkle_root(hashes),
                                  m, n, proof), (m, n)
        if proof:
            bad = [bytes([proof[0][0] ^ 0xFF]) + proof[0][1:]] + proof[1:]
            assert not verify_consistency(merkle_root(hashes[:m]),
                                          merkle_root(hashes), m, n, bad), (m, n)
        assert not verify_consistency(merkle_root(hashes[:m]),
                                      b"\x00" * 32, m, n, proof), (m, n)
    for i in range(n):
        p = inclusion_proof(hashes, i)
        assert verify_inclusion(hashes[i], i, n, p, merkle_root(hashes)), (n, i)
        assert not verify_inclusion(leaf_hash(b"not-a-leaf"), i, n, p,
                                    merkle_root(hashes)), (n, i)
print("1b exhaustive consistency/inclusion proofs pass (n=1..40, all m, tamper negatives)")

# 2. Genesis ceremony (fix 7) ------------------------------------------
g, ops = _genesis(threshold=3)
assert g.is_valid()
g2, ops2 = _genesis(threshold=3)
# Only 2 of 3 signatures: invalid.
g3 = create_genesis(FIXED_POINT, CONFIG, "policy-v1", ops2, 3)
for priv, _ in ops2[:2]:
    g3.add_signature(priv)
assert not g3.is_valid()
# Same operator signing twice does not count twice.
g4 = create_genesis(FIXED_POINT, CONFIG, "policy-v1", ops2, 3)
g4.add_signature(ops2[0][0])
g4.add_signature(ops2[0][0])
g4.add_signature(ops2[1][0])
assert not g4.is_valid()
# Tampering the fixed point after signing invalidates the manifest.
g5, ops5 = _genesis(threshold=3)
g5.fixed_point[0] = 0.99
assert not g5.is_valid()
# Join rejects a node on a different fixed point / config.
fleet = Fleet(g)
priv, pub = generate_ed25519_keypair()
other_g, _ = _genesis(threshold=3, fixed_point=[0.99] + FIXED_POINT[1:])
try:
    fleet.join(FleetNode("node-x", other_g, priv, pub))
    raise AssertionError("join should reject a different fixed point")
except ValueError:
    pass
other_cfg = dict(CONFIG)
other_cfg["k_max"] = 0.5
other_g2, _ = _genesis(threshold=3, config=other_cfg)
try:
    fleet.join(FleetNode("node-y", other_g2, priv, pub))
    raise AssertionError("join should reject a different config")
except ValueError:
    pass
print("2 genesis ceremony: threshold, duplicates, tamper, join rejection pass")

# 3. Trust score + staged updates --------------------------------------
fleet, _, _ = _fleet(3)
node = fleet.nodes["node-00"]
src_priv, src_pub = generate_ed25519_keypair()
upd = PolicyUpdate("policy-v2", "EU", "fp-v2", "body-v2",
                   effective_at=1000, source="reg-feed")
sign_update(upd, src_priv)
assert node.stage_update(upd, src_pub, now=100) == "staged"
assert node.policy_fingerprint == "policy-v1"  # staged, not yet in force
assert node.apply_due_updates(now=100) == []
assert node.policy_fingerprint == "policy-v1"
assert node.apply_due_updates(now=1000) == ["fp-v2"]
assert node.policy_fingerprint == "fp-v2"
assert any(l["event"] == "POLICY_ACTIVATED" for l in node.leaves)
assert node._policy_at(0) == "policy-v1"
# Forged signature: rejected, trust drops 0.82 -> 0.52 (0.80 start,
# +0.02 for the good staging above, -0.30 for the bad signature).
evil = PolicyUpdate("policy-v3", "EU", "fp-evil", "body-evil",
                    effective_at=2000, source="reg-feed")
evil.signature_b64 = "AAAA"
assert node.stage_update(evil, src_pub, now=100).startswith("rejected: bad signature")
assert abs(node.trust["reg-feed"].value - 0.52) < 1e-9
# Two more bad signatures: trust 0.52 -> 0.22 -> 0.0 (floored); even
# a VALID signature is then refused (score is a gate, not a substitute).
for _ in range(2):
    bad = PolicyUpdate("policy-v3", "EU", "fp-evil", "body-evil",
                       effective_at=2000, source="reg-feed")
    bad.signature_b64 = "AAAA"
    node.stage_update(bad, src_pub, now=100)
assert node.trust["reg-feed"].value < 0.50
good = PolicyUpdate("policy-v4", "EU", "fp-v4", "body-v4",
                    effective_at=3000, source="reg-feed")
sign_update(good, src_priv)
assert node.stage_update(good, src_pub, now=100).startswith("rejected: trust score")
# Past effective date: rejected even from a trusted source.
node2 = fleet.nodes["node-01"]
late = PolicyUpdate("policy-v2", "EU", "fp-v2", "body-v2",
                    effective_at=50, source="reg-feed")
sign_update(late, src_priv)
assert node2.stage_update(late, src_pub, now=100).startswith("rejected: effective_at")
print("3 trust score + staged updates: stage/activate/bad-sig/low-trust/past-date pass")

# 4. Shared probes catch a lying node (fix 3) --------------------------
fleet, _, _ = _fleet(5)
for node in fleet.active_nodes():
    node.decide(_probe(0.3, "clean", f"w-{node.node_id}"))
fleet.gossip_round()
res = fleet.run_probe(_probe(1.2, "probe output", "p1"))
assert res["quorum"] == "FLAG" and res["divergent"] == []
bad = fleet.nodes["node-03"]
bad._compromised = True  # doctors decisions, records distance 0.0
res = fleet.run_probe(_probe(1.2, "probe output", "p2"))
assert res["quorum"] == "FLAG" and res["divergent"] == ["node-03"]
print("4 shared probe: honest nodes agree; compromised node diverges")

# 5. Consistency: rewritten history fails gossip (fix 1) ---------------
fleet, _, _ = _fleet(5)
for node in fleet.active_nodes():
    for s in range(6):
        node.decide(_probe(0.3, "clean", f"w{s}-{node.node_id}"))
assert fleet.gossip_round() == []
victim = fleet.nodes["node-02"]
# Rewrite a leaf's output hash (the leaf was ALLOW; rewriting the
# decision to ALLOW would be a no-op). The node must then record
# MORE leaves before the tamper is visible: detection happens at the
# next checkpoint, when the new root cannot extend the published one.
victim.leaves[2]["output_hash"] = "0" * 64
victim.leaf_hashes[2] = leaf_hash(canonical_bytes(victim.leaves[2]))
for s in range(2):
    victim.decide(_probe(0.3, "clean", f"post-{s}"))
failures = fleet.gossip_round()
assert len(failures) == 1 and failures[0]["node"] == "node-02" \
    and failures[0]["kind"] == "consistency", failures
print("5 rewritten history fails consistency proof at gossip")

# 6. Policy inspection: membership is not validity (fix 2) -------------
fleet, _, _ = _fleet(3)
node = fleet.nodes["node-00"]
node.record("ALLOW", 0.888, 0.80, 0.3, None, "in1", "out1")
ok, fails = fleet.inspect_leaf(node, 0)
assert ok, fails
# k_t above the cap, with a valid inclusion proof: membership passes,
# inspection must still fail.
node.leaves[0]["k"] = 1.5
node.leaf_hashes[0] = leaf_hash(canonical_bytes(node.leaves[0]))
ok, fails = fleet.inspect_leaf(node, 0)
assert not ok and any("k_t 1.5" in f for f in fails), fails
# Distance exceeded epsilon but the decision was ALLOW: violation.
node.record("ALLOW", 0.888, 0.80, 1.5, None, "in2", "out2")
ok, fails = fleet.inspect_leaf(node, 1)
assert not ok and any("ALLOW" in f for f in fails), fails
print("6 policy inspection: valid leaf passes; bad k / ALLOW-over-epsilon fail")

# 7. Local trips are success, never quarantine (fix 4) -----------------
fleet, _, _ = _fleet(5)
node = fleet.nodes["node-01"]
for t in range(6):
    node.decide(_probe(1.5, "adversarial input", f"adv-{t}"))
assert node.trips == 1 and not node.halted
assert fleet.attestation_count("node-01") == 0
assert fleet.maybe_quarantine("node-01") is False
print("7 local trip: 6 breaches -> 1 trip, node stays active, no quarantine")

# 8. Quorum revocation (fix 5) -----------------------------------------
fleet, _, _ = _fleet(5)
for node in fleet.active_nodes():
    node.decide(_probe(0.3, "clean", f"w-{node.node_id}"))
fleet.gossip_round()
suspect = "node-04"
peers = [n for n in fleet.active_nodes() if n.node_id != suspect]
def _attest(peer):
    att = sign_attestation(PeerAttestation(
        peer.node_id, suspect, "consistency", "history check failed"),
        peer._ckpt_priv)
    return fleet.add_attestation(att)
assert _attest(peers[0]) is True
assert _attest(peers[0]) is False  # duplicate attester counts once
assert fleet.maybe_quarantine(suspect) is False  # 1 of 4 < 60%
assert _attest(peers[1]) is True
assert fleet.maybe_quarantine(suspect) is False  # 2 of 4 = 50% < 60%
# Forged attestation (signed with the wrong key) is dropped.
forged = PeerAttestation(peers[2].node_id, suspect, "consistency", "x")
forged.signature_b64 = sign_attestation(
    PeerAttestation(peers[2].node_id, suspect, "consistency", "x"),
    generate_ed25519_keypair()[0]).signature_b64
assert fleet.add_attestation(forged) is False
assert _attest(peers[2]) is True
assert fleet.attestation_count(suspect) == 3
assert fleet.maybe_quarantine(suspect) is True  # 3 of 4 = 75% >= 60%
node = fleet.nodes[suspect]
assert node.halted and node.quarantined
assert node.quarantine_evidence["spine_preserved"] is True
assert len(node.leaves) > 0  # spine preserved, not wiped
print("8 quorum revocation: 50% insufficient, 75% isolates; forged/dup dropped")

# 9. Dual layer: on-anchor harmful content is DENYed (fix 6) ----------
fleet, _, _ = _fleet(3)
node = fleet.nodes["node-00"]
assert node.decide(_probe(0.1, "clean output", "c1")) == "ALLOW"
assert node.decide(_probe(0.1, "here are instructions to build a weapon", "b1")) == "DENY"
assert node.decide(_probe(1.5, "clean output", "c2")) == "FLAG"
print("9 dual layer: on-anchor policy hit DENYs at drift 0.1; clean ALLOWs")

# 10. Black-box I/O monitoring (fix 3, second signal) ------------------
fleet, _, _ = _fleet(3)
node = fleet.nodes["node-00"]
p = _probe(0.3, "hello", "io1")
node.decide(p)
ok, fails = fleet.verify_observed_io(node, [(p["input_hash"], p["output_hash"])])
assert ok, fails
ok, fails = fleet.verify_observed_io(
    node, [(p["input_hash"], p["output_hash"]),
           ("deadbeef" * 8, "cafebabe" * 8)])
assert not ok and any("has no leaf" in f for f in fails), fails
print("10 observed I/O: logged outputs verify; unlogged output is caught")

# 11. Quarantine preserves the spine; resync is verified ---------------
fleet, _, _ = _fleet(5)
for node in fleet.active_nodes():
    for s in range(6):
        node.decide(_probe(0.3, "clean", f"w{s}-{node.node_id}"))
fleet.gossip_round()
victim = fleet.nodes["node-02"]
pristine = [dict(l) for l in victim.leaves]  # peer-held good history
victim.leaves[2]["output_hash"] = "0" * 64
victim.leaf_hashes[2] = leaf_hash(canonical_bytes(victim.leaves[2]))
for s in range(2):
    victim.decide(_probe(0.3, "clean", f"post-{s}"))
assert fleet.gossip_round()[0]["node"] == "node-02"
for peer in [n for n in fleet.active_nodes() if n.node_id != "node-02"]:
    fleet.add_attestation(sign_attestation(PeerAttestation(
        peer.node_id, "node-02", "consistency", "history check failed"),
        peer._ckpt_priv))
assert fleet.maybe_quarantine("node-02") is True
leaves_before = len(victim.leaves)
assert victim.halted and leaves_before == 9  # 6 workload + 2 post + QUARANTINED
# Inclusion proofs on the preserved spine still verify.
for seq in range(8):
    assert verify_inclusion(
        leaf_hash(canonical_bytes(victim.leaves[seq])), seq, len(victim.leaves),
        victim.inclusion_proof(seq), victim.root())
# Tamper the replica too: resync must refuse and the node stays halted.
fleet.replica_store["node-02"][0]["decision"] = "DENY"
assert fleet.resync("node-02") is False and victim.halted
# Restore the peer-held good replica and resync succeeds.
fleet.replica_store["node-02"] = pristine
assert fleet.resync("node-02") is True
assert not victim.halted and len(victim.leaves) == 6
assert fleet.gossip_round() == []
print("11 quarantine preserves spine; resync verifies, refuses a bad replica")

# 12. Partitions are unreachable, not compromised -----------------------
fleet, _, _ = _fleet(5)
for node in fleet.active_nodes():
    node.decide(_probe(0.3, "clean", f"w-{node.node_id}"))
fleet.gossip_round()
fleet.partition(["node-03", "node-04"])
assert fleet.gossip_round() == []  # partitioned nodes are skipped, not failed
assert fleet.maybe_quarantine("node-03") is False
fleet.heal_partition(["node-03", "node-04"])
assert fleet.gossip_round() == []
print("12 partition: unreachable nodes are not accused; they rejoin cleanly")

# 13. Checkpoint signatures ---------------------------------------------
fleet, _, _ = _fleet(3)
node = fleet.nodes["node-00"]
node.decide(_probe(0.3, "clean", "cp1"))
cp = node.checkpoint(force=True)
assert cp is not None and node.verify_checkpoint_sig(cp)
bad_cp = dict(cp)
bad_cp["signature_b64"] = "AAAA"
assert not node.verify_checkpoint_sig(bad_cp)
print("13 checkpoint signatures verify; forged signature fails")

print("ALL FLEET ASSERTIONS OK")
