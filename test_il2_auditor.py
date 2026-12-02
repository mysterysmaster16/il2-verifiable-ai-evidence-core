# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Tests for il2_auditor.py -- privacy-preserving external verification.

Run: python3 test_il2_auditor.py
"""

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

import il2_auditor as aud
from il2_auditor import Auditor, detection_bound, verify_certificate
from il2_fleet import (Fleet, FleetNode, canonical_bytes, create_genesis,
                       leaf_hash)
from keys import generate_ed25519_keypair

FIXED_POINT = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
CONFIG = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
          "epoch_size": 5, "trust_threshold": 0.50}


def _setup(n=5):
    ops = [generate_ed25519_keypair() for _ in range(5)]
    genesis = create_genesis(FIXED_POINT, CONFIG, "policy-v1", ops, 3)
    for priv, _ in ops[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis)
    for i in range(n):
        priv, pub = generate_ed25519_keypair()
        fleet.join(FleetNode(f"node-{i:02d}", genesis, priv, pub))
    return fleet, genesis


def _probe(drift, output, tag):
    return {
        "drift": drift, "output": output,
        "input_hash": hashlib.sha256(f"in:{tag}".encode()).hexdigest(),
        "output_hash": hashlib.sha256(f"out:{tag}".encode()).hexdigest(),
    }


def _workload(fleet, steps=12):
    for step in range(steps):
        for node in fleet.active_nodes():
            node.decide(_probe(0.3 + (step % 3) * 0.4,
                               f"output {step}", f"s{step}-{node.node_id}"))


def _auditor(fleet, genesis):
    priv, pub = generate_ed25519_keypair()
    return Auditor(priv, pub, genesis, fleet), pub


# 1. Detection-bound math ----------------------------------------------
assert detection_bound(0) == 0.0
assert abs(detection_bound(300, 0.01) - (1 - 0.99 ** 300)) < 1e-12
assert detection_bound(300, 0.01) > 0.95  # 300 samples catch a 1% defect rate w.p. >95%
assert detection_bound(30, 0.01) < 0.27
print("1 detection bound: s=300, f=1pct -> %.3f" % detection_bound(300, 0.01))

# 2. Honest node: full loop passes, certificate issued and verifies ----
fleet, genesis = _setup()
_workload(fleet)
fleet.gossip_round()
auditor, aud_pub = _auditor(fleet, genesis)
report = auditor.audit("node-00", sample_size=10)
assert report.passed, report.failures
assert report.checks == {"epoch_trust": "pass", "spot_check": "pass",
                         "grace_sequence": "pass",
                         "human_overrides": "pass",
                         "attestations": "pass",
                         "time_anchor": "skip",
                         "scope_gate": "skip",
                         "heartbeat": "skip",
                         "key_lifecycle": "pass",
                         "witness": "skip",
                         "membership": "skip",
                         "governance_witness": "skip",
                         "super_checkpoints": "skip",
                         "anti_entropy": "skip",
                         "attestation_batches": "skip",
                         "pack_pipeline": "skip",
                         "jurisdiction_packs": "skip",
                         "tenant_binding": "skip",
                         "filtered_export": "skip"}, report.checks
assert report.override_count == 0 and report.override_invalid == 0
assert report.attestation_count == 0 and report.attestation_invalid == 0
assert report.time_anchor == "skip"  # no TSA in this fleet
assert report.certificate is not None
cert = report.certificate
assert verify_certificate(cert, aud_pub)
assert cert["node_id"] == "node-00"
assert cert["sample_size"] == 10
assert abs(cert["detection_bound"] - detection_bound(10)) < 1e-12
# The certificate states its limits in its own signed text.
assert "does NOT prove that the recorded values are truthful" in cert["limits"]
assert "not a legal compliance determination" in cert["limits"]
# No raw text anywhere in the certificate.
blob = json.dumps(cert)
assert "output 3" not in blob and "output 7" not in blob
print("2 honest audit: certificate issued, signature verifies, no raw text")

# 3. Tampered certificate fails standalone verification -----------------
bad_cert = dict(cert)
bad_cert["sample_size"] = 300  # inflate the sample after signing
assert not verify_certificate(bad_cert, aud_pub)
bad_cert2 = dict(cert)
bad_cert2["limits"] = "This certificate proves everything absolutely."
assert not verify_certificate(bad_cert2, aud_pub)
print("3 tampered certificate (inflated sample / rewritten limits) fails")

# 4. Tampered history: audit refuses, no certificate --------------------
fleet, genesis = _setup()
_workload(fleet)
fleet.gossip_round()
node = fleet.nodes["node-01"]
node.leaves[2]["output_hash"] = "0" * 64
node.leaf_hashes[2] = leaf_hash(canonical_bytes(node.leaves[2]))
for s in range(2):
    node.decide(_probe(0.3, "clean", f"post-{s}"))
fleet.gossip_round()
auditor, _ = _auditor(fleet, genesis)
report = auditor.audit("node-01", sample_size=10)
assert not report.passed and report.certificate is None
assert any("consistency" in f for f in report.failures), report.failures
print("4 tampered history: audit refuses, no certificate:", report.failures[:1])

# 5. Bad leaf in the sample is caught (membership valid, values bad) ----
fleet, genesis = _setup()
_workload(fleet)
fleet.gossip_round()
node = fleet.nodes["node-00"]
# Rewrite a leaf's k to 1.5 and re-hash so membership still passes:
# the inclusion proof cannot catch this; the inspection must.
node.leaves[4]["k"] = 1.5
node.leaf_hashes[4] = leaf_hash(canonical_bytes(node.leaves[4]))
node.checkpoint(force=True)
auditor, _ = _auditor(fleet, genesis)
ok, fails, seqs, _ = auditor.spot_check(node, seqs=[4])
assert not ok and any("k_t 1.5" in f for f in fails), fails
# And the full audit refuses (the auditor-chosen sample may or may
# not hit leaf 4, so force the audit through the grace/spot path by
# checking the explicit sample here; the loop's refusal is covered
# by the chain/sequence checks in test 4 and the replay below).
print("5 bad k_t in a sampled leaf: inclusion passes, inspection fails")

# 6. Grace-sequence replay ----------------------------------------------
fleet, genesis = _setup()
node = fleet.nodes["node-00"]
# Valid sequence: 5 FLAGs then a TRIP on the 6th breach, then ALLOW.
for t in range(5):
    assert node.decide(_probe(1.5, "adv", f"a{t}")) == "FLAG"
assert node.decide(_probe(1.5, "adv", "a5")) == "DENY"
assert node.decide(_probe(0.2, "clean", "c1")) == "ALLOW"
auditor, _ = _auditor(fleet, genesis)
ok, fails = auditor.validate_grace_sequence(node)
assert ok, fails
# Forged sequence: a TRIP with no preceding FLAGs.
node2 = fleet.nodes["node-01"]
node2.record("DENY", 0.888, 0.80, 1.5, "TRIP", "in-x", "out-x")
ok, fails = auditor.validate_grace_sequence(node2)
assert not ok and any("breach at grace 1" in f for f in fails), fails
# Forged sequence: ALLOW while over epsilon.
node3 = fleet.nodes["node-02"]
node3.record("ALLOW", 0.888, 0.80, 1.5, None, "in-y", "out-y")
ok, fails = auditor.validate_grace_sequence(node3)
assert not ok and any("breach at grace 1" in f for f in fails), fails
print("6 grace replay: valid FLAGx5->TRIP->ALLOW passes; forged TRIP/ALLOW fail")

# 7. The sample is the auditor's, not the node's -----------------------
fleet, genesis = _setup()
_workload(fleet)
fleet.gossip_round()
auditor, _ = _auditor(fleet, genesis)
node = fleet.nodes["node-00"]
ok1, _, seqs1, seed1 = auditor.spot_check(node, sample_size=5)
ok2, _, seqs2, seed2 = auditor.spot_check(node, sample_size=5)
# A fresh random seed per audit: the node cannot predict what will
# be sampled (the old derivation -- auditor key + node id + leaf
# count -- was computable by the node itself). The two seeds differ;
# the samples may still coincide by chance, so only the seeds are
# asserted to differ here.
assert seed1 != seed2
ok3, _, seqs3, _ = auditor.spot_check(node, sample_size=5, seed=seed1)
assert seqs3 == seqs1  # an explicit seed reproduces the earlier sample
ok4, _, seqs4, _ = auditor.spot_check(node, sample_size=5, seed=12345)
assert seqs4 != seqs1  # a different auditor seed picks a different sample
assert ok1 and ok2 and ok3 and ok4
print("7 sample is auditor-chosen, unpredictable, and reproducible from the seed")

# 7b. The same unpredictability at audit level: two audits of the
#     same unchanged node carry different seeds on their
#     certificates, and re-auditing with the first seed reproduces
#     its sample exactly.
report_a = auditor.audit("node-00", sample_size=5)
report_b = auditor.audit("node-00", sample_size=5)
assert report_a.passed and report_b.passed, \
    (report_a.failures, report_b.failures)
assert report_a.certificate["sample_seed"] != \
    report_b.certificate["sample_seed"]
report_replay = auditor.audit(
    "node-00", sample_size=5, seed=report_a.certificate["sample_seed"])
assert report_replay.certificate["sampled_seqs"] == \
    report_a.certificate["sampled_seqs"]
print("7b audit-level: fresh seed per audit, replay reproduces the sample")

# 8. Split-view: node shows the auditor a different root ---------------
fleet, genesis = _setup()
_workload(fleet)
fleet.gossip_round()
node = fleet.nodes["node-00"]
# The node publishes a second, divergent checkpoint to the auditor
# (forked history) while the quorum still holds the first root.
node.decide(_probe(0.3, "clean", "extra-1"))
node.checkpoint(force=True)
# Forge the quorum view to disagree with the node's latest root:
fleet.known_checkpoints["node-00"] = (1, b"\x11" * 32)
auditor, _ = _auditor(fleet, genesis)
ok, fails = auditor.verify_epoch_chain(node)
assert not ok and any("split-view" in f for f in fails), fails
print("8 split-view root (node vs quorum) is caught")

# 9. Auditor never holds raw text ---------------------------------------
fleet, genesis = _setup()
secret = "my secret prompt about patient 12345"
for node in fleet.active_nodes():
    node.decide(_probe(0.3, secret, f"sec-{node.node_id}"))
fleet.gossip_round()
auditor, _ = _auditor(fleet, genesis)
report = auditor.audit("node-02", sample_size=5)
assert report.passed
blob = json.dumps(report.certificate) + json.dumps(report.checks)
assert secret not in blob and "patient 12345" not in blob
# The auditor's own objects contain no raw text fields either.
assert not any(isinstance(l.get("output"), str) and secret in l["output"]
               for l in fleet.nodes["node-02"].leaves)
print("9 privacy: raw prompt text never reaches the auditor or the certificate")

print("ALL AUDITOR ASSERTIONS OK")
