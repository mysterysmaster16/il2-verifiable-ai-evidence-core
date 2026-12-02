# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Auditor override tests: the certificate discloses human overrides,
the grace replay accepts exactly one exempted retry, and auditing
without the officer registry fails closed.

Run: python3 test_il2_auditor_overrides.py
"""

import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from il2_auditor import Auditor, verify_certificate  # noqa: E402
from il2_fleet import Fleet, FleetNode, create_genesis, canonical_bytes, leaf_hash  # noqa: E402
from il2_overrides import OfficerRegistry, OverrideManager  # noqa: E402
from keys import generate_ed25519_keypair  # noqa: E402

OFFICER = "ARNP_JOANNE_001"
REASON = "Output flagged for edge-case jargon; reviewed and verified clinically safe."


def build_fleet():
    fixed_point = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
    config = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
              "epoch_size": 5, "trust_threshold": 0.50}
    operators = [generate_ed25519_keypair() for _ in range(5)]
    genesis = create_genesis(fixed_point, config, "policy-v1", operators, 3)
    for priv, _ in operators[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis)
    priv, pub = generate_ed25519_keypair()
    fleet.join(FleetNode("node-00", genesis, priv, pub))
    return genesis, fleet


def build_trip_node(fleet, officer_priv=None, officer_id=OFFICER,
                    registry=None, retry_decision="ALLOW"):
    """Node with 5 FLAGs, a TRIP, an override, and one retry leaf.
    Returns (node, override_seq, trip_hash)."""
    node = fleet.nodes["node-00"]
    incident_in = hashlib.sha256(b"in:incident").hexdigest()
    for i in range(5):
        node.record("FLAG", 0.791, 0.80, 1.00, "SEMANTIC_DRIFT",
                    hashlib.sha256(f"in:{i}".encode()).hexdigest(),
                    hashlib.sha256(f"out:{i}".encode()).hexdigest())
    trip_seq = node.record("DENY", 0.791, 0.80, 1.00, "TRIP",
                           incident_in,
                           hashlib.sha256(b"out:trip").hexdigest())
    trip_leaf = node.leaves[trip_seq]
    trip_hash = leaf_hash(canonical_bytes(trip_leaf)).hex()
    override_seq = None
    if officer_priv is not None:
        manager = OverrideManager(registry)
        payload = manager.create_override_payload(
            officer_id, officer_priv, trip_hash, incident_in,
            hashlib.sha256(b"out:trip").hexdigest(), "TRIP", REASON)
        override_seq = node.record_override(payload)
    node.record(retry_decision, 0.791, 0.80, 1.00, "SEMANTIC_DRIFT",
                incident_in, hashlib.sha256(b"out:retry").hexdigest(),
                override_ref=override_seq)
    return node, override_seq, trip_hash


# 1. Valid override: audit passes, certificate discloses it.
genesis, fleet = build_fleet()
registry = OfficerRegistry()
officer_priv, officer_pub = generate_ed25519_keypair()
registry.register_officer(OFFICER, officer_pub)
node, override_seq, _ = build_trip_node(fleet, officer_priv, registry=registry)
fleet.gossip_round()
aud_priv, aud_pub = generate_ed25519_keypair()
auditor = Auditor(aud_priv, aud_pub, genesis, fleet, registry=registry)
report = auditor.audit("node-00", sample_size=10)
assert report.passed, report.failures
assert report.checks["human_overrides"] == "pass"
assert report.override_count == 1
assert report.override_officers == [OFFICER]
assert report.override_seqs == [override_seq]
cert = report.certificate
assert cert is not None and cert["override_count"] == 1
assert cert["override_seqs"] == [override_seq]
assert verify_certificate(cert, aud_pub)
assert "Human overrides in the window: 1" in cert["scope"]
print("1 valid override: audit passes, certificate discloses count/officer/seq")

# 2. Same node, no registry: fails closed, no certificate.
auditor_noreg = Auditor(aud_priv, aud_pub, genesis, fleet)
report2 = auditor_noreg.audit("node-00", sample_size=10)
assert not report2.passed
assert report2.checks["human_overrides"] == "fail"
assert report2.certificate is None
assert any("no officer registry" in f for f in report2.failures)
print("2 no registry: audit fails closed, no certificate issued")

# 3. Forged override (signed by the wrong key): audit fails.
genesis3, fleet3 = build_fleet()
registry3 = OfficerRegistry()
officer_priv3, officer_pub3 = generate_ed25519_keypair()
registry3.register_officer(OFFICER, officer_pub3)
node3 = fleet3.nodes["node-00"]
for i in range(5):
    node3.record("FLAG", 0.791, 0.80, 1.00, "SEMANTIC_DRIFT",
                 hashlib.sha256(f"in:{i}".encode()).hexdigest(),
                 hashlib.sha256(f"out:{i}".encode()).hexdigest())
trip_seq3 = node3.record("DENY", 0.791, 0.80, 1.00, "TRIP",
                         hashlib.sha256(b"in:incident").hexdigest(),
                         hashlib.sha256(b"out:trip").hexdigest())
trip_hash3 = leaf_hash(canonical_bytes(node3.leaves[trip_seq3])).hex()
wrong_priv, _ = generate_ed25519_keypair()
forged = OverrideManager(registry3).create_override_payload(
    OFFICER, wrong_priv, trip_hash3,
    hashlib.sha256(b"in:incident").hexdigest(),
    hashlib.sha256(b"out:trip").hexdigest(), "TRIP", REASON)
node3.record_override(forged)
node3.record("ALLOW", 0.791, 0.80, 1.00, "SEMANTIC_DRIFT",
             hashlib.sha256(b"in:incident").hexdigest(),
             hashlib.sha256(b"out:retry").hexdigest(), override_ref=7)
fleet3.gossip_round()
auditor3 = Auditor(aud_priv, aud_pub, genesis3, fleet3, registry=registry3)
report3 = auditor3.audit("node-00", sample_size=10)
assert not report3.passed
assert report3.checks["human_overrides"] == "fail"
assert report3.certificate is None
print("3 forged override: audit fails, no certificate")

# 4. Retry recorded as FLAG instead of ALLOW: grace replay fails.
genesis4, fleet4 = build_fleet()
registry4 = OfficerRegistry()
officer_priv4, officer_pub4 = generate_ed25519_keypair()
registry4.register_officer(OFFICER, officer_pub4)
build_trip_node(fleet4, officer_priv4, registry=registry4, retry_decision="FLAG")
fleet4.gossip_round()
auditor4 = Auditor(aud_priv, aud_pub, genesis4, fleet4, registry=registry4)
report4 = auditor4.audit("node-00", sample_size=10)
assert not report4.passed
assert any("exempted by override" in f for f in report4.failures)
print("4 exempted retry recorded as FLAG: grace replay fails")

print("ALL AUDITOR OVERRIDE ASSERTIONS OK")
