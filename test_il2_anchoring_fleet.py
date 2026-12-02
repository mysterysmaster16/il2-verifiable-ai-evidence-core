# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Wiring the TSA into the fleet's epoch checkpoints.

Run: python3 test_il2_anchoring_fleet.py
"""

import hashlib
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from il2_anchoring import IL2TimeStamper  # noqa: E402
from il2_auditor import Auditor, verify_certificate  # noqa: E402
from il2_fleet import (AnchorError, Fleet, FleetNode, create_genesis,  # noqa: E402
                       verify_checkpoint_anchor)
from keys import Ed25519Signer, generate_ed25519_keypair  # noqa: E402


def _setup(tsa=None):
    fixed_point = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
    config = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
              "epoch_size": 5, "trust_threshold": 0.50}
    operators = [generate_ed25519_keypair() for _ in range(5)]
    genesis = create_genesis(fixed_point, config, "policy-v1", operators, 3)
    for priv, _ in operators[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis, tsa=tsa)
    priv, pub = generate_ed25519_keypair()
    fleet.join(FleetNode("node-00", genesis, priv, pub))
    return genesis, fleet


def _probe(drift, output, tag):
    return {"drift": drift, "output": output,
            "input_hash": hashlib.sha256(f"in:{tag}".encode()).hexdigest(),
            "output_hash": hashlib.sha256(f"out:{tag}".encode()).hexdigest()}


def _workload(node, n=12):
    for step in range(n):
        node.decide(_probe(0.3 + (step % 3) * 0.4, f"output {step}", f"s{step}"))


# 1. Anchored checkpoints: token present, binds root/leaf count/node,
#    verifies against the fleet's TSA key; gossip is clean.
tsa = IL2TimeStamper.generate()
genesis, fleet = _setup(tsa)
node = fleet.nodes["node-00"]
_workload(node)
failures = fleet.gossip_round()
assert failures == [], failures
cp = node.latest_checkpoint()
assert cp is not None and "timestamp_token" in cp
ok, reason = verify_checkpoint_anchor(cp, tsa.pubkey)
assert ok, reason
assert cp["timestamp_token"]["leaf_count"] == cp["leaf_count"]
assert cp["timestamp_token"]["node_id"] == "node-00"
assert fleet.known_token_times["node-00"] == cp["timestamp_token"]["unixtime"]
print("1 anchored checkpoints: token present, bound, verified; gossip clean")

# 2. Auditor: time_anchor passes, certificate states the anchor.
aud_priv, aud_pub = generate_ed25519_keypair()
auditor = Auditor(aud_priv, aud_pub, genesis, fleet)
report = auditor.audit("node-00", sample_size=10)
assert report.passed, report.failures
assert report.checks["time_anchor"] == "pass"
assert report.time_anchor == "pass"
cert = report.certificate
assert cert is not None and cert["time_anchor"] == "pass"
assert "Time-anchored" in cert["scope"]
assert verify_certificate(cert, aud_pub)
print("2 auditor: time_anchor pass, certificate states the TSA anchor")

# 3. Backdating attacks, each caught by the token check alone.
# 3a. A token from an attacker's own TSA (same root, wrong key).
attacker_tsa = IL2TimeStamper.generate()
forged = attacker_tsa.issue_timestamp_token(
    node.root(), "node-00", len(node.leaves))
cp_forged = dict(cp, timestamp_token=forged)
ok, _ = verify_checkpoint_anchor(cp_forged, tsa.pubkey)
assert not ok, "a token signed by another TSA must not verify"
# 3b. Transplant: checkpoint A's token onto checkpoint B (other root).
cp2 = node.checkpoint(force=True)  # same leaf count, same token path
node2 = fleet.nodes["node-00"]
_workload(node2, n=3)  # more leaves -> new root
cp_new = node.checkpoint(force=True)
assert cp_new["leaf_count"] > cp["leaf_count"]
cp_transplant = dict(cp_new, timestamp_token=cp["timestamp_token"])
ok, reason = verify_checkpoint_anchor(cp_transplant, tsa.pubkey)
assert not ok, "a token transplanted to another root must not verify"
print(f"   (transplant caught by: {reason})")
# 3c. Time running backwards: a TSA whose clock goes back.
clock = [1_700_000_000]
winding_tsa = IL2TimeStamper.generate(clock=lambda: clock[0])
genesis3, fleet3 = _setup(winding_tsa)
node3 = fleet3.nodes["node-00"]
_workload(node3, n=6)
fleet3.gossip_round()
assert fleet3.known_token_times["node-00"] == 1_700_000_000
clock[0] = 1_600_000_000  # the clock goes backwards
_workload(node3, n=6)
failures3 = fleet3.gossip_round()
assert any(f["kind"] == "anchor" and "backwards" in f["detail"]
           for f in failures3), failures3
auditor3 = Auditor(aud_priv, aud_pub, genesis3, fleet3)
status, fails = auditor3.verify_time_anchor(node3)
assert status == "fail" and any("backwards" in f for f in fails), fails
print("3 backdating: foreign TSA, transplanted token, and backwards time all fail")
# 3d. Stripped token, re-signed so the checkpoint signature still
#    holds: the anchor check alone must catch it.
cp_stripped = {k: v for k, v in node.checkpoints[-1].items()
               if k != "timestamp_token"}
# re-sign without the token using the node's own checkpoint key
from il2_fleet import canonical_bytes  # noqa: E402
body = {k: v for k, v in cp_stripped.items() if k != "signature_b64"}
cp_stripped["signature_b64"] = Ed25519Signer(
    private_key_bytes=node._ckpt_priv).sign(canonical_bytes(body))
node.checkpoints[-1] = cp_stripped
status, fails = auditor.verify_time_anchor(node)
assert status == "fail" and any("no timestamp token" in f for f in fails), fails
print("3d stripped token: checkpoint signature holds, anchor check fails")

# 4. TSA down: checkpoint raises, gossip records an incident (no
#    crash, no quarantine), the auditor fails closed.
class DeadTSA:
    pubkey = generate_ed25519_keypair()[1]

    def issue_timestamp_token(self, *a, **k):
        raise RuntimeError("TSA unreachable")


genesis4, fleet4 = _setup(DeadTSA())
node4 = fleet4.nodes["node-00"]
_workload(node4, n=6)
try:
    node4.checkpoint(force=True)
    raise AssertionError("dead TSA should raise AnchorError")
except AnchorError as e:
    assert "TSA failed to stamp" in str(e)
failures4 = fleet4.gossip_round()
assert any(f["kind"] == "anchor" for f in failures4), failures4
assert not node4.quarantined, "TSA outage is not evidence of compromise"
auditor4 = Auditor(aud_priv, aud_pub, genesis4, fleet4)
report4 = auditor4.audit("node-00", sample_size=10)
assert not report4.passed
assert report4.checks["time_anchor"] == "fail"
assert report4.certificate is None
assert any("anchoring failed" in f for f in report4.failures)
print("4 TSA down: AnchorError, gossip incident, audit fails closed")

# 5. No TSA: existing behaviour preserved, anchor reported as skip.
genesis5, fleet5 = _setup()
node5 = fleet5.nodes["node-00"]
_workload(node5)
fleet5.gossip_round()
assert node5.latest_checkpoint() is not None
assert "timestamp_token" not in node5.latest_checkpoint()
auditor5 = Auditor(aud_priv, aud_pub, genesis5, fleet5)
report5 = auditor5.audit("node-00", sample_size=10)
assert report5.passed, report5.failures
assert report5.checks["time_anchor"] == "skip"
assert report5.time_anchor == "skip"
assert "Not time-anchored" in report5.certificate["scope"]
print("5 unanchored fleet: audit passes, anchor honestly reported as skip")

print("ALL ANCHORING-FLEET ASSERTIONS OK")
