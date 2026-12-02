# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Multi-TSA anchoring: the clock itself has no single point of failure.

Run: python3 test_il2_multi_tsa.py

Design: a checkpoint carries one token per authority, in a fixed
slot order (tokens cannot be swapped between authorities). The set
must meet the quorum threshold, every token must verify against its
own authority, and the token times must agree within the spread.
The anchor time of a checkpoint is the EARLIEST token time. Coverage
is always disclosed ("2/3"), never silently upgraded. The layers:
spread catches a disagreeing authority, monotonicity catches a
backdated set even when the set itself verifies, and the
certificate states the coverage.
"""

import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from il2_anchoring import IL2TimeStamper, MultiTSA  # noqa: E402
from il2_auditor import Auditor, verify_certificate  # noqa: E402
from il2_fleet import (AnchorError, Fleet, FleetNode, canonical_bytes,  # noqa: E402
                       checkpoint_anchor_time, create_genesis,
                       verify_checkpoint_anchors)
from keys import Ed25519Signer, generate_ed25519_keypair  # noqa: E402

T0 = 1_700_000_000


class DeadTSA:
    def __init__(self, pubkey):
        self.pubkey = pubkey

    def issue_timestamp_token(self, *a, **k):
        raise RuntimeError("TSA unreachable")


def _clock(value):
    box = [value]
    return box, lambda: box[0]


def _stamper(clock):
    priv, pub = generate_ed25519_keypair()
    return IL2TimeStamper(priv, pub, clock=clock)


def _setup(multi_tsa):
    fixed_point = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
    config = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
              "epoch_size": 5, "trust_threshold": 0.50}
    operators = [generate_ed25519_keypair() for _ in range(5)]
    genesis = create_genesis(fixed_point, config, "policy-v1", operators, 3)
    for priv, _ in operators[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis, multi_tsa=multi_tsa)
    priv, pub = generate_ed25519_keypair()
    fleet.join(FleetNode("node-00", genesis, priv, pub))
    return genesis, fleet


def _workload(node, n=6, start=0):
    for step in range(start, start + n):
        node.decide({"drift": 0.3 + (step % 3) * 0.4, "output": f"output {step}",
                     "input_hash": hashlib.sha256(f"in:{step}".encode()).hexdigest(),
                     "output_hash": hashlib.sha256(f"out:{step}".encode()).hexdigest()})


def _auditor(genesis, fleet):
    priv, pub = generate_ed25519_keypair()
    return Auditor(priv, pub, genesis, fleet), pub


def _resign(node, cp):
    head = {k: v for k, v in cp.items() if k != "signature_b64"}
    cp["signature_b64"] = Ed25519Signer(
        private_key_bytes=node._ckpt_priv).sign(canonical_bytes(head))
    return cp


# 1. Happy path: 3 authorities, threshold 2, all agree.
boxes = []
stampers = []
for _ in range(3):
    box, clock = _clock(T0)
    boxes.append(box)
    stampers.append(_stamper(clock))
multi = MultiTSA(stampers, threshold=2,
                 names=["sectigo", "digicert", "eu-anchor"])
genesis, fleet = _setup(multi)
node = fleet.nodes["node-00"]
_workload(node, n=12)
assert fleet.gossip_round() == [], fleet.incidents
cp = node.latest_checkpoint()
assert len(cp["timestamp_tokens"]) == 3
assert all(t is not None for t in cp["timestamp_tokens"])
ok, reason, valid, signers = verify_checkpoint_anchors(
    cp, multi.pubkeys, 2)
assert ok and valid == 3, reason
assert checkpoint_anchor_time(cp) == T0
assert fleet.known_token_coverage["node-00"] == "3/3"
auditor, aud_pub = _auditor(genesis, fleet)
report = auditor.audit("node-00", sample_size=10)
assert report.passed, report.failures
assert report.time_anchor == "pass"
assert report.time_anchor_coverage == "3/3"
assert "2-of-3 independent TSAs" in report.certificate["scope"]
assert "minimum coverage 3/3" in report.certificate["scope"]
assert verify_certificate(report.certificate, aud_pub)
print("1 happy path: 3 tokens, quorum 2-of-3, coverage 3/3, certificate states it")

# 2. One TSA down: the set still anchors at 2-of-3, and the outage
#    is visible (None in the slot, error recorded, coverage 2/3).
box1, clock1 = _clock(T0)
box3, clock3 = _clock(T0)
_, dead_pub = generate_ed25519_keypair()
multi2 = MultiTSA([_stamper(clock1), DeadTSA(dead_pub), _stamper(clock3)],
                  threshold=2, names=["sectigo", "digicert", "eu-anchor"])
genesis2, fleet2 = _setup(multi2)
node2 = fleet2.nodes["node-00"]
_workload(node2, n=12)
assert fleet2.gossip_round() == []
cp2 = node2.latest_checkpoint()
assert cp2["timestamp_tokens"][1] is None
assert multi2.last_errors[1] == "TSA unreachable"
assert fleet2.known_token_coverage["node-00"] == "2/3"
auditor2, aud_pub2 = _auditor(genesis2, fleet2)
report2 = auditor2.audit("node-00", sample_size=10)
assert report2.passed, report2.failures
assert report2.time_anchor_coverage == "2/3"
assert "minimum coverage 2/3" in report2.certificate["scope"]
print("2 one TSA down: 2-of-3 still anchors, outage disclosed as coverage 2/3")

# 3. Threshold 3 with one TSA down: fail closed, no checkpoint.
multi3 = MultiTSA([_stamper(clock1), DeadTSA(dead_pub), _stamper(clock3)],
                  threshold=3)
genesis3, fleet3 = _setup(multi3)
node3 = fleet3.nodes["node-00"]
_workload(node3, n=6)
try:
    node3.checkpoint(force=True)
    raise AssertionError("below-threshold stamping should raise")
except AnchorError as e:
    assert "only 2 of 3 TSAs stamped" in str(e)
assert any(f["kind"] == "anchor" for f in fleet3.gossip_round())
assert not node3.quarantined
auditor3, _ = _auditor(genesis3, fleet3)
report3 = auditor3.audit("node-00", sample_size=10)
assert not report3.passed and report3.time_anchor == "fail"
assert report3.certificate is None
print("3 threshold 3 with one TSA down: AnchorError, gossip incident, audit fails closed")

# 4. One colluding TSA backdates its token by a day: the set is cut,
#    but the spread check rejects it in gossip and in the audit.
boxes4, stampers4 = [], []
for _ in range(3):
    box, clock = _clock(T0)
    boxes4.append(box)
    stampers4.append(_stamper(clock))
multi4 = MultiTSA(stampers4, threshold=2)
genesis4, fleet4 = _setup(multi4)
node4 = fleet4.nodes["node-00"]
_workload(node4, n=6)
assert fleet4.gossip_round() == []
boxes4[2][0] = T0 - 86400  # the third authority forges a backdated token
_workload(node4, n=6, start=6)
failures4 = fleet4.gossip_round()
assert any(f["kind"] == "anchor" and "disagree" in f["detail"]
           for f in failures4), failures4
auditor4, _ = _auditor(genesis4, fleet4)
status4, fails4 = auditor4.verify_time_anchor(node4)
assert status4 == "fail" and any("disagree" in f for f in fails4), fails4
print("4 colluding TSA backdates one token: spread check rejects the set")

# 5. The dropped-honest-token attack: two colluding authorities
#    backdate together and the honest token is stripped, so the set
#    itself verifies -- but the chain's monotonicity catches it.
boxes5, stampers5 = [], []
for _ in range(3):
    box, clock = _clock(T0)
    boxes5.append(box)
    stampers5.append(_stamper(clock))
multi5 = MultiTSA(stampers5, threshold=2)
genesis5, fleet5 = _setup(multi5)
node5 = fleet5.nodes["node-00"]
_workload(node5, n=6)
assert fleet5.gossip_round() == []  # anchor time T0 now on record
_workload(node5, n=6, start=6)
boxes5[0][0] = T0 - 3600
boxes5[1][0] = T0 - 3600  # two authorities collude on a backdated time
cp5 = node5.checkpoint(force=True)
assert len([t for t in cp5["timestamp_tokens"] if t]) == 3
cp5["timestamp_tokens"][2] = None  # the honest token is dropped
node5.checkpoints[-1] = _resign(node5, cp5)
# The set itself verifies: 2 tokens, agreeing, threshold met.
ok, reason, valid, _ = verify_checkpoint_anchors(cp5, multi5.pubkeys, 2)
assert ok and valid == 2, reason
# But the anchor time went backwards against the recorded chain.
failures5 = fleet5.gossip_round()
assert any(f["kind"] == "anchor" and "backwards" in f["detail"]
           for f in failures5), failures5
auditor5, _ = _auditor(genesis5, fleet5)
status5, fails5 = auditor5.verify_time_anchor(node5)
assert status5 == "fail" and any("backwards" in f for f in fails5), fails5
print("5 dropped honest token: set verifies, monotonicity catches the backdate")

# 6. Tokens swapped between slots: positional binding rejects them.
genesis6, fleet6 = _setup(multi)
node6 = fleet6.nodes["node-00"]
_workload(node6, n=6)
cp6 = node6.checkpoint(force=True)
cp6["timestamp_tokens"][0], cp6["timestamp_tokens"][1] = (
    cp6["timestamp_tokens"][1], cp6["timestamp_tokens"][0])
node6.checkpoints[-1] = _resign(node6, cp6)
ok, reason, _, _ = verify_checkpoint_anchors(cp6, multi.pubkeys, 2)
assert not ok and "invalid" in reason, reason
print("6 tokens swapped between authorities: positional binding rejects them")

print("ALL MULTI-TSA ASSERTIONS OK")
