# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Tests for fleet dynamic membership (spec
fleet_dynamic_membership_spec.md): runtime spine-backed
membership with cross-node agreement — admission is
"config OR spine-active" over the union of the local spine
and every verified replica, removal wins anywhere, and the
auditor's agreement function compares union active sets
across packages.

Run: python3 test_il2_dynamic_membership.py
"""

import base64
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from il2_auditor import audit_membership_agreement
from il2_fleet import Fleet, FleetNode, create_genesis, membership_walk
from keys import generate_ed25519_keypair

FIXED_POINT = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
CONFIG = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
          "epoch_size": 5, "trust_threshold": 0.50}

ID_D = "d" * 64
ID_E = "e" * 64
PUB_D = bytes([0xD4] * 32)
PUB_D2 = bytes([0xD5] * 32)
PUB_E = bytes([0xE5] * 32)
FP_D = hashlib.sha256(PUB_D).hexdigest()
FP_D2 = hashlib.sha256(PUB_D2).hexdigest()
FP_E = hashlib.sha256(PUB_E).hexdigest()


def _setup(n=3, ids=None):
    ops = [generate_ed25519_keypair() for _ in range(5)]
    genesis = create_genesis(FIXED_POINT, CONFIG, "policy-v1", ops, 3)
    for priv, _ in ops[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis)
    pubs = {}
    # Membership leaves need 64-hex node ids, so tests that remove
    # a fleet member build the fleet on hex ids directly.
    ids = ids or [f"node-{i:02d}" for i in range(n)]
    for node_id in ids:
        priv, pub = generate_ed25519_keypair()
        node = FleetNode(node_id, genesis, priv, pub)
        fleet.join(node)
        pubs[node_id] = (priv, pub)
    op_priv, _op_pub = generate_ed25519_keypair()
    return fleet, genesis, pubs, op_priv


def _stranger(genesis, node_id):
    priv, pub = generate_ed25519_keypair()
    return FleetNode(node_id, genesis, priv, pub), priv, pub


def _decisions(node, count, tag):
    for step in range(count):
        node.decide({
            "drift": 0.3, "output": f"{tag} {step}",
            "input_hash": hashlib.sha256(f"in:{tag}:{step}".encode()).hexdigest(),
            "output_hash": hashlib.sha256(f"out:{tag}:{step}".encode()).hexdigest(),
        })


# --- section 1: the admission model -------------------------------
fleet, genesis, pubs, op_priv = _setup()
a = fleet.nodes["node-00"]
b = fleet.nodes["node-01"]
# A config member is admitted with no membership leaves at all.
admitted, _ = b.admits_sync_requester("node-00")
assert admitted
# Identity bridge (gate-caught 2026-11-20): the wire carries the
# gossip id, sha256 of the node-id string, while known_members
# holds raw strings. A Rust requester therefore arrives as hex
# and must still be admitted by config — otherwise no Rust node
# could ever sync from a Python node. The hex of a stranger is
# still refused.
hex_a = hashlib.sha256(b"node-00").hexdigest()
assert b.admits_sync_requester(hex_a)[0]
hex_stranger = hashlib.sha256(b"node-99").hexdigest()
assert not b.admits_sync_requester(hex_stranger)[0]
# A stranger is refused.
stranger, _sp, _sq = _stranger(genesis, ID_E)
try:
    b.sync_offer(stranger._replica_digest("node-01"))
    raise AssertionError("stranger offer was not refused")
except ValueError as e:
    assert "not_a_member" in str(e), e
# Spine-added: A records NODE_ADDED for the stranger (signed).
a.record_node_added(ID_E, PUB_E, "operator-1", "peer-e joins",
                    operator_priv=op_priv)
# B has not synced yet: its union does not know E, so still refused.
try:
    b.sync_offer(stranger._replica_digest("node-01"))
    raise AssertionError("pre-sync offer was not refused")
except ValueError as e:
    assert "not_a_member" in str(e), e
# After B syncs from A, B's replica of A holds the leaf and B admits E.
_decisions(a, 2, "s1")
s = b.sync_from(a)
assert not s["failures"], s
assert b.admits_sync_requester(ID_E)[0]
assert b.union_membership()["active"].get(ID_E) == FP_E
# Spine-removed: A removes E, B syncs again, B refuses E.
a.record_node_removed(ID_E, "operator-1", "peer-e leaves")
s = b.sync_from(a)
assert not s["failures"], s
admitted, reason = b.admits_sync_requester(ID_E)
assert not admitted and "removed" in reason, reason
# A config member is still admitted after the removal churn.
assert b.admits_sync_requester("node-00")[0]
print("section 1: admission is config OR union-active, removal wins")

# --- section 2: the round refuses a removed member -----------------
ID_A = "a" * 64
ID_B = "b" * 64
fleet2, _g2, pubs2, op_priv2 = _setup(ids=[ID_A, ID_B])
a2 = fleet2.nodes[ID_A]
b2 = fleet2.nodes[ID_B]
_decisions(a2, 2, "s2a")
_decisions(b2, 2, "s2b")
# Ratify B on A's spine, then remove it: the operator adds the
# config members to the spine, then removes one.
a2.record_node_added(ID_B, pubs2[ID_B][1], "operator-1",
                     "ratify peer-b", operator_priv=op_priv2)
a2.record_node_removed(ID_B, "operator-1", "peer-b leaves")
summaries = fleet2.anti_entropy_round()
refused = [s for s in summaries
           if s["requester"] == ID_B and s.get("not_a_member")]
assert len(refused) == 1, summaries
assert refused[0]["fetched_leaves"] == 0
assert any(i["kind"] == "not_a_member" and i["node"] == ID_B
           for i in fleet2.incidents), fleet2.incidents
# Pairs with A as the requester are unaffected.
assert not any(s.get("not_a_member") for s in summaries
               if s["requester"] == ID_A), summaries
print("section 2: removed member's sync pairs refused, incident recorded")

# --- section 3: convergence ---------------------------------------
fleet3, _g3, _p3, op_priv3 = _setup(n=3)
a3 = fleet3.nodes["node-00"]
b3 = fleet3.nodes["node-01"]
c3 = fleet3.nodes["node-02"]
_decisions(a3, 2, "s3a")
a3.record_node_added(ID_D, PUB_D, "operator-1", "peer-d joins",
                     operator_priv=op_priv3)
for _ in range(3):
    fleet3.anti_entropy_round()
for node in (a3, b3, c3):
    union = node.union_membership()
    assert union["active"] == {ID_D: FP_D}, (node.node_id, union)
    assert node.admits_sync_requester(ID_D)[0]
# The leaf arrived through the replica, not the local spine:
# B's own leaves never contain it, B's replica of A does.
assert not any(l.get("node_id_hex") == ID_D for l in b3.leaves)
assert any(l.get("node_id_hex") == ID_D
           for l in b3.replicas["node-00"]["leaves"])
print("section 3: membership converges through sync; union walks agree")

# --- section 4: a fingerprint conflict excludes only that node -----
fleet4, _g4, _p4, op_priv4 = _setup(n=2)
a4 = fleet4.nodes["node-00"]
b4 = fleet4.nodes["node-01"]
_decisions(a4, 1, "s4a")
_decisions(b4, 1, "s4b")
a4.record_node_added(ID_D, PUB_D, "operator-1", "peer-d joins",
                     operator_priv=op_priv4)
b4.record_node_added(ID_D, PUB_D2, "operator-1", "peer-d joins",
                     operator_priv=op_priv4)
for _ in range(2):
    fleet4.anti_entropy_round()
union4 = a4.union_membership()
assert ID_D in union4["conflicts"], union4
assert ID_D not in union4["active"]
admitted, reason = a4.admits_sync_requester(ID_D)
assert not admitted and "conflicting" in reason, reason
# The conflict poisons nothing else: config members still admitted.
assert a4.admits_sync_requester("node-01")[0]
print("section 4: fingerprint conflict excludes only that node")

# --- section 5: the agreement function ----------------------------
add_d = {"event": "NODE_ADDED", "seq": 0, "node_id_hex": ID_D,
         "public_key_b64": base64.b64encode(PUB_D).decode("ascii"),
         "public_key_sha256": FP_D, "added_by": "operator-1",
         "reason": "peer-d joins"}
remove_d = {"event": "NODE_REMOVED", "seq": 1, "node_id_hex": ID_D,
            "public_key_sha256": FP_D, "removed_by": "operator-1",
            "reason": "peer-d leaves"}
pkg_a = {"name": "node-a", "leaves": [add_d]}
pkg_b = {"name": "node-b", "leaves": [],
         "replicas": {"node-a": {"leaves": [add_d]}}}
result = audit_membership_agreement([pkg_a, pkg_b])
assert result["status"] == "match", result
assert result["active_by_package"]["node-b"] == {ID_D: FP_D}
pkg_c = {"name": "node-c", "leaves": [add_d, remove_d]}
result = audit_membership_agreement([pkg_a, pkg_c])
assert result["status"] == "divergent", result
assert result["differing"][ID_D] == {"node-a": FP_D, "node-c": None}, result
result = audit_membership_agreement([
    {"name": "x", "leaves": []}, {"name": "y", "leaves": []}])
assert result["status"] == "skip", result
# A package whose own walk fails is "fail", not a disagreement.
bad = dict(add_d)
bad2 = dict(add_d, seq=1)
result = audit_membership_agreement([
    {"name": "bad", "leaves": [bad, bad2]}, pkg_a])
assert result["status"] == "fail", result
print("section 5: agreement matches, diverges with names, skips, fails")

# --- section 6: a stranger syncs end to end ------------------------
fleet6, genesis6, _p6, op_priv6 = _setup(n=1)
a6 = fleet6.nodes["node-00"]
_decisions(a6, 2, "s6a")
stranger6, _sp6, pub6 = _stranger(genesis6, ID_E)
summary = stranger6.sync_from(a6)
assert summary["failures"] and "not_a_member" in summary["failures"][0], summary
assert len(stranger6.replicas.get("node-00", {}).get("leaves", [])) == 0
a6.record_node_added(ID_E, pub6, "operator-1", "peer-e joins",
                     operator_priv=op_priv6)
summary = stranger6.sync_from(a6)
assert not summary["failures"], summary
assert summary["fetched_leaves"] >= 1
assert any(l.get("node_id_hex") == ID_E
           for l in stranger6.replicas["node-00"]["leaves"])
print("section 6: stranger refused, then admitted after the add, fetches")

print("test_il2_dynamic_membership: ALL 6 SECTIONS OK")
