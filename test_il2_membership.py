# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Tests for item 1 (fleet membership leaves: NODE_ADDED /
NODE_REMOVED / QUORUM_MEMBERSHIP_CHANGED) and the auditor's
Step 11 membership walk.

Run: python3 test_il2_membership.py
"""

import base64
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

import il2_auditor as aud
from il2_auditor import Auditor, audit_membership
from il2_fleet import (Fleet, FleetNode, create_genesis, membership_walk)
from keys import generate_ed25519_keypair

FIXED_POINT = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
CONFIG = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
          "epoch_size": 5, "trust_threshold": 0.50}

ID_A = "a" * 64
ID_B = "b" * 64
ID_C = "c" * 64
PUB_A = bytes([0xA1] * 32)
PUB_B = bytes([0xB2] * 32)
PUB_C = bytes([0xC3] * 32)
FP_A = hashlib.sha256(PUB_A).hexdigest()
FP_B = hashlib.sha256(PUB_B).hexdigest()
FP_C = hashlib.sha256(PUB_C).hexdigest()


def _setup(n=1):
    ops = [generate_ed25519_keypair() for _ in range(5)]
    genesis = create_genesis(FIXED_POINT, CONFIG, "policy-v1", ops, 3)
    for priv, _ in ops[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis)
    pubs = []
    for i in range(n):
        priv, pub = generate_ed25519_keypair()
        fleet.join(FleetNode(f"node-{i:02d}", genesis, priv, pub))
        pubs.append((priv, pub))
    return fleet, genesis, pubs


def _auditor(fleet, genesis):
    priv, pub = generate_ed25519_keypair()
    return (Auditor(priv, pub, genesis, fleet),
            base64.b64encode(pub).decode("ascii"))


def _workload(node, steps=3):
    for step in range(steps):
        node.decide({
            "drift": 0.3, "output": f"output {step}",
            "input_hash": hashlib.sha256(f"in:{step}".encode()).hexdigest(),
            "output_hash": hashlib.sha256(f"out:{step}".encode()).hexdigest(),
        })


def _members(node):
    walk = membership_walk(node.leaves)
    return [{"node_id_hex": n, "public_key_sha256": f}
            for n, f in sorted(walk["active"].items())]


# 1. NODE_ADDED records the leaf with its hash binding ----------
fleet, genesis, _ = _setup()
node = fleet.nodes["node-00"]
seq_add = node.record_node_added(ID_A, PUB_A, "operator-1", "peer-a joins")
leaf = node.leaves[seq_add]
assert leaf["event"] == "NODE_ADDED"
assert leaf["node_id_hex"] == ID_A
assert leaf["public_key_sha256"] == FP_A
assert leaf["public_key_b64"] == base64.b64encode(PUB_A).decode("ascii")
assert leaf["added_by"] == "operator-1"
assert membership_walk(node.leaves)["active"] == {ID_A: FP_A}
print("1 NODE_ADDED records the leaf with its hash binding")

# 2. Duplicate add, key reuse, bad id, empty labels refused -----
try:
    node.record_node_added(ID_A, PUB_A, "operator-1", "again")
    raise AssertionError("duplicate add was not refused")
except ValueError as e:
    assert "already an active member" in str(e)
try:
    node.record_node_added(ID_B, PUB_A, "operator-1", "key reuse")
    raise AssertionError("key reuse was not refused")
except ValueError as e:
    assert "already bound" in str(e)
try:
    node.record_node_added("not-hex", PUB_A, "operator-1", "bad id")
    raise AssertionError("bad id was not refused")
except ValueError as e:
    assert "64 lowercase hex" in str(e)
try:
    node.record_node_added(ID_B, PUB_B, "", "empty label")
    raise AssertionError("empty added_by was not refused")
except ValueError:
    pass
try:
    node.record_node_added(ID_B, bytes(31), "operator-1", "short key")
    raise AssertionError("short pubkey was not refused")
except ValueError as e:
    assert "32 bytes" in str(e)
print("2 duplicate add, key reuse, bad id, empty labels, short key refused")

# 3. Snapshot after the add: members + delta from genesis ------
seq_snap = node.record_membership_changed(
    _members(node), [ID_A], [], "operator-1", "ratify admission of peer-a")
snap = node.leaves[seq_snap]
assert snap["event"] == "QUORUM_MEMBERSHIP_CHANGED"
assert snap["members"] == [{"node_id_hex": ID_A, "public_key_sha256": FP_A}]
assert snap["change"] == {"added": [ID_A], "removed": []}
print("3 snapshot after the add matches the walked set and the delta")

# 4. Snapshot mismatch and delta mismatch refused ---------------
try:
    node.record_membership_changed([], [], [], "operator-1", "empty")
    raise AssertionError("empty snapshot was not refused")
except ValueError as e:
    assert "snapshot mismatch" in str(e)
# Delta mismatch: a fresh node with a pending add, claiming no delta.
fleet4a, _, _ = _setup()
n4a = fleet4a.nodes["node-00"]
n4a.record_node_added(ID_A, PUB_A, "operator-1", "peer-a joins")
try:
    n4a.record_membership_changed(
        [{"node_id_hex": ID_A, "public_key_sha256": FP_A}], [], [],
        "operator-1", "wrong delta")
    raise AssertionError("wrong delta was not refused")
except ValueError as e:
    assert "change mismatch" in str(e)
print("4 snapshot mismatch and delta mismatch refused")

# 5. NODE_REMOVED names the key it removes; re-removal refused --
seq_rm = node.record_node_removed(ID_A, "operator-1", "peer-a decommissioned")
rm = node.leaves[seq_rm]
assert rm["event"] == "NODE_REMOVED"
assert rm["public_key_sha256"] == FP_A
assert membership_walk(node.leaves)["active"] == {}
try:
    node.record_node_removed(ID_A, "operator-1", "again")
    raise AssertionError("re-removal was not refused")
except ValueError as e:
    assert "not an active member" in str(e)
try:
    node.record_node_removed(ID_B, "operator-1", "never added")
    raise AssertionError("removal of a never-added node was not refused")
except ValueError as e:
    assert "not an active member" in str(e)
print("5 NODE_REMOVED names the key it removes; re-removal refused")

# 6. Second snapshot after the removal ---------------------------
seq_snap2 = node.record_membership_changed(
    [], [], [ID_A], "operator-1", "ratify removal of peer-a")
snap2 = node.leaves[seq_snap2]
assert snap2["change"] == {"added": [], "removed": [ID_A]}
print("6 second snapshot after the removal matches")

# 7. Auditor: the clean history passes ---------------------------
result = audit_membership(node.leaves)
assert result["status"] == "pass", result["failures"]
assert result["added_seqs"] == [seq_add]
assert result["removed_seqs"] == [seq_rm]
assert result["snapshot_seqs"] == [seq_snap, seq_snap2]
assert result["active_members"] == {}
print("7 auditor passes the clean history")

# 8. Auditor: hand-tampered leaves fail --------------------------
# Duplicate add (a second NODE_ADDED for an active node).
fleet2, genesis2, _ = _setup()
n2 = fleet2.nodes["node-00"]
n2.record_node_added(ID_A, PUB_A, "operator-1", "peer-a joins")
n2._append_leaf({"event": "NODE_ADDED", "decision": "NODE_ADDED",
                 "policy_fingerprint": n2.policy_fingerprint,
                 "measurement_space": "proxy",
                 "timestamp": "2026-11-18T00:00:00Z",
                 "input_hash": "", "output_hash": "",
                 "node_id_hex": ID_A,
                 "public_key_b64": base64.b64encode(PUB_A).decode("ascii"),
                 "public_key_sha256": FP_A,
                 "added_by": "operator-1", "reason": "duplicate"})
r = audit_membership(n2.leaves)
assert r["status"] == "fail"
assert any("already an active member" in f for f in r["failures"]), r["failures"]
# Wrong hash binding on an add leaf.
fleet3, genesis3, _ = _setup()
n3 = fleet3.nodes["node-00"]
n3._append_leaf({"event": "NODE_ADDED", "decision": "NODE_ADDED",
                 "policy_fingerprint": n3.policy_fingerprint,
                 "measurement_space": "proxy",
                 "timestamp": "2026-11-18T00:00:00Z",
                 "input_hash": "", "output_hash": "",
                 "node_id_hex": ID_A,
                 "public_key_b64": base64.b64encode(PUB_A).decode("ascii"),
                 "public_key_sha256": "0" * 64,
                 "added_by": "operator-1", "reason": "wrong fp"})
r = audit_membership(n3.leaves)
assert r["status"] == "fail"
assert any("does not match public_key_b64" in f for f in r["failures"]), r["failures"]
# Removal of a never-added node.
fleet4, genesis4, _ = _setup()
n4 = fleet4.nodes["node-00"]
n4._append_leaf({"event": "NODE_REMOVED", "decision": "NODE_REMOVED",
                 "policy_fingerprint": n4.policy_fingerprint,
                 "measurement_space": "proxy",
                 "timestamp": "2026-11-18T00:00:00Z",
                 "input_hash": "", "output_hash": "",
                 "node_id_hex": ID_B, "public_key_sha256": FP_B,
                 "removed_by": "operator-1", "reason": "never added"})
r = audit_membership(n4.leaves)
assert r["status"] == "fail"
assert any("not an active member" in f for f in r["failures"]), r["failures"]
# Snapshot that disagrees with the walked state.
fleet5, genesis5, _ = _setup()
n5 = fleet5.nodes["node-00"]
n5.record_node_added(ID_A, PUB_A, "operator-1", "peer-a joins")
n5._append_leaf({"event": "QUORUM_MEMBERSHIP_CHANGED",
                 "decision": "QUORUM_MEMBERSHIP_CHANGED",
                 "policy_fingerprint": n5.policy_fingerprint,
                 "measurement_space": "proxy",
                 "timestamp": "2026-11-18T00:00:00Z",
                 "input_hash": "", "output_hash": "",
                 "members": [], "change": {"added": [ID_A], "removed": []},
                 "changed_by": "operator-1", "reason": "wrong snapshot"})
r = audit_membership(n5.leaves)
assert r["status"] == "fail"
assert any("snapshot does not match" in f for f in r["failures"]), r["failures"]
# Snapshot with the right members but the wrong delta claim.
fleet6, genesis6, _ = _setup()
n6 = fleet6.nodes["node-00"]
n6.record_node_added(ID_A, PUB_A, "operator-1", "peer-a joins")
n6._append_leaf({"event": "QUORUM_MEMBERSHIP_CHANGED",
                 "decision": "QUORUM_MEMBERSHIP_CHANGED",
                 "policy_fingerprint": n6.policy_fingerprint,
                 "measurement_space": "proxy",
                 "timestamp": "2026-11-18T00:00:00Z",
                 "input_hash": "", "output_hash": "",
                 "members": [{"node_id_hex": ID_A, "public_key_sha256": FP_A}],
                 "change": {"added": [], "removed": []},
                 "changed_by": "operator-1", "reason": "wrong delta"})
r = audit_membership(n6.leaves)
assert r["status"] == "fail"
assert any("claimed added" in f for f in r["failures"]), r["failures"]
print("8 auditor fails duplicate adds, wrong bindings, unknown removals, bad snapshots, wrong deltas")

# 9. QUORUM_REVOCATION suspect must be an active member ---------
def _revocation_leaf(n, suspect):
    return n._append_leaf({"event": "QUARANTINED", "decision": None,
                           "policy_fingerprint": n.policy_fingerprint,
                           "k": n.k_max, "epsilon": n.epsilon, "distance": 0.0,
                           "breach": "QUORUM_REVOCATION",
                           "input_hash": "", "output_hash": "",
                           "suspect_node_id": suspect,
                           "attestations": 3, "needed": 3})
fleet7, genesis7, _ = _setup()
n7 = fleet7.nodes["node-00"]
n7.record_node_added(ID_A, PUB_A, "operator-1", "peer-a joins")
_revocation_leaf(n7, ID_A)
r = audit_membership(n7.leaves)
assert r["status"] == "pass", r["failures"]
fleet8, genesis8, _ = _setup()
n8 = fleet8.nodes["node-00"]
_revocation_leaf(n8, ID_B)
r = audit_membership(n8.leaves)
assert r["status"] == "fail"
assert any("was not an active member" in f for f in r["failures"]), r["failures"]
# Suspect removed before the revocation also fails.
fleet9, genesis9, _ = _setup()
n9 = fleet9.nodes["node-00"]
n9.record_node_added(ID_A, PUB_A, "operator-1", "peer-a joins")
n9.record_node_removed(ID_A, "operator-1", "peer-a decommissioned")
_revocation_leaf(n9, ID_A)
r = audit_membership(n9.leaves)
assert r["status"] == "fail"
assert any("was not an active member" in f for f in r["failures"]), r["failures"]
print("9 revocation of a member passes; of a never-member or removed node fails")

# 10. Attester-level check needs the attestation records ---------
fleet10, genesis10, _ = _setup()
n10 = fleet10.nodes["node-00"]
s_add_a = n10.record_node_added(ID_A, PUB_A, "operator-1", "peer-a joins")
s_add_b = n10.record_node_added(ID_B, PUB_B, "operator-1", "peer-b joins")
s_rm_b = n10.record_node_removed(ID_B, "operator-1", "peer-b decommissioned")
# Attestation by A while both are members: passes.
r = audit_membership(n10.leaves, attestations=[
    {"attester_node_id": ID_A, "suspect_node_id": ID_B, "seq": s_add_b}])
assert r["status"] == "pass", r["failures"]
# Attestation by B after B was removed (spine length s_rm_b + 1,
# i.e. after the removal leaf): fails.
r = audit_membership(n10.leaves, attestations=[
    {"attester_node_id": ID_B, "suspect_node_id": ID_A, "seq": s_rm_b + 1}])
assert r["status"] == "fail"
assert any("was not an active member" in f for f in r["failures"]), r["failures"]
# Attestation by a node that was never added: fails.
r = audit_membership(n10.leaves, attestations=[
    {"attester_node_id": ID_C, "suspect_node_id": ID_A, "seq": s_add_a}])
assert r["status"] == "fail"
print("10 attester-level check: active attester passes, removed or never-added attester fails")

# 11. No membership leaves is "skip" ------------------------------
fleet11, genesis11, _ = _setup()
n11 = fleet11.nodes["node-00"]
r = audit_membership(n11.leaves)
assert r["status"] == "skip"
assert r["active_members"] == {}
print("11 no membership leaves is skip")

# 12. audit() Step 11: pass with history, skip without -----------
fleet12, genesis12, _ = _setup()
n12 = fleet12.nodes["node-00"]
n12.record_node_added(ID_A, PUB_A, "operator-1", "peer-a joins")
seq_snap12 = n12.record_membership_changed(
    _members(n12), [ID_A], [], "operator-1", "ratify admission")
_workload(n12)
fleet12.gossip_round()
auditor12, _ = _auditor(fleet12, genesis12)
report = auditor12.audit("node-00", sample_size=10)
assert report.checks["membership"] == "pass", report.failures
assert report.membership_count == 1
assert report.membership_snapshot_seqs == [seq_snap12]
assert report.passed, report.failures
fleet13, genesis13, _ = _setup()
_workload(fleet13.nodes["node-00"])
fleet13.gossip_round()
auditor13, _ = _auditor(fleet13, genesis13)
report13 = auditor13.audit("node-00", sample_size=10)
assert report13.checks["membership"] == "skip"
assert report13.membership_count == 0
print("12 audit() Step 11: pass with history, skip without")

# 13. audit() Step 11: a tampered history fails the audit --------
fleet14, genesis14, _ = _setup()
n14 = fleet14.nodes["node-00"]
n14.record_node_added(ID_A, PUB_A, "operator-1", "peer-a joins")
n14._append_leaf({"event": "NODE_ADDED", "decision": "NODE_ADDED",
                  "policy_fingerprint": n14.policy_fingerprint,
                  "measurement_space": "proxy",
                  "timestamp": "2026-11-18T00:00:00Z",
                  "input_hash": "", "output_hash": "",
                  "node_id_hex": ID_A,
                  "public_key_b64": base64.b64encode(PUB_A).decode("ascii"),
                  "public_key_sha256": FP_A,
                  "added_by": "operator-1", "reason": "duplicate"})
_workload(n14)
fleet14.gossip_round()
auditor14, _ = _auditor(fleet14, genesis14)
report14 = auditor14.audit("node-00", sample_size=10)
assert report14.checks["membership"] == "fail", report14.failures
assert not report14.passed
assert report14.certificate is None
print("13 audit() Step 11: a tampered history fails the audit, no certificate")

print("ALL OK: 13 sections")
