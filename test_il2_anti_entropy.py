#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Anti-entropy tests (2026-11-20, spec fleet_anti_entropy_spec.md):
a node that missed gossip catches up on a peer's spine by digest
exchange, verifies everything before applying it (signature,
consistency, inclusion, full root recompute), and records the
sync as a SYNC leaf the auditor's Step 14 verifies against the
export's replicas. A fork is refused, never resolved by sync.
House style: plain asserts, run directly.

Coverage: digest/offer shape and the more flag; convergence and
idempotence; fork refusal; tampered leaf and tampered checkpoint
signature rejected; bounded chunking; SYNC leaf + Step 14 replay
(including a tampered replica failing the replay and an old
package without replicas skipping Step 14); three-node fleet
convergence; sync across a peer key rotation.
"""
import base64
import copy
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from il2_auditor import build_audit_package, replay_audit_package
from il2_fleet import (Fleet, FleetNode, create_genesis,
                       MAX_SYNC_CHECKPOINTS, MAX_SYNC_LEAVES,
                       leaf_hash, canonical_bytes, merkle_root)
from keys import generate_ed25519_keypair as gen_keypair

FIXED = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
CONFIG = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
          "epoch_size": 10}
AUD_PRIV, AUD_PUB = gen_keypair()


def _b64(b):
    return base64.b64encode(b).decode()


def _decisions(node, phase, n=6):
    for i in range(n):
        node.record("ALLOW", 0.791, 0.80, 0.3, None,
                    hashlib.sha256(f"in:{phase}-{i}".encode()).hexdigest(),
                    hashlib.sha256(f"out:{phase}-{i}".encode()).hexdigest())


def _fleet():
    """Two nodes, a joined with b recorded as a member (its
    NODE_ADDED leaf names b's joining key, which Step 14 needs),
    each with two checkpoints."""
    from il2_anchoring import IL2TimeStamper
    operators = [gen_keypair() for _ in range(5)]
    genesis = create_genesis(FIXED, CONFIG, "policy-v1", operators, 3)
    for priv, _ in operators[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis, tsa=IL2TimeStamper.generate())
    priv, pub = gen_keypair()
    a = FleetNode("node-a", genesis, priv, pub)
    fleet.join(a)
    b_priv, b_pub = gen_keypair()
    b = FleetNode("node-b", genesis, b_priv, b_pub)
    fleet.join(b)
    _decisions(a, "a")
    a.checkpoint(force=True)
    _decisions(b, "b")
    b.checkpoint(force=True)
    _decisions(b, "b2")
    b.checkpoint(force=True)
    b_id = hashlib.sha256(b"node-b").hexdigest()
    a.record_node_added(b_id, b_pub, "op-1", "peer joined")
    a.checkpoint(force=True)
    return {"genesis": genesis, "fleet": fleet, "a": a, "b": b,
            "a_pub": pub, "b_pub": b_pub, "b_id": b_id}


def _replay(pkg):
    return replay_audit_package(pkg, AUD_PRIV, AUD_PUB)


# --- section 1: digest and offer shape -------------------------------
st = _fleet()
a, b = st["a"], st["b"]
digest_empty = a._replica_digest("node-b")
assert digest_empty["checkpoints"] == [], digest_empty
offer = b.sync_offer(digest_empty)
assert len(offer["checkpoints"]) == 2, offer
assert len(offer["leaves"]) == 12, offer
assert offer["more"] is False, offer
assert offer["checkpoints"][0]["seq"] == 1, offer
assert offer["checkpoints"][1]["seq"] == 2, offer
assert offer["leaves"][0]["seq"] == 0, offer
assert offer["leaves"][-1]["seq"] == 11, offer
print("section 1: digest/offer shape (2 checkpoints, 12 leaves, "
      "more=False)")

# --- section 2: convergence ------------------------------------------
s = a.sync_from(b)
assert s["failures"] == [], s
assert s["fetched_leaves"] == 12 and s["checkpoints_applied"] == 2, s
assert s["more"] is False and s["fork"] is False, s
rep = a.replicas["node-b"]
assert len(rep["leaves"]) == 12 and len(rep["checkpoints"]) == 2, rep
assert [l["seq"] for l in rep["leaves"]] == list(range(12)), rep
assert merkle_root(rep["leaf_hashes"]) == merkle_root(b.leaf_hashes), rep
sync_leaves = [l for l in a.leaves if l.get("event") == "SYNC"]
assert len(sync_leaves) == 1, sync_leaves
sl = sync_leaves[0]
assert sl["peer_id"] == "node-b" and sl["from_leaf"] == 0 \
    and sl["to_leaf"] == 12 and sl["checkpoint_seqs"] == [1, 2], sl
assert sl["root"] == b.checkpoints[-1]["root"] \
    or bytes.fromhex(sl["root"]) == merkle_root(b.leaf_hashes), sl
print("section 2: sync converges (12 leaves, 2 checkpoints, replica "
      "root matches, one SYNC leaf)")

# --- section 3: idempotence ------------------------------------------
n_before = len(a.leaves)
s2 = a.sync_from(b)
assert s2["fetched_leaves"] == 0 and s2["checkpoints_applied"] == 0, s2
assert s2["failures"] == [] and s2["more"] is False, s2
assert len(a.leaves) == n_before, "idempotent sync grew the spine"
print("section 3: second sync fetches nothing and records no SYNC leaf")

# --- section 4: fork refusal -----------------------------------------
b_priv2, b_pub2 = gen_keypair()
b2 = FleetNode("node-b", st["genesis"], b_priv2, b_pub2)
_decisions(b2, "FORGED")
b2.checkpoint(force=True)
# The forged peer is a fleet member (dynamic membership: a
# never-joined node is refused before any sync work, so the
# fork test must join it — a real fork comes from a real
# member, not a stranger).
st["fleet"].join(b2)
s3 = a.sync_from(b2)
assert s3["fork"] is True and s3["fetched_leaves"] == 0, s3
assert a.replicas["node-b"]["fork"] is not None, "fork not recorded"
assert len(a.replicas["node-b"]["leaves"]) == 12, "replica changed"
assert len(a.replicas["node-b"]["checkpoints"]) == 2, "replica changed"
print("section 4: fork refused (same seq, different root), replica "
      "untouched, fork evidence recorded")

# --- section 5: tampered leaf rejected -------------------------------
st5 = _fleet()
a5, b5 = st5["a"], st5["b"]
offer5 = b5.sync_offer(a5._replica_digest("node-b"))
offer5["leaves"][3]["leaf"] = dict(offer5["leaves"][3]["leaf"])
offer5["leaves"][3]["leaf"]["decision"] = "FLAG"
# Feed the tampered offer through the requester's verify path by
# monkey-patching the peer's offer for one call.
orig_offer = b5.sync_offer
b5.sync_offer = lambda digest, **kw: offer5
s5 = a5.sync_from(b5)
b5.sync_offer = orig_offer
assert s5["fetched_leaves"] == 0 and s5["checkpoints_applied"] == 0, s5
assert any("inclusion proof fails" in f for f in s5["failures"]), s5
assert "node-b" not in a5.replicas \
    or len(a5.replicas["node-b"]["leaves"]) == 0, "tampered data applied"
print("section 5: tampered leaf rejected by its inclusion proof, "
      "nothing applied")

# --- section 6: tampered checkpoint signature rejected --------------
st6 = _fleet()
a6, b6 = st6["a"], st6["b"]
offer6 = b6.sync_offer(a6._replica_digest("node-b"))
offer6["checkpoints"][0]["head"] = dict(offer6["checkpoints"][0]["head"])
offer6["checkpoints"][0]["head"]["leaf_count"] = 5
orig_offer6 = b6.sync_offer
b6.sync_offer = lambda digest, **kw: offer6
s6 = a6.sync_from(b6)
b6.sync_offer = orig_offer6
assert s6["fetched_leaves"] == 0 and s6["checkpoints_applied"] == 0, s6
assert any("bad signature" in f or "consistency" in f
           for f in s6["failures"]), s6
print("section 6: tampered checkpoint head rejected (signature or "
      "consistency), nothing applied")

# --- section 7: bounded chunking -------------------------------------
st7 = _fleet()
a7, b7 = st7["a"], st7["b"]
rounds = 0
total = 0
while True:
    s7 = a7.sync_from(b7, max_leaves=5, max_checkpoints=1)
    assert s7["failures"] == [], s7
    total += s7["fetched_leaves"]
    rounds += 1
    if not s7["more"]:
        break
    assert rounds < 10, "chunked sync did not converge"
assert total == 12 and rounds == 2, (total, rounds)
assert len(a7.replicas["node-b"]["leaves"]) == 12, "chunked replica short"
# The leaf budget defers a whole checkpoint, never splits one: with
# 7 leaves of budget the first checkpoint (6 leaves) goes in round
# one and the second (6 more) is deferred, not halved.
a7b = st7["a"]
a7b.replicas.pop("node-b", None)
rounds_b = 0
while True:
    s7b = a7b.sync_from(b7, max_leaves=7, max_checkpoints=8)
    assert s7b["failures"] == [], s7b
    rounds_b += 1
    if not s7b["more"]:
        break
    assert rounds_b < 10, "budget chunking did not converge"
assert rounds_b == 2, rounds_b
assert len(a7b.replicas["node-b"]["leaves"]) == 12, "budget replica short"
print("section 7: bounded rounds converge (checkpoint-whole chunking: "
      "5-leaf budget + 1-head cap in 2 rounds; 7-leaf budget defers "
      "the second checkpoint whole, 2 rounds)")

# --- section 8: SYNC leaf + Step 14 replay ---------------------------
pkg = build_audit_package(a, fleet=st["fleet"])
assert "node-b" in pkg["replicas"], pkg["replicas"].keys()
assert len(pkg["replicas"]["node-b"]["leaves"]) == 12, pkg["replicas"]
report = _replay(pkg)
assert report.passed, report.failures
assert report.checks.get("anti_entropy") == "pass", report.checks
assert report.sync_leaves == 1 and report.sync_verified_seqs, report
assert report.sync_forks == ["node-b"], report.sync_forks
assert report.certificate is not None, "no certificate"
assert "Anti-entropy: 1 SYNC leaf(s) verified" in \
    report.certificate["scope"], report.certificate["scope"]
assert "Recorded peer fork(s) for node-b" in \
    report.certificate["scope"], report.certificate["scope"]
print("section 8: SYNC leaf verifies in Step 14 (replay passes, "
      "certificate names the sync and discloses the fork)")

# --- section 9: tampered replica fails Step 14 -----------------------
bad = copy.deepcopy(pkg)
bad["replicas"]["node-b"]["leaves"][3] = dict(
    bad["replicas"]["node-b"]["leaves"][3])
bad["replicas"]["node-b"]["leaves"][3]["decision"] = "FLAG"
report_bad = _replay(bad)
assert not report_bad.passed, "tampered replica passed"
assert report_bad.checks.get("anti_entropy") == "fail", report_bad.checks
assert any("recompute" in f for f in report_bad.failures), \
    report_bad.failures
print("section 9: tampered replica leaf fails Step 14 (recomputed "
      "root disagrees)")

# --- section 10: old package without replicas skips Step 14 ---------
st10 = _fleet()
pkg10 = build_audit_package(st10["a"], fleet=st10["fleet"])
assert "replicas" in pkg10 and pkg10["replicas"] == {}, pkg10["replicas"]
report10 = _replay(pkg10)
assert report10.passed, report10.failures
assert report10.checks.get("anti_entropy") == "skip", report10.checks
assert "No anti-entropy sync was recorded" in \
    report10.certificate["scope"], report10.certificate["scope"]
print("section 10: package without replicas or SYNC leaves skips "
      "Step 14 and still passes")

# --- section 11: three-node fleet round ------------------------------
from il2_anchoring import IL2TimeStamper
operators11 = [gen_keypair() for _ in range(5)]
genesis11 = create_genesis(FIXED, CONFIG, "policy-v1", operators11, 3)
for priv, _ in operators11[:3]:
    genesis11.add_signature(priv)
fleet11 = Fleet(genesis11, tsa=IL2TimeStamper.generate())
nodes11 = []
for name in ("node-1", "node-2", "node-3"):
    priv, pub = gen_keypair()
    node = FleetNode(name, genesis11, priv, pub)
    fleet11.join(node)
    _decisions(node, name)
    node.checkpoint(force=True)
    nodes11.append(node)
sums = fleet11.anti_entropy_round()
assert all(s["failures"] == [] for s in sums), sums
assert all(s["fetched_leaves"] >= 6 for s in sums), sums
for node in nodes11:
    for other in nodes11:
        if other is node:
            continue
        rep = node.replicas[other.node_id]
        assert len(rep["leaves"]) >= 6, rep
        # The replica is internally consistent: its leaves
        # recompute to its last checkpoint's root (the peer may
        # have grown since, by recording its own SYNC leaves).
        assert merkle_root(rep["leaf_hashes"]) == base64.b64decode(
            rep["checkpoints"][-1]["root"]), rep
# Further rounds quiesce: each fetches only the peers' SYNC
# leaves (bookkeeping, so no new SYNC leaf is recorded), and a
# round eventually fetches nothing. Then every replica matches
# its peer's root exactly.
for _round in range(3):
    sums_n = fleet11.anti_entropy_round()
    assert all(s["failures"] == [] for s in sums_n), sums_n
    if all(s["fetched_leaves"] == 0 for s in sums_n):
        break
else:
    raise AssertionError("fleet did not quiesce in 3 further rounds")
for node in nodes11:
    for other in nodes11:
        if other is node:
            continue
        rep = node.replicas[other.node_id]
        assert merkle_root(rep["leaf_hashes"]) == other.root(), rep
print("section 11: three-node fleet round converges every replica "
      "and quiesces (no SYNC-leaf cascade)")

# --- section 12: sync across a peer key rotation ---------------------
st12 = _fleet()
a12, b12 = st12["a"], st12["b"]
new_priv, new_pub = gen_keypair()
b12.rotate_checkpoint_key(new_priv, new_pub, "key-2")
_decisions(b12, "b3")
b12.checkpoint(force=True)
s12 = a12.sync_from(b12)
assert s12["failures"] == [], s12
assert s12["fetched_leaves"] == 19 and s12["checkpoints_applied"] == 3, s12
assert merkle_root(a12.replicas["node-b"]["leaf_hashes"]) == b12.root()
print("section 12: sync verifies a checkpoint cut under the peer's "
      "rotated key (incoming key from the replicated rotation leaf)")

print("test_il2_anti_entropy: ALL 12 SECTIONS OK")
