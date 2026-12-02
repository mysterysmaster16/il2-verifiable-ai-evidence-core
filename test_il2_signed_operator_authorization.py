# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Tests for signed operator authorization (spec
fleet_signed_operator_authorization_spec.md): operator key
rotation and revocation as spine leaves, and a 2-of-3 threshold
on every operator-authorized mutation. The legacy single-sig
shape keeps verifying (counted and disclosed, never failed for
being single-sig); the multi-sig shape needs the threshold of
distinct valid signatures from the effective operator set.

Run: python3 test_il2_signed_operator_authorization.py
"""

import base64
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from il2_auditor import (audit_membership, build_audit_package,
                         event_kind_of_leaf, event_payload_from_leaf,
                         replay_audit_package)
from il2_fleet import (Fleet, FleetNode, _rfc3339_now,
                       attach_operator_signatures, create_genesis,
                       membership_mutation_payload, operator_mutation_payload,
                       operator_walk, sign_membership_mutation,
                       verify_operator_signatures)
from keys import generate_ed25519_keypair

FIXED_POINT = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
CONFIG = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
          "epoch_size": 5, "trust_threshold": 0.50}

# The three membership operators (2-of-3 in the live env).
OP1_PRIV, OP1_PUB = generate_ed25519_keypair()
OP2_PRIV, OP2_PUB = generate_ed25519_keypair()
OP3_PRIV, OP3_PUB = generate_ed25519_keypair()
OP_MAP = {"operator-1": OP1_PUB, "operator-2": OP2_PUB,
          "operator-3": OP3_PUB}
OP_MAP_B64 = {k: base64.b64encode(v).decode("ascii")
              for k, v in OP_MAP.items()}
OP12 = [("operator-1", OP1_PRIV), ("operator-2", OP2_PRIV)]

ID_D = "d" * 64
ID_E = "e" * 64
ID_F = "f" * 64
PUB_D = bytes([0xD4] * 32)
PUB_E = bytes([0xE5] * 32)
PUB_F = bytes([0xF6] * 32)
FP_D = hashlib.sha256(PUB_D).hexdigest()
FP_E = hashlib.sha256(PUB_E).hexdigest()
FP_F = hashlib.sha256(PUB_F).hexdigest()


def _b64(b):
    return base64.b64encode(b).decode("ascii")


def _setup(threshold=2):
    ops = [generate_ed25519_keypair() for _ in range(5)]
    genesis = create_genesis(FIXED_POINT, CONFIG, "policy-v1", ops, 3)
    for priv, _ in ops[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis, operator_keys=OP_MAP,
                  operator_threshold=threshold)
    priv, pub = generate_ed25519_keypair()
    node = FleetNode("node-00", genesis, priv, pub)
    fleet.join(node)
    return fleet, genesis, node


def _rich_history():
    """Legacy add, multi-sig add, multi-sig remove, rotation of
    operator-3, revocation of operator-3 -- the history sections
    4 and 5 audit and export. Returns (fleet, genesis, node,
    (new_priv3, new_pub3))."""
    fleet, genesis, a = _setup(threshold=2)
    a.record_node_added(ID_D, PUB_D, "operator-1", "peer-d joins",
                        operator_priv=OP1_PRIV)
    a.record_node_added(ID_E, PUB_E, "operator-2", "peer-e joins",
                        operator_signers=list(OP12))
    a.record_node_removed(ID_D, "operator-1", "peer-d leaves",
                          operator_signers=list(OP12))
    priv3_new, pub3_new = generate_ed25519_keypair()
    a.record_operator_rotated("operator-3", pub3_new, "operator-1",
                              "key hygiene",
                              operator_signers=list(OP12))
    a.record_operator_revoked("operator-3", "operator-2",
                              "operator departs",
                              operator_signers=list(OP12))
    return fleet, genesis, a, (priv3_new, pub3_new)


def _expect_valueerror(fn, *args, needle=None, **kwargs):
    try:
        fn(*args, **kwargs)
    except ValueError as e:
        if needle is not None:
            assert needle in str(e), (needle, str(e))
        return str(e)
    raise AssertionError(f"expected ValueError, got success: {fn}")


# --- section 1: the threshold on membership ----------------------
fleet, genesis, a = _setup(threshold=2)
# One signature does not meet a threshold of 2.
_expect_valueerror(
    a.record_node_added, ID_D, PUB_D, "operator-1", "peer-d joins",
    operator_signers=[("operator-1", OP1_PRIV)], needle="1 of 2")
# A duplicate signer counts once (and is refused at record time).
_expect_valueerror(
    a.record_node_added, ID_D, PUB_D, "operator-1", "peer-d joins",
    operator_signers=[("operator-1", OP1_PRIV),
                      ("operator-1", OP1_PRIV)],
    needle="lists an operator twice")
# An unknown signer does not count.
_expect_valueerror(
    a.record_node_added, ID_D, PUB_D, "operator-1", "peer-d joins",
    operator_signers=[("operator-1", OP1_PRIV),
                      ("operator-9", generate_ed25519_keypair()[0])],
    needle="1 of 2")
# A signature under the wrong key for its id does not verify.
_expect_valueerror(
    a.record_node_added, ID_D, PUB_D, "operator-1", "peer-d joins",
    operator_signers=[("operator-1", OP2_PRIV),
                      ("operator-2", OP2_PRIV)],
    needle="1 of 2")
# The two signing params are mutually exclusive.
_expect_valueerror(
    a.record_node_added, ID_D, PUB_D, "operator-1", "peer-d joins",
    operator_priv=OP1_PRIV,
    operator_signers=list(OP12),
    needle="mutually exclusive")
# Two distinct valid signatures meet the threshold; the leaf
# carries the multi-sig shape, sorted by id, with the legacy
# fields equal to the first entry.
seq = a.record_node_added(
    ID_D, PUB_D, "operator-1", "peer-d joins",
    operator_signers=[("operator-2", OP2_PRIV),
                      ("operator-1", OP1_PRIV)])
leaf = a.leaves[seq]
assert [e["operator_id"] for e in leaf["operator_signatures_b64"]] == \
    ["operator-1", "operator-2"], leaf
assert leaf["operator_signature_b64"] == \
    leaf["operator_signatures_b64"][0]["signature_b64"]
assert leaf["operator_algorithm_id"] == "ed25519"
assert leaf["operator_signatures_b64"][0]["operator_algorithm_id"] \
    == "ed25519"
# A threshold-1 node still accepts a single multi-sig signer,
# and the legacy single-sig path is unchanged.
fleet1, _g1, a1 = _setup(threshold=1)
a1.record_node_added(ID_D, PUB_D, "operator-1", "peer-d joins",
                     operator_signers=[("operator-1", OP1_PRIV)])
a1.record_node_added(ID_E, PUB_E, "operator-2", "peer-e joins",
                     operator_priv=OP2_PRIV)
assert "operator_signatures_b64" not in a1.leaves[1], a1.leaves[1]
print("section 1: threshold on membership (1 refused, 2 pass, "
      "duplicates/unknown/wrong-key do not count)")

# --- section 2: rotation -----------------------------------------
fleet2, _g2, a2 = _setup(threshold=2)
priv3_new, pub3_new = generate_ed25519_keypair()
# The subject's own signature does not count toward the rotation.
_expect_valueerror(
    a2.record_operator_rotated, "operator-3", pub3_new, "operator-3",
    "self-rotate",
    operator_signers=[("operator-3", OP3_PRIV),
                      ("operator-1", OP1_PRIV)],
    needle="1 of 2")
# rotated_by must be one of the signers.
_expect_valueerror(
    a2.record_operator_rotated, "operator-3", pub3_new, "operator-3",
    "not a signer", operator_signers=list(OP12),
    needle="rotated_by must be one of the signers")
# One signer does not meet the threshold.
_expect_valueerror(
    a2.record_operator_rotated, "operator-3", pub3_new, "operator-1",
    "one signer", operator_signers=[("operator-1", OP1_PRIV)],
    needle="1 of 2")
# Rotating to the same key is a no-op.
_expect_valueerror(
    a2.record_operator_rotated, "operator-3", OP3_PUB, "operator-1",
    "same key", operator_signers=list(OP12), needle="no-op")
# Rotating an unknown id is refused.
_expect_valueerror(
    a2.record_operator_rotated, "operator-9", pub3_new, "operator-1",
    "unknown id", operator_signers=list(OP12),
    needle="not a configured operator")
# The rotation itself: signed by the other two operators.
rseq = a2.record_operator_rotated(
    "operator-3", pub3_new, "operator-1", "key hygiene",
    operator_signers=list(OP12))
rleaf = a2.leaves[rseq]
assert rleaf["old_public_key_sha256"] == \
    hashlib.sha256(OP3_PUB).hexdigest(), rleaf
assert rleaf["new_public_key_sha256"] == \
    hashlib.sha256(pub3_new).hexdigest(), rleaf
assert rleaf["new_public_key_b64"] == _b64(pub3_new), rleaf
assert a2.effective_operators()["active"]["operator-3"] == pub3_new
# A membership add signed with the OLD key is refused; the NEW
# key works.
_expect_valueerror(
    a2.record_node_added, ID_D, PUB_D, "operator-3", "peer-d joins",
    operator_signers=[("operator-3", OP3_PRIV),
                      ("operator-1", OP1_PRIV)],
    needle="1 of 2")
a2.record_node_added(ID_D, PUB_D, "operator-3", "peer-d joins",
                     operator_signers=[("operator-3", priv3_new),
                                       ("operator-1", OP1_PRIV)])
print("section 2: rotation (subject excluded, old key dead, new "
      "key works)")

# --- section 3: revocation ---------------------------------------
fleet3, _g3, a3 = _setup(threshold=2)
# The subject's own signature does not count toward the revocation.
_expect_valueerror(
    a3.record_operator_revoked, "operator-3", "operator-3",
    "self-revoke",
    operator_signers=[("operator-3", OP3_PRIV),
                      ("operator-1", OP1_PRIV)],
    needle="1 of 2")
# revoked_by must be one of the signers.
_expect_valueerror(
    a3.record_operator_revoked, "operator-3", "operator-3",
    "not a signer", operator_signers=list(OP12),
    needle="revoked_by must be one of the signers")
# Revoking an unknown id is refused.
_expect_valueerror(
    a3.record_operator_revoked, "operator-9", "operator-1", "unknown",
    operator_signers=list(OP12), needle="not a configured operator")
vseq = a3.record_operator_revoked(
    "operator-3", "operator-2", "operator departs",
    operator_signers=list(OP12))
vleaf = a3.leaves[vseq]
assert vleaf["public_key_sha256"] == \
    hashlib.sha256(OP3_PUB).hexdigest(), vleaf
eff3 = a3.effective_operators()
assert "operator-3" not in eff3["active"] and \
    eff3["revoked"] == ["operator-3"], eff3
# The revoked key authorizes nothing afterwards.
_expect_valueerror(
    a3.record_node_added, ID_D, PUB_D, "operator-3", "peer-d joins",
    operator_signers=[("operator-3", OP3_PRIV),
                      ("operator-1", OP1_PRIV)],
    needle="1 of 2")
# Double revocation is a no-op, refused.
_expect_valueerror(
    a3.record_operator_revoked, "operator-3", "operator-1", "again",
    operator_signers=list(OP12), needle="already revoked")
# Rotating a revoked id is refused.
_expect_valueerror(
    a3.record_operator_rotated, "operator-3", pub3_new, "operator-1",
    "rotate revoked", operator_signers=list(OP12),
    needle="revoked")
# A config re-issue does not resurrect a revoked id: walk the
# spine with the re-issued map (operator-3 listed again) and the
# id stays revoked -- and its signature counts for nothing.
walked = operator_walk(a3.leaves, dict(OP_MAP))
assert "operator-3" not in walked["active"], walked
assert walked["revoked"] == ["operator-3"], walked
dead = {"event": "NODE_ADDED", "node_id_hex": ID_E,
        "public_key_b64": _b64(PUB_E), "public_key_sha256": FP_E,
        "added_by": "operator-3", "reason": "peer-e joins",
        "operator_algorithm_id": "ed25519"}
dead["operator_signature_b64"] = sign_membership_mutation(
    membership_mutation_payload(dead), OP3_PRIV)
valid, problems, _structural = verify_operator_signatures(
    dead, walked["active"])
assert valid == [] and any(
    "not a configured operator" in p for p in problems), problems
print("section 3: revocation (terminal, config re-issue does not "
      "resurrect)")

# --- section 4: auditor Step 11 ----------------------------------
fleet4, genesis4, a4, _new3 = _rich_history()
r = audit_membership(a4.leaves, operator_pubkeys=OP_MAP,
                     operator_threshold=2)
assert r["status"] == "pass", r
assert r["legacy_operator_leaf_count"] == 1, r
assert r["operator_threshold"] == 2, r
assert r["operator_count"] == 3, r
assert len(r["operator_rotation_seqs"]) == 1, r
assert len(r["operator_revocation_seqs"]) == 1, r
# Without operator keys the step checks the spine walk only.
r0 = audit_membership(a4.leaves)
assert r0["status"] == "pass" and r0["operator_threshold"] is None, r0
# An old export (no threshold field) defaults multi-sig leaves
# to T=2.
r_old = audit_membership(a4.leaves, operator_pubkeys=OP_MAP)
assert r_old["status"] == "pass" and \
    r_old["operator_threshold"] == 2, r_old


def _node_added_leaf(node_id_hex, pub, added_by, reason):
    return {"event": "NODE_ADDED", "decision": "NODE_ADDED",
            "policy_fingerprint": "policy-v1",
            "measurement_space": "proxy",
            "timestamp": _rfc3339_now(),
            "input_hash": "", "output_hash": "",
            "node_id_hex": node_id_hex,
            "public_key_b64": _b64(pub),
            "public_key_sha256": hashlib.sha256(pub).hexdigest(),
            "added_by": added_by, "reason": reason,
            "operator_algorithm_id": "ed25519"}


# A list-shape leaf with only one valid signature fails.
_f, _g, a4a, _ = _rich_history()
bad1 = _node_added_leaf(ID_F, PUB_F, "operator-1", "peer-f joins")
attach_operator_signatures(bad1, [("operator-1", OP1_PRIV)],
                           membership_mutation_payload)
a4a._append_leaf(bad1)
r = audit_membership(a4a.leaves, operator_pubkeys=OP_MAP,
                     operator_threshold=2)
assert r["status"] == "fail" and any(
    "1 of 2 operator signatures verify" in f for f in r["failures"]), r
# A rotation leaf with a stale old hash fails (its signatures
# verify -- the failure is structural, not authorization).
_f, _g, a4b = _setup(threshold=2)
priv3b, pub3b = generate_ed25519_keypair()
a4b.record_operator_rotated("operator-3", pub3b, "operator-1",
                            "key hygiene",
                            operator_signers=list(OP12))
priv3c, pub3c = generate_ed25519_keypair()
bad2 = {"event": "OPERATOR_KEY_ROTATED",
        "decision": "OPERATOR_KEY_ROTATED",
        "policy_fingerprint": "policy-v1",
        "measurement_space": "proxy", "timestamp": _rfc3339_now(),
        "input_hash": "", "output_hash": "",
        "operator_id": "operator-3",
        "old_public_key_sha256": hashlib.sha256(OP3_PUB).hexdigest(),
        "new_public_key_b64": _b64(pub3c),
        "new_public_key_sha256": hashlib.sha256(pub3c).hexdigest(),
        "rotated_by": "operator-1", "reason": "second rotation",
        "operator_algorithm_id": "ed25519"}
attach_operator_signatures(bad2, list(OP12), operator_mutation_payload)
a4b._append_leaf(bad2)
r = audit_membership(a4b.leaves, operator_pubkeys=OP_MAP,
                     operator_threshold=2)
assert r["status"] == "fail" and any(
    "old_public_key_sha256 does not match" in f
    for f in r["failures"]), r
# A leaf signed by a revoked operator fails.
_f, _g, a4c, (priv3d, pub3d) = _rich_history()
bad3 = _node_added_leaf(ID_F, PUB_F, "operator-3", "peer-f joins")
bad3["operator_signature_b64"] = sign_membership_mutation(
    membership_mutation_payload(bad3), priv3d)
a4c._append_leaf(bad3)
r = audit_membership(a4c.leaves, operator_pubkeys=OP_MAP,
                     operator_threshold=2)
assert r["status"] == "fail" and any(
    "operator 'operator-3' is not a configured operator" in f
    for f in r["failures"]), r
# A rotation signed by the subject plus one other fails the count
# (the subject is excluded, so only one signature counts).
_f, _g, a4d = _setup(threshold=2)
priv3e, pub3e = generate_ed25519_keypair()
bad4 = {"event": "OPERATOR_KEY_ROTATED",
        "decision": "OPERATOR_KEY_ROTATED",
        "policy_fingerprint": "policy-v1",
        "measurement_space": "proxy", "timestamp": _rfc3339_now(),
        "input_hash": "", "output_hash": "",
        "operator_id": "operator-3",
        "old_public_key_sha256": hashlib.sha256(OP3_PUB).hexdigest(),
        "new_public_key_b64": _b64(pub3e),
        "new_public_key_sha256": hashlib.sha256(pub3e).hexdigest(),
        "rotated_by": "operator-1", "reason": "subject signs too",
        "operator_algorithm_id": "ed25519"}
attach_operator_signatures(
    bad4, [("operator-3", OP3_PRIV), ("operator-1", OP1_PRIV)],
    operator_mutation_payload)
a4d._append_leaf(bad4)
r = audit_membership(a4d.leaves, operator_pubkeys=OP_MAP,
                     operator_threshold=2)
assert r["status"] == "fail" and any(
    "1 of 2 operator signatures verify" in f for f in r["failures"]), r
# A list-shape leaf whose legacy fields do not match its first
# entry fails the consistency check.
_f, _g, a4e = _setup(threshold=2)
seq_e = a4e.record_node_added(
    ID_D, PUB_D, "operator-1", "peer-d joins",
    operator_signers=list(OP12))
a4e.leaves[seq_e]["operator_signature_b64"] = \
    sign_membership_mutation(
        membership_mutation_payload(a4e.leaves[seq_e]),
        bytes([0x99] * 32))
r = audit_membership(a4e.leaves, operator_pubkeys=OP_MAP,
                     operator_threshold=2)
assert r["status"] == "fail" and any(
    "do not match the first operator_signatures_b64 entry" in f
    for f in r["failures"]), r
print("section 4: auditor Step 11 (legacy counted, multi-sig "
      "threshold, stale rotation, revoked signer, subject "
      "excluded, legacy mismatch)")

# --- section 5: the export carries threshold + snapshot -----------
fleet5, genesis5, a5, _new3 = _rich_history()
a5.checkpoint(force=True)
pkg = build_audit_package(a5, fleet=fleet5,
                          operator_pubkeys_b64=OP_MAP_B64)
assert pkg["operator_threshold"] == 2, pkg.get("operator_threshold")
snap = pkg["operator_snapshot"]
assert snap["threshold"] == 2, snap
assert snap["operators"] == {"operator-1": _b64(OP1_PUB),
                             "operator-2": _b64(OP2_PUB)}, snap
assert snap["revoked"] == ["operator-3"], snap
# Explicit params win over the node's.
pkg2 = build_audit_package(
    a5, fleet=fleet5, operator_pubkeys_b64=OP_MAP_B64,
    operator_threshold=1,
    operator_snapshot={"operators": {}, "revoked": [], "threshold": 1})
assert pkg2["operator_threshold"] == 1, pkg2
assert pkg2["operator_snapshot"]["threshold"] == 1, pkg2
# A cold replay of the package passes and the certificate
# discloses the legacy count, the threshold, and the set size.
a_priv, a_pub = generate_ed25519_keypair()
report = replay_audit_package(pkg, a_priv, a_pub)
assert report.passed, report.failures
assert report.checks["membership"] == "pass", report.checks
assert report.membership_legacy_operator_count == 1, report
assert report.membership_operator_threshold == 2, report
assert report.membership_operator_count == 3, report
cert = report.certificate
assert cert["membership_legacy_operator_count"] == 1, cert
assert cert["membership_operator_threshold"] == 2, cert
assert cert["membership_operator_count"] == 3, cert
print("section 5: export carries operator_threshold + "
      "operator_snapshot; replay certificate discloses")

print("section 6: governance-event witness rebuild carries the multi-sig list")
# Multi-sig NODE_ADDED: the rebuilt payload must carry the
# operator_signatures_b64 list the Rust publisher signs —
# the first gate run caught the rebuild omitting it (Step 12
# hash mismatch on every multi-sig membership leaf).
multi = _node_added_leaf(ID_F, PUB_F, "operator-1", "peer-f joins")
attach_operator_signatures(multi, list(OP12), membership_mutation_payload)
p = event_payload_from_leaf(multi)
assert p["event"] == "NODE_ADDED", p
assert isinstance(p["operator_signatures_b64"], list) \
    and len(p["operator_signatures_b64"]) == 2, p
assert p["operator_signature_b64"] == \
    p["operator_signatures_b64"][0]["signature_b64"], p
assert set(p) == {"node_id_hex", "public_key_b64", "public_key_sha256",
                  "added_by", "reason", "operator_signature_b64",
                  "operator_algorithm_id", "operator_signatures_b64",
                  "event", "node_id", "leaf_seq", "previous_witness_hash",
                  "algorithm_id"}, p
# Legacy single-sig NODE_ADDED: no list in the leaf, none in
# the payload (the pre-multi-sig shape still rebuilds).
legacy = _node_added_leaf(ID_F, PUB_F, "operator-1", "peer-f joins")
legacy["operator_signature_b64"] = sign_membership_mutation(
    membership_mutation_payload(
        {**legacy, "operator_algorithm_id": "ed25519"}), OP1_PRIV)
p = event_payload_from_leaf(legacy)
assert "operator_signatures_b64" not in p, p
assert p["operator_signature_b64"] == legacy["operator_signature_b64"], p
# Rotation/revocation leaves are governance events too: the
# rebuilt payload carries exactly the fields the recorders
# publish, list included.
_f, _g, a6 = _setup(threshold=2)
priv6, pub6 = generate_ed25519_keypair()
rot_seq = a6.record_operator_rotated("operator-3", pub6, "operator-1",
                                     "key hygiene",
                                     operator_signers=list(OP12))
rot_leaf = a6.leaves[rot_seq]
assert event_kind_of_leaf(rot_leaf) == "OPERATOR_KEY_ROTATED", rot_leaf
p = event_payload_from_leaf(rot_leaf)
assert set(p) == {"operator_id", "old_public_key_sha256",
                  "new_public_key_b64", "new_public_key_sha256",
                  "rotated_by", "reason", "operator_signature_b64",
                  "operator_algorithm_id", "operator_signatures_b64",
                  "event", "node_id", "leaf_seq", "previous_witness_hash",
                  "algorithm_id"}, p
assert len(p["operator_signatures_b64"]) == 2, p
rev_seq = a6.record_operator_revoked("operator-3", "operator-1",
                                     "key compromised",
                                     operator_signers=list(OP12))
rev_leaf = a6.leaves[rev_seq]
assert event_kind_of_leaf(rev_leaf) == "OPERATOR_KEY_REVOKED", rev_leaf
p = event_payload_from_leaf(rev_leaf)
assert set(p) == {"operator_id", "public_key_sha256",
                  "revoked_by", "reason", "operator_signature_b64",
                  "operator_algorithm_id", "operator_signatures_b64",
                  "event", "node_id", "leaf_seq", "previous_witness_hash",
                  "algorithm_id"}, p
assert len(p["operator_signatures_b64"]) == 2, p
print("section 6: governance-event witness rebuild carries the multi-sig list; rotation/revocation are governance events")

print("ALL SIGNED-OPERATOR-AUTHORIZATION TESTS PASS")
