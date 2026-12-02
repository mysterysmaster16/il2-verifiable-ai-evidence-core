#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Roadmap 9 D4: filtered export with RFC 6962 inclusion proofs.
A filtered export returns one tenant's own leaves in full (plus
tenant-less system leaves) and omits other tenants' leaves,
naming the omission with counts per omitted fingerprint. Every
included leaf carries an inclusion proof against its covering
checkpoint head, so the auditor's filtered mode (Step 18) can
verify membership without the omitted leaves — and must refuse
(not silently pass) a filtered export whose counts do not
reconcile or whose proofs fail. The certificate states plainly
that a filtered export is a partial view verified by inclusion
proof, not a full replay.

The Python test helper `make_filtered` mimics the Rust filter
rule (build_audit_export, tenant: Option<&str>); the Rust side
is covered by http::tests::export_filtered_* and the live check
replays a real Rust filtered export end to end. Section 10 is
the cross-language proof: the Rust test's deterministic fixture
verifies under Python verify_inclusion.

House style: plain asserts, run directly.
"""
import copy
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from il2_auditor import (build_audit_package, load_audit_package,
                         replay_audit_package)
from il2_fleet import (Fleet, FleetNode, canonical_bytes, consistency_proof,
                       create_genesis, inclusion_proof, leaf_hash,
                       merkle_root, verify_inclusion)
from keys import generate_ed25519_keypair as gen_keypair

FIXED = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
CONFIG = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
          "epoch_size": 5, "trust_threshold": 0.50}
AUD_PRIV, AUD_PUB = gen_keypair()
H64 = "a" * 64
TS = "2026-11-10T00:00:00Z"


def _fp(name):
    return "sha256:" + hashlib.sha256(name.encode()).hexdigest()


FP_A = _fp("tenant-a")
FP_B = _fp("tenant-b")


def _spine():
    """Genesis + fleet + node-00, 8 leaves over 2 checkpoints:
    batch 1 (A, B, system, heartbeat) -> checkpoint 1 (4 leaves);
    batch 2 (A, B, A's mismatch refusal, A) -> final checkpoint
    cut by build_audit_package (8 leaves)."""
    operators = [gen_keypair() for _ in range(5)]
    genesis = create_genesis(FIXED, CONFIG, "policy-v1", operators, 3)
    for priv, _ in operators[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis)
    priv, pub = gen_keypair()
    node = FleetNode("node-00", genesis, priv, pub)
    fleet.join(node)
    node.record("ALLOW", 0.791, 0.80, 0.3, None, H64, H64,
                session_id="sess-a1", client_fp=FP_A)
    node.record("ALLOW", 0.791, 0.80, 0.3, None, H64, H64,
                session_id="sess-b1", client_fp=FP_B)
    node.record("ALLOW", 0.791, 0.80, 0.3, None, H64, H64)
    node.record_heartbeat(12)
    node.checkpoint(force=True)
    node.record("ALLOW", 0.791, 0.80, 0.3, None, H64, H64,
                session_id="sess-a1", client_fp=FP_A)
    node.record("ALLOW", 0.791, 0.80, 0.3, None, H64, H64,
                session_id="sess-b1", client_fp=FP_B)
    node.record_session_tenant_mismatch("sess-a1", FP_A, FP_B, H64, TS)
    node.record("ALLOW", 0.791, 0.80, 0.3, None, H64, H64,
                session_id="sess-a1", client_fp=FP_A)
    return fleet, genesis, node


def make_filtered(full_pkg, tenant):
    """Mimic the Rust filter rule: a tenant's own leaves in full
    plus tenant-less system leaves; other tenants' leaves omitted
    entirely, disclosed as counts per omitted fingerprint; one
    RFC 6962 inclusion proof per included leaf against its
    covering checkpoint head; carried consistency proofs between
    adjacent checkpoints (the chain evidence in a partial view)."""
    import base64 as _b64
    pkg = copy.deepcopy(full_pkg)
    leaves = pkg["leaves"]
    hashes = [leaf_hash(canonical_bytes(l)) for l in leaves]
    included, omitted_counts = [], {}
    for leaf in leaves:
        fp = leaf.get("client_fp")
        if fp is None or fp == tenant:
            included.append(leaf)
        else:
            omitted_counts[fp] = omitted_counts.get(fp, 0) + 1
    cps = pkg["checkpoints"]
    proofs = []
    for leaf in included:
        seq = leaf["seq"]
        cover = next(c["leaf_count"] for c in cps
                     if c["leaf_count"] > seq)
        proofs.append({
            "seq": seq, "leaf_count": cover,
            "proof_hex": [h.hex() for h in
                          inclusion_proof(hashes[:cover], seq)],
        })
    carried = []
    for prev, cur in zip(cps, cps[1:]):
        carried.append({
            "first": prev["leaf_count"], "second": cur["leaf_count"],
            "first_root_hex": _b64.b64decode(prev["root"]).hex(),
            "second_root_hex": _b64.b64decode(cur["root"]).hex(),
            "proof_hex": [h.hex() for h in consistency_proof(
                hashes, prev["leaf_count"], cur["leaf_count"])],
        })
    pkg["leaves"] = included
    pkg["consistency_proofs"] = carried
    pkg["filtered"] = {
        "tenant": tenant,
        "total_leaves": len(leaves),
        "included_leaves": len(included),
        "omitted_leaves": sum(omitted_counts.values()),
        "omitted_leaf_counts": omitted_counts,
        "inclusion_proofs": proofs,
    }
    return pkg


def _replay(pkg):
    return replay_audit_package(pkg, AUD_PRIV, AUD_PUB)


fleet, genesis, node = _spine()
full_pkg = build_audit_package(node, fleet=fleet)
assert len(full_pkg["leaves"]) == 8, full_pkg["leaves"]
assert len(full_pkg["checkpoints"]) == 2, full_pkg["checkpoints"]
assert full_pkg["checkpoints"][-1]["leaf_count"] == 8

# ----------------------------------------------------------------
# 1. Partition: A's view holds A's leaves in full (incl. its
#    denial) and omits B's leaves with correct counts; B mirrors.
# ----------------------------------------------------------------
pkg_a = make_filtered(full_pkg, FP_A)
assert [l["seq"] for l in pkg_a["leaves"]] == [0, 2, 3, 4, 6, 7], pkg_a["leaves"]
assert pkg_a["filtered"]["total_leaves"] == 8
assert pkg_a["filtered"]["included_leaves"] == 6
assert pkg_a["filtered"]["omitted_leaves"] == 2
assert pkg_a["filtered"]["omitted_leaf_counts"] == {FP_B: 2}
# A's own denial (the mismatch refusal) is in full.
denials = [l for l in pkg_a["leaves"]
           if l.get("event") == "SESSION_TENANT_MISMATCH"]
assert len(denials) == 1 and denials[0]["client_fp"] == FP_A
assert denials[0]["bound_client_fp"] == FP_A
assert denials[0]["presented_client_fp"] == FP_B
# No B leaf content anywhere in A's view.
assert not any(l.get("client_fp") == FP_B for l in pkg_a["leaves"])
pkg_b = make_filtered(full_pkg, FP_B)
assert [l["seq"] for l in pkg_b["leaves"]] == [1, 2, 3, 5]
assert pkg_b["filtered"]["omitted_leaf_counts"] == {FP_A: 4}
print("1 partition: A view 6 incl / 2 omitted (B), B view 4 incl / 4 omitted (A)")

# ----------------------------------------------------------------
# 2. Every included leaf's proof verifies against its covering
#    checkpoint head (direct check, no auditor involved).
# ----------------------------------------------------------------
import base64 as _b64
hashes = [leaf_hash(canonical_bytes(l)) for l in full_pkg["leaves"]]
for pkg in (pkg_a, pkg_b):
    heads = {c["leaf_count"]: _b64.b64decode(c["root"])
             for c in pkg["checkpoints"]}
    for entry in pkg["filtered"]["inclusion_proofs"]:
        seq, cover = entry["seq"], entry["leaf_count"]
        leaf = next(l for l in pkg["leaves"] if l["seq"] == seq)
        proof = [bytes.fromhex(h) for h in entry["proof_hex"]]
        assert verify_inclusion(
            leaf_hash(canonical_bytes(leaf)), seq, cover,
            proof, heads[cover]), (seq, cover)
print("2 inclusion proofs: every included leaf verifies against its covering head")

# ----------------------------------------------------------------
# 3. Filtered replay passes; Step 18 passes; verdicts match the
#    full audit on the included leaves; certificate states the
#    partial-view limit plainly.
# ----------------------------------------------------------------
full_rep = _replay(full_pkg)
assert full_rep.passed, full_rep.failures
assert full_rep.checks["filtered_export"] == "skip", full_rep.checks
rep_a = _replay(pkg_a)
assert rep_a.passed, rep_a.failures
assert rep_a.checks["filtered_export"] == "pass", rep_a.checks
assert rep_a.filtered_tenant == FP_A
assert rep_a.filtered_included == 6 and rep_a.filtered_omitted == 2
assert rep_a.filtered_omitted_by_tenant == {FP_B: 2}
for key, val in full_rep.checks.items():
    if key == "filtered_export":
        continue
    assert rep_a.checks[key] == val, (key, rep_a.checks[key], val)
scope = rep_a.certificate["scope"]
assert "Filtered export for tenant" in scope, scope
assert FP_A[:16] in scope, scope
assert "6 leaf(s) included" in scope and "2 leaf(s) omitted" in scope, scope
assert "partial view verified by inclusion proof, not a full replay" in scope
assert "the root was not recomputed from the leaves" in scope
assert "only the unfiltered export" in scope
rep_b = _replay(pkg_b)
assert rep_b.passed, rep_b.failures
assert rep_b.checks["filtered_export"] == "pass", rep_b.checks
print("3 filtered replay passes; Step 18 pass; certificate states the partial view")

# ----------------------------------------------------------------
# 4. Tampering with an included leaf fails verification (Step 18
#    inclusion proof, not a silent pass).
# ----------------------------------------------------------------
bad = copy.deepcopy(pkg_a)
bad["leaves"][0]["decision"] = "DENY"
rep = _replay(bad)
assert not rep.passed, "tampered included leaf passed"
assert rep.certificate is None
assert rep.checks["filtered_export"] == "fail", rep.checks
assert any("inclusion proof failed" in f for f in rep.failures), rep.failures
print("4 tampered included leaf fails (inclusion proof)")

# ----------------------------------------------------------------
# 5. Corrupting a carried inclusion proof fails verification.
# ----------------------------------------------------------------
bad = copy.deepcopy(pkg_a)
entry = bad["filtered"]["inclusion_proofs"][0]
bad_hex = entry["proof_hex"][0]
entry["proof_hex"][0] = ("0" if bad_hex[0] != "0" else "1") + bad_hex[1:]
rep = _replay(bad)
assert not rep.passed, "corrupted proof passed"
assert rep.certificate is None
assert rep.checks["filtered_export"] == "fail", rep.checks
assert any("inclusion proof failed" in f for f in rep.failures), rep.failures
print("5 corrupted inclusion proof fails")

# ----------------------------------------------------------------
# 6. Removing an included leaf is unusable (loader refuses:
#    included_leaves no longer matches the leaf list).
# ----------------------------------------------------------------
bad = copy.deepcopy(pkg_a)
bad["leaves"] = bad["leaves"][1:]
try:
    load_audit_package(bad)
    raise AssertionError("removed leaf loaded")
except ValueError as e:
    assert "included_leaves" in str(e), e
print("6 removed leaf refused at load")

# ----------------------------------------------------------------
# 7. Counts that do not reconcile are unusable (loader refuses).
# ----------------------------------------------------------------
for mutate, needle in [
        (lambda f: f.update(omitted_leaves=f["omitted_leaves"] + 1),
         "omitted_leaves"),
        (lambda f: f.update(total_leaves=f["total_leaves"] + 1),
         "total_leaves"),
        (lambda f: f["omitted_leaf_counts"].update({FP_B: 1}),
         "omitted_leaf_counts")]:
    bad = copy.deepcopy(pkg_a)
    mutate(bad["filtered"])
    try:
        load_audit_package(bad)
        raise AssertionError(f"unreconciled counts loaded ({needle})")
    except ValueError as e:
        assert needle in str(e), e
print("7 unreconciled counts refused at load (omitted, total, per-tenant)")

# ----------------------------------------------------------------
# 8. A filtered package carrying another tenant's leaf is
#    unusable (loader refuses — a privacy failure, not a view).
# ----------------------------------------------------------------
bad = copy.deepcopy(pkg_a)
bad["leaves"][1] = copy.deepcopy(full_pkg["leaves"][1])  # a B leaf
try:
    load_audit_package(bad)
    raise AssertionError("other-tenant leaf loaded")
except ValueError as e:
    assert "another tenant" in str(e), e
print("8 other-tenant leaf in a filtered package refused at load")

# ----------------------------------------------------------------
# 9. Unfiltered export unchanged: same verdicts as before D4,
#    filtered_export skips, no filtered sentence on the cert.
# ----------------------------------------------------------------
assert full_rep.checks["filtered_export"] == "skip"
assert "Filtered export for tenant" not in full_rep.certificate["scope"]
print("9 unfiltered export unchanged")

# ----------------------------------------------------------------
# 10. Cross-language proof: the Rust test's deterministic
#     5-leaf fixture verifies under Python verify_inclusion.
# ----------------------------------------------------------------
with open(os.path.join(HERE, "rm9_d4_proof_fixture.json"),
          encoding="utf-8") as f:
    fix = json.load(f)
assert verify_inclusion(
    bytes.fromhex(fix["leaf_hash_hex"]), fix["index"],
    fix["tree_size"],
    [bytes.fromhex(h) for h in fix["proof_hex"]],
    bytes.fromhex(fix["root_hex"])), fix
# The fixture leaf hashes to its recorded hash.
assert leaf_hash(canonical_bytes(fix["leaf"])).hex() == fix["leaf_hash_hex"]
print("10 cross-language fixture: Rust 5-leaf proof verifies under Python")

print("ALL FILTERED EXPORT ASSERTIONS OK")
