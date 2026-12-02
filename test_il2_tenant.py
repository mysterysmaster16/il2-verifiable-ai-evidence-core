#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Roadmap 9 D3: tenant/session binding. A session binds to the
client fingerprint of its first leaf; a later request with a
different fingerprint is refused with a SESSION_TENANT_MISMATCH
leaf and a 403, and never touches grace or quarantine state.
Per-tenant rate buckets are Rust-side only (the Python tree
has no rate limiter) and are covered by the Rust tests
(rate_limit::tests::tenant_buckets_are_per_tenant and
http::tests::tenant_mutation_bucket_isolates_tenants); this
suite covers the Python half and the cross-language contract:
the publisher, the inspector, the provenance classifier, the
auditor's Step 17, and the certificate disclosure.

The Rust side (binding check at the chat handler, mismatch
leaf, client_fp stamping, export warning) is covered by the
Rust tenant tests in http.rs.
"""
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from il2_auditor import Auditor, audit_tenant_binding, event_kind_of_leaf
from il2_fleet import (Fleet, FleetNode, canonical_bytes, create_genesis,
                      leaf_hash)
from test_il2_auditor import _auditor, _setup, _workload

FIXED_POINT = [0.10] * 8
CONFIG = {
    "k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
    "epoch_size": 5, "trust_threshold": 0.50,
}


def _fp(name):
    return "sha256:" + hashlib.sha256(name.encode()).hexdigest()


FP_A = _fp("tenant-a")
FP_B = _fp("tenant-b")
FP_C = _fp("tenant-c")
H64 = "a" * 64
TS = "2026-11-10T00:00:00Z"


def _leaf(**kw):
    """A minimal tenant-bound DECISION leaf (Python shape)."""
    leaf = {
        "event": "DECISION", "decision": "ALLOW",
        "policy_fingerprint": "unregistered",
        "k": 0.1, "epsilon": 0.8, "distance": 0.1,
        "breach": None, "input_hash": H64, "output_hash": H64,
    }
    leaf.update(kw)
    return leaf


def _node():
    fleet, genesis = _setup(n=1)
    return fleet, genesis, fleet.nodes["node-00"]


# ----------------------------------------------------------------
# 1. Publisher: FleetNode stamps session + tenant, mismatch leaf
# ----------------------------------------------------------------
fleet, genesis, node = _node()
s0 = node.record("ALLOW", 0.1, 0.8, 0.1, None, H64, H64,
                 session_id="sess-1", client_fp=FP_A)
assert node.leaves[s0]["session_id"] == "sess-1"
assert node.leaves[s0]["client_fp"] == FP_A
s1 = node.record("ALLOW", 0.1, 0.8, 0.1, None, H64, H64)
assert "session_id" not in node.leaves[s1]
assert "client_fp" not in node.leaves[s1]
s2 = node.record_session_tenant_mismatch("sess-1", FP_A, FP_B, H64, TS)
leaf = node.leaves[s2]
assert leaf["event"] == "SESSION_TENANT_MISMATCH"
assert leaf["decision"] == "DENY" and leaf["breach"] == "SESSION_TENANT_MISMATCH"
assert leaf["client_fp"] == FP_A and leaf["bound_client_fp"] == FP_A
assert leaf["presented_client_fp"] == FP_B
assert leaf["timestamp"] == TS and leaf["measurement_space"] == "proxy"
print("1 publisher: session/tenant stamped, mismatch leaf shape OK")

# ----------------------------------------------------------------
# 2. Inspector: mismatch leaf passes, tampered variants fail
# ----------------------------------------------------------------
fleet2 = Fleet(genesis)
ok, failures = fleet2.inspect_leaf(node, s2)
assert ok, failures
import copy
for mutate, why in [
        (lambda l: l.update(bound_client_fp=FP_B), "bound == presented"),
        (lambda l: l.update(client_fp=FP_B), "client_fp != bound"),
        (lambda l: l.update(decision="ALLOW"), "decision not DENY"),
        (lambda l: l.update(presented_client_fp="sha256:xyz"),
         "presented fp not sha256:64hex"),
        (lambda l: l.update(timestamp="not-a-date"), "bad timestamp")]:
    bad = copy.deepcopy(node.leaves[s2])
    mutate(bad)
    node2 = copy.copy(node)
    node2.leaves = list(node.leaves)
    node2.leaf_hashes = list(node.leaf_hashes)
    node2.leaves[s2] = bad
    node2.leaf_hashes[s2] = leaf_hash(canonical_bytes(bad))
    ok, failures = fleet2.inspect_leaf(node2, s2)
    assert not ok, (why, failures)
    assert failures, why
# A DECISION leaf with a malformed client_fp fails inspection.
bad = _leaf(session_id="sess-1", client_fp="sha256:xyz",
            policy_fingerprint=node.policy_fingerprint)
node3 = copy.copy(node)
node3.leaves = [bad]
node3.leaf_hashes = [leaf_hash(canonical_bytes(bad))]
ok, failures = fleet2.inspect_leaf(node3, 0)
assert not ok and any("client_fp" in f for f in failures), failures
print("2 inspector: mismatch leaf passes, tampered variants fail")

# ----------------------------------------------------------------
# 3. Provenance classifier: mismatch is not a governance event
# ----------------------------------------------------------------
assert event_kind_of_leaf(node.leaves[s2]) is None
print("3 classifier: SESSION_TENANT_MISMATCH returns None")

# ----------------------------------------------------------------
# 4. Step 17 direct: binding rules
# ----------------------------------------------------------------
# Same session, same tenant passes; two sessions bind independently.
r = audit_tenant_binding([
    _leaf(session_id="s1", client_fp=FP_A),
    _leaf(session_id="s1", client_fp=FP_A),
    _leaf(session_id="s2", client_fp=FP_B),
])
assert r["status"] == "pass" and r["bound_sessions"] == 2, r
assert r["mismatch_count"] == 0
# Same session, different tenant fails.
r = audit_tenant_binding([
    _leaf(session_id="s1", client_fp=FP_A),
    _leaf(session_id="s1", client_fp=FP_B),
])
assert r["status"] == "fail", r
assert any("bound to" in f for f in r["failures"]), r["failures"]
# A mismatch leaf after a binding passes; the refused pairing
# never lands; the bound tenant still works afterwards.
mismatch = {
    "event": "SESSION_TENANT_MISMATCH", "decision": "DENY",
    "policy_fingerprint": "unregistered", "measurement_space": "proxy",
    "timestamp": TS, "session_id": "s1", "client_fp": FP_A,
    "bound_client_fp": FP_A, "presented_client_fp": FP_B,
    "breach": "SESSION_TENANT_MISMATCH", "input_hash": H64,
    "output_hash": "",
}
r = audit_tenant_binding([
    _leaf(session_id="s1", client_fp=FP_A),
    mismatch,
    _leaf(session_id="s1", client_fp=FP_A),
])
assert r["status"] == "pass" and r["mismatch_count"] == 1, r
assert r["bound_sessions"] == 1
# The refused pairing landing after the refusal fails.
r = audit_tenant_binding([
    _leaf(session_id="s1", client_fp=FP_A),
    mismatch,
    _leaf(session_id="s1", client_fp=FP_B),
])
assert r["status"] == "fail", r
assert any("refused" in f for f in r["failures"]), r["failures"]
# A mismatch leaf for a never-bound session fails.
r = audit_tenant_binding([mismatch])
assert r["status"] == "fail", r
assert any("never bound" in f for f in r["failures"]), r["failures"]
# A mismatch leaf whose bound fp differs from the binding fails.
r = audit_tenant_binding([
    _leaf(session_id="s1", client_fp=FP_A),
    dict(mismatch, bound_client_fp=FP_C, client_fp=FP_C),
])
assert r["status"] == "fail", r
# A mismatch leaf with a bad timestamp fails.
r = audit_tenant_binding([
    _leaf(session_id="s1", client_fp=FP_A),
    dict(mismatch, timestamp="not-a-date"),
])
assert r["status"] == "fail", r
# No tenant-bound leaf and no mismatch leaf skips.
r = audit_tenant_binding([_leaf(), _leaf()])
assert r["status"] == "skip", r
print("4 Step 17: binding, refusal, refused-pairing, skip cases OK")

# ----------------------------------------------------------------
# 5. Full audit: tenant-bound spine passes, certificate discloses
# ----------------------------------------------------------------
fleet, genesis = _setup()
_workload(fleet)
node = fleet.nodes["node-00"]
node.record("ALLOW", 0.1, 0.8, 0.1, None, H64, H64,
            session_id="sess-1", client_fp=FP_A)
node.record("ALLOW", 0.1, 0.8, 0.1, None, H64, H64,
            session_id="sess-1", client_fp=FP_A)
node.record_session_tenant_mismatch("sess-1", FP_A, FP_B, H64, TS)
node.record("ALLOW", 0.1, 0.8, 0.1, None, H64, H64,
            session_id="sess-1", client_fp=FP_A)
fleet.gossip_round()
auditor, aud_pub = _auditor(fleet, genesis)
report = auditor.audit("node-00", sample_size=10)
assert report.passed, report.failures
assert report.checks["tenant_binding"] == "pass", report.checks
assert report.tenant_binding_mismatch_count == 1
assert report.tenant_binding_sessions == 1
cert = report.certificate
assert cert is not None
assert "Tenant binding:" in cert["scope"], cert["scope"]
assert "claimed identity" in cert["scope"], cert["scope"]
assert "Mismatch refusals in this window: 1" in cert["scope"], cert["scope"]
print("5 full audit: tenant_binding pass, certificate discloses the hole")

# ----------------------------------------------------------------
# 6. Full audit: a cross-tenant leaf fails, no certificate
# ----------------------------------------------------------------
fleet, genesis = _setup()
_workload(fleet)
node = fleet.nodes["node-00"]
node.record("ALLOW", 0.1, 0.8, 0.1, None, H64, H64,
            session_id="sess-1", client_fp=FP_A)
node.record("ALLOW", 0.1, 0.8, 0.1, None, H64, H64,
            session_id="sess-1", client_fp=FP_B)
fleet.gossip_round()
auditor, aud_pub = _auditor(fleet, genesis)
report = auditor.audit("node-00", sample_size=10)
assert not report.passed, "cross-tenant leaf must fail the audit"
assert report.checks["tenant_binding"] == "fail", report.checks
assert report.certificate is None
print("6 full audit: cross-tenant leaf fails, no certificate")

print("ALL TENANT BINDING ASSERTIONS OK")
