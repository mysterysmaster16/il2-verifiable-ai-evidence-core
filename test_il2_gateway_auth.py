#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Gap 1 (step 3): gateway-bridge enforcement. When a gateway
secret is configured, a non-empty X-IL2-Client without a valid
gateway credential is refused with a GATEWAY_AUTH_REJECTED leaf
and a 403, before any session binding — it binds nothing,
consumes no grace, and touches no quarantine state. The refusal
path is rate-limited per peer IP on the Rust side (covered by
the Rust tests in http.rs, with the constant-time comparison
and the trusted-proxy check); this suite covers the Python half
and the cross-language contract: the publisher, the inspector,
the provenance classifier, the auditor's Step 17, and the
certificate's enforcement-state sentence.

The Rust side (the chat-handler check, the refusal leaf, the
export's gateway_enforcement field and the conditional warning)
is covered by the Rust gateway tests in http.rs.
"""
import copy
import hashlib
import hmac
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from il2_auditor import Auditor, audit_tenant_binding, event_kind_of_leaf
from il2_fleet import (Fleet, FleetNode, canonical_bytes, create_genesis,
                      leaf_hash)
from test_il2_auditor import _auditor, _setup, _workload


def _fp(name):
    return "sha256:" + hashlib.sha256(name.encode()).hexdigest()


def _secret_fp(secret=b"x" * 32):
    """The gateway secret fingerprint: HMAC-SHA256 over the
    fixed label, truncated to 16 hex (same construction as
    the Rust sidecar's record_gateway_posture)."""
    return "sha256:" + hmac.new(
        secret, b"il2-gateway-fp-v1", hashlib.sha256).hexdigest()[:16]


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


def _gateway_leaf(**kw):
    """A minimal GATEWAY_AUTH_REJECTED leaf (Rust shape)."""
    leaf = {
        "event": "GATEWAY_AUTH_REJECTED", "decision": "DENY",
        "policy_fingerprint": "unregistered",
        "measurement_space": "proxy", "timestamp": TS,
        "session_id": "sess-1", "presented_client_fp": FP_B,
        "breach": "GATEWAY_AUTH_REJECTED", "input_hash": H64,
        "output_hash": "",
    }
    leaf.update(kw)
    return leaf


# ----------------------------------------------------------------
# 1. Publisher: FleetNode stamps the refusal, binding-aware
# ----------------------------------------------------------------
fleet, genesis, node = _node()
s0 = node.record("ALLOW", 0.1, 0.8, 0.1, None, H64, H64,
                 session_id="sess-1", client_fp=FP_A)
# Spoof against an unbound session: no client_fp on the leaf.
s1 = node.record_gateway_auth_rejected("sess-9", FP_B, None, H64, TS)
leaf = node.leaves[s1]
assert leaf["event"] == "GATEWAY_AUTH_REJECTED"
assert leaf["decision"] == "DENY" and leaf["breach"] == "GATEWAY_AUTH_REJECTED"
assert leaf["presented_client_fp"] == FP_B
assert "client_fp" not in leaf
assert leaf["timestamp"] == TS
# Spoof against a bound session: client_fp is the BOUND tenant.
s2 = node.record_gateway_auth_rejected("sess-1", FP_B, FP_A, H64, TS)
leaf = node.leaves[s2]
assert leaf["client_fp"] == FP_A
assert leaf["presented_client_fp"] == FP_B
print("1 publisher: refusal leaf, unbound and bound shapes OK")

# ----------------------------------------------------------------
# 2. Inspector: gateway leaf passes, tampered variants fail
# ----------------------------------------------------------------
fleet2 = Fleet(genesis)
ok, failures = fleet2.inspect_leaf(node, s1)
assert ok, failures
ok, failures = fleet2.inspect_leaf(node, s2)
assert ok, failures
for mutate, why in [
        (lambda l: l.update(decision="ALLOW"), "decision not DENY"),
        (lambda l: l.update(breach="SCOPE_DENIED"), "breach not event"),
        (lambda l: l.update(presented_client_fp="sha256:xyz"),
         "presented fp not sha256:64hex"),
        (lambda l: l.update(timestamp="not-a-date"), "bad timestamp"),
        (lambda l: l.update(client_fp="sha256:xyz"),
         "client_fp not sha256:64hex"),
        (lambda l: l.update(session_id=""), "empty session_id")]:
    bad = copy.deepcopy(node.leaves[s1])
    mutate(bad)
    node2 = copy.copy(node)
    node2.leaves = list(node.leaves)
    node2.leaf_hashes = list(node.leaf_hashes)
    node2.leaves[s1] = bad
    node2.leaf_hashes[s1] = leaf_hash(canonical_bytes(bad))
    ok, failures = fleet2.inspect_leaf(node2, s1)
    assert not ok, (why, failures)
    assert failures, why
print("2 inspector: gateway leaf passes, tampered variants fail")

# ----------------------------------------------------------------
# 3. Provenance classifier: gateway refusal is not a governance event
# ----------------------------------------------------------------
assert event_kind_of_leaf(node.leaves[s1]) is None
assert event_kind_of_leaf(node.leaves[s2]) is None
print("3 classifier: GATEWAY_AUTH_REJECTED returns None")

# ----------------------------------------------------------------
# 4. Step 17 direct: refusal rules
# ----------------------------------------------------------------
# A gateway leaf after a binding passes; the bound tenant still
# works afterwards.
r = audit_tenant_binding([
    _leaf(session_id="s1", client_fp=FP_A),
    _gateway_leaf(session_id="s1", client_fp=FP_A),
    _leaf(session_id="s1", client_fp=FP_A),
])
assert r["status"] == "pass" and r["gateway_rejection_count"] == 1, r
assert r["bound_sessions"] == 1 and r["mismatch_count"] == 0
# A gateway leaf for an unbound session passes — and unlike a
# mismatch, the refused pairing MAY land later: the refusal was
# of the unauthenticated presentation, not the tenant, so a
# later gateway-authenticated request for the same tenant may
# legitimately bind the session.
r = audit_tenant_binding([
    _gateway_leaf(session_id="s1"),
    _leaf(session_id="s1", client_fp=FP_B),
])
assert r["status"] == "pass" and r["gateway_rejection_count"] == 1, r
assert r["bound_sessions"] == 1
# A gateway leaf whose client_fp differs from the binding fails.
r = audit_tenant_binding([
    _leaf(session_id="s1", client_fp=FP_A),
    _gateway_leaf(session_id="s1", client_fp=FP_B),
])
assert r["status"] == "fail", r
assert any("!= session binding" in f for f in r["failures"]), r["failures"]
# A gateway leaf naming client_fp for an unbound session fails.
r = audit_tenant_binding([
    _gateway_leaf(session_id="s1", client_fp=FP_B),
])
assert r["status"] == "fail", r
assert any("unbound session" in f for f in r["failures"]), r["failures"]
# Bad presented fp, bad timestamp, wrong decision all fail.
for mutate, why in [
        (lambda l: l.update(presented_client_fp="sha256:xyz"),
         "presented fp"),
        (lambda l: l.update(timestamp="not-a-date"), "timestamp"),
        (lambda l: l.update(decision="ALLOW"), "decision")]:
    bad = _gateway_leaf()
    mutate(bad)
    r = audit_tenant_binding([bad])
    assert r["status"] == "fail", (why, r)
# Only gateway leaves (no bound leaf) passes, not skips.
r = audit_tenant_binding([_gateway_leaf()])
assert r["status"] == "pass" and r["gateway_rejection_count"] == 1, r
# No tenant-bound leaf, no mismatch, no gateway leaf skips.
r = audit_tenant_binding([_leaf(), _leaf()])
assert r["status"] == "skip", r
print("4 Step 17: gateway refusal rules OK")

# ----------------------------------------------------------------
# 5. Full audit, enforcement active: certificate states the gateway basis
# ----------------------------------------------------------------
fleet, genesis = _setup()
# Gap 1 completion: the posture comes from the spine now —
# a CONFIGURED(true) leaf at seq 0, so the window is "full".
# (The old node.gateway_enforcement flag no longer drives
# the certificate; the window value does.)
fleet.nodes["node-00"].record_gateway_auth_configured(
    True, _secret_fp(), timestamp=TS)
_workload(fleet)
node = fleet.nodes["node-00"]
node.record("ALLOW", 0.1, 0.8, 0.1, None, H64, H64,
            session_id="sess-1", client_fp=FP_A)
node.record_gateway_auth_rejected("sess-1", FP_B, FP_A, H64, TS)
node.record("ALLOW", 0.1, 0.8, 0.1, None, H64, H64,
            session_id="sess-1", client_fp=FP_A)
fleet.gossip_round()
auditor, aud_pub = _auditor(fleet, genesis)
report = auditor.audit("node-00", sample_size=10)
assert report.passed, report.failures
assert report.checks["tenant_binding"] == "pass", report.checks
assert report.tenant_binding_gateway_rejection_count == 1
assert report.tenant_binding_mismatch_count == 0
assert report.tenant_binding_gateway_enforced == "full", report
assert report.tenant_binding_gateway_config_count == 1
cert = report.certificate
assert cert is not None
assert "gateway credential" in cert["scope"], cert["scope"]
assert "Startup leaves record gateway enforcement on for the whole recorded window." in cert["scope"], cert["scope"]
assert "Gateway-auth refusals in this window: 1" in cert["scope"], cert["scope"]
assert "claimed identity" not in cert["scope"], cert["scope"]
print("5 full audit (enforcement on): certificate states the gateway basis")

# ----------------------------------------------------------------
# 6. Full audit, enforcement off: the claimed-identity disclosure
#    stands, and the earlier refusals are still counted
# ----------------------------------------------------------------
fleet, genesis = _setup()
# Gap 1 completion: enforcement on at boot, then toggled off
# at a restart — the window is "partial", and the certificate
# says so. The refusal still passes: its governing leaf
# (the CONFIGURED(true) at seq 0) had enforcement on.
fleet.nodes["node-00"].record_gateway_auth_configured(
    True, _secret_fp(), timestamp=TS)
_workload(fleet)
node = fleet.nodes["node-00"]
node.record("ALLOW", 0.1, 0.8, 0.1, None, H64, H64,
            session_id="sess-1", client_fp=FP_A)
node.record_gateway_auth_rejected("sess-1", FP_B, FP_A, H64, TS)
node.record("ALLOW", 0.1, 0.8, 0.1, None, H64, H64,
            session_id="sess-1", client_fp=FP_A)
node.record_gateway_auth_configured(False, None, timestamp=TS)
fleet.gossip_round()
auditor, aud_pub = _auditor(fleet, genesis)
report = auditor.audit("node-00", sample_size=10)
assert report.passed, report.failures
assert report.checks["tenant_binding"] == "pass", report.checks
assert report.tenant_binding_gateway_rejection_count == 1
assert report.tenant_binding_gateway_enforced == "partial", report
assert report.tenant_binding_gateway_config_count == 2
cert = report.certificate
assert cert is not None
assert "claimed identity" in cert["scope"], cert["scope"]
assert "Gateway-auth refusals in this window: 1" in cert["scope"], cert["scope"]
assert "was not on for the whole recorded window" in cert["scope"], cert["scope"]
print("6 full audit (toggle on->off): partial window, disclosure stands")

# ----------------------------------------------------------------
# 7. Full audit: a gateway leaf with the wrong client_fp fails,
#    no certificate
# ----------------------------------------------------------------
fleet, genesis = _setup()
_workload(fleet)
node = fleet.nodes["node-00"]
node.record("ALLOW", 0.1, 0.8, 0.1, None, H64, H64,
            session_id="sess-1", client_fp=FP_A)
node.record_gateway_auth_rejected("sess-1", FP_B, FP_B, H64, TS)
fleet.gossip_round()
auditor, aud_pub = _auditor(fleet, genesis)
report = auditor.audit("node-00", sample_size=10)
assert not report.passed, "gateway leaf with wrong client_fp must fail"
assert report.checks["tenant_binding"] == "fail", report.checks
assert report.certificate is None
print("7 full audit: gateway leaf with wrong client_fp fails, no certificate")

# ----------------------------------------------------------------
# 8. Publisher: the startup leaf, on and off
# ----------------------------------------------------------------
fleet, genesis, node = _node()
s0 = node.record_gateway_auth_configured(True, _secret_fp(), timestamp=TS)
leaf = node.leaves[s0]
assert leaf["event"] == "GATEWAY_AUTH_CONFIGURED"
assert leaf["decision"] == "GATEWAY_AUTH_CONFIGURED"
assert leaf["session_id"] == "system"
assert leaf["schema_version"] == 1
assert isinstance(leaf["boot_id"], str) and leaf["boot_id"]
assert leaf["enforcement_active"] is True
assert leaf["auth_mechanism"] == "shared_secret_header"
assert leaf["secret_fingerprint"] == _secret_fp()
assert leaf["network_isolation_attested"] is False
assert leaf["timestamp"] == TS
assert leaf["policy_fingerprint"]
# The fingerprint is not the secret's hash, and it changes
# when the secret rotates.
assert leaf["secret_fingerprint"] != "sha256:" + hashlib.sha256(
    b"x" * 32).hexdigest()[:16]
assert _secret_fp(b"y" * 32) != _secret_fp(b"x" * 32)
s1 = node.record_gateway_auth_configured(False, None, timestamp=TS)
leaf = node.leaves[s1]
assert leaf["enforcement_active"] is False
assert leaf["auth_mechanism"] == "none"
assert leaf["secret_fingerprint"] is None
assert leaf["boot_id"] != node.leaves[s0]["boot_id"]
print("8 publisher: startup leaf on/off shapes OK")

# ----------------------------------------------------------------
# 9. Inspector: posture leaf passes, tampered variants fail
# ----------------------------------------------------------------
fleet2 = Fleet(genesis)
ok, failures = fleet2.inspect_leaf(node, s0)
assert ok, failures
ok, failures = fleet2.inspect_leaf(node, s1)
assert ok, failures
for mutate, why in [
        (lambda l: l.update(decision="ALLOW"), "decision not event"),
        (lambda l: l.update(schema_version=2), "schema_version not 1"),
        (lambda l: l.update(boot_id=""), "empty boot_id"),
        (lambda l: l.update(enforcement_active="yes"),
         "enforcement_active not a bool"),
        (lambda l: l.update(auth_mechanism="none"),
         "mechanism mismatches active"),
        (lambda l: l.update(secret_fingerprint="sha256:xyz"),
         "fingerprint not sha256:16hex"),
        (lambda l: l.update(timestamp=""), "empty timestamp")]:
    bad = copy.deepcopy(node.leaves[s0])
    mutate(bad)
    node2 = copy.copy(node)
    node2.leaves = list(node.leaves)
    node2.leaf_hashes = list(node.leaf_hashes)
    node2.leaves[s0] = bad
    node2.leaf_hashes[s0] = leaf_hash(canonical_bytes(bad))
    ok, failures = fleet2.inspect_leaf(node2, s0)
    assert not ok, (why, failures)
    assert failures, why
# A fingerprint present while enforcement is off fails.
bad = copy.deepcopy(node.leaves[s1])
bad["secret_fingerprint"] = _secret_fp()
node2 = copy.copy(node)
node2.leaves = list(node.leaves)
node2.leaf_hashes = list(node.leaf_hashes)
node2.leaves[s1] = bad
node2.leaf_hashes[s1] = leaf_hash(canonical_bytes(bad))
ok, failures = fleet2.inspect_leaf(node2, s1)
assert not ok and failures, failures
print("9 inspector: posture leaf passes, tampered variants fail")

# ----------------------------------------------------------------
# 10. Step 17 direct: the window rules
# ----------------------------------------------------------------
def _posture(active, **kw):
    """A minimal GATEWAY_AUTH_CONFIGURED leaf (Rust shape)."""
    leaf = {
        "event": "GATEWAY_AUTH_CONFIGURED",
        "decision": "GATEWAY_AUTH_CONFIGURED",
        "policy_fingerprint": "unregistered",
        "measurement_space": "proxy", "timestamp": TS,
        "session_id": "system", "schema_version": 1,
        "boot_id": "boot-1", "enforcement_active": active,
        "auth_mechanism": ("shared_secret_header" if active else "none"),
        "secret_fingerprint": (_secret_fp() if active else None),
        "network_isolation_attested": False,
    }
    leaf.update(kw)
    return leaf


# Full: first leaf at seq 0, enforcement on throughout.
r = audit_tenant_binding([_posture(True), _leaf(session_id="s1", client_fp=FP_A)])
assert r["status"] == "pass" and r["gateway_auth_enforced"] == "full", r
assert r["gateway_config_seqs"] == [0]
# None: first leaf at seq 0, enforcement off throughout.
r = audit_tenant_binding([_posture(False)])
assert r["status"] == "pass" and r["gateway_auth_enforced"] == "none", r
# Partial: toggled across restarts.
r = audit_tenant_binding([_posture(True), _posture(False)])
assert r["status"] == "pass" and r["gateway_auth_enforced"] == "partial", r
# Partial: the first posture leaf sits after seq 0 — the
# posture before the first recorded boot is unknown.
r = audit_tenant_binding([_leaf(session_id="s1", client_fp=FP_A), _posture(True)])
assert r["status"] == "pass" and r["gateway_auth_enforced"] == "partial", r
# Partial: no posture leaf at all (a pre-startup-leaf spine).
r = audit_tenant_binding([_leaf(session_id="s1", client_fp=FP_A)])
assert r["status"] == "pass" and r["gateway_auth_enforced"] == "partial", r
# The export's claim is cross-checked: a false "full" fails.
r = audit_tenant_binding([_posture(True)], "none")
assert r["status"] == "fail", r
assert any("export claims gateway_auth_enforced" in f for f in r["failures"]), r["failures"]
r = audit_tenant_binding([_posture(True)], "full")
assert r["status"] == "pass", r
# A refusal under an enforcement-off governing leaf fails.
r = audit_tenant_binding([_posture(False), _gateway_leaf(session_id="s1")])
assert r["status"] == "fail", r
assert any("under enforcement off" in f for f in r["failures"]), r["failures"]
# A refusal with no governing leaf passes — the refusal
# itself attests enforcement was on at its seq.
r = audit_tenant_binding([_gateway_leaf(session_id="s1")])
assert r["status"] == "pass", r
# A refusal under an enforcement-on governing leaf passes.
r = audit_tenant_binding([_posture(True), _gateway_leaf(session_id="s1")])
assert r["status"] == "pass", r
# A malformed posture leaf fails and poisons the window.
r = audit_tenant_binding([_posture("yes")])
assert r["status"] == "fail", r
assert r["gateway_auth_enforced"] == "partial", r
print("10 Step 17: window rules OK")

print("ALL GATEWAY AUTH ASSERTIONS OK")
