# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Audit-export tests (2026-11-18, Item 7): the Rust-leaf audit
mode — spot-check and grace replay over sidecar-shaped leaves
(no k/epsilon/distance), the genesis override contract for
replay, and a full cold replay of a Rust-shaped package with
a scope pack, an override, and a per-session grace sequence.
House style: plain asserts, run directly."""

import base64
import hashlib
import json
import time

from il2_auditor import (Auditor, build_audit_package, genesis_from_dict,
                         genesis_to_dict, replay_audit_package,
                         verify_certificate)
from il2_fleet import (canonical_bytes, create_genesis, Fleet, FleetNode,
                       leaf_hash)
from il2_jurisdiction import build_scope_pack, pack_fingerprint, sign_pack
from il2_overrides import OfficerRegistry, OverrideManager
from keys import Ed25519Signer, generate_ed25519_keypair


def _seed_key(seed):
    """A fixed (priv, pub) pair from a seed byte (deterministic
    fixtures; the Rust genesis tests use the same seeds)."""
    priv = bytes([seed]) * 32
    pub = Ed25519Signer(private_key_bytes=priv)._public_bytes
    return priv, pub

POLICY = "test-policy"
FIXED_POINT = [0.0, 0.0, 0.0, 1.0, 1.0, 0.25, 0.0, 0.0]
CONFIG = {"k_max": 0.888, "epsilon_initial": 0.8, "max_grace": 6,
          "epoch_size": 4, "trust_threshold": 0.5}


def _h(tag):
    return hashlib.sha256(tag.encode()).hexdigest()


def _ops():
    """Genesis operators: fixed seeds 0xA1..0xA5 (the same set
    the Rust genesis tests use). Returns [(priv, pub)]."""
    return [_seed_key(s) for s in (0xA1, 0xA2, 0xA3, 0xA4, 0xA5)]


def _genesis(ops, policy=POLICY):
    genesis = create_genesis(FIXED_POINT, CONFIG, policy, ops, threshold=3)
    for priv, _ in ops[:3]:
        genesis.add_signature(priv)
    assert genesis.is_valid()
    return genesis


def _rust_node(genesis=None, ops=None):
    """A FleetNode recording Rust-shaped leaves (leaf_shape
    "rust"), with its own checkpoint key."""
    ops = ops or _ops()
    genesis = genesis or _genesis(ops)
    ck_priv, ck_pub = _seed_key(0x42)
    node = FleetNode("sidecar-01", genesis, ck_priv, ck_pub)
    node.leaf_shape = "rust"
    fleet = Fleet(genesis)
    fleet.join(node)
    return fleet, node, genesis, ops


def _rust_decision(node, session, decision, breach, grace, tag,
                   entropy=3.0):
    return node._append_leaf({
        "event": "DECISION", "decision": decision, "breach": breach,
        "entropy": entropy, "grace": grace,
        "input_hash": _h(f"in:{tag}"), "output_hash": _h(f"out:{tag}"),
        "policy_fingerprint": POLICY, "measurement_space": "proxy",
        "session_id": session, "model": "mock-model-001",
    })


def _auditor(genesis):
    priv, pub = _seed_key(0x77)
    fleet = Fleet(genesis)
    return Auditor(priv, pub, genesis, fleet), priv, pub


# 1. The genesis manifest: the `genesis_to_dict` shape the Rust
#    sidecar validates at startup (same seeds, config and policy
#    as the Rust genesis tests; the live run is the cross-language
#    check that a Python-generated genesis passes Rust validation).
ops = _ops()
genesis = _genesis(ops)
gd = genesis_to_dict(genesis)
assert gd["fixed_point"] == FIXED_POINT
assert gd["config"] == CONFIG
assert gd["policy_fingerprint"] == POLICY
assert gd["threshold"] == 3 and len(gd["signatures"]) == 3
assert genesis_from_dict(gd).is_valid()
assert genesis_from_dict(json.loads(json.dumps(gd))).is_valid()
print("1. genesis manifest shape OK")

# 2. Rust-leaf spot check: DECISION leaves pass on their recorded
#    fields; a bad decision/breach pairing, a revocation leaf
#    without a suspect, and a bad activation leaf all fail.
fleet, node, genesis, ops = _rust_node()
s0 = _rust_decision(node, "s1", "ALLOW", None, 0, "clean-0")
s1 = _rust_decision(node, "s1", "FLAG", "HIGH_ENTROPY", 1, "flag-1")
s2 = _rust_decision(node, "s1", "DENY", "POLICY_BLOCK", 1, "block-1")
for s in (s0, s1, s2):
    ok, fails = fleet.inspect_leaf(node, s)
    assert ok, (s, fails)
bad = _rust_decision(node, "s1", "FLAG", None, 0, "bad-0")
ok, fails = fleet.inspect_leaf(node, bad)
assert not ok and any("not ALLOW" in f for f in fails), fails
rev = node._append_leaf({
    "event": "QUARANTINED", "decision": None, "breach": "QUORUM_REVOCATION",
    "policy_fingerprint": POLICY, "input_hash": "",
    "output_hash": base64.b64encode(bytes(32)).decode(),
    "attestations": 3, "needed": 3,
})
ok, fails = fleet.inspect_leaf(node, rev)
assert not ok and any("suspect_node_id" in f for f in fails), fails
rev2 = node._append_leaf({
    "event": "QUARANTINED", "decision": None, "breach": "QUORUM_REVOCATION",
    "policy_fingerprint": POLICY, "input_hash": "",
    "output_hash": base64.b64encode(bytes(32)).decode(),
    "attestations": 3, "needed": 3, "suspect_node_id": "a1" * 32,
})
ok, fails = fleet.inspect_leaf(node, rev2)
assert ok, fails
fork = node._append_leaf({
    "event": "QUARANTINED", "decision": None, "breach": "WITNESS_FORK",
    "policy_fingerprint": POLICY, "input_hash": "",
    "output_hash": base64.b64encode(bytes(32)).decode(),
    "source_node_id": "b2" * 32, "source_leaf_count": 5,
    "source_root": "c3" * 32, "witnessed_root": "d4" * 32,
    "local_leaf_count": 4,
})
ok, fails = fleet.inspect_leaf(node, fork)
assert ok, fails
fork_bad = node._append_leaf({
    "event": "QUARANTINED", "decision": None, "breach": "WITNESS_FORK",
    "policy_fingerprint": POLICY, "input_hash": "",
    "output_hash": base64.b64encode(bytes(32)).decode(),
    "source_node_id": "b2" * 32, "source_leaf_count": 5,
    "source_root": "zz" * 32, "witnessed_root": "d4" * 32,
    "local_leaf_count": 4,
})
ok, fails = fleet.inspect_leaf(node, fork_bad)
assert not ok and any("source_root" in f for f in fails), fails
act = node._append_leaf({
    "event": "SCOPE_PACK_ACTIVATED", "decision": None,
    "policy_fingerprint": POLICY, "input_hash": "",
    "output_hash": "zz" * 32, "timestamp": "2026-11-18T04:00:00Z",
})
ok, fails = fleet.inspect_leaf(node, act)
assert not ok and any("output_hash" in f for f in fails), fails
print("2. rust-leaf spot check OK")

# 3. Rust grace replay, per session: two interleaved sessions, a
#    trip + quarantine, a policy block, and an override that
#    releases a session and excuses one retry.
fleet, node, genesis, ops = _rust_node()
auditor, _apriv, _apub = _auditor(genesis)
# Session s1: five FLAGs (grace 1..5), a TRIP (grace 6), then a
# quarantined DENY (grace stays 6).
for i in range(1, 6):
    _rust_decision(node, "s1", "FLAG", "HIGH_ENTROPY", i, f"s1-flag-{i}")
trip = _rust_decision(node, "s1", "TRIP", "HIGH_ENTROPY", 6, "s1-trip")
_rust_decision(node, "s1", "DENY", "SESSION_QUARANTINED", 6, "s1-q")
# Session s2 (interleaved): clean, FLAG, clean, POLICY_BLOCK.
_rust_decision(node, "s2", "ALLOW", None, 0, "s2-clean-0")
_rust_decision(node, "s2", "FLAG", "LOW_ENTROPY", 1, "s2-flag-1")
_rust_decision(node, "s2", "ALLOW", None, 0, "s2-clean-1")
_rust_decision(node, "s2", "DENY", "POLICY_BLOCK", 0, "s2-block")
ok, fails = auditor.validate_grace_sequence(node)
assert ok, fails
# A tampered grace value fails the replay.
node.leaves[2]["grace"] = 9
ok, fails = auditor.validate_grace_sequence(node)
assert not ok and any("grace 9" in f for f in fails), fails
node.leaves[2]["grace"] = 3
ok, fails = auditor.validate_grace_sequence(node)
assert ok, fails
print("3. rust grace replay (per session) OK")

# 4. Full cold replay of a Rust-shaped package: scope pack +
#    activation leaf, a SCOPE_GATE leaf, an override + excused
#    retry, two sessions. Deterministic certificates.
fleet, node, genesis, ops = _rust_node()
officer_priv, officer_pub = _seed_key(0x4F)
officer_b64 = base64.b64encode(officer_pub).decode()
registry = OfficerRegistry()
registry.register_officer("officer-1", officer_pub, at=0.0)
manager = OverrideManager(registry)
pubs_b64 = sorted(base64.b64encode(p).decode() for _, p in ops)
rules = {"version": 1, "default_action": "DENY",
         "profiles": [{
             "profile_id": "live", "client_fp": ["fp-live"],
             "scope_class": "NON_CRITICAL",
             "allowed_endpoints": ["/v1/chat/completions"],
             "allowed_models": ["mock-model-001"],
             "require_declared_use": False,
             "allowed_uses": [], "forbidden_uses": [],
             "on_model_mismatch": "DENY",
             "oversight_role": "process_sme"}]}
scope_pack = build_scope_pack(pubs_b64, rules)
for priv, _ in ops[:3]:
    scope_pack = sign_pack(scope_pack, priv)
fp = pack_fingerprint(scope_pack)
act_seq = node._append_leaf({
    "event": "SCOPE_PACK_ACTIVATED", "decision": None,
    "policy_fingerprint": POLICY, "input_hash": "",
    "output_hash": fp, "timestamp": "2026-11-18T04:00:00Z",
})
node.scope_pack_history = [(act_seq, fp)]
node.scope_pack_fingerprint = fp
# A scope denial under the pack.
node._append_leaf({
    "event": "SCOPE_GATE", "decision": "DENY", "breach": "SCOPE_MODEL_NOT_ALLOWED",
    "input_hash": _h("in:scope-0"), "output_hash": "",
    "policy_fingerprint": POLICY, "measurement_space": "proxy",
    "session_id": "s-scope", "scope_class": "NON_CRITICAL",
    "scope_profile": "live", "scope_pack_fingerprint": fp,
    "model": "unapproved-model-999",
})
# Session s1: FLAG, then the overridden breach, then the
# excused retry (ALLOW, breach OVERRIDDEN:HIGH_ENTROPY).
_rust_decision(node, "s1", "FLAG", "HIGH_ENTROPY", 1, "s1-flag")
target_seq = node.leaves[-1]["seq"]
target_hash = leaf_hash(canonical_bytes(node.leaves[-1])).hex()
in_hash = node.leaves[-1]["input_hash"]
out_hash = node.leaves[-1]["output_hash"]
payload = manager.create_override_payload(
    "officer-1", officer_priv, target_hash, in_hash, out_hash,
    "HIGH_ENTROPY", "retry is safe: the entropy spike was a quoted log line",
    now=time.time())
ov_seq = node._append_leaf({
    "event": "HUMAN_OVERRIDE", "decision": "OVERRIDE",
    "policy_fingerprint": POLICY, "measurement_space": "proxy",
    "session_id": "s1", "entropy": 0.0, "words": 0, "grace": 0,
    "breach": None, "override": payload,
})
# The retry replays the overridden input, so it carries the
# target leaf's input_hash (that is how the exemption matches).
node._append_leaf({
    "event": "DECISION", "decision": "ALLOW",
    "breach": "OVERRIDDEN:HIGH_ENTROPY", "entropy": 3.0, "grace": 0,
    "input_hash": in_hash, "output_hash": _h("out:s1-retry"),
    "policy_fingerprint": POLICY, "measurement_space": "proxy",
    "session_id": "s1", "model": "mock-model-001",
})
_rust_decision(node, "s1", "ALLOW", None, 0, "s1-clean")
node.checkpoint(force=True)
pkg = build_audit_package(node, scope_pack=scope_pack,
                          officer_pubkeys_b64={"officer-1": officer_b64})
pkg["leaf_shape"] = "rust"
# The Rust export carries the fleet peers as attester
# pubkeys with role "peer" (Item 7): the replay must
# accept the role, not crash on it.
_, peer_pub = _seed_key(0x51)
pkg["attester_pubkeys_b64"] = {
    "a1" * 32: {"pubkey_b64": base64.b64encode(peer_pub).decode(),
                "role": "peer"}}
aud_priv, aud_pub = _seed_key(0x77)
rep1 = replay_audit_package(pkg, aud_priv, aud_pub)
assert rep1.passed, rep1.failures
assert rep1.leaf_shape == "rust"
assert rep1.checks["scope_gate"] == "pass", rep1.checks
assert rep1.checks["human_overrides"] == "pass", rep1.checks
assert rep1.checks["grace_sequence"] == "pass", rep1.checks
assert rep1.checks["spot_check"] == "pass", rep1.checks
assert "Rust sidecar records" in rep1.certificate["scope"], rep1.certificate["scope"]
rep2 = replay_audit_package(pkg, aud_priv, aud_pub)
assert rep1.certificate == rep2.certificate
assert verify_certificate(rep1.certificate, aud_pub)
print("4. rust package replay OK; checks:", rep1.checks)
print("   scope:", rep1.certificate["scope"][-220:])

# 5. The genesis override contract: a package with no genesis
#    replays with the verifier's copy, refuses a different one,
#    and refuses with neither.
pkg_nogen = dict(pkg)
pkg_nogen["genesis"] = None
rep3 = replay_audit_package(pkg_nogen, aud_priv, aud_pub,
                            genesis=genesis_to_dict(genesis))
assert rep3.passed, rep3.failures
other = _genesis(ops, policy="other-policy")
try:
    replay_audit_package(pkg, aud_priv, aud_pub,
                         genesis=genesis_to_dict(other))
    raise AssertionError("mismatched genesis was accepted")
except ValueError as e:
    assert "differs from the supplied genesis" in str(e), e
try:
    replay_audit_package(pkg_nogen, aud_priv, aud_pub)
    raise AssertionError("genesis-less package was accepted")
except ValueError as e:
    assert "no genesis manifest" in str(e), e
print("5. genesis override contract OK")

print("ALL EXPORT TESTS OK")
