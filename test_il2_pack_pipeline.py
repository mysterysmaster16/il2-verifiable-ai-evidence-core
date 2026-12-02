#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Roadmap 9 D1+D2: the pack pipeline (signed distribution +
hot reload). The Rust side (staging, activation, gossip,
sweep, export) is covered by the Rust pack tests; this suite
covers the Python half and the cross-language contract:
staging verification + foreign operator-set refusal,
effective_from enforcement, the activation boundary +
policy_history, session pack pinning, and the auditor's
pack_at across a mid-life activation.

A note on what is NOT tested here: the Rust activator
refusing an early activation (live check) is a Rust test
(pack_activation_rejects_future_effective_from); this suite
covers the auditor half -- a node that DID activate early
fails Step 16.
"""
import copy
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from il2_auditor import Auditor, audit_pack_pipeline
from il2_fleet import Fleet, FleetNode, create_genesis
from il2_jurisdiction import (
    PackError, PackRegistry, build_eu_pack, build_iso42001_pack,
    build_scope_pack, load_scope_pack, pack_fingerprint, sign_pack,
)
from keys import generate_ed25519_keypair
from test_il2_auditor import _auditor, _setup, _workload

FIXED_POINT = [0.10] * 8
CONFIG = {
    "k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
    "epoch_size": 5, "trust_threshold": 0.50,
}
BASE_FP = "unregistered"
TS_AFTER = "2026-11-10T00:00:00Z"   # after effective_from 2026-11-09
TS_EARLY = "2026-11-08T00:00:00Z"   # before effective_from 2026-11-09


# ----------------------------------------------------------------
# helpers
# ----------------------------------------------------------------
def _operators(n=5):
    return [generate_ed25519_keypair() for _ in range(n)]


def _pubs_b64(operators):
    import base64
    return [base64.b64encode(pub).decode("ascii") for _priv, pub in operators]


def _raw_pubs(operators):
    return [pub for _priv, pub in operators]


def _signed_pack(operators, n_sign=3, effective_from="2026-11-09",
                 version="1.0.0"):
    """A scope pack signed by the first n_sign operators."""
    pack = build_scope_pack(
        _pubs_b64(operators), _rules(), version=version,
        effective_from=effective_from)
    pubs = _pubs_b64(operators)
    for i in range(n_sign):
        pack = sign_pack(pack, operators[i][0])
    return pack


def _rules():
    """The scope fixture (two profiles, cred-pharma-001 /
    cred-bank-001, default DENY), inlined in this staged copy so
    the suite runs standalone without importing test_il2_scope.py
    (a prototype suite, not distributed with the core).
    CORE-TREE NOTE (staged core only): this is a verbatim copy of
    test_il2_scope.py:make_rules() from the live tree; the live-tree
    copy is untouched."""
    from il2_scope import client_fingerprint
    PHARMA, BANK = "cred-pharma-001", "cred-bank-001"
    CHAT = "/v1/chat/completions"
    return {"scope_gate": {
        "version": 1, "default_action": "DENY",
        "profiles": [
            {"profile_id": "pharma-qa-doc-assistant",
             "client_fp": [client_fingerprint(PHARMA)],
             "scope_class": "NON_CRITICAL",
             "allowed_endpoints": [CHAT],
             "allowed_models": ["model-a"],
             "require_declared_use": True,
             "allowed_uses": ["sop_drafting", "document_search"],
             "forbidden_uses": ["batch_release", "process_control"],
             "on_model_mismatch": "DENY",
             "oversight_role": "process_sme"},
            {"profile_id": "bank-customer-faq",
             "client_fp": [client_fingerprint(BANK)],
             "scope_class": "NON_CRITICAL",
             "allowed_endpoints": [CHAT],
             "allowed_models": ["model-a"],
             "require_declared_use": False,
             "allowed_uses": ["faq_answering"],
             "forbidden_uses": ["credit_decision"],
             "on_model_mismatch": "FLAG",
             "oversight_role": "risk_officer"},
        ]}}


def _rust_leaf(seq, event, decision, fp, **kw):
    """A minimal Rust-shaped leaf (no k/epsilon/distance --
    the Rust governor never records them)."""
    leaf = {
        "seq": seq, "node_id": "node-00",
        "session_id": kw.pop("session_id", "sess-a"),
        "event": event, "decision": decision, "breach": None,
        "input_hash": kw.pop("input_hash", "0" * 64),
        "output_hash": kw.pop("output_hash", ""),
        "entropy": 0.1, "words": 4, "grace": 0,
        "policy_fingerprint": fp, "model": "m1",
        "timestamp": TS_AFTER, "measurement_space": "proxy",
    }
    leaf.update(kw)
    return leaf


def _rust_timeline(pack_fp, folded, early=False):
    """A synthetic Rust spine: seq 0 a decision leaf under
    the base fingerprint, seq 1 PACK_STAGED, seq 2
    PACK_ACTIVATED, seq 3 a pinned session's leaf under the
    OLD fingerprint, seq 4 a new session's leaf under the
    folded fingerprint. Returns (leaves, policy_history,
    scope_pack_history)."""
    ts = TS_EARLY if early else TS_AFTER
    leaves = [
        _rust_leaf(0, "DECISION", "ALLOW", BASE_FP),
        _rust_leaf(1, "PACK_STAGED", "PACK_STAGED", BASE_FP,
                   output_hash=pack_fp, pack_fingerprint=pack_fp,
                   pack_id="il2-scope-gate", pack_version="1.0.0",
                   effective_from="2026-11-09", staged_by="sidecar-01"),
        _rust_leaf(2, "PACK_ACTIVATED", "PACK_ACTIVATED", folded,
                   input_hash="", output_hash=pack_fp,
                   pack_fingerprint=pack_fp, pack_id="il2-scope-gate",
                   pack_version="1.0.0", effective_from="2026-11-09",
                   timestamp=ts),
        _rust_leaf(3, "DECISION", "ALLOW", BASE_FP),
        _rust_leaf(4, "DECISION", "ALLOW", folded, session_id="sess-b"),
    ]
    return (leaves,
            [[0, BASE_FP], [2, folded]],
            [[2, pack_fp]])


def _rust_node(leaves, policy_history, scope_pack_history):
    """A FleetNode standing in for a Rust node (leaf_shape
    'rust') so inspect_leaf exercises the Rust branches.
    Leaves are appended through _append_leaf, which maintains
    the Merkle hashes inspect_leaf verifies first."""
    ops = _operators()
    genesis = create_genesis(FIXED_POINT, CONFIG, "policy-v1", ops, 3)
    for priv, _ in ops[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis)
    priv, pub = generate_ed25519_keypair()
    node = FleetNode("node-00", genesis, priv, pub)
    node.leaf_shape = "rust"
    for leaf in leaves:
        node._append_leaf(leaf)
    node.policy_history = policy_history
    node.scope_pack_history = scope_pack_history
    return fleet, node


# ----------------------------------------------------------------
# 1 -- staging verification + foreign operator-set refusal
# ----------------------------------------------------------------
def section1():
    ops = _operators()
    raw = _raw_pubs(ops)

    pack = _signed_pack(ops)
    _gate, fp = load_scope_pack(pack, raw, 3)
    assert fp == pack_fingerprint(pack), (fp, pack_fingerprint(pack))
    reg = PackRegistry()
    assert reg.register(pack, raw, 3) == fp

    # Below quorum: 2 of 5 signatures is not enough.
    pack2 = _signed_pack(ops, n_sign=2)
    for fn in (lambda: load_scope_pack(pack2, raw, 3),
               lambda: PackRegistry().register(pack2, raw, 3)):
        try:
            fn()
        except PackError:
            pass
        else:
            raise AssertionError("2-of-5 pack verified")

    # A pack whose operator set is foreign to the node is
    # refused at staging -- it cannot smuggle its own quorum.
    outsiders = _operators()
    foreign = _signed_pack(outsiders)
    for fn in (lambda: load_scope_pack(foreign, raw, 3),
               lambda: PackRegistry().register(foreign, raw, 3)):
        try:
            fn()
        except PackError as e:
            assert "operator" in str(e).lower(), e
        else:
            raise AssertionError("foreign-operator pack verified")

    # Tampering with the rules after signing breaks quorum.
    tampered = copy.deepcopy(pack)
    tampered["scope_gate"]["default_action"] = "ALLOW"
    try:
        load_scope_pack(tampered, raw, 3)
    except PackError:
        pass
    else:
        raise AssertionError("tampered pack verified")

    print("1 staging verification + foreign operator-set refusal: OK")


# ----------------------------------------------------------------
# 2 -- effective_from enforcement (auditor half of Step 16)
# ----------------------------------------------------------------
def section2():
    ops = _operators()
    raw = _raw_pubs(ops)
    pack = _signed_pack(ops)
    fp = pack_fingerprint(pack)
    folded = BASE_FP + "+scope:" + fp[:16]

    leaves, ph, sh = _rust_timeline(fp, folded)
    r16 = audit_pack_pipeline(leaves, ph, sh, pack, raw, 3, "rust")
    assert r16["status"] == "pass", r16["failures"]
    assert r16["activations"] == 1 and r16["verified_seqs"] == [2], r16

    # A node that activated BEFORE the pack's effective_from
    # fails Step 16 (the Rust activator refuses this; the
    # auditor is the second line of defence).
    early, _, _ = _rust_timeline(fp, folded, early=True)
    r16 = audit_pack_pipeline(early, ph, sh, pack, raw, 3, "rust")
    assert r16["status"] == "fail" and any(
        "before its effective_from" in f for f in r16["failures"]), r16

    # An activation exactly at effective_from passes.
    on_time = copy.deepcopy(leaves)
    on_time[2]["timestamp"] = "2026-11-09T00:00:00Z"
    r16 = audit_pack_pipeline(on_time, ph, sh, pack, raw, 3, "rust")
    assert r16["status"] == "pass", r16["failures"]

    print("2 effective_from enforcement (auditor half): OK")


# ----------------------------------------------------------------
# 3 -- activation boundary + policy_history
# ----------------------------------------------------------------
def section3():
    ops = _operators()
    raw = _raw_pubs(ops)
    pack = _signed_pack(ops)
    fp = pack_fingerprint(pack)
    folded = BASE_FP + "+scope:" + fp[:16]

    # PackRegistry.pack_at across a mid-life activation.
    reg = PackRegistry()
    reg.register(pack, raw, 3)
    assert reg.pack_at(9, "scope") is None
    assert reg.pack_at(10, "scope") is None  # registered, not activated
    reg.activate(fp, 10)
    assert reg.pack_at(9, "scope") is None
    assert pack_fingerprint(reg.pack_at(10, "scope")) == fp
    assert pack_fingerprint(reg.pack_at(50, "scope")) == fp
    assert reg.fingerprint_at(10, "scope") == fp
    # A scope pack is not a jurisdiction pack.
    assert reg.pack_at(50, "jurisdiction") is None
    try:
        reg.activate(fp, 5)  # activations strictly increase
    except PackError:
        pass
    else:
        raise AssertionError("out-of-order activation accepted")

    # A historical activation recorded without contents.
    reg2 = PackRegistry()
    reg2.register(pack, raw, 3)
    reg2.record_activation(fp, 7, "scope")
    assert reg2.activation_fingerprint_at(6, "scope") is None
    assert reg2.activation_fingerprint_at(7, "scope") == fp

    # The synthetic Rust timeline passes Step 16; tampering
    # either history fails it.
    leaves, ph, sh = _rust_timeline(fp, folded)
    r16 = audit_pack_pipeline(leaves, ph, sh, pack, raw, 3, "rust")
    assert r16["status"] == "pass", r16["failures"]

    bad_ph = [[0, BASE_FP], [3, folded]]  # wrong seq
    r16 = audit_pack_pipeline(leaves, bad_ph, sh, pack, raw, 3, "rust")
    assert r16["status"] == "fail", "tampered policy_history passed"

    bad_sh = [[2, "0" * 64]]  # no activation leaf has this fp
    r16 = audit_pack_pipeline(leaves, ph, bad_sh, pack, raw, 3, "rust")
    assert r16["status"] == "fail", "tampered scope_pack_history passed"

    # A Python node's own activation boundary: the scope
    # pack is in force from its activation leaf on, and the
    # policy fingerprint (unfolded in the Python model) is
    # unchanged by it.
    fleet, genesis = _setup()
    node = fleet.nodes["node-00"]
    _workload(fleet, steps=2)
    act_seq = node.activate_scope_pack(fp)
    _workload(fleet, steps=2)
    assert node._scope_pack_at(act_seq - 1) is None
    assert node._scope_pack_at(act_seq) == fp
    assert node._scope_pack_at(act_seq + 5) == fp
    assert all(node._policy_at(s) == "policy-v1"
               for s in range(len(node.leaves)))

    print("3 activation boundary + policy_history: OK")


# ----------------------------------------------------------------
# 4 -- session pack pinning
# ----------------------------------------------------------------
def section4():
    ops = _operators()
    raw = _raw_pubs(ops)
    pack = _signed_pack(ops)
    fp = pack_fingerprint(pack)
    folded = BASE_FP + "+scope:" + fp[:16]
    leaves, ph, sh = _rust_timeline(fp, folded)
    fleet, node = _rust_node(leaves, ph, sh)

    # The pinned session's post-activation leaf carries the
    # OLD fingerprint and still passes: the fingerprint was
    # in force at or before its seq. So does a new session's
    # leaf under the folded fingerprint.
    for seq in (0, 3, 4):
        ok, failures = fleet.inspect_leaf(node, seq)
        assert ok, (seq, failures)
    assert node._policy_fps_at(3) == {BASE_FP, folded}
    assert node._scope_pack_fps_at(4) == {fp}

    # A leaf carrying a fingerprint that was never activated
    # still fails.
    tampered = copy.deepcopy(leaves)
    tampered[3] = dict(tampered[3], policy_fingerprint="f" * 64)
    fleet2, node2 = _rust_node(tampered, ph, sh)
    ok, failures = fleet2.inspect_leaf(node2, 3)
    assert not ok and any("not a pack fingerprint" in f
                          for f in failures), failures

    # The scope binding is pinning-aware too: a scope leaf
    # after the activation binds the activated pack.
    gate = _rust_leaf(5, "SCOPE_GATE", "DENY", folded,
                      session_id="sess-b", breach="SCOPE_UNREGISTERED_CLIENT",
                      scope_pack_fingerprint=fp, scope_profile=None,
                      scope_class="NON_CRITICAL",
                      input_hash=hashlib.sha256(b"in").hexdigest(),
                      output_hash="")
    leaves5 = leaves + [gate]
    fleet3, node3 = _rust_node(
        leaves5, ph + [[5, folded]], sh)
    ok, failures = fleet3.inspect_leaf(node3, 5)
    assert ok, failures

    # Bound to a pack that was never activated: fails.
    bad = dict(gate, scope_pack_fingerprint="0" * 64)
    fleet4, node4 = _rust_node(leaves + [bad], ph, sh)
    ok, failures = fleet4.inspect_leaf(node4, 5)
    assert not ok and any("not in force" in f for f in failures), failures

    # Bound to nothing while a pack is active: fails.
    none_bound = dict(gate)
    del none_bound["scope_pack_fingerprint"]
    fleet5, node5 = _rust_node(leaves + [none_bound], ph, sh)
    ok, failures = fleet5.inspect_leaf(node5, 5)
    assert not ok and any("names none" in f for f in failures), failures

    print("4 session pack pinning: OK")


# ----------------------------------------------------------------
# 5 -- auditor pack_at across a mid-life activation (full audit)
# ----------------------------------------------------------------
def section5():
    # Local setup (not _setup): the pack must be signed by the
    # GENESIS operators, so their private keys are needed.
    ops = _operators()
    genesis = create_genesis(FIXED_POINT, CONFIG, "policy-v1", ops, 3)
    for priv, _ in ops[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis)
    for i in range(5):
        priv, pub = generate_ed25519_keypair()
        fleet.join(FleetNode(f"node-{i:02d}", genesis, priv, pub))
    node = fleet.nodes["node-00"]
    # Build the pack against the genesis operators so the
    # auditor's quorum check passes.
    gen_pubs = _pubs_b64(ops)
    raw_pack = build_scope_pack(gen_pubs, _rules(), version="1.0.0",
                                effective_from="2026-11-09")
    for priv, _ in ops[:3]:
        raw_pack = sign_pack(raw_pack, priv)
    fp = pack_fingerprint(raw_pack)
    _gate, loaded_fp = load_scope_pack(raw_pack, _raw_pubs(ops), 3)
    assert loaded_fp == fp

    _workload(fleet, steps=3)
    node.activate_scope_pack(fp)
    _workload(fleet, steps=3)
    fleet.gossip_round()
    auditor, _ = _auditor(fleet, genesis)
    report = auditor.audit("node-00", scope_pack=raw_pack)
    assert report.passed, report.failures
    assert report.checks["pack_pipeline"] == "pass", report.checks
    assert report.checks["scope_gate"] == "pass", report.checks
    assert report.pack_pipeline_activations == 1, report.pack_pipeline_activations
    assert report.pack_pipeline_verified_seqs, report.pack_pipeline_verified_seqs

    # The same spine audited against a DIFFERENT pack (never
    # activated by the node) fails both scope_gate and
    # pack_pipeline.
    other = _signed_pack(_operators())
    report2 = _auditor(fleet, genesis)[0].audit("node-00", scope_pack=other)
    assert not report2.passed, "foreign-pack audit passed"
    assert report2.checks["scope_gate"] == "fail", report2.checks
    assert report2.checks["pack_pipeline"] == "fail", report2.checks

    # No pack at all: the step skips, it does not fail.
    fleet2, genesis2 = _setup()
    _workload(fleet2, steps=3)
    fleet2.gossip_round()
    report3 = _auditor(fleet2, genesis2)[0].audit("node-00")
    assert report3.passed, report3.failures
    assert report3.checks["pack_pipeline"] == "skip", report3.checks

    print("5 auditor pack_at across a mid-life activation: OK")


# ----------------------------------------------------------------
# 6 -- jurisdiction packs through the same pipeline (D5)
# ----------------------------------------------------------------
def _signed_jurisdiction_pack(operators, builder, n_sign=3, version=None):
    """A jurisdiction pack signed by the first n_sign operators.
    A version override is applied BEFORE signing (signatures
    cover the canonical bytes, version included)."""
    pack = builder(_pubs_b64(operators))
    if version is not None:
        pack = dict(pack, version=version)
    for i in range(n_sign):
        pack = sign_pack(pack, operators[i][0])
    return pack


def _rust_jur_timeline(jur_fp, early=False):
    """A synthetic Rust spine with a jurisdiction activation
    only: seq 0 DECISION under BASE_FP, seq 1 PACK_STAGED
    (jurisdiction), seq 2 PACK_ACTIVATED (jurisdiction -- the
    folded policy fingerprint is UNCHANGED, the scope gate
    did not move), seq 3 DECISION under BASE_FP. Returns
    (leaves, policy_history, jurisdiction_pack_history)."""
    ts = TS_EARLY if early else TS_AFTER
    leaves = [
        _rust_leaf(0, "DECISION", "ALLOW", BASE_FP),
        _rust_leaf(1, "PACK_STAGED", "PACK_STAGED", BASE_FP,
                   output_hash=jur_fp, pack_fingerprint=jur_fp,
                   pack_id="eu-ai-act", pack_version="1.1.0",
                   pack_kind="jurisdiction",
                   effective_from="2026-11-09", staged_by="sidecar-01"),
        _rust_leaf(2, "PACK_ACTIVATED", "PACK_ACTIVATED", BASE_FP,
                   input_hash="", output_hash=jur_fp,
                   pack_fingerprint=jur_fp, pack_id="eu-ai-act",
                   pack_version="1.1.0", pack_kind="jurisdiction",
                   effective_from="2026-11-09", timestamp=ts),
        _rust_leaf(3, "DECISION", "ALLOW", BASE_FP),
    ]
    return leaves, [[0, BASE_FP], [2, BASE_FP]], [[2, "eu-ai-act", jur_fp]]


def _rust_mixed_timeline(scope_fp, folded, jur_fp):
    """Scope activation at seq 2, jurisdiction activation at
    seq 5: the two timelines must not move each other. Returns
    (leaves, policy_history, scope_pack_history,
    jurisdiction_pack_history)."""
    leaves = [
        _rust_leaf(0, "DECISION", "ALLOW", BASE_FP),
        _rust_leaf(1, "PACK_STAGED", "PACK_STAGED", BASE_FP,
                   output_hash=scope_fp, pack_fingerprint=scope_fp,
                   pack_id="il2-scope-gate", pack_version="1.0.0",
                   effective_from="2026-11-09", staged_by="sidecar-01"),
        _rust_leaf(2, "PACK_ACTIVATED", "PACK_ACTIVATED", folded,
                   input_hash="", output_hash=scope_fp,
                   pack_fingerprint=scope_fp, pack_id="il2-scope-gate",
                   pack_version="1.0.0", effective_from="2026-11-09"),
        _rust_leaf(3, "DECISION", "ALLOW", folded),
        _rust_leaf(4, "PACK_STAGED", "PACK_STAGED", folded,
                   output_hash=jur_fp, pack_fingerprint=jur_fp,
                   pack_id="eu-ai-act", pack_version="1.1.0",
                   pack_kind="jurisdiction",
                   effective_from="2026-11-09", staged_by="sidecar-01"),
        _rust_leaf(5, "PACK_ACTIVATED", "PACK_ACTIVATED", folded,
                   input_hash="", output_hash=jur_fp,
                   pack_fingerprint=jur_fp, pack_id="eu-ai-act",
                   pack_version="1.1.0", pack_kind="jurisdiction",
                   effective_from="2026-11-09"),
        _rust_leaf(6, "DECISION", "ALLOW", folded),
    ]
    return (leaves,
            [[0, BASE_FP], [2, folded], [5, folded]],
            [[2, scope_fp]],
            [[5, "eu-ai-act", jur_fp]])


def section6():
    ops = _operators()
    raw = _raw_pubs(ops)
    eu = _signed_jurisdiction_pack(ops, build_eu_pack)
    eu_fp = pack_fingerprint(eu)
    checks = {"epoch_trust": "pass", "spot_check": "pass",
              "grace_sequence": "pass", "human_overrides": "pass"}

    # 6a -- direct: a jurisdiction activation verifies end to
    # end, the EU articles are evaluated over the leaf range
    # it governs, and the scope timeline is untouched.
    leaves, ph, jh = _rust_jur_timeline(eu_fp)
    r = audit_pack_pipeline(leaves, ph, [], None, raw, 3, "rust",
                            jurisdiction_pack_history=jh,
                            jurisdiction_packs={"eu-ai-act": eu},
                            checks=checks)
    assert r["status"] == "pass", r
    assert r["activations"] == 0, r          # no scope activation
    assert r["jurisdiction_activations"] == 1, r
    assert r["jurisdiction_verified_seqs"] == [2], r
    assert r["jurisdiction_status"] == "pass", r
    v = r["jurisdiction_verdicts"]["eu-ai-act"]
    assert v["pack_version"] == "1.1.0", v
    assert v["pack_fingerprint"] == eu_fp, v
    assert v["ranges_evaluated"] == 1, v
    assert v["articles"]["12"]["verdict"] == "pass", v["articles"]
    # Art. 50 needs a MARKED event in range; there is none,
    # so it is a gap, not a failure.
    assert v["articles"]["50"]["verdict"] == "gap", v["articles"]

    # 6b -- the same range against a STALE pack (v2 supplied,
    # v1 activated) fails; a pack never activated fails; a
    # pack signed by foreign operators fails; a tampered
    # history fails; an activation before effective_from
    # fails.
    eu_v2 = _signed_jurisdiction_pack(ops, build_eu_pack, version="1.2.0")
    r = audit_pack_pipeline(leaves, ph, [], None, raw, 3, "rust",
                            jurisdiction_pack_history=jh,
                            jurisdiction_packs={"eu-ai-act": eu_v2},
                            checks=checks)
    assert r["status"] == "fail", r
    assert r["jurisdiction_status"] == "fail", r
    iso = _signed_jurisdiction_pack(ops, build_iso42001_pack)
    r = audit_pack_pipeline(leaves, ph, [], None, raw, 3, "rust",
                            jurisdiction_pack_history=jh,
                            jurisdiction_packs={"iso-iec-42001": iso},
                            checks=checks)
    assert r["status"] == "fail", r
    assert any("never activated" in f for f in r["failures"]), r
    foreign = _signed_jurisdiction_pack(_operators(), build_eu_pack)
    r = audit_pack_pipeline(leaves, ph, [], None, raw, 3, "rust",
                            jurisdiction_pack_history=jh,
                            jurisdiction_packs={"eu-ai-act": foreign},
                            checks=checks)
    assert r["status"] == "fail", r
    r = audit_pack_pipeline(leaves, ph, [], None, raw, 3, "rust",
                            jurisdiction_pack_history=[
                                [2, "eu-ai-act", "0" * 64]],
                            jurisdiction_packs={"eu-ai-act": eu},
                            checks=checks)
    assert r["status"] == "fail", r
    leaves_early, ph_early, jh_early = _rust_jur_timeline(eu_fp, early=True)
    r = audit_pack_pipeline(leaves_early, ph_early, [], None, raw, 3,
                            "rust", jurisdiction_pack_history=jh_early,
                            jurisdiction_packs={"eu-ai-act": eu},
                            checks=checks)
    assert r["status"] == "fail", r

    # 6c -- mixed timeline: scope at seq 2, jurisdiction at
    # seq 5; each verified seq lands on its own timeline and
    # neither moves the other.
    scope_pack = _signed_pack(ops)
    scope_fp = pack_fingerprint(scope_pack)
    folded = "folded-scope-fp"
    leaves, ph, sh, jh = _rust_mixed_timeline(scope_fp, folded, eu_fp)
    r = audit_pack_pipeline(leaves, ph, sh, scope_pack, raw, 3, "rust",
                            jurisdiction_pack_history=jh,
                            jurisdiction_packs={"eu-ai-act": eu},
                            checks=checks)
    assert r["status"] == "pass", r
    assert r["verified_seqs"] == [2], r
    assert r["jurisdiction_verified_seqs"] == [5], r
    assert r["jurisdiction_verdicts"]["eu-ai-act"]["ranges_evaluated"] == 1

    # Registry independence: pack_at/packs_at per (kind,
    # pack_id) -- the scope activation does not appear in
    # the jurisdiction timeline and vice versa.
    reg = PackRegistry()
    reg.register(scope_pack, raw, 3)
    reg.register(eu, raw, 3)
    reg.record_activation(scope_fp, 2, "scope", "il2-scope-gate")
    reg.record_activation(eu_fp, 5, "jurisdiction", "eu-ai-act")
    assert reg.pack_at(3, "scope", "il2-scope-gate") is scope_pack
    assert reg.pack_at(3, "jurisdiction", "eu-ai-act") is None
    assert reg.pack_at(6, "jurisdiction", "eu-ai-act") is eu
    assert reg.pack_at(6, "scope", "il2-scope-gate") is scope_pack
    assert reg.packs_at(6, "jurisdiction") == {"eu-ai-act": eu}
    assert reg.activation_fingerprint_at(
        6, "jurisdiction", "eu-ai-act") == eu_fp
    assert reg.activation_fingerprint_at(
        3, "jurisdiction", "eu-ai-act") is None

    # 6d -- full audit: a Python node activates the EU pack
    # mid-life and then a scope pack; the auditor passes, the
    # certificate names the jurisdiction pack, and a stale
    # pack in the export fails the audit.
    ops2 = _operators()
    genesis = create_genesis(FIXED_POINT, CONFIG, "policy-v1", ops2, 3)
    for priv, _ in ops2[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis)
    for i in range(5):
        priv, pub = generate_ed25519_keypair()
        fleet.join(FleetNode(f"node-{i:02d}", genesis, priv, pub))
    node = fleet.nodes["node-00"]
    gen_pubs = _pubs_b64(ops2)
    eu2 = build_eu_pack(gen_pubs)
    for priv, _ in ops2[:3]:
        eu2 = sign_pack(eu2, priv)
    eu2_fp = pack_fingerprint(eu2)
    scope2 = build_scope_pack(gen_pubs, _rules(), version="1.0.0",
                              effective_from="2026-11-09")
    for priv, _ in ops2[:3]:
        scope2 = sign_pack(scope2, priv)
    scope2_fp = pack_fingerprint(scope2)
    _workload(fleet, steps=3)
    node.activate_jurisdiction_pack(eu2_fp, "eu-ai-act", "1.1.0",
                                    effective_from="2026-11-09")
    node.jurisdiction_packs["eu-ai-act"] = eu2
    _workload(fleet, steps=3)
    node.activate_scope_pack(scope2_fp)
    _workload(fleet, steps=3)
    fleet.gossip_round()
    auditor, auditor_pub = _auditor(fleet, genesis)
    report = auditor.audit("node-00", scope_pack=scope2)
    assert report.passed, report.failures
    assert report.checks["pack_pipeline"] == "pass", report.checks
    assert report.checks["jurisdiction_packs"] == "pass", report.checks
    assert report.pack_pipeline_activations == 1, report.pack_pipeline_activations
    v = report.jurisdiction_pack_verdicts["eu-ai-act"]
    assert v["pack_fingerprint"] == eu2_fp, v
    assert "eu-ai-act v1.1.0" in report.certificate["scope"], report.certificate["scope"]
    # Stale pack: the export now carries a v2 pack the node
    # never activated -- the audit must fail.
    eu2_v2 = dict(build_eu_pack(gen_pubs), version="1.2.0")
    for priv, _ in ops2[:3]:
        eu2_v2 = sign_pack(eu2_v2, priv)
    node.jurisdiction_packs["eu-ai-act"] = eu2_v2
    report2 = auditor.audit("node-00", scope_pack=scope2)
    assert not report2.passed, "stale-pack audit passed"
    assert report2.checks["jurisdiction_packs"] == "fail", report2.checks
    node.jurisdiction_packs["eu-ai-act"] = eu2

    # 6e -- the export carries the jurisdiction pack set and
    # a cold replay of it reaches the same verdicts (two
    # verifiers, same spine, same export, same verdicts).
    from il2_auditor import build_audit_package, replay_audit_package
    pkg = build_audit_package(node, fleet, scope_pack=scope2)
    assert pkg["jurisdiction_pack_history"], pkg.keys()
    assert pkg["jurisdiction_packs"]["eu-ai-act"]["pack_id"] == "eu-ai-act"
    cold = replay_audit_package(pkg, auditor._priv, auditor_pub,
                                genesis=genesis)
    assert cold.passed, cold.failures
    assert cold.checks["jurisdiction_packs"] == "pass", cold.checks
    assert cold.jurisdiction_pack_verdicts["eu-ai-act"]["pack_fingerprint"] == eu2_fp

    print("6 jurisdiction packs through the pipeline: OK")


if __name__ == "__main__":
    section1()
    section2()
    section3()
    section4()
    section5()
    section6()
    print("\nALL PACK PIPELINE ASSERTIONS OK")
