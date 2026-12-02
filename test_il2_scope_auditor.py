# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Auditor acceptance of SCOPE_GATE leaves: a gated ledger must
audit clean, and a malformed scope leaf must fail inspection.

Run: python3 test_il2_scope_auditor.py
"""

import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from il2_auditor import Auditor, verify_certificate  # noqa: E402
from il2_fleet import (Fleet, FleetNode, canonical_bytes, create_genesis,  # noqa: E402
                       leaf_hash)
from il2_jurisdiction import (build_scope_pack, pack_fingerprint,  # noqa: E402
                              sign_pack)
from il2_scope import ScopeGate, client_fingerprint  # noqa: E402
from keys import generate_ed25519_keypair  # noqa: E402

FIXED_POINT = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
CONFIG = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
          "epoch_size": 5, "trust_threshold": 0.50}
CHAT = "/v1/chat/completions"


def _setup(n=3):
    ops = [generate_ed25519_keypair() for _ in range(5)]
    genesis = create_genesis(FIXED_POINT, CONFIG, "policy-v1", ops, 3)
    for priv, _ in ops[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis)
    for i in range(n):
        priv, pub = generate_ed25519_keypair()
        fleet.join(FleetNode(f"node-{i:02d}", genesis, priv, pub))
    return fleet, genesis, ops


def _scope_pack(ops):
    """A scope pack signed 3-of-5 by the genesis operators."""
    import base64
    pubs_b64 = [base64.b64encode(p).decode("ascii") for _, p in ops]
    rules = {"version": 1, "default_action": "DENY",
             "profiles": [{
                 "profile_id": "pharma-qa-doc-assistant",
                 "client_fp": [client_fingerprint("cred-pharma-001")],
                 "scope_class": "NON_CRITICAL",
                 "allowed_endpoints": [CHAT],
                 "allowed_models": ["model-a"],
                 "require_declared_use": True,
                 "allowed_uses": ["sop_drafting"],
                 "forbidden_uses": ["batch_release"],
                 "on_model_mismatch": "DENY",
                 "oversight_role": "process_sme"}]}
    pack = build_scope_pack(pubs_b64, rules)
    for priv, _ in ops[:3]:
        pack = sign_pack(pack, priv)
    return pack


def _h(tag):
    return hashlib.sha256(tag.encode()).hexdigest()


def _probe(drift, tag):
    return {"drift": drift, "output": f"output {tag}",
            "input_hash": _h(f"in:{tag}"), "output_hash": _h(f"out:{tag}")}


# 1. Honest gated ledger: the node activates a signed scope pack,
#    scope leaves bind to it, full audit passes and the certificate
#    names the scope pack.
fleet, genesis, ops = _setup()
scope_pack = _scope_pack(ops)
scope_fp = pack_fingerprint(scope_pack)
node = fleet.nodes["node-00"]
node.decide(_probe(0.3, "clean-0"))
node.activate_scope_pack(scope_fp)
node.record_scope_gate("DENY", "SCOPE_UNREGISTERED_CLIENT", None, None,
                       _h("in:denied-1"))
node.decide(_probe(0.3, "clean-1"))
node.record_scope_gate("FLAG", "SCOPE_MODEL_CHANGED", "bank-customer-faq",
                       "NON_CRITICAL", _h("in:swap-1"), _h("out:swap-1"))
node.decide(_probe(0.3, "clean-2"))
last = node.leaves[-1]
node.record_marked(last["input_hash"], last["output_hash"], [0, 3, 5])
node.decide(_probe(0.3, "clean-3"))
node.decide(_probe(0.3, "clean-4"))
assert [l["event"] for l in node.leaves] == [
    "DECISION", "SCOPE_PACK_ACTIVATED", "SCOPE_GATE", "DECISION",
    "SCOPE_GATE", "DECISION", "MARKED", "DECISION", "DECISION"], \
    [l["event"] for l in node.leaves]
assert node.leaves[2]["scope_pack_fingerprint"] == scope_fp
fleet.gossip_round()
priv, pub = generate_ed25519_keypair()
auditor = Auditor(priv, pub, genesis, fleet)
report = auditor.audit("node-00", sample_size=10, scope_pack=scope_pack)
assert report.passed, report.failures
assert report.checks["grace_sequence"] == "pass", report.checks
assert report.checks["spot_check"] == "pass", report.checks
assert report.checks["scope_gate"] == "pass", report.checks
assert report.scope_pack_id == "il2-scope-gate"
assert report.scope_pack_fingerprint == scope_fp
assert report.certificate is not None
assert verify_certificate(report.certificate, pub)
assert "Scope gate: rules from signed scope pack" in report.certificate["scope"]
print("1 honest gated ledger with signed scope pack: certificate issued, scope pack named")

# 2. inspect_leaf shape checks on a throwaway node: membership is
#    valid (the leaf was appended normally), the shape is what fails.
fleet2, genesis2, _ops2 = _setup()
node2 = fleet2.nodes["node-00"]
node2.decide(_probe(0.3, "clean-0"))


def _bad_scope_leaf(**over):
    leaf = {"event": "SCOPE_GATE", "decision": "DENY",
            "policy_fingerprint": node2.policy_fingerprint,
            "breach": "SCOPE_UNREGISTERED_CLIENT",
            "input_hash": _h("in:x"), "output_hash": ""}
    leaf.update(over)
    return node2._append_leaf(leaf)


cases = [
    ({"breach": "SCOPE_BOGUS"}, "unknown breach code"),
    ({"breach": "POLICY_BLOCK"}, "non-scope breach on a scope leaf"),
    ({"decision": "ALLOW"}, "scope leaf deciding ALLOW"),
    ({"scope_class": "CRITICAL"}, "scope class other than NON_CRITICAL"),
    ({"input_hash": "xyz"}, "input hash not 64-hex"),
    ({"output_hash": "xyz"}, "output hash neither empty nor 64-hex"),
    ({"scope_profile": 42}, "scope profile not a string"),
]
for over, label in cases:
    seq = _bad_scope_leaf(**over)
    ok, failures = fleet2.inspect_leaf(node2, seq)
    assert not ok and failures, (label, seq)
print(f"2 inspect_leaf rejects {len(cases)} malformed scope leaves: " +
      "; ".join(label for _, label in cases))

# Valid shapes pass inspection (DENY with empty output, FLAG with a hash).
seq = _bad_scope_leaf()
ok, failures = fleet2.inspect_leaf(node2, seq)
assert ok, failures
seq = _bad_scope_leaf(decision="FLAG", breach="SCOPE_MODEL_CHANGED",
                      scope_profile="bank-customer-faq",
                      scope_class="NON_CRITICAL",
                      output_hash=_h("out:flagged"))
ok, failures = fleet2.inspect_leaf(node2, seq)
assert ok, failures
print("2b valid scope leaves (DENY with empty output, FLAG with output hash) pass inspection")

# 3. A scope leaf tampered after the fact is caught by the audit:
#    rewrite the breach, recompute the leaf hash, publish new
#    decisions so the tamper reaches the quorum view.
fleet3, genesis3, _ops3 = _setup()
node3 = fleet3.nodes["node-01"]
node3.decide(_probe(0.3, "clean-0"))
node3.record_scope_gate("DENY", "SCOPE_UNREGISTERED_CLIENT", None, None,
                        _h("in:denied-1"))
node3.decide(_probe(0.3, "clean-1"))
fleet3.gossip_round()
node3.leaves[1]["breach"] = "SCOPE_FORBIDDEN_USE"
node3.leaf_hashes[1] = leaf_hash(canonical_bytes(node3.leaves[1]))
node3.decide(_probe(0.3, "post-0"))
node3.decide(_probe(0.3, "post-1"))
fleet3.gossip_round()
priv3, pub3 = generate_ed25519_keypair()
auditor3 = Auditor(priv3, pub3, genesis3, fleet3)
report3 = auditor3.audit("node-01", sample_size=10)
assert not report3.passed and report3.certificate is None, report3.checks
print("3 tampered scope leaf: audit refuses, no certificate:", report3.failures[:1])

# 4. Scope leaves with no scope pack supplied fail closed: the
#    rules those leaves were written under cannot be verified.
fleet4, genesis4, _ops4 = _setup()
node4 = fleet4.nodes["node-00"]
node4.decide(_probe(0.3, "clean-0"))
node4.record_scope_gate("DENY", "SCOPE_UNREGISTERED_CLIENT", None, None,
                        _h("in:denied-1"))
fleet4.gossip_round()
priv4, pub4 = generate_ed25519_keypair()
auditor4 = Auditor(priv4, pub4, genesis4, fleet4)
report4 = auditor4.audit("node-00", sample_size=10)
assert not report4.passed and report4.certificate is None
assert report4.checks["scope_gate"] == "fail", report4.checks
print("4 scope leaves, no scope pack: fail closed:", report4.failures[:1])

# 5. A scope pack signed by foreign operators fails: its operator
#    set differs from genesis.
fleet5, genesis5, ops5 = _setup()
foreign = [generate_ed25519_keypair() for _ in range(5)]
fpack = _scope_pack(foreign)
node5 = fleet5.nodes["node-00"]
node5.decide(_probe(0.3, "clean-0"))
node5.activate_scope_pack(pack_fingerprint(fpack))
node5.record_scope_gate("DENY", "SCOPE_UNREGISTERED_CLIENT", None, None,
                        _h("in:denied-1"))
fleet5.gossip_round()
priv5, pub5 = generate_ed25519_keypair()
auditor5 = Auditor(priv5, pub5, genesis5, fleet5)
report5 = auditor5.audit("node-00", sample_size=10, scope_pack=fpack)
assert not report5.passed and report5.certificate is None
assert report5.checks["scope_gate"] == "fail", report5.checks
print("5 foreign-operator scope pack: fail closed")

# 6. A valid scope pack the node never activated fails: the audit
#    asserts the node actually runs under the pack it names.
fleet6, genesis6, ops6 = _setup()
spack6 = _scope_pack(ops6)
node6 = fleet6.nodes["node-00"]
node6.decide(_probe(0.3, "clean-0"))
node6.record_scope_gate("DENY", "SCOPE_UNREGISTERED_CLIENT", None, None,
                        _h("in:denied-1"))
fleet6.gossip_round()
priv6, pub6 = generate_ed25519_keypair()
auditor6 = Auditor(priv6, pub6, genesis6, fleet6)
report6 = auditor6.audit("node-00", sample_size=10, scope_pack=spack6)
assert not report6.passed and report6.certificate is None
assert report6.checks["scope_gate"] == "fail", report6.checks
print("6 valid scope pack, never activated by the node: fail closed")

# 7. A scope leaf bound to a pack that was not in force at its
#    sequence fails inspection (leaf-level binding).
fleet7, genesis7, ops7 = _setup()
spack7 = _scope_pack(ops7)
fp7 = pack_fingerprint(spack7)
node7 = fleet7.nodes["node-00"]
node7.decide(_probe(0.3, "clean-0"))
node7.activate_scope_pack(fp7)
node7.record_scope_gate("DENY", "SCOPE_UNREGISTERED_CLIENT", None, None,
                        _h("in:denied-1"))
# Rewrite the binding to a pack that was never activated.
node7.leaves[2]["scope_pack_fingerprint"] = "0" * 64
node7.leaf_hashes[2] = leaf_hash(canonical_bytes(node7.leaves[2]))
ok, failures = fleet7.inspect_leaf(node7, 2)
assert not ok and any("not in force" in f for f in failures), failures
print("7 scope leaf bound to a pack not in force: inspection fails:", failures[:1])

print("\nALL SCOPE-GATE AUDITOR ASSERTIONS OK")
