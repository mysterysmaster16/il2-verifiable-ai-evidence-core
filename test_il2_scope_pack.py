# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Tests for the signed scope pack (option B): scope rules as a
signed, versioned pack, verified by the same 3-of-5 genesis
operator quorum as the jurisdiction packs.

Run: python3 test_il2_scope_pack.py
"""

import base64
import copy
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from il2_jurisdiction import (PackError, PackRegistry, build_eu_pack,  # noqa: E402
                              build_scope_pack, load_scope_pack,
                              pack_fingerprint, sign_pack, validate_pack,
                              verify_pack_signatures)
from il2_scope import ScopeGate, client_fingerprint  # noqa: E402
from keys import generate_ed25519_keypair  # noqa: E402

PHARMA, BANK = "cred-pharma-001", "cred-bank-001"
CHAT = "/v1/chat/completions"


def make_rules():
    return {"version": 1, "default_action": "DENY",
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
            ]}


def make_operators(n=5):
    return [generate_ed25519_keypair() for _ in range(n)]


def _b64(pub):
    return base64.b64encode(pub).decode("ascii")


# 1. A scope pack validates, signs 3-of-5, and loads: the gate
#    works and its fingerprint IS the pack fingerprint.
ops = make_operators()
op_pubs = [p for _, p in ops]
op_pubs_b64 = [_b64(p) for p in op_pubs]
pack = build_scope_pack(op_pubs_b64, make_rules())
assert validate_pack(pack) == [], validate_pack(pack)
assert pack["kind"] == "scope" and pack["pack_id"] == "il2-scope-gate"
for priv, _ in ops[:3]:
    pack = sign_pack(pack, priv)
assert len(pack["signatures"]) == 3
gate, fp = load_scope_pack(pack, op_pubs, 3)
assert fp == pack_fingerprint(pack)
assert gate.fingerprint == fp, "gate fingerprint must be the pack fingerprint"
v = gate.gate_request(client_fingerprint(PHARMA), CHAT, "model-a", "sop_drafting")
assert v.allowed and v.profile_id == "pharma-qa-doc-assistant"
v = gate.gate_request(client_fingerprint(PHARMA), CHAT, "model-a", "batch_release")
assert not v.allowed and v.breach == "SCOPE_FORBIDDEN_USE"
print("1 scope pack signs 3-of-5 and loads; gate works, fingerprint is the pack fingerprint")

# 2. Tampering after signing voids the quorum: widening a use
#    changes the canonical bytes, so all three signatures fail.
bad = copy.deepcopy(pack)
bad["scope_gate"]["profiles"][0]["allowed_uses"].append("batch_release")
ok, details = verify_pack_signatures(bad, op_pubs, 3)
assert not ok and details["valid"] == 0, details
try:
    load_scope_pack(bad, op_pubs, 3)
    raise AssertionError("tampered pack must be refused")
except PackError:
    pass
print("2 tampered pack (one allowed_use added after signing): 0 valid signatures, refused")

# 3. Two signatures do not meet a 3-of-5 quorum.
pack2 = build_scope_pack(op_pubs_b64, make_rules())
for priv, _ in ops[:2]:
    pack2 = sign_pack(pack2, priv)
try:
    load_scope_pack(pack2, op_pubs, 3)
    raise AssertionError("2-of-5 pack must be refused")
except PackError:
    pass
print("3 2-of-5 pack refused")

# 4. A pack signed by foreign operators is refused: its listed
#    operator set differs from the caller's set, so it cannot
#    smuggle in its own quorum.
foreign = make_operators()
foreign_b64 = [_b64(p) for _, p in foreign]
fpack = build_scope_pack(foreign_b64, make_rules())
for priv, _ in foreign[:3]:
    fpack = sign_pack(fpack, priv)
try:
    load_scope_pack(fpack, op_pubs, 3)
    raise AssertionError("foreign-operator pack must be refused")
except PackError as e:
    assert "operator set differs" in str(e), e
print("4 foreign-operator pack refused (operator-set equality)")

# 5. A jurisdiction pack is not a scope pack.
eu = build_eu_pack(op_pubs_b64)
for priv, _ in ops[:3]:
    eu = sign_pack(eu, priv)
try:
    load_scope_pack(eu, op_pubs, 3)
    raise AssertionError("jurisdiction pack must be refused as a scope pack")
except PackError as e:
    assert "not a scope pack" in str(e), e
print("5 jurisdiction pack refused as a scope pack")

# 6. The registry is kind-aware: jurisdiction and scope packs
#    activate on independent timelines.
reg = PackRegistry()
fp_scope = reg.register(pack, op_pubs, 3)
fp_eu = reg.register(eu, op_pubs, 3)
reg.activate(fp_eu, 0)
reg.activate(fp_scope, 5)
reg.activate(fp_eu, 100)  # a second jurisdiction activation, later seq
assert reg.pack_at(0)["pack_id"] == "eu-ai-act"
assert reg.pack_at(4, "scope") is None
assert reg.pack_at(5, "scope")["pack_id"] == "il2-scope-gate"
assert reg.pack_at(99, "scope")["pack_id"] == "il2-scope-gate"
assert reg.pack_at(99)["pack_id"] == "eu-ai-act"
assert reg.fingerprint_at(5, "scope") == fp_scope
assert reg.fingerprint_at(5) == fp_eu
try:
    reg.activate(fp_scope, 5, "scope")  # same seq as the scope activation
    raise AssertionError("non-increasing activation seq must be refused")
except PackError:
    pass
print("6 registry kind-aware: jurisdiction and scope timelines independent")

# 7. Fixed-keys golden: the same pack built from fixed operator
#    seeds has a fingerprint the Rust pack loader pins too
#    (il2_sidecar_rs/src/pack.rs: scope_pack_fingerprint_matches_python).
FIXED_SEEDS = [bytes([0xA1]) * 32, bytes([0xA2]) * 32, bytes([0xA3]) * 32,
               bytes([0xA4]) * 32, bytes([0xA5]) * 32]
FIXED_RULES = {"version": 1, "default_action": "DENY",
               "profiles": [{
                   "profile_id": "x", "client_fp": ["sha256:abc"],
                   "scope_class": "NON_CRITICAL",
                   "allowed_endpoints": ["/v1/chat/completions"],
                   "allowed_models": ["m1"], "require_declared_use": True,
                   "allowed_uses": ["u1"], "forbidden_uses": ["u2"],
                   "on_model_mismatch": "DENY", "oversight_role": "process_sme",
               }]}
from keys import Ed25519Signer  # noqa: E402
fixed_pubs_b64 = [Ed25519Signer(private_key_bytes=s)
                  .public_material()["public_key_b64"] for s in FIXED_SEEDS]
fixed_pack = build_scope_pack(fixed_pubs_b64, FIXED_RULES)
for s in FIXED_SEEDS[:3]:
    fixed_pack = sign_pack(fixed_pack, s)
assert pack_fingerprint(fixed_pack) == \
    "90a681170a185859068a1c90485bb2a4e14387fa350718ced99adf0dcf388ed1", \
    pack_fingerprint(fixed_pack)
print("7 fixed-keys scope pack fingerprint matches the Rust golden constant")

# 8. The checked-in pack is self-consistent and carries the
#    expected profiles.
checked = json.load(open(os.path.join(HERE, "packs", "il2_scope_gate_v1.json")))
assert checked["pack_id"] == "il2-scope-gate" and checked["version"] == "1.0.0"
assert validate_pack(checked) == [], validate_pack(checked)
assert len(checked["signatures"]) == 3
ops_b64 = checked["operator_pubkeys_b64"]
ops_bytes = [base64.b64decode(o) for o in ops_b64]
ok, details = verify_pack_signatures(checked, ops_bytes, 3)
assert ok and details["valid"] == 3, details
gate2, fp2 = load_scope_pack(checked, ops_bytes, 3)
assert [p["profile_id"] for p in gate2.profiles] == \
    ["pharma-qa-doc-assistant", "bank-customer-faq"]
print("8 checked-in packs/il2_scope_gate_v1.json: valid, 3-of-5 signed, both profiles present")

print("\nALL SCOPE-PACK ASSERTIONS OK")
