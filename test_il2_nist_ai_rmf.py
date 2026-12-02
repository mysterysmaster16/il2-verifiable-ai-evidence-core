# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Tests for the NIST AI Risk Management Framework jurisdiction pack.

Run: python3 test_il2_nist_ai_rmf.py
Structure verified against public summaries (2026-11-09): NIST AI
100-1, AI RMF 1.0, published 26 January 2023 -- four functions, 19
categories, 72 subcategories (GOVERN 6/19, MAP 5/18, MEASURE 4/22,
MANAGE 4/13). The framework is voluntary; no certification exists
against it, and this pack does not claim otherwise.

The pack is data for the engine in il2_jurisdiction.py (same schema
as the EU and ISO packs). A partner draft proposed a different
schema (controls with PASS/OUT_OF_SCOPE/GAP and leaf types that do
not exist in the spine); this pack uses the engine's schema, the
engine's check names, and real leaf events only.
"""

import base64
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from il2_attestations import AttestationManager, SignerRegistry  # noqa: E402
from il2_auditor import Auditor, verify_certificate  # noqa: E402
from il2_fleet import Fleet, FleetNode, create_genesis  # noqa: E402
from il2_jurisdiction import (build_nist_ai_rmf_pack, evaluate_pack,  # noqa: E402
                              pack_fingerprint, sign_pack, validate_pack,
                              verify_pack_signatures)
from il2_overrides import OfficerRegistry  # noqa: E402
from keys import generate_ed25519_keypair  # noqa: E402


def _operators(n=5):
    return [generate_ed25519_keypair() for _ in range(n)]


def _pubs_b64(operators):
    return [base64.b64encode(pub).decode("ascii") for _, pub in operators]


def _signed_pack(operators, n_sign=3):
    pack = build_nist_ai_rmf_pack(_pubs_b64(operators))
    for priv, _ in operators[:n_sign]:
        pack = sign_pack(pack, priv)
    return pack


operators = _operators()
pubs = [pub for _, pub in operators]
pack = _signed_pack(operators)

# 1. Schema + structure: 19 categories (GOVERN 6, MAP 5, MEASURE 4,
#    MANAGE 4); subcategory counts 19/18/22/13 = 72 in the titles.
assert validate_pack(pack) == []
articles = {a["article"]: a for a in pack["articles"]}
assert len(pack["articles"]) == 19
for row, count in (("GOVERN-1", 7), ("GOVERN-2", 3), ("GOVERN-3", 2),
                   ("GOVERN-4", 2), ("GOVERN-5", 2), ("GOVERN-6", 2),
                   ("MAP-1", 6), ("MAP-2", 3), ("MAP-3", 2), ("MAP-4", 2),
                   ("MAP-5", 2), ("MEASURE-1", 3), ("MEASURE-2", 13),
                   ("MEASURE-3", 3), ("MEASURE-4", 2), ("MANAGE-1", 4),
                   ("MANAGE-2", 4), ("MANAGE-3", 2), ("MANAGE-4", 3)):
    assert row in articles, f"missing {row}"
    assert f"({count} subcategories)" in articles[row]["title"], row
assert pack["pack_id"] == "nist-ai-rmf" and pack["version"] == "1.1.0"
assert "NIST AI 100-1" in pack["regulation"]
# Honesty invariants: no category is ever "covered" -- the overlay
# never fully satisfies a NIST category -- and the voluntary status
# is stated in the pack itself.
assert all(a["status"] != "covered" for a in pack["articles"])
assert "Voluntary" in pack["timeline"]["note"]
assert "no certification exists" in pack["timeline"]["note"]
assert "600-1" in pack["timeline"]["note"]  # GenAI Profile out of scope
statuses = {a["status"] for a in pack["articles"]}
assert statuses == {"partial", "supporting", "out_of_scope"}, statuses
# No "gap" status remains in v1.1.0: the four former gaps are now
# partial. A gap still appears as a verdict when an evaluation finds
# the required event missing from a spine -- that is evaluate_pack's
# job, not the pack's status.
print("1 schema + structure: 19 categories, 72 subcategories; "
      "no 'covered' rows; voluntary status stated")

# 2. Quorum: 2-of-5 fails, 3-of-5 passes, tampering fails.
pack2 = _signed_pack(operators, n_sign=2)
ok, d = verify_pack_signatures(pack2, pubs, 3)
assert not ok and d["valid"] == 2
ok, d = verify_pack_signatures(pack, pubs, 3)
assert ok and d["valid"] == 3
tampered = json.loads(json.dumps(pack))
tampered["parameters"]["max_grace"] = 99
ok, d = verify_pack_signatures(tampered, pubs, 3)
assert not ok and d["valid"] == 0
print("2 quorum: 2/3 fails, 3/3 passes, tampered pack fails")

# 3. Evaluation: clean + MARKED + both attestation kinds -> 15 pass /
#    0 fail / 0 gap / 4 n/a. Without attestations the four former gaps
#    return; a failing attestations check fails exactly those rows.
clean = {"epoch_trust": "pass", "spot_check": "pass",
         "grace_sequence": "pass", "human_overrides": "pass",
         "attestations": "pass"}
marked = [{"event": "MARKED", "decision": "MARKED"}]
both = marked + [{"event": "IMPACT_ASSESSMENT"},
                 {"event": "THIRD_PARTY_ATTESTATION"}]
result = evaluate_pack(both, clean, pack)
assert result["summary"] == {"pass": 15, "fail": 0, "gap": 0,
                              "not_applicable": 4}, result["summary"]
assert result["articles"]["GOVERN-1"]["verdict"] == "pass"  # transparency
assert result["articles"]["MEASURE-2"]["verdict"] == "pass"  # TEVV
assert result["articles"]["MANAGE-1"]["verdict"] == "pass"   # response
assert result["articles"]["MAP-5"]["verdict"] == "pass"  # impacts
assert result["articles"]["MANAGE-3"]["verdict"] == "pass"  # third parties
assert result["articles"]["GOVERN-2"]["verdict"] == "not_applicable"
result_no_att = evaluate_pack(marked, clean, pack)
assert result_no_att["articles"]["MAP-5"]["verdict"] == "gap"
assert result_no_att["articles"]["GOVERN-6"]["verdict"] == "gap"
assert result_no_att["summary"] == {"pass": 11, "fail": 0, "gap": 4,
                                     "not_applicable": 4}, \
    result_no_att["summary"]
result_no_mark = evaluate_pack([], clean, pack)
assert result_no_mark["articles"]["GOVERN-1"]["verdict"] == "gap"
assert result_no_mark["summary"] == {"pass": 10, "fail": 0, "gap": 5,
                                      "not_applicable": 4}, \
    result_no_mark["summary"]
bad_checks = dict(clean, grace_sequence="fail")
result_bad = evaluate_pack(both, bad_checks, pack)
for art in ("MAP-2", "MANAGE-1", "MANAGE-2"):
    assert result_bad["articles"][art]["verdict"] == "fail", art
assert result_bad["articles"]["MEASURE-2"]["verdict"] == "pass", \
    "MEASURE-2 does not depend on the grace replay; its checks still pass"
assert result_bad["articles"]["GOVERN-1"]["verdict"] == "pass"
assert result_bad["articles"]["MAP-5"]["verdict"] == "pass", \
    "MAP-5 does not depend on the grace replay"
assert result_bad["articles"]["GOVERN-2"]["verdict"] == "not_applicable"
bad_att = dict(clean, attestations="fail")
result_bad_att = evaluate_pack(both, bad_att, pack)
for art in ("GOVERN-6", "MAP-4", "MAP-5", "MANAGE-3"):
    assert result_bad_att["articles"][art]["verdict"] == "fail", art
assert result_bad_att["articles"]["MEASURE-2"]["verdict"] == "pass"
print("3 evaluation: clean 15/0/0/4; no attestations -> 4 gaps; "
      "failing grace / failing attestations fail exactly their rows")

# 4. The checked-in pack file is self-consistent.
with open(os.path.join(HERE, "packs", "nist_ai_rmf_v1.json")) as f:
    filed = json.load(f)
assert validate_pack(filed) == []
file_pubs = [base64.b64decode(p) for p in filed["operator_pubkeys_b64"]]
ok, d = verify_pack_signatures(filed, file_pubs, 3)
assert ok and d["valid"] == 3
assert filed["pack_id"] == "nist-ai-rmf" and filed["version"] == "1.1.0"
assert filed["supersedes"] == "1.0.0"
assert len(filed["articles"]) == 19
print("4 checked-in pack file validates and verifies its 3-of-5 quorum")

# 5. Auditor integration: certificate names the pack; GOVERN-1 passes
#    with a MARKED leaf, and the former gap rows pass once both
#    attestation kinds are on the spine, disclosed on the certificate.
fixed_point = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
config = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
          "epoch_size": 5, "trust_threshold": 0.50}
genesis = create_genesis(fixed_point, config, "policy-v1", operators, 3)
for priv, _ in operators[:3]:
    genesis.add_signature(priv)
fleet = Fleet(genesis)
priv, pub = generate_ed25519_keypair()
fleet.join(FleetNode("node-00", genesis, priv, pub))
node = fleet.nodes["node-00"]
for i in range(3):
    node.record("ALLOW", 0.791, 0.80, 0.30, None,
                hashlib.sha256(f"in:{i}".encode()).hexdigest(),
                hashlib.sha256(f"out:{i}".encode()).hexdigest())
last_out = hashlib.sha256(b"out:2").hexdigest()
node.record_marked(hashlib.sha256(b"in:0").hexdigest(), last_out, [0, 1, 2])
att_reg = SignerRegistry()
a_priv, a_pub = generate_ed25519_keypair()
p_priv, p_pub = generate_ed25519_keypair()
att_reg.register_signer("ASSESSOR_001", a_pub, "assessor")
att_reg.register_signer("PROVIDER_ACME", p_pub, "provider")
att_mgr = AttestationManager(att_reg)
node.record_attestation(att_mgr.create_attestation_payload(
    "ASSESSOR_001", a_priv, "IMPACT_ASSESSMENT",
    hashlib.sha256(b"impact assessment v3").hexdigest(),
    "system:il2-sidecar-v1"))
node.record_attestation(att_mgr.create_attestation_payload(
    "PROVIDER_ACME", p_priv, "THIRD_PARTY_ATTESTATION",
    hashlib.sha256(b"acme conformance 2026").hexdigest(),
    "provider:acme-llm"))
fleet.gossip_round()
aud_priv, aud_pub = generate_ed25519_keypair()
auditor = Auditor(aud_priv, aud_pub, genesis, fleet, registry=OfficerRegistry(),
                  attestation_registry=att_reg)
report = auditor.audit("node-00", sample_size=10, pack=pack)
assert report.passed, report.failures
assert report.checks["jurisdiction_pack"] == "pass"
assert report.pack_id == "nist-ai-rmf" and report.pack_version == "1.1.0"
assert report.pack_fingerprint == pack_fingerprint(pack)
assert report.article_verdicts["GOVERN-1"]["verdict"] == "pass"
assert report.article_verdicts["MEASURE-2"]["verdict"] == "pass"
assert report.article_verdicts["MAP-5"]["verdict"] == "pass"
assert report.article_verdicts["MANAGE-3"]["verdict"] == "pass"
assert report.attestation_count == 2
assert report.checks["attestations"] == "pass"
cert = report.certificate
assert cert is not None and cert["pack_id"] == "nist-ai-rmf"
assert "Evaluated against jurisdiction pack nist-ai-rmf v1.1.0" in cert["scope"]
assert "Attestations on the spine: 2" in cert["scope"]
assert verify_certificate(cert, aud_pub)
print("5 auditor: certificate names NIST AI RMF v1.1.0, former gaps pass, "
      "attestations disclosed")

# 6. A foreign-operator pack and a tampered pack both fail closed.
foreign = _operators()
foreign_pack = build_nist_ai_rmf_pack(_pubs_b64(foreign))
for fpriv, _ in foreign[:3]:
    foreign_pack = sign_pack(foreign_pack, fpriv)
report_f = auditor.audit("node-00", sample_size=10, pack=foreign_pack)
assert not report_f.passed and report_f.certificate is None
tampered_pack = json.loads(json.dumps(pack))
tampered_pack["articles"][0]["status"] = "covered"
report_t = auditor.audit("node-00", sample_size=10, pack=tampered_pack)
assert not report_t.passed and report_t.certificate is None
print("6 foreign-operator and tampered packs fail closed, no certificate")

print("ALL NIST AI RMF ASSERTIONS OK")
