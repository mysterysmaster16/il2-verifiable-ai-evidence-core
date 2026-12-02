# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Tests for the ISO/IEC 42001 jurisdiction pack.

Run: python3 test_il2_iso42001.py
Structure verified against public summaries (2026-11-09): clauses
4-10, Annex A 38 controls across A.2-A.10 (3/2/5/4/9/5/4/3/3).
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
from il2_jurisdiction import (build_iso42001_pack, evaluate_pack,  # noqa: E402
                              pack_fingerprint, sign_pack, validate_pack,
                              verify_pack_signatures)
from il2_overrides import OfficerRegistry  # noqa: E402
from keys import generate_ed25519_keypair  # noqa: E402


def _operators(n=5):
    return [generate_ed25519_keypair() for _ in range(n)]


def _pubs_b64(operators):
    return [base64.b64encode(pub).decode("ascii") for _, pub in operators]


def _signed_pack(operators, n_sign=3):
    pack = build_iso42001_pack(_pubs_b64(operators))
    for priv, _ in operators[:n_sign]:
        pack = sign_pack(pack, priv)
    return pack


operators = _operators()
pubs = [pub for _, pub in operators]
pack = _signed_pack(operators)

# 1. Schema + structure: 25 rows, the clause set, the Annex A areas
#    with their control counts (3/2/5/4/9/5/4/3/3 = 38).
assert validate_pack(pack) == []
articles = {a["article"]: a for a in pack["articles"]}
assert len(pack["articles"]) == 25
for clause in ("4", "5", "6.1.2", "6.1.3", "6.1.4", "6.2", "6.3",
               "7.2/7.3", "7.5", "8.2/8.3", "8.4", "9.1", "9.2", "9.3",
               "10.1", "10.2"):
    assert clause in articles, f"missing clause {clause}"
for area, count in (("A.2", 3), ("A.3", 2), ("A.4", 5), ("A.5", 4),
                    ("A.6", 9), ("A.7", 5), ("A.8", 4), ("A.9", 3),
                    ("A.10", 3)):
    assert area in articles, f"missing {area}"
    assert f"({count} controls)" in articles[area]["title"], area
assert pack["pack_id"] == "iso-iec-42001" and pack["version"] == "1.1.0"
assert "2023" in pack["regulation"] and "42001" in pack["regulation"]
print("1 schema + structure: 25 rows, clauses 4-10, Annex A 38 controls")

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

# 3. Evaluation: clean + MARKED + both attestation kinds -> 20 pass /
#    0 fail / 0 gap / 5 n/a. Without attestations the four former gaps
#    return; a failing attestations check fails exactly those rows.
clean = {"epoch_trust": "pass", "spot_check": "pass",
         "grace_sequence": "pass", "human_overrides": "pass",
         "attestations": "pass"}
marked = [{"event": "MARKED", "decision": "MARKED"}]
both = marked + [{"event": "IMPACT_ASSESSMENT"},
                 {"event": "THIRD_PARTY_ATTESTATION"}]
result = evaluate_pack(both, clean, pack)
assert result["summary"] == {"pass": 20, "fail": 0, "gap": 0,
                              "not_applicable": 5}, result["summary"]
assert result["articles"]["9.2"]["verdict"] == "pass"  # internal audit
assert result["articles"]["10.1"]["verdict"] == "pass"  # nonconformity
assert result["articles"]["A.8"]["verdict"] == "pass"   # transparency
assert result["articles"]["6.1.4"]["verdict"] == "pass"  # impact assessment
assert result["articles"]["A.10"]["verdict"] == "pass"  # third parties
assert result["articles"]["4"]["verdict"] == "not_applicable"
result_no_att = evaluate_pack(marked, clean, pack)
assert result_no_att["articles"]["6.1.4"]["verdict"] == "gap"
assert result_no_att["articles"]["A.10"]["verdict"] == "gap"
assert result_no_att["summary"] == {"pass": 16, "fail": 0, "gap": 4,
                                     "not_applicable": 5}, result_no_att["summary"]
result_no_mark = evaluate_pack([], clean, pack)
assert result_no_mark["articles"]["A.8"]["verdict"] == "gap"
assert result_no_mark["summary"] == {"pass": 15, "fail": 0, "gap": 5,
                                      "not_applicable": 5}, \
    result_no_mark["summary"]
bad_checks = dict(clean, grace_sequence="fail")
result_bad = evaluate_pack(both, bad_checks, pack)
for art in ("6.1.2", "8.2/8.3", "9.1", "10.1", "A.6", "A.9"):
    assert result_bad["articles"][art]["verdict"] == "fail", art
assert result_bad["articles"]["9.2"]["verdict"] == "pass", \
    "9.2 does not depend on the grace replay; its checks still pass"
assert result_bad["articles"]["6.1.4"]["verdict"] == "pass", \
    "6.1.4 does not depend on the grace replay"
assert result_bad["articles"]["4"]["verdict"] == "not_applicable"
bad_att = dict(clean, attestations="fail")
result_bad_att = evaluate_pack(both, bad_att, pack)
for art in ("6.1.4", "8.4", "A.5", "A.10"):
    assert result_bad_att["articles"][art]["verdict"] == "fail", art
assert result_bad_att["articles"]["9.2"]["verdict"] == "pass"
print("3 evaluation: clean 20/0/0/5; no attestations -> 4 gaps; "
      "failing grace / failing attestations fail exactly their rows")

# 4. The checked-in pack file is self-consistent.
with open(os.path.join(HERE, "packs", "iso_iec_42001_v1.json")) as f:
    filed = json.load(f)
assert validate_pack(filed) == []
file_pubs = [base64.b64decode(p) for p in filed["operator_pubkeys_b64"]]
ok, d = verify_pack_signatures(filed, file_pubs, 3)
assert ok and d["valid"] == 3
assert filed["pack_id"] == "iso-iec-42001" and filed["version"] == "1.1.0"
assert filed["supersedes"] == "1.0.0"
assert len(filed["articles"]) == 25
print("4 checked-in pack file validates and verifies its 3-of-5 quorum")

# 5. Auditor integration: certificate names the pack; A.8 passes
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
assert report.pack_id == "iso-iec-42001" and report.pack_version == "1.1.0"
assert report.pack_fingerprint == pack_fingerprint(pack)
assert report.article_verdicts["A.8"]["verdict"] == "pass"
assert report.article_verdicts["9.2"]["verdict"] == "pass"
assert report.article_verdicts["6.1.4"]["verdict"] == "pass"
assert report.article_verdicts["A.10"]["verdict"] == "pass"
assert report.attestation_count == 2
assert report.checks["attestations"] == "pass"
cert = report.certificate
assert cert is not None and cert["pack_id"] == "iso-iec-42001"
assert "Evaluated against jurisdiction pack iso-iec-42001 v1.1.0" in cert["scope"]
assert "Attestations on the spine: 2" in cert["scope"]
assert verify_certificate(cert, aud_pub)
print("5 auditor: certificate names ISO/IEC 42001 v1.1.0, former gaps pass, "
      "attestations disclosed")

print("ALL ISO/IEC 42001 ASSERTIONS OK")
