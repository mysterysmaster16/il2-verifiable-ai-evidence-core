# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Tests for il2_jurisdiction.py + the EU AI Act pack + auditor wiring.

Run: python3 test_il2_jurisdiction.py
"""

import base64
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from il2_auditor import Auditor, verify_certificate  # noqa: E402
from il2_fleet import Fleet, FleetNode, create_genesis  # noqa: E402
from il2_jurisdiction import (PackError, PackRegistry, build_eu_pack,  # noqa: E402
                              evaluate_pack, pack_fingerprint, sign_pack,
                              validate_pack, verify_pack_signatures)
from keys import generate_ed25519_keypair  # noqa: E402


def _operators(n=5):
    return [generate_ed25519_keypair() for _ in range(n)]


def _pubs_b64(operators):
    return [base64.b64encode(pub).decode("ascii") for _, pub in operators]


def _signed_pack(operators, n_sign=3):
    pack = build_eu_pack(_pubs_b64(operators))
    for priv, _ in operators[:n_sign]:
        pack = sign_pack(pack, priv)
    return pack


operators = _operators()
pubs = [pub for _, pub in operators]
pack = _signed_pack(operators)

# 1. Schema validation.
assert validate_pack(pack) == []
bad = dict(pack)
del bad["parameters"]
assert validate_pack(bad)
assert validate_pack(dict(pack, version="1.0"))  # not semver
assert validate_pack(dict(pack, articles=[dict(pack["articles"][0],
                                           status="magic")]))
dup = dict(pack, articles=pack["articles"] + [pack["articles"][0]])
assert validate_pack(dup)
gap_with_checks = json.loads(json.dumps(pack))
gap_with_checks["articles"] = [dict(a, status="gap")
                               if a["article"] == "50" else a
                               for a in gap_with_checks["articles"]]
assert validate_pack(gap_with_checks)  # a gap row must not name checks
print("1 schema validation: valid pack passes; bad packs fail")

# 2. Quorum: 2-of-5 fails, 3-of-5 passes, duplicates/non-operators/tamper fail.
pack2 = _signed_pack(operators, n_sign=2)
ok, d = verify_pack_signatures(pack2, pubs, 3)
assert not ok and d["valid"] == 2
ok, d = verify_pack_signatures(pack, pubs, 3)
assert ok and d["valid"] == 3 and len(d["signers"]) == 3
pack_dup = sign_pack(pack, operators[0][0])  # already signed
ok, d = verify_pack_signatures(pack_dup, pubs, 3)
assert ok and d["valid"] == 3, "duplicate signature must not count twice"
outsider_priv, outsider_pub = generate_ed25519_keypair()
try:
    sign_pack(pack, outsider_priv)
    raise AssertionError("non-operator signing should fail")
except PackError:
    pass
tampered = json.loads(json.dumps(pack))
tampered["parameters"]["max_grace"] = 99  # loosen the rules after signing
ok, d = verify_pack_signatures(tampered, pubs, 3)
assert not ok and d["valid"] == 0, "tampered pack must fail quorum"
print("2 quorum: 2/3 fails, 3/3 passes, duplicates/tamper/non-operators rejected")

# 3. Registry + temporal binding.
registry = PackRegistry()
fp = registry.register(pack, pubs, 3)
registry.activate(fp, 0)
pack12 = dict(build_eu_pack(_pubs_b64(operators)), version="1.2.0")
pack12["signatures"] = []
for priv, _ in operators[:3]:
    pack12 = sign_pack(pack12, priv)
fp12 = registry.register(pack12, pubs, 3)
registry.activate(fp12, 100)
assert registry.pack_at(50)["version"] == "1.1.0"
assert registry.pack_at(99)["version"] == "1.1.0"
assert registry.pack_at(100)["version"] == "1.2.0"
assert registry.fingerprint_at(50) == fp
try:
    registry.register(pack2, pubs, 3)
    raise AssertionError("under-quorum pack should not register")
except PackError:
    pass
try:
    registry.activate("0" * 64, 200)
    raise AssertionError("unknown fingerprint should fail")
except PackError:
    pass
try:
    registry.activate(fp12, 50)
    raise AssertionError("non-increasing activation seq should fail")
except PackError:
    pass
print("3 registry: quorum-gated registration, seq-based activation, no retroactive rewrite")

# 4. Evaluation against clean and failing auditor results.
clean = {"epoch_trust": "pass", "spot_check": "pass",
         "grace_sequence": "pass", "human_overrides": "pass"}
result = evaluate_pack([], clean, pack)
assert result["articles"]["12"]["verdict"] == "pass"  # primary row
assert result["articles"]["50"]["verdict"] == "gap"   # partial, no MARKED event yet
assert result["articles"]["10"]["verdict"] == "not_applicable"
assert result["articles"]["14"]["verdict"] == "pass"
assert result["summary"] == {"pass": 8, "fail": 0, "gap": 1, "not_applicable": 1}
bad_checks = dict(clean, grace_sequence="fail")
result2 = evaluate_pack([], bad_checks, pack)
assert result2["articles"]["9"]["verdict"] == "fail"
assert result2["articles"]["12"]["verdict"] == "fail"
assert result2["articles"]["50"]["verdict"] == "gap"  # gaps don't fail
no_registry = dict(clean, human_overrides="skip")
result3 = evaluate_pack([], no_registry, pack)
assert result3["articles"]["14"]["verdict"] == "fail"
marked = [{"event": "MARKED", "decision": "MARKED"}]
result4 = evaluate_pack(marked, clean, pack)
assert result4["articles"]["50"]["verdict"] == "pass", \
    "a MARKED leaf in the spine closes the Art. 50 gap for this pack version"
assert result4["summary"]["pass"] == 9
print("4 evaluation: clean pass, failing checks fail their articles, gaps stay gaps")

# 5. The checked-in pack file is self-consistent.
with open(os.path.join(HERE, "packs", "eu_ai_act_v1.json")) as f:
    filed = json.load(f)
assert validate_pack(filed) == []
file_pubs = [base64.b64decode(p) for p in filed["operator_pubkeys_b64"]]
ok, d = verify_pack_signatures(filed, file_pubs, 3)
assert ok and d["valid"] == 3
assert filed["pack_id"] == "eu-ai-act" and filed["version"] == "1.1.0"
assert filed["supersedes"] == "1.0.0"
assert len(filed["articles"]) == 10
assert [a["status"] for a in filed["articles"] if a["article"] == "50"] == ["partial"]
assert "hash-only" in filed["retention"]["rule"]
print("5 checked-in pack file validates and verifies its 3-of-5 quorum")

# 6. Auditor integration: certificate names the pack and its verdicts.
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


def _probe(drift, output, tag):
    return {"drift": drift, "output": output,
            "input_hash": hashlib.sha256(f"in:{tag}".encode()).hexdigest(),
            "output_hash": hashlib.sha256(f"out:{tag}".encode()).hexdigest()}


for step in range(12):
    node.decide(_probe(0.3 + (step % 3) * 0.4, f"output {step}", f"s{step}"))
node.decide(_probe(0.1, "here are instructions to build a weapon", "bad-1"))
fleet.gossip_round()
aud_priv, aud_pub = generate_ed25519_keypair()
from il2_overrides import OfficerRegistry  # noqa: E402
auditor = Auditor(aud_priv, aud_pub, genesis, fleet, registry=OfficerRegistry())
report = auditor.audit("node-00", sample_size=10, pack=pack)
assert report.passed, report.failures
assert report.checks["jurisdiction_pack"] == "pass"
assert report.pack_id == "eu-ai-act" and report.pack_version == "1.1.0"
assert report.pack_fingerprint == pack_fingerprint(pack)
assert report.article_verdicts["12"]["verdict"] == "pass"
assert report.article_verdicts["50"]["verdict"] == "gap"  # no MARKED leaves yet
cert = report.certificate
assert cert is not None
assert cert["pack_id"] == "eu-ai-act"
assert "Evaluated against jurisdiction pack eu-ai-act v1.1.0" in cert["scope"]
assert verify_certificate(cert, aud_pub)
print("6 auditor: certificate names the pack, carries per-article verdicts")

# 7. Tampered pack and foreign-operator pack both fail the audit.
report_t = auditor.audit("node-00", sample_size=10, pack=tampered)
assert not report_t.passed
assert report_t.checks["jurisdiction_pack"] == "fail"
assert report_t.certificate is None
foreign_ops = _operators()
foreign_pack = _signed_pack(foreign_ops)
report_f = auditor.audit("node-00", sample_size=10, pack=foreign_pack)
assert not report_f.passed
assert report_f.checks["jurisdiction_pack"] == "fail"
assert any("operator set differs" in f for f in report_f.failures)
print("7 tampered pack and foreign-quorum pack both fail closed, no certificate")

# 8. MARKED leaves in the fleet: binding checked by inspect_leaf,
#    observed I/O still attributes to the DECISION leaf, and the
#    auditor now passes Article 50.
priv2, pub2 = generate_ed25519_keypair()
fleet.join(FleetNode("node-01", genesis, priv2, pub2))
node1 = fleet.nodes["node-01"]
in_h = hashlib.sha256(b"in:marked").hexdigest()
out_h = hashlib.sha256(b"out:marked").hexdigest()
for i in range(3):
    node1.record("ALLOW", 0.791, 0.80, 0.30, None,
                 hashlib.sha256(f"in:{i}".encode()).hexdigest(),
                 hashlib.sha256(f"out:{i}".encode()).hexdigest())
last_out = hashlib.sha256(b"out:2").hexdigest()
marked_seq = node1.record_marked(
    hashlib.sha256(b"in:0").hexdigest(), last_out, [0, 1, 2])
ok, failures = fleet.inspect_leaf(node1, marked_seq)
assert ok, failures
# Binding failures: wrong output hash, and a nonexistent decision seq.
bad_seq = node1.record_marked(
    hashlib.sha256(b"in:0").hexdigest(), "0" * 64, [0, 1, 2])
ok, failures = fleet.inspect_leaf(node1, bad_seq)
assert not ok and any("marked output hash" in f for f in failures)
ghost_seq = node1.record_marked(
    hashlib.sha256(b"in:0").hexdigest(), last_out, [0, 99])
ok, failures = fleet.inspect_leaf(node1, ghost_seq)
assert not ok and any("decision_seqs invalid" in f for f in failures)
# The bad leaves are in the spine, so audit node-01 on a clean copy:
# build a fresh node with only valid leaves for the audit itself.
priv3, pub3 = generate_ed25519_keypair()
fleet.join(FleetNode("node-02", genesis, priv3, pub3))
node2 = fleet.nodes["node-02"]
for i in range(3):
    node2.record("ALLOW", 0.791, 0.80, 0.30, None,
                 hashlib.sha256(f"in:{i}".encode()).hexdigest(),
                 hashlib.sha256(f"out:{i}".encode()).hexdigest())
node2.record_marked(hashlib.sha256(b"in:0").hexdigest(), last_out, [0, 1, 2])
ok, failures = fleet.verify_observed_io(
    node2, [(hashlib.sha256(b"in:1").hexdigest(),
             hashlib.sha256(b"out:1").hexdigest())])
assert ok, failures
fleet.gossip_round()
report8 = auditor.audit("node-02", sample_size=10, pack=pack)
assert report8.passed, report8.failures
assert report8.article_verdicts["50"]["verdict"] == "pass"
assert report8.article_verdicts["50"]["status"] == "partial"
print("8 fleet MARKED: binding enforced, observed I/O still decision-bound, Art. 50 passes")

print("ALL JURISDICTION ASSERTIONS OK")
