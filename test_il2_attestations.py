# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Tests for the attestation leaves (impact assessment + third-party).

Run: python3 test_il2_attestations.py
Closes the last gap rows in the ISO/IEC 42001 and NIST AI RMF packs:
an IMPACT_ASSESSMENT leaf (signed by a registered assessor) and a
THIRD_PARTY_ATTESTATION leaf (signed by a registered provider). The
overlay cannot author either document or audit a provider; it binds
and verifies the signature, the role, and the revocation ordering.
"""

import base64
import hashlib
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from il2_attestations import (AttestationManager, SignerRegistry,  # noqa: E402
                              audit_attestations)
from il2_auditor import Auditor, verify_certificate  # noqa: E402
from il2_fleet import (Fleet, FleetNode, canonical_bytes, create_genesis,  # noqa: E402
                       leaf_hash)
from il2_jurisdiction import (build_iso42001_pack, build_nist_ai_rmf_pack,  # noqa: E402
                              evaluate_pack)
from keys import Ed25519Signer, generate_ed25519_keypair  # noqa: E402

ASSESSOR = "ASSESSOR_001"
PROVIDER = "PROVIDER_ACME"
DOC = hashlib.sha256(b"impact assessment v3 for sidecar-v1").hexdigest()
CLAIM = hashlib.sha256(b"acme llm conformance statement 2026").hexdigest()


def _registry():
    reg = SignerRegistry()
    a_priv, a_pub = generate_ed25519_keypair()
    p_priv, p_pub = generate_ed25519_keypair()
    reg.register_signer(ASSESSOR, a_pub, "assessor")
    reg.register_signer(PROVIDER, p_pub, "provider")
    return reg, a_priv, p_priv


def _manager():
    reg, a_priv, p_priv = _registry()
    return reg, AttestationManager(reg), a_priv, p_priv


reg, manager, a_priv, p_priv = _manager()

# 1. Creation + verification: valid, role-bound, and the rejections.
a = manager.create_attestation_payload(
    ASSESSOR, a_priv, "IMPACT_ASSESSMENT", DOC, "system:il2-sidecar-v1")
p = manager.create_attestation_payload(
    PROVIDER, p_priv, "THIRD_PARTY_ATTESTATION", CLAIM,
    "provider:acme-llm", valid_until=time.time() + 86400 * 365)
assert manager.verify_attestation_leaf(a) == (True, "valid attestation leaf")
assert manager.verify_attestation_leaf(p) == (True, "valid attestation leaf")
assert manager.is_effective(a) and manager.is_effective(p)
# Role binding: a provider cannot sign an impact assessment, and
# an assessor cannot attest for a provider.
for signer, priv, kind in ((PROVIDER, p_priv, "IMPACT_ASSESSMENT"),
                           (ASSESSOR, a_priv, "THIRD_PARTY_ATTESTATION")):
    try:
        manager.create_attestation_payload(signer, priv, kind, DOC, "x")
        raise AssertionError(f"{signer} signing {kind} should fail")
    except ValueError:
        pass
# Forged signature: the body is real, the key is not the signer's.
other_priv, _ = generate_ed25519_keypair()
forged = {"body": dict(a["body"]),
          "signature_b64": Ed25519Signer(
              private_key_bytes=other_priv).sign(canonical_bytes(a["body"]))}
ok, msg = manager.verify_attestation_leaf(forged)
assert not ok and "signature" in msg, msg
# Unknown signer, and tampering with any signed field breaks the
# signature (subject hash, scope -- each mutated body fails).
ghost = {"body": dict(a["body"], signer_id="GHOST"),
         "signature_b64": a["signature_b64"]}
assert not manager.verify_signature(ghost)[0]
for bad in (dict(a["body"], subject_hash="zz"),
            dict(a["body"], subject_hash="a" * 63),
            dict(a["body"], scope="")):
    assert not manager.verify_attestation_leaf(
        {"body": bad, "signature_b64": a["signature_b64"]})[0]
# Expiry is effectiveness, not validity: an expired attestation is
# still a valid historical record.
expired = manager.create_attestation_payload(
    ASSESSOR, a_priv, "IMPACT_ASSESSMENT", DOC, "system:il2-sidecar-v1",
    valid_until=time.time() + 10)
assert manager.verify_attestation_leaf(expired)[0]
assert manager.is_effective(expired, now=time.time() + 20) is False
assert manager.is_effective(expired, now=time.time()) is True
print("1 creation + verification: valid, role-bound, forged/unknown/bad rejected")

# 2. Revocation: past attestations stay valid; new ones are refused;
#    a signature made after revocation is invalid.
reg2, manager2, a_priv2, _ = _manager()
a2 = manager2.create_attestation_payload(
    ASSESSOR, a_priv2, "IMPACT_ASSESSMENT", DOC, "system:il2-sidecar-v1")
reg2.revoke_signer(ASSESSOR)
assert manager2.verify_attestation_leaf(a2)[0], \
    "pre-revocation attestation stays valid as history"
try:
    manager2.create_attestation_payload(
        ASSESSOR, a_priv2, "IMPACT_ASSESSMENT", DOC, "system:il2-sidecar-v1")
    raise AssertionError("post-revocation creation should fail")
except PermissionError:
    pass
late_body = dict(a2["body"], issued_at=time.time() + 100,
                 valid_until=time.time() + 100 + 86400)
late = {"body": late_body,
        "signature_b64": Ed25519Signer(
            private_key_bytes=a_priv2).sign(canonical_bytes(late_body))}
ok, msg = manager2.verify_attestation_leaf(late)
assert not ok and "revocation" in msg, msg
print("2 revocation: past valid, new refused, post-revocation signature invalid")

# 3. Fleet: record + inspect; the grace replay skips attestation leaves.
operators = [generate_ed25519_keypair() for _ in range(5)]
genesis = create_genesis([0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80],
                         {"k_max": 0.888, "epsilon_initial": 0.80,
                          "max_grace": 6, "epoch_size": 5,
                          "trust_threshold": 0.50},
                         "policy-v1", operators, 3)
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
seq_a = node.record_attestation(a)
seq_p = node.record_attestation(p)
assert node.leaves[seq_a]["event"] == "IMPACT_ASSESSMENT"
assert node.leaves[seq_p]["event"] == "THIRD_PARTY_ATTESTATION"
ok, fails = fleet.inspect_leaf(node, seq_a)
assert ok, fails
ok, fails = fleet.inspect_leaf(node, seq_p)
assert ok, fails
# A leaf whose payload kind disagrees with its event fails inspection.
# (On a throwaway node: the bad leaf must not pollute node-00's spine
# for the auditor sections below. Built directly via _append_leaf:
# mutating a recorded leaf would fail the inclusion proof first,
# which is the stronger check.)
priv1, pub1 = generate_ed25519_keypair()
fleet.join(FleetNode("node-01", genesis, priv1, pub1))
node1 = fleet.nodes["node-01"]
seq_bad = node1._append_leaf({
    "event": "IMPACT_ASSESSMENT", "attestation": p,
    "policy_fingerprint": node1.policy_fingerprint})
ok, fails = fleet.inspect_leaf(node1, seq_bad)
assert not ok and any("kind" in f for f in fails), fails
print("3 fleet: record + inspect pass; kind/event mismatch caught")

# 4. Auditor: no registry + attestation leaves fails closed; with the
#    registry the certificate discloses them; a forged leaf fails.
fleet.gossip_round()
aud_priv, aud_pub = generate_ed25519_keypair()
auditor_bare = Auditor(aud_priv, aud_pub, genesis, fleet)
report_bare = auditor_bare.audit("node-00", sample_size=10)
assert not report_bare.passed and report_bare.certificate is None
assert report_bare.checks["attestations"] == "fail"
auditor = Auditor(aud_priv, aud_pub, genesis, fleet,
                  attestation_registry=reg)
report = auditor.audit("node-00", sample_size=10)
assert report.passed, report.failures
assert report.checks["attestations"] == "pass"
assert report.attestation_count == 2
assert report.attestation_by_kind == {"IMPACT_ASSESSMENT": 1,
                                      "THIRD_PARTY_ATTESTATION": 1}
assert report.attestation_seqs == [seq_a, seq_p]
assert report.attestation_invalid == 0
cert = report.certificate
assert cert is not None and cert["attestation_count"] == 2
assert "Attestations on the spine: 2" in cert["scope"]
assert "does not prove the document's contents are true" in cert["limits"]
assert verify_certificate(cert, aud_pub)
print("4 auditor: no-registry fails closed; certificate discloses both kinds")

# 5. A forged attestation leaf fails the audit (on a throwaway
#    fleet, so the poison never touches the main node); an already
#    expired attestation on the main node is disclosed and the audit
#    still passes.
operators5 = [generate_ed25519_keypair() for _ in range(5)]
genesis5 = create_genesis([0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80],
                          {"k_max": 0.888, "epsilon_initial": 0.80,
                           "max_grace": 6, "epoch_size": 5,
                           "trust_threshold": 0.50},
                          "policy-v1", operators5, 3)
for priv, _ in operators5[:3]:
    genesis5.add_signature(priv)
fleet5 = Fleet(genesis5)
priv5, pub5 = generate_ed25519_keypair()
fleet5.join(FleetNode("node-00", genesis5, priv5, pub5))
node5 = fleet5.nodes["node-00"]
node5.record("ALLOW", 0.791, 0.80, 0.30, None,
             hashlib.sha256(b"in:0").hexdigest(),
             hashlib.sha256(b"out:0").hexdigest())
node5.record_attestation(forged)
fleet5.gossip_round()
auditor5 = Auditor(aud_priv, aud_pub, genesis5, fleet5,
                   attestation_registry=reg)
report_f = auditor5.audit("node-00", sample_size=10)
assert not report_f.passed and report_f.certificate is None
assert report_f.checks["attestations"] == "fail"
assert any("attestation leaf" in f for f in report_f.failures)
print("5 forged attestation fails the audit (throwaway fleet)")
old = manager.create_attestation_payload(
    ASSESSOR, a_priv, "IMPACT_ASSESSMENT", DOC, "system:il2-sidecar-v1",
    valid_until=time.time() - 10)
node.record_attestation(old)
fleet.gossip_round()
report_old = auditor.audit("node-00", sample_size=10)
assert report_old.passed, report_old.failures
assert report_old.attestation_expired == 1, report_old.attestation_expired
assert report_old.attestation_count == 3
print("5b already-expired attestation is disclosed, audit still passes")

# 6. Pack evaluation: the four gap rows flip to pass only when their
#    event is present and the attestations check passes.
clean = {"epoch_trust": "pass", "spot_check": "pass",
         "grace_sequence": "pass", "human_overrides": "pass",
         "attestations": "pass"}
marked = [{"event": "MARKED", "decision": "MARKED"}]
both = marked + [{"event": "IMPACT_ASSESSMENT"},
                 {"event": "THIRD_PARTY_ATTESTATION"}]
iso = build_iso42001_pack([base64.b64encode(p).decode() for _, p in operators])
res = evaluate_pack(both, clean, iso)
assert res["summary"] == {"pass": 20, "fail": 0, "gap": 0,
                          "not_applicable": 5}, res["summary"]
assert res["articles"]["6.1.4"]["verdict"] == "pass"
assert res["articles"]["A.10"]["verdict"] == "pass"
res_no = evaluate_pack(marked, clean, iso)
assert res_no["summary"] == {"pass": 16, "fail": 0, "gap": 4,
                             "not_applicable": 5}, res_no["summary"]
assert res_no["articles"]["6.1.4"]["verdict"] == "gap"
assert res_no["articles"]["A.10"]["verdict"] == "gap"
bad = dict(clean, attestations="fail")
res_bad = evaluate_pack(both, bad, iso)
for art in ("6.1.4", "8.4", "A.5", "A.10"):
    assert res_bad["articles"][art]["verdict"] == "fail", art
assert res_bad["articles"]["9.2"]["verdict"] == "pass"
nist = build_nist_ai_rmf_pack([base64.b64encode(p).decode() for _, p in operators])
res = evaluate_pack(both, clean, nist)
assert res["summary"] == {"pass": 15, "fail": 0, "gap": 0,
                          "not_applicable": 4}, res["summary"]
assert res["articles"]["MAP-5"]["verdict"] == "pass"
assert res["articles"]["GOVERN-6"]["verdict"] == "pass"
res_no = evaluate_pack(marked, clean, nist)
assert res_no["summary"] == {"pass": 11, "fail": 0, "gap": 4,
                             "not_applicable": 4}, res_no["summary"]
res_bad = evaluate_pack(both, bad, nist)
for art in ("GOVERN-6", "MAP-4", "MAP-5", "MANAGE-3"):
    assert res_bad["articles"][art]["verdict"] == "fail", art
print("6 pack evaluation: ISO 20/0/0/5 and NIST 15/0/0/4 with attestations; "
      "gap without them; fail when the attestations check fails")

print("ALL ATTESTATION ASSERTIONS OK")
