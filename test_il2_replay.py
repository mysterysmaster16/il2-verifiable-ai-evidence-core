#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Cold auditor / deterministic replay tests (2026-11-18, item 3):
`audit --replay` on an audit package -- no node, no service, no
network. Same package + same auditor key must give a byte-identical
report and certificate. House style: plain asserts, run directly.
"""
import base64
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey)

from il2_anchoring import IL2TimeStamper
from il2_auditor import (Auditor, build_audit_package,
                         build_witness_payload, compare_audit_packages,
                         load_audit_package, replay_audit_package)
from il2_attestations import SignerRegistry  # noqa: F401  (replay path)
from il2_fleet import (Fleet, FleetNode, canonical_bytes, create_genesis,
                       generate_ed25519_keypair, inclusion_proof,
                       leaf_hash, membership_walk, merkle_root)
from il2_overrides import OfficerRegistry, OverrideManager
from keys import Ed25519Signer, generate_ed25519_keypair as gen_keypair
from dsse_test_helpers import make_dsse_entry

FIXED = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
CONFIG = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
          "epoch_size": 5, "trust_threshold": 0.50}
AUD_PRIV, AUD_PUB = gen_keypair()
OFFICER = "officer-1"
REASON = ("Reviewed by the duty officer: the flagged output was verified "
          "correct against the source document; retry is approved for "
          "this incident only.")


def _b64(b):
    return base64.b64encode(b).decode()


def _decisions(node, phase):
    """6 leaves: ALLOW at dist 0.3/0.7, FLAG at 1.1 (eps 0.80)."""
    for i in range(6):
        dist = 0.3 + (i % 3) * 0.4
        flag = dist > 0.80
        node.record("FLAG" if flag else "ALLOW", 0.791, 0.80, dist,
                    "SEMANTIC_DRIFT" if flag else None,
                    hashlib.sha256(f"in:{phase}-{i}".encode()).hexdigest(),
                    hashlib.sha256(f"out:{phase}-{i}".encode()).hexdigest())


def _phase1(anchored=False):
    """Genesis + fleet + node-00 with 6 decision leaves + checkpoint 1."""
    operators = [gen_keypair() for _ in range(5)]
    genesis = create_genesis(FIXED, CONFIG, "policy-v1", operators, 3)
    for priv, _ in operators[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis,
                  tsa=IL2TimeStamper.generate() if anchored else None)
    priv, pub = gen_keypair()
    node = FleetNode("node-00", genesis, priv, pub)
    fleet.join(node)
    n1_priv, n1_pub = gen_keypair()
    fleet.join(FleetNode("node-01", genesis, n1_priv, n1_pub))
    _decisions(node, "a")
    node.checkpoint(force=True)
    return {"genesis": genesis, "fleet": fleet, "node": node,
            "priv": priv, "pub": pub, "n1_priv": n1_priv, "n1_pub": n1_pub}


def _rich(anchored=False):
    """Phase 1 + rotation + phase 2 + heartbeats + NODE_ADDED (16 leaves)."""
    st = _phase1(anchored=anchored)
    node = st["node"]
    new_priv, new_pub = gen_keypair()
    node.rotate_checkpoint_key(new_priv, new_pub, "node-00-k2")
    st["new_priv"] = new_priv
    st["new_pub"] = new_pub
    _decisions(node, "b")
    node.record_heartbeat(12)
    node.record_heartbeat(13)
    n1_id = hashlib.sha256(b"node-01").hexdigest()
    node.record_node_added(n1_id, st["n1_pub"], "op-1", "peer joined")
    st["n1_id"] = n1_id
    return st


def _replay(pkg, priv=AUD_PRIV, pub=AUD_PUB):
    return replay_audit_package(pkg, priv, pub)


def _cert_ok(report, pub=AUD_PUB):
    cert = report.certificate
    assert cert is not None, "expected a certificate"
    assert Ed25519Signer(public_key_bytes=pub).verify(
        canonical_bytes({k: v for k, v in cert.items()
                         if k != "signature_b64"}),
        cert["signature_b64"]), "certificate signature does not verify"
    return cert


EXPECTED_CHECKS = {"epoch_trust": "pass", "spot_check": "pass",
                   "grace_sequence": "pass", "human_overrides": "pass",
                   "attestations": "pass", "time_anchor": "skip",
                   "scope_gate": "skip", "heartbeat": "pass",
                   "key_lifecycle": "pass", "witness": "skip",
                   "membership": "pass", "governance_witness": "pass",
                   "super_checkpoints": "skip",
                   "anti_entropy": "skip",
                   "attestation_batches": "skip",
                   "pack_pipeline": "skip",
                   "jurisdiction_packs": "skip",
                   "tenant_binding": "skip",
                   "filtered_export": "skip"}

# 1. Build + replay passes, certificate verifies, replay is deterministic.
st = _rich()
pkg = build_audit_package(st["node"], fleet=st["fleet"])
assert len(pkg["leaves"]) == 16, pkg["leaves"]
assert len(pkg["checkpoints"]) == 2, pkg["checkpoints"]
assert pkg["checkpoints"][-1]["leaf_count"] == 16
rep = _replay(pkg)
assert rep.passed, rep.failures
assert rep.checks == EXPECTED_CHECKS, rep.checks
assert rep.cold_replay is True and rep.as_of_source == "export"
assert rep.quorum_view == "absent"
assert rep.as_of == pkg["exported_at_unix"]
cert = _cert_ok(rep)
assert "No independent quorum view" in cert["scope"], cert["scope"]
rep2 = _replay(pkg)
assert json.dumps(rep2.certificate, sort_keys=True) == \
    json.dumps(cert, sort_keys=True), "replay certificate not identical"
assert json.dumps(rep2.checks, sort_keys=True) == \
    json.dumps(rep.checks, sort_keys=True)
assert rep2.sample_seed == rep.sample_seed
print("1 build + replay passes, certificate verifies, deterministic: OK")

# 2. Tampered leaf / tampered checkpoint signature fail closed.
bad = copy.deepcopy(pkg)
bad["leaves"][3]["distance"] = 9.9
rep = _replay(bad)
assert not rep.passed, "tampered leaf passed"
assert any("consistency proof failed" in f for f in rep.failures), rep.failures
assert rep.certificate is None
bad = copy.deepcopy(pkg)
bad["checkpoints"][-1]["signature_b64"] = _b64(b"\x00" * 64)
rep = _replay(bad)
assert not rep.passed, "tampered checkpoint signature passed"
assert any("signature invalid" in f for f in rep.failures), rep.failures
print("2 tampered leaf / checkpoint signature fail closed: OK")

# 3. Trailing uncovered leaf fails closed.
bad = copy.deepcopy(pkg)
trailing = dict(pkg["leaves"][0])
trailing["seq"] = 16
bad["leaves"].append(trailing)
rep = _replay(bad)
assert not rep.passed, "trailing leaf passed"
assert any("not covered by any checkpoint" in f for f in rep.failures), \
    rep.failures
print("3 trailing uncovered leaf fails closed: OK")

# 4. Quorum view: matching passes, mismatched fails, absent discloses.
head2 = pkg["checkpoints"][-1]
root_hex = base64.b64decode(head2["root"]).hex()  # Python heads store root b64
qv = {"leaf_count": 16, "root_hex": root_hex, "source": "gossip"}
pkg_q = build_audit_package(st["node"], fleet=st["fleet"], quorum_view=qv)
rep = _replay(pkg_q)
assert rep.passed, rep.failures
assert rep.quorum_view == "present"
assert "No independent quorum view" not in rep.certificate["scope"]
bad_qv = {"leaf_count": 16, "root_hex": "00" * 32, "source": "gossip"}
pkg_bad = build_audit_package(st["node"], fleet=st["fleet"],
                              quorum_view=bad_qv)
rep = _replay(pkg_bad)
assert not rep.passed, "mismatched quorum view passed"
assert rep.quorum_view == "mismatch"
assert any("quorum's view" in f for f in rep.failures), rep.failures
print("4 quorum view present / mismatch / absent: OK")

# 5. Witness, offline: receipt + stored entry verifies; missing/junk fails.
payload = build_witness_payload(head2, 2, [])
new_key = Ed25519PrivateKey.from_private_bytes(st["new_priv"])
sig_b64 = _b64(new_key.sign(canonical_bytes(payload)))
artifact = {"payload": payload, "signature_b64": sig_b64,
            "pubkey_b64": _b64(st["new_pub"]),
            "algorithm_id": payload["algorithm_id"]}
artifact_hash = hashlib.sha256(canonical_bytes(artifact)).hexdigest()
ah_bytes = bytes.fromhex(artifact_hash)
root_hash = merkle_root([ah_bytes]).hex()
entry = make_dsse_entry(artifact, new_key, 0, [artifact_hash])
uuid = "entry-" + artifact_hash[:16]
receipt = {"backend": "rekor", "log_index": 0, "entry_uuid": uuid,
           "integrated_time": "1700000000", "tree_size": 1,
           "root_hash": root_hash, "witness_hash": artifact_hash,
           "artifact_signature_b64": sig_b64,
           "checkpoint_root": payload["merkle_root_hex"], "tsa_gen_time": 0}
pkg_w = build_audit_package(st["node"], fleet=st["fleet"],
                            witness_receipts={2: receipt},
                            witness_entries={uuid: entry})
rep = _replay(pkg_w)
assert rep.passed, rep.failures
assert rep.checks["witness"] == "pass", rep.checks
assert rep.witness_verified_seqs == [2], rep.witness_verified_seqs
pkg_noent = build_audit_package(st["node"], fleet=st["fleet"],
                                witness_receipts={2: receipt},
                                witness_entries={})
rep = _replay(pkg_noent)
assert not rep.passed and rep.checks["witness"] == "fail", rep.failures
bad_entry = copy.deepcopy(entry)
bad_entry["body"] = _b64(b"junk")
pkg_junk = build_audit_package(st["node"], fleet=st["fleet"],
                               witness_receipts={2: receipt},
                               witness_entries={uuid: bad_entry})
rep = _replay(pkg_junk)
assert not rep.passed and rep.checks["witness"] == "fail", rep.failures
print("5 witness offline (pass / missing entry / junk entry): OK")

# 6. Anchored fleet: time anchor passes, as-of is TSA time.
st_a = _rich(anchored=True)
pkg_a = build_audit_package(st_a["node"], fleet=st_a["fleet"])
rep = _replay(pkg_a)
assert rep.passed, rep.failures
assert rep.checks["time_anchor"] == "pass", rep.checks
assert rep.as_of_source == "tsa" and rep.as_of > 0, rep.as_of
print("6 anchored replay: time_anchor pass, as_of is TSA time: OK")

# 7. Attestation records: active attester passes, unknown attester fails.
good_att = [{"attester_node_id": st["n1_id"],
             "suspect_node_id": hashlib.sha256(b"node-99").hexdigest(),
             "seq": 16}]
pkg_att = build_audit_package(st["node"], fleet=st["fleet"],
                              attestations=good_att)
rep = _replay(pkg_att)
assert rep.passed, rep.failures
assert rep.checks["membership"] == "pass"
bad_att = [{"attester_node_id": hashlib.sha256(b"node-99").hexdigest(),
            "suspect_node_id": hashlib.sha256(b"node-99").hexdigest(),
            "seq": 16}]
pkg_badatt = build_audit_package(st["node"], fleet=st["fleet"],
                                 attestations=bad_att)
rep = _replay(pkg_badatt)
assert not rep.passed and rep.checks["membership"] == "fail", rep.failures
print("7 attestation records (active attester / unknown attester): OK")

# 8. Quarantine manifest: signed verifies, tampered fails.
node = st["node"]
root_b64 = _b64(node.root())
qseq = node._append_leaf({
    "event": "QUARANTINED", "decision": None,
    "policy_fingerprint": node.policy_fingerprint,
    "k": node.k_max, "epsilon": node.epsilon, "distance": 0.0,
    "breach": "GOSSIP_DIVERGENCE", "input_hash": "",
    "output_hash": root_b64})
assert qseq == 16
manifest = {"kind": "quarantine", "node_id": "node-00",
            "source_node_id": hashlib.sha256(b"node-99").hexdigest(),
            "source_envelope_seq": 3, "source_root": "aa" * 32,
            "source_leaf_count": 7,
            "local_root": node.root().hex(), "local_leaf_count": 17,
            "quarantine_leaf_seq": 16,
            "policy_fingerprint": "policy-v1",
            "reason": "GOSSIP_DIVERGENCE",
            "issued_at_ns": 1_700_000_000_000_000_000}
manifest["signature_b64"] = _b64(new_key.sign(canonical_bytes(manifest)))
pkg_m = build_audit_package(node, fleet=st["fleet"],
                            quarantine_manifests=[manifest])
assert pkg_m["checkpoints"][-1]["leaf_count"] == 17
rep = _replay(pkg_m)
assert rep.passed, rep.failures
assert rep.quarantine_count == 1
assert rep.quarantine_manifests_verified == 1
bad_m = copy.deepcopy(manifest)
bad_m["reason"] = "OTHER"
pkg_badm = build_audit_package(node, fleet=st["fleet"],
                               quarantine_manifests=[bad_m])
rep = _replay(pkg_badm)
assert not rep.passed, "tampered manifest passed"
assert any("quarantine manifest for leaf 16 does not verify" in f
           for f in rep.failures), rep.failures
print("8 quarantine manifest (signed verifies / tampered fails): OK")

# 9. CLI: exit 0 PASS, exit 1 FAIL, identical stdout, exit 2 unusable.
tmp = tempfile.mkdtemp(prefix="il2_replay_")
good_path = os.path.join(tmp, "pkg.json")
with open(good_path, "w") as f:
    json.dump(pkg, f)
cmd = [sys.executable, os.path.join(HERE, "il2_auditor.py"),
       "--replay", good_path, "--auditor-seed", "7"]
r1 = subprocess.run(cmd, capture_output=True, text=True, cwd=HERE)
r2 = subprocess.run(cmd, capture_output=True, text=True, cwd=HERE)
assert r1.returncode == 0, r1.stdout + r1.stderr
assert "PASS" in r1.stdout
assert r1.stdout == r2.stdout, "CLI output not deterministic"
bad_path = os.path.join(tmp, "bad.json")
with open(bad_path, "w") as f:
    json.dump(bad, f)
r3 = subprocess.run([sys.executable, os.path.join(HERE, "il2_auditor.py"),
                     "--replay", bad_path, "--auditor-seed", "7"],
                    capture_output=True, text=True, cwd=HERE)
assert r3.returncode == 1 and "FAIL" in r3.stdout, r3.stdout
unusable = copy.deepcopy(pkg)
unusable["package_version"] = 99
un_path = os.path.join(tmp, "unusable.json")
with open(un_path, "w") as f:
    json.dump(unusable, f)
r4 = subprocess.run([sys.executable, os.path.join(HERE, "il2_auditor.py"),
                     "--replay", un_path, "--auditor-seed", "7"],
                    capture_output=True, text=True, cwd=HERE)
assert r4.returncode == 2 and "UNUSABLE" in r4.stdout, r4.stdout
print("9 CLI (exit 0/1/2, deterministic stdout): OK")

# 10. compare_audit_packages: match / fork / behind / membership diverge.
assert compare_audit_packages(pkg, copy.deepcopy(pkg))["status"] == "match"
forked = copy.deepcopy(pkg)
forked["leaves"][3]["distance"] = 9.9
cmp = compare_audit_packages(pkg, forked)
assert cmp["status"] == "diverge", cmp
assert "seq 3" in cmp["divergences"][0], cmp
st1 = _phase1()
pkg_prefix = build_audit_package(st1["node"], fleet=st1["fleet"])
cmp = compare_audit_packages(pkg, pkg_prefix)
assert cmp["status"] == "behind", cmp
print("10 compare (match / fork / behind): OK")

# 11. Override fail-closed: no officer registry fails, with it passes.
operators = [gen_keypair() for _ in range(5)]
genesis = create_genesis(FIXED, CONFIG, "policy-v1", operators, 3)
for priv, _ in operators[:3]:
    genesis.add_signature(priv)
fleet = Fleet(genesis)
registry = OfficerRegistry()
officer_priv, officer_pub = gen_keypair()
registry.register_officer(OFFICER, officer_pub)
node = FleetNode("node-00", genesis, *gen_keypair())
fleet.join(node)
incident_in = hashlib.sha256(b"in:incident").hexdigest()
for i in range(5):
    node.record("FLAG", 0.791, 0.80, 1.00, "SEMANTIC_DRIFT",
                hashlib.sha256(f"in:{i}".encode()).hexdigest(),
                hashlib.sha256(f"out:{i}".encode()).hexdigest())
trip_seq = node.record("DENY", 0.791, 0.80, 1.00, "TRIP", incident_in,
                       hashlib.sha256(b"out:trip").hexdigest())
trip_hash = leaf_hash(canonical_bytes(node.leaves[trip_seq])).hex()
manager = OverrideManager(registry)
payload = manager.create_override_payload(
    OFFICER, officer_priv, trip_hash, incident_in,
    hashlib.sha256(b"out:trip").hexdigest(), "TRIP", REASON)
ov_seq = node.record_override(payload)
node.record("ALLOW", 0.791, 0.80, 1.00, "SEMANTIC_DRIFT", incident_in,
            hashlib.sha256(b"out:retry").hexdigest(), override_ref=ov_seq)
pkg_no_reg = build_audit_package(node, fleet=fleet)
rep = _replay(pkg_no_reg)
assert not rep.passed, "override without registry passed"
assert rep.checks["human_overrides"] == "fail", rep.checks
assert any("no officer registry" in f for f in rep.failures), rep.failures
pkg_reg = build_audit_package(
    node, fleet=fleet, officer_pubkeys_b64={OFFICER: _b64(officer_pub)})
rep = _replay(pkg_reg)
assert rep.passed, rep.failures
assert rep.checks["human_overrides"] == "pass"
assert rep.override_count == 1
print("11 override fail-closed without registry, passes with it: OK")

print("test_il2_replay: ALL 11 SECTIONS OK")
