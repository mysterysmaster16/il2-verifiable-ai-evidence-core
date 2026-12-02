#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Signed audit reports + provenance graph tests (2026-11-18, Item 9):
the signed report wraps the certificate with issued_at, the
auditor's code-hash version, the verified-evidence summary, and
the provenance graph, under the auditor's own signature -- issued
pass or fail. House style: plain asserts, run directly.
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

from il2_anchoring import IL2TimeStamper
from il2_auditor import (Auditor, auditor_version,
                         build_audit_package, build_provenance_graph,
                         build_witness_payload, event_payload_from_leaf,
                         replay_signed_report, verify_provenance_graph,
                         verify_signed_report)
from il2_crypto import generate_keypair as crypto_keypair
from il2_fleet import (Fleet, FleetNode, canonical_bytes, create_genesis,
                       generate_ed25519_keypair, inclusion_proof,
                       merkle_root)
from keys import Ed25519Signer, generate_ed25519_keypair as gen_keypair
from dsse_test_helpers import make_dsse_entry

FIXED = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
CONFIG = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
          "epoch_size": 5, "trust_threshold": 0.50}
AUD_PRIV, AUD_PUB = gen_keypair()


def _b64(b):
    return base64.b64encode(b).decode()


def _decisions(node, phase):
    for i in range(6):
        dist = 0.3 + (i % 3) * 0.4
        flag = dist > 0.80
        node.record("FLAG" if flag else "ALLOW", 0.791, 0.80, dist,
                    "SEMANTIC_DRIFT" if flag else None,
                    hashlib.sha256(f"in:{phase}-{i}".encode()).hexdigest(),
                    hashlib.sha256(f"out:{phase}-{i}".encode()).hexdigest())


def _artifact(payload, priv, pub):
    sig = Ed25519Signer(private_key_bytes=priv).sign(
        canonical_bytes(payload))
    return {"payload": payload, "signature_b64": sig,
            "pubkey_b64": _b64(pub),
            "algorithm_id": payload["algorithm_id"]}


# DSSE entries come from dsse_test_helpers.make_dsse_entry (2026-11-27).


def _quorum_receipt(witness_hash, previous, rekor):
    return {"required_witnesses": 1,
            "successful_witnesses": ["rekor"],
            "witness_hash": witness_hash,
            "previous_witness_hash": previous,
            "receipts": {"rekor": rekor}}


def _evidence_pkg():
    """Anchored node, 2 checkpoints, 2 NODE_ADDED leaves (one
    witnessed, one not), a QUORUM_REVOCATION leaf, quorum witness
    receipts for both checkpoints + the first event, and one
    attestation record linking the revocation to its attester."""
    operators = [gen_keypair() for _ in range(5)]
    genesis = create_genesis(FIXED, CONFIG, "policy-v1", operators, 3)
    for priv, _ in operators[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis, tsa=IL2TimeStamper.generate())
    priv, pub = gen_keypair()
    node = FleetNode("node-00", genesis, priv, pub)
    fleet.join(node)
    n1_priv, n1_pub = gen_keypair()
    n2_priv, n2_pub = gen_keypair()
    fleet.join(FleetNode("node-01", genesis, n1_priv, n1_pub))
    fleet.join(FleetNode("node-02", genesis, n2_priv, n2_pub))
    n1_id = hashlib.sha256(b"node-01").hexdigest()
    n2_id = hashlib.sha256(b"node-02").hexdigest()
    _decisions(node, "a")
    node.checkpoint(force=True)
    _decisions(node, "b")
    node.record_heartbeat(12)
    node.record_node_added(n1_id, n1_pub, "op-1", "peer joined")
    add1_seq = len(node.leaves) - 1
    node.record_node_added(n2_id, n2_pub, "op-1", "peer joined")
    add2_seq = len(node.leaves) - 1
    node._append_leaf({
        "event": "QUARANTINED", "decision": None,
        "policy_fingerprint": node.policy_fingerprint,
        "k": node.k_max, "epsilon": node.epsilon, "distance": 0.0,
        "breach": "QUORUM_REVOCATION", "input_hash": "",
        "output_hash": _b64(node.root()),
        "suspect_node_id": n2_id, "attestations": 1, "needed": 1})
    rev_seq = len(node.leaves) - 1
    node.checkpoint(force=True)
    heads = list(node.checkpoints)
    tokens = {i + 1: [cp["timestamp_token"]]
              for i, cp in enumerate(heads)}
    arts, hashes = [], []
    prev = None
    for i, cp in enumerate(heads):
        payload = build_witness_payload(cp, i + 1, tokens[i + 1], prev)
        art = _artifact(payload, priv, pub)
        arts.append(art)
        h = hashlib.sha256(canonical_bytes(art)).hexdigest()
        hashes.append(h)
        prev = h
    ev_leaf = node.leaves[add1_seq]
    ev_payload = event_payload_from_leaf(ev_leaf)
    ev_art = _artifact(ev_payload, priv, pub)
    ev_hash = hashlib.sha256(canonical_bytes(ev_art)).hexdigest()
    tree = hashes + [ev_hash]
    entries, receipts = {}, {}
    for i, art in enumerate(arts):
        uuid = f"entry-{hashes[i][:16]}"
        entries[uuid] = make_dsse_entry(art, priv, i, tree)
        receipts[i + 1] = _quorum_receipt(
            hashes[i], hashes[i - 1] if i else None,
            {"backend": "rekor", "log_index": i, "entry_uuid": uuid,
             "integrated_time": "1700000000", "tree_size": len(tree),
             "root_hash": merkle_root(
                 [bytes.fromhex(h) for h in tree]).hex(),
             "witness_hash": hashes[i],
             "artifact_signature_b64": art["signature_b64"],
             "checkpoint_root": arts[i]["payload"]["merkle_root_hex"],
             "tsa_gen_time": arts[i]["payload"]["tsa_gen_time"]})
    ev_uuid = f"entry-{ev_hash[:16]}"
    entries[ev_uuid] = make_dsse_entry(ev_art, priv, 2, tree)
    ev_receipts = {f"NODE_ADDED:{add1_seq}": _quorum_receipt(
        ev_hash, None,
        {"backend": "rekor", "log_index": 2, "entry_uuid": ev_uuid,
         "integrated_time": "1700000000", "tree_size": len(tree),
         "root_hash": merkle_root(
             [bytes.fromhex(h) for h in tree]).hex(),
         "witness_hash": ev_hash,
         "artifact_signature_b64": ev_art["signature_b64"],
         "checkpoint_root": arts[1]["payload"]["merkle_root_hex"],
         "tsa_gen_time": arts[1]["payload"]["tsa_gen_time"]})}
    pkg = build_audit_package(
        node, fleet, witness_receipts=receipts,
        witness_entries=entries, tsa_tokens_by_seq=tokens,
        event_receipts=ev_receipts, event_entries=entries)
    # The Rust export carries raw attestation records under this
    # key (the membership attestation input is `attestations`);
    # the graph reads them from here.
    pkg["attestation_records"] = [{"attester_node_id_hex": n1_id,
                                   "suspect_node_id_hex": n2_id,
                                   "seq": rev_seq}]
    # The Rust export carries the membership snapshot; the
    # Python package builder does not -- set it the way the
    # export would (evidence-bundle shape).
    from il2_fleet import membership_walk
    walked = membership_walk(node.leaves)
    pkg["membership"] = {
        hex_id: {"public_key_sha256": fp}
        for hex_id, fp in walked["active"].items()}
    return {"pkg": pkg, "node": node, "fleet": fleet,
            "add1_seq": add1_seq, "add2_seq": add2_seq,
            "rev_seq": rev_seq, "priv": priv, "pub": pub}


# --- section 1: report shape + standalone verification ---
st = _evidence_pkg()
pkg = st["pkg"]
report, signed = replay_signed_report(pkg, AUD_PRIV, AUD_PUB)
assert report.passed, report.failures
assert signed["report_version"] == 1
assert signed["issued_at_unix"] == pkg["exported_at_unix"]
assert signed["auditor_version"] == auditor_version()
assert signed["auditor_pubkey_b64"] == _b64(AUD_PUB)
assert signed["algorithm_id"] == "ed25519"
assert signed["node_id"] == "node-00"
assert signed["passed"] is True and signed["failures"] == []
assert signed["certificate"] is not None
assert signed["certificate"]["node_id"] == "node-00"
v = signed["verified"]
assert [c["seq"] for c in v["checkpoints"]] == [1, 2], v["checkpoints"]
assert [c["leaf_count"] for c in v["checkpoints"]] == [6, 16], v
assert v["tsa"]["mode"] == "single" and v["tsa"]["coverage"] == "1/1"
assert v["tsa"]["verified_seqs"] == [1, 2], v["tsa"]
assert v["witnesses"]["required"] == 1
assert v["witnesses"]["verified_seqs"] == [1, 2], v["witnesses"]
assert v["witnesses"]["quorum_seqs"] == [1, 2], v["witnesses"]
assert v["events"]["witnessed_seqs"] == [st["add1_seq"]], v["events"]
assert sorted(v["events"]["unwitnessed_seqs"]) == sorted(
    [st["add2_seq"], st["rev_seq"]]), v["events"]
assert v["quorum_view"] == "absent"
ok, reasons = verify_signed_report(signed, AUD_PUB)
assert ok, reasons
print("section 1: report shape + standalone verification OK")

# --- section 2: tampering any signed field fails verification ---
for label, mutate in [
        ("issued_at", lambda d: d.update(issued_at_unix=1)),
        ("passed", lambda d: d.update(passed=False)),
        ("checks", lambda d: d["checks"].update(epoch_trust="fail")),
        ("certificate scope",
         lambda d: d["certificate"].update(scope="tampered")),
        ("provenance node",
         lambda d: d["provenance"]["nodes"][0].update(label="tampered")),
        ("failures", lambda d: d.update(failures=["forged"]))]:
    bad = copy.deepcopy(signed)
    mutate(bad)
    ok, reasons = verify_signed_report(bad, AUD_PUB)
    assert not ok, (label, reasons)
    assert any("does not verify" in r or "disagree" in r
               for r in reasons), (label, reasons)
bad = copy.deepcopy(signed)
bad["signature_b64"] = _b64(b"\x00" * 64)
ok, _ = verify_signed_report(bad, AUD_PUB)
assert not ok
ok, _ = verify_signed_report(signed, gen_keypair()[1])
assert not ok, "wrong auditor key must fail"
print("section 2: tampering fails verification OK")

# --- section 3: determinism is conditional on issued_at only ---
_, s1 = replay_signed_report(pkg, AUD_PRIV, AUD_PUB, issued_at=111)
_, s2 = replay_signed_report(pkg, AUD_PRIV, AUD_PUB, issued_at=111)
assert canonical_bytes(s1) == canonical_bytes(s2), "same inputs differ"
_, s3 = replay_signed_report(pkg, AUD_PRIV, AUD_PUB, issued_at=222)
assert canonical_bytes(s1) != canonical_bytes(s3)
assert s1["certificate"] == s3["certificate"], "certificate must not move"
ok, _ = verify_signed_report(s3, AUD_PUB)
assert ok
print("section 3: determinism conditional on issued_at OK")

# --- section 4: a failing audit gets a signed report, no certificate ---
bad_pkg = copy.deepcopy(pkg)
bad_pkg["leaves"][2]["distance"] = 9.9
report2, signed2 = replay_signed_report(bad_pkg, AUD_PRIV, AUD_PUB)
assert not report2.passed and report2.failures, "expected a failure"
assert signed2["passed"] is False
assert signed2["certificate"] is None
assert signed2["failures"] == report2.failures
ok, reasons = verify_signed_report(signed2, AUD_PUB)
assert ok, reasons
print("section 4: failing audit yields a signed report, no certificate OK")

# --- section 5: the version is the file's own hash ---
with open(os.path.join(HERE, "il2_auditor.py"), "rb") as f:
    expect = "sha256:" + hashlib.sha256(f.read()).hexdigest()
assert auditor_version() == expect
print("section 5: auditor_version is the file hash OK")

# --- section 6: provenance graph completeness + structural check ---
graph = signed["provenance"]
kinds = {}
for n in graph["nodes"]:
    kinds[n["kind"]] = kinds.get(n["kind"], 0) + 1
assert kinds.get("checkpoint") == 2, kinds
assert kinds.get("tsa_token") == 2, kinds
assert kinds.get("witness_receipt") == 3, kinds  # 2 checkpoints + 1 event
assert kinds.get("rekor_entry") == 3, kinds
assert kinds.get("governance_event") == 3, kinds
assert kinds.get("attestation") == 1, kinds
assert kinds.get("peer") == 1, kinds
assert kinds.get("membership") == 1, kinds
ekinds = {}
for e in graph["edges"]:
    ekinds[e["kind"]] = ekinds.get(e["kind"], 0) + 1
assert ekinds.get("anchored_by") == 2, ekinds
assert ekinds.get("witnessed_by") == 3, ekinds
assert ekinds.get("recorded_in") == 3, ekinds
assert ekinds.get("covers") == 4, ekinds  # 3 events + membership
assert ekinds.get("attested_by") == 1, ekinds
assert ekinds.get("by") == 1, ekinds
ok, reasons = verify_provenance_graph(graph, pkg)
assert ok, reasons
# The unwitnessed events have no witnessed_by edge, and that is
# a visible gap, not a silent one.
unwit = [f"event:NODE_ADDED:{st['add2_seq']}",
         f"event:QUORUM_REVOCATION:{st['rev_seq']}"]
for eid in unwit:
    assert not any(e["from"] == eid and e["kind"] == "witnessed_by"
                   for e in graph["edges"]), eid
# Dropping an edge or a node fails the structural check.
g2 = copy.deepcopy(graph)
g2["edges"] = [e for e in g2["edges"]
               if not (e["from"] == "checkpoint:1"
                       and e["kind"] == "anchored_by")]
ok, reasons = verify_provenance_graph(g2, pkg)
assert not ok and any("anchored_by" in r for r in reasons), reasons
g3 = copy.deepcopy(graph)
g3["nodes"] = [n for n in g3["nodes"] if n["id"] != "witness:2"]
ok, reasons = verify_provenance_graph(g3, pkg)
assert not ok, reasons
# A package with no receipts: checkpoints carry no witnessed_by
# edges, and the graph still verifies.
bare = build_audit_package(st["node"], st["fleet"])
g4 = build_provenance_graph(bare)
assert not any(e["kind"] == "witnessed_by" for e in g4["edges"]), g4
ok, reasons = verify_provenance_graph(g4, bare)
assert ok, reasons
print("section 6: provenance graph completeness + structural check OK")

# --- section 7: Ed448 auditor + the --report CLI ---
priv448, pub448 = crypto_keypair("ed448")
report7, signed7 = replay_signed_report(pkg, priv448, pub448)
assert signed7["algorithm_id"] == "ed448"
assert signed7["certificate"]["algorithm_id"] == "ed448"
ok, reasons = verify_signed_report(signed7, pub448)
assert ok, reasons
with tempfile.TemporaryDirectory() as d:
    pkg_path = os.path.join(d, "pkg.json")
    rep_path = os.path.join(d, "report.json")
    with open(pkg_path, "w", encoding="utf-8") as f:
        json.dump(pkg, f)
    r = subprocess.run(
        [sys.executable, os.path.join(HERE, "il2_auditor.py"),
         "--replay", pkg_path, "--auditor-seed", "1",
         "--report", rep_path],
        capture_output=True, text=True, cwd=HERE)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "signed report" in r.stdout, r.stdout
    with open(rep_path, encoding="utf-8") as f:
        cli_signed = json.load(f)
    seed_priv = hashlib.sha256(b"il2-replay-auditor:1").digest()
    seed_pub = Ed25519Signer(
        private_key_bytes=seed_priv).public_material()["public_key_b64"]
    ok, reasons = verify_signed_report(
        cli_signed, base64.b64decode(seed_pub))
    assert ok, reasons
    assert cli_signed["issued_at_unix"] == pkg["exported_at_unix"]
print("section 7: Ed448 auditor + --report CLI OK")

print("test_il2_signed_reports: ALL 7 SECTIONS OK")
