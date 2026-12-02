#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Certification page tests (2026-11-20):
`tools/make_certification_page.py` -- a standalone HTML page
rendering the signed audit report and certificate for a human
verifier, from a cold replay package (optionally plus a live
export). House style: plain asserts, run directly.

The Rust side (leaf_shape == "rust") is covered by the live
run: the page is generated there from the real exports and
asserted CERTIFIED with the cold certificate's hash.
"""
import base64
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))
sys.path.insert(0, os.path.join(HERE, "tools"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey)

import make_certification_page as mcp
from il2_anchoring import IL2TimeStamper
from il2_auditor import (build_audit_package, build_provenance_graph,
                         build_witness_payload, canonical_bytes,
                         compare_live_cold, replay_signed_report)
from il2_fleet import (Fleet, FleetNode, canonical_bytes as _cb,
                       create_genesis, generate_ed25519_keypair,
                       inclusion_proof, merkle_root)
from keys import generate_ed25519_keypair as gen_keypair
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


def _phase1(anchored=False):
    operators = [gen_keypair() for _ in range(5)]
    genesis = create_genesis(FIXED, CONFIG, "policy-v1", operators, 3)
    for priv, _ in operators[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis,
                  tsa=IL2TimeStamper.generate() if anchored else None)
    priv, pub = gen_keypair()
    node = FleetNode("node-00", genesis, priv, pub)
    fleet.join(node)
    _decisions(node, "a")
    node.checkpoint(force=True)
    _decisions(node, "b")
    node.checkpoint(force=True)
    return {"genesis": genesis, "fleet": fleet, "node": node,
            "priv": priv, "pub": pub}


def _quorum_receipt(st, seq):
    """A Rekor quorum receipt for checkpoint `seq` (1-based)."""
    node = st["node"]
    head = node.checkpoints[seq - 1]
    payload = build_witness_payload(head, seq, [])
    signer = Ed25519PrivateKey.from_private_bytes(st["priv"])
    sig_b64 = _b64(signer.sign(_cb(payload)))
    artifact = {"payload": payload, "signature_b64": sig_b64,
                "pubkey_b64": _b64(st["pub"]),
                "algorithm_id": payload["algorithm_id"]}
    artifact_hash = hashlib.sha256(_cb(artifact)).hexdigest()
    ah_bytes = bytes.fromhex(artifact_hash)
    root_hash = merkle_root([ah_bytes]).hex()
    entry = make_dsse_entry(artifact, signer, 0, [artifact_hash])
    uuid = "entry-" + artifact_hash[:16]
    flat = {"backend": "rekor", "log_index": 0, "entry_uuid": uuid,
            "integrated_time": "1700000000", "tree_size": 1,
            "root_hash": root_hash, "witness_hash": artifact_hash,
            "artifact_signature_b64": sig_b64,
            "checkpoint_root": payload["merkle_root_hex"], "tsa_gen_time": 0}
    receipt = {"required_witnesses": 1,
               "successful_witnesses": ["rekor"],
               "witness_hash": artifact_hash,
               "previous_witness_hash": None,
               "receipts": {"rekor": flat}}
    return receipt, {uuid: entry}


def _pkg(st, **kw):
    return build_audit_package(st["node"], fleet=st["fleet"], **kw)


def _page(cold, live=None, note=None):
    return mcp.build_page(cold, live, AUD_PRIV, AUD_PUB, 1, note=note)


def _rich_pkg():
    st = _phase1(anchored=True)
    receipt, entries = _quorum_receipt(st, 2)
    return _pkg(st, witness_receipts={2: receipt},
                witness_entries=entries)


# 1. Passing package: CERTIFIED, standalone, deterministic.
cold = _rich_pkg()
page1 = _page(cold)
assert "CERTIFIED" in page1, page1[:500]
assert "NOT CERTIFIED" not in page1
assert "node-00" in page1
assert "Supreme Auditor" in page1
assert "sha256:" in page1  # auditor pin
for banned in ("http://", "https://", "<script", "<link", "src="):
    assert banned not in page1, banned
time.sleep(1.1)  # cross a wall-clock second: no wall-clock on the page
page2 = _page(cold)
assert page1 == page2, "page is not deterministic"
print("1 passing package: CERTIFIED, standalone, deterministic: OK")

# 2. Hashes on the page match a fresh recomputation.
report, signed = replay_signed_report(cold, AUD_PRIV, AUD_PUB)
cert_sha = hashlib.sha256(canonical_bytes(report.certificate)).hexdigest()
report_sha = hashlib.sha256(canonical_bytes(signed)).hexdigest()
assert cert_sha in page1, "certificate hash missing from the page"
assert report_sha in page1, "signed-report hash missing from the page"
assert signed["auditor_version"] in page1, "auditor pin missing"
assert str(signed["issued_at_unix"]) in page1
assert str(cold["exported_at_unix"]) in page1
print("2 page hashes match a fresh recomputation: OK")

# 3. Failing package: NOT CERTIFIED, failures listed, no certificate.
bad = copy.deepcopy(cold)
bad["leaves"][3]["distance"] = 9.9
page_bad = _page(bad)
assert "NOT CERTIFIED" in page_bad
assert "(no certificate" in page_bad
assert "failures" in page_bad.lower()
print("3 failing package: NOT CERTIFIED, no certificate: OK")

# 4. Live-vs-cold: match, divergent, incomparable.
live = copy.deepcopy(cold)
page_match = _page(cold, live)
assert "CERTIFIED" in page_match and "NOT CERTIFIED" not in page_match
assert "match" in page_match
assert "Live-vs-cold" in page_match
div = copy.deepcopy(cold)
div["witness_receipts"]["2"]["witness_hash"] = "00" * 32
page_div = _page(cold, div)
assert "NOT CERTIFIED" in page_div
assert "divergent" in page_div
assert "receipt seq 2 differs" in page_div
fork = copy.deepcopy(cold)
fork["leaves"][3]["distance"] = 9.9
page_fork = _page(cold, fork)
assert "NOT CERTIFIED" in page_fork
assert "incomparable" in page_fork
assert "first differing leaf seq 3" in page_fork
print("4 live-vs-cold match / divergent / incomparable: OK")

# 5. Escaping: a node id carrying markup renders escaped, never raw.
st = _phase1()
st["node"].node_id = "node-<script>alert(1)</script>"
evil = _pkg(st)
page_evil = _page(evil)
assert "node-&lt;script&gt;alert(1)&lt;/script&gt;" in page_evil
assert "<script>alert(1)</script>" not in page_evil
assert "<script" not in page_evil
print("5 escaping: markup in the node id renders escaped: OK")

# 6. CLI: exit 0 on a good package, exit 2 on an unusable one;
# a signed report that does not verify is refused.
with tempfile.TemporaryDirectory() as d:
    cold_path = os.path.join(d, "cold.json")
    out_path = os.path.join(d, "page.html")
    with open(cold_path, "w", encoding="utf-8") as f:
        json.dump(cold, f)
    r = subprocess.run([sys.executable,
                        os.path.join(HERE, "tools",
                                     "make_certification_page.py"),
                        "--package", cold_path, "--out", out_path],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert os.path.exists(out_path) and os.path.getsize(out_path) > 1000
    with open(out_path, encoding="utf-8") as f:
        assert "CERTIFIED" in f.read()
    r = subprocess.run([sys.executable,
                        os.path.join(HERE, "tools",
                                     "make_certification_page.py"),
                        "--package", os.path.join(d, "nope.json"),
                        "--out", out_path],
                       capture_output=True, text=True)
    assert r.returncode == 2, r
orig = mcp.verify_signed_report
try:
    mcp.verify_signed_report = lambda rep, pub: (False, ["forged"])
    try:
        _page(cold)
        raise AssertionError("unverified report was not refused")
    except ValueError as e:
        assert "does not verify" in str(e), e
finally:
    mcp.verify_signed_report = orig
print("6 CLI exit codes + unverified-report refusal: OK")

# 7. Provenance: counts on the page match the graph, and the
# structural verification result is reported.
graph = build_provenance_graph(cold)
assert f"<th>Nodes</th><td>{len(graph['nodes'])}</td>" in page1
assert f"<th>Edges</th><td>{len(graph['edges'])}</td>" in page1
kinds = {}
for e in graph["edges"]:
    kinds[e["kind"]] = kinds.get(e["kind"], 0) + 1
for kind, n in kinds.items():
    assert f"<th>{kind}</th><td>{n}</td>" in page1, kind
assert "Structural verification" in page1 and "pass" in page1
print("7 provenance counts match the graph: OK")

# 8. No wall-clock: the page carries the report's issued_at and
# the package's exported_at / as-of, and nothing else dated.
# (Determinism in section 1, across a second boundary, is the
# direct guard; here we check the rendered dates are the data's.)
assert "1970-01-01" not in page1, "as-of fell back to epoch 0"
print("8 no wall-clock: rendered dates are the data's: OK")

print("ALL CERTIFICATION PAGE TESTS OK")
