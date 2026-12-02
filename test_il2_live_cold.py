#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Live-vs-cold certificate check tests (2026-11-20):
`compare_live_cold` -- the stored ("cold") export is the
reference; the freshly fetched ("live") export must still
describe the same node over the cold package's boundary,
replayed through the same offline auditor with the same key,
certificates compared byte-for-byte. House style: plain
asserts, run directly.

The Rust side of this (leaf_shape == "rust" scope sentences)
is covered by the live run: the real export carries rust
leaves and the live-vs-cold checks there assert MATCH, which
implies byte-identical certificates including the rust scope
text.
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
from il2_auditor import (build_audit_package, build_witness_payload,
                         compare_live_cold, replay_audit_package)
from il2_fleet import (Fleet, FleetNode, canonical_bytes, create_genesis,
                       generate_ed25519_keypair, inclusion_proof,
                       merkle_root, peer_attestation_canonical)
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
    n1_priv, n1_pub = gen_keypair()
    fleet.join(FleetNode("node-01", genesis, n1_priv, n1_pub))
    _decisions(node, "a")
    node.checkpoint(force=True)
    return {"genesis": genesis, "fleet": fleet, "node": node,
            "priv": priv, "pub": pub, "n1_priv": n1_priv, "n1_pub": n1_pub}


def _rich(anchored=False):
    """16 leaves, 2 checkpoints (cp1: 6 leaves, cp2: 16)."""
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
    # Cut cp2 here (build_audit_package would cut it lazily);
    # the quorum-view helpers name checkpoints, so both heads
    # must exist before any package is built.
    node.checkpoint(force=True)
    return st


def _qv(st, seq):
    """Quorum view naming checkpoint `seq` (1-based): the head's
    leaf count and root, as the Rust export builds it from
    witness_sent (two peers accepted it)."""
    head = st["node"].checkpoints[seq - 1]
    return {"leaf_count": head["leaf_count"],
            "root_hex": base64.b64decode(head["root"]).hex(),
            "checkpoint_seq": seq,
            "accepting_peers": ["aa" * 32, "bb" * 32],
            "accepting_peer_count": 2, "peer_count": 2}


def _quorum_receipt(st, seq, backends=("rekor",)):
    """A quorum receipt for checkpoint `seq` (1-based) with a
    Rekor entry (and optionally an S3 object) behind it.
    Returns (receipt, entries, s3_objects). The artifact is
    signed by the key in force at that checkpoint -- the audit
    passes the node's current checkpoint key, so only the
    latest checkpoint's receipt verifies after a rotation."""
    node = st["node"]
    head = node.checkpoints[seq - 1]
    payload = build_witness_payload(head, seq, [])
    key_priv = st["new_priv"] if seq == 2 else st["priv"]
    key_pub = st["new_pub"] if seq == 2 else st["pub"]
    signer = Ed25519PrivateKey.from_private_bytes(key_priv)
    sig_b64 = _b64(signer.sign(canonical_bytes(payload)))
    artifact = {"payload": payload, "signature_b64": sig_b64,
                "pubkey_b64": _b64(key_pub),
                "algorithm_id": payload["algorithm_id"]}
    artifact_hash = hashlib.sha256(canonical_bytes(artifact)).hexdigest()
    ah_bytes = bytes.fromhex(artifact_hash)
    root_hash = merkle_root([ah_bytes]).hex()
    entry = make_dsse_entry(artifact, signer, 0, [artifact_hash])
    uuid = "entry-" + artifact_hash[:16]
    flat = {"backend": "rekor", "log_index": 0, "entry_uuid": uuid,
            "integrated_time": "1700000000", "tree_size": 1,
            "root_hash": root_hash, "witness_hash": artifact_hash,
            "artifact_signature_b64": sig_b64,
            "checkpoint_root": payload["merkle_root_hex"], "tsa_gen_time": 0}
    entries = {uuid: entry}
    s3_objects = {}
    receipts = {"rekor": flat}
    if "s3" in backends:
        url = "https://s3.example/bucket/node-00/cp%d.json" % seq
        receipts["s3"] = {"backend": "s3", "object_url": url,
                          "witness_hash": artifact_hash}
        s3_objects[url] = _b64(canonical_bytes(artifact))
    receipt = {"required_witnesses": 1,
               "successful_witnesses": sorted(receipts),
               "witness_hash": artifact_hash,
               "previous_witness_hash": None,
               "receipts": receipts}
    return receipt, entries, s3_objects


def _attestation_record(st, kind, detail, suspect=None, seq=1):
    """A well-formed record signed by node-01 (a fleet member)
    over the canonical attestation bytes. Roadmap 7 (D4
    shape): the record carries the freshness fields; seq is
    per-attester monotonic, so the two records from node-01
    in this test take seq 1 and 2."""
    attester = hashlib.sha256(b"node-01").hexdigest()
    suspect = suspect or hashlib.sha256(b"node-99").hexdigest()
    issued = 1700000000000000000
    canonical = peer_attestation_canonical(
        bytes.fromhex(attester), bytes.fromhex(suspect),
        kind, detail, "ed25519",
        issued_at_ns=issued, expires_at_ns=issued + 86400000000000,
        attester_seq=seq)
    sig = Ed25519PrivateKey.from_private_bytes(
        st["n1_priv"]).sign(canonical)
    return {"attester_node_id_hex": attester,
            "suspect_node_id_hex": suspect,
            "failure_kind": kind,
            "detail": detail,
            "signature_b64": _b64(sig),
            "received_at_ns": 1700000000000000000,
            "issued_at_ns": issued,
            "expires_at_ns": issued + 86400000000000,
            "attester_seq": seq,
            "algorithm": "ed25519"}


def _compare(live, cold):
    return compare_live_cold(live, cold, AUD_PRIV, AUD_PUB)


def _pkg(st, **kw):
    return build_audit_package(st["node"], fleet=st["fleet"], **kw)


# 1. Identical packages match; certificates byte-identical.
st = _rich()
cold = _pkg(st, quorum_view=_qv(st, 2))
live = copy.deepcopy(cold)
res = _compare(live, cold)
assert res["verdict"] == "match", res
assert res["certificates_identical"] is True
assert res["expected_divergences"] == [], res
assert res["boundary"] == {"leaf_count": 16, "checkpoint_seq": 2,
                           "last_root_hex": _qv(st, 2)["root_hex"]}, res
assert json.dumps(res["cold_certificate"], sort_keys=True) == \
    json.dumps(res["live_certificate"], sort_keys=True)
print("1 identical packages match, certificates byte-identical: OK")

# 2. Quorum view: present / present-lagged / mismatch / bad seq.
rep = replay_audit_package(_pkg(st, quorum_view=_qv(st, 2)), AUD_PRIV, AUD_PUB)
assert rep.passed, rep.failures
assert rep.quorum_view == "present" and rep.quorum_view_seq == 2
assert "matches the latest checkpoint" in rep.certificate["scope"]
assert "No independent quorum view" not in rep.certificate["scope"]
rep = replay_audit_package(_pkg(st, quorum_view=_qv(st, 1)), AUD_PRIV, AUD_PUB)
assert rep.passed, rep.failures
assert rep.quorum_view == "present-lagged" and rep.quorum_view_seq == 1
assert "checkpoint 1 of 2" in rep.certificate["scope"], rep.certificate["scope"]
assert "cut after the fleet's last accepted head" in rep.certificate["scope"]
bad = _qv(st, 2)
bad["root_hex"] = "00" * 32
rep = replay_audit_package(_pkg(st, quorum_view=bad), AUD_PRIV, AUD_PUB)
assert not rep.passed and rep.quorum_view == "mismatch", rep.failures
assert any("does not match checkpoint 2" in f for f in rep.failures), rep.failures
bad = _qv(st, 2)
bad["checkpoint_seq"] = 3
rep = replay_audit_package(_pkg(st, quorum_view=bad), AUD_PRIV, AUD_PUB)
assert not rep.passed and rep.quorum_view == "mismatch", rep.failures
assert any("outside the exported range" in f for f in rep.failures), rep.failures
bad = _qv(st, 1)
bad["checkpoint_seq"] = 2
rep = replay_audit_package(_pkg(st, quorum_view=bad), AUD_PRIV, AUD_PUB)
assert not rep.passed and rep.quorum_view == "mismatch", rep.failures
assert any("does not match checkpoint 2" in f for f in rep.failures), rep.failures
print("2 quorum view present / present-lagged / mismatch / bad seq: OK")

# 3. Live with trailing leaves + extra checkpoint matches, disclosed.
cold = _pkg(st, quorum_view=_qv(st, 2))
_decisions(st["node"], "c")
st["node"].checkpoint(force=True)
assert len(st["node"].leaves) == 22 and len(st["node"].checkpoints) == 3
live = _pkg(st, quorum_view=_qv(st, 3))
res = _compare(live, cold)
assert res["verdict"] == "match", res
assert res["certificates_identical"] is True
assert any("trailing leaves: live has 6 more (seqs 16..21)" in d
           for d in res["expected_divergences"]), res
assert any("extra live checkpoints: seqs 3..3" in d
           for d in res["expected_divergences"]), res
assert any("live quorum view advanced past the cold boundary "
           "(covers checkpoint 3)" in d
           for d in res["expected_divergences"]), res
print("3 trailing leaves + extra checkpoint match, disclosed: OK")

# 4. Tampered leaf within the boundary is incomparable, seq named.
st = _rich()
cold = _pkg(st, quorum_view=_qv(st, 2))
live = copy.deepcopy(cold)
live["leaves"][3]["distance"] = 9.9
res = _compare(live, cold)
assert res["verdict"] == "incomparable", res
assert any("first differing leaf seq 3" in d for d in res["divergences"]), res
print("4 tampered leaf within boundary: incomparable, seq named: OK")

# 5. Tampered checkpoint head within the boundary is incomparable, seq named.
live = copy.deepcopy(cold)
live["checkpoints"][1]["leaf_count"] = 15
res = _compare(live, cold)
assert res["verdict"] == "incomparable", res
assert any("checkpoint head 2 differs" in d for d in res["divergences"]), res
print("5 tampered checkpoint head within boundary: incomparable, seq named: OK")

# 6. Receipt superset (rekor -> rekor+s3) matches, growth disclosed.
st = _rich()
receipt, entries, _s3 = _quorum_receipt(st, 2, backends=("rekor",))
cold = _pkg(st, quorum_view=_qv(st, 2), witness_receipts={2: receipt},
            witness_entries=entries)
receipt2, entries2, s3_objects = _quorum_receipt(
    st, 2, backends=("rekor", "s3"))
live = _pkg(st, quorum_view=_qv(st, 2), witness_receipts={2: receipt2},
            witness_entries=entries2, s3_objects=s3_objects)
res = _compare(live, cold)
assert res["verdict"] == "match", res
assert res["certificates_identical"] is True
assert any("gained witnesses: ['s3']" in d
           for d in res["expected_divergences"]), res
print("6 receipt superset matches, growth disclosed: OK")

# 7. Receipt witness hash changed is divergent, seq named.
live = copy.deepcopy(cold)
live["witness_receipts"]["2"]["witness_hash"] = "00" * 32
res = _compare(live, cold)
assert res["verdict"] == "divergent", res
assert any("receipt seq 2 differs" in d for d in res["divergences"]), res
print("7 receipt witness hash changed: divergent, seq named: OK")

# 8. Receipt missing in live is divergent, seq named.
live = copy.deepcopy(cold)
del live["witness_receipts"]["2"]
res = _compare(live, cold)
assert res["verdict"] == "divergent", res
assert any("receipt seq 2 present in the cold package is missing" in d
           for d in res["divergences"]), res
print("8 receipt missing in live: divergent, seq named: OK")

# 9. TSA tokens: tampering seq 1 vs seq 2 names the right seq
# (checkpoint seqs are 1-based rowids; leaf seqs are 0-based).
st_a = _rich(anchored=True)
tokens = {i + 1: copy.deepcopy(cp.get("timestamp_tokens") or
                               ([cp["timestamp_token"]]
                                if cp.get("timestamp_token") else []))
          for i, cp in enumerate(st_a["node"].checkpoints)}
assert all(tokens.values()), tokens
cold = _pkg(st_a, quorum_view=_qv(st_a, 2), tsa_tokens_by_seq=tokens)
rep = replay_audit_package(cold, AUD_PRIV, AUD_PUB)
assert rep.passed, rep.failures
assert rep.checks["time_anchor"] == "pass", rep.checks
live = copy.deepcopy(cold)
tok = live["tsa_tokens_by_seq"]["1"][0]
tkey = "unixtime" if "unixtime" in tok else "gen_time_unix"
tok[tkey] += 1
res = _compare(live, cold)
assert res["verdict"] == "divergent", res
assert any("TSA tokens for checkpoint seq 1 differ" in d
           for d in res["divergences"]), res
live = copy.deepcopy(cold)
tok = live["tsa_tokens_by_seq"]["2"][0]
tkey = "unixtime" if "unixtime" in tok else "gen_time_unix"
tok[tkey] += 1
res = _compare(live, cold)
assert res["verdict"] == "divergent", res
assert any("TSA tokens for checkpoint seq 2 differ" in d
           for d in res["divergences"]), res
print("9 TSA token tamper names the right checkpoint seq: OK")

# 10. Attestations: extra live record matches (additive); a
# missing cold record is divergent and named as a view change.
st = _rich()
rec_a = _attestation_record(st, "consistency", "root mismatch at leaf 9", seq=1)
rec_b = _attestation_record(st, "bad_signature", "bad sig on checkpoint 1", seq=2)
cold = _pkg(st, quorum_view=_qv(st, 2), attestation_records=[rec_a])
live = _pkg(st, quorum_view=_qv(st, 2),
            attestation_records=[rec_a, rec_b])
res = _compare(live, cold)
assert res["verdict"] == "match", res
assert any("1 attestation record(s) added after the cold cut" in d
           for d in res["expected_divergences"]), res
live = _pkg(st, quorum_view=_qv(st, 2), attestation_records=[])
res = _compare(live, cold)
assert res["verdict"] == "divergent", res
assert any("is missing in the live package" in d
           and "operator clearing" in d for d in res["divergences"]), res
print("10 attestation add matches, attestation loss diverges: OK")

# 11. Quorum view advance is pinned: cold covers cp1, live
# covers cp2, same boundary -- still matches.
st = _rich()
cold = _pkg(st, quorum_view=_qv(st, 1))
live = _pkg(st, quorum_view=_qv(st, 2))
res = _compare(live, cold)
assert res["verdict"] == "match", res
assert res["certificates_identical"] is True
print("11 quorum view advance pinned, still matches: OK")

# 12. Live scoped replay fails where cold passed: the live
# package lost the Rekor entry behind an identical receipt.
st = _rich()
receipt, entries, _s3 = _quorum_receipt(st, 2)
cold = _pkg(st, quorum_view=_qv(st, 2), witness_receipts={2: receipt},
            witness_entries=entries)
live = _pkg(st, quorum_view=_qv(st, 2), witness_receipts={2: receipt},
            witness_entries={})
res = _compare(live, cold)
assert res["verdict"] == "divergent", res
assert any("live scoped replay fails where the cold package passed" in d
           for d in res["divergences"]), res
print("12 live scoped replay fails where cold passed: divergent: OK")

# 13. Cold package's own replay fails: incomparable. The
# receipts are identical, so the raw layer passes -- but the
# cold package lost the Rekor entry behind its receipt, so
# its replay fails while the live one passes.
st = _rich()
receipt, entries, _s3 = _quorum_receipt(st, 2)
cold = _pkg(st, quorum_view=_qv(st, 2), witness_receipts={2: receipt},
            witness_entries={})
live = _pkg(st, quorum_view=_qv(st, 2), witness_receipts={2: receipt},
            witness_entries=entries)
res = _compare(live, cold)
assert res["verdict"] == "incomparable", res
assert any("cold package's own replay fails" in d
           for d in res["divergences"]), res
print("13 cold replay fails: incomparable: OK")

# 14. CLI --live-cold: exit 0 match, 1 divergent, 2 incomparable/unusable.
st = _rich()
receipt, entries, _s3 = _quorum_receipt(st, 2)
cold = _pkg(st, quorum_view=_qv(st, 2), witness_receipts={2: receipt},
            witness_entries=entries)
live = copy.deepcopy(cold)
div_live = copy.deepcopy(cold)
div_live["witness_receipts"]["2"]["witness_hash"] = "00" * 32
fork_live = copy.deepcopy(cold)
fork_live["leaves"][3]["distance"] = 9.9
with tempfile.TemporaryDirectory() as td:
    cold_p = os.path.join(td, "cold.json")
    live_p = os.path.join(td, "live.json")
    div_p = os.path.join(td, "div.json")
    fork_p = os.path.join(td, "fork.json")
    junk_p = os.path.join(td, "junk.json")
    for path, pkg in ((cold_p, cold), (live_p, live), (div_p, div_live),
                      (fork_p, fork_live)):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(pkg, f)
    with open(junk_p, "w", encoding="utf-8") as f:
        f.write("{not json")
    base = [sys.executable, os.path.join(HERE, "il2_auditor.py"),
            "--replay", cold_p, "--auditor-seed", "1"]
    r = subprocess.run(base + ["--live-cold", live_p],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "live-vs-cold: match" in r.stdout, r.stdout
    r = subprocess.run(base + ["--live-cold", div_p],
                       capture_output=True, text=True)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "live-vs-cold: divergent" in r.stdout, r.stdout
    r = subprocess.run(base + ["--live-cold", fork_p],
                       capture_output=True, text=True)
    assert r.returncode == 2, r.stdout + r.stderr
    assert "live-vs-cold: incomparable" in r.stdout, r.stdout
    r = subprocess.run([sys.executable, os.path.join(HERE, "il2_auditor.py"),
                        "--replay", junk_p, "--auditor-seed", "1",
                        "--live-cold", live_p],
                       capture_output=True, text=True)
    assert r.returncode == 2, r.stdout + r.stderr
print("14 CLI --live-cold exit codes 0 / 1 / 2: OK")

# 15. An extra live super-checkpoint (with its TSA tokens)
# beyond the cold boundary is expected, not divergent. The
# super-token comparison is bounded by the cold boundary:
# without the bound, the new super's tokens (present in live,
# absent in cold) false-diverged the live run.
st = _rich()
cold = _pkg(st, quorum_view=_qv(st, 2))
_decisions(st["node"], "c")
st["node"].checkpoint(force=True)
live = _pkg(st, quorum_view=_qv(st, 3))
live["super_checkpoints"] = [{
    "node_id": "node-00", "super_seq": 0,
    "first_checkpoint_seq": 1, "last_checkpoint_seq": 3,
    "first_leaf_count": 6, "last_leaf_count": 22,
    "checkpoint_count": 3,
    "super_root": _b64(b"\x00" * 32)}]
live["super_tsa_tokens_by_seq"] = {
    "0": [{"authority_url": "https://tsa.example",
           "gen_time_unix": 1700000000}]}
live["super_checkpoint_receipts"] = {
    "0": {"required_witnesses": 1, "successful_witnesses": ["rekor"],
          "witness_hash": "00" * 32, "previous_witness_hash": None,
          "receipts": {}}}
res = _compare(live, cold)
assert res["verdict"] == "match", res
assert res["certificates_identical"] is True
assert any("extra live super-checkpoints: seqs 0..0" in d
           for d in res["expected_divergences"]), res
assert not any("super-checkpoint seq 0 differ" in d
               for d in res["divergences"]), res
print("15 extra live super-checkpoint with tokens matches: OK")

print("ALL LIVE-COLD SECTIONS OK")
