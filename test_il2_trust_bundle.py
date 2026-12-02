#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Trust bundle tests (2026-11-20, spec fleet_trust_bundle_spec.md):
the export (and the per-checkpoint evidence bundle) carries the
TSA certs, witness pubkeys and pinned auditor hashes, so a
verifier needs nothing out-of-band but the three named roots.
House style: plain asserts, run directly.

Coverage: bundle shape from build_audit_package (single + multi
TSA fleets); old packages without a bundle still replay
(disclosed); the time-anchor step verifies receipt tokens
(primary + fallback) and fails on a corrupted one; the
evidence bundle verifies from its own contents with no cert
and no fetchers, and refuses the live network when its entries
are missing; a caller cert outside the bundle's set fails; the
pins match the trust-boundary doc; the certification page
renders the bundle section.
"""
import base64
import copy
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from il2_anchoring import (_parse_timestamp_response,
                           IL2TimeStamper, MultiTSA,
                           build_timestamp_request)
from il2_auditor import (Auditor, _verify_super_token, auditor_pins,
                         build_audit_package, build_trust_bundle,
                         build_witness_payload, load_audit_package,
                         replay_audit_package, replay_signed_report,
                         verify_evidence_bundle, verify_signed_report)
from il2_fleet import (canonical_bytes, create_genesis, Fleet, FleetNode,
                       inclusion_proof, leaf_hash,
                       merkle_root, peer_attestation_canonical)
from keys import Ed25519Signer, generate_ed25519_keypair as gen_keypair
from dsse_test_helpers import make_dsse_entry

FIXED = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
CONFIG = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
          "epoch_size": 10}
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


def _fleet(multi=False):
    operators = [gen_keypair() for _ in range(5)]
    genesis = create_genesis(FIXED, CONFIG, "policy-v1", operators, 3)
    for priv, _ in operators[:3]:
        genesis.add_signature(priv)
    if multi:
        tsa = MultiTSA([IL2TimeStamper.generate(),
                        IL2TimeStamper.generate()],
                       threshold=1, names=["primary", "secondary"])
        fleet = Fleet(genesis, multi_tsa=tsa)
    else:
        fleet = Fleet(genesis, tsa=IL2TimeStamper.generate())
    priv, pub = gen_keypair()
    node = FleetNode("node-00", genesis, priv, pub)
    fleet.join(node)
    n1_priv, n1_pub = gen_keypair()
    fleet.join(FleetNode("node-01", genesis, n1_priv, n1_pub))
    _decisions(node, "a")
    node.checkpoint(force=True)
    _decisions(node, "b")
    n1_id = hashlib.sha256(b"node-01").hexdigest()
    node.record_node_added(n1_id, n1_pub, "op-1", "peer joined")
    node.checkpoint(force=True)
    return {"genesis": genesis, "fleet": fleet, "node": node,
            "priv": priv, "pub": pub, "n1_priv": n1_priv,
            "n1_pub": n1_pub, "n1_id": n1_id}


def _receipt_tokens(st):
    """The head tokens as receipt tokens, by 1-based checkpoint
    seq -- the shape the Rust export's tsa_tokens_by_seq carries
    (a list of token dicts per checkpoint)."""
    out = {}
    for i, cp in enumerate(st["node"].checkpoints):
        toks = cp.get("timestamp_tokens")
        if toks is None and cp.get("timestamp_token") is not None:
            toks = [cp["timestamp_token"]]
        out[i + 1] = [dict(t) for t in (toks or [])]
    return out


def _replay(pkg):
    return replay_audit_package(pkg, AUD_PRIV, AUD_PUB)


# --- section 1: bundle shape from build_audit_package (single TSA) ---
st = _fleet(multi=False)
pkg = build_audit_package(st["node"], fleet=st["fleet"],
                          tsa_tokens_by_seq=_receipt_tokens(st))
tb = pkg.get("trust_bundle")
assert isinstance(tb, dict) and tb.get("bundle_version") == 1, tb
assert len(tb["tsa_certs_b64"]) == 1, tb["tsa_certs_b64"]
cert = tb["tsa_certs_b64"][0]
assert cert["authority"] == "primary", cert
assert cert["cert_der_b64"] == _b64(st["fleet"].tsa_pubkey), cert
assert cert["sha256_hex"] == hashlib.sha256(
    st["fleet"].tsa_pubkey).hexdigest(), cert
wp = tb["witness_pubkeys"]
assert wp["node"] == _b64(st["pub"]), wp
assert st["n1_id"] in wp["members"], wp["members"]
assert wp["members"][st["n1_id"]]["public_key_sha256"] == \
    hashlib.sha256(st["n1_pub"]).hexdigest()
assert wp["members"][st["n1_id"]]["public_key_b64"] == _b64(st["n1_pub"])
assert tb["auditor_pins"] == auditor_pins(), tb["auditor_pins"]
assert len(tb["auditor_pins"]) == 8, tb["auditor_pins"]
assert tb["pins_source"] == "auditor-self-hash", tb
assert len(tb["trust_roots"]) == 3, tb["trust_roots"]
assert pkg["tsa"]["mode"] == "single", pkg["tsa"]
print("section 1: bundle shape OK (1 TSA cert, node + member keys, "
      "8 pins, 3 named roots)")

# --- section 2: the bundle's pins ride in the signed report; the
# replay passes and the certificate scopes the bundle ---
report, signed = replay_signed_report(pkg, AUD_PRIV, AUD_PUB)
assert report.passed, report.failures
assert signed["auditor_pins"] == auditor_pins(), signed["auditor_pins"]
assert signed["trust_bundle_present"] is True, signed
assert signed["trust_bundle_pins_match"] is True, signed
assert report.trust_bundle_present is True, report
assert report.trust_bundle_pins_match is True, report
assert report.time_anchor_receipt_tokens == 2, \
    report.time_anchor_receipt_tokens
assert "Trust bundle carried in the package" in report.certificate["scope"], \
    report.certificate["scope"]
print("section 2: signed report carries the pins + bundle flags; "
      "replay passed with 2 receipt tokens verified; scope names "
      "the bundle")

# --- section 3: old package without a bundle still replays,
# disclosed, not failed ---
old = copy.deepcopy(pkg)
del old["trust_bundle"]
report_old = _replay(old)
assert report_old.passed, report_old.failures
assert report_old.trust_bundle_present is False, report_old
assert "No trust bundle was carried in the package" in \
    report_old.certificate["scope"], report_old.certificate["scope"]
print("section 3: package without a bundle still replays; the "
      "certificate discloses the missing bundle")

# --- section 4: a corrupted receipt token fails the anchor step ---
bad = copy.deepcopy(pkg)
bad["tsa_tokens_by_seq"]["1"][0]["merkle_root"] = "00" * 32
report_bad = _replay(bad)
assert not report_bad.passed, "corrupted receipt token must fail"
assert report_bad.checks["time_anchor"] == "fail", report_bad.checks
assert any("receipt TSA token 0 does not verify" in f
           for f in report_bad.failures), report_bad.failures
print("section 4: corrupted receipt token fails the time anchor")

# --- section 5: no receipt tokens at all: the head token is the
# anchor of record, the replay still passes with zero receipt
# tokens verified ---
bare = copy.deepcopy(pkg)
bare["tsa_tokens_by_seq"] = {}
report_bare = _replay(bare)
assert report_bare.passed, report_bare.failures
assert report_bare.time_anchor_receipt_tokens == 0, \
    report_bare.time_anchor_receipt_tokens
print("section 5: no receipt tokens -> replay passes, 0 receipt "
      "tokens verified (head token is the anchor of record)")

# --- section 6: multi-TSA fleet: multi-mode emission, both slots
# verified, coverage 2/2, 4 receipt tokens ---
st2 = _fleet(multi=True)
pkg2 = build_audit_package(st2["node"], fleet=st2["fleet"],
                           tsa_tokens_by_seq=_receipt_tokens(st2))
assert pkg2["tsa"]["mode"] == "multi", pkg2["tsa"]
assert len(pkg2["tsa"]["pubkeys_b64"]) == 2, pkg2["tsa"]
assert pkg2["tsa"]["threshold"] == 1, pkg2["tsa"]
assert pkg2["tsa"]["names"] == ["primary", "secondary"], pkg2["tsa"]
tb2 = pkg2["trust_bundle"]
assert len(tb2["tsa_certs_b64"]) == 2, tb2["tsa_certs_b64"]
assert [c["authority"] for c in tb2["tsa_certs_b64"]] == \
    ["primary", "secondary"]
for c, pub in zip(tb2["tsa_certs_b64"],
                  st2["fleet"].multi_tsa_pubkeys):
    assert c["cert_der_b64"] == _b64(pub), c
report2 = _replay(pkg2)
assert report2.passed, report2.failures
assert report2.time_anchor_coverage == "2/2", \
    report2.time_anchor_coverage
assert report2.time_anchor_receipt_tokens == 4, \
    report2.time_anchor_receipt_tokens
print("section 6: multi-mode emission OK (2 certs, names, "
      "threshold 1); replay passed, coverage 2/2, 4 receipt "
      "tokens verified")

# --- section 7: bundle pins vs live pins mismatch is disclosed,
# not failed ---
wrong = copy.deepcopy(pkg)
wrong["trust_bundle"]["auditor_pins"]["il2_auditor.py"] = \
    "sha256:" + "00" * 32
report_wrong = _replay(wrong)
assert report_wrong.passed, report_wrong.failures
assert report_wrong.trust_bundle_pins_match is False, report_wrong
assert "do not match the auditor that ran" in \
    report_wrong.certificate["scope"], report_wrong.certificate["scope"]
print("section 7: bundle/live pin mismatch disclosed in the "
      "certificate scope, audit still passes")

# --- section 8: witness pubkeys equal the scattered fields (no
# drift between the bundle and the package) ---
assert tb["witness_pubkeys"]["node"] == pkg["node_public_key_b64"]
assert set(tb["witness_pubkeys"]["members"]) == \
    {m["node_id_hex"] for m in pkg["membership"]} if pkg.get("membership") \
    else set(tb["witness_pubkeys"]["members"]) == {st["n1_id"]}
print("section 8: bundle witness pubkeys agree with the package's "
      "node key and membership snapshot")

# --- openssl TSA scaffolding (compact form of
# test_il2_evidence.py's): a real RFC 3161 token pair ---


def _openssl(*args):
    r = subprocess.run(["openssl", *args], capture_output=True, text=True,
                       timeout=60)
    assert r.returncode == 0, f"openssl {' '.join(args)} failed: {r.stderr}"
    return r


def _make_tsa(tmpdir):
    key = os.path.join(tmpdir, "tsa_key.pem")
    cert = os.path.join(tmpdir, "tsa_cert.pem")
    _openssl("genrsa", "-out", key, "2048")
    cnf = os.path.join(tmpdir, "tsa_cert.cnf")
    with open(cnf, "w") as f:
        f.write("[ req ]\ndistinguished_name = dn\nx509_extensions = ext\n"
                "prompt = no\n[ dn ]\nCN = Test TSA\n[ ext ]\n"
                "basicConstraints = critical,CA:FALSE\n"
                "keyUsage = critical,digitalSignature\n"
                "extendedKeyUsage = critical,timeStamping\n"
                "subjectKeyIdentifier = hash\n")
    _openssl("req", "-new", "-x509", "-key", key, "-out", cert,
             "-days", "365", "-config", cnf)
    serial = os.path.join(tmpdir, "tsa_serial.txt")
    with open(serial, "w") as f:
        f.write("01\n")
    cfg = os.path.join(tmpdir, "tsa.cnf")
    with open(cfg, "w") as f:
        f.write("[ tsa ]\ndefault_tsa = tsa_config1\n[ tsa_config1 ]\n"
                "default_policy = 1.2.3.4.1\ndigests = sha256\n"
                "accuracy = secs:1, millisecs:500, microsecs:100\n"
                "ordering = yes\ntsa_name = yes\ness_cert_id_chain = no\n"
                f"serial = {serial}\ncrypto_device = builtin\n"
                f"signer_digest = sha256\ncerts = {cert}\n"
                "ess_cert_id_alg = sha256\n")
    with open(cert, "rb") as f:
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding
        cert_der = x509.load_pem_x509_certificate(
            f.read()).public_bytes(Encoding.DER)
    return key, cert, cert_der, cfg


def _stamp(root, key, cert, cfg, tmpdir, fallback=False):
    req = os.path.join(tmpdir, "req.der")
    resp = os.path.join(tmpdir, "resp.der")
    with open(req, "wb") as f:
        f.write(build_timestamp_request(root))
    _openssl("ts", "-reply", "-config", cfg, "-queryfile", req,
             "-inkey", key, "-signer", cert, "-out", resp)
    with open(resp, "rb") as f:
        der = f.read()
    parsed = _parse_timestamp_response(der)
    serial_bytes = parsed["serial"].to_bytes(
        max(1, (parsed["serial"].bit_length() + 7) // 8), "big")
    return {"authority_url": "test-tsa", "token_der_b64": _b64(der),
            "serial_hex": serial_bytes.hex(),
            "gen_time_unix": parsed["gen_time"], "is_fallback": fallback}


tmp = tempfile.mkdtemp(prefix="il2_trust_bundle_")
tsa_key, tsa_cert, tsa_cert_der, tsa_cfg = _make_tsa(tmp)
ROOT = merkle_root([leaf_hash(b"leaf-0"), leaf_hash(b"leaf-1"),
                    leaf_hash(b"leaf-2")])
tok_primary = _stamp(ROOT, tsa_key, tsa_cert, tsa_cfg, tmp)
tok_fallback = _stamp(ROOT, tsa_key, tsa_cert, tsa_cfg, tmp, fallback=True)

NODE_SEED = bytes([0x33] * 32)
MEMBER_SEED = bytes([0xA1] * 32)
MEMBER2_SEED = bytes([0xA2] * 32)
SUSPECT = bytes([0x22] * 32)
MEMBER_ID = "a1" * 32
MEMBER2_ID = "a2" * 32
SUSPECT_HEX = SUSPECT.hex()
node_key = Ed25519PrivateKey.from_private_bytes(NODE_SEED)
node_pub_b64 = _b64(node_key.public_key().public_bytes_raw())
member_key = Ed25519PrivateKey.from_private_bytes(MEMBER_SEED)
member2_key = Ed25519PrivateKey.from_private_bytes(MEMBER2_SEED)
member_pub = member_key.public_key().public_bytes_raw()
member_pub_b64 = _b64(member_pub)
member_fp = hashlib.sha256(member_pub).hexdigest()
member2_pub = member2_key.public_key().public_bytes_raw()
member2_pub_b64 = _b64(member2_pub)
member2_fp = hashlib.sha256(member2_pub).hexdigest()

head = {"node_id": "sidecar-01", "leaf_count": 3, "root": ROOT.hex()}
head["signature_b64"] = _b64(node_key.sign(canonical_bytes(head)))

manifest = {
    "kind": "quorum_revocation", "node_id": "sidecar-01",
    "suspect_node_id": SUSPECT_HEX, "attestations": 2, "needed": 2,
    "quarantine_leaf_seq": 2, "policy_fingerprint": "test-policy",
    "reason": "QUORUM_REVOCATION", "issued_at_ns": 1_700_000_000_000_000_000,
}
manifest["signature_b64"] = _b64(node_key.sign(canonical_bytes(manifest)))


def _attestation(attester_id, attester_key, kind, detail):
    # Roadmap 7 (D4 shape): the record carries the freshness
    # fields, signed over the postcard canonical with them.
    # The two records here are from different attesters, so
    # seq 1 each is per-attester monotonic.
    issued = 1_700_000_000_000_000_000
    rec = {"attester_node_id_hex": attester_id,
           "suspect_node_id_hex": SUSPECT_HEX, "failure_kind": kind,
           "detail": detail, "received_at_ns": 1_700_000_000_000_000_000,
           "issued_at_ns": issued,
           "expires_at_ns": issued + 86_400_000_000_000,
           "attester_seq": 1, "algorithm": "ed25519"}
    canonical = peer_attestation_canonical(
        bytes.fromhex(attester_id), SUSPECT, kind, detail, "ed25519",
        issued_at_ns=issued, expires_at_ns=issued + 86_400_000_000_000,
        attester_seq=1)
    rec["signature_b64"] = _b64(attester_key.sign(canonical))
    return rec


attestations = [_attestation(MEMBER_ID, member_key,
                             "consistency", "test attestation"),
                _attestation(MEMBER2_ID, member2_key,
                             "probe_divergence", "test attestation")]

leaves = [
    {"seq": 0, "event": "NODE_ADDED", "node_id_hex": MEMBER_ID,
     "public_key_b64": member_pub_b64, "public_key_sha256": member_fp},
    {"seq": 1, "event": "NODE_ADDED", "node_id_hex": MEMBER2_ID,
     "public_key_b64": member2_pub_b64, "public_key_sha256": member2_fp},
    {"seq": 2, "event": "QUARANTINED", "breach": "QUORUM_REVOCATION",
     "suspect_node_id": SUSPECT_HEX, "attestations": 2, "needed": 2},
]

payload = build_witness_payload(head, 1, [tok_primary, tok_fallback])
artifact_sig = node_key.sign(canonical_bytes(payload))
artifact = {"payload": payload, "signature_b64": _b64(artifact_sig),
            "pubkey_b64": node_pub_b64,
            "algorithm_id": payload["algorithm_id"]}
artifact_hash = hashlib.sha256(canonical_bytes(artifact)).hexdigest()
tree = [bytes.fromhex(artifact_hash)]
entry = make_dsse_entry(artifact, node_key, 0, [artifact_hash])
ENTRY_UUID = "entry-" + artifact_hash[:16]
entries = {ENTRY_UUID: entry}
receipt = {"backend": "rekor", "log_index": 0, "entry_uuid": ENTRY_UUID,
           "integrated_time": "1700000000", "tree_size": 1,
           "root_hash": merkle_root(tree).hex(),
           "witness_hash": artifact_hash,
           "artifact_signature_b64": _b64(artifact_sig),
           "checkpoint_root": ROOT.hex(),
           "tsa_gen_time": tok_primary["gen_time_unix"]}


def make_bundle():
    tb = build_trust_bundle(
        [{"authority": "primary", "cert_der_b64": _b64(tsa_cert_der)},
         {"authority": "secondary", "cert_der_b64": _b64(tsa_cert_der)}],
        node_pub_b64,
        {MEMBER_ID: {"public_key_b64": member_pub_b64,
                     "public_key_sha256": member_fp},
         MEMBER2_ID: {"public_key_b64": member2_pub_b64,
                      "public_key_sha256": member2_fp}},
        {member_fp: {"pubkey_b64": member_pub_b64, "role": "peer"},
         member2_fp: {"pubkey_b64": member2_pub_b64, "role": "peer"}},
        auditor_pins(), "auditor-self-hash")
    return {"bundle_version": 1, "checkpoint_seq": 1, "leaf_count": 3,
            "checkpoint": dict(head), "node_public_key_b64": node_pub_b64,
            "tsa_tokens": {"tokens": [dict(tok_primary),
                                      dict(tok_fallback)], "failed": []},
            "witness_receipt": dict(receipt),
            "witness_entries": dict(entries),
            "witness_s3_objects": {},
            "quarantine_manifests": [dict(manifest)],
            "attestations": [dict(a) for a in attestations],
            "membership": [{"node_id_hex": MEMBER_ID,
                            "public_key_sha256": member_fp,
                            "public_key_b64": member_pub_b64},
                           {"node_id_hex": MEMBER2_ID,
                            "public_key_sha256": member2_fp,
                            "public_key_b64": member2_pub_b64}],
            "trust_bundle": tb}


# --- section 9: the bundle verifies from its own contents: no
# cert, no fetchers, both TSA tokens under the bundle's certs ---
result = verify_evidence_bundle(make_bundle())
assert result["status"] == "pass", result["failures"]
v = result["verified"]
assert v["tsa_tokens"] == 2, v
assert v["witness"] is True, v
assert v["attestations"] == 2 and v["membership"] is True, v
print("section 9: evidence bundle verifies from its own contents "
      "(no cert, no fetchers; 2 TSA tokens, witness, 2 "
      "attestations, membership)")

# --- section 10: a caller cert outside the bundle's set fails ---
other_key, _, other_cert_der, _ = _make_tsa(
    tempfile.mkdtemp(prefix="il2_trust_bundle_other_"))
result = verify_evidence_bundle(make_bundle(),
                                tsa_cert_der=other_cert_der)
assert result["status"] == "fail", result
assert any("not in the bundle's cert set" in f
           for f in result["failures"]), result["failures"]
print("section 10: caller cert outside the bundle's set fails")

# --- section 11: a bundle with a trust_bundle but no entries
# refuses the live network instead of fetching ---
b = make_bundle()
del b["witness_entries"]
result = verify_evidence_bundle(b)
assert result["status"] == "fail", result
assert any("refusing a live fetch" in f for f in result["failures"]), \
    result["failures"]
print("section 11: bundle without entries refuses a live fetch")

# --- section 12: the old behaviour is untouched for bundles
# without a trust_bundle: no cert -> imprint-only, explicit
# fetchers still work ---
b = make_bundle()
del b["trust_bundle"]
result = verify_evidence_bundle(
    b, tsa_cert_der=None, rekor_base="http://127.0.0.1:18081",
    rekor_fetcher=lambda url: entries[url.rsplit("/", 1)[-1]])
assert result["status"] == "pass", result["failures"]
assert result["verified"]["tsa_tokens"] == 0
assert result["verified"]["tsa_imprint_only"] == 2, result["verified"]
print("section 12: bundle without a trust_bundle keeps the old "
      "behaviour (imprint-only, explicit fetchers)")

# --- section 13: the pins match the trust-boundary doc ---
doc = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                   "il2_auditor_trust_boundary.md")
with open(doc, encoding="utf-8") as f:
    doc_text = f.read()
doc_pins = {}
for m in re.finditer(
        r"\| `([a-z0-9_/]+\.py)`[^|]*\| `([0-9a-f]{64})` \|", doc_text):
    doc_pins[m.group(1)] = "sha256:" + m.group(2)
live = auditor_pins()
assert len(doc_pins) == 8, doc_pins
assert doc_pins == live, \
    {k: (doc_pins.get(k), live.get(k)) for k in live
     if doc_pins.get(k) != live.get(k)}
print("section 13: the 8 pins match the trust-boundary doc")

# --- section 14: the certification page renders the bundle ---
page_pkg = os.path.join(tmp, "pkg.json")
with open(page_pkg, "w") as f:
    json.dump(pkg, f)
page_out = os.path.join(tmp, "page.html")
r = subprocess.run(
    [sys.executable, "tools/make_certification_page.py",
     "--package", page_pkg, "--auditor-seed", "1",
     "--out", page_out],
    capture_output=True, text=True, cwd=os.path.dirname(
        os.path.abspath(__file__)), timeout=120)
assert r.returncode == 0, r.stderr
with open(page_out, encoding="utf-8") as f:
    html = f.read()
assert "Trust bundle" in html, "bundle section missing"
assert "Auditor pins" in html, "pins table missing"
assert "Remaining roots" in html, "roots box missing"
assert "must come from a channel you trust, not from this page" \
    not in html, "old out-of-band pin sentence still present"
assert "Trust bundle carried in the package" in html, \
    "scope sentence missing"
print("section 14: certification page renders the trust bundle "
      "section (certs, pins, remaining roots)")

# --- section 15: Rust-shaped receipt tokens (the FailoverClient's
# per-authority record: token_der_b64 + gen_time_unix, no kind, no
# node_id, no leaf_count) verify in the anchor step and in the
# super-token multi branch. The first gate run for this cut failed
# here: the receipt check demanded node/leaf agreement from tokens
# that do not carry those fields, and the super branch demanded
# leaf_count the same way. Head tokens are the full RFC 3161 dicts
# (kind + node_id + leaf_count), minted by the same openssl TSA;
# receipt/super tokens are the stripped Rust shape. ---
from types import SimpleNamespace


def _full_token(rust_tok, root, node_id, leaf_count):
    return {"kind": "rfc3161",
            "token_der_b64": rust_tok["token_der_b64"],
            "gen_time": rust_tok["gen_time_unix"],
            "imprint_hex": root.hex(), "merkle_root": root.hex(),
            "node_id": node_id, "leaf_count": leaf_count,
            "unixtime": rust_tok["gen_time_unix"],
            "serial": int(rust_tok["serial_hex"], 16)}


st15 = _fleet(multi=True)
aud15 = Auditor(AUD_PRIV, AUD_PUB, st15["genesis"], st15["fleet"])
# The fleet's mock-stamper pubkeys are replaced by the openssl TSA
# cert (both slots, as in the live env where one mock cert stands
# in for both authorities); the threshold stays 1.
st15["fleet"].multi_tsa_pubkeys = [tsa_cert_der, tsa_cert_der]
root1 = merkle_root([leaf_hash(b"s15-leaf-0"), leaf_hash(b"s15-leaf-1"),
                     leaf_hash(b"s15-leaf-2")])
root2 = merkle_root([leaf_hash(b"s15-leaf-3"), leaf_hash(b"s15-leaf-4"),
                     leaf_hash(b"s15-leaf-5")])
heads15 = []
receipts15 = {}
for _i, _root in enumerate((root1, root2)):
    _prim = _stamp(_root, tsa_key, tsa_cert, tsa_cfg, tmp)
    _fb = _stamp(_root, tsa_key, tsa_cert, tsa_cfg, tmp, fallback=True)
    heads15.append({"node_id": "node-00", "epoch": _i, "leaf_count": 3,
                    "root": _b64(_root),
                    "timestamp_token": _full_token(_prim, _root,
                                                   "node-00", 3)})
    receipts15[_i + 1] = [dict(_prim), dict(_fb)]
node15 = SimpleNamespace(checkpoints=heads15)
status15, fails15 = aud15.verify_time_anchor(node15, receipts15)
assert status15 == "pass", fails15
# Coverage is 1/2, not 2/2: the head carries only the primary
# token (the pinned head format); the second slot's evidence is
# the receipt tokens, all 4 verified.
assert aud15.time_anchor_coverage == "1/2", aud15.time_anchor_coverage
assert aud15.time_anchor_receipt_tokens == 4, \
    aud15.time_anchor_receipt_tokens
super_root15 = merkle_root([leaf_hash(canonical_bytes(heads15[0])),
                            leaf_hash(canonical_bytes(heads15[1]))])
super_toks15 = [_stamp(super_root15, tsa_key, tsa_cert, tsa_cfg, tmp),
                _stamp(super_root15, tsa_key, tsa_cert, tsa_cfg, tmp,
                       fallback=True)]
super_fails15 = _verify_super_token(
    {"super_root": _b64(super_root15), "last_leaf_count": 3,
     "node_id": "node-00"},
    {"mode": "multi", "pubkeys": [tsa_cert_der, tsa_cert_der],
     "threshold": 1, "max_time_spread": 300},
    super_toks15)
assert super_fails15 == [], super_fails15
print("section 15: Rust-shaped receipt tokens verify in the anchor "
      "step (4 tokens, coverage 1/2 -- head carries one token, "
      "receipts carry the second slot) and in the super-token branch")

print("test_il2_trust_bundle: ALL 15 SECTIONS OK")
