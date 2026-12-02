#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Evidence bundle tests (2026-11-18, item 2): the bundle the
Rust sidecar serves at GET /audit/evidence, verified by the
Python auditor's verify_evidence_bundle from the bundle alone
— plus the spine cross-checks when leaves are supplied.
House style: plain asserts, run directly.

The bundle is built by hand here from the same pieces the
sidecar assembles: a signed checkpoint head, a real RFC 3161
token minted by openssl (the TSA scaffolding is the compact
form of test_il2_rfc3161.py's), a fake Rekor entry over the
signed witness artifact (the make_entry shape from
test_il2_witness.py), a signed quorum-revocation manifest, and
two postcard-signed attestation records from a member.
"""
import base64
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from il2_anchoring import (_parse_timestamp_response,
                           build_timestamp_request)
from il2_auditor import (build_witness_payload, verify_evidence_bundle)
from il2_fleet import (canonical_bytes, inclusion_proof, leaf_hash,
                       merkle_root, peer_attestation_canonical,
                       verify_inclusion)
from keys import Ed25519Signer
from dsse_test_helpers import make_dsse_entry

NODE_SEED = bytes([0x33] * 32)   # the Rust test sidecar's keystore seed
MEMBER_SEED = bytes([0xA1] * 32)
MEMBER2_SEED = bytes([0xA2] * 32)
SUSPECT = bytes([0x22] * 32)
MEMBER_ID = "a1" * 32            # hex of the member's pubkey bytes
MEMBER2_ID = "a2" * 32
SUSPECT_HEX = SUSPECT.hex()
ROOT = merkle_root([leaf_hash(b"leaf-0"), leaf_hash(b"leaf-1"),
                    leaf_hash(b"leaf-2")])

node_key = Ed25519PrivateKey.from_private_bytes(NODE_SEED)
node_pub_b64 = base64.b64encode(
    node_key.public_key().public_bytes_raw()).decode()
member_key = Ed25519PrivateKey.from_private_bytes(MEMBER_SEED)
member2_key = Ed25519PrivateKey.from_private_bytes(MEMBER2_SEED)
member_pub = member_key.public_key().public_bytes_raw()
member_pub_b64 = base64.b64encode(member_pub).decode()
member_fp = hashlib.sha256(member_pub).hexdigest()
member2_pub = member2_key.public_key().public_bytes_raw()
member2_pub_b64 = base64.b64encode(member2_pub).decode()
member2_fp = hashlib.sha256(member2_pub).hexdigest()


def _b64(b):
    return base64.b64encode(b).decode()


def _openssl(*args):
    r = subprocess.run(["openssl", *args], capture_output=True, text=True,
                       timeout=60)
    assert r.returncode == 0, f"openssl {' '.join(args)} failed: {r.stderr}"
    return r


def _make_tsa(tmpdir):
    """A test TSA: key + self-signed cert + ts config. Returns
    (key_path, cert_path, cert_der, config_path)."""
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


def _stamp(root, key, cert, cfg, tmpdir):
    """Mint a real RFC 3161 token over `root` with openssl, and
    return it in the Rust receipt shape (token_der_b64,
    serial_hex, gen_time_unix, authority_url, is_fallback)."""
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
            "gen_time_unix": parsed["gen_time"], "is_fallback": False}


tmp = tempfile.mkdtemp(prefix="il2_evidence_")
tsa_key, tsa_cert, tsa_cert_der, tsa_cfg = _make_tsa(tmp)
tsa_token = _stamp(ROOT, tsa_key, tsa_cert, tsa_cfg, tmp)

# --- the bundle, assembled by hand from the sidecar's pieces ---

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

# The witness receipt: a fake Rekor entry over the signed
# artifact, in the real API shape (test_il2_witness.py).
payload = build_witness_payload(head, 1, [tsa_token])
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
           "tsa_gen_time": tsa_token["gen_time_unix"]}


def make_bundle():
    return {"bundle_version": 1, "checkpoint_seq": 1, "leaf_count": 3,
            "checkpoint": dict(head), "node_public_key_b64": node_pub_b64,
            "tsa_tokens": {"tokens": [dict(tsa_token)], "failed": []},
            "witness_receipt": dict(receipt),
            "quarantine_manifests": [dict(manifest)],
            "attestations": [dict(a) for a in attestations],
            "membership": [{"node_id_hex": MEMBER_ID,
                            "public_key_sha256": member_fp,
                            "public_key_b64": member_pub_b64},
                           {"node_id_hex": MEMBER2_ID,
                            "public_key_sha256": member2_fp,
                            "public_key_b64": member2_pub_b64}]}


def _fetch(url):
    return entries[url.rsplit("/", 1)[-1]]


# --- section 1: the full bundle verifies, every piece ---
result = verify_evidence_bundle(make_bundle(), tsa_cert_der=tsa_cert_der,
                                rekor_base="http://127.0.0.1:18081",
                                rekor_fetcher=_fetch, leaves=leaves)
assert result["status"] == "pass", result["failures"]
v = result["verified"]
assert v == {"checkpoint": True, "tsa_tokens": 1, "tsa_imprint_only": 0,
             "witness": True, "manifests": 1, "attestations": 2,
             "attestation_batches": 0, "membership": True}, v
print("section 1: full bundle verifies OK (head, TSA, witness, "
      "manifest, 2 attestations, membership, spine cross-checks)")

# --- section 2: no TSA cert -> tokens are imprint-only, still pass ---
result = verify_evidence_bundle(make_bundle(), tsa_cert_der=None,
                                rekor_base="http://127.0.0.1:18081",
                                rekor_fetcher=_fetch, leaves=leaves)
assert result["status"] == "pass", result["failures"]
assert result["verified"]["tsa_tokens"] == 0
assert result["verified"]["tsa_imprint_only"] == 1, result["verified"]
print("section 2: no TSA cert -> token reported imprint-only, "
      "bundle still passes")

# --- section 3: tamper cases, each failing with the right cause ---
b = make_bundle()
b["checkpoint"] = dict(head)
b["checkpoint"]["leaf_count"] = 4  # signed head, altered leaf count
r = verify_evidence_bundle(b, tsa_cert_der=tsa_cert_der,
                           rekor_base="http://127.0.0.1:18081",
                           rekor_fetcher=_fetch)
assert r["status"] == "fail" and not r["verified"]["checkpoint"], r
assert any("head signature" in f for f in r["failures"]), r["failures"]

b = make_bundle()
b["quarantine_manifests"][0]["needed"] = 3
r = verify_evidence_bundle(b, tsa_cert_der=tsa_cert_der,
                           rekor_base="http://127.0.0.1:18081",
                           rekor_fetcher=_fetch)
assert r["status"] == "fail" and r["verified"]["manifests"] == 0, r
assert any("manifest 0 signature" in f for f in r["failures"]), r["failures"]

b = make_bundle()
b["attestations"][0]["detail"] = "forged detail"
r = verify_evidence_bundle(b, tsa_cert_der=tsa_cert_der,
                           rekor_base="http://127.0.0.1:18081",
                           rekor_fetcher=_fetch)
assert r["status"] == "fail" and r["verified"]["attestations"] == 1, r
assert any("attestation 0 signature" in f for f in r["failures"]), r["failures"]

b = make_bundle()
b["attestations"][0]["attester_node_id_hex"] = "bb" * 32
r = verify_evidence_bundle(b, tsa_cert_der=tsa_cert_der,
                           rekor_base="http://127.0.0.1:18081",
                           rekor_fetcher=_fetch)
assert r["status"] == "fail", r
assert any("not in the bundle's membership" in f for f in r["failures"]), \
    r["failures"]

b = make_bundle()
b["membership"][0]["public_key_sha256"] = "00" * 32
r = verify_evidence_bundle(b, tsa_cert_der=tsa_cert_der,
                           rekor_base="http://127.0.0.1:18081",
                           rekor_fetcher=_fetch)
assert r["status"] == "fail" and not r["verified"]["membership"], r
assert any("does not hash to its fingerprint" in f for f in r["failures"]), \
    r["failures"]

b = make_bundle()
b["membership"] = []
r = verify_evidence_bundle(b, tsa_cert_der=tsa_cert_der,
                           rekor_base="http://127.0.0.1:18081",
                           rekor_fetcher=_fetch, leaves=leaves)
assert r["status"] == "fail", r
assert any("does not match the spine walk" in f for f in r["failures"]), \
    r["failures"]

b = make_bundle()
leaves3 = copy.deepcopy(leaves)
leaves3[2]["attestations"] = 3  # the leaf counted 3; bundle carries 2
r = verify_evidence_bundle(b, tsa_cert_der=tsa_cert_der,
                           rekor_base="http://127.0.0.1:18081",
                           rekor_fetcher=_fetch, leaves=leaves3)
assert r["status"] == "fail", r
assert any("records were deleted" in f for f in r["failures"]), r["failures"]

b = make_bundle()
other_root = hashlib.sha256(b"a different root").digest()
b["tsa_tokens"] = {"tokens": [_stamp(other_root, tsa_key, tsa_cert,
                                     tsa_cfg, tmp)], "failed": []}
r = verify_evidence_bundle(b, tsa_cert_der=tsa_cert_der,
                           rekor_base="http://127.0.0.1:18081",
                           rekor_fetcher=_fetch)
assert r["status"] == "fail" and r["verified"]["tsa_tokens"] == 0, r
assert any("TSA token 0" in f for f in r["failures"]), r["failures"]

b = make_bundle()
b["witness_receipt"] = dict(receipt)
b["witness_receipt"]["entry_uuid"] = "entry-0000000000000000"
r = verify_evidence_bundle(b, tsa_cert_der=tsa_cert_der,
                           rekor_base="http://127.0.0.1:18081",
                           rekor_fetcher=_fetch)
assert r["status"] == "fail" and not r["verified"]["witness"], r
assert any("witness receipt" in f for f in r["failures"]), r["failures"]

b = make_bundle()
del b["checkpoint"]
r = verify_evidence_bundle(b, tsa_cert_der=tsa_cert_der)
assert r["status"] == "fail" and r["failures"] == [
    "bundle has no checkpoint head"], r
print("section 3: tamper cases OK (head, manifest, attestation, "
      "membership, spine, TSA, witness, missing head all fail)")

# --- section 4: the minimal bundle (head only) still passes ---
b = {"bundle_version": 1, "checkpoint_seq": 1, "leaf_count": 3,
     "checkpoint": dict(head), "node_public_key_b64": node_pub_b64,
     "quarantine_manifests": [], "attestations": [], "membership": []}
r = verify_evidence_bundle(b)
assert r["status"] == "pass", r["failures"]
assert r["verified"] == {"checkpoint": True, "tsa_tokens": 0,
                         "tsa_imprint_only": 0, "witness": False,
                         "manifests": 0, "attestations": 0,
                         "attestation_batches": 0,
                         "membership": True}, r["verified"]
print("section 4: minimal bundle (head only) passes with zero counts")
print("test_il2_evidence: OK")
