# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Tests for the real RFC 3161 timestamp client (il2_anchoring.py).

The mock TSA is a local HTTP server that mints responses with
`openssl ts -reply` (a real TSA implementation, not a re-encoding
of the client's own structures), so the client is tested against
an independent DER producer and CMS signer. The TSA key + cert
are generated per run with openssl:

  openssl genrsa -out tsa_key.pem 2048
  openssl req -new -x509 -key tsa_key.pem -out tsa_cert.pem -days 365 \
      -config cert.cnf          # cert.cnf: CA:FALSE, keyUsage
                                # critical digitalSignature,
                                # extendedKeyUsage CRITICAL timeStamping
                                # (openssl 3.0.13's purpose check
                                # requires the EKU to be critical)
  openssl ts -reply -config ts.cnf -queryfile req.der \
      -inkey tsa_key.pem -signer tsa_cert.pem -out resp.der
                                # ts.cnf: default_policy, digests
                                # sha256, accuracy, ordering,
                                # tsa_name, ess_cert_id_chain,
                                # serial file, crypto_device builtin,
                                # signer_digest sha256, certs, ess_cert_id_alg

Run: python3 test_il2_rfc3161.py
"""

import base64
import hashlib
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from il2_anchoring import (IL2TimeStamper, MultiTSA, Rfc3161TsaClient,  # noqa: E402
                           TimestampError, _der_int, _der_seq, _der_tlv,
                           build_timestamp_request, verify_rfc3161_token)
from il2_auditor import Auditor  # noqa: E402
from il2_fleet import Fleet, FleetNode, create_genesis  # noqa: E402
from keys import generate_ed25519_keypair  # noqa: E402

FIXED_POINT = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
CONFIG = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
          "epoch_size": 5, "trust_threshold": 0.50}


def _openssl(*args):
    r = subprocess.run(["openssl", *args], capture_output=True, text=True,
                       timeout=60)
    assert r.returncode == 0, f"openssl {' '.join(args)} failed: {r.stderr}"
    return r


def _make_tsa(tmpdir, name):
    """Generate a TSA key + self-signed cert + ts config in tmpdir.
    Returns (key_path, cert_path, cert_der, config_path)."""
    key = os.path.join(tmpdir, f"{name}_key.pem")
    cert = os.path.join(tmpdir, f"{name}_cert.pem")
    _openssl("genrsa", "-out", key, "2048")
    cert_cnf = os.path.join(tmpdir, f"{name}_cert.cnf")
    with open(cert_cnf, "w") as f:
        f.write("[ req ]\ndistinguished_name = dn\nx509_extensions = ext\n"
                "prompt = no\n[ dn ]\nCN = Test TSA\n[ ext ]\n"
                "basicConstraints = critical,CA:FALSE\n"
                "keyUsage = critical,digitalSignature\n"
                "extendedKeyUsage = critical,timeStamping\n"
                "subjectKeyIdentifier = hash\n")
    _openssl("req", "-new", "-x509", "-key", key, "-out", cert,
             "-days", "365", "-config", cert_cnf)
    serial = os.path.join(tmpdir, f"{name}_serial.txt")
    with open(serial, "w") as f:
        f.write("01\n")
    cfg = os.path.join(tmpdir, f"{name}_ts.cnf")
    with open(cfg, "w") as f:
        f.write("[ tsa ]\ndefault_tsa = tsa_config1\n[ tsa_config1 ]\n"
                "default_policy = 1.2.3.4.1\n"
                "digests = sha256\n"
                "accuracy = secs:1, millisecs:500, microsecs:100\n"
                "ordering = yes\ntsa_name = yes\ness_cert_id_chain = no\n"
                f"serial = {serial}\n"
                "crypto_device = builtin\n"
                "signer_digest = sha256\n"
                f"certs = {cert}\n"
                "ess_cert_id_alg = sha256\n")
    with open(cert, "rb") as f:
        cert_der = _der_cert(f.read())
    return key, cert, cert_der, cfg


def _der_cert(pem: bytes) -> bytes:
    """PEM certificate -> DER bytes."""
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding
    return x509.load_pem_x509_certificate(pem).public_bytes(Encoding.DER)


def _make_tsa_server(key, cert, cfg, tmpdir, tag):
    """A mock TSA HTTP server: POSTs are answered by
    `openssl ts -reply`; POSTs to /reject get a hand-built
    rejection (PKIStatus 2, failInfo badRequest). Returns
    (server, thread, port)."""
    counter = [0]

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length)
            if self.path == "/reject":
                # TimeStampResp { PKIStatusInfo { status 2,
                # failInfo BIT STRING (bit 2 badRequest) } }.
                resp = _der_seq(_der_seq(
                    _der_int(2), _der_tlv(0x03, b"\x00\x20")))
                self._send(resp)
                return
            counter[0] += 1
            req_path = os.path.join(tmpdir, f"{tag}_req_{counter[0]}.der")
            resp_path = os.path.join(tmpdir, f"{tag}_resp_{counter[0]}.der")
            with open(req_path, "wb") as f:
                f.write(body)
            r = subprocess.run(
                ["openssl", "ts", "-reply", "-config", cfg,
                 "-queryfile", req_path, "-inkey", key, "-signer", cert,
                 "-out", resp_path],
                capture_output=True, timeout=60)
            if r.returncode != 0:
                self.send_response(500)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            with open(resp_path, "rb") as f:
                self._send(f.read())

        def _send(self, payload):
            self.send_response(200)
            self.send_header("Content-Type", "application/timestamp-reply")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, server.server_address[1]


class _DeadStamper:
    """A TSA that never answers (for the MultiTSA coverage test)."""
    def __init__(self):
        self.pubkey = b"\x00" * 32

    def issue_timestamp_token(self, *a, **k):
        raise TimestampError("dead TSA")


def _genesis():
    ops = [generate_ed25519_keypair() for _ in range(5)]
    genesis = create_genesis(FIXED_POINT, CONFIG, "policy-v1", ops, 3)
    for priv, _ in ops[:3]:
        genesis.add_signature(priv)
    return genesis


def _probe(drift, output, tag):
    return {"drift": drift, "output": output,
            "input_hash": hashlib.sha256(f"in:{tag}".encode()).hexdigest(),
            "output_hash": hashlib.sha256(f"out:{tag}".encode()).hexdigest()}


tmp = tempfile.mkdtemp(prefix="il2_rfc3161_")
key1, cert1, cert1_der, cfg1 = _make_tsa(tmp, "tsa1")
key2, cert2, cert2_der, cfg2 = _make_tsa(tmp, "tsa2")
srv1, _t1, port1 = _make_tsa_server(key1, cert1, cfg1, tmp, "tsa1")
srv2, _t2, port2 = _make_tsa_server(key2, cert2, cfg2, tmp, "tsa2")
client1 = Rfc3161TsaClient(f"http://127.0.0.1:{port1}", tsa_cert_der=cert1_der)
client2 = Rfc3161TsaClient(f"http://127.0.0.1:{port2}", tsa_cert_der=cert2_der)

# 0. Cross-language golden vector (deterministic for a fixed
#    digest + nonce -- the Rust client will pin the same bytes):
#    digest = SHA256(b"hello world"), nonce = 123456789, request =
#    303f0201013031300d060960864801650304020105000420b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde90204075bcd150101ff
digest_hw = hashlib.sha256(b"hello world").digest()
req = build_timestamp_request(digest_hw, nonce=123456789)
assert req.hex() == (
    "303f0201013031300d060960864801650304020105000420"
    "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee90"
    "88f7ace2efcde90204075bcd150101ff"), req.hex()
print("0 request golden vector matches (fixed digest + nonce)")

# 1. The built request parses under openssl ts -query -text and
#    names sha256 + the digest + the nonce, cert required.
req_path = os.path.join(tmp, "query.der")
with open(req_path, "wb") as f:
    f.write(req)
out = _openssl("ts", "-query", "-in", req_path, "-text").stdout
flat = out.replace(" ", "").replace("-", "").replace("\n", "").lower()
assert "hashalgorithm:sha256" in flat, out
# openssl prints the digest in 16-byte lines with an ASCII dump
# between them, so each half is checked separately.
assert digest_hw[:16].hex() in flat, out
assert digest_hw[16:].hex() in flat, out
assert "nonce:0x075bcd15" in flat, out
assert "certificaterequired:yes" in flat, out
print("1 openssl ts -query -text parses the request: sha256, digest, nonce, certReq")

# 2. Happy path: stamp a digest, verify against the TSA cert.
root = hashlib.sha256(b"epoch root: 10000 leaves").digest()
tok = client1.timestamp(root)
assert tok["kind"] == "rfc3161" and tok["imprint_hex"] == root.hex()
assert tok["serial"] >= 1
assert abs(tok["gen_time"] - int(time.time())) <= 10, tok["gen_time"]
assert verify_rfc3161_token(tok, cert1_der, expected_root=root), tok
# issue_timestamp_token adds the fleet fields.
tok2 = client1.issue_timestamp_token(root, node_id="node-00", leaf_count=5)
assert tok2["merkle_root"] == root.hex()
assert tok2["node_id"] == "node-00" and tok2["leaf_count"] == 5
assert tok2["unixtime"] == tok2["gen_time"]
assert verify_rfc3161_token(tok2, cert1_der, expected_root=root,
                             expected_node_id="node-00",
                             expected_leaf_count=5)
print("2 happy path: token verifies against the TSA cert, imprint + fleet fields agree")

# 3. A token for a different digest, or verified against a
#    different TSA's cert, fails verification.
other = hashlib.sha256(b"a different root").digest()
assert not verify_rfc3161_token(tok, cert1_der, expected_root=other)
assert not verify_rfc3161_token(tok, cert2_der, expected_root=root)
assert not verify_rfc3161_token(tok, None, expected_root=root)
print("3 imprint mismatch / wrong TSA cert / no cert: all fail verification")

# 4. A tampered token_der (one flipped byte inside the CMS
#    signature, the last bytes of the response) fails verification,
#    while the original still verifies. (Note: openssl ts -reply
#    includes the signer cert twice -- once from -signer, once
#    from the `certs` config file -- so a byte flipped inside the
#    second, unused copy changes nothing verifiable; the tamper
#    must land in signed content.)
der = bytearray(base64.b64decode(tok["token_der_b64"]))
der[len(der) - 10] ^= 0x01
bad = dict(tok)
bad["token_der_b64"] = base64.b64encode(bytes(der)).decode("ascii")
assert not verify_rfc3161_token(bad, cert1_der, expected_root=root)
assert verify_rfc3161_token(tok, cert1_der, expected_root=root)
print("4 tampered token_der (one flipped byte): verification fails")

# 5. A TSA that returns rejection status raises TimestampError.
reject_client = Rfc3161TsaClient(f"http://127.0.0.1:{port1}/reject",
                                 tsa_cert_der=cert1_der)
try:
    reject_client.timestamp(root)
    raise AssertionError("rejection must raise TimestampError")
except TimestampError as e:
    assert "rejected" in str(e) or "PKIStatus 2" in str(e), e
print("5 rejection status (PKIStatus 2) raises TimestampError")

# 6. MultiTSA: 2 real RFC 3161 stampers + 1 dead stamper -> 2/3
#    coverage, gossip clean, auditor passes with coverage 2/3.
genesis = _genesis()
multi = MultiTSA([client1, client2, _DeadStamper()], threshold=2,
                 names=["rfc3161-a", "rfc3161-b", "dead"])
fleet = Fleet(genesis, multi_tsa=multi)
priv, pub = generate_ed25519_keypair()
fleet.join(FleetNode("node-00", genesis, priv, pub))
node = fleet.nodes["node-00"]
for step in range(12):
    node.decide(_probe(0.3 + (step % 3) * 0.4, f"output {step}", f"s{step}"))
assert fleet.gossip_round() == [], fleet.incidents
assert fleet.known_token_coverage.get("node-00") == "2/3", \
    fleet.known_token_coverage
aud_priv, aud_pub = generate_ed25519_keypair()
auditor = Auditor(aud_priv, aud_pub, genesis, fleet)
report = auditor.audit("node-00", sample_size=10)
assert report.passed, report.failures
assert report.time_anchor == "pass", report.time_anchor
assert report.time_anchor_coverage == "2/3", report.time_anchor_coverage
print("6 MultiTSA (2 RFC 3161 + 1 dead): 2/3 coverage, gossip clean, audit passes")

# 7. End-to-end fleet, single RFC 3161 TSA: checkpoints carry
#    rfc3161 tokens, gossip clean, auditor time_anchor pass.
genesis2 = _genesis()
fleet2 = Fleet(genesis2, tsa=client1)
priv2, pub2 = generate_ed25519_keypair()
fleet2.join(FleetNode("node-01", genesis2, priv2, pub2))
node2 = fleet2.nodes["node-01"]
for step in range(12):
    node2.decide(_probe(0.3 + (step % 3) * 0.4, f"output {step}", f"t{step}"))
assert fleet2.gossip_round() == [], fleet2.incidents
cp = node2.latest_checkpoint()
tok_cp = cp["timestamp_token"]
assert tok_cp["kind"] == "rfc3161", tok_cp
assert tok_cp["merkle_root"] == base64.b64decode(cp["root"]).hex()
assert tok_cp["leaf_count"] == cp["leaf_count"]
assert tok_cp["unixtime"] == tok_cp["gen_time"]
auditor2 = Auditor(aud_priv, aud_pub, genesis2, fleet2)
report2 = auditor2.audit("node-01", sample_size=10)
assert report2.passed, report2.failures
assert report2.time_anchor == "pass", report2.time_anchor
assert report2.time_anchor_coverage == "1/1", report2.time_anchor_coverage
assert "Time-anchored" in (report2.certificate or {}).get("scope", "")
print("7 fleet end-to-end: rfc3161 checkpoint tokens, gossip clean, "
      "auditor time_anchor pass, coverage 1/1")

srv1.shutdown()
srv2.shutdown()
print("\nALL RFC 3161 ASSERTIONS OK")
