#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Standalone verifier tests (2026-11-18, item 10): the cold
auditor runs on stdlib-only Python for Ed25519 records.
`cryptography` is needed only for Ed448 and for CMS
verification of TSA tokens, and both fail closed without it.
`il2_auditor.py --replay` also runs under the system python3
(no venv) on an Ed25519 package. House style: plain asserts,
run directly.

NOTE: this file deliberately does NOT import `cryptography`
at module level — section 1 must prove the replay never
touches it.
"""
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

import il2_crypto
from il2_anchoring import (_parse_timestamp_response,
                           build_timestamp_request)
from il2_auditor import (build_audit_package, replay_audit_package,
                         replay_signed_report, verify_signed_report)
from il2_fleet import (Fleet, FleetNode, create_genesis,
                       generate_ed25519_keypair)
from keys import Ed25519Signer, generate_ed25519_keypair as gen_keypair

FIXED = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
CONFIG = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
          "epoch_size": 5, "trust_threshold": 0.50}
AUD_PRIV, AUD_PUB = gen_keypair()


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


def _node(tsa=None):
    """Genesis + fleet + node-00 with 6 decision leaves + checkpoint."""
    operators = [gen_keypair() for _ in range(5)]
    genesis = create_genesis(FIXED, CONFIG, "policy-v1", operators, 3)
    for priv, _ in operators[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis, tsa=tsa)
    priv, pub = gen_keypair()
    node = FleetNode("node-00", genesis, priv, pub)
    fleet.join(node)
    _decisions(node, "a")
    node.checkpoint(force=True)
    return {"genesis": genesis, "fleet": fleet, "node": node,
            "priv": priv, "pub": pub}


def _block_cryptography():
    """Pretend the `cryptography` package is not installed: remove
    every loaded `cryptography*` module and plant a None
    sentinel, so any fresh `import cryptography...` raises
    ImportError. Returns a token for _unblock_cryptography."""
    saved = {k: v for k, v in sys.modules.items()
             if k == "cryptography" or k.startswith("cryptography.")}
    for k in saved:
        del sys.modules[k]
    sys.modules["cryptography"] = None
    return saved


def _unblock_cryptography(saved):
    sys.modules.pop("cryptography", None)
    sys.modules.update(saved)


def _run(cmd):
    r = subprocess.run(cmd, capture_output=True)
    assert r.returncode == 0, f"{cmd} failed: {r.stderr.decode()}"
    return r


def _openssl_tsa_setup(d):
    """The tsa_mock.py setup, in a temp dir: RSA TSA cert + key
    (timeStamping EKU), DER cert, serial file, tsa.cnf."""
    os.makedirs(d, exist_ok=True)
    key = os.path.join(d, "tsa_key.pem")
    cert = os.path.join(d, "tsa_cert.pem")
    cert_der = os.path.join(d, "tsa_cert.der")
    _run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
          "-keyout", key, "-out", cert, "-days", "365", "-nodes",
          "-subj", "/CN=IL2 Test TSA",
          "-addext", "extendedKeyUsage=critical,timeStamping"])
    _run(["openssl", "x509", "-in", cert, "-outform", "DER",
          "-out", cert_der])
    serial = os.path.join(d, "serial.txt")
    open(serial, "w").write("01")
    cfg = ("[ tsa ]\ndefault_tsa = il2_tsa\n[ il2_tsa ]\n"
           "default_policy = 1.2.3.4.1\n"
           "digests = sha256\n"
           f"serial = {serial}\n"
           "crypto_device = builtin\n"
           f"signer_cert = {cert}\n"
           f"certs = {cert}\n"
           f"signer_key = {key}\n"
           "signer_digest = sha256\n"
           "ess_cert_id_alg = sha256\n")
    open(os.path.join(d, "tsa.cnf"), "w").write(cfg)
    return d


class _OpensslTsa:
    """Minimal RFC 3161 stamper: `openssl ts -reply` over the
    temp setup above. Same token shape as
    Rfc3161TsaClient.issue_timestamp_token (kind, token_der_b64,
    gen_time, serial, imprint_hex + fleet fields + unixtime).
    The fleet reads `.pubkey` as the trust anchor (the cert DER)."""

    def __init__(self, d):
        self._dir = d
        self.pubkey = open(os.path.join(d, "tsa_cert.der"), "rb").read()

    def issue_timestamp_token(self, merkle_root, node_id="",
                              leaf_count=0):
        req = build_timestamp_request(bytes(merkle_root))
        q = os.path.join(self._dir, "q.der")
        r = os.path.join(self._dir, "r.der")
        open(q, "wb").write(req)
        _run(["openssl", "ts", "-reply",
              "-config", os.path.join(self._dir, "tsa.cnf"),
              "-queryfile", q, "-out", r])
        resp = open(r, "rb").read()
        parsed = _parse_timestamp_response(resp)
        assert parsed["imprint"] == bytes(merkle_root), \
            "TSA imprint does not match the requested root"
        return {"kind": "rfc3161",
                "token_der_b64": _b64(resp),
                "gen_time": parsed["gen_time"],
                "serial": parsed["serial"],
                "imprint_hex": parsed["imprint"].hex(),
                "merkle_root": bytes(merkle_root).hex(),
                "node_id": node_id,
                "leaf_count": int(leaf_count),
                "unixtime": parsed["gen_time"]}


def section0_pure25519_oracle():
    """pure25519 agrees byte-for-byte with the `cryptography`
    package: RFC 8032 vector 1, 50 random cross-checks, and
    the pinned checkpoint-head golden through the pure path."""
    import time as _time
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey, Ed25519PublicKey)
    import pure25519
    priv = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pub = pure25519.public_key_from_private(priv)
    assert pub.hex() == ("d75a980182b10ab7d54bfed3c964073a0ee172f3d"
                         "aa62325af021a68f707511a")
    sig_pure = pure25519.sign(priv, b"")
    sig_lib = Ed25519PrivateKey.from_private_bytes(priv).sign(b"")
    assert sig_pure == sig_lib
    assert sig_pure.hex() == (
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert pure25519.verify(pub, b"", sig_lib)
    import os as _os
    t0 = _time.time()
    for i in range(50):
        p = _os.urandom(32)
        m = _os.urandom(i * 7)
        q = pure25519.public_key_from_private(p)
        assert q == (Ed25519PrivateKey.from_private_bytes(p)
                     .public_key().public_bytes_raw())
        s1 = pure25519.sign(p, m)
        s2 = Ed25519PrivateKey.from_private_bytes(p).sign(m)
        assert s1 == s2, f"pure/library signatures differ (case {i})"
        assert pure25519.verify(q, m, s2)
        Ed25519PublicKey.from_public_bytes(q).verify(s1, m)
        assert not pure25519.verify(q, m + b"x", s1)
    # Pinned checkpoint-head golden (Item 8) through pure25519.
    head = (b'{"algorithm_id":"ed25519","epoch":0,"leaf_count":3,'
            b'"node_id":"node-00","root":"klqT5BRXEJZStoNBt/KgC2wU2'
            b'y+e0aHkT0ztKsl0zHg="}\n')
    sig = base64.b64decode(
        "1Dee6SjHdRg6SRzmHkFM+i36jgqN4gJnliyjEd3w32NcRTiOPdHjQldyzr21"
        "R38+OZqIlu+dEyHODPcE465VCA==")
    key42 = bytes([0x42]) * 32
    assert pure25519.verify(
        pure25519.public_key_from_private(key42), head, sig)
    print(f"section 0: pure25519 oracle checks OK "
          f"({_time.time() - t0:.1f}s for 50 cases)")


def section1_stdlib_only_replay():
    """An Ed25519 package with no TSA cert replays with the
    `cryptography` package blocked — the Merkle / grace /
    membership / attestation / witness core is stdlib-only."""
    st = _node()
    pkg = build_audit_package(st["node"], st["fleet"])
    assert pkg["tsa"]["mode"] == "none", pkg["tsa"]
    saved = _block_cryptography()
    try:
        assert sys.modules.get("cryptography") is None
        rep = replay_audit_package(pkg, AUD_PRIV, AUD_PUB)
    finally:
        _unblock_cryptography(saved)
    assert rep.passed, f"stdlib-only replay failed: {rep.failures}"
    assert rep.certificate is not None
    print("section 1: stdlib-only replay of an Ed25519 package OK")


def section2_tsa_cms_boundary():
    """A real RFC 3161 token verifies with the library present
    and FAILS CLOSED (no raise) without it — the CMS boundary
    is a dependency, not a crash."""
    with tempfile.TemporaryDirectory() as td:
        d = _openssl_tsa_setup(td)
        tsa = _OpensslTsa(d)
        st = _node(tsa=tsa)
        pkg = build_audit_package(st["node"], st["fleet"])
        assert pkg["tsa"]["mode"] == "single", pkg["tsa"]
        rep = replay_audit_package(pkg, AUD_PRIV, AUD_PUB)
        assert rep.passed, f"anchored replay failed: {rep.failures}"
        assert rep.checks["time_anchor"] == "pass", rep.checks
        saved = _block_cryptography()
        try:
            rep2 = replay_audit_package(pkg, AUD_PRIV, AUD_PUB)
        finally:
            _unblock_cryptography(saved)
        assert not rep2.passed, "replay passed without the CMS library"
        assert any("timestamp token invalid" in f
                   for f in rep2.failures), rep2.failures
    print("section 2: TSA CMS boundary fails closed without the "
          "library OK")


def section3_ed448_names_the_missing_library():
    """Ed448 verification names the missing package instead of
    reporting a verification error; the signing paths raise a
    clear ValueError instead of leaking ImportError."""
    priv, pub = il2_crypto.generate_keypair("ed448")
    msg = b"standalone verifier probe"
    sig = il2_crypto.sign_with("ed448", priv, msg)
    ok, _ = il2_crypto.verify_signature("ed448", pub, msg, sig)
    assert ok, "ed448 self-check failed with the library present"
    saved = _block_cryptography()
    try:
        ok, reason = il2_crypto.verify_signature(
            "ed448", pub, msg, sig)
        assert not ok, "ed448 verified without the library"
        assert "cryptography" in reason, reason
        assert "not installed" in reason, reason
        for fn, args in (
                (il2_crypto.sign_with, ("ed448", priv, msg)),
                (il2_crypto.public_key_from_private, ("ed448", priv)),
                (il2_crypto.generate_keypair, ("ed448",))):
            try:
                fn(*args)
            except ValueError as e:
                assert "cryptography" in str(e), str(e)
            else:
                raise AssertionError(
                    f"{fn.__name__} did not raise without the library")
    finally:
        _unblock_cryptography(saved)
    print("section 3: ed448 names the missing library OK")


def section4_system_python_replay():
    """`il2_auditor.py --replay` runs under the system python3
    (no venv) on an Ed25519 package and its --report output
    verifies standalone."""
    system_python = "/usr/bin/python3"
    if not os.path.exists(system_python):
        print("section 4: SKIPPED (no /usr/bin/python3)")
        return
    probe = subprocess.run(
        [system_python, "-c", "import cryptography"],
        capture_output=True)
    if probe.returncode == 0:
        print("section 4: SKIPPED (system python can import "
              "cryptography; the stdlib-only premise is void)")
        return
    st = _node()
    pkg = build_audit_package(st["node"], st["fleet"])
    with tempfile.TemporaryDirectory() as td:
        pkg_path = os.path.join(td, "pkg.json")
        rep_path = os.path.join(td, "report.json")
        json.dump(pkg, open(pkg_path, "w"))
        r = subprocess.run(
            [system_python, os.path.join(HERE, "il2_auditor.py"),
             "--replay", pkg_path, "--auditor-seed", "1",
             "--report", rep_path],
            capture_output=True, cwd=HERE)
        assert r.returncode == 0, \
            f"system-python replay failed: {r.stderr.decode()}"
        assert b"PASS" in r.stdout, r.stdout.decode()
        signed = json.load(open(rep_path))
        # The CLI derives its auditor key from the seed exactly
        # as _replay_cli does; verify the report under that key.
        seed_priv = hashlib.sha256(
            b"il2-replay-auditor:" + b"1").digest()
        seed_pub = Ed25519Signer(
            private_key_bytes=seed_priv)._public_bytes
        ok, fails = verify_signed_report(signed, seed_pub)
        assert ok, f"system-python report does not verify: {fails}"
    print("section 4: system-python --replay + --report OK")


if __name__ == "__main__":
    section0_pure25519_oracle()
    section1_stdlib_only_replay()
    section2_tsa_cms_boundary()
    section3_ed448_names_the_missing_library()
    section4_system_python_replay()
    print("test_il2_standalone_verifier: ALL 5 SECTIONS OK")
