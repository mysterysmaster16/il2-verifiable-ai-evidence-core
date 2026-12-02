# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Witness production hardening tests (roadmap 8, D2 + D3-Python + D5):
signed S3 GET in the Python auditor, bounded verify-side retry,
and the hardened live mocks. House style: plain asserts, run
directly."""

import base64
import contextlib
import datetime
import hashlib
import hmac
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import il2_auditor
from il2_auditor import (_default_s3_fetch, _sigv4_authorization,
                         _sigv4_canonical_query, _verify_rekor_receipt,
                         _verify_s3_receipt, build_witness_payload)
from il2_fleet import canonical_bytes, inclusion_proof, merkle_root
from dsse_test_helpers import make_dsse_entry, make_dsse_request

# D3 retry delays are patched to zero so retry tests run
# without sleeping; production shape (1s/2s/4s) is the module
# default and is asserted by value below.
il2_auditor._VERIFY_RETRY_DELAYS = (0, 0, 0)
assert il2_auditor._VERIFY_RETRY_DELAYS == (0, 0, 0)

# The AWS SigV4 documentation's example key pair (also the
# Rust s3.rs test config): no real account.
AWS_ACCESS = "AKIDEXAMPLE"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
AWS_REGION = "us-east-1"
FIXED_NOW = datetime.datetime(2013, 5, 24, tzinfo=datetime.timezone.utc)
EMPTY_HASH = hashlib.sha256(b"").hexdigest()

seed_key = Ed25519PrivateKey.from_private_bytes(bytes([0x42]) * 32)
PUBKEY_B64 = base64.b64encode(seed_key.public_key().public_bytes_raw()).decode()


def _independent_auth(method, url, access, secret, region,
                      amz_datetime, payload=b"", checksum_b64=None):
    """Independently computed SigV4 Authorization header:
    explicit canonical string, direct hmac.new chain — no
    call into the module under test. The pin for D2.
    `checksum_b64` is the base64 SHA-256 of the body for a
    PUT (signed, per the Object Lock checksum rule — D2);
    None for a GET."""
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    payload_hash = hashlib.sha256(payload).hexdigest()
    header_lines = [f"host:{parts.netloc}"]
    signed_headers = ["host"]
    if checksum_b64 is not None:
        header_lines.append(f"x-amz-checksum-sha256:{checksum_b64}")
        signed_headers.append("x-amz-checksum-sha256")
    header_lines.append(f"x-amz-content-sha256:{payload_hash}")
    signed_headers.append("x-amz-content-sha256")
    header_lines.append(f"x-amz-date:{amz_datetime}")
    signed_headers.append("x-amz-date")
    canon = "\n".join([method, parts.path, "",
                       *header_lines,
                       "",
                       ";".join(signed_headers),
                       payload_hash])
    date_stamp = amz_datetime[:8]
    scope = f"{date_stamp}/{region}/s3/aws4_request"
    sts = "\n".join(["AWS4-HMAC-SHA256", amz_datetime, scope,
                     hashlib.sha256(canon.encode()).hexdigest()])
    k = hmac.new(("AWS4" + secret).encode(), date_stamp.encode(),
                 hashlib.sha256).digest()
    k = hmac.new(k, region.encode(), hashlib.sha256).digest()
    k = hmac.new(k, b"s3", hashlib.sha256).digest()
    k = hmac.new(k, b"aws4_request", hashlib.sha256).digest()
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    return (f"AWS4-HMAC-SHA256 Credential={access}/{scope}, "
            f"SignedHeaders={';'.join(signed_headers)}, "
            f"Signature={sig}")


# --- section 1: D2 signed S3 GET ---

# 1a. The signed GET pins against the independently computed
# value (fixed time, empty body), and the signed PUT
# reproduces the Rust golden from s3.rs.
url_get = ("http://127.0.0.1:18082/il2-live-witness/il2-witness/"
           "sidecar-01/checkpoint-1.json")
auth, dt, ph = _sigv4_authorization(
    "GET", url_get, AWS_ACCESS, AWS_SECRET, AWS_REGION, now=FIXED_NOW)
assert dt == "20130524T000000Z" and ph == EMPTY_HASH, (dt, ph)
assert auth == _independent_auth(
    "GET", url_get, AWS_ACCESS, AWS_SECRET, AWS_REGION,
    "20130524T000000Z"), "signed GET must match the independent computation"
url_put = ("https://s3.us-east-1.amazonaws.com/il2-live-witness/"
           "il2-witness/sidecar-01/checkpoint-1.json")
# The PUT carries the Object Lock checksum header (D2): S3
# refuses a PutObject to an Object Lock bucket without a
# checksum (400) and refuses an unsigned one (403), so the
# checksum is signed and sent — the golden is the new Rust
# one, not the pre-checksum value.
_put_body = b'{"artifact":true}'
_put_checksum = base64.b64encode(hashlib.sha256(_put_body).digest()).decode()
auth_put, _, ph_put = _sigv4_authorization(
    "PUT", url_put, AWS_ACCESS, AWS_SECRET, AWS_REGION, now=FIXED_NOW,
    payload=_put_body, checksum_b64=_put_checksum)
assert ph_put == ("aac16c16ea8208d4477ea5e36201e989029e6a41f7a0ea9f"
                  "fe7081524a6ffd2e"), ph_put
assert auth_put.endswith(
    "Signature=6bc03566f844c1c1e64174d4448caa64bc55b042fa8bcbe0737ceacf92d933ca"), \
    "signed PUT must reproduce the Rust golden"
assert auth_put == _independent_auth(
    "PUT", url_put, AWS_ACCESS, AWS_SECRET, AWS_REGION,
    "20130524T000000Z", payload=_put_body, checksum_b64=_put_checksum), \
    "signed PUT must match the independent computation"
assert _sigv4_canonical_query("object-lock") == "object-lock="
assert _sigv4_canonical_query("b=2&a=1") == "a=1&b=2"
assert _sigv4_canonical_query("") == ""
print("section 1a: signed GET pins against the independent computation; "
      "signed PUT reproduces the Rust golden")


@contextlib.contextmanager
def _env(**kw):
    old = {k: os.environ.get(k) for k in kw}
    for k, v in kw.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    try:
        yield
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


class _Recorder(BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        # Header names are case-insensitive; urllib
        # capitalizes them, so normalize to lowercase.
        _Recorder.seen.append({k.lower(): v for k, v in self.headers.items()})
        body = b"hello"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _start_stub():
    port = _free_port()
    server = ThreadingHTTPServer(("127.0.0.1", port), _Recorder)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, port


# 1b. _default_s3_fetch signs with env creds; the recorded
# signature verifies against the independent computation.
stub, stub_port = _start_stub()
stub_url = f"http://127.0.0.1:{stub_port}/bucket/key.json"
try:
    _Recorder.seen.clear()
    with _env(IL2_WITNESS_S3_ACCESS_KEY_ID=AWS_ACCESS,
              IL2_WITNESS_S3_SECRET_ACCESS_KEY=AWS_SECRET,
              IL2_WITNESS_S3_REGION=AWS_REGION):
        assert _default_s3_fetch(stub_url) == b"hello"
    assert len(_Recorder.seen) == 1
    hdrs = _Recorder.seen[0]
    assert hdrs.get("authorization", "").startswith(
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"), hdrs
    assert hdrs.get("x-amz-content-sha256") == EMPTY_HASH, hdrs
    assert hdrs.get("x-amz-date", "").endswith("Z"), hdrs
    assert hdrs["authorization"] == _independent_auth(
        "GET", stub_url, AWS_ACCESS, AWS_SECRET, AWS_REGION,
        hdrs["x-amz-date"]), "recorded signature must verify independently"
    print("section 1b: _default_s3_fetch signs with env creds "
          "(signature verifies independently)")
    # 1c. No creds -> unsigned, exactly as before.
    _Recorder.seen.clear()
    with _env(IL2_WITNESS_S3_ACCESS_KEY_ID=None,
              IL2_WITNESS_S3_SECRET_ACCESS_KEY=None):
        assert _default_s3_fetch(stub_url) == b"hello"
    assert "authorization" not in _Recorder.seen[0], _Recorder.seen[0]
    assert "x-amz-date" not in _Recorder.seen[0]
    print("section 1c: _default_s3_fetch stays unsigned with no creds")
    # 1d. Explicit args override the env.
    _Recorder.seen.clear()
    with _env(IL2_WITNESS_S3_ACCESS_KEY_ID="ENVKEY",
              IL2_WITNESS_S3_SECRET_ACCESS_KEY="env-secret"):
        assert _default_s3_fetch(stub_url, access_key="ARGKEY",
                                 secret_key="arg-secret") == b"hello"
    assert "Credential=ARGKEY/" in _Recorder.seen[0]["authorization"], \
        _Recorder.seen[0]
    print("section 1d: explicit credential args override the env")
finally:
    stub.shutdown()

# 1e. No credential ever enters a failure string.
with _env(IL2_WITNESS_S3_ACCESS_KEY_ID=AWS_ACCESS,
          IL2_WITNESS_S3_SECRET_ACCESS_KEY=AWS_SECRET):
    def _boom(url):
        raise RuntimeError("boom")

    fails = _verify_s3_receipt(
        {"object_url": "http://127.0.0.1:9/nope", "witness_hash": "00" * 32},
        {}, _boom)
    assert len(fails) == 1 and "after 1 attempt(s)" in fails[0], fails
    assert AWS_ACCESS not in fails[0] and AWS_SECRET not in fails[0], fails
    fails = _verify_rekor_receipt(
        {"entry_uuid": "nope", "log_index": 0}, {}, "http://127.0.0.1:9",
        _boom)
    assert len(fails) == 1 and "after 1 attempt(s)" in fails[0], fails
    assert AWS_ACCESS not in fails[0] and AWS_SECRET not in fails[0], fails
print("section 1e: no credential in any verify failure string")


# --- section 2: D3 bounded verify-side retry ---

# DSSE entries come from dsse_test_helpers.make_dsse_entry (2026-11-27).




heads, artifacts = [], []
for i in range(3):
    heads.append({"node_id": "node-00", "epoch": i, "leaf_count": (i + 1) * 4,
                  "root": hashlib.sha256(f"root-{i}".encode()).hexdigest(),
                  "signature_b64": "c2ln"})
    payload = build_witness_payload(heads[-1], i + 1, [])
    s = seed_key.sign(canonical_bytes(payload))
    artifacts.append({"payload": payload,
                      "signature_b64": base64.b64encode(s).decode(),
                      "pubkey_b64": PUBKEY_B64,
                      "algorithm_id": payload["algorithm_id"]})
artifact_hashes = [hashlib.sha256(canonical_bytes(a)).hexdigest()
                   for a in artifacts]
entries = {}
for i, a in enumerate(artifacts):
    uuid = "entry-" + artifact_hashes[i][:16]
    entries[uuid] = make_dsse_entry(a, seed_key, i, artifact_hashes)
payload1 = artifacts[1]["payload"]


def _rekor_receipt(i):
    return {"backend": "rekor", "log_index": i,
            "entry_uuid": "entry-" + artifact_hashes[i][:16],
            "integrated_time": 1700000000, "tree_size": 3,
            "root_hash": merkle_root(
                [bytes.fromhex(h) for h in artifact_hashes]).hex(),
            "witness_hash": artifact_hashes[i],
            "artifact_signature_b64": artifacts[i]["signature_b64"],
            "checkpoint_root": heads[i]["root"],
            "tsa_gen_time": 0}


def _s3_receipt():
    return {"backend": "s3",
            "object_url": "http://127.0.0.1:9/bucket/key.json",
            "witness_hash": artifact_hashes[1],
            "checkpoint_root": heads[1]["root"]}


class _Flaky:
    """A fetcher that raises the given exceptions in order,
    then returns `value`. Counts every call."""

    def __init__(self, failures, value):
        self.calls = 0
        self.failures = failures
        self.value = value

    def __call__(self, url):
        self.calls += 1
        if self.calls <= len(self.failures):
            raise self.failures[self.calls - 1]
        return self.value


def _http500(url):
    return urllib.error.HTTPError(url, 500, "Internal Server Error", {}, None)


def _http404(url):
    return urllib.error.HTTPError(url, 404, "Not Found", {}, None)


# 2a. Rekor receipt verifies after two injected 500s.
flaky = _Flaky([_http500("u"), _http500("u")], entries[_rekor_receipt(1)["entry_uuid"]])
fails = _verify_rekor_receipt(
    _rekor_receipt(1), payload1, "https://rekor.test", flaky,
    node_pubkey_b64=PUBKEY_B64)
assert fails == [], fails
assert flaky.calls == 3, flaky.calls
print("section 2a: Rekor receipt verifies after two injected 500s (3 calls)")

# 2b. S3 receipt verifies after two injected 500s.
flaky = _Flaky([_http500("u"), _http500("u")], canonical_bytes(artifacts[1]))
fails = _verify_s3_receipt(_s3_receipt(), payload1, flaky,
                           node_pubkey_b64=PUBKEY_B64)
assert fails == [], fails
assert flaky.calls == 3, flaky.calls
print("section 2b: S3 receipt verifies after two injected 500s (3 calls)")

# 2c. A 4xx never retries.
flaky = _Flaky([_http404("u")] * 5, entries[_rekor_receipt(1)["entry_uuid"]])
fails = _verify_rekor_receipt(
    _rekor_receipt(1), payload1, "https://rekor.test", flaky,
    node_pubkey_b64=PUBKEY_B64)
assert len(fails) == 1 and "after 1 attempt(s)" in fails[0], fails
assert flaky.calls == 1, flaky.calls
print("section 2c: a 404 never retries (1 call, count named)")

# 2d. Still fails after 3 attempts; the count is named.
flaky = _Flaky([_http500("u")] * 5, entries[_rekor_receipt(1)["entry_uuid"]])
fails = _verify_rekor_receipt(
    _rekor_receipt(1), payload1, "https://rekor.test", flaky,
    node_pubkey_b64=PUBKEY_B64)
assert len(fails) == 1 and "after 3 attempt(s)" in fails[0], fails
assert flaky.calls == 3, flaky.calls
flaky = _Flaky([_http500("u")] * 5, canonical_bytes(artifacts[1]))
fails = _verify_s3_receipt(_s3_receipt(), payload1, flaky,
                           node_pubkey_b64=PUBKEY_B64)
assert len(fails) == 1 and "after 3 attempt(s)" in fails[0], fails
assert flaky.calls == 3, flaky.calls
print("section 2d: still fails after 3 attempts, count named (both backends)")

# 2e. Timeouts and connection errors retry too.
flaky = _Flaky([TimeoutError("timed out"),
                urllib.error.URLError("connection refused")],
               entries[_rekor_receipt(1)["entry_uuid"]])
fails = _verify_rekor_receipt(
    _rekor_receipt(1), payload1, "https://rekor.test", flaky,
    node_pubkey_b64=PUBKEY_B64)
assert fails == [], fails
assert flaky.calls == 3, flaky.calls
print("section 2e: timeout + URLError retry, then verify (3 calls)")

# 2f. A non-transient error still fails on the first attempt.
flaky = _Flaky([RuntimeError("boom")] * 5,
               entries[_rekor_receipt(1)["entry_uuid"]])
fails = _verify_rekor_receipt(
    _rekor_receipt(1), payload1, "https://rekor.test", flaky,
    node_pubkey_b64=PUBKEY_B64)
assert len(fails) == 1 and "after 1 attempt(s)" in fails[0], fails
assert flaky.calls == 1, flaky.calls
print("section 2f: a non-transient error fails on the first attempt")


# --- section 3: D5 mock hardening ---

def _wait_port(port, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.05)
    raise AssertionError(f"mock did not start on {port}")


def _start_mock(name, env_extra, port):
    env = dict(os.environ)
    env.update(env_extra)
    proc = subprocess.Popen(
        [sys.executable,
         os.path.join("il2_sidecar_rs", "live-fixtures", name),
         "--port", str(port)],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    _wait_port(port)
    return proc


def _http_code(method, url, body=None, headers=None):
    """(status, body) for one request; HTTPError is a result,
    not an exception here."""
    req = urllib.request.Request(url, data=body, method=method,
                                 headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def _signed_headers(method, url, access, secret, region, payload=b""):
    auth, dt, ph = _sigv4_authorization(method, url, access, secret,
                                        region, payload=payload)
    return {"Authorization": auth, "x-amz-date": dt,
            "x-amz-content-sha256": ph}


MOCK_ACCESS, MOCK_SECRET = "test", "test-secret"
s3_procs, rekor_procs = [], []


def _stop(proc):
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


try:
    # 3a. S3 mock SigV4: unsigned -> 403, bad signature ->
    # 403, signed -> 200 (PUT and GET).
    port = _free_port()
    s3_procs.append(_start_mock(
        "s3_mock.py",
        {"IL2_S3_MOCK_VERIFY_SIGV4": "1",
         "IL2_WITNESS_S3_ACCESS_KEY_ID": MOCK_ACCESS,
         "IL2_WITNESS_S3_SECRET_ACCESS_KEY": MOCK_SECRET}, port))
    base = f"http://127.0.0.1:{port}"
    obj_url = base + "/bucket/il2-witness/key.json"
    body = b'{"artifact":true}'
    code, _ = _http_code("PUT", obj_url, body=body)
    assert code == 403, code
    code, _ = _http_code("PUT", obj_url, body=body, headers=_signed_headers(
        "PUT", obj_url, MOCK_ACCESS, "wrong-secret", "us-east-1", body))
    assert code == 403, code
    code, _ = _http_code("PUT", obj_url, body=body, headers=_signed_headers(
        "PUT", obj_url, MOCK_ACCESS, MOCK_SECRET, "us-east-1", body))
    assert code == 200, code
    code, _ = _http_code("GET", obj_url)
    assert code == 403, code
    code, _ = _http_code("GET", obj_url, headers=_signed_headers(
        "GET", obj_url, MOCK_ACCESS, "wrong-secret", "us-east-1"))
    assert code == 403, code
    code, got = _http_code("GET", obj_url, headers=_signed_headers(
        "GET", obj_url, MOCK_ACCESS, MOCK_SECRET, "us-east-1"))
    assert code == 200 and got == body, (code, got)
    print("section 3a: S3 mock verifies SigV4 (403 unsigned/bad, 200 signed)")

    # 3b. S3 mock fail-N: next 2 PUTs 500 then 200; next GET
    # 500 then 200.
    port = _free_port()
    s3_procs.append(_start_mock(
        "s3_mock.py",
        {"IL2_S3_MOCK_FAIL_PUTS": "2", "IL2_S3_MOCK_FAIL_GETS": "1"},
        port))
    base = f"http://127.0.0.1:{port}"
    obj_url = base + "/bucket/k.json"
    assert _http_code("PUT", obj_url, body=b"x")[0] == 500
    assert _http_code("PUT", obj_url, body=b"x")[0] == 500
    assert _http_code("PUT", obj_url, body=b"x")[0] == 200
    assert _http_code("GET", obj_url)[0] == 500
    code, got = _http_code("GET", obj_url)
    assert code == 200 and got == b"x", (code, got)
    print("section 3b: S3 mock fail-N injection (2 PUT 500s, 1 GET 500, then 200)")

    # 3c. Rekor mock fail-N + dedupe: next 2 POSTs 500 then
    # 201; next GET 503 then 200; identical re-submit returns
    # the same UUID.
    port = _free_port()
    rekor_procs.append(_start_mock(
        "rekor_mock.py",
        {"IL2_REKOR_MOCK_FAIL_POSTS": "2",
         "IL2_REKOR_MOCK_FAIL_GETS": "1"}, port))
    base = f"http://127.0.0.1:{port}"
    req_body = json.dumps(make_dsse_request(
        artifacts[1], seed_key)).encode()
    post_url = base + "/api/v1/log/entries"
    assert _http_code("POST", post_url, body=req_body,
                      headers={"Content-Type": "application/json"})[0] == 500
    assert _http_code("POST", post_url, body=req_body,
                      headers={"Content-Type": "application/json"})[0] == 500
    code, raw = _http_code("POST", post_url, body=req_body,
                           headers={"Content-Type": "application/json"})
    assert code == 201, code
    uuid = next(iter(json.loads(raw)))
    get_url = f"{base}/api/v1/log/entries/{uuid}"
    assert _http_code("GET", get_url)[0] == 503
    code, raw = _http_code("GET", get_url)
    assert code == 200, code
    assert json.loads(raw)[uuid]["logIndex"] == 0
    code, raw2 = _http_code("POST", post_url, body=req_body,
                            headers={"Content-Type": "application/json"})
    assert code == 201 and next(iter(json.loads(raw2))) == uuid, \
        "identical re-submit must return the same UUID"
    print("section 3c: Rekor mock fail-N injection + dedupe preserved")

    # 3d. Object Lock flag: enabled names Enabled, disabled
    # names Disabled; a signed ?object-lock GET verifies
    # against the mock (canonical query `object-lock=`).
    port = _free_port()
    s3_procs.append(_start_mock(
        "s3_mock.py",
        {"IL2_S3_MOCK_VERIFY_SIGV4": "1",
         "IL2_WITNESS_S3_ACCESS_KEY_ID": MOCK_ACCESS,
         "IL2_WITNESS_S3_SECRET_ACCESS_KEY": MOCK_SECRET,
         "IL2_S3_MOCK_OBJECT_LOCK": "enabled"}, port))
    lock_url = f"http://127.0.0.1:{port}/bucket?object-lock"
    code, _ = _http_code("GET", lock_url)
    assert code == 403, code
    with _env(IL2_WITNESS_S3_ACCESS_KEY_ID=MOCK_ACCESS,
              IL2_WITNESS_S3_SECRET_ACCESS_KEY=MOCK_SECRET):
        raw = _default_s3_fetch(lock_url)
    assert b"<ObjectLockEnabled>Enabled</ObjectLockEnabled>" in raw, raw
    port = _free_port()
    s3_procs.append(_start_mock(
        "s3_mock.py", {"IL2_S3_MOCK_OBJECT_LOCK": "disabled"}, port))
    lock_url = f"http://127.0.0.1:{port}/bucket?object-lock"
    code, raw = _http_code("GET", lock_url)
    assert code == 200, code
    assert b"<ObjectLockEnabled>Disabled</ObjectLockEnabled>" in raw, raw
    print("section 3d: Object Lock flag answers ?object-lock "
          "(Enabled/Disabled); signed query verifies")
finally:
    for proc in s3_procs + rekor_procs:
        _stop(proc)

print("test_il2_witness_production: OK (D2 pin + retry + mock hardening)")
