#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Mock S3 witness backend (test double, 2026-11-18, Item 5;
SigV4 verification + failure injection + Object Lock flag,
roadmap 8 D5).

SYNTHETIC STANDARD-LIBRARY TEST MOCK (staged core only): a deterministic
local substitute for the S3 witness backend, shipped as a test fixture
only — not production implementation. It does not imply that S3 or any
external service was production-tested.

A stdlib ThreadingHTTPServer on port 18082 that accepts PUTs
of witness artifacts and serves them back on GET, path-style:
PUT/GET /<bucket>/<key>. Storage is in-memory and per-process.
The ETag returned is the MD5 hex of the stored bytes, quoted,
as a real single-part PUT would produce.

Roadmap 8 D5 — opt-in failure modes behind env flags,
defaults keep the old behaviour (no verification, no
failures, lock enabled):

  IL2_S3_MOCK_VERIFY_SIGV4=1   verify the SigV4 Authorization
    header on every PUT/GET against IL2_WITNESS_S3_SECRET_
    ACCESS_KEY (default "test-secret") and
    IL2_WITNESS_S3_ACCESS_KEY_ID (default "test"); a missing
    or bad signature answers 403. The verification recomputes
    the canonical request independently (same shape as the
    Rust s3.rs signer and the Python auditor's D2 signer),
    including the canonical query line: a GET carrying a
    query string (e.g. ?object-lock) is verified with the
    canonical query `object-lock=`.
  IL2_S3_MOCK_FAIL_PUTS=N      fail the next N object PUTs
    with 500, then behave normally.
  IL2_S3_MOCK_FAIL_GETS=N      fail the next N object GETs
    with 500, then behave normally. The ?object-lock query
    is not counted as an object GET.
  IL2_S3_MOCK_OBJECT_LOCK=enabled|disabled (default enabled)
    answers GET /<bucket>?object-lock with an XML body
    naming the lock status.
  --port N (default 18082) lets tests bind a free port.

This is a TEST DOUBLE, not S3: it does NOT enforce Object
Lock (the flag only reports the configured status), and its
SigV4 check verifies signature shape against the configured
secret, not AWS. Its only job is to let the sidecar's S3
dispatch, the auditor's signed object fetch, and the D6
startup Object Lock check run end-to-end in the live
fixtures. The live run's trust still comes from the artifact
signature and the content hash, not from this mock.
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, unquote, urlsplit

PORT = 18082
_objects = {}
_lock = threading.Lock()


def _env_int(name, default):
    try:
        return max(0, int(os.environ.get(name, "") or default))
    except ValueError:
        return default


VERIFY_SIGV4 = os.environ.get("IL2_S3_MOCK_VERIFY_SIGV4", "0") == "1"
ACCESS_KEY = os.environ.get("IL2_WITNESS_S3_ACCESS_KEY_ID", "test")
SECRET_KEY = os.environ.get("IL2_WITNESS_S3_SECRET_ACCESS_KEY", "test-secret")
OBJECT_LOCK = os.environ.get("IL2_S3_MOCK_OBJECT_LOCK", "enabled").lower()
_fail = {"puts": _env_int("IL2_S3_MOCK_FAIL_PUTS", 0),
         "gets": _env_int("IL2_S3_MOCK_FAIL_GETS", 0)}


def _consume_fail(kind):
    with _lock:
        if _fail[kind] > 0:
            _fail[kind] -= 1
            return True
    return False


def _canonical_query(query):
    """SigV4 canonical query string: split on "&", sort by
    name, `name=value` (a valueless parameter gets an empty
    value, so `object-lock` becomes `object-lock=`)."""
    if not query:
        return ""
    parts = []
    for item in query.split("&"):
        if not item:
            continue
        name, _, value = item.partition("=")
        parts.append((quote(name, safe="-_.~"),
                      quote(value, safe="-_.~")))
    parts.sort()
    return "&".join(f"{n}={v}" for n, v in parts)


def _verify_sigv4(handler, method, body=b""):
    """Verify the SigV4 Authorization header of this request
    against the configured secret, recomputing the canonical
    request independently. Returns None when the signature
    is valid (or verification is off), else an error string.
    The signed headers are either the plain form
    host;x-amz-content-sha256;x-amz-date (GETs and PUTs
    without a checksum) or the Object Lock PUT form
    host;x-amz-checksum-sha256;x-amz-content-sha256;x-amz-date
    (the D2 checksum rule: a PutObject to a locked bucket must
    carry a signed x-amz-checksum-sha256). When the checksum
    header is signed its value must be the base64 SHA-256 of
    the body, as real S3 requires. The payload hash must match
    the body (empty body for GET), and the x-amz-date must
    match the Credential date."""
    if not VERIFY_SIGV4:
        return None
    auth = handler.headers.get("Authorization") or ""
    if not auth.startswith("AWS4-HMAC-SHA256 "):
        return "missing or malformed Authorization header"
    fields = {}
    for field in auth[len("AWS4-HMAC-SHA256 "):].split(","):
        k, _, v = field.strip().partition("=")
        fields[k] = v
    cred = fields.get("Credential", "")
    signed_headers = fields.get("SignedHeaders", "")
    signature = fields.get("Signature", "")
    scope = cred.split("/")
    if len(scope) != 5 or scope[3] != "s3" or scope[4] != "aws4_request":
        return "malformed Credential scope"
    access, date_stamp, region = scope[0], scope[1], scope[2]
    if access != ACCESS_KEY:
        return "unknown access key"
    allowed_signed_headers = (
        "host;x-amz-content-sha256;x-amz-date",
        "host;x-amz-checksum-sha256;x-amz-content-sha256;x-amz-date",
    )
    if signed_headers not in allowed_signed_headers:
        return "unexpected SignedHeaders"
    amz_date = handler.headers.get("x-amz-date") or ""
    if not amz_date.startswith(date_stamp):
        return "x-amz-date does not match Credential date"
    payload_hash = hashlib.sha256(body).hexdigest()
    payload_hash_hdr = handler.headers.get("x-amz-content-sha256") or ""
    if payload_hash_hdr and payload_hash_hdr != payload_hash:
        return "x-amz-content-sha256 does not match the body"
    checksum_hdr = handler.headers.get("x-amz-checksum-sha256") or ""
    has_checksum = "x-amz-checksum-sha256" in signed_headers.split(";")
    if has_checksum:
        expected_checksum = base64.b64encode(
            hashlib.sha256(body).digest()).decode()
        if checksum_hdr != expected_checksum:
            return "x-amz-checksum-sha256 does not match the body"
    host = handler.headers.get("Host") or ""
    split = urlsplit(handler.path)
    header_lines = [f"host:{host}"]
    if has_checksum:
        header_lines.append(f"x-amz-checksum-sha256:{checksum_hdr}")
    header_lines += [f"x-amz-content-sha256:{payload_hash}",
                     f"x-amz-date:{amz_date}"]
    canon = "\n".join([method, split.path or "/",
                       _canonical_query(split.query)]
                      + header_lines
                      + ["", signed_headers, payload_hash])
    scope_str = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope_str,
                                hashlib.sha256(canon.encode()).hexdigest()])
    k_date = hmac.new(("AWS4" + SECRET_KEY).encode(),
                      date_stamp.encode(), hashlib.sha256).digest()
    k_region = hmac.new(k_date, region.encode(), hashlib.sha256).digest()
    k_service = hmac.new(k_region, b"s3", hashlib.sha256).digest()
    k_signing = hmac.new(k_service, b"aws4_request", hashlib.sha256).digest()
    expected = hmac.new(k_signing, string_to_sign.encode(),
                        hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        return "signature does not verify"
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _key(self):
        # Path-style: /<bucket>/<key...>. The bucket is part of
        # the key namespace here (the mock serves one bucket).
        path = unquote(self.path.split("?", 1)[0]).lstrip("/")
        return path

    def _send_error(self, code, error, message):
        payload = json.dumps({"error": error,
                              "message": message}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _object_lock_response(self):
        # GET /<bucket>?object-lock (roadmap 8 D6): an XML
        # body naming the lock status per the flag.
        status = "Enabled" if OBJECT_LOCK == "enabled" else "Disabled"
        body = (b'<?xml version="1.0" encoding="UTF-8"?>'
                b'<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                + f"<ObjectLockEnabled>{status}</ObjectLockEnabled>".encode()
                + b"</ObjectLockConfiguration>")
        self.send_response(200)
        self.send_header("Content-Type", "application/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_PUT(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        err = _verify_sigv4(self, "PUT", body)
        if err is not None:
            self._send_error(403, "SignatureDoesNotMatch", err)
            return
        if _consume_fail("puts"):
            self._send_error(500, "InternalError",
                             "injected failure (IL2_S3_MOCK_FAIL_PUTS)")
            return
        key = self._key()
        with _lock:
            _objects[key] = body
        etag = '"' + hashlib.md5(body).hexdigest() + '"'
        self.send_response(200)
        self.send_header("ETag", etag)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def do_GET(self):
        query = urlsplit(self.path).query
        if any(part.partition("=")[0] == "object-lock"
               for part in query.split("&") if part):
            err = _verify_sigv4(self, "GET")
            if err is not None:
                self._send_error(403, "SignatureDoesNotMatch", err)
                return
            self._object_lock_response()
            return
        err = _verify_sigv4(self, "GET")
        if err is not None:
            self._send_error(403, "SignatureDoesNotMatch", err)
            return
        if _consume_fail("gets"):
            self._send_error(500, "InternalError",
                             "injected failure (IL2_S3_MOCK_FAIL_GETS)")
            return
        key = self._key()
        with _lock:
            body = _objects.get(key)
        if body is None:
            payload = json.dumps({"error": "NoSuchKey", "key": key}).encode()
            self.send_response(404)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("ETag", '"' + hashlib.md5(body).hexdigest() + '"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=PORT)
    args = ap.parse_args()
    print(f"s3_mock listening on 127.0.0.1:{args.port} (test double)",
          flush=True)
    ThreadingHTTPServer(("127.0.0.1", args.port), Handler).serve_forever()
