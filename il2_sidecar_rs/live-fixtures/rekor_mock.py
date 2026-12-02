#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Mock Rekor transparency log (test double for the live run).

SYNTHETIC STANDARD-LIBRARY TEST MOCK (staged core only): a deterministic
local substitute for the Rekor transparency log, shipped as a test
fixture only — not production implementation. It does not imply that
Rekor or any external service was production-tested.

A tiny stdlib HTTP server on :18081 that speaks the two Rekor
endpoints the sidecar and the auditor use:

  POST /api/v1/log/entries      -> 201 with the created entry
  GET  /api/v1/log/entries/{uuid} -> the entry, or 404
  GET  /api/v1/log              -> {"treeSize", "rootHash"}

The log's leaves are the RFC 6962 hashes of the entry
bodies — SHA256(0x00 || body_bytes), exactly like the real
log — NOT the payload hashes (the payload hash is the hash
of the artifact; the log's leaf is the hash of the entry).
Inclusion proofs are real RFC 6962 proofs computed with
il2_fleet's merkle machinery over the current tree, so the
auditor's verify_witness_receipt exercises the real
verification path against this mock.

Canonicalization: the stored entry body is the FETCHED shape
(envelopeHash / payloadHash / signatures), not the submitted
request -- the real log returns the hashes, not the envelope.
A mock that stored the raw request would let the auditor
verify against a shape production never serves.

Dedup: re-submitting an identical (payloadHash, signature,
verifier) returns the existing entry (201, same
logIndex/uuid) -- the same behaviour as the real log for
identical content, and the reason a retry after a successful
publish is harmless.

Roadmap 8 D5: opt-in failure injection behind env flags,
defaults keep the old behaviour (no failures):
IL2_REKOR_MOCK_FAIL_POSTS=N fails the next N POSTs with
500; IL2_REKOR_MOCK_FAIL_GETS=N fails the next N entry
GETs with 503. Failed requests create no entry, so dedupe
is untouched: an identical re-submit after the failures
still returns the one entry.

This is a test double, not a transparency log: it has no
persistence (state lives in memory), no signed checkpoint,
and no consistency proofs. Never use it as evidence.
"""

import argparse
import base64
import hashlib
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# CORE-TREE NOTE (staged core only): insert the stage/workspace root
# (three dirnames up from this file) instead of ~/workspace, so the
# mock resolves il2_fleet standalone on a fresh machine.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from il2_fleet import inclusion_proof, merkle_root  # noqa: E402

LOCK = threading.Lock()
ENTRIES = []  # each: {"log_index", "uuid", "body_b64", "integrated_time"}


def _env_int(name, default):
    try:
        return max(0, int(os.environ.get(name, "") or default))
    except ValueError:
        return default


_fail = {"posts": _env_int("IL2_REKOR_MOCK_FAIL_POSTS", 0),
         "gets": _env_int("IL2_REKOR_MOCK_FAIL_GETS", 0)}


def _consume_fail(kind):
    with LOCK:
        if _fail[kind] > 0:
            _fail[kind] -= 1
            return True
    return False


def _leaf_hashes():
    """RFC 6962 leaves, exactly like the real log: the leaf is
    SHA256(0x00 || body_bytes) over the stored entry body —
    NOT the payload hash (the payload hash is the hash of the
    artifact; the log's leaf is the hash of the entry)."""
    return [hashlib.sha256(b"\x00" + base64.b64decode(e["body_b64"])).digest()
            for e in ENTRIES]


def _entry_dict(e):
    """One entry in the shape the real Rekor API returns: the
    proof lives under verification.inclusionProof, and
    integratedTime is a string of unix seconds."""
    leaves = _leaf_hashes()
    root = merkle_root(leaves).hex() if leaves else "00" * 32
    proof = inclusion_proof(leaves, e["log_index"]) if leaves else []
    return {
        "logIndex": e["log_index"],
        "integratedTime": str(e["integrated_time"]),
        "body": e["body_b64"],
        "verification": {
            "inclusionProof": {
                "logIndex": e["log_index"],
                "rootHash": root,
                "treeSize": len(leaves),
                "hashes": [p.hex() for p in proof],
                "checkpoint": f"root={root} size={len(leaves)}",
            },
        },
    }


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/v1/log":
            with LOCK:
                leaves = _leaf_hashes()
                root = merkle_root(leaves).hex() if leaves else "00" * 32
                self._send(200, {"treeSize": len(leaves), "rootHash": root})
            return
        if self.path.startswith("/api/v1/log/entries/"):
            uuid = self.path.rsplit("/", 1)[-1]
            if _consume_fail("gets"):
                self._send(503, {"message":
                                 "injected failure (IL2_REKOR_MOCK_FAIL_GETS)"})
                return
            with LOCK:
                for e in ENTRIES:
                    if e["uuid"] == uuid:
                        # The real API returns a map keyed by
                        # entry UUID, not a flat entry.
                        self._send(200, {e["uuid"]: _entry_dict(e)})
                        return
            self._send(404, {"message": "entry not found"})
            return
        self._send(404, {"message": "not found"})

    def do_POST(self):
        if self.path != "/api/v1/log/entries":
            self._send(404, {"message": "not found"})
            return
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n)
        if _consume_fail("posts"):
            self._send(500, {"message":
                             "injected failure (IL2_REKOR_MOCK_FAIL_POSTS)"})
            return
        try:
            req = json.loads(raw.decode())
            spec = req["spec"]
            pc = spec["proposedContent"]
            envelope_str = pc["envelope"]
            envelope = json.loads(envelope_str)
            assert req.get("kind") == "dsse", "kind must be dsse"
            assert req.get("apiVersion") == "0.0.1", "apiVersion must be 0.0.1"
            assert envelope.get("payloadType") == "application/vnd.il2.witness+json", \
                "payloadType must be the IL2 witness type"
            payload_bytes = base64.b64decode(envelope["payload"])
            sig = envelope["signatures"][0]["sig"]
            verifier = pc["verifiers"][0]
            payload_hash = hashlib.sha256(payload_bytes).hexdigest()
            envelope_hash = hashlib.sha256(envelope_str.encode()).hexdigest()
        except Exception as e:
            self._send(400, {"message": f"bad dsse: {e}"})
            return
        # Canonicalize like the real log: the fetched body
        # carries the hashes + the signature/verifier, NOT
        # the envelope (see the module docstring).
        canonical = {
            "apiVersion": "0.0.1",
            "kind": "dsse",
            "spec": {
                "envelopeHash": {"algorithm": "sha256", "value": envelope_hash},
                "payloadHash": {"algorithm": "sha256", "value": payload_hash},
                "signatures": [{"signature": sig, "verifier": verifier}],
            },
        }
        body_b64 = base64.b64encode(
            json.dumps(canonical, sort_keys=True,
                       separators=(",", ":")).encode()).decode()
        with LOCK:
            for e in ENTRIES:
                old = json.loads(base64.b64decode(e["body_b64"]))
                if (old["spec"]["payloadHash"]["value"] == payload_hash
                        and old["spec"]["signatures"][0]["signature"] == sig
                        and old["spec"]["signatures"][0]["verifier"] == verifier):
                    # The real create-entry response is a map
                    # keyed by entry UUID, not a flat entry.
                    self._send(201, {e["uuid"]: _entry_dict(e)})
                    return
            uuid = hashlib.sha256(raw).hexdigest()
            e = {"log_index": len(ENTRIES), "uuid": uuid,
                 "body_b64": body_b64, "integrated_time": int(time.time())}
            ENTRIES.append(e)
            self._send(201, {e["uuid"]: _entry_dict(e)})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18081)
    args = ap.parse_args()
    print(f"mock Rekor on 127.0.0.1:{args.port}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", args.port), H).serve_forever()
