#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Parity cross-checks for the buildTransitions test suite
(il2_verify_ui/test_transitions.js).

Runs the PYTHON auditor (--replay, plus direct function probes) on the
same cases the JS verifier covers, and asserts the ACTUAL Python
behavior — including where the two verifiers diverge. It ALSO runs
the JS suite itself (`node test_transitions.js`, which writes
/tmp/tr02_base.json and /tmp/tr02_shuffled.json) and asserts the JS
side of TR-02 from its output, so the JS rejection is verified here,
not just asserted in a comment. Run with the venv python:

    ../il2venv/bin/python test_transitions_parity.py

This script builds every other derived fixture itself from the source
exports, under /tmp.

TR-01..TR-05 are the corrected parity matrix (David, 2026-11-29):
  TR-01 clean D4 bundle                    -> PASS both (regression)
  TR-02 shuffled ordering, contiguous seq  -> MATCHING REJECTION (see below)
  TR-03 gap in seq (checkpoint removed)    -> FAIL both
  TR-04 duplicate seq / checkpoint         -> FAIL both
  TR-05 previous_witness_hash not in the
        earlier published set              -> FAIL both, chain named

TR-02 RESOLUTION (decision 2026-11-29, David): BOTH verifiers fail
closed on out-of-order leaves; canonical sequence order is part of
the package contract. The Python auditor refuses shuffled packages
at load ("audit package leaf 0 is malformed or out of order", exit 2)
-- unchanged. The JS verifier now does the same: verifyBundle checks
the leaves array is in strictly increasing seq order BEFORE any
sorting, before the Merkle-root/integrity work, and before
buildTransitions, and fails with "leaves are not in ascending
sequence order: leaf at position <i> has seq <s>, previous
effective seq <p>". The `sequence` step gates the verdict.

REGRESSION CASE (what TR-02 used to be): before the decision the JS
verifier SORTED a copy inside buildTransitions and PASSED the
shuffled synthetic bundle, while Python refused it at load -- a
split-brain verdict. That divergence is preserved here as a
regression case: the shuffled fixture still exists, and BOTH sides
must now reject it (JS via the sequence step, Python at load). Do
not reintroduce normalization: sorting before the integrity check
would destroy the order evidence the Merkle root pins (the shuffled
bundle's checkpoint roots are computed over the shuffled leaf
order -- buildBundle in test_transitions.js recomputes roots over
the leaves array as given -- so a sorted replay would fail at
integrity anyway; the fail-closed rule is the only posture that
keeps the root meaningful).

TR-02 function-level note: the key-schedule FUNCTIONS still differ
by design. JS buildTransitions sorts a copy internally (defense in
depth for direct callers; U05-U07 cover it), so
buildTransitions([boot, rotB, rotA]) yields the sorted schedule.
Python audit_key_lifecycle iterates in input order with no sort, so
audit_key_lifecycle([boot, rotB, rotA]) fails with
UNAUTHORIZED_KEY_SIGNING. At BUNDLE level this no longer matters:
verifyBundle rejects shuffled leaves before buildTransitions runs,
and the Python loader rejects them before audit_key_lifecycle runs.
Both verifiers agree on every bundle verdict.

TR-03/TR-04 failure-mode note: neither fails on a chain-link message
alone. Removing or duplicating a checkpoint shifts every later
checkpoint head, so the rebuilt witness artifacts no longer match the
recorded Rekor entries — the witness step fails from the first shifted
seq onward with payloadHash / witness_hash / artifact-signature /
DSSE / envelopeHash mismatches. The JS verifier fails the same cases
at the first S3-backed seq (root mismatch). Same verdict, different
first surface — that is the parity result.

TR-05 note: the shipped fixture test_bundles/d4_broken_prev_hash.json
is NOT replayable by the Python auditor — it was written by
build_fixtures.js, and JS JSON.stringify renders whole-number floats
as ints (0.0 -> 0), so its genesis fixed_point is [0,0,0,1,1,0.25,0,0]
while the signatures were made over [0.0,...,1.0,...]; the genesis
fails its operator threshold (exit 2). The Python cross-check below
therefore builds its own broken-prev fixture from the D4 export in
Python (floats preserved), where the chain-link failure is confirmed.
The JS browser fixture is unaffected (the browser verifier never
validates genesis signatures).

Synthetic-bundle note: test_transitions.js writes the synthetic
bundle with toPlain(), which also loses whole-number floats — the
genesis fixed_point needs restoring to floats before Python replay
(patch_genesis_floats). The JS test's own assertions are unaffected
(the JS canonicaliser treats Float wrappers and plain numbers by
value where the value has a fractional part; the fixed_point is
genesis data, not leaf data).
"""

import base64
import hashlib
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

WORKSPACE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
D4 = os.path.join(WORKSPACE, "il2_staging_d4", "evidence", "d4_staging_export_merged.json")
S3D3 = os.path.join(WORKSPACE, "il2_staging_d2", "evidence", "s3_d3_export_merged.json")
BROKEN_JS = os.path.join(WORKSPACE, "il2_verify_ui", "test_bundles", "d4_broken_prev_hash.json")
TR02_BASE = "/tmp/tr02_base.json"
TR02_SHUFFLED = "/tmp/tr02_shuffled.json"
TR03_GAP = "/tmp/tr03_gap.json"
TR04_DUP = "/tmp/tr04_dup.json"
TR05_BROKEN_PY = "/tmp/tr05_broken_py.json"
TR02_BASE_PY = "/tmp/tr02_base_py.json"
TR02_SHUFFLED_PY = "/tmp/tr02_shuffled_py.json"

PASSED = 0
FAILED = 0
FINDINGS = []


def check(name, cond, detail=""):
    global PASSED, FAILED
    if cond:
        PASSED += 1
        print("  PASS", name)
    else:
        FAILED += 1
        print("  FAIL", name, ("-- " + detail) if detail else "")


def replay(path):
    """Run the Python auditor's cold replay; return (exit_code, stdout)."""
    proc = subprocess.run(
        [sys.executable, os.path.join(WORKSPACE, "il2_auditor.py"),
         "--replay", path],
        capture_output=True, text=True)
    return proc.returncode, proc.stdout + proc.stderr


def patch_genesis_floats(src, dst):
    """Restore whole-number floats in the genesis fixed_point that a JS
    JSON round-trip rendered as ints (0.0 -> 0 breaks the genesis
    signatures, because Python's canonical_bytes renders 0.0 as '0.0'
    and 0 as '0')."""
    pkg = json.load(open(src))
    pkg["genesis"]["fixed_point"] = [
        float(x) for x in pkg["genesis"]["fixed_point"]]
    json.dump(pkg, open(dst, "w"))
    return dst


def main():
    print("== buildTransitions parity: Python auditor cross-checks ==")

    # ---- derived fixtures (built here, from the source exports) ----
    d4 = json.load(open(D4))

    gap = json.load(open(D4))
    del gap["checkpoints"][9]  # checkpoint seq 10 removed
    json.dump(gap, open(TR03_GAP, "w"))

    dup = json.load(open(D4))
    dup["checkpoints"].insert(10, json.loads(json.dumps(dup["checkpoints"][9])))
    json.dump(dup, open(TR04_DUP, "w"))

    broken_py = json.load(open(D4))
    broken_py["witness_receipts"]["10"]["previous_witness_hash"] = "a" * 64
    json.dump(broken_py, open(TR05_BROKEN_PY, "w"))

    # ---- JS side: run the JS suite (writes the /tmp TR-02 fixtures)
    # and verify from its output that the shuffled bundle is REJECTED
    # by verifyBundle. The JS rejection is verified here, not just
    # asserted in a comment. ----
    js_dir = os.path.dirname(os.path.abspath(__file__))
    js = subprocess.run(["node", "test_transitions.js"], cwd=js_dir,
                        capture_output=True, text=True)
    js_out = js.stdout + js.stderr
    check("TR-02 JS suite runs clean (exit 0)", js.returncode == 0,
          js_out.splitlines()[-1] if js_out else "")
    check("TR-02 JS suite: 0 failures", "failed: 0" in js_out,
          js_out.splitlines()[-1] if js_out else "")
    check("TR-02 JS B05: shuffled bundle verdict fail",
          "  PASS B05 shuffled leaves (TR-02 JS): verdict fail" in js_out)
    check("TR-02 JS B06: failure names out-of-order leaves",
          "  PASS B06 shuffled leaves: failure names the out-of-order "
          "leaves (sequence step)" in js_out)
    if not (os.path.exists(TR02_BASE) and os.path.exists(TR02_SHUFFLED)):
        print("  MISSING: test_transitions.js did not write the /tmp fixtures")
        return 1
    patch_genesis_floats(TR02_BASE, TR02_BASE_PY)
    patch_genesis_floats(TR02_SHUFFLED, TR02_SHUFFLED_PY)

    # ---- TR-01: clean D4, PASS both ----
    rc, out = replay(D4)
    check("TR-01 clean D4: replay exit 0", rc == 0, out.splitlines()[0] if out else "")
    check("TR-01 clean D4: 'replay PASS'", "replay PASS" in out, out.splitlines()[0] if out else "")

    # ---- TR-02: shuffled ordering — MATCHING REJECTION ----
    rc, out = replay(TR02_BASE_PY)
    check("TR-02 base synthetic: replay exit 0", rc == 0, out.splitlines()[0] if out else "")
    check("TR-02 base synthetic: 'replay PASS'", "replay PASS" in out)
    rc, out = replay(TR02_SHUFFLED_PY)
    check("TR-02 shuffled synthetic: replay exit 2 (load refusal)",
          rc == 2, out.splitlines()[0] if out else "")
    check("TR-02 shuffled synthetic: 'malformed or out of order'",
          "malformed or out of order" in out, out.splitlines()[0] if out else "")
    FINDINGS.append(
        "TR-02 RESOLVED (decision 2026-11-29): both verifiers now "
        "reject shuffled leaves -- JS verifyBundle fails the shuffled "
        "bundle on its `sequence` step (B05/B06, verified above by "
        "running the JS suite), Python --replay refuses it at load "
        "(exit 2). Canonical sequence order is the package contract. "
        "The pre-decision divergence (JS sorted and passed, Python "
        "refused) is preserved as a regression case: the shuffled "
        "fixture still exists and both sides must reject it.")

    # Direct key-lifecycle probe: no sort in the Python function either.
    from il2_auditor import audit_key_lifecycle, canonical_bytes
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey)
    from cryptography.hazmat.primitives import serialization

    def gen():
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return priv, pub

    def rot_leaf(seq, key_id, retiring_priv, retiring_pub, incoming_pub):
        stmt = {
            "key_id": key_id,
            "retiring_key_sha256": hashlib.sha256(retiring_pub).hexdigest(),
            "incoming_key_sha256": hashlib.sha256(incoming_pub).hexdigest(),
            "incoming_public_key_b64": base64.b64encode(incoming_pub).decode(),
            "algorithm_id": "ed25519",
        }
        sig = retiring_priv.sign(canonical_bytes(stmt))
        leaf = dict(stmt)
        leaf.update({
            "seq": seq, "event": "KEY_ROTATION",
            "authorization_signature_b64": base64.b64encode(sig).decode(),
        })
        return leaf

    k0p, k0 = gen()
    k1p, k1 = gen()
    k2p, k2 = gen()
    boot = {"seq": 0, "event": "GATEWAY_AUTH_CONFIGURED"}
    rot_a = rot_leaf(5, "rot-1", k0p, k0, k1)
    rot_b = rot_leaf(10, "rot-2", k1p, k1, k2)
    s = audit_key_lifecycle([boot, rot_a, rot_b], [], k0)
    check("TR-02 audit_key_lifecycle sorted: status pass",
          s["status"] == "pass", str(s["failures"]))
    check("TR-02 audit_key_lifecycle sorted: rotation_seqs [5, 10]",
          s["rotation_seqs"] == [5, 10], str(s["rotation_seqs"]))
    w = audit_key_lifecycle([boot, rot_b, rot_a], [], k0)
    check("TR-02 audit_key_lifecycle swapped: status fail",
          w["status"] == "fail", str(w["failures"]))
    check("TR-02 audit_key_lifecycle swapped: UNAUTHORIZED_KEY_SIGNING",
          any("UNAUTHORIZED_KEY_SIGNING" in f for f in w["failures"]),
          str(w["failures"]))
    check("TR-02 audit_key_lifecycle swapped: only [5,K1] transition",
          len(w["transitions"]) == 1 and w["transitions"][0][0] == 5,
          str(w["transitions"]))
    FINDINGS.append(
        "TR-02 (function level): audit_key_lifecycle iterates in input "
        "order with no sort -- swapped rotation leaves fail with "
        "UNAUTHORIZED_KEY_SIGNING. JS buildTransitions still sorts a "
        "copy internally (defense in depth for direct callers), so the "
        "two FUNCTIONS differ by design; at BUNDLE level both "
        "verifiers reject shuffled leaves before either function runs, "
        "so bundle verdicts agree.")

    # ---- TR-03: gap in seq ----
    rc, out = replay(TR03_GAP)
    check("TR-03 gap (seq 10 removed): replay exit 1", rc == 1,
          out.splitlines()[0] if out else "")
    check("TR-03 gap: witness step fails", '"witness": "fail"' in out, out)
    check("TR-03 gap: first surface is seq 10 Rekor payloadHash",
          "checkpoint seq 10: backend 'rekor': Rekor entry payloadHash "
          "does not match the rebuilt witness artifact" in out, out)

    # ---- TR-04: duplicate checkpoint ----
    rc, out = replay(TR04_DUP)
    check("TR-04 duplicate (seq 10 twice): replay exit 1", rc == 1,
          out.splitlines()[0] if out else "")
    check("TR-04 duplicate: witness step fails", '"witness": "fail"' in out, out)
    check("TR-04 duplicate: first surface is seq 11 Rekor payloadHash",
          "checkpoint seq 11: backend 'rekor': Rekor entry payloadHash "
          "does not match the rebuilt witness artifact" in out, out)

    # ---- TR-05: broken previous_witness_hash ----
    rc, out = replay(TR05_BROKEN_PY)
    check("TR-05 broken prev (py-built): replay exit 1", rc == 1,
          out.splitlines()[0] if out else "")
    check("TR-05 broken prev: witness step fails", '"witness": "fail"' in out, out)
    check("TR-05 broken prev: chain link named",
          "checkpoint seq 10: previous_witness_hash aaaa" in out
          and "is not the hash of any earlier published artifact" in out,
          out)
    rc, out = replay(BROKEN_JS)
    check("TR-05 JS-built fixture: replay exit 2 (genesis unusable)",
          rc == 2, out.splitlines()[0] if out else "")
    check("TR-05 JS-built fixture: operator-threshold rejection",
          "does not meet its operator threshold" in out,
          out.splitlines()[0] if out else "")
    FINDINGS.append(
        "TR-05 fixture caveat: test_bundles/d4_broken_prev_hash.json is "
        "not Python-replayable — its genesis fixed_point lost float "
        "formatting through a JS JSON round-trip (0.0 -> 0), so the "
        "genesis signatures fail. The Python cross-check uses a "
        "Python-built broken-prev fixture instead; the JS browser "
        "fixture is unaffected (the browser verifier never validates "
        "genesis signatures).")

    # ---- trailing unwitnessed checkpoint (TR-05 in the original
    # numbering; S3 D3 seq 27) ----
    rc, out = replay(S3D3)
    check("trailing unwitnessed (S3 D3, seq 27): replay exit 0", rc == 0,
          out.splitlines()[0] if out else "")
    check("trailing unwitnessed (S3 D3): 'replay PASS'", "replay PASS" in out)

    # ---- artifact-key binding (side finding: synthetic S3 artifacts
    # are signed under the INITIAL node key, as in the D4 export) ----
    from il2_auditor import _verify_s3_receipt, build_witness_payload
    xpriv, x = gen()
    ypriv, y = gen()
    head = {"node_id": "synthetic-transitions-test-01", "leaf_count": 3,
            "root": base64.b64encode(b"\x00" * 32).decode(),
            "algorithm_id": "ed25519"}
    payload = build_witness_payload(head, 1, None, None)
    artifact = {"algorithm_id": "ed25519", "payload": payload,
                "pubkey_b64": base64.b64encode(x).decode(),
                "signature_b64": base64.b64encode(
                    xpriv.sign(canonical_bytes(payload))).decode()}
    raw = canonical_bytes(artifact)
    wh = hashlib.sha256(raw).hexdigest()
    receipt = {"backend": "s3",
               "object_url": "https://s3.test/synthetic-bucket/k.json",
               "witness_hash": wh,
               "checkpoint_root": payload["merkle_root_hex"]}
    fetcher = lambda url: raw  # noqa: E731
    check("artifact-key: matching node key verifies",
          _verify_s3_receipt(receipt, payload, s3_fetcher=fetcher,
                             node_pubkey_b64=base64.b64encode(x).decode()) == [])
    mism = _verify_s3_receipt(
        receipt, payload, s3_fetcher=fetcher,
        node_pubkey_b64=base64.b64encode(y).decode())
    check("artifact-key: mismatched node key fails closed",
          mism == ["s3 witness artifact public key is not the node's "
                   "checkpoint key"], str(mism))

    print("\n== Result ==")
    print("passed: %d failed: %d" % (PASSED, FAILED))
    if FINDINGS:
        print("\n== Findings (divergences / caveats, not test failures) ==")
        for f in FINDINGS:
            print(" -", f)
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
