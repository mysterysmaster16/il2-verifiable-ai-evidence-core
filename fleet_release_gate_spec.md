<!--
Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
Intelligence (IL²). All rights reserved. Patent pending.
Licensed under the IL² Evaluation License v1.1 (see LICENSE).
Evaluation use only. No production use. No AI/ML training.
Commercial licensing: mysterysmaster16@gmail.com
-->

# Release gate + standalone verifier (Item 10)

Status: APPROVED/BUILT (2026-11-18) — from David's 06:19 EST paste
("Item 4: End-to-End Verification Harness & Automated Test
Suite Integration" + "Item 5: Production Deployment &
Sovereign Bridge Integration"), under "Do what you think
is best."

## Verdict on the paste (checked against the code)

The paste's numbering collides with the real sequence: our
Items 4 and 5 are already done (threat model, multi-witness).
Its counts are stale: "176 cargo tests and 33 Python suites"
is Item 8-era; the tree is at cargo 206/206 and 40 Python
suites. Its "Item 4" is ~80% built; its "Item 5" is mostly
not buildable from here. What follows is what is actually
missing, and what is deferred and why.

### Already built — do not re-draft

- **Standalone verification script.** `il2_auditor.py
  --replay pkg.json [--report out.json] [--genesis ...]
  [--auditor-seed N | --auditor-priv-b64 X]` already takes
  any exported audit bundle and runs a complete offline
  verification pass (exit 0 PASS / 1 FAIL / 2 unusable).
  The core verification logic exists; drafting it again
  would be duplication.
- **Cold-audit coverage in the test suites.**
  `test_il2_replay.py` (11 sections) and
  `test_il2_export.py` (5 sections) generate packages
  in-process and replay them. The live run's export phase
  already exports a live spine and feeds it to the cold
  auditor (replay passes, two replays byte-identical,
  tampered genesis refused; Item 9 added the signed
  report verifying standalone).

### Genuinely missing (1): the gate

`run_all.sh` says it in its own comment: "Live
verification stays manual." Nothing in the standard test
run generates and verifies a cold audit package from a
RUNNING sidecar. The unit tests do it in-process; the live
run does it end-to-end but is a separate manual step. The
paste's "every codebase cut automatically generates and
verifies its own cold audit package before release" is
therefore only half true today. This item closes it.

### Genuinely missing (2): the zero-dependency boundary, proven

CORRECTION (found while building, 2026-11-18): the first
draft of this section claimed `il2_system/keys.py`
(Ed25519) was pure Python. It is not — `Ed25519Signer`
imports `cryptography` in `__init__` and raises
`KeyManagementError` without it, and the attestation
verifier (`il2_attestations.py:211`, `il2_fleet.py:1968`)
uses it directly. So the cold auditor needed the library
for ALL signature verification, not just Ed448 and TSA
CMS. The claim as written was wrong; the fix below makes
it true instead of documenting around it.

- **NEW `il2_system/pure25519.py`**: pure-Python Ed25519
  (RFC 8032, stdlib only), extended-coordinate scalar
  multiplication (~6 ms/verify). Validated against the
  `cryptography` package as oracle: RFC 8032 vector 1
  byte-identical, 50 random sign/verify cross-checks,
  the pinned checkpoint-head golden.
- **`il2_system/keys.py` fallback**: `Ed25519Signer`
  tries the library first and falls back to pure25519
  when the import fails; `generate_ed25519_keypair`
  likewise. One fallback point covers every call site
  (fleet, auditor, attestations, overrides, anchoring
  mock paths, CLI key derivation). Where the library is
  present nothing changes speed or behaviour.
- **Ed448** (`il2_crypto.py`): verification already
  fails closed on a missing library, but the reason
  read as a verification error; the signing paths let
  ImportError escape unwrapped. All four paths now name
  the missing library explicitly.
- **TSA token CMS signatures** (`il2_anchoring.py`
  `_verify_cms_signature`): without the library the check
  returns False, so a token fails closed when a cert is
  supplied — a stdlib-only run can only verify
  TSA-stamped packages imprint-only (no cert supplied).
  Writing a pure-Python RSA/ECDSA verifier is out of
  scope; the boundary is documented and tested, not
  removed.

### Deferred, not built here

- **Item 5 pilots** (sovereign bridge pilots, target
  deployment sites, framework alignment): needs external
  decisions — which site, which frameworks, whose
  credentials. No code I write here can choose a pilot.
- **"Supreme Auditor's Final Certification" report page:**
  a presentation-ready page for external stakeholders.
  The content exists (the signed report + certificate,
  Item 9); the format, audience, and branding are a
  product decision, not an infrastructure gap. Not built
  unasked. Offered as the follow-up choice instead.
- The pending options widget (live-vs-cold check vs
  super-checkpoints, 2026-11-18 06:17 EST) is superseded
  by this direction: the gate goes first, because it
  protects every cut after it, including super-checkpoints.

## Design

### 1. Standalone verifier hardening (`il2_crypto.py` only)

- `verify_signature`, Ed448 branch: catch ImportError
  before the generic handler; return `(False, "ed448
  verification requires the cryptography package (not
  installed)")`.
- `sign_with`, `public_key_from_private`,
  `generate_keypair`, Ed448 branches: catch ImportError
  and raise `ValueError("ed448 ... requires the
  cryptography package (not installed)")` instead of
  letting ImportError escape.
- No Ed25519 path changes; no golden changes (the
  library is present in this environment, so all
  existing Ed448 behavior is identical).

New suite `test_il2_standalone_verifier.py`:

0. pure25519 oracle checks: RFC 8032 vector 1
   byte-identical (pubkey + signature), 50 random
   sign/verify cross-checks against the library
   (pure sign == library sign, each verifies the
   other's signatures, tampered message/signature
   fails), the pinned checkpoint-head golden verifies
   through the pure path.
1. Ed25519 package, no TSA cert, `cryptography`
   blocked (`sys.modules` subtree removed + None
   sentinel, restored after) → replay passes. Proves
   the Merkle / grace / membership / attestation /
   witness core is stdlib-only.
2. Same package WITH a TSA cert + stamper, library
   present → passes; library blocked → replay FAILS
   (passed False, failure names the TSA token) and
   does NOT raise. Proves the CMS boundary fails
   closed.
3. `verify_signature("ed448", ...)` with the library
   blocked → `(False, reason)` with "cryptography"
   in the reason.
4. System python3 (`/usr/bin/python3`, no venv)
   runs `il2_auditor.py --replay` on a small Ed25519
   package (no TSA cert) → exit 0, PASS; `--report`
   writes a report that verifies standalone. Skipped
   with a printed note if the system python can
   import `cryptography` (the premise would be void).

### 2. Release gate (`tools/release_gate.sh`, NEW)

The one command before a cut. `set -e`, trap teardown
on EXIT (kills live processes even on failure):

1. `./run_all.sh` (cargo + 40 suites + hostile demo).
2. Rebuild release binaries, x86_64 + aarch64.
3. `bash il2_sidecar_rs/live-fixtures/setup_live_env.sh`
   (venv, SoftHSM token, gossip keys, genesis).
4. Kill leftover live processes; delete dirty DBs.
5. Start the four mocks (upstream 11434, TSA 18080,
   Rekor 18081, S3 18082), each with a readiness poll
   (any HTTP response counts); start the main sidecar
   (readiness: `leaf_count == 0`).
6. Run `live_run.py` (179 checks, including the
   export → cold replay → signed report → provenance
   graph match).
7. Teardown; print `RELEASE GATE GREEN`.

Expected runtime ~8–10 min (run_all ~5 min dominates).
`run_all.sh` itself is unchanged and stays the fast
regression; the gate calls it.

### 3. Archive rule amendment

`tools/` is normally NOT archived. The gate script is
release infrastructure, not a PDF helper, so
`tools/release_gate.sh` IS included in the -11 cut
(the PDF tool stays out). The manifest's "new in this
cut" section records the exception.

## Verification

- New suite green (4 sections).
- `./run_all.sh` ALL GREEN (picks the new suite up
  by glob).
- `./tools/release_gate.sh` run end-to-end once,
  exit 0, `RELEASE GATE GREEN`.
- Re-pin `il2_crypto.py` ONLY (it is the one pinned
  file that changes). `il2_auditor.py` is untouched.
- Archive `il2_codebase_2026-11-18-11.zip` (staged +
  fresh-extract verification, incl. the gate script
  present in the zip).
- PDF `il2_release_gate_code_2026-11-18.pdf`.

## Honest limits

- The gate needs the live env (SoftHSM, mocks, fixed
  ports) and ~8–10 min; it is a release gate, not a
  per-commit check.
- A stdlib-only run verifies TSA tokens imprint-only
  at best; full CMS verification needs `cryptography`.
  Ed448 needs it too. Both fail closed without it.
- The gate verifies the cold audit package; it does
  not cut the archive — the cut still follows, with
  its own staged + fresh-extract verification.
