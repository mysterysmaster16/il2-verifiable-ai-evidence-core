<!--
Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
Intelligence (IL²). All rights reserved. Patent pending.
Licensed under the IL² Evaluation License v1.1 (see LICENSE).
Evaluation use only. No production use. No AI/ML training.
Commercial licensing: mysterysmaster16@gmail.com
-->

# IL² Verifiable AI Evidence Core — Quickstart

**Status: 2026-11-29.** This is the staged 168-file core (plus `LICENSE`,
`README.md`, `NOTICE.md`, the manifest copy, and these three step-9 docs — 175 files on
disk). It is the
verifiable evidence & replay engine: it lets anyone generate, inspect, and
independently verify IL² audit bundles offline. It is **tamper-evident, not
unhackable** — see `TRUST_BOUNDARIES.md` before relying on a bundle.

**Both decisions are now resolved, and are recorded here, not hidden:**

1. **The Rust sidecar crate compiles.** The kernel module was dead code
   (nothing in the crate called it), so the core drops
   `il2_sidecar_rs/src/kernel.rs` instead of publishing the contraction
   math. `cargo test --lib` passes 328/328 in this tree (§5). The
   contraction files stay proprietary; the contraction math remains in
   the core via the Python containment module.
2. **Both mock harnesses are staged.** `test_il2_witness_production.py`
   runs against `il2_sidecar_rs/live-fixtures/{s3_mock,rekor_mock}.py`,
   staged as synthetic standard-library test mocks (test fixtures only).
   The Python suite is 45/45 in this tree (§2).

Everything else below works standalone, from this tree alone, with no
network and no staging stack.

## 0. What is in this tree

- `il2_auditor.py` + `il2_fleet.py` + `il2_crypto.py` + `il2_attestations.py`
  + `il2_anchoring.py` + `il2_jurisdiction.py` + `il2_overrides.py` +
  `il2_containment.py` + `il2_scope.py` — the Python verification engine
  (offline bundle replay, witness verification, timestamp verification,
  jurisdiction packs, overrides, containment, scope).
- `il2_operator_failure.py` + `operator_failure/` — the OperatorFailure
  failure-record schema, canonicalization, and shared golden vectors.
- `il2_sidecar_rs/` — the Rust sidecar crate (see the open point above: it
  does not compile in this tree yet).
- `il2_verify_ui/` — the standalone browser verifier (single HTML file,
  zero network) plus its Node test suites and test bundles.
- `otel_adapter/` — OTel verification assets (parity oracle, digest and
  smoke checks).
- `packs/` — the generic framework packs (EU AI Act, ISO/IEC 42001, NIST AI
  RMF, IL² scope gate).
- `tools/` — the doctor, the release gate, and the keygen test.
- `LICENSE` (IL² Evaluation License v1.1), `README.md` (license notice), `NOTICE.md` (attribution + provenance),
  `MANIFEST.md` (per-file SHA-256s, this file).

Provenance: staged from the sealed 320-file baseline
`il2_codebase_2026-11-18-27_320file.zip`
(SHA-256 `7ef5b1ee4db6b3e38ee0e9d1bff69d1b58b24ea823922868acc8732ce2837571`).
Three files carry live hashes that differ from that baseline by design —
they are the post-baseline auditor fix (see `pilot/auditor_fix_record.md`
upstream): `il2_auditor.py` (`904d8e5c…`), `il2_fleet.py` (`6013103c…`),
`il2_auditor_trust_boundary.md`. No other file differs.

## 1. Verify the core itself (do this first)

Every staged file is listed in `MANIFEST.md` with its SHA-256. Check them
before trusting anything else in the tree. (The manifest carries a
provenance comment after each path, so plain `sha256sum -c MANIFEST.md`
does not parse it — strip the comments first:)

```sh
cd <core root>
awk '/^[0-9a-f]{64}/ {print $1"  "$2}' MANIFEST.md | sha256sum -c -
```

Expected: **167 entries, all OK, 0 mismatches.** (The manifest's header
comment still says "166 files staged" — that is stale wording from the
first pass; the file itself lists 167 entries, and the count above is the
check that matters.)

Then confirm the auditor you are about to run is the pinned version:

```sh
sha256sum il2_auditor.py il2_fleet.py il2_jurisdiction.py \
  il2_attestations.py il2_overrides.py il2_crypto.py il2_system/keys.py \
  il2_system/pure25519.py
```

Every line must match the pin table in `il2_auditor_trust_boundary.md`.
A single mismatch means the auditor code is not the pinned version — do
not trust its verdict until the difference is explained and the pin is
re-issued. (A pin proves the code is *this* code. It does not prove the
code is correct — that is the test suites' job.)

## 2. Python: the verification engine

**You need a Python with the `cryptography` package.** The auditor is
*not* stdlib-only — that claim was checked and is false.
`cryptography` **50.0.2** (Apache-2.0 OR BSD-3-Clause) is **required** for
full verification: TSA/RFC 3161 token verification in `il2_anchoring.py`
imports it lazily, and `il2_crypto.py` and `dsse_test_helpers.py` import
it too. The auditor module loads without it, but any timestamp-token
verification fails without it. `hypothesis` 6.170.15 (MPL-2.0) is
test-only, for the property-based fuzz suite. System `python3` on a stock
machine has no `cryptography` module — use a virtualenv with
`cryptography==50.0.2` installed, or the project's `il2venv`.

Run suites one at a time from the core root, with that Python:

```sh
cd <core root>
python test_il2_auditor.py
python test_il2_operator_failure.py
python test_il2_fleet.py
```

Expected (verified 2026-11-29 in this tree): **45/45 suites pass.**
`test_il2_operator_failure.py` passes **18/18**. The three suites that
failed in the earlier stage now pass via staged-copy adaptations,
recorded in `TRUST_BOUNDARIES.md`:

- `test_il2_containment.py` — section 14 is skipped with a clear notice
  when the proprietary Rust contraction files are absent; sections 1–13
  are still asserted.
- `test_il2_pack_pipeline.py` — the synthetic scope fixture is inlined
  into `_rules()`; no prototype import.
- `test_il2_witness_production.py` — the mock harnesses are staged;
  verified standalone under a fake HOME.

`test_il2_packaging.py` prints `SKIP: IL2_PACKAGING_ARCHIVE absent in core
tree` and exits 0 — the -22 archive zip it asserts is a proprietary
artifact and is not staged; the skip is applied in this staged copy only.

## 3. Python: replay a bundle offline (cold verification)

```sh
cd <core root>
python il2_auditor.py --replay il2_staging_d4/evidence/d4_staging_export_merged.json
```

Expected: **exit 0, `replay PASS`**, 51 leaves, certificate
`0b01942ce17e5d765f96ca6971f18f0a82c522991066172212755e15113b2ea5`.
That bundle is the D4 staging export shipped in the tree as a fixture;
the same 51 leaves / 28 checkpoints are in
`il2_verify_ui/test_bundles/audit_bundle_d4.zip`.

Try the tampered copy and watch it fail closed:

```sh
python il2_auditor.py --replay il2_verify_ui/test_bundles/d4_tampered_leaf.json
```

Expected: **exit 1**, with the failure named — the checkpoint root does
not match the root recomputed from its covered leaves. See
`VERIFICATION_GUIDE.md` for the full procedure and every expected result.

## 4. Browser verifier: build it, then open it

```sh
cd <core root>/il2_verify_ui
npm ci
node build.js
```

Expected: `il2_verify_ui.html`, **205,990 bytes**, 0 external `src`/`href`
references. Open that file directly from `file://` in a browser — it
makes **zero network requests** and verifies strictly against the pinned
certs, trust bundle, and receipts inside the bundle you load. It never
fetches from the Rekor base URL (that URL in a bundle is display metadata
only). Load `test_bundles/audit_bundle_d4.zip` and you get
**BUNDLE VERIFIED** (28 checkpoints / 51 leaves, 18 Rekor · 10 S3).
Load `test_bundles/d4_tampered_leaf.json` and you get
**BUNDLE NOT VERIFIED**, with the recomputed-root mismatch named.
Load `test_bundles/pinned_bundle.json` together with
`test_bundles/pinned_failures_clean.json` and you get **BUNDLE VERIFIED**
with 0 failure records.

The Node suites (run from `il2_verify_ui/`):

```sh
node test_golden.js
node test_core.js
node test_transitions.js
node test_incidents.js
python test_transitions_parity.py
```

Expected: **4/4 Node suites pass** (`test_transitions.js` 53/53, including
the pin checks in `test_incidents.js`), and the transitions parity check
passes **30/30**. The headless-browser matrix (`node test_browser.js
< bundle> <pass|fail>`) additionally needs a Chromium at
`/opt/meta-chromium/chrome` — that path is hard-coded in the script, so
on another machine either install Chromium there or edit the path. In
this environment the matrix passes **3/3 with zero network requests**.

## 5. Rust sidecar: builds and tests standalone

```sh
cd <core root>/il2_sidecar_rs
export PATH="$HOME/.cargo/bin:$PATH"
cargo test --lib
```

Expected: **328 passed, 0 failed, exit 0.** The kernel module was dropped
from this core (see §0.1 above), so the crate no longer references the
proprietary contraction files. The one parity harness,
`tests/oracle_parity_test.rs`, fails in a relocated tree on a missing
generated `gossip_keys.json` — an environmental failure, not a code
failure (it passes in the live tree, where that file exists, and the
same failure appears in the sealed 320-file baseline copy). Do not
"fix" this by copying the contraction files into the stage by hand;
the split is the release boundary.

## 6. OperatorFailure vector runner: PASS

```sh
cd <core root>
./operator_failure/run_vectors.sh
```

Expected: **exit 0, RUN_VECTORS: PASS** — 18/18 parity checks
(Rust == Python == golden vectors). The shared golden vectors are
unchanged (SHA-256 `26750b55b95d13b82468a5c0ead62ff56bb5c4a4dfab2773a448a6c8c09525f1`),
and the Python side is proven separately by `test_il2_operator_failure.py`
(18/18, §2).

## 7. OTel verification assets

From `otel_adapter/`, with the same Python as §2:

```sh
cd <core root>/otel_adapter
python verify_otel_parity.py
python digest_check.py
python oracle_smoke_test.py
```

Expected: **all exit 0**. These check the OTel oracle leaves against the
Python oracle (parity, digest, float/prompt/completion handling). They do
not start a sidecar. `test_otel_adapter.py` and `run_reference_e2e.py`
were dropped from the core — they test the partner starter, which is
proprietary and not staged.

## 8. What this core does not include (so you are not surprised)

- No staging stack, no live sidecar, no SoftHSM token, no AWS
  credentials, no private keys. The scan of the staged files found **0
  secret hits**. What it did find is identifiers, not credentials: the
  AWS account id inside 7 verifier test fixtures (the S3 object URLs
  embed the staging bucket name), and absolute `/home/hatch` paths in
  `tools/release_gate.sh` and some test headers — the gate script will
  not run as-is on another machine (see `TRUST_BOUNDARIES.md`).
- No commercial TSA leg, no production Rekor access, no pilot-specific
  material (Pinellas packs, runbook, buyer mapping, gateway test), no
  old Python sidecar prototype, no governor research lineage.
- The pilot bundle (`pilot/evidence/pilot_bundle.json`) is **not** a core
  fixture and is not in this tree. Do not use it as a verification
  example; use the staged D4 bundles (§3–§4).

## 9. If you only have five minutes

1. `awk '/^[0-9a-f]{64}/ {print $1"  "$2}' MANIFEST.md | sha256sum -c -` — the tree is what it claims to be.
2. `python il2_auditor.py --replay il2_staging_d4/evidence/d4_staging_export_merged.json` — exit 0, certificate `0b01942c…`.
3. `python il2_auditor.py --replay il2_verify_ui/test_bundles/d4_tampered_leaf.json` — exit 1, root mismatch named.
4. `cd il2_verify_ui && npm ci && node build.js` — 205,990-byte verifier; open it from `file://`, load `test_bundles/audit_bundle_d4.zip`, BUNDLE VERIFIED, zero network.
5. Read `TRUST_BOUNDARIES.md` — what the core proves, what it does not,
   and the resolved decisions.
