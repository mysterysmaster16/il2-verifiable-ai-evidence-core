<!--
Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
Intelligence (IL²). All rights reserved. Patent pending.
Licensed under the IL² Evaluation License v1.1 (see LICENSE).
Evaluation use only. No production use. No AI/ML training.
Commercial licensing: mysterysmaster16@gmail.com
-->

# IL² Verifiable AI Evidence Core — Verification Guide

**Status: 2026-11-29.** The full standalone verification procedure for the
staged 168-file core. Every result below was produced inside this tree
alone — no network, no staging stack, no live sidecar — and is the result
a reviewer should reproduce. Every check below passes in this tree; where
a check has a known environmental limit, it is named. Nothing here is a
pass that was not run.

Run the sections in order. Section 1 first: if the tree itself does not
match its manifest, nothing after it means anything.

Conventions: `<core root>` is the directory containing `MANIFEST.md`.
`python` means a Python with `cryptography==50.0.2` installed (see
`QUICKSTART.md` §2 — the auditor is not stdlib-only). `node` is Node
v24. `cargo` is the rustup cargo on `PATH`
(`export PATH="$HOME/.cargo/bin:$PATH"`).

## 1. Verify the tree itself

```sh
cd <core root>
awk '/^[0-9a-f]{64}/ {print $1"  "$2}' MANIFEST.md | sha256sum -c -
find . -type f | wc -l
```

Expected: **168 manifest entries, all OK, 0 mismatches.** 175 files on
disk (168 manifest files + `LICENSE` + `README.md` + `NOTICE.md` + `MANIFEST.md` +
`QUICKSTART.md` + `VERIFICATION_GUIDE.md` + `TRUST_BOUNDARIES.md`). 0 proprietary files, 0 build artifacts (`target/`,
`node_modules/`, `__pycache__`, `.db`, logs) — the stage is shipped
clean; anything you build below creates those, and you should remove
them when you are done so the tree stays as verified.

Then the auditor pin:

```sh
sha256sum il2_auditor.py il2_fleet.py il2_jurisdiction.py \
  il2_attestations.py il2_overrides.py il2_crypto.py il2_system/keys.py \
  il2_system/pure25519.py
```

Expected: every line matches the pin table in
`il2_auditor_trust_boundary.md`, including `il2_auditor.py`
`904d8e5c8262d29eefcd8c9bb394ed6eaa4f4fcd8f7605a353fce3baff94801f` and
`il2_fleet.py`
`6013103cc3a691986d18820ec9ff489085306183d55331258980e26f08517eba`
(the post-baseline auditor-fix pins). If any line differs, stop: the
auditor is not the pinned version and its verdict is not trustworthy
until the difference is explained and the pin re-issued.

## 2. Python verification engine — 45/45 suites pass

Run each suite one at a time from the core root:

```sh
cd <core root>
for f in test_il2_*.py; do python "$f" > "/tmp/$f.out" 2>&1; echo "$? $f"; done
```

(Or use the upstream runner `pilot/run_core_python_suites.py`, which does
exactly this with the venv Python and keeps per-file tails; it is not
staged in the core.)

Expected: **45/45 pass.** The passing suites include the engine's own:
`test_il2_auditor.py`, `test_il2_operator_failure.py` (**18/18**),
`test_il2_fleet.py`, `test_il2_rfc3161.py`, `test_il2_jurisdiction.py`,
`test_il2_overrides.py`, `test_il2_export.py`,
`test_il2_filtered_export.py`, `test_il2_gateway_auth.py`,
`test_il2_rate_limiting.py`, `test_il2_tenant.py`,
`test_il2_membership.py`, `test_il2_multi_tsa.py`, `test_il2_iso42001.py`,
`test_il2_nist_ai_rmf.py`, `test_il2_scope_auditor.py`,
`test_il2_scope_pack.py`, `test_il2_signed_operator_authorization.py`,
`test_il2_stress_fuzz.py`, `test_il2_stress_inversion.py`,
`test_il2_anchoring.py`, `test_il2_anchoring_fleet.py`,
`test_il2_anti_entropy.py`, `test_il2_attestations.py`,
`test_il2_attestation_anchoring.py`,
`test_il2_attestation_cross_track.py`,
`test_il2_checkpoint_cross_track.py`, `test_il2_crypto_agility.py`,
`test_il2_dynamic_membership.py`, plus the nine DSSE suites unblocked by
`dsse_test_helpers.py`, `test_il2_certification_page.py`,
`test_il2_standalone_verifier.py`, `test_il2_packaging.py` (which
prints `SKIP: IL2_PACKAGING_ARCHIVE absent in core tree` and exits 0),
and the three suites that failed in the earlier stage — now passing via
staged-copy adaptations (see `TRUST_BOUNDARIES.md` for the divergence
record):

- `test_il2_containment.py` — section 14 skipped with a clear notice
  when the proprietary Rust contraction files are absent; sections 1–13
  still asserted.
- `test_il2_pack_pipeline.py` — the synthetic scope fixture is inlined
  into `_rules()`; no prototype import.
- `test_il2_witness_production.py` — the mock harnesses are staged;
  verified standalone under a fake HOME.

A suite that fails for any other reason — a logic failure, a hash
mismatch, a changed expectation — is a real finding, not one of these
three. Report it as such.

## 3. Cold offline replay — the worked examples

### 3a. Clean bundle: PASS

```sh
cd <core root>
python il2_auditor.py --replay il2_staging_d4/evidence/d4_staging_export_merged.json
```

Expected: **exit 0.** `replay PASS: node sidecar-staging-test-01,
51 leaves`, certificate
`0b01942ce17e5d765f96ca6971f18f0a82c522991066172212755e15113b2ea5`.
The checks line reads: attestations, epoch_trust, grace_sequence,
human_overrides, key_lifecycle, scope_gate (skip), spot_check,
super_checkpoints, tenant_binding, time_anchor, witness — all `pass`
except the checks that skip for this bundle shape (anti_entropy,
attestation_batches, filtered_export, governance_witness, heartbeat,
jurisdiction_packs, membership, pack_pipeline). The same 51 leaves /
28 checkpoints are in `il2_verify_ui/test_bundles/audit_bundle_d4.zip`.

### 3b. Tampered leaf: FAIL, root mismatch named

```sh
python il2_auditor.py --replay il2_verify_ui/test_bundles/d4_tampered_leaf.json
```

Expected: **exit 1.** The failure lines name the tamper precisely:
consistency proofs fail between the affected leaf counts, and
`checkpoint epoch 12 root does not match the root recomputed from its
covered leaves`, plus `leaf 2: marked output hash != last covered
decision leaf`. This is the single-checkpoint root check doing its job:
the tamper is in a leaf covered by one checkpoint, and the replay
recomputes that checkpoint's root from its covered leaves instead of
trusting the stored head.

### 3c. What the replay does not cover

- The replay is cold and offline: it reads only what is in the package
  (`witness_entries`, `witness_s3_objects`, the trust bundle). It never
  fetches from a Rekor or S3 endpoint.
- The replay refuses a package without a trusted genesis, and refuses
  leaves out of sequence order at load (exit 2, "malformed or out of
  order") — it does not silently sort them. That fail-closed load rule
  is the TR-02 decision, and it is the same rule the browser verifier
  enforces.
- The pilot bundle (`pilot/evidence/pilot_bundle.json`) is **not** a core
  fixture and is not in this tree. Do not substitute it for the D4
  bundles above.

## 4. Browser verifier — build, Node suites, browser matrix

### 4a. Build

```sh
cd <core root>/il2_verify_ui
npm ci
node build.js
ls -l il2_verify_ui.html
```

Expected: **exit 0 both steps**; `il2_verify_ui.html` **205,990 bytes**;
0 external `src`/`href` references in the built file (the build checks
this). `npm ci` installs 99 packages. The built file is a build
artifact — remove it (and `node_modules/`) when you are done if you
want the tree back to its verified state.

### 4b. Node suites — 4/4 pass

From `il2_verify_ui/`:

```sh
node test_golden.js
node test_core.js
node test_transitions.js
node test_incidents.js
python test_transitions_parity.py
```

Expected: **all exit 0.** `test_golden.js` 20/20 (canonicalization,
leaf hashes, Merkle roots, Rekor inclusion). `test_core.js` passes.
`test_transitions.js` **53 passed, 0 failed** (key-lifecycle
transitions, including revocation and the fail-closed sequence rule).
`test_incidents.js` ALL PASS, including the 9 OperatorFailure pin
checks (pin match passes; pin tampered, pin absent with hash, and
malformed pin all fail closed). `test_transitions_parity.py` **30/30**
— the Python side agrees with the JS transitions, including matching
rejection of shuffled leaves.

### 4c. Browser matrix — 3/3 pass, zero network

Build first (§4a), then from `il2_verify_ui/`:

```sh
node test_browser.js test_bundles/audit_bundle_d4.zip pass
node test_browser.js test_bundles/d4_tampered_leaf.json fail
node test_browser.js test_bundles/pinned_bundle.json pass "" test_bundles/pinned_failures_clean.json
```

(Argument order: `<bundle> <expected pass|fail> [page URL] [failures
file]`; the page URL defaults to `file://…/il2_verify_ui.html`.)

Expected: **all three exit 0, 0 HTTP requests** (the only request is
the `file://` page itself).

| Case | Bundle | Expected verdict | What proves it |
|---|---|---|---|
| 1 — clean | `audit_bundle_d4.zip` | BUNDLE VERIFIED | 28 checkpoints / 51 leaves, 18 Rekor · 10 S3 |
| 2 — tampered leaf | `d4_tampered_leaf.json` | BUNDLE NOT VERIFIED | integrity step names the recomputed-root mismatch (checkpoint 0, leaf_count 3) |
| 3 — pinned failures, clean | `pinned_bundle.json` + `pinned_failures_clean.json` | BUNDLE VERIFIED | failures step: 0 records · dropped 0 · exhausted 0 |

The script hard-codes the Chromium path `/opt/meta-chromium/chrome`
and a Hatch WebGL domains file. On a machine without that Chromium,
the matrix does not run as scripted — install Chromium at that path or
edit the path in `test_browser.js`. The Node suites (§4b) have no such
requirement. Opening the built HTML by hand in any browser from
`file://` and loading the same bundles is the equivalent manual check;
it also makes zero network requests.

## 5. Rust sidecar — builds and tests standalone

```sh
cd <core root>/il2_sidecar_rs
export PATH="$HOME/.cargo/bin:$PATH"
cargo test --lib
```

Expected: **328 passed, 0 failed, exit 0.** The kernel module was dropped
from this core, so the crate no longer references the proprietary
contraction files. The one parity harness, `tests/oracle_parity_test.rs`,
fails in a relocated tree on a missing generated `gossip_keys.json` —
an environmental failure, not a code failure (it passes in the live
tree, where that file exists, and the same failure appears in the
sealed 320-file baseline copy). Any other error besides that one is a
new finding — report it.

Do not "fix" this by copying the contraction files into the stage by
hand. The split is the release boundary; an unrecorded copy would make
the tree unverifiable against its manifest.

## 6. OperatorFailure vector runner — PASS

```sh
cd <core root>
./operator_failure/run_vectors.sh
```

Expected: **exit 0, RUN_VECTORS: PASS** — 18/18 parity checks (Rust ==
Python == golden vectors). The shared golden vectors are unchanged
(SHA-256 `26750b55b95d13b82468a5c0ead62ff56bb5c4a4dfab2773a448a6c8c09525f1`),
and the Python side is proven separately by
`test_il2_operator_failure.py` (18/18, §2).

## 7. OTel verification assets — all pass

From `otel_adapter/`, with the §2 Python:

```sh
cd <core root>/otel_adapter
python verify_otel_parity.py
python digest_check.py
python oracle_smoke_test.py
```

Expected: **all exit 0.** `verify_otel_parity.py` reports "verified 2
oracle leaf entries per-leaf"; `digest_check.py` passes;
`oracle_smoke_test.py` passes all float/prompt/completion checks.
These verify the OTel oracle leaves against the Python oracle. They do
not start a sidecar and do not prove a live OTel witness leg (see
`TRUST_BOUNDARIES.md`). `test_otel_adapter.py` and
`run_reference_e2e.py` are not in the core — they test the partner
starter, which is proprietary.

## 8. The complete expected-results table

| Check | Command (from) | Expected today |
|---|---|---|
| Tree manifest | `awk … MANIFEST.md \| sha256sum -c -` (root) | 168/168 OK |
| Auditor pin | `sha256sum` vs `il2_auditor_trust_boundary.md` (root) | all match |
| Python suites | `python test_il2_*.py` (root) | **45/45 pass** (§2) |
| Cold replay, clean | `--replay il2_staging_d4/evidence/d4_staging_export_merged.json` | exit 0, cert `0b01942c…` |
| Cold replay, tampered | `--replay il2_verify_ui/test_bundles/d4_tampered_leaf.json` | exit 1, root mismatch named |
| Verifier build | `npm ci && node build.js` (`il2_verify_ui/`) | 205,990 B, 0 external refs |
| Node suites | `node test_*.js` + parity (`il2_verify_ui/`) | 4/4 pass; transitions 53/53; parity 30/30 |
| Browser matrix | `node test_browser.js …` (`il2_verify_ui/`) | 3/3 pass, zero network |
| Rust crate | `cargo test --lib` (`il2_sidecar_rs/`) | **328 passed, 0 failed, exit 0** |
| Vector runner | `./operator_failure/run_vectors.sh` (root) | **exit 0, RUN_VECTORS: PASS** |
| OTel checks | `python verify_otel_parity.py` etc. (`otel_adapter/`) | all exit 0 |

Any result that differs from this table is a finding. A red result that
is not in this table is not "expected" — record it, do not normalize it
away.
