<!--
Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
Intelligence (IL²). All rights reserved. Patent pending.
Licensed under the IL² Evaluation License v1.1 (see LICENSE).
Evaluation use only. No production use. No AI/ML training.
Commercial licensing: mysterysmaster16@gmail.com
-->

# OperatorFailure v1

Typed failure evidence for IL², per the frozen spec
(`../operator_failure_spec.md`). An OperatorFailure is
**evidence, not logging**: a typed record whose identity is a
hash of its canonical facts, carried in bundles as
`failures.json` with a `failure_summary` roll-up, and covered
by the bundle's integrity and replay rules through a SHA-256
pin over the exact file bytes.

## Files

| File | What it is |
| --- | --- |
| `../il2_sidecar_rs/src/operator_failure.rs` | Rust implementation (types, JCS, digests, validation). |
| `../il2_operator_failure.py` | Python mirror (same constants, digests, validation). |
| `golden_vectors.json` | Shared fixtures both tracks verify against. |
| `generate_vectors.py` | Regenerates the vectors from the Python implementation. |
| `../test_il2_operator_failure.py` | Python tests (18). |
| `../il2_sidecar_rs/examples/of_parity.rs` | Rust side of the parity check. |
| `../tools/check_operator_failure_parity.py` | Cross-language parity (Rust == Python == vectors). |
| `../il2_verify_ui/src/verify_core.js` (incidents step) | Browser verifier: reads `failures.json`, enforces the pin. |
| `../il2_verify_ui/src/template.html` | Hashes the loaded failures text for the pin check. |
| `run_vectors.sh` | Executable harness entry point (see below). |
| `check_catalog_n22_n30.py` | Vector + catalog N-22..N-30 driver (see below). |

## The harness runner (`run_vectors.sh`)

The external auditor harness runs OperatorFailure vectors ONLY
through an explicit executable runner at
`<vector-directory>/run_vectors.sh`; if it does not exist the
harness reports NOT_AVAILABLE rather than PASS. This directory
ships exactly that interface:

```sh
./operator_failure/run_vectors.sh [--out DIR]
# exit 0 = all pass, 1 = a check failed, 2 = cannot run (NOT_AVAILABLE)
# IL2_PYTHON: interpreter to use (default: il2venv/bin/python
# when present, else python3)
```

Four stages, all required for exit 0:

1. **vectors+catalog** — `check_catalog_n22_n30.py`: prints
   every vector name with its expected (file) and actual
   (Python, Rust) derived IDs in full hex, then executes
   catalog items N-22..N-30 (immutable facts, hash-derived
   IDs, caller-chosen ID rejected, occurrence/identity
   separation, failures.json completeness, diagnosis-only
   updates, strict fact types, bundle binding, bundle
   integrity + replay coverage) against the frozen
   implementation, using the real `il2_auditor.py --replay`
   CLI for the replay checks. 39 checks, 0 failed.
2. **rust_tests** — `cargo test --lib operator_failure` (12).
3. **python_tests** — `test_il2_operator_failure.py` (18).
4. **parity** — `tools/check_operator_failure_parity.py` (18).

The runner writes no results into the source vector files:
check outputs go to `--out` (default: a fresh temporary
directory, removed on exit) and Rust build artifacts go to
the crate's `target/` directory. It records the vectors file
SHA-256 before and after and fails if it changed
(current: `26750b55b95d13b82468a5c0ead62ff56bb5c4a4dfab2773a448a6c8c09525f1`).
Negative tests proven: a corrupted vector digest in a COPY
exits 1 (38 passed, 1 failed); no cargo on PATH exits 2
with NOT_AVAILABLE.

The per-number N-22..N-30 assignment follows the harness
task's enumeration; the catalog file itself is a Manus share
link and was not readable from here, so the assignment is
recorded in `check_catalog_n22_n30.py`'s header and should be
confirmed against the catalog text when the harness runs.

## Identity

```
facts_hash = SHA256(FACTS_DOMAIN_V1 || canonical_facts_bytes)
failure_id = SHA256(FAILURE_ID_DOMAIN_V1 || schema_version
                    || 0x00 || facts_version || 0x00
                    || code || 0x00 || canonical_facts_bytes)
```

- Domains: `FACTS_DOMAIN_V1 = "il2:operator_failure:facts:v1"`,
  `FAILURE_ID_DOMAIN_V1 = "il2:operator_failure:id:v1"`.
- `schema_version` and `facts_version` are ASCII decimal
  integers in the preimage; `facts_version` MUST be there.
- **Preimage separator decision (pinned):** the spec writes the
  preimage as `||` concatenation and leaves the scalar encoding
  open. This build pins it as domain bytes, then ASCII decimal
  versions, then the code string, each separated by a single
  `0x00` byte, then the canonical facts bytes. Bare decimal
  concatenation is ambiguous (`1`+`23` == `12`+`3`); the
  separators remove that. A test pins the collision case.
  `failure_id` hashes the canonical facts BYTES directly, not
  the hex `facts_hash`.
- `facts_hash` is computed BEFORE diagnosis. Occurrence metadata
  (occurrence_id, timestamps, diagnosis) is NEVER in the
  identity: two occurrences of the same facts share one
  `failure_id` and differ only in `occurrence_id`.
- Occurrence IDs are UUIDs (lowercase canonical). The replay
  producer derives them deterministically: SHA-256 over the
  fixed namespace UUID `6ba7b810-9dad-11d1-80b4-00c04fd430c8`
  + the failure_id hex, stamped as UUIDv8 (version nibble 8,
  variant 10xx). SHA-256, not UUIDv5/SHA-1 — the crate carries
  no SHA-1. Re-running the same replay over the same package
  emits identical records.

## Canonicalization (RFC 8785 JCS)

Facts canonicalize per RFC 8785, pinned as its own form — NOT
the spine's `canonical_bytes`:

- Object keys sorted by UTF-16 code unit (not by code point:
  U+10000 sorts before U+FFFF). A golden vector distinguishes
  the two.
- Strings escaped per JCS §3.2.2.2 — only `"`, `\`, and
  U+0000–U+001F; non-ASCII is raw UTF-8 (the spine's
  `json.dumps` uses `ensure_ascii=True`, so the forms differ
  on non-ASCII strings).
- Integers base-10, no floats (a float anywhere in facts is
  rejected, including `1.0` / `1e3`); integers must fit i64.
- Arrays preserve order. Null-valued object keys are DROPPED
  before canonicalization; null array elements are rejected.
- Timestamps are RFC 3339 millisecond precision with a `Z`
  suffix, and stay OUTSIDE facts (observed_at / diagnosed_at
  are record fields, never facts).

## Codes, classes, confidence, severity

The enum is append-only and frozen at 9 codes. Class is a
property of code — the constructor rejects a mismatched
class. Severity and subsystem spellings are lowercase
(matching the existing `d4_failures_dropped.json` fixture).

| Code | Class | Default confidence | Default severity |
| --- | --- | --- | --- |
| KeyContinuityBroken | Trust | PROVEN | critical |
| Rekor409HashMismatch | Trust | PROVEN | high |
| WitnessTimeout | Availability | LIKELY | medium |
| MissingWitnessReceipt | Availability | LIKELY | high |
| InclusionProofFailure | Verification | PROVEN | critical |
| TsaVerificationFailure | Verification | PROVEN | high |
| ReplayDivergence | Verification | PROVEN | critical |
| OutboxRecoveryFailed | Recovery | LIKELY | high |
| OutboxRecoveryMismatch | Recovery | LIKELY | high |

Observability has no v1 code (reserved for a future appended
code, e.g. a heartbeat-gap code). Confidence defaults follow
the mapping: deterministic mismatches → PROVEN,
environmental/timing → LIKELY; UNKNOWN is never a default.

`blocks_progression()` is true exactly for Trust and
Verification classes (the fail-closed set). Availability and
Recovery failures are handled by outbox retry/drain and do
not halt the pipeline.

**Criterion 6 mapping (denials and gaps):** authorization
denials are NOT an OperatorFailure code in frozen v1. A
denied request is a `SCOPE_GATE` leaf in the spine
(fail-closed at ingress); the buyer mapping references the
denial via that leaf. Sequence gaps are `ReplayDivergence`
records with explicit `start_seq` / `end_seq` /
`missing_seqs` facts, linked to the causing failure where
one exists. Blocked scope denials and sequence gaps do not
get new codes in this build — the enum stays at 9.

## Immutability and diagnosis

`facts`, `facts_hash`, and `failure_id` never mutate in
place. `update_diagnosis` touches only `probable_cause` /
`diagnosis_confidence` (and `diagnosed_at`); a diagnosis
update that would change any identity field is rejected.
New observations are new occurrences (new `occurrence_id`,
same `failure_id`).

## Sanitization

Facts admit no free-form leak by construction: typed values
only; hash/uuid fact keys must be 32–128 lowercase hex;
`backend` must be `rekor` / `s3`. Diagnosis text
(`probable_cause`, `impact`, `operator_action`) is validated
against a pinned forbidden-substring list
(case-insensitive): `begin private key`,
`begin rsa private key`, `begin ec private key`, `serde_json`,
`backtrace`, `-----begin`. Canonical facts remain sufficient
for independent investigation: the record names the check,
the sequence range, the hashes, and the backend — never a
secret or a stack trace.

## Bundle integration and the pin (criterion 9)

- `failures.json`: `{schema_version: 1, failures: [...],
  summary: {total, dropped, exhausted, by_code, by_class,
  by_severity, failures_sha256}}`.
- The package carries `failure_summary` with the same shape;
  `failures_sha256` is the SHA-256 of the exact
  `failures.json` FILE BYTES (not canonical bytes — the JS
  side hashes the loaded text directly, the Python side
  hashes raw bytes, no canonicalization involved).
- The Rust export sets `failures_sha256: null` (it holds no
  records and writes no failures.json) with the live outbox
  totals. Whoever writes the final `failures.json` must
  (re)compute the pin via `merge_failures_into_package`.
- Python replay (`--failures PATH`): verifies the supplied
  doc against the package pin + recomputes every record's
  digests; a pinned-but-absent doc fails closed; a pin
  mismatch is a replay failure (exit 1), NOT a record — no
  frozen code names it.
- JS verifier (incidents step): pin present + no doc → FAIL;
  pin present + doc + no hash → FAIL; pin present + doc +
  mismatched hash → FAIL; malformed pin → FAIL. Pin absent →
  the previous behaviour (summary reconciliation + the
  dropped/exhausted fault invariant).

## Producers

Wired: the auditor cold-replay producer — one
`ReplayDivergence` record per failed check
(`KeyContinuityBroken` for a key_lifecycle failure),
`--failures-out` writes the replay's own records (empty doc
on PASS; dropped/exhausted from the package).

Unwired (recorded, not forced): the outbox 409 path
(`Rekor409HashMismatch`), witness timeout / missing receipt
producers, and key-continuity detection outside replay all
need a failures store/table — the store has no `failures`
table. The Rust export carries the `failure_summary` shape
so the field exists for future producers.

## The single-checkpoint root fix

While building the replay producer, cold replay PASSED a
package whose single checkpoint's leaves had been tampered
with: `spot_check` verified inclusion against the root
recomputed from the node's own (tampered) hashes, and
`verify_epoch_chain` only binds roots via consistency proofs
*between* checkpoints — with one checkpoint there is no
pair, so the signed head root was never compared to the
recomputed leaves. The JS verifier DOES recompute the root,
so this was also a cross-language divergence. Fix in
`il2_auditor.py` `verify_epoch_chain`: after the quorum-view
block, recompute the Merkle root over the last checkpoint's
covered leaves and compare it to the signed root; mismatch
fails the chain. Skipped for filtered views (a partial leaf
list cannot recompute the root; Step 18 verifies the
carried proofs instead). This fix is what makes the
`ReplayDivergence` producer testable on a minimal package.

## Running the checks

```sh
# Rust unit tests (12)
export PATH="$HOME/.cargo/bin:$PATH"
cd il2_sidecar_rs && cargo test --lib operator_failure

# Python tests (18)
./il2venv/bin/python test_il2_operator_failure.py

# Cross-language parity (18: Rust == Python == golden vectors)
./il2venv/bin/python tools/check_operator_failure_parity.py

# JS verifier: incidents (pin) + golden + transitions + parity
cd il2_verify_ui
node test_incidents.js        # 29 checks incl. 9 pin cases
node test_golden.js           # 20
node test_transitions.js      # 53
../il2venv/bin/python test_transitions_parity.py   # 30
# Browser matrix (file://, zero network):
node test_browser.js test_bundles/audit_bundle_d4.zip pass
node test_browser.js test_bundles/pinned_bundle.json pass \
  "file://$PWD/il2_verify_ui.html" test_bundles/pinned_failures_clean.json
node test_browser.js test_bundles/pinned_bundle.json fail \
  "file://$PWD/il2_verify_ui.html" test_bundles/pinned_failures_tampered.json
```

## Golden vectors

`golden_vectors.json` holds 12 record vectors (one per
FailureCode, plus `witness-timeout-facts-version-2` — same
facts_hash, different failure_id — and
`witness-timeout-other-occurrence` — identical digests,
different occurrence id — and
`replay-divergence-sequence-gap`) and 6 hand-written JCS
vectors. The witness-timeout vector's digests were
hand-verified against `sha256sum` over hand-built preimages:
facts_hash
`ff2eb3f32dd9ca24ab2c2b02e20b14c8d7438aa68cab5a019cabfb2f9d929882`,
failure_id
`2ad0fde95bc91535a3a6f42c844ed98c361695d25c3ab805d2bc19223db07ad3`.
Canonical facts bytes for that vector:
`{"attempts":10,"backend":"s3","checkpoint_seq":19,"timeout_ms":5000}`.

The vectors file must be included in future archive cuts:
Rust tests read it at `../operator_failure/golden_vectors.json`
relative to the crate via `CARGO_MANIFEST_DIR`.
