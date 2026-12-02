<!--
Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
Intelligence (IL²). All rights reserved. Patent pending.
Licensed under the IL² Evaluation License v1.1 (see LICENSE).
Evaluation use only. No production use. No AI/ML training.
Commercial licensing: mysterysmaster16@gmail.com
-->

# OperatorFailure — typed failure evidence (design FROZEN v1)

Status: design frozen 2026-11-27 (David + partner). **Build queued, NOT built,
NOT approved — do not build unprompted.** Build order (agreed): il2_keygen
`--conf` precedence fix → production-Rekor flag gate → OperatorFailure →
buyer proof bundle from `evidence/`.

## What it is

OperatorFailure is **evidence, not logging** — a typed artifact. Doctor,
gates, and bundles project views from the same records. Bundles carry
`failures.json` plus a `failure_summary` roll-up.

## Fields

- `schema_version`, `facts_version` (independent of each other)
- `code` (canonical enum, see below), `class`, `severity`, `subsystem`
- `facts` — structured key/value, NOT strings
- `facts_hash`, `failure_id`, `occurrence_id` (UUID)
- `probable_cause`, `diagnosis_confidence` (`PROVEN` / `LIKELY` / `UNKNOWN`)
- `impact`, `operator_action`, `replayable` (bool)
- `determination_source` (`Rule` / `Verification` / `Replay` / `Operator`)
- `observed_at`, `diagnosed_at`

## FailureCode enum (append-only; retired codes are reserved forever)

`KeyContinuityBroken`, `Rekor409HashMismatch`, `WitnessTimeout`,
`MissingWitnessReceipt`, `InclusionProofFailure`, `TsaVerificationFailure`,
`ReplayDivergence`, `OutboxRecoveryFailed`, `OutboxRecoveryMismatch`.

## FailureClass

`Trust`, `Verification`, `Recovery`, `Availability`, `Observability`.

## Identity vs occurrence

- `failure_id = SHA256(FAILURE_ID_DOMAIN_V1 || schema_version || facts_version || code || canonical_facts_bytes)`
- `facts_version` MUST be in the preimage.
- Occurrence metadata (`run_id`, `drill_id`, host, pid, timestamps) NEVER in
  the identity.
- `facts_hash = SHA256(FACTS_DOMAIN_V1 || canonical_facts)`, computed BEFORE
  diagnosis.
- Domain constants: `FACTS_DOMAIN_V1 = "il2:operator_failure:facts:v1"`,
  `FAILURE_ID_DOMAIN_V1 = "il2:operator_failure:id:v1"`.
- Digests ONLY via `operator_failure_facts_hash()` / `operator_failure_id()`.
- `failure_id` hashes the canonical facts BYTES directly, not the hex
  `facts_hash`.

## Canonicalization

RFC 8785 JCS, pinned. Strict fact types before canonicalization: integers as
integers; uuid/hashes as lowercase hex strings; `backend` as an enum string.
Drop optional null fields. Integers base-10, no floats. Arrays preserve
order. Canonical timestamps: UTC, RFC 3339, millisecond precision, Z suffix
— and timestamps stay OUTSIDE facts. Neither track has an RFC 8785 JCS
implementation yet; that gap is part of the build.

## Fact immutability

`facts` / `facts_hash` / `failure_id` never mutate in place. Diagnosis
updates may change only `probable_cause` / `diagnosis_confidence`. New
observations are new occurrences.

## Golden vectors and confidence

- Shared fixtures across Rust, Python, and the replay harness.
- Confidence mapping: deterministic mismatches → `PROVEN`;
  environmental/timing → `LIKELY`; unexplained divergence → `UNKNOWN`.

## Known failure shapes this schema must cover (from drill evidence)

- D1 key break: checkpoints signed under a lost node key, no KEY_ROTATION
  leaf → `KeyContinuityBroken` (auditor fails closed; the failure is the
  break in provable trust continuity, not a software bug).
- Rekor 409 with a payload-hash mismatch → `Rekor409HashMismatch`
  (fail closed, DROPPED).
- S3 witness timeout / missing receipt → `WitnessTimeout` /
  `MissingWitnessReceipt`.
- Inclusion proof failure → `InclusionProofFailure`.
- TSA token verification failure → `TsaVerificationFailure`.
- Cold replay divergence → `ReplayDivergence`.
- Outbox row that cannot be re-driven, or re-drives to a different receipt
  → `OutboxRecoveryFailed` / `OutboxRecoveryMismatch`.
