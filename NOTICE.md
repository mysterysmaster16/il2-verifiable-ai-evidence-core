<!--
Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
Intelligence (IL²). All rights reserved. Patent pending.
Licensed under the IL² Evaluation License v1.1 (see LICENSE).
Evaluation use only. No production use. No AI/ML training.
Commercial licensing: mysterysmaster16@gmail.com
-->

# IL² Verifiable AI Evidence Core — Notice

## Attribution

IL² (Infinite Loop Living Intelligence) — the verifiable evidence & replay
engine: canonicalization, Merkle/checkpoint chain logic, offline bundle and
replay verification, and the OperatorFailure failure-record schema.

Author: **David Daniels, Founder & AI Infrastructure & Compliance Engineer,
Infinite Loop Living Intelligence (IL²).**

Licensed under the IL² Evaluation License v1.1 (see `LICENSE`).

## Upstream provenance

This core is staged from the verified IL² tree:

- Upstream baseline: the sealed 320-file archive
  `il2_codebase_2026-11-18-27_320file.zip`,
  SHA-256 `7ef5b1ee4db6b3e38ee0e9d1bff69d1b58b24ea823922868acc8732ce2837571`.
- Split: 167 Core files / 156 Proprietary files, assigned by role and
  boundary (see `pilot/core_split_assignment.md` in the upstream tree;
  the staged file list with per-file SHA-256s is `pilot/core_stage_manifest.txt`).
- The sealed 209-file archive (`il2_codebase_2026-11-18-27.zip`,
  SHA-256 `5cac198a84575d04b9d0266c394964a75b6763a6f9e1370245482930694a3b9d`)
  is a separate, untouched cut of the same tree and is not the source of
  this core (it does not contain the verifier, the OperatorFailure
  implementation, or the OTel module the sidecar needs to compile).
- The Python auditor and fleet verifier in this core include the
  post-baseline auditor fix (grace-sequence retry-session model and the
  `SESSION_QUARANTINED` branch); see `pilot/auditor_fix_record.md` upstream.

## What this core is — and is not

This core is the **verifiable evidence & replay engine**: it lets anyone
generate, inspect, and independently verify IL² audit bundles offline.
It is **tamper-evident, not unhackable**. It proves the integrity of the
evidence captured under the declared trust model — the hash chain, the
replay consistency, the witness receipts, and the recorded failures and
gaps. It does **not** prove that every event was captured, that the
originating system reported truthfully, or that any regulation is
satisfied. What the core proves, what the deploying system proves, and
what remains human/operational governance are separate — see the
quickstart and trust boundaries (step 9) before relying on a bundle.

## Third-party dependencies

See `pilot/core_sbom.md` in the upstream tree: Rust crates (from
`il2_sidecar_rs/Cargo.lock`), npm packages (from
`il2_verify_ui/package-lock.json`), and the Python dependencies
(standard library plus `cryptography`, required for TSA token
verification). No copyleft license binds the core.
