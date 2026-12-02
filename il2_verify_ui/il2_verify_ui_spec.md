<!--
Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
Intelligence (IL²). All rights reserved. Patent pending.
Licensed under the IL² Evaluation License v1.1 (see LICENSE).
Evaluation use only. No production use. No AI/ML training.
Commercial licensing: mysterysmaster16@gmail.com
-->

# il2-verify-ui — Browser Auditor Verification Viewer (SPEC)

- Status: SPEC DRAFT (2026-11-28). Not built. This spec defines the verifier;
  it does not change the Rust sidecar, the Python auditor, or the ledger.
- Purpose: let a CISO, compliance officer, or external SOC 2 auditor drag
  and drop an `audit_bundle.zip` into a browser and see green checkmarks —
  without running a CLI, standing up a server, or sending any data anywhere.
- Principle: **zero-upload, local-only, single file.** The viewer is one
  self-contained HTML file. It reads the bundle with JSZip in the browser,
  verifies it with Web Crypto API (SHA-256) plus a bundled Ed25519
  implementation, and renders the result. Nothing leaves the user's laptop:
  no network calls, no upload, no telemetry, no account. The bundle may
  contain hashes and receipts but no student personal data by construction
  (§7 of the county pack), and the viewer never transmits it.

## 1. Inputs

The user drops one or two files:
- `audit_bundle.zip` (required). Contents (as produced by the sidecar export
  + the drill packaging):
  - The signed log export (checkpoints, leaves, signatures, sequence).
  - Witness receipts: `witness_receipts`, `super_checkpoint_receipts`,
    `event_receipts` (per checkpoint / super-checkpoint / event, keyed by
    backend: `rekor`, `s3`).
  - Witness entries: `witness_entries`, `super_witness_entries`,
    `event_entries` (the Rekor entries, keyed by UUID) and
    `witness_s3_objects` (the S3 objects, keyed by object key).
  - The policy pack(s) in force at each decision time.
  - The genesis manifest (operator set + threshold) the bundle is verified
    against. The viewer refuses to verify without a genesis — it never
    asserts one.
  - The replay report (if present) is shown as a reference only; the viewer
    re-verifies from the raw records and does not trust the report.
- `failures.json` (optional, if present). The OperatorFailure records
  (typed failure schema: code, severity, subsystem, facts, facts_hash,
  failure_id, occurrence_id, probable_cause, diagnosis_confidence, impact,
  operator_action, replayable). If absent, the Incident & Recovery card
  shows "no failure records in this bundle" rather than inventing one.

The viewer accepts a bundle whose Rekor entries were completed by the drill
(the merged package) or a raw export. If Rekor entries are missing for a
witnessed checkpoint, that checkpoint is reported as "witness entry absent
from bundle" (not silently skipped) — the same failure the Python auditor
produces.

## 2. Verification pipeline

The pipeline mirrors `il2_auditor.py --replay` step for step, in the
browser. Each step produces a pass/fail with the evidence shown. A single
failure fails the bundle (fail-closed); the viewer never renders a green
badge over a failed check.

### Step 0 — Unzip and parse (local only)
- Unzip `audit_bundle.zip` with JSZip (bundled, no CDN — the file must work
  offline and from `file://`).
- Parse the export JSON. If the JSON is malformed or a required top-level
  section is absent, fail with "bundle unreadable" and stop.
- If `failures.json` was dropped, parse it the same way.

### Step 0b — Sequence order (package contract)
- **Canonical sequence order is part of the package contract.** The
  leaves array as given must be in strictly increasing `seq` order: each
  leaf's effective sequence number (its numeric `seq`, or its array
  position when it has no numeric `seq` — the same fallback the key
  schedule and the Python auditor's `_leaf_seq` use) must be greater
  than the previous leaf's. Duplicate, backward, or otherwise
  non-ascending sequence numbers fail with "leaves are not in ascending
  sequence order: leaf at position \<i\> has seq \<s\>, previous
  effective seq \<p\>" and stop verification.
- **This check runs before any sorting, before the Merkle-root/integrity
  work, and before the key-lifecycle analysis.** Nothing is reordered
  before it is checked. This matches the Python auditor, which refuses
  shuffled packages at load ("audit package leaf … is malformed or out
  of order").
- **Sequence-order validation is not Merkle integrity validation.**
  Sequence order is about the *contract*: the order the evidence was
  recorded in. Merkle integrity (Step 1) is about the *content*:
  recomputing each checkpoint's root over the leaves in that recorded
  order and matching the signed head. Sorting the leaves before hashing
  would destroy the order evidence the root pins — a reordered package
  would verify as if it were canonical — so the viewer fails closed on
  out-of-order leaves instead of silently normalising them. (Decision
  2026-11-29: both verifiers fail closed; the earlier posture, in which
  the JS verifier sorted a copy for the key schedule and passed
  shuffled bundles while Python refused them, was a split-brain
  verdict and is retired. The key-schedule function itself still sorts
  a copy internally as defense in depth for direct callers, but a
  shuffled bundle never reaches it.)

### Step 1 — Bundle integrity: signatures, hash chain, key continuity
- **Checkpoint signatures.** For each checkpoint, verify the Ed25519
  signature over the canonical checkpoint head bytes using the operator
  public key from the genesis. (Canonical JSON = sorted keys + trailing
  newline, the same canonicalisation the auditor uses.)
- **Hash chain / root.** Recompute each checkpoint's root from its leaves
  (SHA-256, Web Crypto `crypto.subtle.digest`) — over the leaves in
  their recorded order, which Step 0b has already validated as
  ascending — and confirm it matches the signed head. Confirm the chain
  is continuous: each checkpoint's `previous_witness_hash` / sequence
  links to the prior checkpoint, and no sequence number is missing. A gap
  is reported as a gap, not skipped.
- **Key continuity (key lifecycle).** Each checkpoint must verify under the
  key in force at its leaf count: the last `KEY_ROTATION` leaf with
  `seq < leaf_count`, else the export's initial key. If a checkpoint verifies
  under no key in force (the D1 key-break pattern — a key lost with no
  rotation record), the viewer fails `epoch_trust` / `key_lifecycle` and
  reports it as a break in provable trust continuity, not a software bug.
  This is the single most important check: a passing replay over a broken
  key history would be worse than a failure.
- **Result:** the Bundle Integrity Badge (green only if all three pass):
  root match, signature validity, and the key-rotation continuity timeline
  (rendered as a timeline showing each key's active range and each rotation).

### Step 2 — Witness receipts (Rekor + S3)
- **Rekor receipt card (fully verifiable offline).** For each checkpoint with
  a Rekor receipt: confirm the receipt's `entry_uuid` and `log_index` name
  an entry present in the bundle's `witness_entries`; recompute the Rekor
  Merkle leaf as `SHA256(0x00 || entry body_bytes)` (NOT the payload hash)
  and verify the inclusion proof against the signed tree head in the bundle
  (the proof's logIndex is the leaf's position in the current tree; the
  entry's logIndex is the global index across shards — the viewer must use
  the right one for each). Confirm `spec.payloadHash.value` equals the
  receipt's `witness_hash`. Report the log index and the tree size.
  Honest label: the staging log's tree-head signature is ECDSA, not Ed25519,
  so the viewer reports it as "not verified" (the same honest label the
  Python auditor uses) rather than claiming a verification it did not do.
- **S3 receipt card (verified from bundle records, NOT live re-fetch).**
  For each checkpoint with an S3 receipt: confirm the receipt names a
  bucket, key, and `witness_hash`; confirm the object is present in the
  bundle's `witness_s3_objects` and that the recorded object's SHA-256
  equals `witness_hash` and its `merkle_root_hex` equals the checkpoint
  root; display the recorded `VersionId` and the recorded retention
  configuration (DefaultRetention COMPLIANCE + days, from the bundle's
  object-lock config record). The card labels this explicitly as
  "verified from bundle records." It does NOT live-fetch from S3 — a
  zero-upload local viewer has no S3 credentials and makes no network calls.
  Live S3 re-verification (HEAD/GET with read-only verifier credentials) is
  the Python auditor's job and is stated as such on the card, with the
  command shown. This distinction is a feature, not a gap: the card never
  claims a live check it did not perform.
- **Quorum.** Confirm the quorum receipt: `successful_witnesses` meets
  `required_witnesses`, and `previous_witness_hash` chains to the last
  published hash. A checkpoint whose witness quorum is not met is reported
  as unwitnessed, not as verified.

### Step 3 — Policy pack in force
- For each decision, confirm the pack in force at that decision time is
  present in the bundle and that its operator set equals the genesis
  operator set. A decision evaluated under a pack that is absent, unsigned,
  or whose operators do not match genesis fails. Confirm that a later pack
  update never retroactively changes a past verdict (temporal binding).

### Step 4 — Incident & Recovery roll-up (failures.json)
- If `failures.json` is present, render a visual timeline of OperatorFailure
  records: `failure_id` (the hash identity), the canonical failure code,
  the subsystem, the facts (structured, not strings), the probable cause,
  the diagnosis confidence (PROVEN / LIKELY / UNKNOWN), the impact, the
  operator action taken, and the recovery status (recovered / stranded /
  dropped). Show the roll-up counts: by severity, by class (Trust /
  Verification / Recovery / Availability / Observability), and the
  outbox totals (`dropped`, `exhausted`). The healthy signal is
  `dropped == 0` and `exhausted == 0` with the outbox drained — the same bar
  the drills use.
- If `failures.json` is absent, the card states "no failure records in this
  bundle" and does not invent a roll-up.
- Pin coverage (OperatorFailure v1, criterion 9): when the package pins
  `failures.json` (`failure_summary.failures_sha256`, the SHA-256 of the
  exact file bytes), the document is covered by the bundle's integrity
  rules, not merely carried. The loader hashes the loaded text and the
  core compares it to the pin: a pinned-but-absent document, a mismatched
  pin, a pin that cannot be verified (no hash supplied), or a malformed
  pin all fail the step. Pin absent: the previous behaviour (summary
  reconciliation + the dropped/exhausted fault invariant).

### Step 5 — Verdict
- The viewer renders an overall verdict only when every step above passes:
  "Bundle verified." Otherwise it renders "Bundle NOT verified" with the
  failing step named and the evidence shown. There is no partial green.

## 3. User interface (cards)

Single page, no navigation, no server. The user drops the bundle and sees:
- **Bundle Integrity Badge.** Root match, signature validity, key-rotation
  continuity timeline. Green only if Step 1 passes in full.
- **External Witness Receipt Card.** One sub-card per backend (Rekor,
  S3). Rekor: log index, tree size, inclusion proof verified, payload hash
  match, STH signature honestly labelled. S3: bucket, key, VersionId,
  witness-hash match, retention mode/days, and the explicit
  "verified from bundle records" label plus the Python live-check command.
- **Incident & Recovery Roll-Up.** The OperatorFailure timeline and the
  severity/class counts, plus dropped/exhausted totals.
- **Policy Pack Card.** The pack(s) in force, their versions and effective
  dates, and the operator-set match against genesis.
- **Executive Audit Report Export.** One click produces a standalone
  HTML (and print-to-PDF) executive report: the verdict, the four cards
  summarised in plain language, the witness numbers, the failure roll-up,
  and the honest limits — ready to attach to a SOC 2 Type II or procurement
  packet. The report is generated locally and downloaded; nothing is uploaded.

## 4. Cryptography in the browser (the hard constraint)

- **SHA-256:** Web Crypto API (`crypto.subtle.digest`) — natively supported.
- **Ed25519 signatures:** Web Crypto API does NOT support Ed25519
  universally across browsers. The viewer MUST bundle a small pure-JS or
  WASM Ed25519 verifier (e.g. a WASM build of the same pure-Ed25519 logic
  the Python side uses, or a vetted JS implementation). Do NOT assume
  `crypto.subtle` can verify Ed25519. The spec requires the bundled
  verifier to be tested against the Python auditor's golden vectors
  (the same signatures the Rust/Python tests pin) before the viewer ships.
- **Canonical JSON:** the viewer must reproduce the auditor's canonical
  bytes exactly (sorted keys, trailing newline) or signature verification
  will fail on valid bundles. Test against the auditor's golden vectors.
- **No network.** The viewer makes zero network calls. No CDN scripts, no
  fonts, no analytics. It must work from `file://` and offline. All
  dependencies (JSZip, the Ed25519 implementation) are bundled into the
  single HTML file.

## 5. What the viewer does NOT do (honest limits, shown in the UI)

- It does not prove the truth of what was recorded — only that the named
  signers signed it and the recorded log is intact.
- It does not live-verify S3 (see Step 2 — bundle records only). The card
  says so.
- It does not prove a parent understood a notice, that an upstream model
  was not trained on student data, or that a deployment is compliant. Those
  are human, vendor, and deployment controls.
- It does not replace county counsel review of the policy pack, and it does
  not author policy from regulation text.
- A bundle that fails any step is reported as NOT verified. There is no
  "mostly verified."

## 6. Acceptance criteria (before the viewer ships)

- [ ] The viewer verifies the D2 bundle (`d2_export_merged.json`) and the
  S3 D3 bundle (`s3_d3_export_merged.json`) to green, matching the Python
  auditor's verdict exactly (same verified/unwitnessed sets, same witness
  receipts).
- [ ] The viewer FAILS the D1 key-break store (archived
  `il2_staging_keybreak_2026-11-27.db` export) on `epoch_trust` /
  `key_lifecycle` — it must not render green over a broken key history.
- [ ] The viewer FAILS a bundle whose leaves are not in ascending
  sequence order (shuffled, duplicated, or backward `seq`) — reported
  as "leaves are not in ascending sequence order", before any integrity
  work — matching the Python auditor's load refusal of the same
  package. Canonical sequence order is part of the package contract.
- [ ] The viewer FAILS a bundle with a tampered leaf (one byte changed in a
  recorded artifact) — root mismatch, reported as such.
- [ ] The viewer FAILS a bundle with a missing Rekor entry (a witnessed
  checkpoint whose entry is absent from the package) — reported as
  "witness entry absent from bundle."
- [ ] The Ed25519 verifier passes the Python auditor's golden vectors.
- [ ] The viewer works from `file://`, offline, with no network calls
  (verified by loading it with networking disabled and confirming no
  requests).
- [ ] The executive report export produces a standalone HTML file that
  renders correctly without the viewer and prints cleanly to PDF.
- [ ] No student personal data is present in any test bundle, and the viewer
  never transmits anything (verified by inspection — there is no upload code).

## 7. Out of scope for this spec (future work, not this build)

- Live S3 re-verification from the browser (needs credentials + network —
  contradicts zero-upload). The Python auditor remains the live-check tool.
- Live Rekor fetching (the bundle's inclusion proofs are sufficient offline).
- Editing, re-signing, or creating bundles. The viewer is read-only.
- Multi-tenant views or filtered exports. A filtered view proves inclusion,
  not omission-count completeness — that is a separate design problem.
- The OTel ingress adapter. That feeds data INTO the ledger and needs its
  own spec (span-to-leaf mapping, what the certificate can claim about
  OTel-sourced telemetry). It is queued after this viewer.
