<!--
Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
Intelligence (IL²). All rights reserved. Patent pending.
Licensed under the IL² Evaluation License v1.1 (see LICENSE).
Evaluation use only. No production use. No AI/ML training.
Commercial licensing: mysterysmaster16@gmail.com
-->

# Super-checkpoints (fleet aggregate heads)

Status: APPROVED and BUILT 2026-11-18 (Item 11, picks S1a–S5a — David's go-ahead
"Let's build super-checkpoints", 2026-11-18 12:46 EST). Cargo 210/210, 42 Python
suites (new test_il2_super_checkpoints.py, 8 sections), live run pending the
release gate at the time of this edit. As-built notes: super_root is a Merkle
root over leaf_hash(canonical_bytes(full head as stored, signature included))
per head in cut order; dual-TSA stamp carries token leaf_count = span's last
leaf count; forced cut exactly on a completed span boundary dedups to the
existing head (mirrors checkpoint dedup); auto-cut at span boundaries is
best-effort/logged and never fails the checkpoint cut; the super witness chain
is per-stream keyed by super_seq with previous_super_witness_hash; the
auditor's Step 13 discloses (never fails) uncovered complete spans, and skips
when no super-heads exist; the Rust endpoint serves the live view, not history.
From David's 10 priorities (2026-11-18): "super-checkpoints every
~100 checkpoints witnessed externally." The last unbuilt item of
those 10; the explainer, the release-gate spec and the signed-reports
spec all name it as next. It does not decide the two open ordering
questions: the "Supreme Auditor's Final Certification" page (asked
2026-11-18 06:47 EST, unanswered) and the live-vs-cold certificate
gap (quorum view in the export, unbuilt). This spec makes the
super-checkpoint side of that choice concrete so it can be approved
with one tap.

## What it is

A checkpoint over checkpoints. Every N checkpoint cuts (default
N = 100), the node aggregates the span's checkpoint heads into one
signed super-head, TSA-stamps it, and witnesses it externally
through the same backends and quorum as ordinary checkpoints.

Why it matters: today a verifier checking a long horizon must
verify one TSA token and one witness receipt per checkpoint — 100
of each per super-span. A super-checkpoint collapses that to one
signature, one TSA stamp and one witness quorum per span, plus a
rebuild of the span's heads (which the auditor already has in the
export package). It is an aggregation of evidence that already
exists, not new trust: a super-checkpoint over compromised
checkpoints is still compromised, and it never replaces the
per-checkpoint TSA tokens or witness receipts.

## Design (checked against the tree, 2026-11-18)

### 1. The super-head

Fields, all covered by the signature:

- `node_id`, `super_seq` (0-based, monotonic per node)
- `first_checkpoint_seq`, `last_checkpoint_seq`
- `first_leaf_count`, `last_leaf_count`
- `checkpoint_count` (= N at a full span)
- `super_root`: Merkle root over the span's checkpoint heads, in
  seq order, where each leaf is SHA-256 of the canonical bytes of
  one full checkpoint head (see `checkpoint.rs: checkpoint_head`
  — node_id, epoch, leaf_count, root, timestamp_token,
  algorithm_id). Hashing the full head, not just the root, binds
  the TSA tokens and the algorithm id into the super-root; a
  swapped token inside a head breaks the rebuild.
- `algorithm_id`, stamped from the signing keystore BEFORE the
  canonical bytes are computed (Item 8 discipline, same as
  `sign_head` in `checkpoint.rs`).
- TSA token(s): the dual-TSA `FailoverClient` stamps the
  super-root; the token imprint is the super-root, same shape as
  `rfc3161_token_dict` with `leaf_count` = `last_leaf_count`.
  No TSA configured → super-head carries no token (matches the
  checkpoint rule: unanchored only when no TSA is configured at
  all).
- Signature: KeyStore dispatch on `algorithm_id` over the
  canonical super-head bytes (same `il2_crypto` dispatch the
  auditor uses; Ed448 verifies in Python, Rust refuses it
  honestly until its crate is fetchable).

### 2. Storage and endpoints (Rust)

- New append-only `super_checkpoints` table, same trigger
  discipline as the `checkpoints` table in `store.rs`.
  Super-checkpoints are NOT leaves and never change the spine
  root they attest to.
- Cut trigger: automatic best-effort hook next to `cut_checkpoint`
  when the checkpoint count crosses a multiple of N; a failed
  auto-cut is logged, never fails the request or the checkpoint
  cut (liveness separated from trust — a witness/TSA outage
  grows a backlog, it never stops governance).
- Endpoints: `GET /audit/super-checkpoint` (latest, 404 if none),
  `GET /audit/super-checkpoint?seq=N`, `POST /audit/super-checkpoint`
  (fail-closed like `POST /audit/checkpoint`: no keystore, no
  full span, or TSA failure → error, nothing stored).
- `GET /audit/export` gains `super_checkpoints` additively:
  every super-checkpoint whose span lies inside the exported
  checkpoint range. Evidence bundles (`GET /audit/evidence`)
  unchanged in v1 — the bundle's checkpoint already carries its
  own TSA/witness proof; super-checkpoint coverage is an export
  property first.

### 3. Witnessing

Reuse, don't rebuild: the signed super artifact goes through the
same path as a checkpoint artifact (`witness.rs`:
`build_witness_payload` shape with `super_seq` /
`super_root_hex` in place of `checkpoint_seq` / `merkle_root_hex`,
`previous_super_witness_hash` chaining super artifacts in their
own chain, separate from the checkpoint chain), the same backends
(`IL2_WITNESS_BACKENDS`, Rekor + S3), the same required quorum
(`IL2_WITNESS_REQUIRED`, default all), dispatched through the
persistent outbox with its retry (base 2s doubling to 300s cap,
10 retries). Receipts in a `super_checkpoint_receipts` table,
same shape as `checkpoint_receipts`. `GET /audit/witness` gains a
`super` section.

### 4. Auditor (Python) — Step 13

New `audit_super_checkpoints(super_checkpoints, checkpoints)`:

- Rebuild the super-root from the span's heads (canonical bytes
  → SHA-256 leaves → Merkle root, same `merkle` helpers the
  consistency checks use) and compare; mismatch names the
  `super_seq` and fails.
- Verify the super signature under the node key in force at the
  span (dispatch on `algorithm_id`; key-lifecycle walk already
  gives the schedule).
- TSA token: imprint == super-root (full CMS check when a cert
  is supplied, imprint-only without — same rule as checkpoints).
- Witness quorum + chain: every receipted super-checkpoint meets
  the required count; chain membership in earlier published
  super hashes, not strict adjacency (same rule as the
  checkpoint witness chain, Item 5).
- No super-checkpoint yet (span incomplete, or a node younger
  than one span) → skip with a disclosure on the certificate,
  not a failure — the governance-events precedent (Step 12).
- Replay (`--replay`) verifies super-checkpoints from the
  package; the certificate gains one scope sentence naming the
  super-checkpoint span covered.

### 5. Interval and the live run

- `IL2_SUPER_CHECKPOINT_EVERY`, default 100, positive integer,
  bad value refuses startup (same validation as
  `IL2_CHECKPOINT_EPOCH`).
- The live env cuts a checkpoint every 4 leaves
  (`live-fixtures/live_run.py`, epoch 4) and run 19 produced 27
  checkpoints — a 100-checkpoint span is unreachable in a live
  run. The live env therefore overrides the interval to 5
  checkpoints (≈20 leaves), so a live run cuts several
  super-checkpoints and the auditor verifies them end to end.
  Production keeps 100 (≈1,000,000 leaves at the default epoch).
- Unit + Python tests use a small interval in-process
  (new suite `test_il2_super_checkpoints.py`): span of exactly N,
  span with a tampered head (rebuild fails), missing checkpoint
  in the span (cut refused), bad super signature, witness
  quorum shortfall, replay of an export containing a
  super-checkpoint.

### 6. Bar

Same as Item 10: cargo 206/206, 41 Python suites + the new one,
live 179/179 + new super-checkpoint checks (cut at the live
interval, witness quorum on both backends, cold replay verifies
Step 13), release gate green (`tools/release_gate.sh`), dated
archive alongside (shared `il2_codebase.zip` untouched), code PDF
per the standing preference. Auditor pin re-issued for
`il2_auditor.py` only if its bytes change (they will — Step 13).

## Decisions (pick one letter each)

S1. Interval
 a) 100 checkpoints, env override for tests/live (recommended —
    David's "~100", and the live run can only verify it with an
    override).
 b) 100 fixed, no override (live run can never produce one; the
    feature would ship unverified live).
 c) Time-based instead of count-based (e.g. weekly) — different
    semantics, needs a scheduler, not recommended.

S2. What the super-root binds
 a) SHA-256 of the canonical bytes of each full checkpoint head
    (recommended — binds TSA tokens and algorithm id; a swapped
    token breaks the rebuild).
 b) Checkpoint roots only (cheaper to rebuild, weaker — a swapped
    TSA token inside a head would not break the super-root).

S3. Witnessing
 a) Same backends + quorum via the outbox, own chain
    (recommended — one witness story, no new backend code).
 b) Checkpoint chain only; super-checkpoint unwitnessed (weaker;
    the super-head would be a signed claim with no external
    publication).
 c) Rekor only (drops the S3 quorum the fleet already has).

S4. Auditor on a missing super-checkpoint
 a) Skip with disclosure while the span is incomplete; fail on
    mismatch when present (recommended — Step 12 precedent).
 b) Fail when the span is complete but no super-checkpoint exists
    (stricter; turns a backlog into a failed audit).

S5. Span gaps
 a) Fail-closed cut: refuse to cut over a span with a missing
    checkpoint seq, log + alert (recommended — a super-head over
    a gappy span would certify an incomplete history).
 b) Cut over what's present and disclose the gap (weaker; the
    disclosure would have to travel with the super-head forever).

## Honest limits

- Aggregation, not new trust. It proves 100 checkpoint heads
  were the ones the node held at super-cut time; it says nothing
  about whether those checkpoints were honest when cut.
- The first super-checkpoint's chain starts unanchored
  (trust-on-first-use, same as the witness v2 baseline); a fork
  before the first super-checkpoint is undetectable from the
  super chain alone.
- Verification is O(span) to rebuild — the saving is one
  signature / TSA stamp / witness quorum per span instead of 100,
  not zero work.
- Not a blockchain, not consensus, not BLS, no TPM — per David's
  explicit exclusions. No new cryptography: Ed25519/Ed448
  dispatch, SHA-256, RFC 3161, Rekor/S3 — all already in the tree.

## Follow-ups (not this item)

- Publishing signed audit reports (Item 9) to a witness backend —
  the report is itself a signed artifact, the natural next
  witness payload after checkpoints, events, and now
  super-checkpoints.
- Auditor-identity registry: named auditor keys with revocation,
  so a report's `auditor_pubkey_b64` resolves to a named party.
- The live-vs-cold certificate gap (export a quorum view from
  gossip peers' last-seen roots so the cold certificate can match
  the live one byte-for-byte) — small, separate, still undecided.
