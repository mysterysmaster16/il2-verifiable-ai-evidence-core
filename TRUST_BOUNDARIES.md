<!--
Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
Intelligence (IL²). All rights reserved. Patent pending.
Licensed under the IL² Evaluation License v1.1 (see LICENSE).
Evaluation use only. No production use. No AI/ML training.
Commercial licensing: mysterysmaster16@gmail.com
-->

# IL² Verifiable AI Evidence Core — Trust Boundaries

**Status: 2026-11-29.** What this core proves, what it does not prove, and
what was decided to get it here. Read this before relying on a bundle
verified with this core, and before publishing it. Anything in this file
is a limit of the core as delivered — not a defect hidden by the
verifier, and not something a rewording fixes.

## The short version

This core lets anyone check, offline and independently, that a recorded
history of decisions has not been altered, deleted, reordered, or
selectively omitted without detection — *provided the history was
captured and signed under the declared setup*. It is **tamper-evident,
not unhackable**. No certificate from it is absolute, and no code alone
makes a deployment compliant in any jurisdiction.

It proves three things, and only three things:

1. **The recorded history is intact.** If a leaf, a checkpoint, a
   witness receipt, or the failures record is changed after the fact,
   replay and the browser verifier detect it and fail closed. A tampered
   bundle fails; a reordered bundle is refused at load; a gap is named
   at the position where a leaf is missing.
2. **The recorded history is attributable.** Every checkpoint is signed
   under the key in force at its leaf count, every operator action and
   override is signed by a named officer, and every failure record has
   an identity derived from its own facts — so a claim about who did
   what can be checked against the record instead of taken on trust.
3. **The recorded failures and gaps are themselves covered.** The
   failures record is pinned by hash and checked by replay, so dropping
   or editing a failure record is caught the same way dropping a leaf
   is.

It does **not** prove:

- **That every event was captured.** If collection was disabled, or an
  event never reached the sidecar, the ledger is silent about it. The
  core detects gaps *inside* the recorded sequence; it cannot detect
  events that were never recorded at all. Completeness of capture is a
  property of the deploying system, not of this code.
- **That the recorded values are true.** A certificate proves the
  ledger is intact and the recorded parameters complied with the pack
  in force — not that the originating system reported truthfully, or
  that an authorized operator acted appropriately. A truthful record of
  a false claim still verifies.
- **That any regulation is satisfied.** Mapping evidence to the EU AI
  Act, NIST AI RMF, or ISO/IEC 42001 is an interpretation step for
  counsel and the deploying organization. The core supplies the
  evidence; it does not supply the legal conclusion.
- **That witnesses were independent.** A witness receipt proves a
  checkpoint was published to a named backend at a named time. It does
  not prove the backend was independent of the operator, or that all
  witnesses were independent of each other.
- **That a key was not stolen.** A signature verifies under a key. If
  the key was compromised, the signatures it made still verify. Key
  compromise is detected only when the record shows it (a rotation or
  revocation leaf) — there is no stolen-key playbook in this core.

## The three parts, kept separate

Every control in this core falls into one of three parts. Confusing
them is how honest limits get overstated.

| Part | Who proves it | What it covers |
|---|---|---|
| **What the core proves** | This code, verified by replay and the browser verifier | Integrity, ordering, attribution, witness receipts, failure and gap records, as above |
| **What the deploying system proves** | The deployment: gateway, key custody, witness backends, collection | That events were captured, that keys were held safely, that witnesses were independent, that the gateway authenticated callers |
| **What remains human / operational governance** | Operators, officers, counsel, auditors | Who is authorized, what the packs say, whether a regulation is satisfied, incident response when a check fails |

A bundle verified with this core answers the question "can I trust that
this record is the record that was made?" It does not answer "did the
right thing happen?" Those are different questions, and the second one
needs people.

## Coverage limits of the verifier

- **The browser verifier does not verify super-checkpoint Rekor
  entries.** It verifies checkpoint Rekor entries, S3 receipts, hash
  integrity, key lifecycle, policy, incidents, and OTel records. The
  super-checkpoint Rekor leg is a known coverage gap — a bundle whose
  only defect is there will pass the browser verifier.
- **The browser verifier never fetches from the network.** It verifies
  strictly against the pinned certs, trust bundle, and receipts inside
  the package. The Rekor base URL recorded in a bundle is display
  metadata only.
- **P-521 is unsupported.** There is no P-521 path in timestamp-token
  verification (no P-521 library is available in this build
  environment). P-384 SECG curve OIDs and cross-digest ECDSA
  (ECDSA-with-SHA256 over a P-384 key) are supported.
- **A timestamp token proves a root existed *by* the TSA time, not
  *at* it.** Mock anchoring is "RFC 3161-style", not a real TSA
  attestation.
- **Spot-checks are probabilistic.** A sample of 300 catches a 1%
  defect rate with probability 0.951. A passing spot-check does not
  prove a defect is absent.

## Witness and retention limits

- **The S3 witness is version-level write-once, not key-level.** An
  overwrite PUT returns 200 and creates a *new* version; the original
  version is preserved in the bucket. VersionId pinning in witness
  receipts and the verifier's `s3:GetObjectVersion` grant are queued
  hardening, not yet built — so a replay today verifies the current
  (possibly newer) version, not a pinned one, unless the auditor
  fetches by version explicitly.
- **The commercial / authenticated TSA leg is not in this core.** The
  staging leg is proven against the public Sigstore staging TSA. A
  package claiming commercial TSA anchoring must not be issued on the
  strength of this core.
- **The OTel witness leg is proven by design only.** No live witness run
  has been made for OTel leaves. The flood / rate-limit run has not
  been done, per-vendor spans have not been tested (OpenAI-style
  fixtures only), and no real key-break export has been built (the
  synthetic bundle proves the failure mode).
- **The production Rekor default.** The sidecar's default witness
  target is the *production* Rekor log unless a staging or private URL
  is configured. Publishing to production Rekor is refused unless the
  flag `IL2_WITNESS_PRODUCTION_APPROVED=1` is set — that is a locked
  deployment decision, enforced in the sidecar and checked by the
  doctor. The 28 production-Rekor references in this tree are that
  default plus the flag-gate logic itself. The browser verifier never
  fetches from it.
- **The production-Rekor flag gate is covered by the Rust suite, not
  the Python suite.** Six tests in `il2_sidecar_rs/src/outbox.rs`
  enforce it (`production_rekor_url_detection`,
  `production_flag_env_values`, `production_gate_decisions`,
  `production_dispatch_refused_without_flag`,
  `production_gate_applies_to_stored_destination`,
  `s3_dispatch_unaffected_by_production_gate`) — all passing in the
  328-test crate run. `test_il2_witness_production.py` covers the
  auditor's witness verification (sections 1–2) and the mock doubles'
  hardening (section 3); it never mentions the flag itself. An earlier
  version of this document said the Python suite was the only flag-gate
  coverage — that was wrong, and is corrected here.

## Deployment and auth limits

- **No `/audit/*` route enforces gateway authentication uniformly.**
  That is a known open point (a separate decision, not taken). The
  surface is protected by listener placement, not per-route auth —
  except `GET /audit/rate-limits` and the OTel / chat paths, which do
  enforce a gateway bearer when a gateway secret is configured.
  Gateway client authentication as a pilot-entry gate was verified
  live against a scratch gateway (59/59 checks, 2026-11-29), but that
  verification was of the gate design against a test gateway, not of a
  production deployment, and revocation was enforced at the
  application layer, not in the TLS handshake.
- **The staging stack runs the pre-hardening binary.** The Step 3
  hardening (production-Rekor flag gate, denial-shape fixes) is
  gate-green on the tree but has not been deployed to staging.
- **The release gate script will not run as-is on another machine.**
  `tools/release_gate.sh` and several test headers contain absolute
  `/home/hatch` paths (13 lines). That is a portability limit of the
  scripts, not of the verified code — but do not present the gate as
  runnable elsewhere until those paths are parameterized.

## Identifiers and environment traces in this tree

The credential scan of the staged files found **0 secret hits** — no
keys, no tokens, no private-key material. What it did find is
identifiers and environment references. None of these is a credential,
but a reviewer will ask, so they are disclosed here:

- **AWS account id, 256 occurrences.** 252 of them are in 7 verifier
  test bundles: the S3 object URLs embed the staging bucket name
  `il2-witness-staging-989603044432`. The other 4 are single
  occurrences in test and vector files. An account id is an
  identifier, not a secret; it is the same disclosure already made
  for every handover package.
- **Absolute `/home/hatch` paths, 13 lines.** Test headers, `sys.path`
  inserts, and `tools/release_gate.sh`. They do not exist on another
  machine.
- **Staging references throughout the fixtures.** Staging node id,
  staging bucket and TSA/Rekor URLs, loopback test addresses
  (`127.0.0.1:…`, 132 lines). These are test fixtures and mock
  endpoints, non-routable, and are part of the evidence the suites
  verify against — not live configuration.
- **Five private-key markers** are sanitizer-test strings (inputs the
  sanitizer must reject), not key material.

## Model identity boundary

Model identity is the id **as reported at the sidecar boundary**,
written directly into the canonical audit leaves. There is no external
model registry integration — no MLflow integration was ever built. A
swapped model is recorded as the offending model on the scope-gate
leaf. The system cannot independently prove which model actually
produced an upstream response; it can prove which id was reported when
the response passed the boundary.

## Dependencies — what the core relies on

- **Python: `cryptography` 50.0.2 is required, not optional.** The
  auditor is not stdlib-only (that claim was checked and is false).
  Timestamp-token verification needs it. `hypothesis` 6.170.15 is
  test-only. `fpdf2` (LGPL) is explicitly *not* a core dependency — it
  is used only by the proprietary pilot-package PDF builder.
- **Rust: 184 packages** from `il2_sidecar_rs/Cargo.lock`; **npm: 99
  packages** from `il2_verify_ui/package-lock.json`. No copyleft
  license binds the core (the only GPL/LGPL appearances are one side
  of an OR expression, and the MIT/Apache-2.0 option is the one relied
  on). Full inventory: `pilot/core_sbom.md` upstream.
- **The Rust crate does not compile in this tree yet** (see "Open
  decisions"). The dependency inventory is therefore verified for the
  Python and browser parts; the Rust part's inventory is from the lock
  file, and its tests have not run from this tree.

## Provenance

Staged from the sealed 320-file baseline
`il2_codebase_2026-11-18-27_320file.zip`
(SHA-256 `7ef5b1ee4db6b3e38ee0e9d1bff69d1b58b24ea823922868acc8732ce2837571`).
Three files carry live hashes that differ from that baseline by design
— the post-baseline auditor fix: `il2_auditor.py` (`904d8e5c…`),
`il2_fleet.py` (`6013103c…`), `il2_auditor_trust_boundary.md`. The fix
corrected two auditor-side gaps found by the minimal non-PII pilot
(the override model now covers a whole retry session the way the
sidecar does; the quarantine leaf event is now understood). It changed
no Rust code, no leaf format, and no frozen failure code, and the
tampered-bundle drills still fail exactly as before. The publication
baseline needs a refresh (new manifest + re-gate) before step 10
because of it.

The sealed 209-file archive is a separate, untouched cut of the same
tree and is not the source of this core — it does not contain the
browser verifier, the OperatorFailure implementation, or the OTel
module the sidecar needs to compile.

## Resolved decisions (what each blocked, and how it landed)

1. **Contraction files — resolved 2026-11-29 by dropping the kernel
   module.** `il2_contraction_lib.rs` and `il2_contraction.rs` stay
   proprietary. The kernel module (`il2_sidecar_rs/src/kernel.rs`)
   was dead code — nothing in the crate called it — so the core drops
   it instead of publishing the contraction math or reworking the
   embedding. Verified on a scratch copy first, then applied in this
   stage: the crate builds and 328 library tests pass. The
   contraction math remains in the core via the Python containment
   module (`il2_containment.py`).
2. **Witness-production mocks — resolved 2026-11-29 by including both
   mock scripts as test fixtures.** `il2_sidecar_rs/live-fixtures/
   {s3_mock,rekor_mock}.py` are staged with explicit synthetic-mock
   header labels. They are deterministic local substitutes, test
   fixtures only — not production implementation, and they do not
   imply Rekor or any external service was production-tested.
   `rekor_mock.py` carries a one-line standalone path fix (stage
   root instead of `~/workspace`), verified with a fake HOME.
3. **`test_il2_pack_pipeline.py` — resolved by inlining the fixture.**
   The ~30-line synthetic two-profile scope fixture
   (cred-pharma-001 / cred-bank-001, default DENY) is inlined into
   `_rules()` in the staged copy, so the suite runs standalone
   without importing the prototype `test_il2_scope.py`. No live-tree
   rework was needed.

## Staged-copy divergences from the live tree

The staged files below differ from the live tree by design. Each is
recorded in the manifest (`MANIFEST.md`) with its live hash. Nothing
else in this tree differs from the live tree except the three
auditor-fix files (`il2_auditor.py`, `il2_fleet.py`,
`il2_auditor_trust_boundary.md`), which carry live hashes because the
sealed 320-file baseline predates the fix.

- `il2_sidecar_rs/src/lib.rs` — the `pub mod kernel;` line is removed
  and the doc comment no longer claims the kernel ships.
- `il2_sidecar_rs/Cargo.toml` — two comments no longer mention the kernel.
- `il2_sidecar_rs/README.md` — the kernel section is rewritten as
  dropped; the intro, panic, and dependency sentences no longer
  mention the kernel; the test-count line drops the kernel term.
- `il2_sidecar_rs/live-fixtures/s3_mock.py` — synthetic-mock header label.
- `il2_sidecar_rs/live-fixtures/rekor_mock.py` — synthetic-mock header
  label + standalone sys.path fix (stage root).
- `test_il2_containment.py` — section 14 is skipped with a clear notice
  when the proprietary Rust contraction files are absent; sections 1–13
  are still asserted. Cross-track K_MAX agreement is enforced in the
  full tree, where the test runs unguarded.
- `test_il2_pack_pipeline.py` — `_rules()` carries the inlined synthetic
  scope fixture instead of importing `test_il2_scope`.
- `test_il2_packaging.py` — the staged-copy skip when the -22 archive
  zip is absent (carried from the earlier stage).

## Appendix — technical detail

- **Hash chain.** Leaves are hashed as `SHA-256(0x00 || leaf bytes)`;
  internal nodes as `SHA-256(0x01 || left || right)`; the checkpoint
  root is the RFC 6962 Merkle tree head over the covered leaves.
  Replay recomputes the latest checkpoint's root from its covered
  leaves — that is the single-checkpoint root check that catches a
  tamper inside one checkpoint's range.
- **Canonical bytes.** Sorted keys, compact separators, trailing
  newline; floats rounded to 6 decimals. The browser verifier
  tokenizes raw JSON so integers and floats are preserved exactly.
- **Checkpoint signatures.** Ed25519 over the canonical bytes of the
  checkpoint minus its signature, under the key in force at its leaf
  count (last key rotation with seq below the leaf count, else the
  export's initial key). A checkpoint signed under a lost key fails
  closed — that is the system working, not a bug.
- **Witness receipts.** Rekor entries are DSSE envelopes (pure Ed25519
  over the DSSE pre-authentication encoding); the entry's payload hash
  must equal the SHA-256 of the rebuilt artifact. S3 receipts are
  object hashes; the witness is version-level write-once (see above).
- **Failure records.** `failure_id` is the SHA-256 of the canonical
  facts bytes under a domain separator — deterministic, never
  caller-supplied. Occurrence ids are separate UUIDs. Facts never
  mutate in place; diagnosis updates change only probable cause and
  confidence. The nine failure codes are frozen; denials are
  scope-gate leaves and gaps are failure records, not codes.
- **The containment bound (K_MAX, 0.888).** A tunable operational bound
  in (0, 1), never a derived constant. It can move; it never goes
  above 1.
- **Epsilons.** The governor's fixed boundary is 0.30; containment is
  adaptive, 0.80 widening to 2.50; the gossip baseline is 0.30. They
  threshold different distance functions and are never silently
  aligned across layers.
- **What "fail closed" means here.** On any integrity, authorization,
  sequence, or evidence-gap violation, verification refuses the
  bundle (exit 1) or refuses to load it at all (exit 2) — it never
  silently converts a bad bundle into a clean result. A crash without
  a classified result is an implementation defect, not a pass.
