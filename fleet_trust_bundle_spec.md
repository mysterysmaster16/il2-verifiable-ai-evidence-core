<!--
Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
Intelligence (IL²). All rights reserved. Patent pending.
Licensed under the IL² Evaluation License v1.1 (see LICENSE).
Evaluation use only. No production use. No AI/ML training.
Commercial licensing: mysterysmaster16@gmail.com
-->

# Trust bundle packaging (fleet)

Status: APPROVED/BUILT (2026-11-20) — David's go-ahead 2026-11-20
03:05 EST, sequence: live-vs-cold, certification page, then
the trust bundle (pulled forward from roadmap item 8, since
the certification page is for third-party verifiers who need
zero out-of-band config). "Do those things and Test everything.
Use your better judgment if you need to take initiative."

## Problem

A third-party verifier holding only the export package and the
auditor code still needs out-of-band material to check the
evidence:

- The per-checkpoint evidence bundle (`GET /audit/evidence`)
  does not carry the TSA certificate(s), so
  `verify_evidence_bundle` needs a caller-supplied
  `tsa_cert_der` (live_run reads it from
  `/tmp/il2_tsa/tsa_cert.der`), and it does not carry the
  Rekor entries / S3 objects, so it needs caller-supplied
  fetchers (default: the live network, sigstore for Rekor).
  A bundle cannot be verified from its own contents.
- The export package carries the TSA cert DERs, but only
  under the `tsa.pubkey_b64` / `pubkeys_b64` fields, and
  only in single mode from the Rust sidecar — even when the
  sidecar stamped two tokens (primary + fallback). The
  replay's time-anchor step verifies only the head's
  primary token; the fallback token's CMS signature is
  never checked against a cert.
- The auditor pins (the 8 sha256 hashes in
  `il2_auditor_trust_boundary.md`) live only in that doc.
  The signed report carries `auditor_version()` — the
  self-hash of `il2_auditor.py` alone. A verifier wanting
  to confirm the whole auditor matches the released
  version must fetch the doc out-of-band.
- The witness keys are scattered across five
  differently-shaped fields (`node_public_key_b64`,
  `membership`, `attester_pubkeys_b64`,
  `officer_pubkeys_b64`, `operator_pubkeys_b64`).

The bundle packages all of it in the export (and, for the
per-checkpoint case, in the evidence bundle), so the
verifier's out-of-band needs shrink to three named roots
(B10). It does not eliminate trust roots — nothing can —
and node-asserted material stays node-asserted (see
Honest limits).

## Naming convention, recorded (do not "fix")

In this codebase "pubkey" for an RFC 3161 TSA means the
trust anchor, which is the TSA certificate DER — not a raw
Ed25519 public key. `Rfc3161TsaClient.pubkey` is
`tsa_cert_der`; `verify_rfc3161_token(token,
tsa_cert_der, ...)` verifies the CMS signature "against
the caller's cert"; the fleet carries the cert DER as its
per-slot "pubkey". The Python builder and the Rust export
agree on this: `tsa.pubkey_b64` / `pubkeys_b64` hold b64
cert DERs. The bundle adds the certs under their honest
name (`tsa_certs_b64`) and leaves the old fields alone
for compatibility.

## Decisions

- **B1 — additive, v1 stays v1.** The export gains a
  top-level `trust_bundle` object. Old packages without
  it still replay; the replay discloses "no trust bundle"
  in the certificate scope rather than failing.
- **B2 — TSA certs under their honest name.**
  `trust_bundle.tsa_certs_b64`: list of DER certs, one
  per TSA authority, in the same order as
  `tsa.pubkeys_b64`. Each entry also carries its SHA-256
  fingerprint (`sha256_hex`) and its authority name.
  Rust reads the cert(s) from `IL2_TSA_CERT_PATH` (+
  `IL2_TSA_SECONDARY_CERT_PATH`, B5) at export time,
  best-effort: unreadable/missing → the bundle records
  the gap in `export_warnings`, never fails the export.
  Python takes them from `fleet.tsa_pubkey` /
  `fleet.multi_tsa_pubkeys` (already cert DERs).
- **B3 — the signed head is UNCHANGED.** The head keeps
  `timestamp_token` (primary) only; the pinned head
  format does not change. Instead the replay's
  time-anchor step also verifies the receipt tokens
  (`tsa_tokens_by_seq`) against the bundle's certs:
  each receipt token must verify under a distinct
  authority, positional by slot, with the tsa config's
  threshold (multi) or under the one cert (single).
  The receipt tokens are committed by the witness
  artifact (its payload includes them, it is node-signed
  and published), so a swapped receipt token fails
  either the artifact check or this check.
- **B4 — Rust export emits multi-mode when dual
  stamping.** When the sidecar is configured with a
  secondary TSA URI, `tsa` becomes `{"mode": "multi",
  "pubkeys_b64": [cert1, cert2], "threshold": 1,
  "names": ["primary", "secondary"], "max_time_spread":
  300}`. Threshold 1 is the FailoverClient's contract
  (at-least-one-valid advances the cut). Single-URI
  sidecars keep single mode. The replay's multi path
  (`verify_checkpoint_anchors`, positional slots) then
  verifies the head's primary token AND the receipt
  tokens against distinct authorities.
- **B5 — second cert path.** New optional env
  `IL2_TSA_SECONDARY_CERT_PATH`, threaded through
  `open_tsa_client` as a per-authority cert (the
  primary and secondary `Rfc3161Client`s take their own
  cert). Unset → both authorities share the primary
  cert (current behavior; honest for the live env, where
  one mock TSA stands in for both authorities).
- **B6 — auditor pins in the bundle.**
  `trust_bundle.auditor_pins`: `{file: "sha256:<hex>"}`,
  the 8 pinned files, plus `pins_source`. Python
  (`build_audit_package`) computes them live from the
  auditor files as loaded (new `auditor_pins()` helper,
  same self-hash idea as `auditor_version()`),
  `pins_source: "auditor-self-hash"`. Rust reads an
  operator-provisioned JSON file at
  `IL2_AUDITOR_PINS_PATH`, `pins_source:
  "operator-provisioned"`; absent/unparseable → null +
  export warning, never fail the export. The live env
  generates the pins file from the workspace before
  starting the sidecar.
- **B7 — bundle pins vs live pins: disclose, don't
  fail.** The auditor computes its own 8 pins live and
  puts them in the signed report (`auditor_pins`). The
  replay compares them with the bundle's pins and
  discloses a mismatch in the report and the
  certificate scope. A mismatch does not fail the
  audit: the pins are provenance about which auditor
  version the evidence was produced against, and the
  verifier's real check is recomputing the hashes of
  the auditor code they actually ran against the
  trust-boundary doc they trust.
- **B8 — evidence bundle verifies from its own
  contents.** `GET /audit/evidence` gains the same
  `trust_bundle` plus `witness_entries` (Rekor entries
  by uuid, for its checkpoint) and `witness_s3_objects`
  (by URL, b64, for its checkpoint), fetched
  best-effort at bundle time like the export (gaps
  disclosed, never retried). `verify_evidence_bundle`
  defaults to reading entries/objects/certs from the
  bundle: no fetcher and no caller cert needed. An
  explicitly passed fetcher or cert overrides the
  bundle's; a caller-supplied cert that is NOT in the
  bundle's cert set fails (the bundle claims its certs
  are complete — two different anchors cannot both be
  right). A bundle without entries/objects fails the
  witness check rather than going to the live network,
  matching the export replay's fail-closed stance.
- **B9 — witness pubkeys, normalized.**
  `trust_bundle.witness_pubkeys`: `{"node":
  <node_public_key_b64>, "members": {node_id_hex:
  {public_key_b64, public_key_sha256}}, "attesters":
  {fingerprint_hex: {pubkey_b64, role}}}` — the keys
  the witness checks consume (artifact signer, fleet
  members, attesters), in one place. The suite asserts
  they equal the export's scattered fields (no drift).
  The evidence bundle carries the same shape scoped to
  its checkpoint's membership walk.
- **B10 — remaining roots, named in the bundle.**
  `trust_bundle.trust_roots`: `["genesis: the verifier
  supplies their trusted genesis copy (the package's
  genesis is compared, never trusted)", "tsa-chain: the
  verifier's trust store validates the TSA cert chain
  (the bundle carries the certs, not the root)",
  "auditor-code: the verifier chooses the auditor code
  they run and recomputes its hashes against the
  trust-boundary doc"]`. The bundle reduces
  out-of-band fetches to these three named roots.
- **B11 — certification page renders the bundle.**
  New section: TSA certs by authority (fingerprint,
  subject/issuer/validity when parseable by the
  auditor's `cryptography` lib), witness pubkey counts
  by role, auditor pins with bundle-vs-live match, and
  the remaining-roots box. The verify instructions drop
  the out-of-band pin fetch and name the three roots
  instead.

## Non-goals

- No genesis anchoring ceremony (quorum-signed genesis
  manifest is a separate item); the bundle does not
  change the genesis rule.
- No Rekor SET verification: the auditor checks the
  entry signature, the inclusion proof and the log
  index, not the SET; no Rekor log pubkey is needed
  and none is added.
- No signed S3 FETCH on the auditor side (item 8's
  other remainder, separate item); the bundle carries
  the S3 objects so the check does not fetch at all.
- No chain validation against the EU Trusted List or
  any root store: the verifier's trust store does that;
  the bundle carries the certs, not the root.
- No Rust X.509 field parsing: the Rust side emits
  cert DERs + SHA-256 fingerprints only. Subject /
  issuer / validity are rendered by the Python auditor
  and the page generator, which have `cryptography`.

## Test plan

- New suite `test_il2_trust_bundle.py`: bundle shape +
  shape-check (old package without a bundle still
  replays, disclosed); certs match the tokens' signers
  (primary + fallback verify under distinct slots);
  multi-mode emission from the Rust export; evidence
  bundle verifies with no fetchers and no caller cert;
  caller-cert mismatch fails; pins match the
  trust-boundary doc and the auditor's live self-hash;
  bundle pins vs live pins mismatch disclosed, not
  failed; witness pubkeys equal the scattered fields;
  page renders the bundle section.
- Live checks in `live_run.py`: the export carries a
  trust bundle with two certs (the shared mock cert
  twice — same mock TSA stands in for both
  authorities, disclosed); the evidence bundle verifies
  with no fetchers and no caller cert; the page renders
  the bundle section.
- Full gate: cargo, Python suites, live, hostile.

## Honest limits

- Node-asserted material stays node-asserted: the
  bundle is the exporter's claim about which certs,
  keys and pins apply. The verifier's independent
  checks are the CMS signatures (against the bundled
  certs), the witness inclusion proofs, and their own
  recomputation of the auditor hashes. A node that
  lies about the bundle is caught only where a check
  crosses it against something the node does not
  control (the TSA's signature, the Rekor log, the
  trust-boundary doc).
- The bundle does not make the quorum view signed or
  the genesis trusted; those limits stand.
- In the live env both TSA authorities share one mock
  cert; the bundle says so (both slots carry the same
  fingerprint). Production dual-TSA needs two distinct
  certs via B5, or the second token cannot verify.

## As built (2026-11-20)

- Suite `test_il2_trust_bundle.py`, 15 sections, all
  passing; run_all green (45 suites). Gate green
  (cargo 212/212, live 201/201, hostile 18/18): the
  live export carries the bundle (multi-mode, 2 certs,
  8 pins, node + 3 member keys, 3 roots) and the
  evidence bundle verifies with no cert and no
  fetchers; the cold replay passes with the receipt
  tokens verified and the live-vs-cold verdict is
  match with byte-identical certificates.
- Two fixes the suite forced: (a) `verify_evidence_bundle`
  passes a placeholder Rekor base `"bundle"` when the
  bundle is self-contained — the base is only used to
  build the URL the bundle fetcher extracts the uuid
  from, so no live log is consulted; a bundle with a
  trust_bundle but no entries refuses the live fetch
  (fail-closed). (b) The auditor pin was re-issued
  twice in one day: `15bbbcdc…` -> `1be59b2a…` after
  the bundle code, then `f4f8ee34…` after the
  placeholder-base edit — the §13 check (doc pins vs
  live hashes) caught the second staleness before the
  gate ran. Rule stands: recompute pins after the
  final edit, never before.
- Live: the main sidecar is already dual-TSA (both
  URIs -> the same mock), so the live export emits
  multi-mode with the same cert in both slots; the
  pins file is generated by live_run.py from the
  workspace files and read by the sidecar at export
  time (IL2_AUDITOR_PINS_PATH). The evidence bundle
  verifies with no cert and no fetchers.
- Shape note (caught by the first gate run, which
  failed on a live check written against the wrong
  shape): `tsa_certs_b64` is a LIST of entries
  `{authority, cert_der_b64, sha256_hex}`, not a
  name->b64 map; `trust_roots` is three full-sentence
  strings prefixed `genesis:`, `tsa-chain:`,
  `auditor-code:`, not short names. Both languages
  build exactly this shape.
- Real bug the second gate run caught: the receipt
  tokens the Rust sidecar stores are the
  FailoverClient's per-authority records
  (`authority_url`, `token_der_b64`, `serial_hex`,
  `gen_time_unix`, `is_fallback`) -- no `kind`, no
  `node_id`, no `leaf_count` -- but the anchor step
  and the super-token multi branch demanded node/leaf
  agreement from them, so every live receipt and
  super token failed and the cold replay failed. Fix
  (auditor only): the fields are demanded only when
  the token carries them; what still binds a
  field-less token to its checkpoint is the DER
  imprint (must equal the root) and the CMS signature
  (must verify under the authority's cert). The
  super branch also dispatches on `token_der_b64`
  presence now (a kind-less RFC 3161 token went to
  the mock verifier) and reads `gen_time_unix` as a
  time fallback. Regression test §15 (Rust-shaped
  receipt + super tokens, minted by the openssl TSA
  scaffolding). The auditor pin was re-issued a
  third time in this cut (`2544cbe9…`) for this fix.
