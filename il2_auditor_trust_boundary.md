<!--
Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
Intelligence (IL²). All rights reserved. Patent pending.
Licensed under the IL² Evaluation License v1.1 (see LICENSE).
Evaluation use only. No production use. No AI/ML training.
Commercial licensing: mysterysmaster16@gmail.com
-->

# IL² auditor trust boundary + pinned auditor hash

**Status: STANDING VERSION, published 2026-11-17 on David's
authorization ("Implement everything that you recommend"). Hashes
re-verified 2026-11-17 — all six pinned hashes and the two-keys
wrinkle match exactly. Nothing here changes any code.**

## The trust boundary, as corrected

The standalone Python auditor runs on the **verifier's** machine, not
the node's. The node operator does not control it — so an HSM-signed
checksum check that executes on a compromised auditor host proves
nothing: the check itself runs on the compromised machine.

What actually protects a certificate:

1. **This pin** — a verifier can confirm the auditor code they ran is
   exactly the code below, by hash, before trusting its verdict.
2. **Small, deterministic code** — the auditor is one entry point plus
   five local modules (see pin set); its spot-check seed is drawn fresh
   per audit and recorded on the certificate.
3. **Independent re-verification** — any third party can re-run the
   auditor from the ledger, the signed jurisdiction pack in force at
   decision time, and the public keys, and arrive at the same verdict.

A signed auditor container image is supply-chain hygiene (it stops a
tampered download), not tamper-proofing against a hostile auditor
host. Do not claim otherwise.

## Pinned hashes (SHA-256, re-computed 2026-11-22 after roadmap 9 D4 filtered export)

The auditor entry point and every local module it imports. Four files changed in this build and are re-pinned here (the
other four are unchanged from the 2026-11-22 D3 pin):
`il2_auditor.py` (roadmap 9 D4: filtered-package loading
(`_validate_filtered_package` — a filtered package carrying
another tenant's leaf, unreconciled counts, or proofs that do
not cover exactly the included leaves is unusable, not merely
failing); Step 18 `audit_filtered_export` — carried
consistency proofs against the signed heads, every included
leaf's RFC 6962 inclusion proof against its covering
checkpoint head, count reconciliation; `filtered_export`
check key + scope sentence stating plainly that a filtered
export is a partial view verified by inclusion proof, not a
full replay; filtered branches in `verify_epoch_chain` and
`spot_check`; true-seq naming in the grace walks and the
governance-witness, pack-pipeline and tenant-binding walkers
via `_leaf_seq`) and `il2_fleet.py` (roadmap 9 D4:
filtered-view state on the node — `filtered`,
`total_leaves`, `filtered_proofs`, `consistency_proofs` —
and a filtered-aware `inspect_leaf` that verifies membership
from the carried inclusion proof against the covering head
and resolves MARKED decision_seqs / override_ref by true
seq) and `il2_overrides.py` and `il2_attestations.py`
(roadmap 9 D4: `override_seqs` / `valid_by_seq` /
`attestation_seqs` name leaves by true seq, not position).
`il2_jurisdiction.py` is unchanged (pin `9a4f3c7b…` stands;
the D1/D2 operator-set equality fix in `register` stands
unchanged).
The auditor entry point and every local module it imports. Two files changed in this build and are re-pinned here (the
other six are unchanged from the 2026-11-22 D5 pin):
`il2_auditor.py` (roadmap 9 D3: Step 17 `audit_tenant_binding`
verifies session/tenant binding across the spine, `tenant_binding`
check key + scope sentence disclosing the claimed-identity hole
on the certificate) and `il2_fleet.py` (roadmap 9 D3:
`record_session_tenant_mismatch`, session/client_fp kwargs on
`record` / `record_scope_gate`, SESSION_TENANT_MISMATCH in
`inspect_leaf`'s system-leaf carve-out with a shape arm, and
client_fp/session_id shape checks in the fall-through and the
Rust-leaf branch). `il2_jurisdiction.py` is unchanged (pin
`9a4f3c7b…` stands; the D1/D2 operator-set equality fix in
`register` stands unchanged).
`il2_auditor.py` (roadmap 9 D5: Step 16 now verifies the
jurisdiction activation timeline per pack_id and evaluates each
leaf range against the jurisdiction pack in force;
`jurisdiction_packs` check key + scope sentence on the
certificate; the export carries `jurisdiction_pack_history` /
`jurisdiction_packs` and the live-cold compare pins them),
`il2_fleet.py` (roadmap 9 D5: `jurisdiction_pack_history` /
`jurisdiction_packs` on the node and `activate_jurisdiction_pack`,
a PACK_ACTIVATED leaf with kind="jurisdiction" that does not
move the scope gate), and `il2_jurisdiction.py` (roadmap 9 D5:
PackRegistry timelines are pack_id-aware -- `activations` are
4-tuples, `pack_at` / `packs_at` / `activation_fingerprint_at`
take an optional pack_id; the operator-set equality fix from
D1/D2 stands unchanged).
`il2_auditor.py` (roadmap 7: shared `audit_attestation_batches`
helper used by the evidence-bundle batch step and by the new
replay Step 15; the seq-disclosure direction corrected -- a
record above the node's last-seen seq is the anomaly, a record
at or below it is the normal counted case; `algorithm_id` field
honoured alongside `algorithm`; `attestation_batches` check key
+ scope sentence on the certificate) and `il2_fleet.py`
(roadmap 7: `ATTESTATION_BATCH` joins `inspect_leaf`'s
system-leaf carve-out with a shape arm -- the fourth copy of
the event list, caught by the anchoring suite before the gate).
The 2026-11-20 operator-authorization changes stand as recorded
below. For the record, that build changed `il2_auditor.py`
(Step 11 extension: multi-sig threshold, rotation/revocation
leaves, operator
disclosure on the certificate; `operator_threshold` /
`operator_snapshot` in the export; Step 12 governance-event
witness rebuild carries `operator_signatures_b64` and covers
`OPERATOR_KEY_ROTATED` / `OPERATOR_KEY_REVOKED` — the first
release-gate run caught the rebuild omitting the multi-sig list,
so every multi-sig membership leaf's witness receipt failed to
verify) and `il2_fleet.py` (signed
operator authorization: `operator_walk` / `operator_mutation_payload` /
`attach_operator_signatures` / `verify_operator_signatures`,
`record_operator_rotated` / `record_operator_revoked`, the
`operator_signers` multi-sig path on the membership recorders, and
the OPERATOR_KEY_* system-leaf checks in `inspect_leaf`).
`il2_overrides.py` is unchanged (pin `9b33fe64…` stands).

| File | SHA-256 |
|---|---|
| `il2_auditor.py` (the entry point) | `904d8e5c8262d29eefcd8c9bb394ed6eaa4f4fcd8f7605a353fce3baff94801f` |
| `il2_fleet.py` | `6013103cc3a691986d18820ec9ff489085306183d55331258980e26f08517eba` |
| `il2_jurisdiction.py` | `9a4f3c7b11e2785b62ae2f952a1120611a8b27fbfe2be0588bde27b98a174810` |
| `il2_attestations.py` | `0cf7e11b62a781addadcf7ba3f46675e1260a749d5963821f7dd52db7b72b5e7` |
| `il2_overrides.py` | `0adc2b004d9b0535fae8454f994844b0d8f8f01077ac67bb530affef9ffa3bbe` |
| `il2_crypto.py` (the algorithm dispatch) | `c9d43400224df67a5213fc8470f0ce72d05a8bfc9249c7eaaed91c3053375b39` |
| `il2_system/keys.py` (the `keys` copy the auditor imports) | `0c92f24d02c8ed767ed0f708b3db942cc1ca3d5ae80f773e25d97e870b18f822` |
| `il2_system/pure25519.py` (pure-Python Ed25519 fallback, Item 10) | `01730f8557e67b242b02b267f9194dd12650dad633c74718f5b395082dfd5703` |

### Verify

From `~/workspace`:

```
sha256sum il2_auditor.py il2_fleet.py il2_jurisdiction.py \
  il2_attestations.py il2_overrides.py il2_crypto.py il2_system/keys.py \
  il2_system/pure25519.py
```

Every line must match the table above. A single mismatch means the
auditor code is not the pinned version — do not trust its verdict
until the difference is explained and the pin is re-issued.

### One wrinkle, recorded honestly

There are **two** `keys.py` copies in the tree and they differ:

- `il2_system/keys.py` — `0c92f24d…` — the one the auditor actually
  imports (`il2_auditor.py` puts `il2_system` on `sys.path`).
- `il2_platform/keys.py` — `49668a5fe1be7aaa1c66b744379ae0db473311d798cd60006b9dc6f18f9b4594` — NOT the auditor's copy.

The pin names the auditor's copy explicitly. If the two copies are
ever unified, re-pin and note it.

## What the pin does not cover

- The Python interpreter version, the standard library, or the OS —
  a verifier should note those alongside the pin when publishing a
  certificate.
- The Rust sidecar — a separate artifact with its own release
  binaries and test counts (cargo 206/206 as of 2026-11-18, the
  release-gate build).
- The jurisdiction packs — signed separately; the auditor evaluates
  the pack in force at decision time.
- TSA trust anchors — caller-supplied, verified separately.

## What the pin does not prove

- That the auditor code is **correct** — only that it is this code.
  Correctness is the test suites' job (41 Python root suites as of
  2026-11-18, including `test_il2_standalone_verifier.py`).
- That the recorded values are **true** — a certificate proves ledger
  integrity and recorded-parameter compliance, not the truth of the
  recorded values.
- That a defect is **absent** — spot-checks are probabilistic (a
  sample of 300 catches a 1% defect rate with probability 0.951).

## Re-pin rule

Any change to a pinned file invalidates the pin. Re-pin by recomputing
the hashes, dating the new pin, and recording what changed — never by
silently editing a hash in place.

## Decisions (resolved 2026-11-17)

1. **Publish this pin as the standing auditor version?** YES —
   published on David's authorization to implement all
   recommendations. It is a factual record of code stable since
   Nov 9–10, and the last item from the tamper-proofing review.
2. **Where should the pin live?** This note + the explainer's
   status notes, which already carry the short form.
3. **Signed auditor container as well?** Not now. Supply-chain
   hygiene only — worth doing when the auditor is distributed,
   not a substitute for the pin.
