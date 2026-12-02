<!--
Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
Intelligence (IL²). All rights reserved. Patent pending.
Licensed under the IL² Evaluation License v1.1 (see LICENSE).
Evaluation use only. No production use. No AI/ML training.
Commercial licensing: mysterysmaster16@gmail.com
-->

# Signed audit reports + provenance graph

Status: **APPROVED / BUILT (2026-11-18)** — cargo 206/206, 40 Python
suites green, live 179/179 (run 19). Spec as written, with the
as-built record below.

## The auditor's question

"When an auditor says PASS, what exactly did they check — and
can I verify their statement without trusting their machine?"
Today the answer is partial: a passing audit issues a signed
certificate, but the certificate carries no timestamp, no
auditor version, and no per-checkpoint evidence list; a failing
audit issues nothing at all, so a failure leaves no signed
record; and there is no map of how the evidence links
together — which checkpoint a TSA token anchors, which Rekor
entry a witness receipt points at, which peers attested a
revocation.

## Model

Two pieces, one signed document:

1. **The signed audit report** wraps the certificate. It adds
   `issued_at_unix`, `auditor_version`, a `verified` summary
   (which checkpoints, TSA tokens, witnesses, and events the
   audit actually verified), the provenance graph, and its own
   signature. The certificate itself does not change: it stays
   deterministic (no wall-clock), and the report's determinism
   is conditional on `issued_at_unix` (see below).
2. **The provenance graph** is a map, not a verifier: nodes for
   checkpoints, TSA tokens, witness receipts, Rekor entries,
   S3 objects, governance events, attestations, peers,
   quarantine manifests, and the membership snapshot; edges
   for anchored_by / witnessed_by / recorded_in / covers /
   attested_by / by. The auditor verifies the signatures; the
   graph shows what was verified and how it links.

## The report (Python, il2_auditor.py)

```json
{
  "report_version": 1,
  "issued_at_unix": 1794999999,
  "auditor_version": "sha256:<hex of il2_auditor.py as loaded>",
  "auditor_pubkey_b64": "...",
  "algorithm_id": "ed25519",
  "node_id": "node-00",
  "passed": true,
  "checks": {"epoch_trust": "pass", "...": "..."},
  "failures": [],
  "certificate": { "...": "..." },
  "verified": {
    "checkpoints": [{"seq": 1, "leaf_count": 4, "root_hex": "..."}],
    "tsa": {"mode": "single|multi|none", "coverage": "1/1",
            "verified_seqs": [1, 2, 3]},
    "witnesses": {"required": 2, "verified_seqs": [1, 2],
                  "quorum_seqs": [1, 2]},
    "events": {"witnessed_seqs": [72], "unwitnessed_seqs": []},
    "quorum_view": "match|absent|..."
  },
  "provenance": { "nodes": [...], "edges": [...] },
  "signature_b64": "..."
}
```

Rules:

- **The report is issued pass or fail.** A failing audit gets
  a signed report with `certificate: null` and the failures
  listed. A signed record of a failure is evidence too — that
  is the point ("auditors produce evidence too"). The
  certificate still exists only on pass (unchanged).
- **`auditor_version` is the code hash, not a marketing
  number.** `sha256:` + the hex of `il2_auditor.py` as loaded,
  computed at report time from `__file__` ("unknown" if
  unreadable). A verifier recomputes `sha256sum` and compares
  it with the published pin. It changes with every edit to
  the file — that is the point.
- **`issued_at_unix`**: live audit = wall clock now; cold
  replay = the package's `exported_at_unix` (so a replay is
  byte-identical given package + auditor key); explicit
  override via param/CLI flag. A report's determinism is
  conditional on its issued_at; the certificate inside stays
  unconditionally deterministic.
- **Signing dispatches on the auditor key length** (Item 8's
  rule): 32 bytes → ed25519, 57 → ed448, via
  `il2_crypto.sign_with`; `algorithm_id` rides in the signed
  body. The report signature covers every field except
  itself (canonical bytes, sorted keys + trailing newline).
- **Verification is standalone**: `verify_signed_report(
  report, auditor_pubkey) -> (bool, reasons)`. It checks the
  report signature (dispatch on `report["algorithm_id"]`),
  the embedded certificate via `verify_certificate` when
  present (absent iff `passed` is False — a present
  certificate on a failed report, or a missing one on a
  passed report, fails), and that the report's summary fields
  (`node_id`, `passed`, `checks`) match the certificate.
  It does NOT re-run the audit — it verifies the auditor's
  signed statement about the audit.
- **Certificate signing dispatches too** (small fix, same
  rule): `_issue_certificate` currently hardcodes
  `Ed25519Signer`. It signs via `il2_crypto.sign_with` with
  the algorithm from the auditor key length and sets
  `cert.algorithm_id` accordingly. The Ed25519 path produces
  byte-identical signatures (sign_with(ed25519) is
  Ed25519Signer.sign), so no golden changes. Without this,
  an Ed448 auditor key would break certificate issuance.

## The verified summary (what the audit already knows)

No new verification work: the summary is collected from the
audit as it runs.

- `checkpoints`: from `node.checkpoints` in cut order,
  seq = position + 1 (the same numbering the export package
  and witness receipts use), with `leaf_count` and `root_hex`
  (base64 root decoded).
- `tsa`: `verify_time_anchor` records
  `self.time_anchor_verified_seqs` (new; set in both the
  single- and multi-TSA paths as each checkpoint verifies).
  `mode` is "single" / "multi" / "none" (no TSA configured);
  `coverage` is the existing `time_anchor_coverage`.
- `witnesses` / `events`: the report's existing
  `witness_verified_seqs`, `witness_quorum_seqs`,
  `witness_required`, `governance_witnessed_seqs`,
  `governance_unwitnessed_seqs`.
- `quorum_view`: the report's existing field.

## The provenance graph

`build_provenance_graph(data)` takes a normalized dict — the
export package shape: `node_id`, `checkpoints` (cut order),
`tsa_tokens_by_seq`, `witness_receipts`, `witness_entries`,
`witness_s3_objects`, `event_receipts`, `event_entries`,
`quarantine_manifests`, `leaves`, `attestation_records`,
`membership`. A live audit builds the same dict from the node
+ the audit's inputs (receipts, manifests, records as
supplied); attestation nodes appear only when records are
supplied.

Nodes: `{id, kind, label, leaf_count?, root_hex?, status?}`.
`status` is "verified" / "unwitnessed" / "unverified" where
the audit knows it, else absent (the graph is a map; the
report's `verified` section is the verification record).

| kind | id | notes |
|---|---|---|
| checkpoint | `checkpoint:<seq>` | leaf_count + root_hex |
| tsa_token | `tsa:<seq>:<i>` | i = token index in the seq's list |
| witness_receipt | `witness:<seq>` | checkpoint receipts; event receipts ride on the event node |
| rekor_entry | `rekor:<uuid>` | from witness_entries / event_entries |
| s3_object | `s3:<sha256-16-of-url>` | from witness_s3_objects |
| governance_event | `event:<EVENT>:<leaf_seq>` | from the leaves |
| attestation | `attestation:<attester8>:<suspect8>:<seq>` | from attestation_records; seq is the record's seq when known, else the revocation leaf's seq |
| peer | `peer:<node_id_hex>` | attesters (and the revocation suspect, when named) |
| quarantine_manifest | `manifest:<quarantine_leaf_seq>` | |
| membership | `membership:<leaf_count>` | the export's snapshot, one node |

Edges: `{from, to, kind}`.

| kind | from → to |
|---|---|
| anchored_by | checkpoint → tsa_token |
| witnessed_by | checkpoint → witness_receipt; governance_event → witness_receipt |
| recorded_in | witness_receipt → rekor_entry; witness_receipt → s3_object |
| covers | checkpoint → governance_event (leaf_seq < leaf_count); checkpoint → quarantine_manifest; checkpoint → membership (the last checkpoint) |
| attested_by | governance_event (QUORUM_REVOCATION) → attestation |
| by | attestation → peer (the attester) |

`verify_provenance_graph(graph, data) -> (bool, failures)` is
structural: node ids unique; every edge endpoint exists;
every checkpoint with tokens has its anchored_by edges; every
receipted checkpoint/event has its witnessed_by + recorded_in
edges; every revocation event with records has attested_by
edges. It does not re-verify signatures.

The signed report embeds the graph under `provenance`.

## Rust: GET /audit/provenance

Same node/edge shape, built from the store: all checkpoints
(seq, head), TSA tokens + witness receipts from
`checkpoint_receipts`, event receipts from `event_receipts`,
manifests from `all_quarantines()`, attestation records from
`all_attestations()`, the membership snapshot from the spine
walk at the current leaf count. No export cut, no new tables.
Route arm exact `"/audit/provenance"`.

Cross-track check (live run): export a package, build the
Python graph from it, GET the Rust graph immediately after,
and compare node/edge id sets. They must match: the export
cuts a checkpoint first and the driver records nothing
between the export and the GET.

## CLI + API

- `Auditor.signed_report(report, issued_at=None,
  provenance=None) -> dict`: builds + signs the report with
  the auditor's key.
- `verify_signed_report(report, auditor_pubkey) ->
  (bool, List[str])`: standalone.
- `replay_signed_report(package_path, priv, pub,
  sample_size=300, genesis=None, issued_at=None) ->
  (AuditReport, signed_report_dict)`: replay + graph from the
  package + sign. `replay_audit_package` is untouched.
- CLI: `il2_auditor.py --replay pkg.json --report out.json
  [--issued-at N]` writes the signed report JSON and prints
  its sha256 + issued_at + auditor_version. Exit codes
  unchanged (0 PASS, 1 FAIL, 2 unusable).

## Test plan

- New `test_il2_signed_reports.py`: (1) report shape +
  standalone verification; tamper any signed field (issued_at,
  passed, checks, certificate scope, provenance node) →
  verify fails; (2) failing audit yields a signed report with
  certificate null and the failures listed; (3) determinism:
  same package + key + issued_at → byte-identical reports;
  different issued_at → different signature, identical
  certificate; (4) auditor_version == sha256 of the file on
  disk; (5) Ed448 auditor key: report + certificate verify
  under Ed448; (6) provenance graph from a package: node/edge
  sets complete, verify passes; drop an edge / a node →
  verify fails; a checkpoint with no witness receipt has no
  witnessed_by edge; (7) a report whose summary disagrees
  with its certificate fails verification.
- `run_all.sh` green; the checks dict does NOT change shape
  (no new check key); certificate bytes for Ed25519 auditors
  are unchanged.
- Live run: GET /audit/provenance shape + counts; Python
  graph from the export package == Rust graph (id sets); a
  cold replay of the export + signed report verifies
  standalone. README count updated.
- The auditor trust-boundary pin: `il2_auditor.py` ONLY
  re-pins (the graph + report live there; `il2_fleet.py`
  does not change in this item).

## Honest limits

- A signed report proves the auditor *said* this, under
  their key, at the stated time. It does not prove the
  auditor ran the right code — that is the pin's job
  (`auditor_version` names the code; the verifier must
  compare it with the published pin) — and it does not prove
  the recorded values were true when recorded.
- `issued_at_unix` in a live report is the auditor host's
  wall clock, not TSA time. Only the TSA tokens inside the
  evidence bind anything to independent time.
- The graph is a map of the evidence the auditor was given.
  A package that omits a receipt yields a graph without
  that edge — the omission is visible (the checkpoint has no
  witnessed_by edge), not hidden, but the graph alone cannot
  tell omission from "never witnessed".
- The Rust endpoint serves the graph for the CURRENT store;
  it is a live view, not a historical record — a later
  checkpoint changes it. The signed report is the durable
  artifact; the endpoint is the operator's window onto it.
- `verify_signed_report` does not re-run the audit. A
  verifier who wants independent assurance replays the
  package with their own auditor (Item 3) and compares
  verdicts.

## Follow-ups (not this item)

- Super-checkpoints (Priority 4 item 9).
- Publishing signed reports to a witness backend (the
  report is itself a signed artifact — the natural next
  witness payload after checkpoints and events).
- An auditor-identity registry: named auditor keys with
  revocation, so a report's `auditor_pubkey_b64` resolves to
  a named party instead of a bare key.

## As-built record (2026-11-18)

- The certificate-signing dispatch changed one behavior the
  spec did not spell out: `_issue_certificate` now resolves
  the algorithm from the auditor key length via
  `il2_crypto.algorithm_for_key_length` and raises ValueError
  on an unknown length. Ed25519 output is byte-identical.
- `build_provenance_graph` takes an explicit `epoch_trust`
  argument (the report's `checks["epoch_trust"]`) for the
  checkpoint node status; the `verified` dict itself carries
  no epoch-trust field. A checkpoint node is "verified" only
  when the caller supplies it.
- Witness-receipt node ids: checkpoint receipts are
  `witness:<seq>`; event receipts are
  `witness:event:<EVENT>:<leaf_seq>` (the spec's table said
  `witness:<seq>` for the checkpoint case only; the event
  form is new).
- The replay was refactored, not extended in place:
  `_replay_audit` returns `(report, auditor, pkg)`;
  `replay_audit_package` delegates to it and is unchanged
  for callers; `replay_signed_report` is the new signed path.
- `verify_time_anchor` records a seq when its token verifies,
  even when the chain then fails on a backwards-time token:
  the token is genuine, the chain is broken, and the failure
  is listed in the audit's failures.
- The Python package builder carries no `membership` key (only
  the Rust export does); the graph omits the membership node
  for such packages. The test sets the key the way the export
  would.
- Rust: `build_provenance_graph` is read-only (no checkpoint
  cut, no Rekor/S3 fetches) and GET /audit/provenance serves
  it. The Rust test wires the commit hook manually, as the
  other forced-checkpoint tests do — `start_sidecar_with_
  drivers()` does not wire it.
