<!--
Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
Intelligence (IL²). All rights reserved. Patent pending.
Licensed under the IL² Evaluation License v1.1 (see LICENSE).
Evaluation use only. No production use. No AI/ML training.
Commercial licensing: mysterysmaster16@gmail.com
-->

# Rekor entry kind: hashedrekord → DSSE

**Status: DRAFT design, NOT yet approved, NOT yet built.** Written 2026-11-27
while D1 is blocked on the entry-kind decision. On David's go-ahead, this
is the build plan. The hashedrekord path is dead (see §1); the DSSE path
is proven live (see §2).

## 1. Why hashedrekord is unworkable here

Rekor's hashedrekord `validate()` (`pkg/types/hashedrekord/v0.0.1/entry.go`)
requires:

- `x509.NewSignatureWithOpts(sig, options.WithED25519ph())` — the
  signature must be **Ed25519ph** (prehashed Ed25519), and
- `sigObj.Verify(nil, keyObj, options.WithDigest(decoded),
  options.WithCryptoSignerOpts(alg))` — the digest is the entry's data
  hash, and the Ed25519ph verifier only accepts **SHA-512**
  (`"SHA-256" not in [SHA-512]`).

Probes against staging Rekor (2026-11-27), all 400:

| probe | result |
|---|---|
| raw 32-byte key | `invalid public key: failure decoding PEM` |
| PEM key + pure sig over sha256 digest | `unsupported hash algorithm: "SHA-256" not in [SHA-512]` |
| PEM key + pure sig over sha512 digest / hex string / sha512(digest) | `failed to verify signature: ed25519: invalid signature` |

The node's checkpoint key lives in SoftHSM, which only does **pure**
Ed25519. It cannot make an Ed25519ph signature, and the raw key must
never leave the HSM. The only hashedrekord route would be a separate
software key plus new custody — more moving parts, for no benefit.

`rekord` is also out: staging Rekor returns `entry kind 'rekord' is not
enabled for submission on this server`.

## 2. Why DSSE works (proven live)

Live 201 from staging Rekor, 2026-11-27: probe UUID
`71d46696179fcd5d201d9dde2980c51f229118244f7cd035f3ebce82f1c7b5ce152e12e2e8b46211`,
logIndex 57094633. Entry saved at
`~/workspace/il2_staging_d1/evidence/dsse_probe_entry.json`.

The DSSE signature is **pure Ed25519 over the DSSE pre-authentication
encoding (PAE)** of the payload — exactly what the HSM key can sign
(`KeyStore::sign` takes arbitrary bytes). The public key is PEM-encoded
SPKI, base64. The payload is the artifact bytes; its SHA-256
(`payloadHash` in the entry) **is** the witness hash, so the receipt
shape and the chain link do not change.

Entry shape (proven by the probe):

```json
{
  "kind": "dsse",
  "apiVersion": "0.0.1",
  "spec": {
    "proposedContent": {
      "envelope": "{\"payloadType\": \"application/vnd.il2.witness+json\", \"payload\": \"<base64 artifact bytes>\", \"signatures\": [{\"keyid\": \"\", \"sig\": \"<base64 DSSE sig>\"}]}",
      "verifiers": ["<base64 of PEM SPKI public key>"]
    }
  }
}
```

PAE (byte-exact): `DSSEv1` + ` ` + len(payloadType) + ` ` + payloadType
+ ` ` + len(payload) + ` ` + payload, lengths decimal ASCII.
`payloadType` is the stable string `application/vnd.il2.witness+json`.

## 3. Code changes

### 3.1 Rust — `il2_sidecar_rs/src/witness.rs`

- New helper `ed25519_spki_pem_b64(raw_pubkey_b64) -> Result<String, String>`:
  base64-decode (expect 32 bytes) → DER SPKI
  (`30 2A 30 05 06 03 2B 65 70 03 21 00` + 32 key bytes) → base64 the
  DER, wrap at 64 columns → PEM block → base64 the PEM text. Hand-rolled,
  no new crates (same style as the existing base64/SigV4 code).
- New helper `dsse_pae(payload_type, payload) -> Vec<u8>` (byte-exact
  per §2).
- `build_rekor_body` → `build_dsse_body(artifact_json, dsse_sig_b64,
  pubkey_pem_b64) -> Value` producing the §2 shape.
- `backend_destination_and_body` gains the keystore + artifact bytes:
  for a Rekor backend it signs the PAE with `keystore.sign(pae)` (pure
  Ed25519, HSM path unchanged) and PEM-encodes the artifact's pubkey;
  for S3 it is unchanged. All three queue functions
  (`queue_witness_publication`, `queue_event_publication`,
  `queue_super_witness_publication`) flow through it, so one change
  covers checkpoint, event, and super rows. The artifact's own
  signature (over the canonical payload bytes) is untouched — the DSSE
  signature is a second signature from the same node key, over the PAE.
- The `witness_hash` (SHA-256 of the artifact canonical bytes) stays the
  chain link and the receipt's hash: DSSE `payloadHash` == witness_hash.
  No receipt, quorum, or export shape changes.

### 3.2 Rust tests — `witness.rs` test module + `outbox.rs:1312`

- Replace the hashedrekord assertions (kind, `spec.signature.content`
  == `"cHVi"`) with DSSE assertions: kind `dsse`, the envelope decodes,
  `payload` == the artifact bytes, the PAE signature verifies under the
  test key, `verifiers[0]` decodes to a PEM whose SPKI holds the key.
- New tests: the PEM helper (DER prefix + round-trip to the raw key,
  strict 32-byte validation, exact 64-column wrapping, `\n` newlines);
  the PAE helper (byte-exact against a fixed vector, **including a
  payload with multi-byte UTF-8 / non-ASCII binary bytes** so a
  byte-vs-character length bug cannot slip through — lengths are
  decimal ASCII of *byte* lengths).
- Remove the temporary `capture_client_hello_bytes` and
  `live_staging_rekor_get` diagnostic tests in `http_client.rs` in the
  same cut (their findings are recorded in the spec + MEMORY.md).

### 3.3 Python auditor — `il2_auditor.py::_verify_rekor_receipt` (~line 1024)

Keep the four checks, re-pointed at the DSSE shape. **Field-shape
fact (verified from the probe entry, logIndex 57094633): the *fetched*
entry body has NO envelope.** It carries `spec.envelopeHash`,
`spec.payloadHash` (`{algorithm: "sha256", value: <hex>}`), and
`spec.signatures[0]` (`{signature: <base64 DSSE sig>, verifier:
<base64 PEM>}`). The envelope exists only in the *submitted* request.
The auditor therefore reconstructs, never re-fetches, the envelope:

1. Fetch the entry by uuid (unchanged). Decode `body` (base64 JSON,
   unchanged).
2. Read `spec.payloadHash.value`, `spec.envelopeHash.value`, and
   `spec.signatures[0].signature` / `spec.signatures[0].verifier`.
   **Strict DER check on the verifier:** base64-decode the PEM, verify
   the SPKI wrapper byte-for-byte (`30 2A 30 05 06 03 2B 65 70 03 21 00`,
   total 44 bytes) and take the key as bytes[12:44] — never a blind
   `[-32:]` slice on an arbitrary buffer. Compare **raw decoded
   bytes**, not base64 strings. Check the verifier raw key ==
   `node_pubkey_b64` (decoded, byte-compared).
3. The artifact's signature comes from the **receipt**
   (`artifact_signature_b64`, §3.6) — the DSSE entry carries the
   DSSE signature, not the artifact's own signature, so a receipt
   without it fails closed. Rebuild the artifact canonical bytes
   from the export payload + that signature + the verifier key.
4. Check `payloadHash.value == sha256(artifact bytes)` and ==
   the receipt's `witness_hash` (payloadHash is sha256 of the
   artifact bytes, which is the witness hash by construction).
5. Verify the artifact's own signature over its canonical payload
   bytes under the node key (stronger than hashedrekord, where the
   artifact had to be rebuilt from the entry's fields).
6. Rebuild the PAE with the constant payloadType
   (`application/vnd.il2.witness+json`); verify the entry's DSSE
   signature (pure Ed25519 over the PAE) under the verifier key, via
   `il2_crypto.verify_signature` / pure25519.
7. **envelopeHash check (David's addition):** rebuild the envelope
   `{"payloadType", "payload", "signatures": [{"keyid": "", "sig"}]}`,
   serialize exactly as the sidecar does (serde_json: keys sorted,
   compact separators — the Rust golden pins the bytes), sha256, and
   compare to `spec.envelopeHash.value`.
8. Inclusion proof + logIndex checks — **CORRECTED 2026-11-27
   against live staging Rekor (was wrong in the first cut;
   the mock had hidden it).** Three facts, all verified live
   on the seq-4 entry (logIndex 57094971, proof logIndex
   25412559, STH treeSize 25412580):
   (a) Rekor's Merkle leaf is the RFC 6962 hash of the entry
   body, `SHA256(0x00 || body_bytes)` — NOT the payload hash.
   The proof verifies ONLY under that leaf (payloadHash,
   sha256(0x00||payloadHash), sha256(body_bytes) all fail).
   The auditor keeps the raw body_bytes and computes the leaf
   from them; the mock's `_leaf_hashes` does the same, and
   `dsse_test_helpers.make_dsse_entry` puts the true RFC 6962
   leaf at `index`.
   (b) The proof's logIndex is the leaf's position in the
   CURRENT tree; the entry's logIndex is the global index
   across the log's shards (57094971 = 31682412 prior-shard
   entries + 25412559). Requiring them equal false-fails.
   The proof is verified on its own terms (its logIndex,
   treeSize, rootHash); the entry logIndex == receipt
   log_index check is the one that ties the receipt to the
   entry.
   (c) GET-by-UUID returns a MAP `{uuid: entry}`; the auditor
   unwraps it after fetch (the mock's GET returns the map
   shape too — the old flat shape hid the bug).
   The proof is verified against the proof's OWN rootHash at
   the proof's treeSize — never against a separately fetched
   STH root: on a live log the tree grows between fetches
   (live: proof treeSize 25412799 vs STH 25412800), so that
   equality is a race, not a check. The sound remnant is
   STH treeSize >= proof treeSize. The receipt's
   `root_hash`/`tree_size` still not compared to the fetched proof —
   insert-time vs current-tree, per the existing comment. The proof
   shape is entry-type-agnostic (`verification.inclusionProof` with
   `checkpoint`, `hashes`, `logIndex`, `rootHash`, `treeSize`).

### 3.4 Mock Rekor — `il2_sidecar_rs/live-fixtures/rekor_mock.py`

- Kind `dsse` only — no dual-kind window (David's instruction):
  `hashedrekord` is removed from the mock in the same cut as the
  §3.5 fixtures, so the mock stays aligned with production/staging
  reality.
- **Canonicalize like real Rekor:** the mock must NOT store the raw
  request as the entry body. It builds the fetched shape —
  `spec.envelopeHash` (sha256 of the envelope JSON string bytes),
  `spec.payloadHash` (sha256 of the payload bytes), `spec.signatures`
  (`[{signature, verifier}]` from the envelope + verifiers) — because
  the real log returns that shape, not the envelope. A mock that
  returned the request would let the auditor verify against a shape
  production never serves.
- Leaf hash = `sha256(envelope payload bytes)` — still the witness hash,
  so the mock's RFC 6962 inclusion proofs and the auditor's path are
  unchanged. Dedup on (payloadHash, signature, verifier).
- The failure-injection flags (`IL2_REKOR_MOCK_FAIL_POSTS/GETS`) are
  untouched. The mock's docstring gains the DSSE note.

### 3.5 Python test fixtures

`hashedrekord` appears in `test_il2_certification_page.py`,
`test_il2_crypto_agility.py`, `test_il2_evidence.py`,
`test_il2_governance_witness.py`, `test_il2_live_cold.py`,
`test_il2_multi_witness.py`, `test_il2_replay.py`,
`test_il2_signed_reports.py`, `test_il2_super_checkpoints.py`,
`test_il2_trust_bundle.py`, `test_il2_witness.py`,
`test_il2_witness_production.py` (fixtures building hashedrekord
receipts/entries). Each fixture that builds a Rekor entry or receipt
moves to the DSSE shape; `live_run.py` has no direct hashedrekord
assertion. `outbox.rs:1312` (test fixture) moves with §3.2.
The fake entries are built by one shared helper,
`dsse_test_helpers.py::make_dsse_entry` (fetched shape) /
`make_dsse_request` (submission body), so the DSSE shape is pinned
in one place; every fake Rekor receipt carries
`artifact_signature_b64` (§3.6). **Ed448:** Rekor DSSE is
Ed25519-only (the auditor's DER check pins Ed25519 SPKI), so the
Ed448 witness test verifies through the S3 backend instead (the
object IS the artifact); a negative assertion pins the boundary —
an Ed448 key offered as a DSSE verifier fails closed. **CI:**
`test_il2_dsse_entry_kind.py` asserts no fixture, mock, auditor,
or Rust source submits `hashedrekord` (comment/history mentions
excluded) and covers the unwitnessed-skeleton skip (§3.6).

### 3.6 Receipt carries the artifact signature; unwitnessed skeletons disclosed

- **Receipt field (Rust, `outbox.rs`):** on a Rekor 201, the worker
  records `artifact_signature_b64` (from the row's `artifact_json`)
  in the per-backend receipt (checkpoint, event, and super rows).
  The DSSE entry does not carry the artifact's own signature, so
  without this field the auditor could not rebuild the artifact
  bytes for the payloadHash / PAE / envelopeHash checks (§3.3).
  A row without an artifact records null and the auditor fails
  that receipt closed rather than guessing. The S3 receipt is
  unchanged (the auditor fetches the artifact object directly).
- **Unwitnessed checkpoints (`audit_witness`):** a receipt that is
  an EMPTY skeleton (enqueued, nothing published — the outbox row
  DROPPED or still PENDING) is disclosed in `unwitnessed_seqs`
  and does not fail the step, the governance pattern: the step
  verifies claims that exist, it does not fail an audit for a
  publication still in flight or one the log refused. The
  export_warnings name the seq and the outbox row's last_error
  when it DROPPED. The chain check is unaffected: a later
  checkpoint's link skips an unwitnessed seq by construction
  (`latest_published_witness_hash` only returns hashes with a
  non-empty `successful_witnesses`), and the skeleton's hash
  stays in the published set for membership. The report carries
  `witness_unwitnessed_seqs` (field + Step 10 assignment +
  certificate scope sentence + report JSON), so the replay output
  names the unwitnessed seqs explicitly.

## 4. Spec + docs updates (same cut)

- `~/workspace/fleet_live_witness_spec.md`: the Rekor entry-kind section
  (hashedrekord → DSSE) with the §1 reason and the §2 live proof; D1's
  marked checkpoint moves to the next cut after the fix (seq 3 is
  unpublishable — its DROPPED row carries the hashedrekord body and
  there is no re-queue endpoint). D5 runbook section (`docs/runbooks.md`)
  gains the as-run DSSE note.
- `~/workspace/fleet_http_connect_proxy_spec.md`: correct the ALPN comment
  block in `http_client.rs` (it claims rustls-without-ALPN times out;
  the live Rust GET proved the transport fine with ALPN, and the POST
  failures were entry-format, not handshake).
- Threat model: the artifact bytes are uploaded to the Rekor log. This
  discloses nothing new (the hash is public, the content already goes
  to S3), recorded as such.

## 5. Verification (after the build)

1. `cargo test` (http_client + witness suites green, incl. the new
   PEM/PAE/DSSE tests); full `run_all.sh` green.
2. Release gate green (cargo + live + hostile) — required before the
   marked checkpoint is cut on the new code.
3. Restart the staging sidecar on the existing store
   (`~/workspace/il2_staging_d1/`); cut a new checkpoint (seq 4) via a
   chat + `POST /audit/checkpoint`. The seq-4 cut must not resurrect
   seq 3: the DROPPED seq-3 rows stay DROPPED (no re-queue endpoint),
   and the outbox drain covers only the new rows.
4. D1: outbox row dispatches → **201**, receipt (UUID + logIndex) in the
   store; fetch the Merkle inclusion proof + signed tree head from
   staging Rekor; verify the proof recomputes to the STH rootHash and
   matches the checkpoint digest; export the bundle; offline `--replay`
   green. **The export + replay evidence must clearly document seq 3
   as unwitnessed (DROPPED) while seq 4 is the marked D1 checkpoint**
   — the seq-3 400s + this spec are the record of why.
   Evidence under `~/workspace/il2_staging_d1/evidence/`.
5. Rekor D3 (same code path): forced error → bounded retries → restart
   persistence → re-drive → 201 → replay green.

## 6. Honest limits

- The artifact bytes are published to the transparency log. Already
  public-bound (hash public, content in S3); recorded, not hidden.
- The DSSE kind must be enabled on the target log. Staging: proven
  (201). Production Rekor: verify its enabled kinds before any
  production POST — production needs a separate explicit approval
  anyway, and the queued `IL2_WITNESS_PRODUCTION_APPROVED=1` flag gate
  is the enforcement point.
- A Rekor entry is not independently verifiable without the
  corresponding export artifact. The entry carries a hash and a
  signature over bytes the log does not store; without the export
  (payload + artifact signature) an auditor can check payloadHash
  against a claimed payload, but cannot verify the DSSE signature.
- The auditor still does NOT verify the log's signed tree head (SETH);
  verify it independently during D1 with the staging log's public key
  (pre-existing limit, unchanged by this switch).
- The seq-3 checkpoint stays unwitnessed in the export (its row is
  DROPPED, unfixable). The D1 evidence covers seq 4 as the marked
  checkpoint, with the seq-3 400s + this spec as the record of why.
