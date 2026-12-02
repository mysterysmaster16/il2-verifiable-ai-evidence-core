<!--
Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
Intelligence (IL²). All rights reserved. Patent pending.
Licensed under the IL² Evaluation License v1.1 (see LICENSE).
Evaluation use only. No production use. No AI/ML training.
Commercial licensing: mysterysmaster16@gmail.com
-->

# IL² production sidecar (Rust) — hardening track

The production sidecar, in three explicit layers. Nothing here is
a mock of the governance logic: the config layer is real, and the
HTTP proxy is the governance path (not a half-built stub). The
contraction kernel is proprietary and is not part of this core.

## Layer 1 — Build profile (`Cargo.toml`)

Release: `opt-level = 3`, LTO, single codegen unit, stripped,
`panic = "abort"`. A panic in the governance path must fail the
process, not unwind past a ledger commit; the abort is the backstop.

No dependencies: the config layer is std-only by design.

## Layer 2 — Target platform bindings (`build.rs`, `config.rs`)

- Primary: `x86_64-unknown-linux-gnu` (cloud / bare-metal / enclave).
- Secondary: `aarch64-unknown-linux-gnu` (ARM edge / Graviton).
- `build.rs` captures the compile target triple into the binary
  (`IL2_BUILD_TARGET`). `IL2_TARGET_PLATFORM`, if set, must EQUAL
  it: the target is a build fact, not a runtime claim, so an
  operator cannot re-label the binary's platform to dodge the
  production interlock.

Build:

```sh
cargo build --release                                  # host target
cargo build --release --target x86_64-unknown-linux-gnu
cargo build --release --target aarch64-unknown-linux-gnu  # needs the target stdlib
```

Toolchain needed: cargo/rustc 1.75+ (this VM: apt `cargo` plus
rustup 1.75.0). For the aarch64 target also `rustup target add
aarch64-unknown-linux-gnu` and the cross linker
(`apt install gcc-aarch64-linux-gnu`); `.cargo/config.toml` points
cargo at it. Both targets verified building in this VM on
2026-11-09. Note: the crate now pins `channel = "stable"` in
`rust-toolchain.toml` (rustc 1.99.1 here), so the aarch64 target
must be installed for the *stable* toolchain, not only for
1.75.0. Release sizes after the proxy landed (bundled SQLite +
crypto): x86_64 2.75 MB, aarch64 2.51 MB, both stripped.

## Layer 3 — Runtime parameters (`src/config.rs`)

Strict `IL2_*` namespaces, no synonyms, no silent defaults for
custody or time:

| Variable | Values |
|---|---|
| `IL2_CUSTODY_PROVIDER` (required) | `pkcs11` \| `aws_kms` \| `vault_transit` \| `dev_software_keystore_insecure` |
| `IL2_HSM_MODULE_PATH` | absolute `.so` path (pkcs11) |
| `IL2_HSM_SLOT_LABEL` | e.g. `il2_production_slot_01` (pkcs11) |
| `IL2_HSM_PIN_ENV_VAR` | NAME of the PIN variable (pkcs11) |
| `IL2_KMS_KEY_ARN` | `arn:aws:kms:<region>:<account>:key/<id>` (aws_kms) |
| `IL2_VAULT_ADDR`, `IL2_VAULT_TRANSIT_KEY` | (vault_transit; added here — the skeleton named the provider but gave no variables) |
| `IL2_TSA_MODE` (required) | `rfc3161_commercial` \| `rfc3161_institutional` \| `local_system_clock_unverified` |
| `IL2_TSA_PRIMARY_URI`, `IL2_TSA_SECONDARY_URI` | http(s) URIs (rfc3161) |
| `IL2_TSA_TIMEOUT_MS` | 1–60000, default 2000 |
| `IL2_TSA_STRICT_VERIFICATION` | true/false, default true |

The HSM PIN is never read, logged, or stored by the config
loader: `IL2_HSM_PIN_ENV_VAR` names the variable; the PKCS#11
driver reads it at signing time.

## The production interlock

On a production server target (`x86_64-unknown-linux-gnu` or
`aarch64-unknown-linux-gnu`), dev stand-ins refuse to start, hard:

- `dev_software_keystore_insecure` → `ProductionRequiresRealCustody`
- `local_system_clock_unverified` → `ProductionRequiresRealTime`

The skeleton named x86_64 only; aarch64 is enforced too because it
is the skeleton's other production deployment target. The binary
exits non-zero at startup, before governing anything.

Local development runs the Python reference sidecar
(`../il2_sidecar.py`) or the crate's unit tests. The Rust binary
is a production artifact: on a server target it requires
production-shaped config.

## The kernel — dropped from the public core

The contraction kernel (`src/kernel.rs`, embedding
`../il2_contraction_lib.rs`) is proprietary and is not part of this
public core. The module was dead code — nothing in the crate called
it — so the core drops it rather than publishing the contraction
math. The contraction math remains available in the core via the
Python containment module (`../il2_containment.py`).

## Tests

```sh
cargo test            # config (10) + merkle (6) + store (7)
                      # + governor (6) + overrides (2) + scope (9)
                      # + pack (2) + http (23) + http_client (6)
                      # + keystore (3) + pkcs11 (6) + kms (3)
                      # + vault (3) + tsa (5) + checkpoint (3)
                      # + gossip (36) = 130
```

## Status / next steps

- [x] Build profile, target bindings, runtime config + interlock
- [x] Canonical kernel embedded in the shipped sidecar — not part of this public core (proprietary; the kernel module was dead code, nothing in the crate called it)
- [x] HTTP governance proxy (`src/http.rs`, `src/store.rs`,
      `src/governor.rs`, `src/overrides.rs`, `src/merkle.rs`)
- [x] Scope gate (`src/scope.rs`) — categorical admission
      control, layer 1, default-deny
- [x] PKCS#11 / KMS / Vault driver layer (behind a `KeyStore` trait:
      `src/keystore.rs`, `src/pkcs11.rs`, `src/kms.rs`, `src/vault.rs`;
      PKCS#11 verified live against SoftHSM 2.6.1, KMS/Vault against
      local mocks that independently re-derive SigV4 / strip the
      `vault:v1:` prefix)
- [x] RFC 3161 TSA client (`src/tsa.rs`, behind a `TsaClient` trait)
      with primary/secondary failover (transport errors only) and
      strict CMS verification against a caller-supplied TSA cert;
      verified against openssl-minted tokens (ground truth) and
      live against a mock TSA
- [x] Client-side TLS for the driver layer (`src/http_client.rs`,
      rustls + ring): `https://` verifies the server certificate
      against the system store, plus `IL2_TLS_CA_FILE` for a
      private or EU-qualified CA (validated at startup, refuses
      to start on a bad file). Fail-closed on untrusted CA,
      expired cert, hostname mismatch, or a plaintext server on
      an https:// address — no insecure skip, no plaintext
      fallback. Verified against a local rustls TLS server with
      rcgen-minted certs (6 tests, 2026-11-12)
- [x] Signed root + anchor endpoints (`GET /audit/root/signed`,
      `POST /audit/anchor`, `GET /audit/anchor`; anchors table in
      `src/store.rs`, append-only, not leaves — root unchanged)
- [x] Fleet-side checkpoint/anchor wiring for the Rust spine
      (`src/checkpoint.rs`, `src/store.rs` checkpoints table,
      `GET/POST /audit/checkpoint`, `GET /audit/consistency`):
      signed epoch heads byte-identical to the Python fleet's
      `FleetNode.checkpoint()` (epoch 10,000, KeyStore-signed,
      RFC 3161 token inside the signed head when a TSA is
      configured; unanchored otherwise), automatic cut at epoch
      boundaries, RFC 6962 consistency proofs; cross-track
      golden pinned in both languages and verified live
      (SoftHSM keystore + openssl TSA, Python auditor
      `time_anchor` pass, coverage 1/1, 2026-11-11)
- [x] Fleet gossip wire protocol (`src/gossip.rs`, 2026-11-12):
      binary `FleetCheckpoint` / `VaccineEnvelope` (David's
      structs) as a second, gossip-only format — the JSON head
      stays untouched for the Python auditor. Serde + postcard
      (canonical bytes = postcard of the unsigned view, so the
      wire bytes are the signed bytes + signature); Q32 is
      Q16.16 i32 (scale 65536); eps baseline 0.30 (the
      governor's epsilon_threshold, aligned 2026-11-17 from
      0.209), max 2.50. Quorum 3-of-5
      authority keys, verify-then-quarantine (signature,
      quorum, expiry, sequence freshness; on divergence the
      node quarantines and preserves the local tree — never a
      silent overwrite). Opt-in gossip listener
      (`IL2_GOSSIP_ADDR`, `IL2_FLEET_AUTHORITIES`,
      `IL2_FLEET_NODES`; length-prefixed postcard frames, one
      outcome byte back). Verified live 2026-11-12: JSON
      checkpoints still pass the Python auditor (sig + anchor
      true, consistency 4→8) while the binary path runs in
      parallel — in-sync ACCEPTED, replay REJECTED, divergent
      QUARANTINE with the local root unchanged (12 tests).
- [x] Peer-attestation transport (`src/gossip.rs`, 2026-11-16):
      frames are now `[u32 LE len][u8 kind][postcard payload]`
      (0 = envelope, 1 = attestation; unknown kind or untagged
      frame rejected fail-closed). `PeerAttestationMsg`
      (Ed25519, postcard canonical bytes, detail capped at 256
      chars) is verified before counting — attester known, not
      denylisted, not self, not the suspect; duplicates count
      once; counts persist in the `attestations` store table
      (no expiry, operator-action-only clearing). Threshold
      ceil(0.60 × active peers excluding suspect, denylisted,
      and self); on threshold a QUARANTINED leaf with breach
      `QUORUM_REVOCATION` plus a signed manifest (kind
      `quorum_revocation`, attestations + needed) is recorded
      at GET /audit/quarantine, the suspect is denylisted, and
      the node keeps governing — receiver-side revocation
      only, no self-halt. Emission is gated:
      `attest_divergence` refuses unless this node recorded a
      `GOSSIP_DIVERGENCE` quarantine for the suspect itself
      (no transitive attestation). Cross-track
      golden pinned in both languages
      (`test_il2_attestation_cross_track.py`). Verified live
      2026-11-16: 35/35 live-run checks, including two
      attestations counted with no effect, a duplicate
      dropped, the third (3 of 4 peers) triggering the
      `QUORUM_REVOCATION` leaf + manifest, and the node
      still serving chat afterwards.
- [x] Attestation broadcast (`src/gossip.rs`, 2026-11-16):
      `IL2_FLEET_PEER_ADDRS` (optional, comma-separated
      `node_id_hex:host:port`, IP literal, every id must
      be in `IL2_FLEET_NODES` or startup refuses) gives
      each peer a gossip address. On a verified
      divergence the node auto-sends its attestation to
      every configured peer except the suspect, itself,
      and denylisted nodes, in a detached thread,
      best-effort — a down or slow peer never changes
      the envelope outcome and never blocks the
      listener. Without addresses there is no broadcast
      (manual delivery via the fixture stays available).
      Verified live 2026-11-16: 40/40 live-run checks —
      the sidecar's broadcast frame arrives at a fake
      peer listener, tagged, naming the divergence, with
      a signature verifying under the sidecar key.
- [x] Per-leaf root witness stream (`src/gossip.rs`,
      `src/store.rs`, 2026-11-16; consistency proofs
      2026-11-17): after every leaf commit the store's
      commit hook signs (node_id, leaf_count, root, proof)
      with the KeyStore key and streams the `RootWitness`
      frame (kind byte 2) to every configured peer except
      itself and denylisted nodes, in a detached thread,
      best-effort — a slow KeyStore or a down peer can
      never stall a commit. Each frame carries an RFC 6962
      consistency proof from the last head that peer
      ACCEPTED (tracked per peer in the `witness_sent`
      table, advanced only on outcome byte 0), so the
      receiver can verify the new root extends the head it
      holds; the receiver keeps the last 64 heads per
      source in the `witness_heads` table. A later claim
      of a DIFFERENT root at the SAME count is a provable
      fork and quarantines the source immediately
      (`WITNESS_FORK` leaf + signed manifest, kind
      `witness_fork`), no quorum needed — and so is a
      signed frame whose proof does not verify, or whose
      proof starts from a different root than the one
      witnessed at that count. A higher count with NO
      proof is rejected, never recorded; a lower count is
      stale and dropped. Verified live 2026-11-17: 72/72
      live-run checks — the fake peer records 72 witness
      frames covering counts 1..72, 68 carrying proofs
      that all verify against the recorded heads, and a
      tampered proof, a rewritten-history proof, and a
      gap frame are quarantined / rejected / recovered
      exactly as specified.
- [x] Event-driven TSA anchoring (`src/http.rs`,
      2026-11-16): a critical leaf — a scope denial
      (`SCOPE_GATE`), a human override
      (`HUMAN_OVERRIDE`), or a quarantine record
      (`QUARANTINED`) — forces an out-of-band checkpoint
      cut immediately (store commit hook →
      `anchor_after_critical_leaf`), instead of waiting
      for the next epoch boundary. The cut runs in a
      detached thread, so a slow or failing TSA can never
      block the decision whose leaf triggered it; a failed
      cut is logged, never raised. Rate-limited to one
      forced cut per second, with coalescing by delay (at
      most one pending delayed cut): a critical leaf inside
      the window is anchored ~1s later, never dropped.
      Verified live 2026-11-16: forced TSA-stamped
      checkpoints at leaf_count 73 (covering the
      `GOSSIP_DIVERGENCE` leaf) and 74 (covering the
      `QUORUM_REVOCATION` leaf).

## The HTTP proxy (`src/http.rs`)

A port of the Python reference sidecar (`../il2_sidecar.py`),
same endpoints and semantics, std-only transport (no async
runtime, no framework):

- `POST /v1/chat/completions`, `POST /v1/completions` (streaming
  SSE + non-streaming), `GET /healthz`, `/metrics`, `/audit/root`,
  `/audit/proof?seq=N`, `/audit/overrides`, `POST /admin/override`,
  `GET/POST /audit/checkpoint` (signed epoch heads;
  `IL2_CHECKPOINT_EPOCH`, default 10,000 leaves per epoch),
  `GET /audit/consistency?from=M&to=N` (RFC 6962 consistency
  proofs between checkpointed sizes).
- Commit-before-release: every decision leaf is committed to the
  SQLite spine before the chunk/text is released; a failed
  append is fail-closed (403 / stream cut). MARKED leaves
  (Article 50) are committed before release on non-streaming,
  at stream end on streaming (same crash window as the
  reference: delivered-but-unproven bytes are possible if the
  process dies mid-stream; decision leaves still prove
  governance).
- The boundary governor (`src/governor.rs`) ports the reference
  exactly: policy hit DENYs at any grace, word entropy over a
  256-word window in [1.0, 6.5] bits, grace to 6 then TRIP +
  session quarantine, clean-step decay, one-shot ALLOW_ONCE
  exemptions bound to a server-generated request id.
- The spine (`src/merkle.rs`, `src/store.rs`) is
  cross-language: canonical JSON reproduces Python's
  `json.dumps(sort_keys=True, separators=(",", ":"))` after
  6-decimal float rounding, including Python's float repr and
  `ensure_ascii` escaping. Golden tests pin leaf hashes, roots
  and inclusion proofs against vectors produced by
  `il2_fleet.py`; the Python `AuditStore` opens a Rust-written
  database and verifies it, and the Python verifier checks a
  Rust-issued inclusion proof (verified live 2026-11-09).
- Overrides (`src/overrides.rs`) port `il2_overrides.py`:
  officer registry, Ed25519-signed ALLOW_ONCE payloads,
  revocation ordering, non-exemptable POLICY_BLOCK /
  SESSION_QUARANTINED, expiry as effectiveness only, and the
  `audit_overrides` disclosure summary.
- Run it with `IL2_UPSTREAM_URL` (required),
  `IL2_LISTEN_ADDR` (default 127.0.0.1:8080),
  `IL2_STORE_PATH` (default il2_sidecar.db),
  `IL2_NODE_ID`, `IL2_POLICY_FINGERPRINT`, and optional
  `IL2_OFFICERS` (`officer_id:base64_pubkey` pairs, comma
  separated). Officers are registered at startup; revocation
  has no CLI yet — restart without the officer.

## The scope gate (`src/scope.rs`)

Categorical admission control, layer 1, running before the
statistical governor. A scope violation is not a
degree-of-badness question: it never touches grace and can
never be excused by an ALLOW_ONCE override. Widening a scope
means shipping a new signed pack (new `policy_fingerprint`).

- `IL2_SCOPE_PACK_PATH` (optional): path to a **signed scope
  pack** JSON file — see `packs/il2_scope_gate_v1.json`
  (pharma `process_sme` and bank `risk_officer` profiles,
  signed 3-of-5 by demo operators). Unset means the gate is
  inactive and traffic is governed exactly as before. Set
  means default-deny: an unregistered client gets nothing.
  The pack must be kind `"scope"`, list exactly the
  registered officers (`IL2_OFFICERS`), and carry at least
  `IL2_PACK_THRESHOLD` valid signatures (default: majority
  of the officers, 3 of 5). Bad packs (wrong kind, foreign
  operator set, tampered rules, quorum not met) refuse to
  start, hard — a tampered pack verifies 0/3. The pack
  fingerprint is the SHA-256 of the canonical pack bytes
  minus `"signatures"` (same construction as the Python
  `pack_fingerprint`, pinned by a cross-track golden test
  against fixed operator keys) — and it is folded into the
  fingerprint every leaf carries
  (`{policy}+scope:{fingerprint[:16]}`), so a new scope
  pack is visible in the ledger. The folded fingerprint is
  printed at startup. The retired `IL2_SCOPE_GATE_PATH`
  (unsigned rules file) is an error, not a fallback: an
  unsigned file path would bypass the signed pack.
- Pre-flight (before any upstream call): the caller's
  profile must allow the endpoint, the requested model, and
  the declared use (`X-IL2-Use` header); `forbidden_uses`
  win over `allowed_uses`; a declared use can only narrow
  what the profile allows, never widen it. First failing
  check wins: `SCOPE_UNREGISTERED_CLIENT`,
  `SCOPE_ENDPOINT_NOT_ALLOWED`, `SCOPE_MODEL_NOT_ALLOWED`,
  `SCOPE_USE_UNDECLARED`, `SCOPE_FORBIDDEN_USE`,
  `SCOPE_USE_NOT_ALLOWED`.
- Post-flight (before `decide`): the model the upstream
  actually reports must still be on the allowlist
  (`SCOPE_MODEL_CHANGED`), per profile `DENY` or `FLAG`.
  A FLAG records the mismatch and releases the output under
  the normal governor flow — the pack author's recorded
  choice, not a safety judgement by the gate. An unknown
  profile fails closed (DENY). Streaming peeks at the first
  chunk before any header is sent, so a swap is a clean 403
  rather than a truncated 200 stream; the peeked chunk is
  replayed, nothing is lost.
- Leaves carry `scope_profile` / `scope_class`
  (`NON_CRITICAL` — the only class the gate admits; a
  critical use is a DENY, never a profile), and responses
  carry `X-IL2-Scope-Class`, so a downstream QMS/LIMS
  gateway can verify the inclusion proof and refuse
  anything carrying it. That is where "never in a
  GMP-critical record" is really enforced; the sidecar
  cannot see downstream.
- Client identity is the `X-IL2-Client` header in this
  build — a STAND-IN. The header carries the raw credential
  and the gate compares SHA-256 fingerprints of it
  (`client_fingerprint`, same as the Python side); the
  credential itself is never stored or logged. In production
  the identity must come from an authenticating gateway
  (mTLS subject or a sidecar-issued credential verified by
  signature) in front of the sidecar, and the sidecar must
  not be reachable directly. mTLS termination inside the
  sidecar is a follow-up.
- The rules live in the signed scope pack
  (`packs/il2_scope_gate_v1.json`, built by
  `build_scope_pack` in `il2_jurisdiction.py`), not in an
  unsigned file. The Python side loads it with
  `load_scope_pack` (same quorum + operator-set rules as
  the Rust loader); the gate's fingerprint becomes the pack
  fingerprint, so the fold binds leaves to the signed pack.
  The fleet binds each `SCOPE_GATE` leaf to the pack in
  force at its sequence (`scope_pack_fingerprint`), and the
  auditor verifies the pack and asserts the node activated
  it — a node with scope leaves and no pack fails closed.
- The Python reference sidecar carries the same gate
  (`il2_scope.py`, `test_il2_scope.py`, 16 sections); the
  fleet auditor accepts `SCOPE_GATE` leaves
  (`test_il2_scope_auditor.py`, 7 sections); and
  `test_il2_scope_cross_track.py` pins the shared
  fingerprint constant, the breach-code lists, and the
  client-identity convention across both languages.
  `test_il2_scope_pack.py` pins the pack binding in both
  languages (fixed-keys golden fingerprint
  `90a68117...`).
- `cargo test` covers the proxy end-to-end against an in-test
  mock upstream (clean / banned / gibberish-trip / override /
  retry / proof verification / scope gate).
