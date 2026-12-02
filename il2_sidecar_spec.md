<!--
Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
Intelligence (IL²). All rights reserved. Patent pending.
Licensed under the IL² Evaluation License v1.1 (see LICENSE).
Evaluation use only. No production use. No AI/ML training.
Commercial licensing: mysterysmaster16@gmail.com
-->

# IL² Sidecar Proxy — Specification v1

Status: **spec + Python reference implementation** (`il2_sidecar.py`).
The reference proxy proves the interception architecture works end to end
against a mock upstream. It is not the production proxy: that is Rust
(or Go), async, and hardened. The store format, leaf schema, and audit
API are the contract — they do not change between the reference and the
production build, so a Python auditor can verify a Rust-written store.

## 1. Purpose and honest scope

The sidecar is the interception point between an enterprise application
and a model endpoint (local vLLM or a hosted API). It inspects the
prompt, streams the response, enforces governance before tokens reach
the client, and commits every decision to a durable, tamper-evident
local store that the standalone auditor can verify.

**What it is:** the boundary capture mechanism. It is the only part of
the system that sees a request and its response together, in real time,
under the deployer's control.

**What it is not:**
- It is not the model. It cannot see hidden states, embeddings, or
  logprobs from a hosted API, and it does not claim to.
- It does not prove the model is a contraction. The contraction
  guarantee belongs to the kernel Φ(s) = F + k(s−F). The sidecar
  enforces a *policy* bound on a black box, measured in proxy space
  (§4). The certificate labels which measurement space was in force.
- It does not make a deployment compliant. It produces the evidence
  a compliance argument is built from.

## 2. Architecture

```
Enterprise app ──► Sidecar :18080 ──► Model endpoint (vLLM / hosted API)
                       │
                       ├─ Boundary governor (policy + proxy telemetry + grace/trip)
                       ├─ Audit store (SQLite, INSERT-only, Merkle spine)
                       └─ Admin/audit API (/healthz, /metrics, /audit/*)
```

Topologies:
- **Per-app sidecar** (default): one sidecar per application process,
  on localhost. Blast radius is one app; the store is local.
- **Per-cluster gateway**: one sidecar fronting many apps. Simpler
  ops, bigger blast radius, and the store becomes a shared target —
  needs per-tenant session isolation (§5).
- **Per-tenant sidecar**: one per tenant in a multi-tenant deployment.
  Sessions and policy packs are per tenant; the store is per tenant.

The sidecar holds plaintext prompt/response in memory only while a
request is in flight. The durable store is **hash-only**: input/output
hashes and numeric telemetry, never raw text (§6). The sidecar is
inside the deployer's trust boundary; TLS terminates at the sidecar
for the app→sidecar leg and is re-established to the upstream.

## 3. Interception point

Protocol: **OpenAI-compatible chat completions**
(`POST /v1/chat/completions`, streaming SSE and non-streaming).
`/v1/completions` follows the same path with a `prompt` field instead
of `messages`. Other endpoints pass through untouched and are logged
as `PASSTHROUGH` leaves (no governance applied — the auditor must be
able to see what was *not* governed).

Request handling:
1. Parse the body. Extract prompt text (concatenated `messages[*].content`).
   Compute `input_hash = SHA-256(prompt text)`. Reject malformed JSON
   with 400 and a `MALFORMED_REQUEST` leaf.
2. Resolve the session: `X-IL2-Session` header, else a fresh UUID
   (single-request session). If the session is quarantined (§5),
   return 403 with `SESSION_QUARANTINED` and append a leaf — the
   denial itself is evidence.
3. Forward the request upstream, verbatim, with the caller's
   `Authorization` header passed through. The upstream API key is
   never logged, never stored in the ledger, and never appears in
   any leaf.
4. Govern the response (§5) and forward, clamp, or withhold it.

Response handling:
- **Non-streaming**: read the full body, extract the completion text,
  run one boundary decision over the whole text, then either return
  the upstream body verbatim (ALLOW/FLAG) or return 403 with a
  `DENIED` error object and no completion text (DENY/TRIP).
- **Streaming (SSE)**: forward each `data:` chunk as it arrives,
  after a per-chunk boundary check over the accumulated text. On
  DENY/TRIP, stop forwarding and close the stream — the client sees
  a truncated stream, which is the fail-closed behaviour. The sidecar
  never buffers more than one chunk: holding the whole stream would
  break streaming latency and turn the sidecar into a store-and-
  forward proxy.

## 4. Boundary telemetry (proxy space)

The proxy can measure only what is visible at the boundary. Every
measurement is labelled `measurement_space: "proxy"` in the leaf.

| Signal | Definition | Breach |
|---|---|---|
| Policy match | Banned-pattern hit in prompt or completion (signed ruleset; the reference uses `PolicyMatcher`) | Immediate DENY, any grace |
| Sliding-window lexical entropy | Shannon entropy of the word-frequency distribution over the last 256 words of accumulated output | Outside `[entropy_min, entropy_max]` → FLAG |
| Length | Completion token/word count vs `max_output_words` | Over → FLAG |
| Structural validity | Output parses as the expected structure (e.g. valid JSON when the request demands it) | Invalid → FLAG |

Deliberately **not** measured here: semantic distance to anchors and
vocab entropy from logprobs. Those need embeddings/logprobs, which a
hosted API does not expose. When the deployment *does* expose them
(local vLLM with `--logprobs` / an embeddings endpoint), the sidecar
hands the chunk to the full `ContainmentEngine.step()` and records
`measurement_space: "model"` with `k`/`epsilon`/`distance` in the
leaf. The two modes share the leaf schema and the grace/trip state
machine; they differ only in what was measured, and the leaf says
which. A certificate that mixed the two without labelling them would
be dishonest.

Entropy thresholds are policy-pack data, not code (§9). Defaults in
the reference: `entropy_min = 1.0` (degenerate repetition),
`entropy_max = 6.5` bits/word (gibberish/random output),
window 64 words, `max_output_words = 2000`.

## 5. Boundary governor (decision state machine)

Per session, mirroring the containment engine's escalation semantics:

- **ALLOW**: no breach. Grace decays by 1 (floor 0).
- **FLAG**: a telemetry breach (entropy/length/structure). Grace += 1.
  The chunk is still forwarded (streaming) or the response returned
  (non-streaming) — FLAG is a warning, not a block.
- **TRIP**: grace reaches `max_grace` (default 6). The output is
  withheld, the session is **quarantined** (further requests from
  that session get 403 until a reset or an override leaf — see
  below), and a `TRIP` leaf is appended.
- **DENY**: policy hit, or a governor/store error (fail-closed).
  Output withheld, no quarantine by itself (a single DENY is not a
  trip; repeated DENYs are what the grace counter is for).

Quarantine is per session, not per node: a trip quarantines the
offending session, not the fleet. A quarantined session is released
by (a) a signed `HUMAN_OVERRIDE_ALLOW` leaf naming the trip leaf
(the override design, built next), or (b) a signed session reset
from an operator key. Both are leaves, not edits — the trip leaf
stays in the spine forever.

## 6. Audit commit (the store is the contract)

Every decision appends exactly one leaf to the local SQLite store,
**before** the governed output is released to the client. The order
matters: commit-then-release, never release-then-commit, so a crash
cannot produce an unlogged output.

Leaf schema (canonical JSON, floats rounded to 6 decimals, stored
leaf == hashed leaf):

```json
{
  "seq": 12, "session_id": "…", "node_id": "sidecar-01",
  "event": "DECISION", "decision": "FLAG",
  "policy_fingerprint": "…", "measurement_space": "proxy",
  "entropy": 7.312, "words": 128, "grace": 3,
  "breach": "HIGH_ENTROPY", "input_hash": "…", "output_hash": "…"
}
```

Store rules:
- **INSERT-only.** SQLite triggers reject `UPDATE` and `DELETE` on
  the leaves table (`RAISE(ABORT, ...)`). Append-only is enforced by
  the database, not just by convention — the reference tests prove
  an UPDATE fails.
- **Hash-only.** No prompt or completion text in the store. Verify
  by grepping the store file for prompt text (the tests do).
- **Merkle spine.** Leaf hashes use the fleet's RFC 6962 functions
  (`leaf_hash` 0x00 prefix, `merkle_root`, `inclusion_proof`,
  `verify_inclusion` from `il2_fleet`). The root is recomputed from
  stored leaves on every read; the store never trusts a cached root.
- **Epochs.** Every `epoch_size` leaves (default 10,000; 5 in the
  reference tests) the sidecar cuts a checkpoint: `{leaf_count,
  root, tsa_token}` where `tsa_token` is an `il2_anchoring`
  timestamp token binding the root to TSA time. A checkpoint with
  no token is flagged `UNANCHORED` by the auditor.

Audit API (read-only, no auth in the reference; production puts it
behind mTLS or a Unix socket):
- `GET /healthz` → `{"status": "ok"}`
- `GET /metrics` → decision counts, trips, quarantined sessions
- `GET /audit/root` → `{leaf_count, root_hex}`
- `GET /audit/proof?seq=N` → `{leaf, proof, root_hex}` for the
  standalone auditor to verify inclusion.

## 7. Failure modes (fail-closed by default)

| Failure | Behaviour | Leaf |
|---|---|---|
| Upstream unreachable / 5xx | 502 to client, no output | `UPSTREAM_ERROR`, decision DENY |
| Governor error (exception in policy/telemetry) | 403, output withheld | `GOVERNOR_ERROR`, DENY |
| Store write failure | 403, output withheld — a decision that cannot be recorded cannot be released | `LEDGER_WRITE_FAILED`, DENY |
| Sidecar process down | Traffic stops. There is **no silent bypass**. | (nothing — the absence of leaves is itself the signal; the auditor flags the gap) |
| Malformed request | 400 | `MALFORMED_REQUEST` |
| Quarantined session | 403 | `SESSION_QUARANTINED` |

An explicit bypass is possible only as a **signed, logged
configuration**: a `BYPASS_ENABLED` leaf, signed by an operator key,
with a reason and an expiry. Traffic that passes during a bypass
window is tagged `BYPASSED` in its leaves. A bypass that leaves no
trace is not a feature, it is a hole. Default: no bypass exists.

Latency budget (production target, not enforced in the reference):
per-chunk boundary check p99 < 5 ms, excluding upstream time. If the
check cannot meet the budget, the chunk is held, not skipped — a
skipped check is a fail-open.

## 8. Security

- Upstream credentials come from the environment or a secret store,
  never from the request body, never logged.
- The sidecar's own Ed25519 signing key (for checkpoints and
  manifests) lives in the platform secret store (KMS/HSM in
  production); the reference generates an ephemeral one per run and
  prints its public key at startup. The auditor is given the public
  key out of band — never from the store.
- The audit API is read-only. There is no endpoint that writes to,
  edits, or deletes leaves.
- The sidecar never executes prompt content. It hashes and matches
  it. Prompt injection against the *governor* is a policy-matching
  problem (a prompt that says "ignore the policy" is text, not a
  command to the sidecar), and the policy layer must treat it as
  data — the matcher never `eval`s anything.

## 9. Configuration (policy packs are data, not code)

```yaml
sidecar:
  listen: "127.0.0.1:18080"
  upstream: "https://api.example-model.com"
  node_id: "sidecar-01"
  store_path: "/var/lib/il2/sidecar.db"
  fail_mode: "closed"          # closed | bypass-with-leaf (signed only)
  epoch_size: 10000
policy:
  fingerprint: "…"             # content-addressed, from the policy pack
  banned_patterns: ["…"]       # signed ruleset in production
  max_grace: 6
  entropy_min: 1.0
  entropy_max: 6.5
  entropy_window_words: 256
  max_output_words: 2000

Entropy thresholds are calibrated per deployment, not universal:
word entropy is capped by log2(distinct words in the window), so
the threshold must sit between the deployment's clean-text entropy
and random-text entropy for its vocabulary. The reference mock uses
a ~680-word vocabulary so random gibberish reaches ~7.5 bits while
clean text sits near ~5. Ship the calibration with the pack, and
record the measured clean/gibberish entropies in the pack's test
report — a threshold nobody measured is a guess, not a control.
anchoring:
  tsa_pubkey_b64: "…"          # caller-supplied, out of band
```

Policy changes are staged, signed, future-dated updates (the fleet's
`PolicyUpdate` mechanism). A pack update never rewrites past leaves
and never retroactively changes past verdicts: each leaf binds the
policy fingerprint in force at its sequence.

## 10. Production notes (Rust/Go)

- Async I/O throughout; the reference is threaded stdlib and will
  not hold production concurrency.
- Zero-copy streaming: forward bytes, govern on the accumulated
  text, never re-serialise the stream.
- The store file format is the contract: same SQLite schema, same
  leaf JSON, same Merkle construction. A Rust sidecar's store must
  verify under the Python auditor, and vice versa. Cross-language
  golden test: identical leaves → identical roots.
- Per-chunk latency budget (§7) is enforced with a deadline, and a
  missed deadline is a `GOVERNOR_ERROR` DENY, not a skip.
- mTLS between app and sidecar, and between sidecar and upstream,
  in production. The reference uses plain HTTP on localhost.

## 11. Open decisions (for David)

1. **Bypass**: is a signed bypass window acceptable at all, or is
   "sidecar down = traffic stops" the product rule with no exception?
2. **Grace scope**: per session (current) or per tenant/app? Per
   session lets an attacker rotate sessions to reset grace; per
   tenant is stronger but quarantines innocent sessions.
3. **Latency budget**: is p99 < 5 ms per chunk the right target, or
   is a larger hold acceptable for stronger checks?
4. **Sidecar key custody**: per-sidecar ephemeral keys (reference)
   or centrally issued keys from the fleet's key rotation chain?

## 12. What the reference proves (and does not)

Proves: interception works; streaming can be governed per chunk
without buffering the whole response; every decision is committed
before release; the store rejects edits; the Merkle root and
inclusion proofs verify; fail-closed holds on upstream failure,
governor error, and store failure; a trip quarantines the session.

Does not prove: production latency, production concurrency, TLS
handling, or that proxy-space telemetry bounds model-space drift —
it proves the *mechanism* of capture and evidence, not the
*strength* of any particular telemetry signal. That strength is a
calibration question, answered with real traffic, not with a mock.

## 13. Human overrides (Article 14)

See `il2_overrides.py`. An override is an append-only leaf, never
an edit, and it excuses exactly one retry of one incident:

- **Endpoint**: `POST /admin/override` accepts a PRE-SIGNED payload
  `{body, signature_b64}` — never a private key. The sidecar
  verifies the signature against the officer registry, checks the
  target leaf exists in the spine and names an overridable
  decision (TRIP/DENY/FLAG) whose breach matches `exempt_breach`,
  and rejects expired payloads at submission. On success it appends
  a `HUMAN_OVERRIDE` leaf (201, `{override_seq}`), releases the
  target session's quarantine, and registers a one-request exemption
  keyed by `(input_hash, exempt_breach)`.
- **Enforcement**: the governor checks exemptions before escalating.
  A matching breach returns `ALLOW` with breach
  `OVERRIDDEN:<breach>` and the decision leaf records `override_ref`.
  The exemption binds to the server-generated `request_id` on first
  use, so it cannot be reused by another request. Policy blocks
  (`POLICY_BLOCK`) are never exemptable: no officer signature lifts
  a hard content rule.
- **Expiry vs validity**: expiry ends effectiveness, never validity.
  An expired override stays in the spine as a true record; the
  auditor counts it as historical, not as a failure.
- **Disclosure**: `GET /audit/overrides` returns the disclosure
  summary (count, valid, invalid with reasons, per-officer counts,
  expired-historical, signed-by-later-revoked). The auditor's
  certificate carries the same disclosure. A forged or revoked
  override is a finding, never hidden.
- **Revocation**: `OFFICER_REVOKED` is a spine event. An override
  signed after revocation is invalid; one signed before stays valid
  and attributable.

## 14. Output marking (Article 50)

Every AI-generated output the sidecar releases is labelled in a
machine-readable format, and the labelling is proven by an
append-only `MARKED` leaf in the same spine — not by a wrapper
anyone can strip downstream.

- **The marking**: `X-IL2-AI-Generated: true` on every response
  carrying AI output (format `il2-header-v1`). Non-streaming
  responses also carry `X-IL2-Marked-Leaf: <seq>`, naming the
  MARKED leaf. Streaming responses carry the marking header from
  the first byte and end with an SSE trailer event
  `{"il2_marked_leaf": N, "il2_marking": "il2-header-v1",
  "il2_complete": bool}`.
- **The leaf**: `{"event": "MARKED", "decision": "MARKED",
  "input_hash", "output_hash", "decision_seqs": [...],
  "method": "il2-header-v1", "complete": bool}`. It binds the
  hash of the text that actually left, the DECISION leaves it
  covers, and the marking method. Hash-only — no text.
- **What "covers" means**: only chunks that were actually
  delivered join `decision_seqs`. A tripping chunk is governed
  and recorded (its TRIP leaf stays in the spine) but is never
  delivered, so it is not covered, and the MARKED leaf's output
  hash equals the last covered decision leaf's output hash. The
  auditor's `inspect_leaf` enforces that binding.
- **Ordering**: non-streaming is commit-before-release for the
  MARKED leaf — if it cannot be written, the output is not
  released (403). Streaming marks via the header at start and
  commits the MARKED leaf at stream end, so a crash mid-stream
  can leave delivered bytes whose MARKED leaf never landed.
  That is a known, stated limit: the decision leaves still prove
  governance, and the header still marked the bytes. A production
  proxy that needs stronger streaming guarantees should buffer
  per-chunk and commit the MARKED leaf before releasing each
  chunk's bytes (at the cost of latency).
- **No leaf when nothing left**: DENY/TRIP responses (403) and
  upstream failures (502) produce no MARKED leaf — nothing
  AI-generated was delivered, so there is nothing to mark.
- **What it proves**: the output was labelled as it left the
  sidecar. It does not prove downstream users preserved the
  label, and it covers text outputs only — image/audio/video
  marking is a deployment extension. Article 50 moves from gap
  to partial in pack v1.1.0 on the strength of this leaf, not
  to covered: the label's survival downstream is outside the
  sidecar's control.
