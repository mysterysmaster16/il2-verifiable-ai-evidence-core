<!--
Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
Intelligence (IL²). All rights reserved. Patent pending.
Licensed under the IL² Evaluation License v1.1 (see LICENSE).
Evaluation use only. No production use. No AI/ML training.
Commercial licensing: mysterysmaster16@gmail.com
-->

# OTel GenAI Ingress Adapter — SPEC

- Status: **BUILT 2026-11-28 (Step 12, reconciled version).** See §3
  "As built" and §8 for the acceptance state. This spec defines the adapter;
  it does not change the Rust sidecar's core, the Python auditor, or the ledger.
- Reconciled design: `otel_adapter/reconciliation_2026-11-28.md` (the
  containment-pipeline, metrics, previous_witness_hash, separate-service,
  and gRPC divergences are resolved there; this spec records the build).
- Purpose: let any AI framework or observability stack that already emits
  OpenTelemetry traces feed its GenAI spans into the IL² log — with a
  one-line exporter config change and zero SDK rewrite — so the pitch becomes
  "works with Bedrock, OpenAI, Anthropic, and LangChain out of the box."
- Principle: the adapter is an **ingress boundary**, not a measurement. It
  receives spans the client's own instrumentation produced, hashes the
  payload into a signed leaf, and feeds that leaf into the existing Merkle
  spine and S3/Rekor witness pipeline. It does not re-measure the model, and
  the certificate must say so.

## 1. What it ingests

OpenTelemetry GenAI semantic conventions (`gen_ai.*` spans and events),
as emitted natively by modern AI frameworks and observability stacks:
- **Bedrock** (via the AWS OTel distro / ADOT), **OpenAI** and **Anthropic**
  (via their OTel-compatible instrumentation or an OTel collector),
  **LangChain / LangSmith** (via LangChain's OTel tracing), and **Datadog**
  (via its OTel intake). The adapter does not write a connector per vendor;
  it speaks OTLP, and the vendors' exporters speak OTLP.
- Transport: OTLP/HTTP (JSON) on `POST /v1/traces`, and OTLP/gRPC if a
  client requires it (JSON first; gRPC is a follow-up, not this build).
  The adapter also accepts `POST /v1/logs` for GenAI log events, mapped
  the same way.
- The span attributes the adapter reads (GenAI semantic conventions):
  `gen_ai.system` (e.g. `openai`, `anthropic`, `aws.bedrock`),
  `gen_ai.request.model`, `gen_ai.response.model`,
  `gen_ai.request.max_tokens`, `gen_ai.response.finish_reasons`,
  `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`,
  `gen_ai.prompt.*` (the prompt content, if present),
  `gen_ai.completion.*` (the completion content, if present),
  `gen_ai.tool.*` (tool calls, if present), plus the standard span fields
  (`trace_id`, `span_id`, `start_time_unix_nano`, `end_time_unix_nano`,
  `status`, and `resource` attributes identifying the service).

## 2. The trust boundary (the design decision that matters most)

An OTel span is **the client's own instrumentation describing its own call**.
It is not the sidecar's measurement. The adapter therefore draws a hard line:

- **What the leaf proves:** that a span with a given content hash was
  received by the adapter at a given time and recorded in the log, under a
  named source identity. The witness receipts prove the leaf exists and is
  intact.
- **What the leaf does NOT prove:** that the span accurately describes what
  the model did, that the prompt/completion text in the span is complete or
  unaltered, or that the model stayed inside any scope. The span is
  client-asserted telemetry. A client that fabricates spans can fabricate
  log entries. The adapter cannot detect that, and the certificate must not
  claim otherwise.
- **How the certificate scopes it:** OTel-sourced leaves carry a distinct
  leaf kind (`OTEL_SPAN`) so the auditor — and the certificate — can
  distinguish them from sidecar-measured leaves (`DECISION`, `MARKED`,
  etc.). The certificate states, for each leaf kind separately, what was
  measured and by whom. An OTel leaf's drift/scope bounds, if any are
  computed, are over the span's reported attributes, not over the sidecar's
  measurement of the model. This is the same proxy-measurement caveat as the
  sidecar, stated for the new source.

This boundary is what makes the adapter safe to ship: it adds breadth
(many sources) without weakening the meaning of the existing leaves.

## 3. Span-to-leaf mapping

Each accepted OTel span becomes one leaf. The mapping is deterministic and
is pinned in this spec so two adapters produce the same leaf for the same span.

- **Leaf kind:** `OTEL_SPAN` (new, distinct from sidecar-measured kinds).
- **Leaf fields (canonical JSON, sorted keys + trailing newline — the same
  canonicalisation as every other leaf):**
  - `source`: the span's `gen_ai.system` (e.g. `openai`) plus the submitting
    service identity (from the resource attributes / the authenticated
    client identity — see §4).
  - `trace_id`, `span_id`: the OTel identifiers, so the leaf can be joined
    back to the client's trace.
  - `model`: `gen_ai.response.model` if present, else `gen_ai.request.model`.
  - `started_at`, `ended_at`: the span's start/end times (RFC 3339, the
    same timestamp policy as every other leaf).
  - `usage`: `{input_tokens, output_tokens}` if the span reports them.
  - `finish_reasons`: `gen_ai.response.finish_reasons` if present.
  - `payload_hash`: SHA-256 of the canonical JSON of the span's GenAI
    payload (prompt, completion, and tool-call attributes, if present).
    The hash — not the text — is what the leaf carries.
  - `tool_calls`: a count and the tool names, if the span reports tool calls
    (the arguments themselves are covered by `payload_hash` only).
- **As built (2026-11-28, Step 12 — the settled leaf shape).** Envelope
  follows `record_system`: `session_id` "system", `event`/`decision`
  "OTEL_SPAN", `policy_fingerprint` (current), `timestamp` (RFC 3339,
  seconds precision, from span start) + `timestamp_ns` (int, span start
  ns), `input_hash` "" / `output_hash` "", `measurement_space`
  "client_asserted" (a new value; nothing validates it; the auditor does
  not read it). OTEL fields: `schema_version` "il2.otel.leaf.v1",
  `signal_kind` "trace_span" | "genai_log", `source_trust`
  "client_asserted_untrusted", `source` = `<gen_ai.system>@<client_fp>`
  when both known (else whichever is known), `client_fp` = the
  `scope::client_fingerprint` of the `X-IL2-Client` header when present
  else of the bearer token (a hash, never the secret), `trace_id`,
  `span_id`, `parent_span_id` (trace: null when absent; log: OMITTED),
  `span_name` / `scope_name` (trace only, null when absent), `body`
  (log only, redacted, null when absent), `severity_text` (log only, null
  when absent), `model`, `usage`, `finish_reasons`, `tool_calls`
  (names from `gen_ai.tool.name`, count = names.len() or the
  `gen_ai.tool.calls` int when present; omitted when none — span events
  are NOT scanned, so tool calls reported only as span events are covered
  by `payload_hash` but not broken out), `payload_hash`, `policy_pack_id`
  (active pack fingerprint, null when no pack is loaded), and the
  REDACTED full attribute map (`attributes`) plus `resource_attributes`.
  The leaf stores the redacted full map so the persisted leaf projects
  byte-for-byte onto the oracle record.
- **Attributes resolution (overrides the earlier "strip if asserted"
  brief).** Client-asserted `containment_state` / `risk_score` /
  `previous_witness_hash` survive ONLY inside `attributes` as client
  data (the oracle's position, required for byte parity); the strip
  applies to top-level leaf fields only. The auditor/verifier must NEVER
  interpret `attributes.*` as governor state — they are evidence of what
  the client claimed, not system measurements. The Python auditor's spot
  check and the browser verifier's `otel` step both enforce the
  top-level absence.
- **Redaction is segment-aware — STRICTER than the Python starter.**
  A key is sensitive when any dot-separated segment (lowercased) is in
  SENSITIVE_KEYS (the starter's set plus `arguments`/`args`/`result`/
  `results`). The starter's exact-key match lets dotted GenAI keys such
  as `gen_ai.prompt.0.content` through unredacted (proven by the oracle
  smoke test); the Rust build redacts them. Tool NAMES (`gen_ai.tool.name`)
  are deliberately NOT sensitive (carried plainly in `tool_calls`).
  For the parity fixtures, segment-aware == exact-key (no divergence);
  for real spans with dotted prompt/completion keys, Rust redacts
  correctly where the oracle would not — a documented divergence in
  favor of correctness. Corrected oracle value for the sample span:
  payload_hash `101680c4b02fe17720cee4eef6b142c991615ff74fe4d9f85dce529971430a97`
  (the starter's own hash for that span, `8b242f5d…`, was computed over
  UNREDACTED dotted keys — its gap, not the target).
- **Two canonical-byte spellings, deliberately distinct.** The LEAF hash
  uses `canonical_bytes` (compact JSON plus trailing newline) per the
  system rule; the REDACTION digest and `payload_hash` use compact
  canonical JSON WITHOUT the trailing newline, matching the Python oracle
  (`canonical_json_bytes`). A redaction digest is
  `sha256(compact_json(value))`; a payload hash is
  `sha256(compact_json(redacted_genai_payload))`.
- **Canonicalization note.** The system's canonical bytes round floats to
  6 decimals (round6); the Python starter's `canonical_json_bytes` does
  NOT round. They agree only for floats with ≤6 decimals, so cross-check
  sample spans must use such values; `payload_hash` is defined with the
  SYSTEM's canonicalization (round6), and the divergence is documented.
- **What is NOT stored in the leaf:** the raw prompt text, the raw
  completion text, and the raw tool-call arguments. Those may contain
  personal data. The adapter hashes them into `payload_hash` and discards
  them. The leaf proves a payload with that hash was received; it does not
  retain the payload. This keeps the zero-PII property of the audit bundle.
  (If a deployment needs the raw text retained for its own 30-day record
  rule, that retention lives in the deployment's own record store — not in
  the IL² log — and is the deployment's responsibility, not the adapter's.)
- **Spans without GenAI attributes** are refused (not silently dropped into
  a generic leaf). The adapter returns a 400 naming the missing attributes.
  A refusal is logged as a leaf (kind `OTEL_REFUSED`) so the refusal itself
  is auditable — the same discipline as the scope gate.

## 4. Ingress endpoint and authentication

- **Endpoint:** `POST /v1/traces` on the sidecar (the adapter is a sidecar
  endpoint, not a separate service, so the leaf enters the spine directly
  with no extra hop). `POST /v1/logs` for GenAI log events, same mapping.
- **Authentication (required, not optional).** The adapter accepts spans
  only from an authenticated client. Two options, in order of preference:
  1. The gateway bearer secret (the same shared secret the gateway bridge
     checks in constant time before any session state is touched). The OTel
     exporter sends it as a bearer token. This is the recommended path for
     the pilot — one secret, already built.
  2. mTLS rung 3 (client certificate bound to the client identity) when the
     deployment has it. This is the fuller alternative and is a deployment
     decision, not a build decision.
  An unauthenticated span is refused (401) and the refusal is logged. The
  adapter never accepts an anonymous span — an anonymous ingress is a
  forgery vector, and the log's value depends on knowing who asserted each
  span.
  **As built:** bearer from the `Authorization: Bearer <secret>` header
  (case-insensitive prefix). Enforcement OFF (no secret configured) →
  503 "gateway auth not configured" (fail closed — never accept an
  anonymous span; NO leaf for the 503, it is an operator misconfiguration,
  not a client refusal). Enforcement ON + missing/invalid bearer → 401 +
  `OTEL_REFUSED` leaf (reason "unauthenticated"), reusing the
  GatewayAuthFailure-bucket leaf-suppression pattern so a flood can't
  bloat the spine.
- **Metrics (`POST /v1/metrics`, resourceMetrics) → 400 + dropped fault**
  (reason "metrics_signal_deferred"), NOT 501. Every received signal is
  either accepted or counted dropped, so the fault accounting stays exact;
  501 with no dropped count would leave the signal unaccounted.
- **Fault-leaf policy (as built, matches the reference e2e).** 400
  responses (metrics, malformed JSON, schema error, all-non-GenAI batch,
  unauthenticated) each write exactly one `OTEL_REFUSED` leaf. A 200 with
  malformed entries dropped writes one `OTEL_REFUSED` summary leaf (reason
  `malformed_signal_record`). Well-formed non-GenAI records in a mixed
  batch are reported in the response's dropped count only, NO leaf — the
  reference does not even count them as faults. An empty export (zero
  records, zero drops) → 200 accepted 0.
- **Rate limiting:** the adapter is subject to the sidecar's per-peer rate
  limiting (the same mechanism that protects the session endpoints). A
  flooding exporter is throttled, not allowed to fill the log.
  **As built:** the dispatch condition at http.rs:6270 was extended to
  include `POST /v1/*` (IP HttpMutation bucket; tenant bucket applies
  when `X-IL2-Client` is present).
- **Response:** on acceptance, the adapter returns the leaf's sequence
  number and its payload hash, so the client can confirm receipt. On
  refusal, it returns the reason. The adapter does not return the log's
  root or any other internal state.
  **As built:** 200 `{"accepted_leaves": N, "dropped_records": M,
  "leaf_sha256": [...], "leaf_seqs": [...]}` — `leaf_sha256` is the
  oracle hash of each accepted leaf (computed with the assigned seq),
  so a client can confirm receipt byte-for-byte. OTLP/JSON int64 fields
  (`startTimeUnixNano`, `timeUnixNano`, `intValue`) are encoded as
  STRINGS in OTLP HTTP/JSON — the extractor accepts both string and
  number forms.

## 5. How the leaf enters the spine and the witness pipeline

- The leaf is appended to the spine exactly like any other leaf (same
  hash chain, same checkpointing, same signing). No special path.
- The leaf is covered by the same checkpoint + witness pipeline: it is
  included in the next checkpoint, and that checkpoint is published to the
  configured witnesses (Rekor staging / S3 WORM) with the same outbox,
  retry, and re-drive behaviour. No OTel-specific witness path.
- The auditor's replay verifies OTel leaves the same way it verifies any
  leaf (signature, chain, key continuity) and additionally checks that each
  `OTEL_SPAN` leaf's `payload_hash` is well-formed and that its `source`
  names an authenticated client. The auditor does NOT re-fetch the span
  from the client — the span text is not retained, and the hash is the proof.
  **As built:** the spot check lives in `il2_fleet.py::_inspect_rust_leaf`
  (not the auditor — the auditor's `event_kind_of_leaf` returns None for
  OTEL events, which is correct: they are not governance events, and the
  provenance graph tolerates them). The OTEL_SPAN branch checks decision,
  source_trust, measurement_space, schema_version, signal_kind,
  payload_hash 64-hex, timestamp_ns non-negative int, NO top-level
  containment_state/risk_score/previous_witness_hash, trace_id/span_id
  non-empty string or null, client_fp sha256:64hex. The OTEL_REFUSED
  branch checks decision, source_trust, measurement_space, and a
  non-empty reason.
- The browser verifier (`il2-verify-ui`) renders OTel leaves as a distinct
  card, labelled "client-reported telemetry" with the scoping statement from
  §2, so an auditor never mistakes a client-reported span for a
  sidecar-measured decision.
  **As built:** `verify_core.js` gains an `otel` step (same trust-boundary
  checks as the Python spot check; the verdict requires it to pass) and
  the template gains a "Client-Reported Telemetry (OTel)" section with the
  §2 scoping statement plus a per-leaf table. Verified: an OTEL bundle
  (live test export) passes in the browser with the OTEL check row PASS
  (2 span leaves · 6 refused); the D4/D2/S3-D3 matrix still passes.
- **`/healthz` (as built).** Extended additively:
  `{"status": "ok", "leaf_count": N, "outbox": {"queued", "exhausted",
  "dropped"}, "outbox_summary": {"dropped", "exhausted"}}` via
  `witness_health()` totals summed like `health()` does. On a
  witness_health error it returns the bare `{"status": "ok"}` (never fail
  liveness).

## 6. Compatibility (what "works out of the box" actually means)

- **Bedrock:** the AWS OTel distro (ADOT) emits GenAI spans for Bedrock
  calls. The district/client points ADOT's OTLP exporter at the adapter.
- **OpenAI / Anthropic:** their SDKs' OTel instrumentation (or a thin
  OTel wrapper) emits `gen_ai.*` spans. The exporter points at the adapter.
- **LangChain:** LangChain's OTel tracing emits spans for chains, tools,
  and model calls. The exporter points at the adapter.
- **Datadog:** Datadog's OTel intake can forward `gen_ai.*` spans to the
  adapter (or the adapter can sit behind the Datadog agent's OTLP endpoint).
- The claim is "one-line exporter config," not "zero config." The client
  must (a) point their OTel exporter at the adapter URL, (b) present the
  bearer secret (or mTLS cert), and (c) emit `gen_ai.*` spans. That is the
  whole integration. No SDK rewrite, no per-vendor connector.

## 7. What the adapter does NOT do (honest limits, in the spec)

- It does not validate that a span's content is true, complete, or
  unaltered. It records what was asserted.
- It does not measure the model. It has no access to the model, the
  prompt as sent, or the completion as received — only to the span the
  client produced.
- It does not enforce scope, policy, or content safety on OTel spans. The
  scope gate applies to sidecar-measured sessions. An OTel span that
  describes a prohibited use is recorded as a span describing a prohibited
  use — the adapter does not block it, and the certificate must not claim
  it blocked it.
- It does not retain prompt/completion text (see §3). A deployment that
  needs the text retained must do so in its own record store.
- It does not make a deployment compliant. Compliance is a property of the
  whole deployment and a legal determination.

## 8. Acceptance criteria (before the adapter ships)

- [x] An OTel span from each of Bedrock (ADOT), OpenAI, Anthropic, and
  LangChain instrumentation is accepted and becomes an `OTEL_SPAN` leaf
  with the correct `payload_hash` (recomputed independently in Python).
  **PARTIAL — OpenAI-style proven.** The parity fixtures (OpenAI-style
  gen_ai span + GenAI log event) produce byte-identical oracle hashes
  in the Rust unit tests and the live test (trace `23e1b743…`,
  log `e7890d0b…`). Bedrock/Anthropic/LangChain spans are not yet
  exercised; they use the same `gen_ai.*` conventions, but no vendor
  span has been posted.
- [x] A span without GenAI attributes is refused (400) and the refusal is
  a log leaf (`OTEL_REFUSED`). **Proven live** (non-GenAI span batch →
  400 naming the missing gen_ai.* attributes + OTEL_REFUSED leaf).
- [x] An unauthenticated span is refused (401) and the refusal is logged.
  **Proven live** (no-bearer → 401, wrong bearer → 401, each with an
  OTEL_REFUSED leaf).
- [x] The raw prompt/completion text is NOT present in the log, the export,
  or the audit bundle — only `payload_hash`. (Verified by scanning the
  export for the test prompt text.) **Proven live** (boolean checks on
  the export for the prompt/completion/api_key-token markers: absent).
- [x] The auditor's replay verifies an `OTEL_SPAN` leaf and distinguishes
  it from sidecar-measured leaves (distinct leaf kind, distinct certificate
  scoping). **Proven live** (cold replay exit 0, verified [1..3];
  spot_check passes with the OTEL branches; `event_kind_of_leaf`
  returns None for OTEL events — they are not governance events).
- [x] The browser verifier renders an `OTEL_SPAN` leaf as a distinct
  "client-reported telemetry" card with the §2 scoping statement.
  **Proven** (OTEL bundle passes in the browser; OTEL check row PASS;
  card + per-leaf table rendered; D4/D2/S3-D3 matrix still green).
- [ ] A flooding exporter is rate-limited (the sidecar's per-peer limit
  engages) and does not fill the log. **NOT RUN.** The wiring is in
  place (`POST /v1/*` under the HttpMutation bucket) but no flood test
  was run.
- [ ] The adapter's leaves are covered by the witness pipeline (checkpoint
  + Rekor/S3 receipt) with the same outbox behaviour as any other leaf.
  **BY DESIGN, NOT LIVE-PROVEN.** OTEL leaves enter the spine via
  `Store::append` exactly like any other leaf and are covered by the
  next checkpoint (proven: checkpoint seq 3 cut over 9 leaves incl. 2
  OTEL + 6 refused). The live test ran with NO witness backends, so no
  OTEL checkpoint has been published to Rekor/S3 yet.
- [x] No new crate is introduced and the synchronous-only stack is preserved
  (no tokio/reqwest); the OTLP/HTTP JSON parsing uses the existing stack.
  **Proven** (serde_json + sha2 only; `cargo test` 312/312).
- [x] Metrics → 400 + dropped fault (not 501). **Proven live.**
- [x] Oracle parity: the Rust adapter's persisted OTEL_SPAN leaves,
  projected via `project_oracle_record` and canonicalized by the same
  rules, produce the same canonical bytes and leaf hashes as
  `otel_parity_fixtures/oracle_expected.json` for both fixture payloads.
  **Proven** (unit tests `parity_fixture_01/02_projection_matches_oracle`;
  live test response hashes match the oracle with seq/policy_pack_id
  substituted — see §3 note on the substitution).

## 9. Out of scope for this spec (future work, not this build)

- OTLP/gRPC transport (JSON first; gRPC is a follow-up).
- Per-vendor connectors. The point of OTLP is that there are none.
- Validating span truth or completeness. Not possible from the adapter's
  position, and not claimed.
- Applying the scope gate or content policy to OTel spans. The gate applies
  to sidecar-measured sessions; OTel spans are recorded, not gated.
- Retaining prompt/completion text in the log. The hash-only rule stands.
- The D4 staging TSA check. That is a separate build (TSA client wiring +
  trust-chain pinning + verification driver) and is queued after this spec.
