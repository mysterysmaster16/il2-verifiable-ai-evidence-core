// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! OpenTelemetry GenAI ingress adapter (Step 12, reconciled design).
//!
//! Pure ingestion/normalization logic for `POST /v1/traces` and
//! `POST /v1/logs`: OTLP/HTTP-JSON parsing, GenAI attribute
//! extraction, redaction-before-hashing, and `OTEL_SPAN` leaf
//! construction. The HTTP handlers live in [`crate::http`]; the
//! leaves they build are appended to the spine exactly like any
//! other leaf (same hash chain, checkpointing, signing, outbox,
//! witness pipeline). Recorded, NOT gated: no containment input,
//! no scope gate on OTel spans.
//!
//! Trust boundary (spec §2): an OTel span is client-asserted
//! telemetry, not sidecar measurement. The leaf proves a span
//! with a given content hash was received and recorded under a
//! named source identity; it does not prove the span is true.
//! Raw prompt/completion/tool-arg text is never stored — only
//! `payload_hash`. `containment_state`, `risk_score`, and
//! `previous_witness_hash` never appear on a leaf (ancestry is
//! checkpoint-level).
//!
//! Canonicalization: the system's rule (`merkle::CVal` — sorted
//! keys, compact separators, `ensure_ascii=True` escaping, floats
//! rounded to 6 decimals and rendered Python-style, int vs float
//! preserved). `serde_json::Value::Number` already distinguishes
//! i64/u64/f64, so no hand-rolled parser is needed; the partner's
//! Rust core parser is a cross-check oracle only, and its
//! hand-rolled SHA-256 is never used (the ledger hashes with the
//! audited `sha2` crate).
//!
//! Two canonical-byte spellings, deliberately distinct:
//! - The LEAF hash uses `canonical_bytes` (compact JSON plus the
//!   trailing newline), per the system rule — the store hashes
//!   leaves that way.
//! - The REDACTION digest and the `payload_hash` use the compact
//!   canonical JSON WITHOUT the trailing newline, matching the
//!   Python starter oracle (`canonical_json_bytes`). A redaction
//!   digest is `sha256(compact_json(value))`; a payload hash is
//!   `sha256(compact_json(redacted_genai_payload))`.
//!
//! Redaction (segment-aware — this is stricter than the Python
//! starter, whose exact-key match lets dotted GenAI keys such as
//! `gen_ai.prompt.0.content` through unredacted; see the
//! `redaction_is_segment_aware` test): a key is sensitive when any
//! dot-separated segment is in [`SENSITIVE_KEYS`]. Tool names are
//! NOT sensitive (they are carried plainly in `tool_calls`);
//! tool arguments/results are (the `arguments`/`args`/`result`/
//! `results` segments).
//!
//! The leaf stores the REDACTED full attribute map (and resource
//! attributes, and the log body) — so the record shows what the
//! client claimed, while raw prompt/completion/tool-arg text never
//! lands in the spine. Client-asserted `containment_state`,
//! `risk_score`, and `previous_witness_hash` survive INSIDE
//! `attributes` as client data (the oracle's resolution — byte
//! parity with `oracle_expected.json` requires it); they never
//! appear as top-level leaf fields, and the auditor/verifier must
//! never interpret `attributes.*` as governor state.

use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

use crate::merkle::{canonical_bytes, cval_from_json};

/// Leaf kind for OTel-sourced leaves (spec §3).
pub const OTEL_SPAN_EVENT: &str = "OTEL_SPAN";
/// Leaf kind for refused OTel submissions (spec §3).
pub const OTEL_REFUSED_EVENT: &str = "OTEL_REFUSED";
/// Schema version stamped on `OTEL_SPAN` leaves.
pub const OTEL_LEAF_SCHEMA_VERSION: &str = "il2.otel.leaf.v1";
/// The trust label every OTel leaf carries (spec §2).
pub const SOURCE_TRUST_CLIENT_ASSERTED: &str = "client_asserted_untrusted";
/// `measurement_space` for OTel leaves: client-asserted, not proxy.
pub const MEASUREMENT_SPACE_CLIENT_ASSERTED: &str = "client_asserted";

/// Sensitive attribute keys (partner starter's set, plus the
/// tool-call content segments `arguments`/`args`/`result`/
/// `results`, which the starter's set lacks but which carry the
/// same class of raw call content as `prompt`/`completion`). A
/// key is sensitive when it matches exactly OR when any
/// dot-separated segment matches — so `gen_ai.prompt.0.content`
/// is sensitive via the `prompt` and `content` segments, and
/// `gen_ai.tool.0.arguments` via `arguments`. Tool NAMES
/// (`gen_ai.tool.name`) are deliberately NOT sensitive: they are
/// carried plainly in `tool_calls`, so redacting them in
/// `attributes` would hide a name the leaf publishes anyway.
pub const SENSITIVE_KEYS: &[&str] = &[
    "prompt",
    "completion",
    "completions",
    "messages",
    "content",
    "input",
    "output",
    "authorization",
    "api_key",
    "apikey",
    "secret",
    "password",
    "token",
    "pii",
    "ssn",
    "email",
    "phone",
    "arguments",
    "args",
    "result",
    "results",
];

/// GenAI attribute prefixes (partner starter's set).
pub const GENAI_PREFIXES: &[&str] = &["gen_ai.", "llm.", "ai."];

/// Maximum string length kept verbatim; longer strings are
/// replaced by a truncated marker carrying their length and a
/// hash (partner starter's rule).
pub const MAX_VERBATIM_STRING_LEN: usize = 512;

/// A key is sensitive when any dot-separated segment (lowercased)
/// is in [`SENSITIVE_KEYS`].
pub fn is_sensitive_key(key: &str) -> bool {
    key.to_lowercase()
        .split('.')
        .any(|seg| SENSITIVE_KEYS.contains(&seg))
}

/// A GenAI attribute key (lowercased prefix match).
pub fn is_genai_key(key: &str) -> bool {
    let lower = key.to_lowercase();
    GENAI_PREFIXES.iter().any(|p| lower.starts_with(p))
}

/// Compact canonical JSON of a value, WITHOUT the trailing
/// newline (the redaction-digest / payload-hash spelling).
fn compact_canonical(v: &Value) -> String {
    cval_from_json(v).to_canonical()
}

/// SHA-256 hex of the compact canonical JSON of `v` (no trailing
/// newline). Used for redaction digests.
fn canonical_digest(v: &Value) -> String {
    crate::http::sha256_hex(compact_canonical(v).as_bytes())
}

/// Redact a JSON value before hashing or storage: sensitive keys
/// become `[REDACTED:sha256:<16>]` (the digest of the original
/// value's compact canonical JSON); strings over
/// [`MAX_VERBATIM_STRING_LEN`] become
/// `[TRUNCATED_REDACTED:len=N:sha256:<16>]` (the digest of the
/// raw string bytes). Numbers, bools, and null pass through
/// untouched, so int/float fidelity is preserved.
pub fn redact_value(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, val) in map {
                if is_sensitive_key(k) {
                    out.insert(
                        k.clone(),
                        Value::String(format!(
                            "[REDACTED:sha256:{}]",
                            &canonical_digest(val)[..16]
                        )),
                    );
                } else {
                    out.insert(k.clone(), redact_value(val));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_value).collect()),
        Value::String(s) => {
            if s.chars().count() > MAX_VERBATIM_STRING_LEN {
                let digest = crate::http::sha256_hex(s.as_bytes());
                Value::String(format!(
                    "[TRUNCATED_REDACTED:len={}:sha256:{}]",
                    s.chars().count(),
                    &digest[..16]
                ))
            } else {
                v.clone()
            }
        }
        _ => v.clone(),
    }
}

/// An OTLP int64: in OTLP/HTTP-JSON, int64 values are encoded as
/// strings; accept a JSON string or a JSON number.
pub fn otlp_int64(v: &Value) -> Option<i64> {
    match v {
        Value::String(s) => s.parse::<i64>().ok(),
        Value::Number(n) => n.as_i64(),
        _ => None,
    }
}

/// Convert an OTLP `AnyValue` JSON object into a plain JSON value.
/// `stringValue` → string, `boolValue` → bool, `intValue` → int,
/// `doubleValue` → float (even when the JSON number looks like an
/// integer, so `2` as a double stays `2.0`), `arrayValue` →
/// array, `kvlistValue` → object. Unrecognized shapes → null.
pub fn parse_otlp_attr_value(v: &Value) -> Value {
    let Some(obj) = v.as_object() else {
        return Value::Null;
    };
    if let Some(s) = obj.get("stringValue").and_then(|x| x.as_str()) {
        return Value::String(s.to_string());
    }
    if let Some(b) = obj.get("boolValue").and_then(|x| x.as_bool()) {
        return Value::Bool(b);
    }
    if let Some(i) = obj.get("intValue") {
        if let Some(n) = otlp_int64(i) {
            return Value::Number(n.into());
        }
        return Value::Null;
    }
    if let Some(d) = obj.get("doubleValue").and_then(|x| x.as_f64()) {
        return serde_json::Number::from_f64(d)
            .map(Value::Number)
            .unwrap_or(Value::Null);
    }
    if let Some(arr) = obj
        .get("arrayValue")
        .and_then(|x| x.as_object())
        .and_then(|m| m.get("values"))
        .and_then(|x| x.as_array())
    {
        return Value::Array(arr.iter().map(parse_otlp_attr_value).collect());
    }
    if let Some(entries) = obj
        .get("kvlistValue")
        .and_then(|x| x.as_object())
        .and_then(|m| m.get("values"))
        .and_then(|x| x.as_array())
    {
        let mut out = Map::new();
        for item in entries {
            if let Some(m) = item.as_object() {
                if let (Some(k), Some(val)) = (
                    m.get("key").and_then(|x| x.as_str()),
                    m.get("value"),
                ) {
                    out.insert(k.to_string(), parse_otlp_attr_value(val));
                }
            }
        }
        return Value::Object(out);
    }
    Value::Null
}

/// An OTLP attribute list (`[{key, value}]`) as a plain map.
pub fn attrs_to_map(attrs: &Value) -> Map<String, Value> {
    let mut out = Map::new();
    if let Some(list) = attrs.as_array() {
        for entry in list {
            if let Some(m) = entry.as_object() {
                if let (Some(k), Some(v)) = (
                    m.get("key").and_then(|x| x.as_str()),
                    m.get("value"),
                ) {
                    out.insert(k.to_string(), parse_otlp_attr_value(v));
                }
            }
        }
    }
    out
}

/// True when any key in the map is a GenAI attribute.
pub fn has_genai_attrs(attrs: &Map<String, Value>) -> bool {
    attrs.keys().any(|k| is_genai_key(k))
}

/// One extracted OTLP span.
#[derive(Debug, Clone, PartialEq)]
pub struct SpanData {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub name: Option<String>,
    pub start_ns: i64,
    pub end_ns: Option<i64>,
    pub attributes: Map<String, Value>,
    pub resource_attributes: Map<String, Value>,
    pub scope_name: Option<String>,
}

/// One extracted GenAI log record.
#[derive(Debug, Clone, PartialEq)]
pub struct LogData {
    pub trace_id: Option<String>,
    pub span_id: Option<String>,
    pub time_ns: i64,
    pub severity_text: Option<String>,
    pub attributes: Map<String, Value>,
    pub resource_attributes: Map<String, Value>,
    pub body: Option<Value>,
}

/// Extract spans from an OTLP/HTTP-JSON trace export. Returns the
/// spans and the count of malformed entries skipped (each skipped
/// entry is a drop the caller reports). `Err` only when
/// `resourceSpans` itself is missing or not a list — a bad
/// envelope is a 400, a bad span is a counted drop.
pub fn extract_spans(payload: &Value) -> Result<(Vec<SpanData>, usize), String> {
    let Some(list) = payload.get("resourceSpans").and_then(|v| v.as_array()) else {
        return Err("missing or non-list resourceSpans".to_string());
    };
    let mut spans = Vec::new();
    let mut dropped = 0usize;
    for rs in list {
        let Some(rs) = rs.as_object() else {
            dropped += 1;
            continue;
        };
        let resource_attributes = rs
            .get("resource")
            .and_then(|r| r.get("attributes"))
            .map(attrs_to_map)
            .unwrap_or_default();
        let Some(scope_spans) = rs.get("scopeSpans").and_then(|v| v.as_array()) else {
            dropped += 1;
            continue;
        };
        for ss in scope_spans {
            let Some(ss) = ss.as_object() else {
                dropped += 1;
                continue;
            };
            let scope_name = ss
                .get("scope")
                .and_then(|s| s.get("name"))
                .and_then(|n| n.as_str())
                .map(|s| s.to_string());
            let Some(span_list) = ss.get("spans").and_then(|v| v.as_array()) else {
                dropped += 1;
                continue;
            };
            for sp in span_list {
                let Some(sp) = sp.as_object() else {
                    dropped += 1;
                    continue;
                };
                let trace_id = sp
                    .get("traceId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let span_id = sp
                    .get("spanId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let start_ns = sp.get("startTimeUnixNano").and_then(otlp_int64);
                match (trace_id.is_empty(), span_id.is_empty(), start_ns) {
                    (false, false, Some(ns)) => spans.push(SpanData {
                        trace_id,
                        span_id,
                        parent_span_id: sp
                            .get("parentSpanId")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(|s| s.to_string()),
                        name: sp
                            .get("name")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string()),
                        start_ns: ns,
                        end_ns: sp.get("endTimeUnixNano").and_then(otlp_int64),
                        attributes: sp
                            .get("attributes")
                            .map(attrs_to_map)
                            .unwrap_or_default(),
                        resource_attributes: resource_attributes.clone(),
                        scope_name: scope_name.clone(),
                    }),
                    _ => dropped += 1,
                }
            }
        }
    }
    Ok((spans, dropped))
}

/// Extract GenAI log records from an OTLP/HTTP-JSON log export.
/// Only records carrying a GenAI attribute (or a GenAI body key)
/// are returned. Returns the records, the count of malformed
/// entries skipped, and the count of well-formed but non-GenAI
/// records skipped (the caller reports both; neither is silently
/// dropped). `Err` only when `resourceLogs` itself is missing or
/// not a list.
pub fn extract_genai_logs(
    payload: &Value,
) -> Result<(Vec<LogData>, usize, usize), String> {
    let Some(list) = payload.get("resourceLogs").and_then(|v| v.as_array()) else {
        return Err("missing or non-list resourceLogs".to_string());
    };
    let mut logs = Vec::new();
    let mut dropped_malformed = 0usize;
    let mut dropped_non_genai = 0usize;
    for rl in list {
        let Some(rl) = rl.as_object() else {
            dropped_malformed += 1;
            continue;
        };
        let resource_attributes = rl
            .get("resource")
            .and_then(|r| r.get("attributes"))
            .map(attrs_to_map)
            .unwrap_or_default();
        let Some(scope_logs) = rl.get("scopeLogs").and_then(|v| v.as_array()) else {
            dropped_malformed += 1;
            continue;
        };
        for sl in scope_logs {
            let Some(sl) = sl.as_object() else {
                dropped_malformed += 1;
                continue;
            };
            let Some(records) = sl.get("logRecords").and_then(|v| v.as_array()) else {
                dropped_malformed += 1;
                continue;
            };
            for lr in records {
                let Some(lr) = lr.as_object() else {
                    dropped_malformed += 1;
                    continue;
                };
                let attributes = lr.get("attributes").map(attrs_to_map).unwrap_or_default();
                let body = lr.get("body").map(parse_otlp_attr_value);
                let body_is_genai = match &body {
                    Some(Value::Object(m)) => m.keys().any(|k| is_genai_key(k)),
                    _ => false,
                };
                if !has_genai_attrs(&attributes) && !body_is_genai {
                    dropped_non_genai += 1;
                    continue;
                }
                let raw_ts = lr
                    .get("timeUnixNano")
                    .or_else(|| lr.get("observedTimeUnixNano"));
                let Some(ts_ns) = raw_ts.and_then(otlp_int64) else {
                    dropped_malformed += 1;
                    continue;
                };
                logs.push(LogData {
                    trace_id: lr
                        .get("traceId")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string()),
                    span_id: lr
                        .get("spanId")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string()),
                    time_ns: ts_ns,
                    severity_text: lr
                        .get("severityText")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string()),
                    attributes,
                    resource_attributes: resource_attributes.clone(),
                    body,
                });
            }
        }
    }
    Ok((logs, dropped_malformed, dropped_non_genai))
}

/// The GenAI payload of a span/log: the `gen_ai.*` (and `llm.*` /
/// `ai.*`) attributes, plus any GenAI keys from a log body dict.
/// Attributes win over body keys on collision. This is the map
/// that is redacted and hashed into `payload_hash` — it is never
/// stored.
pub fn genai_payload(attrs: &Map<String, Value>, body: Option<&Value>) -> Map<String, Value> {
    let mut out = BTreeMap::new();
    if let Some(Value::Object(m)) = body {
        for (k, v) in m {
            if is_genai_key(k) {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    for (k, v) in attrs {
        if is_genai_key(k) {
            out.insert(k.clone(), v.clone());
        }
    }
    out.into_iter().collect()
}

/// `payload_hash`: SHA-256 of the compact canonical JSON (no
/// trailing newline) of the REDACTED GenAI payload. The raw
/// prompt/completion/tool-arg text never reaches the hash input
/// unredacted, and never reaches the leaf.
pub fn payload_hash(attrs: &Map<String, Value>, body: Option<&Value>) -> String {
    let payload = genai_payload(attrs, body);
    let redacted = redact_value(&Value::Object(payload));
    crate::http::sha256_hex(compact_canonical(&redacted).as_bytes())
}

/// Model id: `gen_ai.response.model` if present, else
/// `gen_ai.request.model`.
pub fn model_of(attrs: &Map<String, Value>) -> Option<String> {
    attrs
        .get("gen_ai.response.model")
        .or_else(|| attrs.get("gen_ai.request.model"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

/// Usage tokens, when the span reports them.
pub fn usage_of(attrs: &Map<String, Value>) -> Option<Value> {
    let input = attrs
        .get("gen_ai.usage.input_tokens")
        .and_then(|v| v.as_i64());
    let output = attrs
        .get("gen_ai.usage.output_tokens")
        .and_then(|v| v.as_i64());
    if input.is_none() && output.is_none() {
        return None;
    }
    let mut m = Map::new();
    if let Some(i) = input {
        m.insert("input_tokens".to_string(), json!(i));
    }
    if let Some(o) = output {
        m.insert("output_tokens".to_string(), json!(o));
    }
    Some(Value::Object(m))
}

/// Finish reasons, when the span reports them.
pub fn finish_reasons_of(attrs: &Map<String, Value>) -> Option<Value> {
    attrs.get("gen_ai.response.finish_reasons").cloned()
}

/// Tool calls, from the raw (pre-redaction) attributes:
/// `gen_ai.tool.name` (string or array of strings) gives the
/// names; `gen_ai.tool.calls` (int) gives the count, else the
/// number of distinct names. Span events are NOT scanned here —
/// tool calls reported only as span events are covered by
/// `payload_hash` but not broken out (documented limitation).
pub fn tool_calls_of(attrs: &Map<String, Value>) -> Option<Value> {
    let mut names: Vec<String> = Vec::new();
    if let Some(v) = attrs.get("gen_ai.tool.name") {
        match v {
            Value::String(s) => names.push(s.clone()),
            Value::Array(items) => {
                for item in items {
                    if let Some(s) = item.as_str() {
                        names.push(s.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    if names.is_empty() {
        return None;
    }
    names.sort();
    names.dedup();
    let count = attrs
        .get("gen_ai.tool.calls")
        .and_then(|v| v.as_i64())
        .unwrap_or(names.len() as i64);
    Some(json!({"count": count, "names": names}))
}

/// Input for building an `OTEL_SPAN` leaf. The oracle record
/// fields (`span_name`, `scope_name`, `resource_attributes`,
/// `attributes`, `body`, `severity_text`) are stored on the leaf
/// so the persisted leaf projects byte-for-byte onto the oracle
/// record (see [`project_oracle_record`]). `trace_id`/`span_id`
/// are `Option` because log records may omit them (null on the
/// leaf); spans always carry them.
pub struct OtelLeafInput<'a> {
    pub node_id: &'a str,
    pub policy_fingerprint: &'a str,
    pub policy_pack_id: Option<&'a str>,
    pub source: &'a str,
    pub client_fp: &'a str,
    pub timestamp: &'a str,
    pub signal_kind: &'a str,
    pub trace_id: Option<&'a str>,
    pub span_id: Option<&'a str>,
    pub parent_span_id: Option<&'a str>,
    pub span_name: Option<&'a str>,
    pub timestamp_ns: i64,
    pub scope_name: Option<&'a str>,
    pub resource_attributes: &'a Map<String, Value>,
    pub attributes: &'a Map<String, Value>,
    pub body: Option<&'a Value>,
    pub severity_text: Option<&'a str>,
}

/// Build an `OTEL_SPAN` leaf (without `seq` — the store assigns
/// it). `timestamp` is the RFC 3339 span/log start time;
/// `timestamp_ns` is the exact nanosecond value. `source` is the
/// `gen_ai.system` plus the authenticated client fingerprint.
/// Fields absent from the span are omitted, never null-filled —
/// except the oracle record's always-present keys, which are
/// null when absent (trace: `parent_span_id`, `span_name`,
/// `scope_name`; log: `trace_id`, `span_id`, `severity_text`,
/// `body`). Log leaves OMIT `parent_span_id`/`span_name`/
/// `scope_name` entirely (the oracle's log extraction never
/// captures them); trace leaves OMIT `body`/`severity_text`.
///
/// The stored `attributes` are the FULL span/log attribute map,
/// REDACTED (see [`redact_value`]) — never the raw map. The
/// derived fields (`model`, `usage`, `finish_reasons`,
/// `tool_calls`) are extracted from the RAW attributes before
/// redaction. `payload_hash` is the hash of the redacted GenAI
/// payload only. Top-level `containment_state`, `risk_score`,
/// and `previous_witness_hash` are NEVER set, even when the
/// client asserted them — they survive only inside `attributes`
/// as client data.
pub fn build_otel_leaf(input: &OtelLeafInput<'_>) -> Value {
    let is_log = input.signal_kind == "genai_log";
    let mut leaf = json!({
        "session_id": "system",
        "node_id": input.node_id,
        "event": OTEL_SPAN_EVENT,
        "decision": OTEL_SPAN_EVENT,
        "policy_fingerprint": input.policy_fingerprint,
        "measurement_space": MEASUREMENT_SPACE_CLIENT_ASSERTED,
        "timestamp": input.timestamp,
        "timestamp_ns": input.timestamp_ns,
        "input_hash": "",
        "output_hash": "",
        "schema_version": OTEL_LEAF_SCHEMA_VERSION,
        "signal_kind": input.signal_kind,
        "source_trust": SOURCE_TRUST_CLIENT_ASSERTED,
        "source": input.source,
        "client_fp": input.client_fp,
        "resource_attributes": redact_value(&Value::Object(input.resource_attributes.clone())),
        "attributes": redact_value(&Value::Object(input.attributes.clone())),
        "payload_hash": payload_hash(input.attributes, input.body),
    });
    match input.trace_id {
        Some(t) => leaf["trace_id"] = json!(t),
        None => leaf["trace_id"] = Value::Null,
    }
    match input.span_id {
        Some(s) => leaf["span_id"] = json!(s),
        None => leaf["span_id"] = Value::Null,
    }
    match input.policy_pack_id {
        Some(p) => leaf["policy_pack_id"] = json!(p),
        None => leaf["policy_pack_id"] = Value::Null,
    }
    if is_log {
        match input.severity_text {
            Some(s) => leaf["severity_text"] = json!(s),
            None => leaf["severity_text"] = Value::Null,
        }
        match input.body {
            Some(b) => leaf["body"] = redact_value(b),
            None => leaf["body"] = Value::Null,
        }
    } else {
        match input.parent_span_id {
            Some(p) => leaf["parent_span_id"] = json!(p),
            None => leaf["parent_span_id"] = Value::Null,
        }
        match input.span_name {
            Some(n) => leaf["span_name"] = json!(n),
            None => leaf["span_name"] = Value::Null,
        }
        match input.scope_name {
            Some(s) => leaf["scope_name"] = json!(s),
            None => leaf["scope_name"] = Value::Null,
        }
    }
    if let Some(m) = model_of(input.attributes) {
        leaf["model"] = json!(m);
    }
    if let Some(u) = usage_of(input.attributes) {
        leaf["usage"] = u;
    }
    if let Some(f) = finish_reasons_of(input.attributes) {
        leaf["finish_reasons"] = f;
    }
    if let Some(t) = tool_calls_of(input.attributes) {
        leaf["tool_calls"] = t;
    }
    leaf
}

/// Project a persisted `OTEL_SPAN` leaf onto the oracle record
/// shape: exactly the fields the Python oracle's
/// `oracle_expected.json` carries, no more. `seq` is read from
/// the leaf (the store assigned it). The projection is what the
/// parity check canonicalizes — the Rust leaf carries the sidecar
/// envelope and derived fields on top, which the oracle record
/// does not have.
pub fn project_oracle_record(leaf: &Value) -> Value {
    let get = |k: &str| leaf.get(k).cloned().unwrap_or(Value::Null);
    let mut rec = Map::new();
    rec.insert("schema_version".to_string(), get("schema_version"));
    rec.insert("signal_kind".to_string(), get("signal_kind"));
    rec.insert("trace_id".to_string(), get("trace_id"));
    rec.insert("span_id".to_string(), get("span_id"));
    rec.insert("timestamp_ns".to_string(), get("timestamp_ns"));
    rec.insert(
        "resource_attributes".to_string(),
        get("resource_attributes"),
    );
    rec.insert("attributes".to_string(), get("attributes"));
    rec.insert("seq".to_string(), get("seq"));
    rec.insert("policy_pack_id".to_string(), get("policy_pack_id"));
    rec.insert("source_trust".to_string(), get("source_trust"));
    match leaf.get("signal_kind").and_then(|v| v.as_str()) {
        Some("genai_log") => {
            rec.insert("severity_text".to_string(), get("severity_text"));
            rec.insert("body".to_string(), get("body"));
        }
        _ => {
            rec.insert("parent_span_id".to_string(), get("parent_span_id"));
            rec.insert("span_name".to_string(), get("span_name"));
            rec.insert("scope_name".to_string(), get("scope_name"));
        }
    }
    Value::Object(rec)
}

/// The oracle leaf hash: plain SHA-256 of the compact canonical
/// JSON (no trailing newline) of the oracle record. This is NOT
/// the spine's RFC 6962 leaf hash (`SHA256(0x00 || canonical
/// bytes with trailing newline)`) — the two hash different byte
/// strings by design. Parity is: same record bytes → same
/// `oracle_leaf_hash`.
pub fn oracle_leaf_hash(record: &Value) -> String {
    crate::http::sha256_hex(compact_canonical(record).as_bytes())
}

/// Build an `OTEL_REFUSED` leaf: the auditable record of a
/// refused OTel submission. `reason` names the refusal
/// (e.g. `unauthenticated`, `no_genai_attributes`,
/// `invalid_payload`, `schema_parse_error`); `details` carries
/// the diagnostic (never raw request bytes).
pub fn build_otel_refused_leaf(
    node_id: &str,
    policy_fingerprint: &str,
    timestamp: &str,
    reason: &str,
    details: Value,
) -> Value {
    json!({
        "session_id": "system",
        "node_id": node_id,
        "event": OTEL_REFUSED_EVENT,
        "decision": OTEL_REFUSED_EVENT,
        "policy_fingerprint": policy_fingerprint,
        "measurement_space": MEASUREMENT_SPACE_CLIENT_ASSERTED,
        "timestamp": timestamp,
        "input_hash": "",
        "output_hash": "",
        "schema_version": OTEL_LEAF_SCHEMA_VERSION,
        "source_trust": SOURCE_TRUST_CLIENT_ASSERTED,
        "reason": reason,
        "details": details,
    })
}

/// Canonical bytes of a value under the system rule (compact
/// sorted JSON plus the trailing newline). Re-exported for the
/// handler's redaction-digest cross-checks in tests.
pub fn canonical_bytes_of(v: &Value) -> Vec<u8> {
    canonical_bytes(&cval_from_json(v))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::CVal;

    fn parse(s: &str) -> Value {
        serde_json::from_str(s).expect("test JSON parses")
    }

    #[test]
    fn serde_json_preserves_int_vs_float() {
        // The question the partner's hand-rolled parser was meant
        // to answer: serde_json::Number already distinguishes
        // i64/u64/f64 — "1.0" parses as f64, "1" as i64 — and
        // cval_from_json keeps the distinction into canonical
        // bytes. No hand-rolled parser needed.
        let v = parse(r#"{"i": 120, "f": 0.7, "g": 5.341739, "h": 1.0, "z": 0.0}"#);
        let c = cval_from_json(&v);
        assert_eq!(
            c,
            CVal::Object(
                [
                    ("i".to_string(), CVal::Int(120)),
                    ("f".to_string(), CVal::Float(0.7)),
                    ("g".to_string(), CVal::Float(5.341739)),
                    ("h".to_string(), CVal::Float(1.0)),
                    ("z".to_string(), CVal::Float(0.0)),
                ]
                .into_iter()
                .collect()
            )
        );
        assert_eq!(
            String::from_utf8(canonical_bytes(&c)).unwrap(),
            "{\"f\":0.7,\"g\":5.341739,\"h\":1.0,\"i\":120,\"z\":0.0}\n"
        );
    }

    #[test]
    fn otlp_attr_values_convert() {
        assert_eq!(
            parse_otlp_attr_value(&parse(r#"{"stringValue": "openai"}"#)),
            json!("openai")
        );
        assert_eq!(
            parse_otlp_attr_value(&parse(r#"{"boolValue": true}"#)),
            json!(true)
        );
        // intValue as a JSON string (OTLP/HTTP-JSON int64 encoding).
        assert_eq!(
            parse_otlp_attr_value(&parse(r#"{"intValue": "120"}"#)),
            json!(120)
        );
        // intValue as a JSON number.
        assert_eq!(
            parse_otlp_attr_value(&parse(r#"{"intValue": 120}"#)),
            json!(120)
        );
        // doubleValue stays a float even for an integer-looking value.
        let d = parse_otlp_attr_value(&parse(r#"{"doubleValue": 2}"#));
        assert!(d.is_f64());
        assert_eq!(d, json!(2.0));
        assert_eq!(
            parse_otlp_attr_value(&parse(r#"{"doubleValue": 0.1425}"#)),
            json!(0.1425)
        );
        assert_eq!(
            parse_otlp_attr_value(
                &parse(r#"{"arrayValue": {"values": [{"stringValue": "stop"}]}}"#)
            ),
            json!(["stop"])
        );
        assert_eq!(
            parse_otlp_attr_value(
                &parse(r#"{"kvlistValue": {"values": [{"key": "a", "value": {"intValue": "3"}}]}}"#)
            ),
            json!({"a": 3})
        );
        assert_eq!(parse_otlp_attr_value(&parse(r#"{"unknown": 1}"#)), Value::Null);
    }

    #[test]
    fn redaction_matches_oracle_on_exact_keys() {
        // Oracle case A (partner starter, verified 2026-11-28):
        // prompt redacts to sha256 of the compact canonical JSON
        // of the string value (quotes, no trailing newline).
        let v = parse(
            r#"{"prompt": "What is the capital of France?", "count": 3, "ratio": 0.1425, "model": "gpt-4o-mini"}"#,
        );
        let red = redact_value(&v);
        assert_eq!(
            red["prompt"],
            json!("[REDACTED:sha256:1b997d5ad21df831]")
        );
        assert_eq!(red["count"], json!(3));
        assert_eq!(red["ratio"], json!(0.1425));
        assert_eq!(
            compact_canonical(&red),
            "{\"count\":3,\"model\":\"gpt-4o-mini\",\"prompt\":\"[REDACTED:sha256:1b997d5ad21df831]\",\"ratio\":0.1425}"
        );
    }

    #[test]
    fn redaction_is_segment_aware() {
        // The starter's exact-key match lets dotted GenAI keys
        // through unredacted (its own smoke test shows the raw
        // prompt surviving). The Rust rule redacts any key whose
        // dot-separated segments include a sensitive key. This
        // test pins the CORRECTED behaviour, not the oracle's gap.
        let v = parse(
            r#"{"gen_ai.prompt.0.content": "What is the capital of France?", "gen_ai.completion.0.content": "The capital of France is Paris.", "gen_ai.system": "openai", "gen_ai.tool.0.arguments": "{\"city\": \"Paris\"}", "gen_ai.tool.name": "get_weather"}"#,
        );
        let red = redact_value(&v);
        assert_eq!(
            red["gen_ai.prompt.0.content"],
            json!("[REDACTED:sha256:1b997d5ad21df831]")
        );
        assert!(
            red["gen_ai.completion.0.content"]
                .as_str()
                .unwrap()
                .starts_with("[REDACTED:sha256:")
        );
        assert_eq!(red["gen_ai.system"], json!("openai"));
        // Tool ARGUMENTS are redacted (raw call content); the tool
        // NAME is not sensitive — it is carried plainly in
        // tool_calls, so redacting it here would hide a name the
        // leaf publishes anyway.
        assert!(
            red["gen_ai.tool.0.arguments"]
                .as_str()
                .unwrap()
                .starts_with("[REDACTED:sha256:")
        );
        assert_eq!(red["gen_ai.tool.name"], json!("get_weather"));
        // Non-sensitive dotted keys pass through untouched.
        let v2 = parse(r#"{"gen_ai.usage.input_tokens": 120, "gen_ai.request.max_tokens": 100}"#);
        let red2 = redact_value(&v2);
        assert_eq!(red2["gen_ai.usage.input_tokens"], json!(120));
        assert_eq!(red2["gen_ai.request.max_tokens"], json!(100));
    }

    #[test]
    fn redaction_truncates_long_strings() {
        let long = "x".repeat(600);
        let v = json!({"note": long});
        let red = redact_value(&v);
        let s = red["note"].as_str().unwrap();
        assert!(s.starts_with("[TRUNCATED_REDACTED:len=600:sha256:"));
        assert_eq!(s.len(), "[TRUNCATED_REDACTED:len=600:sha256:".len() + 16 + 1);
    }

    #[test]
    fn redaction_recurses_into_nested_values() {
        // Oracle case B: nested exact keys redact too.
        let v = parse(r#"{"gen_ai": {"prompt": "secret text", "system": "openai"}, "n": 1}"#);
        let red = redact_value(&v);
        assert_eq!(
            compact_canonical(&red),
            "{\"gen_ai\":{\"prompt\":\"[REDACTED:sha256:35db68b87c003323]\",\"system\":\"openai\"},\"n\":1}"
        );
    }

    #[test]
    fn canonical_matches_oracle_on_unicode_and_floats() {
        // Oracle case C: ensure_ascii escaping; case D: float rendering.
        let v = parse(r#"{"note": "café ☕", "a": 1.0, "b": 0.0, "c": 5.341739, "d": 1000000.0, "e": 7}"#);
        let red = redact_value(&v);
        assert_eq!(
            compact_canonical(&red),
            "{\"a\":1.0,\"b\":0.0,\"c\":5.341739,\"d\":1000000.0,\"e\":7,\"note\":\"caf\\u00e9 \\u2615\"}"
        );
    }

    #[test]
    fn payload_hash_matches_corrected_oracle() {
        // The sample OpenAI span (oracle_smoke_test.py). The
        // starter's own payload_hash for this span is
        // 8b242f5d… — computed over UNREDACTED dotted keys (its
        // redaction gap). The corrected hash below is computed
        // over the segment-aware redacted payload (independently
        // derived in Python with the corrected rule, 2026-11-28).
        // The raw prompt/completion text must not survive.
        let payload: Value = serde_json::from_str(
            include_str!("../../otel_adapter/oracle_sample_span.json"),
        )
        .unwrap();
        let (spans, dropped) = extract_spans(&payload).unwrap();
        assert_eq!(dropped, 0);
        assert_eq!(spans.len(), 1);
        let span = &spans[0];
        assert_eq!(span.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(span.span_id, "00f067aa0ba902b7");
        assert_eq!(span.start_ns, 1764345600123456000);
        assert!(span.attributes["gen_ai.usage.input_tokens"].is_i64());
        assert!(span.attributes["gen_ai.request.temperature"].is_f64());
        let hash = payload_hash(&span.attributes, None);
        assert_eq!(
            hash,
            "101680c4b02fe17720cee4eef6b142c991615ff74fe4d9f85dce529971430a97"
        );
        // The redacted payload itself carries no raw text.
        let payload_map = genai_payload(&span.attributes, None);
        let redacted = redact_value(&Value::Object(payload_map));
        let bytes = compact_canonical(&redacted);
        assert!(!bytes.contains("capital of France"));
        assert!(!bytes.contains("Paris"));
        assert_eq!(
            bytes,
            "{\"gen_ai.completion.0.content\":\"[REDACTED:sha256:3eb3f24a6742f0eb]\",\"gen_ai.prompt.0.content\":\"[REDACTED:sha256:1b997d5ad21df831]\",\"gen_ai.request.model\":\"gpt-4o-mini\",\"gen_ai.request.temperature\":0.7,\"gen_ai.response.finish_reasons\":[\"stop\"],\"gen_ai.response.model\":\"gpt-4o-mini\",\"gen_ai.response.risk_score\":0.1425,\"gen_ai.system\":\"openai\",\"gen_ai.usage.input_tokens\":120,\"gen_ai.usage.output_tokens\":45}"
        );
    }

    #[test]
    fn extract_spans_counts_malformed_entries() {
        let payload = parse(
            r#"{"resourceSpans": [
                {"resource": {"attributes": []}, "scopeSpans": [{"spans": [
                    {"traceId": "t1", "spanId": "s1", "startTimeUnixNano": "1000", "attributes": []},
                    {"spanId": "s2", "startTimeUnixNano": "1000"},
                    {"traceId": "t3", "spanId": "s3", "startTimeUnixNano": "not-a-number"}
                ]}]},
                {"not": "a resource span"},
                {"resource": {"attributes": []}, "scopeSpans": "not-a-list"}
            ]}"#,
        );
        let (spans, dropped) = extract_spans(&payload).unwrap();
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].trace_id, "t1");
        assert_eq!(dropped, 4);
        assert!(extract_spans(&parse(r#"{}"#)).is_err());
        assert!(extract_spans(&parse(r#"{"resourceSpans": {}}"#)).is_err());
    }

    #[test]
    fn extract_logs_keeps_only_genai_records() {
        let payload = parse(
            r#"{"resourceLogs": [{"resource": {"attributes": []}, "scopeLogs": [{"logRecords": [
                {"timeUnixNano": "2000", "severityText": "INFO", "traceId": "t1", "spanId": "s1",
                 "attributes": [{"key": "gen_ai.system", "value": {"stringValue": "openai"}}],
                 "body": {"stringValue": "gen_ai event"}},
                {"timeUnixNano": "2001", "severityText": "INFO",
                 "attributes": [{"key": "http.status_code", "value": {"intValue": "200"}}],
                 "body": {"stringValue": "plain http log"}},
                {"timeUnixNano": "bad", "attributes": [{"key": "gen_ai.system", "value": {"stringValue": "openai"}}]}
            ]}]}]}"#,
        );
        let (logs, dropped_malformed, dropped_non_genai) =
            extract_genai_logs(&payload).unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].time_ns, 2000);
        assert_eq!(logs[0].trace_id.as_deref(), Some("t1"));
        assert_eq!(dropped_malformed, 1);
        assert_eq!(dropped_non_genai, 1);
        assert!(extract_genai_logs(&parse(r#"{}"#)).is_err());
    }

    #[test]
    fn leaf_builder_never_carries_forbidden_fields() {
        let attrs = parse(
            r#"{"gen_ai.system": "openai", "gen_ai.request.model": "gpt-4o-mini", "gen_ai.response.model": "gpt-4o-mini",
               "gen_ai.usage.input_tokens": 120, "gen_ai.usage.output_tokens": 45,
               "gen_ai.response.finish_reasons": ["stop"],
               "gen_ai.prompt.0.content": "What is the capital of France?",
               "gen_ai.tool.name": "get_weather", "gen_ai.tool.calls": 2,
               "containment_state": "client_claimed_safe", "risk_score": 0.01,
               "previous_witness_hash": "sha256:client_spoofed_ancestry"}"#,
        );
        let attrs = attrs.as_object().unwrap().clone();
        let empty = Map::new();
        let leaf = build_otel_leaf(&OtelLeafInput {
            node_id: "sidecar-test",
            policy_fingerprint: "test-policy",
            policy_pack_id: Some("pack-1"),
            source: "openai@sha256:abc",
            client_fp: "sha256:abc",
            timestamp: "2026-11-28T12:00:00Z",
            signal_kind: "trace_span",
            trace_id: Some("4bf92f3577b34da6a3ce929d0e0e4736"),
            span_id: Some("00f067aa0ba902b7"),
            parent_span_id: None,
            span_name: Some("gen_ai.chat.completion"),
            timestamp_ns: 1764345600123456000,
            scope_name: Some("il2.genai.tracer"),
            resource_attributes: &empty,
            attributes: &attrs,
            body: None,
            severity_text: None,
        });
        assert_eq!(leaf["event"], json!("OTEL_SPAN"));
        assert_eq!(leaf["decision"], json!("OTEL_SPAN"));
        assert_eq!(leaf["source_trust"], json!("client_asserted_untrusted"));
        assert_eq!(leaf["measurement_space"], json!("client_asserted"));
        assert_eq!(leaf["model"], json!("gpt-4o-mini"));
        assert_eq!(leaf["usage"], json!({"input_tokens": 120, "output_tokens": 45}));
        assert_eq!(leaf["finish_reasons"], json!(["stop"]));
        assert_eq!(leaf["tool_calls"], json!({"count": 2, "names": ["get_weather"]}));
        assert_eq!(leaf["parent_span_id"], Value::Null);
        assert_eq!(leaf["span_name"], json!("gen_ai.chat.completion"));
        assert_eq!(leaf["scope_name"], json!("il2.genai.tracer"));
        assert_eq!(leaf["policy_pack_id"], json!("pack-1"));
        // Forbidden as TOP-LEVEL leaf fields, even though the span
        // asserted them. They survive ONLY inside `attributes` as
        // client data (the oracle's resolution).
        assert!(leaf.get("containment_state").is_none());
        assert!(leaf.get("risk_score").is_none());
        assert!(leaf.get("previous_witness_hash").is_none());
        assert_eq!(
            leaf["attributes"]["containment_state"],
            json!("client_claimed_safe")
        );
        assert_eq!(leaf["attributes"]["risk_score"], json!(0.01));
        assert_eq!(
            leaf["attributes"]["previous_witness_hash"],
            json!("sha256:client_spoofed_ancestry")
        );
        // No raw prompt text anywhere in the leaf — but the
        // client-asserted containment claim IS present, inside
        // attributes, as client data (the oracle's resolution).
        let leaf_str = serde_json::to_string(&leaf).unwrap();
        assert!(!leaf_str.contains("capital of France"));
        assert!(leaf_str.contains("client_claimed_safe"));
        // payload_hash is well-formed.
        let ph = leaf["payload_hash"].as_str().unwrap();
        assert_eq!(ph.len(), 64);
        assert!(ph.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn parity_fixture_01_projection_matches_oracle() {
        // Fixture 01 (valid traces) through the Rust extractor +
        // leaf builder, projected onto the oracle record shape,
        // must canonicalize byte-for-byte to the oracle's
        // canonical_json_ascii and hash to its leaf_sha256. The
        // fixture's api_key value is a real secret string in the
        // file; only its digest is asserted here, never the value.
        let payload: Value = serde_json::from_str(
            include_str!("../../otel_adapter/otel_parity_fixtures/01_traces_valid.json"),
        )
        .unwrap();
        let oracle: Value = serde_json::from_str(
            include_str!("../../otel_adapter/otel_parity_fixtures/oracle_expected.json"),
        )
        .unwrap();
        let expected = &oracle["leaves"][0];
        let (spans, dropped) = extract_spans(&payload).unwrap();
        assert_eq!(dropped, 0);
        assert_eq!(spans.len(), 1);
        let span = &spans[0];
        let mut leaf = build_otel_leaf(&OtelLeafInput {
            node_id: "sidecar-test",
            policy_fingerprint: "test-policy",
            policy_pack_id: Some("oracle-parity-v1"),
            source: "openai@sha256:abc",
            client_fp: "sha256:abc",
            timestamp: "2026-11-28T12:00:00Z",
            signal_kind: "trace_span",
            trace_id: Some(&span.trace_id),
            span_id: Some(&span.span_id),
            parent_span_id: span.parent_span_id.as_deref(),
            span_name: span.name.as_deref(),
            timestamp_ns: span.start_ns,
            scope_name: span.scope_name.as_deref(),
            resource_attributes: &span.resource_attributes,
            attributes: &span.attributes,
            body: None,
            severity_text: None,
        });
        leaf["seq"] = json!(1);
        let record = project_oracle_record(&leaf);
        assert_eq!(
            compact_canonical(&record),
            expected["canonical_json_ascii"].as_str().unwrap()
        );
        assert_eq!(
            oracle_leaf_hash(&record),
            expected["leaf_sha256"].as_str().unwrap()
        );
        // The redacted attributes carry the oracle's digests.
        assert_eq!(
            record["attributes"]["prompt"],
            json!("[REDACTED:sha256:a2cfeb97da0e0a74]")
        );
        assert_eq!(
            record["attributes"]["api_key"],
            json!("[REDACTED:sha256:8c4ccbf9ee8eebb0]")
        );
    }

    #[test]
    fn parity_fixture_02_projection_matches_oracle() {
        // Fixture 02 (GenAI log + one non-GenAI log) through the
        // Rust extractor + leaf builder: the GenAI record projects
        // byte-for-byte onto the oracle's second expected leaf;
        // the non-GenAI record is dropped, not a leaf.
        let payload: Value = serde_json::from_str(
            include_str!("../../otel_adapter/otel_parity_fixtures/02_logs_genai_and_non_genai.json"),
        )
        .unwrap();
        let oracle: Value = serde_json::from_str(
            include_str!("../../otel_adapter/otel_parity_fixtures/oracle_expected.json"),
        )
        .unwrap();
        let expected = &oracle["leaves"][1];
        let (logs, dropped_malformed, dropped_non_genai) =
            extract_genai_logs(&payload).unwrap();
        assert_eq!(dropped_malformed, 0);
        assert_eq!(dropped_non_genai, 1);
        assert_eq!(logs.len(), 1);
        let log = &logs[0];
        let mut leaf = build_otel_leaf(&OtelLeafInput {
            node_id: "sidecar-test",
            policy_fingerprint: "test-policy",
            policy_pack_id: Some("oracle-parity-v1"),
            source: "sha256:abc",
            client_fp: "sha256:abc",
            timestamp: "2026-11-28T12:00:00Z",
            signal_kind: "genai_log",
            trace_id: log.trace_id.as_deref(),
            span_id: log.span_id.as_deref(),
            parent_span_id: None,
            span_name: None,
            timestamp_ns: log.time_ns,
            scope_name: None,
            resource_attributes: &log.resource_attributes,
            attributes: &log.attributes,
            body: log.body.as_ref(),
            severity_text: log.severity_text.as_deref(),
        });
        leaf["seq"] = json!(2);
        let record = project_oracle_record(&leaf);
        assert_eq!(
            compact_canonical(&record),
            expected["canonical_json_ascii"].as_str().unwrap()
        );
        assert_eq!(
            oracle_leaf_hash(&record),
            expected["leaf_sha256"].as_str().unwrap()
        );
        assert_eq!(
            record["attributes"]["completion"],
            json!("[REDACTED:sha256:70a8c5b2dd277423]")
        );
        // Log leaves omit the trace-only keys entirely.
        assert!(record.get("parent_span_id").is_none());
        assert!(record.get("span_name").is_none());
        assert!(record.get("scope_name").is_none());
    }

    #[test]
    fn refused_leaf_shape() {
        let leaf = build_otel_refused_leaf(
            "sidecar-test",
            "test-policy",
            "2026-11-28T12:00:00Z",
            "no_genai_attributes",
            json!({"missing": "gen_ai.* attributes"}),
        );
        assert_eq!(leaf["event"], json!("OTEL_REFUSED"));
        assert_eq!(leaf["reason"], json!("no_genai_attributes"));
        assert_eq!(leaf["measurement_space"], json!("client_asserted"));
    }
}
