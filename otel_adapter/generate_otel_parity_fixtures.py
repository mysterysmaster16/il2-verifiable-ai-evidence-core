#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Generate deterministic OTLP trace and GenAI log parity fixtures for Python & Rust tests."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

import otel_sidecar_adapter as adapter


def build_trace_fixture() -> dict[str, Any]:
    """Deterministic OTLP /v1/traces payload with int/float cases, redaction targets, and spoofed fields."""
    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "il2-sidecar-oracle-test"}},
                        {"key": "deployment.environment", "value": {"stringValue": "staging"}},
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {"name": "il2.genai.tracer", "version": "1.0.0"},
                        "spans": [
                            {
                                "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
                                "spanId": "00f067aa0ba902b7",
                                "parentSpanId": "0000000000000001",
                                "name": "gen_ai.chat.completion",
                                "startTimeUnixNano": "1764345600123456000",
                                "attributes": [
                                    {"key": "gen_ai.system", "value": {"stringValue": "openai"}},
                                    {"key": "gen_ai.request.model", "value": {"stringValue": "gpt-4o-mini"}},
                                    # Int vs float fidelity test cases (including 5.341739 and 5 vs 5.0)
                                    {"key": "test.int_120", "value": {"intValue": "120"}},
                                    {"key": "test.int_5", "value": {"intValue": "5"}},
                                    {"key": "test.float_pi_tail", "value": {"doubleValue": 5.341739}},
                                    {"key": "test.float_whole", "value": {"doubleValue": 5.0}},
                                    # Redaction targets (must be redacted before hashing)
                                    {
                                        "key": "prompt",
                                        "value": {"stringValue": "RAW_PROMPT_SECRET_NEVER_IN_HASH"},
                                    },
                                    {
                                        "key": "api_key",
                                        "value": {"stringValue": "sk-proj-secret-token-9999"},
                                    },
                                    # Client-asserted containment/risk/ancestry fields (must never gate or sit in leaf)
                                    {
                                        "key": "containment_state",
                                        "value": {"stringValue": "client_claimed_safe"},
                                    },
                                    {
                                        "key": "risk_score",
                                        "value": {"doubleValue": 0.01},
                                    },
                                    {
                                        "key": "previous_witness_hash",
                                        "value": {"stringValue": "sha256:client_spoofed_ancestry"},
                                    },
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }


def build_logs_fixture() -> dict[str, Any]:
    """Deterministic OTLP /v1/logs payload with GenAI log + non-GenAI log (filtered out)."""
    return {
        "resourceLogs": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "il2-sidecar-oracle-test"}}
                    ]
                },
                "scopeLogs": [
                    {
                        "scope": {"name": "il2.genai.logs"},
                        "logRecords": [
                            {
                                "timeUnixNano": "1764345601500000000",
                                "severityText": "INFO",
                                "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
                                "spanId": "00f067aa0ba902b7",
                                "attributes": [
                                    {"key": "gen_ai.operation.name", "value": {"stringValue": "tool_call"}},
                                    {"key": "gen_ai.usage.output_tokens", "value": {"intValue": "42"}},
                                    {"key": "gen_ai.request.temperature", "value": {"doubleValue": 0.75}},
                                    {
                                        "key": "completion",
                                        "value": {"stringValue": "RAW_COMPLETION_SECRET_NEVER_IN_HASH"},
                                    },
                                ],
                                "body": {
                                    "kvlistValue": {
                                        "values": [
                                            {"key": "gen_ai.event.name", "value": {"stringValue": "choice"}},
                                            {"key": "status", "value": {"stringValue": "ok"}},
                                        ]
                                    }
                                },
                            },
                            {
                                # Non-GenAI log record: must be ignored without error
                                "timeUnixNano": "1764345602000000000",
                                "severityText": "DEBUG",
                                "attributes": [
                                    {"key": "http.method", "value": {"stringValue": "GET"}},
                                    {"key": "http.status_code", "value": {"intValue": "200"}},
                                ],
                                "body": {"stringValue": "plain health check log"},
                            },
                        ],
                    }
                ],
            }
        ]
    }


def compute_oracle_expectations(
    trace_payload: dict[str, Any],
    logs_payload: dict[str, Any],
    policy_pack_id: str = "oracle-parity-v1",
) -> dict[str, Any]:
    """Compute expected leaf records, canonical bytes, and leaf_sha256 using the Python oracle."""
    trace_leaves, trace_dropped = adapter.extract_trace_leaves(trace_payload)
    log_leaves, log_dropped = adapter.extract_genai_log_leaves(logs_payload)

    all_raw_leaves = trace_leaves + log_leaves
    expected_leaves: list[dict[str, Any]] = []

    for seq, raw_leaf in enumerate(all_raw_leaves, start=1):
        rec = dict(raw_leaf)
        rec["seq"] = seq
        rec["policy_pack_id"] = policy_pack_id
        rec["source_trust"] = "client_asserted_untrusted"
        rec.pop("containment_state", None)
        rec.pop("risk_score", None)
        rec.pop("previous_witness_hash", None)

        redacted = adapter.redact_value(rec)
        canon_bytes = adapter.canonical_json_bytes(redacted)
        leaf_hash = hashlib.sha256(canon_bytes).hexdigest()

        expected_leaves.append({
            "seq": seq,
            "signal_kind": redacted["signal_kind"],
            "canonical_json_ascii": canon_bytes.decode("ascii"),
            "leaf_sha256": leaf_hash,
            "redacted_record": {**redacted, "leaf_sha256": leaf_hash},
        })

    return {
        "policy_pack_id": policy_pack_id,
        "trace_dropped_records": trace_dropped,
        "logs_dropped_records": log_dropped,
        "expected_leaf_count": len(expected_leaves),
        "leaves": expected_leaves,
    }


def _json_default(obj: Any) -> Any:
    # FIX (Muse, 2026-11-28): FloatToken is not JSON-serializable by plain
    # json.dumps; oracle redacted records hold FloatToken values from OTLP
    # doubleValue. Convert to the plain float (canonical form renders it
    # identically: 5.341739 stays 5.341739, 5.0 stays 5.0).
    if isinstance(obj, adapter.FloatToken):
        return obj.value
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def generate_fixtures(out_dir: Path, policy_pack_id: str = "oracle-parity-v1") -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    trace_payload = build_trace_fixture()
    logs_payload = build_logs_fixture()
    metrics_payload = {
        "resourceMetrics": [
            {
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "il2-sidecar"}}]},
                "scopeMetrics": [],
            }
        ]
    }
    malformed_json_raw = '{"resourceSpans": [unclosed-json-fixture'
    bad_schema_payload = {"resourceSpans": "not-a-list"}

    oracle_expected = compute_oracle_expectations(
        trace_payload=trace_payload,
        logs_payload=logs_payload,
        policy_pack_id=policy_pack_id,
    )

    files: dict[str, str] = {
        "01_traces_valid.json": json.dumps(trace_payload, indent=2) + "\n",
        "02_logs_genai_and_non_genai.json": json.dumps(logs_payload, indent=2) + "\n",
        "03_metrics_deferred_400.json": json.dumps(metrics_payload, indent=2) + "\n",
        "04_bad_schema_400.json": json.dumps(bad_schema_payload, indent=2) + "\n",
        "05_malformed_json.txt": malformed_json_raw,
        "oracle_expected.json": json.dumps(oracle_expected, ensure_ascii=True, indent=2, default=_json_default) + "\n",
    }

    for filename, content in files.items():
        (out_dir / filename).write_text(content, encoding="utf-8")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate deterministic OTLP trace/log and fault fixtures for Python & Rust parity tests."
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("./otel_parity_fixtures"),
        help="Output directory for generated fixtures",
    )
    parser.add_argument(
        "--policy-pack-id",
        type=str,
        default="oracle-parity-v1",
        help="Policy pack ID embedded into expected oracle leaf records",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    generate_fixtures(out_dir=args.out_dir, policy_pack_id=args.policy_pack_id)
    print(f"Generated OTLP parity fixtures in {args.out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
