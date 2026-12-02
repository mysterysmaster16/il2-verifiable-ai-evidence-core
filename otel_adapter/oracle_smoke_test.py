# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Oracle smoke test: run the partner starter's extraction/redaction/
canonicalization on a realistic OpenAI-style OTLP span and print the
pinned values the Rust implementation must match."""
import hashlib
import json
import sys

sys.path.insert(0, "/home/hatch/workspace/otel_adapter")
import partner_starter_otel_adapter as st

SPAN = {
    "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
    "spanId": "00f067aa0ba902b7",
    "parentSpanId": "",
    "name": "chat gpt-4o-mini",
    "startTimeUnixNano": "1764345600123456000",
    "endTimeUnixNano": "1764345601234567000",
    "attributes": [
        {"key": "gen_ai.system", "value": {"stringValue": "openai"}},
        {"key": "gen_ai.request.model", "value": {"stringValue": "gpt-4o-mini"}},
        {"key": "gen_ai.response.model", "value": {"stringValue": "gpt-4o-mini"}},
        {"key": "gen_ai.response.finish_reasons", "value": {"arrayValue": {"values": [{"stringValue": "stop"}]}}},
        {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "120"}},
        {"key": "gen_ai.usage.output_tokens", "value": {"intValue": "45"}},
        {"key": "gen_ai.prompt.0.content", "value": {"stringValue": "What is the capital of France?"}},
        {"key": "gen_ai.completion.0.content", "value": {"stringValue": "The capital of France is Paris."}},
        {"key": "gen_ai.request.temperature", "value": {"doubleValue": 0.7}},
        {"key": "gen_ai.response.risk_score", "value": {"doubleValue": 0.1425}},
        {"key": "service.name", "value": {"stringValue": "pilot-app"}},
    ],
}

PAYLOAD = {
    "resourceSpans": [
        {
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "pilot-app"}}]},
            "scopeSpans": [{"scope": {"name": "openai-instrumentation"}, "spans": [SPAN]}],
        }
    ]
}


def main() -> None:
    leaves, dropped = st.extract_trace_leaves(PAYLOAD)
    print("leaves:", len(leaves), "dropped:", dropped)
    leaf = leaves[0]
    print("leaf keys:", sorted(leaf.keys()))
    attrs = leaf["attributes"]
    print("attr types:", {k: type(v).__name__ for k, v in attrs.items()
                          if k in ("gen_ai.usage.input_tokens", "gen_ai.request.temperature",
                                   "gen_ai.response.risk_score")})
    genai = {k: v for k, v in attrs.items() if k.lower().startswith("gen_ai.")}
    red = st.redact_value(genai)
    cb = st.canonical_json_bytes(red)
    print("redacted genai payload canonical bytes:")
    print(cb.decode())
    print("payload_hash:", hashlib.sha256(cb).hexdigest())
    print("int 120 renders as int:", b'"gen_ai.usage.input_tokens":120' in cb)
    print("float 0.7 renders:", b'"gen_ai.request.temperature":0.7' in cb)
    print("float 0.1425 renders:", b'"gen_ai.response.risk_score":0.1425' in cb)
    print("prompt text survives:", b"capital of France" in cb)
    print("completion text survives:", b"Paris" in cb)
    # Also pin the full-span canonical bytes the Rust leaf builder must match
    # for the payload_hash input (the redacted genai map above is the input).
    with open("/home/hatch/workspace/otel_adapter/oracle_sample_span.json", "w") as f:
        json.dump(PAYLOAD, f, indent=2)
    with open("/home/hatch/workspace/otel_adapter/oracle_expected.txt", "w") as f:
        f.write(cb.decode() + "\n")
        f.write("payload_hash=" + hashlib.sha256(cb).hexdigest() + "\n")


if __name__ == "__main__":
    main()
