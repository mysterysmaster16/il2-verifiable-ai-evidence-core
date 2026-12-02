#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Per-leaf parity and trust-boundary checker against oracle_expected.json."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any


def check_oracle_entry(idx: int, entry: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    prefix = f"oracle leaf[{idx}]"

    canon_str = entry.get("canonical_json_ascii")
    expected_hash = entry.get("leaf_sha256")
    redacted_rec = entry.get("redacted_record")

    if not isinstance(canon_str, str) or not isinstance(expected_hash, str):
        return [f"{prefix}: missing canonical_json_ascii or leaf_sha256"]

    computed_hash = hashlib.sha256(canon_str.encode("ascii")).hexdigest()
    if computed_hash != expected_hash:
        errors.append(f"{prefix}: sha256 mismatch (computed={computed_hash}, expected={expected_hash})")

    if isinstance(redacted_rec, dict):
        if redacted_rec.get("source_trust") != "client_asserted_untrusted":
            errors.append(f"{prefix}: invalid source_trust={redacted_rec.get('source_trust')!r}")
        if "previous_witness_hash" in redacted_rec:
            errors.append(f"{prefix}: unexpected previous_witness_hash inside leaf")
        if "containment_state" in redacted_rec or "risk_score" in redacted_rec:
            errors.append(f"{prefix}: forbidden containment/risk field present on leaf")

        signal_kind = entry.get("signal_kind") or redacted_rec.get("signal_kind")
        attrs = redacted_rec.get("attributes") if isinstance(redacted_rec.get("attributes"), dict) else {}

        # Per-signal checks: trace leaves carry trace int/float test attributes;
        # GenAI log leaves carry log attributes and never have trace-only keys demanded.
        if signal_kind == "trace_span":
            for k in ("test.int_120", "test.int_5", "test.float_pi_tail", "test.float_whole"):
                if k not in attrs:
                    errors.append(f"{prefix} (trace_span): missing expected attribute {k!r}")
        elif signal_kind == "genai_log":
            if not any(str(k).startswith(("gen_ai.", "llm.", "ai.")) for k in attrs):
                errors.append(f"{prefix} (genai_log): missing gen_ai/llm/ai attribute")

    return errors


def check_persisted_leaves(leaves_path: Path, expected_entries: list[dict[str, Any]]) -> list[str]:
    errors: list[str] = []
    if not leaves_path.exists():
        return [f"leaves file not found: {leaves_path}"]

    raw_lines = [
        line for line in leaves_path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    if len(raw_lines) < len(expected_entries):
        errors.append(
            f"leaves count mismatch: got {len(raw_lines)} lines in {leaves_path}, expected at least {len(expected_entries)}"
        )
        return errors

    tail_lines = raw_lines[-len(expected_entries) :]
    forbidden_substrings = (
        "RAW_PROMPT_SECRET_NEVER_IN_HASH",
        "sk-proj-secret-token-9999",
        "RAW_COMPLETION_SECRET_NEVER_IN_HASH",
    )

    for idx, (line, expected) in enumerate(zip(tail_lines, expected_entries)):
        prefix = f"persisted leaf[{idx}]"
        for secret in forbidden_substrings:
            if secret in line:
                errors.append(f"{prefix}: unredacted secret substring {secret!r} found in line")

        try:
            leaf = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"{prefix}: invalid JSON line: {exc}")
            continue

        if not isinstance(leaf, dict):
            errors.append(f"{prefix}: leaf line is not a JSON object")
            continue

        if leaf.get("source_trust") != "client_asserted_untrusted":
            errors.append(f"{prefix}: source_trust={leaf.get('source_trust')!r}")
        if "previous_witness_hash" in leaf:
            errors.append(f"{prefix}: previous_witness_hash must be checkpoint-level, not in leaf")
        if "containment_state" in leaf or "risk_score" in leaf:
            errors.append(f"{prefix}: forbidden containment/risk field on leaf")

        exp_hash = expected.get("leaf_sha256")
        got_hash = leaf.get("leaf_sha256")
        if isinstance(exp_hash, str) and got_hash != exp_hash:
            errors.append(f"{prefix}: leaf_sha256 mismatch (got={got_hash}, expected={exp_hash})")

        exp_kind = expected.get("signal_kind")
        got_kind = leaf.get("signal_kind")
        if isinstance(exp_kind, str) and got_kind != exp_kind:
            errors.append(f"{prefix}: signal_kind mismatch (got={got_kind!r}, expected={exp_kind!r})")

    return errors


def check_fault_reconciliation(failures_path: Path, outbox_summary_path: Path | None) -> list[str]:
    errors: list[str] = []
    if not failures_path.exists():
        return [f"failures file not found: {failures_path}"]

    try:
        failures = json.loads(failures_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"invalid JSON in {failures_path}: {exc}"]

    summary = failures.get("summary") if isinstance(failures, dict) else None
    if not isinstance(summary, dict):
        return [f"{failures_path}: missing summary object"]

    f_dropped = summary.get("dropped")
    f_exhausted = summary.get("exhausted")

    if outbox_summary_path is not None and outbox_summary_path.exists():
        try:
            outbox = json.loads(outbox_summary_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"invalid JSON in {outbox_summary_path}: {exc}")
            return errors

        o_dropped = outbox.get("dropped")
        o_exhausted = outbox.get("exhausted")
        if f_dropped != o_dropped or f_exhausted != o_exhausted:
            errors.append(
                f"fault count mismatch between {failures_path} (dropped={f_dropped}, exhausted={f_exhausted}) "
                f"and {outbox_summary_path} (dropped={o_dropped}, exhausted={o_exhausted})"
            )

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify OTel parity per leaf against oracle_expected.json.")
    parser.add_argument(
        "--oracle",
        type=Path,
        default=Path("./otel_parity_fixtures/oracle_expected.json"),
        help="Path to oracle_expected.json",
    )
    parser.add_argument(
        "--leaves",
        type=Path,
        default=None,
        help="Optional path to persisted leaves.jsonl to verify against oracle entries",
    )
    parser.add_argument(
        "--failures",
        type=Path,
        default=None,
        help="Optional path to failures.json",
    )
    parser.add_argument(
        "--outbox-summary",
        type=Path,
        default=None,
        help="Optional path to outbox_summary.json for exact reconciliation check",
    )
    args = parser.parse_args()

    oracle_data = json.loads(args.oracle.read_text(encoding="utf-8"))
    entries = oracle_data.get("leaves")
    if not isinstance(entries, list) or not entries:
        print(f"FAIL: no leaves found in {args.oracle}", file=sys.stderr)
        return 1

    all_errors: list[str] = []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            all_errors.append(f"oracle leaf[{idx}]: not an object")
            continue
        all_errors.extend(check_oracle_entry(idx, entry))

    if args.leaves is not None:
        all_errors.extend(check_persisted_leaves(args.leaves, entries))

    if args.failures is not None:
        all_errors.extend(check_fault_reconciliation(args.failures, args.outbox_summary))

    if all_errors:
        for err in all_errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    print(f"PASS: verified {len(entries)} oracle leaf entries per-leaf")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
