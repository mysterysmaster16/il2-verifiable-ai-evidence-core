#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Generate operator_failure/golden_vectors.json.

The digests are computed with the Python implementation
(il2_operator_failure.py); the JCS expected strings below are
HAND-WRITTEN, not computed, so they independently pin the
canonicalization. One vector (witness-timeout) is additionally
hand-verified against sha256sum over a hand-built preimage — see
operator_failure/README.md.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from il2_operator_failure import (  # noqa: E402
    FACTS_VERSION, SCHEMA_VERSION, facts_canonical_bytes,
    operator_failure_facts_hash, operator_failure_id,
)

H64_A = "a" * 64
H64_B = "b" * 64
H64_C = "c" * 64
H64_D = "d" * 64
U80_B = "b" * 80

BASE_TS = "2026-11-28T12:00:00.000Z"


def vector(name, code, failure_class, severity, subsystem, facts,
           probable_cause, impact, operator_action,
           confidence=None, replayable=True,
           determination_source="Verification",
           occurrence_id="00000000-0000-4000-8000-000000000001",
           observed_at=BASE_TS, diagnosed_at=BASE_TS,
           facts_version=FACTS_VERSION, schema_version=SCHEMA_VERSION):
    from il2_operator_failure import CODE_CONFIDENCE
    canonical = facts_canonical_bytes(facts)
    return {
        "name": name,
        "schema_version": schema_version,
        "facts_version": facts_version,
        "code": code,
        "class": failure_class,
        "severity": severity,
        "subsystem": subsystem,
        "facts": facts,
        "facts_hash": operator_failure_facts_hash(facts),
        "failure_id": operator_failure_id(
            schema_version, facts_version, code, canonical),
        "occurrence_id": occurrence_id,
        "probable_cause": probable_cause,
        "diagnosis_confidence": confidence or CODE_CONFIDENCE[code],
        "impact": impact,
        "operator_action": operator_action,
        "replayable": replayable,
        "determination_source": determination_source,
        "observed_at": observed_at,
        "diagnosed_at": diagnosed_at,
    }


VECTORS = [
    vector(
        "key-continuity-broken", "KeyContinuityBroken", "Trust",
        "critical", "auditor",
        {"checkpoint_seq": 1, "leaf_count": 3,
         "signing_key_sha256": H64_A, "genesis_key_sha256": H64_B},
        "checkpoints 1-3 signed under a node key lost when the "
        "SoftHSM token was recreated; no KEY_ROTATION leaf",
        "checkpoints 1-3 cannot be verified under any recorded key",
        "archive the broken store; bootstrap a fresh store",
        replayable=False),
    vector(
        "rekor-409-hash-mismatch", "Rekor409HashMismatch", "Trust",
        "high", "outbox",
        {"checkpoint_seq": 6, "backend": "rekor",
         "expected_witness_hash": H64_A,
         "actual_witness_hash": H64_C, "rekor_uuid": U80_B},
        "Rekor 409: an entry already exists for this checkpoint but "
        "its payload hash does not match the witness hash",
        "checkpoint 6 witness row DROPPED (fail closed)",
        "investigate the conflicting entry; never re-drive blindly"),
    vector(
        "witness-timeout", "WitnessTimeout", "Availability",
        "medium", "witness",
        {"checkpoint_seq": 19, "backend": "s3", "attempts": 10,
         "timeout_ms": 5000},
        "S3 dispatch timed out 10 times",
        "checkpoint 19 unpublished",
        "re-drive the outbox row"),
    vector(
        "missing-witness-receipt", "MissingWitnessReceipt",
        "Availability", "high", "witness",
        {"checkpoint_seq": 22, "backend": "s3",
         "object_url": "s3://il2-witness-staging-989603044432/il2-witness/"
                       "sidecar-staging-test-01/checkpoint-22.json"},
        "no S3 receipt recorded for checkpoint 22 after the "
        "retry budget",
        "checkpoint 22 unwitnessed",
        "verify the object directly; re-drive if absent"),
    vector(
        "inclusion-proof-failure", "InclusionProofFailure",
        "Verification", "critical", "auditor",
        {"checkpoint_seq": 17, "log_index": 57098457,
         "tree_size": 123456},
        "Rekor inclusion proof does not verify against the "
        "checkpoint root",
        "checkpoint 17 witness claim unverified",
        "treat the checkpoint as unwitnessed; re-fetch the entry"),
    vector(
        "tsa-verification-failure", "TsaVerificationFailure",
        "Verification", "high", "tsa",
        {"checkpoint_seq": 28,
         "authority_url": "https://timestamp.sigstage.dev/api/v1/timestamp",
         "token_serial": "00bff569bfa81f17944d41f6838619cd49dc1ce261"},
        "TSA token signature does not verify under any pinned "
        "signer certificate",
        "checkpoint 28 time anchor unverified",
        "re-stamp from a trusted TSA; keep the failed token as evidence"),
    vector(
        "replay-divergence", "ReplayDivergence", "Verification",
        "critical", "replay",
        {"node_id": "sidecar-staging-test-01", "leaf_count": 51,
         "failed_check": "key_lifecycle"},
        "cold replay: key lifecycle failed — checkpoints do not "
        "verify under the key in force",
        "the package's checkpoints cannot be trusted under the "
        "recorded key history",
        "investigate the divergent check; do not rely on the "
        "package's claims for this check"),
    vector(
        "outbox-recovery-failed", "OutboxRecoveryFailed", "Recovery",
        "high", "outbox",
        {"checkpoint_seq": 20, "backend": "rekor", "attempts": 10},
        "outbox row exhausted after 10 retries and cannot be re-driven",
        "checkpoint 20 unpublished",
        "manual recovery"),
    vector(
        "outbox-recovery-mismatch", "OutboxRecoveryMismatch",
        "Recovery", "high", "outbox",
        {"checkpoint_seq": 8, "backend": "rekor",
         "expected_receipt_hash": H64_A,
         "actual_receipt_hash": H64_D},
        "outbox row re-drove to a different receipt than the one "
        "recorded",
        "checkpoint 8 witness receipt inconsistent",
        "quarantine the row; reconcile against the Rekor entry"),
    # facts_version in the preimage: same facts as witness-timeout,
    # facts_version 2 -> same facts_hash, different failure_id.
    vector(
        "witness-timeout-facts-version-2", "WitnessTimeout",
        "Availability", "medium", "witness",
        {"checkpoint_seq": 19, "backend": "s3", "attempts": 10,
         "timeout_ms": 5000},
        "S3 dispatch timed out 10 times",
        "checkpoint 19 unpublished",
        "re-drive the outbox row",
        facts_version=2),
    # Occurrence metadata excluded from identity: same facts as
    # witness-timeout, different occurrence id / timestamps /
    # diagnosis -> same failure_id and facts_hash.
    vector(
        "witness-timeout-other-occurrence", "WitnessTimeout",
        "Availability", "medium", "witness",
        {"checkpoint_seq": 19, "backend": "s3", "attempts": 10,
         "timeout_ms": 5000},
        "a different operator's read of the same timeout",
        "checkpoint 19 unpublished",
        "re-drive the outbox row",
        occurrence_id="00000000-0000-4000-8000-000000000002",
        determination_source="Operator",
        observed_at="2026-11-28T12:05:00.000Z",
        diagnosed_at="2026-11-28T12:06:00.000Z"),
    # Explicit gap / sequence-span record: a missing heartbeat span
    # is a ReplayDivergence with the range in structured facts.
    vector(
        "replay-divergence-sequence-gap", "ReplayDivergence",
        "Verification", "critical", "replay",
        {"node_id": "sidecar-staging-test-01",
         "failed_check": "heartbeat", "start_seq": 161, "end_seq": 164,
         "missing_seqs": [161, 162, 163, 164]},
        "heartbeat gap: no leaves for seqs 161-164",
        "sequence span 161-164 unverifiable",
        "investigate the recording gap",
        replayable=False,
        determination_source="Replay",
        occurrence_id="00000000-0000-4000-8000-000000000003",
        observed_at="2026-11-29T00:00:00.000Z",
        diagnosed_at="2026-11-29T00:00:00.000Z"),
]

# JCS vectors: the expected strings are HAND-WRITTEN. The harness
# (both tracks) feeds "value" through fact validation first (nulls
# dropped), then canonicalizes — so the null-drop vector proves the
# drop rule as well as the canonical form.
JCS_VECTORS = [
    {
        "name": "utf16-key-order",
        "value": {"￿": 1, "𐀀": 2},
        "expected": '{"𐀀":2,"￿":1}',
        "note": "RFC 8785 sorts keys by UTF-16 code unit: U+10000 "
                "sorts BEFORE U+FFFF. UTF-8 byte order would give "
                "the opposite order.",
    },
    {
        "name": "string-escapes",
        "value": {"s": "a\"b\\c\nd\te\rf\x01g\x08h\x0ciéj"},
        "expected": '{"s":"a\\"b\\\\c\\nd\\te\\rf\\u0001g\\bh\\fiéj"}',
        "note": "Only \" \\ and U+0000-U+001F are escaped; "
                "non-ASCII (é) is emitted raw as UTF-8.",
    },
    {
        "name": "nested-and-arrays",
        "value": {"z": {"b": 2, "a": 1}, "a": [3, 2, 1]},
        "expected": '{"a":[3,2,1],"z":{"a":1,"b":2}}',
        "note": "Keys sort at every level; arrays preserve order.",
    },
    {
        "name": "integer-edges",
        "value": {"max": 9223372036854775807,
                  "min": -9223372036854775808, "neg": -1, "zero": 0},
        "expected": '{"max":9223372036854775807,'
                    '"min":-9223372036854775808,"neg":-1,"zero":0}',
        "note": "Integers print base-10 at the i64 edges.",
    },
    {
        "name": "null-drop",
        "value": {"t": True, "f": False, "n": None},
        "expected": '{"f":false,"t":true}',
        "note": "Null-valued keys are dropped before canonicalization.",
    },
    {
        "name": "latin1-key-order",
        "value": {"é": 1, "z": 2},
        "expected": '{"z":2,"é":1}',
        "note": "U+00E9 (233) sorts after U+007A (122) under UTF-16.",
    },
]

DOC = {
    "schema": "il2.operator_failure.golden_vectors.v1",
    "schema_version": SCHEMA_VERSION,
    "facts_version": FACTS_VERSION,
    "note": "Shared fixtures for OperatorFailure v1. Both the Rust "
            "implementation (il2_sidecar_rs/src/operator_failure.rs) "
            "and the Python implementation (il2_operator_failure.py) "
            "verify against this file byte-for-byte; "
            "tools/check_operator_failure_parity.py checks all three "
            "agree. The failure_id preimage is: domain bytes || "
            "schema_version ASCII || 0x00 || facts_version ASCII || "
            "0x00 || code || 0x00 || canonical facts bytes. "
            "facts_hash is SHA256(domain || canonical facts). "
            "Occurrence metadata is never in the identity. All "
            "digests are synthetic vectors (hashes are fixed test "
            "values, not real witness data).",
    "vectors": VECTORS,
    "jcs_vectors": JCS_VECTORS,
}


def main() -> None:
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(here, "golden_vectors.json")
    with open(path, "w", encoding="utf-8") as f:
        f.write(json.dumps(DOC, indent=2, sort_keys=True,
                           ensure_ascii=False) + "\n")
    print(f"wrote {path} ({len(VECTORS)} vectors, "
          f"{len(JCS_VECTORS)} JCS vectors)")


if __name__ == "__main__":
    main()
