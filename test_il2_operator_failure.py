#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""OperatorFailure v1 tests (frozen spec): Python mirror of
il2_sidecar_rs/src/operator_failure.rs, shared golden vectors,
bundle integration (failures.json pin + replay coverage), and the
cold-replay producer. House style: plain asserts, run directly.
"""
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from types import SimpleNamespace

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from il2_operator_failure import (  # noqa: E402
    BACKENDS, CODE_CLASS, CODE_CONFIDENCE, CODE_SEVERITY,
    FACTS_VERSION, FAILURE_CLASSES, FAILURE_CODES, SCHEMA_VERSION,
    OperatorFailure, OperatorFailureError,
    build_failures_doc, deterministic_occurrence_id,
    facts_canonical_bytes, facts_from_json, failure_summary,
    format_rfc3339_millis, jcs_canonical, merge_failures_into_package,
    new_occurrence_id, operator_failure_facts_hash,
    operator_failure_id, replay_divergence_records,
    validate_rfc3339_millis, validate_uuid, verify_failures_doc,
    write_failures_doc,
)

GOLDEN_PATH = os.path.join(HERE, "operator_failure", "golden_vectors.json")
TS = "2026-11-28T12:00:00.000Z"
H64 = "a" * 64


def _sample_facts():
    return {"checkpoint_seq": 19, "backend": "s3", "attempts": 10}


def _sample_record(**over):
    kw = dict(
        schema_version=1, facts_version=1, code="WitnessTimeout",
        failure_class="Availability", severity="medium",
        subsystem="witness", facts=_sample_facts(),
        occurrence_id="00000000-0000-4000-8000-000000000001",
        probable_cause="S3 dispatch timed out 10 times",
        diagnosis_confidence="LIKELY",
        impact="checkpoint 19 unpublished",
        operator_action="re-drive the outbox row", replayable=True,
        determination_source="Verification",
        observed_at=TS, diagnosed_at=TS)
    kw.update(over)
    return OperatorFailure(**kw)


def test_digests_deterministic():
    a, b = _sample_record(), _sample_record()
    assert a.facts_hash == b.facts_hash
    assert a.failure_id == b.failure_id
    assert facts_canonical_bytes(a.facts) == (
        b'{"attempts":10,"backend":"s3","checkpoint_seq":19}')
    assert operator_failure_facts_hash(a.facts) == a.facts_hash
    assert operator_failure_id(1, 1, "WitnessTimeout",
                               facts_canonical_bytes(a.facts)) == a.failure_id


def test_facts_version_in_preimage():
    facts = _sample_facts()
    canonical = facts_canonical_bytes(facts)
    id_v1 = operator_failure_id(1, 1, "WitnessTimeout", canonical)
    id_v2 = operator_failure_id(1, 2, "WitnessTimeout", canonical)
    assert id_v1 != id_v2, "changing facts_version must change the id"
    assert operator_failure_facts_hash(facts) == \
        operator_failure_facts_hash(facts)
    # The 0x00 separators remove concatenation ambiguity.
    assert operator_failure_id(1, 23, "WitnessTimeout", canonical) != \
        operator_failure_id(12, 3, "WitnessTimeout", canonical)


def test_occurrence_metadata_excluded():
    a = _sample_record()
    b = _sample_record(
        occurrence_id="00000000-0000-4000-8000-000000000002",
        probable_cause="a different operator's read of the same timeout",
        determination_source="Operator",
        observed_at="2026-11-28T12:05:00.000Z",
        diagnosed_at="2026-11-28T12:06:00.000Z")
    assert a.failure_id == b.failure_id
    assert a.facts_hash == b.facts_hash
    assert a.occurrence_id != b.occurrence_id


def test_diagnosis_update_immutability():
    rec = _sample_record()
    facts_before = rec.facts
    fh_before, id_before = rec.facts_hash, rec.failure_id
    rec.update_diagnosis(
        "confirmed: the S3 endpoint was unreachable, not the sidecar",
        "PROVEN", "2026-11-28T12:30:00.000Z")
    assert rec.probable_cause.startswith("confirmed:")
    assert rec.diagnosis_confidence == "PROVEN"
    assert rec.diagnosed_at == "2026-11-28T12:30:00.000Z"
    assert rec.facts == facts_before
    assert rec.facts_hash == fh_before and rec.failure_id == id_before
    # A rejected update leaves the record unchanged.
    try:
        rec.update_diagnosis("leaked: BEGIN PRIVATE KEY in the trace",
                             "PROVEN", "2026-11-28T12:31:00.000Z")
        raise AssertionError("expected rejection")
    except OperatorFailureError as e:
        assert "forbidden" in str(e)
    assert rec.probable_cause.startswith("confirmed:")
    assert rec.diagnosed_at == "2026-11-28T12:30:00.000Z"
    # The exposed facts are a copy: mutating them cannot mutate
    # the record.
    exposed = rec.facts
    exposed["attempts"] = 999
    assert rec.facts["attempts"] == 10
    assert rec.facts_hash == fh_before


def test_all_codes_classes_confidence():
    assert len(FAILURE_CODES) == 9
    assert len(FAILURE_CLASSES) == 5
    expected = {
        "KeyContinuityBroken": ("Trust", True, "PROVEN", "critical"),
        "Rekor409HashMismatch": ("Trust", True, "PROVEN", "high"),
        "WitnessTimeout": ("Availability", False, "LIKELY", "medium"),
        "MissingWitnessReceipt": ("Availability", False, "LIKELY", "high"),
        "InclusionProofFailure": ("Verification", True, "PROVEN", "critical"),
        "TsaVerificationFailure": ("Verification", True, "PROVEN", "high"),
        "ReplayDivergence": ("Verification", True, "PROVEN", "critical"),
        "OutboxRecoveryFailed": ("Recovery", False, "LIKELY", "high"),
        "OutboxRecoveryMismatch": ("Recovery", False, "LIKELY", "high"),
    }
    for code, (cls, blocks, conf, sev) in expected.items():
        assert CODE_CLASS[code] == cls, code
        assert CODE_CONFIDENCE[code] == conf, code
        assert CODE_SEVERITY[code] == sev, code
        rec = _sample_record(code=code, failure_class=cls, severity=sev,
                             diagnosis_confidence=conf)
        assert rec.blocks_progression() == blocks, code
    # Observability has no v1 code (reserved for a future append).
    assert "Observability" in FAILURE_CLASSES


def test_known_failure_shapes_round_trip():
    shapes = [
        ("KeyContinuityBroken",
         {"checkpoint_seq": 1, "leaf_count": 3,
          "signing_key_sha256": H64, "genesis_key_sha256": "b" * 64}),
        ("Rekor409HashMismatch",
         {"checkpoint_seq": 6, "backend": "rekor",
          "expected_witness_hash": H64,
          "actual_witness_hash": "c" * 64, "rekor_uuid": "b" * 80}),
        ("WitnessTimeout",
         {"checkpoint_seq": 19, "backend": "s3", "attempts": 10,
          "timeout_ms": 5000}),
        ("MissingWitnessReceipt",
         {"checkpoint_seq": 22, "backend": "s3",
          "object_url": "s3://il2-witness-staging-989603044432/il2-witness/"
                        "sidecar-staging-test-01/checkpoint-22.json"}),
        ("InclusionProofFailure",
         {"checkpoint_seq": 17, "log_index": 57098457,
          "tree_size": 123456}),
        ("TsaVerificationFailure",
         {"checkpoint_seq": 28,
          "authority_url": "https://timestamp.sigstage.dev/api/v1/timestamp",
          "token_serial": "00bff569bfa81f17944d41f6838619cd49dc1ce261"}),
        ("ReplayDivergence",
         {"node_id": "sidecar-staging-test-01", "leaf_count": 51,
          "failed_check": "key_lifecycle"}),
        ("OutboxRecoveryFailed",
         {"checkpoint_seq": 20, "backend": "rekor", "attempts": 10}),
        ("OutboxRecoveryMismatch",
         {"checkpoint_seq": 8, "backend": "rekor",
          "expected_receipt_hash": H64,
          "actual_receipt_hash": "d" * 64}),
    ]
    for code, facts in shapes:
        rec = _sample_record(code=code, failure_class=CODE_CLASS[code],
                             severity=CODE_SEVERITY[code],
                             diagnosis_confidence=CODE_CONFIDENCE[code],
                             facts=facts)
        back = OperatorFailure.from_dict(rec.to_dict())
        assert back.to_dict() == rec.to_dict(), code


def test_gap_sequence_span_facts():
    rec = _sample_record(
        code="ReplayDivergence", failure_class="Verification",
        severity="critical", subsystem="replay",
        facts={"node_id": "sidecar-staging-test-01",
               "failed_check": "heartbeat", "start_seq": 161,
               "end_seq": 164, "missing_seqs": [161, 162, 163, 164]},
        occurrence_id="00000000-0000-4000-8000-000000000003",
        probable_cause="heartbeat gap: no leaves for seqs 161-164",
        diagnosis_confidence="PROVEN",
        impact="sequence span 161-164 unverifiable",
        operator_action="investigate the recording gap",
        replayable=False, determination_source="Replay",
        observed_at="2026-11-29T00:00:00.000Z",
        diagnosed_at="2026-11-29T00:00:00.000Z")
    assert facts_canonical_bytes(rec.facts) == (
        b'{"end_seq":164,"failed_check":"heartbeat",'
        b'"missing_seqs":[161,162,163,164],'
        b'"node_id":"sidecar-staging-test-01","start_seq":161}')
    assert rec.blocks_progression()


def test_validation_rejects():
    def _raises(fn):
        try:
            fn()
        except OperatorFailureError:
            return True
        return False

    # Unknown enums (including the forwarded kind names, which are
    # NOT frozen codes, and caller-supplied id shapes).
    assert _raises(lambda: operator_failure_id(1, 1, "SequenceOrHeartbeatGap", b"{}"))
    assert _raises(lambda: operator_failure_id(1, 1, "op-fail-001", b"{}"))
    assert _raises(lambda: _sample_record(code="Nope"))
    assert _raises(lambda: _sample_record(failure_class="Nope"))
    assert _raises(lambda: _sample_record(diagnosis_confidence="MAYBE"))
    assert _raises(lambda: _sample_record(severity="urgent"))
    assert _raises(lambda: _sample_record(subsystem="sidecar"))
    assert _raises(lambda: _sample_record(determination_source="Guess"))
    # Floats are forbidden in facts.
    assert _raises(lambda: facts_from_json({"entropy": 5.341739}))
    assert _raises(lambda: facts_from_json({"ratio": 1e3}))
    assert _raises(lambda: facts_from_json({"n": 1.0}))
    # Out-of-range integers.
    assert _raises(lambda: facts_from_json({"n": 2 ** 63}))
    assert _raises(lambda: facts_from_json({"n": -(2 ** 63) - 1}))
    # Nulls are DROPPED, not stored.
    f = facts_from_json({"a": 1, "b": None, "c": {"d": None, "e": 2}})
    assert facts_canonical_bytes(f) == b'{"a":1,"c":{"e":2}}'
    # Null array elements are rejected.
    assert _raises(lambda: facts_from_json({"xs": [1, None]}))
    # Uppercase / truncated / non-string hashes rejected.
    assert _raises(lambda: facts_from_json({"witness_hash": "A" * 64}))
    assert _raises(lambda: facts_from_json({"witness_hash": "abcd"}))
    assert _raises(lambda: facts_from_json({"witness_hash": 42}))
    # Unknown backend; empty key; non-object facts.
    assert _raises(lambda: facts_from_json({"backend": "gcs"}))
    assert _raises(lambda: facts_from_json({"": 1}))
    assert _raises(lambda: facts_from_json([1, 2]))
    # Lone surrogates cannot canonicalize.
    assert _raises(lambda: facts_from_json({"s": "\ud800"}))
    # Timestamps.
    assert _raises(lambda: validate_rfc3339_millis("2026-11-28T12:00:00Z"))
    assert _raises(lambda: validate_rfc3339_millis("2026-11-28 12:00:00.000Z"))
    assert _raises(lambda: validate_rfc3339_millis("2026-02-29T12:00:00.000Z"))
    validate_rfc3339_millis("2024-02-29T12:00:00.000Z")
    assert _raises(lambda: validate_rfc3339_millis("2026-11-28T24:00:00.000Z"))
    assert _raises(lambda: validate_rfc3339_millis("2026-11-28T12:00:60.000Z"))
    # UUIDs.
    validate_uuid("00000000-0000-4000-8000-000000000001")
    assert _raises(lambda: validate_uuid("00000000-0000-4000-8000-00000000001"))
    assert _raises(lambda: validate_uuid("00000000-0000-4000-8000-00000000000G"))
    assert _raises(lambda: validate_uuid("00000000-0000-4000-8000-00000000000A"))
    # Forbidden diagnostic content.
    assert _raises(lambda: _sample_record(
        probable_cause="key: BEGIN PRIVATE KEY"))
    assert _raises(lambda: _sample_record(impact="see serde_json dump"))
    assert _raises(lambda: _sample_record(operator_action="read the backtrace"))
    # Class must match the code.
    assert _raises(lambda: _sample_record(failure_class="Trust"))
    # Versions are pinned to v1.
    rec = _sample_record().to_dict()
    rec["facts_version"] = 2
    assert _raises(lambda: OperatorFailure.from_dict(rec))
    rec = _sample_record().to_dict()
    rec["schema_version"] = 2
    assert _raises(lambda: OperatorFailure.from_dict(rec))
    # diagnosed_at before observed_at.
    rec = _sample_record().to_dict()
    rec["diagnosed_at"] = "2026-11-28T11:00:00.000Z"
    assert _raises(lambda: OperatorFailure.from_dict(rec))
    # Tampered records fail re-parse (digests recompute).
    rec = _sample_record().to_dict()
    rec["facts"]["attempts"] = 9
    assert _raises(lambda: OperatorFailure.from_dict(rec))
    rec = _sample_record().to_dict()
    rec["failure_id"] = "0" * 64
    assert _raises(lambda: OperatorFailure.from_dict(rec))
    rec = _sample_record().to_dict()
    rec["facts_hash"] = "0" * 64
    assert _raises(lambda: OperatorFailure.from_dict(rec))
    rec = _sample_record().to_dict()
    del rec["code"]
    assert _raises(lambda: OperatorFailure.from_dict(rec))


def test_jcs_edge_cases():
    # UTF-16 key order: U+10000 sorts BEFORE U+FFFF.
    assert jcs_canonical(facts_from_json({"￿": 1, "𐀀": 2})) == '{"𐀀":2,"￿":1}'
    # String escaping: only " \ and controls; non-ASCII raw.
    assert jcs_canonical(facts_from_json(
        {"s": "a\"b\\c\nd\te\rf\x01g\x08h\x0ciéj"})) == \
        '{"s":"a\\"b\\\\c\\nd\\te\\rf\\u0001g\\bh\\fiéj"}'
    # Nested objects sort at every level; arrays keep order.
    assert jcs_canonical(facts_from_json(
        {"z": {"b": 2, "a": 1}, "a": [3, 2, 1]})) == \
        '{"a":[3,2,1],"z":{"a":1,"b":2}}'
    # Integer edges print base-10.
    assert jcs_canonical(facts_from_json(
        {"max": 9223372036854775807, "min": -9223372036854775808,
         "neg": -1, "zero": 0})) == \
        '{"max":9223372036854775807,"min":-9223372036854775808,' \
        '"neg":-1,"zero":0}'
    # Booleans.
    assert jcs_canonical(facts_from_json({"t": True, "f": False})) == \
        '{"f":false,"t":true}'


def test_golden_vectors_agree():
    with open(GOLDEN_PATH, encoding="utf-8") as f:
        doc = json.load(f)
    assert doc["schema"] == "il2.operator_failure.golden_vectors.v1"
    vectors = doc["vectors"]
    assert vectors, "golden vectors must not be empty"
    codes_seen = set()
    for v in vectors:
        name = v["name"]
        codes_seen.add(v["code"])
        facts = facts_from_json(v["facts"])
        canonical = facts_canonical_bytes(facts)
        assert operator_failure_facts_hash(facts) == v["facts_hash"], name
        assert operator_failure_id(
            v.get("schema_version", 1), v.get("facts_version", 1),
            v["code"], canonical) == v["failure_id"], name
        if v.get("facts_version", 1) == 1 and v.get("schema_version", 1) == 1:
            rec = OperatorFailure(
                schema_version=v["schema_version"],
                facts_version=v["facts_version"],
                code=v["code"], failure_class=v["class"],
                severity=v["severity"], subsystem=v["subsystem"],
                facts=v["facts"],
                occurrence_id=v["occurrence_id"],
                probable_cause=v["probable_cause"],
                diagnosis_confidence=v["diagnosis_confidence"],
                impact=v["impact"],
                operator_action=v["operator_action"],
                replayable=v["replayable"],
                determination_source=v["determination_source"],
                observed_at=v["observed_at"],
                diagnosed_at=v["diagnosed_at"])
            assert rec.failure_id == v["failure_id"], name
            assert OperatorFailure.from_dict(rec.to_dict()).to_dict() == \
                rec.to_dict(), name
    for code in FAILURE_CODES:
        assert code in codes_seen, f"no golden vector for {code}"
    # The facts_version-2 vector: same facts_hash, different id.
    base = [v for v in vectors if v["name"] == "witness-timeout"][0]
    v2 = [v for v in vectors
          if v["name"] == "witness-timeout-facts-version-2"][0]
    assert v2["facts_hash"] == base["facts_hash"]
    assert v2["failure_id"] != base["failure_id"]
    # The other-occurrence vector: identical identity.
    occ = [v for v in vectors
           if v["name"] == "witness-timeout-other-occurrence"][0]
    assert occ["facts_hash"] == base["facts_hash"]
    assert occ["failure_id"] == base["failure_id"]
    assert occ["occurrence_id"] != base["occurrence_id"]
    # JCS vectors pin canonicalization independently of digests.
    for v in doc["jcs_vectors"]:
        assert jcs_canonical(facts_from_json(v["value"])) == v["expected"], \
            v["name"]


def test_failure_summary_and_doc():
    recs = [_sample_record(), _sample_record()]
    s = failure_summary(recs, dropped=2, exhausted=1)
    assert s["total"] == 2
    assert s["by_code"] == {"WitnessTimeout": 2}
    assert s["by_class"] == {"Availability": 2}
    assert s["by_severity"] == {"medium": 2}
    assert s["dropped"] == 2 and s["exhausted"] == 1
    assert s["failures_sha256"] is None
    doc = build_failures_doc(recs, dropped=2, exhausted=1)
    assert doc["schema_version"] == 1
    assert len(doc["failures"]) == 2
    assert doc["summary"]["total"] == 2
    assert failure_summary([])["total"] == 0


def test_deterministic_occurrence_id():
    a = deterministic_occurrence_id("ab" * 32)
    b = deterministic_occurrence_id("ab" * 32)
    assert a == b
    validate_uuid(a)
    assert deterministic_occurrence_id("cd" * 32) != a
    fresh = new_occurrence_id()
    validate_uuid(fresh)
    assert fresh != a


def test_replay_divergence_records_mapping():
    report = SimpleNamespace(
        node_id="sidecar-staging-test-01", leaf_count=51, as_of=1790000000,
        checks={"epoch_trust": "pass", "key_lifecycle": "fail",
                "witness": "fail", "spot_check": "skip"})
    records = replay_divergence_records(report)
    assert [r.code for r in records] == ["KeyContinuityBroken",
                                         "ReplayDivergence"], \
        "records are sorted by check name: key_lifecycle first"
    by_code = {r.code: r for r in records}
    assert by_code["KeyContinuityBroken"].facts["failed_check"] == \
        "key_lifecycle"
    assert by_code["KeyContinuityBroken"].diagnosis_confidence == "PROVEN"
    assert by_code["KeyContinuityBroken"].blocks_progression()
    assert by_code["ReplayDivergence"].facts["failed_check"] == "witness"
    # Deterministic: same report -> same records, same ids.
    again = replay_divergence_records(report)
    assert [r.to_dict() for r in again] == [r.to_dict() for r in records]
    # Timestamps come from the report's as-of time.
    assert records[0].observed_at == format_rfc3339_millis(1790000000)
    # A passing report yields no records.
    ok = SimpleNamespace(node_id="n", leaf_count=1, as_of=1790000000,
                         checks={"epoch_trust": "pass"})
    assert replay_divergence_records(ok) == []


# ---------------------------------------------------------------------
# Bundle integration: pin + replay coverage (criterion 9).
# ---------------------------------------------------------------------

def _build_package():
    """A small clean package (genesis + fleet + node, 6 decision
    leaves + checkpoint), mirroring test_il2_replay's phase 1."""
    from il2_auditor import build_audit_package
    from il2_fleet import Fleet, FleetNode, create_genesis
    from keys import generate_ed25519_keypair as gen_keypair
    fixed = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
    config = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
              "epoch_size": 5, "trust_threshold": 0.50}
    operators = [gen_keypair() for _ in range(5)]
    genesis = create_genesis(fixed, config, "policy-v1", operators, 3)
    for priv, _ in operators[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis)
    priv, pub = gen_keypair()
    node = FleetNode("node-00", genesis, priv, pub)
    fleet.join(node)
    for i in range(6):
        dist = 0.3 + (i % 3) * 0.4
        node.record("FLAG" if dist > 0.80 else "ALLOW", 0.791, 0.80, dist,
                    "SEMANTIC_DRIFT" if dist > 0.80 else None,
                    hashlib.sha256(f"in:a-{i}".encode()).hexdigest(),
                    hashlib.sha256(f"out:a-{i}".encode()).hexdigest())
    node.checkpoint(force=True)
    return build_audit_package(node, fleet)


def _auditor_keypair():
    from keys import generate_ed25519_keypair as gen_keypair
    return gen_keypair()


def test_replay_pin_end_to_end():
    from il2_auditor import _replay_audit
    pkg = _build_package()
    priv, pub = _auditor_keypair()
    with tempfile.TemporaryDirectory() as tmp:
        pkg_path = os.path.join(tmp, "package.json")
        with open(pkg_path, "w", encoding="utf-8") as f:
            json.dump(pkg, f)
        # A clean failures companion, merged (pin set).
        failures_path = os.path.join(tmp, "failures.json")
        sha, _raw = write_failures_doc(failures_path, [])
        summary = merge_failures_into_package(pkg_path, failures_path)
        assert summary["failures_sha256"] == sha
        assert summary["total"] == 0
        with open(pkg_path, encoding="utf-8") as f:
            pinned_pkg = json.load(f)
        assert pinned_pkg["failure_summary"]["failures_sha256"] == sha
        # Clean replay with the matching doc: PASS.
        with open(failures_path, "rb") as f:
            doc_bytes = f.read()
        report, _a, _p = _replay_audit(
            pinned_pkg, priv, pub, failures_doc=doc_bytes)
        assert report.passed, report.failures
        # A TAMPERED failures.json (one byte changed, pin intact in
        # the package) fails the replay.
        tampered = bytearray(doc_bytes)
        tampered[-3] ^= 0x01
        report2, _a, _p = _replay_audit(
            pinned_pkg, priv, pub, failures_doc=bytes(tampered))
        assert not report2.passed
        assert any("failures.json" in f for f in report2.failures), \
            report2.failures
        # A pinned-but-absent document fails closed.
        report3, _a, _p = _replay_audit(pinned_pkg, priv, pub)
        assert not report3.passed
        assert any("failures.json pinned" in f for f in report3.failures), \
            report3.failures


def test_replay_record_tamper():
    from il2_auditor import _replay_audit
    pkg = _build_package()
    priv, pub = _auditor_keypair()
    rec = _sample_record()
    with tempfile.TemporaryDirectory() as tmp:
        pkg_path = os.path.join(tmp, "package.json")
        with open(pkg_path, "w", encoding="utf-8") as f:
            json.dump(pkg, f)
        failures_path = os.path.join(tmp, "failures.json")
        write_failures_doc(failures_path, [rec])
        merge_failures_into_package(pkg_path, failures_path)
        with open(pkg_path, encoding="utf-8") as f:
            pinned_pkg = json.load(f)
        # The honest doc verifies and the replay passes.
        with open(failures_path, "rb") as f:
            doc_bytes = f.read()
        records, errors = verify_failures_doc(doc_bytes)
        assert errors == [] and len(records) == 1
        report, _a, _p = _replay_audit(
            pinned_pkg, priv, pub, failures_doc=doc_bytes)
        assert report.passed, report.failures
        # Tamper ONE record's facts without updating its digests.
        # The merge helper refuses a tampered document (it verifies
        # before merging) — so simulate an attacker who controls
        # the merge step by re-pinning directly: the record-level
        # recompute in the replay must still catch it.
        doc = json.loads(doc_bytes.decode("utf-8"))
        doc["failures"][0]["facts"]["attempts"] = 9
        tampered_bytes = (json.dumps(doc, indent=2, sort_keys=True)
                          + "\n").encode("utf-8")
        records2, errors2 = verify_failures_doc(tampered_bytes)
        assert errors2, "tampered record must not verify"
        assert any("facts_hash mismatch" in e or "failure_id mismatch" in e
                   for e in errors2), errors2
        # The merge helper itself refuses the tampered document.
        try:
            tampered_path = os.path.join(tmp, "failures_tampered.json")
            with open(tampered_path, "wb") as f:
                f.write(tampered_bytes)
            merge_failures_into_package(pkg_path, tampered_path)
            raise AssertionError("merge must refuse a tampered document")
        except OperatorFailureError:
            pass
        repinned_pkg = copy.deepcopy(pinned_pkg)
        repinned_pkg["failure_summary"] = failure_summary([], 0, 0)
        repinned_pkg["failure_summary"]["failures_sha256"] = \
            hashlib.sha256(tampered_bytes).hexdigest()
        report2, _a, _p = _replay_audit(
            repinned_pkg, priv, pub, failures_doc=tampered_bytes)
        assert not report2.passed
        assert any("failures.json" in f for f in report2.failures)


def test_tampered_leaf_produces_records():
    from il2_auditor import replay_audit_package
    pkg = _build_package()
    priv, pub = _auditor_keypair()
    assert replay_audit_package(pkg, priv, pub).passed
    # Rewrite one leaf (history tampering): the replay fails.
    bad = copy.deepcopy(pkg)
    bad["leaves"][2]["output_hash"] = "0" * 64
    report = replay_audit_package(bad, priv, pub)
    assert not report.passed, "tampered leaf must fail the replay"
    records = replay_divergence_records(report)
    assert records, "a failed replay must yield failure records"
    assert all(r.code in FAILURE_CODES for r in records)
    assert all(r.failure_id and r.occurrence_id for r in records)
    # Deterministic across runs.
    again = replay_divergence_records(
        replay_audit_package(bad, priv, pub))
    assert [r.to_dict() for r in again] == [r.to_dict() for r in records]


def test_cli_failures_out():
    pkg = _build_package()
    with tempfile.TemporaryDirectory() as tmp:
        pkg_path = os.path.join(tmp, "package.json")
        with open(pkg_path, "w", encoding="utf-8") as f:
            json.dump(pkg, f)
        out_path = os.path.join(tmp, "failures_out.json")
        # Clean replay: exit 0, empty failures document.
        run = subprocess.run(
            [sys.executable, os.path.join(HERE, "il2_auditor.py"),
             "--replay", pkg_path, "--failures-out", out_path],
            capture_output=True, text=True, cwd=HERE)
        assert run.returncode == 0, run.stdout + run.stderr
        with open(out_path, encoding="utf-8") as f:
            doc = json.load(f)
        assert doc["failures"] == [] and doc["summary"]["total"] == 0
        # Tampered package: exit 1, records emitted.
        bad = copy.deepcopy(pkg)
        bad["leaves"][2]["output_hash"] = "0" * 64
        bad_path = os.path.join(tmp, "package_bad.json")
        with open(bad_path, "w", encoding="utf-8") as f:
            json.dump(bad, f)
        out_bad = os.path.join(tmp, "failures_bad.json")
        run2 = subprocess.run(
            [sys.executable, os.path.join(HERE, "il2_auditor.py"),
             "--replay", bad_path, "--failures-out", out_bad],
            capture_output=True, text=True, cwd=HERE)
        assert run2.returncode == 1, run2.stdout + run2.stderr
        with open(out_bad, encoding="utf-8") as f:
            doc2 = json.load(f)
        assert doc2["failures"], "a failed replay must emit records"
        assert all(r["code"] in FAILURE_CODES for r in doc2["failures"])
        records, errors = verify_failures_doc(
            open(out_bad, "rb").read())
        assert errors == [], errors
        # The emitted records are the same on a second run.
        out_bad2 = os.path.join(tmp, "failures_bad2.json")
        run3 = subprocess.run(
            [sys.executable, os.path.join(HERE, "il2_auditor.py"),
             "--replay", bad_path, "--failures-out", out_bad2],
            capture_output=True, text=True, cwd=HERE)
        assert run3.returncode == 1, run3.stdout + run3.stderr
        assert open(out_bad2, "rb").read() == open(out_bad, "rb").read()


def test_cli_failures_pin():
    pkg = _build_package()
    with tempfile.TemporaryDirectory() as tmp:
        pkg_path = os.path.join(tmp, "package.json")
        with open(pkg_path, "w", encoding="utf-8") as f:
            json.dump(pkg, f)
        failures_path = os.path.join(tmp, "failures.json")
        write_failures_doc(failures_path, [])
        merge_failures_into_package(pkg_path, failures_path)
        # Matching doc: exit 0.
        run = subprocess.run(
            [sys.executable, os.path.join(HERE, "il2_auditor.py"),
             "--replay", pkg_path, "--failures", failures_path],
            capture_output=True, text=True, cwd=HERE)
        assert run.returncode == 0, run.stdout + run.stderr
        # Tampered doc: exit 1.
        raw = open(failures_path, "rb").read()
        bad = bytearray(raw)
        bad[-3] ^= 0x01
        bad_path = os.path.join(tmp, "failures_bad.json")
        open(bad_path, "wb").write(bytes(bad))
        run2 = subprocess.run(
            [sys.executable, os.path.join(HERE, "il2_auditor.py"),
             "--replay", pkg_path, "--failures", bad_path],
            capture_output=True, text=True, cwd=HERE)
        assert run2.returncode == 1, run2.stdout + run2.stderr
        assert "failures.json" in run2.stdout, run2.stdout


TESTS = [v for k, v in sorted(list(globals().items()))
         if k.startswith("test_") and callable(v)]


def main() -> int:
    failures = 0
    for fn in TESTS:
        try:
            fn()
            print(f"PASS {fn.__name__}")
        except Exception as e:  # noqa: BLE001 - report and continue
            failures += 1
            print(f"FAIL {fn.__name__}: {e!r}")
    print(f"{len(TESTS) - failures}/{len(TESTS)} OperatorFailure tests passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
