#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""OperatorFailure v1 catalog driver: golden vectors + N-22..N-30.

Runs the shared golden vectors through the Python implementation
and the Rust parity probe (``cargo run --example of_parity``) and
prints every vector name with its expected (file) and actual
(Python, Rust) derived IDs, full hex — then executes the
external-auditor negative-testing catalog items N-22 through
N-30 against the frozen implementation, and verifies
failures.json coverage by bundle integrity and replay.

Catalog mapping (the catalog file itself is a Manus share link
and was not readable from here; the per-number assignment
follows the harness task's enumeration):
  N-22 immutable facts
  N-23 hash-derived IDs
  N-24 caller-chosen ID rejected
  N-25 occurrence/identity separation
  N-26 failures.json completeness
  N-27 diagnosis-only updates
  N-28 strict fact types
  N-29 bundle binding (pin + record digests)
  N-30 failures.json covered by bundle integrity and replay

Exit codes: 0 = every vector and every catalog item passed;
1 = a check ran and failed; 2 = cannot run (missing Rust
toolchain or Python module). Writes nothing into the source
vector files: all scratch goes under --out (default: a fresh
temporary directory, removed on exit unless --keep is given).

Usage:
  check_catalog_n22_n30.py [--vectors PATH] [--out DIR]
      [--workspace PATH] [--keep]
"""
import argparse
import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
WORKSPACE = os.path.dirname(HERE)
sys.path.insert(0, WORKSPACE)
sys.path.insert(0, os.path.join(WORKSPACE, "il2_system"))

from il2_operator_failure import (  # noqa: E402
    FACTS_DOMAIN_V1, FAILURE_CODES, FAILURE_ID_DOMAIN_V1,
    OperatorFailure, OperatorFailureError,
    build_failures_doc, facts_canonical_bytes,
    facts_from_json, jcs_canonical, merge_failures_into_package,
    operator_failure_facts_hash, operator_failure_id,
    verify_failures_doc, write_failures_doc,
)

TS = "2026-11-28T12:00:00.000Z"
TS2 = "2026-11-28T12:05:00.000Z"  # a later diagnosis timestamp
H64 = "a" * 64
# Hand-verified anchor (sha256sum over hand-built preimages):
ANCHOR_FACTS = {"attempts": 10, "backend": "s3",
                "checkpoint_seq": 19, "timeout_ms": 5000}
ANCHOR_CANONICAL = b'{"attempts":10,"backend":"s3","checkpoint_seq":19,"timeout_ms":5000}'
ANCHOR_FACTS_HASH = ("ff2eb3f32dd9ca24ab2c2b02e20b14c8d7438aa68cab5a019c"
                     "abfb2f9d929882")
ANCHOR_FAILURE_ID = ("2ad0fde95bc91535a3a6f42c844ed98c361695d25c3ab805"
                     "d2bc19223db07ad3")


def _sample_record(**over):
    kw = dict(
        schema_version=1, facts_version=1, code="WitnessTimeout",
        failure_class="Availability", severity="medium",
        subsystem="witness",
        facts={"checkpoint_seq": 19, "backend": "s3", "attempts": 10},
        occurrence_id="00000000-0000-4000-8000-000000000001",
        probable_cause="S3 dispatch timed out 10 times",
        diagnosis_confidence="LIKELY",
        impact="checkpoint 19 unpublished",
        operator_action="re-drive the outbox row", replayable=True,
        determination_source="Verification",
        observed_at=TS, diagnosed_at=TS)
    kw.update(over)
    return OperatorFailure(**kw)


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


def _run_rust_probe(vectors_path):
    """Run the Rust parity probe; return (vectors, jcs) dicts or
    raise RuntimeError with the reason it could not run."""
    env = dict(os.environ)
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + ":" + env["PATH"]
    try:
        proc = subprocess.run(
            ["cargo", "run", "--quiet", "--example", "of_parity", "--",
             vectors_path],
            cwd=os.path.join(WORKSPACE, "il2_sidecar_rs"),
            capture_output=True, text=True, env=env, timeout=600)
    except FileNotFoundError as exc:
        raise RuntimeError(f"cargo not found: {exc}")
    if proc.returncode != 0:
        raise RuntimeError("cargo run --example of_parity failed:\n"
                           + proc.stdout + proc.stderr)
    out = json.loads(proc.stdout)
    return ({v["name"]: v for v in out["vectors"]},
            {v["name"]: v["canonical"] for v in out["jcs"]})


def _raises(fn):
    try:
        fn()
    except (OperatorFailureError, ValueError, TypeError, KeyError):
        return True
    return False


class Checker:
    def __init__(self):
        self.failures = 0
        self.passes = 0

    def check(self, name, cond, detail=""):
        self.passes += 1 if cond else 0
        self.failures += 0 if cond else 1
        print(f"{'PASS' if cond else 'FAIL'} {name}"
              + (f" | {detail}" if detail else ""))
        return cond


def main() -> int:
    global WORKSPACE
    parser = argparse.ArgumentParser()
    parser.add_argument("--vectors",
                        default=os.path.join(HERE, "golden_vectors.json"))
    parser.add_argument("--out", default=None)
    parser.add_argument("--workspace", default=WORKSPACE)
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args()
    WORKSPACE = os.path.abspath(args.workspace)

    with open(args.vectors, "rb") as f:
        vectors_bytes = f.read()
    print(f"OPERATORFAILURE VECTORS: {args.vectors}")
    print(f"vectors sha256: {hashlib.sha256(vectors_bytes).hexdigest()}")
    doc = json.loads(vectors_bytes.decode("utf-8"))

    out_dir = args.out or tempfile.mkdtemp(prefix="of_vectors_")
    os.makedirs(out_dir, exist_ok=True)
    tmp = os.path.join(out_dir, "scratch")
    os.makedirs(tmp, exist_ok=True)
    c = Checker()

    # ---- Rust probe (NOT_AVAILABLE if it cannot run) ----
    try:
        rust_vectors, rust_jcs = _run_rust_probe(args.vectors)
    except RuntimeError as exc:
        print(f"RUST PROBE: NOT_AVAILABLE | {exc}")
        if not args.keep:
            shutil.rmtree(out_dir, ignore_errors=True)
        return 2

    # ---- Golden vectors: full expected vs actual IDs ----
    for v in doc["vectors"]:
        name = v["name"]
        facts = facts_from_json(v["facts"])
        canonical = facts_canonical_bytes(facts)
        py_fh = operator_failure_facts_hash(facts)
        py_id = operator_failure_id(
            v.get("schema_version", 1), v.get("facts_version", 1),
            v["code"], canonical)
        rv = rust_vectors.get(name, {})
        ok = (rv.get("facts_hash") == v["facts_hash"] == py_fh
              and rv.get("failure_id") == v["failure_id"] == py_id)
        print(f"VECTOR {name}:")
        print(f"  file   facts_hash={v['facts_hash']} "
              f"failure_id={v['failure_id']}")
        print(f"  python facts_hash={py_fh} failure_id={py_id}")
        print(f"  rust   facts_hash={rv.get('facts_hash')} "
              f"failure_id={rv.get('failure_id')}")
        c.check(f"VECTOR {name}", ok)
    for v in doc["jcs_vectors"]:
        name = v["name"]
        py_c = jcs_canonical(facts_from_json(v["value"]))
        rv = rust_jcs.get(name)
        ok = rv == v["expected"] == py_c
        print(f"JCS {name}: expected={v['expected']!r} "
              f"python={py_c!r} rust={rv!r}")
        c.check(f"JCS {name}", ok)

    # ---- N-22 immutable facts ----
    rec = _sample_record()
    before = (rec.facts, rec.facts_hash, rec.failure_id)
    rec.update_diagnosis("Likely a transient TLS failure", "LIKELY", TS2)
    c.check("N-22 immutable facts",
            (rec.facts, rec.facts_hash, rec.failure_id) == before
            and rec.probable_cause == "Likely a transient TLS failure",
            "facts/facts_hash/failure_id unchanged across a diagnosis "
            "update; only probable_cause moved")
    exposed = rec.facts
    exposed["attempts"] = 99
    c.check("N-22 facts are a defensive copy",
            rec.facts["attempts"] == 10,
            "mutating the returned facts dict leaves the record's "
            "facts unchanged")

    # ---- N-23 hash-derived IDs ----
    canonical = facts_canonical_bytes(ANCHOR_FACTS)
    hand_fh = hashlib.sha256(
        FACTS_DOMAIN_V1.encode() + canonical).hexdigest()
    hand_id = hashlib.sha256(
        FAILURE_ID_DOMAIN_V1.encode() + b"1" + b"\x00" + b"1" + b"\x00"
        + b"WitnessTimeout" + b"\x00" + canonical).hexdigest()
    c.check("N-23 hash-derived IDs",
            canonical == ANCHOR_CANONICAL
            and hand_fh == ANCHOR_FACTS_HASH
            and hand_id == ANCHOR_FAILURE_ID,
            "hand-built preimages reproduce the anchor digests; "
            "canonical bytes are exactly "
            f"{ANCHOR_CANONICAL.decode()}")
    vec = next(v for v in doc["vectors"]
               if v["name"] == "witness-timeout")
    c.check("N-23 anchor vector in the file",
            vec["facts_hash"] == ANCHOR_FACTS_HASH
            and vec["failure_id"] == ANCHOR_FAILURE_ID,
            "witness-timeout vector carries the anchor digests")

    # ---- N-24 caller-chosen ID rejected ----
    d = _sample_record().to_dict()
    d["failure_id"] = "op-fail-001"
    c.check("N-24 caller-chosen ID rejected",
            _raises(lambda: OperatorFailure.from_dict(d)),
            "from_dict refuses a record whose carried failure_id "
            "is 'op-fail-001' instead of the digest")
    d2 = _sample_record().to_dict()
    d2["facts_hash"] = "0" * 64
    c.check("N-24 carried facts_hash must recompute",
            _raises(lambda: OperatorFailure.from_dict(d2)),
            "a caller-supplied facts_hash that does not match the "
            "facts is rejected")
    d3 = _sample_record().to_dict()
    d3["code"] = "UnauthorizedOrScopeDenied"
    c.check("N-24 forwarded kind names are not codes",
            _raises(lambda: OperatorFailure.from_dict(d3)),
            "the forwarded taxonomy is rejected; only the 9 frozen "
            "codes parse")

    # ---- N-25 occurrence/identity separation ----
    a = _sample_record(occurrence_id="00000000-0000-4000-8000-000000000001")
    b = _sample_record(occurrence_id="00000000-0000-4000-8000-000000000002")
    c.check("N-25 occurrence/identity separation",
            a.failure_id == b.failure_id
            and a.facts_hash == b.facts_hash
            and a.occurrence_id != b.occurrence_id,
            "same facts -> same failure_id/facts_hash across two "
            "occurrence IDs")

    # ---- N-26 failures.json completeness ----
    recs = [
        _sample_record(),
        _sample_record(code="KeyContinuityBroken", failure_class="Trust",
                       severity="critical", subsystem="keystore",
                       facts={"checkpoint_seq": 4, "expected_key": H64,
                              "actual_key": "b" * 64},
                       occurrence_id="00000000-0000-4000-8000-000000000003"),
        _sample_record(code="ReplayDivergence", failure_class="Verification",
                       severity="critical", subsystem="replay",
                       facts={"failed_check": "epoch_trust",
                              "start_seq": 10, "end_seq": 12,
                              "missing_seqs": [11]},
                       occurrence_id="00000000-0000-4000-8000-000000000004"),
    ]
    doc_out = build_failures_doc(recs, dropped=0, exhausted=0)
    summ = doc_out["summary"]
    ok26 = (summ["total"] == 3
            and summ["by_code"] == {"WitnessTimeout": 1,
                                    "KeyContinuityBroken": 1,
                                    "ReplayDivergence": 1}
            and summ["by_class"] == {"Availability": 1, "Trust": 1,
                                     "Verification": 1}
            and summ["by_severity"] == {"medium": 1, "critical": 2})
    c.check("N-26 failures.json completeness", ok26,
            "summary total/by_code/by_class/by_severity reconcile "
            "with a recount of the records")
    failures_path = os.path.join(tmp, "failures.json")
    sha, _raw = write_failures_doc(failures_path, recs)
    with open(failures_path, "rb") as f:
        raw = f.read()
    records, errors = verify_failures_doc(raw)
    c.check("N-26 every record in the doc verifies",
            errors == [] and len(records) == 3,
            f"{len(records)} records, {len(errors)} errors")

    # ---- N-27 diagnosis-only updates ----
    r27 = _sample_record()
    fh27, id27 = r27.facts_hash, r27.failure_id
    r27.update_diagnosis("First diagnosis", "LIKELY", TS2)
    r27.update_diagnosis("Refined diagnosis", "PROVEN", TS2)
    c.check("N-27 diagnosis-only updates",
            r27.facts_hash == fh27 and r27.failure_id == id27
            and r27.probable_cause == "Refined diagnosis"
            and r27.diagnosis_confidence == "PROVEN",
            "two diagnosis updates moved only the diagnosis fields")
    c.check("N-27 diagnosis text is sanitized",
            _raises(lambda: _sample_record().update_diagnosis(
                "see -----BEGIN PRIVATE KEY-----", "LIKELY", TS2)),
            "key material in a diagnosis is rejected")

    # ---- N-28 strict fact types ----
    c.check("N-28 strict fact types",
            all([
                _raises(lambda: _sample_record(
                    facts={"checkpoint_seq": 1.0})),
                _raises(lambda: _sample_record(
                    facts={"checkpoint_seq": 19, "tags": ["a", None]})),
                _raises(lambda: _sample_record(
                    facts={"checkpoint_seq": 19,
                           "witness_hash": "ZZZ"})),
                _raises(lambda: _sample_record(
                    facts={"checkpoint_seq": 19, "backend": "ftp"})),
                _raises(lambda: _sample_record(
                    facts={"checkpoint_seq": 2 ** 70})),
            ]),
            "float / null-array-element / bad-hex / bad-backend / "
            "oversized-int facts are all rejected")

    # ---- N-29 bundle binding ----
    pkg = _build_package()
    pkg_path = os.path.join(tmp, "package.json")
    with open(pkg_path, "w", encoding="utf-8") as f:
        json.dump(pkg, f)
    summ29 = merge_failures_into_package(pkg_path, failures_path)
    c.check("N-29 bundle binding (pin)",
            summ29["failures_sha256"] == sha
            and summ29["failures_sha256"]
            == hashlib.sha256(raw).hexdigest(),
            "merge pins the exact failures.json file bytes")
    tampered = bytearray(raw)
    tampered[-3] ^= 0x01
    _recs, errors29 = verify_failures_doc(bytes(tampered))
    c.check("N-29 tampered bytes fail verification",
            bool(errors29),
            "one flipped byte -> verify_failures_doc reports errors")
    doc29 = json.loads(raw.decode("utf-8"))
    doc29["failures"][0]["facts"]["attempts"] = 9
    repinned = (json.dumps(doc29, indent=2, sort_keys=True)
                + "\n").encode("utf-8")
    _recs, errors29b = verify_failures_doc(repinned)
    c.check("N-29 re-pinned tampered record still fails",
            any("facts_hash mismatch" in e or "failure_id mismatch" in e
                for e in errors29b),
            "record-level digests catch a tamper even when the pin "
            "is recomputed over the tampered bytes")

    # ---- N-30 bundle integrity + replay coverage (real CLI) ----
    auditor = os.path.join(WORKSPACE, "il2_auditor.py")
    with open(pkg_path, encoding="utf-8") as f:
        pinned_pkg = json.load(f)

    def _cli(*argv):
        return subprocess.run(
            [sys.executable, auditor, *argv],
            capture_output=True, text=True, cwd=WORKSPACE, timeout=300)

    out_path = os.path.join(tmp, "failures_out.json")
    # Clean replay of the PINNED package, with the matching
    # companion doc supplied: exit 0, and the replay's own
    # failures document is empty (no divergence found).
    run = _cli("--replay", pkg_path, "--failures", failures_path,
               "--failures-out", out_path)
    with open(out_path, encoding="utf-8") as f:
        out_doc = json.load(f)
    c.check("N-30 clean replay exits 0 with an empty failures doc",
            run.returncode == 0 and out_doc["failures"] == [],
            f"exit {run.returncode}")
    bad_pkg = copy.deepcopy(pinned_pkg)
    bad_pkg["leaves"][2]["output_hash"] = "0" * 64
    bad_path = os.path.join(tmp, "package_bad.json")
    with open(bad_path, "w", encoding="utf-8") as f:
        json.dump(bad_pkg, f)
    out_bad = os.path.join(tmp, "failures_bad.json")
    run_bad = _cli("--replay", bad_path, "--failures-out", out_bad)
    with open(out_bad, encoding="utf-8") as f:
        bad_doc = json.load(f)
    out_bad2 = os.path.join(tmp, "failures_bad2.json")
    run_bad2 = _cli("--replay", bad_path, "--failures-out", out_bad2)
    with open(out_bad2, "rb") as f:
        bad2_bytes = f.read()
    with open(out_bad, "rb") as f:
        bad_bytes = f.read()
    bad_records, bad_errors = verify_failures_doc(bad_bytes)
    c.check("N-30 tampered leaf fails replay with records",
            run_bad.returncode == 1 and bad_doc["failures"]
            and bad_errors == []
            and all(r["code"] in FAILURE_CODES
                    for r in bad_doc["failures"])
            and bad_bytes == bad2_bytes,
            f"exit {run_bad.returncode}, "
            f"{len(bad_doc['failures'])} record(s), deterministic "
            "across two runs")
    tampered_path = os.path.join(tmp, "failures_tampered.json")
    with open(tampered_path, "wb") as f:
        f.write(bytes(tampered))
    run_tam = _cli("--replay", pkg_path, "--failures", tampered_path)
    c.check("N-30 tampered failures.json fails replay",
            run_tam.returncode == 1,
            f"exit {run_tam.returncode} (pin mismatch)")
    run_absent = _cli("--replay", pkg_path)
    c.check("N-30 pinned-but-absent failures.json fails closed",
            run_absent.returncode == 1,
            f"exit {run_absent.returncode}")

    # ---- Vectors file untouched? ----
    with open(args.vectors, "rb") as f:
        after = hashlib.sha256(f.read()).hexdigest()
    c.check("vectors file unmodified",
            after == hashlib.sha256(vectors_bytes).hexdigest(),
            f"sha256 {after[:16]}... before and after")

    total = len(doc["vectors"]) + len(doc["jcs_vectors"])
    print(f"VECTORS: {total} vector checks above "
          "(one PASS/FAIL line per vector, full IDs printed)")
    print(f"TOTAL: {c.passes} passed, {c.failures} failed")
    if not args.keep:
        shutil.rmtree(out_dir, ignore_errors=True)
    return 1 if c.failures else 0


if __name__ == "__main__":
    sys.exit(main())
