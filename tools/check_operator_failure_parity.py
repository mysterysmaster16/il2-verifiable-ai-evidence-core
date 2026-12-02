#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Cross-language parity check for OperatorFailure v1.

Runs the same golden vectors through the Rust implementation
(``cargo run --example of_parity``) and the Python implementation
(``il2_operator_failure.py``) and asserts all three agree
byte-for-byte: Rust output == Python output == the shared file.
Exit 0 on match, 1 on any mismatch.

Usage: tools/check_operator_failure_parity.py [--vectors PATH]
"""
import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
WORKSPACE = os.path.dirname(HERE)
sys.path.insert(0, WORKSPACE)

from il2_operator_failure import (  # noqa: E402
    facts_canonical_bytes, facts_from_json, jcs_canonical,
    operator_failure_facts_hash, operator_failure_id,
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--vectors",
        default=os.path.join(WORKSPACE, "operator_failure",
                             "golden_vectors.json"))
    args = parser.parse_args()
    with open(args.vectors, encoding="utf-8") as f:
        doc = json.load(f)

    env = dict(os.environ)
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + ":" + env["PATH"]
    proc = subprocess.run(
        ["cargo", "run", "--quiet", "--example", "of_parity", "--",
         args.vectors],
        cwd=os.path.join(WORKSPACE, "il2_sidecar_rs"),
        capture_output=True, text=True, env=env)
    if proc.returncode != 0:
        print("Rust parity probe failed to run:")
        print(proc.stdout)
        print(proc.stderr)
        return 1
    rust = json.loads(proc.stdout)
    rust_vectors = {v["name"]: v for v in rust["vectors"]}
    rust_jcs = {v["name"]: v["canonical"] for v in rust["jcs"]}

    failures = 0
    for v in doc["vectors"]:
        name = v["name"]
        facts = facts_from_json(v["facts"])
        canonical = facts_canonical_bytes(facts)
        py_fh = operator_failure_facts_hash(facts)
        py_id = operator_failure_id(
            v.get("schema_version", 1), v.get("facts_version", 1),
            v["code"], canonical)
        rv = rust_vectors.get(name)
        ok = (rv is not None and rv["facts_hash"] == v["facts_hash"]
              == py_fh and rv["failure_id"] == v["failure_id"] == py_id)
        print(f"{'PASS' if ok else 'FAIL'} {name}: "
              f"facts_hash={py_fh[:12]}... failure_id={py_id[:12]}...")
        if not ok:
            failures += 1
            print(f"  file: fh={v['facts_hash']} id={v['failure_id']}")
            print(f"  rust: {rv}")
            print(f"  py:   fh={py_fh} id={py_id}")
    for v in doc["jcs_vectors"]:
        name = v["name"]
        py_c = jcs_canonical(facts_from_json(v["value"]))
        rv = rust_jcs.get(name)
        ok = rv == v["expected"] == py_c
        print(f"{'PASS' if ok else 'FAIL'} jcs/{name}: {py_c!r}")
        if not ok:
            failures += 1
            print(f"  file: {v['expected']!r}")
            print(f"  rust: {rv!r}")
            print(f"  py:   {py_c!r}")
    total = len(doc["vectors"]) + len(doc["jcs_vectors"])
    print(f"{total - failures}/{total} parity checks passed "
          f"(Rust == Python == golden vectors)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
