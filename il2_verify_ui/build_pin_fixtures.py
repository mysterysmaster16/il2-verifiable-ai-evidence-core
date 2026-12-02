#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Generate the pin fixtures for the browser pin test
(criterion 9): a copy of the D4 merged export with a
failure_summary pin, plus a clean failures.json and a tampered
copy (one byte changed in the note — still valid JSON, so the
pin mismatch is the failure, not a parse error). Regenerate
with: ./il2venv/bin/python il2_verify_ui/build_pin_fixtures.py
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
WORKSPACE = os.path.dirname(HERE)
sys.path.insert(0, WORKSPACE)

from il2_operator_failure import write_failures_doc  # noqa: E402

D4 = os.path.join(WORKSPACE, "il2_staging_d4", "evidence",
                  "d4_staging_export_merged.json")
BUNDLES = os.path.join(HERE, "test_bundles")


def main() -> None:
    with open(D4, encoding="utf-8") as f:
        pkg = json.load(f)
    clean_path = os.path.join(BUNDLES, "pinned_failures_clean.json")
    sha, raw = write_failures_doc(
        clean_path, [],
        note="pinned clean companion for the D4 sample bundle")
    pkg["failure_summary"] = {
        "total": 0,
        "dropped": 0,
        "exhausted": 0,
        "by_code": {},
        "by_class": {},
        "by_severity": {},
        "failures_sha256": sha,
    }
    bundle_path = os.path.join(BUNDLES, "pinned_bundle.json")
    with open(bundle_path, "w", encoding="utf-8") as f:
        json.dump(pkg, f)
    # Tamper one byte inside the note string: valid JSON, wrong hash.
    tampered = bytearray(raw)
    idx = raw.index(b"companion")
    tampered[idx] = ord("X")
    tampered_path = os.path.join(BUNDLES, "pinned_failures_tampered.json")
    with open(tampered_path, "wb") as f:
        f.write(bytes(tampered))
    print(f"clean failures sha256: {sha}")
    print(f"tampered failures sha256: "
          f"{hashlib.sha256(bytes(tampered)).hexdigest()}")
    print(f"wrote {bundle_path} ({os.path.getsize(bundle_path)} bytes)")
    print(f"wrote {clean_path} and {tampered_path}")


if __name__ == "__main__":
    main()
