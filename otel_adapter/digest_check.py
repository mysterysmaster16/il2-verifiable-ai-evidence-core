# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

import hashlib
import sys

sys.path.insert(0, "/home/hatch/workspace/otel_adapter")
import partner_starter_otel_adapter as st

for v in ["sk-proj-secret-token-9999", "<redacted>", "RAW_PROMPT_SECRET_NEVER_IN_HASH"]:
    cb = st.canonical_json_bytes(v)
    print(repr(v), "canonical bytes:", cb)
    print("  sha256(canonical)[:16] =", hashlib.sha256(cb).hexdigest()[:16])
    print("  sha256(raw utf8)[:16] =", hashlib.sha256(v.encode()).hexdigest()[:16])
