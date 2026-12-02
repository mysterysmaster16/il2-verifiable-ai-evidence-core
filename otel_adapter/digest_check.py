import hashlib
import sys

sys.path.insert(0, "/home/hatch/workspace/otel_adapter")
import partner_starter_otel_adapter as st

for v in ["sk-proj-secret-token-9999", "<redacted>", "RAW_PROMPT_SECRET_NEVER_IN_HASH"]:
    cb = st.canonical_json_bytes(v)
    print(repr(v), "canonical bytes:", cb)
    print("  sha256(canonical)[:16] =", hashlib.sha256(cb).hexdigest()[:16])
    print("  sha256(raw utf8)[:16] =", hashlib.sha256(v.encode()).hexdigest()[:16])
