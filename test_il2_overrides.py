# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Tests for il2_overrides.py (corrected v2).

Run: python3 test_il2_overrides.py
"""

import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from il2_fleet import canonical_bytes, leaf_hash  # noqa: E402
from il2_overrides import OfficerRegistry, OverrideManager, audit_overrides  # noqa: E402
from keys import Ed25519Signer, generate_ed25519_keypair  # noqa: E402

NOW = time.time()  # fixed test clock, anchored to real now so TTLs behave
REASON = "Output flagged for edge-case jargon; reviewed and verified clinically safe."
OFFICER = "ARNP_JOANNE_001"

registry = OfficerRegistry()
manager = OverrideManager(registry)
priv, pub = generate_ed25519_keypair()
registry.register_officer(OFFICER, pub, at=NOW)

trip_leaf = {"event": "DECISION", "decision": "TRIP", "breach": "HIGH_ENTROPY",
             "input_hash": "a" * 64, "output_hash": "b" * 64,
             "policy_fingerprint": "demo", "node_id": "sidecar-01", "seq": 0}
target_hash = leaf_hash(canonical_bytes(trip_leaf)).hex()


def make_payload(**over):
    kw = dict(officer_id=OFFICER, officer_priv=priv, target_leaf_hash=target_hash,
              input_hash="a" * 64, output_hash="b" * 64,
              exempt_breach="HIGH_ENTROPY", reason=REASON, now=NOW)
    kw.update(over)
    return manager.create_override_payload(**kw)


# 1. Valid creation + verification against the target.
payload = make_payload()
ok, msg = manager.verify_override_leaf(payload, target_leaf=trip_leaf,
                                       target_seq=0, override_seq=1)
assert ok, msg
assert payload["body"]["scope"] == "single-leaf"
assert payload["body"]["effect"] == "ALLOW_ONCE"
assert manager.is_effective(payload, now=NOW)
print("1 valid override: signature, target binding, scope/effect all check")

# 2. Reason rules: too short / too long / unknown officer / bad hash.
for bad_reason in ("", "too short", "x" * 1001):
    try:
        make_payload(reason=bad_reason)
        raise AssertionError(f"reason {bad_reason[:12]!r} should fail")
    except ValueError:
        pass
try:
    make_payload(target_leaf_hash="not-a-hash")
    raise AssertionError("bad target hash should fail")
except ValueError:
    pass
try:
    make_payload(officer_id="NOBODY")
    raise AssertionError("unknown officer should fail")
except PermissionError:
    pass
print("2 reason/hash/officer validation rejects bad inputs")

# 3. POLICY_BLOCK can never be exempted.
try:
    make_payload(exempt_breach="POLICY_BLOCK")
    raise AssertionError("POLICY_BLOCK exemption should fail")
except ValueError:
    pass
print("3 policy blocks are not exemptable")

# 4. Tampered signature / tampered body fail verification.
tampered = json.loads(json.dumps(payload))
tampered["body"]["reason"] = "Different reason entirely."
assert manager.verify_override_leaf(tampered, target_leaf=trip_leaf,
                                    target_seq=0, override_seq=1)[0] is False
tampered2 = json.loads(json.dumps(payload))
tampered2["signature_b64"] = "AAAA"
assert manager.verify_override_leaf(tampered2, target_leaf=trip_leaf,
                                    target_seq=0, override_seq=1)[0] is False
print("4 tampered body or signature fails verification")

# 5. Target binding: missing target / wrong decision / breach mismatch /
#    target after the override all fail in the disclosure.
leaves = [trip_leaf, {"event": "HUMAN_OVERRIDE", "override": payload,
                      "policy_fingerprint": "demo", "node_id": "sidecar-01", "seq": 1}]
d = audit_overrides(leaves, registry)
assert d["count"] == 1 and d["valid"] == 1 and d["invalid"] == []
assert d["by_officer"] == {OFFICER: 1} and d["override_seqs"] == [1]
assert d["expired_historical"] == 0  # NOW is within the TTL here

ghost = make_payload(target_leaf_hash="f" * 64)
d2 = audit_overrides([trip_leaf, {"event": "HUMAN_OVERRIDE", "override": ghost,
                                  "policy_fingerprint": "demo", "node_id": "sidecar-01", "seq": 1}],
                     registry)
assert len(d2["invalid"]) == 1 and "not found" in d2["invalid"][0]["reason"]
allow_leaf = dict(trip_leaf, decision="ALLOW", seq=0)
allow_hash = leaf_hash(canonical_bytes(allow_leaf)).hex()
allow_payload = make_payload(target_leaf_hash=allow_hash)
d3 = audit_overrides([allow_leaf, {"event": "HUMAN_OVERRIDE", "override": allow_payload,
                                   "policy_fingerprint": "demo", "node_id": "sidecar-01", "seq": 1}],
                     registry)
assert len(d3["invalid"]) == 1 and "not overridable" in d3["invalid"][0]["reason"]
wrong_breach = make_payload(exempt_breach="LOW_ENTROPY")
d4 = audit_overrides([trip_leaf, {"event": "HUMAN_OVERRIDE", "override": wrong_breach,
                                  "policy_fingerprint": "demo", "node_id": "sidecar-01", "seq": 1}],
                     registry)
assert len(d4["invalid"]) == 1 and "does not match" in d4["invalid"][0]["reason"]
print("5 disclosure: valid override passes; missing/ALLOW/mismatched targets fail")

# 6. Expiry is effectiveness, not validity (the v1 semantics were wrong).
old = make_payload(now=NOW - 90000, ttl_seconds=3600)  # expired an hour ago
assert manager.verify_override_leaf(old, target_leaf=trip_leaf,
                                    target_seq=0, override_seq=1)[0] is True
assert manager.is_effective(old, now=NOW) is False
assert manager.is_effective(old, now=NOW - 89000) is True
d5 = audit_overrides([trip_leaf, {"event": "HUMAN_OVERRIDE", "override": old,
                                  "policy_fingerprint": "demo", "node_id": "sidecar-01", "seq": 1}],
                     registry)
assert d5["valid"] == 1 and d5["expired_historical"] == 1
print("6 expired override: valid as history, not effective now")

# 7. Revocation: creation refused after revoke; pre-revocation override
#    stays valid and attributable; post-revocation signature invalid.
registry.revoke_officer(OFFICER, at=NOW + 100)
try:
    make_payload(now=NOW + 200)
    raise AssertionError("revoked officer should not create")
except PermissionError:
    pass
assert manager.verify_override_leaf(payload, target_leaf=trip_leaf,
                                    target_seq=0, override_seq=1)[0] is True
d6 = audit_overrides(leaves, registry)
assert d6["valid"] == 1 and d6["signed_by_later_revoked"] == [1]
# Forged post-revocation: sign a body dated after revocation by hand.
body = {"type": "HUMAN_OVERRIDE", "officer_id": OFFICER,
        "target_leaf_hash": target_hash, "input_hash": "a" * 64,
        "output_hash": "b" * 64, "exempt_breach": "HIGH_ENTROPY",
        "effect": "ALLOW_ONCE", "scope": "single-leaf", "reason": REASON,
        "issued_at": NOW + 200, "expires_at": NOW + 200 + 86400}
sig = Ed25519Signer(private_key_bytes=priv).sign(canonical_bytes(body))
late = {"body": body, "signature_b64": sig}
assert manager.verify_override_leaf(late, target_leaf=trip_leaf,
                                    target_seq=0, override_seq=1)[0] is False
print("7 revocation: creation refused, old override stays valid+attributed, late signature invalid")

# 8. Timestamps are whole seconds (regression: full-precision
# float timestamps changed by ~1 ulp across a JSON round-trip
# and the canonicalizer's round6 then rendered a different
# string, so the signature failed on verification -- caught by
# the release gate 2026-11-20 as a flaky Rust override test).
# Integers round-trip exactly; hammer real clock values through
# dumps -> loads -> verify. (Fresh officer: section 7 revoked
# the suite's officer.)
rt_reg = OfficerRegistry()
rt_mgr = OverrideManager(rt_reg)
rt_priv, rt_pub = generate_ed25519_keypair()
rt_reg.register_officer("RT_OFFICER", rt_pub, at=time.time())


def rt_payload():
    return rt_mgr.create_override_payload(
        officer_id="RT_OFFICER", officer_priv=rt_priv,
        target_leaf_hash=target_hash, input_hash="a" * 64,
        output_hash="b" * 64, exempt_breach="HIGH_ENTROPY",
        reason=REASON, now=time.time())


rt = rt_payload()
assert isinstance(rt["body"]["issued_at"], int), rt["body"]
assert isinstance(rt["body"]["expires_at"], int), rt["body"]
assert rt["body"]["expires_at"] - rt["body"]["issued_at"] == 86400
for _ in range(200):
    p = rt_payload()
    text = json.dumps(p, sort_keys=True)
    back = json.loads(text)
    assert back == p, "JSON round-trip changed the payload"
    assert rt_mgr.verify_signature(back)[0], "verify failed after round-trip"
print("8 integer timestamps survive JSON round-trips: OK")

print("ALL OVERRIDE ASSERTIONS OK")
