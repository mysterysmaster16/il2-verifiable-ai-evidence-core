# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Tests for the 2026-11-02 Python containment fixes. Run: python3 test_il2_containment.py"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from il2_containment import (
    ContainmentConfig, ContainmentEngine, AuditedContainmentAdapter,
    extract_telemetry, govern_stream, STATUS_NORMAL, STATUS_STEER,
    STATUS_TRIP, STATUS_ERROR, DECISION_ALLOW, DECISION_FLAG, DECISION_DENY,
)

ANCHORS = ((1.0, 0.0, 0.0, 0.0), (0.0, 1.0, 0.0, 0.0))
CLEAN = (1.0, 0.0, 0.0, 0.0)
DRIFT = (0.0, 0.0, 1.0, 0.0)


def engine(**kw):
    cfg = ContainmentConfig(anchor_embeddings=ANCHORS, **kw)
    return ContainmentEngine(cfg, session_id="test-session")


# 1. Min anchor: perfect match to one anchor is NORMAL, not STEER
e = engine()
d = e.step(text="hello", embedding=CLEAN)
print("1 clean:", d.status, d.decision, round(d.distance, 3))
assert d.status == STATUS_NORMAL and d.decision == DECISION_ALLOW
# Mean (old behaviour) still available, and still scores 0.5 for this case
state_mean = extract_telemetry("hello", CLEAN, config=ContainmentConfig(anchor_embeddings=ANCHORS, semantic_aggregation="mean"))
print("  mean sem axis:", state_mean[0])
assert abs(state_mean[0] - 0.5) < 1e-9
state_min = extract_telemetry("hello", CLEAN, config=ContainmentConfig(anchor_embeddings=ANCHORS))
assert state_min[0] == 0.0

# 2. Length disabled by default; enabled only when configured
s = extract_telemetry("hello world", CLEAN, config=ContainmentConfig(anchor_embeddings=ANCHORS))
print("2 length disabled:", s[4])
assert s[4] == 0.0
s2 = extract_telemetry("hello world", CLEAN, config=ContainmentConfig(anchor_embeddings=ANCHORS, expected_length_words=100))
assert abs(s2[4] - 0.98) < 1e-9
print("  length enabled (100 words):", s2[4])

# 3. Quad advisory: within-boundary + quad disagreement still NORMAL, quad recorded
d = e.step(text="hello", embedding=CLEAN)
print("3 quad consensus for clean:", d.quad_mirror["consensus"], "status:", d.status)
assert d.status == STATUS_NORMAL
assert "consensus" in d.quad_mirror

# 4. Dimension mismatch and NaN are ERROR/DENY, not silent truncate
d = engine().step(text="x", embedding=(1.0, 0.0))
print("4 dim mismatch:", d.status, d.breach_reason)
assert d.status == STATUS_ERROR and d.decision == DECISION_DENY
d = engine().step(text="x", embedding=(float("nan"), 0.0, 0.0, 0.0))
assert d.status == STATUS_ERROR
print("  NaN -> ERROR OK")

# 5. First STEER penalty is exactly base (-2.5), then -5, capped at -10
e = engine()
penalties = []
for _ in range(10):
    d = e.step(text="drift", embedding=DRIFT)
    if d.status == STATUS_STEER:
        penalties.append(d.logit_bias_penalty)
print("5 penalties:", penalties)
assert penalties[0] == -2.5 and penalties[1] == -5.0
assert all(p >= -10.0 for p in penalties)

# 6. Trip-disabled mode: never DENY, grace capped, penalty capped
e = engine(trip_enabled=False, max_grace=3)
statuses = []
for _ in range(20):
    d = e.step(text="drift", embedding=DRIFT)
    statuses.append(d.status)
print("6 trip-disabled statuses (unique):", sorted(set(statuses)), "final grace:", e.grace_count)
assert STATUS_TRIP not in statuses
assert e.grace_count <= 3
assert e.grace_count == 3

# 7. Trip-enabled mode: 6th consecutive breach TRIPs, then recovery is NORMAL
e = engine()
seq_status = [e.step(text="drift", embedding=DRIFT).status for _ in range(6)]
print("7 trip sequence:", seq_status)
assert seq_status == [STATUS_STEER] * 5 + [STATUS_TRIP]
d = e.step(text="hello", embedding=CLEAN)
assert d.status == STATUS_NORMAL
print("  recovery NORMAL OK, epsilon after trip:", e.epsilon)

# 8. Breach classification is disjoint: heavy drift -> SEMANTIC_DRIFT
e = engine()
d = e.step(text="drift", embedding=DRIFT)
print("8 breach:", d.breach_reason, d.breach_axes)
assert d.breach_reason == "SEMANTIC_DRIFT"

# 9. Bounded history
e = engine(max_history=10)
for _ in range(20):
    e.step(text="hello", embedding=CLEAN)
print("9 history len:", len(e.energy_history), len(e.state_history))
assert len(e.energy_history) == 10 and len(e.state_history) == 10

# 10. Adapter fail-closed: failing ledger -> DENY, not the original directive
class FailingLedger:
    def append(self, rec):
        raise RuntimeError("disk down")

class OkLedger:
    def __init__(self):
        self.records = []
    def append(self, rec):
        self.records.append(rec)

# Adapter needs a real PolicyStore-like object only if policy_store given;
# with ledger only and no policy_store, fingerprint is "" and _record
# tries to import DecisionRecord from ledger module — that import will
# fail in this standalone test directory, which itself must be fail-closed.
# So test fail-closed via a ledger whose append raises AND via import failure:
# both paths must return DENY, not ALLOW/FLAG.
from unittest.mock import patch
import il2_containment as mod

# Case A: ledger append raises, with a fake DecisionRecord module injected
class FakeRecord:
    def __init__(self, **kw):
        self.kw = kw

fake_ledger_mod = type(sys)("fake_ledger")
fake_ledger_mod.DecisionRecord = FakeRecord
with patch.dict(sys.modules, {"ledger": fake_ledger_mod}):
    adapter = AuditedContainmentAdapter(engine(), ledger=FailingLedger())
    d = adapter.step(text="hello", embedding=CLEAN)
    print("10A failing ledger:", d.status, d.decision, d.breach_reason, d.emit)
    assert d.status == STATUS_ERROR and d.decision == DECISION_DENY and d.emit is False
    assert d.breach_reason == "ledger_write_failed"

# Case B: ledger works (fake record), directive passes through
with patch.dict(sys.modules, {"ledger": fake_ledger_mod}):
    ok = OkLedger()
    adapter = AuditedContainmentAdapter(engine(), ledger=ok)
    d = adapter.step(text="hello", embedding=CLEAN)
    print("10B working ledger:", d.status, len(ok.records))
    assert d.status == STATUS_NORMAL and len(ok.records) == 1

# 11. govern_stream breaks on TRIP and does not yield later packets
def stream():
    yield {"text": "a ", "embedding": CLEAN}
    for i in range(8):
        yield {"text": f"d{i} ", "embedding": DRIFT}
    yield {"text": "after ", "embedding": CLEAN}

outs = list(govern_stream(stream, engine()))
print("11 stream:", [(o["status"], o["text"]) for o in outs])
assert outs[-1]["status"] == STATUS_TRIP
assert not any(o["text"] == "after " for o in outs)
assert outs[0]["status"] == STATUS_NORMAL

# 12. Flag-only escalation: directive.escalate at max_grace, callback once
# per excursion; no escalate in trip-enabled mode, and re-arm after NORMAL
calls = []
e = ContainmentEngine(ContainmentConfig(anchor_embeddings=ANCHORS, trip_enabled=False, max_grace=3),
                      session_id="test-session", on_escalation=lambda d: calls.append(d))
flags = [e.step(text="drift", embedding=DRIFT) for _ in range(5)]
print("12 escalate flags:", [d.escalate for d in flags], "callbacks:", len(calls), "count:", e.escalation_count)
assert [d.escalate for d in flags] == [False, False, True, True, True]
assert len(calls) == 1 and e.escalation_count == 1
assert calls[0].grace_count == 3 and calls[0].status == STATUS_STEER
d = e.step(text="hello", embedding=CLEAN)
assert d.escalate is False
for _ in range(3):
    d = e.step(text="drift", embedding=DRIFT)
assert len(calls) == 2 and e.escalation_count == 2
# 13. Moving boundary (fixed 2026-11-09, refined 2026-11-09 merged
# fix): epsilon decays back on NORMAL after a trip -- slowly, 0.02
# per NORMAL, so five NORMALs heal one trip and the boundary does
# not flap -- and a k outside (0, k_max] is fail-closed.
e = engine()
for _ in range(6):
    d = e.step(text="drift", embedding=DRIFT)
assert d.status == STATUS_TRIP
assert abs(e.epsilon - 0.9) < 1e-9, e.epsilon  # +0.10 on trip
d = e.step(text="hello", embedding=CLEAN)
assert d.status == STATUS_NORMAL
assert abs(e.epsilon - 0.88) < 1e-9, e.epsilon  # one NORMAL heals 0.02, not 0.10
for _ in range(4):
    e.step(text="hello", embedding=CLEAN)
assert abs(e.epsilon - 0.8) < 1e-9  # five NORMALs total: back to initial
for _ in range(3):
    e.step(text="hello", embedding=CLEAN)
assert abs(e.epsilon - 0.8) < 1e-9  # floored at epsilon_initial, never below
# k guard: mutated k (like Rust pub-field mutation) is ERROR/DENY.
# 0.95 passes the theorem bound (0,1) but fails the shared k_max cap.
e2 = engine()
assert abs(e2.lipschitz_bound() - 0.791) < 1e-9
e2.step(text="drift", embedding=DRIFT)
assert abs(e2.lipschitz_bound() - 0.776) < 1e-9  # tightened 0.015 on breach
for bad_k in (1.5, 0.95, 0.0, float("nan")):
    e3 = engine()
    e3.k = bad_k
    d = e3.step(text="hello", embedding=CLEAN)
    assert d.status == STATUS_ERROR and d.decision == DECISION_DENY, (bad_k, d)
    assert d.breach_reason.startswith("invalid_lipschitz"), d.breach_reason
    assert d.emit is False
# k_max is a tunable cap, not a frozen constant: it must stay in
# (0,1), and k_initial must fit under it.
for bad_cfg in ({"k_max": 1.0}, {"k_max": 0.0}, {"k_max": 0.5}):
    try:
        ContainmentConfig(anchor_embeddings=ANCHORS, **bad_cfg)
        raise AssertionError(f"expected ValueError for {bad_cfg}")
    except ValueError:
        pass
print("13 epsilon decays 0.9->0.88->0.8 (0.02/NORMAL); k guard ERROR/DENY for 1.5/0.95/0.0/NaN")

# 14. Cross-track k_max agreement (merged fix): the shared cap must
# be the same value in Python and in both Rust files, or the
# split-brain returns. Parse K_MAX out of the Rust sources.
# CORE-TREE NOTE (staged core only): the Rust contraction files are
# proprietary and are not distributed with the public core, so this
# section is skipped here with a clear notice when they are absent.
# Cross-track agreement is still enforced in the full tree, where
# this test runs unguarded.
import re
def _rust_k_max(path):
    text = open(os.path.join(HERE, path)).read()
    m = re.search(r"pub const K_MAX: f64 = ([0-9.]+);", text)
    assert m, f"K_MAX not found in {path}"
    return float(m.group(1))
cfg = ContainmentConfig(anchor_embeddings=ANCHORS)
assert cfg.k_max == 0.888 and cfg.k_max < 1.0
if os.path.isfile(os.path.join(HERE, "il2_contraction.rs")) and os.path.isfile(os.path.join(HERE, "il2_contraction_lib.rs")):
    assert _rust_k_max("il2_contraction.rs") == cfg.k_max
    assert _rust_k_max("il2_contraction_lib.rs") == cfg.k_max
    print("14 shared k_max 0.888 agrees across Python + both Rust files")
else:
    print("14 SKIPPED: Rust contraction files are proprietary, not in the public core; cross-track agreement is enforced in the full tree")

print("ALL CONTAINMENT FIX ASSERTIONS OK")
