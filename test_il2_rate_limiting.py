#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Per-peer rate limiting (spec fleet_rate_limiting_spec.md):
token buckets, per-key isolation, and the sync-budget gate in
Fleet.anti_entropy_round. Run: python3 test_il2_rate_limiting.py
(exit 0 = all sections OK)."""
import hashlib
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from il2_anchoring import IL2TimeStamper
from il2_fleet import (Fleet, FleetNode, RateLimiter, TokenBucket,
                       create_genesis)
from keys import generate_ed25519_keypair as gen_keypair

FIXED = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
CONFIG = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
          "epoch_size": 10}


def _fleet(rate_limits=None):
    ops = [gen_keypair() for _ in range(5)]
    genesis = create_genesis(FIXED, CONFIG, "policy-v1", ops, 3)
    for priv, _pub in ops[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis, tsa=IL2TimeStamper.generate(),
                  rate_limits=rate_limits)
    nodes = {}
    for name in ("peer-a", "peer-b"):
        priv, pub = gen_keypair()
        node = FleetNode(name, genesis, priv, pub)
        fleet.join(node)
        nodes[name] = node
    return fleet, nodes


def _decisions(node, n, tag):
    for i in range(n):
        node.record("ALLOW", 0.791, 0.80, 0.3, None,
                    hashlib.sha256(f"in:{tag}-{i}".encode()).hexdigest(),
                    hashlib.sha256(f"out:{tag}-{i}".encode()).hexdigest())
    node.checkpoint(force=True)


# --- section 1: bucket refill math is deterministic ---
b = TokenBucket(rate=2.0, burst=3.0)
assert [b.allow(1000.0) for _ in range(3)] == [True, True, True]
assert b.allow(1000.0) is False
assert b.allow(1000.25) is False  # 0.5 token refilled in 0.25 s at 2/s
assert b.allow(1000.5) is True  # 1 token refilled by 0.5 s
assert b.allow(1000.5) is False
assert b.allow(1010.0) is True  # long idle refills to the burst cap
assert b.allowed == 5 and b.limited == 3, (b.allowed, b.limited)
print("section 1: bucket refill math (burst, refill, cap)")

# --- section 2: bad bucket config fails at construction ---
for bad in ({"rate": 0, "burst": 2}, {"rate": 1, "burst": 0},
            {"rate": -1, "burst": 2}):
    try:
        TokenBucket(**bad)
    except ValueError:
        pass
    else:
        raise AssertionError(f"accepted bad bucket {bad}")
print("section 2: bad bucket config rejected")

# --- section 3: per-key isolation; unknown bucket is unlimited ---
lim = RateLimiter({"sync": {"rate": 1.0, "burst": 2.0}})
assert lim.allow("sync", "peer-a", 2000.0)
assert lim.allow("sync", "peer-a", 2000.0)
assert lim.allow("sync", "peer-a", 2000.0) is False
assert lim.allow("sync", "peer-b", 2000.0)  # peer-b untouched
assert lim.allow("sync", "peer-b", 2000.0)
assert lim.allow("sync", "peer-b", 2000.0) is False
assert lim.allow("envelope", "peer-a", 2000.0)  # unconfigured: unlimited
assert lim.allow("envelope", "peer-a", 2000.0)
assert lim.counts("sync", "peer-a") == {"allowed": 2, "limited": 1}
assert lim.counts("sync", "peer-c") == {"allowed": 0, "limited": 0}
print("section 3: per-key isolation, unconfigured bucket unlimited")

# --- section 4: the sync bucket gates anti-entropy rounds ---
fleet, nodes = _fleet(rate_limits={"sync": {"rate": 1.0, "burst": 2.0}})
_decisions(nodes["peer-a"], 12, "rl-a")
_decisions(nodes["peer-b"], 12, "rl-b")
# Round 1: both directions pass (2 tokens each, 1 used per pair).
s1 = fleet.anti_entropy_round()
assert not any(s.get("rate_limited") for s in s1), s1
assert len(nodes["peer-a"].replicas["peer-b"]["leaves"]) == 12
# The second direction fetches 13: peer-a recorded a SYNC leaf
# in the first pair, and that leaf is part of its spine now.
assert len(nodes["peer-b"].replicas["peer-a"]["leaves"]) == 13
# Round 2: converged already, but the budget is spent on the
# attempt — the second token each. Still no rate limit.
s2 = fleet.anti_entropy_round()
assert not any(s.get("rate_limited") for s in s2), s2
# Round 3: both pairs are over budget (burst 2 spent, refill
# 1/s needs a full second per token — the rounds run in
# milliseconds, so nothing has refilled). Both summaries report
# rate_limited, no sync work happens, and the fleet records
# rate_limited incidents.
s3 = fleet.anti_entropy_round()
limited = [s for s in s3 if s.get("rate_limited")]
assert len(limited) == 2, s3
assert all(s["fetched_leaves"] == 0 and s["failures"]
           and "rate_limited" in s["failures"][0] for s in limited)
assert len([i for i in fleet.incidents
            if i["kind"] == "rate_limited"]) == 2
# No new SYNC leaves were recorded for the limited pairs: the
# spines still hold exactly the one leaf per direction from
# round 1.
assert len([l for l in nodes["peer-a"].leaves
            if l.get("event") == "SYNC"]) == 1
assert len([l for l in nodes["peer-b"].leaves
            if l.get("event") == "SYNC"]) == 1
# After a refill (2 tokens at 1/s) the next round passes again.
time.sleep(2.2)
s4 = fleet.anti_entropy_round()
assert not any(s.get("rate_limited") for s in s4), s4
print("section 4: sync bucket gates rounds, incidents recorded, refills")

# --- section 5: no config means no limiting (existing behaviour) ---
fleet2, nodes2 = _fleet()
_decisions(nodes2["peer-a"], 12, "rl2-a")
for _ in range(3):
    s = fleet2.anti_entropy_round()
    assert not any(x.get("rate_limited") for x in s), s
assert len(nodes2["peer-b"].replicas["peer-a"]["leaves"]) == 12
print("section 5: unconfigured fleet never limits")

print("test_il2_rate_limiting: ALL 5 SECTIONS OK")
