# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Tests for il2_anchoring.py (corrected v2).

Run: python3 test_il2_anchoring.py
"""

import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from il2_anchoring import IL2GenesisKeyRing, IL2TimeStamper, KeyRotationChain
from keys import Ed25519Signer, generate_ed25519_keypair

ROOT = b"\xab" * 32
NOW = 1794000000  # fixed TSA time for deterministic tests


def _tsa(clock=lambda: NOW):
    return IL2TimeStamper.generate(clock=clock)


# 1. TSA: valid tokens, tamper, forgery, malformed, skew, backdating --
tsa = _tsa()
tok = tsa.issue_timestamp_token(ROOT, node_id="node-01", leaf_count=10000)
assert IL2TimeStamper.verify_timestamp_token(
    tok, tsa.pubkey, expected_root=ROOT, expected_node_id="node-01",
    now=NOW), "valid token must verify"
# Tampered root: False, not an exception (v1 crashed here).
bad = dict(tok)
bad["merkle_root"] = (b"\xcd" * 32).hex()
assert IL2TimeStamper.verify_timestamp_token(bad, tsa.pubkey) is False
# Tampered timestamp: False.
bad2 = dict(tok)
bad2["unixtime"] = NOW - 86400
assert IL2TimeStamper.verify_timestamp_token(bad2, tsa.pubkey) is False
# Forged token from a different TSA key: False.
other_tsa = _tsa()
forged = other_tsa.issue_timestamp_token(ROOT, node_id="node-01", leaf_count=10000)
assert IL2TimeStamper.verify_timestamp_token(forged, tsa.pubkey) is False
# Verified against the wrong public key: False.
assert IL2TimeStamper.verify_timestamp_token(tok, other_tsa.pubkey) is False
# Wrong node / wrong root when expected: False.
assert IL2TimeStamper.verify_timestamp_token(
    tok, tsa.pubkey, expected_node_id="node-02", now=NOW) is False
assert IL2TimeStamper.verify_timestamp_token(
    tok, tsa.pubkey, expected_root=b"\x00" * 32, now=NOW) is False
# Future-dated beyond skew: False; within skew: True.
# (Tokens must be ISSUED at those times -- editing unixtime after
# issuance breaks the signature, which is itself the tamper test.)
tsa_late = _tsa(clock=lambda: NOW + 3600)
late_tok = tsa_late.issue_timestamp_token(ROOT, node_id="node-01", leaf_count=10000)
assert IL2TimeStamper.verify_timestamp_token(late_tok, tsa_late.pubkey, now=NOW) is False
tsa_soon = _tsa(clock=lambda: NOW + 60)
soon_tok = tsa_soon.issue_timestamp_token(ROOT, node_id="node-01", leaf_count=10000)
assert IL2TimeStamper.verify_timestamp_token(soon_tok, tsa_soon.pubkey, now=NOW) is True
# Malformed tokens: all False, never an exception.
for malformed in ({}, {"status": "GRANTED"}, dict(tok, merkle_root=b"\xcd" * 32),
                  dict(tok, merkle_root="not hex"), dict(tok, unixtime="yesterday"),
                  dict(tok, unixtime=-5), dict(tok, leaf_count=-1),
                  dict(tok, status="DENIED"), dict(tok, version=2),
                  dict(tok, tst_signature="AAAA"), "not a dict", None):
    assert IL2TimeStamper.verify_timestamp_token(malformed, tsa.pubkey) is False, malformed
# Backdated NODE clock cannot move TSA time: the TSA has its own clock.
assert tok["unixtime"] == NOW  # TSA time, not node time (node thinks it is NOW-86400)
print("1 TSA: valid/tampered/forged/malformed/future/backdated-clock all behave")

# 2. Shamir: recovery, validation, corruption detection -----------------
kr = IL2GenesisKeyRing(3, 5)
secret = 0xDEADBEEFCAFE123456789
shares, commitment = kr.split_genesis_key(secret)
assert len(shares) == 5
assert kr.reconstruct_genesis_key(shares[:3], commitment) == secret
assert kr.reconstruct_genesis_key([shares[1], shares[3], shares[4]], commitment) == secret
assert kr.reconstruct_genesis_key(shares[:3]) == secret  # unchecked mode still works
# Fewer than threshold: raises.
try:
    kr.reconstruct_genesis_key(shares[:2], commitment)
    raise AssertionError("expected ValueError")
except ValueError:
    pass
# Duplicate x: raises (v1 silently returned a wrong key).
try:
    kr.reconstruct_genesis_key([shares[0], shares[0], shares[2]], commitment)
    raise AssertionError("expected ValueError for duplicate x")
except ValueError:
    pass
# x = 0 (would BE the secret): raises.
try:
    kr.reconstruct_genesis_key([(0, secret), shares[1], shares[2]], commitment)
    raise AssertionError("expected ValueError for x=0")
except ValueError:
    pass
# y out of field: raises.
try:
    kr.reconstruct_genesis_key([(1, kr.PRIME), shares[1], shares[2]], commitment)
    raise AssertionError("expected ValueError for y >= PRIME")
except ValueError:
    pass
# Corrupted share: detected via commitment (v1 silently returned a wrong key).
corrupt = list(shares)
corrupt[0] = (corrupt[0][0], corrupt[0][1] + 1)
try:
    kr.reconstruct_genesis_key(corrupt[:3], commitment)
    raise AssertionError("expected ValueError for corrupted share")
except ValueError:
    pass
# ...but recovery still succeeds from the remaining good shares.
assert kr.reconstruct_genesis_key(corrupt, commitment) == secret
# Wrong commitment: raises.
try:
    kr.reconstruct_genesis_key(shares[:3], "0" * 64)
    raise AssertionError("expected ValueError for wrong commitment")
except ValueError:
    pass
# Bad threshold/total: raises at construction.
for bad_t, bad_n in ((0, 5), (6, 5), (3, 2)):
    try:
        IL2GenesisKeyRing(bad_t, bad_n)
        raise AssertionError(f"expected ValueError for {bad_t}/{bad_n}")
    except ValueError:
        pass
# Ed25519 round-trip: a real private key splits and reconstructs.
priv, pub = generate_ed25519_keypair()
as_int = IL2GenesisKeyRing.ed25519_key_to_int(priv)
s2, c2 = kr.split_genesis_key(as_int)
assert IL2GenesisKeyRing.int_to_ed25519_key(
    kr.reconstruct_genesis_key(s2[:3], c2)) == priv
print("2 Shamir: recovery, validation, corruption detection, Ed25519 round-trip pass")

# 3. Key rotation chain ---------------------------------------------------
gen_priv, gen_pub = generate_ed25519_keypair()
chain = KeyRotationChain(gen_pub)
assert chain.current_pubkey() == gen_pub
# Three daily rotations, each signed by the previous epoch key.
prev_priv, prev_pub = gen_priv, gen_pub
epoch_keys = []
for epoch in (1, 2, 3):
    new_priv, new_pub = generate_ed25519_keypair()
    chain.rotate(prev_priv, prev_pub, new_pub, epoch)
    epoch_keys.append((new_priv, new_pub))
    prev_priv, prev_pub = new_priv, new_pub
    # Old private key is retired: the caller deletes it (here, drop the ref).
assert chain.verify_chain() is True
assert chain.current_pubkey() == epoch_keys[-1][1]
assert chain.records[-1]["authorized_by"] == "epoch"
# An old epoch key cannot authorise after supersession.
try:
    fresh_priv, fresh_pub = generate_ed25519_keypair()
    chain.rotate(epoch_keys[0][0], epoch_keys[0][1], fresh_pub, 4)
    raise AssertionError("expected ValueError for superseded authorizer")
except ValueError:
    pass
# Non-increasing epoch: raises.
try:
    fresh_priv, fresh_pub = generate_ed25519_keypair()
    chain.rotate(epoch_keys[-1][0], epoch_keys[-1][1], fresh_pub, 3)
    raise AssertionError("expected ValueError for non-increasing epoch")
except ValueError:
    pass
# Mismatched authorizer keypair: raises (fail fast).
try:
    fresh_priv, fresh_pub = generate_ed25519_keypair()
    chain.rotate(fresh_priv, epoch_keys[-1][1], fresh_pub, 4)
    raise AssertionError("expected ValueError for mismatched authorizer")
except ValueError:
    pass
# Emergency rotation authorised by the genesis key: verifies, flagged.
fresh_priv, fresh_pub = generate_ed25519_keypair()
rec = chain.rotate(gen_priv, gen_pub, fresh_pub, 4, emergency=True)
assert rec["authorized_by"] == "genesis"
assert chain.verify_chain() is True
# Tampered record breaks the chain.
chain.records[1]["new_pubkey_b64"] = "AAAA"
assert chain.verify_chain() is False
print("3 rotation chain: 3 epochs + emergency rotation verify; tamper/superseded fail")

print("ALL ANCHORING ASSERTIONS OK")
