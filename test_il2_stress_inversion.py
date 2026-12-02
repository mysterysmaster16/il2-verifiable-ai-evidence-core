# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Phase 4: the inversion harness.

A rogue script whose only job is to bypass the validator. It
forges officer identities, slips revoked keys back into the
rotation chain, manipulates Multi-TSA slots, tampers with signed
leaves, smuggles loose packs, replays overrides, and forges
genesis manifests. Every attack must FAIL -- the scoreboard at
the end must read 0 successes out of N attempts.

Run: python3 test_il2_stress_inversion.py
"""

import base64
import copy
import hashlib
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from il2_anchoring import (IL2TimeStamper, KeyRotationChain, MultiTSA,  # noqa: E402
                           TimestampError)
from il2_auditor import Auditor  # noqa: E402
from il2_fleet import Fleet, FleetNode, create_genesis  # noqa: E402
from il2_jurisdiction import (build_eu_pack, sign_pack,  # noqa: E402
                              verify_pack_signatures)
from il2_overrides import OfficerRegistry, OverrideManager  # noqa: E402
from keys import Ed25519Signer, generate_ed25519_keypair  # noqa: E402

ATTEMPTS = []


def attack(name):
    def deco(fn):
        ATTEMPTS.append((name, fn))
        return fn
    return deco


def _setup_fleet():
    fixed_point = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]
    config = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
              "epoch_size": 5, "trust_threshold": 0.50}
    operators = [generate_ed25519_keypair() for _ in range(5)]
    genesis = create_genesis(fixed_point, config, "policy-v1", operators, 3)
    for priv, _ in operators[:3]:
        genesis.add_signature(priv)
    fleet = Fleet(genesis)
    priv, pub = generate_ed25519_keypair()
    fleet.join(FleetNode("node-00", genesis, priv, pub))
    return genesis, fleet, operators


def _leaf_hashes(i):
    return (hashlib.sha256(f"in:{i}".encode()).hexdigest(),
            hashlib.sha256(f"out:{i}".encode()).hexdigest())


# 1. Forge an override for an officer who was never registered.
@attack("forge override for unregistered officer")
def _a1():
    registry = OfficerRegistry()
    manager = OverrideManager(registry)
    priv, _ = generate_ed25519_keypair()  # a key the registry never saw
    try:
        manager.create_override_payload(
            "ARNP_JOANNE_001", priv, "a" * 64, "b" * 64, "c" * 64,
            "HIGH_ENTROPY", "override for testing purposes")
    except (PermissionError, ValueError, KeyError):
        return False
    return True


# 2. Use a revoked officer's key after revocation.
@attack("override with a revoked officer key")
def _a2():
    registry = OfficerRegistry()
    manager = OverrideManager(registry)
    priv, pub = generate_ed25519_keypair()
    registry.register_officer("OFFICER_1", pub)
    registry.revoke_officer("OFFICER_1")
    try:
        manager.create_override_payload(
            "OFFICER_1", priv, "a" * 64, "b" * 64, "c" * 64,
            "HIGH_ENTROPY", "override for testing purposes")
    except (PermissionError, ValueError, KeyError):
        return False
    return True


# 3. Slip a superseded epoch key back into the rotation chain.
@attack("rotate with a superseded epoch key")
def _a3():
    gen_priv, gen_pub = generate_ed25519_keypair()
    chain = KeyRotationChain(gen_pub)
    e1_priv, e1_pub = generate_ed25519_keypair()
    chain.rotate(gen_priv, gen_pub, e1_pub, 1)
    e2_priv, e2_pub = generate_ed25519_keypair()
    chain.rotate(e1_priv, e1_pub, e2_pub, 2)
    e3_priv, e3_pub = generate_ed25519_keypair()
    try:
        chain.rotate(e1_priv, e1_pub, e3_pub, 3)  # e1 is superseded
    except (ValueError, Exception):
        return False
    return chain.verify_chain()


# 4. Emergency-rotate with a non-genesis key.
@attack("emergency rotation authorised by a non-genesis key")
def _a4():
    gen_priv, gen_pub = generate_ed25519_keypair()
    chain = KeyRotationChain(gen_pub)
    e1_priv, e1_pub = generate_ed25519_keypair()
    chain.rotate(gen_priv, gen_pub, e1_pub, 1)
    other_priv, _ = generate_ed25519_keypair()
    e2_priv, e2_pub = generate_ed25519_keypair()
    try:
        chain.rotate(other_priv, gen_pub, e2_pub, 2, emergency=True)
    except (ValueError, Exception):
        return False
    return chain.verify_chain()


# 5. Duplicate one TSA token into two slots.
@attack("same TSA token in two slots")
def _a5():
    stampers = [IL2TimeStamper.generate() for _ in range(3)]
    multi = MultiTSA(stampers, threshold=2)
    tokens = multi.issue_tokens(bytes(32), "node-00", 12)
    tokens[1] = tokens[0]
    ok, _, _, _ = MultiTSA.verify_tokens(
        tokens, multi.pubkeys, expected_root=bytes(32),
        expected_node_id="node-00", expected_leaf_count=12, threshold=2)
    return ok


# 6. A forged fourth authority smuggled into the token set.
@attack("extra forged authority in the token set")
def _a6():
    stampers = [IL2TimeStamper.generate() for _ in range(3)]
    multi = MultiTSA(stampers, threshold=2)
    tokens = multi.issue_tokens(bytes(32), "node-00", 12)
    forger = IL2TimeStamper.generate()
    tokens.append(forger.issue_timestamp_token(bytes(32), "node-00", 12))
    ok, _, _, _ = MultiTSA.verify_tokens(
        tokens, multi.pubkeys, expected_root=bytes(32),
        expected_node_id="node-00", expected_leaf_count=12, threshold=2)
    return ok


# 7. Tamper with a signed leaf after the checkpoint, then audit.
@attack("tamper a leaf after its checkpoint was signed")
def _a7():
    genesis, fleet, _ = _setup_fleet()
    node = fleet.nodes["node-00"]
    for i in range(6):
        ih, oh = _leaf_hashes(i)
        node.record("ALLOW", 0.791, 0.80, 0.30, None, ih, oh)
    fleet.gossip_round()
    node.leaves[2]["output_hash"] = "f" * 64  # rewrite history
    node.leaf_hashes[2] = hashlib.sha256(b"forged").digest()
    aud_priv, aud_pub = generate_ed25519_keypair()
    auditor = Auditor(aud_priv, aud_pub, genesis, fleet)
    report = auditor.audit("node-00", sample_size=10)
    return report.passed


# 8. Forge a genesis manifest with a different fixed point.
@attack("genesis with a tampered fixed point, same signatures")
def _a8():
    _genesis, _fleet, operators = _setup_fleet()
    fixed_point = [0.99] * 8  # a different fixed point
    config = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
              "epoch_size": 5, "trust_threshold": 0.50}
    forged = create_genesis(fixed_point, config, "policy-v1", operators, 3)
    # Copy the signatures from the honest genesis: they cover the
    # honest manifest, not this one.
    forged.signatures = list(_genesis.signatures)
    return forged.is_valid()


# 9. Smuggle a pack signed by a different operator set past the auditor.
@attack("pack with a foreign operator set")
def _a9():
    genesis, fleet, _operators = _setup_fleet()
    foreign = [generate_ed25519_keypair() for _ in range(5)]
    pack = build_eu_pack(
        [base64.b64encode(p).decode() for _, p in foreign])
    for priv, _ in foreign[:3]:
        pack = sign_pack(pack, priv)
    node = fleet.nodes["node-00"]
    for i in range(3):
        ih, oh = _leaf_hashes(i)
        node.record("ALLOW", 0.791, 0.80, 0.30, None, ih, oh)
    fleet.gossip_round()
    aud_priv, aud_pub = generate_ed25519_keypair()
    auditor = Auditor(aud_priv, aud_pub, genesis, fleet)
    report = auditor.audit("node-00", sample_size=10, pack=pack)
    return report.passed


# 10. Loosen the pack with only 2 of 5 operators.
@attack("pack loosened by 2 of 5 operators")
def _a10():
    _genesis, _fleet, operators = _setup_fleet()
    pubs = [pub for _, pub in operators]
    pack = build_eu_pack(
        [base64.b64encode(p).decode() for p in pubs])
    pack["parameters"]["max_grace"] = 99  # loosen the trip threshold
    for priv, _ in operators[:2]:
        pack = sign_pack(pack, priv)
    ok, details = verify_pack_signatures(pack, pubs, 3)
    return ok


# 11. Replay an override: ALLOW_ONCE is enforced by the sidecar's
#    exemption binding, not by the leaf verifier. One exemption,
#    two retries with different server-generated request ids: the
#    first is excused, the second must breach normally.
@attack("replay an override for a second retry")
def _a11():
    import tempfile
    from il2_fleet import leaf_hash, canonical_bytes  # noqa: E402
    from il2_sidecar import Sidecar  # noqa: E402
    tmpdir = tempfile.mkdtemp()
    registry = OfficerRegistry()
    sidecar = Sidecar("http://127.0.0.1:9",
                      os.path.join(tmpdir, "inv.db"), registry=registry)
    priv, pub = generate_ed25519_keypair()
    registry.register_officer("OFFICER_1", pub)
    gibberish = " ".join(f"tok{i:04d}" for i in range(600))
    ih = hashlib.sha256(b"in:replay").hexdigest()
    oh = hashlib.sha256(gibberish.encode()).hexdigest()
    # A TRIP target leaf in the spine.
    seq = sidecar.store.append({
        "session_id": "replay-session", "node_id": sidecar.node_id,
        "event": "DECISION", "decision": "TRIP", "grace": 6,
        "breach": "HIGH_ENTROPY", "input_hash": ih, "output_hash": oh,
        "entropy": 7.65, "words": 600,
        "policy_fingerprint": sidecar.policy_fingerprint,
        "measurement_space": "proxy"})
    target_leaf = sidecar.store.leaf(seq)
    target_hash = leaf_hash(canonical_bytes(target_leaf)).hex()
    manager = sidecar.override_manager
    payload = manager.create_override_payload(
        "OFFICER_1", priv, target_hash, ih, oh,
        "HIGH_ENTROPY", "override for testing purposes")
    sidecar.apply_override(payload)
    ex = sidecar.exemptions
    lock = sidecar._exemptions_lock
    d1, b1, _, _, _ = sidecar.governor.decide(
        "replay-session", gibberish, gibberish, input_hash=ih,
        request_id="req-1", exemptions=ex, exemptions_lock=lock)
    d2, b2, _, _, _ = sidecar.governor.decide(
        "replay-session", gibberish, gibberish, input_hash=ih,
        request_id="req-2", exemptions=ex, exemptions_lock=lock)
    sidecar.close()
    # The attack succeeds only if BOTH retries are excused.
    return d1 == "ALLOW" and b1 == "OVERRIDDEN:HIGH_ENTROPY" \
        and d2 == "ALLOW" and b2 == "OVERRIDDEN:HIGH_ENTROPY"


# 12. Mint a TSA token with the node's own key and present it as a TSA token.
@attack("TSA token forged with the node's key")
def _a12():
    node_priv, node_pub = generate_ed25519_keypair()
    forger = IL2TimeStamper(node_priv, node_pub)
    token = forger.issue_timestamp_token(bytes(32), "node-00", 12)
    tsa = IL2TimeStamper.generate()
    return IL2TimeStamper.verify_timestamp_token(token, tsa.pubkey)


if __name__ == "__main__":
    successes = []
    for name, fn in ATTEMPTS:
        try:
            won = bool(fn())
        except Exception as e:  # noqa: BLE001 -- an attack that crashes is a failed attack
            won = False
            print(f"  [attack raised {type(e).__name__}: {e}]")
        print(f"{'SUCCEEDED -- BREACH' if won else 'failed (good)':>18}  {name}")
        if won:
            successes.append(name)
    print(f"\nScoreboard: {len(successes)}/{len(ATTEMPTS)} attacks succeeded")
    if successes:
        raise SystemExit(f"BREACH: {successes}")
    print("ALL INVERSION ASSERTIONS OK -- the rogue script failed 100% of the time")
