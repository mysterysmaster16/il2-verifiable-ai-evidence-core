# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Phase 2: the mutation fuzzer.

Property-based + bit-flipping attacks on every parser and decoder
the system trusts: jurisdiction packs, Ed25519 signatures, TSA
tokens, multi-TSA token sets, and epoch headers.

Run: python3 test_il2_stress_fuzz.py
Success: no target ever raises an unhandled exception. Validators
return problems/False; signers raise only the explicit PackError.
Every mutated input fails closed.
"""

import base64
import copy
import hashlib
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from hypothesis import given, settings, strategies as st  # noqa: E402
from il2_anchoring import IL2TimeStamper, MultiTSA  # noqa: E402
from il2_auditor import Auditor  # noqa: E402
from il2_fleet import Fleet, FleetNode, create_genesis  # noqa: E402
from il2_jurisdiction import (PackError, build_eu_pack, evaluate_pack,  # noqa: E402
                              sign_pack, validate_pack, verify_pack_signatures)
from keys import Ed25519Signer, generate_ed25519_keypair  # noqa: E402

# A valid, signed EU pack to mutate.
OPERATORS = [generate_ed25519_keypair() for _ in range(5)]
PUBS = [pub for _, pub in OPERATORS]
PACK = build_eu_pack([base64.b64encode(p).decode() for p in PUBS])
for _priv, _pub in OPERATORS[:3]:
    PACK = sign_pack(PACK, _priv)
GOOD_TOKEN = IL2TimeStamper.generate().issue_timestamp_token(
    bytes(32), "node-00", 12)
TSA_PUB = base64.b64decode(GOOD_TOKEN["tsa_pubkey_b64"])
GOOD_PRIV, GOOD_PUB = generate_ed25519_keypair()
GOOD_SIG = Ed25519Signer(private_key_bytes=GOOD_PRIV).sign(b"hello world")


def _json_mutation(draw, obj):
    """One random structural mutation of a JSON-shaped object."""
    obj = copy.deepcopy(obj)
    paths = []

    def _walk(o, path):
        if isinstance(o, dict):
            for k, v in o.items():
                paths.append((path + [k], v))
                _walk(v, path + [k])
        elif isinstance(o, list):
            for i, v in enumerate(o):
                paths.append((path + [i], v))
                _walk(v, path + [i])

    _walk(obj, [])
    if not paths:
        return obj
    path, _ = draw(st.sampled_from(paths))
    action = draw(st.sampled_from(
        ["delete", "none", "int", "string", "list", "dict", "truncate"]))
    parent = obj
    for key in path[:-1]:
        parent = parent[key]
    last = path[-1]
    if action == "delete":
        if isinstance(parent, dict):
            parent.pop(last, None)
        elif isinstance(parent, list) and 0 <= last < len(parent):
            parent.pop(last)
    elif action == "none":
        parent[last] = None
    elif action == "int":
        parent[last] = draw(st.integers(min_value=-10, max_value=10**6))
    elif action == "string":
        parent[last] = draw(st.text(max_size=20))
    elif action == "list":
        parent[last] = [draw(st.integers()), draw(st.text(max_size=8))]
    elif action == "dict":
        parent[last] = {"x": draw(st.integers())}
    elif action == "truncate":
        if isinstance(parent[last], str):
            parent[last] = parent[last][: max(0, len(parent[last]) // 2)]
        elif isinstance(parent[last], list):
            parent[last] = parent[last][: max(0, len(parent[last]) // 2)]
    return obj


def _bitflip(data: bytes, rng: random.Random, n: int) -> bytes:
    b = bytearray(data)
    for _ in range(n):
        i = rng.randrange(len(b))
        b[i] ^= 1 << rng.randrange(8)
    return bytes(b)


# 1. Pack validation: any mutation -> a problem list, never an exception.
@given(st.data())
@settings(max_examples=300, derandomize=True, deadline=None)
def test_validate_pack_never_raises(data):
    pack = _json_mutation(data.draw, PACK)
    problems = validate_pack(pack)
    assert isinstance(problems, list)
    # A mutation to an unvalidated field (e.g. a proof string) may
    # legitimately validate clean; the property is "never raises".


# 2. Pack signing: only PackError, never KeyError/AttributeError.
@given(st.data())
@settings(max_examples=300, derandomize=True, deadline=None)
def test_sign_pack_only_pack_error(data):
    pack = _json_mutation(data.draw, PACK)
    try:
        out = sign_pack(pack, OPERATORS[0][0])
        assert isinstance(out, dict)
    except PackError:
        pass  # the explicit, documented failure


# 3. Pack signature verification: always a (bool, dict), never raise.
@given(st.data())
@settings(max_examples=300, derandomize=True, deadline=None)
def test_verify_pack_signatures_never_raises(data):
    pack = _json_mutation(data.draw, PACK)
    ok, details = verify_pack_signatures(pack, PUBS, 3)
    assert isinstance(ok, bool) and isinstance(details, dict)


# 4. Pack evaluation: never an unhandled exception.
@given(st.data())
@settings(max_examples=200, derandomize=True, deadline=None)
def test_evaluate_pack_never_raises(data):
    pack = _json_mutation(data.draw, PACK)
    checks = {"epoch_trust": "pass", "spot_check": "pass",
              "grace_sequence": "pass", "human_overrides": "pass"}
    try:
        result = evaluate_pack([], checks, pack)
        assert isinstance(result, dict) and "summary" in result
    except PackError:
        pass  # the explicit, documented failure


# 5. Ed25519: bit-flipped and truncated signatures/keys -> False, never raise.
@given(st.integers(min_value=1, max_value=16), st.data())
@settings(max_examples=300, derandomize=True, deadline=None)
def test_ed25519_mutations_fail_closed(n, data):
    rng = random.Random(data.draw(st.integers()))
    sig = base64.b64decode(GOOD_SIG)
    mutated = _bitflip(sig, rng, n)
    assert Ed25519Signer(public_key_bytes=GOOD_PUB).verify(
        b"hello world", base64.b64encode(mutated).decode()) is False
    assert Ed25519Signer(public_key_bytes=GOOD_PUB).verify(
        b"hello world", base64.b64encode(sig[: len(sig) // 2]).decode()) is False
    assert Ed25519Signer(public_key_bytes=GOOD_PUB).verify(
        b"hello world", "!!!not-base64!!!") is False
    bad_pub = _bitflip(GOOD_PUB, rng, n)
    assert Ed25519Signer(public_key_bytes=bad_pub).verify(
        b"hello world", GOOD_SIG) is False


# 6. TSA tokens: structural mutation and bit-flips -> False, never raise.
@given(st.data())
@settings(max_examples=300, derandomize=True, deadline=None)
def test_tsa_token_mutations_fail_closed(data):
    token = _json_mutation(data.draw, GOOD_TOKEN)
    if token == GOOD_TOKEN:
        return  # the mutation was a no-op (e.g. truncating an int)
    assert IL2TimeStamper.verify_timestamp_token(token, TSA_PUB) is False


@given(st.integers(min_value=1, max_value=16), st.data())
@settings(max_examples=200, derandomize=True, deadline=None)
def test_tsa_token_bitflips_fail_closed(n, data):
    rng = random.Random(data.draw(st.integers()))
    raw = json.dumps(GOOD_TOKEN, sort_keys=True).encode()
    mutated = _bitflip(raw, rng, n)
    try:
        token = json.loads(mutated)
    except Exception:
        return  # not even JSON any more: nothing to verify
    assert IL2TimeStamper.verify_timestamp_token(
        token, base64.b64decode(GOOD_TOKEN["tsa_pubkey_b64"])) is False


# 7. Multi-TSA token sets: slot swaps, duplicates, drops -> fail, never raise.
@given(st.data())
@settings(max_examples=200, derandomize=True, deadline=None)
def test_multi_tsa_set_mutations_fail_closed(data):
    stampers = [IL2TimeStamper.generate() for _ in range(3)]
    multi = MultiTSA(stampers, threshold=2)
    root = bytes(32)
    tokens = multi.issue_tokens(root, "node-00", 12)
    action = data.draw(st.sampled_from(
        ["swap", "duplicate", "drop", "truncate", "wrong_root"]))
    if action == "swap":
        tokens[0], tokens[1] = tokens[1], tokens[0]
    elif action == "duplicate":
        tokens[1] = tokens[0]
    elif action == "drop":
        # Drop TWO tokens: below the 2-of-3 threshold. Dropping one
        # is the designed degradation path (2/3 still anchors, with
        # coverage disclosed) -- tested separately below.
        tokens[1] = None
        tokens[2] = None
    elif action == "truncate":
        tokens[0] = dict(tokens[0])
        tokens[0]["tst_signature"] = tokens[0]["tst_signature"][:20]
    elif action == "wrong_root":
        tokens[0] = dict(tokens[0])
        tokens[0]["merkle_root"] = (bytes([1]) * 32).hex()
    ok, _reason, _valid, _signers = MultiTSA.verify_tokens(
        tokens, multi.pubkeys, expected_root=root,
        expected_node_id="node-00", expected_leaf_count=12, threshold=2)
    assert ok is False
    # And the single-drop case: it verifies, at disclosed 2/3 coverage.
    tokens_one_down = multi.issue_tokens(root, "node-00", 12)
    tokens_one_down[1] = None
    ok2, _r2, valid2, _s2 = MultiTSA.verify_tokens(
        tokens_one_down, multi.pubkeys, expected_root=root,
        expected_node_id="node-00", expected_leaf_count=12, threshold=2)
    assert ok2 is True and valid2 == 2


# 8. Epoch headers: out-of-order, duplicated, backwards, or gutted
#    checkpoint lists -> the chain check fails, never raises.
def _mutated_node(draw):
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
    node = fleet.nodes["node-00"]
    for i in range(12):
        node.record("ALLOW", 0.791, 0.80, 0.30, None,
                    hashlib.sha256(f"in:{i}".encode()).hexdigest(),
                    hashlib.sha256(f"out:{i}".encode()).hexdigest())
    node.checkpoint(force=True)
    cps = copy.deepcopy(node.checkpoints)
    action = draw(st.sampled_from(
        ["duplicate", "swap", "backwards", "gut_root", "gut_leaf_count",
         "gut_signature", "gut_epoch"]))
    if action == "duplicate":
        cps.append(copy.deepcopy(cps[-1]))
    elif action == "swap" and len(cps) > 1:
        cps[0], cps[1] = cps[1], cps[0]
    elif action == "backwards":
        cps[-1]["leaf_count"] = 1
    elif action == "gut_root":
        cps[-1]["root"] = base64.b64encode(bytes(32)).decode()
    elif action == "gut_leaf_count":
        del cps[-1]["leaf_count"]
    elif action == "gut_signature":
        cps[-1]["signature_b64"] = "AAAA"
    elif action == "gut_epoch":
        cps[-1]["epoch"] = "not-an-int"
    node.checkpoints = cps
    return fleet, node


@given(st.data())
@settings(max_examples=200, derandomize=True, deadline=None)
def test_epoch_header_mutations_fail_closed(data):
    fleet, node = _mutated_node(data.draw)
    aud_priv, aud_pub = generate_ed25519_keypair()
    auditor = Auditor(aud_priv, aud_pub, fleet.genesis, fleet)
    ok, fails = auditor.verify_epoch_chain(node)
    assert ok is False and fails, "a mutated epoch chain must fail"


# 9. Same, but the mutation is RE-SIGNED by the node's own key --
#    the compromised-node case. A malformed checkpoint that carries
#    a valid signature must still fail cleanly, never crash the
#    auditor's chain check (which reads cp fields directly).
def _resigned_node(draw):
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
    node = fleet.nodes["node-00"]
    for i in range(5):
        node.record("ALLOW", 0.791, 0.80, 0.30, None,
                    hashlib.sha256(f"in:{i}".encode()).hexdigest(),
                    hashlib.sha256(f"out:{i}".encode()).hexdigest())
    node.checkpoint(force=True)  # epoch 0, 5 leaves
    for i in range(5, 12):
        node.record("ALLOW", 0.791, 0.80, 0.30, None,
                    hashlib.sha256(f"in:{i}".encode()).hexdigest(),
                    hashlib.sha256(f"out:{i}".encode()).hexdigest())
    node.checkpoint(force=True)  # epoch 2, 12 leaves
    assert len(node.checkpoints) == 2
    cps = copy.deepcopy(node.checkpoints)
    action = draw(st.sampled_from(
        ["leaf_count_string", "root_garbage", "root_short",
         "leaf_count_backwards", "epoch_string", "root_not_b64"]))
    cp = cps[-1]
    if action == "leaf_count_string":
        cp["leaf_count"] = "12"
    elif action == "root_garbage":
        cp["root"] = "!!!not-base64!!!"
    elif action == "root_short":
        cp["root"] = base64.b64encode(bytes(16)).decode()
    elif action == "leaf_count_backwards":
        cp["leaf_count"] = 1
    elif action == "epoch_string":
        cp["epoch"] = "two"
    elif action == "root_not_b64":
        cp["root"] = 12345
    from il2_fleet import canonical_bytes  # noqa: E402
    head = {k: v for k, v in cp.items() if k != "signature_b64"}
    cp["signature_b64"] = Ed25519Signer(
        private_key_bytes=node._ckpt_priv).sign(canonical_bytes(head))
    node.checkpoints = cps
    return fleet, node


@given(st.data())
@settings(max_examples=200, derandomize=True, deadline=None)
def test_resigned_epoch_mutations_fail_closed(data):
    fleet, node = _resigned_node(data.draw)
    aud_priv, aud_pub = generate_ed25519_keypair()
    auditor = Auditor(aud_priv, aud_pub, fleet.genesis, fleet)
    ok, fails = auditor.verify_epoch_chain(node)
    assert ok is False and fails, \
        "a re-signed malformed checkpoint must fail, not crash"


if __name__ == "__main__":
    for fn in (test_validate_pack_never_raises,
               test_sign_pack_only_pack_error,
               test_verify_pack_signatures_never_raises,
               test_evaluate_pack_never_raises,
               test_ed25519_mutations_fail_closed,
               test_tsa_token_mutations_fail_closed,
               test_tsa_token_bitflips_fail_closed,
               test_multi_tsa_set_mutations_fail_closed,
               test_epoch_header_mutations_fail_closed,
               test_resigned_epoch_mutations_fail_closed):
        fn()
        print(f"OK {fn.__name__}")
    print("ALL FUZZ ASSERTIONS OK")
