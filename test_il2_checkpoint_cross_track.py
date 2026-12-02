# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Cross-track checkpoint checks: the Python fleet and the Rust
sidecar must cut byte-identical checkpoint heads for the same
leaves and the same checkpoint key -- same root, same canonical
head bytes, same Ed25519 signature. The same constants are
pinned in the Rust test (http.rs:
checkpoint_golden_matches_python); if either side drifts, its
own test fails.

Run: python3 test_il2_checkpoint_cross_track.py
"""

import base64
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "il2_system"))

from il2_fleet import (  # noqa: E402
    FleetNode, canonical_bytes, create_genesis, leaf_hash, merkle_root,
)
from keys import Ed25519Signer, generate_ed25519_keypair  # noqa: E402

RS = os.path.join(HERE, "il2_sidecar_rs", "src")

# Fixed fixture: three leaves, node-00, checkpoint key 0x42 * 32.
LEAVES = [
    {"event": "DECISION", "decision": "ALLOW", "distance": 0.3,
     "seq": 0, "node_id": "node-00"},
    {"event": "DECISION", "decision": "FLAG", "distance": 1.2,
     "seq": 1, "node_id": "node-00"},
    {"event": "DECISION", "decision": "ALLOW", "distance": 0.1,
     "seq": 2, "node_id": "node-00"},
]
PRIV = bytes([0x42] * 32)
PUB_B64 = "IVL40Zt5HSRFMkLhXy6rbLfP+ntqXtMAl5YOBpiB2xI="
ROOT_HEX = "925a93e41457109652b68341b7f2a00b6c14db2f9ed1a1e44f4ced2ac974cc78"
ROOT_B64 = "klqT5BRXEJZStoNBt/KgC2wU2y+e0aHkT0ztKsl0zHg="
CANON = (b'{"algorithm_id":"ed25519","epoch":0,"leaf_count":3,'
         b'"node_id":"node-00",'
         b'"root":"klqT5BRXEJZStoNBt/KgC2wU2y+e0aHkT0ztKsl0zHg="}\n')
SIG = ("1Dee6SjHdRg6SRzmHkFM+i36jgqN4gJnliyjEd3w32NcRTiOPdHjQldyzr21R38+OZqIlu"
       "+dEyHODPcE465VCA==")

# 1. The fixed key derives the pinned public key.
signer = Ed25519Signer(private_key_bytes=PRIV)
assert signer.public_material()["public_key_b64"] == PUB_B64
pub = base64.b64decode(PUB_B64)
print("1 fixed checkpoint key derives the pinned public key")

# 2. The three leaves hash to the pinned root.
hashes = [leaf_hash(canonical_bytes(l)) for l in LEAVES]
root = merkle_root(hashes)
assert root.hex() == ROOT_HEX, root.hex()
assert base64.b64encode(root).decode() == ROOT_B64
print("2 leaf hashes and Merkle root match the pinned values")

# 3. A real FleetNode (valid genesis, epoch_size 10000, no TSA)
#    cuts the pinned head: same canonical bytes, same signature.
CONFIG = {"k_max": 0.888, "epsilon_initial": 0.80, "max_grace": 6,
          "epoch_size": 10000, "trust_threshold": 0.50}
ops = [generate_ed25519_keypair() for _ in range(5)]
g = create_genesis([0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8],
                   CONFIG, "policy-v1", ops, 3)
for priv, _ in ops[:3]:
    g.add_signature(priv)
node = FleetNode("node-00", g, PRIV, pub)
node.leaves = [dict(l) for l in LEAVES]
node.leaf_hashes = list(hashes)
node.checkpoints = []
cp = node.checkpoint(force=True)
assert cp is not None
assert cp["node_id"] == "node-00" and cp["epoch"] == 0
assert cp["leaf_count"] == 3 and cp["root"] == ROOT_B64
assert "timestamp_token" not in cp, "no TSA configured, so no token"
assert node.checkpoint_canonical(cp) == CANON, node.checkpoint_canonical(cp)
assert cp["signature_b64"] == SIG, cp["signature_b64"]
assert node.verify_checkpoint_sig(cp)
print("3 FleetNode.checkpoint() cuts the pinned unanchored head")

# 4. The Rust test pins the same constants (read its source).
http_rs = open(os.path.join(RS, "http.rs")).read()
assert ROOT_HEX in http_rs, "ROOT_HEX not pinned in the Rust golden test"
assert SIG in http_rs, "checkpoint signature not pinned in the Rust golden test"
assert ROOT_B64 in http_rs, "ROOT_B64 not pinned in the Rust golden test"
# And the Rust checkpoint module builds the same head shape.
cp_rs = open(os.path.join(RS, "checkpoint.rs")).read()
for field in ('"node_id"', '"epoch"', '"leaf_count"', '"root"',
              '"timestamp_token"', '"signature_b64"'):
    assert field in cp_rs, f"{field} missing from checkpoint.rs"
assert "DEFAULT_EPOCH_SIZE: usize = 10_000" in cp_rs
print("4 Rust golden test pins the same root, head bytes and signature")

print("ALL CHECKPOINT CROSS-TRACK ASSERTIONS OK")
