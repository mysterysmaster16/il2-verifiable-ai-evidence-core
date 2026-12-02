#!/usr/bin/env python3
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Cross-track golden for the Rust peer-attestation wire format.

The Rust gossip wire identifies nodes by SHA-256 hashes and signs
the postcard encoding of the attestation's unsigned view (see
il2_sidecar_rs/src/gossip.rs). Python's `sign_attestation` signs
JSON canonical bytes over string node ids, so the two functions
cannot share signed bytes -- instead this test proves both
languages agree on the postcard bytes: it hand-encodes them
(postcard: fixed arrays raw, enum as a varint variant index,
string as varint length + UTF-8), signs with the 0x42 seed key,
and asserts the canonical bytes and signature equal the constants
pinned in the Rust test `attestation_codec_round_trip_and_golden`.

Run with /home/hatch/workspace/il2venv/bin/python (plain asserts, house style).
"""
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)

from il2_fleet import peer_attestation_canonical as attestation_canonical

# Pinned in Rust (gossip.rs): the golden attestation under the
# 0x42 key -- attester [0x11; 32], suspect [0x22; 32], kind
# Consistency, detail "9" * 64 + ":2". Filled in from the Rust
# test run; the test fails loudly if either side drifts.
# Roadmap 7: the canonical gains three trailing varints
# (issued_at_ns, expires_at_ns, attester_seq) after the
# algorithm discriminant. The golden below is the Rust
# golden for issued 1700000000000000000, expires
# 1700086400000000000 (+24h), seq 7 -- pinned from the Rust
# side 2026-11-20, no derivation: the canonical is the old
# golden bytes with the three LEB128 varints appended.
ATTESTATION_CANONICAL_HEX = "111111111111111111111111111111111111111111111111111111111111111122222222222222222222222222222222222222222222222222222222222222220042393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393a32018080a8b1e39fe7cb178080e4bbacf2facb1707"
ATTESTATION_SIGNATURE_HEX = "a7e1b6033b3e4822a1f05590528ae60769a718e3604a17fcaaa2f1374a30e50f6306f09711a7e7366fb36f54ce7076b33e8b07019b8b7f85e271240fe4e9af05"

SEED = bytes([0x42] * 32)


def main():
    attester_id = bytes([0x11] * 32)
    suspect_id = bytes([0x22] * 32)
    detail = "9" * 64 + ":2"
    # The kind index is the Rust enum position: Consistency = 0.
    # Roadmap 7 golden values (Rust-pinned): issued
    # 1700000000000000000, expires +24h, seq 7.
    canonical = attestation_canonical(
        attester_id, suspect_id, "consistency", detail,
        issued_at_ns=1700000000000000000,
        expires_at_ns=1700086400000000000, attester_seq=7)
    assert canonical.hex() == ATTESTATION_CANONICAL_HEX, (
        "canonical bytes drifted from the Rust golden:\n"
        f"  python: {canonical.hex()}\n  rust:   {ATTESTATION_CANONICAL_HEX}")
    priv = Ed25519PrivateKey.from_private_bytes(SEED)
    sig = priv.sign(canonical)
    assert sig.hex() == ATTESTATION_SIGNATURE_HEX, (
        "signature drifted from the Rust golden:\n"
        f"  python: {sig.hex()}\n  rust:   {ATTESTATION_SIGNATURE_HEX}")
    # The Rust-side signature verifies under the same key:
    # cross-language verification, both directions.
    pub = priv.public_key()
    pub.verify(bytes.fromhex(ATTESTATION_SIGNATURE_HEX), canonical)
    # Tampering breaks verification.
    tampered = attestation_canonical(attester_id, suspect_id,
                                     "consistency", "9" * 64 + ":3")
    try:
        pub.verify(bytes.fromhex(ATTESTATION_SIGNATURE_HEX), tampered)
        raise AssertionError("tampered canonical verified (must fail)")
    except Exception as e:
        assert "tampered canonical verified" not in str(e)
    # The enum index and the string length prefix are varints:
    # a 200-char detail takes a 2-byte length prefix.
    long_detail = "x" * 200
    encoded = attestation_canonical(attester_id, suspect_id,
                                    "probe_divergence", long_detail)
    assert encoded[65] == 0xC8 and encoded[66] == 0x01, (
        "varint length prefix wrong for a 200-byte detail: "
        f"{encoded[65]:#x} {encoded[66]:#x}")
    # Roadmap 7: the detail is followed by the discriminant
    # and then the three zero freshness varints.
    assert encoded[67:-4] == long_detail.encode("utf-8")
    assert encoded[-4] == 1, "fourth-from-last byte is the ed25519 discriminant"
    assert encoded[-3:] == b"\x00\x00\x00", (
        "trailing bytes are the zero freshness varints "
        "(issued, expires, seq)")
    print("test_il2_attestation_cross_track: OK "
          f"(canonical {len(canonical)} bytes, signature verifies)")


if __name__ == "__main__":
    main()
