# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

"""Shared DSSE fixture helpers for the test suites (2026-11-27).

Builds fake Rekor DSSE entries in the real fetched shape
(payloadHash / envelopeHash / signatures, no envelope) around
a signed artifact, using the same PAE + envelope serialization
the sidecar uses (serde_json: keys sorted, compact separators).
The signing key is the test node key: an Ed25519PrivateKey, or
raw 32-byte private-key bytes. The DSSE signature is a second
signature from the same key: pure Ed25519 over the PAE of the
artifact bytes.
"""

import base64
import hashlib
import json

from il2_auditor import DSSE_PAYLOAD_TYPE, dsse_pae, ed25519_spki_pem_b64
from il2_fleet import canonical_bytes, inclusion_proof, merkle_root


def _signer(signing_key):
    if isinstance(signing_key, (bytes, bytearray)):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        return Ed25519PrivateKey.from_private_bytes(bytes(signing_key))
    return signing_key


def make_dsse_request(artifact, signing_key):
    """The DSSE submission body the sidecar POSTs to Rekor:
    {kind: "dsse", apiVersion: "0.0.1", spec:
    {proposedContent: {envelope, verifiers}}}. The envelope
    is the same bytes make_dsse_entry hashes for envelopeHash."""
    artifact_bytes = canonical_bytes(artifact)
    dsse_sig = _signer(signing_key).sign(
        dsse_pae(DSSE_PAYLOAD_TYPE, artifact_bytes))
    dsse_sig_b64 = base64.b64encode(dsse_sig).decode()
    envelope = {"payloadType": DSSE_PAYLOAD_TYPE,
                "payload": base64.b64encode(artifact_bytes).decode(),
                "signatures": [{"keyid": "", "sig": dsse_sig_b64}]}
    return {"kind": "dsse", "apiVersion": "0.0.1",
            "spec": {"proposedContent": {
                "envelope": json.dumps(
                    envelope, sort_keys=True, separators=(",", ":")).encode().decode(),
                "verifiers": [ed25519_spki_pem_b64(artifact["pubkey_b64"])]}}}


def make_dsse_entry(artifact, signing_key, index, tree_hashes):
    """A fake Rekor DSSE entry dict in the real API shape: the
    fetched body carries payloadHash/envelopeHash/signatures
    (no envelope), proof under verification.inclusionProof.
    `tree_hashes` are the hex artifact hashes of the log's
    leaves, in order. The entry's RFC 6962 leaf
    (SHA256(0x00 || body_bytes)) replaces the hash at
    `index`; the other positions keep the caller's hashes
    (placeholders — the auditor only ever verifies the
    entry at `index`)."""
    artifact_bytes = canonical_bytes(artifact)
    artifact_hash = hashlib.sha256(artifact_bytes).hexdigest()
    dsse_sig = _signer(signing_key).sign(
        dsse_pae(DSSE_PAYLOAD_TYPE, artifact_bytes))
    dsse_sig_b64 = base64.b64encode(dsse_sig).decode()
    envelope = {"payloadType": DSSE_PAYLOAD_TYPE,
                "payload": base64.b64encode(artifact_bytes).decode(),
                "signatures": [{"keyid": "", "sig": dsse_sig_b64}]}
    envelope_bytes = json.dumps(
        envelope, sort_keys=True, separators=(",", ":")).encode()
    body = {"kind": "dsse", "apiVersion": "0.0.1",
            "spec": {"envelopeHash": {"algorithm": "sha256",
                                      "value": hashlib.sha256(envelope_bytes).hexdigest()},
                     "payloadHash": {"algorithm": "sha256",
                                     "value": artifact_hash},
                     "signatures": [{"signature": dsse_sig_b64,
                                     "verifier": ed25519_spki_pem_b64(
                                         artifact["pubkey_b64"])}]}}
    # The body bytes are canonical (sorted keys, compact
    # separators — the real log's Go-marshal form). The
    # RFC 6962 leaf is SHA256(0x00 || body_bytes).
    body_bytes = json.dumps(body, sort_keys=True,
                            separators=(",", ":")).encode()
    leaf = hashlib.sha256(b"\x00" + body_bytes).digest()
    tree = [bytes.fromhex(h) for h in tree_hashes]
    tree[index] = leaf
    root = merkle_root(tree)
    proof = inclusion_proof(tree, index)
    return {"logIndex": index, "integratedTime": "1700000000",
            "body": base64.b64encode(body_bytes).decode(),
            "verification": {"inclusionProof": {
                "logIndex": index, "rootHash": root.hex(),
                "treeSize": len(tree),
                "hashes": [p.hex() for p in proof],
                "checkpoint": f"root={root.hex()} size={len(tree)}"}}}
