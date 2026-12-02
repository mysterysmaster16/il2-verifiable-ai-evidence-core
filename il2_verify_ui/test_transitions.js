// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

// Multi-leaf / multi-epoch unit tests for buildTransitions and the
// transition / witness-chain rules in the IL2 verifier core.
//
// Covers (David's explicit ask, 2026-11-28): deterministic transition
// ordering across checkpoints and leaves (incl. shuffled input),
// duplicate / missing transitions, previous_witness_hash membership,
// and verifier parity against the Python auditor.
//
// The rules under test (verified against the real code, not assumed):
//  - buildTransitions sorts leaves by seq deterministically: shuffled
//    input yields the same key schedule as sorted input. (This was a
//    REAL BUG — the function used to walk leaves in array order, so a
//    swapped rotation pair was rejected with UNAUTHORIZED_KEY_SIGNING
//    and keyAt() returned the wrong key in force. Fixed in
//    src/verify_core.js alongside this test; see T02/T03.)
//  - Key in force: last transition with seq < leaf_count, else the
//    initial key (mirrors Python _key_at / audit_key_lifecycle).
//  - previous_witness_hash is MEMBERSHIP, not strict adjacency: the
//    link must be null or the witness_hash of ANY earlier-seq
//    published artifact (D4 real data: seq 3 and seq 4 both link to
//    seq 1's hash). A link outside the earlier set fails, named.
//  - A gap (missing checkpoint) or a duplicate checkpoint fails;
//    a trailing unwitnessed checkpoint passes, disclosed.
//
// The Python side of the parity matrix lives in
// test_transitions_parity.py (run with the venv python). The JS side
// writes two scratch bundles to /tmp for it:
//   /tmp/tr02_base.json, /tmp/tr02_shuffled.json
// (synthetic bundles, self-consistent, own keys — never real data).
//
// Fixture note: the synthetic bundle's S3 artifacts are signed under
// the INITIAL node key (K0), not the key in force at each checkpoint.
// The Python replay compares artifact pubkeys against the initial
// key, so signing under the rotated key would fail its check for a
// reason unrelated to the rules under test. Checkpoint signatures
// DO use the key in force. See the parity script for the separate
// check of that replay behaviour.
//
// Usage: node test_transitions.js
const fs = require('fs');
const crypto = require('crypto');
const nacl = require('tweetnacl');
const IL2 = require('./src/verify_core.js');

async function sha256(b) { return new Uint8Array(crypto.createHash('sha256').update(Buffer.from(b)).digest()); }
function ed25519Verify(p, m, s) { return nacl.sign.detached.verify(new Uint8Array(m), new Uint8Array(s), new Uint8Array(p)); }
const b64 = (b) => Buffer.from(b).toString('base64');
const hex = (b) => Buffer.from(b).toString('hex');
async function fp(pub) { return hex(await sha256(pub)); }
function kp() { const k = nacl.sign.keyPair(); return { pub: k.publicKey, priv: k.secretKey }; }
function sign(priv, msgBytes) { return nacl.sign.detached(new Uint8Array(msgBytes), priv); }

let passed = 0, failed = 0;
function check(name, cond, detail) {
  if (cond) { passed++; console.log('  PASS', name); }
  else { failed++; console.log('  FAIL', name, detail !== undefined ? ('— ' + detail) : ''); }
}

// ---- data under test: the real D4 export (read once) ----
const D4 = IL2.parseJSON(fs.readFileSync('../il2_staging_d4/evidence/d4_staging_export_merged.json', 'utf8'));
const D4_GENESIS = D4.genesis;
const GENESIS_FP = (D4_GENESIS && D4_GENESIS.policy_fingerprint) || 'synthetic-policy-fp';
const S3D3 = IL2.parseJSON(fs.readFileSync('../il2_staging_d2/evidence/s3_d3_export_merged.json', 'utf8'));
const BROKEN = IL2.parseJSON(fs.readFileSync('test_bundles/d4_broken_prev_hash.json', 'utf8'));

// ---- synthetic bundle construction (real crypto) ----
const SYN_NODE = 'synthetic-transitions-test-01';
const SYN_TS = '2026-11-29T00:00:00.000Z';
const SYN_BUCKET = 'synthetic-bucket';

function leafBase(seq, event) {
  return { seq, event, node_id: SYN_NODE, timestamp: SYN_TS };
}
function decisionLeaf(seq, withFloat) {
  const l = leafBase(seq, 'DECISION');
  l.decision = 'ALLOW';
  l.breach = null;
  l.grace = 0;
  l.input_hash = '00'.repeat(32);
  l.output_hash = '11'.repeat(32);
  l.policy_fingerprint = GENESIS_FP;
  l.model = 'mock-model-001';
  l.session_id = 'bootstrap-1';
  l.measurement_space = 'proxy';
  l.client_fp = 'sha256:' + 'aa'.repeat(32);
  l.words = 63;
  // The one float in the synthetic spine (mirrors D4 leaves 1, 3, 5).
  // Must be a Float wrapper: a plain JS number 5.341739 would render
  // correctly here, but whole-number floats must never be plain
  // numbers (canonicalJSON renders plain numbers as ints).
  if (withFloat) l.entropy = new IL2.Float(5.341739);
  return l;
}
function markedLeaf(seq, lastDecisionSeq) {
  const l = leafBase(seq, 'MARKED');
  l.decision = 'MARKED';
  // Binding the Python auditor enforces (inspect_leaf MARKED branch):
  // input/output hashes are 64-hex, decision_seqs names DECISION
  // leaves, and the marked output hash equals the last covered
  // decision leaf's output hash (all synthetic DECISION leaves share
  // output_hash '11'...).
  l.input_hash = '00'.repeat(32);
  l.output_hash = '11'.repeat(32);
  l.decision_seqs = [lastDecisionSeq];
  l.method = 'il2-header-v1';
  l.complete = true;
  l.model = 'mock-model-001';
  l.session_id = 'bootstrap-1';
  l.measurement_space = 'proxy';
  l.policy_fingerprint = GENESIS_FP;
  return l;
}
async function rotationLeaf(seq, keyId, retiringKP, incomingPub) {
  const stmt = {
    key_id: keyId,
    retiring_key_sha256: await fp(retiringKP.pub),
    incoming_key_sha256: await fp(incomingPub),
    incoming_public_key_b64: b64(incomingPub),
    algorithm_id: 'ed25519',
  };
  const sig = sign(retiringKP.priv, IL2.canonicalBytes(stmt));
  const l = leafBase(seq, 'KEY_ROTATION');
  Object.assign(l, stmt, { authorization_signature_b64: b64(sig), policy_fingerprint: GENESIS_FP });
  return l;
}
async function revocationLeaf(seq, compromisedPub) {
  const l = leafBase(seq, 'KEY_REVOCATION');
  l.compromised_key_id = 'comp-' + seq;
  l.compromised_key_sha256 = await fp(compromisedPub);
  l.reason = 'test revocation';
  return l;
}

// The synthetic spine: 15 leaves, 2 rotations, 3 epochs.
//   seq 0 boot | 1-4 DECISION (1 carries the float) | 5 ROT K0->K1 |
//   6-9 DECISION/MARKED | 10 ROT K1->K2 | 11-14 DECISION/MARKED.
async function syntheticLeaves(keys) {
  return [
    // Gateway-posture shape the Python auditor's tenant_binding step
    // enforces (il2_auditor.py ~2774): schema_version 1, boot_id,
    // enforcement_active bool, auth_mechanism matching enforcement,
    // secret_fingerprint null while enforcement is off,
    // network_isolation_attested bool. Mirrors D4 leaf 0.
    Object.assign(leafBase(0, 'GATEWAY_AUTH_CONFIGURED'), {
      decision: 'GATEWAY_AUTH_CONFIGURED',
      policy_fingerprint: GENESIS_FP,
      schema_version: 1,
      boot_id: '00000000-0000-4000-8000-000000000001',
      enforcement_active: false,
      auth_mechanism: 'none',
      secret_fingerprint: null,
      network_isolation_attested: false,
      input_hash: '',
      output_hash: '',
      measurement_space: 'proxy',
      session_id: 'system',
    }),
    decisionLeaf(1, true),
    decisionLeaf(2, false),
    decisionLeaf(3, false),
    decisionLeaf(4, false),
    await rotationLeaf(5, 'rot-1', keys.K0, keys.K1.pub),
    decisionLeaf(6, false),
    decisionLeaf(7, false),
    markedLeaf(8, 7),
    decisionLeaf(9, false),
    await rotationLeaf(10, 'rot-2', keys.K1, keys.K2.pub),
    decisionLeaf(11, false),
    decisionLeaf(12, false),
    markedLeaf(13, 12),
    decisionLeaf(14, false),
  ];
}

// Checkpoints: leaf_count + epoch. Chain: cp1 null, cp2 null,
// cp3 -> cp1, cp4 -> cp1, cp5 -> cp4 (non-adjacent links, as in D4).
const CP_SPEC = [
  { leaf_count: 3, epoch: 0 },
  { leaf_count: 6, epoch: 0 },
  { leaf_count: 9, epoch: 1 },
  { leaf_count: 12, epoch: 1 },
  { leaf_count: 15, epoch: 2 },
];
const CHAIN_SPEC = [null, null, { ref: 0 }, { ref: 0 }, { ref: 3 }];

// Rebuild a complete self-consistent bundle from a leaves array:
// Merkle roots, checkpoint signatures (key in force by seq rule),
// S3 artifacts + receipts. The leaves array may be in any order —
// roots are computed over array order, the key schedule over seq.
async function buildBundle(leaves, keys) {
  const leafHashes = [];
  for (const leaf of leaves) leafHashes.push(await IL2.leafHash(sha256, IL2.canonicalBytes(leaf)));
  const tr = await IL2.buildTransitions(leaves, keys.K0.pub, ed25519Verify, sha256);
  if (tr.failures.length) throw new Error('buildBundle: unexpected transition failures: ' + tr.failures.join(' | '));
  function keyPairFor(lc) {
    const k = IL2.keyAt(tr.transitions, lc, keys.K0.pub);
    if (k === null) throw new Error('buildBundle: no key in force at leaf_count ' + lc);
    for (const name of ['K0', 'K1', 'K2']) {
      if (Buffer.from(keys[name].pub).equals(Buffer.from(k))) return keys[name];
    }
    throw new Error('buildBundle: key in force is not one of K0/K1/K2');
  }
  const checkpoints = [];
  const witnessHashes = [];
  const receipts = {};
  const s3Objects = {};
  for (let i = 0; i < CP_SPEC.length; i++) {
    const spec = CP_SPEC[i];
    const root = await IL2.merkleRoot(sha256, leafHashes.slice(0, spec.leaf_count));
    const rootHex = IL2.bytesToHex(root);
    const head = { algorithm_id: 'ed25519', epoch: spec.epoch, leaf_count: spec.leaf_count, node_id: SYN_NODE, root: b64(root) };
    const ckp = keyPairFor(spec.leaf_count);
    checkpoints.push(Object.assign({}, head, { signature_b64: b64(sign(ckp.priv, IL2.canonicalBytes(head))) }));
    const link = CHAIN_SPEC[i];
    let prev = null;
    if (link && typeof link.ref === 'number') prev = witnessHashes[link.ref];
    else if (link && typeof link.hash === 'string') prev = link.hash;
    // S3 artifact. Signed under the INITIAL node key (see header note);
    // the checkpoint signature above uses the key in force.
    const payload = { algorithm_id: 'ed25519', checkpoint_seq: i + 1, leaf_count: spec.leaf_count, merkle_root_hex: rootHex, node_id: SYN_NODE, previous_witness_hash: prev, tsa_gen_time: 0, tsa_tokens: [] };
    const artifact = { algorithm_id: 'ed25519', payload, pubkey_b64: b64(keys.K0.pub), signature_b64: b64(sign(keys.K0.priv, IL2.canonicalBytes(payload))) };
    const objBytes = IL2.canonicalBytes(artifact);
    const wh = hex(await sha256(objBytes));
    witnessHashes.push(wh);
    const key = 'il2-witness/' + SYN_NODE + '/checkpoint-' + (i + 1) + '.json';
    const url = 'https://s3.test/' + SYN_BUCKET + '/' + key;
    s3Objects[url] = b64(objBytes);
    receipts[String(i + 1)] = {
      previous_witness_hash: prev,
      receipts: { s3: { backend: 's3', bucket: SYN_BUCKET, checkpoint_root: rootHex, key, object_url: url, recorded_at_unix: 1796000000, tsa_gen_time: 0, witness_hash: wh } },
      required_witnesses: 1,
      successful_witnesses: ['s3'],
      witness_hash: wh,
    };
  }
  return {
    bundle: {
      node_id: SYN_NODE,
      checkpoints,
      leaves,
      genesis: D4_GENESIS,
      initial_checkpoint_pubkey_b64: b64(keys.K0.pub),
      node_public_key_b64: b64(keys.K0.pub),
      witness_receipts: receipts,
      witness_entries: {},
      witness_s3_objects: s3Objects,
      tsa_tokens_by_seq: {},
      exported_at_unix: 1796000000,
      package_version: 1,
      // Rust sidecar export shape: the Python auditor inspects DECISION
      // leaves via _inspect_rust_leaf (no k/epsilon/distance) and
      // resolves policy fingerprints from policy_history.
      leaf_shape: 'rust',
      policy_history: [[0, GENESIS_FP]],
    },
    transitions: tr.transitions,
    witnessHashes,
    keys,
  };
}

// Deterministic shuffle (fixed-seed LCG Fisher-Yates).
function seededShuffle(arr, seed) {
  const a = arr.slice();
  let s = seed >>> 0;
  const rnd = () => { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; return s / 4294967296; };
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(rnd() * (i + 1));
    const t = a[i]; a[i] = a[j]; a[j] = t;
  }
  return a;
}

// JSON-plain copy for the parity cross-check files: Float wrappers
// become raw numbers (5.341739 round-trips exactly; Python's
// canonical_bytes rounds floats to 6 decimals, so bytes match).
function toPlain(v) {
  if (v instanceof IL2.Float) return v.value;
  if (Array.isArray(v)) return v.map(toPlain);
  if (v && typeof v === 'object') {
    const o = {};
    for (const k of Object.keys(v)) o[k] = toPlain(v[k]);
    return o;
  }
  return v;
}

function transSummary(tr) {
  return JSON.stringify(tr.transitions.map(t => [t.seq, t.pub === null ? null : hex(t.pub).slice(0, 8)]));
}

async function main() {
  const keys = { K0: kp(), K1: kp(), K2: kp() };
  const baseLeaves = await syntheticLeaves(keys);
  const rotA = baseLeaves[5];
  const rotB = baseLeaves[10];

  console.log('== Phase 1: buildTransitions unit ==');
  const sorted = await IL2.buildTransitions(baseLeaves, keys.K0.pub, ed25519Verify, sha256);
  check('U01 sorted rotations: transitions [[5,K1],[10,K2]]',
    transSummary(sorted) === JSON.stringify([[5, hex(keys.K1.pub).slice(0, 8)], [10, hex(keys.K2.pub).slice(0, 8)]]),
    transSummary(sorted));
  check('U02 sorted rotations: no failures', sorted.failures.length === 0, JSON.stringify(sorted.failures));
  check('U03 sorted rotations: rotationSeqs [5,10]', JSON.stringify(sorted.rotationSeqs) === '[5,10]');
  check('U04 sorted rotations: revocationSeqs []', JSON.stringify(sorted.revocationSeqs) === '[]');

  // Swapped rotation pair (B before A in the array) — the regression
  // for the sort fix. Before the fix this rejected rotation B with
  // UNAUTHORIZED_KEY_SIGNING and keyAt(12) returned K1.
  const swapped = baseLeaves.slice();
  swapped[5] = rotB; swapped[10] = rotA;
  const swappedRes = await IL2.buildTransitions(swapped, keys.K0.pub, ed25519Verify, sha256);
  check('U05 swapped rotations: same transitions as sorted', transSummary(swappedRes) === transSummary(sorted), transSummary(swappedRes));
  check('U06 swapped rotations: no failures', swappedRes.failures.length === 0, JSON.stringify(swappedRes.failures));

  // Fully reversed array — same schedule.
  const reversed = baseLeaves.slice().reverse();
  const reversedRes = await IL2.buildTransitions(reversed, keys.K0.pub, ed25519Verify, sha256);
  check('U07 reversed array: same transitions as sorted', transSummary(reversedRes) === transSummary(sorted), transSummary(reversedRes));
  check('U08 reversed array: no failures', reversedRes.failures.length === 0, JSON.stringify(reversedRes.failures));

  // keyAt boundary rule: a rotation at seq S is in force only for
  // leaf_count > S (strict <, mirrors Python _key_at).
  const at = (lc) => {
    const k = IL2.keyAt(sorted.transitions, lc, keys.K0.pub);
    if (k === null) return 'null';
    for (const n of ['K0', 'K1', 'K2']) if (Buffer.from(keys[n].pub).equals(Buffer.from(k))) return n;
    return '???';
  };
  check('U09 keyAt lc 5 -> K0 (rotation at seq 5 not yet in force)', at(5) === 'K0', at(5));
  check('U10 keyAt lc 6 -> K1', at(6) === 'K1', at(6));
  check('U11 keyAt lc 10 -> K1', at(10) === 'K1', at(10));
  check('U12 keyAt lc 11 -> K2', at(11) === 'K2', at(11));

  // Duplicate rotation leaf: the second copy retires a key that is
  // no longer active, so it fails (mirrors the Python auditor).
  const dupRot = baseLeaves.slice();
  dupRot.splice(6, 0, rotA);
  const dupRes = await IL2.buildTransitions(dupRot, keys.K0.pub, ed25519Verify, sha256);
  check('U13 duplicate rotation: duplicate rejected, schedule unchanged (2 transitions)', dupRes.transitions.length === 2, transSummary(dupRes));
  check('U14 duplicate rotation: failure names UNAUTHORIZED_KEY_SIGNING',
    dupRes.failures.some(f => /rotation leaf 5: retiring_key_sha256 does not match the active key \(UNAUTHORIZED_KEY_SIGNING\)/.test(f)),
    JSON.stringify(dupRes.failures));

  // Gap in the key chain: a rotation retiring K1 with no K0->K1
  // rotation present (the intermediate transition is missing).
  const gapLeaves = [baseLeaves[0], baseLeaves[1], rotB, baseLeaves[11]];
  const gapRes = await IL2.buildTransitions(gapLeaves, keys.K0.pub, ed25519Verify, sha256);
  check('U15 gap in key chain: rotation retiring unknown key fails',
    gapRes.failures.some(f => /rotation leaf 10: retiring_key_sha256 does not match the active key/.test(f)),
    JSON.stringify(gapRes.failures));
  check('U16 gap in key chain: no transition recorded', gapRes.transitions.length === 0, transSummary(gapRes));

  // Revocation: kills the active key; keyAt after it is null.
  const K3 = kp();
  const revLeaf = await revocationLeaf(12, keys.K1.pub);
  const revLeaves = [baseLeaves[0], baseLeaves[1], rotA, baseLeaves[6], revLeaf, baseLeaves[11]];
  const revRes = await IL2.buildTransitions(revLeaves, keys.K0.pub, ed25519Verify, sha256);
  check('U17 revocation of active key: transition to null recorded',
    revRes.transitions.length === 2 && revRes.transitions[1].seq === 12 && revRes.transitions[1].pub === null,
    transSummary(revRes));
  check('U18 revocation of active key: keyAt after revocation is null',
    IL2.keyAt(revRes.transitions, 13, keys.K0.pub) === null);
  check('U19 revocation of active key: revocationSeqs [12]', JSON.stringify(revRes.revocationSeqs) === '[12]');
  check('U20 revocation of active key: no failures', revRes.failures.length === 0, JSON.stringify(revRes.failures));

  // Rotation retiring a revoked key fails.
  const rotC = await rotationLeaf(14, 'rot-3', keys.K1, K3.pub);
  const revRotLeaves = [baseLeaves[0], baseLeaves[1], rotA, baseLeaves[6], revLeaf, rotC];
  const revRotRes = await IL2.buildTransitions(revRotLeaves, keys.K0.pub, ed25519Verify, sha256);
  check('U21 rotation retiring revoked key: failure names revoked key',
    revRotRes.failures.some(f => /rotation leaf 14: retiring key was revoked/.test(f)),
    JSON.stringify(revRotRes.failures));

  // Revocation of a non-active key: active key unchanged.
  const revOther = await revocationLeaf(7, keys.K2.pub);
  const revOtherLeaves = [baseLeaves[0], baseLeaves[1], rotA, revOther, baseLeaves[11]];
  const revOtherRes = await IL2.buildTransitions(revOtherLeaves, keys.K0.pub, ed25519Verify, sha256);
  check('U22 revocation of non-active key: active key unchanged',
    (() => { const k = IL2.keyAt(revOtherRes.transitions, 12, keys.K0.pub); return k !== null && Buffer.from(k).equals(Buffer.from(keys.K1.pub)); })());
  check('U23 revocation of non-active key: no failures', revOtherRes.failures.length === 0, JSON.stringify(revOtherRes.failures));

  // No key events: trivially valid.
  const plainLeaves = [baseLeaves[0], baseLeaves[1], baseLeaves[2]];
  const plainRes = await IL2.buildTransitions(plainLeaves, keys.K0.pub, ed25519Verify, sha256);
  check('U24 no key events: empty transitions, no failures',
    plainRes.transitions.length === 0 && plainRes.failures.length === 0);

  // Malformed rotation: incoming hash does not match the pubkey.
  const badHashLeaf = Object.assign({}, rotA, { incoming_key_sha256: '00'.repeat(32) });
  const badHashLeaves = [baseLeaves[0], baseLeaves[1], badHashLeaf];
  const badHashRes = await IL2.buildTransitions(badHashLeaves, keys.K0.pub, ed25519Verify, sha256);
  check('U25 malformed rotation (incoming hash mismatch): failure, no transition',
    badHashRes.transitions.length === 0 && badHashRes.failures.some(f => /incoming_key_sha256 does not match/.test(f)),
    JSON.stringify(badHashRes.failures));

  // Bad authorization signature.
  const badSigLeaf = Object.assign({}, rotA, { authorization_signature_b64: b64(nacl.sign.detached(new Uint8Array([1, 2, 3]), keys.K0.priv)) });
  const badSigLeaves = [baseLeaves[0], baseLeaves[1], badSigLeaf];
  const badSigRes = await IL2.buildTransitions(badSigLeaves, keys.K0.pub, ed25519Verify, sha256);
  check('U26 bad auth signature: failure, no transition',
    badSigRes.transitions.length === 0 && badSigRes.failures.some(f => /authorization signature does not verify/.test(f)),
    JSON.stringify(badSigRes.failures));

  console.log('== Phase 2: synthetic bundle through verifyBundle ==');
  const base = await buildBundle(baseLeaves, keys);
  const rB01 = await IL2.verifyBundle(base.bundle, { sha256, ed25519Verify });
  check('B01 synthetic clean: verdict pass', rB01.verdict === 'pass',
    'verdict=' + rB01.verdict + ' | ' + rB01.failures.slice(0, 3).join(' | '));
  check('B02 synthetic clean: 5 checkpoints, 15 leaves',
    rB01.summary.checkpoints === 5 && rB01.summary.leaves === 15,
    'checkpoints=' + rB01.summary.checkpoints + ' leaves=' + rB01.summary.leaves);
  check('B03 synthetic clean: s3Verified 5, rotations [5,10]',
    rB01.summary.witness.s3Verified === 5 && JSON.stringify(rB01.summary.rotations) === '[5,10]',
    's3=' + rB01.summary.witness.s3Verified + ' rot=' + JSON.stringify(rB01.summary.rotations));

  // TR-02 (JS side): shuffled leaves, bundle rebuilt self-consistently
  // (roots + signatures recomputed). Canonical sequence order is part
  // of the package contract (decision 2026-11-29): verifyBundle FAILS
  // CLOSED on out-of-order leaves, matching the Python auditor, which
  // refuses shuffled packages at load. The key schedule itself is
  // still seq-based (buildTransitions sorts a copy; U05–U07 cover
  // that) — but a shuffled bundle never reaches it.
  const shuffledLeaves = seededShuffle(baseLeaves, 20261129);
  check('B04 shuffle sanity: rotation leaves moved',
    shuffledLeaves.indexOf(rotA) !== 5 || shuffledLeaves.indexOf(rotB) !== 10,
    'rotA@' + shuffledLeaves.indexOf(rotA) + ' rotB@' + shuffledLeaves.indexOf(rotB));
  const shuffled = await buildBundle(shuffledLeaves, keys);
  const rB02 = await IL2.verifyBundle(shuffled.bundle, { sha256, ed25519Verify });
  check('B05 shuffled leaves (TR-02 JS): verdict fail', rB02.verdict === 'fail',
    'verdict=' + rB02.verdict + ' | ' + rB02.failures.slice(0, 3).join(' | '));
  check('B06 shuffled leaves: failure names the out-of-order leaves (sequence step)',
    rB02.steps.sequence && rB02.steps.sequence.status === 'fail' &&
    rB02.failures.some(f => /leaves are not in ascending sequence order/.test(f)),
    rB02.failures.slice(0, 4).join(' | '));

  // TR-03 (JS side): middle checkpoint removed.
  const gapBundle = Object.assign({}, base.bundle, { checkpoints: base.bundle.checkpoints.filter((_, i) => i !== 2) });
  const rB03 = await IL2.verifyBundle(gapBundle, { sha256, ed25519Verify });
  check('B07 gap (checkpoint removed, TR-03 JS): verdict fail', rB03.verdict === 'fail', 'verdict=' + rB03.verdict);
  check('B08 gap: failure names S3 artifact root mismatch',
    rB03.failures.some(f => /S3 artifact merkle_root_hex does not equal the checkpoint root/.test(f)),
    rB03.failures.slice(0, 4).join(' | '));

  // TR-04 (JS side): checkpoint duplicated.
  const dupCps = base.bundle.checkpoints.slice();
  dupCps.splice(3, 0, Object.assign({}, base.bundle.checkpoints[2]));
  const dupBundle = Object.assign({}, base.bundle, { checkpoints: dupCps });
  const rB04 = await IL2.verifyBundle(dupBundle, { sha256, ed25519Verify });
  check('B09 duplicate checkpoint (TR-04 JS): verdict fail', rB04.verdict === 'fail', 'verdict=' + rB04.verdict);
  check('B10 duplicate: failure names S3 artifact root mismatch',
    rB04.failures.some(f => /S3 artifact merkle_root_hex does not equal the checkpoint root/.test(f)),
    rB04.failures.slice(0, 4).join(' | '));

  // TR-05 (JS side, synthetic): break the LAST checkpoint's prev link
  // and rebuild its artifact, so the chain failure is the only change.
  const brokenSyn = await repointPrev(base, keys, 5, 'a'.repeat(64));
  const rB05 = await IL2.verifyBundle(brokenSyn, { sha256, ed25519Verify });
  check('B11 broken prev (last cp, TR-05 JS): verdict fail', rB05.verdict === 'fail', 'verdict=' + rB05.verdict);
  check('B12 broken prev: failure names the seq 5 chain link',
    rB05.failures.some(f => /checkpoint seq 5: previous_witness_hash aaaa.* is not the hash of any earlier published artifact/.test(f)),
    rB05.failures.slice(0, 4).join(' | '));

  // Membership, not adjacency: re-point cp3's link to cp2's hash
  // (earlier, non-adjacent) and rebuild its artifact. Must PASS.
  // Nothing downstream points at cp3's hash, so no cascade.
  const repointed = await repointPrev(base, keys, 3, base.witnessHashes[1]);
  const rB06 = await IL2.verifyBundle(repointed, { sha256, ed25519Verify });
  check('B13 re-pointed prev to an earlier hash (membership): verdict pass', rB06.verdict === 'pass',
    'verdict=' + rB06.verdict + ' | ' + rB06.failures.slice(0, 3).join(' | '));

  // Trailing unwitnessed checkpoint: passes, disclosed.
  const cp5 = base.bundle.checkpoints[4];
  const trailHead = { algorithm_id: 'ed25519', epoch: 3, leaf_count: 15, node_id: SYN_NODE, root: cp5.root };
  const trailingCp = Object.assign({}, trailHead, { signature_b64: b64(sign(keys.K2.priv, IL2.canonicalBytes(trailHead))) });
  const trailBundle = Object.assign({}, base.bundle, {
    checkpoints: base.bundle.checkpoints.concat([trailingCp]),
    witness_receipts: Object.assign({}, base.bundle.witness_receipts, {
      '6': { previous_witness_hash: null, receipts: {}, required_witnesses: 1, successful_witnesses: [], witness_hash: null },
    }),
  });
  const rB07 = await IL2.verifyBundle(trailBundle, { sha256, ed25519Verify });
  check('B14 trailing unwitnessed checkpoint: verdict pass', rB07.verdict === 'pass',
    'verdict=' + rB07.verdict + ' | ' + rB07.failures.slice(0, 3).join(' | '));
  check('B15 trailing unwitnessed: unwitnessed includes 6',
    Array.isArray(rB07.summary.unwitnessed) && rB07.summary.unwitnessed.indexOf(6) !== -1,
    JSON.stringify(rB07.summary.unwitnessed));

  console.log('== Phase 3: real bundles (TR-01..TR-05) ==');
  const rP01 = await IL2.verifyBundle(D4, { sha256, ed25519Verify });
  check('P01 TR-01 clean D4: verdict pass', rP01.verdict === 'pass',
    'verdict=' + rP01.verdict + ' | ' + rP01.failures.slice(0, 3).join(' | '));
  check('P02 TR-01 D4: 28 checkpoints, 51 leaves, 18 Rekor · 10 S3',
    rP01.summary.checkpoints === 28 && rP01.summary.leaves === 51 &&
    rP01.summary.witness.rekorVerified === 18 && rP01.summary.witness.s3Verified === 10,
    'cp=' + rP01.summary.checkpoints + ' leaves=' + rP01.summary.leaves +
    ' rekor=' + rP01.summary.witness.rekorVerified + ' s3=' + rP01.summary.witness.s3Verified);
  check('P03 TR-01 D4: seq 2 prev null accepted (non-genesis null link)',
    D4.witness_receipts['2'].previous_witness_hash === null && rP01.verdict === 'pass');
  check('P04 TR-01 D4: non-adjacent links present (seq 3, 4 -> seq 1)',
    D4.witness_receipts['3'].previous_witness_hash === D4.witness_receipts['1'].witness_hash &&
    D4.witness_receipts['4'].previous_witness_hash === D4.witness_receipts['1'].witness_hash);

  const rP02 = await IL2.verifyBundle(BROKEN, { sha256, ed25519Verify });
  check('P05 TR-05 broken prev fixture: verdict fail', rP02.verdict === 'fail', 'verdict=' + rP02.verdict);
  check('P06 TR-05 broken prev: failure names seq 10 chain link',
    rP02.failures.some(f => /checkpoint seq 10: previous_witness_hash aaaa.* is not the hash of any earlier published artifact/.test(f)),
    rP02.failures.slice(0, 4).join(' | '));

  // D4-derived gap / duplicate. Shallow copies only: the leaves array
  // is shared untouched, so the Float wrappers survive (no JSON
  // round-trip — JSON.parse(JSON.stringify()) would destroy them).
  const d4gap = Object.assign({}, D4, { checkpoints: D4.checkpoints.filter((_, i) => i !== 9) });
  const rP03 = await IL2.verifyBundle(d4gap, { sha256, ed25519Verify });
  check('P07 TR-03 D4 gap (checkpoint seq 10 removed): verdict fail', rP03.verdict === 'fail', 'verdict=' + rP03.verdict);
  check('P08 TR-03 D4 gap: failure surfaces at first S3-backed checkpoint after the gap (seq 19)',
    rP03.failures.some(f => /checkpoint seq 19: S3 artifact merkle_root_hex does not equal the checkpoint root/.test(f)),
    rP03.failures.slice(0, 4).join(' | '));

  const d4dupCps = D4.checkpoints.slice();
  d4dupCps.splice(10, 0, Object.assign({}, D4.checkpoints[9]));
  const d4dup = Object.assign({}, D4, { checkpoints: d4dupCps });
  const rP04 = await IL2.verifyBundle(d4dup, { sha256, ed25519Verify });
  check('P09 TR-04 D4 duplicate checkpoint (seq 10): verdict fail', rP04.verdict === 'fail', 'verdict=' + rP04.verdict);
  check('P10 TR-04 D4 duplicate: failure surfaces at first S3-backed checkpoint after the dup (seq 19)',
    rP04.failures.some(f => /checkpoint seq 19: S3 artifact merkle_root_hex does not equal the checkpoint root/.test(f)),
    rP04.failures.slice(0, 4).join(' | '));

  const rP05 = await IL2.verifyBundle(S3D3, { sha256, ed25519Verify });
  check('P11 trailing unwitnessed S3 D3: verdict pass', rP05.verdict === 'pass',
    'verdict=' + rP05.verdict + ' | ' + rP05.failures.slice(0, 3).join(' | '));
  check('P12 trailing unwitnessed S3 D3: unwitnessed is [27]',
    JSON.stringify(rP05.summary.unwitnessed) === '[27]', JSON.stringify(rP05.summary.unwitnessed));

  // Scratch bundles for the Python parity cross-check.
  fs.writeFileSync('/tmp/tr02_base.json', JSON.stringify(toPlain(base.bundle)));
  fs.writeFileSync('/tmp/tr02_shuffled.json', JSON.stringify(toPlain(shuffled.bundle)));
  console.log('wrote /tmp/tr02_base.json and /tmp/tr02_shuffled.json for test_transitions_parity.py');

  console.log('== Result ==');
  console.log('passed:', passed, 'failed:', failed);
  process.exit(failed ? 1 : 0);
}

// Re-point checkpoint seq's prev link and rebuild its S3 artifact
// (new payload, new signature, new witness hash) so the ONLY change
// under test is the link itself. Artifacts are signed under the
// initial node key (see header note).
async function repointPrev(built, keys, seq, newPrev) {
  const idx = seq - 1;
  const cp = built.bundle.checkpoints[idx];
  const payload = {
    algorithm_id: 'ed25519',
    checkpoint_seq: seq,
    leaf_count: cp.leaf_count,
    merkle_root_hex: IL2.bytesToHex(IL2.b64ToBytes(cp.root)),
    node_id: SYN_NODE,
    previous_witness_hash: newPrev,
    tsa_gen_time: 0,
    tsa_tokens: [],
  };
  const artifact = { algorithm_id: 'ed25519', payload, pubkey_b64: b64(keys.K0.pub), signature_b64: b64(sign(keys.K0.priv, IL2.canonicalBytes(payload))) };
  const objBytes = IL2.canonicalBytes(artifact);
  const wh = hex(await sha256(objBytes));
  const nb = Object.assign({}, built.bundle, {
    checkpoints: built.bundle.checkpoints.slice(),
    witness_receipts: Object.assign({}, built.bundle.witness_receipts),
    witness_s3_objects: Object.assign({}, built.bundle.witness_s3_objects),
  });
  const oldRec = nb.witness_receipts[String(seq)];
  const oldS3 = oldRec.receipts.s3;
  const newS3 = Object.assign({}, oldS3, { witness_hash: wh });
  nb.witness_receipts[String(seq)] = Object.assign({}, oldRec, {
    previous_witness_hash: newPrev,
    witness_hash: wh,
    receipts: { s3: newS3 },
  });
  nb.witness_s3_objects[oldS3.object_url] = b64(objBytes);
  return nb;
}

main().catch(e => { console.error('HARNESS ERROR:', e); process.exit(1); });
