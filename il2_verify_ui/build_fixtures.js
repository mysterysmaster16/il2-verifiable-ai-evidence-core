// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

// Build the adversarial/failure fixtures for the browser verifier matrix.
// Each fixture is derived from the real D4 merged export so the failure is
// a single controlled mutation, not a fabricated bundle.
// Usage: node build_fixtures.js
const fs = require('fs');
const path = require('path');

const D4 = path.resolve(__dirname, '../il2_staging_d4/evidence/d4_staging_export_merged.json');
const OUT = path.resolve(__dirname, 'test_bundles');

function load() { return JSON.parse(fs.readFileSync(D4, 'utf8')); }
function save(name, obj) {
  const p = path.join(OUT, name);
  fs.writeFileSync(p, JSON.stringify(obj));
  console.log('wrote', name, '(' + fs.statSync(p).size + ' bytes)');
}

// 1. Int/float flip: entropy 5.341739 -> 5 (integer) in leaf 1.
//    Changes the leaf's canonical bytes -> leaf hash -> Merkle root -> integrity fail.
//    This is the canonical-JSON data-model-fidelity case: 5.341739 != 5.
(function () {
  const d = load();
  const leaf = d.leaves.find(l => l && typeof l.entropy === 'number');
  if (!leaf) throw new Error('no float leaf found');
  console.log('float_flip: leaf seq', leaf.seq, 'entropy', leaf.entropy, '-> 5');
  leaf.entropy = 5;
  save('d4_float_flip.json', d);
})();

// 2. Broken previous_witness_hash membership: point seq 10's receipt at a
//    hash that exists nowhere in the bundle's verified witness set.
(function () {
  const d = load();
  const rec = d.witness_receipts['10'];
  if (!rec) throw new Error('no receipt seq 10');
  console.log('broken_prev_hash: seq 10 prev', (rec.previous_witness_hash || '').slice(0, 16), '->', 'aa'.repeat(8));
  rec.previous_witness_hash = 'aa'.repeat(32);
  save('d4_broken_prev_hash.json', d);
})();

// 3. TSA token tamper: shift the gen_time of the seq-19 TSA token in
//    tsa_tokens_by_seq. The S3 artifact payload embeds the token, so the
//    rebuilt payload no longer matches the artifact's signed payload ->
//    witness fail. Proves TSA data is bound into verification, not ignored.
(function () {
  const d = load();
  const toks = d.tsa_tokens_by_seq && d.tsa_tokens_by_seq['19'];
  if (!toks || !toks.length) throw new Error('no tsa tokens for seq 19');
  console.log('tsa_token_tamper: seq 19 token gen_time', toks[0].gen_time_unix, '-> +3600');
  toks[0].gen_time_unix += 3600;
  save('d4_tsa_token_tamper.json', d);
})();

// 4. failures.json with non-zero drops/exhaustion (dropped alongside the
//    clean D4 bundle). The incident roll-up must fail, not report green.
(function () {
  const failures = {
    schema_version: 1,
    failures: [
      {
        schema_version: 1, facts_version: 1,
        code: 'WitnessTimeout', class: 'Availability', severity: 'high', subsystem: 'witness',
        facts: { checkpoint_seq: 19, backend: 's3', attempts: 10 },
        facts_hash: '00'.repeat(32), failure_id: '11'.repeat(32),
        occurrence_id: '00000000-0000-4000-8000-000000000001',
        probable_cause: 'synthetic fixture: S3 dispatch timed out 10 times',
        diagnosis_confidence: 'LIKELY', impact: 'checkpoint 19 unpublished',
        operator_action: 're-drive the outbox row', replayable: true,
        determination_source: 'Verification',
        observed_at: '2026-11-28T12:00:00.000Z', diagnosed_at: '2026-11-28T12:00:00.000Z',
      },
      {
        schema_version: 1, facts_version: 1,
        code: 'OutboxRecoveryFailed', class: 'Recovery', severity: 'high', subsystem: 'outbox',
        facts: { checkpoint_seq: 20, backend: 'rekor', attempts: 10 },
        facts_hash: '22'.repeat(32), failure_id: '33'.repeat(32),
        occurrence_id: '00000000-0000-4000-8000-000000000002',
        probable_cause: 'synthetic fixture: row exhausted after 10 retries',
        diagnosis_confidence: 'LIKELY', impact: 'checkpoint 20 unpublished',
        operator_action: 'manual recovery', replayable: true,
        determination_source: 'Verification',
        observed_at: '2026-11-28T12:00:00.000Z', diagnosed_at: '2026-11-28T12:00:00.000Z',
      },
    ],
    summary: { total: 2, dropped: 2, exhausted: 1 },
  };
  save('d4_failures_dropped.json', failures);
})();

// 5. Malformed failures.json (invalid JSON). The UI must reject the file at
//    load time and still verify the bundle without it — never silently accept.
(function () {
  const p = path.join(OUT, 'failures_malformed.json');
  fs.writeFileSync(p, '{ "failures": [ { "code": "WitnessTimeout", ');
  console.log('wrote failures_malformed.json (truncated JSON)');
})();

console.log('done');
