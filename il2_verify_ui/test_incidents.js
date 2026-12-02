// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

// Node unit tests for the incidents (failures.json) step of verify_core.
// Asserts the fault invariant is enforced: non-zero dropped/exhausted from
// failures.summary forces verdict fail and reports the true counts.
// Usage: node test_incidents.js
const fs = require('fs');
const V = require('./src/verify_core.js');
const crypto = require('crypto');
const nacl = require('tweetnacl');

async function sha256(b) { return new Uint8Array(crypto.createHash('sha256').update(b).digest()); }
function ed25519Verify(p, m, s) { return nacl.sign.detached.verify(new Uint8Array(m), new Uint8Array(s), new Uint8Array(p)); }

let failures = 0;
function check(name, cond, detail) {
  console.log((cond ? 'PASS' : 'FAIL') + ' | ' + name + (detail !== undefined ? ' | ' + detail : ''));
  if (!cond) failures++;
}

(async () => {
  const pkg = V.parseJSON(fs.readFileSync('../il2_staging_d4/evidence/d4_staging_export_merged.json', 'utf8'));

  // 1. failures.json with summary {dropped: 2, exhausted: 1} must FAIL.
  const dropped = V.parseJSON(fs.readFileSync('test_bundles/d4_failures_dropped.json', 'utf8'));
  const r1 = await V.verifyBundle(pkg, { sha256, ed25519Verify, failures: dropped });
  check('dropped summary: verdict is fail', r1.verdict === 'fail', 'verdict=' + r1.verdict);
  check('dropped summary: dropped count reported as 2', r1.summary.incidents.dropped === 2, 'dropped=' + r1.summary.incidents.dropped);
  check('dropped summary: exhausted count reported as 1', r1.summary.incidents.exhausted === 1, 'exhausted=' + r1.summary.incidents.exhausted);
  check('dropped summary: incidents step status is fail', r1.steps.incidents.status === 'fail');
  check('dropped summary: failure names the counts', r1.failures.some(f => /dropped=2/.test(f) && /exhausted=1/.test(f)), r1.failures.join(' | ').slice(0, 160));

  // 2. failures.json with zero drops/exhaustion must PASS (regression).
  const clean = { schema_version: 1, failures: [], summary: { total: 0, dropped: 0, exhausted: 0 } };
  const r2 = await V.verifyBundle(pkg, { sha256, ed25519Verify, failures: clean });
  check('clean summary: verdict is pass', r2.verdict === 'pass', 'verdict=' + r2.verdict);
  check('clean summary: dropped/exhausted are 0', r2.summary.incidents.dropped === 0 && r2.summary.incidents.exhausted === 0);

  // 3. No failures.json at all must PASS (regression, D4 baseline).
  const r3 = await V.verifyBundle(pkg, { sha256, ed25519Verify });
  check('no failures.json: verdict is pass', r3.verdict === 'pass', 'verdict=' + r3.verdict);
  check('no failures.json: incidents present=false', r3.summary.incidents.present === false);

  // 4. failures.json WITHOUT a summary falls back to bundle outbox_summary
  //    (D4 bundle has none, so dropped/exhausted stay 0 and it passes).
  const noSummary = { schema_version: 1, failures: dropped.failures };
  const r4 = await V.verifyBundle(pkg, { sha256, ed25519Verify, failures: noSummary });
  check('no summary: falls back, dropped/exhausted 0', r4.summary.incidents.dropped === 0 && r4.summary.incidents.exhausted === 0, 'verdict=' + r4.verdict);

  // 5. failures.summary disagrees with bundle outbox_summary -> FAIL.
  //    (Bundle carries an outbox_summary claiming clean while failures.json
  //    reports drops; the disagreement itself is a failure.)
  const pkgWithOutbox = Object.assign({}, pkg);
  pkgWithOutbox.outbox_summary = { dropped: 0, exhausted: 0 };
  const r5 = await V.verifyBundle(pkgWithOutbox, { sha256, ed25519Verify, failures: dropped });
  check('summary vs outbox mismatch: verdict is fail', r5.verdict === 'fail', 'verdict=' + r5.verdict);
  check('summary vs outbox mismatch: failure names the disagreement', r5.failures.some(f => /disagrees with bundle outbox_summary/.test(f)));

  // 6. failures.summary agrees with bundle outbox_summary (both zero) -> PASS.
  const pkgCleanOutbox = Object.assign({}, pkg);
  pkgCleanOutbox.outbox_summary = { dropped: 0, exhausted: 0 };
  const r6 = await V.verifyBundle(pkgCleanOutbox, { sha256, ed25519Verify, failures: clean });
  check('summary agrees with outbox (both zero): verdict is pass', r6.verdict === 'pass', 'verdict=' + r6.verdict);

  // 7. Malformed summary counts (negative dropped) -> FAIL, never default to 0.
  const badCounts = { schema_version: 1, failures: [], summary: { total: 0, dropped: -1, exhausted: 0 } };
  const r7 = await V.verifyBundle(pkg, { sha256, ed25519Verify, failures: badCounts });
  check('negative dropped count: verdict is fail', r7.verdict === 'fail', 'verdict=' + r7.verdict);
  check('negative dropped count: failure names invalid counts', r7.failures.some(f => /non-negative integers/.test(f)));

  // 8. failuresError (unparseable failures file) -> FAIL with diagnostic.
  const r8 = await V.verifyBundle(pkg, { sha256, ed25519Verify, failuresError: 'failures_malformed.json: Unexpected end of JSON input' });
  check('failures parse error: verdict is fail', r8.verdict === 'fail', 'verdict=' + r8.verdict);
  check('failures parse error: failure names the file', r8.failures.some(f => /failures_malformed\.json/.test(f)));
  check('failures parse error: incidents marked malformed', r8.summary.incidents.malformed === true);

  // 9. failures.json without a summary but with dropped records and a bundle
  //    outbox_summary reporting drops -> FAIL via the outbox fallback.
  const pkgDroppedOutbox = Object.assign({}, pkg);
  pkgDroppedOutbox.outbox_summary = { dropped: 3, exhausted: 0 };
  const r9 = await V.verifyBundle(pkgDroppedOutbox, { sha256, ed25519Verify, failures: noSummary });
  check('outbox fallback with drops: verdict is fail', r9.verdict === 'fail', 'verdict=' + r9.verdict);
  check('outbox fallback with drops: counts reported', r9.summary.incidents.dropped === 3, 'dropped=' + r9.summary.incidents.dropped);

  // 10-13. Pin coverage (OperatorFailure v1, criterion 9): the package
  // pins failures.json by SHA-256 of its exact bytes. The hash is
  // computed over the serialized text, as the browser loader does.
  function hexHash(text) {
    return crypto.createHash('sha256').update(Buffer.from(text, 'utf8')).digest('hex');
  }
  const cleanText = JSON.stringify(clean, null, 2) + '\n';
  const cleanHash = hexHash(cleanText);
  const cleanDoc = JSON.parse(cleanText);
  const pkgPinned = Object.assign({}, pkg);
  pkgPinned.failure_summary = { total: 0, dropped: 0, exhausted: 0, by_code: {}, by_class: {}, by_severity: {}, failures_sha256: cleanHash };

  // 10. Pin present + matching doc + hash -> PASS.
  const r10 = await V.verifyBundle(pkgPinned, { sha256, ed25519Verify, failures: cleanDoc, failuresSha256Hex: cleanHash });
  check('pin match: verdict is pass', r10.verdict === 'pass', 'verdict=' + r10.verdict);

  // 11. Pin present + doc whose bytes differ (tampered file) -> FAIL.
  const tamperedHash = hexHash(cleanText + ' ');
  const r11 = await V.verifyBundle(pkgPinned, { sha256, ed25519Verify, failures: cleanDoc, failuresSha256Hex: tamperedHash });
  check('pin mismatch: verdict is fail', r11.verdict === 'fail', 'verdict=' + r11.verdict);
  check('pin mismatch: failure names the pin', r11.failures.some(f => /does not match the package pin/.test(f)), r11.failures.join(' | ').slice(0, 160));

  // 12. Pin present + no failures.json supplied -> FAIL (fail closed).
  const r12 = await V.verifyBundle(pkgPinned, { sha256, ed25519Verify });
  check('pin present, no doc: verdict is fail', r12.verdict === 'fail', 'verdict=' + r12.verdict);
  check('pin present, no doc: failure names the pin', r12.failures.some(f => /pinned by the package/.test(f)));

  // 13. Pin present + doc but no hash supplied -> FAIL (cannot verify).
  const r13 = await V.verifyBundle(pkgPinned, { sha256, ed25519Verify, failures: cleanDoc });
  check('pin present, no hash: verdict is fail', r13.verdict === 'fail', 'verdict=' + r13.verdict);
  check('pin present, no hash: failure names verification', r13.failures.some(f => /cannot be verified/.test(f)));

  // 14. Malformed pin (not 64 lowercase hex) -> FAIL.
  const pkgBadPin = Object.assign({}, pkg);
  pkgBadPin.failure_summary = { total: 0, dropped: 0, exhausted: 0, failures_sha256: 'ZZZ' };
  const r14 = await V.verifyBundle(pkgBadPin, { sha256, ed25519Verify, failures: cleanDoc, failuresSha256Hex: cleanHash });
  check('malformed pin: verdict is fail', r14.verdict === 'fail', 'verdict=' + r14.verdict);
  check('malformed pin: failure names the pin format', r14.failures.some(f => /not 64 lowercase hex/.test(f)));

  console.log(failures ? 'INCIDENTS TESTS: ' + failures + ' FAILURES' : 'INCIDENTS TESTS: ALL PASS');
  process.exit(failures ? 1 : 0);
})().catch(e => { console.error('ERROR:', e); process.exit(1); });
