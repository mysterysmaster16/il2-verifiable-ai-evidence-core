// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

// Node test harness for the IL2 verifier core.
// Usage: node test_core.js [bundle.json] [failures.json]
// Compares the core's verdict against the Python auditor's known verdict.
const fs = require('fs');
const crypto = require('crypto');
const nacl = require('tweetnacl');
const IL2 = require('./src/verify_core.js');

async function sha256(bytes) {
  const h = crypto.createHash('sha256');
  h.update(Buffer.from(bytes));
  return new Uint8Array(h.digest());
}

function ed25519Verify(pubkey, msg, sig) {
  return nacl.sign.detached.verify(new Uint8Array(msg), new Uint8Array(sig), new Uint8Array(pubkey));
}

async function main() {
  const bundlePath = process.argv[2] || '../il2_staging_d4/evidence/d4_staging_export_merged.json';
  const failuresPath = process.argv[3] || null;
  const pkg = IL2.parseJSON(fs.readFileSync(bundlePath, 'utf8'));
  let failures = null;
  if (failuresPath) failures = IL2.parseJSON(fs.readFileSync(failuresPath, 'utf8'));

  // --- Canonical JSON cross-check against Python ---
  // Python: canonical_bytes(leaf) for leaf[1] and checkpoint[0] head.
  const { execSync } = require('child_process');
  const py = execSync(
    'python3 -c "import json,sys; sys.path.insert(0, \'../\'); ' +
    'from il2_fleet import canonical_bytes; ' +
    'pkg=json.load(open(\'' + bundlePath + '\')); ' +
    'print(\'---LEAF---\'); ' +
    'print(canonical_bytes(pkg[\'leaves\'][1]).decode(), end=\'\'); ' +
    'print(\'---HEAD---\'); ' +
    'print(canonical_bytes({k:v for k,v in pkg[\'checkpoints\'][0].items() if k!=\'signature_b64\'}).decode(), end=\'\')"',
    { cwd: __dirname, encoding: 'utf8' }
  ).split('\n');
  const pyLeaf = py[1];
  const pyHead = py[3];
  const jsLeaf = IL2.canonicalJSON(pkg.leaves[1]);
  const jsHead = IL2.canonicalJSON(Object.fromEntries(Object.entries(pkg.checkpoints[0]).filter(([k]) => k !== 'signature_b64')));
  console.log('canonical leaf match:', jsLeaf === pyLeaf, '(len js', jsLeaf.length, 'py', pyLeaf.length + ')');
  if (jsLeaf !== pyLeaf) { console.log('JS :', jsLeaf); console.log('PY :', pyLeaf); }
  console.log('canonical head match:', jsHead === pyHead, '(len js', jsHead.length, 'py', pyHead.length + ')');
  if (jsHead !== pyHead) { console.log('JS :', jsHead.slice(0, 300)); console.log('PY :', pyHead.slice(0, 300)); }

  // --- Full verification ---
  const t0 = Date.now();
  const result = await IL2.verifyBundle(pkg, { sha256, ed25519Verify, failures });
  console.log('verify took', Date.now() - t0, 'ms');
  console.log('VERDICT:', result.verdict);
  for (const [step, s] of Object.entries(result.steps)) {
    console.log(' ', step + ':', s.status, s.failures && s.failures.length ? ('— ' + s.failures.slice(0, 5).join(' | ')) : '');
    if (s.detail) console.log('    detail:', JSON.stringify(s.detail).slice(0, 400));
  }
  console.log('summary:', JSON.stringify(result.summary).slice(0, 600));
  console.log('total failures:', result.failures.length);
  for (const f of result.failures.slice(0, 10)) console.log('  FAIL:', f);
}

main().catch(e => { console.error('HARNESS ERROR:', e); process.exit(1); });
