// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

// Build the single-file IL2 verifier: inline JSZip, tweetnacl, and the
// verifier core into src/template.html -> il2_verify_ui.html.
// Usage: node build.js
const fs = require('fs');
const path = require('path');

const root = __dirname;
const template = fs.readFileSync(path.join(root, 'src', 'template.html'), 'utf8');
const jszip = fs.readFileSync(path.join(root, 'node_modules', 'jszip', 'dist', 'jszip.min.js'), 'utf8');
const nacl = fs.readFileSync(path.join(root, 'node_modules', 'tweetnacl', 'nacl.min.js'), 'utf8');
const core = fs.readFileSync(path.join(root, 'src', 'verify_core.js'), 'utf8');

function check(name, src, marker) {
  if (!src.includes(marker)) {
    console.error('ERROR: ' + name + ' does not contain expected marker: ' + marker);
    process.exit(1);
  }
}
check('jszip', jszip, 'JSZip');
check('tweetnacl', nacl, 'detached');
check('verify_core', core, 'IL2Verify');

if (!template.includes('/*__JSZIP__*/') || !template.includes('/*__TWEETNACL__*/') || !template.includes('/*__VERIFY_CORE__*/')) {
  console.error('ERROR: template is missing a placeholder');
  process.exit(1);
}

let out = template
  .replace('/*__JSZIP__*/', () => jszip)
  .replace('/*__TWEETNACL__*/', () => nacl)
  .replace('/*__VERIFY_CORE__*/', () => core);

// Safety: no external references may survive into the single file.
const bad = out.match(/https?:\/\/[^\s"'<>]+/g) || [];
// Allow the literal command shown in the UI text (python auditor command
// and the rekor URL mention are text, not fetches) — but flag any src/href.
const risky = out.match(/(?:src|href)\s*=\s*["']https?:/gi) || [];
if (risky.length) {
  console.error('ERROR: external src/href found:', risky);
  process.exit(1);
}
// Strip JS comments before the network-API check so the guardrail comment
// itself (which names the forbidden APIs) does not trip it.
const codeOnly = out
  .replace(/\/\*[\s\S]*?\*\//g, '')
  .replace(/(^|\n)\s*\/\/[^\n]*/g, '$1');
if (/(?:fetch\s*\(|XMLHttpRequest|WebSocket|import\s*\()/i.test(codeOnly)) {
  console.error('ERROR: network API found in the built file');
  process.exit(1);
}

const outPath = path.join(root, 'il2_verify_ui.html');
fs.writeFileSync(outPath, out);
const size = fs.statSync(outPath).size;
console.log('built', outPath, '(' + size + ' bytes)');
console.log('  jszip:', jszip.length, ' tweetnacl:', nacl.length, ' verify_core:', core.length);
console.log('  external src/href:', risky.length, ' (must be 0)');
console.log('  external URLs mentioned in text (not fetches):', bad.length);
