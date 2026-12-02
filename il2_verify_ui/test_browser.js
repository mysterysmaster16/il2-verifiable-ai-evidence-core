// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

// Browser acceptance test for il2_verify_ui.html.
// Opens the single file via file://, proves zero network requests,
// loads a bundle through the real file input, clicks Verify, and
// asserts the rendered verdict matches the Python auditor.
// Usage: node test_browser.js [bundle.json] [expectedVerdict]
const puppeteer = require('puppeteer-core');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const BUNDLE = process.argv[2] || '../il2_staging_d4/evidence/d4_staging_export_merged.json';
const EXPECTED = process.argv[3] || 'pass';
const PAGE_URL = process.argv[4] || 'file://' + path.resolve(__dirname, 'il2_verify_ui.html');
const FAILURES_FILE = process.argv[5] || null;

// The meta-chromium build requires the Hatch WebGL domain policy file+sha256
// flags to start (the --hatch-validate-* flag is validation-only mode).
const DOMAINS_FILE = '/var/lib/hatch-browser/rootfs-base/usr/share/hatch/chromium/webgl-allowed-domains.txt';
const DOMAINS_SHA = crypto.createHash('sha256').update(fs.readFileSync(DOMAINS_FILE)).digest('hex');

(async () => {
  const browser = await puppeteer.launch({
    executablePath: '/opt/meta-chromium/chrome',
    headless: 'new',
    args: [
      '--no-sandbox', '--disable-dev-shm-usage', '--allow-file-access-from-files',
      '--disable-gpu', '--disable-webgl', '--disable-webgl2',
      '--use-gl=angle', '--use-angle=swiftshader-webgl',
      '--disable-accelerated-2d-canvas',
      '--disable-features=LocalNetworkAccessChecks',
      '--hatch-webgl-allowed-domains-file=' + DOMAINS_FILE,
      '--hatch-webgl-allowed-domains-sha256=' + DOMAINS_SHA,
    ],
  });
  const page = await browser.newPage();

  // Track every network request: the verifier must make zero.
  const requests = [];
  page.on('request', r => requests.push(r.url()));
  page.on('pageerror', e => console.log('PAGE ERROR:', e.message));
  page.on('console', m => {
    if (m.type() === 'error') console.log('CONSOLE ERROR:', m.text());
  });

  const fileUrl = PAGE_URL;
  await page.goto(fileUrl, { waitUntil: 'load', timeout: 30000 });
  await new Promise(r => setTimeout(r, 500));

  // Sanity: the page loaded, the core is present, crypto.subtle exists.
  const sanity = await page.evaluate(() => ({
    hasIL2Verify: !!window.IL2Verify,
    hasJSZip: typeof JSZip !== 'undefined',
    hasNacl: typeof nacl !== 'undefined',
    hasCryptoSubtle: !!(window.crypto && crypto.subtle),
    title: document.title,
  }));
  console.log('sanity:', JSON.stringify(sanity));
  if (!sanity.hasIL2Verify || !sanity.hasJSZip || !sanity.hasNacl || !sanity.hasCryptoSubtle) {
    console.log('FAIL: page did not load correctly');
    await browser.close();
    process.exit(1);
  }

  // Load the bundle through the real file input (same path as a user drop),
  // plus an optional failures.json dropped alongside it.
  const input = await page.$('#bundle-input');
  const uploadPaths = [path.resolve(__dirname, BUNDLE)];
  if (FAILURES_FILE) uploadPaths.push(path.resolve(__dirname, FAILURES_FILE));
  await input.uploadFile(...uploadPaths);
  await new Promise(r => setTimeout(r, 800));
  const status = await page.evaluate(() => document.getElementById('bundle-status').textContent);
  console.log('bundle status:', status);

  // Click Verify and wait for the verdict section.
  await page.click('#verify-btn');
  await page.waitForSelector('#verdict-section:not([hidden])', { timeout: 60000 });
  await new Promise(r => setTimeout(r, 500));

  const result = await page.evaluate(() => {
    const txt = id => (document.getElementById(id) || {}).textContent || '';
    return {
      kpiStatus: txt('kpi-status'),
      kpiCheckpoints: txt('kpi-checkpoints'),
      kpiLeaves: txt('kpi-leaves'),
      kpiWitnesses: txt('kpi-witnesses'),
      kpiFaults: txt('kpi-faults'),
      verdictBadge: txt('verdict-badge'),
      verdictText: txt('verdict-text'),
      checks: [...document.querySelectorAll('#checks-tbody tr')].map(tr => ({
        name: tr.cells[0].textContent.trim(),
        result: tr.cells[1].textContent.trim(),
        detail: tr.cells[2].textContent.trim().slice(0, 120),
      })),
      checkpointRows: document.querySelectorAll('#checkpoints-tbody tr').length,
      log: document.getElementById('diag-log').textContent.slice(-400),
    };
  });
  console.log('KPI status:', result.kpiStatus);
  console.log('KPI checkpoints/leaves:', result.kpiCheckpoints, '/', result.kpiLeaves);
  console.log('KPI witnesses:', result.kpiWitnesses);
  console.log('KPI faults:', result.kpiFaults);
  console.log('verdict:', result.verdictBadge, '—', result.verdictText.slice(0, 100));
  console.log('checks:');
  result.checks.forEach(c => console.log('  ', c.result, '|', c.name, '|', c.detail));
  console.log('checkpoint rows:', result.checkpointRows);
  console.log('log tail:', result.log.replace(/\n/g, ' | '));

  // Zero network calls (file:// load itself is not an HTTP request).
  const httpRequests = requests.filter(u => /^https?:/.test(u));
  console.log('network requests (http/https):', httpRequests.length, httpRequests.slice(0, 5));
  console.log('all requests:', requests.length, requests.slice(0, 5));

  const verdictPass = /PASS/.test(result.kpiStatus);
  const verdictMatches = (EXPECTED === 'pass') === verdictPass;
  console.log('expected verdict:', EXPECTED, '| got:', verdictPass ? 'pass' : 'fail', '| match:', verdictMatches);
  console.log('zero network:', httpRequests.length === 0);

  // Executive report export: click and confirm a download fires.
  const client = await page.createCDPSession();
  const downloadDir = path.resolve(__dirname, 'test_downloads');
  fs.mkdirSync(downloadDir, { recursive: true });
  await client.send('Page.setDownloadBehavior', { behavior: 'allow', downloadPath: downloadDir });
  await page.click('#report-btn');
  await new Promise(r => setTimeout(r, 1500));
  const downloaded = fs.readdirSync(downloadDir).filter(f => f.endsWith('.html'));
  console.log('report downloaded:', downloaded);
  if (downloaded.length) {
    const report = fs.readFileSync(path.join(downloadDir, downloaded[0]), 'utf8');
    console.log('report size:', report.length, '| contains verdict:', /BUNDLE VERIFIED|BUNDLE NOT VERIFIED/.test(report));
    fs.unlinkSync(path.join(downloadDir, downloaded[0]));
  }

  await browser.close();
  const ok = verdictMatches && httpRequests.length === 0 && sanity.hasCryptoSubtle;
  console.log(ok ? 'BROWSER TEST: PASS' : 'BROWSER TEST: FAIL');
  process.exit(ok ? 0 : 1);
})().catch(e => { console.error('BROWSER TEST ERROR:', e); process.exit(1); });
