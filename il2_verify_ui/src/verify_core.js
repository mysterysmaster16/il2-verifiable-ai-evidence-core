// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

// IL2 browser verifier core — mirrors il2_auditor.py --replay (cold).
// Zero network: all inputs come from the dropped bundle. The caller
// injects sha256 (async, bytes -> bytes) and ed25519Verify
// (pubkey32, msg, sig64 -> bool) so the same core runs in Node tests
// (Node crypto + tweetnacl) and in the browser (Web Crypto + bundled
// tweetnacl). Works as a Node module and as a browser global.
(function (root) {
  'use strict';

  // ---------- canonical JSON (Python json.dumps compatible) ----------
  // Python: json.dumps(obj, sort_keys=True, separators=(',', ':'),
  // ensure_ascii=True) + '\n', with floats rounded to 6 decimals first
  // (_round_floats in il2_fleet.py). Keys sort by Unicode code point.
  //
  // Int/float distinction: Python's json keeps `1` an int and `1.0` a
  // float, and dumps them as "1" vs "1.0". JS JSON.parse collapses both
  // to a number, so the bundle is parsed with parseJSON below, which
  // wraps float tokens in a Float object. Plain numbers are ints.
  function Float(v) { this.value = v; }
  Float.prototype.valueOf = function () { return this.value; };
  Float.prototype.toString = function () { return pyFloatStr(this.value); };

  // Minimal JSON parser that preserves the int/float distinction.
  // Returns the same structure as JSON.parse, except float tokens
  // (containing '.' or 'e'/'E') become Float objects.
  function parseJSON(text) {
    var i = 0, n = text.length;
    function err(msg) { throw new SyntaxError('JSON parse error at ' + i + ': ' + msg); }
    function skipWs() { while (i < n && (text[i] === ' ' || text[i] === '\t' || text[i] === '\n' || text[i] === '\r')) i++; }
    function parseValue() {
      skipWs();
      if (i >= n) err('unexpected end');
      var c = text[i];
      if (c === '{') return parseObject();
      if (c === '[') return parseArray();
      if (c === '"') return parseString();
      if (c === 't') { if (text.substr(i, 4) === 'true') { i += 4; return true; } err('bad literal'); }
      if (c === 'f') { if (text.substr(i, 5) === 'false') { i += 5; return false; } err('bad literal'); }
      if (c === 'n') { if (text.substr(i, 4) === 'null') { i += 4; return null; } err('bad literal'); }
      if (c === '-' || (c >= '0' && c <= '9')) return parseNumber();
      err('unexpected character ' + c);
    }
    function parseObject() {
      i++; // {
      var obj = {};
      skipWs();
      if (text[i] === '}') { i++; return obj; }
      while (true) {
        skipWs();
        var key = parseString();
        skipWs();
        if (text[i] !== ':') err('expected :');
        i++;
        obj[key] = parseValue();
        skipWs();
        if (text[i] === ',') { i++; continue; }
        if (text[i] === '}') { i++; return obj; }
        err('expected , or }');
      }
    }
    function parseArray() {
      i++; // [
      var arr = [];
      skipWs();
      if (text[i] === ']') { i++; return arr; }
      while (true) {
        arr.push(parseValue());
        skipWs();
        if (text[i] === ',') { i++; continue; }
        if (text[i] === ']') { i++; return arr; }
        err('expected , or ]');
      }
    }
    function parseString() {
      i++; // "
      var out = '';
      while (i < n) {
        var c = text[i++];
        if (c === '"') return out;
        if (c === '\\') {
          var e = text[i++];
          if (e === '"') out += '"';
          else if (e === '\\') out += '\\';
          else if (e === '/') out += '/';
          else if (e === 'b') out += '\b';
          else if (e === 'f') out += '\f';
          else if (e === 'n') out += '\n';
          else if (e === 'r') out += '\r';
          else if (e === 't') out += '\t';
          else if (e === 'u') {
            var hex = text.substr(i, 4);
            i += 4;
            var code = parseInt(hex, 16);
            out += String.fromCharCode(code);
          } else err('bad escape');
        } else {
          out += c;
        }
      }
      err('unterminated string');
    }
    function parseNumber() {
      var start = i;
      if (text[i] === '-') i++;
      while (i < n && text[i] >= '0' && text[i] <= '9') i++;
      var isFloat = false;
      if (text[i] === '.') {
        isFloat = true;
        i++;
        while (i < n && text[i] >= '0' && text[i] <= '9') i++;
      }
      if (text[i] === 'e' || text[i] === 'E') {
        isFloat = true;
        i++;
        if (text[i] === '+' || text[i] === '-') i++;
        while (i < n && text[i] >= '0' && text[i] <= '9') i++;
      }
      var v = Number(text.slice(start, i));
      return isFloat ? new Float(v) : v;
    }
    var result = parseValue();
    skipWs();
    if (i !== n) err('trailing characters');
    return result;
  }

  function pyFloatStr(x) {
    // Round to 6 decimals (Python round-half-even; Math.round is
    // half-up — identical for the values in real bundles).
    var r = Math.round(x * 1e6) / 1e6;
    if (r === 0) r = 0; // normalise -0
    if (Number.isInteger(r)) return String(r) + '.0'; // Python: 0.0, 1.0
    var s = String(r);
    // Python repr uses exponent form for very small/large floats;
    // JS String() uses fixed form up to 1e21. Normalise the exponent
    // to Python's form (sign + at least two digits) when present.
    if (s.indexOf('e') !== -1 || s.indexOf('E') !== -1) {
      var m = /^(-?)(\d+(?:\.\d+)?)[eE]([+-]?)(\d+)$/.exec(s);
      if (m) {
        var exp = m[4];
        if (exp.length < 2) exp = '0' + exp;
        var sign = m[3] === '-' ? '-' : '+';
        s = m[1] + m[2] + 'e' + sign + exp;
      }
    }
    return s;
  }

  function escapeStr(s) {
    // Python ensure_ascii: escape ", \, control chars, and anything
    // outside 0x20-0x7E. Astral chars become surrogate pairs, which
    // JS UTF-16 code units reproduce exactly.
    var out = '"';
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c === 0x22) out += '\\"';
      else if (c === 0x5c) out += '\\\\';
      else if (c === 0x0a) out += '\\n';
      else if (c === 0x0d) out += '\\r';
      else if (c === 0x09) out += '\\t';
      else if (c === 0x08) out += '\\b';
      else if (c === 0x0c) out += '\\f';
      else if (c < 0x20 || c > 0x7e) {
        out += '\\u' + ('0000' + c.toString(16)).slice(-4);
      } else {
        out += s[i];
      }
    }
    return out + '"';
  }

  function canonicalJSON(v) {
    if (v === null) return 'null';
    if (v === true) return 'true';
    if (v === false) return 'false';
    if (v instanceof Float) return pyFloatStr(v.value);
    if (typeof v === 'number') {
      if (!isFinite(v)) throw new Error('non-finite number in canonical JSON');
      return String(v); // plain numbers are JSON ints
    }
    if (typeof v === 'string') return escapeStr(v);
    if (Array.isArray(v)) {
      var parts = [];
      for (var i = 0; i < v.length; i++) parts.push(canonicalJSON(v[i]));
      return '[' + parts.join(',') + ']';
    }
    if (typeof v === 'object') {
      var keys = Object.keys(v).sort(function (a, b) {
        // code-point order (Python str sort); JS default sort is
        // UTF-16 code-unit order, identical for the ASCII keys here.
        return a < b ? -1 : (a > b ? 1 : 0);
      });
      var out = [];
      for (var j = 0; j < keys.length; j++) {
        out.push(escapeStr(keys[j]) + ':' + canonicalJSON(v[keys[j]]));
      }
      return '{' + out.join(',') + '}';
    }
    throw new Error('unencodable value in canonical JSON: ' + typeof v);
  }

  function canonicalBytes(v) {
    var s = canonicalJSON(v) + '\n';
    return new TextEncoder().encode(s);
  }

  // ---------- bytes helpers ----------
  function b64ToBytes(s) {
    // Standard base64 (with padding). Works in Node and browser.
    if (typeof Buffer !== 'undefined') {
      return new Uint8Array(Buffer.from(s, 'base64'));
    }
    var bin = atob(s);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function hexToBytes(s) {
    var out = new Uint8Array(s.length / 2);
    for (var i = 0; i < out.length; i++) {
      out[i] = parseInt(s.substr(i * 2, 2), 16);
    }
    return out;
  }

  function bytesToHex(b) {
    var out = '';
    for (var i = 0; i < b.length; i++) {
      out += ('0' + b[i].toString(16)).slice(-2);
    }
    return out;
  }

  function bytesEqual(a, b) {
    if (a.length !== b.length) return false;
    for (var i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
    return true;
  }

  function concatBytes(parts) {
    var len = 0;
    for (var i = 0; i < parts.length; i++) len += parts[i].length;
    var out = new Uint8Array(len);
    var off = 0;
    for (var j = 0; j < parts.length; j++) {
      out.set(parts[j], off);
      off += parts[j].length;
    }
    return out;
  }

  // ---------- RFC 6962 Merkle (il2_fleet.py) ----------
  var EMPTY_HASH = null; // computed lazily (SHA-256 of empty)

  async function sha256Empty(sha256) {
    if (!EMPTY_HASH) EMPTY_HASH = await sha256(new Uint8Array(0));
    return EMPTY_HASH;
  }

  async function leafHash(sha256, data) {
    return sha256(concatBytes([new Uint8Array([0]), data]));
  }

  async function nodeHash(sha256, left, right) {
    return sha256(concatBytes([new Uint8Array([1]), left, right]));
  }

  function largestPow2LessThan(n) {
    return 1 << (Math.floor(Math.log2(n - 1)));
  }

  async function merkleRoot(sha256, leafHashes) {
    var n = leafHashes.length;
    if (n === 0) return sha256Empty(sha256);
    if (n === 1) return leafHashes[0];
    var k = largestPow2LessThan(n);
    var l = await merkleRoot(sha256, leafHashes.slice(0, k));
    var r = await merkleRoot(sha256, leafHashes.slice(k));
    return nodeHash(sha256, l, r);
  }

  async function inclusionRoot(sha256, leafH, index, n, proof) {
    if (n === 1) {
      if (proof.length !== 0) throw new Error('non-empty audit path for a 1-leaf tree');
      return leafH;
    }
    var k = largestPow2LessThan(n);
    if (index < k) {
      var sub = await inclusionRoot(sha256, leafH, index, k, proof.slice(0, -1));
      return nodeHash(sha256, sub, proof[proof.length - 1]);
    }
    var sub2 = await inclusionRoot(sha256, leafH, index - k, n - k, proof.slice(0, -1));
    return nodeHash(sha256, proof[proof.length - 1], sub2);
  }

  async function verifyInclusion(sha256, leafH, index, n, proof, root) {
    if (n <= 0 || index < 0 || index >= n) return false;
    try {
      var got = await inclusionRoot(sha256, leafH, index, n, proof);
      return bytesEqual(got, root);
    } catch (e) {
      return false;
    }
  }

  // ---------- key lifecycle (audit_key_lifecycle, il2_auditor.py) ----------
  // A KEY_ROTATION leaf carries: seq, event, key_id, retiring_key_sha256,
  // incoming_key_sha256, incoming_public_key_b64, authorization_signature_b64.
  // A valid rotation appends (seq, incoming_pubkey) to transitions.
  // The key in force at leaf_count n is the last transition with seq < n,
  // else the initial key.
  function keyAt(transitions, leafCount, initialPubkey) {
    var key = initialPubkey;
    for (var i = 0; i < transitions.length; i++) {
      if (transitions[i].seq < leafCount) key = transitions[i].pub;
      else break;
    }
    return key;
  }

  async function buildTransitions(leaves, initialPubkey, ed25519Verify, sha256) {
    // Returns {transitions, failures, rotationSeqs, revocationSeqs}.
    // Mirrors audit_key_lifecycle's rotation validation, minus the
    // revocation bookkeeping the viewer does not need for the verdict.
    // Deterministic order: the key schedule is a function of leaf seq,
    // not array position. Sort a copy by seq (leaves without a numeric
    // seq fall back to array position, mirroring the Python auditor's
    // _leaf_seq) so shuffled input yields the same transitions as
    // sorted input. The bundle integrity step still pins leaf order
    // via the Merkle root — this sort only normalises the schedule.
    // NOTE: verifyBundle rejects out-of-order leaves before calling
    // this function (the `sequence` step, fail-closed, matching the
    // Python auditor), so in a full bundle verification this sort
    // only ever sees already-ordered input. It stays as defense in
    // depth for direct callers of buildTransitions (U05–U07 cover it).
    var ordered = leaves.map(function (leaf, idx) {
      return { leaf: leaf, seq: (leaf && typeof leaf.seq === 'number') ? leaf.seq : idx };
    });
    ordered.sort(function (a, b) { return a.seq - b.seq; });
    var failures = [];
    var transitions = [];
    var rotationSeqs = [];
    var revocationSeqs = [];
    var revokedFps = new Set();
    var active = initialPubkey;
    function sha256Hex(b) {
      return sha256(b).then(function (h) { return bytesToHex(h); });
    }
    var activeFp = await sha256Hex(active);
    for (var i = 0; i < ordered.length; i++) {
      var leaf = ordered[i].leaf;
      var seq = leaf.seq;
      var event = leaf.event;
      if (event === 'KEY_ROTATION') {
        rotationSeqs.push(seq);
        var keyId = leaf.key_id;
        var retiring = leaf.retiring_key_sha256;
        var incoming = leaf.incoming_key_sha256;
        var incB64 = leaf.incoming_public_key_b64;
        var authB64 = leaf.authorization_signature_b64;
        var valid = true;
        if (typeof keyId !== 'string' || !keyId) { failures.push('rotation leaf ' + seq + ': key_id missing'); valid = false; }
        if (typeof incoming !== 'string' || !/^[0-9a-f]{64}$/.test(incoming)) { failures.push('rotation leaf ' + seq + ': incoming_key_sha256 is not 64 hex'); valid = false; }
        var incPub = null;
        if (typeof incB64 !== 'string') { failures.push('rotation leaf ' + seq + ': incoming_public_key_b64 missing'); valid = false; }
        else {
          try {
            incPub = b64ToBytes(incB64);
            if (incPub.length !== 32) { failures.push('rotation leaf ' + seq + ': incoming pubkey is not 32 bytes'); incPub = null; valid = false; }
          } catch (e) { failures.push('rotation leaf ' + seq + ': incoming_public_key_b64 undecodable'); valid = false; }
        }
        if (incPub) {
          var incFp = bytesToHex(await sha256(incPub));
          if (incFp !== incoming) { failures.push('rotation leaf ' + seq + ': incoming_key_sha256 does not match incoming_public_key_b64'); valid = false; }
        }
        if (retiring !== activeFp) { failures.push('rotation leaf ' + seq + ': retiring_key_sha256 does not match the active key (UNAUTHORIZED_KEY_SIGNING)'); valid = false; }
        if (typeof retiring === 'string' && revokedFps.has(retiring)) { failures.push('rotation leaf ' + seq + ': retiring key was revoked; a revoked key cannot rotate'); valid = false; }
        if (valid) {
          var stmt = { key_id: keyId, retiring_key_sha256: retiring, incoming_key_sha256: incoming, incoming_public_key_b64: incB64 };
          if ('algorithm_id' in leaf) stmt.algorithm_id = leaf.algorithm_id;
          var auth = null;
          try { auth = (typeof authB64 === 'string') ? b64ToBytes(authB64) : null; } catch (e) { auth = null; }
          var ok = false;
          if (auth && active) {
            try { ok = ed25519Verify(active, canonicalBytes(stmt), auth); } catch (e) { ok = false; }
          }
          if (!auth || !ok) { failures.push('rotation leaf ' + seq + ': authorization signature does not verify under the retiring key'); valid = false; }
        }
        if (valid) {
          transitions.push({ seq: seq, pub: incPub });
          active = incPub;
          activeFp = incoming;
        }
      } else if (event === 'KEY_REVOCATION') {
        revocationSeqs.push(seq);
        var compFp = leaf.compromised_key_sha256;
        if (typeof compFp === 'string' && /^[0-9a-f]{64}$/.test(compFp)) {
          revokedFps.add(compFp);
          // Mirror the Python auditor: revoking the ACTIVE key appends
          // a (seq, null) transition, so keyAt() returns null after it
          // and the viewer reports checkpoints cut after the revocation
          // as "signed after the active key was revoked". Without the
          // entry, keyAt() kept returning the revoked key and that
          // branch of verifyBundle was dead.
          if (compFp === activeFp) { transitions.push({ seq: seq, pub: null }); active = null; activeFp = null; }
        }
      }
    }
    return { transitions: transitions, failures: failures, rotationSeqs: rotationSeqs, revocationSeqs: revocationSeqs };
  }

  // Rebuild the witness payload the sidecar signed, from the
  // checkpoint head plus the TSA receipts (il2_auditor.py
  // build_witness_payload). The payload is what the node signed and
  // what the witnesses witnessed — not the Merkle root alone.
  function buildWitnessPayload(head, checkpointSeq, tsaTokens, previousWitnessHash) {
    var token = (head && head.timestamp_token) || {};
    var rootHex = '';
    try { rootHex = bytesToHex(b64ToBytes(head.root || '')); } catch (e) { rootHex = ''; }
    return {
      node_id: head ? head.node_id : null,
      checkpoint_seq: checkpointSeq,
      leaf_count: head ? head.leaf_count : 0,
      merkle_root_hex: rootHex,
      tsa_gen_time: (token && typeof token.gen_time === 'number') ? token.gen_time : 0,
      tsa_tokens: tsaTokens || [],
      previous_witness_hash: (previousWitnessHash === undefined) ? null : previousWitnessHash,
      algorithm_id: (head && head.algorithm_id) || 'ed25519'
    };
  }

  // ---------- main verification ----------
  // pkg: the parsed export JSON. opts: {sha256, ed25519Verify, failures}
  // Returns a result object with a step per spec section.
  async function verifyBundle(pkg, opts) {
    var sha256 = opts.sha256;
    var ed25519Verify = opts.ed25519Verify;
    var result = {
      verdict: 'fail',
      steps: {},
      summary: {},
      failures: []
    };
    function fail(step, msg) {
      result.steps[step] = result.steps[step] || { status: 'fail', failures: [] };
      result.steps[step].status = 'fail';
      result.steps[step].failures.push(msg);
      result.failures.push(step + ': ' + msg);
    }
    function pass(step, detail) {
      result.steps[step] = result.steps[step] || { status: 'pass', failures: [], detail: {} };
      if (detail) Object.assign(result.steps[step].detail, detail);
    }

    // ---- Step 0: parse / required sections ----
    var step0 = 'bundle';
    if (!pkg || typeof pkg !== 'object') { fail(step0, 'bundle unreadable: not a JSON object'); return result; }
    var checkpoints = pkg.checkpoints;
    var leaves = pkg.leaves;
    var genesis = pkg.genesis;
    if (!Array.isArray(checkpoints) || checkpoints.length === 0) { fail(step0, 'bundle unreadable: checkpoints missing or empty'); return result; }
    if (!Array.isArray(leaves)) { fail(step0, 'bundle unreadable: leaves missing'); return result; }
    if (!genesis || typeof genesis !== 'object') { fail(step0, 'bundle unreadable: genesis manifest missing (the viewer never asserts one)'); return result; }
    var initialPubB64 = pkg.initial_checkpoint_pubkey_b64;
    if (typeof initialPubB64 !== 'string') { fail(step0, 'bundle unreadable: initial_checkpoint_pubkey_b64 missing'); return result; }
    var initialPubkey;
    try { initialPubkey = b64ToBytes(initialPubB64); } catch (e) { fail(step0, 'bundle unreadable: initial checkpoint pubkey undecodable'); return result; }
    if (initialPubkey.length !== 32) { fail(step0, 'bundle unreadable: initial checkpoint pubkey is not 32 bytes'); return result; }
    pass(step0, { checkpoints: checkpoints.length, leaves: leaves.length, node: pkg.node_id || '' });

    // ---- Step 0b: sequence order (package contract) ----
    // Canonical sequence order is part of the package contract: the
    // leaves array as given must be in strictly increasing seq order.
    // This runs BEFORE any sorting, BEFORE the Merkle-root/integrity
    // work, and BEFORE buildTransitions is called. The Merkle root
    // pins the recorded order — silently reordering the leaves before
    // hashing would destroy that evidence (a reordered package would
    // verify as if it were canonical), so out-of-order, duplicate, or
    // backward leaves fail closed here, matching the Python auditor
    // (il2_auditor.py load_audit_package), which refuses shuffled
    // packages at load. A leaf without a numeric seq uses its array
    // position as its effective seq (same fallback as buildTransitions
    // / Python _leaf_seq).
    var stepSeq = 'sequence';
    var prevSeq = -Infinity;
    var seqFail = null;
    for (var si = 0; si < leaves.length; si++) {
      var lf = leaves[si];
      var eseq = (lf && typeof lf.seq === 'number') ? lf.seq : si;
      if (!(eseq > prevSeq)) {
        seqFail = 'leaves are not in ascending sequence order: leaf at position ' + si + ' has seq ' + eseq + ', previous effective seq ' + prevSeq;
        break;
      }
      prevSeq = eseq;
    }
    if (seqFail) { fail(stepSeq, seqFail); return result; }
    pass(stepSeq, { leaves: leaves.length });

    // ---- Step 1: bundle integrity ----
    var step1 = 'integrity';
    // Leaf hashes.
    var leafHashes = [];
    try {
      for (var li = 0; li < leaves.length; li++) {
        leafHashes.push(await leafHash(sha256, canonicalBytes(leaves[li])));
      }
    } catch (e) { fail(step1, 'leaf hashing failed: ' + e.message); return result; }
    // Root recomputation + sequence continuity.
    var rootOk = true;
    var prevLeafCount = 0;
    for (var ci = 0; ci < checkpoints.length; ci++) {
      var cp = checkpoints[ci];
      var lc = cp.leaf_count;
      if (typeof lc !== 'number' || lc < 0 || lc > leaves.length) {
        fail(step1, 'checkpoint ' + ci + ': leaf_count out of range (' + lc + ')'); rootOk = false; continue;
      }
      if (lc < prevLeafCount) { fail(step1, 'checkpoint ' + ci + ': leaf_count went backwards'); rootOk = false; }
      prevLeafCount = lc;
      var root;
      try { root = await merkleRoot(sha256, leafHashes.slice(0, lc)); }
      catch (e) { fail(step1, 'checkpoint ' + ci + ': root recomputation failed'); rootOk = false; continue; }
      var claimed;
      try { claimed = b64ToBytes(cp.root); } catch (e) { fail(step1, 'checkpoint ' + ci + ': root undecodable'); rootOk = false; continue; }
      if (!bytesEqual(root, claimed)) {
        fail(step1, 'checkpoint ' + ci + ' (leaf_count ' + lc + '): recomputed root does not match the signed head');
        rootOk = false;
      }
    }
    if (rootOk) pass(step1, { rootsVerified: checkpoints.length });
    // Key lifecycle + checkpoint signatures.
    var lcRes = await buildTransitions(leaves, initialPubkey, ed25519Verify, sha256);
    var sigFailures = [];
    for (var cj = 0; cj < checkpoints.length; cj++) {
      var cpj = checkpoints[cj];
      var n = cpj.leaf_count;
      if (typeof n !== 'number') continue;
      var key = keyAt(lcRes.transitions, n, initialPubkey);
      if (!key) {
        sigFailures.push('checkpoint ' + cj + ': signed after the active key was revoked with no re-key');
        continue;
      }
      var sig = null;
      try { sig = b64ToBytes(cpj.signature_b64 || ''); } catch (e) { sig = null; }
      if (!sig || sig.length !== 64) { sigFailures.push('checkpoint ' + cj + ': signature missing or wrong length'); continue; }
      var msg;
      try {
        var head = {};
        for (var k in cpj) if (k !== 'signature_b64') head[k] = cpj[k];
        msg = canonicalBytes(head);
      } catch (e) { sigFailures.push('checkpoint ' + cj + ': head canonicalisation failed'); continue; }
      var ok = false;
      try { ok = ed25519Verify(key, msg, sig); } catch (e) { ok = false; }
      if (!ok) sigFailures.push('checkpoint ' + cj + ': signature invalid under the key in force at its leaf count');
    }
    // A checkpoint that verifies under NO key in force is the D1
    // key-break pattern: fail epoch_trust/key_lifecycle as a break in
    // provable trust continuity, not a software bug.
    var keyFailures = lcRes.failures.concat(sigFailures);
    if (keyFailures.length > 0) {
      for (var kf = 0; kf < keyFailures.length; kf++) fail('key_lifecycle', keyFailures[kf]);
      fail('epoch_trust', 'checkpoint signature(s) do not verify under the key in force — break in provable trust continuity');
    } else {
      pass('key_lifecycle', { rotations: lcRes.rotationSeqs, revocations: lcRes.revocationSeqs });
      pass('epoch_trust', { checkpoints: checkpoints.length });
    }
    if (rootOk && keyFailures.length === 0) pass(step1, { rootsVerified: checkpoints.length, signaturesVerified: checkpoints.length });
    result.summary.leaves = leaves.length;
    result.summary.checkpoints = checkpoints.length;
    result.summary.rotations = lcRes.rotationSeqs;

    // ---- Step 2: witness receipts ----
    var step2 = 'witness';
    var receipts = pkg.witness_receipts || {};
    var entries = pkg.witness_entries || {};
    var s3Objects = pkg.witness_s3_objects || {};
    var witnessDetail = { rekorVerified: 0, s3Verified: 0, unwitnessed: [], bySeq: {} };
    var witnessFailures = [];
    for (var si = 0; si < checkpoints.length; si++) {
      var seq = si + 1; // receipts are keyed by 1-based checkpoint seq
      var rec = receipts[String(seq)] || receipts[seq];
      if (!rec) { witnessDetail.unwitnessed.push(seq); continue; }
      // Empty skeleton: enqueued, nothing published. There is
      // nothing to fetch, so skip verification for this seq and
      // disclose it as unwitnessed (auditor rule).
      if (rec.receipts && typeof rec.receipts === 'object'
          && Object.keys(rec.receipts).length === 0
          && !(rec.successful_witnesses && rec.successful_witnesses.length)) {
        witnessDetail.unwitnessed.push(seq);
        continue;
      }
      var perSeq = { seq: seq, backends: {} };
      // Quorum.
      var required = (typeof rec.required_witnesses === 'number') ? rec.required_witnesses : 1;
      var successful = Array.isArray(rec.successful_witnesses) ? rec.successful_witnesses : [];
      if (successful.length < required) {
        witnessFailures.push('checkpoint seq ' + seq + ': witness quorum not met (' + successful.length + ' of ' + required + ')');
        witnessDetail.unwitnessed.push(seq);
      }
      // Previous-witness-hash chain (auditor rule): the link must be
      // null (first) or the hash of an EARLIER published artifact.
      // Membership in the published set, not strict adjacency — the
      // outbox drains asynchronously, so a later checkpoint can
      // publish before an earlier one.
      if (si > 0 && rec.previous_witness_hash !== null && rec.previous_witness_hash !== undefined) {
        var earlierHashes = {};
        for (var ei = 1; ei < seq; ei++) {
          var er = receipts[String(ei)] || receipts[ei];
          if (er && typeof er.witness_hash === 'string') earlierHashes[er.witness_hash] = true;
        }
        if (!earlierHashes[rec.previous_witness_hash]) {
          witnessFailures.push('checkpoint seq ' + seq + ': previous_witness_hash ' + String(rec.previous_witness_hash).slice(0, 16) + '... is not the hash of any earlier published artifact');
        }
      }
      var backs = rec.receipts || {};
      var cpRootHex = null;
      try { cpRootHex = bytesToHex(b64ToBytes(checkpoints[si].root)); } catch (e) { cpRootHex = null; }
      // Rekor.
      if (backs.rekor) {
        var rr = backs.rekor;
        var rDetail = { backend: 'rekor' };
        var entry = entries[rr.entry_uuid];
        if (!entry) {
          witnessFailures.push('checkpoint seq ' + seq + ': witness entry absent from bundle (Rekor entry_uuid ' + String(rr.entry_uuid).slice(0, 16) + '…)');
        } else {
          // GET by UUID returns a map {uuid: entry}; unwrap it to the entry.
          // (An entry stored directly is also fine — the unwrap is a no-op
          // then.) Mirrors il2_auditor.py _verify_rekor_receipt exactly.
          if (entry && typeof entry === 'object' && !Array.isArray(entry) &&
              typeof entry[rr.entry_uuid] === 'object' && entry[rr.entry_uuid] !== null) {
            entry = entry[rr.entry_uuid];
          }
          rDetail.logIndex = entry.logIndex;
          var bodyBytes = null;
          try { bodyBytes = b64ToBytes(entry.body); } catch (e) { bodyBytes = null; }
          if (!bodyBytes) {
            witnessFailures.push('checkpoint seq ' + seq + ': Rekor entry body undecodable');
          } else {
            // payloadHash == witness_hash.
            var payloadHash = null;
            try {
              var bodyJson = JSON.parse(new TextDecoder().decode(bodyBytes));
              payloadHash = bodyJson && bodyJson.spec && bodyJson.spec.payloadHash && bodyJson.spec.payloadHash.value;
            } catch (e) { payloadHash = null; }
            if (payloadHash !== rr.witness_hash) {
              witnessFailures.push('checkpoint seq ' + seq + ': Rekor entry payloadHash does not equal the receipt witness_hash');
            }
            // Inclusion proof: leaf = SHA256(0x00 || body_bytes).
            var proof = (entry.verification || {}).inclusionProof;
            if (!proof || typeof proof !== 'object') {
              witnessFailures.push('checkpoint seq ' + seq + ': Rekor entry has no verification.inclusionProof');
            } else {
              var leafH = await leafHash(sha256, bodyBytes);
              var rootH = null, treeSize = proof.treeSize, proofIndex = proof.logIndex;
              var hashes = [];
              try {
                rootH = hexToBytes(proof.rootHash);
                for (var hi = 0; hi < proof.hashes.length; hi++) hashes.push(hexToBytes(proof.hashes[hi]));
              } catch (e) { rootH = null; }
              if (!rootH || typeof treeSize !== 'number' || typeof proofIndex !== 'number') {
                witnessFailures.push('checkpoint seq ' + seq + ': Rekor inclusionProof is malformed');
              } else {
                rDetail.treeSize = treeSize;
                rDetail.proofLogIndex = proofIndex;
                rDetail.rootHash = proof.rootHash;
                // The proof's logIndex is the leaf's position in the
                // CURRENT tree; the entry's logIndex is global across
                // shards. The entry-vs-receipt logIndex check ties the
                // receipt to the entry.
                if (entry.logIndex !== rr.log_index) {
                  witnessFailures.push('checkpoint seq ' + seq + ': Rekor entry logIndex does not match the receipt log_index');
                }
                var incOk = await verifyInclusion(sha256, leafH, proofIndex, treeSize, hashes, rootH);
                if (!incOk) {
                  witnessFailures.push('checkpoint seq ' + seq + ': Rekor inclusion proof does not verify the RFC 6962 leaf into the log root at index ' + proofIndex);
                } else {
                  rDetail.inclusionProof = 'verified';
                  witnessDetail.rekorVerified++;
                }
                // STH signature is ECDSA, not Ed25519: honestly
                // "not verified", the same label the Python auditor uses.
                rDetail.sthSignature = 'not verified (ECDSA, not Ed25519)';
              }
            }
          }
        }
        perSeq.backends.rekor = rDetail;
      }
      // S3 (verified from bundle records only — no live fetch).
      if (backs.s3) {
        var sr = backs.s3;
        var sDetail = { backend: 's3', bucket: sr.bucket, key: sr.key, witnessHash: sr.witness_hash };
        var objB64 = s3Objects[sr.object_url];
        if (typeof objB64 !== 'string') {
          witnessFailures.push('checkpoint seq ' + seq + ': S3 witness object absent from bundle (' + String(sr.object_url) + ')');
        } else {
          var objBytes = null;
          try { objBytes = b64ToBytes(objB64); } catch (e) { objBytes = null; }
          if (!objBytes) {
            witnessFailures.push('checkpoint seq ' + seq + ': S3 witness object undecodable');
          } else {
            var objHash = bytesToHex(await sha256(objBytes));
            if (objHash !== sr.witness_hash) {
              witnessFailures.push('checkpoint seq ' + seq + ': S3 object SHA-256 does not equal the receipt witness_hash');
            }
            var art = null;
            try { art = JSON.parse(new TextDecoder().decode(objBytes)); } catch (e) { art = null; }
            if (!art || typeof art !== 'object' || !art.payload) {
              witnessFailures.push('checkpoint seq ' + seq + ': S3 witness object has no artifact payload');
            } else {
              if (art.payload.merkle_root_hex !== cpRootHex) {
                witnessFailures.push('checkpoint seq ' + seq + ': S3 artifact merkle_root_hex does not equal the checkpoint root');
              }
              if (art.payload.checkpoint_seq !== seq) {
                witnessFailures.push('checkpoint seq ' + seq + ': S3 artifact checkpoint_seq does not match');
              }
              // The artifact's payload must be exactly the rebuilt
              // witness payload (canonical bytes equal — including the
              // chain link), the same check the Python auditor makes.
              var tsaTokensBySeq = pkg.tsa_tokens_by_seq || pkg.super_tsa_tokens_by_seq || {};
              var tokens = tsaTokensBySeq[String(seq)] || tsaTokensBySeq[seq] || null;
              var rebuilt = buildWitnessPayload(checkpoints[si], seq, tokens, rec.previous_witness_hash);
              try {
                if (canonicalJSON(art.payload) !== canonicalJSON(rebuilt)) {
                  witnessFailures.push('checkpoint seq ' + seq + ': S3 witness artifact payload does not match the rebuilt witness payload');
                }
              } catch (e) {
                witnessFailures.push('checkpoint seq ' + seq + ': S3 witness artifact payload canonicalisation failed');
              }
              // Artifact signature over canonical payload bytes.
              if (art.signature_b64 && art.pubkey_b64) {
                var apub = null, asig = null;
                try { apub = b64ToBytes(art.pubkey_b64); asig = b64ToBytes(art.signature_b64); } catch (e) { apub = null; asig = null; }
                if (apub && asig && apub.length === 32 && asig.length === 64) {
                  var aOk = false;
                  try { aOk = ed25519Verify(apub, canonicalBytes(art.payload), asig); } catch (e) { aOk = false; }
                  if (!aOk) witnessFailures.push('checkpoint seq ' + seq + ': S3 artifact signature does not verify over the payload');
                  else sDetail.artifactSignature = 'verified';
                }
              }
              sDetail.objectSha256 = objHash;
              witnessDetail.s3Verified++;
            }
          }
        }
        // The receipt carries no VersionId in this export shape; the
        // object-lock config record is reported when the bundle has one.
        perSeq.backends.s3 = sDetail;
      }
      witnessDetail.bySeq[seq] = perSeq;
    }
    if (witnessFailures.length > 0) {
      for (var wf = 0; wf < witnessFailures.length; wf++) fail(step2, witnessFailures[wf]);
    } else {
      pass(step2, witnessDetail);
    }
    result.summary.witness = witnessDetail;
    result.summary.unwitnessed = witnessDetail.unwitnessed;

    // ---- Step 3: policy pack in force ----
    var step3 = 'policy';
    var pack = pkg.pack || null;
    var genesisOps = {};
    try {
      var gops = genesis.operator_pubkeys_b64 || genesis.operator_pubkeys || {};
      for (var gk in gops) genesisOps[gk] = true;
    } catch (e) { genesisOps = {}; }
    var packDetail = { packs: [] };
    var policyFailures = [];
    if (pack && typeof pack === 'object') {
      var pOps = pack.operator_pubkeys_b64 || pack.operator_pubkeys || null;
      var match = null;
      if (pOps && typeof pOps === 'object') {
        var pKeys = Object.keys(pOps);
        var gKeys = Object.keys(genesisOps);
        match = pKeys.length === gKeys.length && pKeys.every(function (k) { return genesisOps[k]; });
        if (!match) policyFailures.push('active pack operator set does not equal the genesis operator set');
      }
      packDetail.packs.push({ id: pack.pack_id || pack.id || 'pack', version: pack.version || '', operatorMatch: match });
    }
    var hist = pkg.policy_history || pkg.jurisdiction_pack_history || [];
    if (Array.isArray(hist)) {
      for (var hpi = 0; hpi < hist.length; hpi++) {
        var h = hist[hpi];
        if (h && typeof h === 'object') packDetail.packs.push({ id: h.pack_id || h.id || '', version: h.version || '', effective: h.effective_from || h.effective || '' });
      }
    }
    if (policyFailures.length > 0) {
      for (var pf = 0; pf < policyFailures.length; pf++) fail(step3, policyFailures[pf]);
    } else {
      pass(step3, packDetail);
    }
    result.summary.policy = packDetail;

    // ---- Step 4: failures.json roll-up ----
    var step4 = 'incidents';
    var failuresDoc = opts.failures || null;
    // Pin check (OperatorFailure v1): when the package pins a
    // failures.json (failure_summary.failures_sha256), the companion
    // document is covered by the bundle's integrity rules, not
    // merely carried alongside it. The pin is the SHA-256 of the
    // exact file bytes; the loader hashes the loaded text and
    // passes it as opts.failuresSha256Hex (BOM-free UTF-8 files
    // re-encode identically, which is every file this project
    // writes). A pinned-but-absent document, a mismatched pin, or
    // a pin that cannot be verified all fail closed.
    var pin = null;
    if (pkg.failure_summary && typeof pkg.failure_summary.failures_sha256 === 'string') {
      pin = pkg.failure_summary.failures_sha256;
    }
    // A failures file that failed to parse is a diagnostic failure, never a
    // silent zero. The UI passes the parse error through opts.failuresError.
    if (pin && !/^[0-9a-f]{64}$/.test(pin)) {
      fail(step4, 'failure_summary.failures_sha256 is not 64 lowercase hex');
      result.steps[step4].detail = { present: false, malformed: true };
      result.summary.incidents = { present: false, malformed: true };
    } else if (opts.failuresError) {
      fail(step4, 'failures.json unreadable: ' + opts.failuresError);
      result.steps[step4].detail = { present: false, malformed: true };
      result.summary.incidents = { present: false, malformed: true };
    } else if (!failuresDoc) {
      if (pin) {
        fail(step4, 'failures.json pinned by the package (failures_sha256=' + pin + ') but not supplied');
        result.steps[step4].detail = { present: false, pinned: true };
        result.summary.incidents = { present: false, pinned: true };
      } else {
        pass(step4, { present: false, note: 'no failure records in this bundle' });
        result.summary.incidents = { present: false };
      }
    } else if (typeof failuresDoc !== 'object') {
      fail(step4, 'failures.json invalid: expected an object with a failures array');
      result.steps[step4].detail = { present: false, malformed: true };
      result.summary.incidents = { present: false, malformed: true };
    } else {
      var recs = Array.isArray(failuresDoc) ? failuresDoc : (failuresDoc.failures || []);
      if (!Array.isArray(recs)) {
        fail(step4, 'failures.json invalid: failures is not an array');
        result.steps[step4].detail = { present: false, malformed: true };
        result.summary.incidents = { present: false, malformed: true };
      } else {
        var bySeverity = {}, byClass = {};
        var dropped = 0, exhausted = 0;
        for (var fi = 0; fi < recs.length; fi++) {
          var r = recs[fi];
          if (!r || typeof r !== 'object') continue;
          bySeverity[r.severity || 'unknown'] = (bySeverity[r.severity || 'unknown'] || 0) + 1;
          byClass[r.class || r.failure_class || 'unknown'] = (byClass[r.class || r.failure_class || 'unknown'] || 0) + 1;
        }
        // Outbox totals: the failures.json roll-up summary is authoritative
        // when present; reconcile it against the bundle's outbox_summary
        // when both exist — a disagreement is itself a failure, and a clean
        // outbox_summary must never mask fault counts.
        var summaryCounts = null, outboxCounts = null;
        if (failuresDoc.summary && typeof failuresDoc.summary === 'object') {
          var sd = failuresDoc.summary.dropped, se = failuresDoc.summary.exhausted;
          if ((sd !== undefined && (typeof sd !== 'number' || sd < 0 || Math.floor(sd) !== sd)) ||
              (se !== undefined && (typeof se !== 'number' || se < 0 || Math.floor(se) !== se))) {
            fail(step4, 'failures.json invalid: summary dropped/exhausted must be non-negative integers');
            result.steps[step4].detail = { present: true, malformed: true, count: recs.length };
            result.summary.incidents = { present: true, count: recs.length, malformed: true };
          } else {
            summaryCounts = { dropped: sd || 0, exhausted: se || 0 };
          }
        }
        if (pkg.outbox_summary) {
          outboxCounts = { dropped: pkg.outbox_summary.dropped || 0, exhausted: pkg.outbox_summary.exhausted || 0 };
        }
        if (!result.steps[step4] || result.steps[step4].status !== 'fail') {
          dropped = summaryCounts ? summaryCounts.dropped : (outboxCounts ? outboxCounts.dropped : 0);
          exhausted = summaryCounts ? summaryCounts.exhausted : (outboxCounts ? outboxCounts.exhausted : 0);
          var incidentDetail = { present: true, count: recs.length, bySeverity: bySeverity, byClass: byClass, dropped: dropped, exhausted: exhausted, records: recs };
          if (pin && !opts.failuresSha256Hex) {
            fail(step4, 'failures.json pin cannot be verified: the loaded document was not hashed');
            result.steps[step4].detail = incidentDetail;
          } else if (pin && opts.failuresSha256Hex !== pin) {
            fail(step4, 'failures.json does not match the package pin: sha256 ' + opts.failuresSha256Hex + ' != pinned ' + pin);
            result.steps[step4].detail = incidentDetail;
          } else if (summaryCounts && outboxCounts &&
              (summaryCounts.dropped !== outboxCounts.dropped || summaryCounts.exhausted !== outboxCounts.exhausted)) {
            fail(step4, 'failures.json summary disagrees with bundle outbox_summary: failures.json dropped=' + summaryCounts.dropped + ' exhausted=' + summaryCounts.exhausted + ' vs bundle dropped=' + outboxCounts.dropped + ' exhausted=' + outboxCounts.exhausted);
            result.steps[step4].detail = incidentDetail;
          } else if (dropped > 0 || exhausted > 0) {
            fail(step4, 'fault invariant violated: dropped=' + dropped + ', exhausted=' + exhausted + ' (healthy requires dropped==0 and exhausted==0)');
            result.steps[step4].detail = incidentDetail;
          } else {
            pass(step4, incidentDetail);
          }
          result.summary.incidents = { present: true, count: recs.length, dropped: dropped, exhausted: exhausted };
        }
      }
    }

    // ---- Step 4b: OTel client-reported telemetry (trust boundary) ----
    // OTEL_SPAN / OTEL_REFUSED leaves are client-asserted telemetry,
    // recorded not gated (Step 12). They verify like any leaf for
    // integrity (Step 1); this step enforces the trust boundary the
    // Python auditor's spot check enforces: source_trust must be
    // client_asserted_untrusted, measurement_space client_asserted,
    // and containment_state / risk_score / previous_witness_hash must
    // never appear as TOP-LEVEL leaf fields (they may survive inside
    // attributes as client data — the oracle's resolution — but this
    // viewer never reads attributes.* as governor state).
    var stepOtel = 'otel';
    var otelDetail = { span: 0, refused: 0, traceSpan: 0, genaiLog: 0, leaves: [] };
    var otelFailures = [];
    function isHex64(s) {
      return typeof s === 'string' && s.length === 64 && /^[0-9a-f]{64}$/.test(s);
    }
    for (var oi = 0; oi < leaves.length; oi++) {
      var oLeaf = leaves[oi];
      if (oLeaf.event !== 'OTEL_SPAN' && oLeaf.event !== 'OTEL_REFUSED') continue;
      var oSeq = (typeof oLeaf.seq === 'number') ? oLeaf.seq : oi;
      if (oLeaf.event === 'OTEL_REFUSED') {
        otelDetail.refused++;
        if (oLeaf.decision !== 'OTEL_REFUSED') otelFailures.push('leaf ' + oSeq + ': OTEL_REFUSED decision is not OTEL_REFUSED');
        if (oLeaf.source_trust !== 'client_asserted_untrusted') otelFailures.push('leaf ' + oSeq + ': OTEL_REFUSED source_trust is not client_asserted_untrusted');
        if (oLeaf.measurement_space !== 'client_asserted') otelFailures.push('leaf ' + oSeq + ': OTEL_REFUSED measurement_space is not client_asserted');
        if (typeof oLeaf.reason !== 'string' || !oLeaf.reason) otelFailures.push('leaf ' + oSeq + ': OTEL_REFUSED reason missing or empty');
        continue;
      }
      otelDetail.span++;
      if (oLeaf.signal_kind === 'trace_span') otelDetail.traceSpan++;
      else if (oLeaf.signal_kind === 'genai_log') otelDetail.genaiLog++;
      else otelFailures.push('leaf ' + oSeq + ': OTEL_SPAN signal_kind ' + JSON.stringify(oLeaf.signal_kind) + ' not known');
      if (oLeaf.decision !== 'OTEL_SPAN') otelFailures.push('leaf ' + oSeq + ': OTEL_SPAN decision is not OTEL_SPAN');
      if (oLeaf.source_trust !== 'client_asserted_untrusted') otelFailures.push('leaf ' + oSeq + ': OTEL_SPAN source_trust is not client_asserted_untrusted');
      if (oLeaf.measurement_space !== 'client_asserted') otelFailures.push('leaf ' + oSeq + ': OTEL_SPAN measurement_space is not client_asserted');
      if (oLeaf.schema_version !== 'il2.otel.leaf.v1') otelFailures.push('leaf ' + oSeq + ': OTEL_SPAN schema_version is not il2.otel.leaf.v1');
      if (!isHex64(oLeaf.payload_hash)) otelFailures.push('leaf ' + oSeq + ': OTEL_SPAN payload_hash not 64-hex');
      if (typeof oLeaf.timestamp_ns !== 'number' || oLeaf.timestamp_ns < 0 || Math.floor(oLeaf.timestamp_ns) !== oLeaf.timestamp_ns) otelFailures.push('leaf ' + oSeq + ': OTEL_SPAN timestamp_ns is not a non-negative int');
      ['containment_state', 'risk_score', 'previous_witness_hash'].forEach(function (f) {
        if (f in oLeaf) otelFailures.push('leaf ' + oSeq + ': OTEL_SPAN carries top-level ' + f + ' (client claim, not governor state)');
      });
      ['trace_id', 'span_id'].forEach(function (f) {
        var v = oLeaf[f];
        if (v !== null && v !== undefined && (typeof v !== 'string' || !v)) otelFailures.push('leaf ' + oSeq + ': OTEL_SPAN ' + f + ' is not a non-empty string or null');
      });
      var cfp = oLeaf.client_fp;
      if (typeof cfp !== 'string' || cfp.length !== 71 || cfp.slice(0, 7) !== 'sha256:' || !/^[0-9a-f]{64}$/.test(cfp.slice(7))) otelFailures.push('leaf ' + oSeq + ': OTEL_SPAN client_fp not sha256:64hex');
      otelDetail.leaves.push({
        seq: oSeq,
        signal_kind: oLeaf.signal_kind,
        source: oLeaf.source || '',
        model: oLeaf.model || '',
        payload_hash: oLeaf.payload_hash || ''
      });
    }
    if (otelFailures.length > 0) {
      for (var of = 0; of < otelFailures.length; of++) fail(stepOtel, otelFailures[of]);
    } else {
      pass(stepOtel, otelDetail);
    }
    result.summary.otel = otelDetail;

    // ---- Step 5: verdict ----
    var allPass = ['bundle', 'sequence', 'integrity', 'key_lifecycle', 'epoch_trust', 'witness', 'policy', 'incidents', 'otel'].every(function (s) {
      return result.steps[s] && result.steps[s].status === 'pass';
    });
    result.verdict = allPass ? 'pass' : 'fail';
    return result;
  }

  root.IL2Verify = {
    canonicalJSON: canonicalJSON,
    canonicalBytes: canonicalBytes,
    parseJSON: parseJSON,
    Float: Float,
    b64ToBytes: b64ToBytes,
    hexToBytes: hexToBytes,
    bytesToHex: bytesToHex,
    bytesEqual: bytesEqual,
    leafHash: leafHash,
    nodeHash: nodeHash,
    merkleRoot: merkleRoot,
    verifyInclusion: verifyInclusion,
    buildTransitions: buildTransitions,
    keyAt: keyAt,
    verifyBundle: verifyBundle
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = root.IL2Verify;
})(typeof globalThis !== 'undefined' ? globalThis : this);
