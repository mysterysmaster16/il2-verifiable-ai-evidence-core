// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! Merkle spine: RFC 6962 (largest-power-of-two split) plus the
//! canonical-JSON leaf encoding shared with the Python fleet.
//!
//! Cross-language rule: a leaf hashed by this crate MUST hash to
//! the same value as the same leaf hashed by `il2_fleet.py`.
//! That is why the canonical encoder below reproduces Python's
//! `json.dumps(..., sort_keys=True, separators=(",", ":"))` after
//! rounding floats to 6 decimals -- including Python's float
//! repr (exponent always signed, at least two digits) and its
//! `ensure_ascii=True` string escaping. The golden test in this
//! file pins the behaviour against vectors produced by the Python
//! implementation; if it ever goes red, the two spines have
//! diverged and interop (e.g. the Python auditor verifying a
//! Rust sidecar's spine) is broken.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// SHA-256 of the empty string: the root of a zero-leaf tree.
pub const EMPTY_HASH: [u8; 32] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9,
    0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52,
    0xb8, 0x55,
];

/// A JSON value for canonical encoding. Objects keep sorted keys
/// (BTreeMap); floats are rounded to 6 decimals and rendered with
/// Python's repr rules at serialization time.
#[derive(Clone, Debug, PartialEq)]
pub enum CVal {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<CVal>),
    Object(BTreeMap<String, CVal>),
}

/// Round a float to 6 decimal places, matching Python's
/// `round(x, 6)`. Rust's `{:.6}` formatting is correctly rounded
/// on the exact binary value, as is Python's round, so the two
/// agree (including the half-even tie rule) for every value that
/// can actually occur in a leaf.
pub fn round6(f: f64) -> f64 {
    format!("{:.6}", f).parse::<f64>().unwrap_or(f)
}

/// Render a float the way CPython's `repr` does (which is what
/// `json.dumps` uses). Shortest digits, fixed notation for
/// -4 < decpt <= 16, otherwise scientific with a signed,
/// at-least-two-digit exponent.
pub fn py_float(f: f64) -> String {
    if f.is_nan() {
        return "NaN".to_string();
    }
    if f.is_infinite() {
        return if f > 0.0 { "Infinity".into() } else { "-Infinity".into() };
    }
    let neg = f.is_sign_negative();
    // LowerExp gives shortest digits in "d.dddde<exp>" form.
    let sci = format!("{:e}", f.abs());
    let (mant, exp_s) = sci.split_once('e').unwrap_or((sci.as_str(), "0"));
    let exp: i32 = exp_s.parse().unwrap_or(0);
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let digits = digits.trim_end_matches('0');
    let digits = if digits.is_empty() { "0" } else { digits };
    // decpt: value = 0.digits * 10^decpt
    let decpt = exp + 1;
    let sign = if neg { "-" } else { "" };
    if decpt <= -4 || decpt > 16 {
        // Scientific: d[.rest]e±XX (exponent at least two digits).
        let mut s = String::new();
        s.push_str(sign);
        s.push(digits.chars().next().unwrap());
        if digits.len() > 1 {
            s.push('.');
            s.push_str(&digits[1..]);
        }
        let e = decpt - 1;
        s.push('e');
        s.push_str(&format!("{:+03}", e));
        s
    } else if decpt <= 0 {
        // 0.000ddd
        format!("{}0.{}{}", sign, "0".repeat((-decpt) as usize), digits)
    } else if decpt as usize >= digits.len() {
        // ddd000.0
        format!(
            "{}{}{}.0",
            sign,
            digits,
            "0".repeat(decpt as usize - digits.len())
        )
    } else {
        // ddd.ddd
        format!(
            "{}{}.{}",
            sign,
            &digits[..decpt as usize],
            &digits[decpt as usize..]
        )
    }
}

/// Escape a string the way Python's `json.dumps` does with its
/// default `ensure_ascii=True`: `"` and `\` escaped, control
/// characters as `\n`/`\t`/`\r`/`\b`/`\f`/`\u00XX`, non-ASCII as
/// `\uXXXX` (surrogate pairs above the BMP).
fn py_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) < 0x7f => out.push(c),
            c => {
                let n = c as u32;
                if n < 0x10000 {
                    out.push_str(&format!("\\u{:04x}", n));
                } else {
                    let v = n - 0x10000;
                    out.push_str(&format!(
                        "\\u{:04x}\\u{:04x}",
                        0xd800 + (v >> 10),
                        0xdc00 + (v & 0x3ff)
                    ));
                }
            }
        }
    }
    out.push('"');
    out
}

impl CVal {
    /// Compact JSON with sorted object keys, floats rounded to 6
    /// decimals and rendered Python-style. No trailing newline.
    pub fn to_canonical(&self) -> String {
        match self {
            CVal::Null => "null".to_string(),
            CVal::Bool(b) => b.to_string(),
            CVal::Int(i) => i.to_string(),
            CVal::Float(f) => py_float(round6(*f)),
            CVal::Str(s) => py_string(s),
            CVal::Array(items) => {
                let inner: Vec<String> = items.iter().map(|v| v.to_canonical()).collect();
                format!("[{}]", inner.join(","))
            }
            CVal::Object(map) => {
                let inner: Vec<String> = map
                    .iter()
                    .map(|(k, v)| format!("{}:{}", py_string(k), v.to_canonical()))
                    .collect();
                format!("{{{}}}", inner.join(","))
            }
        }
    }
}

/// Canonical bytes for a leaf: compact sorted JSON plus the
/// trailing newline, exactly as `il2_fleet.canonical_bytes`.
pub fn canonical_bytes(leaf: &CVal) -> Vec<u8> {
    let mut s = leaf.to_canonical();
    s.push('\n');
    s.into_bytes()
}

/// SHA-256(0x00 || data): a leaf hash (RFC 6962 §2.1).
pub fn leaf_hash(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(data);
    h.finalize().into()
}

/// SHA-256(0x01 || left || right): an interior node hash.
pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn largest_pow2_less_than(n: usize) -> usize {
    1usize << ((n - 1).ilog2())
}

/// MTH(D[n]): empty -> SHA-256(""); one leaf -> the leaf hash;
/// else split at the largest power of two smaller than n
/// (RFC 6962 §2.1).
pub fn merkle_root(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
    let n = leaf_hashes.len();
    if n == 0 {
        return EMPTY_HASH;
    }
    if n == 1 {
        return leaf_hashes[0];
    }
    let k = largest_pow2_less_than(n);
    node_hash(&merkle_root(&leaf_hashes[..k]), &merkle_root(&leaf_hashes[k..]))
}

/// PATH(m, D[n]): the audit path for leaf `index` (RFC 6962
/// §2.1.1). Recursive path first, sibling root last.
pub fn inclusion_proof(leaf_hashes: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
    let n = leaf_hashes.len();
    if n == 1 {
        return Vec::new();
    }
    let k = largest_pow2_less_than(n);
    if index < k {
        let mut p = inclusion_proof(&leaf_hashes[..k], index);
        p.push(merkle_root(&leaf_hashes[k..]));
        p
    } else {
        let mut p = inclusion_proof(&leaf_hashes[k..], index - k);
        p.push(merkle_root(&leaf_hashes[..k]));
        p
    }
}

fn inclusion_root(leaf_h: &[u8; 32], index: usize, n: usize, proof: &[[u8; 32]]) -> [u8; 32] {
    if n == 1 {
        assert!(proof.is_empty(), "non-empty audit path for a 1-leaf tree");
        return *leaf_h;
    }
    let k = largest_pow2_less_than(n);
    let (last, rest) = proof.split_last().expect("proof too short");
    if index < k {
        node_hash(&inclusion_root(leaf_h, index, k, rest), last)
    } else {
        node_hash(last, &inclusion_root(leaf_h, index - k, n - k, rest))
    }
}

/// Membership only: true means the leaf IS in the tree. It says
/// nothing about whether the leaf's contents are valid.
pub fn verify_inclusion(
    leaf_h: &[u8; 32],
    index: usize,
    n: usize,
    proof: &[[u8; 32]],
    root: &[u8; 32],
) -> bool {
    if n == 0 || index >= n {
        return false;
    }
    // inclusion_root panics on a malformed proof; catch that as false.
    std::panic::catch_unwind(|| inclusion_root(leaf_h, index, n, proof) == *root)
        .unwrap_or(false)
}

/// SUBPROOF(m, D[n], b), RFC 6962 section 2.1.2. A direct port
/// of `il2_fleet._subproof`: `b` means the root of the first
/// tree's restriction to this slice is already known to the
/// verifier (it is a component of the externally known first
/// root).
fn subproof(leaf_hashes: &[[u8; 32]], m: usize, n: usize, b: bool) -> Vec<[u8; 32]> {
    if m == n {
        return if b { Vec::new() } else { vec![merkle_root(leaf_hashes)] };
    }
    if n == 1 {
        // m == 0, single leaf: the proof is that leaf's root.
        return vec![merkle_root(leaf_hashes)];
    }
    let k = largest_pow2_less_than(n);
    if m <= k {
        let mut p = subproof(&leaf_hashes[..k], m, k, b);
        p.push(merkle_root(&leaf_hashes[k..]));
        p
    } else {
        let mut p = subproof(&leaf_hashes[k..], m - k, n - k, false);
        p.push(merkle_root(&leaf_hashes[..k]));
        p
    }
}

/// PROOF(first, D[second]): proves the first `first` leaves are
/// a prefix of the first `second` leaves (RFC 6962 §2.1.2).
/// first == second -> []. first == 0 is the empty tree.
pub fn consistency_proof(
    leaf_hashes: &[[u8; 32]],
    first: usize,
    second: usize,
) -> Result<Vec<[u8; 32]>, String> {
    if first > second || second > leaf_hashes.len() {
        return Err(format!(
            "bad consistency range {}..{} of {}",
            first,
            second,
            leaf_hashes.len()
        ));
    }
    if first == second {
        return Ok(Vec::new());
    }
    Ok(subproof(&leaf_hashes[..second], first, second, true))
}

/// Recompute (root of first m leaves, root of all n leaves) of a
/// slice from a consistency proof, mirroring `subproof`. The
/// `b` base case returns the externally known first root.
fn consistency_roots(
    m: usize,
    n: usize,
    b: bool,
    proof: &[[u8; 32]],
    pos: &mut usize,
    first_root: &[u8; 32],
) -> ([u8; 32], [u8; 32]) {
    if m == n {
        if b {
            return (*first_root, *first_root);
        }
        let h = proof[*pos];
        *pos += 1;
        return (h, h);
    }
    if n == 1 {
        // m == 0: the first tree is empty, the second root is the
        // single leaf hash supplied by the proof.
        let h = proof[*pos];
        *pos += 1;
        return (EMPTY_HASH, h);
    }
    let k = largest_pow2_less_than(n);
    if m <= k {
        let (lf, ls) = consistency_roots(m, k, b, proof, pos, first_root);
        let right = proof[*pos];
        *pos += 1;
        (lf, node_hash(&ls, &right))
    } else {
        let (rf, rs) = consistency_roots(m - k, n - k, false, proof, pos, first_root);
        let left = proof[*pos];
        *pos += 1;
        (node_hash(&left, &rf), node_hash(&left, &rs))
    }
}

/// True iff the tree of `first` leaves (root `first_root`) is a
/// prefix of the tree of `second` leaves (root `second_root`),
/// per the proof. A rewritten leaf, a forked history, or a
/// forged proof all fail. (Port of `il2_fleet.verify_consistency`.)
pub fn verify_consistency(
    first_root: &[u8; 32],
    second_root: &[u8; 32],
    first: usize,
    second: usize,
    proof: &[[u8; 32]],
) -> bool {
    if first == second {
        return proof.is_empty() && first_root == second_root;
    }
    if first >= second {
        return false;
    }
    let mut pos = 0usize;
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        consistency_roots(first, second, true, proof, &mut pos, first_root)
    }));
    match r {
        Ok((f, s)) => pos == proof.len() && f == *first_root && s == *second_root,
        Err(_) => false,
    }
}

/// Hex-encode a 32-byte hash.
pub fn hex32(h: &[u8; 32]) -> String {
    h.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Convert a parsed JSON value to its canonical form. Numbers
/// that parse as integers stay integers (so `seq: 0` hashes as
/// `0`, not `0.0`); floats stay floats and are rounded at
/// serialization time.
pub fn cval_from_json(v: &serde_json::Value) -> CVal {
    match v {
        serde_json::Value::Null => CVal::Null,
        serde_json::Value::Bool(b) => CVal::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                CVal::Int(i)
            } else if let Some(u) = n.as_u64() {
                // JSON integers above i64::MAX cannot occur in a
                // leaf; fall back to float rather than failing.
                if u <= i64::MAX as u64 {
                    CVal::Int(u as i64)
                } else {
                    CVal::Float(u as f64)
                }
            } else {
                CVal::Float(n.as_f64().unwrap_or(0.0))
            }
        }
        serde_json::Value::String(s) => CVal::Str(s.clone()),
        serde_json::Value::Array(items) => {
            CVal::Array(items.iter().map(cval_from_json).collect())
        }
        serde_json::Value::Object(map) => {
            let mut out = BTreeMap::new();
            for (k, val) in map {
                out.insert(k.clone(), cval_from_json(val));
            }
            CVal::Object(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn py_float_matches_python_repr() {
        assert_eq!(py_float(0.3), "0.3");
        assert_eq!(py_float(0.8), "0.8");
        assert_eq!(py_float(0.791), "0.791");
        assert_eq!(py_float(1.0), "1.0");
        assert_eq!(py_float(0.0), "0.0");
        assert_eq!(py_float(-0.0), "-0.0");
        assert_eq!(py_float(2.5), "2.5");
        assert_eq!(py_float(1.2), "1.2");
        assert_eq!(py_float(123456789.12345679), "123456789.12345679");
        assert_eq!(py_float(0.0001), "0.0001");
        assert_eq!(py_float(0.00001), "1e-05");
        assert_eq!(py_float(1e-6), "1e-06");
        assert_eq!(py_float(1e16), "1e+16");
        assert_eq!(py_float(-1.5e-7), "-1.5e-07");
        assert_eq!(py_float(1000000.0), "1000000.0");
    }

    #[test]
    fn round6_matches_python_round() {
        assert_eq!(round6(0.123456789), 0.123457);
        assert_eq!(round6(0.3), 0.3);
        assert_eq!(round6(1.0), 1.0);
        assert_eq!(py_float(round6(0.0000015)), "2e-06");
    }

    fn golden_leaf0() -> CVal {
        let mut m = BTreeMap::new();
        m.insert("event".into(), CVal::Str("DECISION".into()));
        m.insert("decision".into(), CVal::Str("ALLOW".into()));
        m.insert("seq".into(), CVal::Int(0));
        m.insert("node_id".into(), CVal::Str("node-00".into()));
        m.insert("policy_fingerprint".into(), CVal::Str("p".into()));
        m.insert("k".into(), CVal::Float(0.791));
        m.insert("epsilon".into(), CVal::Float(0.8));
        m.insert("distance".into(), CVal::Float(0.3));
        m.insert("breach".into(), CVal::Null);
        m.insert("input_hash".into(), CVal::Str("a".repeat(64)));
        m.insert("output_hash".into(), CVal::Str("b".repeat(64)));
        CVal::Object(m)
    }

    /// Golden vectors produced by the Python implementation
    /// (`il2_fleet.py`): canonical bytes, leaf hash, roots for
    /// 0/1/2/3 leaves, and the inclusion proof for leaf 1 of 3.
    /// If this test fails, the Rust and Python spines disagree.
    #[test]
    fn golden_vectors_match_python() {
        let leaf0 = golden_leaf0();
        let expected_canonical = "{\"breach\":null,\"decision\":\"ALLOW\",\"distance\":0.3,\"epsilon\":0.8,\"event\":\"DECISION\",\"input_hash\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"k\":0.791,\"node_id\":\"node-00\",\"output_hash\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"policy_fingerprint\":\"p\",\"seq\":0}\n";
        assert_eq!(String::from_utf8(canonical_bytes(&leaf0)).unwrap(), expected_canonical);

        let h0 = leaf_hash(&canonical_bytes(&leaf0));
        assert_eq!(
            hex32(&h0),
            "a91362cbb2bf953adaba1fc5b957e76b1165996e606c7752cc7c218cad277075"
        );
        // Root of a 1-leaf tree is the leaf hash.
        assert_eq!(merkle_root(&[h0]), h0);
        // Root of a 0-leaf tree is SHA-256("").
        assert_eq!(
            hex32(&merkle_root(&[])),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn golden_roots_and_proof_match_python() {
        // Rebuild all three leaves exactly as the Python vector
        // script did, so the roots are computed from real hashes.
        let mut m1 = BTreeMap::new();
        if let CVal::Object(m) = golden_leaf0() {
            for (k, v) in m {
                m1.insert(k, v);
            }
        }
        m1.insert("seq".into(), CVal::Int(1));
        m1.insert("decision".into(), CVal::Str("FLAG".into()));
        m1.insert("distance".into(), CVal::Float(1.2));
        m1.insert("breach".into(), CVal::Str("HIGH_ENTROPY".into()));
        let mut m2 = BTreeMap::new();
        if let CVal::Object(m) = golden_leaf0() {
            for (k, v) in m {
                m2.insert(k, v);
            }
        }
        m2.insert("seq".into(), CVal::Int(2));
        m2.insert("distance".into(), CVal::Float(0.1));
        let hashes = [
            leaf_hash(&canonical_bytes(&golden_leaf0())),
            leaf_hash(&canonical_bytes(&CVal::Object(m1))),
            leaf_hash(&canonical_bytes(&CVal::Object(m2))),
        ];
        assert_eq!(
            hex32(&merkle_root(&hashes[..2])),
            "24e0538fab82b8effd56eeaee80b7ee80bfbfd48454580d1862d1986e10a7416"
        );
        assert_eq!(
            hex32(&merkle_root(&hashes)),
            "45e614d4c2dfb84169708ecd9062df97b8826ae62c2f89494fe0414f2c71a6a2"
        );
        let proof = inclusion_proof(&hashes, 1);
        let proof_hex: Vec<String> = proof.iter().map(hex32).collect();
        assert_eq!(
            proof_hex,
            vec![
                "a91362cbb2bf953adaba1fc5b957e76b1165996e606c7752cc7c218cad277075",
                "5ee63463c09d364f57f560bc202731d817d8cad503f9c1feb9258b10e71df9b6",
            ]
        );
        assert!(verify_inclusion(&hashes[1], 1, 3, &proof, &merkle_root(&hashes)));
        // A wrong leaf or a wrong root does not verify.
        assert!(!verify_inclusion(&hashes[0], 1, 3, &proof, &merkle_root(&hashes)));
        assert!(!verify_inclusion(&hashes[1], 1, 3, &proof, &hashes[0]));
        assert!(!verify_inclusion(&hashes[1], 3, 3, &proof, &merkle_root(&hashes)));
    }

    /// Scope-gate leaves (with scope_profile / scope_class) hash
    /// identically in Rust and Python: the Python reference and
    /// the auditor accept the new optional fields, and the
    /// canonical bytes match. Vectors from `il2_fleet.py`,
    /// 2026-11-09.
    #[test]
    fn golden_scope_leaf_matches_python() {
        let leaf: serde_json::Value = serde_json::json!({
            "session_id": "sess-1", "node_id": "sidecar-01", "event": "DECISION",
            "decision": "ALLOW", "policy_fingerprint": "unregistered",
            "measurement_space": "proxy", "entropy": 5.34, "words": 63,
            "grace": 0, "breach": null,
            "input_hash": "a".repeat(64), "output_hash": "b".repeat(64),
            "scope_profile": "pharma-qa-doc-assistant", "scope_class": "NON_CRITICAL",
        });
        let cv = cval_from_json(&leaf);
        let expected = "{\"breach\":null,\"decision\":\"ALLOW\",\"entropy\":5.34,\"event\":\"DECISION\",\"grace\":0,\"input_hash\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"measurement_space\":\"proxy\",\"node_id\":\"sidecar-01\",\"output_hash\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"policy_fingerprint\":\"unregistered\",\"scope_class\":\"NON_CRITICAL\",\"scope_profile\":\"pharma-qa-doc-assistant\",\"session_id\":\"sess-1\",\"words\":63}\n";
        assert_eq!(String::from_utf8(canonical_bytes(&cv)).unwrap(), expected);
        assert_eq!(
            hex32(&leaf_hash(&canonical_bytes(&cv))),
            "c24c654fee8a76b5872d5b448e6d45bff4737e58bc1478576ee6ef696bfa92a5"
        );
        let marked: serde_json::Value = serde_json::json!({
            "session_id": "sess-1", "node_id": "sidecar-01", "event": "MARKED",
            "decision": "MARKED", "policy_fingerprint": "unregistered",
            "measurement_space": "proxy",
            "input_hash": "a".repeat(64), "output_hash": "b".repeat(64),
            "decision_seqs": [0], "method": "il2-header-v1", "complete": true,
            "scope_class": "NON_CRITICAL",
        });
        let cvm = cval_from_json(&marked);
        assert_eq!(
            hex32(&leaf_hash(&canonical_bytes(&cvm))),
            "dfc3ce7f6479536faf35c926211706f6763161aea97e87fb78c0debcc87e4233"
        );
    }

    /// RFC 6962 section 2.1.3 worked examples, exactly as the
    /// Python fleet test pins them (test_il2_fleet.py §1):
    /// the 7-leaf tree D[7] = d0..d6, audit paths, and the
    /// consistency proofs PROOF(3,7), PROOF(4,7), PROOF(6,7).
    /// Also verifies that a tampered proof fails verification.
    #[test]
    fn consistency_proof_matches_rfc6962_worked_examples() {
        let data: Vec<Vec<u8>> = (0..7).map(|i| format!("d{}", i).into_bytes()).collect();
        let h: Vec<[u8; 32]> = data.iter().map(|d| leaf_hash(d)).collect();
        let (a, b, c, d, e, f) = (h[0], h[1], h[2], h[3], h[4], h[5]);
        let d6 = h[6];
        let g = node_hash(&a, &b);
        let hh = node_hash(&c, &d);
        let k = node_hash(&g, &hh);
        let i = node_hash(&e, &f);
        let j = d6;
        let l = node_hash(&i, &j);
        let root7 = node_hash(&k, &l);
        assert_eq!(merkle_root(&h), root7);

        // PROOF(3, D[7]) = [c, d, g, l]; PROOF(4, D[7]) = [l];
        // PROOF(6, D[7]) = [i, j, k].
        assert_eq!(consistency_proof(&h, 3, 7).unwrap(), vec![c, d, g, l]);
        assert_eq!(consistency_proof(&h, 4, 7).unwrap(), vec![l]);
        assert_eq!(consistency_proof(&h, 6, 7).unwrap(), vec![i, j, k]);
        assert_eq!(consistency_proof(&h, 7, 7).unwrap(), Vec::<[u8; 32]>::new());
        // PROOF(0, D[7]): the empty tree is a prefix; the proof
        // walks down the left spine ([a, b, h, l]).
        assert_eq!(consistency_proof(&h, 0, 7).unwrap(), vec![a, b, hh, l]);
        assert!(consistency_proof(&h, 8, 7).is_err());
        assert!(consistency_proof(&h, 5, 3).is_err());

        // Verification: the proofs recompute both roots, and a
        // tampered proof or a wrong first root fails.
        let root3 = merkle_root(&h[..3]);
        assert!(verify_consistency(&root3, &root7, 3, 7, &[c, d, g, l]));
        assert!(verify_consistency(&root7, &root7, 7, 7, &[]));
        assert!(!verify_consistency(&root3, &root7, 3, 7, &[c, d, g, k]));
        assert!(!verify_consistency(&root7, &root7, 3, 7, &[c, d, g, l]));
        assert!(!verify_consistency(&root3, &root7, 3, 7, &[c, d, g]));
        // first == 0: the empty tree is a prefix of anything.
        assert!(verify_consistency(
            &merkle_root(&[]),
            &root7,
            0,
            7,
            &[a, b, hh, l]
        ));
    }
}
