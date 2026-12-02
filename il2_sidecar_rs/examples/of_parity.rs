// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! Parity probe for OperatorFailure v1: recompute every golden
//! vector's digests (and every JCS vector's canonical string) with
//! the Rust implementation and print them as JSON. Driven by
//! `tools/check_operator_failure_parity.py`, which compares this
//! output against the Python implementation and the shared file.
//!
//! Usage: `cargo run --example of_parity -- <golden_vectors.json>`

use il2_sidecar::operator_failure::{
    jcs_canonical, operator_failure_facts_hash, operator_failure_id,
    FailureCode, FactValue, Facts,
};

fn main() {
    let path = std::env::args()
        .nth(1)
        .expect("usage: of_parity <golden_vectors.json>");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {}", path, e));
    let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    let mut vectors_out = Vec::new();
    for v in doc["vectors"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap().to_string();
        let code = FailureCode::parse(v["code"].as_str().unwrap()).unwrap();
        let schema_version = v
            .get("schema_version")
            .and_then(|n| n.as_u64())
            .unwrap_or(1) as u32;
        let facts_version = v
            .get("facts_version")
            .and_then(|n| n.as_u64())
            .unwrap_or(1) as u32;
        let facts = Facts::from_json(&v["facts"]).unwrap();
        let canonical = facts.canonical_bytes();
        let facts_hash = operator_failure_facts_hash(&facts);
        let failure_id = operator_failure_id(
            schema_version,
            facts_version,
            code,
            &canonical,
        );
        vectors_out.push(serde_json::json!({
            "name": name,
            "facts_hash": il2_sidecar::operator_failure::hex32(&facts_hash),
            "failure_id": il2_sidecar::operator_failure::hex32(&failure_id),
        }));
    }
    let mut jcs_out = Vec::new();
    for v in doc["jcs_vectors"].as_array().unwrap() {
        let value = FactValue::from_json(&v["value"]).unwrap();
        jcs_out.push(serde_json::json!({
            "name": v["name"].as_str().unwrap(),
            "canonical": jcs_canonical(&value),
        }));
    }
    println!(
        "{}",
        serde_json::json!({ "vectors": vectors_out, "jcs": jcs_out })
    );
}
