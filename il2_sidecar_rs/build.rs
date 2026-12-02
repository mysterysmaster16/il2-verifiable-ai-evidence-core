// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

// build.rs -- capture the compile target triple into the binary.
// The target platform is a build fact, not a runtime claim: the
// config loader compares IL2_TARGET_PLATFORM (if set) against this
// value and refuses to start on a mismatch, so the production
// interlock cannot be dodged by re-labelling the target at runtime.
fn main() {
    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_string());
    println!("cargo:rustc-env=IL2_BUILD_TARGET={}", target);
    println!("cargo:rerun-if-env-changed=TARGET");
}
