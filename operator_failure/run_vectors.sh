#!/bin/sh
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

# OperatorFailure v1 vector runner — the interface the external
# auditor harness expects at <vector-directory>/run_vectors.sh.
#
# Runs the Rust, Python, and replay checks over the same shared
# golden vectors (golden_vectors.json in this directory), prints
# every vector name with its expected (file) and actual (Python,
# Rust) derived IDs, executes catalog items N-22 through N-30,
# and verifies failures.json coverage by bundle integrity and
# replay. Exit 0 only when ALL required checks pass; exit 1 when
# a check ran and failed; exit 2 (NOT_AVAILABLE) when a required
# tool is missing and the vectors cannot be run at all.
#
# Writes no results into the source vector files: check outputs
# go to --out (default: a fresh temporary directory, removed on
# exit), Rust build artifacts go to the crate's target/ directory.
# The driver verifies the vectors file hash before and after.
#
# Usage: run_vectors.sh [--out DIR] [--help]
#   IL2_PYTHON: interpreter to use (default: il2venv/bin/python
#   when present, else python3). The venv python is required for
#   the replay checks (the auditor's TSA verification needs the
#   `cryptography` module, which system python3 lacks).
set -u

VEC_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
WORKSPACE=$(dirname "$VEC_DIR")
OUT=""
KEEP_OUT=0

usage() {
    echo "Usage: $0 [--out DIR] [--help]"
    echo "  Runs the OperatorFailure golden vectors + catalog N-22..N-30."
    echo "  Exit 0 = all pass, 1 = a check failed, 2 = cannot run."
}

while [ $# -gt 0 ]; do
    case "$1" in
        --out)
            OUT=$2; shift 2 ;;
        --out=*)
            OUT=${1#--out=}; shift ;;
        --help|-h)
            usage; exit 0 ;;
        *)
            echo "run_vectors: unknown argument: $1" >&2
            usage >&2; exit 2 ;;
    esac
done

if [ -z "$OUT" ]; then
    OUT=$(mktemp -d /tmp/of_vectors_XXXXXX) || exit 2
else
    mkdir -p "$OUT" || exit 2
    KEEP_OUT=1
fi
echo "run_vectors: out dir: $OUT"

# ---- prerequisites ----
if [ -n "${IL2_PYTHON:-}" ]; then
    PY=$IL2_PYTHON
elif [ -x "$WORKSPACE/il2venv/bin/python" ]; then
    PY=$WORKSPACE/il2venv/bin/python
else
    PY=python3
fi
if ! "$PY" -c "import il2_operator_failure" 2>/dev/null; then
    echo "run_vectors: NOT_AVAILABLE: interpreter $PY cannot import il2_operator_failure"
    [ "$KEEP_OUT" -eq 0 ] && rm -rf "$OUT"
    exit 2
fi
echo "run_vectors: python: $PY"

export PATH="$HOME/.cargo/bin:$PATH"
if ! command -v cargo >/dev/null 2>&1; then
    echo "run_vectors: NOT_AVAILABLE: cargo not found (checked PATH + ~/.cargo/bin)"
    [ "$KEEP_OUT" -eq 0 ] && rm -rf "$OUT"
    exit 2
fi
echo "run_vectors: cargo: $(command -v cargo)"

VECTORS_SHA_BEFORE=$(sha256sum "$VEC_DIR/golden_vectors.json" | cut -d' ' -f1)
echo "run_vectors: vectors sha256: $VECTORS_SHA_BEFORE"

FAIL=0

run_stage() {
    name=$1; shift
    log="$OUT/$name.log"
    echo "--- stage: $name ---"
    if "$@" >"$log" 2>&1; then
        echo "STAGE $name: PASS"
        tail -n 5 "$log" | sed 's/^/    /'
    else
        rc=$?
        echo "STAGE $name: FAIL (exit $rc)"
        tail -n 20 "$log" | sed 's/^/    /'
        FAIL=1
    fi
}

# Stage 1: vectors + catalog N-22..N-30 (Python recompute, Rust
# probe, replay CLI). Prints every vector name with full
# expected/actual IDs; exit 2 inside means it could not run.
"$PY" "$VEC_DIR/check_catalog_n22_n30.py" \
    --vectors "$VEC_DIR/golden_vectors.json" \
    --out "$OUT/catalog" --workspace "$WORKSPACE" \
    >"$OUT/vectors.log" 2>&1
rc=$?
echo "--- stage: vectors+catalog ---"
if [ "$rc" -eq 0 ]; then
    echo "STAGE vectors+catalog: PASS"
elif [ "$rc" -eq 2 ]; then
    echo "STAGE vectors+catalog: NOT_AVAILABLE (see $OUT/vectors.log)"
    tail -n 10 "$OUT/vectors.log" | sed 's/^/    /'
    [ "$KEEP_OUT" -eq 0 ] && rm -rf "$OUT"
    exit 2
else
    echo "STAGE vectors+catalog: FAIL (exit $rc)"
    tail -n 20 "$OUT/vectors.log" | sed 's/^/    /'
    FAIL=1
fi
grep -E "^(VECTOR|JCS|TOTAL)| (N-2[2-9]|N-30) " "$OUT/vectors.log" | sed 's/^/    /'

# Stage 2: Rust unit tests.
run_stage rust_tests cargo test --quiet --lib operator_failure \
    --manifest-path "$WORKSPACE/il2_sidecar_rs/Cargo.toml"

# Stage 3: Python tests.
run_stage python_tests "$PY" "$WORKSPACE/test_il2_operator_failure.py"

# Stage 4: cross-language parity (Rust == Python == vectors).
run_stage parity "$PY" "$WORKSPACE/tools/check_operator_failure_parity.py"

VECTORS_SHA_AFTER=$(sha256sum "$VEC_DIR/golden_vectors.json" | cut -d' ' -f1)
if [ "$VECTORS_SHA_BEFORE" != "$VECTORS_SHA_AFTER" ]; then
    echo "run_vectors: FAIL: golden_vectors.json changed during the run"
    echo "  before: $VECTORS_SHA_BEFORE"
    echo "  after:  $VECTORS_SHA_AFTER"
    FAIL=1
else
    echo "run_vectors: vectors file unmodified ($VECTORS_SHA_AFTER)"
fi

if [ "$FAIL" -eq 0 ]; then
    echo "RUN_VECTORS: PASS"
else
    echo "RUN_VECTORS: FAIL"
fi
[ "$KEEP_OUT" -eq 0 ] && rm -rf "$OUT"
exit "$FAIL"
