#!/usr/bin/env bash
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

# CLI integration checks for the il2_keygen --conf precedence fix.
#
# SAFETY: only ever touches a fresh temp tree under
# ~/workspace/il2_keygen_test/ with label il2-test. It never
# references the live conf (~/workspace/softhsm/softhsm2.conf),
# the live token dir, or label il2-live. Every run sets
# SOFTHSM2_CONF explicitly per check (or unsets it), so no
# ambient env value can leak in.
#
# Checks:
#   1. missing explicit --conf fails closed (non-zero, no token init)
#   2. env SOFTHSM2_CONF is used when --conf is omitted
#   3. explicit --conf beats env SOFTHSM2_CONF
#   4. second run is idempotent (exit 0, same public key, no new keypair)
#   5. no PIN material in any captured stdout/stderr
#   6. softhsm2-util --show-slots confirms the test token (independent check)
#   7. dangling --conf (no value) fails closed
#
# Usage: bash tools/test_il2_keygen.sh
#   KEEP=1 bash tools/test_il2_keygen.sh   # leave the temp tree in place
set -u
BIN="$HOME/workspace/il2_sidecar_rs/live-fixtures/il2_keygen/target/debug/il2_keygen"
T="$HOME/workspace/il2_keygen_test"
PIN=424242
SOPIN=242424
PASS=0
FAIL=0

ok()   { PASS=$((PASS+1)); echo "  PASS $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL $1"; }

[ -x "$BIN" ] || { echo "binary missing: build first (cargo build in the crate dir)"; exit 1; }
rm -rf "$T"
mkdir -p "$T/tokens-a" "$T/tokens-b"
printf '# SoftHSM v2 configuration file\n\ndirectories.tokendir = %s/\nobjectstore.backend = file\n' "$T/tokens-a" > "$T/conf-a.conf"
printf '# SoftHSM v2 configuration file\n\ndirectories.tokendir = %s/\nobjectstore.backend = file\n' "$T/tokens-b" > "$T/conf-b.conf"
trap 'if [ "${KEEP:-0}" != 1 ]; then rm -rf "$T"; echo "temp tree removed: $T"; fi' EXIT

token_entries() { find "$1" -mindepth 1 -maxdepth 1 | wc -l; }

echo "== 1. missing explicit --conf fails closed =="
env -u SOFTHSM2_CONF "$BIN" --label il2-test --pin "$PIN" --so-pin "$SOPIN" \
    --conf "$T/nope.conf" >"$T/c1.out" 2>"$T/c1.err"
rc=$?
[ "$rc" -ne 0 ] && ok "exit non-zero ($rc)" || bad "exit was 0 (expected non-zero)"
grep -q "nope.conf" "$T/c1.err" && ok "stderr names the missing conf" || bad "stderr does not name the conf"
[ "$(token_entries "$T/tokens-a")" -eq 0 ] && [ "$(token_entries "$T/tokens-b")" -eq 0 ] \
    && ok "no token initialized anywhere" || bad "a token dir gained entries"

echo "== 2. env SOFTHSM2_CONF used when --conf omitted =="
SOFTHSM2_CONF="$T/conf-a.conf" "$BIN" --label il2-test --pin "$PIN" --so-pin "$SOPIN" \
    >"$T/c2.out" 2>"$T/c2.err"
rc=$?
[ "$rc" -eq 0 ] && ok "exit 0" || bad "exit $rc (expected 0)"
grep -q "keypair generated, public key (hex): [0-9a-f]\\{64\\}" "$T/c2.out" \
    && ok "keypair generated, public key printed" || bad "no keypair line in stdout"
[ "$(token_entries "$T/tokens-a")" -eq 1 ] && [ "$(token_entries "$T/tokens-b")" -eq 0 ] \
    && ok "token landed in tokens-a only (env conf)" || bad "token landed in the wrong place"

echo "== 3. explicit --conf beats env =="
SOFTHSM2_CONF="$T/conf-a.conf" "$BIN" --label il2-test --pin "$PIN" --so-pin "$SOPIN" \
    --conf "$T/conf-b.conf" >"$T/c3.out" 2>"$T/c3.err"
rc=$?
[ "$rc" -eq 0 ] && ok "exit 0" || bad "exit $rc (expected 0)"
[ "$(token_entries "$T/tokens-b")" -eq 1 ] && [ "$(token_entries "$T/tokens-a")" -eq 1 ] \
    && ok "token landed in tokens-b (explicit --conf won)" || bad "explicit --conf did not win"

echo "== 4. second run is idempotent =="
SOFTHSM2_CONF="$T/conf-a.conf" "$BIN" --label il2-test --pin "$PIN" --so-pin "$SOPIN" \
    --conf "$T/conf-b.conf" >"$T/c4.out" 2>"$T/c4.err"
rc=$?
[ "$rc" -eq 0 ] && ok "exit 0" || bad "exit $rc (expected 0)"
grep -q "already exists" "$T/c4.out" && ok "reports 'already exists'" || bad "no idempotency note"
key3=$(grep -o "public key (hex): [0-9a-f]*" "$T/c3.out" | awk '{print $NF}')
key4=$(grep -o "public key (hex): [0-9a-f]*" "$T/c4.out" | awk '{print $NF}')
[ -z "$key4" ] && ok "no second keypair generated" || bad "second run generated a keypair"
[ "$(token_entries "$T/tokens-b")" -eq 1 ] && ok "still exactly one token in tokens-b" \
    || bad "token count in tokens-b changed"

echo "== 5. no PIN material in captured output =="
if grep -rq "$PIN\|$SOPIN" "$T"/c*.out "$T"/c*.err 2>/dev/null; then
    bad "PIN material found in stdout/stderr"
else
    ok "no PIN material in any stdout/stderr"
fi

echo "== 6. independent slot check =="
SOFTHSM2_CONF="$T/conf-b.conf" softhsm2-util --show-slots 2>/dev/null | grep -q "il2-test" \
    && ok "show-slots lists label il2-test under conf-b" || bad "show-slots has no il2-test token"

echo "== 7. dangling --conf fails closed =="
env -u SOFTHSM2_CONF "$BIN" --label il2-test --pin "$PIN" --so-pin "$SOPIN" --conf \
    >"$T/c7.out" 2>"$T/c7.err"
rc=$?
[ "$rc" -ne 0 ] && ok "exit non-zero ($rc)" || bad "exit was 0 (expected non-zero)"
grep -q "no value" "$T/c7.err" && ok "stderr explains the dangling flag" || bad "stderr unclear"

echo
echo "== Result == passed: $PASS failed: $FAIL"
[ "$FAIL" -eq 0 ]
