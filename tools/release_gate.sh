#!/bin/bash
# Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
# Intelligence (IL²). All rights reserved. Patent pending.
# Licensed under the IL² Evaluation License v1.1 (see LICENSE).
# Evaluation use only. No production use. No AI/ML training.
# Commercial licensing: mysterysmaster16@gmail.com

# IL2 release gate: full regression + live cold-audit verification.
# Run before every codebase cut. Exits non-zero on any failure.
# Steps: run_all.sh (cargo + Python suites + hostile demo), rebuild
# both release binaries, restore the live env (mocks + SoftHSM +
# gossip keys + genesis), start the mocks and the main sidecar,
# run live_run.py (179 checks, including export -> cold replay ->
# signed report -> provenance graph match), then tear everything
# down. Teardown runs even on failure (trap).
set -e
# Liveness guard: while the gate runs, the hourly staging liveness
# probe must not restart the sidecar mid-teardown. The gate holds
# this lock (its own PID); the probe skips while the PID is alive
# and removes it as stale when the PID is dead (e.g. VM replaced
# mid-gate). Removed by cleanup() via trap EXIT. /run is tmpfs, so
# a VM replacement wipes the lock along with the gate itself.
GATE_LOCK_FILE="${IL2_GATE_LOCK_FILE:-/run/il2_release_gate.lock}"
mkdir -p "$(dirname "$GATE_LOCK_FILE")"
printf '%s\n' "$$" > "$GATE_LOCK_FILE"
export PATH="$HOME/.cargo/bin:$PATH"
source /home/hatch/workspace/il2_env.sh  # SOFTHSM2_CONF, IL2_VENV
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
VENV=/home/hatch/workspace/il2venv/bin/python
LIVE="$ROOT/il2_sidecar_rs/live-fixtures"

# Kill live processes by pattern, PID-based. Never pkill -f: the
# pattern can match our own shell. The grep pipeline excludes
# itself with grep -v grep.
kill_live() {
  for pat in "target/release/il2_sidecar" "upstream_mock.py" \
             "tsa_mock.py" "rekor_mock.py" "s3_mock.py"; do
    for pid in $(ps -eo pid,args | grep "$pat" | grep -v grep \
                 | awk '{print $1}'); do
      kill "$pid" 2>/dev/null || true
    done
  done
  sleep 1
}

cleanup() {
  kill_live
  rm -f /home/hatch/workspace/il2_live/il2_live.db /home/hatch/workspace/il2_live/il2_live_mid.db
  rm -f "${GATE_LOCK_FILE:-}"
}
trap cleanup EXIT

# A mock is up when it answers HTTP at all (any status code).
wait_for() { # url, name
  for _ in $(seq 1 30); do
    if curl -s -o /dev/null "$1" 2>/dev/null; then
      echo "gate: $2 up"
      return 0
    fi
    sleep 0.5
  done
  echo "GATE FAIL: $2 did not come up ($1)" >&2
  return 1
}

echo "== release gate: regression =="
./run_all.sh

echo "== release gate: release binaries =="
cd il2_sidecar_rs
cargo build --release
cargo build --release --target aarch64-unknown-linux-gnu
cd "$ROOT"

echo "== release gate: live env =="
kill_live
rm -f /home/hatch/workspace/il2_live/il2_live.db /home/hatch/workspace/il2_live/il2_live_mid.db
bash "$LIVE/setup_live_env.sh"

echo "== release gate: mocks + sidecar =="
nohup "$VENV" "$LIVE/upstream_mock.py" >/tmp/il2_gate_upstream.log 2>&1 &
nohup "$VENV" "$LIVE/tsa_mock.py" >/tmp/il2_gate_tsa.log 2>&1 &
nohup "$VENV" "$LIVE/rekor_mock.py" >/tmp/il2_gate_rekor.log 2>&1 &
# Roadmap 8 D1: the S3 mock verifies SigV4 on every PUT/GET,
# so the live run proves the sidecar's signed S3 traffic end
# to end (an unsigned GET 403s; live_run.py checks it).
nohup env IL2_S3_MOCK_VERIFY_SIGV4=1 "$VENV" "$LIVE/s3_mock.py" >/tmp/il2_gate_s3.log 2>&1 &
wait_for "http://127.0.0.1:11434/" "upstream mock"
wait_for "http://127.0.0.1:18080/" "TSA mock"
wait_for "http://127.0.0.1:18081/api/v1/log" "Rekor mock"
wait_for "http://127.0.0.1:18082/" "S3 mock"
nohup bash "$LIVE/start_main_sidecar.sh" >/tmp/il2_gate_sidecar.log 2>&1 &
up=0
for _ in $(seq 1 40); do
  # Gap 1 completion: the fresh store opens with leaf_count 1 —
  # leaf 0 is the gateway startup leaf (GATEWAY_AUTH_CONFIGURED),
  # appended on every boot before the listener binds.
  if curl -s http://127.0.0.1:8080/audit/root/signed 2>/dev/null \
       | grep -q '"leaf_count": *1'; then
    up=1
    break
  fi
  sleep 0.5
done
if [ "$up" != "1" ]; then
  echo "GATE FAIL: main sidecar did not come up fresh" >&2
  exit 1
fi
echo "gate: main sidecar up (fresh store, leaf_count 1 — startup leaf)"

echo "== release gate: live run (export -> cold replay) =="
# Roadmap 8 D2: the auditor's default S3 fetch signs from
# these env vars (David's Q1 answer: verifier-supplied
# read-only creds). Without them the fetch is unsigned and
# the verify-mode mock 403s it — the first gate run caught
# the quorum-receipt check failing 1 of 2 on exactly this.
export IL2_WITNESS_S3_ACCESS_KEY_ID=test
export IL2_WITNESS_S3_SECRET_ACCESS_KEY=test-secret
export IL2_WITNESS_S3_REGION=us-east-1
PYTHONPATH="$ROOT" "$VENV" "$LIVE/live_run.py"

echo "RELEASE GATE GREEN"
