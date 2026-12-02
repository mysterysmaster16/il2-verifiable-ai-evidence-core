// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

// Partner-supplied Rust parity integration test, forwarded by David 2026-11-28.
//
// STATUS: reference copy. Saved verbatim as received (updated version with
// the pre/post-logs leaf delta check). NOT yet wired into the crate.
//
// WHAT CHANGED (2026-11-28 update): snapshots leaves.jsonl right after
// /v1/traces (count_before_logs) and again after /v1/logs
// (leaves_after_logs), asserting added_count == 1 and verifying the newly
// appended line carries "signal_kind":"genai_log". Any non-GenAI log record
// that produces an extra leaf fails the assertion immediately.
//
// ARCHITECTURAL NOTE (Muse, 2026-11-28): this test assumes the adapter is a
// STANDALONE binary named `il2_sidecar_adapter` with env vars
// IL2_SIDECAR_HOST / IL2_SIDECAR_PORT / IL2_SIDECAR_STATE_DIR and a JSONL
// state dir (leaves.jsonl, failures.json) — i.e. the Python starter's
// architecture. The reconciled design puts the adapter INSIDE the existing
// Rust sidecar (SQLite store, checkpoints, witness pipeline), which has no
// leaves.jsonl and no IL2_SIDECAR_STATE_DIR. Before this test can run
// against the Rust sidecar it must be adapted: the HTTP assertions (200 on
// valid traces/logs, 400 on metrics/bad-schema/malformed, redaction in
// persisted leaves, source_trust marker, no previous_witness_hash in
// leaves, leaf-delta == 1 for the mixed logs fixture) carry over; the
// state-dir assertions (leaves.jsonl line count, failures.json dropped
// count) must be re-expressed against the sidecar's store/export (e.g. via
// the audit export + failures reconciliation). The oracle-parity step
// (canonical bytes -> SHA-256) needs no adaptation.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// RAII guard for child sidecar process + temporary state directory cleanup
// ---------------------------------------------------------------------------
struct SidecarHarness {
    addr: String,
    state_dir: PathBuf,
    child: Option<Child>,
}

impl SidecarHarness {
    fn start(binary_path: &Path, policy_pack_id: &str) -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("failed to bind ephemeral port: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("failed to read local_addr: {e}"))?
            .port();
        drop(listener);

        let addr = format!("127.0.0.1:{port}");
        let unique_suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let state_dir = std::env::temp_dir().join(format!(
            "il2_sidecar_parity_{}_{}_{unique_suffix}",
            std::process::id(),
            port
        ));
        fs::create_dir_all(&state_dir)
            .map_err(|e| format!("failed creating temp state_dir {}: {e}", state_dir.display()))?;

        let child = Command::new(binary_path)
            .env("IL2_SIDECAR_HOST", "127.0.0.1")
            .env("IL2_SIDECAR_PORT", port.to_string())
            .env("IL2_SIDECAR_STATE_DIR", &state_dir)
            .env("IL2_POLICY_PACK_ID", policy_pack_id)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed spawning sidecar {}: {e}", binary_path.display()))?;

        let mut harness = Self {
            addr,
            state_dir,
            child: Some(child),
        };

        harness.wait_until_healthy(Duration::from_secs(5))?;
        Ok(harness)
    }

    fn wait_until_healthy(&mut self, timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(child) = self.child.as_mut() {
                if let Some(status) = child.try_wait().map_err(|e| format!("try_wait failed: {e}"))? {
                    let mut stderr_out = String::new();
                    if let Some(mut err) = child.stderr.take() {
                        let _ = err.read_to_string(&mut stderr_out);
                    }
                    self.child = None;
                    return Err(format!(
                        "sidecar exited early with {status}; stderr: {stderr_out}"
                    ));
                }
            }

            if let Ok(resp) = send_http_request(&self.addr, "GET", "/healthz", &[]) {
                if resp.status == 200 {
                    return Ok(());
                }
            }

            if Instant::now() >= deadline {
                return Err(format!("timed out waiting for /healthz on {}", self.addr));
            }
            thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for SidecarHarness {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if self.state_dir.exists() {
            let _ = fs::remove_dir_all(&self.state_dir);
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal std-only SHA-256 (FIPS 180-4) for zero-dependency test assertions
// ---------------------------------------------------------------------------
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h0] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h0
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h0 = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(h0);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        for b in word.to_be_bytes() {
            out.push_str(&format!("{:02x}", b));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Minimal synchronous HTTP/1.1 client over std::net::TcpStream
// ---------------------------------------------------------------------------
struct HttpResponse {
    status: u16,
    body: String,
}

fn send_http_request(addr: &str, method: &str, path: &str, body: &[u8]) -> Result<HttpResponse, String> {
    let mut stream = TcpStream::connect(addr).map_err(|e| format!("connect failed: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("set_read_timeout failed: {e}"))?;

    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).map_err(|e| format!("write headers failed: {e}"))?;
    if !body.is_empty() {
        stream.write_all(body).map_err(|e| format!("write body failed: {e}"))?;
    }
    stream.flush().map_err(|e| format!("flush failed: {e}"))?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).map_err(|e| format!("read failed: {e}"))?;
    let raw_str = String::from_utf8_lossy(&raw);

    let (head, resp_body) = raw_str
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response: missing header terminator".to_string())?;

    let status_line = head.lines().next().ok_or_else(|| "missing status line".to_string())?;
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("missing status code in '{status_line}'"))?
        .parse()
        .map_err(|e| format!("invalid status code: {e}"))?;

    Ok(HttpResponse {
        status: status_code,
        body: resp_body.to_string(),
    })
}

// ---------------------------------------------------------------------------
// Lightweight JSON string-field extractor (no external crates)
// ---------------------------------------------------------------------------
fn extract_json_string_array(json_text: &str, key: &str) -> Vec<String> {
    let needle = format!("\"{key}\"");
    let mut results = Vec::new();
    let mut search_from = 0;

    while let Some(key_pos) = json_text[search_from..].find(&needle) {
        let abs_key_pos = search_from + key_pos + needle.len();
        let rest = json_text[abs_key_pos..].trim_start();
        if !rest.starts_with(':') {
            search_from = abs_key_pos;
            continue;
        }
        let after_colon = rest[1..].trim_start();
        if !after_colon.starts_with('"') {
            search_from = abs_key_pos;
            continue;
        }

        let mut chars = after_colon[1..].char_indices();
        let mut val = String::new();
        let mut escaped = false;
        let mut end_offset = 0;

        while let Some((idx, ch)) = chars.next() {
            if escaped {
                match ch {
                    '"' => val.push('"'),
                    '\\' => val.push('\\'),
                    'n' => val.push('\n'),
                    'r' => val.push('\r'),
                    't' => val.push('\t'),
                    'u' => {
                        let hex_part: String = chars.by_ref().take(4).map(|(_, c)| c).collect();
                        if let Ok(code) = u32::from_str_radix(&hex_part, 16) {
                            if let Some(decoded) = char::from_u32(code) {
                                val.push(decoded);
                            }
                        }
                    }
                    other => val.push(other),
                }
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                end_offset = idx + 1;
                break;
            } else {
                val.push(ch);
            }
        }

        results.push(val);
        search_from = abs_key_pos + (after_colon.len() - rest.len()) + 1 + end_offset;
    }

    results
}

fn read_leaf_lines(leaves_path: &Path) -> Vec<String> {
    let content = fs::read_to_string(leaves_path)
        .unwrap_or_else(|e| panic!("failed reading {}: {e}", leaves_path.display()));
    content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

fn fixtures_dir() -> PathBuf {
    std::env::var("IL2_PARITY_FIXTURES_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("otel_parity_fixtures"))
}

fn resolve_sidecar_binary() -> PathBuf {
    if let Ok(explicit) = std::env::var("IL2_SIDECAR_BIN") {
        return PathBuf::from(explicit);
    }
    if let Ok(cargo_bin) = std::env::var("CARGO_BIN_EXE_il2_sidecar_adapter") {
        return PathBuf::from(cargo_bin);
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let debug_bin = manifest.join("target").join("debug").join("il2_sidecar_adapter");
    if debug_bin.exists() {
        return debug_bin;
    }
    manifest.join("target").join("release").join("il2_sidecar_adapter")
}

#[test]
fn ephemeral_sidecar_oracle_redaction_and_400_faults() {
    let binary_path = resolve_sidecar_binary();
    assert!(
        binary_path.exists(),
        "sidecar binary not found at {}; build it first or set IL2_SIDECAR_BIN",
        binary_path.display()
    );

    let dir = fixtures_dir();
    let oracle_text = fs::read_to_string(dir.join("oracle_expected.json"))
        .expect("failed reading oracle_expected.json");
    let traces_bytes = fs::read(dir.join("01_traces_valid.json"))
        .expect("failed reading 01_traces_valid.json");
    let logs_bytes = fs::read(dir.join("02_logs_genai_and_non_genai.json"))
        .expect("failed reading 02_logs_genai_and_non_genai.json");
    let metrics_bytes = fs::read(dir.join("03_metrics_deferred_400.json"))
        .expect("failed reading 03_metrics_deferred_400.json");
    let bad_schema_bytes = fs::read(dir.join("04_bad_schema_400.json"))
        .expect("failed reading 04_bad_schema_400.json");
    let malformed_json_bytes = fs::read(dir.join("05_malformed_json.txt"))
        .expect("failed reading 05_malformed_json.txt");

    let expected_hashes = extract_json_string_array(&oracle_text, "leaf_sha256");
    let expected_canonical_bytes = extract_json_string_array(&oracle_text, "canonical_json_ascii");
    assert!(!expected_hashes.is_empty(), "oracle_expected.json missing leaf_sha256");
    assert_eq!(
        expected_hashes.len(),
        expected_canonical_bytes.len(),
        "mismatched canonical_json_ascii and leaf_sha256 counts"
    );

    // 1. Validate oracle canonical JSON bytes -> SHA-256 digests
    for (idx, (canon_str, expected_hash)) in expected_canonical_bytes
        .iter()
        .zip(expected_hashes.iter())
        .enumerate()
    {
        let computed = sha256_hex(canon_str.as_bytes());
        assert_eq!(
            &computed, expected_hash,
            "oracle leaf #{idx} sha256 mismatch"
        );
    }

    // 2. Spawn sidecar on an ephemeral port with a clean temporary state directory
    let harness = SidecarHarness::start(&binary_path, "oracle-parity-v1")
        .unwrap_or_else(|e| panic!("failed starting sidecar harness: {e}"));

    // 3. Post valid OTLP traces and measure leaf count before posting mixed GenAI + non-GenAI logs
    let trace_resp = send_http_request(&harness.addr, "POST", "/v1/traces", &traces_bytes)
        .expect("POST /v1/traces request failed");
    assert_eq!(
        trace_resp.status, 200,
        "expected 200 on valid traces, got {}: {}",
        trace_resp.status, trace_resp.body
    );

    let leaves_path = harness.state_dir.join("leaves.jsonl");
    assert!(
        leaves_path.exists(),
        "expected leaves.jsonl in temporary state_dir {}",
        harness.state_dir.display()
    );
    let leaves_after_traces = read_leaf_lines(&leaves_path);
    let count_before_logs = leaves_after_traces.len();

    // 4. Post 02_logs_genai_and_non_genai.json and assert strictly 1 new leaf (GenAI only; non-GenAI skipped)
    let logs_resp = send_http_request(&harness.addr, "POST", "/v1/logs", &logs_bytes)
        .expect("POST /v1/logs request failed");
    assert_eq!(
        logs_resp.status, 200,
        "expected 200 on valid logs, got {}: {}",
        logs_resp.status, logs_resp.body
    );

    let leaves_after_logs = read_leaf_lines(&leaves_path);
    let added_count = leaves_after_logs.len().saturating_sub(count_before_logs);
    assert_eq!(
        added_count, 1,
        "expected /v1/logs on 02_logs_genai_and_non_genai.json to append strictly 1 GenAI leaf and 0 non-GenAI leaves, got added={} (before={}, after={})",
        added_count,
        count_before_logs,
        leaves_after_logs.len()
    );

    let added_leaf = &leaves_after_logs[count_before_logs];
    assert!(
        added_leaf.contains("\"signal_kind\":\"genai_log\""),
        "appended log leaf must have signal_kind=\"genai_log\", got: {added_leaf}"
    );
    assert_eq!(
        leaves_after_logs.len(),
        expected_hashes.len(),
        "total persisted leaf count did not match oracle expected count"
    );

    // 5. Verify all persisted leaves for redaction, trust boundary, and checkpoint-only ancestry
    for line in &leaves_after_logs {
        assert!(
            !line.contains("RAW_PROMPT_SECRET_NEVER_IN_HASH"),
            "raw prompt leaked into leaf"
        );
        assert!(
            !line.contains("sk-proj-secret-token-9999"),
            "raw api_key leaked into leaf"
        );
        assert!(
            !line.contains("RAW_COMPLETION_SECRET_NEVER_IN_HASH"),
            "raw completion leaked into leaf"
        );
        assert!(
            line.contains("\"source_trust\":\"client_asserted_untrusted\""),
            "missing client_asserted_untrusted on leaf"
        );
        assert!(
            !line.contains("\"previous_witness_hash\""),
            "previous_witness_hash must not appear inside leaves"
        );
    }

    // 6. Assert HTTP 400 on metrics, bad schema, and malformed JSON fixtures
    let fault_cases = [
        ("/v1/metrics", &metrics_bytes, "metrics endpoint"),
        ("/v1/traces", &bad_schema_bytes, "bad schema payload"),
        ("/v1/traces", &malformed_json_bytes, "malformed JSON payload"),
    ];

    for (route, payload, label) in fault_cases {
        let resp = send_http_request(&harness.addr, "POST", route, payload)
            .unwrap_or_else(|e| panic!("fault request for {label} failed: {e}"));
        assert_eq!(
            resp.status, 400,
            "expected HTTP 400 for {label} on {route}, got {}: {}",
            resp.status, resp.body
        );
    }

    // 7. Verify failures.json reflects dropped faults
    let failures_path = harness.state_dir.join("failures.json");
    assert!(failures_path.exists(), "expected failures.json in temp state_dir");
    let failures_text = fs::read_to_string(&failures_path).expect("failed reading failures.json");
    assert!(
        !failures_text.contains("\"dropped\":0") && !failures_text.contains("\"dropped\": 0"),
        "expected non-zero dropped count after 400 fault cases: {failures_text}"
    );

    // SidecarHarness::drop automatically kills the child process and removes state_dir
}
