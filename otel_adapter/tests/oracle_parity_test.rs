// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

// Partner-supplied Rust parity integration test, TIGHTENED to the real
// sidecar (Muse, 2026-11-28) from the SQLite-aware reference copy.
// Supersedes the JSONL version (archived as oracle_parity_test_jsonl_v1.rs).
//
// Tightening (per the build agent's schema answers, verified against
// il2_sidecar_rs/src/store.rs and tools/run_otel_live_test.py):
// - Real store schema: leaves(seq INTEGER PK 0-based, leaf_json TEXT,
//   leaf_hash BLOB). Query is SELECT seq, leaf_json FROM leaves ORDER BY
//   seq ASC; leaf_json is parsed per row. There is NO signal_kind /
//   leaf_sha256 / id column and NO failures table.
// - No failures table (OperatorFailure is proposed, not built): step 7
//   counts OTEL_REFUSED leaves in the store (== 3 after the three 400s).
// - Harness boots a REAL scratch sidecar with the live driver's env:
//   IL2_LISTEN_ADDR, IL2_STORE_PATH, IL2_NODE_ID, IL2_POLICY_FINGERPRINT,
//   IL2_CHECKPOINT_EPOCH, IL2_GENESIS_PATH, IL2_UPSTREAM_URL (mock 11434),
//   IL2_TSA_MODE + mock URIs + cert (mock 18080), IL2_CUSTODY_PROVIDER=pkcs11
//   + SOFTHSM2_CONF / IL2_HSM_*, IL2_GATEWAY_SECRET, IL2_FLEET_AUTHORITIES /
//   IL2_FLEET_NODES (from il2_staging_d1/gossip_keys.json), IL2_OPERATORS /
//   IL2_OPERATOR_THRESHOLD, IL2_RATE_HTTP_MUTATION. No witness backends.
// - All POSTs carry Authorization: Bearer <gateway secret>; without it
//   the sidecar 401s.
// - Oracle-hash check reads leaf_sha256/leaf_seqs from the POST response
//   bodies (the hash is not persisted anywhere) with explicit substitution
//   of the sidecar-assigned seq and policy_pack_id (null — no scope pack
//   is loaded) into the oracle canonical bytes.
// - Step 4 total-count filters to event == "OTEL_SPAN" (the boot leaf
//   precedes the traces, so raw totals are 3, not 2); the delta check
//   still runs on totals.
// - Step 5 previous_witness_hash check counts occurrences per leaf JSON:
//   trace == 1 (inside attributes), log == 0. A top-level copy would make
//   the trace count 2.
// - Step 5 api_key check asserts the oracle redaction digest
//   "[REDACTED:sha256:8c4ccbf9ee8eebb0]" on the trace leaf (a hash, not
//   the secret).
//
// Run: cargo build && IL2_SIDECAR_BIN=target/debug/il2_sidecar cargo test
//   --test oracle_parity_test ephemeral_sidecar_oracle_redaction_and_400_faults -- --nocapture
// Env overrides: IL2_PARITY_FIXTURES_DIR (default
//   <workspace>/otel_adapter/otel_parity_fixtures).

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Store / export discovery
// ---------------------------------------------------------------------------
const EXPORT_FILE_CANDIDATES: &[&str] = &["export.json", "audit_export.json", "leaves.jsonl"];

// Real queries (store.rs: leaves(seq INTEGER PRIMARY KEY, leaf_json TEXT,
// leaf_hash BLOB); no failures table).
const LEAVES_SQL: &str = "SELECT seq, leaf_json FROM leaves ORDER BY seq ASC;";

struct PersistedLeaf {
    seq: u64,
    event: String,
    signal_kind: String,
    raw_record: String,
}

struct StoreSnapshot {
    leaves: Vec<PersistedLeaf>,
}

impl StoreSnapshot {
    fn otel_span_count(&self) -> usize {
        self.leaves
            .iter()
            .filter(|l| l.event == "OTEL_SPAN")
            .count()
    }

    fn refused_count(&self) -> usize {
        self.leaves
            .iter()
            .filter(|l| l.event == "OTEL_REFUSED")
            .count()
    }
}

// ---------------------------------------------------------------------------
// Workspace / staging paths
// ---------------------------------------------------------------------------
fn workspace_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crate dir must have a parent (workspace root)")
        .to_path_buf()
}

fn staging_dir() -> PathBuf {
    workspace_dir().join("il2_staging_d1")
}

// ---------------------------------------------------------------------------
// RAII guard for child sidecar process + temporary state directory cleanup
// ---------------------------------------------------------------------------
struct SidecarHarness {
    addr: String,
    state_dir: PathBuf,
    store_path: PathBuf,
    gateway_secret: String,
    child: Option<Child>,
}

fn random_gateway_secret() -> String {
    // FIX (Muse, 2026-11-28): the first version used fs::read on
    // /dev/urandom, which never EOFs — the Vec grew unboundedly (~200 MB
    // every 2 s) until the OOM killer fired. Read exactly 32 bytes.
    let mut buf = [0u8; 32];
    fs::File::open("/dev/urandom")
        .expect("failed opening /dev/urandom")
        .read_exact(&mut buf)
        .expect("failed reading /dev/urandom");
    buf.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Build IL2_FLEET_AUTHORITIES (comma-joined authority pubkeys) and
/// IL2_FLEET_NODES (sha256(id):pub_b64 for source + peers) from the staging
/// gossip_keys.json. Document order is source, authorities, peers.
fn fleet_env() -> Result<(String, String), String> {
    let text = fs::read_to_string(staging_dir().join("gossip_keys.json"))
        .map_err(|e| format!("failed reading gossip_keys.json: {e}"))?;
    let pubkeys = extract_json_strings(&text, "pub_b64");
    let ids = extract_json_strings(&text, "id");
    if pubkeys.len() != 10 {
        return Err(format!(
            "gossip_keys.json shape changed: expected 10 pub_b64 values (source + 5 authorities + 4 peers), got {}",
            pubkeys.len()
        ));
    }
    if ids.len() != 5 {
        return Err(format!(
            "gossip_keys.json shape changed: expected 5 id values (source + 4 peers), got {}",
            ids.len()
        ));
    }
    let authorities = pubkeys[1..6].join(",");
    let mut nodes: Vec<String> = Vec::new();
    nodes.push(format!("{}:{}", sha256_hex(ids[0].as_bytes()), pubkeys[0]));
    for i in 0..4 {
        nodes.push(format!(
            "{}:{}",
            sha256_hex(ids[1 + i].as_bytes()),
            pubkeys[6 + i]
        ));
    }
    Ok((authorities, nodes.join(",")))
}

impl SidecarHarness {
    fn start(binary_path: &Path) -> Result<Self, String> {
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
        let store_path = state_dir.join("il2_sidecar.db");
        let gateway_secret = random_gateway_secret();

        let (fleet_authorities, fleet_nodes) = fleet_env()?;
        let ws = workspace_dir();
        let stage = staging_dir();

        let child = Command::new(binary_path)
            .current_dir(ws.join("il2_sidecar_rs"))
            .env("VIRTUAL_ENV", ws.join("il2venv"))
            .env("IL2_VENV", ws.join("il2venv"))
            .env("SOFTHSM2_CONF", ws.join("softhsm").join("softhsm2.conf"))
            .env("IL2_UPSTREAM_URL", "http://127.0.0.1:11434")
            .env("IL2_LISTEN_ADDR", &addr)
            .env("IL2_STORE_PATH", &store_path)
            .env("IL2_NODE_ID", "sidecar-parity-test-01")
            .env("IL2_POLICY_FINGERPRINT", "test-policy")
            .env("IL2_CHECKPOINT_EPOCH", "4")
            .env("IL2_SUPER_CHECKPOINT_EVERY", "5")
            .env("IL2_CUSTODY_PROVIDER", "pkcs11")
            .env("IL2_HSM_MODULE_PATH", "/usr/lib/softhsm/libsofthsm2.so")
            .env("IL2_HSM_SLOT_LABEL", "il2-live")
            .env("IL2_HSM_PIN_ENV_VAR", "IL2_HSM_PIN")
            .env("IL2_HSM_PIN", "1234")
            .env("IL2_TSA_MODE", "rfc3161_commercial")
            .env("IL2_TSA_PRIMARY_URI", "http://127.0.0.1:18080")
            .env("IL2_TSA_SECONDARY_URI", "http://127.0.0.1:18080")
            .env("IL2_TSA_CERT_PATH", stage.join("il2_tsa").join("tsa_cert.der"))
            .env("IL2_TSA_STRICT_VERIFICATION", "true")
            .env("IL2_GATEWAY_SECRET", &gateway_secret)
            .env("IL2_RATE_HTTP_MUTATION", "100/100")
            .env("IL2_FLEET_AUTHORITIES", &fleet_authorities)
            .env("IL2_FLEET_NODES", &fleet_nodes)
            .env(
                "IL2_OPERATORS",
                "operator-1:AOPFa5GrCgFxdLlmRer5KDZs264eh/0hv4ZmHYbz5+8=,operator-2:PvCJWQMwKMj8b8bUkaElSOeN9q77LXwsGQw/eM7z9Qs=,operator-3:wFDFY3pE+oYp//PMzOIwDLNipj2Z2V/FQUUmb0MyRFo=",
            )
            .env("IL2_OPERATOR_THRESHOLD", "2")
            .env("IL2_GENESIS_PATH", stage.join("il2_genesis.json"))
            .env_remove("IL2_WITNESS_BACKENDS")
            .env_remove("IL2_WITNESS_REKOR_URL")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed spawning sidecar {}: {e}", binary_path.display()))?;

        let mut harness = Self {
            addr,
            state_dir,
            store_path,
            gateway_secret,
            child: Some(child),
        };

        harness.wait_until_healthy(Duration::from_secs(30))?;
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

            if let Ok(resp) = send_http_request(&self.addr, "GET", "/healthz", &[], None) {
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

fn send_http_request(
    addr: &str,
    method: &str,
    path: &str,
    body: &[u8],
    bearer: Option<&str>,
) -> Result<HttpResponse, String> {
    let mut stream = TcpStream::connect(addr).map_err(|e| format!("connect failed: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("set_read_timeout failed: {e}"))?;

    let auth_header = match bearer {
        Some(token) => format!("Authorization: Bearer {token}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_header}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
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
// Lightweight JSON string & number helpers (no external crates)
// ---------------------------------------------------------------------------
fn extract_json_strings(json_text: &str, key: &str) -> Vec<String> {
    let needle = format!("\"{key}\"");
    let mut results = Vec::new();
    let mut search_from = 0;

    while let Some(key_pos) = json_text[search_from..].find(&needle) {
        let abs_key_pos = search_from + key_pos + needle.len();
        // FIX (Muse, 2026-11-28): skip matches whose opening quote is
        // escaped — the key sits inside a string value, not at the JSON
        // structural level. The oracle's canonical_json_ascii values embed
        // escaped \"leaf_sha256\" keys, and SQLite rows embed escaped
        // \"seq\" keys inside leaf_json strings; a naive scan counts those
        // and overcounts (4 leaf_sha256 vs 2 real ones).
        let quote_pos = search_from + key_pos;
        if quote_pos > 0 && json_text.as_bytes()[quote_pos - 1] == b'\\' {
            search_from = quote_pos + 1;
            continue;
        }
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
        // FIX (Muse, 2026-11-28): the partner's original expression had
        // the offset backwards — (after_colon.len() - rest.len()) — which
        // underflows, since after_colon is a suffix of rest (rest minus
        // ':' minus leading whitespace). In debug it panics; in release it
        // wraps and the scan stops after the first match. The offset of
        // after_colon within rest is (rest.len() - after_colon.len()).
        search_from = abs_key_pos + (rest.len() - after_colon.len()) + 1 + end_offset;
    }

    results
}

/// String elements of a `"key": ["a", "b"]` array value, in order.
/// (extract_json_strings only handles bare string values; the sidecar's
/// POST responses carry leaf_sha256 as an array.)
fn extract_json_string_array(json_text: &str, key: &str) -> Vec<String> {
    let needle = format!("\"{key}\"");
    let mut results = Vec::new();
    let key_pos = match json_text.find(&needle) {
        Some(p) => p,
        None => return results,
    };
    let after_key = &json_text[key_pos + needle.len()..];
    let after_colon = match after_key.trim_start().strip_prefix(':') {
        Some(s) => s.trim_start(),
        None => return results,
    };
    let inner = match after_colon.strip_prefix('[') {
        Some(s) => s,
        None => return results,
    };
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if ch == ']' {
            break;
        }
        if ch != '"' {
            i += 1;
            continue;
        }
        // Parse a JSON string starting at the opening quote.
        let mut val = String::new();
        let mut escaped = false;
        i += 1;
        while i < bytes.len() {
            let c = bytes[i] as char;
            if escaped {
                match c {
                    '"' => val.push('"'),
                    '\\' => val.push('\\'),
                    'n' => val.push('\n'),
                    'r' => val.push('\r'),
                    't' => val.push('\t'),
                    'u' => {
                        if i + 4 < bytes.len() {
                            let hex_part = &inner[i + 1..i + 5];
                            if let Ok(code) = u32::from_str_radix(hex_part, 16) {
                                if let Some(decoded) = char::from_u32(code) {
                                    val.push(decoded);
                                }
                            }
                            i += 4;
                        }
                    }
                    other => val.push(other),
                }
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                break;
            } else {
                val.push(c);
            }
            i += 1;
        }
        results.push(val);
        i += 1;
    }
    results
}

fn extract_first_json_u64(json_text: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let key_pos = json_text.find(&needle)?;
    let after_key = &json_text[key_pos + needle.len()..];
    let after_colon = after_key.trim_start().strip_prefix(':')?.trim_start();
    let digits: String = after_colon.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

/// All u64 values for `key` in document order. After the colon, accepts
/// either a bare number or a bracketed array of numbers.
fn extract_json_u64_all(json_text: &str, key: &str) -> Vec<u64> {
    let needle = format!("\"{key}\"");
    let mut results = Vec::new();
    let mut search_from = 0;

    while let Some(key_pos) = json_text[search_from..].find(&needle) {
        let abs_key_pos = search_from + key_pos + needle.len();
        // Skip escaped keys inside string values (see extract_json_strings).
        let quote_pos = search_from + key_pos;
        if quote_pos > 0 && json_text.as_bytes()[quote_pos - 1] == b'\\' {
            search_from = quote_pos + 1;
            continue;
        }
        let rest = json_text[abs_key_pos..].trim_start();
        if !rest.starts_with(':') {
            search_from = abs_key_pos;
            continue;
        }
        let after_colon = rest[1..].trim_start();
        if after_colon.starts_with('[') {
            let inner: String = after_colon[1..]
                .chars()
                .take_while(|c| *c != ']')
                .collect();
            for part in inner.split(',') {
                let digits: String = part
                    .trim()
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if let Ok(n) = digits.parse::<u64>() {
                    results.push(n);
                }
            }
            search_from = abs_key_pos + needle.len();
        } else {
            let digits: String = after_colon
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(n) = digits.parse::<u64>() {
                results.push(n);
            }
            search_from = abs_key_pos;
        }
    }

    results
}

fn count_substring(haystack: &str, needle: &str) -> usize {
    haystack.matches(needle).count()
}

/// Deduplicate string values preserving first-seen order. The oracle
/// records each leaf's hash twice (once at the leaf-entry level, once
/// inside redacted_record — verified identical); the scanner returns both.
fn dedupe_preserving_order(values: Vec<String>) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    for v in values {
        if !seen.contains(&v) {
            seen.push(v);
        }
    }
    seen
}

/// Recompute an oracle leaf hash for the sidecar's deployment-assigned
/// fields: seq and policy_pack_id are the sidecar's own (boot leaf shifts
/// seq; no scope pack is loaded, so policy_pack_id is null), while every
/// span-derived byte must match the oracle exactly.
fn oracle_hash_with_substitutions(canonical_json_ascii: &str, actual_seq: u64) -> String {
    let oracle_seq = extract_first_json_u64(canonical_json_ascii, "seq")
        .expect("oracle canonical bytes must carry a seq");
    // Presence checks, not change checks: the actual seq may numerically
    // equal the oracle seq (trace=1, log=2 with the boot leaf at seq 0),
    // in which case the substitution is a correct no-op.
    assert!(
        canonical_json_ascii.contains(&format!("\"seq\":{oracle_seq}")),
        "oracle canonical bytes lack the seq field"
    );
    let replaced_seq = canonical_json_ascii.replacen(
        &format!("\"seq\":{oracle_seq}"),
        &format!("\"seq\":{actual_seq}"),
        1,
    );
    assert!(
        replaced_seq.contains("\"policy_pack_id\":\"oracle-parity-v1\""),
        "oracle canonical bytes lack the oracle policy_pack_id"
    );
    let replaced_policy = replaced_seq.replacen(
        "\"policy_pack_id\":\"oracle-parity-v1\"",
        "\"policy_pack_id\":null",
        1,
    );
    sha256_hex(replaced_policy.as_bytes())
}

fn query_sqlite_json_rows(db_path: &Path, sql: &str) -> Result<String, String> {
    let output = Command::new("sqlite3")
        .arg("-json")
        .arg(db_path)
        .arg(sql)
        .output()
        .map_err(|e| format!("failed running sqlite3 on {}: {e}", db_path.display()))?;
    if !output.status.success() {
        return Err(format!(
            "sqlite3 query failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

fn load_store_snapshot(harness: &SidecarHarness) -> StoreSnapshot {
    // 1. SQLite store (the harness's store path; the sidecar writes it).
    if harness.store_path.exists() {
        if let Ok(rows_json) = query_sqlite_json_rows(&harness.store_path, LEAVES_SQL) {
            let seqs = extract_json_u64_all(&rows_json, "seq");
            let leaf_jsons = extract_json_strings(&rows_json, "leaf_json");
            let leaves = seqs
                .into_iter()
                .zip(leaf_jsons.into_iter())
                .map(|(seq, leaf_json)| PersistedLeaf {
                    event: extract_json_strings(&leaf_json, "event")
                        .into_iter()
                        .next()
                        .unwrap_or_default(),
                    signal_kind: extract_json_strings(&leaf_json, "signal_kind")
                        .into_iter()
                        .next()
                        .unwrap_or_default(),
                    raw_record: leaf_json,
                    seq,
                })
                .collect();
            return StoreSnapshot { leaves };
        }
    }

    // 2. Export / state files in state_dir (fallback; not expected for the
    //    real sidecar, which persists to SQLite).
    for name in EXPORT_FILE_CANDIDATES {
        let p = harness.state_dir.join(name);
        if p.exists() {
            if let Ok(content) = fs::read_to_string(&p) {
                let events = extract_json_strings(&content, "event");
                let kinds = extract_json_strings(&content, "signal_kind");
                if !events.is_empty() {
                    let leaves = events
                        .into_iter()
                        .enumerate()
                        .map(|(i, event)| PersistedLeaf {
                            seq: i as u64,
                            event,
                            signal_kind: kinds.get(i).cloned().unwrap_or_default(),
                            raw_record: content.clone(),
                        })
                        .collect();
                    return StoreSnapshot { leaves };
                }
            }
        }
    }

    // 3. No store readable: empty snapshot (assertions below fail loudly).
    StoreSnapshot { leaves: Vec::new() }
}

fn fixtures_dir() -> PathBuf {
    std::env::var("IL2_PARITY_FIXTURES_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| workspace_dir().join("otel_adapter").join("otel_parity_fixtures"))
}

fn resolve_sidecar_binary() -> PathBuf {
    if let Ok(explicit) = std::env::var("IL2_SIDECAR_BIN") {
        return PathBuf::from(explicit);
    }
    if let Ok(cargo_bin) = std::env::var("CARGO_BIN_EXE_il2_sidecar") {
        return PathBuf::from(cargo_bin);
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let debug_bin = manifest.join("target").join("debug").join("il2_sidecar");
    if debug_bin.exists() {
        return debug_bin;
    }
    manifest.join("target").join("release").join("il2_sidecar")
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

    let expected_hashes = dedupe_preserving_order(extract_json_strings(&oracle_text, "leaf_sha256"));
    let expected_canonical_bytes = extract_json_strings(&oracle_text, "canonical_json_ascii");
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

    // 2. Spawn a scratch sidecar on an ephemeral port with a clean store
    let harness = SidecarHarness::start(&binary_path)
        .unwrap_or_else(|e| panic!("failed starting sidecar harness: {e}"));
    let bearer = Some(harness.gateway_secret.as_str());

    // 3. Post valid OTLP traces; verify the oracle hash from the response
    //    (leaf_sha256 is not persisted anywhere) and snapshot the store.
    let trace_resp = send_http_request(&harness.addr, "POST", "/v1/traces", &traces_bytes, bearer)
        .expect("POST /v1/traces request failed");
    assert_eq!(
        trace_resp.status, 200,
        "expected 200 on valid traces, got {}: {}",
        trace_resp.status, trace_resp.body
    );
    let trace_hashes = extract_json_string_array(&trace_resp.body, "leaf_sha256");
    let trace_seqs = extract_json_u64_all(&trace_resp.body, "leaf_seqs");
    assert_eq!(trace_hashes.len(), 1, "expected exactly 1 trace leaf hash in response");
    assert_eq!(trace_seqs.len(), 1, "expected exactly 1 trace leaf seq in response");
    assert_eq!(
        trace_hashes[0],
        oracle_hash_with_substitutions(&expected_canonical_bytes[0], trace_seqs[0]),
        "trace leaf hash does not match the oracle (seq {})",
        trace_seqs[0]
    );

    let snap_after_traces = load_store_snapshot(&harness);
    let count_before_logs = snap_after_traces.leaves.len();
    assert!(
        count_before_logs >= 1,
        "expected at least 1 persisted leaf after /v1/traces, got 0"
    );
    let stored_trace_leaf = snap_after_traces
        .leaves
        .iter()
        .find(|l| l.event == "OTEL_SPAN" && l.signal_kind == "trace_span")
        .expect("trace_span leaf missing from store after /v1/traces");
    assert_eq!(
        stored_trace_leaf.seq, trace_seqs[0],
        "stored trace leaf seq must match the response leaf_seq"
    );

    // 4. Post 02_logs_genai_and_non_genai.json and assert strictly 1 new
    //    leaf (GenAI only; non-GenAI skipped). OTEL_SPAN total must equal
    //    the oracle leaf count (the boot leaf precedes the traces).
    let logs_resp = send_http_request(&harness.addr, "POST", "/v1/logs", &logs_bytes, bearer)
        .expect("POST /v1/logs request failed");
    assert_eq!(
        logs_resp.status, 200,
        "expected 200 on valid logs, got {}: {}",
        logs_resp.status, logs_resp.body
    );
    let log_hashes = extract_json_string_array(&logs_resp.body, "leaf_sha256");
    let log_seqs = extract_json_u64_all(&logs_resp.body, "leaf_seqs");
    assert_eq!(log_hashes.len(), 1, "expected exactly 1 log leaf hash in response");
    assert_eq!(log_seqs.len(), 1, "expected exactly 1 log leaf seq in response");
    assert_eq!(
        log_hashes[0],
        oracle_hash_with_substitutions(&expected_canonical_bytes[1], log_seqs[0]),
        "log leaf hash does not match the oracle (seq {})",
        log_seqs[0]
    );

    let snap_after_logs = load_store_snapshot(&harness);
    let added_count = snap_after_logs.leaves.len().saturating_sub(count_before_logs);
    assert_eq!(
        added_count, 1,
        "expected /v1/logs on 02_logs_genai_and_non_genai.json to append strictly 1 GenAI leaf and 0 non-GenAI leaves, got added={} (before={}, after={})",
        added_count,
        count_before_logs,
        snap_after_logs.leaves.len()
    );

    let added_leaf = &snap_after_logs.leaves[count_before_logs];
    assert_eq!(
        added_leaf.signal_kind, "genai_log",
        "appended log leaf must have signal_kind=\"genai_log\", got: {}",
        added_leaf.signal_kind
    );
    assert_eq!(
        added_leaf.seq, log_seqs[0],
        "appended log leaf seq must match the response leaf_seq"
    );
    assert_eq!(
        snap_after_logs.otel_span_count(),
        expected_hashes.len(),
        "OTEL_SPAN leaf count did not match oracle expected count"
    );

    // 5. Verify redaction and trust boundary on persisted store records
    let otel_leaves: Vec<&PersistedLeaf> = snap_after_logs
        .leaves
        .iter()
        .filter(|l| l.event == "OTEL_SPAN")
        .collect();
    assert_eq!(otel_leaves.len(), 2, "expected exactly 2 OTEL_SPAN leaves");
    for leaf in &otel_leaves {
        assert!(
            !leaf.raw_record.contains("RAW_PROMPT_SECRET_NEVER_IN_HASH"),
            "raw prompt leaked into persisted record"
        );
        assert!(
            !leaf.raw_record.contains("sk-proj-secret-token-9999"),
            "raw api_key leaked into persisted record"
        );
        assert!(
            !leaf.raw_record.contains("RAW_COMPLETION_SECRET_NEVER_IN_HASH"),
            "raw completion leaked into persisted record"
        );
        assert!(
            leaf.raw_record.contains("[REDACTED:sha256:"),
            "no redaction digest found on persisted OTEL leaf"
        );
        if leaf.raw_record.contains("\"source_trust\"") {
            assert!(
                leaf.raw_record.contains("\"source_trust\":\"client_asserted_untrusted\""),
                "unexpected source_trust value on persisted leaf"
            );
        }
    }
    let trace_leaf = otel_leaves
        .iter()
        .find(|l| l.signal_kind == "trace_span")
        .expect("trace_span leaf missing from store");
    assert!(
        trace_leaf
            .raw_record
            .contains("\"api_key\":\"[REDACTED:sha256:8c4ccbf9ee8eebb0]\""),
        "trace leaf does not carry the oracle api_key redaction digest"
    );
    assert_eq!(
        count_substring(&trace_leaf.raw_record, "\"previous_witness_hash\""),
        1,
        "trace leaf must carry previous_witness_hash exactly once (inside attributes)"
    );
    let log_leaf = otel_leaves
        .iter()
        .find(|l| l.signal_kind == "genai_log")
        .expect("genai_log leaf missing from store");
    assert_eq!(
        count_substring(&log_leaf.raw_record, "\"previous_witness_hash\""),
        0,
        "log leaf must not carry previous_witness_hash at all"
    );

    // 6. Assert HTTP 400 on metrics, bad schema, and malformed JSON fixtures
    let fault_cases = [
        ("/v1/metrics", &metrics_bytes, "metrics endpoint"),
        ("/v1/traces", &bad_schema_bytes, "bad schema payload"),
        ("/v1/traces", &malformed_json_bytes, "malformed JSON payload"),
    ];

    for (route, payload, label) in fault_cases {
        let resp = send_http_request(&harness.addr, "POST", route, payload, bearer)
            .unwrap_or_else(|e| panic!("fault request for {label} failed: {e}"));
        assert_eq!(
            resp.status, 400,
            "expected HTTP 400 for {label} on {route}, got {}: {}",
            resp.status, resp.body
        );
    }

    // 7. Verify exactly 3 OTEL_REFUSED leaves (one per 400 fault case).
    //    There is no failures table; refusals are leaves, not outbox rows.
    let snap_after_faults = load_store_snapshot(&harness);
    assert_eq!(
        snap_after_faults.refused_count(),
        3,
        "expected exactly 3 OTEL_REFUSED leaves after the HTTP 400 faults, got {}",
        snap_after_faults.refused_count()
    );

    // SidecarHarness::drop automatically kills the child process and removes state_dir
}
