// Copyright (c) 2026 David Martin Daniels d/b/a Infinite Loop Living
// Intelligence (IL²). All rights reserved. Patent pending.
// Licensed under the IL² Evaluation License v1.1 (see LICENSE).
// Evaluation use only. No production use. No AI/ML training.
// Commercial licensing: mysterysmaster16@gmail.com

//! Minimal HTTP client for the driver layer (KMS, Vault,
//! RFC 3161 TSA). One-shot GET/POST to `http://` or `https://`
//! URLs, returning (status, body). TLS is rustls (pure Rust,
//! ring): `https://` verifies the server certificate against
//! the system certificate store, plus an operator-supplied CA
//! file when `IL2_TLS_CA_FILE` is set (for private or
//! EU-qualified chains). Verification failure is fail-closed:
//! Verification failure is fail-closed:
//! there is no insecure-skip fallback, and a TLS failure never
//! falls back to plaintext. `http://` is kept for local mocks.
//! When the environment sets an egress proxy (`HTTPS_PROXY` /
//! `https_proxy` for `https://`, `HTTP_PROXY` / `http_proxy`
//! for `http://`, `NO_PROXY` / `no_proxy` to bypass it), the
//! client opens an HTTP CONNECT tunnel to the proxy first and
//! runs the unchanged rustls handshake over the tunnel, with
//! SNI set to the target host. Without a proxy variable the
//! direct path runs untouched. (Added 2026-11-25: gap 2 D1
//! failed because the client connected directly to
//! rekor.sigstage.dev:443 while egress runs through a proxy;
//! the middlebox answered in plaintext and rustls reported
//! a corrupt message.)
//! The governance proxy's own upstream client (`http.rs`) is
//! separate: it speaks the upstream's streaming protocol,
//! this one speaks one-shot POSTs.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

/// GET `url` with the given headers. Returns (status,
/// response body bytes). `http://` and `https://` both work.
pub fn get(
    url: &str,
    headers: &[(String, String)],
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    request_with_config("GET", url, headers, None, &[], timeout, None, ProxyUse::FromEnv)
}

/// PUT `body` to `url` with the given headers (name, value).
/// `content_type` is sent as Content-Type. Returns (status,
/// response body bytes). `http://` and `https://` both work.
/// (Added 2026-11-18 for the S3 witness backend; the S3 PUT
/// carries its SigV4 headers in `headers`.)
pub fn put(
    url: &str,
    headers: &[(String, String)],
    content_type: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    request_with_config(
        "PUT",
        url,
        headers,
        Some(content_type),
        body,
        timeout,
        None,
        ProxyUse::FromEnv,
    )
}

/// POST `body` to `url` with the given headers (name, value).
/// `content_type` is sent as Content-Type. Returns (status,
/// response body bytes). `http://` and `https://` both work.
pub fn post(
    url: &str,
    headers: &[(String, String)],
    content_type: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    request_with_config(
        "POST",
        url,
        headers,
        Some(content_type),
        body,
        timeout,
        None,
        ProxyUse::FromEnv,
    )
}

/// A stream that can be read and written: a plain TCP socket
/// or a TLS session over one. The HTTP framing below works on
/// either, so the transport is chosen once, up front.
trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

/// Build the rustls client config: the system certificate
/// store, plus extra CA certificates from `extra_ca_pem`
/// (PEM) when supplied. Fails closed: an empty system store,
/// a PEM with no valid certificates, or a provider error is
/// an error, never a silent fallback to unverified TLS.
pub fn client_config_with_ca_pem(
    extra_ca_pem: Option<&[u8]>,
) -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    if !native.errors.is_empty() {
        return Err(format!(
            "failed to load system certificate store: {:?}",
            native.errors
        ));
    }
    for cert in native.certs {
        roots
            .add(cert)
            .map_err(|e| format!("system certificate store has an invalid certificate: {}", e))?;
    }
    if let Some(pem) = extra_ca_pem {
        let mut extra = 0usize;
        for item in rustls_pemfile::certs(&mut &pem[..]) {
            let cert = item.map_err(|e| format!("IL2_TLS_CA_FILE has an unreadable certificate: {}", e))?;
            roots
                .add(cert)
                .map_err(|e| format!("IL2_TLS_CA_FILE has an invalid certificate: {}", e))?;
            extra += 1;
        }
        if extra == 0 {
            return Err("IL2_TLS_CA_FILE holds no certificates".to_string());
        }
    }
    if roots.is_empty() {
        return Err("no trusted CA certificates: the system store is empty".to_string());
    }
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .map_err(|e| format!("TLS configuration failed: {}", e))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    // ALPN: advertise http/1.1 on every TLS connection.
    // Only http/1.1 is offered: this client writes raw
    // HTTP/1.1 after the handshake, so advertising h2 would
    // break the connection against any server that selected
    // it. Servers that do not negotiate ALPN are unaffected.
    // (2026-11-27: ALPN was briefly suspected of causing
    // the staging handshake stall; the live Rust GET through
    // the proxy completes with ALPN offered, and the stall
    // turned out to be the entry format, not the handshake
    // — the 400s were hashedrekord, fixed by the DSSE
    // switch. ALPN stays because the client speaks
    // HTTP/1.1 only.)
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// The client config for production use: the system store,
/// plus `IL2_TLS_CA_FILE` when set. The file is read fresh on
/// each TLS connection, so a rotated CA file is picked up
/// without a restart.
fn client_config_from_env() -> Result<Arc<rustls::ClientConfig>, String> {
    match std::env::var("IL2_TLS_CA_FILE") {
        Ok(path) if !path.trim().is_empty() => {
            let pem = std::fs::read(path.trim()).map_err(|e| {
                format!("IL2_TLS_CA_FILE {:?} unreadable: {}", path, e)
            })?;
            client_config_with_ca_pem(Some(&pem))
        }
        _ => client_config_with_ca_pem(None),
    }
}

/// Validate an `IL2_TLS_CA_FILE` at startup: the file must
/// exist and hold at least one valid CA certificate. main()
/// calls this so a bad file refuses to start instead of
/// failing the first TLS call.
pub fn validate_ca_file(path: &str) -> Result<(), String> {
    let pem = std::fs::read(path)
        .map_err(|e| format!("IL2_TLS_CA_FILE {:?} unreadable: {}", path, e))?;
    client_config_with_ca_pem(Some(&pem)).map(|_| ())
}

/// The server name for SNI and certificate verification:
/// an IP literal stays an IP, anything else is a DNS name.
fn server_name(host: &str) -> Result<rustls::pki_types::ServerName<'static>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        Ok(rustls::pki_types::ServerName::IpAddress(ip.into()))
    } else {
        rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|e| format!("bad TLS server name {:?}: {}", host, e))
    }
}

/// The bare host for SNI: strip a port and IPv6 brackets.
fn bare_host(hostport: &str) -> String {
    if let Some(rest) = hostport.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest).to_string();
    }
    hostport.split(':').next().unwrap_or(hostport).to_string()
}

/// Does `hostport` already carry a port? (A bare IPv6 literal
/// in brackets has colons but no port.)
fn has_port(hostport: &str) -> bool {
    if hostport.starts_with('[') {
        hostport.contains("]:")
    } else {
        hostport.contains(':')
    }
}

/// How the request reaches the target: from the environment
/// (production), directly with no proxy, or via an explicit
/// proxy (tests — the crate's discipline is never to mutate
/// environment variables in parallel tests, mirroring
/// `config_override`).
#[derive(Clone)]
enum ProxyUse {
    FromEnv,
    Direct,
    Via(ProxyTarget),
}

/// A parsed HTTP proxy target. `auth` is the precomputed
/// `Proxy-Authorization: Basic ...` header value, if the proxy
/// URL carried userinfo. The `Debug` impl redacts it: a proxy
/// credential must never appear in an error, a log line, or a
/// `{:?}` dump.
#[derive(Clone, PartialEq)]
struct ProxyTarget {
    host: String,
    port: u16,
    auth: Option<String>,
}

impl std::fmt::Debug for ProxyTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyTarget")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("auth", &self.auth.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Percent-decode `%XX` sequences in proxy userinfo (passwords
/// commonly contain characters that must be escaped in a URL).
/// A malformed `%` sequence fails closed.
fn percent_decode_userinfo(s: &str) -> Result<String, String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("bad percent-escape in proxy userinfo".to_string());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "bad percent-escape in proxy userinfo".to_string())?;
            let v = u8::from_str_radix(hex, 16)
                .map_err(|_| "bad percent-escape in proxy userinfo".to_string())?;
            out.push(v);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "proxy userinfo is not valid UTF-8".to_string())
}

/// Parse an `http://[user[:pass]@]host[:port]` proxy URL. Only
/// `http://` is supported: an `https://` proxy URL fails
/// closed (TLS to the proxy is out of scope). Error strings
/// never include the raw URL, which may carry credentials.
fn parse_proxy_url(raw: &str) -> Result<ProxyTarget, String> {
    let raw = raw.trim();
    let rest = match raw.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => rest,
        Some(_) => return Err("proxy URL must use http://".to_string()),
        None => return Err("proxy URL must use http://".to_string()),
    };
    // The authority's last '@' separates userinfo from host;
    // a percent-encoded '@' (%40) inside the userinfo is not
    // a separator.
    let (userinfo, hostport) = match rest.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, rest),
    };
    let auth = match userinfo {
        Some(u) => {
            let (user, pass) = match u.split_once(':') {
                Some((user, pass)) => (user, pass),
                None => (u, ""),
            };
            let user = percent_decode_userinfo(user)?;
            let pass = percent_decode_userinfo(pass)?;
            Some(format!("Basic {}", B64.encode(format!("{}:{}", user, pass))))
        }
        None => None,
    };
    let (host, port) = if let Some(bracketed) = hostport.strip_prefix('[') {
        // IPv6 literal: [::1] or [::1]:8080.
        let (host, rest) = match bracketed.split_once(']') {
            Some((h, r)) => (h, r),
            None => return Err("proxy URL has a malformed IPv6 host".to_string()),
        };
        let port = if let Some(p) = rest.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| "proxy URL has a malformed port".to_string())?
        } else if rest.is_empty() {
            80
        } else {
            return Err("proxy URL has a malformed IPv6 host".to_string());
        };
        (host.to_string(), port)
    } else {
        match hostport.split_once(':') {
            Some((h, p)) => (
                h.to_string(),
                p.parse::<u16>()
                    .map_err(|_| "proxy URL has a malformed port".to_string())?,
            ),
            None => (hostport.to_string(), 80),
        }
    };
    if host.is_empty() {
        return Err("proxy URL has an empty host".to_string());
    }
    Ok(ProxyTarget { host, port, auth })
}

/// Does `host` match an entry in a NO_PROXY list? `*` matches
/// everything; an entry starting with `.` is a suffix match
/// (and also matches the bare domain); anything else is an
/// exact match, case-insensitive.
fn host_in_no_proxy(host: &str, no_proxy: &str) -> bool {
    let host = host.trim().to_lowercase();
    for entry in no_proxy.split(',') {
        let e = entry.trim().to_lowercase();
        if e.is_empty() {
            continue;
        }
        if e == "*" {
            return true;
        }
        if let Some(suffix) = e.strip_prefix('.') {
            if host == suffix || host.ends_with(&e) {
                return true;
            }
        } else if host == e {
            return true;
        }
    }
    false
}

/// Resolve the proxy for `host` from explicit variable
/// values. Pure, so it is unit-testable without touching the
/// environment: `proxy_raw` is the already resolved proxy
/// variable for this request's scheme (the wrapper picks it:
/// HTTPS vars for `https`, HTTP vars for `http`, uppercase
/// wins over lowercase, empty counts as unset), `no_proxy_raw`
/// the same for NO_PROXY. A malformed proxy URL fails closed
/// (an error), never silently direct: if the operator set a
/// proxy, bypassing it on a parse failure would defeat the
/// egress control they configured.
fn proxy_from_vars(
    host: &str,
    proxy_raw: Option<&str>,
    no_proxy_raw: Option<&str>,
) -> Result<Option<ProxyTarget>, String> {
    if let Some(list) = no_proxy_raw {
        if !list.trim().is_empty() && host_in_no_proxy(host, list) {
            return Ok(None);
        }
    }
    let raw = match proxy_raw {
        Some(r) if !r.trim().is_empty() => r.trim(),
        _ => return Ok(None),
    };
    parse_proxy_url(raw).map(Some)
}

/// Pick the first non-empty of an uppercase/lowercase env-var
/// pair (uppercase wins), or `None` when neither is set.
fn env_pick(upper: &str, lower: &str) -> Option<String> {
    match std::env::var(upper) {
        Ok(v) if !v.trim().is_empty() => return Some(v),
        _ => {}
    }
    match std::env::var(lower) {
        Ok(v) if !v.trim().is_empty() => Some(v),
        _ => None,
    }
}

/// Resolve the proxy for (`scheme`, `host`) from the
/// environment. Thin wrapper over `proxy_from_vars`.
fn proxy_from_env(scheme: &str, host: &str) -> Result<Option<ProxyTarget>, String> {
    let proxy_raw = match scheme {
        "https" => env_pick("HTTPS_PROXY", "https_proxy"),
        "http" => env_pick("HTTP_PROXY", "http_proxy"),
        _ => None,
    };
    let no_proxy = env_pick("NO_PROXY", "no_proxy");
    proxy_from_vars(host, proxy_raw.as_deref(), no_proxy.as_deref())
}

/// Open a CONNECT tunnel to `target_hostport` through `proxy`.
/// Reads the proxy's response one byte at a time until the
/// header terminator, capped at 8 KiB, so no byte of the TLS
/// ServerHello can be consumed past the headers — there is no
/// buffered reader to hand over to rustls. Fails closed on
/// any non-200 status, malformed response, EOF, or header
/// overflow. Error strings name the proxy host:port and the
/// numeric status only; the raw status line is never echoed
/// (a hostile proxy must not be able to smuggle the
/// credential back into our logs by reflecting it).
fn connect_via_proxy(
    proxy: &ProxyTarget,
    target_hostport: &str,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let proxy_hostport = format!("{}:{}", proxy.host, proxy.port);
    let addr = proxy_hostport
        .to_socket_addrs()
        .map_err(|e| format!("proxy {} did not resolve: {}", proxy_hostport, e))?
        .next()
        .ok_or_else(|| format!("proxy {} did not resolve", proxy_hostport))?;
    let mut tcp = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("connect to proxy {} failed: {}", proxy_hostport, e))?;
    tcp.set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    let mut req = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {}\r\n",
        target_hostport, target_hostport
    );
    if let Some(auth) = &proxy.auth {
        req.push_str(&format!("Proxy-Authorization: {}\r\n", auth));
    }
    req.push_str("\r\n");
    tcp.write_all(req.as_bytes())
        .map_err(|e| format!("proxy {} CONNECT write failed: {}", proxy_hostport, e))?;
    let mut header: Vec<u8> = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if header.len() >= 8192 {
            return Err(format!(
                "proxy {} CONNECT response headers too large",
                proxy_hostport
            ));
        }
        match tcp.read(&mut byte) {
            Ok(0) => {
                return Err(format!(
                    "proxy {} closed the CONNECT response",
                    proxy_hostport
                ))
            }
            Ok(_) => {
                header.push(byte[0]);
                if header.len() >= 4 && &header[header.len() - 4..] == b"\r\n\r\n" {
                    break;
                }
            }
            Err(e) => {
                return Err(format!(
                    "proxy {} CONNECT read failed: {}",
                    proxy_hostport, e
                ))
            }
        }
    }
    let text = String::from_utf8_lossy(&header);
    let status_line = text.lines().next().unwrap_or("");
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let status = parts.next().unwrap_or("");
    let code: u16 = status.parse().map_err(|_| {
        format!("proxy {} sent a malformed CONNECT status line", proxy_hostport)
    })?;
    if (version == "HTTP/1.1" || version == "HTTP/1.0") && code == 200 {
        Ok(tcp)
    } else {
        Err(format!(
            "proxy {} refused CONNECT to {}: HTTP status {}",
            proxy_hostport, target_hostport, code
        ))
    }
}

/// The one request path. `config_override` is `None` in
/// production (the config is built from the environment);
/// tests pass an explicit config so they never touch the
/// environment in parallel. `proxy` is `FromEnv` in
/// production and an explicit decision in tests.
fn request_with_config(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    content_type: Option<&str>,
    body: &[u8],
    timeout: Duration,
    config_override: Option<Arc<rustls::ClientConfig>>,
    proxy: ProxyUse,
) -> Result<(u16, Vec<u8>), String> {
    let (use_tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("URL must be http:// or https://, got {:?}", url));
    };
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    // Default ports: 80 for http, 443 for https.
    let connect_host = if has_port(hostport) {
        hostport.to_string()
    } else {
        format!("{}:{}", hostport, if use_tls { 443 } else { 80 })
    };
    // Proxy decision: from the environment in production,
    // explicit in tests. A NO_PROXY match or no proxy
    // variable means the exact direct path below, untouched.
    let scheme = if use_tls { "https" } else { "http" };
    let proxy_target = match proxy {
        ProxyUse::FromEnv => proxy_from_env(scheme, &bare_host(hostport))?,
        ProxyUse::Direct => None,
        ProxyUse::Via(p) => Some(p),
    };
    let tcp = match proxy_target {
        Some(p) => connect_via_proxy(&p, &connect_host, timeout)?,
        None => {
            let addr = connect_host
                .to_socket_addrs()
                .map_err(|e| format!("{} did not resolve: {}", hostport, e))?
                .next()
                .ok_or_else(|| format!("{} did not resolve", hostport))?;
            let tcp = TcpStream::connect_timeout(&addr, timeout)
                .map_err(|e| format!("connect to {} failed: {}", hostport, e))?;
            tcp.set_read_timeout(Some(timeout))
                .map_err(|e| e.to_string())?;
            tcp
        }
    };
    // Map I/O errors with the transport named, so a TLS
    // handshake failure is never mistaken for a plain read error.
    let io_err = |e: std::io::Error| {
        if use_tls {
            format!("TLS to {} failed: {}", hostport, e)
        } else {
            e.to_string()
        }
    };
    let mut stream: Box<dyn ReadWrite> = if use_tls {
        let config = match config_override {
            Some(cfg) => cfg,
            None => client_config_from_env()?,
        };
        let name = server_name(&bare_host(hostport))?;
        let conn = rustls::ClientConnection::new(config, name)
            .map_err(|e| format!("TLS handshake setup failed: {}", e))?;
        Box::new(rustls::StreamOwned::new(conn, tcp))
    } else {
        Box::new(tcp)
    };
    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\n",
        method, path, hostport
    );
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {}\r\n", ct));
    }
    req.push_str(&format!("Content-Length: {}\r\nConnection: close\r\n", body.len()));
    for (k, v) in headers {
        req.push_str(&format!("{}: {}\r\n", k, v));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).map_err(&io_err)?;
    stream.write_all(body).map_err(&io_err)?;
    stream.flush().map_err(&io_err)?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).map_err(&io_err)?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "no status line in response".to_string())?;
    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    let debug = std::env::var("IL2_HTTP_DEBUG").is_ok();
    let mut header_lines: Vec<String> = Vec::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).map_err(&io_err)?;
        if line.trim_end().is_empty() {
            break;
        }
        if debug {
            header_lines.push(line.trim_end().to_string());
        }
        if let Some((k, v)) = line.split_once(':') {
            match k.trim().to_lowercase().as_str() {
                "transfer-encoding" => {
                    if v.trim().to_lowercase().contains("chunked") {
                        chunked = true;
                    }
                }
                "content-length" => content_length = v.trim().parse().ok(),
                _ => {}
            }
        }
    }
    if debug {
        eprintln!("[http-debug] {} {} -> {} headers={:?}",
            method, url, status, header_lines);
    }
    let mut out = Vec::new();
    if chunked {
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).map_err(&io_err)?;
            let n = usize::from_str_radix(line.trim(), 16)
                .map_err(|_| "bad chunk size".to_string())?;
            if n == 0 {
                break;
            }
            let mut chunk = vec![0u8; n];
            reader.read_exact(&mut chunk).map_err(&io_err)?;
            out.extend_from_slice(&chunk);
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).map_err(&io_err)?;
        }
    } else if let Some(n) = content_length {
        let mut buf = vec![0u8; n];
        reader.read_exact(&mut buf).map_err(&io_err)?;
        out = buf;
    } else {
        reader.read_to_end(&mut out).map_err(&io_err)?;
    }
    Ok((status, out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// One test CA + server certificate, minted with rcgen.
    /// `san_ip` puts 127.0.0.1 in the SANs (what the client
    /// connects to); `san_dns` puts a DNS name there instead
    /// (for the hostname-mismatch case); `expired` backdates
    /// the validity window.
    struct TestCerts {
        ca_pem: Vec<u8>,
        server_cert_der: Vec<u8>,
        server_key_der: Vec<u8>,
    }

    fn make_certs(san_ip: bool, san_dns: Option<&str>, expired: bool) -> TestCerts {
        use rcgen::{
            CertificateParams, CertifiedIssuer, DistinguishedName, DnType, IsCa, KeyPair,
            SanType,
        };
        use std::net::IpAddr;
        use std::str::FromStr;
        use time::{Duration as TimeDuration, OffsetDateTime};

        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.distinguished_name = {
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, "IL2 Test CA");
            dn
        };
        let ca_key = KeyPair::generate().expect("CA key");
        let ca = CertifiedIssuer::self_signed(ca_params, ca_key).expect("CA cert");
        let ca_pem = ca.pem().into_bytes();

        let mut srv_params = CertificateParams::default();
        srv_params.distinguished_name = {
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, "IL2 Test Server");
            dn
        };
        if san_ip {
            srv_params.subject_alt_names =
                vec![SanType::IpAddress(IpAddr::from_str("127.0.0.1").unwrap())];
        }
        if let Some(dns) = san_dns {
            srv_params.subject_alt_names.push(SanType::DnsName(
                rcgen::string::Ia5String::try_from(dns).expect("dns name"),
            ));
        }
        if expired {
            srv_params.not_before = OffsetDateTime::now_utc() - TimeDuration::days(2);
            srv_params.not_after = OffsetDateTime::now_utc() - TimeDuration::days(1);
        }
        let srv_key = KeyPair::generate().expect("server key");
        let server_key_der = srv_key.serialize_der();
        let server =
            CertifiedIssuer::signed_by(srv_params, srv_key, &ca).expect("server cert");
        let server_cert_der = server.der().to_vec();
        TestCerts {
            ca_pem,
            server_cert_der,
            server_key_der,
        }
    }

    /// A one-shot TLS server: accepts one connection, reads the
    /// request, answers a fixed 200 with `body`, then closes.
    /// Returns the port it listens on.
    fn https_server_once(certs: TestCerts, body: &'static [u8]) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let server_cert =
                rustls::pki_types::CertificateDer::from(certs.server_cert_der);
            let server_key =
                rustls::pki_types::PrivateKeyDer::try_from(certs.server_key_der)
                    .expect("server key");
            let config = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .expect("server TLS config")
            .with_no_client_auth()
            .with_single_cert(vec![server_cert], server_key)
            .expect("server cert");
            let conn = rustls::ServerConnection::new(Arc::new(config))
                .expect("server connection");
            let mut stream = rustls::StreamOwned::new(conn, tcp);
            // Read the request headers (until the blank line).
            let mut buf = [0u8; 4096];
            let mut got = 0usize;
            while got < buf.len() {
                match stream.read(&mut buf[got..]) {
                    Ok(0) => break,
                    Ok(n) => {
                        got += n;
                        if buf[..got].windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(body);
            let _ = stream.flush();
        });
        port
    }

    /// A one-shot TLS server like `https_server_once`, but
    /// offering `server_alpn`, and reporting the negotiated
    /// ALPN protocol (if any) back through the returned
    /// handle after the handshake.
    fn https_server_once_alpn(
        certs: TestCerts,
        body: &'static [u8],
        server_alpn: Vec<Vec<u8>>,
    ) -> (u16, Arc<Mutex<Option<Vec<u8>>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let negotiated: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
        let neg2 = Arc::clone(&negotiated);
        std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let server_cert =
                rustls::pki_types::CertificateDer::from(certs.server_cert_der);
            let server_key =
                rustls::pki_types::PrivateKeyDer::try_from(certs.server_key_der)
                    .expect("server key");
            let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .expect("server TLS config")
            .with_no_client_auth()
            .with_single_cert(vec![server_cert], server_key)
            .expect("server cert");
            config.alpn_protocols = server_alpn;
            let conn = rustls::ServerConnection::new(Arc::new(config))
                .expect("server connection");
            let mut stream = rustls::StreamOwned::new(conn, tcp);
            // Read the request headers (until the blank line).
            let mut buf = [0u8; 4096];
            let mut got = 0usize;
            while got < buf.len() {
                match stream.read(&mut buf[got..]) {
                    Ok(0) => break,
                    Ok(n) => {
                        got += n;
                        if buf[..got].windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            *neg2.lock().unwrap() =
                stream.conn.alpn_protocol().map(|p| p.to_vec());
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(body);
            let _ = stream.flush();
        });
        (port, negotiated)
    }

    /// A one-shot plain-HTTP server, same shape as the TLS one.
    fn http_server_once(body: &'static [u8]) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(tcp.try_clone().unwrap());
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                if line.trim_end().is_empty() {
                    break;
                }
                line.clear();
            }
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = tcp.write_all(head.as_bytes());
            let _ = tcp.write_all(body);
            let _ = tcp.flush();
        });
        port
    }

    /// The client config for a test CA: system store plus the
    /// test CA's PEM (the override path production uses for
    /// IL2_TLS_CA_FILE).
    fn test_config(ca_pem: &[u8]) -> Arc<rustls::ClientConfig> {
        client_config_with_ca_pem(Some(ca_pem)).expect("test client config")
    }

    /// GET over HTTPS with an explicit client config. This
    /// is the production request path with the config
    /// supplied directly, so tests exercise the exact
    /// transport production uses (the production `get` reads
    /// IL2_TLS_CA_FILE from the environment instead; setting
    /// env vars in parallel tests would be racy).
    fn get_with_config(
        url: &str,
        config: Arc<rustls::ClientConfig>,
        timeout: Duration,
    ) -> Result<(u16, Vec<u8>), String> {
        get_with_config_and_proxy(url, config, ProxyUse::Direct, timeout)
    }

    /// GET over HTTPS with an explicit client config and an
    /// explicit proxy decision. This is the production
    /// request path with both knobs supplied directly, so
    /// proxy tests exercise the exact transport production
    /// uses without touching the environment.
    fn get_with_config_and_proxy(
        url: &str,
        config: Arc<rustls::ClientConfig>,
        proxy: ProxyUse,
        timeout: Duration,
    ) -> Result<(u16, Vec<u8>), String> {
        request_with_config("GET", url, &[], None, &[], timeout, Some(config), proxy)
    }

    #[test]
    fn https_get_to_local_tls_server() {
        let certs = make_certs(true, None, false);
        // The production path reads the CA from the environment;
        // here the config is built directly from the test CA PEM,
        // before `certs` moves into the server.
        let cfg = test_config(&certs.ca_pem);
        let port = https_server_once(certs, b"hello-tls");
        let (status, body) = get_with_config(
            &format!("https://127.0.0.1:{}/x", port),
            cfg,
            Duration::from_secs(5),
        )
        .expect("https GET should succeed");
        assert_eq!(status, 200);
        assert_eq!(body, b"hello-tls");
    }

    #[test]
    fn https_fails_closed_on_untrusted_ca() {
        let good = make_certs(true, None, false);
        let other = make_certs(true, None, false);
        let port = https_server_once(other, b"hello-tls");
        // Client trusts only `good`'s CA; the server presents
        // `other`'s cert. The handshake must fail, never fall
        // back to plaintext.
        let cfg = test_config(&good.ca_pem);
        let err = get_with_config(
            &format!("https://127.0.0.1:{}/x", port),
            cfg,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(err.contains("TLS"), "expected a TLS failure, got: {}", err);
    }

    #[test]
    fn https_fails_closed_on_expired_cert() {
        let certs = make_certs(true, None, true);
        let cfg = test_config(&certs.ca_pem);
        let port = https_server_once(certs, b"hello-tls");
        let err = get_with_config(
            &format!("https://127.0.0.1:{}/x", port),
            cfg,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(err.contains("TLS"), "expected a TLS failure, got: {}", err);
    }

    #[test]
    fn https_fails_closed_on_hostname_mismatch() {
        // Server cert names example.com only; the client
        // connects to 127.0.0.1, so verification must fail.
        let certs = make_certs(false, Some("example.com"), false);
        let cfg = test_config(&certs.ca_pem);
        let port = https_server_once(certs, b"hello-tls");
        let err = get_with_config(
            &format!("https://127.0.0.1:{}/x", port),
            cfg,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(err.contains("TLS"), "expected a TLS failure, got: {}", err);
    }

    #[test]
    fn http_still_works() {
        let port = http_server_once(b"hello-plain");
        let (status, body) = get(
            &format!("http://127.0.0.1:{}/x", port),
            &[],
            Duration::from_secs(5),
        )
        .expect("plain http GET should succeed");
        assert_eq!(status, 200);
        assert_eq!(body, b"hello-plain");
    }

    #[test]
    fn ca_file_validation() {
        // An empty file and a non-PEM file are both rejected.
        assert!(validate_ca_file("/nonexistent/il2-ca.pem").is_err());
        let dir = std::env::temp_dir().join("il2_tls_ca_test");
        let _ = std::fs::create_dir_all(&dir);
        let empty = dir.join("empty.pem");
        std::fs::write(&empty, b"").unwrap();
        assert!(validate_ca_file(empty.to_str().unwrap()).is_err());
        let junk = dir.join("junk.pem");
        std::fs::write(&junk, b"not a certificate").unwrap();
        assert!(validate_ca_file(junk.to_str().unwrap()).is_err());
        // A real CA PEM passes.
        let certs = make_certs(true, None, false);
        let good = dir.join("good.pem");
        std::fs::write(&good, &certs.ca_pem).unwrap();
        assert!(validate_ca_file(good.to_str().unwrap()).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
    /// A one-shot CONNECT proxy: accepts one connection, reads
    /// the CONNECT request, records the request line and the
    /// Proxy-Authorization header it saw, then either replies
    /// 200 and forwards all further bytes to `forward_to`, or
    /// replies `status` and closes. Returns the port and a
    /// handle to the recorded request. The reader is dropped
    /// before forwarding: the client sends nothing past the
    /// CONNECT request until it reads the 200, so no bytes can
    /// sit buffered in it.
    fn connect_proxy_once(
        forward_to: Option<(String, u16)>,
        status: u16,
    ) -> (u16, Arc<Mutex<Option<(String, Option<String>)>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let recorded: Arc<Mutex<Option<(String, Option<String>)>>> =
            Arc::new(Mutex::new(None));
        let rec2 = Arc::clone(&recorded);
        std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(10))).ok();
            let (request_line, auth) = {
                let mut reader = BufReader::new(tcp.try_clone().unwrap());
                let mut request_line = String::new();
                let mut auth: Option<String> = None;
                let _ = reader.read_line(&mut request_line);
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line) {
                        Ok(0) => break,
                        Ok(_) => {
                            if line.trim_end().is_empty() {
                                break;
                            }
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("proxy-authorization") {
                                    auth = Some(v.trim().to_string());
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                (request_line.trim_end().to_string(), auth)
            };
            *rec2.lock().unwrap() = Some((request_line, auth));
            match forward_to {
                Some((host, fport)) => {
                    let _ = tcp.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                    let _ = tcp.flush();
                    if let Ok(mut target) = TcpStream::connect((host.as_str(), fport)) {
                        target.set_read_timeout(Some(Duration::from_secs(10))).ok();
                        let mut client = tcp;
                        let mut t2 = target.try_clone().unwrap();
                        let mut c2 = client.try_clone().unwrap();
                        let h1 = std::thread::spawn(move || {
                            let _ = std::io::copy(&mut c2, &mut t2);
                        });
                        let h2 = std::thread::spawn(move || {
                            let _ = std::io::copy(&mut target, &mut client);
                        });
                        let _ = h1.join();
                        let _ = h2.join();
                    }
                }
                None => {
                    let head = format!(
                        "HTTP/1.1 {} Proxy Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        status
                    );
                    let _ = tcp.write_all(head.as_bytes());
                    let _ = tcp.flush();
                }
            }
        });
        (port, recorded)
    }

    #[test]
    fn proxy_url_parsing() {
        let p = parse_proxy_url("http://proxy.example:3128").unwrap();
        assert_eq!(p.host, "proxy.example");
        assert_eq!(p.port, 3128);
        assert_eq!(p.auth, None);
        let p = parse_proxy_url("http://proxy.example").unwrap();
        assert_eq!(p.port, 80);
        let p = parse_proxy_url("http://user:pass@proxy.example:8080").unwrap();
        assert_eq!(
            p.auth.as_deref(),
            Some("Basic dXNlcjpwYXNz")
        );
        // Percent-decoded userinfo: ':' and '@' in the password.
        let p = parse_proxy_url("http://user:p%3Ass%40word@proxy.example:8080").unwrap();
        assert_eq!(
            p.auth.as_deref(),
            Some("Basic dXNlcjpwOnNzQHdvcmQ=")
        );
        // IPv6 proxy host.
        let p = parse_proxy_url("http://[::1]:3128").unwrap();
        assert_eq!(p.host, "::1");
        assert_eq!(p.port, 3128);
        // An https:// proxy URL fails closed.
        assert!(parse_proxy_url("https://proxy.example:3128").is_err());
        // A malformed URL fails closed, and the error never
        // carries the raw URL (it may hold credentials).
        let err = parse_proxy_url("http://user:secret@").unwrap_err();
        assert!(!err.contains("secret"));
        // Debug redacts the credential.
        let p = parse_proxy_url("http://user:hunter2@proxy.example:3128").unwrap();
        let dbg = format!("{:?}", p);
        assert!(dbg.contains("proxy.example"));
        assert!(!dbg.contains("hunter2"));
        assert!(!dbg.contains("dXNlcjpodW50ZXIy"));
    }

    #[test]
    fn no_proxy_matching() {
        // Exact match, case-insensitive.
        assert_eq!(
            proxy_from_vars("api.example.com", Some("http://proxy:3128"), Some("api.example.com")).unwrap(),
            None
        );
        assert_eq!(
            proxy_from_vars("API.example.com", Some("http://proxy:3128"), Some("api.example.com")).unwrap(),
            None
        );
        // Leading-dot suffix match, and the bare domain itself.
        assert_eq!(
            proxy_from_vars("a.internal.example", Some("http://proxy:3128"), Some(".internal.example")).unwrap(),
            None
        );
        assert_eq!(
            proxy_from_vars("internal.example", Some("http://proxy:3128"), Some(".internal.example")).unwrap(),
            None
        );
        // A suffix that is not a domain boundary does not match.
        assert!(proxy_from_vars("notinternal.example", Some("http://proxy:3128"), Some(".internal.example")).unwrap().is_some());
        // '*' matches everything.
        assert_eq!(
            proxy_from_vars("anything.example", Some("http://proxy:3128"), Some("*")).unwrap(),
            None
        );
        // Loopback entries match when listed.
        assert_eq!(
            proxy_from_vars("127.0.0.1", Some("http://proxy:3128"), Some("localhost,127.0.0.1,::1")).unwrap(),
            None
        );
        // No proxy variable: direct, whatever NO_PROXY says.
        assert_eq!(
            proxy_from_vars("api.example.com", None, Some("api.example.com")).unwrap(),
            None
        );
        // The pure function uses whatever raw value it is given;
        // scheme selection (HTTPS vars for https, HTTP vars for
        // http, no cross-scheme fallback) is the thin
        // `proxy_from_env` wrapper's job.
        assert_eq!(
            proxy_from_vars("api.example.com", Some("http://proxy:3128"), None).unwrap().map(|p| p.host),
            Some("proxy".to_string())
        );
        // A malformed proxy URL fails closed, never silently direct.
        assert!(proxy_from_vars("api.example.com", Some("http://"), None).is_err());
    }

    #[test]
    fn client_config_advertises_alpn() {
        // Only http/1.1 is advertised: this client writes
        // raw HTTP/1.1, so offering h2 would break the
        // connection against a server that selected it.
        // (ALPN is not a stall fix — the 2026-11-27
        // "no-ALPN stalls" hypothesis was falsified; the
        // D1 stall was the entry format.)
        let cfg = client_config_with_ca_pem(None).expect("client config");
        assert_eq!(cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }

    #[test]
    fn connect_proxy_tunnel_negotiates_alpn() {
        // End to end through the CONNECT tunnel: the client
        // offers ALPN and the server (offering http/1.1 only)
        // negotiates it. Without the client's ALPN the
        // negotiated protocol is None — which is fine, the
        // client speaks HTTP/1.1 either way.
        let certs = make_certs(true, None, false);
        let ca_pem = certs.ca_pem.clone();
        let (tls_port, negotiated) = https_server_once_alpn(
            certs,
            b"via-proxy-alpn",
            vec![b"http/1.1".to_vec()],
        );
        let (proxy_port, _) =
            connect_proxy_once(Some(("127.0.0.1".to_string(), tls_port)), 200);
        let proxy = parse_proxy_url(&format!(
            "http://proxyuser:proxypass@127.0.0.1:{}",
            proxy_port
        ))
        .unwrap();
        let url = format!("https://127.0.0.1:{}/", tls_port);
        let (status, body) = get_with_config_and_proxy(
            &url,
            test_config(&ca_pem),
            ProxyUse::Via(proxy),
            Duration::from_secs(10),
        )
        .expect("GET through the CONNECT tunnel");
        assert_eq!(status, 200);
        assert_eq!(body, b"via-proxy-alpn");
        let got = negotiated.lock().unwrap().clone();
        assert_eq!(got.as_deref(), Some(b"http/1.1".as_slice()));
    }

    #[test]
    fn connect_proxy_tunnel_tls() {
        let certs = make_certs(true, None, false);
        let ca_pem = certs.ca_pem.clone();
        let tls_port = https_server_once(certs, b"via-proxy-ok");
        let (proxy_port, recorded) =
            connect_proxy_once(Some(("127.0.0.1".to_string(), tls_port)), 200);
        let proxy = parse_proxy_url(&format!(
            "http://proxyuser:proxypass@127.0.0.1:{}",
            proxy_port
        ))
        .unwrap();
        let url = format!("https://127.0.0.1:{}/", tls_port);
        let (status, body) = get_with_config_and_proxy(
            &url,
            test_config(&ca_pem),
            ProxyUse::Via(proxy),
            Duration::from_secs(10),
        )
        .expect("GET through the CONNECT tunnel");
        assert_eq!(status, 200);
        assert_eq!(body, b"via-proxy-ok");
        let seen = recorded.lock().unwrap().clone().expect("proxy saw a CONNECT");
        assert_eq!(seen.0, format!("CONNECT 127.0.0.1:{} HTTP/1.1", tls_port));
        assert_eq!(
            seen.1.as_deref(),
            Some("Basic cHJveHl1c2VyOnByb3h5cGFzcw==")
        );
    }

    #[test]
    fn connect_proxy_non200_fails_closed() {
        let (proxy_port, recorded) = connect_proxy_once(None, 407);
        let proxy = parse_proxy_url(&format!("http://user:secret@127.0.0.1:{}", proxy_port)).unwrap();
        let certs = make_certs(true, None, false);
        let err = get_with_config_and_proxy(
            "https://127.0.0.1:9/",
            test_config(&certs.ca_pem),
            ProxyUse::Via(proxy),
            Duration::from_secs(10),
        )
        .unwrap_err();
        assert!(err.contains("407"), "error names the status: {}", err);
        assert!(!err.contains("secret"), "error leaks the credential: {}", err);
        assert!(!err.contains("dXNlcjpzZWNyZXQ="), "error leaks the token: {}", err);
        let seen = recorded.lock().unwrap().clone().expect("proxy saw a CONNECT");
        assert!(seen.0.starts_with("CONNECT 127.0.0.1:9 HTTP/1.1"));
    }

    #[test]
    fn connect_proxy_eof_fails_closed() {
        // A proxy that accepts, reads the CONNECT request, and
        // closes without answering. Draining the request first
        // makes the EOF deterministic: closing with unread
        // bytes still in the buffer delivers RST instead of
        // FIN, which fails closed all the same but with a
        // different error string.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let mut reader = BufReader::new(tcp.try_clone().unwrap());
            loop {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        if line.trim_end().is_empty() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            drop(tcp);
        });
        let proxy = parse_proxy_url(&format!("http://127.0.0.1:{}", proxy_port)).unwrap();
        let certs = make_certs(true, None, false);
        let err = get_with_config_and_proxy(
            "https://127.0.0.1:9/",
            test_config(&certs.ca_pem),
            ProxyUse::Via(proxy),
            Duration::from_secs(10),
        )
        .unwrap_err();
        assert!(err.contains("closed"), "error names the EOF: {}", err);
    }

    #[test]
    fn direct_arm_still_works() {
        // The explicit Direct arm reaches the local TLS server
        // exactly as the old direct path did.
        let certs = make_certs(true, None, false);
        let ca_pem = certs.ca_pem.clone();
        let port = https_server_once(certs, b"direct-ok");
        let url = format!("https://127.0.0.1:{}/", port);
        let (status, body) = get_with_config_and_proxy(
            &url,
            test_config(&ca_pem),
            ProxyUse::Direct,
            Duration::from_secs(10),
        )
        .expect("direct GET");
        assert_eq!(status, 200);
        assert_eq!(body, b"direct-ok");
    }

}
