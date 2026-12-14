use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::read::MultiGzDecoder;

use spritz_proto::feed::{
    parse_feed_str, read_verified_serial, signature_path_for, verify_feed_signature_any,
};
use spritz_proto::util::{is_blocked_ssrf_ip, read_regular_file_bounded};
use ureq::config::Config as UreqConfig;
use ureq::http::Uri;
use ureq::tls::{parse_pem, Certificate, PemItem, RootCerts, TlsConfig};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};
use ureq::Agent;

use crate::config::FeedSourceConfig;

const MAX_SIG_DOWNLOAD_BYTES: usize = 4096;
const MAX_CA_CERT_BYTES: usize = 256 * 1024;

#[derive(Debug, Default, Clone)]
pub struct FeedHttpCache {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub last_serial: Option<u64>,
}

impl FeedHttpCache {
    /// Seed `last_serial` from any already-verified signed feed on disk so restarts and one-shot
    /// `spritz-cloud sync` invocations never regress monotonic anti-rollback protection.
    pub fn seeded_from_disk(feed: &FeedSourceConfig) -> Self {
        Self {
            last_serial: read_verified_serial(&feed.output_path, &feed.policy),
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncOutcome {
    NotModified,
    Updated {
        v4_cidrs: usize,
        v6_cidrs: usize,
        bytes: usize,
    },
}

/// DNS/IP resolver that blocks SSRF against host-local loopback, cloud metadata / link-local,
/// unspecified, and multicast/reserved address ranges (including across HTTP redirects).
#[derive(Debug)]
struct SafeResolver {
    inner: DefaultResolver,
    allow_loopback: bool,
}

impl SafeResolver {
    fn production() -> Self {
        Self {
            inner: DefaultResolver::default(),
            allow_loopback: false,
        }
    }

    #[cfg(test)]
    fn with_loopback_for_test(allow_loopback: bool) -> Self {
        Self {
            inner: DefaultResolver::default(),
            allow_loopback,
        }
    }
}

/// Redact URL userinfo (`user:pass@`), path, query, and fragment before writing to logs,
/// errors, stdout, or `state_path`, retaining only `scheme://host[:port]` (or `<redacted-url>`
/// if the input cannot be parsed as a URI with scheme and host).
pub(crate) fn redact_url_for_log(raw: &str) -> String {
    let without_fragment = raw.trim().split('#').next().unwrap_or("");
    let Ok(uri) = without_fragment.parse::<Uri>() else {
        return "<redacted-url>".to_string();
    };
    let (Some(scheme), Some(host)) = (uri.scheme_str(), uri.host()) else {
        return "<redacted-url>".to_string();
    };
    match uri.port_u16() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    }
}

impl Resolver for SafeResolver {
    fn resolve(
        &self,
        uri: &Uri,
        config: &UreqConfig,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let redacted = redact_url_for_log(&uri.to_string());
        if uri.scheme_str() != Some("https") {
            return Err(ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("refusing non-HTTPS URI '{redacted}'"),
            )));
        }
        let addrs = self.inner.resolve(uri, config, timeout)?;
        for addr in &addrs {
            if is_blocked_ssrf_ip(addr.ip(), self.allow_loopback) {
                return Err(ureq::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing to connect to blocked address '{}' for '{redacted}'",
                        addr.ip()
                    ),
                )));
            }
        }
        Ok(addrs)
    }
}

fn load_ca_certs_pem(path: &Path) -> Result<Vec<Certificate<'static>>, String> {
    let (pem_bytes, _) = read_regular_file_bounded(path, MAX_CA_CERT_BYTES)
        .map_err(|e| format!("failed to read ca_cert '{}': {e}", path.display()))?;
    let mut certs = Vec::new();
    for item in parse_pem(&pem_bytes) {
        let item =
            item.map_err(|e| format!("invalid PEM data in ca_cert '{}': {e}", path.display()))?;
        if let PemItem::Certificate(cert) = item {
            certs.push(cert);
        }
    }
    if certs.is_empty() {
        return Err(format!(
            "no X.509 CERTIFICATE blocks found in ca_cert '{}'",
            path.display()
        ));
    }
    Ok(certs)
}

pub fn build_agent(timeout: Duration, ca_cert: Option<&Path>) -> Result<Agent, String> {
    build_agent_with_resolver(timeout, ca_cert, SafeResolver::production(), 3)
}

/// Build an HTTPS-only, SSRF-hardened agent with HTTP redirects disabled (`max_redirects = 0`).
/// Used for `POST` endpoints (`[webhooks.*]` and `[upstream]`) so `301`/`302`/`303` cannot
/// silently convert `POST` into `GET` and discard payloads, and `307`/`308` cannot re-POST
/// alerts or telemetry batches to an unconfigured host.
pub fn build_no_redirect_agent(timeout: Duration, ca_cert: Option<&Path>) -> Result<Agent, String> {
    build_agent_with_resolver(timeout, ca_cert, SafeResolver::production(), 0)
}

/// Build both the redirect-following feed `Agent` and the shared no-redirect `POST` `Agent`
/// while loading and parsing `ca_cert` from disk only once.
pub fn build_agents(timeout: Duration, ca_cert: Option<&Path>) -> Result<(Agent, Agent), String> {
    let certs = match ca_cert {
        Some(ca_path) => Some(load_ca_certs_pem(ca_path)?),
        None => None,
    };
    let feed_agent =
        build_agent_with_certs(timeout, certs.as_deref(), SafeResolver::production(), 3);
    let post_agent =
        build_agent_with_certs(timeout, certs.as_deref(), SafeResolver::production(), 0);
    Ok((feed_agent, post_agent))
}

fn build_agent_with_resolver(
    timeout: Duration,
    ca_cert: Option<&Path>,
    resolver: SafeResolver,
    max_redirects: u32,
) -> Result<Agent, String> {
    let certs = match ca_cert {
        Some(ca_path) => Some(load_ca_certs_pem(ca_path)?),
        None => None,
    };
    Ok(build_agent_with_certs(
        timeout,
        certs.as_deref(),
        resolver,
        max_redirects,
    ))
}

fn build_agent_with_certs(
    timeout: Duration,
    certs: Option<&[Certificate<'static>]>,
    resolver: SafeResolver,
    max_redirects: u32,
) -> Agent {
    let mut builder = Agent::config_builder()
        .https_only(true)
        .proxy(None)
        .timeout_global(Some(timeout))
        .max_redirects(max_redirects)
        .redirect_auth_headers(ureq::config::RedirectAuthHeaders::Never)
        .user_agent(format!("spritz-cloud/{}", env!("CARGO_PKG_VERSION")))
        .http_status_as_error(false);

    if let Some(certs) = certs {
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::new_with_certs(certs))
            .build();
        builder = builder.tls_config(tls);
    }

    let config = builder.build();
    Agent::with_parts(config, DefaultConnector::default(), resolver)
}

/// Format a `ureq::Error` while redacting any embedded raw URI (which may carry secret paths,
/// query tokens, or credentials) in `BadUri` and `RequireHttpsOnly`.
pub fn format_ureq_error(err: &ureq::Error) -> String {
    match err {
        ureq::Error::BadUri(uri) => format!("invalid URI '{}'", redact_url_for_log(uri)),
        ureq::Error::RequireHttpsOnly(uri) => {
            format!("refusing non-HTTPS URI '{}'", redact_url_for_log(uri))
        }
        other => other.to_string(),
    }
}

fn same_origin(a: &str, b: &str) -> bool {
    let Ok(ua) = a.trim().parse::<Uri>() else {
        return false;
    };
    let Ok(ub) = b.trim().parse::<Uri>() else {
        return false;
    };
    let Some(ha) = ua.host() else {
        return false;
    };
    let Some(hb) = ub.host() else {
        return false;
    };
    let sa = ua.scheme_str().unwrap_or("");
    let sb = ub.scheme_str().unwrap_or("");
    let pa = ua.port_u16().unwrap_or(443);
    let pb = ub.port_u16().unwrap_or(443);
    sa.eq_ignore_ascii_case(sb) && ha.eq_ignore_ascii_case(hb) && pa == pb
}

pub(crate) fn read_response_bounded(
    resp: ureq::http::Response<ureq::Body>,
    max_bytes: usize,
    allow_gzip: bool,
) -> Result<Vec<u8>, String> {
    let content_encoding = resp
        .headers()
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase());
    let content_length = resp
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());

    if let Some(len) = content_length {
        if len > max_bytes as u64 {
            return Err(format!(
                "response Content-Length ({len}) exceeds max size of {max_bytes} bytes"
            ));
        }
    }

    let wire_reader = resp.into_body().into_reader();
    match content_encoding.as_deref() {
        None | Some("") | Some("identity") => read_bounded(wire_reader, max_bytes),
        Some("gzip") | Some("x-gzip") if allow_gzip => {
            // Bound BOTH compressed wire bytes AND decompressed output bytes to prevent
            // 0-byte-member gzip CPU/bandwidth amplification and classic zip bombs.
            let limited_wire = wire_reader.take((max_bytes as u64).saturating_add(1));
            let mut decoder = MultiGzDecoder::new(limited_wire);
            let mut buf = Vec::new();
            let cap = (max_bytes as u64).saturating_add(1);
            (&mut decoder)
                .take(cap)
                .read_to_end(&mut buf)
                .map_err(|e| format!("failed decompressing gzip response: {e}"))?;
            if buf.len() > max_bytes {
                return Err(format!(
                    "decompressed response exceeds max size of {max_bytes} bytes"
                ));
            }
            if decoder.into_inner().limit() == 0 {
                return Err(format!(
                    "compressed response exceeds max wire size of {max_bytes} bytes"
                ));
            }
            Ok(buf)
        }
        Some(other) => Err(format!("unsupported Content-Encoding '{other}'")),
    }
}

/// Fetch one configured feed over HTTPS with optional conditional GET headers, validate its
/// contents & optional Ed25519 signature via `spritz-proto`, and atomically install it on disk.
pub fn sync_feed(
    agent: &Agent,
    feed: &FeedSourceConfig,
    cache: &mut FeedHttpCache,
) -> Result<SyncOutcome, String> {
    let redacted_url = redact_url_for_log(&feed.url);
    if !feed.url.trim().starts_with("https://") {
        return Err(format!(
            "refusing non-HTTPS feed URL '{redacted_url}' (plain http:// is never allowed)"
        ));
    }
    if let Some(ref sig_url) = feed.signature_url {
        if !sig_url.trim().starts_with("https://") {
            let redacted_sig_url = redact_url_for_log(sig_url);
            return Err(format!(
                "refusing non-HTTPS signature URL '{redacted_sig_url}' (plain http:// is never allowed)"
            ));
        }
    }

    let mut req = agent.get(&feed.url).header("Accept-Encoding", "gzip");
    if let Some(ref token) = feed.bearer_token {
        req = req.header("Authorization", &format!("Bearer {token}"));
    }
    if let Some(ref etag) = cache.etag {
        req = req.header("If-None-Match", etag);
    }
    if let Some(ref lm) = cache.last_modified {
        req = req.header("If-Modified-Since", lm);
    }

    let resp = req.call().map_err(|e| {
        format!(
            "HTTPS request to '{redacted_url}' failed: {}",
            format_ureq_error(&e)
        )
    })?;

    let status = resp.status().as_u16();
    if status == 304 {
        return Ok(SyncOutcome::NotModified);
    }
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {status} while fetching '{redacted_url}'"));
    }

    let new_etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let new_lm = resp
        .headers()
        .get("last-modified")
        .and_then(|v| v.to_str().ok())
        .map(String::from);

    let feed_bytes = read_response_bounded(resp, feed.policy.max_file_bytes, true)
        .map_err(|e| format!("failed reading body from '{redacted_url}': {e}"))?;

    // Optional detached Ed25519 signature fetch & verification before writing anything to disk.
    let mut verified_serial: Option<u64> = None;
    let sig_bytes = if let Some(ref sig_url) = feed.signature_url {
        let redacted_sig_url = redact_url_for_log(sig_url);
        let mut sreq = agent.get(sig_url).header("Accept-Encoding", "identity");
        if let Some(ref token) = feed.bearer_token {
            if same_origin(&feed.url, sig_url) {
                sreq = sreq.header("Authorization", &format!("Bearer {token}"));
            }
        }
        let sresp = sreq.call().map_err(|e| {
            format!(
                "HTTPS request to signature '{redacted_sig_url}' failed: {}",
                format_ureq_error(&e)
            )
        })?;
        let sstatus = sresp.status().as_u16();
        if !(200..300).contains(&sstatus) {
            return Err(format!(
                "HTTP {sstatus} while fetching signature '{redacted_sig_url}'"
            ));
        }
        let sb = read_response_bounded(sresp, MAX_SIG_DOWNLOAD_BYTES, false)
            .map_err(|e| format!("failed reading signature from '{redacted_sig_url}': {e}"))?;
        if !feed.policy.public_keys_hex.is_empty() {
            let sig_text = std::str::from_utf8(&sb)
                .map_err(|_| "downloaded signature is not valid UTF-8".to_string())?;
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let expected_feed_id = feed.policy.feed_id.as_deref().unwrap_or(&feed.name);
            let verified = verify_feed_signature_any(
                &feed_bytes,
                sig_text,
                &feed.policy.public_keys_hex,
                expected_feed_id,
                cache.last_serial,
                now_unix,
            )?;
            verified_serial = Some(verified.serial);
        }
        Some(sb)
    } else {
        None
    };

    // Validate the feed syntax, prefix floors, and entry caps BEFORE touching disk so a poisoned
    // upstream response can never overwrite an active healthy blocklist.
    let content = std::str::from_utf8(&feed_bytes)
        .map_err(|e| format!("downloaded feed '{}' is not valid UTF-8: {e}", feed.name))?;
    let parsed = parse_feed_str(content, &feed.policy)?;

    if let Some(parent) = feed
        .output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create '{}': {e}", parent.display()))?;
    }

    // Stage and fsync BOTH `.sig` and `.list` temp files before renaming either into place so a
    // disk-full failure on `.list` never leaves a mismatched `.sig`, and rename `.sig` immediately
    // before `.list` to minimize the visibility window for inotify readers.
    let staged_sig = match sig_bytes {
        Some(ref sb) => {
            let sig_path = signature_path_for(&feed.output_path);
            Some((stage_temp_file_mode(&sig_path, sb, 0o640)?, sig_path))
        }
        None => None,
    };
    let staged_feed = match stage_temp_file_mode(&feed.output_path, &feed_bytes, 0o640) {
        Ok(tmp) => tmp,
        Err(e) => {
            if let Some((sig_tmp, _)) = staged_sig {
                let _ = fs::remove_file(sig_tmp);
            }
            return Err(e);
        }
    };
    if let Some((sig_tmp, sig_path)) = staged_sig {
        if let Err(e) = fs::rename(&sig_tmp, &sig_path) {
            let _ = fs::remove_file(&sig_tmp);
            let _ = fs::remove_file(&staged_feed);
            return Err(format!(
                "failed to atomically rename '{}' -> '{}': {e}",
                sig_tmp.display(),
                sig_path.display()
            ));
        }
    }
    fs::rename(&staged_feed, &feed.output_path).map_err(|e| {
        let _ = fs::remove_file(&staged_feed);
        format!(
            "failed to atomically rename '{}' -> '{}': {e}",
            staged_feed.display(),
            feed.output_path.display()
        )
    })?;

    cache.etag = new_etag;
    cache.last_modified = new_lm;
    if let Some(serial) = verified_serial {
        cache.last_serial = Some(serial);
    }

    Ok(SyncOutcome::Updated {
        v4_cidrs: parsed.v4.len(),
        v6_cidrs: parsed.v6.len(),
        bytes: feed_bytes.len(),
    })
}

fn read_bounded<R: Read>(reader: R, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let mut limited = reader.take((max_bytes as u64).saturating_add(1));
    limited.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    if buf.len() > max_bytes {
        return Err(format!("response exceeds max size of {max_bytes} bytes"));
    }
    Ok(buf)
}

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

fn open_exclusive_with_mode(path: &Path, mode: u32) -> std::io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(mode & 0o777);
    }
    #[cfg(not(unix))]
    let _ = mode;
    opts.open(path)
}

fn finish_file_with_mode(
    mut file: fs::File,
    path: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), String> {
    #[cfg(unix)]
    {
        if let Err(e) = file.set_permissions(fs::Permissions::from_mode(mode & 0o777)) {
            let _ = fs::remove_file(path);
            return Err(format!(
                "failed setting mode {:04o} on '{}': {e}",
                mode & 0o777,
                path.display()
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = mode;

    if let Err(e) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(path);
        return Err(format!("failed writing file '{}': {e}", path.display()));
    }
    Ok(())
}

/// Atomically create a brand-new file at `dest` with `O_CREAT | O_EXCL` and POSIX `mode`.
/// Fails with `AlreadyExists` without following symlinks if `dest` (or a dangling symlink) exists.
pub fn write_new_file_mode(dest: &Path, bytes: &[u8], mode: u32) -> Result<bool, String> {
    match open_exclusive_with_mode(dest, mode) {
        Ok(file) => {
            finish_file_with_mode(file, dest, bytes, mode)?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(format!("failed to create '{}': {e}", dest.display())),
    }
}

fn stage_temp_file_mode(dest: &Path, bytes: &[u8], mode: u32) -> Result<PathBuf, String> {
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut tmp_os = dest.as_os_str().to_os_string();
        tmp_os.push(format!(".tmp.{pid}.{seq}"));
        let tmp_path = PathBuf::from(tmp_os);
        match open_exclusive_with_mode(&tmp_path, mode) {
            Ok(file) => {
                finish_file_with_mode(file, &tmp_path, bytes, mode)?;
                return Ok(tmp_path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "failed to create temp file '{}': {e}",
                    tmp_path.display()
                ));
            }
        }
    }
    Err(format!(
        "failed to allocate unique temp file for '{}'",
        dest.display()
    ))
}

pub fn atomic_write_file_mode(dest: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let tmp_path = stage_temp_file_mode(dest, bytes, mode)?;
    fs::rename(&tmp_path, dest).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "failed to atomically rename '{}' -> '{}': {e}",
            tmp_path.display(),
            dest.display()
        )
    })?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::{IpAddr, TcpListener};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;

    use ed25519_compact::{KeyPair, Seed};
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    use spritz_proto::feed::{encode_hex, load_feed_file_with_min_serial, sign_feed};

    // Test-only ECDSA P-256 CA + leaf (SAN=IP:127.0.0.1,DNS:localhost, valid 2020..2125).
    const TEST_CA_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----
MIIBdzCCAR6gAwIBAgIUbXpNUrC8vWEUPDkCysVo8C3HngwwCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwOc3ByaXR6LXRlc3QtY2EwIBcNMjAwMTAxMDAwMDAwWhgPMjEy
NTAxMDEwMDAwMDBaMBkxFzAVBgNVBAMMDnNwcml0ei10ZXN0LWNhMFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAErxrKRhge8L4a3c0hYPXkkVWuHumzJqRC+wWyVPE1
yPjCTEhpIfQsvXwi8HVqkRy9Wox0EWNCvs6SYCgvJSq/a6NCMEAwDwYDVR0TAQH/
BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFJDSRTqeZZMBsh76HsPD
0yrJM7GeMAoGCCqGSM49BAMCA0cAMEQCIBoN5oPdoVansjF1jMtL0VQGx4tYghaN
cI+umBFevWTLAiAcS6BGfirT3Kt8w+D3OaW4zb7mKPRP/yqENcmzvAyFVA==
-----END CERTIFICATE-----
";

    const TEST_LEAF_CERT_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----
MIIBwzCCAWqgAwIBAgIUSumBuGhSafBC0y1VrSQFyLeD9DcwCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwOc3ByaXR6LXRlc3QtY2EwIBcNMjAwMTAxMDAwMDAwWhgPMjEy
NTAxMDEwMDAwMDBaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49AgEG
CCqGSM49AwEHA0IABESFWduqxppxMLvkQtrV8JXbyTYRi44sBfLZIn2Xhz+3K/6y
kklFkSeR/kuA89EzZOg41TXnDbpa1cx3R2x3fC+jgZIwgY8wDAYDVR0TAQH/BAIw
ADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwGgYDVR0RBBMw
EYcEfwAAAYIJbG9jYWxob3N0MB0GA1UdDgQWBBSgPjB7Wg2V2usF2QIHyuJzDXaQ
ZTAfBgNVHSMEGDAWgBSQ0kU6nmWTAbIe+h7Dw9MqyTOxnjAKBggqhkjOPQQDAgNH
ADBEAiBGKl8cVJzxnRwLUSQ8vhtah8xBrwlscc4Lde4EKnOaKQIgEABjuKflKhTH
lhFx07K2zbdx6ToY1X+TNLFymTYv5O8=
-----END CERTIFICATE-----
";

    const TEST_LEAF_KEY_PEM: &[u8] = b"\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgONByuJ6i+yRFEwn0
uI77qFmF5q2ODZdd0duL5Hc/paqhRANCAAREhVnbqsaacTC75ELa1fCV28k2EYuO
LAXy2SJ9l4c/tyv+spJJRZEnkf5LgPPRM2ToONU15w26WtXMd0dsd3wv
-----END PRIVATE KEY-----
";

    pub(crate) fn test_server_tls_config() -> Arc<rustls::ServerConfig> {
        let cert = CertificateDer::from_pem_slice(TEST_LEAF_CERT_PEM).unwrap();
        let key = PrivateKeyDer::from_pem_slice(TEST_LEAF_KEY_PEM).unwrap();
        // `rustls 0.23.48+` deprecated `ring::default_provider()` due to lack of post-quantum
        // key exchange, but `spritz-cloud` intentionally retains `ring` to keep static musl
        // cross-builds (x86_64/aarch64) free of C/cmake `aws-lc-sys` build dependencies.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        Arc::new(cfg)
    }

    pub(crate) fn build_loopback_test_agent(dir: &Path) -> Agent {
        let ca_path = dir.path_or_self().join("test-ca.pem");
        fs::write(&ca_path, TEST_CA_PEM).unwrap();
        build_agent_with_resolver(
            Duration::from_secs(5),
            Some(&ca_path),
            SafeResolver::with_loopback_for_test(true),
            3,
        )
        .unwrap()
    }

    pub(crate) fn build_loopback_no_redirect_test_agent(dir: &Path) -> Agent {
        let ca_path = dir.path_or_self().join("test-ca.pem");
        fs::write(&ca_path, TEST_CA_PEM).unwrap();
        build_agent_with_resolver(
            Duration::from_secs(5),
            Some(&ca_path),
            SafeResolver::with_loopback_for_test(true),
            0,
        )
        .unwrap()
    }

    #[test]
    fn redact_url_for_log_strips_userinfo_path_query_and_fragment() {
        assert_eq!(
            redact_url_for_log("https://ntfy.sh/my-secret-topic?auth=tok123#frag"),
            "https://ntfy.sh"
        );
        assert_eq!(
            redact_url_for_log("https://user:pass@hooks.slack.com:8443/services/T1/B2/SECRET"),
            "https://hooks.slack.com:8443"
        );
        assert_eq!(
            redact_url_for_log("https://[::1]:8443/v1/signals?k=v"),
            "https://[::1]:8443"
        );
        assert_eq!(
            redact_url_for_log("not a valid url with spaces"),
            "<redacted-url>"
        );
    }

    trait PathExt {
        fn path_or_self(&self) -> &Path;
    }
    impl PathExt for Path {
        fn path_or_self(&self) -> &Path {
            self
        }
    }

    #[test]
    fn ssrf_ip_filter_blocks_loopback_metadata_unspecified_multicast_and_allows_public_and_lan() {
        for blocked in [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "169.254.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "fe80::1",
            "ff02::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(
                is_blocked_ssrf_ip(ip, false),
                "expected {blocked} to be blocked"
            );
        }

        for allowed in [
            "1.1.1.1",
            "198.51.100.10",
            "10.0.0.5",
            "172.17.0.2",
            "192.168.1.50",
            "2606:4700:4700::1111",
            "fd00::1",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(
                !is_blocked_ssrf_ip(ip, false),
                "expected {allowed} to be allowed"
            );
        }
    }

    #[test]
    fn production_agent_blocks_ssrf_loopback_and_cloud_metadata_and_plain_http() {
        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.pem");
        fs::write(&ca_path, TEST_CA_PEM).unwrap();

        let agent = build_agent(Duration::from_secs(3), Some(&ca_path)).unwrap();
        let mut cache = FeedHttpCache::default();

        for (target_url, expected_substr) in [
            ("http://198.51.100.10/feed.list", "plain http://"),
            ("https://127.0.0.1:18443/feed.list", "blocked address"),
            ("https://[::1]:18443/feed.list", "blocked address"),
            (
                "https://169.254.169.254/latest/meta-data/",
                "blocked address",
            ),
        ] {
            let feed = FeedSourceConfig {
                name: "ssrf".into(),
                url: target_url.into(),
                signature_url: None,
                interval: Duration::from_secs(60),
                output_path: dir.path().join("ssrf.list"),
                policy: spritz_proto::feed::FeedPolicy::default(),
                bearer_token: None,
            };
            let err = sync_feed(&agent, &feed, &mut cache).unwrap_err();
            assert!(
                err.contains(expected_substr),
                "expected '{expected_substr}' for {target_url}, got: {err}"
            );
        }
    }

    #[test]
    fn syncs_signed_https_feed_handles_304_blocks_downgrade_cross_feed_rollback_and_poison() {
        let kp = KeyPair::from_seed(Seed::new([0x33; 32]));
        let pk_hex = encode_hex(kp.pk.as_ref());
        let future_exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;

        let good_body = b"198.51.100.0/24 ; test\n2001:db8:bad::/48\n".to_vec();
        let good_sig = sign_feed(&good_body, "test", 10, future_exp, &kp.sk).into_bytes();

        let bad_body = b"0.0.0.0/0\n".to_vec();
        let bad_sig = sign_feed(&bad_body, "test", 11, future_exp, &kp.sk).into_bytes();

        let swapped_sig = sign_feed(&good_body, "other-feed", 12, future_exp, &kp.sk).into_bytes();
        let rollback_sig = sign_feed(&good_body, "test", 9, future_exp, &kp.sk).into_bytes();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let tls_cfg = test_server_tls_config();
        let stage = Arc::new(AtomicUsize::new(0));
        let stage_srv = Arc::clone(&stage);

        let good_body_srv = good_body.clone();
        let good_sig_srv = good_sig.clone();
        let bad_body_srv = bad_body.clone();
        let bad_sig_srv = bad_sig.clone();
        let swapped_sig_srv = swapped_sig.clone();
        let rollback_sig_srv = rollback_sig.clone();

        // Stages handled over real TLS:
        // 0: GET /feed.list (200) + GET /feed.list.sig (200, serial=10) -> 2 requests
        // 1: GET /feed.list with If-None-Match (304) -> 1 request
        // 2: GET /feed.list (200, 0.0.0.0/0) + GET /feed.list.sig (200, serial=11) -> 2 requests
        // 3: GET /feed.list (200) + GET /feed.list.sig (200, feed=other-feed, serial=12) -> 2 requests
        // 4: GET /feed.list (200) + GET /feed.list.sig (200, serial=9 rollback) x2 -> 4 requests
        // 5: GET /feed.list (302 -> http://127.0.0.1/downgraded.list) -> 1 request
        let srv = thread::spawn(move || {
            for stream in listener.incoming().take(12) {
                let mut tcp = stream.unwrap();
                let mut conn = rustls::ServerConnection::new(Arc::clone(&tls_cfg)).unwrap();
                let mut tls = rustls::Stream::new(&mut conn, &mut tcp);

                let mut req_line = String::new();
                let mut saw_inm = false;
                {
                    let mut reader = BufReader::new(&mut tls);
                    reader.read_line(&mut req_line).unwrap();
                    loop {
                        let mut h = String::new();
                        reader.read_line(&mut h).unwrap();
                        if h == "\r\n" || h.is_empty() {
                            break;
                        }
                        if h.to_ascii_lowercase().starts_with("if-none-match: \"v1\"") {
                            saw_inm = true;
                        }
                    }
                }

                let cur_stage = stage_srv.load(Ordering::Relaxed);
                if req_line.starts_with("GET /feed.list ") {
                    match cur_stage {
                        1 if saw_inm => {
                            tls.write_all(
                                b"HTTP/1.1 304 Not Modified\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                            )
                            .unwrap();
                        }
                        2 => {
                            let header = format!(
                                "HTTP/1.1 200 OK\r\nConnection: close\r\nETag: \"v2\"\r\nContent-Length: {}\r\n\r\n",
                                bad_body_srv.len()
                            );
                            tls.write_all(header.as_bytes()).unwrap();
                            tls.write_all(&bad_body_srv).unwrap();
                        }
                        5 => {
                            let resp = format!(
                                "HTTP/1.1 302 Found\r\nConnection: close\r\nLocation: http://{addr}/downgraded.list\r\nContent-Length: 0\r\n\r\n"
                            );
                            tls.write_all(resp.as_bytes()).unwrap();
                        }
                        _ => {
                            let header = format!(
                                "HTTP/1.1 200 OK\r\nConnection: close\r\nETag: \"v1\"\r\nContent-Length: {}\r\n\r\n",
                                good_body_srv.len()
                            );
                            tls.write_all(header.as_bytes()).unwrap();
                            tls.write_all(&good_body_srv).unwrap();
                        }
                    }
                } else if req_line.starts_with("GET /feed.list.sig ") {
                    let body = match cur_stage {
                        2 => &bad_sig_srv,
                        3 => &swapped_sig_srv,
                        4 => &rollback_sig_srv,
                        _ => &good_sig_srv,
                    };
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    );
                    tls.write_all(header.as_bytes()).unwrap();
                    tls.write_all(body).unwrap();
                }
                tls.flush().unwrap();
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.pem");
        fs::write(&ca_path, TEST_CA_PEM).unwrap();
        let out_path = dir.path().join("test.list");
        let feed = FeedSourceConfig {
            name: "test".into(),
            url: format!("https://{addr}/feed.list"),
            signature_url: Some(format!("https://{addr}/feed.list.sig")),
            interval: Duration::from_secs(60),
            output_path: out_path.clone(),
            policy: spritz_proto::feed::FeedPolicy {
                feed_id: Some("test".into()),
                public_keys_hex: vec![pk_hex],
                ..Default::default()
            },
            bearer_token: None,
        };

        let agent = build_agent_with_resolver(
            Duration::from_secs(5),
            Some(&ca_path),
            SafeResolver::with_loopback_for_test(true),
            3,
        )
        .unwrap();
        let mut cache = FeedHttpCache::default();

        // 1. Initial HTTPS sync downloads, verifies Ed25519 signature + feed_id + serial, writes atomically
        let r1 = sync_feed(&agent, &feed, &mut cache).unwrap();
        assert_eq!(
            r1,
            SyncOutcome::Updated {
                v4_cidrs: 1,
                v6_cidrs: 1,
                bytes: good_body.len()
            }
        );
        assert_eq!(cache.etag.as_deref(), Some("\"v1\""));
        assert_eq!(cache.last_serial, Some(10));
        let loaded =
            load_feed_file_with_min_serial(&out_path, &feed.policy, Some(10), SystemTime::now())
                .unwrap();
        assert_eq!(loaded.v4.len(), 1);
        assert_eq!(loaded.v6.len(), 1);
        assert_eq!(loaded.signature_serial, Some(10));

        // 2. Conditional GET returns 304 Not Modified
        stage.store(1, Ordering::Relaxed);
        let r2 = sync_feed(&agent, &feed, &mut cache).unwrap();
        assert_eq!(r2, SyncOutcome::NotModified);

        // 3. Poisoned `/0` update (even validly signed with serial=11!) is rejected BEFORE touching disk
        stage.store(2, Ordering::Relaxed);
        let err = sync_feed(&agent, &feed, &mut cache).unwrap_err();
        assert!(err.contains("broader than allowed minimum"), "got: {err}");
        // Serial watermark must NOT advance for rejected updates!
        assert_eq!(cache.last_serial, Some(10));

        // 4. Cross-feed substitution (valid signature for feed='other-feed') is rejected
        stage.store(3, Ordering::Relaxed);
        let err = sync_feed(&agent, &feed, &mut cache).unwrap_err();
        assert!(err.contains("feed_id mismatch"), "got: {err}");
        assert_eq!(cache.last_serial, Some(10));

        // 5. Rollback replay (valid unexpired signature with serial=9 < 10) is rejected
        stage.store(4, Ordering::Relaxed);
        let err = sync_feed(&agent, &feed, &mut cache).unwrap_err();
        assert!(err.contains("rollback detected"), "got: {err}");
        assert_eq!(cache.last_serial, Some(10));

        // 5b. Simulated restart / one-shot `sync`: fresh cache seeded from disk ALSO rejects serial=9!
        let mut restarted_cache = FeedHttpCache::seeded_from_disk(&feed);
        assert_eq!(restarted_cache.last_serial, Some(10));
        let err = sync_feed(&agent, &feed, &mut restarted_cache).unwrap_err();
        assert!(err.contains("rollback detected"), "got: {err}");

        // 6. HTTPS -> HTTP 302 downgrade redirect is hard-rejected by https_only(true)
        stage.store(5, Ordering::Relaxed);
        let err = sync_feed(&agent, &feed, &mut cache).unwrap_err();
        assert!(
            err.to_ascii_lowercase().contains("https"),
            "expected HTTPS-only error on HTTP redirect downgrade, got: {err}"
        );

        // Previous healthy file on disk remains completely intact!
        let still_good =
            load_feed_file_with_min_serial(&out_path, &feed.policy, Some(10), SystemTime::now())
                .unwrap();
        assert_eq!(still_good.v4.len(), 1);
        assert_eq!(still_good.v6.len(), 1);

        srv.join().unwrap();
    }

    #[test]
    fn authenticated_feed_sends_bearer_and_strips_auth_across_redirects() {
        let dir = tempfile::tempdir().unwrap();
        let agent = build_loopback_test_agent(dir.path());
        let tls_cfg = test_server_tls_config();

        // Origin server + redirect target server (different port = cross-origin)
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_addr = target.local_addr().unwrap();

        let tls_origin = Arc::clone(&tls_cfg);
        let tls_target = Arc::clone(&tls_cfg);
        let leaked_auth = Arc::new(AtomicUsize::new(0));
        let leaked_auth_srv = Arc::clone(&leaked_auth);

        // Origin handles 2 requests:
        // 1) /auth-ok -> requires Bearer tok-v22, returns 200
        // 2) /redirect -> requires Bearer tok-v22, returns 302 to target server
        let origin_srv = thread::spawn(move || {
            for stream in origin.incoming().take(2) {
                let mut tcp = stream.unwrap();
                let mut conn = rustls::ServerConnection::new(Arc::clone(&tls_origin)).unwrap();
                let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                let mut req_line = String::new();
                let mut auth_header = String::new();
                {
                    let mut reader = BufReader::new(&mut tls);
                    reader.read_line(&mut req_line).unwrap();
                    loop {
                        let mut h = String::new();
                        reader.read_line(&mut h).unwrap();
                        if h == "\r\n" || h.is_empty() {
                            break;
                        }
                        if h.to_ascii_lowercase().starts_with("authorization:") {
                            auth_header = h.trim().to_string();
                        }
                    }
                }
                if auth_header != "authorization: Bearer tok-v22"
                    && auth_header != "Authorization: Bearer tok-v22"
                {
                    tls.write_all(
                        b"HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                    )
                    .unwrap();
                    continue;
                }
                if req_line.starts_with("GET /auth-ok ") {
                    let body = b"198.51.100.42/32\n";
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    );
                    tls.write_all(hdr.as_bytes()).unwrap();
                    tls.write_all(body).unwrap();
                } else {
                    let hdr = format!(
                        "HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1:{}/final.list\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                        target_addr.port()
                    );
                    tls.write_all(hdr.as_bytes()).unwrap();
                }
            }
        });

        let target_srv = thread::spawn(move || {
            for stream in target.incoming().take(1) {
                let mut tcp = stream.unwrap();
                let mut conn = rustls::ServerConnection::new(Arc::clone(&tls_target)).unwrap();
                let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                let mut req_line = String::new();
                {
                    let mut reader = BufReader::new(&mut tls);
                    reader.read_line(&mut req_line).unwrap();
                    loop {
                        let mut h = String::new();
                        reader.read_line(&mut h).unwrap();
                        if h == "\r\n" || h.is_empty() {
                            break;
                        }
                        if h.to_ascii_lowercase().starts_with("authorization:") {
                            leaked_auth_srv.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                let body = b"203.0.113.99/32\n";
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                tls.write_all(hdr.as_bytes()).unwrap();
                tls.write_all(body).unwrap();
            }
        });

        // 1. Direct authenticated feed succeeds
        let mut cache = FeedHttpCache::default();
        let feed_ok = FeedSourceConfig {
            name: "priv".into(),
            url: format!("https://127.0.0.1:{}/auth-ok", origin_addr.port()),
            signature_url: None,
            interval: Duration::from_secs(60),
            output_path: dir.path().join("priv.list"),
            policy: spritz_proto::feed::FeedPolicy::default(),
            bearer_token: Some("tok-v22".into()),
        };
        let out = sync_feed(&agent, &feed_ok, &mut cache).unwrap();
        assert!(matches!(out, SyncOutcome::Updated { v4_cidrs: 1, .. }));

        // 2. Redirected authenticated feed MUST strip Authorization header before hitting redirect target
        let mut cache2 = FeedHttpCache::default();
        let feed_redir = FeedSourceConfig {
            name: "redir".into(),
            url: format!("https://127.0.0.1:{}/redirect", origin_addr.port()),
            signature_url: None,
            interval: Duration::from_secs(60),
            output_path: dir.path().join("redir.list"),
            policy: spritz_proto::feed::FeedPolicy::default(),
            bearer_token: Some("tok-v22".into()),
        };
        let out2 = sync_feed(&agent, &feed_redir, &mut cache2).unwrap();
        assert!(matches!(out2, SyncOutcome::Updated { v4_cidrs: 1, .. }));

        origin_srv.join().unwrap();
        target_srv.join().unwrap();
        assert_eq!(
            leaked_auth.load(Ordering::Relaxed),
            0,
            "Authorization header leaked across HTTP redirect!"
        );
    }
}
