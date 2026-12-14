use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use spritz_proto::feed::key_id_for_public_key_hex;
use spritz_proto::manifest::{EnrollmentManifest, MAX_MANIFEST_BYTES};
use spritz_proto::util::read_regular_utf8_file_bounded;
use ureq::http::Uri;
use ureq::Agent;

use crate::config::{
    CloudConfig, DEFAULT_CLOUD_CONFIG_PATH, DEFAULT_FEEDS_DIR, DEFAULT_TIMEOUT_SECS,
};
use crate::sync::{
    atomic_write_file_mode, build_agents, format_ureq_error, read_response_bounded,
    redact_url_for_log,
};

pub const DEFAULT_ENROLL_TOKEN_OUT_PATH: &str = "/etc/spritz/hub.tok";
pub const DEFAULT_ENROLL_TOKEN_ENV: &str = "SPRITZ_ENROLL_TOKEN";
const MAX_INPUT_TOKEN_BYTES: usize = 4096;

#[derive(Debug, Clone)]
pub struct EnrollOptions {
    pub hub_url: String,
    pub out_token_file: PathBuf,
    pub cloud_config_path: PathBuf,
    pub spritz_feeds_snippet: Option<PathBuf>,
    pub output_dir: PathBuf,
    pub ca_cert: Option<PathBuf>,
    pub pin_pubkeys: Vec<String>,
    pub contribute: bool,
    pub force: bool,
}

impl Default for EnrollOptions {
    fn default() -> Self {
        Self {
            hub_url: String::new(),
            out_token_file: PathBuf::from(DEFAULT_ENROLL_TOKEN_OUT_PATH),
            cloud_config_path: PathBuf::from(DEFAULT_CLOUD_CONFIG_PATH),
            spritz_feeds_snippet: None,
            output_dir: PathBuf::from(DEFAULT_FEEDS_DIR),
            ca_cert: None,
            pin_pubkeys: Vec::new(),
            contribute: false,
            force: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct EnrollSummary {
    pub node_id: String,
    pub feeds_configured: usize,
    pub upstream_enabled: bool,
    pub key_ids: Vec<(String, String)>,
    pub spritz_snippet: String,
}

/// Validate and normalize a `--hub` HTTPS origin (`https://host[:port]`, no query/fragment/userinfo).
pub fn normalize_hub_origin(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if !trimmed.starts_with("https://") {
        return Err(format!(
            "refusing non-HTTPS hub URL '{}' (plain http:// is never allowed)",
            redact_url_for_log(trimmed)
        ));
    }
    let uri: Uri = trimmed
        .parse()
        .map_err(|e| format!("invalid hub URL '{}': {e}", redact_url_for_log(trimmed)))?;
    let authority = uri
        .authority()
        .ok_or_else(|| "hub URL must include a host".to_string())?;
    if authority.as_str().contains('@') {
        return Err("hub URL must not contain userinfo credentials".into());
    }
    if uri.query().is_some() {
        return Err("hub URL must not contain a query string".into());
    }
    let path = uri.path();
    if !path.is_empty() && path != "/" {
        return Err(format!(
            "hub URL must be an origin without a path (got '{}')",
            redact_url_for_log(trimmed)
        ));
    }
    Ok(format!("https://{}", authority.as_str()))
}

/// Read an enrollment Bearer token from `--token-file`, an env var, or stdin (never CLI argv).
pub fn read_enroll_token(
    token_file: Option<&Path>,
    token_env: Option<&str>,
) -> Result<String, String> {
    let raw = if let Some(path) = token_file {
        read_regular_utf8_file_bounded(path, MAX_INPUT_TOKEN_BYTES, "enrollment token file")?
    } else {
        let env_name = token_env.unwrap_or(DEFAULT_ENROLL_TOKEN_ENV);
        if let Ok(val) = std::env::var(env_name) {
            val
        } else if token_env.is_some() {
            return Err(format!(
                "environment variable '{env_name}' is not set (pass --token-file or set {env_name})"
            ));
        } else {
            use std::io::Read as _;
            let mut buf = Vec::new();
            std::io::stdin()
                .take((MAX_INPUT_TOKEN_BYTES + 1) as u64)
                .read_to_end(&mut buf)
                .map_err(|e| format!("failed reading enrollment token from stdin: {e}"))?;
            if buf.len() > MAX_INPUT_TOKEN_BYTES {
                return Err(format!(
                    "enrollment token exceeds maximum size of {MAX_INPUT_TOKEN_BYTES} bytes"
                ));
            }
            String::from_utf8(buf)
                .map_err(|_| "enrollment token on stdin must be valid UTF-8".to_string())?
        }
    };

    let token = raw.trim_end_matches(&['\r', '\n'][..]).trim();
    if token.is_empty() {
        return Err("enrollment token must not be empty".into());
    }
    if !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("enrollment token must contain only printable ASCII characters".into());
    }
    Ok(token.to_string())
}

/// Fetch and validate `GET <hub_origin>/v1/manifest` over HTTPS with zero redirects.
pub fn fetch_manifest(
    agent: &Agent,
    hub_origin: &str,
    token: &str,
) -> Result<EnrollmentManifest, String> {
    let url = format!("{hub_origin}/v1/manifest");
    let redacted = redact_url_for_log(&url);
    let resp = agent
        .get(&url)
        .header("Authorization", &format!("Bearer {token}"))
        .header("Accept", "application/json")
        .header("Accept-Encoding", "identity")
        .call()
        .map_err(|e| {
            format!(
                "HTTPS request to '{redacted}' failed: {}",
                format_ureq_error(&e)
            )
        })?;

    let status = resp.status().as_u16();
    if status == 401 {
        return Err(format!(
            "HTTP 401 Unauthorized from '{redacted}' (invalid, expired, or revoked token)"
        ));
    }
    if status == 403 {
        return Err(format!(
            "HTTP 403 Forbidden from '{redacted}' (token is not permitted to fetch manifest)"
        ));
    }
    if !(200..300).contains(&status) {
        return Err(format!(
            "HTTP {status} while fetching manifest from '{redacted}'"
        ));
    }

    let body = read_response_bounded(resp, MAX_MANIFEST_BYTES, false)
        .map_err(|e| format!("failed reading manifest from '{redacted}': {e}"))?;
    EnrollmentManifest::from_json_bytes(&body)
}

/// If `--pin-pubkey` was supplied, verify every signed feed in the manifest trusts at least one
/// pinned Ed25519 public key.
pub fn verify_pinned_keys(
    manifest: &EnrollmentManifest,
    pinned_pubkeys: &[String],
) -> Result<(), String> {
    if pinned_pubkeys.is_empty() {
        return Ok(());
    }
    let mut normalized_pins = Vec::with_capacity(pinned_pubkeys.len());
    for pin in pinned_pubkeys {
        let p = pin.trim().to_ascii_lowercase();
        key_id_for_public_key_hex(&p).map_err(|e| format!("invalid --pin-pubkey '{pin}': {e}"))?;
        normalized_pins.push(p);
    }

    for feed in &manifest.feeds {
        if feed.public_keys.is_empty() {
            continue;
        }
        let matched = feed.public_keys.iter().any(|pk| {
            let norm = pk.trim().to_ascii_lowercase();
            normalized_pins.iter().any(|pin| pin == &norm)
        });
        if !matched {
            return Err(format!(
                "manifest feed '{}' Ed25519 public key did not match any --pin-pubkey",
                feed.feed_id
            ));
        }
    }
    Ok(())
}

fn toml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Render a complete, validated `cloud.toml` from an enrollment manifest.
pub fn render_cloud_toml(
    hub_origin: &str,
    manifest: &EnrollmentManifest,
    opts: &EnrollOptions,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Generated by `spritz-cloud enroll` for node '{}'",
        manifest.node_id
    );
    let _ = writeln!(out, "[global]");
    let _ = writeln!(
        out,
        "output_dir = {}",
        toml_escape(&opts.output_dir.display().to_string())
    );
    if let Some(ref ca) = opts.ca_cert {
        let _ = writeln!(out, "ca_cert = {}", toml_escape(&ca.display().to_string()));
    }

    let enable_upstream = opts.contribute && manifest.upstream.enabled;
    let _ = writeln!(out);
    let _ = writeln!(out, "[upstream]");
    let _ = writeln!(out, "enabled = {enable_upstream}");
    let _ = writeln!(
        out,
        "url = {}",
        toml_escape(&format!("{hub_origin}{}", manifest.upstream.path))
    );
    let _ = writeln!(out, "node_id = {}", toml_escape(&manifest.node_id));
    let _ = writeln!(
        out,
        "bearer_token_file = {}",
        toml_escape(&opts.out_token_file.display().to_string())
    );
    let _ = writeln!(
        out,
        "compress = {}",
        toml_escape(&manifest.upstream.compress)
    );

    for feed in &manifest.feeds {
        let _ = writeln!(out);
        let _ = writeln!(out, "[feeds.{}]", feed.feed_id);
        let _ = writeln!(out, "enabled = true");
        let _ = writeln!(
            out,
            "url = {}",
            toml_escape(&format!("{hub_origin}{}", feed.list_path))
        );
        if let Some(ref sig_path) = feed.signature_path {
            if !feed.public_keys.is_empty() {
                let _ = writeln!(
                    out,
                    "signature_url = {}",
                    toml_escape(&format!("{hub_origin}{sig_path}"))
                );
                let keys_toml: Vec<String> =
                    feed.public_keys.iter().map(|k| toml_escape(k)).collect();
                let _ = writeln!(out, "public_keys = [{}]", keys_toml.join(", "));
            }
        }
        if feed.auth_required {
            let _ = writeln!(
                out,
                "bearer_token_file = {}",
                toml_escape(&opts.out_token_file.display().to_string())
            );
        }
        let _ = writeln!(
            out,
            "interval = {}",
            toml_escape(&format!("{}s", feed.recommended_interval_secs))
        );
    }

    out
}

/// Render a ready-to-include `spritz.toml` `[feeds.<id>]` snippet matching the enrolled feeds.
pub fn render_spritz_feeds_toml(manifest: &EnrollmentManifest, output_dir: &Path) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Drop-in [feeds.*] configuration for /etc/spritz/spritz.toml (node '{}')",
        manifest.node_id
    );
    for feed in &manifest.feeds {
        let list_path = output_dir.join(format!("{}.list", feed.feed_id));
        let _ = writeln!(out);
        let _ = writeln!(out, "[feeds.{}]", feed.feed_id);
        let _ = writeln!(out, "enabled = true");
        let _ = writeln!(out, "mode = {}", toml_escape(&feed.mode));
        let _ = writeln!(
            out,
            "path = {}",
            toml_escape(&list_path.display().to_string())
        );
        if !feed.public_keys.is_empty() {
            let keys_toml: Vec<String> = feed.public_keys.iter().map(|k| toml_escape(k)).collect();
            let _ = writeln!(out, "public_keys = [{}]", keys_toml.join(", "));
            let _ = writeln!(out, "require_signature = true");
        }
    }
    out
}

fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory '{}': {e}", parent.display()))?;
    }
    Ok(())
}

/// Execute enrollment using the standard hardened HTTPS-only + SSRF-safe agent (0 redirects).
pub fn run_enroll(opts: &EnrollOptions, token: &str) -> Result<EnrollSummary, String> {
    let (_feed_agent, strict_agent) = build_agents(
        Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        opts.ca_cert.as_deref(),
    )?;
    enroll_with_agent(&strict_agent, opts, token)
}

pub(crate) fn enroll_with_agent(
    agent: &Agent,
    opts: &EnrollOptions,
    token: &str,
) -> Result<EnrollSummary, String> {
    let hub_origin = normalize_hub_origin(&opts.hub_url)?;

    if !opts.force {
        if opts.cloud_config_path.exists() {
            return Err(format!(
                "refusing to overwrite existing '{}' (pass --force to replace)",
                opts.cloud_config_path.display()
            ));
        }
        if opts.out_token_file.exists() {
            return Err(format!(
                "refusing to overwrite existing '{}' (pass --force to replace)",
                opts.out_token_file.display()
            ));
        }
        if let Some(ref snippet_path) = opts.spritz_feeds_snippet {
            if snippet_path.exists() {
                return Err(format!(
                    "refusing to overwrite existing '{}' (pass --force to replace)",
                    snippet_path.display()
                ));
            }
        }
    }

    let manifest = fetch_manifest(agent, &hub_origin, token)?;
    verify_pinned_keys(&manifest, &opts.pin_pubkeys)?;

    // Write the 0600 token file first so CloudConfig::from_toml_str can validate bearer_token_file.
    ensure_parent_dir(&opts.out_token_file)?;
    atomic_write_file_mode(&opts.out_token_file, format!("{token}\n").as_bytes(), 0o600)?;

    let cloud_toml = render_cloud_toml(&hub_origin, &manifest, opts);
    CloudConfig::from_toml_str(&cloud_toml)
        .map_err(|e| format!("generated cloud.toml failed self-validation: {e}"))?;

    ensure_parent_dir(&opts.cloud_config_path)?;
    atomic_write_file_mode(&opts.cloud_config_path, cloud_toml.as_bytes(), 0o640)?;

    let spritz_snippet = render_spritz_feeds_toml(&manifest, &opts.output_dir);
    if let Some(ref snippet_path) = opts.spritz_feeds_snippet {
        ensure_parent_dir(snippet_path)?;
        atomic_write_file_mode(snippet_path, spritz_snippet.as_bytes(), 0o640)?;
    }

    let mut key_ids = Vec::new();
    for f in &manifest.feeds {
        if let Some(pk) = f.public_keys.first() {
            if let Ok(kid) = key_id_for_public_key_hex(pk) {
                key_ids.push((f.feed_id.clone(), kid));
            }
        }
    }

    Ok(EnrollSummary {
        node_id: manifest.node_id,
        feeds_configured: manifest.feeds.len(),
        upstream_enabled: opts.contribute && manifest.upstream.enabled,
        key_ids,
        spritz_snippet,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use spritz_proto::feed::{encode_hex, generate_keypair};

    use crate::sync::tests::{build_loopback_test_agent, test_server_tls_config};

    fn spawn_manifest_server(body: String, expected_token: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let tls_cfg = test_server_tls_config();

        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut conn = rustls::ServerConnection::new(tls_cfg).unwrap();
                let mut tls = rustls::Stream::new(&mut conn, &mut stream);
                let mut buf = [0u8; 4096];
                let n = tls.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let auth_ok = req.lines().any(|l| {
                    l.eq_ignore_ascii_case(&format!("authorization: bearer {expected_token}"))
                });
                let resp = if auth_ok {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else {
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                };
                let _ = tls.write_all(resp.as_bytes());
                let _ = tls.flush();
            }
        });

        format!("https://localhost:{}", addr.port())
    }

    #[test]
    fn normalize_hub_origin_enforces_https_and_rejects_paths_or_userinfo() {
        assert_eq!(
            normalize_hub_origin("https://hub.example.com/").unwrap(),
            "https://hub.example.com"
        );
        assert_eq!(
            normalize_hub_origin("https://hub.example.com:8443").unwrap(),
            "https://hub.example.com:8443"
        );
        assert!(normalize_hub_origin("http://hub.example.com").is_err());
        assert!(normalize_hub_origin("https://user:pass@hub.example.com").is_err());
        assert!(normalize_hub_origin("https://hub.example.com/extra").is_err());
        assert!(normalize_hub_origin("https://hub.example.com?foo=bar").is_err());
    }

    #[test]
    fn enroll_fetches_manifest_pins_key_writes_0600_token_and_valid_cloud_toml() {
        let dir = tempfile::tempdir().unwrap();
        let kp = generate_keypair().unwrap();
        let pk_hex = encode_hex(kp.pk.as_ref());
        let kid = key_id_for_public_key_hex(&pk_hex).unwrap();
        let token = "shn_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        let manifest_json = format!(
            r#"{{
                "version": 1,
                "node_id": "cust-acme-01",
                "scopes": ["ingest", "tier:pro"],
                "upstream": {{ "enabled": true, "path": "/v1/signals", "compress": "gzip" }},
                "feeds": [
                    {{
                        "feed_id": "pro-ssh",
                        "mode": "block",
                        "tier": "pro",
                        "auth_required": true,
                        "list_path": "/v1/feeds/pro-ssh.list",
                        "signature_path": "/v1/feeds/pro-ssh.list.sig",
                        "public_keys": ["{pk_hex}"],
                        "key_id": "{kid}",
                        "recommended_interval_secs": 300
                    }}
                ]
            }}"#
        );

        let hub_url = spawn_manifest_server(manifest_json.clone(), token.to_string());
        let agent = build_loopback_test_agent(dir.path());
        let ca_path = dir.path().join("test-ca.pem");
        let out_token = dir.path().join("hub.tok");
        let cloud_cfg = dir.path().join("cloud.toml");
        let snippet = dir.path().join("spritz-feeds.toml");

        let opts = EnrollOptions {
            hub_url,
            out_token_file: out_token.clone(),
            cloud_config_path: cloud_cfg.clone(),
            spritz_feeds_snippet: Some(snippet.clone()),
            output_dir: dir.path().join("feeds"),
            ca_cert: Some(ca_path.clone()),
            pin_pubkeys: vec![pk_hex.clone()],
            contribute: false,
            force: false,
        };

        let summary = enroll_with_agent(&agent, &opts, token).unwrap();
        assert_eq!(summary.node_id, "cust-acme-01");
        assert_eq!(summary.feeds_configured, 1);
        // Privacy by default: upstream stays disabled without --contribute.
        assert!(!summary.upstream_enabled);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&out_token).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Generated cloud.toml loads cleanly and has upstream disabled.
        let loaded = CloudConfig::from_file(&cloud_cfg).unwrap();
        assert_eq!(loaded.feeds.len(), 1);
        assert_eq!(loaded.feeds[0].name, "pro-ssh");
        assert!(loaded.upstream.is_none());

        // Generated spritz snippet contains feed path and public key.
        let snippet_text = fs::read_to_string(&snippet).unwrap();
        assert!(snippet_text.contains("[feeds.pro-ssh]"));
        assert!(snippet_text.contains(&pk_hex));

        // Mismatched --pin-pubkey is rejected.
        let hub_url2 = spawn_manifest_server(manifest_json, token.to_string());
        let mut bad_pin_opts = opts;
        bad_pin_opts.hub_url = hub_url2;
        bad_pin_opts.force = true;
        bad_pin_opts.pin_pubkeys = vec!["f".repeat(64)];
        let err = enroll_with_agent(&agent, &bad_pin_opts, token).unwrap_err();
        assert!(err.contains("did not match any --pin-pubkey"));
    }
}
