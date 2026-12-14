//! Versioned (`v1`) authenticated hub enrollment manifest schema (`GET /v1/manifest`).
//!
//! Shared between `spritz-hub` and `spritz-cloud enroll` so one-command subscriber onboarding
//! validates feed IDs, relative paths, and Ed25519 public keys with identical rules.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::feed::{key_id_for_public_key_hex, validate_feed_id};
use crate::ipc::validate_node_id;

/// Current enrollment manifest wire schema version.
pub const MANIFEST_SCHEMA_VERSION: u8 = 1;

/// Hard upper bound on `GET /v1/manifest` response body size (256 KiB).
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestUpstream {
    pub enabled: bool,
    pub path: String,
    #[serde(default = "default_compress")]
    pub compress: String,
}

fn default_compress() -> String {
    "gzip".into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFeed {
    pub feed_id: String,
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    pub auth_required: bool,
    pub list_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_path: Option<String>,
    #[serde(default)]
    pub public_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    pub recommended_interval_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentManifest {
    pub version: u8,
    pub node_id: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub upstream: ManifestUpstream,
    #[serde(default)]
    pub feeds: Vec<ManifestFeed>,
}

fn validate_relative_api_path(path: &str, field: &str) -> Result<(), String> {
    if !path.starts_with('/') || path.starts_with("//") {
        return Err(format!("{field} must be a relative path starting with '/'"));
    }
    if path.len() > 256 {
        return Err(format!("{field} exceeds 256 bytes"));
    }
    if path.contains("..") || path.contains('?') || path.contains('#') {
        return Err(format!("{field} contains disallowed path characters"));
    }
    if !path.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!("{field} must contain only printable ASCII"));
    }
    Ok(())
}

impl EnrollmentManifest {
    /// Parse and strictly validate a JSON `GET /v1/manifest` payload.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(format!(
                "manifest exceeds maximum size of {MAX_MANIFEST_BYTES} bytes"
            ));
        }
        let manifest: Self = serde_json::from_slice(bytes)
            .map_err(|e| format!("invalid enrollment manifest JSON: {e}"))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validate schema version, node_id, relative paths, feed IDs, and Ed25519 public keys.
    pub fn validate(&self) -> Result<(), String> {
        if self.version != MANIFEST_SCHEMA_VERSION {
            return Err(format!(
                "unsupported manifest version {} (expected {MANIFEST_SCHEMA_VERSION})",
                self.version
            ));
        }
        validate_node_id(&self.node_id)?;
        validate_relative_api_path(&self.upstream.path, "upstream.path")?;
        if self.upstream.compress != "gzip" && self.upstream.compress != "none" {
            return Err(format!(
                "unsupported upstream.compress '{}' (expected 'gzip' or 'none')",
                self.upstream.compress
            ));
        }

        let mut seen_feeds = BTreeSet::new();
        for feed in &self.feeds {
            validate_feed_id(&feed.feed_id)?;
            if !seen_feeds.insert(feed.feed_id.as_str()) {
                return Err(format!("duplicate feed_id '{}' in manifest", feed.feed_id));
            }
            if feed.mode != "block" && feed.mode != "allow" {
                return Err(format!(
                    "feed '{}' has invalid mode '{}' (expected 'block' or 'allow')",
                    feed.feed_id, feed.mode
                ));
            }
            validate_relative_api_path(&feed.list_path, "feeds[].list_path")?;
            if let Some(ref sig_path) = feed.signature_path {
                validate_relative_api_path(sig_path, "feeds[].signature_path")?;
            }
            if feed.recommended_interval_secs < 10 || feed.recommended_interval_secs > 86_400 {
                return Err(format!(
                    "feed '{}' recommended_interval_secs must be in 10..=86400",
                    feed.feed_id
                ));
            }
            for pk in &feed.public_keys {
                key_id_for_public_key_hex(pk).map_err(|e| {
                    format!(
                        "feed '{}' has invalid Ed25519 public key: {e}",
                        feed.feed_id
                    )
                })?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_well_formed_manifest_and_rejects_bad_paths_and_keys() {
        let valid_pk = "a".repeat(64);
        let raw = format!(
            r#"{{
                "version": 1,
                "node_id": "cust-01",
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
                        "public_keys": ["{valid_pk}"],
                        "key_id": "0123456789abcdef",
                        "recommended_interval_secs": 300
                    }}
                ]
            }}"#
        );
        let parsed = EnrollmentManifest::from_json_bytes(raw.as_bytes()).unwrap();
        assert_eq!(parsed.node_id, "cust-01");
        assert_eq!(parsed.feeds.len(), 1);

        // Path traversal rejected
        let bad_path = raw.replace("/v1/feeds/pro-ssh.list", "/v1/feeds/../secret");
        assert!(EnrollmentManifest::from_json_bytes(bad_path.as_bytes()).is_err());

        // Scheme-relative URL rejected
        let scheme_rel = raw.replace("/v1/signals", "//evil.example/v1/signals");
        assert!(EnrollmentManifest::from_json_bytes(scheme_rel.as_bytes()).is_err());

        // Bad public key rejected
        let bad_pk = raw.replace(&valid_pk, "not-a-hex-key");
        assert!(EnrollmentManifest::from_json_bytes(bad_pk.as_bytes()).is_err());

        // Wrong version rejected
        let bad_ver = raw.replace("\"version\": 1", "\"version\": 2");
        assert!(EnrollmentManifest::from_json_bytes(bad_ver.as_bytes()).is_err());
    }
}
