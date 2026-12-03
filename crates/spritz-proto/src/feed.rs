use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(any(test, feature = "signing"))]
use ed25519_compact::{KeyPair, SecretKey, Seed};
use ed25519_compact::{PublicKey, Signature};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use crate::util::{
    is_special_v4_net, is_special_v6_net, read_regular_file_bounded, RegularFileError,
};

/// Hard security floor: IPv4 prefixes broader than `/8` are never accepted from any feed.
pub const HARD_MIN_V4_PREFIX: u8 = 8;
/// Hard security floor: IPv6 prefixes broader than `/16` are never accepted from any feed.
pub const HARD_MIN_V6_PREFIX: u8 = 16;

pub const DEFAULT_MIN_V4_PREFIX: u8 = 8;
pub const DEFAULT_MIN_V6_PREFIX: u8 = 16;
pub const DEFAULT_MAX_FEED_ENTRIES: usize = 100_000;
pub const DEFAULT_MAX_FEED_BYTES: usize = 8 * 1024 * 1024;
/// Maximum number of simultaneous trusted Ed25519 public keys configured per feed (supports smooth key rotation).
pub const MAX_PUBLIC_KEYS_PER_FEED: usize = 8;
/// Length of derived lowercase hex `key_id` prefix (first 16 hex chars = 64 bits of Ed25519 public key).
pub const KEY_ID_HEX_LEN: usize = 16;
const MAX_SIG_FILE_BYTES: usize = 4096;

const SIG_DOMAIN_PREFIX: &str = "spritz-feed-v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedError {
    Io(String),
    NonRegularFile(PathBuf),
    FileTooLarge {
        path: PathBuf,
        max_bytes: usize,
    },
    Stale {
        age_secs: u64,
        max_age_secs: u64,
    },
    InvalidSignature(String),
    SignatureExpired {
        expires_at: u64,
        now_unix: u64,
    },
    FeedIdMismatch {
        expected: String,
        actual: String,
    },
    RollbackDetected {
        serial: u64,
        last_serial: u64,
    },
    PrefixTooBroad {
        line: usize,
        cidr: String,
        prefix_len: u8,
        min_prefix: u8,
    },
    TooManyEntries {
        max_entries: usize,
    },
    InvalidSyntax {
        line: usize,
        raw: String,
    },
}

impl fmt::Display for FeedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => f.write_str(msg),
            Self::NonRegularFile(path) => {
                write!(f, "refusing to read non-regular feed file '{}'", path.display())
            }
            Self::FileTooLarge { path, max_bytes } => {
                write!(
                    f,
                    "feed file '{}' exceeds max size of {max_bytes} bytes",
                    path.display()
                )
            }
            Self::Stale {
                age_secs,
                max_age_secs,
            } => write!(
                f,
                "feed is stale (age {age_secs}s exceeds max_age {max_age_secs}s)"
            ),
            Self::InvalidSignature(msg) => write!(f, "feed signature verification failed: {msg}"),
            Self::SignatureExpired {
                expires_at,
                now_unix,
            } => write!(
                f,
                "feed signature expired (expires_at={expires_at} <= now={now_unix})"
            ),
            Self::FeedIdMismatch { expected, actual } => write!(
                f,
                "feed signature feed_id mismatch (expected '{expected}', got '{actual}')"
            ),
            Self::RollbackDetected {
                serial,
                last_serial,
            } => write!(
                f,
                "feed signature rollback detected (serial {serial} < last seen {last_serial})"
            ),
            Self::PrefixTooBroad {
                line,
                cidr,
                prefix_len,
                min_prefix,
            } => write!(
                f,
                "line {line}: prefix '{cidr}' (/{prefix_len}) is broader than allowed minimum /{min_prefix}"
            ),
            Self::TooManyEntries { max_entries } => {
                write!(f, "feed exceeds max_entries limit of {max_entries}")
            }
            Self::InvalidSyntax { line, raw } => {
                write!(f, "line {line}: invalid IP/CIDR entry '{raw}'")
            }
        }
    }
}

impl std::error::Error for FeedError {}

impl From<FeedError> for String {
    fn from(err: FeedError) -> Self {
        err.to_string()
    }
}

impl From<RegularFileError> for FeedError {
    fn from(err: RegularFileError) -> Self {
        match err {
            RegularFileError::Io(msg) => Self::Io(msg),
            RegularFileError::NonRegularFile(path) => Self::NonRegularFile(path),
            RegularFileError::FileTooLarge { path, max_bytes } => {
                Self::FileTooLarge { path, max_bytes }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedPolicy {
    pub feed_id: Option<String>,
    pub min_v4_prefix: u8,
    pub min_v6_prefix: u8,
    pub max_entries: usize,
    pub max_file_bytes: usize,
    pub max_age: Option<Duration>,
    /// One or more trusted 64-char hex Ed25519 public keys (empty = unsigned feed).
    /// Multiple keys enable zero-downtime key rotation (`[old_key, new_key]`).
    pub public_keys_hex: Vec<String>,
}

impl Default for FeedPolicy {
    fn default() -> Self {
        Self {
            feed_id: None,
            min_v4_prefix: DEFAULT_MIN_V4_PREFIX,
            min_v6_prefix: DEFAULT_MIN_V6_PREFIX,
            max_entries: DEFAULT_MAX_FEED_ENTRIES,
            max_file_bytes: DEFAULT_MAX_FEED_BYTES,
            max_age: None,
            public_keys_hex: Vec::new(),
        }
    }
}

impl FeedPolicy {
    /// Returns `true` if both policies require Ed25519 signatures and share at least one
    /// trusted public key (normalized lowercase), preserving anti-rollback serial watermarks
    /// across smooth key-rotation reloads (`[k1]` -> `[k1, k2]` -> `[k2]`).
    pub fn shares_signing_key(&self, other: &Self) -> bool {
        if self.public_keys_hex.is_empty() || other.public_keys_hex.is_empty() {
            return false;
        }
        self.public_keys_hex.iter().any(|a| {
            other
                .public_keys_hex
                .iter()
                .any(|b| a.eq_ignore_ascii_case(b))
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSignature {
    pub feed_id: String,
    pub key_id: String,
    pub serial: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedFeed {
    pub v4: Vec<Ipv4Net>,
    pub v6: Vec<Ipv6Net>,
    pub raw_entries: usize,
    pub skipped_special: usize,
    pub signature_key_id: Option<String>,
    pub signature_serial: Option<u64>,
    pub signature_expires_at: Option<u64>,
}

/// Validate a feed identifier used to bind Ed25519 signatures to a specific feed.
pub fn validate_feed_id(id: &str) -> Result<(), String> {
    if id.is_empty()
        || id.len() > 64
        || id.starts_with('.')
        || id.contains("..")
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "invalid feed_id '{id}' (must be 1..=64 ASCII letters, digits, '.', '-', or '_')"
        ));
    }
    Ok(())
}

/// Companion detached signature path for a feed file (e.g. `/var/lib/spritz/feeds/drop.list.sig`).
pub fn signature_path_for(feed_path: &Path) -> PathBuf {
    let mut os = feed_path.as_os_str().to_os_string();
    os.push(".sig");
    PathBuf::from(os)
}

/// Validate and decode a 64-character hex-encoded Ed25519 public key (32 bytes).
pub fn parse_ed25519_public_key(hex_str: &str) -> Result<PublicKey, String> {
    let bytes = decode_hex_fixed::<32>(hex_str.trim())
        .map_err(|e| format!("invalid Ed25519 public key: {e}"))?;
    PublicKey::from_slice(&bytes).map_err(|e| format!("invalid Ed25519 public key: {e}"))
}

/// Derive the canonical 16-character lowercase hex `key_id` (first 8 bytes) of an Ed25519 public key.
pub fn key_id_for_public_key_hex(hex_str: &str) -> Result<String, String> {
    let trimmed = hex_str.trim();
    let _ = parse_ed25519_public_key(trimmed)?;
    Ok(trimmed[..KEY_ID_HEX_LEN].to_ascii_lowercase())
}

/// Validate a non-empty list of trusted Ed25519 public keys (up to `MAX_PUBLIC_KEYS_PER_FEED`),
/// returning normalized `(key_id, PublicKey)` pairs and rejecting duplicate keys/key_ids.
pub fn parse_ed25519_public_keys(keys: &[String]) -> Result<Vec<(String, PublicKey)>, String> {
    if keys.is_empty() {
        return Err("at least one Ed25519 public key is required".into());
    }
    if keys.len() > MAX_PUBLIC_KEYS_PER_FEED {
        return Err(format!(
            "too many Ed25519 public keys ({} > max {MAX_PUBLIC_KEYS_PER_FEED})",
            keys.len()
        ));
    }
    let mut parsed = Vec::with_capacity(keys.len());
    for raw in keys {
        let trimmed = raw.trim();
        let pk = parse_ed25519_public_key(trimmed)?;
        let kid = trimmed[..KEY_ID_HEX_LEN].to_ascii_lowercase();
        if parsed.iter().any(|(existing, _)| existing == &kid) {
            return Err(format!(
                "duplicate Ed25519 public key / key_id '{kid}' in public_keys"
            ));
        }
        parsed.push((kid, pk));
    }
    Ok(parsed)
}

/// Generate a fresh Ed25519 keypair from OS cryptographic randomness (`getrandom(2)` on Linux,
/// `/dev/urandom` on other Unix targets).
#[cfg(any(test, feature = "signing"))]
pub fn generate_keypair() -> Result<KeyPair, String> {
    let mut seed_bytes = [0u8; 32];
    #[cfg(target_os = "linux")]
    {
        let mut filled = 0usize;
        while filled < seed_bytes.len() {
            let ret = unsafe {
                libc::getrandom(
                    seed_bytes[filled..].as_mut_ptr().cast::<libc::c_void>(),
                    seed_bytes.len() - filled,
                    0,
                )
            };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!("getrandom(2) failed for key generation: {err}"));
            }
            if ret == 0 {
                return Err("getrandom(2) returned 0 bytes for key generation".into());
            }
            filled += ret as usize;
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        use std::fs::File;
        use std::io::Read;

        let mut urandom = File::open("/dev/urandom")
            .map_err(|e| format!("failed to open /dev/urandom for key generation: {e}"))?;
        urandom
            .read_exact(&mut seed_bytes)
            .map_err(|e| format!("failed to read 32 random bytes from /dev/urandom: {e}"))?;
    }
    Ok(KeyPair::from_seed(Seed::new(seed_bytes)))
}

/// Parse an Ed25519 secret key from either a 64-char hex seed (32 bytes) or 128-char hex
/// secret key (64 bytes), returning the full `KeyPair`.
#[cfg(any(test, feature = "signing"))]
pub fn parse_ed25519_secret_key(hex_str: &str) -> Result<KeyPair, String> {
    let trimmed = hex_str.trim();
    match trimmed.len() {
        64 => {
            let bytes = decode_hex_fixed::<32>(trimmed)
                .map_err(|e| format!("invalid Ed25519 secret key seed: {e}"))?;
            Ok(KeyPair::from_seed(Seed::new(bytes)))
        }
        128 => {
            let bytes = decode_hex_fixed::<64>(trimmed)
                .map_err(|e| format!("invalid Ed25519 secret key: {e}"))?;
            let sk = SecretKey::from_slice(&bytes)
                .map_err(|e| format!("invalid Ed25519 secret key: {e}"))?;
            let pk = sk.public_key();
            Ok(KeyPair { pk, sk })
        }
        other => Err(format!(
            "invalid Ed25519 secret key length: expected 64 (seed) or 128 (secret key) hex characters, got {other}"
        )),
    }
}

/// Sign feed bytes with an Ed25519 secret key (legacy v1 envelope without `key_id`).
#[cfg(any(test, feature = "signing"))]
pub fn sign_feed(
    feed_bytes: &[u8],
    feed_id: &str,
    serial: u64,
    expires_at: u64,
    secret_key: &SecretKey,
) -> String {
    assert!(
        validate_feed_id(feed_id).is_ok(),
        "sign_feed called with invalid feed_id '{feed_id}'"
    );
    let msg = build_signed_payload(feed_bytes, feed_id, None, serial, expires_at);
    let sig = secret_key.sign(msg, None);
    let sig_hex = encode_hex(sig.as_ref());
    format!(
        "# spritz-feed-sig v1\nfeed: {feed_id}\nserial: {serial}\nexpires_at: {expires_at}\nsig: {sig_hex}\n"
    )
}

/// Sign feed bytes with an Ed25519 `KeyPair`, cryptographically binding `feed_id`, derived
/// `key_id` (enabling O(1) multi-key rotation), monotonic `serial`, and `expires_at`.
#[cfg(any(test, feature = "signing"))]
pub fn sign_feed_with_key_id(
    feed_bytes: &[u8],
    feed_id: &str,
    serial: u64,
    expires_at: u64,
    keypair: &KeyPair,
) -> String {
    assert!(
        validate_feed_id(feed_id).is_ok(),
        "sign_feed_with_key_id called with invalid feed_id '{feed_id}'"
    );
    let pk_hex = encode_hex(keypair.pk.as_ref());
    let key_id = &pk_hex[..KEY_ID_HEX_LEN];
    let msg = build_signed_payload(feed_bytes, feed_id, Some(key_id), serial, expires_at);
    let sig = keypair.sk.sign(msg, None);
    let sig_hex = encode_hex(sig.as_ref());
    format!(
        "# spritz-feed-sig v1\nfeed: {feed_id}\nkey_id: {key_id}\nserial: {serial}\nexpires_at: {expires_at}\nsig: {sig_hex}\n"
    )
}

/// Verify a detached `.sig` envelope against a single Ed25519 public key.
pub fn verify_feed_signature(
    feed_bytes: &[u8],
    sig_text: &str,
    public_key_hex: &str,
    expected_feed_id: &str,
    min_serial: Option<u64>,
    now_unix: u64,
) -> Result<VerifiedSignature, FeedError> {
    verify_feed_signature_any(
        feed_bytes,
        sig_text,
        &[public_key_hex.to_string()],
        expected_feed_id,
        min_serial,
        now_unix,
    )
}

/// Verify a detached `.sig` envelope against one or more trusted Ed25519 public keys,
/// supporting both `key_id`-tagged signatures (O(1) key selection during rotation) and legacy
/// v1 signatures without `key_id`, plus strict `feed_id`, expiry, and monotonic anti-rollback checks.
pub fn verify_feed_signature_any(
    feed_bytes: &[u8],
    sig_text: &str,
    public_keys_hex: &[String],
    expected_feed_id: &str,
    min_serial: Option<u64>,
    now_unix: u64,
) -> Result<VerifiedSignature, FeedError> {
    let trusted_keys =
        parse_ed25519_public_keys(public_keys_hex).map_err(FeedError::InvalidSignature)?;
    validate_feed_id(expected_feed_id).map_err(FeedError::InvalidSignature)?;

    let mut feed_id: Option<&str> = None;
    let mut sig_key_id: Option<&str> = None;
    let mut serial: Option<u64> = None;
    let mut expires_at: Option<u64> = None;
    let mut sig_hex: Option<&str> = None;

    for raw_line in sig_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(val) = line.strip_prefix("feed:") {
            if feed_id.is_some() {
                return Err(FeedError::InvalidSignature("duplicate 'feed' field".into()));
            }
            let trimmed = val.trim();
            validate_feed_id(trimmed).map_err(FeedError::InvalidSignature)?;
            feed_id = Some(trimmed);
        } else if let Some(val) = line.strip_prefix("key_id:") {
            if sig_key_id.is_some() {
                return Err(FeedError::InvalidSignature(
                    "duplicate 'key_id' field".into(),
                ));
            }
            let trimmed = val.trim();
            validate_key_id(trimmed).map_err(FeedError::InvalidSignature)?;
            sig_key_id = Some(trimmed);
        } else if let Some(val) = line.strip_prefix("serial:") {
            if serial.is_some() {
                return Err(FeedError::InvalidSignature(
                    "duplicate 'serial' field".into(),
                ));
            }
            let parsed = val
                .trim()
                .parse::<u64>()
                .map_err(|_| FeedError::InvalidSignature("invalid 'serial' integer".to_string()))?;
            serial = Some(parsed);
        } else if let Some(val) = line.strip_prefix("expires_at:") {
            if expires_at.is_some() {
                return Err(FeedError::InvalidSignature(
                    "duplicate 'expires_at' field".into(),
                ));
            }
            let parsed = val.trim().parse::<u64>().map_err(|_| {
                FeedError::InvalidSignature("invalid 'expires_at' integer".to_string())
            })?;
            expires_at = Some(parsed);
        } else if let Some(val) = line.strip_prefix("sig:") {
            if sig_hex.is_some() {
                return Err(FeedError::InvalidSignature("duplicate 'sig' field".into()));
            }
            sig_hex = Some(val.trim());
        } else {
            return Err(FeedError::InvalidSignature(format!(
                "unexpected field in signature file: '{line}'"
            )));
        }
    }

    let feed_id =
        feed_id.ok_or_else(|| FeedError::InvalidSignature("missing 'feed' field".into()))?;
    let serial =
        serial.ok_or_else(|| FeedError::InvalidSignature("missing 'serial' field".into()))?;
    let expires_at = expires_at
        .ok_or_else(|| FeedError::InvalidSignature("missing 'expires_at' field".into()))?;
    let sig_hex =
        sig_hex.ok_or_else(|| FeedError::InvalidSignature("missing 'sig' field".into()))?;

    let sig_bytes = decode_hex_fixed::<64>(sig_hex)
        .map_err(|e| FeedError::InvalidSignature(format!("invalid signature hex: {e}")))?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|e| FeedError::InvalidSignature(format!("invalid Ed25519 signature: {e}")))?;

    let header = build_signed_header(feed_id, sig_key_id, serial, expires_at);
    let verify_with_pk = |pk: &PublicKey| -> bool {
        let Ok(mut st) = pk.verify_incremental(&sig) else {
            return false;
        };
        st.absorb(header.as_bytes());
        st.absorb(feed_bytes);
        st.verify().is_ok()
    };
    let matched_key_id = if let Some(kid) = sig_key_id {
        let kid_lower = kid.to_ascii_lowercase();
        let (_, pk) = trusted_keys
            .iter()
            .find(|(trusted_kid, _)| trusted_kid == &kid_lower)
            .ok_or_else(|| {
                FeedError::InvalidSignature(format!("unknown or untrusted key_id '{kid}'"))
            })?;
        if !verify_with_pk(pk) {
            return Err(FeedError::InvalidSignature(
                "cryptographic signature mismatch".into(),
            ));
        }
        kid_lower
    } else {
        trusted_keys
            .iter()
            .find_map(|(trusted_kid, pk)| verify_with_pk(pk).then(|| trusted_kid.clone()))
            .ok_or_else(|| FeedError::InvalidSignature("cryptographic signature mismatch".into()))?
    };

    if feed_id != expected_feed_id {
        return Err(FeedError::FeedIdMismatch {
            expected: expected_feed_id.to_string(),
            actual: feed_id.to_string(),
        });
    }

    if now_unix >= expires_at {
        return Err(FeedError::SignatureExpired {
            expires_at,
            now_unix,
        });
    }

    if let Some(last_serial) = min_serial {
        if serial < last_serial {
            return Err(FeedError::RollbackDetected {
                serial,
                last_serial,
            });
        }
    }

    Ok(VerifiedSignature {
        feed_id: feed_id.to_string(),
        key_id: matched_key_id,
        serial,
        expires_at,
    })
}

/// Read an existing feed + companion `.sig` on disk and return its verified `serial` if the
/// Ed25519 signature and `feed_id` are cryptographically authentic (even if `expires_at` has
/// elapsed). Used to seed monotonic anti-rollback watermarks across restarts and one-shot syncs.
pub fn read_verified_serial(path: &Path, policy: &FeedPolicy) -> Option<u64> {
    if policy.public_keys_hex.is_empty() {
        return None;
    }
    let expected_feed_id = policy.feed_id.as_deref()?;
    let (bytes, _) = read_regular_file_bounded(path, policy.max_file_bytes).ok()?;
    let sig_path = signature_path_for(path);
    let (sig_bytes, _) = read_regular_file_bounded(&sig_path, MAX_SIG_FILE_BYTES).ok()?;
    let sig_text = std::str::from_utf8(&sig_bytes).ok()?;
    // Passing `now_unix = 0` checks Ed25519 authenticity and `feed_id` binding without failing
    // on an expired timestamp, so an expired high-serial file still blocks rollback to an older one.
    match verify_feed_signature_any(
        &bytes,
        sig_text,
        &policy.public_keys_hex,
        expected_feed_id,
        None,
        0,
    ) {
        Ok(verified) => Some(verified.serial),
        Err(FeedError::SignatureExpired { .. }) => None,
        Err(_) => None,
    }
}

/// Safely read a regular feed file from disk (O_NONBLOCK + fstat regular-file check + size cap),
/// verify `max_age` staleness and optional Ed25519 signature, and parse + aggregate CIDR entries.
pub fn load_feed_file(
    path: &Path,
    policy: &FeedPolicy,
    now: SystemTime,
) -> Result<ParsedFeed, FeedError> {
    load_feed_file_with_min_serial(path, policy, None, now)
}

/// Same as `load_feed_file`, additionally rejecting any signed feed whose `serial` is lower
/// than `min_serial` (anti-rollback replay protection).
pub fn load_feed_file_with_min_serial(
    path: &Path,
    policy: &FeedPolicy,
    min_serial: Option<u64>,
    now: SystemTime,
) -> Result<ParsedFeed, FeedError> {
    let (bytes, mtime) = read_regular_file_bounded(path, policy.max_file_bytes)?;

    if let Some(max_age) = policy.max_age {
        if let Some(modified) = mtime {
            if let Ok(age) = now.duration_since(modified) {
                if age > max_age {
                    return Err(FeedError::Stale {
                        age_secs: age.as_secs(),
                        max_age_secs: max_age.as_secs(),
                    });
                }
            }
        }
    }

    let now_unix = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();

    let verified_sig = if !policy.public_keys_hex.is_empty() {
        let expected_feed_id = policy.feed_id.as_deref().ok_or_else(|| {
            FeedError::InvalidSignature("missing expected feed_id in feed policy".into())
        })?;
        let sig_path = signature_path_for(path);
        let (sig_bytes, _) =
            read_regular_file_bounded(&sig_path, MAX_SIG_FILE_BYTES).map_err(|e| {
                FeedError::InvalidSignature(format!("failed reading '{}': {e}", sig_path.display()))
            })?;
        let sig_text = std::str::from_utf8(&sig_bytes)
            .map_err(|_| FeedError::InvalidSignature("signature file is not valid UTF-8".into()))?;
        Some(verify_feed_signature_any(
            &bytes,
            sig_text,
            &policy.public_keys_hex,
            expected_feed_id,
            min_serial,
            now_unix,
        )?)
    } else {
        None
    };

    let content = std::str::from_utf8(&bytes)
        .map_err(|e| FeedError::Io(format!("feed '{}' is not valid UTF-8: {e}", path.display())))?;
    let mut parsed = parse_feed_str(content, policy)?;
    if let Some(sig) = verified_sig {
        parsed.signature_key_id = Some(sig.key_id);
        parsed.signature_serial = Some(sig.serial);
        parsed.signature_expires_at = Some(sig.expires_at);
    }
    Ok(parsed)
}

/// Parse newline-delimited IP/CIDR entries with `#`/`;` comments, enforcing prefix floors,
/// special-range filtering, `max_entries`, and CIDR aggregation.
pub fn parse_feed_str(content: &str, policy: &FeedPolicy) -> Result<ParsedFeed, FeedError> {
    let min_v4 = policy.min_v4_prefix.max(HARD_MIN_V4_PREFIX);
    let min_v6 = policy.min_v6_prefix.max(HARD_MIN_V6_PREFIX);

    let mut v4_raw: Vec<Ipv4Net> = Vec::new();
    let mut v6_raw: Vec<Ipv6Net> = Vec::new();
    let mut raw_entries = 0usize;
    let mut skipped_special = 0usize;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        // Support `#` and `;` inline comments (e.g. Spamhaus DROP: `1.10.16.0/20 ; SBL256894`).
        let without_hash = raw_line.split('#').next().unwrap_or("");
        let cleaned = without_hash.split(';').next().unwrap_or("").trim();
        if cleaned.is_empty() {
            continue;
        }
        // Take first whitespace token in case a list includes trailing metadata columns.
        let token = cleaned.split_whitespace().next().unwrap_or("");
        if token.is_empty() {
            continue;
        }

        let net = parse_ip_or_cidr(token).ok_or_else(|| FeedError::InvalidSyntax {
            line: line_no,
            raw: token.to_string(),
        })?;

        match net {
            IpNet::V4(v4) => {
                let v4 = v4.trunc();
                if v4.prefix_len() < min_v4 {
                    return Err(FeedError::PrefixTooBroad {
                        line: line_no,
                        cidr: v4.to_string(),
                        prefix_len: v4.prefix_len(),
                        min_prefix: min_v4,
                    });
                }
                if is_special_v4_net(v4) {
                    skipped_special += 1;
                    continue;
                }
                raw_entries += 1;
                if raw_entries > policy.max_entries {
                    return Err(FeedError::TooManyEntries {
                        max_entries: policy.max_entries,
                    });
                }
                v4_raw.push(v4);
            }
            IpNet::V6(v6) => {
                let v6 = v6.trunc();
                if let Some(mapped_v4) = mapped_v6_to_v4_net(v6) {
                    if mapped_v4.prefix_len() < min_v4 {
                        return Err(FeedError::PrefixTooBroad {
                            line: line_no,
                            cidr: mapped_v4.to_string(),
                            prefix_len: mapped_v4.prefix_len(),
                            min_prefix: min_v4,
                        });
                    }
                    if is_special_v4_net(mapped_v4) {
                        skipped_special += 1;
                        continue;
                    }
                    raw_entries += 1;
                    if raw_entries > policy.max_entries {
                        return Err(FeedError::TooManyEntries {
                            max_entries: policy.max_entries,
                        });
                    }
                    v4_raw.push(mapped_v4);
                    continue;
                }
                if v6.prefix_len() < min_v6 {
                    return Err(FeedError::PrefixTooBroad {
                        line: line_no,
                        cidr: v6.to_string(),
                        prefix_len: v6.prefix_len(),
                        min_prefix: min_v6,
                    });
                }
                if is_special_v6_net(v6) {
                    skipped_special += 1;
                    continue;
                }
                raw_entries += 1;
                if raw_entries > policy.max_entries {
                    return Err(FeedError::TooManyEntries {
                        max_entries: policy.max_entries,
                    });
                }
                v6_raw.push(v6);
            }
        }
    }

    Ok(ParsedFeed {
        v4: Ipv4Net::aggregate(&v4_raw),
        v6: Ipv6Net::aggregate(&v6_raw),
        raw_entries,
        skipped_special,
        signature_key_id: None,
        signature_serial: None,
        signature_expires_at: None,
    })
}

fn validate_key_id(id: &str) -> Result<(), String> {
    if id.len() != KEY_ID_HEX_LEN || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid key_id '{id}' (must be {KEY_ID_HEX_LEN} hex characters)"
        ));
    }
    Ok(())
}

fn build_signed_header(
    feed_id: &str,
    key_id: Option<&str>,
    serial: u64,
    expires_at: u64,
) -> String {
    match key_id {
        Some(kid) => format!(
            "{SIG_DOMAIN_PREFIX}\nfeed:{feed_id}\nkey_id:{kid}\nserial:{serial}\nexpires_at:{expires_at}\n"
        ),
        None => format!(
            "{SIG_DOMAIN_PREFIX}\nfeed:{feed_id}\nserial:{serial}\nexpires_at:{expires_at}\n"
        ),
    }
}

#[cfg(any(test, feature = "signing"))]
fn build_signed_payload(
    feed_bytes: &[u8],
    feed_id: &str,
    key_id: Option<&str>,
    serial: u64,
    expires_at: u64,
) -> Vec<u8> {
    let header = build_signed_header(feed_id, key_id, serial, expires_at);
    let mut out = Vec::with_capacity(header.len() + feed_bytes.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(feed_bytes);
    out
}

fn parse_ip_or_cidr(s: &str) -> Option<IpNet> {
    if s.contains('/') {
        IpNet::from_str(s).ok()
    } else {
        let ip = IpAddr::from_str(s).ok()?;
        Some(match ip {
            IpAddr::V4(v4) => IpNet::V4(Ipv4Net::new(v4, 32).ok()?),
            IpAddr::V6(v6) => IpNet::V6(Ipv6Net::new(v6, 128).ok()?),
        })
    }
}

fn mapped_v6_to_v4_net(v6: Ipv6Net) -> Option<Ipv4Net> {
    if v6.prefix_len() < 96 {
        return None;
    }
    let segs = v6.network().segments();
    if segs[0..5] == [0, 0, 0, 0, 0] && segs[5] == 0xffff {
        let v4_addr = Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
        let v4_prefix = v6.prefix_len() - 96;
        return Ipv4Net::new(v4_addr, v4_prefix).ok().map(|n| n.trunc());
    }
    None
}

#[cfg(any(test, feature = "signing"))]
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_fixed<const N: usize>(s: &str) -> Result<[u8; N], String> {
    if s.len() != N * 2 {
        return Err(format!(
            "expected {} hex characters, got {}",
            N * 2,
            s.len()
        ));
    }
    let mut out = [0u8; N];
    let bytes = s.as_bytes();
    for i in 0..N {
        let hi = hex_nibble(bytes[2 * i])
            .ok_or_else(|| format!("invalid hex character at position {}", 2 * i))?;
        let lo = hex_nibble(bytes[2 * i + 1])
            .ok_or_else(|| format!("invalid hex character at position {}", 2 * i + 1))?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_compact::{KeyPair, Seed};

    #[test]
    fn parses_spamhaus_and_firehol_styles_strips_specials_and_aggregates() {
        let content = r#"
; Spamhaus DROP List
# Header comment
198.51.100.0/25 ; SBL1001
198.51.100.128/25 # adjacent -> merges into /24
203.0.113.42
::ffff:203.0.113.43
2001:db8:bad::/48
127.0.0.0/8 ; loopback -> skipped
0.0.0.0/8 ; unspecified -> skipped
169.254.0.0/16 ; link-local -> skipped
224.0.0.0/8 ; multicast -> skipped
fe80::/16 ; v6 link-local -> skipped
"#;
        let parsed = parse_feed_str(content, &FeedPolicy::default()).unwrap();
        assert_eq!(parsed.skipped_special, 5);
        assert_eq!(
            parsed.v4,
            vec![
                "198.51.100.0/24".parse::<Ipv4Net>().unwrap(),
                "203.0.113.42/31".parse::<Ipv4Net>().unwrap(),
            ]
        );
        assert_eq!(
            parsed.v6,
            vec!["2001:db8:bad::/48".parse::<Ipv6Net>().unwrap()]
        );
    }

    #[test]
    fn rejects_overly_broad_prefixes_and_entry_flood() {
        let err = parse_feed_str("0.0.0.0/0\n", &FeedPolicy::default()).unwrap_err();
        assert!(matches!(
            err,
            FeedError::PrefixTooBroad {
                prefix_len: 0,
                min_prefix: 8,
                ..
            }
        ));

        let err = parse_feed_str("1.0.0.0/7\n", &FeedPolicy::default()).unwrap_err();
        assert!(matches!(
            err,
            FeedError::PrefixTooBroad {
                prefix_len: 7,
                min_prefix: 8,
                ..
            }
        ));

        let err = parse_feed_str("2000::/12\n", &FeedPolicy::default()).unwrap_err();
        assert!(matches!(
            err,
            FeedError::PrefixTooBroad {
                prefix_len: 12,
                min_prefix: 16,
                ..
            }
        ));

        // Even if policy sets min_v4_prefix = 0, HARD_MIN_V4_PREFIX (8) still blocks /4.
        let lax = FeedPolicy {
            min_v4_prefix: 0,
            min_v6_prefix: 0,
            ..FeedPolicy::default()
        };
        assert!(matches!(
            parse_feed_str("16.0.0.0/4\n", &lax),
            Err(FeedError::PrefixTooBroad { min_prefix: 8, .. })
        ));

        let capped = FeedPolicy {
            max_entries: 2,
            ..FeedPolicy::default()
        };
        assert!(matches!(
            parse_feed_str("203.0.113.1\n203.0.113.2\n203.0.113.3\n", &capped),
            Err(FeedError::TooManyEntries { max_entries: 2 })
        ));
    }

    #[test]
    fn verifies_ed25519_signatures_and_rejects_tamper_expiry_cross_feed_and_rollback() {
        let kp = KeyPair::from_seed(Seed::new([0x42; 32]));
        let pk_hex = encode_hex(kp.pk.as_ref());
        let feed_bytes = b"198.51.100.0/24\n203.0.113.9\n";
        let sig_text = sign_feed(feed_bytes, "community-drop", 42, 2_000_000_000, &kp.sk);

        let verified = verify_feed_signature(
            feed_bytes,
            &sig_text,
            &pk_hex,
            "community-drop",
            Some(42),
            1_900_000_000,
        )
        .unwrap();
        assert_eq!(
            verified,
            VerifiedSignature {
                feed_id: "community-drop".into(),
                key_id: pk_hex[..KEY_ID_HEX_LEN].to_string(),
                serial: 42,
                expires_at: 2_000_000_000,
            }
        );

        // Tampered feed content fails
        assert!(matches!(
            verify_feed_signature(
                b"198.51.100.0/24\n",
                &sig_text,
                &pk_hex,
                "community-drop",
                None,
                1_900_000_000
            ),
            Err(FeedError::InvalidSignature(_))
        ));

        // Cross-feed substitution (valid signature for another feed_id under same key) fails
        assert!(matches!(
            verify_feed_signature(
                feed_bytes,
                &sig_text,
                &pk_hex,
                "different-feed",
                None,
                1_900_000_000
            ),
            Err(FeedError::FeedIdMismatch {
                ref expected,
                ref actual
            }) if expected == "different-feed" && actual == "community-drop"
        ));

        // Rollback replay (valid unexpired signature with strictly lower serial) fails
        let older_sig = sign_feed(feed_bytes, "community-drop", 41, 2_000_000_000, &kp.sk);
        assert!(matches!(
            verify_feed_signature(
                feed_bytes,
                &older_sig,
                &pk_hex,
                "community-drop",
                Some(42),
                1_900_000_000
            ),
            Err(FeedError::RollbackDetected {
                serial: 41,
                last_serial: 42
            })
        ));

        // Expired signature fails
        assert!(matches!(
            verify_feed_signature(
                feed_bytes,
                &sig_text,
                &pk_hex,
                "community-drop",
                None,
                2_000_000_000
            ),
            Err(FeedError::SignatureExpired { .. })
        ));

        // Wrong public key fails
        let other = KeyPair::from_seed(Seed::new([0x99; 32]));
        let other_pk = encode_hex(other.pk.as_ref());
        assert!(matches!(
            verify_feed_signature(
                feed_bytes,
                &sig_text,
                &other_pk,
                "community-drop",
                None,
                1_900_000_000
            ),
            Err(FeedError::InvalidSignature(_))
        ));
    }

    #[test]
    fn supports_multi_key_rotation_with_authenticated_key_id_and_rejects_stripping_or_swapping() {
        let kp_old = KeyPair::from_seed(Seed::new([0x11; 32]));
        let kp_new = KeyPair::from_seed(Seed::new([0x22; 32]));
        let pk_old = encode_hex(kp_old.pk.as_ref());
        let pk_new = encode_hex(kp_new.pk.as_ref());
        let kid_old = key_id_for_public_key_hex(&pk_old).unwrap();
        let kid_new = key_id_for_public_key_hex(&pk_new).unwrap();
        let feed_bytes = b"198.51.100.0/24\n";

        // Both keys active during rotation window
        let dual_keys = vec![pk_old.clone(), pk_new.clone()];
        let sig_old = sign_feed_with_key_id(feed_bytes, "pro-feed", 10, 2_000_000_000, &kp_old);
        let sig_new = sign_feed_with_key_id(feed_bytes, "pro-feed", 11, 2_000_000_000, &kp_new);

        let v_old = verify_feed_signature_any(
            feed_bytes,
            &sig_old,
            &dual_keys,
            "pro-feed",
            None,
            1_900_000_000,
        )
        .unwrap();
        assert_eq!(v_old.key_id, kid_old);
        assert_eq!(v_old.serial, 10);

        let v_new = verify_feed_signature_any(
            feed_bytes,
            &sig_new,
            &dual_keys,
            "pro-feed",
            Some(10),
            1_900_000_000,
        )
        .unwrap();
        assert_eq!(v_new.key_id, kid_new);
        assert_eq!(v_new.serial, 11);

        // Stripping `key_id:` from a key_id-signed envelope MUST fail (cryptographically bound)
        let stripped: String = sig_new
            .lines()
            .filter(|l| !l.starts_with("key_id:"))
            .map(|l| format!("{l}\n"))
            .collect();
        assert!(matches!(
            verify_feed_signature_any(
                feed_bytes,
                &stripped,
                &dual_keys,
                "pro-feed",
                None,
                1_900_000_000
            ),
            Err(FeedError::InvalidSignature(_))
        ));

        // Swapping `key_id:` to the other trusted key MUST fail
        let swapped = sig_new.replace(&kid_new, &kid_old);
        assert!(matches!(
            verify_feed_signature_any(
                feed_bytes,
                &swapped,
                &dual_keys,
                "pro-feed",
                None,
                1_900_000_000
            ),
            Err(FeedError::InvalidSignature(_))
        ));

        // Retiring old key rejects old-signed feed while keeping new-signed feed valid
        let retired = vec![pk_new.clone()];
        assert!(matches!(
            verify_feed_signature_any(
                feed_bytes,
                &sig_old,
                &retired,
                "pro-feed",
                None,
                1_900_000_000
            ),
            Err(FeedError::InvalidSignature(_))
        ));
        assert!(verify_feed_signature_any(
            feed_bytes,
            &sig_new,
            &retired,
            "pro-feed",
            Some(11),
            1_900_000_000
        )
        .is_ok());

        // Generated keypair round-trips through parse_ed25519_secret_key (both seed and 64-byte sk)
        let gen = generate_keypair().unwrap();
        let seed_hex = encode_hex(gen.sk.seed().as_ref());
        let sk_hex = encode_hex(gen.sk.as_ref());
        assert_eq!(parse_ed25519_secret_key(&seed_hex).unwrap().pk, gen.pk);
        assert_eq!(parse_ed25519_secret_key(&sk_hex).unwrap().pk, gen.pk);
    }
}
