use std::fmt;
use std::fs::OpenOptions;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_compact::{PublicKey, SecretKey, Signature};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};

/// Hard security floor: IPv4 prefixes broader than `/8` are never accepted from any feed.
pub const HARD_MIN_V4_PREFIX: u8 = 8;
/// Hard security floor: IPv6 prefixes broader than `/16` are never accepted from any feed.
pub const HARD_MIN_V6_PREFIX: u8 = 16;

pub const DEFAULT_MIN_V4_PREFIX: u8 = 8;
pub const DEFAULT_MIN_V6_PREFIX: u8 = 16;
pub const DEFAULT_MAX_FEED_ENTRIES: usize = 100_000;
pub const DEFAULT_MAX_FEED_BYTES: usize = 8 * 1024 * 1024;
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

#[derive(Debug, Clone)]
pub struct FeedPolicy {
    pub feed_id: Option<String>,
    pub min_v4_prefix: u8,
    pub min_v6_prefix: u8,
    pub max_entries: usize,
    pub max_file_bytes: usize,
    pub max_age: Option<Duration>,
    pub public_key_hex: Option<String>,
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
            public_key_hex: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSignature {
    pub feed_id: String,
    pub serial: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedFeed {
    pub v4: Vec<Ipv4Net>,
    pub v6: Vec<Ipv6Net>,
    pub raw_entries: usize,
    pub skipped_special: usize,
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

/// Sign feed bytes with an Ed25519 secret key, binding `feed_id`, monotonic `serial`,
/// and `expires_at` (UTC Unix timestamp seconds) into a detached `.sig` envelope.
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
    let msg = build_signed_payload(feed_bytes, feed_id, serial, expires_at);
    let sig = secret_key.sign(msg, None);
    let sig_hex = encode_hex(sig.as_ref());
    format!(
        "# spritz-feed-sig v1\nfeed: {feed_id}\nserial: {serial}\nexpires_at: {expires_at}\nsig: {sig_hex}\n"
    )
}

/// Verify a detached `.sig` envelope against `feed_bytes`, `public_key_hex`, `expected_feed_id`,
/// optional minimum monotonic `min_serial`, and `now_unix`.
pub fn verify_feed_signature(
    feed_bytes: &[u8],
    sig_text: &str,
    public_key_hex: &str,
    expected_feed_id: &str,
    min_serial: Option<u64>,
    now_unix: u64,
) -> Result<VerifiedSignature, FeedError> {
    let pk = parse_ed25519_public_key(public_key_hex).map_err(FeedError::InvalidSignature)?;
    validate_feed_id(expected_feed_id).map_err(FeedError::InvalidSignature)?;

    let mut feed_id: Option<&str> = None;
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

    let payload = build_signed_payload(feed_bytes, feed_id, serial, expires_at);
    pk.verify(payload, &sig)
        .map_err(|_| FeedError::InvalidSignature("cryptographic signature mismatch".into()))?;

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
        serial,
        expires_at,
    })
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

    let verified_sig = if let Some(ref pk_hex) = policy.public_key_hex {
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
        Some(verify_feed_signature(
            &bytes,
            sig_text,
            pk_hex,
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
        signature_serial: None,
        signature_expires_at: None,
    })
}

fn read_regular_file_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<(Vec<u8>, Option<SystemTime>), FeedError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc_o_nonblock());
    }
    let file = opts
        .open(path)
        .map_err(|e| FeedError::Io(format!("failed to open '{}': {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| FeedError::Io(format!("failed to stat '{}': {e}", path.display())))?;
    if !meta.file_type().is_file() {
        return Err(FeedError::NonRegularFile(path.to_path_buf()));
    }
    if meta.len() > max_bytes as u64 {
        return Err(FeedError::FileTooLarge {
            path: path.to_path_buf(),
            max_bytes,
        });
    }
    let mtime = meta.modified().ok();
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    let mut limited = file.take(max_bytes as u64 + 1);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| FeedError::Io(format!("failed to read '{}': {e}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(FeedError::FileTooLarge {
            path: path.to_path_buf(),
            max_bytes,
        });
    }
    Ok((buf, mtime))
}

#[cfg(unix)]
fn libc_o_nonblock() -> i32 {
    // Linux O_NONBLOCK = 0o4000 (0x800). Avoids pulling libc into spritz-proto.
    #[cfg(target_os = "linux")]
    {
        0o4000
    }
    #[cfg(not(target_os = "linux"))]
    {
        0x0004
    }
}

fn build_signed_payload(feed_bytes: &[u8], feed_id: &str, serial: u64, expires_at: u64) -> Vec<u8> {
    let header =
        format!("{SIG_DOMAIN_PREFIX}\nfeed:{feed_id}\nserial:{serial}\nexpires_at:{expires_at}\n");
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

fn is_special_v4_net(net: Ipv4Net) -> bool {
    let start = u32::from(net.network());
    let end = u32::from(net.broadcast());
    const SPECIAL_V4: &[(u32, u32)] = &[
        (0x0000_0000, 0x00ff_ffff), // 0.0.0.0/8 (unspecified / "this" network)
        (0x7f00_0000, 0x7fff_ffff), // 127.0.0.0/8 (loopback)
        (0xa9fe_0000, 0xa9fe_ffff), // 169.254.0.0/16 (link-local / cloud metadata)
        (0xe000_0000, 0xffff_ffff), // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + broadcast
    ];
    SPECIAL_V4.iter().any(|&(s, e)| start <= e && end >= s)
}

fn is_special_v6_net(net: Ipv6Net) -> bool {
    let start = u128::from(net.network());
    let end = u128::from(net.broadcast());
    const SPECIAL_V6: &[(u128, u128)] = &[
        // ::/64 (unspecified ::, loopback ::1, IPv4-compatible space)
        (0, 0x0000_0000_0000_0000_ffff_ffff_ffff_ffff),
        // ::ffff:0:0/96 (IPv4-mapped IPv6)
        (
            0x0000_0000_0000_0000_0000_ffff_0000_0000,
            0x0000_0000_0000_0000_0000_ffff_ffff_ffff,
        ),
        // fe80::/10 (link-local)
        (
            0xfe80_0000_0000_0000_0000_0000_0000_0000,
            0xfebf_ffff_ffff_ffff_ffff_ffff_ffff_ffff,
        ),
        // ff00::/8 (multicast)
        (
            0xff00_0000_0000_0000_0000_0000_0000_0000,
            0xffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff,
        ),
    ];
    SPECIAL_V6.iter().any(|&(s, e)| start <= e && end >= s)
}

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
}
