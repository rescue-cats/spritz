use std::fmt;
use std::fs::OpenOptions;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ipnet::{Ipv4Net, Ipv6Net};

/// Upper bound for configured durations (~136 years, matching `u32::MAX` seconds) so values
/// accepted by config checks never overflow `nftables` millisecond timeout parsing.
pub const MAX_DURATION_SECS: u64 = u32::MAX as u64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegularFileError {
    Io(String),
    NonRegularFile(PathBuf),
    FileTooLarge { path: PathBuf, max_bytes: usize },
}

impl fmt::Display for RegularFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => f.write_str(msg),
            Self::NonRegularFile(path) => {
                write!(f, "refusing to read non-regular file '{}'", path.display())
            }
            Self::FileTooLarge { path, max_bytes } => write!(
                f,
                "file '{}' exceeds maximum size of {max_bytes} bytes",
                path.display()
            ),
        }
    }
}

impl std::error::Error for RegularFileError {}

struct RegularFileRead {
    bytes: Vec<u8>,
    mtime: Option<SystemTime>,
    mode: Option<u32>,
}

/// Safely open a file with `O_NONBLOCK | O_CLOEXEC`, verify `S_ISREG` (rejecting FIFOs, sockets,
/// and device nodes while preserving symlinks to regular files), and read at most `max_bytes`.
pub fn read_regular_file_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<(Vec<u8>, Option<SystemTime>), RegularFileError> {
    let read = read_regular_file_bounded_inner(path, max_bytes)?;
    Ok((read.bytes, read.mtime))
}

fn read_regular_file_bounded_inner(
    path: &Path,
    max_bytes: usize,
) -> Result<RegularFileRead, RegularFileError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = opts
        .open(path)
        .map_err(|e| RegularFileError::Io(format!("failed to open '{}': {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| RegularFileError::Io(format!("failed to stat '{}': {e}", path.display())))?;
    if !meta.file_type().is_file() {
        return Err(RegularFileError::NonRegularFile(path.to_path_buf()));
    }
    if meta.len() > max_bytes as u64 {
        return Err(RegularFileError::FileTooLarge {
            path: path.to_path_buf(),
            max_bytes,
        });
    }
    let mtime = meta.modified().ok();
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        Some(meta.permissions().mode() & 0o7777)
    };
    #[cfg(not(unix))]
    let mode = None;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .map_err(|e| RegularFileError::Io(format!("failed to read '{}': {e}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(RegularFileError::FileTooLarge {
            path: path.to_path_buf(),
            max_bytes,
        });
    }
    Ok(RegularFileRead {
        bytes: buf,
        mtime,
        mode,
    })
}

/// Safely read a bounded UTF-8 regular file (config, drop-in, etc.), returning contextual errors.
pub fn read_regular_utf8_file_bounded(
    path: &Path,
    max_bytes: usize,
    kind: &str,
) -> Result<String, String> {
    let (content, _) = read_regular_utf8_file_bounded_with_mode(path, max_bytes, kind)?;
    Ok(content)
}

/// Safely read a bounded UTF-8 regular file and return its POSIX permission mode (`0o7777` bits)
/// obtained from the exact same `fstat` call on the opened file descriptor (zero path-reopen TOCTOU).
pub fn read_regular_utf8_file_bounded_with_mode(
    path: &Path,
    max_bytes: usize,
    kind: &str,
) -> Result<(String, Option<u32>), String> {
    let read = read_regular_file_bounded_inner(path, max_bytes).map_err(|e| match e {
        RegularFileError::Io(msg) => format!("failed to read {kind} '{}': {msg}", path.display()),
        RegularFileError::NonRegularFile(_) => {
            format!("refusing to read non-regular {kind} '{}'", path.display())
        }
        RegularFileError::FileTooLarge { max_bytes, .. } => format!(
            "{kind} '{}' exceeds maximum size of {max_bytes} bytes",
            path.display()
        ),
    })?;
    let text = String::from_utf8(read.bytes)
        .map_err(|e| format!("{kind} '{}' is not valid UTF-8: {e}", path.display()))?;
    Ok((text, read.mode))
}

/// Parse a non-zero human-readable duration (`>= 1s` and `<= MAX_DURATION_SECS`) compatible with
/// `humantime` syntax (e.g. `"30s"`, `"10m"`, `"1h30m"`, `"24h"`, `"7d"`, `"1w 2d"`, `"1y"`).
pub fn parse_duration_nonzero(s: &str, field: &str) -> Result<Duration, String> {
    let d = parse_human_duration(s.trim())
        .map_err(|e| format!("invalid duration for {field} ('{s}'): {e}"))?;
    if d.as_secs() == 0 {
        return Err(format!("{field} must be at least 1s (got '{s}')"));
    }
    if d.as_secs() > MAX_DURATION_SECS {
        return Err(format!(
            "{field} exceeds maximum supported duration of {MAX_DURATION_SECS}s (got '{s}')"
        ));
    }
    Ok(d)
}

fn parse_human_duration(input: &str) -> Result<Duration, String> {
    if input.is_empty() {
        return Err("empty duration string".into());
    }

    let bytes = input.as_bytes();
    let mut pos = 0usize;
    let mut total_secs: u64 = 0;
    let mut total_nanos: u32 = 0;
    let mut parsed_any = false;

    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }

        let num_start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == num_start {
            return Err(format!("expected number at '{}'", &input[pos..]));
        }
        let value: u64 = input[num_start..pos]
            .parse()
            .map_err(|_| format!("duration value overflow at '{}'", &input[num_start..pos]))?;

        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }

        let unit_start = pos;
        while pos < bytes.len() && !bytes[pos].is_ascii_digit() && !bytes[pos].is_ascii_whitespace()
        {
            pos += 1;
        }
        if pos == unit_start {
            return Err(format!(
                "missing duration unit after '{}'",
                input[num_start..unit_start].trim()
            ));
        }
        let unit = &input[unit_start..pos];

        let (add_secs, add_nanos): (u64, u32) = match unit {
            "ns" | "nsec" | "nsecs" | "nanosecond" | "nanoseconds" => {
                (value / 1_000_000_000, (value % 1_000_000_000) as u32)
            }
            "us" | "µs" | "μs" | "usec" | "usecs" | "microsecond" | "microseconds" => {
                (value / 1_000_000, ((value % 1_000_000) * 1_000) as u32)
            }
            "ms" | "msec" | "msecs" | "millisecond" | "milliseconds" => {
                (value / 1_000, ((value % 1_000) * 1_000_000) as u32)
            }
            "s" | "sec" | "secs" | "second" | "seconds" => (value, 0),
            "m" | "min" | "mins" | "minute" | "minutes" => {
                (value.checked_mul(60).ok_or("duration overflow")?, 0)
            }
            "h" | "hr" | "hrs" | "hour" | "hours" => {
                (value.checked_mul(3_600).ok_or("duration overflow")?, 0)
            }
            "d" | "day" | "days" => (value.checked_mul(86_400).ok_or("duration overflow")?, 0),
            "w" | "week" | "weeks" => (value.checked_mul(604_800).ok_or("duration overflow")?, 0),
            "M" | "month" | "months" => {
                (value.checked_mul(2_630_016).ok_or("duration overflow")?, 0)
            }
            "y" | "yr" | "yrs" | "year" | "years" => {
                (value.checked_mul(31_557_600).ok_or("duration overflow")?, 0)
            }
            _ => return Err(format!("unknown duration unit '{unit}'")),
        };

        let carry_secs = u64::from((total_nanos + add_nanos) / 1_000_000_000);
        total_nanos = (total_nanos + add_nanos) % 1_000_000_000;
        total_secs = total_secs
            .checked_add(add_secs)
            .and_then(|s| s.checked_add(carry_secs))
            .ok_or("duration overflow")?;
        parsed_any = true;
    }

    if !parsed_any {
        return Err("empty duration string".into());
    }

    Ok(Duration::new(total_secs, total_nanos))
}

/// Format a `SystemTime` as UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`) with zero external crates.
pub fn format_utc_rfc3339(now: SystemTime) -> String {
    let secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Returns `true` for special / non-routable IPv4 addresses that must never be banned or targeted:
/// `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16` (link-local / cloud IMDS), `224.0.0.0/4`, `240.0.0.0/4`.
#[inline]
pub fn is_special_v4_addr(v4: Ipv4Addr) -> bool {
    let first = v4.octets()[0];
    first == 0 || first == 127 || v4.is_link_local() || first >= 224
}

/// Returns `true` if an IPv4 CIDR overlaps any special/non-routable range.
pub fn is_special_v4_net(net: Ipv4Net) -> bool {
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

/// Returns `true` if an IPv6 CIDR overlaps `::/64`, `::ffff:0:0/96`, `fe80::/10`, or `ff00::/8`.
pub fn is_special_v6_net(net: Ipv6Net) -> bool {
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

/// Returns `true` if a 64-bit IPv6 prefix lies in `::/64`, `fe80::/10`, or `ff00::/8`.
#[inline]
pub fn is_special_v6_prefix64(prefix: [u8; 8]) -> bool {
    let is_zero_64 = prefix == [0u8; 8];
    let is_link_local = prefix[0] == 0xfe && (prefix[1] & 0xc0) == 0x80;
    let is_multicast = prefix[0] == 0xff;
    is_zero_64 || is_link_local || is_multicast
}

/// Returns `true` if a 48-bit IPv6 prefix lies in `::/48`, `fe80::/10`, or `ff00::/8`.
#[inline]
pub fn is_special_v6_prefix48(prefix: [u8; 6]) -> bool {
    let is_zero_48 = prefix == [0u8; 6];
    let is_link_local = prefix[0] == 0xfe && (prefix[1] & 0xc0) == 0x80;
    let is_multicast = prefix[0] == 0xff;
    is_zero_48 || is_link_local || is_multicast
}

/// Returns `true` if `ip` must be blocked as an SSRF destination (unspecified, loopback unless
/// explicitly allowed in tests, link-local / cloud metadata IMDS, multicast, and reserved ranges).
pub fn is_blocked_ssrf_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if allow_loopback && v4.is_loopback() {
                return false;
            }
            is_special_v4_addr(v4)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                if allow_loopback && mapped.is_loopback() {
                    return false;
                }
                return is_special_v4_addr(mapped);
            }
            // AWS EC2 IPv6 IMDS endpoint (`fd00:ec2::254`)
            if v6 == std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
                return true;
            }
            let segs = v6.segments();
            // RFC 6052 Well-Known NAT64 (`64:ff9b::/96`) and RFC 2765 SIIT (`::ffff:0:0:0/96`)
            if segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] || segs[0..6] == [0, 0, 0, 0, 0xffff, 0] {
                let embedded = Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
                return is_special_v4_addr(embedded);
            }
            // Unspecified (`::`), loopback (`::1`), and deprecated IPv4-compatible (`::/96`)
            if segs[0..6] == [0; 6] {
                return !(allow_loopback && v6.is_loopback());
            }
            if v6.is_multicast() {
                return true;
            }
            let octets = v6.octets();
            octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_utc_rfc3339_timestamps_accurately() {
        assert_eq!(format_utc_rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        let t = UNIX_EPOCH + Duration::from_secs(1_795_742_625);
        assert_eq!(format_utc_rfc3339(t), "2026-11-27T01:23:45Z");
    }

    #[test]
    fn parses_human_durations_and_rejects_invalid() {
        assert_eq!(
            parse_duration_nonzero("1h30m", "t").unwrap(),
            Duration::from_secs(5400)
        );
        assert_eq!(
            parse_duration_nonzero("1w 2d", "t").unwrap(),
            Duration::from_secs(9 * 86_400)
        );
        assert!(parse_duration_nonzero("0s", "t").is_err());
        assert!(parse_duration_nonzero("", "t").is_err());
        assert!(parse_duration_nonzero("10", "t").is_err());
        assert!(parse_duration_nonzero("10z", "t").is_err());
    }

    #[test]
    fn ssrf_filter_blocks_ipv6_imds_nat64_siit_and_v4_compat() {
        for addr in [
            "fd00:ec2::254",
            "64:ff9b::169.254.169.254",
            "64:ff9b::127.0.0.1",
            "::ffff:0:169.254.169.254",
            "::169.254.169.254",
            "::127.0.0.1",
            "::1",
            "::",
        ] {
            let ip: IpAddr = addr.parse().unwrap();
            assert!(
                is_blocked_ssrf_ip(ip, false),
                "expected {addr} to be blocked as SSRF"
            );
        }
        // General ULA (non-IMDS) and public IPv6 remain allowed
        assert!(!is_blocked_ssrf_ip("fd00::1".parse().unwrap(), false));
        assert!(!is_blocked_ssrf_ip(
            "64:ff9b::198.51.100.1".parse().unwrap(),
            false
        ));
        // Loopback allowed only when allow_loopback = true
        assert!(!is_blocked_ssrf_ip("::1".parse().unwrap(), true));
        assert!(is_blocked_ssrf_ip(
            "::169.254.169.254".parse().unwrap(),
            true
        ));
    }
}
