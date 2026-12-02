use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

/// Normalized ban target stored in nftables O(1) hash sets:
/// - IPv4: exact `/32` host address, or coalesced `/24` network prefix
/// - IPv6: `/64` network prefix, or coalesced `/48` network prefix
///
/// Keeps `size_of::<IpKey>()` at 9 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IpKey {
    V4(Ipv4Addr),
    V4Prefix24([u8; 3]),
    V6Prefix([u8; 8]),
    V6Prefix48([u8; 6]),
}

impl IpKey {
    /// Normalize an `IpAddr` into an `IpKey`:
    /// - IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is converted to IPv4 so it matches IPv4 wire packets.
    /// - Native IPv6 is masked to its `/64` prefix.
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => IpKey::V4(v4),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    IpKey::V4(v4)
                } else {
                    IpKey::V6Prefix(v6_prefix_bytes(v6))
                }
            }
        }
    }

    /// Construct an IPv4 `/24` prefix key from an `Ipv4Addr` (clearing the lowest 8 host bits).
    pub fn from_v4_prefix24(v4: Ipv4Addr) -> Self {
        let o = v4.octets();
        IpKey::V4Prefix24([o[0], o[1], o[2]])
    }

    /// Construct an IPv6 `/64` prefix key from an `Ipv6Addr` (masking off the lower 64 host bits).
    pub fn from_v6_prefix(v6: Ipv6Addr) -> Self {
        IpKey::V6Prefix(v6_prefix_bytes(v6))
    }

    /// Construct an IPv6 `/48` prefix key from an `Ipv6Addr` (masking off the lower 80 bits).
    pub fn from_v6_prefix48(v6: Ipv6Addr) -> Self {
        IpKey::V6Prefix48(v6_prefix48_bytes(v6))
    }

    /// Return the enclosing IPv4 `/24` prefix if this key is an individual IPv4 `/32`.
    #[inline]
    pub fn parent_v4_24(&self) -> Option<Self> {
        match *self {
            IpKey::V4(v4) => Some(Self::from_v4_prefix24(v4)),
            _ => None,
        }
    }

    /// Return the enclosing IPv6 `/48` prefix if this key is an IPv6 `/64`.
    #[inline]
    pub fn parent_v6_48(&self) -> Option<Self> {
        match *self {
            IpKey::V6Prefix(p) => Some(IpKey::V6Prefix48([p[0], p[1], p[2], p[3], p[4], p[5]])),
            _ => None,
        }
    }

    /// Parse an IP address or supported CIDR (`IPv4 /32` or `/24`, `IPv6 /48` or `/64..=/128`)
    /// into an `IpKey`.
    pub fn parse_user_input(s: &str) -> Result<Self, String> {
        let trimmed = s.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = IpAddr::from_str(trimmed) {
            return Ok(Self::from_ip(ip));
        }
        if let Ok(net) = IpNet::from_str(trimmed) {
            return match net {
                IpNet::V4(v4) if v4.prefix_len() == 32 => Ok(IpKey::V4(v4.addr())),
                IpNet::V4(v4) if v4.prefix_len() == 24 => Ok(Self::from_v4_prefix24(v4.addr())),
                IpNet::V6(v6) => {
                    if v6.addr().to_ipv4_mapped().is_some() {
                        if v6.prefix_len() == 128 {
                            Ok(Self::from_ip(IpAddr::V6(v6.addr())))
                        } else {
                            Err(format!(
                                "unsupported IPv4-mapped CIDR '{s}': only exact /128 host addresses are supported"
                            ))
                        }
                    } else if v6.prefix_len() == 48 {
                        Ok(Self::from_v6_prefix48(v6.addr()))
                    } else if v6.prefix_len() >= 64 {
                        Ok(Self::from_ip(IpAddr::V6(v6.addr())))
                    } else {
                        Err(format!(
                            "unsupported CIDR '{s}': spritz supports IPv4 /32 or /24 and IPv6 /48 or /64..=/128"
                        ))
                    }
                }
                _ => Err(format!(
                    "unsupported CIDR '{s}': spritz supports IPv4 /32 or /24 and IPv6 /48 or /64..=/128"
                )),
            };
        }
        Err(format!("invalid IP address: '{s}'"))
    }

    /// Returns `true` for non-routable / special-use targets that must NEVER be banned:
    /// - IPv4: `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16` (link-local / cloud IMDS),
    ///   `224.0.0.0/4`, `240.0.0.0/4` (incl. `255.255.255.255`)
    /// - IPv6: `::/64` (and `::/48`), `fe80::/10`, `ff00::/8`
    pub fn is_unbannable_special(&self) -> bool {
        match *self {
            IpKey::V4(v4) => is_unbannable_v4(v4),
            IpKey::V4Prefix24(p) => is_unbannable_v4(Ipv4Addr::new(p[0], p[1], p[2], 0)),
            IpKey::V6Prefix(prefix) => is_unbannable_v6_prefix_bytes(prefix),
            IpKey::V6Prefix48(prefix) => is_unbannable_v6_prefix48_bytes(prefix),
        }
    }

    /// Exact address representation used as the element value in `nftables`.
    pub fn nft_element(&self) -> String {
        match *self {
            IpKey::V4(v4) => v4.to_string(),
            IpKey::V4Prefix24(p) => Ipv4Addr::new(p[0], p[1], p[2], 0).to_string(),
            IpKey::V6Prefix(prefix) => v6_prefix_to_addr(prefix).to_string(),
            IpKey::V6Prefix48(prefix) => v6_prefix48_to_addr(prefix).to_string(),
        }
    }

    /// Human-readable representation (shows CIDR suffix for prefix targets).
    pub fn display_cidr(&self) -> String {
        match *self {
            IpKey::V4(v4) => v4.to_string(),
            IpKey::V4Prefix24(p) => format!("{}.{}.{}.0/24", p[0], p[1], p[2]),
            IpKey::V6Prefix(prefix) => format!("{}/64", v6_prefix_to_addr(prefix)),
            IpKey::V6Prefix48(prefix) => format!("{}/48", v6_prefix48_to_addr(prefix)),
        }
    }

    pub fn is_v4(&self) -> bool {
        matches!(self, IpKey::V4(_) | IpKey::V4Prefix24(_))
    }

    pub fn as_ip(&self) -> IpAddr {
        match *self {
            IpKey::V4(v4) => IpAddr::V4(v4),
            IpKey::V4Prefix24(p) => IpAddr::V4(Ipv4Addr::new(p[0], p[1], p[2], 0)),
            IpKey::V6Prefix(prefix) => IpAddr::V6(v6_prefix_to_addr(prefix)),
            IpKey::V6Prefix48(prefix) => IpAddr::V6(v6_prefix48_to_addr(prefix)),
        }
    }
}

impl fmt::Display for IpKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display_cidr())
    }
}

pub fn is_unbannable_special(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_unbannable_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                is_unbannable_v4(v4)
            } else {
                is_unbannable_v6_prefix_bytes(v6_prefix_bytes(v6))
            }
        }
    }
}

fn is_unbannable_v4(v4: Ipv4Addr) -> bool {
    let first = v4.octets()[0];
    // 0.0.0.0/8 (this network / unspecified), 127.0.0.0/8 (loopback),
    // 169.254.0.0/16 (RFC 3927 link-local, incl. cloud IMDS 169.254.169.254 & VPC DNS),
    // 224.0.0.0/4 (multicast), 240.0.0.0/4 (reserved + 255.255.255.255 broadcast)
    first == 0 || first == 127 || v4.is_link_local() || first >= 224
}

#[inline]
fn v6_prefix_bytes(v6: Ipv6Addr) -> [u8; 8] {
    let octets = v6.octets();
    [
        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5], octets[6], octets[7],
    ]
}

#[inline]
fn v6_prefix48_bytes(v6: Ipv6Addr) -> [u8; 6] {
    let octets = v6.octets();
    [
        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5],
    ]
}

#[inline]
fn v6_prefix_to_addr(prefix: [u8; 8]) -> Ipv6Addr {
    Ipv6Addr::from([
        prefix[0], prefix[1], prefix[2], prefix[3], prefix[4], prefix[5], prefix[6], prefix[7], 0,
        0, 0, 0, 0, 0, 0, 0,
    ])
}

#[inline]
fn v6_prefix48_to_addr(prefix: [u8; 6]) -> Ipv6Addr {
    Ipv6Addr::from([
        prefix[0], prefix[1], prefix[2], prefix[3], prefix[4], prefix[5], 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ])
}

#[inline]
fn is_unbannable_v6_prefix_bytes(prefix: [u8; 8]) -> bool {
    // ::/64 (unspecified, ::1 loopback, IPv4-compatible)
    let is_zero_64 = prefix == [0u8; 8];
    // fe80::/10 (link-local)
    let is_link_local = prefix[0] == 0xfe && (prefix[1] & 0xc0) == 0x80;
    // ff00::/8 (multicast)
    let is_multicast = prefix[0] == 0xff;
    is_zero_64 || is_link_local || is_multicast
}

#[inline]
fn is_unbannable_v6_prefix48_bytes(prefix: [u8; 6]) -> bool {
    let is_zero_48 = prefix == [0u8; 6];
    let is_link_local = prefix[0] == 0xfe && (prefix[1] & 0xc0) == 0x80;
    let is_multicast = prefix[0] == 0xff;
    is_zero_48 || is_link_local || is_multicast
}

/// Mask an IPv6 address down to its `/64` network prefix (clearing the lower 64 bits).
pub fn mask_v6_64(v6: Ipv6Addr) -> Ipv6Addr {
    v6_prefix_to_addr(v6_prefix_bytes(v6))
}

/// Parse an IP or CIDR string into an `IpNet`. Single IPs become `/32` or `/128`,
/// and IPv4-mapped IPv6 addresses/CIDRs (`::ffff:a.b.c.d/96..=/128`) normalize to IPv4.
pub fn parse_cidr_or_ip(s: &str) -> Result<IpNet, String> {
    let trimmed = s.trim();
    if let Ok(net) = IpNet::from_str(trimmed) {
        return Ok(match net.trunc() {
            IpNet::V6(v6net) if v6net.prefix_len() >= 96 => {
                if let Some(v4) = v6net.addr().to_ipv4_mapped() {
                    IpNet::V4(
                        Ipv4Net::new(v4, v6net.prefix_len() - 96)
                            .expect("valid v4 prefix")
                            .trunc(),
                    )
                } else {
                    IpNet::V6(v6net)
                }
            }
            other => other,
        });
    }
    if let Ok(ip) = IpAddr::from_str(trimmed) {
        return Ok(match ip {
            IpAddr::V4(v4) => IpNet::V4(Ipv4Net::new(v4, 32).expect("valid /32")),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    IpNet::V4(Ipv4Net::new(v4, 32).expect("valid /32"))
                } else {
                    IpNet::V6(Ipv6Net::new(v6, 128).expect("valid /128"))
                }
            }
        });
    }
    Err(format!("invalid IP or CIDR '{s}'"))
}

/// Discover all local interface IPv4 and IPv6 addresses assigned to the current host/netns
/// by reading Linux procfs (`/proc/net/fib_trie` and `/proc/net/if_inet6`) with zero C FFI.
pub fn discover_local_interface_ips() -> Vec<IpAddr> {
    let mut ips = Vec::new();
    if let Ok(content) = fs::read_to_string("/proc/net/fib_trie") {
        ips.extend(
            parse_fib_trie_local_v4(&content)
                .into_iter()
                .map(IpAddr::V4),
        );
    }
    if let Ok(content) = fs::read_to_string("/proc/net/if_inet6") {
        ips.extend(parse_if_inet6(&content).into_iter().map(IpAddr::V6));
    }
    ips.sort();
    ips.dedup();
    ips
}

/// Parse `/32 host LOCAL` IPv4 interface addresses from `/proc/net/fib_trie`.
pub fn parse_fib_trie_local_v4(content: &str) -> Vec<Ipv4Addr> {
    let mut result = Vec::new();
    let mut last_ip: Option<Ipv4Addr> = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("|-- ")
            .or_else(|| trimmed.strip_prefix("+-- "))
        {
            let token = rest.split_whitespace().next().unwrap_or("");
            last_ip = Ipv4Addr::from_str(token).ok();
        } else if trimmed == "/32 host LOCAL" {
            if let Some(ip) = last_ip {
                result.push(ip);
            }
        }
    }

    result.sort();
    result.dedup();
    result
}

/// Parse assigned local IPv6 interface addresses from `/proc/net/if_inet6`.
pub fn parse_if_inet6(content: &str) -> Vec<Ipv6Addr> {
    let mut result = Vec::new();
    for line in content.lines() {
        if let Some(hex) = line.split_whitespace().next() {
            if hex.len() == 32 {
                if let Ok(bits) = u128::from_str_radix(hex, 16) {
                    result.push(Ipv6Addr::from(bits));
                }
            }
        }
    }
    result.sort();
    result.dedup();
    result
}

/// Collection of ignored IPv4/IPv6 CIDR prefixes with O(log N) binary-search lookup.
#[derive(Debug, Clone, Default)]
pub struct IgnoreList {
    v4: Vec<Ipv4Net>,
    v6: Vec<Ipv6Net>,
    v4_ranges: Vec<(u32, u32)>,
    v4_prefix24_ranges: Vec<(u32, u32)>,
    v6_ranges: Vec<(u128, u128)>,
    v6_prefix64_ranges: Vec<(u64, u64)>,
    v6_prefix48_ranges: Vec<(u64, u64)>,
}

fn merge_u32_ranges(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut() {
            if start <= last.1.saturating_add(1) {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    merged
}

fn merge_u64_ranges(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut() {
            if start <= last.1.saturating_add(1) {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    merged
}

fn merge_u128_ranges(mut ranges: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut() {
            if start <= last.1.saturating_add(1) {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    merged
}

#[inline]
fn contains_in_ranges<T: Copy + Ord>(ranges: &[(T, T)], val: T) -> bool {
    let idx = ranges.partition_point(|&(start, _)| start <= val);
    idx > 0 && val <= ranges[idx - 1].1
}

impl IgnoreList {
    pub fn from_strings(entries: &[String], include_defaults: bool) -> Result<Self, String> {
        Self::from_options(entries, include_defaults, false)
    }

    pub fn from_options(
        entries: &[String],
        include_defaults: bool,
        ignore_self: bool,
    ) -> Result<Self, String> {
        let mut list = Self::default();
        if include_defaults {
            list.push_net(IpNet::V4(
                Ipv4Net::new(Ipv4Addr::new(127, 0, 0, 0), 8).unwrap(),
            ));
            list.push_net(IpNet::V4(
                Ipv4Net::new(Ipv4Addr::new(169, 254, 0, 0), 16).unwrap(),
            ));
            list.push_net(IpNet::V6(Ipv6Net::new(Ipv6Addr::LOCALHOST, 128).unwrap()));
            list.push_net(IpNet::V6(
                Ipv6Net::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10).unwrap(),
            ));
        }
        if ignore_self {
            for ip in discover_local_interface_ips() {
                list.push_ip_raw(ip);
            }
        }
        for entry in entries {
            let net = parse_cidr_or_ip(entry)?;
            list.push_net(net);
        }
        list.normalize();
        Ok(list)
    }

    pub fn push_ip(&mut self, ip: IpAddr) {
        self.push_ip_raw(ip);
        self.normalize();
    }

    fn push_ip_raw(&mut self, ip: IpAddr) {
        match ip {
            IpAddr::V4(v4) => self.v4.push(Ipv4Net::new(v4, 32).expect("valid /32")),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    self.v4.push(Ipv4Net::new(v4, 32).expect("valid /32"));
                } else {
                    self.v6.push(Ipv6Net::new(v6, 128).expect("valid /128"));
                }
            }
        }
    }

    fn push_net(&mut self, net: IpNet) {
        match net {
            IpNet::V4(n) => self.v4.push(n),
            IpNet::V6(n) => self.v6.push(n),
        }
    }

    fn normalize(&mut self) {
        self.v4.sort();
        self.v4.dedup();
        self.v6.sort();
        self.v6.dedup();

        self.v4_ranges = merge_u32_ranges(
            self.v4
                .iter()
                .map(|net| (u32::from(net.network()), u32::from(net.broadcast())))
                .collect(),
        );
        self.v4_prefix24_ranges = merge_u32_ranges(
            self.v4
                .iter()
                .map(|net| {
                    let start = u32::from(net.network()) >> 8;
                    let end = u32::from(net.broadcast()) >> 8;
                    (start, end)
                })
                .collect(),
        );
        self.v6_ranges = merge_u128_ranges(
            self.v6
                .iter()
                .map(|net| (u128::from(net.network()), u128::from(net.broadcast())))
                .collect(),
        );
        self.v6_prefix64_ranges = merge_u64_ranges(
            self.v6
                .iter()
                .map(|net| {
                    let start = (u128::from(net.network()) >> 64) as u64;
                    let end = (u128::from(net.broadcast()) >> 64) as u64;
                    (start, end)
                })
                .collect(),
        );
        self.v6_prefix48_ranges = merge_u64_ranges(
            self.v6
                .iter()
                .map(|net| {
                    let start = (u128::from(net.network()) >> 80) as u64;
                    let end = (u128::from(net.broadcast()) >> 80) as u64;
                    (start, end)
                })
                .collect(),
        );
    }

    /// Check whether a raw `IpAddr` matches any ignored CIDR in O(log N) time.
    #[inline]
    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        let normalized = match ip {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            other => other,
        };
        match normalized {
            IpAddr::V4(v4) => contains_in_ranges(&self.v4_ranges, u32::from(v4)),
            IpAddr::V6(v6) => contains_in_ranges(&self.v6_ranges, u128::from(v6)),
        }
    }

    /// Check whether an `IpKey` matches OR overlaps any ignored CIDR in O(log N) time.
    ///
    /// For IPv6 `/64` keys, if *any* ignored CIDR (including a `/128` host/admin IP or `::1/128`)
    /// lies inside that `/64` prefix, we return `true` so banning the `/64` cannot bypass the
    /// ignore list or cause collateral lockout of an ignored IPv6 host.
    #[inline]
    pub fn contains_key(&self, key: IpKey) -> bool {
        match key {
            IpKey::V4(v4) => contains_in_ranges(&self.v4_ranges, u32::from(v4)),
            IpKey::V4Prefix24(p) => {
                let val = ((p[0] as u32) << 16) | ((p[1] as u32) << 8) | (p[2] as u32);
                contains_in_ranges(&self.v4_prefix24_ranges, val)
            }
            IpKey::V6Prefix(prefix) => {
                contains_in_ranges(&self.v6_prefix64_ranges, u64::from_be_bytes(prefix))
            }
            IpKey::V6Prefix48(p) => {
                let val = u64::from_be_bytes([0, 0, p[0], p[1], p[2], p[3], p[4], p[5]]);
                contains_in_ranges(&self.v6_prefix48_ranges, val)
            }
        }
    }

    pub fn v4_cidrs(&self) -> &[Ipv4Net] {
        &self.v4
    }

    pub fn v6_cidrs(&self) -> &[Ipv6Net] {
        &self.v6
    }

    pub fn extend_from(&mut self, other: &IgnoreList) {
        self.v4.extend_from_slice(&other.v4);
        self.v6.extend_from_slice(&other.v6);
        self.normalize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_ipv4_and_ipv6_64_and_mapped() {
        let v4 = IpKey::from_ip("203.0.113.42".parse().unwrap());
        assert_eq!(v4, IpKey::V4("203.0.113.42".parse().unwrap()));
        assert_eq!(v4.display_cidr(), "203.0.113.42");

        let v6 = IpKey::from_ip("2001:db8:abcd:1234:dead:beef:cafe:1".parse().unwrap());
        assert_eq!(
            v6,
            IpKey::from_v6_prefix("2001:db8:abcd:1234::".parse().unwrap())
        );
        assert_eq!(std::mem::size_of::<IpKey>(), 9);
        assert_eq!(v6.nft_element(), "2001:db8:abcd:1234::");
        assert_eq!(v6.display_cidr(), "2001:db8:abcd:1234::/64");

        let mapped = IpKey::from_ip("::ffff:198.51.100.7".parse().unwrap());
        assert_eq!(mapped, IpKey::V4("198.51.100.7".parse().unwrap()));
    }

    #[test]
    fn ignore_list_protects_overlapping_v6_128_and_loopback() {
        let ignores = IgnoreList::from_strings(
            &[
                "10.0.0.0/8".into(),
                "2001:db8:1:2::admin".replace("admin", "cafe"),
            ],
            true,
        )
        .unwrap();

        // Loopback IPv6 ::1 and sibling ::2 in ::/64 must both match contains_key
        assert!(ignores.contains_key(IpKey::from_ip("::1".parse().unwrap())));
        assert!(ignores.contains_key(IpKey::from_ip("::2".parse().unwrap())));
        // A /128 admin IP protects its /64 key against collateral banning
        assert!(ignores.contains_key(IpKey::from_ip("2001:db8:1:2::cafe".parse().unwrap())));
        assert!(ignores.contains_key(IpKey::from_ip("2001:db8:1:2::9999".parse().unwrap())));
        assert!(!ignores.contains_key(IpKey::from_ip("2001:db8:1:3::1".parse().unwrap())));

        // IPv4-mapped IPv6 CIDRs normalize to IPv4 so both contains_ip and contains_key match
        let mapped_ignores = IgnoreList::from_strings(
            &[
                "::ffff:192.0.2.0/120".into(),
                "::ffff:198.51.100.7/128".into(),
            ],
            false,
        )
        .unwrap();
        assert!(mapped_ignores.contains_key(IpKey::from_ip("192.0.2.42".parse().unwrap())));
        assert!(mapped_ignores.contains_ip("::ffff:192.0.2.42".parse().unwrap()));
        assert!(mapped_ignores.contains_key(IpKey::from_ip("::ffff:198.51.100.7".parse().unwrap())));
        assert!(!mapped_ignores.contains_key(IpKey::from_ip("198.51.100.8".parse().unwrap())));
    }

    #[test]
    fn parses_proc_fib_trie_and_if_inet6() {
        let fib = r#"
Local:
  +-- 0.0.0.0/0 2 0 2
     |-- 127.0.0.0
        /8 host LOCAL
     |-- 127.0.0.1
        /32 host LOCAL
     |-- 172.17.0.2
        /32 host LOCAL
     |-- 172.17.255.255
        /32 link BROADCAST
"#;
        let v4s = parse_fib_trie_local_v4(fib);
        assert_eq!(
            v4s,
            vec![
                "127.0.0.1".parse::<Ipv4Addr>().unwrap(),
                "172.17.0.2".parse::<Ipv4Addr>().unwrap()
            ]
        );

        let inet6 = "20010db8abcd12340000000000000002 02 40 00 80 eth0\n\
                     00000000000000000000000000000001 01 80 10 80 lo\n";
        let v6s = parse_if_inet6(inet6);
        assert_eq!(
            v6s,
            vec![
                "::1".parse::<Ipv6Addr>().unwrap(),
                "2001:db8:abcd:1234::2".parse::<Ipv6Addr>().unwrap()
            ]
        );
    }

    #[test]
    fn rejects_special_unbannable_addresses() {
        for addr in [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "169.254.0.1",
            "169.254.169.254",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::2",
            "fe80::1",
            "ff02::1",
        ] {
            let ip: IpAddr = addr.parse().unwrap();
            assert!(
                is_unbannable_special(ip),
                "expected {addr} to be unbannable"
            );
            assert!(
                IpKey::from_ip(ip).is_unbannable_special(),
                "expected key for {addr} to be unbannable"
            );
        }
        assert!(!is_unbannable_special("203.0.113.42".parse().unwrap()));
        assert!(!is_unbannable_special("2001:db8:1::1".parse().unwrap()));

        // Default ignore list must include IPv4 link-local (169.254.0.0/16)
        let defaults = IgnoreList::from_strings(&[], true).unwrap();
        assert!(defaults.contains_key(IpKey::from_ip("169.254.169.254".parse().unwrap())));

        // CLI parse_user_input must reject non-/128 IPv4-mapped IPv6 CIDRs
        assert!(IpKey::parse_user_input("::ffff:203.0.113.0/120").is_err());
        assert!(IpKey::parse_user_input("::ffff:0:0/96").is_err());
        assert_eq!(
            IpKey::parse_user_input("::ffff:203.0.113.42/128").unwrap(),
            IpKey::V4("203.0.113.42".parse().unwrap())
        );

        // Coalesced /24 and /48 prefix parsing, display, special checks, and IgnoreList overlap
        let v4_24 = IpKey::parse_user_input("203.0.113.99/24").unwrap();
        assert_eq!(v4_24.nft_element(), "203.0.113.0");
        assert_eq!(v4_24.display_cidr(), "203.0.113.0/24");
        assert!(!v4_24.is_unbannable_special());
        assert_eq!(
            IpKey::V4("203.0.113.99".parse().unwrap()).parent_v4_24(),
            Some(v4_24)
        );
        assert!(IpKey::parse_user_input("127.0.0.0/24")
            .unwrap()
            .is_unbannable_special());
        assert!(IpKey::parse_user_input("169.254.169.0/24")
            .unwrap()
            .is_unbannable_special());
        assert!(IpKey::parse_user_input("203.0.113.0/16").is_err());

        let v6_48 = IpKey::parse_user_input("2001:db8:abcd:9999::1/48").unwrap();
        assert_eq!(v6_48.nft_element(), "2001:db8:abcd::");
        assert_eq!(v6_48.display_cidr(), "2001:db8:abcd::/48");
        assert!(!v6_48.is_unbannable_special());
        assert_eq!(
            IpKey::from_ip("2001:db8:abcd:1234::1".parse().unwrap()).parent_v6_48(),
            Some(v6_48)
        );
        assert!(IpKey::parse_user_input("::/48")
            .unwrap()
            .is_unbannable_special());
        assert!(IpKey::parse_user_input("fe80::/48")
            .unwrap()
            .is_unbannable_special());
        assert!(IpKey::parse_user_input("2001:db8::/32").is_err());

        let overlap_ignores = IgnoreList::from_strings(
            &["203.0.113.42".into(), "2001:db8:abcd:ffff::1".into()],
            true,
        )
        .unwrap();
        assert!(overlap_ignores.contains_key(v4_24));
        assert!(!overlap_ignores.contains_key(IpKey::parse_user_input("198.51.100.0/24").unwrap()));
        assert!(overlap_ignores.contains_key(v6_48));
        assert!(
            !overlap_ignores.contains_key(IpKey::parse_user_input("2001:db8:beef::/48").unwrap())
        );
    }
}
