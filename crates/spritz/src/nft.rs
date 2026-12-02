use std::collections::{BTreeMap, HashMap};
use std::fmt::{self, Write as FmtWrite};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::config::{
    validate_comment_safe, validate_interface_name, validate_nft_ident, LogFormat,
};
use crate::ip::{IgnoreList, IpKey};
use crate::logging::emit_json_log;

pub const SET_IGNORE_V4: &str = "ignore_v4";
pub const SET_IGNORE_V6: &str = "ignore_v6";
pub const SET_FEED_V4: &str = "feed_v4";
pub const SET_FEED_V6: &str = "feed_v6";
pub const SET_BANNED_V4: &str = "banned_v4";
pub const SET_BANNED_V4_24: &str = "banned_v4_24";
pub const SET_BANNED_V6: &str = "banned_v6";
pub const SET_BANNED_V6_48: &str = "banned_v6_48";
pub const CHAIN_PREROUTING: &str = "prerouting";

/// Structured error returned by [`NftClient`] operations so callers can distinguish
/// missing-table recovery, upgrade migration, and systemic failures without string parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NftError {
    /// Invalid identifier, comment, interface name, or IP key.
    InvalidInput(String),
    /// Failed to spawn, pipe to, or wait on the `nft` binary.
    Io(String),
    /// The `nftables` table or set is missing (e.g. after external `nft flush ruleset`).
    MissingTableOrSet { status: String, stderr: String },
    /// A table/set already exists with incompatible flags (upgrade migration trigger).
    AlreadyExists { status: String, stderr: String },
    /// Missing `CAP_NET_ADMIN` or kernel permission error.
    PermissionDenied { status: String, stderr: String },
    /// Kernel set or netlink memory capacity exhausted.
    CapacityExhausted { status: String, stderr: String },
    /// Any other non-zero exit from `nft` (e.g. single-entry syntax/element failure).
    CommandFailed { status: String, stderr: String },
    /// Failed to parse `nft -j` JSON status output.
    Parse(String),
}

impl NftError {
    pub fn classify_exit(status: impl fmt::Display, stderr: &str) -> Self {
        let status = status.to_string();
        let trimmed = stderr.trim().to_string();
        if trimmed.contains("No such file or directory") || trimmed.contains("does not exist") {
            Self::MissingTableOrSet {
                status,
                stderr: trimmed,
            }
        } else if trimmed.contains("File exists") {
            Self::AlreadyExists {
                status,
                stderr: trimmed,
            }
        } else if trimmed.contains("Operation not permitted")
            || trimmed.contains("Permission denied")
        {
            Self::PermissionDenied {
                status,
                stderr: trimmed,
            }
        } else if trimmed.contains("No space left on device")
            || trimmed.contains("Cannot allocate memory")
            || trimmed.contains("No buffer space available")
        {
            Self::CapacityExhausted {
                status,
                stderr: trimmed,
            }
        } else {
            Self::CommandFailed {
                status,
                stderr: trimmed,
            }
        }
    }

    /// Returns `true` when the `nftables` table or one of its sets is missing in the kernel.
    pub fn is_missing_table_or_set(&self) -> bool {
        matches!(self, Self::MissingTableOrSet { .. })
    }

    /// Returns `true` when the error is systemic (missing table, missing `CAP_NET_ADMIN`,
    /// spawn/pipe failure, or kernel set/memory exhaustion), so per-entry fallback retries
    /// would be futile and would only stall the writer thread.
    pub fn is_systemic(&self) -> bool {
        matches!(
            self,
            Self::Io(_)
                | Self::MissingTableOrSet { .. }
                | Self::PermissionDenied { .. }
                | Self::CapacityExhausted { .. }
        )
    }
}

impl fmt::Display for NftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) | Self::Io(msg) | Self::Parse(msg) => f.write_str(msg),
            Self::MissingTableOrSet { status, stderr }
            | Self::AlreadyExists { status, stderr }
            | Self::PermissionDenied { status, stderr }
            | Self::CapacityExhausted { status, stderr }
            | Self::CommandFailed { status, stderr } => {
                write!(f, "nft exited with {status}: {stderr}")
            }
        }
    }
}

impl std::error::Error for NftError {}

impl From<NftError> for String {
    fn from(err: NftError) -> Self {
        err.to_string()
    }
}

#[derive(Debug, Clone)]
pub struct NftClient {
    nft_bin: PathBuf,
    table_name: String,
    dry_run: bool,
    log_format: LogFormat,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BanEntry {
    pub ip: String,
    pub family: String,
    pub timeout_secs: Option<u64>,
    pub expires_secs: Option<u64>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableStatus {
    pub table: String,
    pub exists: bool,
    pub ignore_v4: Vec<String>,
    pub ignore_v6: Vec<String>,
    pub bans: Vec<BanEntry>,
    #[serde(default)]
    pub total_dropped_packets_v4: u64,
    #[serde(default)]
    pub total_dropped_bytes_v4: u64,
    #[serde(default)]
    pub total_dropped_packets_v6: u64,
    #[serde(default)]
    pub total_dropped_bytes_v6: u64,
    #[serde(default)]
    pub feed_v4_count: usize,
    #[serde(default)]
    pub feed_v6_count: usize,
    #[serde(default)]
    pub feed_dropped_packets_v4: u64,
    #[serde(default)]
    pub feed_dropped_bytes_v4: u64,
    #[serde(default)]
    pub feed_dropped_packets_v6: u64,
    #[serde(default)]
    pub feed_dropped_bytes_v6: u64,
}

impl NftClient {
    pub fn new(
        nft_bin: impl Into<PathBuf>,
        table_name: impl Into<String>,
        dry_run: bool,
    ) -> Result<Self, NftError> {
        let table_name = table_name.into();
        validate_nft_ident(&table_name, "nft_table").map_err(NftError::InvalidInput)?;
        Ok(Self {
            nft_bin: nft_bin.into(),
            table_name,
            dry_run,
            log_format: LogFormat::Text,
        })
    }

    pub fn with_log_format(mut self, log_format: LogFormat) -> Self {
        self.log_format = log_format;
        self
    }

    pub fn set_log_format(&mut self, log_format: LogFormat) {
        self.log_format = log_format;
    }

    pub fn table_name(&self) -> &str {
        &self.table_name
    }

    pub fn nft_bin(&self) -> &Path {
        &self.nft_bin
    }

    /// Build the idempotent initialization script (without interface ignore rules).
    /// Preserves existing `banned_v4` / `banned_v6` elements and remaining timeouts across restarts,
    /// while cleanly refreshing `ignore_v4` / `ignore_v6` and `prerouting` rule order.
    pub fn build_init_script(&self, ignores: &IgnoreList) -> String {
        self.build_init_script_with_interfaces(ignores, &[])
            .expect("empty interface list is always valid")
    }

    /// Build the idempotent initialization script with optional exact `iifname` ignore rules.
    /// Emits ZERO `iifname` rules when `ignore_interfaces` is empty.
    pub fn build_init_script_with_interfaces(
        &self,
        ignores: &IgnoreList,
        ignore_interfaces: &[String],
    ) -> Result<String, String> {
        self.build_init_script_with_options(ignores, ignore_interfaces, false)
    }

    /// Build the idempotent initialization script with optional `iifname` ignore rules and
    /// optional bulk `[feeds]` interval sets (`feed_v4` / `feed_v6`).
    /// Emits ZERO feed sets/rules when `enable_feeds` is `false`.
    pub fn build_init_script_with_options(
        &self,
        ignores: &IgnoreList,
        ignore_interfaces: &[String],
        enable_feeds: bool,
    ) -> Result<String, String> {
        for iface in ignore_interfaces {
            validate_interface_name(iface, "ignore_interfaces")?;
        }

        let t = &self.table_name;
        let mut s = String::with_capacity(1024);
        s.push_str(&format!("add table inet {t}\n"));
        s.push_str(&format!(
            "add set inet {t} {SET_IGNORE_V4} {{ type ipv4_addr; flags interval; auto-merge; }}\n"
        ));
        s.push_str(&format!(
            "add set inet {t} {SET_IGNORE_V6} {{ type ipv6_addr; flags interval; auto-merge; }}\n"
        ));
        if enable_feeds {
            s.push_str(&format!(
                "add set inet {t} {SET_FEED_V4} {{ type ipv4_addr; flags interval; auto-merge; policy memory; }}\n"
            ));
            s.push_str(&format!(
                "add set inet {t} {SET_FEED_V6} {{ type ipv6_addr; flags interval; auto-merge; policy memory; }}\n"
            ));
        }
        s.push_str(&format!(
            "add set inet {t} {SET_BANNED_V4} {{ type ipv4_addr; flags timeout; policy memory; }}\n"
        ));
        s.push_str(&format!(
            "add set inet {t} {SET_BANNED_V4_24} {{ type ipv4_addr; flags timeout; policy memory; }}\n"
        ));
        s.push_str(&format!(
            "add set inet {t} {SET_BANNED_V6} {{ type ipv6_addr; flags timeout; policy memory; }}\n"
        ));
        s.push_str(&format!(
            "add set inet {t} {SET_BANNED_V6_48} {{ type ipv6_addr; flags timeout; policy memory; }}\n"
        ));
        s.push_str(&format!(
            "add chain inet {t} {CHAIN_PREROUTING} {{ type filter hook prerouting priority raw; policy accept; }}\n"
        ));
        s.push_str(&format!("flush chain inet {t} {CHAIN_PREROUTING}\n"));
        s.push_str(&format!("flush set inet {t} {SET_IGNORE_V4}\n"));
        s.push_str(&format!("flush set inet {t} {SET_IGNORE_V6}\n"));

        if !ignores.v4_cidrs().is_empty() {
            let elems: Vec<String> = ignores.v4_cidrs().iter().map(|c| c.to_string()).collect();
            s.push_str(&format!(
                "add element inet {t} {SET_IGNORE_V4} {{ {} }}\n",
                elems.join(", ")
            ));
        }
        if !ignores.v6_cidrs().is_empty() {
            let elems: Vec<String> = ignores.v6_cidrs().iter().map(|c| c.to_string()).collect();
            s.push_str(&format!(
                "add element inet {t} {SET_IGNORE_V6} {{ {} }}\n",
                elems.join(", ")
            ));
        }

        if !ignore_interfaces.is_empty() {
            let quoted: Vec<String> = ignore_interfaces
                .iter()
                .map(|i| format!("\"{i}\""))
                .collect();
            s.push_str(&format!(
                "add rule inet {t} {CHAIN_PREROUTING} iifname {{ {} }} return\n",
                quoted.join(", ")
            ));
        }

        s.push_str(&format!(
            "add rule inet {t} {CHAIN_PREROUTING} ip saddr @{SET_IGNORE_V4} return\n"
        ));
        s.push_str(&format!(
            "add rule inet {t} {CHAIN_PREROUTING} ip6 saddr @{SET_IGNORE_V6} return\n"
        ));
        if enable_feeds {
            s.push_str(&format!(
                "add rule inet {t} {CHAIN_PREROUTING} ip saddr @{SET_FEED_V4} counter drop\n"
            ));
            s.push_str(&format!(
                "add rule inet {t} {CHAIN_PREROUTING} ip6 saddr @{SET_FEED_V6} counter drop\n"
            ));
        }
        s.push_str(&format!(
            "add rule inet {t} {CHAIN_PREROUTING} ip saddr @{SET_BANNED_V4} counter drop\n"
        ));
        s.push_str(&format!(
            "add rule inet {t} {CHAIN_PREROUTING} ip saddr & 255.255.255.0 @{SET_BANNED_V4_24} counter drop\n"
        ));
        s.push_str(&format!(
            "add rule inet {t} {CHAIN_PREROUTING} ip6 saddr & ffff:ffff:ffff:ffff:: @{SET_BANNED_V6} counter drop\n"
        ));
        s.push_str(&format!(
            "add rule inet {t} {CHAIN_PREROUTING} ip6 saddr & ffff:ffff:ffff:: @{SET_BANNED_V6_48} counter drop\n"
        ));
        Ok(s)
    }

    /// Build an atomic script that flushes and repopulates `feed_v4` / `feed_v6` inside one
    /// `nft -f -` transaction (leaving `ignore_*`, `banned_*`, and `prerouting` counters untouched).
    pub fn build_refresh_feeds_script(&self, v4: &[Ipv4Net], v6: &[Ipv6Net]) -> String {
        const CHUNK_SIZE: usize = 512;
        let t = &self.table_name;
        let mut s = String::with_capacity(128 + (v4.len() + v6.len()) * 20);
        let _ = writeln!(s, "flush set inet {t} {SET_FEED_V4}");
        let _ = writeln!(s, "flush set inet {t} {SET_FEED_V6}");
        for chunk in v4.chunks(CHUNK_SIZE) {
            let _ = write!(s, "add element inet {t} {SET_FEED_V4} {{ ");
            for (idx, net) in chunk.iter().enumerate() {
                if idx > 0 {
                    s.push_str(", ");
                }
                let _ = write!(s, "{net}");
            }
            s.push_str(" }\n");
        }
        for chunk in v6.chunks(CHUNK_SIZE) {
            let _ = write!(s, "add element inet {t} {SET_FEED_V6} {{ ");
            for (idx, net) in chunk.iter().enumerate() {
                if idx > 0 {
                    s.push_str(", ");
                }
                let _ = write!(s, "{net}");
            }
            s.push_str(" }\n");
        }
        s
    }

    /// Build a lightweight atomic script that refreshes ONLY `ignore_v4` / `ignore_v6`,
    /// leaving chains and active `banned_v4` / `banned_v6` elements completely untouched.
    pub fn build_refresh_ignores_script(&self, ignores: &IgnoreList) -> String {
        let t = &self.table_name;
        let mut s = String::with_capacity(512);
        s.push_str(&format!("flush set inet {t} {SET_IGNORE_V4}\n"));
        s.push_str(&format!("flush set inet {t} {SET_IGNORE_V6}\n"));
        if !ignores.v4_cidrs().is_empty() {
            let elems: Vec<String> = ignores.v4_cidrs().iter().map(|c| c.to_string()).collect();
            s.push_str(&format!(
                "add element inet {t} {SET_IGNORE_V4} {{ {} }}\n",
                elems.join(", ")
            ));
        }
        if !ignores.v6_cidrs().is_empty() {
            let elems: Vec<String> = ignores.v6_cidrs().iter().map(|c| c.to_string()).collect();
            s.push_str(&format!(
                "add element inet {t} {SET_IGNORE_V6} {{ {} }}\n",
                elems.join(", ")
            ));
        }
        s
    }

    /// Build an atomic ban/refresh script compatible with nftables >= 0.9 (no `destroy` needed).
    /// `add` (idempotent) + `delete` + `add` inside one atomic `nft -f -` transaction atomically
    /// inserts a new ban OR refreshes the timeout/comment of an existing ban with zero leak gap.
    pub fn build_ban_script(
        &self,
        key: IpKey,
        timeout: Duration,
        comment: &str,
    ) -> Result<String, String> {
        self.build_ban_batch_script(&[(key, timeout, comment.to_string())])
    }

    /// Build a single atomic `nft -f -` script banning/refreshing multiple IPs in one kernel
    /// netlink transaction. Deduplicates repeated keys within the batch (keeping the longest entry)
    /// so every `add`/`delete` set-element list is valid under nftables >= 0.9.
    pub fn build_ban_batch_script<S: AsRef<str>>(
        &self,
        bans: &[(IpKey, Duration, S)],
    ) -> Result<String, String> {
        let wrapped: Vec<(IpKey, Duration, Option<&str>)> = bans
            .iter()
            .map(|(k, d, c)| (*k, *d, Some(c.as_ref())))
            .collect();
        self.build_ban_batch_with_evictions_script(&wrapped, &[])
    }

    /// Build a single atomic `nft -f -` transaction that simultaneously:
    /// - evicts any keys in `evictions` (e.g. coalesced `/64` or `/32` children, or soonest-to-expire
    ///   entries under high cardinality) using the idempotent prime+delete pattern, and
    /// - inserts/refreshes all `bans` across `banned_v4`, `banned_v4_24`, `banned_v6`, `banned_v6_48`
    ///   with optional comments (shed when `comment` is `None`).
    pub fn build_ban_batch_with_evictions_script<S: AsRef<str>>(
        &self,
        bans: &[(IpKey, Duration, Option<S>)],
        evictions: &[IpKey],
    ) -> Result<String, String> {
        if bans.is_empty() && evictions.is_empty() {
            return Ok(String::new());
        }

        // Preserve insertion order while deduplicating repeated ban keys (longest timeout wins).
        let mut ban_order: Vec<IpKey> = Vec::with_capacity(bans.len());
        let mut dedup: HashMap<IpKey, (Duration, Option<&str>)> =
            HashMap::with_capacity(bans.len());
        for (key, timeout, comment_opt) in bans {
            let comment = comment_opt.as_ref().map(AsRef::as_ref);
            if key.is_unbannable_special() {
                return Err(format!(
                    "refusing to ban special/non-routable address '{key}'"
                ));
            }
            if let Some(c) = comment {
                validate_comment_safe(c, "ban comment")?;
            }
            match dedup.get_mut(key) {
                Some(existing) => {
                    if *timeout > existing.0 || (*timeout == existing.0 && comment.is_some()) {
                        *existing = (*timeout, comment);
                    }
                }
                None => {
                    ban_order.push(*key);
                    dedup.insert(*key, (*timeout, comment));
                }
            }
        }

        // Deduplicate evictions, skipping any key that is also being re-banned in this same batch.
        let mut evict_seen: std::collections::HashSet<IpKey> =
            std::collections::HashSet::with_capacity(evictions.len());
        let mut pure_evictions: Vec<IpKey> = Vec::with_capacity(evictions.len());
        for &key in evictions {
            if !dedup.contains_key(&key) && evict_seen.insert(key) {
                pure_evictions.push(key);
            }
        }

        #[derive(Default)]
        struct SetLines {
            prime: String,
            del: String,
            fin: String,
        }
        impl SetLines {
            fn push_evict(&mut self, addr: std::net::IpAddr) {
                if !self.prime.is_empty() {
                    self.prime.push_str(", ");
                    self.del.push_str(", ");
                }
                let _ = write!(self.prime, "{addr} timeout 1s");
                let _ = write!(self.del, "{addr}");
            }
            fn push_ban(&mut self, addr: std::net::IpAddr, secs: u64, comment: Option<&str>) {
                if !self.prime.is_empty() {
                    self.prime.push_str(", ");
                    self.del.push_str(", ");
                }
                if !self.fin.is_empty() {
                    self.fin.push_str(", ");
                }
                let _ = write!(self.prime, "{addr} timeout 1s");
                let _ = write!(self.del, "{addr}");
                match comment {
                    Some(c) => {
                        let _ = write!(self.fin, "{addr} timeout {secs}s comment \"{c}\"");
                    }
                    None => {
                        let _ = write!(self.fin, "{addr} timeout {secs}s");
                    }
                }
            }
            fn write_to(&self, script: &mut String, table: &str, set_name: &str) {
                if self.prime.is_empty() {
                    return;
                }
                let _ = writeln!(
                    script,
                    "add element inet {table} {set_name} {{ {} }}",
                    self.prime
                );
                let _ = writeln!(
                    script,
                    "delete element inet {table} {set_name} {{ {} }}",
                    self.del
                );
                if !self.fin.is_empty() {
                    let _ = writeln!(
                        script,
                        "add element inet {table} {set_name} {{ {} }}",
                        self.fin
                    );
                }
            }
        }

        let mut s_v4 = SetLines::default();
        let mut s_v4_24 = SetLines::default();
        let mut s_v6 = SetLines::default();
        let mut s_v6_48 = SetLines::default();

        for key in pure_evictions {
            let addr = key.as_ip();
            match key {
                IpKey::V4(_) => s_v4.push_evict(addr),
                IpKey::V4Prefix24(_) => s_v4_24.push_evict(addr),
                IpKey::V6Prefix(_) => s_v6.push_evict(addr),
                IpKey::V6Prefix48(_) => s_v6_48.push_evict(addr),
            }
        }

        for key in ban_order {
            let (timeout, comment) = dedup[&key];
            let secs = timeout.as_secs().max(1);
            let addr = key.as_ip();
            match key {
                IpKey::V4(_) => s_v4.push_ban(addr, secs, comment),
                IpKey::V4Prefix24(_) => s_v4_24.push_ban(addr, secs, comment),
                IpKey::V6Prefix(_) => s_v6.push_ban(addr, secs, comment),
                IpKey::V6Prefix48(_) => s_v6_48.push_ban(addr, secs, comment),
            }
        }

        let cap = s_v4.prime.len()
            + s_v4.del.len()
            + s_v4.fin.len()
            + s_v4_24.prime.len()
            + s_v4_24.del.len()
            + s_v4_24.fin.len()
            + s_v6.prime.len()
            + s_v6.del.len()
            + s_v6.fin.len()
            + s_v6_48.prime.len()
            + s_v6_48.del.len()
            + s_v6_48.fin.len()
            + 512;
        let mut script = String::with_capacity(cap);
        let t = &self.table_name;
        s_v4.write_to(&mut script, t, SET_BANNED_V4);
        s_v4_24.write_to(&mut script, t, SET_BANNED_V4_24);
        s_v6.write_to(&mut script, t, SET_BANNED_V6);
        s_v6_48.write_to(&mut script, t, SET_BANNED_V6_48);
        Ok(script)
    }

    /// Build an idempotent unban script compatible with nftables >= 0.9.
    pub fn build_unban_script(&self, key: IpKey) -> String {
        let t = &self.table_name;
        let set = match key {
            IpKey::V4(_) => SET_BANNED_V4,
            IpKey::V4Prefix24(_) => SET_BANNED_V4_24,
            IpKey::V6Prefix(_) => SET_BANNED_V6,
            IpKey::V6Prefix48(_) => SET_BANNED_V6_48,
        };
        let elem = key.nft_element();
        format!(
            "add element inet {t} {set} {{ {elem} timeout 1s }}\n\
             delete element inet {t} {set} {{ {elem} }}\n"
        )
    }

    pub fn build_flush_script(&self) -> String {
        let t = &self.table_name;
        format!(
            "flush set inet {t} {SET_BANNED_V4}\n\
             flush set inet {t} {SET_BANNED_V4_24}\n\
             flush set inet {t} {SET_BANNED_V6}\n\
             flush set inet {t} {SET_BANNED_V6_48}\n"
        )
    }

    pub fn build_teardown_script(&self) -> String {
        let t = &self.table_name;
        format!(
            "add table inet {t}\n\
             delete table inet {t}\n"
        )
    }

    pub fn init_with_interfaces(
        &self,
        ignores: &IgnoreList,
        ignore_interfaces: &[String],
    ) -> Result<(), NftError> {
        self.init_with_options(ignores, ignore_interfaces, false)
    }

    pub fn init_with_options(
        &self,
        ignores: &IgnoreList,
        ignore_interfaces: &[String],
        enable_feeds: bool,
    ) -> Result<(), NftError> {
        let script = self
            .build_init_script_with_options(ignores, ignore_interfaces, enable_feeds)
            .map_err(NftError::InvalidInput)?;
        match self.apply_script(&script) {
            Ok(()) => Ok(()),
            // Seamless upgrade path from older spritz versions whose `banned_v4`/`banned_v6`
            // sets carried different flags (e.g. `counter;`): snapshot surviving active bans and
            // atomically recreate the table with the new lean set definitions.
            Err(NftError::AlreadyExists { .. }) if !self.dry_run => {
                let mut surviving: Vec<(IpKey, Duration, Option<String>)> = Vec::new();
                if let Ok(st) = self.status() {
                    for b in st.bans {
                        let secs = b.expires_secs.or(b.timeout_secs).unwrap_or(0);
                        if secs == 0 {
                            continue;
                        }
                        if let Ok(key) = IpKey::parse_user_input(&b.ip) {
                            if !key.is_unbannable_special() {
                                let safe_comment = b
                                    .comment
                                    .filter(|c| validate_comment_safe(c, "ban comment").is_ok());
                                surviving.push((key, Duration::from_secs(secs), safe_comment));
                            }
                        }
                    }
                }
                let mut migrate = format!("delete table inet {}\n{script}", self.table_name);
                if !surviving.is_empty() {
                    if let Ok(restore) = self.build_ban_batch_with_evictions_script(&surviving, &[])
                    {
                        migrate.push_str(&restore);
                    }
                }
                self.apply_script(&migrate)
            }
            Err(e) => Err(e),
        }
    }

    pub fn refresh_ignores(&self, ignores: &IgnoreList) -> Result<(), NftError> {
        let script = self.build_refresh_ignores_script(ignores);
        self.apply_script(&script)
    }

    pub fn refresh_feeds(&self, v4: &[Ipv4Net], v6: &[Ipv6Net]) -> Result<(), NftError> {
        let script = self.build_refresh_feeds_script(v4, v6);
        self.apply_script(&script)
    }

    pub fn ban(&self, key: IpKey, timeout: Duration, comment: &str) -> Result<(), NftError> {
        let script = self
            .build_ban_script(key, timeout, comment)
            .map_err(NftError::InvalidInput)?;
        self.apply_script(&script)
    }

    pub fn ban_optional_comment(
        &self,
        key: IpKey,
        timeout: Duration,
        comment: Option<&str>,
    ) -> Result<(), NftError> {
        let script = self
            .build_ban_batch_with_evictions_script(&[(key, timeout, comment)], &[])
            .map_err(NftError::InvalidInput)?;
        self.apply_script(&script)
    }

    pub fn ban_batch_with_evictions<S: AsRef<str>>(
        &self,
        bans: &[(IpKey, Duration, Option<S>)],
        evictions: &[IpKey],
    ) -> Result<(), NftError> {
        if bans.is_empty() && evictions.is_empty() {
            return Ok(());
        }
        let script = self
            .build_ban_batch_with_evictions_script(bans, evictions)
            .map_err(NftError::InvalidInput)?;
        self.apply_script(&script)
    }

    pub fn unban(&self, key: IpKey) -> Result<(), NftError> {
        let script = self.build_unban_script(key);
        self.apply_script(&script)
    }

    pub fn flush(&self) -> Result<(), NftError> {
        let script = self.build_flush_script();
        self.apply_script(&script)
    }

    pub fn teardown(&self) -> Result<(), NftError> {
        let script = self.build_teardown_script();
        self.apply_script(&script)
    }

    pub fn apply_script(&self, script: &str) -> Result<(), NftError> {
        if self.dry_run {
            match self.log_format {
                LogFormat::Text => eprintln!("[dry-run] nft -f - <<EOF\n{script}EOF"),
                LogFormat::Json => emit_json_log(
                    "info",
                    "dry_run_nft",
                    json!({ "table": self.table_name, "script": script }),
                ),
            }
            return Ok(());
        }

        let mut child = Command::new(&self.nft_bin)
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                NftError::Io(format!("failed to spawn '{}': {e}", self.nft_bin.display()))
            })?;

        let stdin = child.stdin.take();
        let mut stderr = child.stderr.take();
        let mut stderr_buf = Vec::new();

        // For scripts larger than half the Linux 64 KiB pipe buffer, stream stdin on a scoped
        // thread while concurrently draining stderr so both processes can never pipe-deadlock.
        let write_res: io::Result<()> = if script.len() > 32_768 {
            std::thread::scope(|scope| {
                let writer = stdin.map(|mut s| {
                    scope.spawn(move || -> io::Result<()> {
                        s.write_all(script.as_bytes())?;
                        s.flush()
                    })
                });
                if let Some(ref mut err_pipe) = stderr {
                    let _ = err_pipe.read_to_end(&mut stderr_buf);
                }
                match writer {
                    Some(handle) => match handle.join() {
                        Ok(res) => res,
                        Err(_) => Err(io::Error::other("nft stdin writer thread panicked")),
                    },
                    None => Ok(()),
                }
            })
        } else {
            let res = if let Some(mut s) = stdin {
                s.write_all(script.as_bytes())
            } else {
                Ok(())
            };
            if let Some(ref mut err_pipe) = stderr {
                let _ = err_pipe.read_to_end(&mut stderr_buf);
            }
            res
        };

        // Always reap the child even when writing stdin failed, preventing zombie leaks.
        let status = match child.wait() {
            Ok(s) => s,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(NftError::Io(format!("failed waiting on nft: {e}")));
            }
        };

        if let Err(e) = write_res {
            // Ignore BrokenPipe so we surface nft's real stderr error when nft exits early.
            if e.kind() != io::ErrorKind::BrokenPipe {
                return Err(NftError::Io(format!(
                    "failed writing nft script to stdin: {e}"
                )));
            }
        }

        if !status.success() {
            let stderr_text = String::from_utf8_lossy(&stderr_buf);
            return Err(NftError::classify_exit(status, &stderr_text));
        }
        Ok(())
    }

    pub fn status(&self) -> Result<TableStatus, NftError> {
        let output = Command::new(&self.nft_bin)
            .args(["-j", "list", "table", "inet", &self.table_name])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| {
                NftError::Io(format!("failed to run '{}': {e}", self.nft_bin.display()))
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let err = NftError::classify_exit(output.status, &stderr);
            if err.is_missing_table_or_set() {
                return Ok(TableStatus {
                    table: self.table_name.clone(),
                    exists: false,
                    ignore_v4: Vec::new(),
                    ignore_v6: Vec::new(),
                    bans: Vec::new(),
                    total_dropped_packets_v4: 0,
                    total_dropped_bytes_v4: 0,
                    total_dropped_packets_v6: 0,
                    total_dropped_bytes_v6: 0,
                    feed_v4_count: 0,
                    feed_v6_count: 0,
                    feed_dropped_packets_v4: 0,
                    feed_dropped_bytes_v4: 0,
                    feed_dropped_packets_v6: 0,
                    feed_dropped_bytes_v6: 0,
                });
            }
            return Err(err);
        }

        let json_str = String::from_utf8_lossy(&output.stdout);
        parse_table_status(&self.table_name, &json_str).map_err(NftError::Parse)
    }
}

pub fn parse_table_status(table_name: &str, json_str: &str) -> Result<TableStatus, String> {
    let root: Value = serde_json::from_str(json_str)
        .map_err(|e| format!("failed to parse nft JSON output: {e}"))?;
    let items = root
        .get("nftables")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "unexpected nft JSON: missing 'nftables' array".to_string())?;

    let mut ignore_v4 = Vec::new();
    let mut ignore_v6 = Vec::new();
    let mut bans = Vec::new();
    let mut total_dropped_packets_v4 = 0u64;
    let mut total_dropped_bytes_v4 = 0u64;
    let mut total_dropped_packets_v6 = 0u64;
    let mut total_dropped_bytes_v6 = 0u64;
    let mut feed_v4_count = 0usize;
    let mut feed_v6_count = 0usize;
    let mut feed_dropped_packets_v4 = 0u64;
    let mut feed_dropped_bytes_v4 = 0u64;
    let mut feed_dropped_packets_v6 = 0u64;
    let mut feed_dropped_bytes_v6 = 0u64;

    for item in items {
        if let Some(rule_obj) = item.get("rule") {
            if rule_obj.get("chain").and_then(|v| v.as_str()) == Some(CHAIN_PREROUTING) {
                if let Some(exprs) = rule_obj.get("expr").and_then(|v| v.as_array()) {
                    let mut target_set: Option<&str> = None;
                    let mut rule_packets = 0u64;
                    let mut rule_bytes = 0u64;
                    for expr in exprs {
                        if let Some(m) = expr.get("match") {
                            if let Some(right) = m.get("right").and_then(|v| v.as_str()) {
                                if right == format!("@{SET_BANNED_V4}")
                                    || right == format!("@{SET_BANNED_V4_24}")
                                {
                                    target_set = Some(SET_BANNED_V4);
                                } else if right == format!("@{SET_BANNED_V6}")
                                    || right == format!("@{SET_BANNED_V6_48}")
                                {
                                    target_set = Some(SET_BANNED_V6);
                                } else if right == format!("@{SET_FEED_V4}") {
                                    target_set = Some(SET_FEED_V4);
                                } else if right == format!("@{SET_FEED_V6}") {
                                    target_set = Some(SET_FEED_V6);
                                }
                            }
                        } else if let Some(c) = expr.get("counter") {
                            rule_packets = json_number_as_u64(c.get("packets")).unwrap_or(0);
                            rule_bytes = json_number_as_u64(c.get("bytes")).unwrap_or(0);
                        }
                    }
                    match target_set {
                        Some(SET_BANNED_V4) => {
                            total_dropped_packets_v4 =
                                total_dropped_packets_v4.saturating_add(rule_packets);
                            total_dropped_bytes_v4 =
                                total_dropped_bytes_v4.saturating_add(rule_bytes);
                        }
                        Some(SET_BANNED_V6) => {
                            total_dropped_packets_v6 =
                                total_dropped_packets_v6.saturating_add(rule_packets);
                            total_dropped_bytes_v6 =
                                total_dropped_bytes_v6.saturating_add(rule_bytes);
                        }
                        Some(SET_FEED_V4) => {
                            feed_dropped_packets_v4 =
                                feed_dropped_packets_v4.saturating_add(rule_packets);
                            feed_dropped_bytes_v4 =
                                feed_dropped_bytes_v4.saturating_add(rule_bytes);
                        }
                        Some(SET_FEED_V6) => {
                            feed_dropped_packets_v6 =
                                feed_dropped_packets_v6.saturating_add(rule_packets);
                            feed_dropped_bytes_v6 =
                                feed_dropped_bytes_v6.saturating_add(rule_bytes);
                        }
                        _ => {}
                    }
                }
            }
            continue;
        }

        let Some(set_obj) = item.get("set") else {
            continue;
        };
        let Some(name) = set_obj.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(elems) = set_obj.get("elem").and_then(|v| v.as_array()) else {
            continue;
        };

        match name {
            SET_IGNORE_V4 => {
                for e in elems {
                    if let Some(s) = format_ignore_elem(e) {
                        ignore_v4.push(s);
                    }
                }
            }
            SET_IGNORE_V6 => {
                for e in elems {
                    if let Some(s) = format_ignore_elem(e) {
                        ignore_v6.push(s);
                    }
                }
            }
            SET_FEED_V4 => {
                feed_v4_count = elems.len();
            }
            SET_FEED_V6 => {
                feed_v6_count = elems.len();
            }
            SET_BANNED_V4 => {
                for e in elems {
                    if let Some(entry) = parse_ban_elem(e, "ipv4") {
                        bans.push(entry);
                    }
                }
            }
            SET_BANNED_V4_24 => {
                for e in elems {
                    if let Some(mut entry) = parse_ban_elem(e, "ipv4") {
                        if !entry.ip.contains('/') {
                            entry.ip.push_str("/24");
                        }
                        bans.push(entry);
                    }
                }
            }
            SET_BANNED_V6 => {
                for e in elems {
                    if let Some(mut entry) = parse_ban_elem(e, "ipv6") {
                        if !entry.ip.contains('/') {
                            entry.ip.push_str("/64");
                        }
                        bans.push(entry);
                    }
                }
            }
            SET_BANNED_V6_48 => {
                for e in elems {
                    if let Some(mut entry) = parse_ban_elem(e, "ipv6") {
                        if !entry.ip.contains('/') {
                            entry.ip.push_str("/48");
                        }
                        bans.push(entry);
                    }
                }
            }
            _ => {}
        }
    }

    bans.sort_by(|a, b| a.ip.cmp(&b.ip));

    Ok(TableStatus {
        table: table_name.to_string(),
        exists: true,
        ignore_v4,
        ignore_v6,
        bans,
        total_dropped_packets_v4,
        total_dropped_bytes_v4,
        total_dropped_packets_v6,
        total_dropped_bytes_v6,
        feed_v4_count,
        feed_v6_count,
        feed_dropped_packets_v4,
        feed_dropped_bytes_v4,
        feed_dropped_packets_v6,
        feed_dropped_bytes_v6,
    })
}

/// Format a `TableStatus` snapshot in Prometheus text exposition format (version 0.0.4).
/// Reads straight from nftables state with zero HTTP server or daemon IPC.
pub fn format_prometheus_metrics(status: &TableStatus) -> String {
    let tbl = escape_prom_label(&status.table);
    let mut out = String::with_capacity(768);

    out.push_str(
        "# HELP spritz_table_exists Whether the spritz nftables table exists (1 = yes, 0 = no).\n",
    );
    out.push_str("# TYPE spritz_table_exists gauge\n");
    out.push_str(&format!(
        "spritz_table_exists{{table=\"{tbl}\"}} {}\n",
        if status.exists { 1 } else { 0 }
    ));

    let v4_bans = status.bans.iter().filter(|b| b.family == "ipv4").count();
    let v6_bans = status.bans.iter().filter(|b| b.family == "ipv6").count();

    out.push_str("# HELP spritz_active_bans Currently active bans in nftables sets.\n");
    out.push_str("# TYPE spritz_active_bans gauge\n");
    out.push_str(&format!(
        "spritz_active_bans{{table=\"{tbl}\",family=\"ipv4\"}} {v4_bans}\n"
    ));
    out.push_str(&format!(
        "spritz_active_bans{{table=\"{tbl}\",family=\"ipv6\"}} {v6_bans}\n"
    ));

    out.push_str("# HELP spritz_ignore_entries Number of ignored CIDR entries in nftables sets.\n");
    out.push_str("# TYPE spritz_ignore_entries gauge\n");
    out.push_str(&format!(
        "spritz_ignore_entries{{table=\"{tbl}\",family=\"ipv4\"}} {}\n",
        status.ignore_v4.len()
    ));
    out.push_str(&format!(
        "spritz_ignore_entries{{table=\"{tbl}\",family=\"ipv6\"}} {}\n",
        status.ignore_v6.len()
    ));

    // True monotonic lifetime drop counters maintained directly by kernel prerouting drop rules
    // (never decrease when individual set elements expire).
    out.push_str(
        "# HELP spritz_dropped_packets_total Monotonic total packets dropped by nftables ban rules.\n",
    );
    out.push_str("# TYPE spritz_dropped_packets_total counter\n");
    out.push_str(&format!(
        "spritz_dropped_packets_total{{table=\"{tbl}\",family=\"ipv4\"}} {}\n",
        status.total_dropped_packets_v4
    ));
    out.push_str(&format!(
        "spritz_dropped_packets_total{{table=\"{tbl}\",family=\"ipv6\"}} {}\n",
        status.total_dropped_packets_v6
    ));

    out.push_str(
        "# HELP spritz_dropped_bytes_total Monotonic total bytes dropped by nftables ban rules.\n",
    );
    out.push_str("# TYPE spritz_dropped_bytes_total counter\n");
    out.push_str(&format!(
        "spritz_dropped_bytes_total{{table=\"{tbl}\",family=\"ipv4\"}} {}\n",
        status.total_dropped_bytes_v4
    ));
    out.push_str(&format!(
        "spritz_dropped_bytes_total{{table=\"{tbl}\",family=\"ipv6\"}} {}\n",
        status.total_dropped_bytes_v6
    ));

    out.push_str(
        "# HELP spritz_feed_entries Number of CIDR entries loaded in nftables feed sets.\n",
    );
    out.push_str("# TYPE spritz_feed_entries gauge\n");
    out.push_str(&format!(
        "spritz_feed_entries{{table=\"{tbl}\",family=\"ipv4\"}} {}\n",
        status.feed_v4_count
    ));
    out.push_str(&format!(
        "spritz_feed_entries{{table=\"{tbl}\",family=\"ipv6\"}} {}\n",
        status.feed_v6_count
    ));

    out.push_str(
        "# HELP spritz_feed_dropped_packets_total Monotonic total packets dropped by nftables feed rules.\n",
    );
    out.push_str("# TYPE spritz_feed_dropped_packets_total counter\n");
    out.push_str(&format!(
        "spritz_feed_dropped_packets_total{{table=\"{tbl}\",family=\"ipv4\"}} {}\n",
        status.feed_dropped_packets_v4
    ));
    out.push_str(&format!(
        "spritz_feed_dropped_packets_total{{table=\"{tbl}\",family=\"ipv6\"}} {}\n",
        status.feed_dropped_packets_v6
    ));

    out.push_str(
        "# HELP spritz_feed_dropped_bytes_total Monotonic total bytes dropped by nftables feed rules.\n",
    );
    out.push_str("# TYPE spritz_feed_dropped_bytes_total counter\n");
    out.push_str(&format!(
        "spritz_feed_dropped_bytes_total{{table=\"{tbl}\",family=\"ipv4\"}} {}\n",
        status.feed_dropped_bytes_v4
    ));
    out.push_str(&format!(
        "spritz_feed_dropped_bytes_total{{table=\"{tbl}\",family=\"ipv6\"}} {}\n",
        status.feed_dropped_bytes_v6
    ));

    // Per-jail breakdown over currently active ban elements (gauges, since entries expire).
    let mut per_jail: BTreeMap<&str, usize> = BTreeMap::new();
    for b in &status.bans {
        let jail = b.comment.as_deref().unwrap_or("unknown");
        *per_jail.entry(jail).or_insert(0) += 1;
    }

    out.push_str(
        "# HELP spritz_active_bans_by_jail Currently active bans grouped by jail/reason.\n",
    );
    out.push_str("# TYPE spritz_active_bans_by_jail gauge\n");
    for (jail, count) in &per_jail {
        let j = escape_prom_label(jail);
        out.push_str(&format!(
            "spritz_active_bans_by_jail{{table=\"{tbl}\",jail=\"{j}\"}} {count}\n"
        ));
    }

    out
}

fn escape_prom_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

fn format_ignore_elem(v: &Value) -> Option<String> {
    if let Some(s) = v.as_str() {
        return Some(s.to_string());
    }
    if let Some(prefix) = v.get("prefix") {
        let addr = prefix.get("addr")?.as_str()?;
        let len = prefix.get("len")?.as_u64()?;
        return Some(format!("{addr}/{len}"));
    }
    if let Some(range) = v.get("range").and_then(|r| r.as_array()) {
        if range.len() == 2 {
            return Some(format!(
                "{}-{}",
                range[0].as_str().unwrap_or("?"),
                range[1].as_str().unwrap_or("?")
            ));
        }
    }
    None
}

fn parse_ban_elem(v: &Value, family: &str) -> Option<BanEntry> {
    if let Some(ip) = v.as_str() {
        return Some(BanEntry {
            ip: ip.to_string(),
            family: family.to_string(),
            timeout_secs: None,
            expires_secs: None,
            comment: None,
        });
    }

    let elem = v.get("elem")?;
    let val = elem.get("val")?;
    let ip = if let Some(s) = val.as_str() {
        s.to_string()
    } else {
        let prefix = val.get("prefix")?;
        format!(
            "{}/{}",
            prefix.get("addr")?.as_str()?,
            prefix.get("len")?.as_u64()?
        )
    };

    let timeout_secs = json_number_as_u64(elem.get("timeout"));
    let expires_secs = json_number_as_u64(elem.get("expires"));
    let comment = elem
        .get("comment")
        .and_then(|c| c.as_str())
        .map(|s| s.to_string());

    Some(BanEntry {
        ip,
        family: family.to_string(),
        timeout_secs,
        expires_secs,
        comment,
    })
}

fn json_number_as_u64(v: Option<&Value>) -> Option<u64> {
    let v = v?;
    if let Some(u) = v.as_u64() {
        Some(u)
    } else if let Some(f) = v.as_f64() {
        if f >= 0.0 {
            Some(f.round() as u64)
        } else {
            None
        }
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nft_json_status_with_counters_and_comments() {
        let json = r#"{
          "nftables": [
            {"metainfo": {"version": "1.0.6", "json_schema_version": 1}},
            {"table": {"family": "inet", "name": "spritz", "handle": 1}},
            {"set": {
              "family": "inet", "name": "ignore_v4", "table": "spritz",
              "type": "ipv4_addr", "flags": ["interval"],
              "elem": [{"prefix": {"addr": "127.0.0.0", "len": 8}}]
            }},
            {"set": {
              "family": "inet", "name": "banned_v4", "table": "spritz",
              "type": "ipv4_addr", "flags": ["timeout"],
              "elem": [{
                "elem": {
                  "val": "203.0.113.42",
                  "timeout": 3600,
                  "expires": 3512,
                  "comment": "sshd"
                }
              }]
            }},
            {"set": {
              "family": "inet", "name": "banned_v4_24", "table": "spritz",
              "type": "ipv4_addr", "flags": ["timeout"],
              "elem": [{
                "elem": {
                  "val": "198.51.100.0",
                  "timeout": 1800,
                  "expires": 1700,
                  "comment": "sshd"
                }
              }]
            }},
            {"set": {
              "family": "inet", "name": "banned_v6", "table": "spritz",
              "type": "ipv6_addr", "flags": ["timeout"],
              "elem": [{
                "elem": {
                  "val": "2001:db8:abcd:1234::",
                  "timeout": 3600,
                  "expires": 3400.4,
                  "comment": "nginx"
                }
              }]
            }},
            {"set": {
              "family": "inet", "name": "banned_v6_48", "table": "spritz",
              "type": "ipv6_addr", "flags": ["timeout"],
              "elem": [{
                "elem": {
                  "val": "2001:db8:cafe::",
                  "timeout": 3600,
                  "expires": 3590
                }
              }]
            }},
            {"rule": {
              "family": "inet", "table": "spritz", "chain": "prerouting", "handle": 9,
              "expr": [
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "@banned_v4"}},
                {"counter": {"packets": 120, "bytes": 7200}},
                {"drop": null}
              ]
            }},
            {"rule": {
              "family": "inet", "table": "spritz", "chain": "prerouting", "handle": 10,
              "expr": [
                {"match": {"op": "==", "left": {"&": []}, "right": "@banned_v4_24"}},
                {"counter": {"packets": 30, "bytes": 1800}},
                {"drop": null}
              ]
            }},
            {"rule": {
              "family": "inet", "table": "spritz", "chain": "prerouting", "handle": 11,
              "expr": [
                {"match": {"op": "==", "left": {"&": []}, "right": "@banned_v6"}},
                {"counter": {"packets": 9, "bytes": 720}},
                {"drop": null}
              ]
            }},
            {"rule": {
              "family": "inet", "table": "spritz", "chain": "prerouting", "handle": 12,
              "expr": [
                {"match": {"op": "==", "left": {"&": []}, "right": "@banned_v6_48"}},
                {"counter": {"packets": 11, "bytes": 880}},
                {"drop": null}
              ]
            }}
          ]
        }"#;

        let status = parse_table_status("spritz", json).unwrap();
        assert!(status.exists);
        assert_eq!(status.ignore_v4, vec!["127.0.0.0/8"]);
        assert_eq!(status.bans.len(), 4);
        assert_eq!(status.bans[0].ip, "198.51.100.0/24");
        assert_eq!(status.bans[0].comment.as_deref(), Some("sshd"));
        assert_eq!(status.bans[1].ip, "2001:db8:abcd:1234::/64");
        assert_eq!(status.bans[1].expires_secs, Some(3400));
        assert_eq!(status.bans[2].ip, "2001:db8:cafe::/48");
        assert_eq!(status.bans[2].comment, None);
        assert_eq!(status.bans[3].ip, "203.0.113.42");
        assert_eq!(status.bans[3].comment.as_deref(), Some("sshd"));
        assert_eq!(status.total_dropped_packets_v4, 150);
        assert_eq!(status.total_dropped_bytes_v4, 9000);
        assert_eq!(status.total_dropped_packets_v6, 20);
        assert_eq!(status.total_dropped_bytes_v6, 1600);
    }

    #[test]
    fn builds_init_and_ban_scripts_cleanly() {
        let client = NftClient::new("/usr/sbin/nft", "spritz", true).unwrap();
        let ignores = IgnoreList::from_strings(&["10.0.0.0/8".into()], true).unwrap();
        let init = client.build_init_script(&ignores);
        assert!(init.contains("add table inet spritz"));
        assert!(init.contains("ip saddr @ignore_v4 return"));
        assert!(init.contains("ip saddr @banned_v4 counter drop"));
        assert!(init.contains("ip saddr & 255.255.255.0 @banned_v4_24 counter drop"));
        assert!(init.contains("ip6 saddr & ffff:ffff:ffff:ffff:: @banned_v6 counter drop"));
        assert!(init.contains("ip6 saddr & ffff:ffff:ffff:: @banned_v6_48 counter drop"));
        assert!(init.contains("policy memory;"));
        // Per-element counters must never be emitted on ban sets (zero alloc_percpu bloat)
        assert!(!init.contains("flags timeout; counter;"));
        assert!(!init.contains("flush set inet spritz banned_v4"));

        let ban = client
            .build_ban_script(
                IpKey::V4("203.0.113.9".parse().unwrap()),
                Duration::from_secs(600),
                "sshd",
            )
            .unwrap();
        assert!(ban.contains("timeout 600s comment \"sshd\""));

        let batch = client
            .build_ban_batch_script(&[
                (
                    IpKey::V4("203.0.113.9".parse().unwrap()),
                    Duration::from_secs(600),
                    "sshd",
                ),
                (
                    IpKey::V4("203.0.113.9".parse().unwrap()),
                    Duration::from_secs(60),
                    "nginx",
                ),
                (
                    IpKey::V4("203.0.113.10".parse().unwrap()),
                    Duration::from_secs(300),
                    "sshd",
                ),
                (
                    IpKey::from_ip("2001:db8:abcd:1234::5".parse().unwrap()),
                    Duration::from_secs(600),
                    "sshd",
                ),
            ])
            .unwrap();
        // Deduplicated: 203.0.113.9 appears once in each of the 3 IPv4 lines and keeps the longer 600s ban
        assert_eq!(batch.matches("203.0.113.9").count(), 3);
        assert!(batch.contains("203.0.113.9 timeout 600s comment \"sshd\""));
        assert!(batch.contains("203.0.113.10 timeout 300s comment \"sshd\""));
        assert!(batch.contains("add element inet spritz banned_v6 { 2001:db8:abcd:1234:: timeout 600s comment \"sshd\" }"));

        // Pressure comment shedding + prefix coalescing + atomic evictions in one batch
        let coalesced_batch = client
            .build_ban_batch_with_evictions_script(
                &[
                    (
                        IpKey::from_v6_prefix48("2001:db8:abcd::".parse().unwrap()),
                        Duration::from_secs(300),
                        None::<&str>,
                    ),
                    (
                        IpKey::from_v4_prefix24("198.51.100.0".parse().unwrap()),
                        Duration::from_secs(300),
                        Some("sshd"),
                    ),
                ],
                &[
                    IpKey::from_ip("2001:db8:abcd:1::1".parse().unwrap()),
                    IpKey::V4("203.0.113.55".parse().unwrap()),
                ],
            )
            .unwrap();
        assert!(coalesced_batch
            .contains("add element inet spritz banned_v6_48 { 2001:db8:abcd:: timeout 300s }"));
        assert!(!coalesced_batch.contains("2001:db8:abcd:: timeout 300s comment"));
        assert!(coalesced_batch.contains(
            "add element inet spritz banned_v4_24 { 198.51.100.0 timeout 300s comment \"sshd\" }"
        ));
        assert!(
            coalesced_batch.contains("delete element inet spritz banned_v6 { 2001:db8:abcd:1:: }")
        );
        assert!(coalesced_batch.contains("delete element inet spritz banned_v4 { 203.0.113.55 }"));
    }

    #[test]
    fn emits_iifname_rule_only_when_ignore_interfaces_non_empty() {
        let client = NftClient::new("/usr/sbin/nft", "spritz", true).unwrap();
        let ignores = IgnoreList::from_strings(&[], true).unwrap();

        let without_if = client
            .build_init_script_with_interfaces(&ignores, &[])
            .unwrap();
        assert!(!without_if.contains("iifname"));

        let with_if = client
            .build_init_script_with_interfaces(&ignores, &["lo".into(), "wg0".into()])
            .unwrap();
        let if_pos = with_if
            .find(r#"add rule inet spritz prerouting iifname { "lo", "wg0" } return"#)
            .expect("missing iifname return rule");
        let drop_pos = with_if
            .find("ip saddr @banned_v4 counter drop")
            .expect("missing drop rule");
        assert!(if_pos < drop_pos);

        let refresh = client.build_refresh_ignores_script(&ignores);
        assert!(refresh.contains("flush set inet spritz ignore_v4"));
        assert!(!refresh.contains("banned_v4"));
        assert!(!refresh.contains("flush chain"));
    }

    #[test]
    fn formats_prometheus_metrics_with_escaped_labels() {
        let status = TableStatus {
            table: "spritz".into(),
            exists: true,
            ignore_v4: vec!["127.0.0.0/8".into(), "10.0.0.0/8".into()],
            ignore_v6: vec!["::1".into()],
            total_dropped_packets_v4: 100,
            total_dropped_bytes_v4: 6000,
            total_dropped_packets_v6: 5,
            total_dropped_bytes_v6: 400,
            feed_v4_count: 12,
            feed_v6_count: 3,
            feed_dropped_packets_v4: 44,
            feed_dropped_bytes_v4: 2640,
            feed_dropped_packets_v6: 2,
            feed_dropped_bytes_v6: 160,
            bans: vec![
                BanEntry {
                    ip: "203.0.113.1".into(),
                    family: "ipv4".into(),
                    timeout_secs: Some(3600),
                    expires_secs: Some(3500),
                    comment: Some("sshd".into()),
                },
                BanEntry {
                    ip: "2001:db8:1:2::/64".into(),
                    family: "ipv6".into(),
                    timeout_secs: Some(3600),
                    expires_secs: Some(3500),
                    comment: Some("sshd".into()),
                },
                BanEntry {
                    ip: "198.51.100.7".into(),
                    family: "ipv4".into(),
                    timeout_secs: Some(60),
                    expires_secs: Some(50),
                    comment: Some("quote\"slash\\jail".into()),
                },
            ],
        };

        let prom = format_prometheus_metrics(&status);
        assert!(prom.contains("spritz_table_exists{table=\"spritz\"} 1\n"));
        assert!(prom.contains("spritz_active_bans{table=\"spritz\",family=\"ipv4\"} 2\n"));
        assert!(prom.contains("spritz_active_bans{table=\"spritz\",family=\"ipv6\"} 1\n"));
        assert!(prom.contains("spritz_ignore_entries{table=\"spritz\",family=\"ipv4\"} 2\n"));
        assert!(prom.contains("spritz_ignore_entries{table=\"spritz\",family=\"ipv6\"} 1\n"));
        assert!(
            prom.contains("spritz_dropped_packets_total{table=\"spritz\",family=\"ipv4\"} 100\n")
        );
        assert!(prom.contains("spritz_dropped_packets_total{table=\"spritz\",family=\"ipv6\"} 5\n"));
        assert!(
            prom.contains("spritz_dropped_bytes_total{table=\"spritz\",family=\"ipv4\"} 6000\n")
        );
        assert!(prom.contains("spritz_dropped_bytes_total{table=\"spritz\",family=\"ipv6\"} 400\n"));
        assert!(prom.contains("spritz_active_bans_by_jail{table=\"spritz\",jail=\"sshd\"} 2\n"));
        assert!(prom.contains(
            "spritz_active_bans_by_jail{table=\"spritz\",jail=\"quote\\\"slash\\\\jail\"} 1\n"
        ));
        assert!(prom.contains("spritz_feed_entries{table=\"spritz\",family=\"ipv4\"} 12\n"));
        assert!(prom.contains("spritz_feed_entries{table=\"spritz\",family=\"ipv6\"} 3\n"));
        assert!(prom
            .contains("spritz_feed_dropped_packets_total{table=\"spritz\",family=\"ipv4\"} 44\n"));
        assert!(prom
            .contains("spritz_feed_dropped_bytes_total{table=\"spritz\",family=\"ipv4\"} 2640\n"));
        assert!(!prom.contains("spritz_active_ban_dropped_packets"));
        assert!(!prom.contains("spritz_active_ban_dropped_bytes"));

        let missing = TableStatus {
            table: "spritz".into(),
            exists: false,
            ignore_v4: vec![],
            ignore_v6: vec![],
            bans: vec![],
            total_dropped_packets_v4: 0,
            total_dropped_bytes_v4: 0,
            total_dropped_packets_v6: 0,
            total_dropped_bytes_v6: 0,
            feed_v4_count: 0,
            feed_v6_count: 0,
            feed_dropped_packets_v4: 0,
            feed_dropped_bytes_v4: 0,
            feed_dropped_packets_v6: 0,
            feed_dropped_bytes_v6: 0,
        };
        assert!(format_prometheus_metrics(&missing)
            .contains("spritz_table_exists{table=\"spritz\"} 0\n"));
    }

    #[test]
    fn emits_feed_sets_and_rules_only_when_enabled_and_builds_refresh_script() {
        let client = NftClient::new("/usr/sbin/nft", "spritz", true).unwrap();
        let ignores = IgnoreList::from_strings(&[], true).unwrap();

        let without = client
            .build_init_script_with_options(&ignores, &[], false)
            .unwrap();
        assert!(!without.contains("feed_v4"));
        assert!(!without.contains("feed_v6"));

        let with = client
            .build_init_script_with_options(&ignores, &[], true)
            .unwrap();
        let ign_pos = with.find("ip saddr @ignore_v4 return").unwrap();
        let feed_pos = with.find("ip saddr @feed_v4 counter drop").unwrap();
        let ban_pos = with.find("ip saddr @banned_v4 counter drop").unwrap();
        assert!(ign_pos < feed_pos && feed_pos < ban_pos);
        assert!(with.contains("add set inet spritz feed_v4 { type ipv4_addr; flags interval; auto-merge; policy memory; }"));
        assert!(with.contains("add set inet spritz feed_v6 { type ipv6_addr; flags interval; auto-merge; policy memory; }"));

        let refresh = client.build_refresh_feeds_script(
            &["198.51.100.0/24".parse().unwrap()],
            &["2001:db8:bad::/48".parse().unwrap()],
        );
        assert!(refresh.contains("flush set inet spritz feed_v4\n"));
        assert!(refresh.contains("flush set inet spritz feed_v6\n"));
        assert!(refresh.contains("add element inet spritz feed_v4 { 198.51.100.0/24 }\n"));
        assert!(refresh.contains("add element inet spritz feed_v6 { 2001:db8:bad::/48 }\n"));
    }

    #[test]
    fn apply_script_handles_large_stdin_and_stderr_without_pipe_deadlock() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let fake_nft = dir.path().join("fake-nft.sh");
        // Write > 96 KiB to stderr BEFORE reading stdin, then fail: without concurrent stderr
        // draining, a > 64 KiB stdin script would deadlock on Linux pipe buffers.
        fs::write(
            &fake_nft,
            "#!/bin/sh\n\
             head -c 100000 /dev/zero | tr '\\0' 'E' >&2\n\
             cat >/dev/null\n\
             echo 'Operation not permitted' >&2\n\
             exit 1\n",
        )
        .unwrap();
        fs::set_permissions(&fake_nft, fs::Permissions::from_mode(0o755)).unwrap();

        let client = NftClient::new(&fake_nft, "spritz", false).unwrap();
        let big_script = "add table inet spritz\n".repeat(6_000);
        assert!(big_script.len() > 100_000);

        let err = client.apply_script(&big_script).unwrap_err();
        assert!(matches!(err, NftError::PermissionDenied { .. }));
        assert!(err.to_string().contains("Operation not permitted"));
        assert!(err.is_systemic());

        assert!(NftError::classify_exit("exit status: 1", "Permission denied").is_systemic());
        assert!(NftError::classify_exit("exit status: 1", "No space left on device").is_systemic());
        assert!(NftError::classify_exit("exit status: 1", "Cannot allocate memory").is_systemic());
        assert!(
            NftError::classify_exit("exit status: 1", "No buffer space available").is_systemic()
        );
        assert!(matches!(
            NftError::classify_exit("exit status: 1", "Error: File exists"),
            NftError::AlreadyExists { .. }
        ));
        let spawn_err =
            NftError::Io("failed to spawn '/usr/sbin/nft': No such file or directory".into());
        assert!(spawn_err.is_systemic());
        assert!(!spawn_err.is_missing_table_or_set());

        let missing_err =
            NftError::classify_exit("exit status: 1", "Error: No such file or directory");
        assert!(missing_err.is_missing_table_or_set());
        assert!(missing_err.is_systemic());

        let syntax_err = NftError::classify_exit("exit status: 1", "syntax error, unexpected junk");
        assert!(!syntax_err.is_systemic());
        assert!(!syntax_err.is_missing_table_or_set());
    }
}
