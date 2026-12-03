use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ipnet::{Ipv4Net, Ipv6Net};
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use serde_json::json;
use spritz_proto::feed::{load_feed_file_with_min_serial, signature_path_for, FeedError};

use crate::config::{FeedConfig, FeedMode, LogFormat};
use crate::logging::emit_log;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct FeedSnapshot {
    pub(super) block_v4: Vec<Ipv4Net>,
    pub(super) block_v6: Vec<Ipv6Net>,
    pub(super) allow_v4: Vec<Ipv4Net>,
    pub(super) allow_v6: Vec<Ipv6Net>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileFingerprint {
    dev: u64,
    ino: u64,
    len: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

fn file_fingerprint(path: &Path) -> Option<(FileFingerprint, Option<SystemTime>)> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime = meta.modified().ok();
    #[cfg(unix)]
    let fp = {
        use std::os::unix::fs::MetadataExt;
        FileFingerprint {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        }
    };
    #[cfg(not(unix))]
    let fp = {
        let secs = mtime
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let nsecs = mtime
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.subsec_nanos() as i64)
            .unwrap_or(0);
        FileFingerprint {
            dev: 0,
            ino: 0,
            len: meta.len(),
            mtime_sec: secs,
            mtime_nsec: nsecs,
            ctime_sec: secs,
            ctime_nsec: nsecs,
        }
    };
    Some((fp, mtime))
}

#[derive(Default)]
struct LoadedFeed {
    v4: Vec<Ipv4Net>,
    v6: Vec<Ipv6Net>,
    loaded_at: Option<SystemTime>,
    file_mtime: Option<SystemTime>,
    feed_fp: Option<FileFingerprint>,
    sig_fp: Option<FileFingerprint>,
    last_serial: Option<u64>,
    signature_expires_at: Option<u64>,
}

pub(super) struct FeedManager {
    configs: Vec<FeedConfig>,
    loaded: Vec<LoadedFeed>,
    _watcher: Option<RecommendedWatcher>,
    last_snapshot: FeedSnapshot,
}

impl FeedManager {
    pub(super) fn new(
        configs: Vec<FeedConfig>,
        dirty: Arc<AtomicBool>,
        log_format: LogFormat,
    ) -> Self {
        let watcher = if configs.is_empty() {
            None
        } else {
            build_feed_watcher(&configs, dirty, log_format)
        };
        let loaded = configs
            .iter()
            .map(|cfg| LoadedFeed {
                last_serial: spritz_proto::feed::read_verified_serial(&cfg.path, &cfg.policy),
                ..LoadedFeed::default()
            })
            .collect();
        Self {
            configs,
            loaded,
            _watcher: watcher,
            last_snapshot: FeedSnapshot::default(),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.configs.is_empty()
    }

    pub(super) fn len(&self) -> usize {
        self.configs.len()
    }

    /// Preserve monotonic anti-rollback serial watermarks across SIGHUP config reloads
    /// for feeds whose name & `feed_id` match and whose trusted Ed25519 keys overlap
    /// (so smooth `[k1]` -> `[k1, k2]` -> `[k2]` key rotation never resets `last_serial`).
    pub(super) fn carry_over_serials(&mut self, previous: &FeedManager) {
        for (cfg, slot) in self.configs.iter().zip(self.loaded.iter_mut()) {
            for (old_cfg, old_slot) in previous.configs.iter().zip(previous.loaded.iter()) {
                let same_feed = old_cfg.name == cfg.name
                    && old_cfg.policy.feed_id == cfg.policy.feed_id
                    && old_cfg.policy.shares_signing_key(&cfg.policy);
                if same_feed {
                    if let Some(serial) = old_slot.last_serial {
                        slot.last_serial = Some(slot.last_serial.map_or(serial, |s| s.max(serial)));
                    }
                }
            }
        }
    }

    /// Load all configured feeds from disk, apply guardrails/Ed25519 verification,
    /// aggregate blocklist and allowlist CIDRs across feeds, and return `Some(snapshot)` if the
    /// active set changed (or if `force_return` is true, e.g. at startup/reload).
    pub(super) fn reload_all(
        &mut self,
        log_format: LogFormat,
        force_return: bool,
    ) -> Option<FeedSnapshot> {
        if self.configs.is_empty() {
            return None;
        }
        let now = SystemTime::now();
        let now_unix = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let mut any_reloaded = false;

        for (cfg, slot) in self.configs.iter().zip(self.loaded.iter_mut()) {
            let cur_feed_meta = file_fingerprint(&cfg.path);
            let cur_sig_meta = if cfg.policy.public_keys_hex.is_empty() {
                None
            } else {
                file_fingerprint(&signature_path_for(&cfg.path))
            };
            if !force_return && slot.loaded_at.is_some() {
                let feed_unchanged = cur_feed_meta
                    .map(|(fp, _)| fp)
                    .zip(slot.feed_fp)
                    .is_some_and(|(a, b)| a == b);
                let sig_unchanged = cfg.policy.public_keys_hex.is_empty()
                    || cur_sig_meta
                        .map(|(fp, _)| fp)
                        .zip(slot.sig_fp)
                        .is_some_and(|(a, b)| a == b);
                let sig_not_expired = !slot.signature_expires_at.is_some_and(|exp| now_unix >= exp);
                let age_not_expired = !cfg.policy.max_age.is_some_and(|max_age| {
                    slot.file_mtime
                        .and_then(|t| now.duration_since(t).ok())
                        .is_some_and(|age| age > max_age)
                });
                if feed_unchanged && sig_unchanged && sig_not_expired && age_not_expired {
                    continue;
                }
            }
            any_reloaded = true;
            let mode_str = match cfg.mode {
                FeedMode::Block => "block",
                FeedMode::Allow => "allow",
            };
            match load_feed_file_with_min_serial(&cfg.path, &cfg.policy, slot.last_serial, now) {
                Ok(parsed) => {
                    let v4_len = parsed.v4.len();
                    let v6_len = parsed.v6.len();
                    let skipped = parsed.skipped_special;
                    let changed = slot.v4 != parsed.v4 || slot.v6 != parsed.v6;
                    slot.v4 = parsed.v4;
                    slot.v6 = parsed.v6;
                    slot.loaded_at = Some(now);
                    slot.feed_fp = cur_feed_meta.map(|(fp, _)| fp);
                    slot.file_mtime = cur_feed_meta.and_then(|(_, m)| m);
                    slot.sig_fp = cur_sig_meta.map(|(fp, _)| fp);
                    if let Some(serial) = parsed.signature_serial {
                        slot.last_serial = Some(serial);
                    }
                    slot.signature_expires_at = parsed.signature_expires_at;
                    let sig_key_id = parsed.signature_key_id;
                    if changed || force_return {
                        emit_log(
                            log_format,
                            "info",
                            "feed_loaded",
                            || {
                                format!(
                                    "[spritz] loaded {mode_str} feed '{}' from '{}' (v4={v4_len}, v6={v6_len}, skipped_special={skipped})",
                                    cfg.name,
                                    cfg.path.display()
                                )
                            },
                            || {
                                json!({
                                    "feed": cfg.name,
                                    "mode": mode_str,
                                    "path": cfg.path.display().to_string(),
                                    "v4_cidrs": v4_len,
                                    "v6_cidrs": v6_len,
                                    "skipped_special": skipped,
                                    "signature_key_id": sig_key_id,
                                    "signature_serial": slot.last_serial,
                                    "signature_expires_at": slot.signature_expires_at,
                                })
                            },
                        );
                    }
                }
                Err(err @ (FeedError::Stale { .. } | FeedError::SignatureExpired { .. })) => {
                    slot.v4.clear();
                    slot.v6.clear();
                    slot.loaded_at = None;
                    slot.file_mtime = None;
                    slot.feed_fp = None;
                    slot.sig_fp = None;
                    slot.signature_expires_at = None;
                    emit_log(
                        log_format,
                        "warn",
                        "feed_expired",
                        || {
                            format!(
                                "[spritz] warn: feed '{}' expired ({err}); failing open",
                                cfg.name
                            )
                        },
                        || {
                            json!({
                                "feed": cfg.name,
                                "path": cfg.path.display().to_string(),
                                "error": err.to_string(),
                            })
                        },
                    );
                }
                Err(FeedError::Io(ref msg)) if !cfg.path.exists() => {
                    slot.v4.clear();
                    slot.v6.clear();
                    slot.loaded_at = None;
                    slot.file_mtime = None;
                    slot.feed_fp = None;
                    slot.sig_fp = None;
                    slot.signature_expires_at = None;
                    emit_log(
                        log_format,
                        "warn",
                        "feed_missing",
                        || {
                            format!(
                                "[spritz] warn: feed '{}' file '{}' not found ({msg}); waiting for file",
                                cfg.name,
                                cfg.path.display()
                            )
                        },
                        || {
                            json!({
                                "feed": cfg.name,
                                "path": cfg.path.display().to_string(),
                                "error": msg,
                            })
                        },
                    );
                }
                Err(err) => {
                    // Reject poisoned/tampered updates atomically. If a previously verified copy
                    // has now expired, clear it so stale entries never linger past expiry.
                    let prev_expired = slot.signature_expires_at.is_some_and(|exp| now_unix >= exp)
                        || cfg.policy.max_age.is_some_and(|max_age| {
                            slot.file_mtime
                                .or(slot.loaded_at)
                                .and_then(|t| now.duration_since(t).ok())
                                .is_some_and(|age| age > max_age)
                        });
                    if prev_expired {
                        slot.v4.clear();
                        slot.v6.clear();
                        slot.loaded_at = None;
                        slot.file_mtime = None;
                        slot.feed_fp = None;
                        slot.sig_fp = None;
                        slot.signature_expires_at = None;
                    }
                    emit_log(
                        log_format,
                        "error",
                        "feed_rejected",
                        || {
                            format!(
                                "[spritz] ERROR rejected feed '{}' ('{}'): {err}",
                                cfg.name,
                                cfg.path.display()
                            )
                        },
                        || {
                            json!({
                                "feed": cfg.name,
                                "path": cfg.path.display().to_string(),
                                "error": err.to_string(),
                            })
                        },
                    );
                }
            }
        }

        if !force_return && !any_reloaded {
            return None;
        }

        let mut block_v4: Vec<Ipv4Net> = Vec::new();
        let mut block_v6: Vec<Ipv6Net> = Vec::new();
        let mut allow_v4: Vec<Ipv4Net> = Vec::new();
        let mut allow_v6: Vec<Ipv6Net> = Vec::new();
        for (cfg, slot) in self.configs.iter().zip(self.loaded.iter()) {
            match cfg.mode {
                FeedMode::Block => {
                    block_v4.extend_from_slice(&slot.v4);
                    block_v6.extend_from_slice(&slot.v6);
                }
                FeedMode::Allow => {
                    allow_v4.extend_from_slice(&slot.v4);
                    allow_v6.extend_from_slice(&slot.v6);
                }
            }
        }
        let agg = FeedSnapshot {
            block_v4: Ipv4Net::aggregate(&block_v4),
            block_v6: Ipv6Net::aggregate(&block_v6),
            allow_v4: Ipv4Net::aggregate(&allow_v4),
            allow_v6: Ipv6Net::aggregate(&allow_v6),
        };
        if force_return || agg != self.last_snapshot {
            self.last_snapshot = agg.clone();
            Some(agg)
        } else {
            None
        }
    }
}

fn build_feed_watcher(
    configs: &[FeedConfig],
    dirty: Arc<AtomicBool>,
    log_format: LogFormat,
) -> Option<RecommendedWatcher> {
    let mut watched_names: HashSet<std::ffi::OsString> = HashSet::new();
    let mut parent_dirs: HashSet<PathBuf> = HashSet::new();

    for cfg in configs {
        if let Some(fname) = cfg.path.file_name() {
            watched_names.insert(fname.to_os_string());
        }
        let sig_path = signature_path_for(&cfg.path);
        if let Some(sname) = sig_path.file_name() {
            watched_names.insert(sname.to_os_string());
        }
        let parent = cfg
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        parent_dirs.insert(parent);
    }

    let mut watcher = match notify::recommended_watcher(move |res: notify::Result<Event>| {
        if let Ok(event) = res {
            let relevant = event.paths.is_empty()
                || event
                    .paths
                    .iter()
                    .any(|p| p.file_name().is_some_and(|n| watched_names.contains(n)));
            if relevant {
                dirty.store(true, Ordering::Release);
            }
        }
    }) {
        Ok(w) => w,
        Err(e) => {
            emit_log(
                log_format,
                "warn",
                "feed_watcher_error",
                || format!("[spritz] warn: failed to initialize feed file watcher: {e}"),
                || json!({ "error": e.to_string() }),
            );
            return None;
        }
    };

    for dir in parent_dirs {
        if dir.is_dir() {
            if let Err(e) = watcher.watch(&dir, RecursiveMode::NonRecursive) {
                emit_log(
                    log_format,
                    "warn",
                    "feed_watch_dir_error",
                    || {
                        format!(
                            "[spritz] warn: failed to watch feed directory '{}': {e}",
                            dir.display()
                        )
                    },
                    || json!({ "dir": dir.display().to_string(), "error": e.to_string() }),
                );
            }
        }
    }

    Some(watcher)
}
