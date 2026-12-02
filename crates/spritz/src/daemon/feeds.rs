use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ipnet::{Ipv4Net, Ipv6Net};
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use serde_json::json;
use spritz_proto::feed::{load_feed_file_with_min_serial, signature_path_for, FeedError};

use crate::config::{FeedConfig, LogFormat};
use crate::logging::emit_log;

#[derive(Default)]
struct LoadedFeed {
    v4: Vec<Ipv4Net>,
    v6: Vec<Ipv6Net>,
    loaded_at: Option<SystemTime>,
    last_serial: Option<u64>,
    signature_expires_at: Option<u64>,
}

pub(super) struct FeedManager {
    configs: Vec<FeedConfig>,
    loaded: Vec<LoadedFeed>,
    dirty: Arc<AtomicBool>,
    _watcher: Option<RecommendedWatcher>,
    last_snapshot: (Vec<Ipv4Net>, Vec<Ipv6Net>),
}

impl FeedManager {
    pub(super) fn new(configs: Vec<FeedConfig>, log_format: LogFormat) -> Self {
        let count = configs.len();
        let dirty = Arc::new(AtomicBool::new(false));
        let watcher = if configs.is_empty() {
            None
        } else {
            build_feed_watcher(&configs, Arc::clone(&dirty), log_format)
        };
        Self {
            configs,
            loaded: (0..count).map(|_| LoadedFeed::default()).collect(),
            dirty,
            _watcher: watcher,
            last_snapshot: (Vec::new(), Vec::new()),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.configs.is_empty()
    }

    pub(super) fn take_dirty(&self) -> bool {
        self.dirty.swap(false, Ordering::AcqRel)
    }

    /// Preserve monotonic anti-rollback serial watermarks across SIGHUP config reloads
    /// for feeds whose name, feed_id, and Ed25519 public key did not change.
    pub(super) fn carry_over_serials(&mut self, previous: &FeedManager) {
        let prev_serials: HashMap<(&str, Option<&str>, Option<&str>), u64> = previous
            .configs
            .iter()
            .zip(previous.loaded.iter())
            .filter_map(|(cfg, slot)| {
                slot.last_serial.map(|s| {
                    (
                        (
                            cfg.name.as_str(),
                            cfg.policy.feed_id.as_deref(),
                            cfg.policy.public_key_hex.as_deref(),
                        ),
                        s,
                    )
                })
            })
            .collect();
        for (cfg, slot) in self.configs.iter().zip(self.loaded.iter_mut()) {
            let key = (
                cfg.name.as_str(),
                cfg.policy.feed_id.as_deref(),
                cfg.policy.public_key_hex.as_deref(),
            );
            if let Some(&serial) = prev_serials.get(&key) {
                slot.last_serial = Some(serial);
            }
        }
    }

    /// Load all configured feeds from disk, apply guardrails/Ed25519 verification,
    /// aggregate CIDRs across feeds, and return `Some((v4, v6))` if the active set changed
    /// (or if `force_return` is true, e.g. at startup/reload).
    pub(super) fn reload_all(
        &mut self,
        log_format: LogFormat,
        force_return: bool,
    ) -> Option<(Vec<Ipv4Net>, Vec<Ipv6Net>)> {
        if self.configs.is_empty() {
            return None;
        }
        let now = SystemTime::now();
        let now_unix = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();

        for (cfg, slot) in self.configs.iter().zip(self.loaded.iter_mut()) {
            match load_feed_file_with_min_serial(&cfg.path, &cfg.policy, slot.last_serial, now) {
                Ok(parsed) => {
                    let v4_len = parsed.v4.len();
                    let v6_len = parsed.v6.len();
                    let skipped = parsed.skipped_special;
                    let changed = slot.v4 != parsed.v4 || slot.v6 != parsed.v6;
                    slot.v4 = parsed.v4;
                    slot.v6 = parsed.v6;
                    slot.loaded_at = Some(now);
                    if let Some(serial) = parsed.signature_serial {
                        slot.last_serial = Some(serial);
                    }
                    slot.signature_expires_at = parsed.signature_expires_at;
                    if changed || force_return {
                        emit_log(
                            log_format,
                            "info",
                            "feed_loaded",
                            || {
                                format!(
                                    "[spritz] loaded feed '{}' from '{}' (v4={v4_len}, v6={v6_len}, skipped_special={skipped})",
                                    cfg.name,
                                    cfg.path.display()
                                )
                            },
                            || {
                                json!({
                                    "feed": cfg.name,
                                    "path": cfg.path.display().to_string(),
                                    "v4_cidrs": v4_len,
                                    "v6_cidrs": v6_len,
                                    "skipped_special": skipped,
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
                            slot.loaded_at
                                .and_then(|t| now.duration_since(t).ok())
                                .is_some_and(|age| age > max_age)
                        });
                    if prev_expired {
                        slot.v4.clear();
                        slot.v6.clear();
                        slot.loaded_at = None;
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

        let mut all_v4: Vec<Ipv4Net> = Vec::new();
        let mut all_v6: Vec<Ipv6Net> = Vec::new();
        for slot in &self.loaded {
            all_v4.extend_from_slice(&slot.v4);
            all_v6.extend_from_slice(&slot.v6);
        }
        let agg = (Ipv4Net::aggregate(&all_v4), Ipv6Net::aggregate(&all_v6));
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
