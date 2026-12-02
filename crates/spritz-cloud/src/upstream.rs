use std::collections::VecDeque;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::json;
use spritz_proto::ipc::{validate_signal_batch, IpcEvent, SignalBatch, SIGNAL_BATCH_VERSION};
use ureq::Agent;

use crate::config::{LogFormat, UpstreamConfig, WebhookEventKind};
use crate::emit_log;
use crate::metrics::CloudTelemetry;

const UPSTREAM_QUEUE_CAP: usize = 512;
const UPSTREAM_MAX_PENDING_EVENTS: usize = 2048;
const UPSTREAM_BASE_RETRY_SECS: u64 = 5;
const UPSTREAM_MAX_RETRY_SECS: u64 = 300;
const TICK_SLICE: Duration = Duration::from_millis(250);

enum UpstreamCommand {
    Event(IpcEvent),
    Reload {
        agent: Agent,
        upstream: Option<UpstreamConfig>,
        log_format: LogFormat,
    },
}

/// Asynchronous, bounded, batched HTTPS signal uploader running inside zero-capability
/// `spritz-cloud`. Collects validated `IpcEvent`s from `signal_socket`, batches them by
/// `max_batch_size` / `flush_interval`, and posts `SignalBatch` JSON over strict HTTPS+SSRF-safe
/// transport with bounded memory and exponential retry backoff.
pub struct UpstreamUploaderHandle {
    tx: Option<SyncSender<UpstreamCommand>>,
    handle: Option<JoinHandle<()>>,
}

impl UpstreamUploaderHandle {
    pub fn spawn(
        agent: Agent,
        upstream: Option<UpstreamConfig>,
        log_format: LogFormat,
        telemetry: Arc<CloudTelemetry>,
    ) -> Self {
        let (tx, rx) = mpsc::sync_channel::<UpstreamCommand>(UPSTREAM_QUEUE_CAP);
        let handle = thread::Builder::new()
            .name("upstream-upload".to_string())
            .spawn(move || {
                run_uploader(rx, agent, upstream, log_format, telemetry);
            })
            .expect("failed to spawn upstream uploader thread");
        Self {
            tx: Some(tx),
            handle: Some(handle),
        }
    }

    /// Clone a non-blocking sender for the IPC listener thread.
    pub fn event_sender(&self) -> Option<UpstreamEventSender> {
        self.tx
            .as_ref()
            .map(|tx| UpstreamEventSender { tx: tx.clone() })
    }

    pub fn reload(&self, agent: Agent, upstream: Option<UpstreamConfig>, log_format: LogFormat) {
        if let Some(ref tx) = self.tx {
            let _ = tx.send(UpstreamCommand::Reload {
                agent,
                upstream,
                log_format,
            });
        }
    }

    pub fn shutdown(mut self) {
        drop(self.tx.take());
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[derive(Clone)]
pub struct UpstreamEventSender {
    tx: SyncSender<UpstreamCommand>,
}

impl UpstreamEventSender {
    /// Non-blocking enqueue; drops excess events under extreme bursts so IPC never stalls.
    pub fn try_send(&self, event: IpcEvent) -> bool {
        self.tx.try_send(UpstreamCommand::Event(event)).is_ok()
    }
}

pub fn matches_upstream_filter(event: &IpcEvent, cfg: &UpstreamConfig) -> bool {
    match event {
        IpcEvent::Ban { jail, strike, .. } => {
            if !cfg.events.contains(&WebhookEventKind::Ban) {
                return false;
            }
            if *strike < cfg.min_strike {
                return false;
            }
            if !cfg.jails.is_empty() && !cfg.jails.iter().any(|j| j == jail) {
                return false;
            }
            true
        }
        IpcEvent::StatusSnapshot { .. } => cfg.events.contains(&WebhookEventKind::Status),
    }
}

pub fn send_signal_batch(
    agent: &Agent,
    cfg: &UpstreamConfig,
    events: Vec<IpcEvent>,
) -> Result<(), String> {
    if !cfg.url.trim().starts_with("https://") {
        return Err(format!(
            "refusing non-HTTPS upstream URL '{}' (plain http:// is never allowed)",
            cfg.url
        ));
    }
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let batch = SignalBatch {
        v: SIGNAL_BATCH_VERSION,
        sent_at_unix: now_unix,
        node_id: cfg.node_id.clone(),
        events,
    };
    validate_signal_batch(&batch)?;
    let body = serde_json::to_vec(&batch)
        .map_err(|e| format!("failed to serialize upstream signal batch: {e}"))?;

    let mut req = agent
        .post(&cfg.url)
        .header("Content-Type", "application/json");
    if let Some(ref token) = cfg.bearer_token {
        req = req.header("Authorization", &format!("Bearer {token}"));
    }

    let resp = req
        .send(&body[..])
        .map_err(|e| format!("HTTPS POST to upstream '{}' failed: {e}", cfg.url))?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {status} from upstream '{}'", cfg.url));
    }
    Ok(())
}

fn upstream_retry_backoff(consecutive_failures: u32) -> Duration {
    let shift = consecutive_failures.saturating_sub(1).min(6);
    let secs = UPSTREAM_BASE_RETRY_SECS
        .saturating_mul(1u64 << shift)
        .min(UPSTREAM_MAX_RETRY_SECS);
    Duration::from_secs(secs)
}

fn push_bounded(
    pending: &mut VecDeque<IpcEvent>,
    event: IpcEvent,
    telemetry: &CloudTelemetry,
) -> usize {
    let mut dropped = 0usize;
    while pending.len() >= UPSTREAM_MAX_PENDING_EVENTS {
        pending.pop_front();
        dropped += 1;
    }
    if dropped > 0 {
        telemetry.record_upstream_dropped(dropped);
    }
    pending.push_back(event);
    dropped
}

fn flush_one_batch(
    agent: &Agent,
    cfg: &UpstreamConfig,
    pending: &mut VecDeque<IpcEvent>,
    consecutive_failures: &mut u32,
    next_retry_at: &mut Option<Instant>,
    log_format: LogFormat,
    telemetry: &CloudTelemetry,
) -> bool {
    if pending.is_empty() {
        return true;
    }
    let take_n = pending.len().min(cfg.max_batch_size);
    let batch: Vec<IpcEvent> = pending.iter().take(take_n).cloned().collect();
    match send_signal_batch(agent, cfg, batch) {
        Ok(()) => {
            for _ in 0..take_n {
                pending.pop_front();
            }
            *consecutive_failures = 0;
            *next_retry_at = None;
            telemetry.record_upstream_ok(take_n);
            emit_log(
                log_format,
                "info",
                "upstream_batch_sent",
                || {
                    format!(
                        "[spritz-cloud] uploaded upstream signal batch ({take_n} event(s)) -> '{}'",
                        cfg.url
                    )
                },
                || {
                    json!({
                        "url": cfg.url,
                        "events": take_n,
                        "node_id": cfg.node_id,
                    })
                },
            );
            true
        }
        Err(e) => {
            *consecutive_failures = consecutive_failures.saturating_add(1);
            let backoff = upstream_retry_backoff(*consecutive_failures);
            *next_retry_at = Some(Instant::now() + backoff);
            telemetry.record_upstream_error(&e, *consecutive_failures);
            let fails = *consecutive_failures;
            emit_log(
                log_format,
                "error",
                "upstream_batch_error",
                || {
                    format!(
                        "[spritz-cloud] ERROR upstream signal upload failed ({take_n} event(s)): {e}; retrying in {}s",
                        backoff.as_secs()
                    )
                },
                || {
                    json!({
                        "url": cfg.url,
                        "events": take_n,
                        "error": e,
                        "retry_secs": backoff.as_secs(),
                        "consecutive_failures": fails,
                    })
                },
            );
            false
        }
    }
}

fn run_uploader(
    rx: Receiver<UpstreamCommand>,
    mut agent: Agent,
    mut cfg: Option<UpstreamConfig>,
    mut log_format: LogFormat,
    telemetry: Arc<CloudTelemetry>,
) {
    let mut pending: VecDeque<IpcEvent> = VecDeque::new();
    let mut last_flush = Instant::now();
    let mut consecutive_failures: u32 = 0;
    let mut next_retry_at: Option<Instant> = None;

    loop {
        match rx.recv_timeout(TICK_SLICE) {
            Ok(UpstreamCommand::Reload {
                agent: new_agent,
                upstream: new_cfg,
                log_format: new_fmt,
            }) => {
                // Flush queued events against the old upstream if it is being disabled/changed
                if let Some(ref old_cfg) = cfg {
                    let unchanged = new_cfg.as_ref().is_some_and(|n| n.url == old_cfg.url);
                    if !unchanged && !pending.is_empty() {
                        let _ = flush_one_batch(
                            &agent,
                            old_cfg,
                            &mut pending,
                            &mut consecutive_failures,
                            &mut next_retry_at,
                            log_format,
                            &telemetry,
                        );
                        pending.clear();
                    }
                }
                agent = new_agent;
                cfg = new_cfg;
                log_format = new_fmt;
                consecutive_failures = 0;
                next_retry_at = None;
                last_flush = Instant::now();
            }
            Ok(UpstreamCommand::Event(event)) => {
                let Some(ref active) = cfg else {
                    continue;
                };
                if !matches_upstream_filter(&event, active) {
                    continue;
                }
                push_bounded(&mut pending, event, &telemetry);

                let retry_ready = next_retry_at.is_none_or(|t| Instant::now() >= t);
                if retry_ready
                    && pending.len() >= active.max_batch_size
                    && flush_one_batch(
                        &agent,
                        active,
                        &mut pending,
                        &mut consecutive_failures,
                        &mut next_retry_at,
                        log_format,
                        &telemetry,
                    )
                {
                    last_flush = Instant::now();
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                let Some(ref active) = cfg else {
                    continue;
                };
                if pending.is_empty() {
                    continue;
                }
                let now = Instant::now();
                let retry_ready = next_retry_at.is_none_or(|t| now >= t);
                let interval_due = now.saturating_duration_since(last_flush)
                    >= active.flush_interval
                    || pending.len() >= active.max_batch_size;
                if retry_ready && interval_due {
                    while !pending.is_empty() {
                        if !flush_one_batch(
                            &agent,
                            active,
                            &mut pending,
                            &mut consecutive_failures,
                            &mut next_retry_at,
                            log_format,
                            &telemetry,
                        ) {
                            break;
                        }
                    }
                    last_flush = Instant::now();
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                // Best-effort final flush on graceful shutdown (single attempt per remaining batch)
                if let Some(ref active) = cfg {
                    while !pending.is_empty() {
                        if !flush_one_batch(
                            &agent,
                            active,
                            &mut pending,
                            &mut consecutive_failures,
                            &mut next_retry_at,
                            log_format,
                            &telemetry,
                        ) {
                            break;
                        }
                    }
                }
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CloudConfig;
    use spritz_proto::ipc::IPC_PROTOCOL_VERSION;

    fn sample_ban(jail: &str, strike: u32) -> IpcEvent {
        IpcEvent::Ban {
            v: IPC_PROTOCOL_VERSION,
            ts_unix: 1_800_000_000,
            jail: jail.into(),
            target: "198.51.100.77".into(),
            family: "ipv4".into(),
            timeout_secs: 3600,
            strike,
            coalesced: false,
        }
    }

    #[test]
    fn filters_events_and_enforces_bounded_buffer_cap() {
        let cfg = UpstreamConfig {
            url: "https://hub.example.invalid/v1/signals".into(),
            node_id: Some("edge-01".into()),
            bearer_token: None,
            events: vec![WebhookEventKind::Ban],
            jails: vec!["sshd".into()],
            min_strike: 2,
            flush_interval: Duration::from_secs(30),
            max_batch_size: 50,
        };
        assert!(!matches_upstream_filter(&sample_ban("sshd", 1), &cfg));
        assert!(!matches_upstream_filter(&sample_ban("nginx", 3), &cfg));
        assert!(matches_upstream_filter(&sample_ban("sshd", 2), &cfg));

        let cloud_cfg = CloudConfig::from_toml_str(
            r#"
[global]
signal_socket = "/tmp/s.sock"
[upstream]
url = "https://hub.example.invalid/v1/signals"
"#,
        )
        .unwrap();
        let tel = CloudTelemetry::new("2.1.0", &cloud_cfg);
        let mut pending = VecDeque::new();
        for _ in 0..(UPSTREAM_MAX_PENDING_EVENTS + 5) {
            push_bounded(&mut pending, sample_ban("sshd", 2), &tel);
        }
        assert_eq!(pending.len(), UPSTREAM_MAX_PENDING_EVENTS);
        assert_eq!(tel.snapshot().upstream.unwrap().events_dropped_total, 5);
    }

    #[test]
    fn production_agent_blocks_ssrf_and_plain_http_upstream() {
        let agent = crate::sync::build_agent(Duration::from_secs(3), None).unwrap();
        for (url, expected) in [
            ("http://hub.example.invalid/v1/signals", "plain http://"),
            ("https://127.0.0.1:8443/v1/signals", "blocked address"),
            (
                "https://169.254.169.254/latest/meta-data/",
                "blocked address",
            ),
        ] {
            let cfg = UpstreamConfig {
                url: url.into(),
                node_id: Some("edge-01".into()),
                bearer_token: None,
                events: vec![WebhookEventKind::Ban],
                jails: Vec::new(),
                min_strike: 1,
                flush_interval: Duration::from_secs(30),
                max_batch_size: 50,
            };
            let err = send_signal_batch(&agent, &cfg, vec![sample_ban("sshd", 1)]).unwrap_err();
            assert!(
                err.contains(expected),
                "expected '{expected}' for {url}, got: {err}"
            );
        }
    }
}
