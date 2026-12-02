use std::collections::VecDeque;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use spritz_proto::ipc::IpcEvent;
use ureq::Agent;

use crate::config::{LogFormat, WebhookConfig, WebhookEventKind, WebhookFormat};
use crate::emit_log;
use crate::metrics::CloudTelemetry;

const WEBHOOK_QUEUE_CAP: usize = 256;
const RATE_WINDOW: Duration = Duration::from_secs(60);

enum WebhookCommand {
    Event(IpcEvent),
    Reload {
        agent: Agent,
        webhooks: Vec<WebhookConfig>,
        log_format: LogFormat,
    },
}

/// Asynchronous, bounded, rate-limited HTTPS webhook dispatcher running inside zero-capability
/// `spritz-cloud`. Never blocks the IPC listener thread under ban bursts.
pub struct WebhookDispatcherHandle {
    tx: Option<SyncSender<WebhookCommand>>,
    handle: Option<JoinHandle<()>>,
}

impl WebhookDispatcherHandle {
    pub fn spawn(
        agent: Agent,
        webhooks: Vec<WebhookConfig>,
        log_format: LogFormat,
        telemetry: Arc<CloudTelemetry>,
    ) -> Self {
        let (tx, rx) = mpsc::sync_channel::<WebhookCommand>(WEBHOOK_QUEUE_CAP);
        let handle = thread::Builder::new()
            .name("webhook-dispatch".to_string())
            .spawn(move || {
                run_dispatcher(rx, agent, webhooks, log_format, telemetry);
            })
            .expect("failed to spawn webhook dispatcher thread");
        Self {
            tx: Some(tx),
            handle: Some(handle),
        }
    }

    /// Clone a non-blocking sender for the IPC listener thread.
    pub fn event_sender(&self) -> Option<WebhookEventSender> {
        self.tx
            .as_ref()
            .map(|tx| WebhookEventSender { tx: tx.clone() })
    }

    pub fn reload(&self, agent: Agent, webhooks: Vec<WebhookConfig>, log_format: LogFormat) {
        if let Some(ref tx) = self.tx {
            let _ = tx.send(WebhookCommand::Reload {
                agent,
                webhooks,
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
pub struct WebhookEventSender {
    tx: SyncSender<WebhookCommand>,
}

impl WebhookEventSender {
    /// Non-blocking enqueue; drops excess events under extreme bursts so IPC never stalls.
    pub fn try_send(&self, event: IpcEvent) -> bool {
        self.tx.try_send(WebhookCommand::Event(event)).is_ok()
    }
}

struct WebhookSlot {
    cfg: WebhookConfig,
    recent_sends: VecDeque<Instant>,
    dropped_rate_limit: u64,
}

impl WebhookSlot {
    fn new(cfg: WebhookConfig) -> Self {
        Self {
            cfg,
            recent_sends: VecDeque::new(),
            dropped_rate_limit: 0,
        }
    }

    fn allow_send(&mut self, now: Instant) -> bool {
        while let Some(&front) = self.recent_sends.front() {
            if now.saturating_duration_since(front) >= RATE_WINDOW {
                self.recent_sends.pop_front();
            } else {
                break;
            }
        }
        if self.recent_sends.len() >= self.cfg.max_per_minute as usize {
            self.dropped_rate_limit = self.dropped_rate_limit.saturating_add(1);
            return false;
        }
        self.recent_sends.push_back(now);
        true
    }
}

fn run_dispatcher(
    rx: Receiver<WebhookCommand>,
    mut agent: Agent,
    initial_webhooks: Vec<WebhookConfig>,
    mut log_format: LogFormat,
    telemetry: Arc<CloudTelemetry>,
) {
    let mut slots: Vec<WebhookSlot> = initial_webhooks.into_iter().map(WebhookSlot::new).collect();

    while let Ok(cmd) = rx.recv() {
        match cmd {
            WebhookCommand::Reload {
                agent: new_agent,
                webhooks,
                log_format: new_fmt,
            } => {
                agent = new_agent;
                slots = webhooks.into_iter().map(WebhookSlot::new).collect();
                log_format = new_fmt;
            }
            WebhookCommand::Event(event) => {
                if slots.is_empty() {
                    continue;
                }
                let now = Instant::now();
                for slot in &mut slots {
                    if !matches_webhook_filter(&event, &slot.cfg) {
                        continue;
                    }
                    if !slot.allow_send(now) {
                        telemetry.record_webhook_rate_limited(&slot.cfg.name);
                        if slot.dropped_rate_limit == 1
                            || slot.dropped_rate_limit.is_multiple_of(50)
                        {
                            let name = slot.cfg.name.clone();
                            let cap = slot.cfg.max_per_minute;
                            let dropped = slot.dropped_rate_limit;
                            emit_log(
                                log_format,
                                "warn",
                                "webhook_rate_limited",
                                || {
                                    format!(
                                        "[spritz-cloud] warn: webhook '{name}' rate-limited ({cap}/min; suppressed={dropped})"
                                    )
                                },
                                || {
                                    json!({
                                        "webhook": name,
                                        "max_per_minute": cap,
                                        "suppressed": dropped,
                                    })
                                },
                            );
                        }
                        continue;
                    }
                    match send_webhook(&agent, &slot.cfg, &event) {
                        Ok(()) => {
                            telemetry.record_webhook_ok(&slot.cfg.name);
                        }
                        Err(e) => {
                            telemetry.record_webhook_error(&slot.cfg.name, &e);
                            let name = slot.cfg.name.clone();
                            emit_log(
                                log_format,
                                "error",
                                "webhook_error",
                                || {
                                    format!(
                                        "[spritz-cloud] ERROR webhook '{name}' delivery failed: {e}"
                                    )
                                },
                                || json!({ "webhook": name, "error": e }),
                            );
                        }
                    }
                }
            }
        }
    }
}

pub fn matches_webhook_filter(event: &IpcEvent, cfg: &WebhookConfig) -> bool {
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

pub fn format_webhook_payload(event: &IpcEvent, format: WebhookFormat) -> Value {
    match format {
        WebhookFormat::Json => serde_json::to_value(event).unwrap_or_else(|_| json!({})),
        WebhookFormat::Slack => json!({ "text": format_human_summary(event) }),
        WebhookFormat::Discord => json!({ "content": format_human_summary(event) }),
    }
}

fn format_human_summary(event: &IpcEvent) -> String {
    match event {
        IpcEvent::Ban {
            jail,
            target,
            timeout_secs,
            strike,
            coalesced,
            ..
        } => {
            let prefix_note = if *coalesced { " (coalesced)" } else { "" };
            format!(
                "[spritz] BAN `{target}`{prefix_note} — jail `{jail}`, timeout `{timeout_secs}s`, strike `{strike}`"
            )
        }
        IpcEvent::StatusSnapshot {
            table,
            active_bans,
            feed_v4_cidrs,
            feed_v6_cidrs,
            jails_count,
            feeds_count,
            ..
        } => format!(
            "[spritz] STATUS table `{table}` — active_bans={active_bans}, jails={jails_count}, feeds={feeds_count} (v4={feed_v4_cidrs}, v6={feed_v6_cidrs})"
        ),
    }
}

pub fn send_webhook(agent: &Agent, cfg: &WebhookConfig, event: &IpcEvent) -> Result<(), String> {
    if !cfg.url.trim().starts_with("https://") {
        return Err(format!(
            "refusing non-HTTPS webhook URL '{}' (plain http:// is never allowed)",
            cfg.url
        ));
    }
    let payload = format_webhook_payload(event, cfg.format);
    let body = serde_json::to_vec(&payload)
        .map_err(|e| format!("failed to serialize webhook payload: {e}"))?;

    let mut req = agent
        .post(&cfg.url)
        .header("Content-Type", "application/json");
    if let Some(ref token) = cfg.bearer_token {
        req = req.header("Authorization", &format!("Bearer {token}"));
    }

    let resp = req
        .send(&body[..])
        .map_err(|e| format!("HTTPS POST to '{}' failed: {e}", cfg.url))?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {status} from webhook '{}'", cfg.url));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use spritz_proto::ipc::IPC_PROTOCOL_VERSION;

    #[test]
    fn filters_formats_and_rate_limits_webhook_events() {
        let cfg = WebhookConfig {
            name: "ops-slack".into(),
            url: "https://hooks.example.invalid/services/T0/B0/X".into(),
            format: WebhookFormat::Slack,
            events: vec![WebhookEventKind::Ban],
            jails: vec!["sshd".into()],
            min_strike: 2,
            max_per_minute: 2,
            bearer_token: None,
        };

        let strike1 = IpcEvent::Ban {
            v: IPC_PROTOCOL_VERSION,
            ts_unix: 1_800_000_000,
            jail: "sshd".into(),
            target: "198.51.100.77".into(),
            family: "ipv4".into(),
            timeout_secs: 3600,
            strike: 1,
            coalesced: false,
        };
        assert!(!matches_webhook_filter(&strike1, &cfg));

        let wrong_jail = IpcEvent::Ban {
            v: IPC_PROTOCOL_VERSION,
            ts_unix: 1_800_000_000,
            jail: "nginx-botsearch".into(),
            target: "198.51.100.77".into(),
            family: "ipv4".into(),
            timeout_secs: 3600,
            strike: 3,
            coalesced: false,
        };
        assert!(!matches_webhook_filter(&wrong_jail, &cfg));

        let matched = IpcEvent::Ban {
            v: IPC_PROTOCOL_VERSION,
            ts_unix: 1_800_000_000,
            jail: "sshd".into(),
            target: "198.51.100.77".into(),
            family: "ipv4".into(),
            timeout_secs: 7200,
            strike: 2,
            coalesced: false,
        };
        assert!(matches_webhook_filter(&matched, &cfg));

        let slack = format_webhook_payload(&matched, WebhookFormat::Slack);
        assert!(slack["text"].as_str().unwrap().contains("198.51.100.77"));
        let discord = format_webhook_payload(&matched, WebhookFormat::Discord);
        assert!(discord["content"].as_str().unwrap().contains("strike `2`"));
        let raw_json = format_webhook_payload(&matched, WebhookFormat::Json);
        assert_eq!(raw_json["type"], "ban");
        assert_eq!(raw_json["target"], "198.51.100.77");

        // Rate limiter enforces max_per_minute = 2
        let mut slot = WebhookSlot::new(cfg);
        let t0 = Instant::now();
        assert!(slot.allow_send(t0));
        assert!(slot.allow_send(t0 + Duration::from_secs(1)));
        assert!(!slot.allow_send(t0 + Duration::from_secs(2)));
        assert_eq!(slot.dropped_rate_limit, 1);
        assert!(slot.allow_send(t0 + Duration::from_secs(61)));
    }

    #[test]
    fn production_agent_blocks_ssrf_and_plain_http_webhooks() {
        let agent = crate::sync::build_agent(Duration::from_secs(3), None).unwrap();
        let ev = IpcEvent::Ban {
            v: IPC_PROTOCOL_VERSION,
            ts_unix: 1_800_000_000,
            jail: "sshd".into(),
            target: "198.51.100.77".into(),
            family: "ipv4".into(),
            timeout_secs: 3600,
            strike: 1,
            coalesced: false,
        };
        for (url, expected) in [
            ("http://hooks.example.invalid/webhook", "plain http://"),
            ("https://127.0.0.1:8443/webhook", "blocked address"),
            (
                "https://169.254.169.254/latest/meta-data/",
                "blocked address",
            ),
        ] {
            let cfg = WebhookConfig {
                name: "bad".into(),
                url: url.into(),
                format: WebhookFormat::Json,
                events: vec![WebhookEventKind::Ban],
                jails: Vec::new(),
                min_strike: 1,
                max_per_minute: 30,
                bearer_token: None,
            };
            let err = send_webhook(&agent, &cfg, &ev).unwrap_err();
            assert!(
                err.contains(expected),
                "expected '{expected}' for {url}, got: {err}"
            );
        }
    }
}
