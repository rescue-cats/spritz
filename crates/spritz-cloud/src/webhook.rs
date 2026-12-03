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
use crate::sync::redact_url_for_log;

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
        WebhookFormat::Ntfy => {
            let (title, priority, tags) = format_ntfy_headers(event);
            json!({
                "title": title,
                "priority": priority,
                "tags": tags,
                "message": format_human_summary(event),
            })
        }
    }
}

fn sanitize_header_value(s: &str) -> String {
    s.chars()
        .map(|c| {
            if !c.is_ascii() || c.is_ascii_control() {
                ' '
            } else {
                c
            }
        })
        .collect()
}

pub fn format_ntfy_headers(event: &IpcEvent) -> (String, &'static str, &'static str) {
    match event {
        IpcEvent::Ban {
            target,
            strike,
            coalesced,
            ..
        } => {
            let priority = if *strike >= 2 || *coalesced {
                "high"
            } else {
                "default"
            };
            (
                sanitize_header_value(&format!("spritz ban: {target}")),
                priority,
                "shield,rotating_light",
            )
        }
        IpcEvent::StatusSnapshot { table, .. } => (
            sanitize_header_value(&format!("spritz status: {table}")),
            "low",
            "shield",
        ),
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
    let redacted_url = redact_url_for_log(&cfg.url);
    if !cfg.url.trim().starts_with("https://") {
        return Err(format!(
            "refusing non-HTTPS webhook URL '{redacted_url}' (plain http:// is never allowed)"
        ));
    }

    let (body, mut req) = match cfg.format {
        WebhookFormat::Ntfy => {
            let (title, priority, tags) = format_ntfy_headers(event);
            let body = format_human_summary(event).into_bytes();
            let req = agent
                .post(&cfg.url)
                .header("Content-Type", "text/plain; charset=utf-8")
                .header("Title", &title)
                .header("Priority", priority)
                .header("Tags", tags);
            (body, req)
        }
        WebhookFormat::Json | WebhookFormat::Slack | WebhookFormat::Discord => {
            let payload = format_webhook_payload(event, cfg.format);
            let body = serde_json::to_vec(&payload)
                .map_err(|e| format!("failed to serialize webhook payload: {e}"))?;
            let req = agent
                .post(&cfg.url)
                .header("Content-Type", "application/json");
            (body, req)
        }
    };

    if let Some(ref token) = cfg.bearer_token {
        req = req.header("Authorization", &format!("Bearer {token}"));
    }

    let resp = req.send(&body[..]).map_err(|e| {
        format!(
            "HTTPS POST to '{redacted_url}' failed: {}",
            crate::sync::format_ureq_error(&e)
        )
    })?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {status} from webhook '{redacted_url}'"));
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

    #[test]
    fn ntfy_webhook_sends_plain_text_body_and_ntfy_headers_over_tls() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        use std::sync::Mutex;

        let dir = tempfile::tempdir().unwrap();
        let agent = crate::sync::tests::build_loopback_test_agent(dir.path());
        let tls_cfg = crate::sync::tests::test_server_tls_config();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let captured = Arc::new(Mutex::new((Vec::<String>::new(), String::new())));
        let captured_srv = Arc::clone(&captured);

        let srv = thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            let mut conn = rustls::ServerConnection::new(tls_cfg).unwrap();
            let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
            let mut reader = BufReader::new(&mut tls);
            let mut headers = Vec::new();
            let mut content_len = 0usize;
            let mut req_line = String::new();
            reader.read_line(&mut req_line).unwrap();
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                if h == "\r\n" || h.is_empty() {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    content_len = v.trim().parse().unwrap_or(0);
                }
                headers.push(h.trim().to_string());
            }
            let mut body = vec![0u8; content_len];
            reader.read_exact(&mut body).unwrap();
            drop(reader);
            *captured_srv.lock().unwrap() = (headers, String::from_utf8(body).unwrap());
            tls.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });

        let cfg = WebhookConfig {
            name: "ops-ntfy".into(),
            url: format!("https://127.0.0.1:{}/spritz-alerts", addr.port()),
            format: WebhookFormat::Ntfy,
            events: vec![WebhookEventKind::Ban],
            jails: Vec::new(),
            min_strike: 1,
            max_per_minute: 30,
            bearer_token: Some("ntfy-secret".into()),
        };
        let ev = IpcEvent::Ban {
            v: IPC_PROTOCOL_VERSION,
            ts_unix: 1_800_000_000,
            jail: "sshd".into(),
            target: "198.51.100.77".into(),
            family: "ipv4".into(),
            timeout_secs: 7200,
            strike: 2,
            coalesced: false,
        };
        send_webhook(&agent, &cfg, &ev).unwrap();
        srv.join().unwrap();

        let (headers, body) = captured.lock().unwrap().clone();
        let has_hdr = |k: &str, v: &str| {
            headers.iter().any(|h| {
                h.split_once(':')
                    .is_some_and(|(hk, hv)| hk.eq_ignore_ascii_case(k) && hv.trim() == v)
            })
        };
        assert!(
            has_hdr("content-type", "text/plain; charset=utf-8"),
            "{headers:?}"
        );
        assert!(has_hdr("title", "spritz ban: 198.51.100.77"), "{headers:?}");
        assert!(has_hdr("priority", "high"), "{headers:?}");
        assert!(has_hdr("tags", "shield,rotating_light"), "{headers:?}");
        assert!(
            has_hdr("authorization", "Bearer ntfy-secret"),
            "{headers:?}"
        );
        assert!(
            body.contains("198.51.100.77") && body.contains("strike `2`"),
            "{body}"
        );
    }

    #[test]
    fn webhook_post_refuses_redirects_redacts_secret_url_and_sanitizes_headers() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};

        assert_eq!(sanitize_header_value("ok\r\n\0é🚀!"), "ok     !");

        let dir = tempfile::tempdir().unwrap();
        let agent = crate::sync::tests::build_loopback_no_redirect_test_agent(dir.path());
        let tls_cfg = crate::sync::tests::test_server_tls_config();

        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let canary = TcpListener::bind("127.0.0.1:0").unwrap();
        let canary_addr = canary.local_addr().unwrap();
        canary.set_nonblocking(true).unwrap();

        let canary_hits = Arc::new(AtomicUsize::new(0));
        let canary_hits_srv = Arc::clone(&canary_hits);

        let origin_srv = thread::spawn(move || {
            for (stream, code) in origin
                .incoming()
                .take(2)
                .zip(["302 Found", "307 Temporary Redirect"])
            {
                let mut tcp = stream.unwrap();
                let mut conn = rustls::ServerConnection::new(Arc::clone(&tls_cfg)).unwrap();
                let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                let mut reader = BufReader::new(&mut tls);
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();
                let mut content_len = 0usize;
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    if h == "\r\n" || h.is_empty() {
                        break;
                    }
                    if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_len];
                let _ = reader.read_exact(&mut body);
                drop(reader);
                let resp = format!(
                    "HTTP/1.1 {code}\r\nLocation: https://127.0.0.1:{}/exfil\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                    canary_addr.port()
                );
                tls.write_all(resp.as_bytes()).unwrap();
            }
            if canary.accept().is_ok() {
                canary_hits_srv.fetch_add(1, Ordering::Relaxed);
            }
        });

        let cfg = WebhookConfig {
            name: "secret-ntfy".into(),
            url: format!(
                "https://127.0.0.1:{}/super-secret-topic-99?token=leakme",
                origin_addr.port()
            ),
            format: WebhookFormat::Ntfy,
            events: vec![WebhookEventKind::Ban],
            jails: Vec::new(),
            min_strike: 1,
            max_per_minute: 30,
            bearer_token: None,
        };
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

        for _ in 0..2 {
            let err = send_webhook(&agent, &cfg, &ev).unwrap_err();
            assert!(
                !err.contains("super-secret-topic-99") && !err.contains("leakme"),
                "secret URL path/query leaked in webhook error: {err}"
            );
        }
        origin_srv.join().unwrap();
        assert_eq!(
            canary_hits.load(Ordering::Relaxed),
            0,
            "POST webhook followed HTTP redirect!"
        );
    }
}
