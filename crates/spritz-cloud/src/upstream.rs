use std::collections::VecDeque;
use std::io::Read as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use flate2::{write::GzEncoder, Compression};
use serde::Serialize;
use serde_json::json;
use spritz_proto::ipc::{
    validate_ipc_event, validate_node_id, IpcEvent, MAX_SIGNAL_BATCH_EVENTS, SIGNAL_BATCH_VERSION,
};
use ureq::Agent;

use crate::config::{matches_event_filter, LogFormat, UpstreamCompression, UpstreamConfig};
use crate::emit_log;
use crate::metrics::CloudTelemetry;
use crate::sync::redact_url_for_log;

const UPSTREAM_QUEUE_CAP: usize = 512;
const UPSTREAM_MAX_PENDING_EVENTS: usize = 2048;
const UPSTREAM_BASE_RETRY_SECS: u64 = 5;
const UPSTREAM_MAX_RETRY_SECS: u64 = 300;
const MIN_RETRY_AFTER_SECS: u64 = 1;
const MAX_RETRY_AFTER_SECS: u64 = 3600;
const MAX_DRAIN_RESPONSE_BYTES: u64 = 4096;

static BATCH_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamSendError {
    /// Permanent payload rejection (HTTP 400 / 413 / 422): drop this batch so it cannot wedge the queue.
    Rejected { status: u16, message: String },
    /// Rate-limited or service unavailable (HTTP 429 / 503) with optional capped Retry-After delay.
    RetryAfter {
        status: u16,
        delay: Option<Duration>,
        message: String,
    },
    /// Authentication/authorization failure (HTTP 401 / 403): retain batch and retry on backoff so
    /// SIGHUP token rotation recovers without losing queued signals.
    Auth { status: u16, message: String },
    /// Transient transport or 5xx error.
    Transient(String),
}

impl UpstreamSendError {
    pub fn message(&self) -> &str {
        match self {
            UpstreamSendError::Rejected { message, .. }
            | UpstreamSendError::RetryAfter { message, .. }
            | UpstreamSendError::Auth { message, .. }
            | UpstreamSendError::Transient(message) => message,
        }
    }
}

struct InFlightBatch {
    events: Vec<IpcEvent>,
    idempotency_key: String,
}

#[derive(Default)]
struct UploaderQueue {
    pending: VecDeque<IpcEvent>,
    in_flight: Option<InFlightBatch>,
    consecutive_failures: u32,
    next_retry_at: Option<Instant>,
}

impl UploaderQueue {
    fn has_work(&self) -> bool {
        self.in_flight.is_some() || !self.pending.is_empty()
    }

    fn queued_events(&self) -> usize {
        self.pending.len() + self.in_flight.as_ref().map_or(0, |b| b.events.len())
    }

    fn retry_ready(&self, now: Instant) -> bool {
        self.next_retry_at.is_none_or(|t| now >= t)
    }

    fn reset_backoff(&mut self) {
        self.consecutive_failures = 0;
        self.next_retry_at = None;
    }

    fn clear_all(&mut self) -> usize {
        let discarded = self.queued_events();
        self.in_flight = None;
        self.pending.clear();
        discarded
    }

    fn flush_one_batch(
        &mut self,
        agent: &Agent,
        cfg: &UpstreamConfig,
        log_format: LogFormat,
        telemetry: Option<&CloudTelemetry>,
    ) -> bool {
        if self.in_flight.is_none() {
            if self.pending.is_empty() {
                return true;
            }
            let take_n = self.pending.len().min(cfg.max_batch_size);
            let mut events = Vec::with_capacity(take_n);
            for _ in 0..take_n {
                if let Some(ev) = self.pending.pop_front() {
                    events.push(ev);
                }
            }
            self.in_flight = Some(InFlightBatch {
                events,
                idempotency_key: generate_idempotency_key(),
            });
        }

        let Some(current) = self.in_flight.as_ref() else {
            return true;
        };
        let take_n = current.events.len();
        let idem_key = current.idempotency_key.clone();
        let redacted_url = redact_url_for_log(&cfg.url);

        match send_signal_batch(agent, cfg, &current.events, &idem_key) {
            Ok(()) => {
                self.in_flight = None;
                self.reset_backoff();
                if let Some(tel) = telemetry {
                    tel.record_upstream_ok(take_n);
                }
                emit_log(
                    log_format,
                    "info",
                    "upstream_batch_sent",
                    || {
                        format!(
                            "[spritz-cloud] uploaded upstream signal batch ({take_n} event(s)) -> '{redacted_url}'"
                        )
                    },
                    || {
                        json!({
                            "url": redacted_url,
                            "events": take_n,
                            "node_id": cfg.node_id,
                            "idempotency_key": idem_key,
                        })
                    },
                );
                true
            }
            Err(UpstreamSendError::Rejected { status, message }) => {
                self.in_flight = None;
                self.reset_backoff();
                if let Some(tel) = telemetry {
                    tel.record_upstream_rejected(take_n, &message);
                }
                emit_log(
                    log_format,
                    "warn",
                    "upstream_batch_rejected",
                    || {
                        format!(
                            "[spritz-cloud] warn: dropping permanently rejected upstream batch ({take_n} event(s), HTTP {status}): {message}"
                        )
                    },
                    || {
                        json!({
                            "url": redacted_url,
                            "events": take_n,
                            "status": status,
                            "error": message,
                            "idempotency_key": idem_key,
                        })
                    },
                );
                // Return true so the caller immediately continues draining subsequent valid batches.
                true
            }
            Err(err) => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                let backoff = match &err {
                    UpstreamSendError::RetryAfter {
                        delay: Some(server_delay),
                        ..
                    } => *server_delay,
                    _ => upstream_retry_backoff(self.consecutive_failures),
                };
                self.next_retry_at = Some(Instant::now() + backoff);
                let msg = err.message().to_string();
                if let Some(tel) = telemetry {
                    tel.record_upstream_error(&msg, self.consecutive_failures);
                }
                let fails = self.consecutive_failures;
                emit_log(
                    log_format,
                    "error",
                    "upstream_batch_error",
                    || {
                        format!(
                            "[spritz-cloud] ERROR upstream signal upload failed ({take_n} event(s)): {msg}; retrying in {}s",
                            backoff.as_secs()
                        )
                    },
                    || {
                        json!({
                            "url": redacted_url,
                            "events": take_n,
                            "error": msg,
                            "retry_secs": backoff.as_secs(),
                            "consecutive_failures": fails,
                            "idempotency_key": idem_key,
                        })
                    },
                );
                false
            }
        }
    }
}

enum UpstreamCommand {
    Event(IpcEvent),
    Wake,
}

struct UpstreamReload {
    agent: Agent,
    upstream: Option<UpstreamConfig>,
    log_format: LogFormat,
}

/// Asynchronous, bounded, batched HTTPS signal uploader running inside zero-capability
/// `spritz-cloud`. Collects validated `IpcEvent`s from `signal_socket`, batches them by
/// `max_batch_size` / `flush_interval`, and posts `SignalBatch` JSON over strict HTTPS+SSRF-safe
/// transport with bounded memory and exponential retry backoff.
pub struct UpstreamUploaderHandle {
    tx: Option<SyncSender<UpstreamCommand>>,
    reload_slot: Arc<Mutex<Option<UpstreamReload>>>,
    stop: Arc<AtomicBool>,
    active: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl UpstreamUploaderHandle {
    pub fn spawn(
        agent: Agent,
        upstream: Option<UpstreamConfig>,
        log_format: LogFormat,
        telemetry: Arc<CloudTelemetry>,
    ) -> Result<Self, String> {
        let (tx, rx) = mpsc::sync_channel::<UpstreamCommand>(UPSTREAM_QUEUE_CAP);
        let reload_slot: Arc<Mutex<Option<UpstreamReload>>> = Arc::new(Mutex::new(None));
        let stop = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicBool::new(upstream.is_some()));
        let reload_thread = Arc::clone(&reload_slot);
        let stop_thread = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("upstream-upload".to_string())
            .spawn(move || {
                run_uploader(
                    rx,
                    reload_thread,
                    stop_thread,
                    agent,
                    upstream,
                    log_format,
                    telemetry,
                );
            })
            .map_err(|e| format!("failed to spawn upstream uploader thread: {e}"))?;
        Ok(Self {
            tx: Some(tx),
            reload_slot,
            stop,
            active,
            handle: Some(handle),
        })
    }

    /// Clone a non-blocking sender for the IPC listener thread.
    pub fn event_sender(&self) -> Option<UpstreamEventSender> {
        self.tx.as_ref().map(|tx| UpstreamEventSender {
            tx: tx.clone(),
            active: Arc::clone(&self.active),
        })
    }

    /// Non-blocking reload: swaps config via an out-of-band slot so SIGHUP never stalls behind
    /// a full event queue when the upstream collector is slow or unreachable.
    pub fn reload(&self, agent: Agent, upstream: Option<UpstreamConfig>, log_format: LogFormat) {
        self.active.store(upstream.is_some(), Ordering::Release);
        {
            let mut slot = self.reload_slot.lock().unwrap_or_else(|e| e.into_inner());
            *slot = Some(UpstreamReload {
                agent,
                upstream,
                log_format,
            });
        }
        if let Some(ref tx) = self.tx {
            let _ = tx.try_send(UpstreamCommand::Wake);
        }
    }

    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::Release);
        self.active.store(false, Ordering::Release);
        drop(self.tx.take());
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[derive(Clone)]
pub struct UpstreamEventSender {
    tx: SyncSender<UpstreamCommand>,
    active: Arc<AtomicBool>,
}

impl UpstreamEventSender {
    #[inline]
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    /// Non-blocking enqueue; drops excess events under extreme bursts so IPC never stalls.
    pub fn try_send(&self, event: IpcEvent) -> bool {
        self.tx.try_send(UpstreamCommand::Event(event)).is_ok()
    }
}

pub fn matches_upstream_filter(event: &IpcEvent, cfg: &UpstreamConfig) -> bool {
    matches_event_filter(event, &cfg.events, &cfg.jails, cfg.min_strike)
}

pub fn generate_idempotency_key() -> String {
    let mut bytes = [0u8; 16];
    let mut filled = false;
    #[cfg(unix)]
    {
        use std::io::Read as _;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(&mut bytes).is_ok() {
                filled = true;
            }
        }
    }
    if !filled {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = BATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = u64::from(std::process::id());
        let hi = (nanos as u64) ^ pid.rotate_left(17);
        let lo = ((nanos >> 64) as u64) ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        bytes[..8].copy_from_slice(&hi.to_be_bytes());
        bytes[8..].copy_from_slice(&lo.to_be_bytes());
    }
    spritz_proto::feed::encode_hex(&bytes)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = m as u64;
    let d = d as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// Parse an HTTP `Retry-After` header (delta-seconds or RFC 7231 IMF-fixdate) and clamp it to
/// `MIN_RETRY_AFTER_SECS..=MAX_RETRY_AFTER_SECS` so an upstream cannot stall the uploader forever.
pub fn parse_retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(Duration::from_secs(
            secs.clamp(MIN_RETRY_AFTER_SECS, MAX_RETRY_AFTER_SECS),
        ));
    }

    // IMF-fixdate: "Wed, 02 Dec 2026 18:10:00 GMT"
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() != 6 || parts[5] != "GMT" {
        return None;
    }
    let day: u32 = parts[1].parse().ok()?;
    let month: u32 = match parts[2] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[3].parse().ok()?;
    if !(1970..=9999).contains(&year) || !(1..=31).contains(&day) {
        return None;
    }
    let hms: Vec<&str> = parts[4].split(':').collect();
    if hms.len() != 3 {
        return None;
    }
    let hour: u64 = hms[0].parse().ok()?;
    let min: u64 = hms[1].parse().ok()?;
    let sec: u64 = hms[2].parse().ok()?;
    if hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    let target_unix = (days as u64)
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + min * 60 + sec)?;
    let now_unix = now.duration_since(UNIX_EPOCH).ok()?.as_secs();
    let delta = target_unix.saturating_sub(now_unix);
    Some(Duration::from_secs(
        delta.clamp(MIN_RETRY_AFTER_SECS, MAX_RETRY_AFTER_SECS),
    ))
}

pub fn send_signal_batch(
    agent: &Agent,
    cfg: &UpstreamConfig,
    events: &[IpcEvent],
    idempotency_key: &str,
) -> Result<(), UpstreamSendError> {
    let redacted_url = redact_url_for_log(&cfg.url);
    if !cfg.url.trim().starts_with("https://") {
        return Err(UpstreamSendError::Transient(format!(
            "refusing non-HTTPS upstream URL '{redacted_url}' (plain http:// is never allowed)"
        )));
    }
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    #[derive(Serialize)]
    struct SignalBatchRef<'a> {
        v: u8,
        sent_at_unix: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        node_id: Option<&'a str>,
        events: &'a [IpcEvent],
    }

    if let Some(ref nid) = cfg.node_id {
        validate_node_id(nid).map_err(|e| UpstreamSendError::Rejected {
            status: 0,
            message: format!("local signal batch validation failed: {e}"),
        })?;
    }
    if events.is_empty() || events.len() > MAX_SIGNAL_BATCH_EVENTS {
        return Err(UpstreamSendError::Rejected {
            status: 0,
            message: format!(
                "local signal batch validation failed: batch size {} must be in 1..={MAX_SIGNAL_BATCH_EVENTS}",
                events.len()
            ),
        });
    }
    for ev in events {
        validate_ipc_event(ev).map_err(|e| UpstreamSendError::Rejected {
            status: 0,
            message: format!("local signal batch validation failed: {e}"),
        })?;
    }

    let batch_ref = SignalBatchRef {
        v: SIGNAL_BATCH_VERSION,
        sent_at_unix: now_unix,
        node_id: cfg.node_id.as_deref(),
        events,
    };

    let (body, content_encoding) = match cfg.compress {
        UpstreamCompression::None => {
            let raw_json = serde_json::to_vec(&batch_ref).map_err(|e| {
                UpstreamSendError::Transient(format!(
                    "failed to serialize upstream signal batch: {e}"
                ))
            })?;
            (raw_json, None)
        }
        UpstreamCompression::Gzip => {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            serde_json::to_writer(&mut encoder, &batch_ref).map_err(|e| {
                UpstreamSendError::Transient(format!(
                    "failed to serialize/gzip upstream signal batch: {e}"
                ))
            })?;
            let gz = encoder.finish().map_err(|e| {
                UpstreamSendError::Transient(format!("failed to finish gzip stream: {e}"))
            })?;
            (gz, Some("gzip"))
        }
    };

    let mut req = agent
        .post(&cfg.url)
        .header("Content-Type", "application/json")
        .header("Idempotency-Key", idempotency_key);
    if let Some(enc) = content_encoding {
        req = req.header("Content-Encoding", enc);
    }
    if let Some(ref token) = cfg.bearer_token {
        req = req.header("Authorization", &format!("Bearer {token}"));
    }

    let resp = req.send(&body[..]).map_err(|e| {
        UpstreamSendError::Transient(format!(
            "HTTPS POST to upstream '{redacted_url}' failed: {}",
            crate::sync::format_ureq_error(&e)
        ))
    })?;
    let status = resp.status().as_u16();
    let retry_after_delay = if matches!(status, 429 | 503) {
        resp.headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| parse_retry_after(s, SystemTime::now()))
    } else {
        None
    };
    // Drain short response bodies to EOF so `ureq` returns the TLS connection to its keep-alive pool.
    let _ = std::io::copy(
        &mut resp
            .into_body()
            .into_reader()
            .take(MAX_DRAIN_RESPONSE_BYTES),
        &mut std::io::sink(),
    );
    if (200..300).contains(&status) {
        return Ok(());
    }
    let message = format!("HTTP {status} from upstream '{redacted_url}'");
    match status {
        400 | 413 | 422 => Err(UpstreamSendError::Rejected { status, message }),
        401 | 403 => Err(UpstreamSendError::Auth { status, message }),
        429 | 503 => Err(UpstreamSendError::RetryAfter {
            status,
            delay: retry_after_delay,
            message,
        }),
        _ => Err(UpstreamSendError::Transient(message)),
    }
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

fn apply_pending_upstream_reload(
    reload_slot: &Mutex<Option<UpstreamReload>>,
    agent: &mut Agent,
    cfg: &mut Option<UpstreamConfig>,
    log_format: &mut LogFormat,
    queue: &mut UploaderQueue,
    last_flush: &mut Instant,
) {
    let pending = reload_slot.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(r) = pending {
        if let Some(ref old_cfg) = cfg {
            let unchanged = r.upstream.as_ref().is_some_and(|n| n.url == old_cfg.url);
            if !unchanged && queue.has_work() {
                // Telemetry has already been reset for the replacement upstream (or disabled),
                // so flush one final batch to `old_cfg` without polluting the new upstream's metrics.
                let _ = queue.flush_one_batch(agent, old_cfg, *log_format, None);
                let discarded = queue.clear_all();
                if discarded > 0 {
                    let old_url = redact_url_for_log(&old_cfg.url);
                    emit_log(
                        *log_format,
                        "warn",
                        "upstream_reload_discarded",
                        || {
                            format!(
                                "[spritz-cloud] warn: discarded {discarded} queued upstream event(s) for '{old_url}' on SIGHUP reload"
                            )
                        },
                        || json!({ "url": old_url, "discarded_events": discarded }),
                    );
                }
            }
        }
        *agent = r.agent;
        *cfg = r.upstream;
        *log_format = r.log_format;
        // Reset backoff on reload (e.g. SIGHUP token rotation retries immediately while
        // preserving any in_flight batch & its Idempotency-Key).
        queue.reset_backoff();
        *last_flush = Instant::now();
    }
}

fn next_flush_deadline(
    queue: &UploaderQueue,
    active: &UpstreamConfig,
    last_flush: Instant,
) -> Option<Instant> {
    if !queue.has_work() {
        return None;
    }
    if let Some(retry_at) = queue.next_retry_at {
        return Some(retry_at);
    }
    if queue.in_flight.is_some() || queue.queued_events() >= active.max_batch_size {
        return Some(Instant::now());
    }
    Some(last_flush + active.flush_interval)
}

fn run_uploader(
    rx: Receiver<UpstreamCommand>,
    reload_slot: Arc<Mutex<Option<UpstreamReload>>>,
    stop: Arc<AtomicBool>,
    mut agent: Agent,
    mut cfg: Option<UpstreamConfig>,
    mut log_format: LogFormat,
    telemetry: Arc<CloudTelemetry>,
) {
    let mut queue = UploaderQueue::default();
    let mut last_flush = Instant::now();

    loop {
        if stop.load(Ordering::Acquire) {
            if let Some(ref active) = cfg {
                if queue.has_work() && queue.retry_ready(Instant::now()) {
                    let _ = queue.flush_one_batch(&agent, active, log_format, Some(&telemetry));
                }
            }
            break;
        }
        apply_pending_upstream_reload(
            &reload_slot,
            &mut agent,
            &mut cfg,
            &mut log_format,
            &mut queue,
            &mut last_flush,
        );

        let deadline = cfg
            .as_ref()
            .and_then(|active| next_flush_deadline(&queue, active, last_flush));

        let recv_res = match deadline {
            None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
            Some(dl) => {
                let wait = dl.saturating_duration_since(Instant::now());
                if wait.is_zero() {
                    Err(RecvTimeoutError::Timeout)
                } else {
                    rx.recv_timeout(wait)
                }
            }
        };

        if stop.load(Ordering::Acquire) {
            if let Some(ref active) = cfg {
                if queue.has_work() && queue.retry_ready(Instant::now()) {
                    let _ = queue.flush_one_batch(&agent, active, log_format, Some(&telemetry));
                }
            }
            break;
        }

        apply_pending_upstream_reload(
            &reload_slot,
            &mut agent,
            &mut cfg,
            &mut log_format,
            &mut queue,
            &mut last_flush,
        );

        match recv_res {
            Ok(UpstreamCommand::Wake) => {}
            Ok(UpstreamCommand::Event(event)) => {
                if let Some(ref active) = cfg {
                    if matches_upstream_filter(&event, active) {
                        push_bounded(&mut queue.pending, event, &telemetry);
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                // Bounded final flush on graceful disconnect (single batch attempt).
                if let Some(ref active) = cfg {
                    if queue.has_work() && queue.retry_ready(Instant::now()) {
                        let _ = queue.flush_one_batch(&agent, active, log_format, Some(&telemetry));
                    }
                }
                break;
            }
        }

        // Evaluate flush/retry deadlines uniformly on every wakeup (prevents steady IPC traffic
        // from starving `flush_interval` or `next_retry_at` while keeping idle wait at 0 Hz).
        if let Some(ref active) = cfg {
            if queue.has_work() {
                let now = Instant::now();
                let interval_due = queue.in_flight.is_some()
                    || now.saturating_duration_since(last_flush) >= active.flush_interval
                    || queue.queued_events() >= active.max_batch_size;
                if queue.retry_ready(now) && interval_due {
                    while queue.has_work() && !stop.load(Ordering::Acquire) {
                        if !queue.flush_one_batch(&agent, active, log_format, Some(&telemetry)) {
                            break;
                        }
                    }
                    last_flush = Instant::now();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CloudConfig, WebhookEventKind};
    use spritz_proto::ipc::{SignalBatch, IPC_PROTOCOL_VERSION};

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
            compress: UpstreamCompression::None,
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
        let tel = CloudTelemetry::new("2.2.0", &cloud_cfg);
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
                compress: UpstreamCompression::None,
                events: vec![WebhookEventKind::Ban],
                jails: Vec::new(),
                min_strike: 1,
                flush_interval: Duration::from_secs(30),
                max_batch_size: 50,
            };
            let err = send_signal_batch(&agent, &cfg, &[sample_ban("sshd", 1)], "0011223344556677")
                .unwrap_err();
            assert!(
                err.message().contains(expected),
                "expected '{expected}' for {url}, got: {}",
                err.message()
            );
        }
    }

    #[test]
    fn parses_and_clamps_retry_after_delta_and_http_date() {
        let now = UNIX_EPOCH + Duration::from_secs(1_796_234_400); // 2026-12-02 18:00:00 UTC
        assert_eq!(parse_retry_after("42", now), Some(Duration::from_secs(42)));
        assert_eq!(parse_retry_after("0", now), Some(Duration::from_secs(1)));
        assert_eq!(
            parse_retry_after("999999999", now),
            Some(Duration::from_secs(MAX_RETRY_AFTER_SECS))
        );
        assert_eq!(
            parse_retry_after("Wed, 02 Dec 2026 18:02:30 GMT", now),
            Some(Duration::from_secs(150))
        );
        assert_eq!(
            parse_retry_after("Wed, 02 Dec 2026 17:00:00 GMT", now),
            Some(Duration::from_secs(1))
        );
        assert_eq!(
            parse_retry_after("Thu, 03 Dec 2026 18:00:00 GMT", now),
            Some(Duration::from_secs(MAX_RETRY_AFTER_SECS))
        );
        assert_eq!(parse_retry_after("not-a-date", now), None);
        assert_eq!(parse_retry_after("", now), None);
    }

    #[test]
    fn upstream_supports_gzip_idempotency_retry_after_and_poison_batch_drop() {
        use flate2::read::GzDecoder;
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        use std::sync::Mutex;

        let dir = tempfile::tempdir().unwrap();
        let agent = crate::sync::tests::build_loopback_test_agent(dir.path());
        let tls_cfg = crate::sync::tests::test_server_tls_config();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        #[derive(Debug)]
        struct CapturedReq {
            idempotency_key: String,
            content_encoding: String,
            authorization: String,
            body: Vec<u8>,
        }
        let captured = Arc::new(Mutex::new(Vec::<CapturedReq>::new()));
        let captured_srv = Arc::clone(&captured);

        // 5 sequential responses:
        // 1: 429 with Retry-After: 999999 (must preserve Idempotency-Key & clamp backoff)
        // 2: 200 OK (retry of batch 1 with SAME Idempotency-Key, gzip-encoded)
        // 3: 400 Bad Request (poison batch 2 -> must be dropped immediately, NOT retried)
        // 4: 200 OK (batch 3 delivered right after batch 2 was dropped, NEW Idempotency-Key)
        // 5: 401 Unauthorized (batch 4 retained in_flight for SIGHUP token rotation)
        let srv = thread::spawn(move || {
            let responses = [
                "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 999999\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                "HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            ];
            for (stream, resp_hdr) in listener.incoming().take(responses.len()).zip(responses) {
                let mut tcp = stream.unwrap();
                let mut conn = rustls::ServerConnection::new(Arc::clone(&tls_cfg)).unwrap();
                let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                let mut reader = BufReader::new(&mut tls);
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();
                let mut content_len = 0usize;
                let mut idem = String::new();
                let mut enc = String::new();
                let mut auth = String::new();
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    if h == "\r\n" || h.is_empty() {
                        break;
                    }
                    let lower = h.to_ascii_lowercase();
                    if let Some(v) = lower.strip_prefix("content-length:") {
                        content_len = v.trim().parse().unwrap_or(0);
                    } else if lower.starts_with("idempotency-key:") {
                        idem = h.split_once(':').unwrap().1.trim().to_string();
                    } else if lower.starts_with("content-encoding:") {
                        enc = h.split_once(':').unwrap().1.trim().to_string();
                    } else if lower.starts_with("authorization:") {
                        auth = h.split_once(':').unwrap().1.trim().to_string();
                    }
                }
                let mut body = vec![0u8; content_len];
                reader.read_exact(&mut body).unwrap();
                drop(reader);
                captured_srv.lock().unwrap().push(CapturedReq {
                    idempotency_key: idem,
                    content_encoding: enc,
                    authorization: auth,
                    body,
                });
                tls.write_all(resp_hdr.as_bytes()).unwrap();
            }
        });

        let url = format!("https://127.0.0.1:{}/v1/signals", addr.port());
        let cfg = UpstreamConfig {
            url: url.clone(),
            node_id: Some("edge-gz-01".into()),
            bearer_token: Some("hub-secret".into()),
            compress: UpstreamCompression::Gzip,
            events: vec![WebhookEventKind::Ban],
            jails: Vec::new(),
            min_strike: 1,
            flush_interval: Duration::from_secs(30),
            max_batch_size: 1,
        };
        let cloud_cfg = CloudConfig::from_toml_str(&format!(
            "[global]\nsignal_socket = \"/tmp/s.sock\"\n[upstream]\nurl = \"{url}\"\nnode_id = \"edge-gz-01\"\ncompress = \"gzip\"\n"
        ))
        .unwrap();
        let tel = CloudTelemetry::new("2.2.0", &cloud_cfg);

        let mut queue = UploaderQueue::default();
        queue.pending.push_back(sample_ban("sshd", 1));
        queue.pending.push_back(sample_ban("nginx", 2));
        queue.pending.push_back(sample_ban("caddy", 3));
        queue.pending.push_back(sample_ban("postfix", 1));

        // 1) 429 with huge Retry-After -> fails, clamps retry <= 3600s, keeps in_flight intact
        assert!(!queue.flush_one_batch(&agent, &cfg, LogFormat::Text, Some(&tel)));
        assert_eq!(queue.consecutive_failures, 1);
        assert!(queue.in_flight.is_some());
        let wait = queue
            .next_retry_at
            .unwrap()
            .saturating_duration_since(Instant::now());
        assert!(
            wait > Duration::from_secs(3500) && wait <= Duration::from_secs(MAX_RETRY_AFTER_SECS),
            "expected clamped Retry-After near 3600s, got {wait:?}"
        );

        // 2) Retry of same batch succeeds (200) with identical Idempotency-Key
        assert!(queue.flush_one_batch(&agent, &cfg, LogFormat::Text, Some(&tel)));
        assert!(queue.in_flight.is_none());
        assert_eq!(queue.consecutive_failures, 0);

        // 3) Batch 2 hits 400 -> dropped immediately (returns true so batch 3 can proceed)
        assert!(queue.flush_one_batch(&agent, &cfg, LogFormat::Text, Some(&tel)));
        assert!(queue.in_flight.is_none());

        // 4) Batch 3 succeeds immediately (200)
        assert!(queue.flush_one_batch(&agent, &cfg, LogFormat::Text, Some(&tel)));
        assert!(queue.in_flight.is_none());

        // 5) Batch 4 hits 401 -> retained in_flight for token rotation recovery
        assert!(!queue.flush_one_batch(&agent, &cfg, LogFormat::Text, Some(&tel)));
        assert!(queue.in_flight.is_some());

        srv.join().unwrap();

        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 5);
        assert_eq!(reqs[0].idempotency_key.len(), 32);
        assert_eq!(
            reqs[0].idempotency_key, reqs[1].idempotency_key,
            "retry MUST preserve exact Idempotency-Key"
        );
        assert_ne!(
            reqs[1].idempotency_key, reqs[2].idempotency_key,
            "distinct batches must use distinct Idempotency-Key"
        );
        assert_eq!(reqs[1].content_encoding, "gzip");
        assert_eq!(reqs[1].authorization, "Bearer hub-secret");

        // Verify gzip body decodes into valid SignalBatch JSON
        let mut decoder = GzDecoder::new(&reqs[1].body[..]);
        let mut decoded = String::new();
        decoder.read_to_string(&mut decoded).unwrap();
        let batch: SignalBatch = serde_json::from_str(&decoded).unwrap();
        assert_eq!(batch.v, SIGNAL_BATCH_VERSION);
        assert_eq!(batch.node_id.as_deref(), Some("edge-gz-01"));
        assert_eq!(batch.events.len(), 1);

        let snap = tel.snapshot();
        let up = snap.upstream.unwrap();
        assert_eq!(up.batches_sent_total, 2);
        assert_eq!(up.batches_rejected_total, 1);
        assert_eq!(up.batches_failed_total, 2); // 429 + 401
        assert_eq!(up.events_sent_total, 2);
        assert_eq!(up.events_dropped_total, 1); // dropped poison batch
    }

    #[test]
    fn upstream_post_refuses_redirects_retains_batch_and_redacts_secret_url() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::AtomicUsize;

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

        let url = format!(
            "https://127.0.0.1:{}/v1/signals/secret-tenant?key=dontleak",
            origin_addr.port()
        );
        let cfg = UpstreamConfig {
            url: url.clone(),
            node_id: Some("edge-redir".into()),
            bearer_token: Some("tok".into()),
            compress: UpstreamCompression::None,
            events: vec![WebhookEventKind::Ban],
            jails: Vec::new(),
            min_strike: 1,
            flush_interval: Duration::from_secs(30),
            max_batch_size: 10,
        };
        let cloud_cfg = CloudConfig::from_toml_str(&format!(
            "[global]\nsignal_socket = \"/tmp/s.sock\"\n[upstream]\nurl = \"{url}\"\n"
        ))
        .unwrap();
        let tel = CloudTelemetry::new("2.2.0", &cloud_cfg);
        let mut queue = UploaderQueue::default();
        queue.pending.push_back(sample_ban("sshd", 1));

        // Both 302 and 307 must fail as transient (batch retained, zero redirect follows)
        assert!(!queue.flush_one_batch(&agent, &cfg, LogFormat::Text, Some(&tel)));
        assert!(queue.in_flight.is_some());
        assert!(!queue.flush_one_batch(&agent, &cfg, LogFormat::Text, Some(&tel)));
        assert!(queue.in_flight.is_some());

        origin_srv.join().unwrap();
        assert_eq!(
            canary_hits.load(Ordering::Relaxed),
            0,
            "POST upstream followed HTTP redirect!"
        );
        let snap = tel.snapshot();
        let up = snap.upstream.unwrap();
        assert_eq!(up.batches_sent_total, 0);
        assert_eq!(up.batches_rejected_total, 0);
        assert_eq!(up.batches_failed_total, 2);
        assert!(
            !up.url.contains("secret-tenant") && !up.url.contains("dontleak"),
            "secret URL leaked in UpstreamHealth.url: {}",
            up.url
        );
        let last_err = up.last_error.unwrap();
        assert!(
            !last_err.contains("secret-tenant") && !last_err.contains("dontleak"),
            "secret URL leaked in UpstreamHealth.last_error: {last_err}"
        );
    }
}
