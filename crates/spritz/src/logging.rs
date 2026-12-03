use std::io::{self, Write};
use std::time::SystemTime;

use serde_json::Value;
pub use spritz_proto::util::format_utc_rfc3339;

use crate::config::LogFormat;

/// Emit a single NDJSON structured log line to stderr using a single buffered `write_all` call
/// (avoiding per-token `write(2)` syscalls and `eprintln!` panics on `EPIPE`).
pub fn emit_json_log(level: &str, event: &str, mut fields: Value) {
    if let Some(obj) = fields.as_object_mut() {
        obj.insert(
            "ts".into(),
            Value::String(format_utc_rfc3339(SystemTime::now())),
        );
        obj.insert("level".into(), Value::String(level.to_owned()));
        obj.insert("event".into(), Value::String(event.to_owned()));
    }
    if let Ok(mut buf) = serde_json::to_vec(&fields) {
        buf.push(b'\n');
        let _ = io::stderr().lock().write_all(&buf);
    }
}

/// Emit a log line to stderr formatted according to `log_format`.
pub fn emit_log(
    log_format: LogFormat,
    level: &str,
    event: &str,
    text: impl FnOnce() -> String,
    json_fields: impl FnOnce() -> Value,
) {
    match log_format {
        LogFormat::Text => {
            let mut line = text();
            line.push('\n');
            let _ = io::stderr().lock().write_all(line.as_bytes());
        }
        LogFormat::Json => emit_json_log(level, event, json_fields()),
    }
}
