use std::time::SystemTime;

use serde_json::{json, Value};
pub use spritz_proto::util::format_utc_rfc3339;

use crate::config::LogFormat;

/// Emit a single NDJSON structured log line to stderr.
pub fn emit_json_log(level: &str, event: &str, mut fields: Value) {
    if let Some(obj) = fields.as_object_mut() {
        obj.insert("ts".into(), json!(format_utc_rfc3339(SystemTime::now())));
        obj.insert("level".into(), json!(level));
        obj.insert("event".into(), json!(event));
    }
    eprintln!("{fields}");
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
        LogFormat::Text => eprintln!("{}", text()),
        LogFormat::Json => emit_json_log(level, event, json_fields()),
    }
}
