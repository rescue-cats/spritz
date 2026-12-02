use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use crate::config::LogFormat;

/// Format a `SystemTime` as UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`) with zero external crates.
pub fn format_utc_rfc3339(now: SystemTime) -> String {
    let secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn formats_utc_rfc3339_timestamps_accurately() {
        assert_eq!(format_utc_rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        // 2026-11-27T01:23:45Z
        let t = UNIX_EPOCH + Duration::from_secs(1_795_742_625);
        assert_eq!(format_utc_rfc3339(t), "2026-11-27T01:23:45Z");
    }
}
