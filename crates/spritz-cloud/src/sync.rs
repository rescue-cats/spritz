use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use spritz_proto::feed::{parse_feed_str, signature_path_for, verify_feed_signature};
use ureq::Agent;

use crate::config::FeedSourceConfig;

const MAX_SIG_DOWNLOAD_BYTES: usize = 4096;

#[derive(Debug, Default, Clone)]
pub struct FeedHttpCache {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncOutcome {
    NotModified,
    Updated {
        v4_cidrs: usize,
        v6_cidrs: usize,
        bytes: usize,
    },
}

pub fn build_agent(timeout: Duration) -> Agent {
    let config = Agent::config_builder()
        .timeout_global(Some(timeout))
        .max_redirects(3)
        .user_agent(format!("spritz-cloud/{}", env!("CARGO_PKG_VERSION")))
        .http_status_as_error(false)
        .build();
    config.into()
}

/// Fetch one configured feed over HTTPS with optional conditional GET headers, validate its
/// contents & optional Ed25519 signature via `spritz-proto`, and atomically install it on disk.
pub fn sync_feed(
    agent: &Agent,
    feed: &FeedSourceConfig,
    cache: &mut FeedHttpCache,
) -> Result<SyncOutcome, String> {
    let mut req = agent.get(&feed.url);
    if let Some(ref token) = feed.bearer_token {
        req = req.header("Authorization", &format!("Bearer {token}"));
    }
    if let Some(ref etag) = cache.etag {
        req = req.header("If-None-Match", etag);
    }
    if let Some(ref lm) = cache.last_modified {
        req = req.header("If-Modified-Since", lm);
    }

    let resp = req
        .call()
        .map_err(|e| format!("HTTP request to '{}' failed: {e}", feed.url))?;

    let status = resp.status().as_u16();
    if status == 304 {
        return Ok(SyncOutcome::NotModified);
    }
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {} while fetching '{}'", status, feed.url));
    }

    let new_etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let new_lm = resp
        .headers()
        .get("last-modified")
        .and_then(|v| v.to_str().ok())
        .map(String::from);

    let feed_bytes = read_bounded(resp.into_body().into_reader(), feed.policy.max_file_bytes)
        .map_err(|e| format!("failed reading body from '{}': {e}", feed.url))?;

    // Optional detached Ed25519 signature fetch & verification before writing anything to disk.
    let sig_bytes = if let Some(ref sig_url) = feed.signature_url {
        let mut sreq = agent.get(sig_url);
        if let Some(ref token) = feed.bearer_token {
            sreq = sreq.header("Authorization", &format!("Bearer {token}"));
        }
        let sresp = sreq
            .call()
            .map_err(|e| format!("HTTP request to signature '{sig_url}' failed: {e}"))?;
        let sstatus = sresp.status().as_u16();
        if !(200..300).contains(&sstatus) {
            return Err(format!(
                "HTTP {sstatus} while fetching signature '{sig_url}'"
            ));
        }
        let sb = read_bounded(sresp.into_body().into_reader(), MAX_SIG_DOWNLOAD_BYTES)
            .map_err(|e| format!("failed reading signature from '{sig_url}': {e}"))?;
        if let Some(ref pk) = feed.policy.public_key_hex {
            let sig_text = std::str::from_utf8(&sb)
                .map_err(|_| "downloaded signature is not valid UTF-8".to_string())?;
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            verify_feed_signature(&feed_bytes, sig_text, pk, now_unix)?;
        }
        Some(sb)
    } else {
        None
    };

    // Validate the feed syntax, prefix floors, and entry caps BEFORE touching disk so a poisoned
    // upstream response can never overwrite an active healthy blocklist.
    let content = std::str::from_utf8(&feed_bytes)
        .map_err(|e| format!("downloaded feed '{}' is not valid UTF-8: {e}", feed.name))?;
    let parsed = parse_feed_str(content, &feed.policy)?;

    if let Some(parent) = feed
        .output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create '{}': {e}", parent.display()))?;
    }

    // Write `.sig` atomically BEFORE `.list` so when `spritz`'s inotify wakes up on `.list`,
    // the matching `.sig` is already committed on disk.
    if let Some(sb) = sig_bytes {
        let sig_path = signature_path_for(&feed.output_path);
        atomic_write_file(&sig_path, &sb)?;
    }
    atomic_write_file(&feed.output_path, &feed_bytes)?;

    cache.etag = new_etag;
    cache.last_modified = new_lm;

    Ok(SyncOutcome::Updated {
        v4_cidrs: parsed.v4.len(),
        v6_cidrs: parsed.v6.len(),
        bytes: feed_bytes.len(),
    })
}

fn read_bounded<R: Read>(reader: R, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let mut limited = reader.take(max_bytes as u64 + 1);
    limited.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    if buf.len() > max_bytes {
        return Err(format!("response exceeds max size of {max_bytes} bytes"));
    }
    Ok(buf)
}

fn atomic_write_file(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut tmp_os = dest.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}", std::process::id()));
    let tmp_path = Path::new(&tmp_os);

    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(tmp_path)
        .map_err(|e| format!("failed to create temp file '{}': {e}", tmp_path.display()))?;

    #[cfg(unix)]
    {
        // Group-readable (0640) so `spritz` (in group `spritz`) can read feeds written by `spritz-cloud`.
        let _ = file.set_permissions(fs::Permissions::from_mode(0o640));
    }

    if let Err(e) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(tmp_path);
        return Err(format!(
            "failed writing temp file '{}': {e}",
            tmp_path.display()
        ));
    }
    drop(file);

    fs::rename(tmp_path, dest).map_err(|e| {
        let _ = fs::remove_file(tmp_path);
        format!(
            "failed to atomically rename '{}' -> '{}': {e}",
            tmp_path.display(),
            dest.display()
        )
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;

    use ed25519_compact::{KeyPair, Seed};
    use spritz_proto::feed::{encode_hex, load_feed_file, sign_feed};

    #[test]
    fn syncs_signed_feed_handles_304_and_rejects_poisoned_update() {
        let kp = KeyPair::from_seed(Seed::new([0x33; 32]));
        let pk_hex = encode_hex(kp.pk.as_ref());
        let good_body = b"198.51.100.0/24 ; test\n2001:db8:bad::/48\n".to_vec();
        let future_exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        let good_sig = sign_feed(&good_body, future_exp, &kp.sk).into_bytes();

        let bad_body = b"0.0.0.0/0\n".to_vec();
        let bad_sig = sign_feed(&bad_body, future_exp, &kp.sk).into_bytes();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stage = Arc::new(AtomicUsize::new(0));
        let stage_srv = Arc::clone(&stage);

        let good_body_srv = good_body.clone();
        let good_sig_srv = good_sig.clone();
        let bad_body_srv = bad_body.clone();
        let bad_sig_srv = bad_sig.clone();

        let srv = thread::spawn(move || {
            for stream in listener.incoming().take(5) {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();
                let mut saw_inm = false;
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    if h == "\r\n" || h.is_empty() {
                        break;
                    }
                    if h.to_ascii_lowercase().starts_with("if-none-match: \"v1\"") {
                        saw_inm = true;
                    }
                }

                let cur_stage = stage_srv.load(Ordering::Relaxed);
                if req_line.starts_with("GET /feed.list ") {
                    if cur_stage == 1 && saw_inm {
                        stream
                            .write_all(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\n\r\n")
                            .unwrap();
                    } else if cur_stage == 2 {
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nETag: \"v2\"\r\nContent-Length: {}\r\n\r\n",
                            bad_body_srv.len()
                        );
                        stream.write_all(header.as_bytes()).unwrap();
                        stream.write_all(&bad_body_srv).unwrap();
                    } else {
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: {}\r\n\r\n",
                            good_body_srv.len()
                        );
                        stream.write_all(header.as_bytes()).unwrap();
                        stream.write_all(&good_body_srv).unwrap();
                    }
                } else if req_line.starts_with("GET /feed.list.sig ") {
                    let body = if cur_stage == 2 {
                        &bad_sig_srv
                    } else {
                        &good_sig_srv
                    };
                    let header =
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                    stream.write_all(header.as_bytes()).unwrap();
                    stream.write_all(body).unwrap();
                }
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let out_path = dir.path().join("test.list");
        let feed = FeedSourceConfig {
            name: "test".into(),
            url: format!("http://{addr}/feed.list"),
            signature_url: Some(format!("http://{addr}/feed.list.sig")),
            interval: Duration::from_secs(60),
            output_path: out_path.clone(),
            policy: spritz_proto::feed::FeedPolicy {
                public_key_hex: Some(pk_hex),
                ..Default::default()
            },
            bearer_token: None,
        };

        let agent = build_agent(Duration::from_secs(5));
        let mut cache = FeedHttpCache::default();

        // 1. Initial sync downloads, verifies Ed25519 signature, and writes atomically
        let r1 = sync_feed(&agent, &feed, &mut cache).unwrap();
        assert_eq!(
            r1,
            SyncOutcome::Updated {
                v4_cidrs: 1,
                v6_cidrs: 1,
                bytes: good_body.len()
            }
        );
        assert_eq!(cache.etag.as_deref(), Some("\"v1\""));
        let loaded = load_feed_file(&out_path, &feed.policy, SystemTime::now()).unwrap();
        assert_eq!(loaded.v4.len(), 1);
        assert_eq!(loaded.v6.len(), 1);

        // 2. Conditional GET returns 304 Not Modified
        stage.store(1, Ordering::Relaxed);
        let r2 = sync_feed(&agent, &feed, &mut cache).unwrap();
        assert_eq!(r2, SyncOutcome::NotModified);

        // 3. Poisoned `/0` update (even validly signed!) is rejected BEFORE touching disk
        stage.store(2, Ordering::Relaxed);
        let err = sync_feed(&agent, &feed, &mut cache).unwrap_err();
        assert!(err.contains("broader than allowed minimum"), "got: {err}");
        // Previous healthy file on disk remains completely intact!
        let still_good = load_feed_file(&out_path, &feed.policy, SystemTime::now()).unwrap();
        assert_eq!(still_good.v4.len(), 1);
        assert_eq!(still_good.v6.len(), 1);

        srv.join().unwrap();
    }
}
