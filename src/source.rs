use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};

/// Cap incomplete/single log lines to 64 KiB so giant/binary lines cannot exhaust memory.
const MAX_LINE_BUF_BYTES: usize = 65_536;
const READ_BUF_BYTES: usize = 65_536;

/// One or more complete UTF-8 log lines read from a log source, separated by `\n`.
///
/// Batching lines from each read chunk into a single contiguous buffer eliminates
/// per-line heap allocations and amortizes cross-thread channel synchronization across bursts
/// while preserving immediate single-line flush latency.
#[derive(Debug)]
pub struct LogEvent {
    pub source_id: usize,
    pub data: String,
}

impl LogEvent {
    /// Iterate over the non-empty log lines carried in this chunk.
    pub fn lines(&self) -> impl Iterator<Item = &str> {
        self.data.split('\n').filter(|s| !s.is_empty())
    }
}

/// Incremental UTF-8 line framer with strict per-line byte caps (`MAX_LINE_BUF_BYTES`).
/// Shared by both file and journald tailers so overflow behavior is identical.
#[derive(Debug, Default)]
struct LineChunker {
    partial: Vec<u8>,
    dropping_overflow: bool,
}

impl LineChunker {
    fn clear(&mut self) {
        self.partial.clear();
        self.dropping_overflow = false;
    }

    /// Frame raw bytes read from a file or pipe into a `\n`-delimited batch of complete lines.
    fn push_bytes(&mut self, bytes: &[u8]) -> Option<String> {
        let mut out = String::new();
        let mut slice = bytes;

        while let Some(pos) = slice.iter().position(|&b| b == b'\n') {
            if self.partial.is_empty() && !self.dropping_overflow {
                // Fast path: complete line sits directly inside the current read chunk
                // (avoids copying through `self.partial`).
                let capped_len = pos.min(MAX_LINE_BUF_BYTES);
                let mut line_bytes = &slice[..capped_len];
                if line_bytes.ends_with(b"\r") {
                    line_bytes = &line_bytes[..line_bytes.len() - 1];
                }
                if !line_bytes.is_empty() {
                    if out.is_empty() {
                        out.reserve(bytes.len());
                    } else {
                        out.push('\n');
                    }
                    push_utf8_lossy(&mut out, line_bytes);
                }
            } else {
                if !self.dropping_overflow && self.partial.len() < MAX_LINE_BUF_BYTES {
                    let take = (MAX_LINE_BUF_BYTES - self.partial.len()).min(pos);
                    self.partial.extend_from_slice(&slice[..take]);
                }
                if self.partial.ends_with(b"\r") {
                    self.partial.pop();
                }
                if !self.partial.is_empty() {
                    if out.is_empty() {
                        out.reserve(bytes.len() + self.partial.len());
                    } else {
                        out.push('\n');
                    }
                    push_utf8_lossy(&mut out, &self.partial);
                }
                self.partial.clear();
                self.dropping_overflow = false;
            }
            slice = &slice[pos + 1..];
        }

        if !slice.is_empty() && !self.dropping_overflow {
            if self.partial.len() < MAX_LINE_BUF_BYTES {
                let take = (MAX_LINE_BUF_BYTES - self.partial.len()).min(slice.len());
                self.partial.extend_from_slice(&slice[..take]);
                if self.partial.len() >= MAX_LINE_BUF_BYTES {
                    self.dropping_overflow = true;
                }
            } else {
                self.dropping_overflow = true;
            }
        }

        if out.is_empty() {
            None
        } else {
            Some(out)
        }
    }

    /// Flush any remaining unterminated partial line on stream EOF.
    fn flush_partial(&mut self) -> Option<String> {
        if self.partial.is_empty() {
            self.dropping_overflow = false;
            return None;
        }
        if self.partial.ends_with(b"\r") {
            self.partial.pop();
        }
        let mut out = String::new();
        if !self.partial.is_empty() {
            out.reserve(self.partial.len());
            push_utf8_lossy(&mut out, &self.partial);
        }
        self.clear();
        if out.is_empty() {
            None
        } else {
            Some(out)
        }
    }
}

fn push_utf8_lossy(dst: &mut String, bytes: &[u8]) {
    match std::str::from_utf8(bytes) {
        Ok(valid) => dst.push_str(valid),
        Err(_) => dst.push_str(&String::from_utf8_lossy(bytes)),
    }
}

#[derive(Debug, Default)]
pub struct ChildRegistry {
    children: Mutex<Vec<Arc<Mutex<Option<Child>>>>>,
}

impl ChildRegistry {
    pub fn register(&self, child: Child) -> Arc<Mutex<Option<Child>>> {
        let handle = Arc::new(Mutex::new(Some(child)));
        if let Ok(mut guard) = self.children.lock() {
            guard.push(Arc::clone(&handle));
        }
        handle
    }

    pub fn unregister(&self, handle: &Arc<Mutex<Option<Child>>>) {
        if let Ok(mut guard) = self.children.lock() {
            guard.retain(|item| !Arc::ptr_eq(item, handle));
        }
    }

    /// Terminate all spawned helper children (e.g. `journalctl -f`) directly via `Child::kill()`
    /// without depending on an external `/bin/kill` binary.
    pub fn kill_all(&self) {
        let snapshot: Vec<Arc<Mutex<Option<Child>>>> = match self.children.lock() {
            Ok(guard) => guard.clone(),
            Err(_) => return,
        };
        for handle in snapshot {
            if let Ok(mut slot) = handle.lock() {
                if let Some(ref mut child) = *slot {
                    let _ = child.kill();
                }
            }
        }
    }
}

/// Spawn a file tailer thread supporting both inode rotation (`logrotate create`)
/// and in-place truncation (`logrotate copytruncate`).
pub fn spawn_file_tailer(
    source_id: usize,
    path: PathBuf,
    start_at_end: bool,
    tx: SyncSender<LogEvent>,
    shutdown: Arc<AtomicBool>,
) -> JoinHandle<()> {
    thread::Builder::new()
        .name(format!("tail-file-{source_id}"))
        .spawn(move || {
            run_file_tailer(source_id, &path, start_at_end, &tx, &shutdown);
        })
        .expect("failed to spawn file tailer thread")
}

struct OpenFile {
    file: File,
    dev: u64,
    ino: u64,
    offset: u64,
    chunker: LineChunker,
}

impl OpenFile {
    fn open(path: &Path, seek_to_end: bool) -> std::io::Result<Self> {
        let mut file = File::open(path)?;
        let meta = file.metadata()?;
        let offset = if seek_to_end {
            file.seek(SeekFrom::End(0))?
        } else {
            file.seek(SeekFrom::Start(0))?
        };
        Ok(Self {
            file,
            dev: meta.dev(),
            ino: meta.ino(),
            offset,
            chunker: LineChunker::default(),
        })
    }

    fn drain_lines(
        &mut self,
        buf: &mut [u8],
        source_id: usize,
        tx: &SyncSender<LogEvent>,
        shutdown: &AtomicBool,
    ) {
        loop {
            if shutdown.load(Ordering::Relaxed) {
                return;
            }
            match self.file.read(buf) {
                Ok(0) => break,
                Ok(n) => {
                    self.offset += n as u64;
                    if let Some(data) = self.chunker.push_bytes(&buf[..n]) {
                        if tx.send(LogEvent { source_id, data }).is_err() {
                            return;
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    eprintln!("[rustban] error reading log file: {e}");
                    break;
                }
            }
        }
    }
}

fn event_matches_target(ev: &Event, target_file_name: Option<&std::ffi::OsStr>) -> bool {
    let Some(target) = target_file_name else {
        return true;
    };
    if ev.paths.is_empty() {
        return true;
    }
    ev.paths.iter().any(|p| p.file_name() == Some(target))
}

fn run_file_tailer(
    source_id: usize,
    path: &Path,
    start_at_end: bool,
    tx: &SyncSender<LogEvent>,
    shutdown: &Arc<AtomicBool>,
) {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let target_file_name = path.file_name();

    let (wtx, wrx) = mpsc::channel::<notify::Result<Event>>();
    let mut watcher: Option<RecommendedWatcher> = notify::recommended_watcher(move |res| {
        let _ = wtx.send(res);
    })
    .ok();
    let mut watch_installed = false;

    if let Some(ref mut w) = watcher {
        match w.watch(parent, RecursiveMode::NonRecursive) {
            Ok(()) => watch_installed = true,
            Err(e) => {
                eprintln!(
                    "[rustban] warn: inotify watch on '{}' failed ({e}); falling back to polling",
                    parent.display()
                );
            }
        }
    }

    // Allocate the 64 KiB read buffer once per tailer thread instead of per wakeup.
    let mut read_buf = vec![0u8; READ_BUF_BYTES];

    let mut current: Option<OpenFile> = match OpenFile::open(path, start_at_end) {
        Ok(f) => {
            eprintln!("[rustban] tailing file '{}'", path.display());
            Some(f)
        }
        Err(e) => {
            eprintln!("[rustban] waiting for log file '{}' ({e})", path.display());
            None
        }
    };

    // If starting from start of file (used in tests), drain immediately.
    if !start_at_end {
        if let Some(ref mut open) = current {
            open.drain_lines(&mut read_buf, source_id, tx, shutdown);
        }
    }

    while !shutdown.load(Ordering::Relaxed) {
        // Wake immediately on inotify events or every 250ms as fallback/shutdown poll.
        let should_poll = match wrx.recv_timeout(Duration::from_millis(250)) {
            Ok(first) => {
                let mut relevant = match &first {
                    Ok(ev) => event_matches_target(ev, target_file_name),
                    Err(_) => true,
                };
                // Coalesce burst of inotify events.
                while let Ok(next) = wrx.try_recv() {
                    if !relevant {
                        relevant = match &next {
                            Ok(ev) => event_matches_target(ev, target_file_name),
                            Err(_) => true,
                        };
                    }
                }
                relevant
            }
            Err(mpsc::RecvTimeoutError::Timeout) => true,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                thread::sleep(Duration::from_millis(250));
                true
            }
        };

        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        if !should_poll {
            continue;
        }

        // If the parent directory appeared after startup, attach inotify now.
        if !watch_installed {
            if let Some(ref mut w) = watcher {
                if w.watch(parent, RecursiveMode::NonRecursive).is_ok() {
                    watch_installed = true;
                }
            }
        }

        if let Some(ref mut open) = current {
            open.drain_lines(&mut read_buf, source_id, tx, shutdown);
        }

        match fs::metadata(path) {
            Ok(meta) => match current {
                None => {
                    if let Ok(mut f) = OpenFile::open(path, false) {
                        eprintln!("[rustban] opened log file '{}'", path.display());
                        f.drain_lines(&mut read_buf, source_id, tx, shutdown);
                        current = Some(f);
                    }
                }
                Some(ref mut open) => {
                    if meta.dev() != open.dev || meta.ino() != open.ino {
                        // Inode rotated (e.g. logrotate rename + create)
                        open.drain_lines(&mut read_buf, source_id, tx, shutdown);
                        if let Ok(mut new_open) = OpenFile::open(path, false) {
                            eprintln!("[rustban] detected log rotation on '{}'", path.display());
                            new_open.drain_lines(&mut read_buf, source_id, tx, shutdown);
                            *open = new_open;
                        }
                    } else if meta.len() < open.offset {
                        // Truncated in place (e.g. logrotate copytruncate)
                        eprintln!("[rustban] detected log truncation on '{}'", path.display());
                        if open.file.seek(SeekFrom::Start(0)).is_ok() {
                            open.offset = 0;
                            open.chunker.clear();
                            open.drain_lines(&mut read_buf, source_id, tx, shutdown);
                        }
                    }
                }
            },
            Err(_) => {
                // File temporarily absent during rotation; keep polling until recreated.
            }
        }
    }
}

/// Spawn a supervised `journalctl --follow` reader thread with automatic restart backoff.
pub fn spawn_journald_tailer(
    source_id: usize,
    journalctl_bin: PathBuf,
    units: Vec<String>,
    syslog_identifier: Option<String>,
    tx: SyncSender<LogEvent>,
    shutdown: Arc<AtomicBool>,
    children: Arc<ChildRegistry>,
) -> JoinHandle<()> {
    thread::Builder::new()
        .name(format!("tail-journal-{source_id}"))
        .spawn(move || {
            run_journald_tailer(
                source_id,
                &journalctl_bin,
                &units,
                syslog_identifier.as_deref(),
                &tx,
                &shutdown,
                &children,
            );
        })
        .expect("failed to spawn journald tailer thread")
}

pub fn build_journalctl_args(units: &[String], syslog_identifier: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "--follow".to_string(),
        "--lines=0".to_string(),
        "--output=cat".to_string(),
    ];
    for u in units {
        args.push(format!("--unit={u}"));
    }
    if let Some(ident) = syslog_identifier {
        args.push(format!("--identifier={ident}"));
    }
    args
}

fn format_journal_desc(units: &[String], syslog_identifier: Option<&str>) -> String {
    match (units.is_empty(), syslog_identifier) {
        (false, Some(ident)) => format!("units=[{}] identifier={ident}", units.join(",")),
        (false, None) => format!("units=[{}]", units.join(",")),
        (true, Some(ident)) => format!("identifier={ident}"),
        (true, None) => "journald".to_string(),
    }
}

fn run_journald_tailer(
    source_id: usize,
    journalctl_bin: &Path,
    units: &[String],
    syslog_identifier: Option<&str>,
    tx: &SyncSender<LogEvent>,
    shutdown: &Arc<AtomicBool>,
    children: &Arc<ChildRegistry>,
) {
    let mut backoff = Duration::from_secs(1);
    let args = build_journalctl_args(units, syslog_identifier);
    let desc = format_journal_desc(units, syslog_identifier);

    while !shutdown.load(Ordering::Relaxed) {
        eprintln!(
            "[rustban] tailing systemd journal ({desc}) via {}",
            journalctl_bin.display()
        );
        let child_res = Command::new(journalctl_bin)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();

        match child_res {
            Ok(mut child) => {
                let stdout = child.stdout.take();
                let handle = children.register(child);
                backoff = Duration::from_secs(1);

                let stream_ok = match stdout {
                    Some(out) => stream_reader_bounded(out, source_id, tx, shutdown),
                    None => true,
                };

                let status = {
                    let mut taken = handle.lock().ok().and_then(|mut slot| slot.take());
                    match taken.as_mut() {
                        Some(c) => {
                            let _ = c.kill();
                            Some(c.wait())
                        }
                        None => None,
                    }
                };
                children.unregister(&handle);

                if shutdown.load(Ordering::Relaxed) || !stream_ok {
                    break;
                }
                eprintln!(
                    "[rustban] warn: journalctl ({desc}) exited ({status:?}); restarting in {}s",
                    backoff.as_secs()
                );
            }
            Err(e) => {
                eprintln!(
                    "[rustban] error spawning '{}' ({desc}): {e}; retrying in {}s",
                    journalctl_bin.display(),
                    backoff.as_secs()
                );
            }
        }

        // Sleep in small increments so shutdown stays responsive.
        let steps = (backoff.as_millis() / 100).max(1);
        for _ in 0..steps {
            if shutdown.load(Ordering::Relaxed) {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
        backoff = (backoff * 2).min(Duration::from_secs(10));
    }
}

fn stream_reader_bounded<R: Read>(
    mut reader: R,
    source_id: usize,
    tx: &SyncSender<LogEvent>,
    shutdown: &AtomicBool,
) -> bool {
    let mut chunk = vec![0u8; READ_BUF_BYTES];
    let mut chunker = LineChunker::default();

    loop {
        if shutdown.load(Ordering::Relaxed) {
            return false;
        }
        match reader.read(&mut chunk) {
            Ok(0) => {
                if let Some(data) = chunker.flush_partial() {
                    if tx.send(LogEvent { source_id, data }).is_err() {
                        return false;
                    }
                }
                return true;
            }
            Ok(n) => {
                if let Some(data) = chunker.push_bytes(&chunk[..n]) {
                    if tx.send(LogEvent { source_id, data }).is_err() {
                        return false;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                if !shutdown.load(Ordering::Relaxed) {
                    eprintln!("[rustban] error reading journalctl stdout: {e}");
                }
                return true;
            }
        }
    }
}

#[allow(dead_code)]
fn _assert_child_stdout_is_read(_: &ChildStdout) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn file_tailer_handles_append_rotation_and_copytruncate() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("auth.log");
        fs::write(&log_path, "old line before start\n").unwrap();

        let (tx, rx) = mpsc::sync_channel(64);
        let shutdown = Arc::new(AtomicBool::new(false));
        let handle = spawn_file_tailer(0, log_path.clone(), true, tx, Arc::clone(&shutdown));

        thread::sleep(Duration::from_millis(150));

        // 1. Append a normal line
        {
            let mut f = fs::OpenOptions::new().append(true).open(&log_path).unwrap();
            writeln!(f, "line-1").unwrap();
        }
        let ev1 = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(ev1.lines().collect::<Vec<_>>(), vec!["line-1"]);

        // 2. Rotate via rename + recreate (new inode)
        let rotated = dir.path().join("auth.log.1");
        fs::rename(&log_path, &rotated).unwrap();
        fs::write(&log_path, "line-after-rotate\n").unwrap();
        let ev2 = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(ev2.lines().collect::<Vec<_>>(), vec!["line-after-rotate"]);

        // 3. Truncate in place (copytruncate) with shorter content
        fs::write(&log_path, "short\n").unwrap();
        let ev3 = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(ev3.lines().collect::<Vec<_>>(), vec!["short"]);

        shutdown.store(true, Ordering::Relaxed);
        handle.join().unwrap();
    }

    #[test]
    fn journalctl_args_and_bounded_stream_cap_giant_lines() {
        let args =
            build_journalctl_args(&["ssh.service".into(), "sshd.service".into()], Some("sshd"));
        assert_eq!(
            args,
            vec![
                "--follow",
                "--lines=0",
                "--output=cat",
                "--unit=ssh.service",
                "--unit=sshd.service",
                "--identifier=sshd",
            ]
        );

        // Stream a 256 KiB binary/text line without newline followed by a normal attack line
        let mut input = vec![b'A'; 256 * 1024];
        input.push(b'\n');
        input.extend_from_slice(b"Failed password for root from 203.0.113.88 port 22 ssh2\n");

        let (tx, rx) = mpsc::sync_channel(8);
        let shutdown = AtomicBool::new(false);
        let ok = stream_reader_bounded(&input[..], 7, &tx, &shutdown);
        assert!(ok);

        let mut lines = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            assert_eq!(ev.source_id, 7);
            lines.extend(ev.lines().map(str::to_string));
        }

        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].len(), MAX_LINE_BUF_BYTES);
        assert_eq!(
            lines[1],
            "Failed password for root from 203.0.113.88 port 22 ssh2"
        );
    }

    #[test]
    fn line_chunker_batches_lines_and_caps_multi_chunk_overflow() {
        let mut chunker = LineChunker::default();
        // Multi-line single chunk with CRLF + LF + trailing partial
        let batch1 = chunker
            .push_bytes(b"first\r\nsecond\n\npartial-")
            .expect("expected first batch");
        assert_eq!(batch1, "first\nsecond");

        let batch2 = chunker
            .push_bytes(b"complete\n")
            .expect("expected completed partial");
        assert_eq!(batch2, "partial-complete");

        // Overflow spanning two chunks must never exceed MAX_LINE_BUF_BYTES
        let big = vec![b'X'; MAX_LINE_BUF_BYTES + 100];
        assert!(chunker.push_bytes(&big).is_none());
        let tail = b"TAIL_SHOULD_BE_DROPPED\nnext-valid-line\n";
        let batch3 = chunker.push_bytes(tail).expect("expected overflow batch");
        let lines: Vec<&str> = batch3.split('\n').collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].len(), MAX_LINE_BUF_BYTES);
        assert!(lines[0].bytes().all(|b| b == b'X'));
        assert_eq!(lines[1], "next-valid-line");
    }

    #[test]
    fn child_registry_kills_registered_child_without_external_kill_binary() {
        let registry = ChildRegistry::default();
        let child = Command::new("/bin/sh")
            .args(["-c", "sleep 30"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let handle = registry.register(child);
        registry.kill_all();
        let mut taken = handle.lock().unwrap().take().unwrap();
        let status = taken.wait().unwrap();
        assert!(!status.success());
        registry.unregister(&handle);
    }
}
