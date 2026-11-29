use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use serde_json::json;

use crate::config::LogFormat;
use crate::logging::emit_log;

/// Cap incomplete/single log lines to 64 KiB so giant/binary lines cannot exhaust memory.
pub const MAX_LINE_BUF_BYTES: usize = 65_536;
pub const READ_BUF_BYTES: usize = 65_536;
/// Max 64 KiB chunks drained from one file per round-robin turn (1 MiB) so a noisy file flood
/// cannot starve other watched files sharing the multiplexed tailer thread.
const MAX_CHUNKS_PER_PASS: usize = 16;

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

/// Bounded non-blocking `String` buffer recycler shared between log tailers and the daemon
/// matching loop, eliminating steady-state cross-thread heap allocation churn during bursts.
#[derive(Clone)]
pub struct BufferPool {
    tx: SyncSender<String>,
    rx: Arc<Mutex<Receiver<String>>>,
}

impl BufferPool {
    pub fn new(slots: usize) -> Self {
        let (tx, rx) = mpsc::sync_channel(slots.max(1));
        Self {
            tx,
            rx: Arc::new(Mutex::new(rx)),
        }
    }

    pub fn take(&self) -> String {
        if let Ok(guard) = self.rx.lock() {
            if let Ok(mut buf) = guard.try_recv() {
                buf.clear();
                return buf;
            }
        }
        String::with_capacity(READ_BUF_BYTES)
    }

    pub fn recycle(&self, mut buf: String) {
        if buf.capacity() <= READ_BUF_BYTES * 2 {
            buf.clear();
            let _ = self.tx.try_send(buf);
        }
    }
}

/// Incremental UTF-8 line framer with strict per-line byte caps (`MAX_LINE_BUF_BYTES`).
/// Shared by file tailers, journald tailers, and offline `spritz test` so overflow and
/// non-UTF-8 behavior is identical everywhere.
#[derive(Debug, Default)]
pub struct LineChunker {
    partial: Vec<u8>,
    dropping_overflow: bool,
}

impl LineChunker {
    pub fn clear(&mut self) {
        self.partial.clear();
        self.dropping_overflow = false;
    }

    /// Frame raw bytes read from a file or pipe into a caller-provided `\n`-delimited `String`.
    /// Returns `true` if `out` received at least one non-empty line.
    ///
    /// Fast path: when no partial line is buffered and the chunk's complete-line prefix is
    /// valid UTF-8 without `\r` (and `<= MAX_LINE_BUF_BYTES`, which holds automatically for all
    /// `<= 64 KiB` reads), validates UTF-8 once for the whole chunk and copies in one `memcpy`.
    pub fn push_bytes_into(&mut self, bytes: &[u8], out: &mut String) -> bool {
        out.clear();

        if self.partial.is_empty() && !self.dropping_overflow {
            match bytes.iter().rposition(|&b| b == b'\n') {
                None => {
                    if !bytes.is_empty() {
                        let take = MAX_LINE_BUF_BYTES.min(bytes.len());
                        self.partial.extend_from_slice(&bytes[..take]);
                        if self.partial.len() >= MAX_LINE_BUF_BYTES {
                            self.dropping_overflow = true;
                        }
                    }
                    return false;
                }
                Some(last_nl) => {
                    let complete = &bytes[..last_nl];
                    let trailing = &bytes[last_nl + 1..];
                    if complete.len() <= MAX_LINE_BUF_BYTES && !complete.contains(&b'\r') {
                        if let Ok(valid) = std::str::from_utf8(complete) {
                            if !trailing.is_empty() {
                                let take = MAX_LINE_BUF_BYTES.min(trailing.len());
                                self.partial.extend_from_slice(&trailing[..take]);
                                if self.partial.len() >= MAX_LINE_BUF_BYTES {
                                    self.dropping_overflow = true;
                                }
                            }
                            if complete.iter().any(|&b| b != b'\n') {
                                out.push_str(valid);
                                return true;
                            }
                            return false;
                        }
                    }
                }
            }
        }

        let mut slice = bytes;
        while let Some(pos) = slice.iter().position(|&b| b == b'\n') {
            if self.partial.is_empty() && !self.dropping_overflow {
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
                    push_utf8_lossy(out, line_bytes);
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
                    push_utf8_lossy(out, &self.partial);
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

        !out.is_empty()
    }

    /// Frame raw bytes read from a file or pipe into a newly allocated `\n`-delimited `String`.
    pub fn push_bytes(&mut self, bytes: &[u8]) -> Option<String> {
        let mut out = String::new();
        if self.push_bytes_into(bytes, &mut out) {
            Some(out)
        } else {
            None
        }
    }

    /// Flush any remaining unterminated partial line into `out` on stream EOF or rotation.
    pub fn flush_partial_into(&mut self, out: &mut String) -> bool {
        out.clear();
        if self.partial.is_empty() {
            self.dropping_overflow = false;
            return false;
        }
        if self.partial.ends_with(b"\r") {
            self.partial.pop();
        }
        if !self.partial.is_empty() {
            out.reserve(self.partial.len());
            push_utf8_lossy(out, &self.partial);
        }
        self.clear();
        !out.is_empty()
    }

    /// Flush any remaining unterminated partial line on stream EOF or rotation.
    pub fn flush_partial(&mut self) -> Option<String> {
        let mut out = String::new();
        if self.flush_partial_into(&mut out) {
            Some(out)
        } else {
            None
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

/// Specification for one file source managed by the multiplexed file tailer.
#[derive(Debug, Clone)]
pub struct FileSourceSpec {
    pub source_id: usize,
    pub path: PathBuf,
    pub start_at_end: bool,
}

struct WatchRoute {
    parent: PathBuf,
    parent_canonical: Option<PathBuf>,
    file_name: Option<OsString>,
}

struct FileWakeState {
    dirty: Vec<bool>,
    all_dirty: bool,
    shutdown: bool,
    routes: Vec<WatchRoute>,
}

/// Handle to the single multiplexed file-tailer thread (1 inotify watcher + 1 reader thread
/// + 1 shared 64 KiB read buffer regardless of how many log files are watched).
pub struct MultiplexedFileTailer {
    handle: JoinHandle<()>,
    wake: Arc<(Mutex<FileWakeState>, Condvar)>,
}

impl MultiplexedFileTailer {
    /// Wake the multiplexed file-tailer thread immediately for shutdown.
    pub fn wake_for_shutdown(&self) {
        let (lock, cvar) = &*self.wake;
        if let Ok(mut state) = lock.lock() {
            state.shutdown = true;
            cvar.notify_one();
        }
    }

    pub fn join(self) {
        self.wake_for_shutdown();
        let _ = self.handle.join();
    }
}

fn parent_dir(path: &Path) -> PathBuf {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

fn event_matches_route(ev: &Event, route: &WatchRoute) -> bool {
    if ev.paths.is_empty() {
        return true;
    }
    for p in &ev.paths {
        // Directory-level event (e.g. parent removed/recreated)
        if p == &route.parent || route.parent_canonical.as_deref() == Some(p.as_path()) {
            return true;
        }
        let parent_matches = match p.parent() {
            Some(ep) => {
                ep == route.parent.as_path() || route.parent_canonical.as_deref() == Some(ep)
            }
            None => route.parent == Path::new("."),
        };
        if !parent_matches {
            continue;
        }
        match route.file_name.as_deref() {
            Some(target) if p.file_name() == Some(target) => return true,
            None => return true,
            _ => {}
        }
    }
    false
}

/// Spawn a single multiplexed file-tailer thread managing all configured file sources with
/// one shared `notify` watcher, `(parent, file_name)` routing, parent directory recreate
/// recovery, and zero-allocation pooled chunk buffers.
pub fn spawn_multiplexed_file_tailer(
    specs: Vec<FileSourceSpec>,
    tx: SyncSender<LogEvent>,
    shutdown: Arc<AtomicBool>,
    log_format: LogFormat,
    pool: Option<BufferPool>,
) -> MultiplexedFileTailer {
    let routes: Vec<WatchRoute> = specs
        .iter()
        .map(|s| {
            let parent = parent_dir(&s.path);
            let parent_canonical = fs::canonicalize(&parent).ok();
            WatchRoute {
                parent,
                parent_canonical,
                file_name: s.path.file_name().map(OsString::from),
            }
        })
        .collect();
    let wake = Arc::new((
        Mutex::new(FileWakeState {
            dirty: vec![false; specs.len()],
            all_dirty: false,
            shutdown: false,
            routes,
        }),
        Condvar::new(),
    ));
    let wake_thread = Arc::clone(&wake);

    let handle = thread::Builder::new()
        .name("tail-files".to_string())
        .spawn(move || {
            run_multiplexed_file_tailer(specs, &tx, &shutdown, &wake_thread, log_format, pool);
        })
        .expect("failed to spawn multiplexed file tailer thread");

    MultiplexedFileTailer { handle, wake }
}

/// Spawn a single-file tailer thread supporting both inode rotation (`logrotate create`)
/// and in-place truncation (`logrotate copytruncate`).
pub fn spawn_file_tailer(
    source_id: usize,
    path: PathBuf,
    start_at_end: bool,
    tx: SyncSender<LogEvent>,
    shutdown: Arc<AtomicBool>,
) -> JoinHandle<()> {
    let spec = FileSourceSpec {
        source_id,
        path,
        start_at_end,
    };
    spawn_multiplexed_file_tailer(vec![spec], tx, shutdown, LogFormat::Text, None).handle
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
        // Open with O_NONBLOCK so a FIFO (named pipe) with no writer can never hang open(2),
        // then verify via fstat that the opened fd refers to a regular file (rejecting FIFOs,
        // sockets, and device nodes like /dev/zero while allowing symlinks to regular log files).
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to tail non-regular file",
            ));
        }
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

    /// Drain up to `MAX_CHUNKS_PER_PASS` chunks from this file.
    /// Returns `true` if the per-pass budget was reached before EOF (caller should schedule
    /// another round-robin pass immediately so no single noisy file can starve sibling files).
    fn drain_lines(
        &mut self,
        buf: &mut [u8],
        source_id: usize,
        tx: &SyncSender<LogEvent>,
        shutdown: &AtomicBool,
        log_format: LogFormat,
        pool: Option<&BufferPool>,
    ) -> bool {
        let mut chunks_read = 0usize;
        while chunks_read < MAX_CHUNKS_PER_PASS {
            if shutdown.load(Ordering::Relaxed) {
                return false;
            }
            match self.file.read(buf) {
                Ok(0) => return false,
                Ok(n) => {
                    chunks_read += 1;
                    self.offset += n as u64;
                    let mut out = pool.map(BufferPool::take).unwrap_or_default();
                    if self.chunker.push_bytes_into(&buf[..n], &mut out) {
                        if tx
                            .send(LogEvent {
                                source_id,
                                data: out,
                            })
                            .is_err()
                        {
                            return false;
                        }
                    } else if let Some(p) = pool {
                        p.recycle(out);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    emit_log(
                        log_format,
                        "error",
                        "file_read_error",
                        || format!("[spritz] error reading log file: {e}"),
                        || json!({ "source_id": source_id, "error": e.to_string() }),
                    );
                    return false;
                }
            }
        }
        true
    }

    fn flush_partial(
        &mut self,
        source_id: usize,
        tx: &SyncSender<LogEvent>,
        pool: Option<&BufferPool>,
    ) {
        let mut out = pool.map(BufferPool::take).unwrap_or_default();
        if self.chunker.flush_partial_into(&mut out) {
            let _ = tx.send(LogEvent {
                source_id,
                data: out,
            });
        } else if let Some(p) = pool {
            p.recycle(out);
        }
    }
}

struct ManagedFile {
    source_id: usize,
    path: PathBuf,
    parent: PathBuf,
    watch_installed: bool,
    warned_non_regular: bool,
    current: Option<OpenFile>,
}

fn dir_dev_ino(dir: &Path) -> Option<(u64, u64)> {
    fs::metadata(dir).ok().map(|m| (m.dev(), m.ino()))
}

fn ensure_parent_watch(
    watcher: &mut Option<RecommendedWatcher>,
    watched_dirs: &mut HashMap<PathBuf, (u64, u64)>,
    parent: &Path,
    warn_on_err: bool,
    log_format: LogFormat,
) -> bool {
    let Some(cur_id) = dir_dev_ino(parent) else {
        watched_dirs.remove(parent);
        return false;
    };
    if watched_dirs.get(parent) == Some(&cur_id) {
        return true;
    }
    let Some(ref mut w) = watcher else {
        return false;
    };
    // If parent was deleted and recreated, remove any stale watch handle first.
    if watched_dirs.remove(parent).is_some() {
        let _ = w.unwatch(parent);
    }
    match w.watch(parent, RecursiveMode::NonRecursive) {
        Ok(()) => {
            watched_dirs.insert(parent.to_path_buf(), cur_id);
            true
        }
        Err(e) => {
            if warn_on_err {
                emit_log(
                    log_format,
                    "warn",
                    "watch_fallback",
                    || {
                        format!(
                            "[spritz] warn: inotify watch on '{}' failed ({e}); falling back to polling",
                            parent.display()
                        )
                    },
                    || json!({ "parent": parent.display().to_string(), "error": e.to_string() }),
                );
            }
            false
        }
    }
}

fn poll_managed_file(
    f: &mut ManagedFile,
    read_buf: &mut [u8],
    tx: &SyncSender<LogEvent>,
    shutdown: &AtomicBool,
    log_format: LogFormat,
    pool: Option<&BufferPool>,
) -> bool {
    // Check path metadata BEFORE draining so copytruncate (where a file is truncated to 0
    // and quickly rewritten) is detected before `open.offset` can advance past the truncation.
    match fs::metadata(&f.path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                if !f.warned_non_regular {
                    f.warned_non_regular = true;
                    emit_log(
                        log_format,
                        "warn",
                        "non_regular_file",
                        || {
                            format!(
                                "[spritz] warn: refusing to tail non-regular file '{}'",
                                f.path.display()
                            )
                        },
                        || json!({ "path": f.path.display().to_string() }),
                    );
                }
                if let Some(ref mut open) = f.current {
                    open.drain_lines(read_buf, f.source_id, tx, shutdown, log_format, pool);
                    open.flush_partial(f.source_id, tx, pool);
                }
                f.current = None;
                return false;
            }
            f.warned_non_regular = false;
            match f.current {
                None => {
                    if let Ok(mut opened) = OpenFile::open(&f.path, false) {
                        emit_log(
                            log_format,
                            "info",
                            "open_file",
                            || format!("[spritz] opened log file '{}'", f.path.display()),
                            || json!({ "path": f.path.display().to_string() }),
                        );
                        let more = opened.drain_lines(
                            read_buf,
                            f.source_id,
                            tx,
                            shutdown,
                            log_format,
                            pool,
                        );
                        f.current = Some(opened);
                        return more;
                    }
                    false
                }
                Some(ref mut open) => {
                    if meta.dev() != open.dev || meta.ino() != open.ino {
                        // Inode rotated (e.g. logrotate rename + create): finish draining old fd first.
                        open.drain_lines(read_buf, f.source_id, tx, shutdown, log_format, pool);
                        open.flush_partial(f.source_id, tx, pool);
                        if let Ok(mut new_open) = OpenFile::open(&f.path, false) {
                            emit_log(
                                log_format,
                                "info",
                                "log_rotation",
                                || {
                                    format!(
                                        "[spritz] detected log rotation on '{}'",
                                        f.path.display()
                                    )
                                },
                                || json!({ "path": f.path.display().to_string() }),
                            );
                            let more = new_open.drain_lines(
                                read_buf,
                                f.source_id,
                                tx,
                                shutdown,
                                log_format,
                                pool,
                            );
                            *open = new_open;
                            return more;
                        }
                        false
                    } else if meta.len() < open.offset {
                        // Truncated in place (e.g. logrotate copytruncate)
                        emit_log(
                            log_format,
                            "info",
                            "log_truncation",
                            || {
                                format!(
                                    "[spritz] detected log truncation on '{}'",
                                    f.path.display()
                                )
                            },
                            || json!({ "path": f.path.display().to_string() }),
                        );
                        if open.file.seek(SeekFrom::Start(0)).is_ok() {
                            open.offset = 0;
                            open.chunker.clear();
                            return open.drain_lines(
                                read_buf,
                                f.source_id,
                                tx,
                                shutdown,
                                log_format,
                                pool,
                            );
                        }
                        false
                    } else {
                        open.drain_lines(read_buf, f.source_id, tx, shutdown, log_format, pool)
                    }
                }
            }
        }
        Err(_) => {
            // File temporarily absent during rotation; drain any remaining tail written to the
            // open fd before unlink and keep waiting for recreation.
            if let Some(ref mut open) = f.current {
                return open.drain_lines(read_buf, f.source_id, tx, shutdown, log_format, pool);
            }
            false
        }
    }
}

fn run_multiplexed_file_tailer(
    specs: Vec<FileSourceSpec>,
    tx: &SyncSender<LogEvent>,
    shutdown: &Arc<AtomicBool>,
    wake: &Arc<(Mutex<FileWakeState>, Condvar)>,
    log_format: LogFormat,
    pool: Option<BufferPool>,
) {
    if specs.is_empty() {
        return;
    }

    let wake_cb = Arc::clone(wake);
    let mut watcher: Option<RecommendedWatcher> =
        notify::recommended_watcher(move |res: notify::Result<Event>| {
            let (lock, cvar) = &*wake_cb;
            let Ok(mut state) = lock.lock() else {
                return;
            };
            let mut woke_any = false;
            match res {
                Ok(ev) => {
                    for idx in 0..state.routes.len() {
                        if event_matches_route(&ev, &state.routes[idx]) {
                            state.dirty[idx] = true;
                            woke_any = true;
                        }
                    }
                }
                Err(_) => {
                    state.all_dirty = true;
                    woke_any = true;
                }
            }
            if woke_any {
                cvar.notify_one();
            }
        })
        .ok();

    let mut watched_dirs: HashMap<PathBuf, (u64, u64)> = HashMap::new();
    // Single 64 KiB read buffer shared across ALL watched log files.
    let mut read_buf = vec![0u8; READ_BUF_BYTES];

    let mut files: Vec<ManagedFile> = Vec::with_capacity(specs.len());
    let mut more_pending = vec![false; specs.len()];
    for (idx, spec) in specs.into_iter().enumerate() {
        let parent = parent_dir(&spec.path);
        let watch_installed =
            ensure_parent_watch(&mut watcher, &mut watched_dirs, &parent, true, log_format);

        let mut warned_non_regular = false;
        let mut current = match OpenFile::open(&spec.path, spec.start_at_end) {
            Ok(f) => {
                emit_log(
                    log_format,
                    "info",
                    "tail_file",
                    || format!("[spritz] tailing file '{}'", spec.path.display()),
                    || json!({ "path": spec.path.display().to_string() }),
                );
                Some(f)
            }
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
                warned_non_regular = true;
                emit_log(
                    log_format,
                    "warn",
                    "non_regular_file",
                    || {
                        format!(
                            "[spritz] warn: refusing to tail non-regular file '{}'",
                            spec.path.display()
                        )
                    },
                    || json!({ "path": spec.path.display().to_string() }),
                );
                None
            }
            Err(e) => {
                emit_log(
                    log_format,
                    "info",
                    "wait_file",
                    || {
                        format!(
                            "[spritz] waiting for log file '{}' ({e})",
                            spec.path.display()
                        )
                    },
                    || json!({ "path": spec.path.display().to_string(), "error": e.to_string() }),
                );
                None
            }
        };

        if !spec.start_at_end {
            if let Some(ref mut open) = current {
                more_pending[idx] = open.drain_lines(
                    &mut read_buf,
                    spec.source_id,
                    tx,
                    shutdown,
                    log_format,
                    pool.as_ref(),
                );
            }
        }

        files.push(ManagedFile {
            source_id: spec.source_id,
            path: spec.path,
            parent,
            watch_installed,
            warned_non_regular,
            current,
        });
    }

    let mut dirty_flags = vec![false; files.len()];

    while !shutdown.load(Ordering::Relaxed) {
        let all_watched = files.iter().all(|f| f.watch_installed);
        let poll_wait = if all_watched {
            Duration::from_secs(1)
        } else {
            Duration::from_millis(250)
        };

        let has_more_pending = more_pending.iter().any(|&m| m);
        let is_periodic_sweep = {
            let (lock, cvar) = &**wake;
            let Ok(mut state) = lock.lock() else {
                break;
            };
            let has_pending = has_more_pending
                || state.shutdown
                || state.all_dirty
                || state.dirty.iter().any(|&d| d);
            if !has_pending {
                if let Ok((guard, _)) = cvar.wait_timeout(state, poll_wait) {
                    state = guard;
                } else {
                    break;
                }
            }
            if state.shutdown || shutdown.load(Ordering::Relaxed) {
                break;
            }
            let sweep = state.all_dirty || (!has_more_pending && !state.dirty.iter().any(|&d| d));
            state.all_dirty = false;
            for idx in 0..dirty_flags.len() {
                dirty_flags[idx] = sweep || state.dirty[idx] || more_pending[idx];
                state.dirty[idx] = false;
                more_pending[idx] = false;
            }
            sweep
        };

        if shutdown.load(Ordering::Relaxed) {
            break;
        }

        for (idx, f) in files.iter_mut().enumerate() {
            if !dirty_flags[idx] {
                continue;
            }
            if is_periodic_sweep || !f.watch_installed {
                let prev_id = watched_dirs.get(&f.parent).copied();
                let now_installed = ensure_parent_watch(
                    &mut watcher,
                    &mut watched_dirs,
                    &f.parent,
                    false,
                    log_format,
                );
                f.watch_installed = now_installed;
                // Update canonical parent path in wake route if directory was created/recreated.
                if now_installed && watched_dirs.get(&f.parent).copied() != prev_id {
                    let (lock, _) = &**wake;
                    if let Ok(mut state) = lock.lock() {
                        if let Some(route) = state.routes.get_mut(idx) {
                            route.parent_canonical = fs::canonicalize(&f.parent).ok();
                        }
                    }
                }
            }
            more_pending[idx] =
                poll_managed_file(f, &mut read_buf, tx, shutdown, log_format, pool.as_ref());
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
    spawn_journald_tailer_with_format(
        source_id,
        journalctl_bin,
        units,
        syslog_identifier,
        tx,
        shutdown,
        children,
        LogFormat::Text,
        None,
    )
}

/// Spawn a supervised `journalctl --follow` reader thread with configured `LogFormat` and buffer pool.
#[allow(clippy::too_many_arguments)]
pub fn spawn_journald_tailer_with_format(
    source_id: usize,
    journalctl_bin: PathBuf,
    units: Vec<String>,
    syslog_identifier: Option<String>,
    tx: SyncSender<LogEvent>,
    shutdown: Arc<AtomicBool>,
    children: Arc<ChildRegistry>,
    log_format: LogFormat,
    pool: Option<BufferPool>,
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
                log_format,
                pool.as_ref(),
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

#[allow(clippy::too_many_arguments)]
fn run_journald_tailer(
    source_id: usize,
    journalctl_bin: &Path,
    units: &[String],
    syslog_identifier: Option<&str>,
    tx: &SyncSender<LogEvent>,
    shutdown: &Arc<AtomicBool>,
    children: &Arc<ChildRegistry>,
    log_format: LogFormat,
    pool: Option<&BufferPool>,
) {
    let mut backoff = Duration::from_secs(1);
    let args = build_journalctl_args(units, syslog_identifier);
    let desc = format_journal_desc(units, syslog_identifier);

    while !shutdown.load(Ordering::Relaxed) {
        emit_log(
            log_format,
            "info",
            "tail_journald",
            || {
                format!(
                    "[spritz] tailing systemd journal ({desc}) via {}",
                    journalctl_bin.display()
                )
            },
            || {
                json!({
                    "units": units,
                    "syslog_identifier": syslog_identifier,
                    "journalctl_bin": journalctl_bin.display().to_string(),
                })
            },
        );
        // Use Stdio::null() for stderr so journalctl warnings/errors can never fill an unread
        // 64 KiB OS pipe buffer and deadlock stdout streaming.
        let child_res = Command::new(journalctl_bin)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();

        match child_res {
            Ok(mut child) => {
                let stdout = child.stdout.take();
                let handle = children.register(child);
                backoff = Duration::from_secs(1);

                let stream_ok = match stdout {
                    Some(out) => {
                        stream_reader_bounded(out, source_id, tx, shutdown, log_format, pool)
                    }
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
                emit_log(
                    log_format,
                    "warn",
                    "journald_exited",
                    || {
                        format!(
                            "[spritz] warn: journalctl ({desc}) exited ({status:?}); restarting in {}s",
                            backoff.as_secs()
                        )
                    },
                    || {
                        json!({
                            "units": units,
                            "syslog_identifier": syslog_identifier,
                            "status": format!("{status:?}"),
                            "retry_secs": backoff.as_secs(),
                        })
                    },
                );
            }
            Err(e) => {
                emit_log(
                    log_format,
                    "error",
                    "journald_spawn_error",
                    || {
                        format!(
                            "[spritz] error spawning '{}' ({desc}): {e}; retrying in {}s",
                            journalctl_bin.display(),
                            backoff.as_secs()
                        )
                    },
                    || {
                        json!({
                            "units": units,
                            "syslog_identifier": syslog_identifier,
                            "journalctl_bin": journalctl_bin.display().to_string(),
                            "error": e.to_string(),
                            "retry_secs": backoff.as_secs(),
                        })
                    },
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
    log_format: LogFormat,
    pool: Option<&BufferPool>,
) -> bool {
    let mut chunk = vec![0u8; READ_BUF_BYTES];
    let mut chunker = LineChunker::default();

    loop {
        if shutdown.load(Ordering::Relaxed) {
            return false;
        }
        match reader.read(&mut chunk) {
            Ok(0) => {
                let mut out = pool.map(BufferPool::take).unwrap_or_default();
                if chunker.flush_partial_into(&mut out) {
                    if tx
                        .send(LogEvent {
                            source_id,
                            data: out,
                        })
                        .is_err()
                    {
                        return false;
                    }
                } else if let Some(p) = pool {
                    p.recycle(out);
                }
                return true;
            }
            Ok(n) => {
                let mut out = pool.map(BufferPool::take).unwrap_or_default();
                if chunker.push_bytes_into(&chunk[..n], &mut out) {
                    if tx
                        .send(LogEvent {
                            source_id,
                            data: out,
                        })
                        .is_err()
                    {
                        return false;
                    }
                } else if let Some(p) = pool {
                    p.recycle(out);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                if !shutdown.load(Ordering::Relaxed) {
                    emit_log(
                        log_format,
                        "error",
                        "journald_read_error",
                        || format!("[spritz] error reading journalctl stdout: {e}"),
                        || json!({ "source_id": source_id, "error": e.to_string() }),
                    );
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
    fn multiplexed_tailer_isolates_same_filename_across_dirs_and_recovers_recreated_dir() {
        let root = tempdir().unwrap();
        let dir_a = root.path().join("nginx");
        let dir_b = root.path().join("caddy");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();

        let file_a = dir_a.join("access.log");
        let file_b = dir_b.join("access.log");
        fs::write(&file_a, "init-a\n").unwrap();
        fs::write(&file_b, "init-b\n").unwrap();

        let (tx, rx) = mpsc::sync_channel(64);
        let shutdown = Arc::new(AtomicBool::new(false));
        let pool = BufferPool::new(16);
        let tailer = spawn_multiplexed_file_tailer(
            vec![
                FileSourceSpec {
                    source_id: 10,
                    path: file_a.clone(),
                    start_at_end: true,
                },
                FileSourceSpec {
                    source_id: 20,
                    path: file_b.clone(),
                    start_at_end: true,
                },
            ],
            tx,
            Arc::clone(&shutdown),
            LogFormat::Text,
            Some(pool.clone()),
        );

        thread::sleep(Duration::from_millis(150));

        // Append to each file with identical basename in separate directories
        {
            let mut f = fs::OpenOptions::new().append(true).open(&file_a).unwrap();
            writeln!(f, "from-nginx").unwrap();
        }
        let ev_a = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(ev_a.source_id, 10);
        assert_eq!(ev_a.lines().collect::<Vec<_>>(), vec!["from-nginx"]);
        pool.recycle(ev_a.data);

        {
            let mut f = fs::OpenOptions::new().append(true).open(&file_b).unwrap();
            writeln!(f, "from-caddy").unwrap();
        }
        let ev_b = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(ev_b.source_id, 20);
        assert_eq!(ev_b.lines().collect::<Vec<_>>(), vec!["from-caddy"]);
        pool.recycle(ev_b.data);

        // Delete and recreate dir_b completely -> watcher must recover and detect new lines
        fs::remove_dir_all(&dir_b).unwrap();
        thread::sleep(Duration::from_millis(150));
        fs::create_dir_all(&dir_b).unwrap();
        fs::write(&file_b, "after-dir-recreate\n").unwrap();

        let ev_rec = rx.recv_timeout(Duration::from_secs(4)).unwrap();
        assert_eq!(ev_rec.source_id, 20);
        assert_eq!(
            ev_rec.lines().collect::<Vec<_>>(),
            vec!["after-dir-recreate"]
        );

        shutdown.store(true, Ordering::Relaxed);
        tailer.join();
    }

    #[test]
    fn copytruncate_checks_metadata_before_draining() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("trunc.log");
        // Initial file is 100 bytes so open.offset == 100
        let initial = format!("{}\n", "A".repeat(99));
        fs::write(&log_path, &initial).unwrap();

        let mut managed = ManagedFile {
            source_id: 0,
            path: log_path.clone(),
            parent: dir.path().to_path_buf(),
            watch_installed: true,
            warned_non_regular: false,
            current: Some(OpenFile::open(&log_path, true).unwrap()),
        };
        assert_eq!(managed.current.as_ref().unwrap().offset, 100);

        // Truncate in place and write 20 bytes (< 100)
        fs::write(&log_path, "truncated-new-line\n").unwrap();

        let (tx, rx) = mpsc::sync_channel(8);
        let shutdown = AtomicBool::new(false);
        let mut read_buf = vec![0u8; READ_BUF_BYTES];
        poll_managed_file(
            &mut managed,
            &mut read_buf,
            &tx,
            &shutdown,
            LogFormat::Text,
            None,
        );

        let ev = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(ev.lines().collect::<Vec<_>>(), vec!["truncated-new-line"]);
        assert_eq!(managed.current.as_ref().unwrap().offset, 19);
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
        let ok = stream_reader_bounded(&input[..], 7, &tx, &shutdown, LogFormat::Text, None);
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
    fn line_chunker_fast_path_and_multi_chunk_overflow() {
        let mut chunker = LineChunker::default();
        // Pure LF UTF-8 fast path with trailing partial
        let fast = chunker
            .push_bytes(b"alpha\nbeta\ngamma-part")
            .expect("expected fast-path batch");
        assert_eq!(fast, "alpha\nbeta");
        let rest = chunker
            .push_bytes(b"-done\n")
            .expect("expected completed partial");
        assert_eq!(rest, "gamma-part-done");

        // Blank-only chunk yields None
        assert!(chunker.push_bytes(b"\n\n\n").is_none());

        // Multi-line single chunk with CRLF + LF + trailing partial (slow path)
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

    #[test]
    fn multiplexed_tailer_rejects_fifo_and_device_without_blocking_sibling_files() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let fifo_path = dir.path().join("evil.fifo");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        // SAFETY: c_fifo is a valid NUL-terminated path in our temporary directory.
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed");

        let dev_zero_link = dir.path().join("zero.log");
        symlink("/dev/zero", &dev_zero_link).unwrap();

        let healthy_path = dir.path().join("healthy.log");
        fs::write(&healthy_path, "init\n").unwrap();

        let (tx, rx) = mpsc::sync_channel(64);
        let shutdown = Arc::new(AtomicBool::new(false));
        let tailer = spawn_multiplexed_file_tailer(
            vec![
                FileSourceSpec {
                    source_id: 1,
                    path: fifo_path,
                    start_at_end: true,
                },
                FileSourceSpec {
                    source_id: 2,
                    path: dev_zero_link,
                    start_at_end: true,
                },
                FileSourceSpec {
                    source_id: 3,
                    path: healthy_path.clone(),
                    start_at_end: true,
                },
            ],
            tx,
            Arc::clone(&shutdown),
            LogFormat::Text,
            None,
        );

        thread::sleep(Duration::from_millis(150));
        {
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(&healthy_path)
                .unwrap();
            writeln!(f, "healthy-event").unwrap();
        }

        let ev = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(ev.source_id, 3);
        assert_eq!(ev.lines().collect::<Vec<_>>(), vec!["healthy-event"]);

        shutdown.store(true, Ordering::Relaxed);
        tailer.join();
    }

    #[test]
    fn poll_managed_file_yields_after_per_pass_budget_for_round_robin_fairness() {
        let dir = tempdir().unwrap();
        let noisy_path = dir.path().join("noisy.log");
        // Write > 1 MiB (MAX_CHUNKS_PER_PASS * READ_BUF_BYTES) so one pass must yield.
        let line = format!("{}\n", "X".repeat(63));
        let payload = line.repeat((MAX_CHUNKS_PER_PASS + 4) * (READ_BUF_BYTES / 64));
        fs::write(&noisy_path, &payload).unwrap();

        let mut managed = ManagedFile {
            source_id: 0,
            path: noisy_path.clone(),
            parent: dir.path().to_path_buf(),
            watch_installed: true,
            warned_non_regular: false,
            current: Some(OpenFile::open(&noisy_path, false).unwrap()),
        };

        let (tx, rx) = mpsc::sync_channel(64);
        let shutdown = AtomicBool::new(false);
        let mut read_buf = vec![0u8; READ_BUF_BYTES];

        let more = poll_managed_file(
            &mut managed,
            &mut read_buf,
            &tx,
            &shutdown,
            LogFormat::Text,
            None,
        );
        assert!(
            more,
            "expected poll_managed_file to yield after MAX_CHUNKS_PER_PASS"
        );

        let mut received = 0usize;
        while rx.try_recv().is_ok() {
            received += 1;
        }
        assert_eq!(received, MAX_CHUNKS_PER_PASS);

        // Second pass drains the remainder and signals EOF (false).
        let more2 = poll_managed_file(
            &mut managed,
            &mut read_buf,
            &tx,
            &shutdown,
            LogFormat::Text,
            None,
        );
        assert!(!more2, "expected second pass to finish draining");
    }
}
