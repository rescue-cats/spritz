use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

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
                let truncated = pos > MAX_LINE_BUF_BYTES;
                let capped_len = pos.min(MAX_LINE_BUF_BYTES);
                let mut line_bytes = &slice[..capped_len];
                // Preserve exact MAX_LINE_BUF_BYTES length on truncated lines so a trailing `\r`
                // at byte 65536 cannot shrink the line below `is_truncated()` detection.
                if !truncated && line_bytes.ends_with(b"\r") {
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
                let truncated = self.dropping_overflow
                    || self.partial.len().saturating_add(pos) > MAX_LINE_BUF_BYTES;
                if !self.dropping_overflow && self.partial.len() < MAX_LINE_BUF_BYTES {
                    let take = (MAX_LINE_BUF_BYTES - self.partial.len()).min(pos);
                    self.partial.extend_from_slice(&slice[..take]);
                }
                if !truncated && self.partial.ends_with(b"\r") {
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
        if !self.dropping_overflow && self.partial.ends_with(b"\r") {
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

/// O(1) lookup index mapping `notify::Event` paths to managed file indices with zero heap
/// allocations in the inotify callback hot path.
#[derive(Default)]
struct RouteIndex {
    /// Exact file path (`parent.join(file_name)` and canonical alias) -> file indices.
    by_file: HashMap<PathBuf, Vec<usize>>,
    /// Watched parent directory (raw and canonical alias) -> all file indices under that dir.
    by_parent: HashMap<PathBuf, Vec<usize>>,
    /// Watched parent directory -> file indices whose `file_name` is `None` (usually empty).
    by_parent_wildcard: HashMap<PathBuf, Vec<usize>>,
}

impl RouteIndex {
    fn build(routes: &[WatchRoute]) -> Self {
        let mut idx = Self::default();
        for (file_idx, route) in routes.iter().enumerate() {
            Self::insert_unique(&mut idx.by_parent, &route.parent, file_idx);
            if let Some(ref canon) = route.parent_canonical {
                if canon != &route.parent {
                    Self::insert_unique(&mut idx.by_parent, canon, file_idx);
                }
            }
            match route.file_name.as_deref() {
                Some(name) => {
                    let raw_file = route.parent.join(name);
                    Self::insert_unique(&mut idx.by_file, &raw_file, file_idx);
                    if route.parent == Path::new(".") {
                        let bare = PathBuf::from(name);
                        if bare != raw_file {
                            Self::insert_unique(&mut idx.by_file, &bare, file_idx);
                        }
                    }
                    if let Some(ref canon) = route.parent_canonical {
                        let canon_file = canon.join(name);
                        if canon_file != raw_file {
                            Self::insert_unique(&mut idx.by_file, &canon_file, file_idx);
                        }
                    }
                }
                None => {
                    Self::insert_unique(&mut idx.by_parent_wildcard, &route.parent, file_idx);
                    if let Some(ref canon) = route.parent_canonical {
                        if canon != &route.parent {
                            Self::insert_unique(&mut idx.by_parent_wildcard, canon, file_idx);
                        }
                    }
                }
            }
        }
        idx
    }

    fn insert_unique(map: &mut HashMap<PathBuf, Vec<usize>>, key: &Path, file_idx: usize) {
        let entry = map.entry(key.to_path_buf()).or_default();
        if !entry.contains(&file_idx) {
            entry.push(file_idx);
        }
    }

    /// Mark dirty indices matching `ev` in O(ev.paths.len()) time. Returns `true` if any file woke.
    fn mark_dirty(&self, ev: &Event, dirty: &mut [bool], all_dirty: &mut bool) -> bool {
        if ev.paths.is_empty() {
            *all_dirty = true;
            return !dirty.is_empty();
        }
        let mut woke_any = false;
        for p in &ev.paths {
            // Directory-level event (e.g. parent removed/recreated)
            if let Some(indices) = self.by_parent.get(p) {
                for &idx in indices {
                    dirty[idx] = true;
                    woke_any = true;
                }
                continue;
            }
            // File-level event matching an exact watched `(parent, file_name)`
            if let Some(indices) = self.by_file.get(p) {
                for &idx in indices {
                    dirty[idx] = true;
                    woke_any = true;
                }
            }
            // Wildcard routes (only touched if any route lacked a file_name)
            if !self.by_parent_wildcard.is_empty() {
                let parent = p
                    .parent()
                    .filter(|ep| !ep.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                if let Some(indices) = self.by_parent_wildcard.get(parent) {
                    for &idx in indices {
                        dirty[idx] = true;
                        woke_any = true;
                    }
                }
            }
        }
        woke_any
    }
}

struct FileWakeState {
    dirty: Vec<bool>,
    all_dirty: bool,
    shutdown: bool,
    routes: Vec<WatchRoute>,
    route_index: RouteIndex,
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

/// Spawn a single multiplexed file-tailer thread managing all configured file sources with
/// one shared `notify` watcher, O(1) `(parent, file_name)` routing, parent directory recreate
/// recovery, and zero-allocation pooled chunk buffers.
pub fn spawn_multiplexed_file_tailer(
    specs: Vec<FileSourceSpec>,
    tx: SyncSender<LogEvent>,
    shutdown: Arc<AtomicBool>,
    log_format: LogFormat,
    pool: Option<BufferPool>,
) -> MultiplexedFileTailer {
    let mut canonical_cache: HashMap<PathBuf, Option<PathBuf>> = HashMap::new();
    let routes: Vec<WatchRoute> = specs
        .iter()
        .map(|s| {
            let parent = parent_dir(&s.path);
            let parent_canonical = canonical_cache
                .entry(parent.clone())
                .or_insert_with(|| fs::canonicalize(&parent).ok())
                .clone();
            WatchRoute {
                parent,
                parent_canonical,
                file_name: s.path.file_name().map(OsString::from),
            }
        })
        .collect();
    let route_index = RouteIndex::build(&routes);
    let wake = Arc::new((
        Mutex::new(FileWakeState {
            dirty: vec![false; specs.len()],
            all_dirty: false,
            shutdown: false,
            routes,
            route_index,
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
    parent_idx: usize,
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
        if watched_dirs.remove(parent).is_some() {
            if let Some(ref mut w) = watcher {
                let _ = w.unwatch(parent);
            }
        }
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
                    if open.drain_lines(read_buf, f.source_id, tx, shutdown, log_format, pool) {
                        return true;
                    }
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
                        // Inode rotated (e.g. logrotate rename + create): finish draining old fd
                        // to EOF across round-robin turns before switching to the new file.
                        if open.drain_lines(read_buf, f.source_id, tx, shutdown, log_format, pool) {
                            return true;
                        }
                        open.flush_partial(f.source_id, tx, pool);
                        if shutdown.load(Ordering::Relaxed) {
                            return false;
                        }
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
                    } else if meta.len() == open.offset {
                        // Same regular inode with no new bytes appended: skip redundant read(2).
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
            let FileWakeState {
                ref mut dirty,
                ref mut all_dirty,
                ref route_index,
                ..
            } = *state;
            let woke_any = match res {
                Ok(ev) => route_index.mark_dirty(&ev, dirty, all_dirty),
                Err(_) => {
                    *all_dirty = true;
                    true
                }
            };
            if woke_any {
                cvar.notify_one();
            }
        })
        .ok();

    let mut watched_dirs: HashMap<PathBuf, (u64, u64)> = HashMap::new();
    // Deduplicate watched parent directories so shared directories (e.g. many logs under
    // /var/log/nginx) are stat'd at most once per periodic sweep.
    let mut unique_parents: Vec<PathBuf> = Vec::new();
    let mut parent_to_idx: HashMap<PathBuf, usize> = HashMap::new();
    let mut parent_watch_installed: Vec<bool> = Vec::new();
    // Single 64 KiB read buffer shared across ALL watched log files.
    let mut read_buf = vec![0u8; READ_BUF_BYTES];

    let mut files: Vec<ManagedFile> = Vec::with_capacity(specs.len());
    let mut more_pending = vec![false; specs.len()];
    for (idx, spec) in specs.into_iter().enumerate() {
        let parent = parent_dir(&spec.path);
        let parent_idx = if let Some(&p_idx) = parent_to_idx.get(&parent) {
            p_idx
        } else {
            let installed =
                ensure_parent_watch(&mut watcher, &mut watched_dirs, &parent, true, log_format);
            let p_idx = unique_parents.len();
            unique_parents.push(parent.clone());
            parent_to_idx.insert(parent, p_idx);
            parent_watch_installed.push(installed);
            p_idx
        };
        let watch_installed = parent_watch_installed[parent_idx];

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
            parent_idx,
            watch_installed,
            warned_non_regular,
            current,
        });
    }

    let mut dirty_flags = vec![false; files.len()];
    let mut parent_checked: Vec<Option<bool>> = vec![None; unique_parents.len()];
    let mut last_sweep = Instant::now();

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
            let wait_for = poll_wait.saturating_sub(last_sweep.elapsed());
            if !has_pending && !wait_for.is_zero() {
                if let Ok((guard, _)) = cvar.wait_timeout(state, wait_for) {
                    state = guard;
                } else {
                    break;
                }
            }
            if state.shutdown || shutdown.load(Ordering::Relaxed) {
                break;
            }
            let sweep = state.all_dirty || last_sweep.elapsed() >= poll_wait;
            if sweep {
                last_sweep = Instant::now();
            }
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

        parent_checked.fill(None);
        let mut routes_need_rebuild = false;

        for (idx, f) in files.iter_mut().enumerate() {
            if !dirty_flags[idx] {
                continue;
            }
            if is_periodic_sweep || !f.watch_installed {
                let p_idx = f.parent_idx;
                let now_installed = if let Some(cached) = parent_checked[p_idx] {
                    cached
                } else {
                    let parent = &unique_parents[p_idx];
                    let prev_id = watched_dirs.get(parent).copied();
                    let installed = ensure_parent_watch(
                        &mut watcher,
                        &mut watched_dirs,
                        parent,
                        false,
                        log_format,
                    );
                    parent_checked[p_idx] = Some(installed);
                    // Update canonical parent path for all routes sharing this directory if it was
                    // created or recreated.
                    if installed && watched_dirs.get(parent).copied() != prev_id {
                        let new_canon = fs::canonicalize(parent).ok();
                        let (lock, _) = &**wake;
                        if let Ok(mut state) = lock.lock() {
                            for route in &mut state.routes {
                                if route.parent == *parent {
                                    route.parent_canonical = new_canon.clone();
                                }
                            }
                            routes_need_rebuild = true;
                        }
                    }
                    installed
                };
                f.watch_installed = now_installed;
            }
            more_pending[idx] =
                poll_managed_file(f, &mut read_buf, tx, shutdown, log_format, pool.as_ref());
        }

        if routes_need_rebuild {
            let (lock, _) = &**wake;
            if let Ok(mut state) = lock.lock() {
                state.route_index = RouteIndex::build(&state.routes);
            }
        }
    }
}

/// Configuration for a supervised `journalctl --follow` log tailer thread.
#[derive(Debug, Clone)]
pub struct JournaldSourceSpec {
    pub source_id: usize,
    pub journalctl_bin: PathBuf,
    pub units: Vec<String>,
    pub syslog_identifier: Option<String>,
    pub matches: Vec<String>,
    pub log_format: LogFormat,
}

/// Spawn a supervised `journalctl --follow` reader thread with automatic restart backoff.
pub fn spawn_journald_tailer(
    spec: JournaldSourceSpec,
    tx: SyncSender<LogEvent>,
    shutdown: Arc<AtomicBool>,
    children: Arc<ChildRegistry>,
    pool: Option<BufferPool>,
) -> JoinHandle<()> {
    thread::Builder::new()
        .name(format!("tail-journal-{}", spec.source_id))
        .spawn(move || {
            run_journald_tailer(&spec, &tx, &shutdown, &children, pool.as_ref());
        })
        .expect("failed to spawn journald tailer thread")
}

pub fn build_journalctl_args(
    units: &[String],
    syslog_identifier: Option<&str>,
    matches: &[String],
) -> Vec<String> {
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
    for m in matches {
        args.push(m.clone());
    }
    args
}

fn format_journal_desc(
    units: &[String],
    syslog_identifier: Option<&str>,
    matches: &[String],
) -> String {
    let mut parts = Vec::new();
    if !units.is_empty() {
        parts.push(format!("units=[{}]", units.join(",")));
    }
    if let Some(ident) = syslog_identifier {
        parts.push(format!("identifier={ident}"));
    }
    if !matches.is_empty() {
        parts.push(format!("matches=[{}]", matches.join(",")));
    }
    if parts.is_empty() {
        "journald".to_string()
    } else {
        parts.join(" ")
    }
}

fn run_journald_tailer(
    spec: &JournaldSourceSpec,
    tx: &SyncSender<LogEvent>,
    shutdown: &Arc<AtomicBool>,
    children: &Arc<ChildRegistry>,
    pool: Option<&BufferPool>,
) {
    let source_id = spec.source_id;
    let journalctl_bin = spec.journalctl_bin.as_path();
    let units = spec.units.as_slice();
    let syslog_identifier = spec.syslog_identifier.as_deref();
    let matches = spec.matches.as_slice();
    let log_format = spec.log_format;

    let mut backoff = Duration::from_secs(1);
    let args = build_journalctl_args(units, syslog_identifier, matches);
    let desc = format_journal_desc(units, syslog_identifier, matches);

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
                    "matches": matches,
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
                let spawned_at = Instant::now();
                let stdout = child.stdout.take();
                let handle = children.register(child);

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
                if spawned_at.elapsed() >= Duration::from_secs(10) {
                    backoff = Duration::from_secs(1);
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
                            "matches": matches,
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
                            "matches": matches,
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
        let tailer = spawn_multiplexed_file_tailer(
            vec![FileSourceSpec {
                source_id: 0,
                path: log_path.clone(),
                start_at_end: true,
            }],
            tx,
            Arc::clone(&shutdown),
            LogFormat::Text,
            None,
        );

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
        tailer.wake_for_shutdown();
        tailer.join();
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
            parent_idx: 0,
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
        let args = build_journalctl_args(
            &["ssh.service".into(), "sshd.service".into()],
            Some("sshd"),
            &["CONTAINER_NAME=web".into()],
        );
        assert_eq!(
            args,
            vec![
                "--follow",
                "--lines=0",
                "--output=cat",
                "--unit=ssh.service",
                "--unit=sshd.service",
                "--identifier=sshd",
                "CONTAINER_NAME=web",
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

        // Overflow with `\r` at exact byte MAX_LINE_BUF_BYTES must preserve full length so
        // `JailMatcher::is_truncated` cannot be bypassed by trailing CR stripping.
        let mut cr_boundary = vec![b'Y'; MAX_LINE_BUF_BYTES - 1];
        cr_boundary.push(b'\r');
        cr_boundary.extend_from_slice(b"EXTRA\n");
        let single_out = chunker
            .push_bytes(&cr_boundary)
            .expect("expected single-chunk cr overflow");
        assert_eq!(single_out.len(), MAX_LINE_BUF_BYTES);

        let mut cr_part1 = vec![b'Z'; MAX_LINE_BUF_BYTES - 1];
        cr_part1.push(b'\r');
        assert!(chunker.push_bytes(&cr_part1).is_none());
        let multi_out = chunker
            .push_bytes(b"TAIL\n")
            .expect("expected multi-chunk cr overflow");
        assert_eq!(multi_out.len(), MAX_LINE_BUF_BYTES);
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
            parent_idx: 0,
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

    #[test]
    fn route_index_routes_exact_files_and_canonical_dirs_in_o1() {
        use std::time::Instant;

        let mut routes = Vec::with_capacity(256);
        for d in 0..16usize {
            let parent = PathBuf::from(format!("/var/log/svc-{d}"));
            let canon = if d == 0 {
                Some(PathBuf::from("/private/var/log/svc-0"))
            } else {
                None
            };
            for f in 0..16usize {
                let name = if f == 0 {
                    OsString::from("access.log")
                } else {
                    OsString::from(format!("worker-{f}.log"))
                };
                routes.push(WatchRoute {
                    parent: parent.clone(),
                    parent_canonical: canon.clone(),
                    file_name: Some(name),
                });
            }
        }
        let index = RouteIndex::build(&routes);
        let mut dirty = vec![false; routes.len()];
        let mut all_dirty = false;

        // Exact file event wakes ONLY the matching file (not colliding basenames in other dirs).
        let ev_exact =
            Event::new(notify::EventKind::Any).add_path(PathBuf::from("/var/log/svc-5/access.log"));
        assert!(index.mark_dirty(&ev_exact, &mut dirty, &mut all_dirty));
        assert!(!all_dirty);
        assert_eq!(
            dirty
                .iter()
                .enumerate()
                .filter_map(|(i, &d)| d.then_some(i))
                .collect::<Vec<_>>(),
            vec![5 * 16]
        );

        // Canonical symlinked parent path wakes exact file in svc-0.
        dirty.fill(false);
        let ev_canon = Event::new(notify::EventKind::Any)
            .add_path(PathBuf::from("/private/var/log/svc-0/worker-3.log"));
        assert!(index.mark_dirty(&ev_canon, &mut dirty, &mut all_dirty));
        assert_eq!(
            dirty
                .iter()
                .enumerate()
                .filter_map(|(i, &d)| d.then_some(i))
                .collect::<Vec<_>>(),
            vec![3]
        );

        // Directory-level event wakes all 16 files in svc-2.
        dirty.fill(false);
        let ev_dir = Event::new(notify::EventKind::Any).add_path(PathBuf::from("/var/log/svc-2"));
        assert!(index.mark_dirty(&ev_dir, &mut dirty, &mut all_dirty));
        assert_eq!(
            dirty.iter().filter(|&&d| d).count(),
            16,
            "directory event must wake all sibling files in that directory"
        );

        // Unrelated file in a watched directory wakes 0 files.
        dirty.fill(false);
        let ev_noise = Event::new(notify::EventKind::Any)
            .add_path(PathBuf::from("/var/log/svc-5/unrelated.tmp"));
        assert!(!index.mark_dirty(&ev_noise, &mut dirty, &mut all_dirty));
        assert!(dirty.iter().all(|&d| !d));

        // O(1) throughput check: 100,000 event routings across 256 watched files.
        let start = Instant::now();
        for _ in 0..50_000 {
            assert!(index.mark_dirty(&ev_exact, &mut dirty, &mut all_dirty));
            assert!(!index.mark_dirty(&ev_noise, &mut dirty, &mut all_dirty));
        }
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "O(1) route_index lookup too slow: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn poll_managed_file_idle_short_circuit_preserves_append_and_truncate() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("idle.log");
        fs::write(&log_path, "first\n").unwrap();

        let mut managed = ManagedFile {
            source_id: 0,
            path: log_path.clone(),
            parent_idx: 0,
            watch_installed: true,
            warned_non_regular: false,
            current: Some(OpenFile::open(&log_path, true).unwrap()),
        };

        let (tx, rx) = mpsc::sync_channel(8);
        let shutdown = AtomicBool::new(false);
        let mut read_buf = vec![0u8; READ_BUF_BYTES];

        // Idle poll: meta.len() == open.offset -> returns false and emits nothing.
        assert!(!poll_managed_file(
            &mut managed,
            &mut read_buf,
            &tx,
            &shutdown,
            LogFormat::Text,
            None,
        ));
        assert!(rx.try_recv().is_err());

        // Subsequent append is still read immediately.
        {
            let mut f = fs::OpenOptions::new().append(true).open(&log_path).unwrap();
            writeln!(f, "second").unwrap();
        }
        assert!(!poll_managed_file(
            &mut managed,
            &mut read_buf,
            &tx,
            &shutdown,
            LogFormat::Text,
            None,
        ));
        let ev = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(ev.lines().collect::<Vec<_>>(), vec!["second"]);
    }
}
