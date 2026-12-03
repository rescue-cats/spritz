use std::net::IpAddr;
use std::str::FromStr;
#[cfg(unix)]
use std::{
    fs, io,
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
        net::UnixDatagram,
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

use crate::util::{is_special_v4_net, is_special_v6_net};

/// Current local `AF_UNIX` IPC wire protocol version.
pub const IPC_PROTOCOL_VERSION: u8 = 1;
/// Current upstream HTTPS signal batch schema version.
pub const SIGNAL_BATCH_VERSION: u8 = 1;
/// Hard ceiling on events carried in a single upstream HTTPS signal batch.
pub const MAX_SIGNAL_BATCH_EVENTS: usize = 500;
/// Hard ceiling on a single IPC datagram payload (compact JSON, fits comfortably in one datagram).
pub const MAX_IPC_DATAGRAM_BYTES: usize = 4096;
/// Default local Unix datagram socket path for `spritz` -> `spritz-cloud` signal/status delivery.
pub const DEFAULT_SIGNAL_SOCKET_PATH: &str = "/run/spritz/signals.sock";

/// Versioned batch envelope posted by zero-capability `spritz-cloud` to an optional HTTPS
/// upstream collector / fleet aggregator (`[upstream]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalBatch {
    pub v: u8,
    pub sent_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    pub events: Vec<IpcEvent>,
}

pub fn validate_node_id(s: &str) -> Result<(), String> {
    if s.is_empty()
        || s.len() > 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "invalid node_id '{s}' (must be 1..=64 ASCII alphanumeric, '-', '_', or '.' chars)"
        ));
    }
    Ok(())
}

pub fn validate_signal_batch(batch: &SignalBatch) -> Result<(), String> {
    if batch.v != SIGNAL_BATCH_VERSION {
        return Err(format!("unsupported signal batch version {}", batch.v));
    }
    if let Some(ref node_id) = batch.node_id {
        validate_node_id(node_id)?;
    }
    if batch.events.is_empty() || batch.events.len() > MAX_SIGNAL_BATCH_EVENTS {
        return Err(format!(
            "signal batch event count {} outside 1..={MAX_SIGNAL_BATCH_EVENTS}",
            batch.events.len()
        ));
    }
    for event in &batch.events {
        validate_ipc_event(event)?;
    }
    Ok(())
}

/// Versioned local IPC events emitted non-blockingly by offline `spritz` core over `AF_UNIX`
/// `SOCK_DGRAM` to zero-capability `spritz-cloud` (or any local consumer).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcEvent {
    /// Emitted immediately after `spritz` commits a ban to kernel `nftables`.
    Ban {
        v: u8,
        ts_unix: u64,
        jail: String,
        target: String,
        family: String,
        timeout_secs: u64,
        strike: u32,
        coalesced: bool,
    },
    /// Periodic health & cardinality snapshot emitted by `spritz` so zero-cap `spritz-cloud`
    /// can report fleet health without holding `CAP_NET_ADMIN`.
    StatusSnapshot {
        v: u8,
        ts_unix: u64,
        table: String,
        active_bans: usize,
        feed_v4_cidrs: usize,
        feed_v6_cidrs: usize,
        jails_count: usize,
        feeds_count: usize,
    },
}

fn validate_ipc_label(s: &str, field: &str) -> Result<(), String> {
    if s.is_empty()
        || s.len() > 64
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '/' | ' '))
    {
        return Err(format!("invalid IPC {field} '{s}'"));
    }
    Ok(())
}

fn validate_ipc_target(target: &str, family: &str) -> Result<(), String> {
    if family != "ipv4" && family != "ipv6" {
        return Err(format!("invalid IPC family '{family}'"));
    }
    let net = if target.contains('/') {
        IpNet::from_str(target).map_err(|_| format!("invalid IPC target CIDR '{target}'"))?
    } else {
        let ip =
            IpAddr::from_str(target).map_err(|_| format!("invalid IPC target IP '{target}'"))?;
        match ip {
            IpAddr::V4(v4) => IpNet::V4(Ipv4Net::new(v4, 32).expect("valid /32")),
            IpAddr::V6(v6) => IpNet::V6(Ipv6Net::new(v6, 128).expect("valid /128")),
        }
    };
    match net {
        IpNet::V4(v4) => {
            if family != "ipv4" {
                return Err(format!(
                    "IPC family '{family}' does not match IPv4 target '{target}'"
                ));
            }
            if is_special_v4_net(v4.trunc()) {
                return Err(format!(
                    "refusing special/non-routable IPC target '{target}'"
                ));
            }
        }
        IpNet::V6(v6) => {
            if family != "ipv6" {
                return Err(format!(
                    "IPC family '{family}' does not match IPv6 target '{target}'"
                ));
            }
            if is_special_v6_net(v6.trunc()) {
                return Err(format!(
                    "refusing special/non-routable IPC target '{target}'"
                ));
            }
        }
    }
    Ok(())
}

pub fn validate_ipc_event(event: &IpcEvent) -> Result<(), String> {
    match event {
        IpcEvent::Ban {
            v,
            jail,
            target,
            family,
            timeout_secs,
            strike,
            ..
        } => {
            if *v != IPC_PROTOCOL_VERSION {
                return Err(format!("unsupported IPC protocol version {v}"));
            }
            validate_ipc_label(jail, "jail")?;
            validate_ipc_target(target, family)?;
            if *timeout_secs == 0 {
                return Err("IPC ban timeout_secs must be >= 1".into());
            }
            if *strike == 0 {
                return Err("IPC ban strike must be >= 1".into());
            }
            Ok(())
        }
        IpcEvent::StatusSnapshot { v, table, .. } => {
            if *v != IPC_PROTOCOL_VERSION {
                return Err(format!("unsupported IPC protocol version {v}"));
            }
            validate_ipc_label(table, "table")?;
            Ok(())
        }
    }
}

/// Validate and serialize an `IpcEvent` into a compact JSON datagram (`<= MAX_IPC_DATAGRAM_BYTES`).
pub fn encode_ipc_datagram(event: &IpcEvent) -> Result<Vec<u8>, String> {
    validate_ipc_event(event)?;
    let bytes =
        serde_json::to_vec(event).map_err(|e| format!("failed to serialize IPC event: {e}"))?;
    if bytes.len() > MAX_IPC_DATAGRAM_BYTES {
        return Err(format!(
            "encoded IPC event ({} bytes) exceeds limit of {MAX_IPC_DATAGRAM_BYTES} bytes",
            bytes.len()
        ));
    }
    Ok(bytes)
}

/// Decode and strictly validate a received IPC datagram.
pub fn decode_ipc_datagram(bytes: &[u8]) -> Result<IpcEvent, String> {
    if bytes.is_empty() || bytes.len() > MAX_IPC_DATAGRAM_BYTES {
        return Err(format!(
            "IPC datagram size {} outside 1..={MAX_IPC_DATAGRAM_BYTES}",
            bytes.len()
        ));
    }
    let event: IpcEvent =
        serde_json::from_slice(bytes).map_err(|e| format!("invalid IPC JSON datagram: {e}"))?;
    validate_ipc_event(&event)?;
    Ok(event)
}

/// Non-blocking, fire-and-forget `AF_UNIX` `SOCK_DGRAM` emitter used by `spritz` core.
/// Never blocks, reconnects, or stalls kernel ban writes if the receiver is absent or slow.
#[cfg(unix)]
pub struct SignalEmitter {
    socket: UnixDatagram,
    target_path: PathBuf,
}

#[cfg(unix)]
impl SignalEmitter {
    pub fn new(target_path: PathBuf) -> Result<Self, String> {
        let socket = UnixDatagram::unbound()
            .map_err(|e| format!("failed to create unbound AF_UNIX datagram socket: {e}"))?;
        socket
            .set_nonblocking(true)
            .map_err(|e| format!("failed to set AF_UNIX socket non-blocking: {e}"))?;
        Ok(Self {
            socket,
            target_path,
        })
    }

    pub fn target_path(&self) -> &Path {
        &self.target_path
    }

    /// Encode and send `event` without blocking. Returns `true` if the kernel accepted the datagram.
    pub fn try_send(&self, event: &IpcEvent) -> bool {
        let Ok(payload) = encode_ipc_datagram(event) else {
            return false;
        };
        self.socket.send_to(&payload, &self.target_path).is_ok()
    }
}

/// Bounded `AF_UNIX` `SOCK_DGRAM` listener used by zero-capability `spritz-cloud`.
#[cfg(unix)]
pub struct SignalListener {
    socket: UnixDatagram,
    path: PathBuf,
    bound_id: Option<(u64, u64)>,
}

#[cfg(unix)]
static BIND_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
impl SignalListener {
    /// Bind an `AF_UNIX` datagram socket at `path` with POSIX `mode` (e.g. `0o620` or `0o660`).
    /// Safely removes a stale socket inode if one exists, while refusing to overwrite non-sockets.
    pub fn bind(path: PathBuf, mode: u32) -> Result<Self, String> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if path.parent().is_some_and(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create parent directory '{}': {e}",
                    parent.display()
                )
            })?;
        }
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.file_type().is_socket() {
                    return Err(format!(
                        "refusing to replace non-socket path '{}' for signal_socket",
                        path.display()
                    ));
                }
                fs::remove_file(&path).map_err(|e| {
                    format!("failed to remove stale socket '{}': {e}", path.display())
                })?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "failed to inspect signal_socket '{}': {e}",
                    path.display()
                ));
            }
        }

        // Bind inside a private 0700 staging directory, apply `mode` before publishing, and
        // publish atomically via `hard_link` (which fails with EEXIST if a non-socket races in).
        // Fall back to direct bind only when the staging path would exceed `sun_path` (107 bytes).
        let seq = BIND_SEQ.fetch_add(1, Ordering::Relaxed);
        let stage_dir = parent.join(format!(".s{}-{seq}", std::process::id()));
        let stage_sock = stage_dir.join("s");

        let socket = if stage_sock.as_os_str().len() < 107 {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&stage_dir)
                .map_err(|e| {
                    format!(
                        "failed to create staging dir '{}' for signal_socket: {e}",
                        stage_dir.display()
                    )
                })?;
            let bind_res = (|| -> Result<UnixDatagram, String> {
                let sock = UnixDatagram::bind(&stage_sock).map_err(|e| {
                    format!("failed to bind signal_socket '{}': {e}", path.display())
                })?;
                fs::set_permissions(&stage_sock, fs::Permissions::from_mode(mode)).map_err(
                    |e| {
                        format!(
                            "failed to chmod {:04o} on signal_socket '{}': {e}",
                            mode,
                            path.display()
                        )
                    },
                )?;
                fs::hard_link(&stage_sock, &path).map_err(|e| {
                    format!("failed to publish signal_socket '{}': {e}", path.display())
                })?;
                Ok(sock)
            })();
            let _ = fs::remove_file(&stage_sock);
            let _ = fs::remove_dir(&stage_dir);
            bind_res?
        } else {
            let sock = UnixDatagram::bind(&path)
                .map_err(|e| format!("failed to bind signal_socket '{}': {e}", path.display()))?;
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).map_err(|e| {
                if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_socket()) {
                    let _ = fs::remove_file(&path);
                }
                format!(
                    "failed to chmod {:04o} on signal_socket '{}': {e}",
                    mode,
                    path.display()
                )
            })?;
            sock
        };

        let bound_id = fs::symlink_metadata(&path).ok().map(|m| (m.dev(), m.ino()));
        socket
            .set_read_timeout(Some(Duration::from_millis(250)))
            .map_err(|e| format!("failed to configure signal_socket read timeout: {e}"))?;

        Ok(Self {
            socket,
            path,
            bound_id,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Receive and validate one datagram, returning `Ok(None)` on read timeout.
    pub fn recv_event(&self) -> Result<Option<IpcEvent>, String> {
        let mut buf = [0u8; MAX_IPC_DATAGRAM_BYTES + 1];
        match self.socket.recv(&mut buf) {
            Ok(n) => {
                if n > MAX_IPC_DATAGRAM_BYTES {
                    return Err(format!(
                        "received oversized IPC datagram (> {MAX_IPC_DATAGRAM_BYTES} bytes)"
                    ));
                }
                decode_ipc_datagram(&buf[..n]).map(Some)
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(format!("failed reading signal_socket: {e}")),
        }
    }
}

#[cfg(unix)]
impl Drop for SignalListener {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            let same_inode = self
                .bound_id
                .is_none_or(|id| (meta.dev(), meta.ino()) == id);
            if meta.file_type().is_socket() && same_inode {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_decodes_and_validates_ipc_events_and_rejects_bad_inputs() {
        let ban = IpcEvent::Ban {
            v: IPC_PROTOCOL_VERSION,
            ts_unix: 1_800_000_000,
            jail: "sshd".into(),
            target: "198.51.100.77".into(),
            family: "ipv4".into(),
            timeout_secs: 3600,
            strike: 2,
            coalesced: false,
        };
        let wire = encode_ipc_datagram(&ban).unwrap();
        assert_eq!(decode_ipc_datagram(&wire).unwrap(), ban);

        let snap = IpcEvent::StatusSnapshot {
            v: IPC_PROTOCOL_VERSION,
            ts_unix: 1_800_000_060,
            table: "spritz".into(),
            active_bans: 12,
            feed_v4_cidrs: 500,
            feed_v6_cidrs: 10,
            jails_count: 3,
            feeds_count: 1,
        };
        let wire_snap = encode_ipc_datagram(&snap).unwrap();
        assert_eq!(decode_ipc_datagram(&wire_snap).unwrap(), snap);

        // Reject special/loopback target and wrong protocol version
        let bad_ip = IpcEvent::Ban {
            v: IPC_PROTOCOL_VERSION,
            ts_unix: 1,
            jail: "sshd".into(),
            target: "127.0.0.1".into(),
            family: "ipv4".into(),
            timeout_secs: 60,
            strike: 1,
            coalesced: false,
        };
        assert!(encode_ipc_datagram(&bad_ip).is_err());

        let bad_ver = br#"{"type":"status_snapshot","v":99,"ts_unix":1,"table":"spritz","active_bans":0,"feed_v4_cidrs":0,"feed_v6_cidrs":0,"jails_count":1,"feeds_count":0}"#;
        assert!(decode_ipc_datagram(bad_ver).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn unix_datagram_emitter_and_listener_round_trip_and_refuse_regular_file() {
        let dir = std::env::temp_dir().join(format!("spritz-ipc-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Refuse to overwrite an existing regular file
        let regular = dir.join("not-a-socket");
        fs::write(&regular, b"keep-me").unwrap();
        assert!(SignalListener::bind(regular.clone(), 0o620).is_err());
        assert_eq!(fs::read(&regular).unwrap(), b"keep-me");

        // Non-blocking emitter does not fail/hang when listener is not bound yet
        let sock_path = dir.join("signals.sock");
        let emitter = SignalEmitter::new(sock_path.clone()).unwrap();
        let ev = IpcEvent::Ban {
            v: IPC_PROTOCOL_VERSION,
            ts_unix: 1_800_000_000,
            jail: "sshd".into(),
            target: "2001:db8:cafe:1234::/64".into(),
            family: "ipv6".into(),
            timeout_secs: 7200,
            strike: 1,
            coalesced: false,
        };
        assert!(!emitter.try_send(&ev));

        // Bind listener, send & receive
        let listener = SignalListener::bind(sock_path.clone(), 0o660).unwrap();
        assert!(emitter.try_send(&ev));
        let received = listener.recv_event().unwrap().unwrap();
        assert_eq!(received, ev);

        // Drop removes socket file cleanly
        drop(listener);
        assert!(!sock_path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validates_signal_batch_envelope_and_rejects_bad_node_id_or_events() {
        let ban = IpcEvent::Ban {
            v: IPC_PROTOCOL_VERSION,
            ts_unix: 1_800_000_000,
            jail: "sshd".into(),
            target: "198.51.100.77".into(),
            family: "ipv4".into(),
            timeout_secs: 3600,
            strike: 1,
            coalesced: false,
        };
        let batch = SignalBatch {
            v: SIGNAL_BATCH_VERSION,
            sent_at_unix: 1_800_000_005,
            node_id: Some("edge-eu-01.prod".into()),
            events: vec![ban.clone()],
        };
        validate_signal_batch(&batch).unwrap();
        let raw = serde_json::to_vec(&batch).unwrap();
        let decoded: SignalBatch = serde_json::from_slice(&raw).unwrap();
        assert_eq!(decoded, batch);

        // Anonymous batch omits node_id in JSON
        let anon = SignalBatch {
            v: SIGNAL_BATCH_VERSION,
            sent_at_unix: 1_800_000_005,
            node_id: None,
            events: vec![ban.clone()],
        };
        validate_signal_batch(&anon).unwrap();
        assert!(!serde_json::to_string(&anon).unwrap().contains("node_id"));

        // Reject empty batch, bad node_id, and bad inner event
        let empty = SignalBatch {
            v: SIGNAL_BATCH_VERSION,
            sent_at_unix: 1,
            node_id: None,
            events: Vec::new(),
        };
        assert!(validate_signal_batch(&empty).is_err());
        assert!(validate_node_id("bad node/id").is_err());

        let bad_inner = SignalBatch {
            v: SIGNAL_BATCH_VERSION,
            sent_at_unix: 1,
            node_id: Some("ok-node".into()),
            events: vec![IpcEvent::Ban {
                v: IPC_PROTOCOL_VERSION,
                ts_unix: 1,
                jail: "sshd".into(),
                target: "169.254.169.254".into(),
                family: "ipv4".into(),
                timeout_secs: 60,
                strike: 1,
                coalesced: false,
            }],
        };
        assert!(validate_signal_batch(&bad_inner).is_err());
    }
}
