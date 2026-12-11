//! Authenticated local IPC between `uncentral` (control plane) and `uncentral-seeder`
//! (least-privilege sandboxed worker).
//!
//! Security properties:
//! - Unix Domain Socket with `0600` permissions inside a `0700` directory + peer UID verification
//!   via `LOCAL_PEERCRED` (macOS) / `SO_PEERCRED` (Linux).
//! - Windows loopback/local authenticated transport with 256-bit constant-time session token.
//! - Length-prefixed JSON framing with a strict 4 MiB maximum frame limit.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uncentral_core::{HybridInfoHash, NetworkMode, SeedingStrength};
use uncentral_crypto::ct_eq_token;

/// Maximum permitted IPC frame payload (4 MiB) to prevent memory exhaustion.
pub const MAX_IPC_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Environment variable name used solely when passing the token over a child-private channel
/// (never via command-line arguments).
pub const IPC_TOKEN_ENV: &str = "UNCENTRAL_IPC_SESSION_TOKEN";

/// IPC transport and authentication errors.
#[derive(Debug, Error)]
pub enum IpcError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("ipc frame exceeds maximum allowed size ({0} bytes)")]
    FrameTooLarge(usize),
    #[error("ipc authentication failed")]
    AuthenticationFailed,
    #[error("ipc peer uid mismatch: expected {expected}, got {actual}")]
    PeerUidMismatch { expected: u32, actual: u32 },
    #[error("ipc connection closed")]
    Closed,
}

/// Commands sent from `uncentral` control plane to `uncentral-seeder`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SeederCommand {
    /// Initial handshake carrying hex-encoded 256-bit ephemeral session token.
    Authenticate { token_hex: String },
    /// Apply Everyday or Stealth network policy (Stealth disables UDP/DHT/LSD/uTP/UPnP).
    SetNetworkMode { mode: NetworkMode },
    /// Update live upload/connection/disk budget from the adaptive controller.
    ApplyBudget {
        paused: bool,
        max_upload_bps: u64,
        max_connections: u16,
        super_seed_rare: bool,
    },
    /// Add or resume a verified model torrent for seeding (read-only roots).
    AddSeed {
        model_id: String,
        infohash: HybridInfoHash,
        torrent_bytes: Vec<u8>,
        file_paths: Vec<(String, PathBuf)>,
        web_seed_url: Option<String>,
        super_seeding: bool,
    },
    /// Remove a model torrent from active seeding.
    RemoveSeed { model_id: String },
    /// Register a verified model's zero-copy UnixFS index with the embedded IPFS P2P engine.
    AddIpfsSeed {
        model_id: String,
        root_cid: String,
        index_path: PathBuf,
        file_paths: Vec<(String, PathBuf)>,
    },
    /// Stop providing a model over the embedded IPFS P2P engine.
    RemoveIpfsSeed { model_id: String },
    /// Download a model using swarm + BEP-19 web seeds into an authorized staging directory.
    StartDownload {
        request_id: String,
        infohash: HybridInfoHash,
        torrent_bytes: Option<Vec<u8>>,
        web_seed_url: Option<String>,
        file_specs: Vec<(String, u64, Option<String>)>,
        staging_dir: PathBuf,
    },
    /// Request an immediate snapshot of swarm metrics.
    QueryMetrics,
    /// Graceful shutdown.
    Shutdown,
}

/// Events and responses sent from `uncentral-seeder` back to `uncentral`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SeederEvent {
    Authenticated {
        pid: u32,
        engine_name: String,
    },
    Ack {
        detail: String,
    },
    MetricsSnapshot {
        total_uploaded_bytes: u64,
        current_upload_bps: u64,
        active_torrents: Vec<TorrentSwarmMetric>,
        stealth_active: bool,
        udp_disabled: bool,
        #[serde(default)]
        ipfs_p2p_active: bool,
        #[serde(default)]
        ipfs_peer_id: Option<String>,
        #[serde(default)]
        ipfs_listen_addrs: Vec<String>,
        #[serde(default)]
        ipfs_uploaded_bytes: u64,
        #[serde(default)]
        ipfs_connected_peers: u32,
        #[serde(default)]
        ipfs_hosted_cids: Vec<(String, String)>,
    },
    DownloadProgress {
        request_id: String,
        bytes_downloaded: u64,
        total_bytes: u64,
        completed: bool,
        error: Option<String>,
    },
    Error {
        message: String,
    },
}

/// Per-torrent live metrics reported by `uncentral-seeder`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorrentSwarmMetric {
    pub model_id: String,
    pub infohash_canonical: String,
    pub uploaded_bytes: u64,
    pub upload_bps: u64,
    pub connected_peers: u32,
    pub estimated_seeders: u32,
    pub super_seeding: bool,
}

/// Writes one length-prefixed JSON frame onto an async stream.
pub async fn write_frame<W, T>(writer: &mut W, msg: &T) -> Result<(), IpcError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let bytes = serde_json::to_vec(msg)?;
    if bytes.len() > MAX_IPC_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge(bytes.len()));
    }
    let len = bytes.len() as u32;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads one length-prefixed JSON frame from an async stream.
pub async fn read_frame<R, T>(reader: &mut R) -> Result<T, IpcError>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(IpcError::Closed),
        Err(e) => return Err(IpcError::Io(e)),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_IPC_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge(len));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(serde_json::from_slice(&payload)?)
}

/// Authenticates an incoming first command against `expected_token` in constant time.
pub fn verify_auth_command(cmd: &SeederCommand, expected_token: &[u8; 32]) -> Result<(), IpcError> {
    match cmd {
        SeederCommand::Authenticate { token_hex } => {
            let decoded = hex::decode(token_hex).map_err(|_| IpcError::AuthenticationFailed)?;
            if ct_eq_token(&decoded, expected_token) {
                Ok(())
            } else {
                Err(IpcError::AuthenticationFailed)
            }
        }
        _ => Err(IpcError::AuthenticationFailed),
    }
}

/// Unix Domain Socket IPC endpoint helper (`0600` socket + peer UID enforcement).
#[cfg(unix)]
pub mod unix_transport {
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::{UnixListener, UnixStream};

    use super::{IpcError, Path};

    /// Binds a `0600` Unix Domain Socket at `path`, removing any stale socket file first.
    pub fn bind_secure_socket(path: &Path) -> Result<UnixListener, IpcError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
        if let Ok(meta) = path.symlink_metadata() {
            if meta.file_type().is_dir() {
                return Err(IpcError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "IPC socket path points to a directory",
                )));
            }
            std::fs::remove_file(path)?;
        }
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        Ok(listener)
    }

    /// Verifies that the connected Unix socket peer runs under the exact same OS UID.
    pub fn verify_peer_same_uid(stream: &UnixStream) -> Result<(), IpcError> {
        let cred = stream.peer_cred()?;
        // SAFETY: `geteuid` is an always-safe POSIX syscall returning the effective UID.
        let my_uid = unsafe { libc::geteuid() };
        let peer_uid = cred.uid();
        if peer_uid != my_uid {
            return Err(IpcError::PeerUidMismatch {
                expected: my_uid,
                actual: peer_uid,
            });
        }
        Ok(())
    }
}

/// Computes the default local runtime IPC socket path for the current user (`uncentral-seeder`).
pub fn default_socket_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("uncentral-seeder.sock")
}

/// Computes the default local runtime IPC socket path for the headless daemon control plane.
pub fn default_daemon_socket_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("uncentral-daemon.sock")
}

/// Computes the default PID file path for the headless daemon.
pub fn default_daemon_pid_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("uncentral-daemon.pid")
}

/// Computes the default endpoint descriptor path for non-Unix daemon IPC.
pub fn default_daemon_endpoint_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("uncentral-daemon.endpoint")
}

/// High-level operational state of the Uncentral daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonState {
    /// Actively seeding one or more models.
    Seeding,
    /// Ready and idle (no active seeds or waiting for models).
    Idle,
    /// Paused due to user pause, battery, thermal pressure, or metered network.
    Paused,
    /// Stealth mode active (Tor / VPN SOCKS5 only, UDP disabled).
    Stealth,
    /// Panic mode active or critical alert.
    Alert,
}

impl std::fmt::Display for DaemonState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Seeding => f.write_str("seeding"),
            Self::Idle => f.write_str("idle"),
            Self::Paused => f.write_str("paused"),
            Self::Stealth => f.write_str("stealth"),
            Self::Alert => f.write_str("alert"),
        }
    }
}

/// Live or recent download job tracked by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonDownloadJob {
    pub id: String,
    pub repo_id: String,
    pub is_dataset: bool,
    pub status: String,
    pub source: String,
    pub message: String,
}

/// Live per-model state exposed by the daemon control plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonModelSnapshot {
    pub id: String,
    pub name: String,
    pub repo_id: Option<String>,
    pub revision: Option<String>,
    pub ecosystem: String,
    pub size_bytes: u64,
    pub license: String,
    pub auto_seed_eligible: bool,
    pub verified: bool,
    pub corrupted: bool,
    pub quarantine_reason: Option<String>,
    pub seeding_enabled: bool,
    pub uploaded_bytes: u64,
    pub upload_bps: u64,
    pub connected_peers: u32,
    pub estimated_seeders: u32,
    pub infohash_v2: Option<String>,
    pub magnet_uri: Option<String>,
    pub web_seed_url: Option<String>,
    #[serde(default)]
    pub ipfs_cid: Option<String>,
}

/// Pinned-witness-verified endangered OpenFace Tier-0 model or dataset surfaced for rescue seeding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonEndangeredEntry {
    pub repo_id: String,
    pub repo_type: String,
    pub revision: String,
    pub size_bytes: u64,
    pub license: String,
    pub seeder_count: u32,
    pub health: String,
    pub verified_witnesses: usize,
    pub infohash_v2: String,
    pub magnet_uri: String,
    pub web_seed_url: Option<String>,
    pub summary: Option<String>,
}

/// Full zero-PII live snapshot of the running Uncentral daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonSnapshot {
    pub pid: u32,
    pub uptime_secs: u64,
    pub state: DaemonState,
    pub headline: String,
    pub adaptive_reason: String,
    pub identity_fingerprint: String,
    pub points_total: u64,
    pub streak_days: u32,
    pub badges_count: u32,
    pub signed_proofs_count: u64,
    pub shared_bytes_month: u64,
    pub total_bytes_uploaded: u64,
    pub current_upload_bps: u64,
    pub max_upload_bps: u64,
    pub total_connected_peers: u32,
    pub seeder_running: bool,
    pub mirror_endpoint: Option<String>,
    pub sharing_enabled: bool,
    pub strength: SeedingStrength,
    pub stealth_mode: bool,
    pub socks5_proxy: Option<String>,
    pub panic_active: bool,
    pub scanning: bool,
    pub models: Vec<DaemonModelSnapshot>,
    pub active_downloads: Vec<DaemonDownloadJob>,
    #[serde(default)]
    pub endangered_openface: Vec<DaemonEndangeredEntry>,
    #[serde(default)]
    pub ipfs_enabled: bool,
    #[serde(default)]
    pub ipfs_gateway_endpoint: Option<String>,
    #[serde(default)]
    pub ipfs_p2p_active: bool,
    #[serde(default)]
    pub ipfs_peer_id: Option<String>,
    #[serde(default)]
    pub ipfs_listen_addrs: Vec<String>,
    #[serde(default)]
    pub ipfs_uploaded_bytes: u64,
    #[serde(default)]
    pub ipfs_connected_peers: u32,
}

/// Control requests sent from `uncentral-ctl` to a running headless daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum DaemonRequest {
    /// Lightweight liveness check.
    Ping,
    /// Fetch the full live status, models, swarm metrics, and active downloads.
    GetSnapshot,
    /// Enable or pause master seeding.
    SetSharing { enabled: bool },
    /// Update adaptive seeding strength (`gentle`, `balanced`, `helpful`).
    SetStrength { strength: SeedingStrength },
    /// Toggle Stealth mode and optionally update the SOCKS5 proxy address.
    SetStealth {
        enabled: bool,
        socks5_proxy: Option<String>,
    },
    /// Enable or disable seeding for a specific detected model (by ID, repo ID, or display name).
    SetModelSeeding { model_query: String, enabled: bool },
    /// Queue a background download job inside the daemon.
    StartDownload {
        repo_id: String,
        rev: String,
        is_dataset: bool,
        magnet: Option<String>,
    },
    /// Trigger an immediate background rescan of local model caches.
    RescanNow,
    /// Immediately kill seeder, stop mDNS, wipe staging & transient state, optionally rotate ID.
    PanicStop { rotate_identity: bool },
    /// Gracefully shut down the daemon and its child seeder process.
    Shutdown,
}

/// Responses returned by the headless daemon over local control IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DaemonResponse {
    Pong {
        pid: u32,
        uptime_secs: u64,
    },
    Snapshot {
        snapshot: Box<DaemonSnapshot>,
    },
    Ack {
        message: String,
        snapshot: Option<Box<DaemonSnapshot>>,
    },
    Error {
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use uncentral_crypto::generate_session_token;

    #[tokio::test]
    async fn authenticated_unix_ipc_roundtrip_and_rejects_bad_token() {
        #[cfg(unix)]
        {
            let dir = tempfile::tempdir().unwrap();
            let sock = dir.path().join("test.sock");
            let token = generate_session_token();
            let listener = unix_transport::bind_secure_socket(&sock).unwrap();

            let server_token = *token;
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                unix_transport::verify_peer_same_uid(&stream).unwrap();
                let first: SeederCommand = read_frame(&mut stream).await.unwrap();
                verify_auth_command(&first, &server_token)?;
                write_frame(
                    &mut stream,
                    &SeederEvent::Authenticated {
                        pid: std::process::id(),
                        engine_name: String::from("test-engine"),
                    },
                )
                .await?;
                Ok::<(), IpcError>(())
            });

            let mut client = tokio::net::UnixStream::connect(&sock).await.unwrap();
            write_frame(
                &mut client,
                &SeederCommand::Authenticate {
                    token_hex: hex::encode(*token),
                },
            )
            .await
            .unwrap();
            let resp: SeederEvent = read_frame(&mut client).await.unwrap();
            assert!(matches!(resp, SeederEvent::Authenticated { .. }));
            server.await.unwrap().unwrap();

            // Verify wrong token is rejected
            let bad_cmd = SeederCommand::Authenticate {
                token_hex: "00".repeat(32),
            };
            assert!(verify_auth_command(&bad_cmd, &token).is_err());
        }

        #[cfg(not(unix))]
        {
            let token = generate_session_token();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            let server_token = *token;
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let first: SeederCommand = read_frame(&mut stream).await.unwrap();
                verify_auth_command(&first, &server_token)?;
                write_frame(
                    &mut stream,
                    &SeederEvent::Authenticated {
                        pid: std::process::id(),
                        engine_name: String::from("test-engine"),
                    },
                )
                .await?;
                Ok::<(), IpcError>(())
            });

            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            write_frame(
                &mut client,
                &SeederCommand::Authenticate {
                    token_hex: hex::encode(*token),
                },
            )
            .await
            .unwrap();
            let resp: SeederEvent = read_frame(&mut client).await.unwrap();
            assert!(matches!(resp, SeederEvent::Authenticated { .. }));
            server.await.unwrap().unwrap();

            let bad_cmd = SeederCommand::Authenticate {
                token_hex: "00".repeat(32),
            };
            assert!(verify_auth_command(&bad_cmd, &token).is_err());
        }
    }
}
