//! Headless Uncentral background daemon and control plane.
//!
//! Supervises the isolated `uncentral-seeder` BitTorrent worker, watches and hashes local model
//! and dataset caches, enforces license & anti-malware policies, evaluates adaptive upload
//! budgets, broadcasts anonymous Nostr NIP-94 / LAN mDNS listings, signs hourly contribution
//! proofs, optionally serves the loopback `HF_ENDPOINT` mirror, and exposes a UID-authenticated
//! local control IPC socket for `uncentral-ctl`.

pub mod client;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use chrono::{Datelike, Local, Timelike};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, warn};
use uncentral_adaptive::{AdaptiveState, SeedingBudget, evaluate_budget};
use uncentral_agent::hf_mirror::{LocalHfMirror, MirrorConfig};
use uncentral_agent::planner::{
    ModelEnsureSpec, ProfileParam, download_magnet_to_hf_cache, ensure_model_for_mirror,
};
use uncentral_core::{
    AppConfig, DetectedModel, IpfsChunkProfile, ModelEcosystem, NetworkMode, SeedingStrength,
    StealthConfig, VerificationStatus, format_bytes_human,
};
use uncentral_crypto::{LocalIdentity, generate_session_token};
use uncentral_discovery::openface::{
    OpenFaceListing, fetch_openface_endangered, select_rescue_candidates,
};
use uncentral_discovery::pirateface::{
    PirateFaceListing, fetch_pirateface_torrent, lookup_pirateface_listing,
};
use uncentral_discovery::{
    LanCatalogBeacon, build_anonymous_nip94_model_event_with_ipfs, publish_to_relay,
};
use uncentral_hasher::{
    SynthesizedTorrent, adopt_verified_external_torrent, apply_official_sha256_map,
    fetch_hf_official_sha256_map_for_kind, hash_and_verify_model, load_cached_adopted_torrent,
    synthesize_hybrid_torrent,
};
use uncentral_ipc::{
    DaemonDownloadJob, DaemonEndangeredEntry, DaemonModelSnapshot, DaemonRequest, DaemonResponse,
    DaemonSnapshot, DaemonState, IPC_TOKEN_ENV, SeederCommand, SeederEvent, TorrentSwarmMetric,
    default_daemon_endpoint_path, default_daemon_pid_path, default_daemon_socket_path,
    default_socket_path, read_frame, verify_auth_command, write_frame,
};
use uncentral_ipfs::{
    HostedIpfsModel, IpfsGatewayServer, IpfsGatewayState, UnixFsIndex, index_or_load_model_ipfs,
    ipfs_indices_dir,
};
use uncentral_platform::{
    AppPaths, collect_system_snapshot, detect_hash_concurrency_for_path,
    load_or_create_master_key_with_fallback, set_launch_at_login,
};
use uncentral_points::{LocalPointsState, ModelEpochSample, finalize_epoch_and_sign};
use uncentral_scanner::{ModelWatcher, ScanRoots, scan_all_async};
use uncentral_storage::{EncryptedStore, OverrideAction, OverrideEvent};

/// Runtime configuration for the headless Uncentral daemon.
#[derive(Debug, Clone)]
pub struct DaemonOptions {
    /// BitTorrent TCP listen port passed to `uncentral-seeder` (`0` = ephemeral OS port).
    pub port: u16,
    /// Additional local model/dataset directories to scan alongside defaults and persisted config.
    pub extra_scan_dirs: Vec<PathBuf>,
    /// Force Stealth mode (Tor / SOCKS5 only, UDP/DHT/LSD disabled) on daemon startup.
    pub force_stealth: bool,
    /// Optional explicit SOCKS5 proxy address (`host:port`) when forcing Stealth mode.
    pub socks5_proxy: Option<String>,
    /// Optional loopback port to also host the local `HF_ENDPOINT` mirror inside the daemon.
    pub mirror_port: Option<u16>,
    /// When `mirror_port` is set, strictly disable huggingface.co fallback (local + P2P only).
    pub offline_p2p_only: bool,
    /// Optional explicit path to `uncentral-seeder` binary (defaults to sibling / `UNCENTRAL_SEEDER_BIN` / PATH).
    pub seeder_bin: Option<PathBuf>,
    /// Expose the local UID-authenticated control IPC socket (`uncentral-daemon.sock`).
    pub enable_control_ipc: bool,
    /// Skip spawning `uncentral-seeder` (useful for lightweight dry-run or test environments).
    pub disable_seeder: bool,
    /// Optional disk budget in GiB for autonomously rescuing verified, permissive-licensed
    /// OpenFace endangered Tier-0 models/datasets (`None` = disabled).
    pub rescue_budget_gb: Option<u64>,
    /// Enable self-contained IPFS indexing, Trustless HTTP Gateway, and optional libp2p Bitswap/DHT.
    pub enable_ipfs: bool,
    /// Optional libp2p Bitswap/Kademlia listen port (`0` = ephemeral; passed to `uncentral-seeder`).
    pub ipfs_p2p_port: Option<u16>,
    /// Optional bind address for the embedded zero-copy HTTP Trustless Gateway (e.g. `127.0.0.1:8089`).
    pub ipfs_gateway_bind: Option<String>,
    /// Optional UnixFS chunking profile override (`auto`, `compat`, `fast`).
    pub ipfs_chunk_profile: Option<IpfsChunkProfile>,
}

impl Default for DaemonOptions {
    fn default() -> Self {
        Self {
            port: 0,
            extra_scan_dirs: Vec::new(),
            force_stealth: false,
            socks5_proxy: None,
            mirror_port: None,
            offline_p2p_only: false,
            seeder_bin: None,
            enable_control_ipc: true,
            disable_seeder: false,
            rescue_budget_gb: None,
            enable_ipfs: false,
            ipfs_p2p_port: None,
            ipfs_gateway_bind: None,
            ipfs_chunk_profile: None,
        }
    }
}

/// Control actions sent into the daemon event loop (from local IPC or embedded frontends).
#[derive(Debug)]
pub enum ControlAction {
    ToggleMasterSeeding,
    SetSharing(bool),
    SetStrength(SeedingStrength),
    ToggleModel(String),
    SetModelSeeding {
        model_query: String,
        enabled: bool,
    },
    StartDownload {
        repo_id: String,
        rev: String,
        is_dataset: bool,
        magnet: Option<String>,
    },
    ToggleStealthMode,
    SetStealth {
        enabled: bool,
        socks5_proxy: Option<String>,
    },
    ToggleLaunchAtLogin,
    RescanNow,
    PanicStop {
        rotate_identity: Option<bool>,
    },
    Shutdown,
}

/// Envelope pairing a [`ControlAction`] with an optional oneshot reply channel for synchronous IPC.
#[derive(Debug)]
pub struct ActionEnvelope {
    pub action: ControlAction,
    pub reply: Option<oneshot::Sender<DaemonResponse>>,
}

impl ActionEnvelope {
    /// Creates a fire-and-forget action envelope without a reply channel.
    pub fn fire_and_forget(action: ControlAction) -> Self {
        Self {
            action,
            reply: None,
        }
    }
}

/// Live view model maintained by the daemon control plane and shared with IPC / optional UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonViewModel {
    pub pid: u32,
    pub started_unix: i64,
    pub state: DaemonState,
    pub headline: String,
    pub adaptive_reason: String,
    pub points_line: String,
    pub identity_fingerprint: String,
    pub points_total: u64,
    pub streak_days: u32,
    pub badges_count: u32,
    pub signed_proofs_count: u64,
    pub month_bytes_uploaded: u64,
    pub total_bytes_uploaded: u64,
    pub current_upload_bps: u64,
    pub max_upload_bps: u64,
    pub total_connected_peers: u32,
    pub seeder_running: bool,
    pub mirror_endpoint: Option<String>,
    pub ipfs_enabled: bool,
    pub ipfs_gateway_endpoint: Option<String>,
    pub ipfs_p2p_active: bool,
    pub ipfs_peer_id: Option<String>,
    pub ipfs_listen_addrs: Vec<String>,
    pub ipfs_uploaded_bytes: u64,
    pub ipfs_connected_peers: u32,
    pub ipfs_cids: HashMap<String, String>,
    pub scanning: bool,
    pub config: AppConfig,
    pub models: Vec<DetectedModel>,
    pub swarm_metrics: HashMap<String, TorrentSwarmMetric>,
    pub active_downloads: Vec<DaemonDownloadJob>,
    pub endangered_openface: Vec<DaemonEndangeredEntry>,
    pub panic_active: bool,
}

impl Default for DaemonViewModel {
    fn default() -> Self {
        Self {
            pid: std::process::id(),
            started_unix: Local::now().timestamp(),
            state: DaemonState::Idle,
            headline: String::from("Uncentral · Scanning local models…"),
            adaptive_reason: String::from("Starting up"),
            points_line: String::from("0 pts · Anonymous local mode"),
            identity_fingerprint: String::from("…"),
            points_total: 0,
            streak_days: 0,
            badges_count: 0,
            signed_proofs_count: 0,
            month_bytes_uploaded: 0,
            total_bytes_uploaded: 0,
            current_upload_bps: 0,
            max_upload_bps: 0,
            total_connected_peers: 0,
            seeder_running: false,
            mirror_endpoint: None,
            ipfs_enabled: false,
            ipfs_gateway_endpoint: None,
            ipfs_p2p_active: false,
            ipfs_peer_id: None,
            ipfs_listen_addrs: Vec::new(),
            ipfs_uploaded_bytes: 0,
            ipfs_connected_peers: 0,
            ipfs_cids: HashMap::new(),
            scanning: true,
            config: AppConfig::default(),
            models: Vec::new(),
            swarm_metrics: HashMap::new(),
            active_downloads: Vec::new(),
            endangered_openface: Vec::new(),
            panic_active: false,
        }
    }
}

impl DaemonViewModel {
    /// Converts the internal view model into a serializable, zero-PII [`DaemonSnapshot`].
    pub fn to_snapshot(&self, uptime_secs: u64) -> DaemonSnapshot {
        let models = self
            .models
            .iter()
            .map(|m| {
                let ecosystem = match m.ecosystem {
                    ModelEcosystem::HuggingFace => "Hugging Face",
                    ModelEcosystem::HuggingFaceDataset => "Hugging Face Dataset",
                    ModelEcosystem::Ollama => "Ollama",
                    ModelEcosystem::LmStudio => "LM Studio",
                    ModelEcosystem::Mlx => "MLX",
                    ModelEcosystem::LooseWeights | _ => "Local Weights",
                };
                let infohash_v2 = m.infohash.and_then(|ih| ih.v2.map(|v2| v2.to_hex()));
                let magnet_uri = m.infohash.map(|ih| {
                    let mut parts = Vec::new();
                    if let Some(v1) = ih.v1 {
                        parts.push(format!("xt=urn:btih:{}", v1.to_hex()));
                    }
                    if let Some(v2) = ih.v2 {
                        parts.push(format!("xt=urn:btmh:1220{}", v2.to_hex()));
                    }
                    format!("magnet:?{}", parts.join("&"))
                });
                let quarantine_reason = match &m.verification {
                    VerificationStatus::Mismatch { file, reason } => {
                        Some(format!("{file}: {reason}"))
                    }
                    _ => None,
                };
                let metric = self.swarm_metrics.get(&m.id);
                DaemonModelSnapshot {
                    id: m.id.clone(),
                    name: m.display_name.clone(),
                    repo_id: m.hf_repo_id.clone(),
                    revision: m.hf_revision.clone(),
                    ecosystem: ecosystem.to_owned(),
                    size_bytes: m.total_bytes,
                    license: m.license.display_badge(),
                    auto_seed_eligible: m.license.allows_auto_seed(),
                    verified: m.verification.is_official_verified(),
                    corrupted: m.verification.is_corrupted(),
                    quarantine_reason,
                    seeding_enabled: m.seeding_enabled,
                    uploaded_bytes: metric.map_or(0, |x| x.uploaded_bytes),
                    upload_bps: metric.map_or(0, |x| x.upload_bps),
                    connected_peers: metric.map_or(0, |x| x.connected_peers),
                    estimated_seeders: metric.map_or(1, |x| x.estimated_seeders.max(1)),
                    infohash_v2,
                    magnet_uri,
                    web_seed_url: m.web_seed_url.clone(),
                    ipfs_cid: self.ipfs_cids.get(&m.id).cloned(),
                }
            })
            .collect();

        let (stealth_mode, socks5_proxy) = match &self.config.network_mode {
            NetworkMode::Everyday => (false, None),
            NetworkMode::Stealth(cfg) => (true, cfg.socks5_proxy.clone()),
        };

        DaemonSnapshot {
            pid: self.pid,
            uptime_secs,
            state: self.state,
            headline: self.headline.clone(),
            adaptive_reason: self.adaptive_reason.clone(),
            identity_fingerprint: self.identity_fingerprint.clone(),
            points_total: self.points_total,
            streak_days: self.streak_days,
            badges_count: self.badges_count,
            signed_proofs_count: self.signed_proofs_count,
            shared_bytes_month: self.month_bytes_uploaded,
            total_bytes_uploaded: self.total_bytes_uploaded,
            current_upload_bps: self.current_upload_bps,
            max_upload_bps: self.max_upload_bps,
            total_connected_peers: self.total_connected_peers,
            seeder_running: self.seeder_running,
            mirror_endpoint: self.mirror_endpoint.clone(),
            sharing_enabled: self.config.master_seeding_enabled && !self.panic_active,
            strength: self.config.strength,
            stealth_mode,
            socks5_proxy,
            panic_active: self.panic_active,
            scanning: self.scanning,
            models,
            active_downloads: self.active_downloads.clone(),
            endangered_openface: self.endangered_openface.clone(),
            ipfs_enabled: self.ipfs_enabled,
            ipfs_gateway_endpoint: self.ipfs_gateway_endpoint.clone(),
            ipfs_p2p_active: self.ipfs_p2p_active,
            ipfs_peer_id: self.ipfs_peer_id.clone(),
            ipfs_listen_addrs: self.ipfs_listen_addrs.clone(),
            ipfs_uploaded_bytes: self.ipfs_uploaded_bytes,
            ipfs_connected_peers: self.ipfs_connected_peers,
        }
    }

    /// Serializes a zero-PII JSON snapshot compatible with the embedded desktop UI.
    pub fn to_desktop_snapshot_json(&self) -> String {
        let strength = match self.config.strength {
            SeedingStrength::Gentle => "gentle",
            SeedingStrength::Balanced => "balanced",
            SeedingStrength::Helpful => "helpful",
        };
        let snap = self.to_snapshot(0);
        let payload = serde_json::json!({
            "headline": snap.headline,
            "adaptiveReason": snap.adaptive_reason,
            "identityFingerprint": snap.identity_fingerprint,
            "pointsTotal": snap.points_total,
            "streakDays": snap.streak_days,
            "sharedBytesMonth": snap.shared_bytes_month,
            "currentUploadBps": snap.current_upload_bps,
            "totalConnectedPeers": snap.total_connected_peers,
            "sharingEnabled": snap.sharing_enabled,
            "strength": strength,
            "stealthMode": snap.stealth_mode,
            "panicActive": snap.panic_active,
            "scanning": snap.scanning,
            "models": snap.models,
            "activeDownloads": snap.active_downloads,
            "endangeredOpenFace": snap.endangered_openface,
        });
        serde_json::to_string(&payload).unwrap_or_else(|_| String::from("{}"))
    }
}

/// Tracks per-model upload byte deltas, night-window bytes, active availability, and observed
/// seeder counts across adaptive ticks so hourly Ed25519 contribution proofs reflect real
/// P2P seeding and remain safe across `uncentral-seeder` restarts.
#[derive(Debug, Default, Clone)]
pub struct EpochMetricTracker {
    last_seeder_uploaded: HashMap<String, u64>,
    epoch_uploaded: HashMap<String, u64>,
    epoch_night_uploaded: HashMap<String, u64>,
    epoch_available_ms: HashMap<String, u64>,
    latest_seeders: HashMap<String, u32>,
}

impl EpochMetricTracker {
    /// Resets per-worker baseline counters after `uncentral-seeder` is killed/restarted,
    /// preserving any byte deltas already accumulated during the current epoch.
    pub fn reset_seeder_baselines(&mut self) {
        self.last_seeder_uploaded.clear();
    }

    /// Wipes all transient epoch accumulators (used on Panic stop).
    pub fn clear_all(&mut self) {
        self.last_seeder_uploaded.clear();
        self.epoch_uploaded.clear();
        self.epoch_night_uploaded.clear();
        self.epoch_available_ms.clear();
        self.latest_seeders.clear();
    }

    /// Records one non-paused adaptive-tick metrics sample from `uncentral-seeder`.
    ///
    /// Returns the total newly uploaded bytes observed across all active torrents during this tick.
    pub fn record_tick(
        &mut self,
        active_torrents: &[TorrentSwarmMetric],
        tick_ms: u64,
        is_night: bool,
    ) -> u64 {
        let mut total_delta = 0u64;
        for t in active_torrents {
            let prev = self.last_seeder_uploaded.get(&t.model_id).copied();
            let delta = match prev {
                Some(p) if t.uploaded_bytes >= p => t.uploaded_bytes - p,
                // Seeder restarted from 0: count the freshly observed counter cleanly.
                Some(_) | None => t.uploaded_bytes,
            };
            self.last_seeder_uploaded
                .insert(t.model_id.clone(), t.uploaded_bytes);
            if delta > 0 {
                let entry = self.epoch_uploaded.entry(t.model_id.clone()).or_insert(0);
                *entry = entry.saturating_add(delta);
                if is_night {
                    let night = self
                        .epoch_night_uploaded
                        .entry(t.model_id.clone())
                        .or_insert(0);
                    *night = night.saturating_add(delta);
                }
                total_delta = total_delta.saturating_add(delta);
            }
            let avail = self
                .epoch_available_ms
                .entry(t.model_id.clone())
                .or_insert(0);
            *avail = avail.saturating_add(tick_ms).min(3_600_000);
            self.latest_seeders
                .insert(t.model_id.clone(), t.estimated_seeders.max(1));
        }
        total_delta
    }

    /// Drains accumulated per-model samples at the end of an hourly proof epoch.
    pub fn drain_epoch_samples(&mut self, models: &[DetectedModel]) -> Vec<ModelEpochSample> {
        let mut samples = Vec::new();
        for m in models {
            if !m.seeding_enabled || m.verification.is_corrupted() {
                continue;
            }
            let Some(infohash) = m.infohash else {
                continue;
            };
            let bytes_uploaded = self.epoch_uploaded.remove(&m.id).unwrap_or(0);
            let night_bytes_uploaded = self
                .epoch_night_uploaded
                .remove(&m.id)
                .unwrap_or(0)
                .min(bytes_uploaded);
            let available_ms = self.epoch_available_ms.remove(&m.id).unwrap_or(0);
            if bytes_uploaded == 0 && available_ms == 0 {
                continue;
            }
            let estimated_seeders = self.latest_seeders.get(&m.id).copied().unwrap_or(1).max(1);
            samples.push(ModelEpochSample {
                infohash_canonical: infohash.canonical_id(),
                bytes_uploaded,
                night_bytes_uploaded,
                lan_bytes_uploaded: 0,
                available_ms,
                estimated_seeders,
            });
        }
        self.epoch_uploaded.clear();
        self.epoch_night_uploaded.clear();
        self.epoch_available_ms.clear();
        samples
    }
}

/// Runs the standalone headless Uncentral daemon until `SIGINT`/`SIGTERM` or IPC `Shutdown`.
pub async fn run_headless_daemon(options: DaemonOptions) -> Result<()> {
    let view_state = Arc::new(Mutex::new(DaemonViewModel::default()));
    let (action_tx, action_rx) = mpsc::channel::<ActionEnvelope>(64);

    // Forward OS termination signals into a graceful `Shutdown` action.
    let sig_tx = action_tx.clone();
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        info!("received termination signal; shutting down Uncentral daemon cleanly");
        let _ = sig_tx
            .send(ActionEnvelope::fire_and_forget(ControlAction::Shutdown))
            .await;
    });

    run_control_plane(options, action_tx, action_rx, view_state, || {}).await
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            () = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

struct RuntimeFilesGuard {
    socket_path: PathBuf,
    pid_path: PathBuf,
    endpoint_path: PathBuf,
    active: bool,
}

impl Drop for RuntimeFilesGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = std::fs::remove_file(&self.socket_path);
            let _ = std::fs::remove_file(&self.pid_path);
            let _ = std::fs::remove_file(&self.endpoint_path);
        }
    }
}

struct ManagedSeeder {
    child: Child,
    #[cfg(unix)]
    stream: tokio::net::UnixStream,
    #[cfg(not(unix))]
    stream: tokio::net::TcpStream,
    socket_path: PathBuf,
}

impl ManagedSeeder {
    async fn send_command(&mut self, cmd: &SeederCommand) -> Result<SeederEvent> {
        write_frame(&mut self.stream, cmd).await?;
        let ev: SeederEvent = read_frame(&mut self.stream).await?;
        Ok(ev)
    }

    async fn kill_immediately(&mut self) {
        let _ = self.child.kill().await;
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

async fn spawn_isolated_seeder(
    paths: &AppPaths,
    network_mode: &NetworkMode,
    options: &DaemonOptions,
) -> Result<ManagedSeeder> {
    let socket_path = default_socket_path(&paths.runtime_dir);
    let token = generate_session_token();
    let token_hex = hex::encode(*token);

    let seeder_bin = locate_seeder_binary(options.seeder_bin.as_ref())?;

    #[cfg(unix)]
    let mut managed = {
        let listener = uncentral_ipc::unix_transport::bind_secure_socket(&socket_path)?;

        let mut cmd = Command::new(&seeder_bin);
        cmd.arg("--socket")
            .arg(&socket_path)
            .env(IPC_TOKEN_ENV, &token_hex)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        if options.port > 0 {
            cmd.arg("--port").arg(options.port.to_string());
        }
        if options.enable_ipfs {
            cmd.arg("--ipfs-p2p");
            if let Some(ip) = options.ipfs_p2p_port
                && ip > 0
            {
                cmd.arg("--ipfs-port").arg(ip.to_string());
            }
        }
        if network_mode.is_stealth() {
            cmd.arg("--stealth");
        }

        let child = cmd
            .spawn()
            .with_context(|| format!("spawning {}", seeder_bin.display()))?;

        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .context("timed out waiting for uncentral-seeder IPC handshake")??;
        uncentral_ipc::unix_transport::verify_peer_same_uid(&stream)?;

        let auth_cmd: SeederCommand = read_frame(&mut stream).await?;
        verify_auth_command(&auth_cmd, &token)?;
        let ack: SeederEvent = read_frame(&mut stream).await?;
        debug!(?ack, "isolated seeder authenticated over local Unix socket");

        ManagedSeeder {
            child,
            stream,
            socket_path,
        }
    };

    #[cfg(not(unix))]
    let mut managed = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let mut cmd = Command::new(&seeder_bin);
        cmd.arg("--socket")
            .arg(addr.to_string())
            .env(IPC_TOKEN_ENV, &token_hex)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        if options.port > 0 {
            cmd.arg("--port").arg(options.port.to_string());
        }
        if options.enable_ipfs {
            cmd.arg("--ipfs-p2p");
            if let Some(ip) = options.ipfs_p2p_port
                && ip > 0
            {
                cmd.arg("--ipfs-port").arg(ip.to_string());
            }
        }
        if network_mode.is_stealth() {
            cmd.arg("--stealth");
        }
        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let child = cmd.spawn()?;

        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .context("timed out waiting for uncentral-seeder handshake")??;
        let auth_cmd: SeederCommand = read_frame(&mut stream).await?;
        verify_auth_command(&auth_cmd, &token)?;
        let ack: SeederEvent = read_frame(&mut stream).await?;
        debug!(?ack, "isolated seeder authenticated over loopback IPC");

        ManagedSeeder {
            child,
            stream,
            socket_path,
        }
    };

    // Synchronize the exact NetworkMode (including custom SOCKS5 proxy) immediately on boot.
    let _ = managed
        .send_command(&SeederCommand::SetNetworkMode {
            mode: network_mode.clone(),
        })
        .await;
    Ok(managed)
}

fn locate_seeder_binary(explicit: Option<&PathBuf>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path.clone());
    }
    if let Some(env_bin) = std::env::var_os("UNCENTRAL_SEEDER_BIN").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(env_bin));
    }
    let exe = std::env::current_exe()?;
    let bin_name = if cfg!(windows) {
        "uncentral-seeder.exe"
    } else {
        "uncentral-seeder"
    };
    if let Some(dir) = exe.parent() {
        let sibling = dir.join(bin_name);
        if sibling.is_file() {
            return Ok(sibling);
        }
    }
    Ok(PathBuf::from(bin_name))
}

const ADAPTIVE_TICK_SECS: u64 = 20;

/// Runs the asynchronous control-plane loop until `Shutdown` is received.
///
/// Used directly by `run_headless_daemon` and optionally by GUI frontends.
pub async fn run_control_plane(
    options: DaemonOptions,
    action_tx: mpsc::Sender<ActionEnvelope>,
    mut action_rx: mpsc::Receiver<ActionEnvelope>,
    view_state: Arc<Mutex<DaemonViewModel>>,
    notify_ui: impl Fn() + Send + Sync + 'static,
) -> Result<()> {
    let started_at = Instant::now();
    let paths = AppPaths::resolve();
    paths.ensure_dirs()?;

    // Prevent launching duplicate daemons on the same runtime_dir.
    if options.enable_control_ipc
        && let Some((existing_pid, _)) = client::probe_daemon(&paths).await
    {
        bail!("Uncentral daemon is already running (pid {existing_pid})");
    }

    let master_key = load_or_create_master_key_with_fallback(&paths)?;
    let dek = master_key.derive_db_key()?;
    let id_wrap = master_key.derive_identity_wrap_key()?;

    let store = EncryptedStore::open(&paths.db_path, dek, id_wrap)?;
    let mut identity = store.load_or_create_identity()?;
    let mut config = store.load_config()?;

    if options.force_stealth {
        let mut sc = match config.network_mode {
            NetworkMode::Stealth(existing) => existing,
            NetworkMode::Everyday => StealthConfig::default(),
        };
        if let Some(ref proxy) = options.socks5_proxy {
            sc.socks5_proxy = Some(proxy.clone());
        }
        config.network_mode = NetworkMode::Stealth(sc);
    }

    let mut effective_extra_dirs = config.extra_scan_dirs.clone();
    let mut dirs_changed = false;
    for dir in &options.extra_scan_dirs {
        if !effective_extra_dirs.contains(dir) {
            effective_extra_dirs.push(dir.clone());
            dirs_changed = true;
        }
    }
    if dirs_changed {
        config.extra_scan_dirs.clone_from(&effective_extra_dirs);
        let _ = store.save_config(&config);
    }

    // Apply CLI IPFS overrides strictly for this daemon session (keep persisted `saved_ipfs`
    // untouched on disk when `save_config_preserving_ipfs` writes unrelated runtime toggles).
    let saved_ipfs = config.ipfs.clone();
    if options.enable_ipfs {
        config.ipfs.enabled = true;
    }
    if let Some(p) = options.ipfs_p2p_port {
        config.ipfs.p2p_port = p;
    }
    if let Some(ref bind) = options.ipfs_gateway_bind {
        config.ipfs.gateway_bind = Some(bind.clone());
        config.ipfs.enabled = true;
    }
    if let Some(prof) = options.ipfs_chunk_profile {
        config.ipfs.chunk_profile = prof;
    }

    let mut effective_options = options.clone();
    effective_options.enable_ipfs = config.ipfs.enabled;
    if effective_options.ipfs_p2p_port.is_none() && config.ipfs.p2p_port > 0 {
        effective_options.ipfs_p2p_port = Some(config.ipfs.p2p_port);
    }

    // Optional embedded self-contained zero-copy HTTP Trustless IPFS Gateway
    let ipfs_gateway_state = IpfsGatewayState::new();
    let mut ipfs_gateway_endpoint: Option<String> = None;
    let mut ipfs_gateway_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut ipfs_gateway_is_loopback = true;
    if config.ipfs.enabled {
        let bind_addr = config
            .ipfs
            .gateway_bind
            .clone()
            .unwrap_or_else(|| String::from("127.0.0.1:8089"));
        let loopback = is_loopback_bind_addr(&bind_addr);
        if config.network_mode.is_stealth() && !loopback {
            warn!(
                bind = %bind_addr,
                "Stealth mode active: refusing to bind non-loopback embedded IPFS Trustless Gateway"
            );
        } else {
            match IpfsGatewayServer::bind(&bind_addr, Arc::clone(&ipfs_gateway_state)).await {
                Ok(srv) => {
                    ipfs_gateway_is_loopback = srv.local_addr().ip().is_loopback();
                    let ep = format!("http://{}", srv.local_addr());
                    info!(ipfs_gateway = %ep, "embedded zero-copy IPFS Trustless Gateway started");
                    ipfs_gateway_endpoint = Some(ep);
                    ipfs_gateway_task = Some(tokio::spawn(async move {
                        if let Err(err) = srv.serve().await {
                            warn!(error = %err, "embedded IPFS Trustless Gateway exited");
                        }
                    }));
                }
                Err(err) => {
                    warn!(bind = %bind_addr, error = %err, "could not bind embedded IPFS Trustless Gateway");
                }
            }
        }
    }

    let mut points: LocalPointsState = store
        .get_encrypted_json("local_points_state")?
        .unwrap_or_default();
    let mut signed_proofs_count = store.load_all_signed_proofs().map_or(0, |v| v.len() as u64);

    // Optional embedded local HF_ENDPOINT mirror inside the daemon
    let mut mirror_endpoint: Option<String> = None;
    let mut mirror_task: Option<tokio::task::JoinHandle<()>> = None;
    if let Some(mport) = options.mirror_port {
        let mirror = LocalHfMirror::bind(
            MirrorConfig {
                port: mport,
                offline_p2p_only: options.offline_p2p_only,
                extra_scan_dirs: effective_extra_dirs.clone(),
            },
            paths.clone(),
            master_key.clone(),
        )
        .await
        .context("binding embedded HF_ENDPOINT mirror")?;
        let addr = mirror.local_addr();
        let endpoint = format!("http://{addr}");
        info!(hf_endpoint = %endpoint, offline_p2p_only = options.offline_p2p_only, "embedded HF_ENDPOINT mirror started");
        mirror_endpoint = Some(endpoint);
        mirror_task = Some(tokio::spawn(async move {
            if let Err(err) = mirror.serve().await {
                warn!(error = %err, "embedded HF_ENDPOINT mirror exited");
            }
        }));
    }

    let mut panic_active = false;
    let mut models: Vec<DetectedModel> = Vec::new();
    let mut scanning = true;
    let mut rescan_pending = false;
    let mut live_swarm = LiveSwarmState::default();

    let mut seeder: Option<ManagedSeeder> = if effective_options.disable_seeder {
        None
    } else {
        match spawn_isolated_seeder(&paths, &config.network_mode, &effective_options).await {
            Ok(s) => Some(s),
            Err(err) => {
                warn!(error = %err, "could not start uncentral-seeder child process yet");
                None
            }
        }
    };
    let mut lan_beacon: Option<LanCatalogBeacon> = None;

    // Publish initial identity + config immediately (<20 ms).
    let mut last_budget = evaluate_budget(
        &collect_system_snapshot(&config, panic_active, 0, 0).await,
        &[],
    );
    update_view(
        &view_state,
        &config,
        &models,
        &points,
        signed_proofs_count,
        &identity,
        &last_budget,
        &live_swarm,
        seeder.is_some(),
        mirror_endpoint.as_deref(),
        ipfs_gateway_endpoint.as_deref(),
        panic_active,
        scanning,
    );
    notify_ui();

    // Start local authenticated daemon control IPC server if enabled.
    let sock_path = default_daemon_socket_path(&paths.runtime_dir);
    let pid_path = default_daemon_pid_path(&paths.runtime_dir);
    let ep_path = default_daemon_endpoint_path(&paths.runtime_dir);
    let mut _runtime_guard = RuntimeFilesGuard {
        socket_path: sock_path.clone(),
        pid_path: pid_path.clone(),
        endpoint_path: ep_path.clone(),
        active: false,
    };
    let mut ipc_server_task: Option<tokio::task::JoinHandle<()>> = None;

    if options.enable_control_ipc {
        let _ = std::fs::write(&pid_path, std::process::id().to_string());
        ipc_server_task = Some(
            spawn_control_ipc_server(
                &paths,
                Arc::clone(&view_state),
                action_tx.clone(),
                started_at,
            )
            .await?,
        );
        _runtime_guard.active = true;
        info!(
            pid = std::process::id(),
            socket = %sock_path.display(),
            identity = %identity.anonymous_fingerprint(),
            "Uncentral headless daemon control IPC ready"
        );
    }

    // Non-blocking FS watcher (initialized on blocking pool so deep spinning-HDD directory trees
    // never stall the control-plane event loop on startup).
    let roots = ScanRoots::discover_default(&effective_extra_dirs);
    let (fs_tx, mut fs_rx) = mpsc::channel::<()>(4);
    let watcher_roots = roots.clone();
    let watcher_slot: Arc<Mutex<Option<ModelWatcher>>> = Arc::new(Mutex::new(None));
    let watcher_slot_bg = Arc::clone(&watcher_slot);
    tokio::task::spawn_blocking(move || {
        if let Ok(w) = ModelWatcher::start(&watcher_roots, fs_tx) {
            *watcher_slot_bg
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(w);
        }
    });

    let (index_tx, mut index_rx) = mpsc::channel::<IndexUpdate>(32);
    let (dl_tx, mut dl_rx) = mpsc::channel::<DownloadUpdate>(16);
    let (endangered_tx, mut endangered_rx) =
        mpsc::channel::<(Vec<DaemonEndangeredEntry>, Vec<OpenFaceListing>)>(4);
    let mut rescued_bytes_used: u64 = 0;
    let mut rescue_attempted: HashSet<String> = HashSet::new();

    spawn_background_scan(
        roots.clone(),
        paths.db_path.clone(),
        paths.cache_dir.clone(),
        master_key.clone(),
        config.clone(),
        index_tx.clone(),
    );
    if !options.disable_seeder {
        spawn_openface_endangered_refresh(config.network_mode.clone(), endangered_tx.clone());
    }

    let mut adaptive_tick = tokio::time::interval(Duration::from_secs(ADAPTIVE_TICK_SECS));
    let mut proof_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(3600),
        Duration::from_secs(3600),
    );
    let mut endangered_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(1800),
        Duration::from_secs(1800),
    );
    let mut epoch_tracker = EpochMetricTracker::default();
    let mut last_sent_budget: Option<SeedingBudget> = None;

    loop {
        tokio::select! {
            Some(update) = index_rx.recv() => {
                match update {
                    IndexUpdate::Discovered(mut discovered) => {
                        for m in &mut discovered {
                            if let Ok(Some(override_val)) = store.get_model_seeding_override(&m.id) {
                                m.seeding_enabled = override_val;
                            }
                            // Preserve already-hashed infohash & verification status across rescans
                            // until the new pass finishes updating each slot.
                            if let Some(prev) = models.iter().find(|p| p.id == m.id)
                                && prev.total_bytes == m.total_bytes
                                && prev.files.len() == m.files.len()
                            {
                                if m.infohash.is_none() {
                                    m.infohash = prev.infohash;
                                }
                                if matches!(m.verification, VerificationStatus::Pending) {
                                    m.verification = prev.verification.clone();
                                }
                            }
                        }
                        models = discovered;
                    }
                    IndexUpdate::ModelReady(indexed, synth, ipfs_ready) => {
                        let indexed = *indexed;
                        if let Some(slot) = models.iter_mut().find(|m| m.id == indexed.id) {
                            let user_toggle = slot.seeding_enabled;
                            *slot = indexed;
                            if !slot.verification.is_corrupted() {
                                slot.seeding_enabled = user_toggle;
                            }
                            let mut model_ipfs_cid: Option<String> = None;
                            if let Some((ref ipfs_idx, ref idx_path)) = ipfs_ready {
                                let cid_str = ipfs_idx.root_cid.to_string_v1();
                                live_swarm.ipfs_cids.insert(slot.id.clone(), cid_str.clone());
                                model_ipfs_cid = Some(cid_str.clone());
                                if slot.seeding_enabled && !slot.verification.is_corrupted() {
                                    let file_paths: Vec<(String, PathBuf)> = slot
                                        .files
                                        .iter()
                                        .map(|f| (f.relative_path.clone(), f.disk_path.clone()))
                                        .collect();
                                    ipfs_gateway_state.register_model(HostedIpfsModel {
                                        model_id: slot.id.clone(),
                                        index: Arc::clone(ipfs_idx),
                                        file_paths: Arc::new(file_paths.clone()),
                                    });
                                    if let Some(s) = seeder.as_mut() {
                                        let _ = s
                                            .send_command(&SeederCommand::AddIpfsSeed {
                                                model_id: slot.id.clone(),
                                                root_cid: cid_str,
                                                index_path: idx_path.clone(),
                                                file_paths,
                                            })
                                            .await;
                                    }
                                }
                            }
                            if let Some(synth) = synth.map(|b| *b) {
                                slot.infohash = Some(synth.infohash);
                                if slot.seeding_enabled && !slot.verification.is_corrupted() {
                                    if let Some(s) = seeder.as_mut() {
                                        let _ = s
                                            .send_command(&SeederCommand::AddSeed {
                                                model_id: slot.id.clone(),
                                                infohash: synth.infohash,
                                                torrent_bytes: synth.torrent_bytes,
                                                file_paths: slot
                                                    .files
                                                    .iter()
                                                    .map(|f| (f.relative_path.clone(), f.disk_path.clone()))
                                                    .collect(),
                                                web_seed_url: slot.web_seed_url.clone(),
                                                super_seeding: true,
                                            })
                                            .await;
                                    }
                                    if config.enable_nostr_catalog && slot.license.allows_auto_seed() {
                                        let allowed_relays: Vec<String> = config
                                            .nostr_relays
                                            .iter()
                                            .filter(|relay| match &config.network_mode {
                                                NetworkMode::Everyday => true,
                                                NetworkMode::Stealth(cfg) => {
                                                    cfg.should_auto_publish_relay(relay)
                                                }
                                            })
                                            .cloned()
                                            .collect();
                                        if !allowed_relays.is_empty()
                                            && let Ok(ev) = build_anonymous_nip94_model_event_with_ipfs(
                                                slot,
                                                &synth.magnet_uri,
                                                model_ipfs_cid.as_deref(),
                                                config.ipfs.public_gateway_url.as_deref(),
                                            )
                                        {
                                            for relay in allowed_relays {
                                                let ev_clone = ev.clone();
                                                let mode = config.network_mode.clone();
                                                tokio::spawn(async move {
                                                    let _ = publish_to_relay(&relay, &ev_clone, &mode).await;
                                                });
                                            }
                                        }
                                    }
                                    if config.enable_lan_mdns_catalog
                                        && matches!(config.network_mode, NetworkMode::Everyday)
                                        && lan_beacon.is_none()
                                    {
                                        lan_beacon = LanCatalogBeacon::start(
                                            "node",
                                            if options.port > 0 { options.port } else { 6881 },
                                            &synth.infohash.canonical_id(),
                                        )
                                        .ok();
                                    }
                                }
                            }
                        }
                    }
                    IndexUpdate::Finished => {
                        info!(count = models.len(), "completed background model indexing");
                        if rescan_pending {
                            rescan_pending = false;
                            scanning = true;
                            let r = ScanRoots::discover_default(&effective_extra_dirs);
                            spawn_background_scan(
                                r,
                                paths.db_path.clone(),
                                paths.cache_dir.clone(),
                                master_key.clone(),
                                config.clone(),
                                index_tx.clone(),
                            );
                        } else {
                            scanning = false;
                        }
                    }
                }
                if update_view(
                    &view_state,
                    &config,
                    &models,
                    &points,
                    signed_proofs_count,
                    &identity,
                    &last_budget,
                    &live_swarm,
                    seeder.is_some(),
                    mirror_endpoint.as_deref(),
                    ipfs_gateway_endpoint.as_deref(),
                    panic_active,
                    scanning,
                ) {
                    notify_ui();
                }
            }
            Some((entries, raw_listings)) = endangered_rx.recv() => {
                if !panic_active {
                    live_swarm.endangered_openface = entries;
                    if let Some(budget_gb) = options.rescue_budget_gb
                        && budget_gb > 0
                        && config.master_seeding_enabled
                        && !live_swarm
                            .active_downloads
                            .iter()
                            .any(|j| j.status == "downloading")
                    {
                        let max_bytes = budget_gb.saturating_mul(1024 * 1024 * 1024);
                        let remaining = max_bytes.saturating_sub(rescued_bytes_used);
                        if remaining > 0 {
                            let mut installed: HashSet<String> = models
                                .iter()
                                .filter_map(|m| {
                                    m.hf_repo_id.as_ref().map(|r| r.to_ascii_lowercase())
                                })
                                .collect();
                            installed.extend(rescue_attempted.iter().cloned());
                            if let Some(top) =
                                select_rescue_candidates(&raw_listings, &installed, remaining)
                                    .into_iter()
                                    .next()
                            {
                                let size_bytes =
                                    u64::try_from(top.manifest.total_size_bytes).unwrap_or(0);
                                let repo_lc = top.manifest.repo_id.to_ascii_lowercase();
                                rescue_attempted.insert(repo_lc);
                                rescued_bytes_used = rescued_bytes_used.saturating_add(size_bytes);
                                let is_ds = top.manifest.repo_type.eq_ignore_ascii_case("dataset");
                                let rev = if top.manifest.revision.trim().is_empty() {
                                    String::from("main")
                                } else {
                                    top.manifest.revision.clone()
                                };
                                info!(
                                    repo = %top.manifest.repo_id,
                                    size_bytes,
                                    seeders = top.seeder_count,
                                    "Auto-queuing verified OpenFace endangered rescue"
                                );
                                let _ = action_tx.try_send(ActionEnvelope {
                                    action: ControlAction::StartDownload {
                                        repo_id: top.manifest.repo_id,
                                        rev,
                                        is_dataset: is_ds,
                                        magnet: Some(top.manifest.magnet_uri),
                                    },
                                    reply: None,
                                });
                            }
                        }
                    }
                    if update_view(
                        &view_state,
                        &config,
                        &models,
                        &points,
                        signed_proofs_count,
                        &identity,
                        &last_budget,
                        &live_swarm,
                        seeder.is_some(),
                        mirror_endpoint.as_deref(),
                        ipfs_gateway_endpoint.as_deref(),
                        panic_active,
                        scanning,
                    ) {
                        notify_ui();
                    }
                }
            }
            Some(dl_update) = dl_rx.recv() => {
                let mut should_rescan = false;
                if let Some(job) = live_swarm
                    .active_downloads
                    .iter_mut()
                    .find(|j| j.id == dl_update.id)
                {
                    if dl_update.status == "completed" {
                        should_rescan = true;
                    }
                    job.status = dl_update.status;
                    job.source = dl_update.source;
                    job.message = dl_update.message;
                }
                if should_rescan {
                    if scanning {
                        rescan_pending = true;
                    } else {
                        scanning = true;
                        let r = ScanRoots::discover_default(&effective_extra_dirs);
                        spawn_background_scan(
                            r,
                            paths.db_path.clone(),
                            paths.cache_dir.clone(),
                            master_key.clone(),
                            config.clone(),
                            index_tx.clone(),
                        );
                    }
                }
                if update_view(
                    &view_state,
                    &config,
                    &models,
                    &points,
                    signed_proofs_count,
                    &identity,
                    &last_budget,
                    &live_swarm,
                    seeder.is_some(),
                    mirror_endpoint.as_deref(),
                    ipfs_gateway_endpoint.as_deref(),
                    panic_active,
                    scanning,
                ) {
                    notify_ui();
                }
            }
            Some(envelope) = action_rx.recv() => {
                let mut should_break = false;
                let reply_msg: Result<String, String>;

                match envelope.action {
                    ControlAction::ToggleMasterSeeding => {
                        config.master_seeding_enabled = !config.master_seeding_enabled;
                        if config.master_seeding_enabled {
                            panic_active = false;
                            if seeder.is_none() && !options.disable_seeder {
                                    seeder =
                                        spawn_isolated_seeder(&paths, &config.network_mode, &effective_options)
                                            .await
                                            .ok();
                                    if seeder.is_some() {
                                        epoch_tracker.reset_seeder_baselines();
                                        reseed_enabled_models(
                                            &models,
                                            &paths.db_path,
                                            &paths.cache_dir,
                                            &master_key,
                                            &config,
                                            &index_tx,
                                        );
                                    }
                            }
                        }
                        let _ = save_config_preserving_ipfs(&store, &config, &saved_ipfs);
                        record_manual_override(
                            &store,
                            if config.master_seeding_enabled {
                                OverrideAction::Resumed
                            } else {
                                OverrideAction::Paused
                            },
                        );
                        reply_msg = Ok(if config.master_seeding_enabled {
                            String::from("Sharing enabled")
                        } else {
                            String::from("Sharing paused")
                        });
                    }
                    ControlAction::SetSharing(enabled) => {
                        config.master_seeding_enabled = enabled;
                        if enabled {
                            panic_active = false;
                            if seeder.is_none() && !options.disable_seeder {
                                    seeder =
                                        spawn_isolated_seeder(&paths, &config.network_mode, &effective_options)
                                            .await
                                            .ok();
                                    if seeder.is_some() {
                                        epoch_tracker.reset_seeder_baselines();
                                        reseed_enabled_models(
                                            &models,
                                            &paths.db_path,
                                            &paths.cache_dir,
                                            &master_key,
                                            &config,
                                            &index_tx,
                                        );
                                    }
                            }
                        }
                        let _ = save_config_preserving_ipfs(&store, &config, &saved_ipfs);
                        record_manual_override(
                            &store,
                            if enabled {
                                OverrideAction::Resumed
                            } else {
                                OverrideAction::Paused
                            },
                        );
                        reply_msg = Ok(if enabled {
                            String::from("Sharing enabled")
                        } else {
                            String::from("Sharing paused")
                        });
                    }
                    ControlAction::SetStrength(new_strength) => {
                        let prev = config.strength;
                        config.strength = new_strength;
                        let _ = save_config_preserving_ipfs(&store, &config, &saved_ipfs);
                        let dir = match (prev, new_strength) {
                            (SeedingStrength::Helpful, _)
                            | (SeedingStrength::Balanced, SeedingStrength::Gentle) => {
                                OverrideAction::ReducedStrength
                            }
                            _ => OverrideAction::IncreasedStrength,
                        };
                        record_manual_override(&store, dir);
                        reply_msg = Ok(format!("Seeding strength set to {new_strength}"));
                    }
                    ControlAction::ToggleModel(model_id) => {
                        if let Some(m) = models.iter_mut().find(|m| m.id == model_id) {
                            if m.verification.is_corrupted() {
                                reply_msg = Err(format!(
                                    "model '{}' is quarantined due to hash mismatch",
                                    m.display_name
                                ));
                            } else {
                                let next = !m.seeding_enabled;
                                m.seeding_enabled = next;
                                let _ = store.set_model_seeding_override(&m.id, next);
                                if next {
                                    if !scanning || m.infohash.is_some() {
                                        spawn_single_model_index(
                                            m.clone(),
                                            paths.db_path.clone(),
                                            paths.cache_dir.clone(),
                                            master_key.clone(),
                                            config.network_mode.clone(),
                                            config.ipfs.enabled,
                                            config.ipfs.chunk_profile,
                                            index_tx.clone(),
                                        );
                                    }
                                } else {
                                    ipfs_gateway_state.unregister_model(&m.id);
                                    remove_seed_from_seeder(&m.id, &mut seeder).await;
                                }
                                reply_msg = Ok(format!(
                                    "Model '{}' seeding {}",
                                    m.display_name,
                                    if next { "enabled" } else { "disabled" }
                                ));
                            }
                        } else {
                            reply_msg = Err(format!("model not found: {model_id}"));
                        }
                    }
                    ControlAction::SetModelSeeding {
                        model_query,
                        enabled,
                    } => match resolve_model_index(&models, &model_query) {
                        Ok(idx) => {
                            let m = &mut models[idx];
                            if m.verification.is_corrupted() && enabled {
                                reply_msg = Err(format!(
                                    "refusing to seed quarantined model '{}' (hash mismatch)",
                                    m.display_name
                                ));
                            } else {
                                m.seeding_enabled = enabled;
                                let _ = store.set_model_seeding_override(&m.id, enabled);
                                if enabled {
                                    if !scanning || m.infohash.is_some() {
                                        spawn_single_model_index(
                                            m.clone(),
                                            paths.db_path.clone(),
                                            paths.cache_dir.clone(),
                                            master_key.clone(),
                                            config.network_mode.clone(),
                                            config.ipfs.enabled,
                                            config.ipfs.chunk_profile,
                                            index_tx.clone(),
                                        );
                                    }
                                } else {
                                    ipfs_gateway_state.unregister_model(&m.id);
                                    remove_seed_from_seeder(&m.id, &mut seeder).await;
                                }
                                reply_msg = Ok(format!(
                                    "Model '{}' ({}) seeding {}",
                                    m.display_name,
                                    m.id,
                                    if enabled { "enabled" } else { "disabled" }
                                ));
                            }
                        }
                        Err(err_msg) => {
                            reply_msg = Err(err_msg);
                        }
                    },
                    ControlAction::StartDownload {
                        repo_id,
                        rev,
                        is_dataset,
                        magnet,
                    } => {
                        let job_id = format!(
                            "dl-{}-{}",
                            if is_dataset { "ds" } else { "model" },
                            Local::now().timestamp_millis()
                        );
                        let source_label = if magnet.is_some() {
                            String::from("p2p-magnet")
                        } else {
                            String::from("bep19+p2p")
                        };
                        live_swarm
                            .active_downloads
                            .retain(|j| j.status == "downloading");
                        live_swarm.active_downloads.push(DaemonDownloadJob {
                            id: job_id.clone(),
                            repo_id: repo_id.clone(),
                            is_dataset,
                            status: String::from("downloading"),
                            source: source_label,
                            message: if magnet.is_some() {
                                String::from(
                                    "Fetching verified ut_metadata and pieces from BitTorrent swarm…",
                                )
                            } else {
                                String::from(
                                    "Downloading via BEP-19 web seeds (with automatic P2P fallback)…",
                                )
                            },
                        });
                        let cfg_clone = config.clone();
                        let paths_clone = paths.clone();
                        let tx_clone = dl_tx.clone();
                        let repo_for_msg = repo_id.clone();
                        let job_for_msg = job_id.clone();
                        tokio::spawn(async move {
                            let res = if let Some(ref mag) = magnet {
                                download_magnet_to_hf_cache(
                                    mag,
                                    &repo_id,
                                    &rev,
                                    is_dataset,
                                    &[],
                                    None,
                                    &paths_clone,
                                    &cfg_clone,
                                )
                                .await
                                .map(|_| String::from("p2p-swarm"))
                            } else {
                                let spec = ModelEnsureSpec {
                                    repo_id: repo_id.clone(),
                                    rev: rev.clone(),
                                    verify: true,
                                    online: true,
                                    profile: ProfileParam::Auto,
                                    dataset: is_dataset,
                                    magnet: None,
                                    ipfs_cid: None,
                                    ipfs_gateways: Vec::new(),
                                    peers: Vec::new(),
                                    extra_dirs: Vec::new(),
                                };
                                ensure_model_for_mirror(&spec, &paths_clone, &cfg_clone, false)
                                    .await
                                    .map(|v| {
                                        v["source"]
                                            .as_str()
                                            .unwrap_or("local-cache")
                                            .to_owned()
                                    })
                            };
                            let update = match res {
                                Ok(src) => DownloadUpdate {
                                    id: job_id,
                                    status: String::from("completed"),
                                    source: src,
                                    message: String::from(
                                        "Verified and installed into native Hugging Face cache",
                                    ),
                                },
                                Err(err) => DownloadUpdate {
                                    id: job_id,
                                    status: String::from("failed"),
                                    source: String::from("error"),
                                    message: err.to_string(),
                                },
                            };
                            let _ = tx_clone.send(update).await;
                        });
                        reply_msg = Ok(format!("Queued download {job_for_msg} for {repo_for_msg}"));
                    }
                    ControlAction::ToggleStealthMode => {
                        let entering_stealth = matches!(config.network_mode, NetworkMode::Everyday);
                        persist_stealth_mode(
                            entering_stealth,
                            None,
                            &mut config,
                            &saved_ipfs,
                            &store,
                            &mut lan_beacon,
                        );
                        if entering_stealth {
                            ipfs_gateway_state.apply_budget(true, 0);
                            if !ipfs_gateway_is_loopback {
                                if let Some(handle) = ipfs_gateway_task.take() {
                                    handle.abort();
                                }
                                ipfs_gateway_endpoint = None;
                                warn!("Stealth mode activated: shut down non-loopback embedded IPFS Trustless Gateway");
                            }
                        }
                        sync_network_mode_to_seeder(&config.network_mode, &mut seeder).await;
                        reply_msg = Ok(if entering_stealth {
                            String::from("Stealth mode enabled (Tor/SOCKS5 only)")
                        } else {
                            String::from("Stealth mode disabled (Everyday P2P)")
                        });
                    }
                    ControlAction::SetStealth {
                        enabled,
                        socks5_proxy,
                    } => {
                        persist_stealth_mode(
                            enabled,
                            socks5_proxy,
                            &mut config,
                            &saved_ipfs,
                            &store,
                            &mut lan_beacon,
                        );
                        if enabled {
                            ipfs_gateway_state.apply_budget(true, 0);
                            if !ipfs_gateway_is_loopback {
                                if let Some(handle) = ipfs_gateway_task.take() {
                                    handle.abort();
                                }
                                ipfs_gateway_endpoint = None;
                                warn!("Stealth mode activated: shut down non-loopback embedded IPFS Trustless Gateway");
                            }
                        }
                        sync_network_mode_to_seeder(&config.network_mode, &mut seeder).await;
                        reply_msg = Ok(if enabled {
                            String::from("Stealth mode enabled (Tor/SOCKS5 only)")
                        } else {
                            String::from("Stealth mode disabled (Everyday P2P)")
                        });
                    }
                    ControlAction::ToggleLaunchAtLogin => {
                        config.launch_at_login = !config.launch_at_login;
                        if let Ok(exe) = std::env::current_exe() {
                            let _ = set_launch_at_login(config.launch_at_login, &exe);
                        }
                        let _ = save_config_preserving_ipfs(&store, &config, &saved_ipfs);
                        reply_msg = Ok(format!(
                            "Launch at login {}",
                            if config.launch_at_login {
                                "enabled"
                            } else {
                                "disabled"
                            }
                        ));
                    }
                    ControlAction::RescanNow => {
                        if !options.disable_seeder {
                            spawn_openface_endangered_refresh(
                                config.network_mode.clone(),
                                endangered_tx.clone(),
                            );
                        }
                        if scanning {
                            rescan_pending = true;
                            reply_msg = Ok(String::from(
                                "Scan already in progress; queued follow-up rescan",
                            ));
                        } else {
                            scanning = true;
                            let r = ScanRoots::discover_default(&effective_extra_dirs);
                            spawn_background_scan(
                                r,
                                paths.db_path.clone(),
                                paths.cache_dir.clone(),
                                master_key.clone(),
                                config.clone(),
                                index_tx.clone(),
                            );
                            reply_msg = Ok(String::from("Triggered local model rescan"));
                        }
                    }
                    ControlAction::PanicStop { rotate_identity } => {
                        warn!("PANIC MODE triggered");
                        panic_active = true;
                        rescan_pending = false;
                        config.master_seeding_enabled = false;
                        live_swarm = LiveSwarmState::default();
                        epoch_tracker.clear_all();
                        if let Some(mut s) = seeder.take() {
                            s.kill_immediately().await;
                        }
                        if let Some(beacon) = lan_beacon.take() {
                            beacon.shutdown();
                        }
                        let _ = std::fs::remove_dir_all(&paths.staging_dir);
                        let _ = std::fs::remove_dir_all(ipfs_indices_dir(&paths.cache_dir));
                        ipfs_gateway_state.clear_all();
                        ipfs_gateway_state.apply_budget(true, 0);
                        let _ = std::fs::remove_file(paths.cache_dir.join("daemon.log"));
                        let _ = store.wipe_transient_state();
                        let should_rotate =
                            rotate_identity.unwrap_or(config.rotate_identity_on_panic);
                        if should_rotate {
                            identity = LocalIdentity::generate();
                            let _ = store.save_identity(&identity);
                        }
                        let _ = save_config_preserving_ipfs(&store, &config, &saved_ipfs);
                        reply_msg = Ok(if should_rotate {
                            format!(
                                "Panic stop complete; seeder killed, transient state wiped, identity rotated to {}",
                                identity.anonymous_fingerprint()
                            )
                        } else {
                            String::from("Panic stop complete; seeder killed and transient state wiped")
                        });
                        if config.quit_on_panic {
                            should_break = true;
                        }
                    }
                    ControlAction::Shutdown => {
                        if let Some(mut s) = seeder.take() {
                            let _ = s.send_command(&SeederCommand::Shutdown).await;
                            s.kill_immediately().await;
                        }
                        if let Some(beacon) = lan_beacon.take() {
                            beacon.shutdown();
                        }
                        reply_msg = Ok(String::from("Daemon shutting down"));
                        should_break = true;
                    }
                }

                let since = Local::now().timestamp() - 45 * 86_400;
                let overrides = store.load_override_events(since).unwrap_or_default();
                let snap = collect_system_snapshot(&config, panic_active, 0, 0).await;
                last_budget = evaluate_budget(&snap, &overrides);
                ipfs_gateway_state.apply_budget(last_budget.is_paused(), last_budget.max_upload_bps);
                apply_budget_to_seeder(&mut seeder, &last_budget, &mut last_sent_budget).await;
                if update_view(
                    &view_state,
                    &config,
                    &models,
                    &points,
                    signed_proofs_count,
                    &identity,
                    &last_budget,
                    &live_swarm,
                    seeder.is_some(),
                    mirror_endpoint.as_deref(),
                    ipfs_gateway_endpoint.as_deref(),
                    panic_active,
                    scanning,
                ) {
                    notify_ui();
                }

                if let Some(tx) = envelope.reply {
                    let resp = match reply_msg {
                        Ok(message) => {
                            let snapshot = snapshot_from_state(&view_state, started_at);
                            DaemonResponse::Ack {
                                message,
                                snapshot: Some(Box::new(snapshot)),
                            }
                        }
                        Err(message) => DaemonResponse::Error { message },
                    };
                    let _ = tx.send(resp);
                }

                if should_break {
                    break;
                }
            }
            Some(()) = fs_rx.recv() => {
                // Coalesce bursty FS events (e.g. active model downloads) and enforce single-flight
                // scanning so overlapping background scans can never exhaust file descriptors.
                tokio::time::sleep(Duration::from_secs(3)).await;
                while fs_rx.try_recv().is_ok() {}
                if scanning {
                    rescan_pending = true;
                } else {
                    scanning = true;
                    let r = ScanRoots::discover_default(&effective_extra_dirs);
                    spawn_background_scan(
                        r,
                        paths.db_path.clone(),
                        paths.cache_dir.clone(),
                        master_key.clone(),
                        config.clone(),
                        index_tx.clone(),
                    );
                    if update_view(
                        &view_state,
                        &config,
                        &models,
                        &points,
                        signed_proofs_count,
                        &identity,
                        &last_budget,
                        &live_swarm,
                        seeder.is_some(),
                        mirror_endpoint.as_deref(),
                        ipfs_gateway_endpoint.as_deref(),
                        panic_active,
                        scanning,
                    ) {
                        notify_ui();
                    }
                }
            }
            _ = adaptive_tick.tick() => {
                let since = Local::now().timestamp() - 45 * 86_400;
                let overrides = store.load_override_events(since).unwrap_or_default();
                let snap = collect_system_snapshot(&config, panic_active, 0, 0).await;
                last_budget = evaluate_budget(&snap, &overrides);
                ipfs_gateway_state.apply_budget(last_budget.is_paused(), last_budget.max_upload_bps);
                apply_budget_to_seeder(&mut seeder, &last_budget, &mut last_sent_budget).await;

                let has_active_seeds = models.iter().any(|m| m.seeding_enabled);
                let should_query_seeder = (!last_budget.is_paused() && has_active_seeds)
                    || config.ipfs.enabled;
                if should_query_seeder
                    && let Some(ref mut s) = seeder
                    && let Ok(SeederEvent::MetricsSnapshot {
                        current_upload_bps,
                        active_torrents,
                        ipfs_p2p_active,
                        ipfs_peer_id,
                        ipfs_listen_addrs,
                        ipfs_uploaded_bytes,
                        ipfs_connected_peers,
                        ..
                    }) = s.send_command(&SeederCommand::QueryMetrics).await
                {
                    if !last_budget.is_paused() && has_active_seeds {
                        let hour = Local::now().hour();
                        let is_night = !(6..22).contains(&hour);
                        let delta = epoch_tracker.record_tick(
                            &active_torrents,
                            ADAPTIVE_TICK_SECS * 1000,
                            is_night,
                        );
                        if delta > 0 {
                            points.month_bytes_uploaded =
                                points.month_bytes_uploaded.saturating_add(delta);
                            points.total_bytes_uploaded =
                                points.total_bytes_uploaded.saturating_add(delta);
                            let _ = store.put_encrypted_json("local_points_state", &points);
                        }
                        live_swarm.current_upload_bps = current_upload_bps;
                        live_swarm.total_connected_peers = active_torrents
                            .iter()
                            .map(|t| t.connected_peers)
                            .sum();
                        live_swarm.swarm_metrics = active_torrents
                            .into_iter()
                            .map(|t| (t.model_id.clone(), t))
                            .collect();
                    } else {
                        live_swarm.current_upload_bps = 0;
                        live_swarm.total_connected_peers = 0;
                    }
                    live_swarm.ipfs_p2p_active = ipfs_p2p_active;
                    live_swarm.ipfs_peer_id = ipfs_peer_id;
                    live_swarm.ipfs_listen_addrs = ipfs_listen_addrs;
                    live_swarm.ipfs_uploaded_bytes =
                        ipfs_uploaded_bytes.saturating_add(ipfs_gateway_state.uploaded_bytes());
                    live_swarm.ipfs_connected_peers = ipfs_connected_peers;
                } else {
                    live_swarm.current_upload_bps = 0;
                    live_swarm.total_connected_peers = 0;
                    live_swarm.ipfs_uploaded_bytes = ipfs_gateway_state.uploaded_bytes();
                }

                if update_view(
                    &view_state,
                    &config,
                    &models,
                    &points,
                    signed_proofs_count,
                    &identity,
                    &last_budget,
                    &live_swarm,
                    seeder.is_some(),
                    mirror_endpoint.as_deref(),
                    ipfs_gateway_endpoint.as_deref(),
                    panic_active,
                    scanning,
                ) {
                    notify_ui();
                }
            }
            _ = endangered_tick.tick() => {
                if !panic_active && !options.disable_seeder {
                    spawn_openface_endangered_refresh(
                        config.network_mode.clone(),
                        endangered_tx.clone(),
                    );
                }
            }
            _ = proof_tick.tick() => {
                if !panic_active {
                    let samples = epoch_tracker.drain_epoch_samples(&models);
                    if !samples.is_empty() {
                        let now = Local::now();
                        let ym = (now.year() as u32) * 100 + now.month();
                        let end = now.timestamp();
                        if let Ok(signed) = finalize_epoch_and_sign(
                            &mut points,
                            &identity,
                            end - 3600,
                            end,
                            ym,
                            &samples,
                            &[],
                        ) {
                            let _ = store.append_signed_proof(
                                points.last_epoch_seq,
                                end - 3600,
                                end,
                                &signed,
                            );
                            let _ = store.put_encrypted_json("local_points_state", &points);
                            signed_proofs_count = signed_proofs_count.saturating_add(1);
                            if update_view(
                                &view_state,
                                &config,
                                &models,
                                &points,
                                signed_proofs_count,
                                &identity,
                                &last_budget,
                                &live_swarm,
                                seeder.is_some(),
                                mirror_endpoint.as_deref(),
                                ipfs_gateway_endpoint.as_deref(),
                                panic_active,
                                scanning,
                            ) {
                                notify_ui();
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(handle) = ipc_server_task {
        handle.abort();
    }
    if let Some(handle) = mirror_task {
        handle.abort();
    }
    if let Some(handle) = ipfs_gateway_task {
        handle.abort();
    }
    drop(watcher_slot);
    Ok(())
}

fn snapshot_from_state(
    view_state: &Arc<Mutex<DaemonViewModel>>,
    started_at: Instant,
) -> DaemonSnapshot {
    let vm = view_state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    vm.to_snapshot(started_at.elapsed().as_secs())
}

#[allow(clippy::unused_async)]
async fn spawn_control_ipc_server(
    paths: &AppPaths,
    view_state: Arc<Mutex<DaemonViewModel>>,
    action_tx: mpsc::Sender<ActionEnvelope>,
    started_at: Instant,
) -> Result<tokio::task::JoinHandle<()>> {
    #[cfg(unix)]
    {
        let sock_path = default_daemon_socket_path(&paths.runtime_dir);
        let listener = uncentral_ipc::unix_transport::bind_secure_socket(&sock_path)
            .with_context(|| format!("binding daemon control socket {}", sock_path.display()))?;
        let handle = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((mut stream, _)) => {
                        if let Err(err) =
                            uncentral_ipc::unix_transport::verify_peer_same_uid(&stream)
                        {
                            warn!(error = %err, "rejected daemon IPC client with mismatched UID");
                            continue;
                        }
                        let vs = Arc::clone(&view_state);
                        let tx = action_tx.clone();
                        tokio::spawn(async move {
                            if let Ok(req) = read_frame::<_, DaemonRequest>(&mut stream).await {
                                let resp = handle_daemon_request(req, &vs, &tx, started_at).await;
                                let _ = write_frame(&mut stream, &resp).await;
                            }
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "daemon IPC accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        });
        Ok(handle)
    }

    #[cfg(not(unix))]
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let token = generate_session_token();
        let token_hex = hex::encode(*token);
        let ep_path = default_daemon_endpoint_path(&paths.runtime_dir);
        std::fs::write(&ep_path, format!("{addr}\n{token_hex}\n"))?;
        let handle = tokio::spawn(async move {
            loop {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let vs = Arc::clone(&view_state);
                    let tx = action_tx.clone();
                    let expected = *token;
                    tokio::spawn(async move {
                        let Ok(auth) = read_frame::<_, serde_json::Value>(&mut stream).await else {
                            return;
                        };
                        let ok = auth["token"]
                            .as_str()
                            .and_then(|s| hex::decode(s).ok())
                            .is_some_and(|raw| uncentral_crypto::ct_eq_token(&raw, &expected));
                        if !ok {
                            let _ = write_frame(
                                &mut stream,
                                &DaemonResponse::Error {
                                    message: String::from("unauthorized"),
                                },
                            )
                            .await;
                            return;
                        }
                        if let Ok(req) = read_frame::<_, DaemonRequest>(&mut stream).await {
                            let resp = handle_daemon_request(req, &vs, &tx, started_at).await;
                            let _ = write_frame(&mut stream, &resp).await;
                        }
                    });
                }
            }
        });
        Ok(handle)
    }
}

async fn handle_daemon_request(
    req: DaemonRequest,
    view_state: &Arc<Mutex<DaemonViewModel>>,
    action_tx: &mpsc::Sender<ActionEnvelope>,
    started_at: Instant,
) -> DaemonResponse {
    match req {
        DaemonRequest::Ping => DaemonResponse::Pong {
            pid: std::process::id(),
            uptime_secs: started_at.elapsed().as_secs(),
        },
        DaemonRequest::GetSnapshot => DaemonResponse::Snapshot {
            snapshot: Box::new(snapshot_from_state(view_state, started_at)),
        },
        DaemonRequest::SetSharing { enabled } => {
            dispatch_action(action_tx, ControlAction::SetSharing(enabled)).await
        }
        DaemonRequest::SetStrength { strength } => {
            dispatch_action(action_tx, ControlAction::SetStrength(strength)).await
        }
        DaemonRequest::SetStealth {
            enabled,
            socks5_proxy,
        } => {
            dispatch_action(
                action_tx,
                ControlAction::SetStealth {
                    enabled,
                    socks5_proxy,
                },
            )
            .await
        }
        DaemonRequest::SetModelSeeding {
            model_query,
            enabled,
        } => {
            dispatch_action(
                action_tx,
                ControlAction::SetModelSeeding {
                    model_query,
                    enabled,
                },
            )
            .await
        }
        DaemonRequest::StartDownload {
            repo_id,
            rev,
            is_dataset,
            magnet,
        } => {
            dispatch_action(
                action_tx,
                ControlAction::StartDownload {
                    repo_id,
                    rev,
                    is_dataset,
                    magnet,
                },
            )
            .await
        }
        DaemonRequest::RescanNow => dispatch_action(action_tx, ControlAction::RescanNow).await,
        DaemonRequest::PanicStop { rotate_identity } => {
            dispatch_action(
                action_tx,
                ControlAction::PanicStop {
                    rotate_identity: Some(rotate_identity),
                },
            )
            .await
        }
        DaemonRequest::Shutdown => dispatch_action(action_tx, ControlAction::Shutdown).await,
    }
}

async fn dispatch_action(
    action_tx: &mpsc::Sender<ActionEnvelope>,
    action: ControlAction,
) -> DaemonResponse {
    let (reply_tx, reply_rx) = oneshot::channel();
    if action_tx
        .send(ActionEnvelope {
            action,
            reply: Some(reply_tx),
        })
        .await
        .is_err()
    {
        return DaemonResponse::Error {
            message: String::from("daemon control plane is shutting down"),
        };
    }
    match tokio::time::timeout(Duration::from_secs(8), reply_rx).await {
        Ok(Ok(resp)) => resp,
        Ok(Err(_)) => DaemonResponse::Error {
            message: String::from("daemon closed before replying"),
        },
        Err(_) => DaemonResponse::Error {
            message: String::from("timed out waiting for daemon action"),
        },
    }
}

pub fn resolve_model_index(models: &[DetectedModel], query: &str) -> Result<usize, String> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err(String::from("model query cannot be empty"));
    }
    // 1. Exact ID match
    if let Some(idx) = models.iter().position(|m| m.id == trimmed) {
        return Ok(idx);
    }
    // 2. Exact repo_id or display_name match (case-insensitive)
    let lower = trimmed.to_ascii_lowercase();
    let exact: Vec<usize> = models
        .iter()
        .enumerate()
        .filter(|(_, m)| {
            m.display_name.to_ascii_lowercase() == lower
                || m.hf_repo_id
                    .as_deref()
                    .is_some_and(|r| r.to_ascii_lowercase() == lower)
        })
        .map(|(i, _)| i)
        .collect();
    if exact.len() == 1 {
        return Ok(exact[0]);
    }
    // 3. Substring match across id / display_name / repo_id
    let partial: Vec<usize> = models
        .iter()
        .enumerate()
        .filter(|(_, m)| {
            m.id.to_ascii_lowercase().contains(&lower)
                || m.display_name.to_ascii_lowercase().contains(&lower)
                || m.hf_repo_id
                    .as_deref()
                    .is_some_and(|r| r.to_ascii_lowercase().contains(&lower))
        })
        .map(|(i, _)| i)
        .collect();
    match partial.len() {
        1 => Ok(partial[0]),
        0 => Err(format!(
            "no detected model matching '{trimmed}' (run `uncentral-ctl models` to list IDs)"
        )),
        _ => {
            let names: Vec<&str> = partial
                .iter()
                .take(5)
                .map(|&i| models[i].id.as_str())
                .collect();
            Err(format!(
                "ambiguous model query '{trimmed}' matched {} models: {}",
                partial.len(),
                names.join(", ")
            ))
        }
    }
}

type IpfsIndexReady = (Arc<UnixFsIndex>, PathBuf);

enum IndexUpdate {
    Discovered(Vec<DetectedModel>),
    ModelReady(
        Box<DetectedModel>,
        Option<Box<SynthesizedTorrent>>,
        Option<IpfsIndexReady>,
    ),
    Finished,
}

struct DownloadUpdate {
    id: String,
    status: String,
    source: String,
    message: String,
}

#[derive(Default)]
struct LiveSwarmState {
    current_upload_bps: u64,
    total_connected_peers: u32,
    swarm_metrics: HashMap<String, TorrentSwarmMetric>,
    active_downloads: Vec<DaemonDownloadJob>,
    endangered_openface: Vec<DaemonEndangeredEntry>,
    ipfs_p2p_active: bool,
    ipfs_peer_id: Option<String>,
    ipfs_listen_addrs: Vec<String>,
    ipfs_uploaded_bytes: u64,
    ipfs_connected_peers: u32,
    ipfs_cids: HashMap<String, String>,
}

fn spawn_openface_endangered_refresh(
    mode: NetworkMode,
    tx: mpsc::Sender<(Vec<DaemonEndangeredEntry>, Vec<OpenFaceListing>)>,
) {
    tokio::spawn(async move {
        let Ok(items) = fetch_openface_endangered(&mode).await else {
            return;
        };
        let mut verified_raw = Vec::new();
        let verified: Vec<DaemonEndangeredEntry> = items
            .into_iter()
            .filter_map(|item| {
                let verified_witnesses = item.manifest.verified_pinned_witness_count();
                if verified_witnesses == 0 || item.manifest.magnet_uri.trim().is_empty() {
                    return None;
                }
                verified_raw.push(item.clone());
                let web_seed_url = item.manifest.safe_web_seeds().into_iter().next();
                let summary = (!item.manifest.summary.trim().is_empty())
                    .then(|| item.manifest.summary.clone());
                Some(DaemonEndangeredEntry {
                    repo_id: item.manifest.repo_id,
                    repo_type: item.manifest.repo_type,
                    revision: item.manifest.revision,
                    size_bytes: u64::try_from(item.manifest.total_size_bytes).unwrap_or(0),
                    license: item.manifest.license,
                    seeder_count: item.seeder_count,
                    health: item.health.unwrap_or_else(|| String::from("endangered")),
                    verified_witnesses,
                    infohash_v2: item.manifest.infohash_v2,
                    magnet_uri: item.manifest.magnet_uri,
                    web_seed_url,
                    summary,
                })
            })
            .collect();
        if !verified.is_empty() {
            let _ = tx.send((verified, verified_raw)).await;
        }
    });
}

async fn remove_seed_from_seeder(model_id: &str, seeder: &mut Option<ManagedSeeder>) {
    if let Some(s) = seeder.as_mut() {
        let _ = s
            .send_command(&SeederCommand::RemoveSeed {
                model_id: model_id.to_owned(),
            })
            .await;
        let _ = s
            .send_command(&SeederCommand::RemoveIpfsSeed {
                model_id: model_id.to_owned(),
            })
            .await;
    }
}

fn reseed_enabled_models(
    models: &[DetectedModel],
    db_path: &std::path::Path,
    cache_dir: &std::path::Path,
    master_key: &uncentral_crypto::MasterKey,
    config: &AppConfig,
    tx: &mpsc::Sender<IndexUpdate>,
) {
    for m in models {
        if m.seeding_enabled && !m.verification.is_corrupted() {
            spawn_single_model_index(
                m.clone(),
                db_path.to_path_buf(),
                cache_dir.to_path_buf(),
                master_key.clone(),
                config.network_mode.clone(),
                config.ipfs.enabled,
                config.ipfs.chunk_profile,
                tx.clone(),
            );
        }
    }
}

struct PirateFaceAdoptionCandidate {
    listing: PirateFaceListing,
    file_sha256s: HashMap<String, String>,
}

async fn lookup_matching_pirateface_candidate(
    model: &mut DetectedModel,
    network_mode: &NetworkMode,
) -> Option<PirateFaceAdoptionCandidate> {
    if model.is_dataset() || !matches!(model.ecosystem, ModelEcosystem::HuggingFace) {
        return None;
    }
    let repo = model.hf_repo_id.as_deref()?;
    let rev = model.hf_revision.as_deref()?;
    let listing = lookup_pirateface_listing(repo, network_mode)
        .await
        .ok()
        .flatten()?;
    if listing.revision.as_deref() != Some(rev)
        || listing
            .status
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("rejected"))
    {
        return None;
    }
    let file_sha256s: HashMap<String, String> = listing
        .files
        .iter()
        .map(|f| (f.path.clone(), f.sha256.clone()))
        .collect();
    if !file_sha256s.is_empty() {
        apply_official_sha256_map(model, &file_sha256s);
    }
    Some(PirateFaceAdoptionCandidate {
        listing,
        file_sha256s,
    })
}

async fn resolve_model_torrent_and_ipfs(
    mut model: DetectedModel,
    store_opt: Option<EncryptedStore>,
    indices_dir: PathBuf,
    network_mode: &NetworkMode,
    ipfs_enabled: bool,
    ipfs_profile: IpfsChunkProfile,
) -> (
    Option<EncryptedStore>,
    Option<(
        DetectedModel,
        Option<SynthesizedTorrent>,
        Option<(Arc<UnixFsIndex>, PathBuf)>,
    )>,
) {
    if let (Some(repo), Some(rev)) = (model.hf_repo_id.as_deref(), model.hf_revision.as_deref()) {
        let map =
            fetch_hf_official_sha256_map_for_kind(repo, rev, model.is_dataset(), network_mode)
                .await;
        apply_official_sha256_map(&mut model, &map);
    }
    let pf_candidate = lookup_matching_pirateface_candidate(&mut model, network_mode).await;

    // 1. Hash & verify local files (using SQLite file_hash_cache) and check adopted-torrent cache.
    let hashed = tokio::task::spawn_blocking(move || {
        let concurrency = detect_hash_concurrency_for_path(&model.root_path);
        if let Err(err) = hash_and_verify_model(&mut model, store_opt.as_ref(), concurrency) {
            warn!(model = %model.display_name, error = %err, "hashing failed");
            return (store_opt, model, None, true);
        }
        let cached_adopted = if model.verification.is_corrupted() {
            None
        } else {
            store_opt
                .as_ref()
                .and_then(|st| load_cached_adopted_torrent(&model, st))
        };
        (store_opt, model, cached_adopted, false)
    })
    .await;

    let Ok((store_opt, model, mut synth, failed)) = hashed else {
        return (None, None);
    };
    if failed {
        return (store_opt, Some((model, None, None)));
    }

    // 2. If not cached yet and Pirate Face has an exact-revision listing, fetch & strictly verify
    //    its official `.torrent` so we join the exact upstream swarm + trackers.
    if synth.is_none()
        && !model.verification.is_corrupted()
        && let Some(cand) = pf_candidate
        && let Ok(Some(remote_bytes)) = fetch_pirateface_torrent(&cand.listing, network_mode).await
    {
        if let Some(adopted) = adopt_verified_external_torrent(
            &model,
            &remote_bytes,
            cand.listing.hybrid_infohash(),
            &cand.file_sha256s,
            store_opt.as_ref(),
        ) {
            info!(
                model = %model.display_name,
                infohash = %adopted.infohash.canonical_id(),
                "adopted verified Pirate Face swarm torrent"
            );
            synth = Some(adopted);
        } else {
            debug!(
                model = %model.display_name,
                "Pirate Face torrent did not verify against local files; synthesizing locally"
            );
        }
    }

    // 3. Fall back to deterministic local torrent synthesis + optional IPFS UnixFS indexing.
    let finalized = tokio::task::spawn_blocking(move || {
        if synth.is_none() && !model.verification.is_corrupted() {
            synth = synthesize_hybrid_torrent(&model, store_opt.as_ref()).ok();
        }
        let ipfs_ready = if ipfs_enabled && !model.verification.is_corrupted() {
            match index_or_load_model_ipfs(&model, ipfs_profile, &indices_dir, store_opt.as_ref()) {
                Ok(pair) => Some(pair),
                Err(err) => {
                    warn!(model = %model.display_name, error = %err, "IPFS UnixFS indexing failed");
                    None
                }
            }
        } else {
            None
        };
        (store_opt, (model, synth, ipfs_ready))
    })
    .await;

    match finalized {
        Ok((st, out)) => (st, Some(out)),
        Err(_) => (None, None),
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_single_model_index(
    model: DetectedModel,
    db_path: PathBuf,
    cache_dir: PathBuf,
    master_key: uncentral_crypto::MasterKey,
    network_mode: NetworkMode,
    ipfs_enabled: bool,
    ipfs_profile: IpfsChunkProfile,
    tx: mpsc::Sender<IndexUpdate>,
) {
    tokio::spawn(async move {
        let store_opt = master_key
            .derive_db_key()
            .ok()
            .zip(master_key.derive_identity_wrap_key().ok())
            .and_then(|(dek, wrap)| EncryptedStore::open(&db_path, dek, wrap).ok());
        let indices_dir = ipfs_indices_dir(&cache_dir);
        let (_store, result) = resolve_model_torrent_and_ipfs(
            model,
            store_opt,
            indices_dir,
            &network_mode,
            ipfs_enabled,
            ipfs_profile,
        )
        .await;
        if let Some((ready_model, synth, ipfs_ready)) = result {
            let _ = tx
                .send(IndexUpdate::ModelReady(
                    Box::new(ready_model),
                    synth.map(Box::new),
                    ipfs_ready,
                ))
                .await;
        }
    });
}

fn is_loopback_bind_addr(addr: &str) -> bool {
    let trimmed = addr.trim();
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
        return sock.ip().is_loopback();
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("localhost:") || lower.starts_with("127.") || lower.starts_with("[::1]:")
}

fn save_config_preserving_ipfs(
    store: &EncryptedStore,
    config: &AppConfig,
    saved_ipfs: &uncentral_core::IpfsConfig,
) -> Result<(), uncentral_storage::StorageError> {
    let mut to_save = config.clone();
    to_save.ipfs = saved_ipfs.clone();
    store.save_config(&to_save)
}

fn persist_stealth_mode(
    entering_stealth: bool,
    socks5_proxy: Option<String>,
    config: &mut AppConfig,
    saved_ipfs: &uncentral_core::IpfsConfig,
    store: &EncryptedStore,
    lan_beacon: &mut Option<LanCatalogBeacon>,
) {
    config.network_mode = if entering_stealth {
        let mut sc = match &config.network_mode {
            NetworkMode::Stealth(existing) => existing.clone(),
            NetworkMode::Everyday => StealthConfig::default(),
        };
        if let Some(proxy) = socks5_proxy {
            sc.socks5_proxy = Some(proxy);
        }
        NetworkMode::Stealth(sc)
    } else {
        NetworkMode::Everyday
    };
    let _ = save_config_preserving_ipfs(store, config, saved_ipfs);
    if entering_stealth && let Some(beacon) = lan_beacon.take() {
        beacon.shutdown();
    }
}

async fn sync_network_mode_to_seeder(mode: &NetworkMode, seeder: &mut Option<ManagedSeeder>) {
    if let Some(s) = seeder.as_mut() {
        let _ = s
            .send_command(&SeederCommand::SetNetworkMode { mode: mode.clone() })
            .await;
    }
}

fn spawn_background_scan(
    roots: ScanRoots,
    db_path: PathBuf,
    cache_dir: PathBuf,
    master_key: uncentral_crypto::MasterKey,
    config: AppConfig,
    tx: mpsc::Sender<IndexUpdate>,
) {
    tokio::spawn(async move {
        let mut discovered = scan_all_async(roots).await;
        if tx
            .send(IndexUpdate::Discovered(discovered.clone()))
            .await
            .is_err()
        {
            return;
        }

        // Open one encrypted SQLite connection for the whole scan pass instead of reopening per
        // model, cutting file-descriptor churn and WAL checkpoint overhead on large caches.
        let mut store_opt: Option<EncryptedStore> = master_key
            .derive_db_key()
            .ok()
            .zip(master_key.derive_identity_wrap_key().ok())
            .and_then(|(dek, wrap)| EncryptedStore::open(&db_path, dek, wrap).ok());

        // Index enabled models before paused/manual-only ones, smallest-first within each group,
        // so active models start seeding quickly instead of waiting behind paused multi-hundred-GB
        // weights on spinning disks.
        discovered.sort_by_key(|m| {
            let effective_enabled = store_opt
                .as_ref()
                .and_then(|st| st.get_model_seeding_override(&m.id).ok().flatten())
                .unwrap_or(m.seeding_enabled);
            (!effective_enabled, m.total_bytes)
        });

        let indices_dir = ipfs_indices_dir(&cache_dir);
        let ipfs_enabled = config.ipfs.enabled;
        let ipfs_profile = config.ipfs.chunk_profile;

        for m in discovered {
            let store_handle = store_opt.take();
            let (returned_store, result) = resolve_model_torrent_and_ipfs(
                m,
                store_handle,
                indices_dir.clone(),
                &config.network_mode,
                ipfs_enabled,
                ipfs_profile,
            )
            .await;
            store_opt = returned_store;
            if let Some((ready_model, synth, ipfs_ready)) = result
                && tx
                    .send(IndexUpdate::ModelReady(
                        Box::new(ready_model),
                        synth.map(Box::new),
                        ipfs_ready,
                    ))
                    .await
                    .is_err()
            {
                return;
            }
        }

        let _ = tx.send(IndexUpdate::Finished).await;
    });
}

async fn apply_budget_to_seeder(
    seeder: &mut Option<ManagedSeeder>,
    budget: &SeedingBudget,
    last_sent: &mut Option<SeedingBudget>,
) {
    let Some(s) = seeder.as_mut() else {
        *last_sent = None;
        return;
    };
    if last_sent.as_ref() == Some(budget) {
        return;
    }
    if s.send_command(&SeederCommand::ApplyBudget {
        paused: budget.is_paused(),
        max_upload_bps: budget.max_upload_bps,
        max_connections: budget.max_connections,
        super_seed_rare: budget.enable_super_seeding_rare,
    })
    .await
    .is_ok()
    {
        *last_sent = Some(budget.clone());
    }
}

fn record_manual_override(store: &EncryptedStore, action: OverrideAction) {
    let now = Local::now();
    let ev = OverrideEvent {
        timestamp_unix: now.timestamp(),
        hour_bucket_2h: ((now.hour() as u8) / 2) % 12,
        is_weekday: now.weekday().num_days_from_monday() < 5,
        on_battery: false,
        action,
    };
    let _ = store.record_override_event(&ev);
}

#[allow(clippy::too_many_arguments)]
fn update_view(
    view_state: &Arc<Mutex<DaemonViewModel>>,
    config: &AppConfig,
    models: &[DetectedModel],
    points: &LocalPointsState,
    signed_proofs_count: u64,
    identity: &LocalIdentity,
    budget: &SeedingBudget,
    live_swarm: &LiveSwarmState,
    seeder_running: bool,
    mirror_endpoint: Option<&str>,
    ipfs_gateway_endpoint: Option<&str>,
    panic_active: bool,
    scanning: bool,
) -> bool {
    let active_count = models.iter().filter(|m| m.seeding_enabled).count();
    let state = if panic_active {
        DaemonState::Alert
    } else if matches!(config.network_mode, NetworkMode::Stealth(_)) {
        DaemonState::Stealth
    } else if budget.is_paused() {
        DaemonState::Paused
    } else if active_count > 0
        && matches!(
            budget.state,
            AdaptiveState::Active | AdaptiveState::Boosted | AdaptiveState::Throttled
        )
    {
        DaemonState::Seeding
    } else {
        DaemonState::Idle
    };

    let shared_str = format_bytes_human(points.month_bytes_uploaded);
    let headline = if panic_active {
        String::from("Uncentral · Stopped (Panic mode)")
    } else if scanning && models.is_empty() {
        String::from("Uncentral · Scanning local models…")
    } else if active_count == 0 {
        format!(
            "Uncentral · {} models found · {shared_str} this month",
            models.len()
        )
    } else {
        format!("Uncentral · Sharing {active_count} models · {shared_str} this month")
    };

    let pts = points.total_points_milli / 1000;
    let points_line = format!(
        "{pts} pts · {}-day streak · {} badges (Anonymous)",
        points.streak_days,
        points.badges.len()
    );

    let mut vm = view_state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let next = DaemonViewModel {
        pid: vm.pid,
        started_unix: vm.started_unix,
        state,
        headline,
        adaptive_reason: budget.user_facing_reason.clone(),
        points_line,
        identity_fingerprint: identity.anonymous_fingerprint(),
        points_total: pts,
        streak_days: points.streak_days,
        badges_count: points.badges.len() as u32,
        signed_proofs_count,
        month_bytes_uploaded: points.month_bytes_uploaded,
        total_bytes_uploaded: points.total_bytes_uploaded,
        current_upload_bps: live_swarm.current_upload_bps,
        max_upload_bps: budget.max_upload_bps,
        total_connected_peers: live_swarm.total_connected_peers,
        seeder_running,
        mirror_endpoint: mirror_endpoint.map(ToOwned::to_owned),
        ipfs_enabled: config.ipfs.enabled,
        ipfs_gateway_endpoint: ipfs_gateway_endpoint.map(ToOwned::to_owned),
        ipfs_p2p_active: live_swarm.ipfs_p2p_active,
        ipfs_peer_id: live_swarm.ipfs_peer_id.clone(),
        ipfs_listen_addrs: live_swarm.ipfs_listen_addrs.clone(),
        ipfs_uploaded_bytes: live_swarm.ipfs_uploaded_bytes,
        ipfs_connected_peers: live_swarm.ipfs_connected_peers,
        ipfs_cids: live_swarm.ipfs_cids.clone(),
        scanning,
        config: config.clone(),
        models: models.to_vec(),
        swarm_metrics: live_swarm.swarm_metrics.clone(),
        active_downloads: live_swarm.active_downloads.clone(),
        endangered_openface: live_swarm.endangered_openface.clone(),
        panic_active,
    };

    if *vm == next {
        return false;
    }
    *vm = next;
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use uncentral_core::LicensePolicy;

    fn sample_model(id: &str, name: &str, repo: Option<&str>) -> DetectedModel {
        DetectedModel {
            id: id.to_owned(),
            display_name: name.to_owned(),
            hf_repo_id: repo.map(ToOwned::to_owned),
            hf_revision: Some(String::from("main")),
            architecture: None,
            ecosystem: ModelEcosystem::HuggingFace,
            root_path: PathBuf::from("/tmp/model"),
            files: Vec::new(),
            total_bytes: 1024,
            license: LicensePolicy::AutoSeedPermissive {
                spdx_id: String::from("Apache-2.0"),
            },
            verification: VerificationStatus::Pending,
            infohash: None,
            web_seed_url: None,
            seeding_enabled: true,
        }
    }

    #[test]
    fn resolve_model_index_supports_exact_repo_and_unique_substring() {
        let models = vec![
            sample_model(
                "hf:Qwen/Qwen2.5-7B-Instruct@main",
                "Qwen2.5-7B-Instruct",
                Some("Qwen/Qwen2.5-7B-Instruct"),
            ),
            sample_model(
                "hf:meta-llama/Llama-3.1-8B@main",
                "Llama-3.1-8B",
                Some("meta-llama/Llama-3.1-8B"),
            ),
        ];

        assert_eq!(
            resolve_model_index(&models, "hf:Qwen/Qwen2.5-7B-Instruct@main"),
            Ok(0)
        );
        assert_eq!(
            resolve_model_index(&models, "Qwen/Qwen2.5-7B-Instruct"),
            Ok(0)
        );
        assert_eq!(resolve_model_index(&models, "llama-3.1"), Ok(1));
        assert!(resolve_model_index(&models, "nonexistent").is_err());
        assert!(resolve_model_index(&models, "hf:").is_err());
    }

    #[test]
    fn epoch_metric_tracker_accounts_deltas_night_split_and_seeder_restarts() {
        let mut m = sample_model(
            "hf:Qwen/Qwen3-0.6B-FP8@main",
            "Qwen3-0.6B-FP8",
            Some("Qwen/Qwen3-0.6B-FP8"),
        );
        let ih = uncentral_core::HybridInfoHash {
            v1: None,
            v2: Some(uncentral_core::InfoHashV2::from_bytes([0xAB; 32])),
        };
        m.infohash = Some(ih);

        let mut tracker = EpochMetricTracker::default();
        // Day tick: +500 MiB, 3 estimated seeders
        let d1 = tracker.record_tick(
            &[TorrentSwarmMetric {
                model_id: m.id.clone(),
                infohash_canonical: ih.canonical_id(),
                uploaded_bytes: 500_000_000,
                upload_bps: 10_000_000,
                connected_peers: 2,
                estimated_seeders: 3,
                super_seeding: true,
            }],
            20_000,
            false,
        );
        assert_eq!(d1, 500_000_000);

        // Night tick: +200 MiB (cumulative 700 MiB), rarity drops to 1 seeder
        let d2 = tracker.record_tick(
            &[TorrentSwarmMetric {
                model_id: m.id.clone(),
                infohash_canonical: ih.canonical_id(),
                uploaded_bytes: 700_000_000,
                upload_bps: 5_000_000,
                connected_peers: 1,
                estimated_seeders: 1,
                super_seeding: true,
            }],
            20_000,
            true,
        );
        assert_eq!(d2, 200_000_000);

        // Simulated seeder worker restart (counter resets to 100 MiB during night)
        let d3 = tracker.record_tick(
            &[TorrentSwarmMetric {
                model_id: m.id.clone(),
                infohash_canonical: ih.canonical_id(),
                uploaded_bytes: 100_000_000,
                upload_bps: 2_000_000,
                connected_peers: 1,
                estimated_seeders: 2,
                super_seeding: true,
            }],
            20_000,
            true,
        );
        assert_eq!(d3, 100_000_000);

        let samples = tracker.drain_epoch_samples(&[m]);
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].bytes_uploaded, 800_000_000);
        assert_eq!(samples[0].night_bytes_uploaded, 300_000_000);
        assert_eq!(samples[0].available_ms, 60_000);
        assert_eq!(samples[0].estimated_seeders, 2);
    }

    #[tokio::test]
    async fn headless_daemon_ipc_lifecycle_roundtrip() {
        struct EnvReset;
        impl Drop for EnvReset {
            fn drop(&mut self) {
                // SAFETY: restore env override even if test panics.
                unsafe {
                    std::env::remove_var("UNCENTRAL_HOME");
                }
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let cache_dir = tmp.path().join("cache");
        let runtime_dir = tmp.path().join("run");
        let paths = AppPaths {
            db_path: data_dir.join("uncentral.db"),
            staging_dir: cache_dir.join("staging"),
            data_dir,
            cache_dir,
            runtime_dir,
        };
        paths.ensure_dirs().unwrap();

        let view_state = Arc::new(Mutex::new(DaemonViewModel::default()));
        let (action_tx, action_rx) = mpsc::channel::<ActionEnvelope>(32);

        // Temporarily point UNCENTRAL_HOME to the isolated tempdir for this test
        // SAFETY: single integration test process setting isolated paths before spawning daemon.
        unsafe {
            std::env::set_var("UNCENTRAL_HOME", tmp.path());
        }
        let _env_guard = EnvReset;

        let opts = DaemonOptions {
            disable_seeder: true,
            enable_control_ipc: true,
            ..Default::default()
        };

        let daemon_handle = tokio::spawn(run_control_plane(
            opts,
            action_tx,
            action_rx,
            view_state,
            || {},
        ));

        let (pid, _) = client::wait_for_daemon_ready(&paths, Duration::from_secs(5))
            .await
            .expect("daemon IPC should become ready");
        assert_eq!(pid, std::process::id());

        // Fetch snapshot
        let resp = client::send_daemon_request(&paths, &DaemonRequest::GetSnapshot)
            .await
            .unwrap();
        let DaemonResponse::Snapshot { snapshot } = resp else {
            panic!("expected Snapshot, got {resp:?}");
        };
        assert_eq!(snapshot.pid, std::process::id());
        assert_ne!(snapshot.identity_fingerprint, "");

        // Pause sharing live
        let resp =
            client::send_daemon_request(&paths, &DaemonRequest::SetSharing { enabled: false })
                .await
                .unwrap();
        let DaemonResponse::Ack {
            snapshot: Some(s), ..
        } = resp
        else {
            panic!("expected Ack with snapshot, got {resp:?}");
        };
        assert!(!s.sharing_enabled);

        // Change strength live
        let resp = client::send_daemon_request(
            &paths,
            &DaemonRequest::SetStrength {
                strength: SeedingStrength::Helpful,
            },
        )
        .await
        .unwrap();
        let DaemonResponse::Ack {
            snapshot: Some(s), ..
        } = resp
        else {
            panic!("expected Ack with snapshot, got {resp:?}");
        };
        assert_eq!(s.strength, SeedingStrength::Helpful);

        // Toggle Stealth mode live
        let resp = client::send_daemon_request(
            &paths,
            &DaemonRequest::SetStealth {
                enabled: true,
                socks5_proxy: Some(String::from("127.0.0.1:9050")),
            },
        )
        .await
        .unwrap();
        let DaemonResponse::Ack {
            snapshot: Some(s), ..
        } = resp
        else {
            panic!("expected Ack with snapshot, got {resp:?}");
        };
        assert!(s.stealth_mode);
        assert_eq!(s.socks5_proxy.as_deref(), Some("127.0.0.1:9050"));

        // PanicStop wipes transient daemon.log cleanly
        let log_file = paths.cache_dir.join("daemon.log");
        std::fs::write(&log_file, "transient log line\n").unwrap();
        let resp = client::send_daemon_request(
            &paths,
            &DaemonRequest::PanicStop {
                rotate_identity: false,
            },
        )
        .await
        .unwrap();
        assert!(matches!(resp, DaemonResponse::Ack { .. }));
        assert!(
            !log_file.exists(),
            "PanicStop must wipe transient daemon.log"
        );

        // Graceful shutdown via IPC
        let resp = client::send_daemon_request(&paths, &DaemonRequest::Shutdown)
            .await
            .unwrap();
        assert!(matches!(resp, DaemonResponse::Ack { .. }));

        daemon_handle.await.unwrap().unwrap();
        assert!(client::wait_for_daemon_stopped(&paths, Duration::from_secs(3)).await);
        assert!(!default_daemon_socket_path(&paths.runtime_dir).exists());
        assert!(!default_daemon_pid_path(&paths.runtime_dir).exists());
    }
}
