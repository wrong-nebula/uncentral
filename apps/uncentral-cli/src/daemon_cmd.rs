//! Headless daemon lifecycle and live control-plane CLI handlers for `uncentral-ctl`.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use crate::ipfs_cmd::CliIpfsProfile;
use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Subcommand};
use uncentral_core::{SeedingStrength, format_bytes_human};
use uncentral_daemon::client::{
    probe_daemon, send_daemon_request, send_daemon_request_with_timeout, wait_for_daemon_ready,
    wait_for_daemon_stopped,
};
use uncentral_daemon::{DaemonOptions, run_headless_daemon};
use uncentral_ipc::{
    DaemonModelSnapshot, DaemonRequest, DaemonResponse, DaemonSnapshot, default_daemon_socket_path,
};
use uncentral_platform::AppPaths;
use uncentral_scanner::{ScanRoots, scan_all_async};
use uncentral_storage::EncryptedStore;

/// Shared startup flags for running or starting the headless Uncentral daemon.
#[derive(Debug, Clone, Default, Args)]
pub struct DaemonRunArgs {
    /// BitTorrent TCP listen port (`0` = OS-assigned ephemeral port).
    #[arg(long, default_value_t = 0)]
    pub port: u16,
    /// Additional local directories to scan for models/datasets (repeatable).
    #[arg(long)]
    pub extra_dir: Vec<PathBuf>,
    /// Boot directly in Stealth mode (Tor / SOCKS5 only; disables UDP/DHT/LSD/mDNS).
    #[arg(long)]
    pub stealth: bool,
    /// Explicit SOCKS5 proxy address (`host:port`) when `--stealth` is enabled.
    #[arg(long)]
    pub socks5_proxy: Option<String>,
    /// Also run the local loopback `HF_ENDPOINT` mirror on this port inside the daemon.
    #[arg(long)]
    pub mirror_port: Option<u16>,
    /// When `--mirror-port` is set, strictly disable huggingface.co fallback (P2P + local only).
    #[arg(long)]
    pub offline_p2p_only: bool,
    /// Optional explicit path to the `uncentral-seeder` worker binary.
    #[arg(long)]
    pub seeder_bin: Option<PathBuf>,
    /// Run control plane without spawning `uncentral-seeder` (dry-run / inventory-only mode).
    #[arg(long)]
    pub no_seeder: bool,
    /// Optional disk budget in GiB for autonomously rescuing verified, permissive-licensed
    /// OpenFace endangered Tier-0 models and datasets in the background.
    #[arg(long)]
    pub rescue_budget_gb: Option<u64>,
    /// Enable self-contained IPFS hosting (zero-copy HTTP Trustless Gateway + optional libp2p Bitswap/DHT).
    #[arg(long)]
    pub ipfs: bool,
    /// IPFS libp2p TCP/QUIC listen port when `uncentral-seeder` is built with `--features ipfs-p2p` (`0` = ephemeral).
    #[arg(long)]
    pub ipfs_p2p_port: Option<u16>,
    /// Bind address for the embedded zero-copy HTTP Trustless IPFS Gateway (default `127.0.0.1:8089` when `--ipfs` is set).
    #[arg(long)]
    pub ipfs_gateway_bind: Option<String>,
    /// UnixFS chunking profile (`auto`: 1 MiB >10 GiB / 256 KiB otherwise, `compat`, or `fast`).
    #[arg(long, value_enum)]
    pub ipfs_profile: Option<CliIpfsProfile>,
}

impl DaemonRunArgs {
    pub fn into_options(self) -> DaemonOptions {
        DaemonOptions {
            port: self.port,
            extra_scan_dirs: self.extra_dir,
            force_stealth: self.stealth,
            socks5_proxy: self.socks5_proxy,
            mirror_port: self.mirror_port,
            offline_p2p_only: self.offline_p2p_only,
            seeder_bin: self.seeder_bin,
            enable_control_ipc: true,
            disable_seeder: self.no_seeder,
            rescue_budget_gb: self.rescue_budget_gb,
            enable_ipfs: self.ipfs
                || self.ipfs_gateway_bind.is_some()
                || self.ipfs_p2p_port.is_some(),
            ipfs_p2p_port: self.ipfs_p2p_port,
            ipfs_gateway_bind: self.ipfs_gateway_bind,
            ipfs_chunk_profile: self.ipfs_profile.map(Into::into),
        }
    }
}

/// Subcommands under `uncentral-ctl daemon`.
#[derive(Debug, Subcommand)]
pub enum DaemonAction {
    /// Run the headless daemon in the foreground (default when no subcommand is given).
    Run(DaemonRunArgs),
    /// Start the headless daemon detached in the background and wait until IPC is ready.
    Start(DaemonRunArgs),
    /// Gracefully stop the running headless daemon and its isolated seeder worker.
    Stop,
    /// Show whether the headless daemon is running along with live swarm metrics.
    Status,
    /// Print recent lines from the background daemon log file.
    Logs {
        /// Number of trailing lines to show.
        #[arg(long, default_value_t = 50)]
        lines: usize,
    },
    /// Send a single JSON `DaemonRequest` (via `--request` or stdin) over authenticated daemon IPC and write the JSON reply to stdout.
    Rpc {
        /// Optional JSON-encoded `DaemonRequest` (reads from stdin if omitted).
        #[arg(long)]
        request: Option<String>,
        /// Request timeout in milliseconds.
        #[arg(long, default_value_t = 3000)]
        timeout_ms: u64,
    },
}

/// Optional arguments for queueing a background download via `uncentral-ctl transfers`.
#[derive(Debug, Clone, Args)]
pub struct QueueDownloadArgs {
    /// Queue a background model or dataset download inside the running daemon (`org/repo`).
    #[arg(long)]
    pub queue: Option<String>,
    /// Git revision when using `--queue`.
    #[arg(long, default_value = "main")]
    pub rev: String,
    /// Treat `--queue` repo as a pure-data dataset.
    #[arg(long)]
    pub dataset: bool,
    /// Optional BitTorrent magnet URI when using `--queue`.
    #[arg(long)]
    pub magnet: Option<String>,
}

pub fn daemon_log_path(paths: &AppPaths) -> PathBuf {
    paths.cache_dir.join("daemon.log")
}

pub async fn handle_daemon_command(
    action: Option<DaemonAction>,
    default_args: DaemonRunArgs,
    paths: &AppPaths,
    as_json: bool,
) -> Result<()> {
    match action {
        None => run_headless_daemon(default_args.into_options()).await,
        Some(DaemonAction::Run(args)) => run_headless_daemon(args.into_options()).await,
        Some(DaemonAction::Start(args)) => start_detached_daemon(&args, paths, as_json).await,
        Some(DaemonAction::Stop) => stop_running_daemon(paths, as_json).await,
        Some(DaemonAction::Status) => show_daemon_status(paths, as_json).await,
        Some(DaemonAction::Logs { lines }) => show_daemon_logs(paths, lines, as_json),
        Some(DaemonAction::Rpc {
            request,
            timeout_ms,
        }) => handle_daemon_rpc(paths, request, timeout_ms).await,
    }
}

async fn handle_daemon_rpc(
    paths: &AppPaths,
    request: Option<String>,
    timeout_ms: u64,
) -> Result<()> {
    use std::io::Read;
    let raw = if let Some(inline) = request {
        inline
    } else {
        let mut buf = String::new();
        std::io::stdin()
            .take(uncentral_ipc::MAX_IPC_FRAME_BYTES as u64)
            .read_to_string(&mut buf)
            .context("reading DaemonRequest JSON from stdin")?;
        buf
    };
    let req: DaemonRequest =
        serde_json::from_str(raw.trim()).context("parsing DaemonRequest JSON")?;
    let resp = send_daemon_request_with_timeout(
        paths,
        &req,
        Duration::from_millis(timeout_ms.clamp(100, 30_000)),
    )
    .await?;
    println!("{}", serde_json::to_string(&resp)?);
    Ok(())
}

async fn start_detached_daemon(
    args: &DaemonRunArgs,
    paths: &AppPaths,
    as_json: bool,
) -> Result<()> {
    paths.ensure_dirs()?;
    if let Some((pid, uptime_secs)) = probe_daemon(paths).await {
        if as_json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "already_running": true,
                    "pid": pid,
                    "uptime_secs": uptime_secs,
                    "socket": default_daemon_socket_path(&paths.runtime_dir),
                }))?
            );
        } else {
            println!(
                "Uncentral daemon is already running (pid {pid}, uptime {}).",
                format_duration_human(uptime_secs)
            );
        }
        return Ok(());
    }

    let exe = std::env::current_exe().context("resolving current uncentral-ctl executable")?;
    let log_path = daemon_log_path(paths);
    let mut log_opts = OpenOptions::new();
    log_opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        log_opts.mode(0o600);
    }
    let log_file = log_opts
        .open(&log_path)
        .with_context(|| format!("opening daemon log {}", log_path.display()))?;
    let log_err = log_file.try_clone()?;

    let mut cmd = std::process::Command::new(&exe);
    cmd.arg("daemon").arg("run");
    if args.port > 0 {
        cmd.arg("--port").arg(args.port.to_string());
    }
    for dir in &args.extra_dir {
        cmd.arg("--extra-dir").arg(dir);
    }
    if args.stealth {
        cmd.arg("--stealth");
    }
    if let Some(ref proxy) = args.socks5_proxy {
        cmd.arg("--socks5-proxy").arg(proxy);
    }
    if let Some(mport) = args.mirror_port {
        cmd.arg("--mirror-port").arg(mport.to_string());
    }
    if args.offline_p2p_only {
        cmd.arg("--offline-p2p-only");
    }
    if let Some(ref seeder) = args.seeder_bin {
        cmd.arg("--seeder-bin").arg(seeder);
    }
    if args.no_seeder {
        cmd.arg("--no-seeder");
    }
    if let Some(budget_gb) = args.rescue_budget_gb {
        cmd.arg("--rescue-budget-gb").arg(budget_gb.to_string());
    }
    if args.ipfs {
        cmd.arg("--ipfs");
    }
    if let Some(p) = args.ipfs_p2p_port {
        cmd.arg("--ipfs-p2p-port").arg(p.to_string());
    }
    if let Some(ref bind) = args.ipfs_gateway_bind {
        cmd.arg("--ipfs-gateway-bind").arg(bind);
    }
    if let Some(prof) = args.ipfs_profile {
        let p_str = match prof {
            CliIpfsProfile::Auto => "auto",
            CliIpfsProfile::Compat => "compat",
            CliIpfsProfile::Fast => "fast",
        };
        cmd.arg("--ipfs-profile").arg(p_str);
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning detached daemon via {}", exe.display()))?;

    let ready = wait_for_daemon_ready(paths, Duration::from_secs(10)).await;
    match ready {
        Ok((pid, _)) => {
            let sock = default_daemon_socket_path(&paths.runtime_dir);
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "started": true,
                        "pid": pid,
                        "socket": sock,
                        "log_file": log_path,
                    }))?
                );
            } else {
                println!("Uncentral headless daemon started (pid {pid}).");
                println!("  Control IPC: {}", sock.display());
                println!("  Log file:    {}", log_path.display());
                println!("  Inspect:     uncentral-ctl status | uncentral-ctl watch");
            }
            Ok(())
        }
        Err(err) => {
            if let Ok(Some(status)) = child.try_wait() {
                bail!(
                    "daemon exited early ({status}); check logs at {}",
                    log_path.display()
                );
            }
            Err(err)
        }
    }
}

async fn stop_running_daemon(paths: &AppPaths, as_json: bool) -> Result<()> {
    let Some((pid, _)) = probe_daemon(paths).await else {
        if as_json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "running": false,
                    "message": "Uncentral daemon is not running",
                }))?
            );
        } else {
            println!("Uncentral daemon is not running.");
        }
        return Ok(());
    };

    let resp = send_daemon_request(paths, &DaemonRequest::Shutdown).await?;
    let stopped = wait_for_daemon_stopped(paths, Duration::from_secs(10)).await;
    if !stopped {
        bail!("sent shutdown to daemon (pid {pid}) but it is still responding after 10s");
    }

    let detail = match resp {
        DaemonResponse::Ack { message, .. } => message,
        DaemonResponse::Error { message } => bail!("daemon shutdown failed: {message}"),
        _ => String::from("Daemon stopped"),
    };

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "stopped_pid": pid,
                "message": detail,
            }))?
        );
    } else {
        println!("Uncentral daemon (pid {pid}) stopped cleanly.");
    }
    Ok(())
}

async fn show_daemon_status(paths: &AppPaths, as_json: bool) -> Result<()> {
    match send_daemon_request_with_timeout(
        paths,
        &DaemonRequest::GetSnapshot,
        Duration::from_secs(2),
    )
    .await
    {
        Ok(DaemonResponse::Snapshot { snapshot }) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "running": true,
                        "snapshot": snapshot,
                    }))?
                );
            } else {
                print_live_status(&snapshot);
            }
            Ok(())
        }
        Ok(DaemonResponse::Error { message }) => bail!("daemon error: {message}"),
        Ok(_) => bail!("unexpected daemon response"),
        Err(_) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "running": false,
                        "socket": default_daemon_socket_path(&paths.runtime_dir),
                    }))?
                );
            } else {
                println!("Uncentral daemon: stopped");
                println!(
                    "Run `uncentral-ctl daemon start` (background) or `uncentral-ctl daemon` (foreground)."
                );
            }
            Ok(())
        }
    }
}

fn show_daemon_logs(paths: &AppPaths, lines: usize, as_json: bool) -> Result<()> {
    const MAX_LOG_TAIL_BYTES: u64 = 1024 * 1024;
    let path = daemon_log_path(paths);
    if !path.is_file() {
        if as_json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "log_file": path,
                    "exists": false,
                    "lines": [],
                }))?
            );
        } else {
            println!("No daemon log file yet at {}", path.display());
        }
        return Ok(());
    }
    let content = {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = std::fs::File::open(&path)?;
        let len = f.metadata().map_or(0, |m| m.len());
        if len > MAX_LOG_TAIL_BYTES {
            let _ = f.seek(SeekFrom::End(-(MAX_LOG_TAIL_BYTES as i64)));
        }
        let mut buf = Vec::new();
        f.take(MAX_LOG_TAIL_BYTES).read_to_end(&mut buf)?;
        String::from_utf8_lossy(&buf).into_owned()
    };
    let all: Vec<&str> = content.lines().collect();
    let start = all.len().saturating_sub(lines);
    let tail = &all[start..];
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "log_file": path,
                "exists": true,
                "lines": tail,
            }))?
        );
    } else {
        for line in tail {
            println!("{line}");
        }
    }
    Ok(())
}

/// Attempts to fetch and display live status from a running daemon.
/// Returns `Ok(true)` if the daemon answered, or `Ok(false)` if no daemon is running.
pub async fn try_show_live_status(paths: &AppPaths, as_json: bool) -> Result<bool> {
    let Ok(DaemonResponse::Snapshot { snapshot }) = send_daemon_request_with_timeout(
        paths,
        &DaemonRequest::GetSnapshot,
        Duration::from_millis(1200),
    )
    .await
    else {
        return Ok(false);
    };

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "daemon_running": true,
                "snapshot": snapshot,
            }))?
        );
    } else {
        print_live_status(&snapshot);
    }
    Ok(true)
}

pub fn print_live_status(snap: &DaemonSnapshot) {
    let active_seeds = snap
        .models
        .iter()
        .filter(|m| m.seeding_enabled && m.magnet_uri.is_some())
        .count();
    let enabled_seeds = snap.models.iter().filter(|m| m.seeding_enabled).count();
    let verified_count = snap.models.iter().filter(|m| m.verified).count();
    println!("Uncentral Status (Headless Daemon Running)");
    println!(
        "  Daemon:          pid {} · {} · uptime {}",
        snap.pid,
        snap.state,
        format_duration_human(snap.uptime_secs)
    );
    println!(
        "  Seeder Worker:   {}",
        if snap.seeder_running {
            "active (isolated IPC)"
        } else {
            "inactive"
        }
    );
    if let Some(ref ep) = snap.mirror_endpoint {
        println!("  HF Mirror:       {ep}");
    }
    if snap.ipfs_enabled {
        if let Some(ref gw) = snap.ipfs_gateway_endpoint {
            println!("  IPFS Gateway:    {gw}");
        }
        if snap.ipfs_p2p_active {
            println!(
                "  IPFS P2P Node:   peer {} ({} connected, {} uploaded)",
                snap.ipfs_peer_id.as_deref().unwrap_or("…"),
                snap.ipfs_connected_peers,
                format_bytes_human(snap.ipfs_uploaded_bytes)
            );
        }
    }
    println!("  Anonymous ID:    {}", snap.identity_fingerprint);
    println!(
        "  Sharing:         {} (Strength: {})",
        if snap.sharing_enabled { "on" } else { "paused" },
        snap.strength
    );
    println!(
        "  Stealth Mode:    {}",
        if snap.stealth_mode {
            format!(
                "on (SOCKS5 {})",
                snap.socks5_proxy.as_deref().unwrap_or("configured")
            )
        } else {
            String::from("off (Everyday P2P)")
        }
    );
    println!("  Adaptive State:  {}", snap.adaptive_reason);
    println!(
        "  Upload Rate:     {}/s (cap {}/s) · {} connected peer(s)",
        format_bytes_human(snap.current_upload_bps),
        format_bytes_human(snap.max_upload_bps),
        snap.total_connected_peers
    );
    println!(
        "  Models:          {} live / {} enabled / {} detected ({} verified){}",
        active_seeds,
        enabled_seeds,
        snap.models.len(),
        verified_count,
        if snap.scanning { " [indexing…]" } else { "" }
    );
    println!(
        "  Shared (Month):  {} ({} total)",
        format_bytes_human(snap.shared_bytes_month),
        format_bytes_human(snap.total_bytes_uploaded)
    );
    println!(
        "  Points & Streak: {} pts · {}-day streak · {} badges",
        snap.points_total, snap.streak_days, snap.badges_count
    );
    println!(
        "  Signed Proofs:   {} local epoch(s)",
        snap.signed_proofs_count
    );
    if !snap.active_downloads.is_empty() {
        let active_dl = snap
            .active_downloads
            .iter()
            .filter(|d| d.status == "downloading")
            .count();
        println!(
            "  Transfers:       {} active / {} tracked",
            active_dl,
            snap.active_downloads.len()
        );
    }
}

pub async fn handle_models_command(
    paths: &AppPaths,
    store: &EncryptedStore,
    seeding_only: bool,
    as_json: bool,
) -> Result<()> {
    if let Ok(DaemonResponse::Snapshot { snapshot }) = send_daemon_request_with_timeout(
        paths,
        &DaemonRequest::GetSnapshot,
        Duration::from_millis(1200),
    )
    .await
    {
        let filtered: Vec<&DaemonModelSnapshot> = snapshot
            .models
            .iter()
            .filter(|m| !seeding_only || m.seeding_enabled)
            .collect();
        if as_json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "daemon_running": true,
                    "scanning": snapshot.scanning,
                    "count": filtered.len(),
                    "models": filtered,
                }))?
            );
        } else if filtered.is_empty() {
            if snapshot.scanning {
                println!("Scanning local model caches… try again in a few seconds.");
            } else {
                println!("No local models found.");
            }
        } else {
            println!(
                "Local Models (live daemon pid {}, {} total{}):\n",
                snapshot.pid,
                filtered.len(),
                if snapshot.scanning {
                    ", scanning…"
                } else {
                    ""
                }
            );
            for m in filtered {
                let state_tag = if m.corrupted {
                    "QUARANTINED"
                } else if m.seeding_enabled && m.magnet_uri.is_some() {
                    "HOSTING"
                } else if m.seeding_enabled {
                    "INDEXING"
                } else {
                    "PAUSED"
                };
                let verify_tag = if m.corrupted {
                    "MISMATCH"
                } else if m.verified {
                    "verified"
                } else if m.magnet_uri.is_some() {
                    "hashed"
                } else {
                    "pending"
                };
                println!(
                    "  [{:<11}] {} ({}) · {} · {} · {}",
                    state_tag,
                    m.name,
                    format_bytes_human(m.size_bytes),
                    m.ecosystem,
                    m.license,
                    verify_tag
                );
                println!(
                    "                id={} · peers={} · up={}/s · total={}",
                    m.id,
                    m.connected_peers,
                    format_bytes_human(m.upload_bps),
                    format_bytes_human(m.uploaded_bytes)
                );
                if let Some(ref mag) = m.magnet_uri {
                    println!("                magnet={mag}");
                }
                if let Some(ref cid) = m.ipfs_cid {
                    println!("                ipfs=ipfs://{cid}");
                }
            }
        }
        return Ok(());
    }

    // Offline fallback: scan local roots + apply persisted overrides.
    let config = store.load_config()?;
    let roots = ScanRoots::discover_default(&config.extra_scan_dirs);
    let mut models = scan_all_async(roots).await;
    for m in &mut models {
        if let Ok(Some(ov)) = store.get_model_seeding_override(&m.id) {
            m.seeding_enabled = ov;
        }
    }
    if seeding_only {
        models.retain(|m| m.seeding_enabled);
    }

    if as_json {
        let items: Vec<serde_json::Value> = models
            .iter()
            .map(|m| {
                serde_json::json!({
                    "id": m.id,
                    "name": m.display_name,
                    "repo_id": m.hf_repo_id,
                    "ecosystem": format!("{:?}", m.ecosystem),
                    "size_bytes": m.total_bytes,
                    "license": m.license.display_badge(),
                    "seeding_enabled": m.seeding_enabled,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "daemon_running": false,
                "count": items.len(),
                "models": items,
            }))?
        );
    } else if models.is_empty() {
        println!("No local models detected (daemon stopped).");
    } else {
        println!(
            "Local Models (daemon stopped, {} detected):\n",
            models.len()
        );
        for m in &models {
            let tag = if m.seeding_enabled {
                "ENABLED"
            } else {
                "MANUAL-ONLY"
            };
            println!(
                "  [{:<11}] {} ({}) · {:?} · {}",
                tag,
                m.display_name,
                format_bytes_human(m.total_bytes),
                m.ecosystem,
                m.license.display_badge()
            );
            println!("                id={}", m.id);
        }
    }
    Ok(())
}

pub async fn handle_set_model_seeding(
    paths: &AppPaths,
    store: &EncryptedStore,
    model_query: &str,
    enabled: bool,
    as_json: bool,
) -> Result<()> {
    if probe_daemon(paths).await.is_some() {
        let resp = send_daemon_request(
            paths,
            &DaemonRequest::SetModelSeeding {
                model_query: model_query.to_owned(),
                enabled,
            },
        )
        .await?;
        match resp {
            DaemonResponse::Ack { message, .. } => {
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": true,
                            "daemon_running": true,
                            "enabled": enabled,
                            "message": message,
                        }))?
                    );
                } else {
                    println!("{message}");
                }
                return Ok(());
            }
            DaemonResponse::Error { message } => bail!("{message}"),
            _ => bail!("unexpected daemon response"),
        }
    }

    // Offline fallback: resolve model against local scan and persist override.
    let config = store.load_config()?;
    let roots = ScanRoots::discover_default(&config.extra_scan_dirs);
    let models = scan_all_async(roots).await;
    let lower = model_query.trim().to_ascii_lowercase();
    let matched_id = models
        .iter()
        .find(|m| m.id == model_query.trim())
        .or_else(|| {
            models.iter().find(|m| {
                m.display_name.to_ascii_lowercase() == lower
                    || m.hf_repo_id
                        .as_deref()
                        .is_some_and(|r| r.to_ascii_lowercase() == lower)
            })
        })
        .map(|m| m.id.clone())
        .ok_or_else(|| {
            anyhow!(
                "no local model matching '{model_query}' (run `uncentral-ctl models` to list IDs)"
            )
        })?;
    store.set_model_seeding_override(&matched_id, enabled)?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "daemon_running": false,
                "model_id": matched_id,
                "enabled": enabled,
            }))?
        );
    } else {
        println!(
            "Persisted seeding={} for '{}' (will apply when daemon starts).",
            if enabled { "enabled" } else { "disabled" },
            matched_id
        );
    }
    Ok(())
}

pub async fn handle_set_sharing(
    paths: &AppPaths,
    store: &EncryptedStore,
    enabled: bool,
    as_json: bool,
) -> Result<()> {
    if probe_daemon(paths).await.is_some() {
        let resp = send_daemon_request(paths, &DaemonRequest::SetSharing { enabled }).await?;
        match resp {
            DaemonResponse::Ack { message, .. } => {
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": true,
                            "daemon_running": true,
                            "sharing_enabled": enabled,
                            "message": message,
                        }))?
                    );
                } else {
                    println!("{message} (applied live to running daemon).");
                }
                return Ok(());
            }
            DaemonResponse::Error { message } => bail!("{message}"),
            _ => bail!("unexpected daemon response"),
        }
    }

    let mut config = store.load_config()?;
    config.master_seeding_enabled = enabled;
    store.save_config(&config)?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "daemon_running": false,
                "sharing_enabled": enabled,
            }))?
        );
    } else {
        println!(
            "Sharing {} in persisted config (daemon is currently stopped).",
            if enabled { "enabled" } else { "paused" }
        );
    }
    Ok(())
}

/// Triggers a live rescan if a daemon is running. Returns `Ok(true)` if handled live.
pub async fn try_live_rescan(paths: &AppPaths, as_json: bool) -> Result<bool> {
    if probe_daemon(paths).await.is_none() {
        return Ok(false);
    }
    let resp = send_daemon_request(paths, &DaemonRequest::RescanNow).await?;
    match resp {
        DaemonResponse::Ack { message, .. } => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "daemon_running": true,
                        "message": message,
                    }))?
                );
            } else {
                println!("{message}");
            }
            Ok(true)
        }
        DaemonResponse::Error { message } => bail!("{message}"),
        _ => bail!("unexpected daemon response"),
    }
}

/// Propagates persisted config updates live to a running daemon (best-effort).
pub async fn propagate_config_to_daemon(
    paths: &AppPaths,
    strength: Option<SeedingStrength>,
    sharing: Option<bool>,
    stealth: Option<bool>,
    socks5_proxy: Option<String>,
) -> bool {
    if probe_daemon(paths).await.is_none() {
        return false;
    }
    let mut applied = false;
    if let Some(s) = strength {
        applied |= send_daemon_request(paths, &DaemonRequest::SetStrength { strength: s })
            .await
            .is_ok();
    }
    if let Some(enabled) = sharing {
        applied |= send_daemon_request(paths, &DaemonRequest::SetSharing { enabled })
            .await
            .is_ok();
    }
    if let Some(enabled) = stealth {
        applied |= send_daemon_request(
            paths,
            &DaemonRequest::SetStealth {
                enabled,
                socks5_proxy,
            },
        )
        .await
        .is_ok();
    } else if let Some(proxy) = socks5_proxy {
        applied |= send_daemon_request(
            paths,
            &DaemonRequest::SetStealth {
                enabled: true,
                socks5_proxy: Some(proxy),
            },
        )
        .await
        .is_ok();
    }
    applied
}

/// Executes live panic stop on a running daemon if present. Returns `Ok(true)` if handled live.
pub async fn try_live_panic(
    paths: &AppPaths,
    rotate_identity: bool,
    as_json: bool,
) -> Result<bool> {
    if probe_daemon(paths).await.is_none() {
        return Ok(false);
    }
    let resp = send_daemon_request(paths, &DaemonRequest::PanicStop { rotate_identity }).await?;
    match resp {
        DaemonResponse::Ack { message, snapshot } => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "daemon_running": true,
                        "message": message,
                        "identity_fingerprint": snapshot.as_ref().map(|s| &s.identity_fingerprint),
                    }))?
                );
            } else {
                println!("{message}");
            }
            Ok(true)
        }
        DaemonResponse::Error { message } => bail!("{message}"),
        _ => bail!("unexpected daemon response"),
    }
}

pub async fn handle_transfers_command(
    paths: &AppPaths,
    args: QueueDownloadArgs,
    as_json: bool,
) -> Result<()> {
    if let Some(repo_id) = args.queue {
        let resp = send_daemon_request(
            paths,
            &DaemonRequest::StartDownload {
                repo_id,
                rev: args.rev,
                is_dataset: args.dataset,
                magnet: args.magnet,
            },
        )
        .await?;
        match resp {
            DaemonResponse::Ack { message, snapshot } => {
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": true,
                            "message": message,
                            "active_downloads": snapshot.map(|s| s.active_downloads).unwrap_or_default(),
                        }))?
                    );
                } else {
                    println!("{message}");
                }
                return Ok(());
            }
            DaemonResponse::Error { message } => bail!("{message}"),
            _ => bail!("unexpected daemon response"),
        }
    }

    let resp = send_daemon_request(paths, &DaemonRequest::GetSnapshot).await?;
    let DaemonResponse::Snapshot { snapshot } = resp else {
        bail!("unexpected daemon response");
    };
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "count": snapshot.active_downloads.len(),
                "transfers": snapshot.active_downloads,
            }))?
        );
    } else if snapshot.active_downloads.is_empty() {
        println!("No active or recent daemon downloads.");
    } else {
        println!("Daemon Transfers ({}):\n", snapshot.active_downloads.len());
        for job in &snapshot.active_downloads {
            let kind = if job.is_dataset { "dataset" } else { "model" };
            println!(
                "  [{}] {} ({}) via {} — {}",
                job.status, job.repo_id, kind, job.source, job.message
            );
        }
    }
    Ok(())
}

pub async fn handle_watch_command(paths: &AppPaths, interval_secs: u64, plain: bool) -> Result<()> {
    // Prefer the interactive `uncentral-tui` companion binary (tui-sdk.dev) when installed
    // on PATH or alongside `uncentral-ctl`, unless `--plain` was requested.
    if !plain && let Some(tui_bin) = find_uncentral_tui_binary() {
        let status = std::process::Command::new(&tui_bin)
            .status()
            .with_context(|| format!("launching interactive TUI at {}", tui_bin.display()))?;
        if !status.success() {
            bail!("uncentral-tui exited with status {status}");
        }
        return Ok(());
    }

    let tick = Duration::from_secs(interval_secs.max(1));
    let mut timer = tokio::time::interval(tick);
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!();
                break;
            }
            _ = timer.tick() => {
                // Clear screen & move cursor home for clean terminal dashboard refresh
                print!("\x1b[2J\x1b[H");
                if let Ok(DaemonResponse::Snapshot { snapshot }) = send_daemon_request_with_timeout(
                    paths,
                    &DaemonRequest::GetSnapshot,
                    Duration::from_secs(2),
                )
                .await
                {
                    print_live_status(&snapshot);
                    println!("\nModels ({}):", snapshot.models.len());
                    if snapshot.models.is_empty() {
                        println!("  (none detected yet)");
                    } else {
                        for m in snapshot.models.iter().take(15) {
                            let st = if m.corrupted {
                                "QUARANTINED"
                            } else if m.seeding_enabled && m.magnet_uri.is_some() {
                                "HOSTING"
                            } else if m.seeding_enabled {
                                "INDEXING"
                            } else {
                                "PAUSED"
                            };
                            println!(
                                "  [{:<11}] {:<36} {:>9}  peers={:<3} up={}/s",
                                st,
                                truncate_label(&m.name, 36),
                                format_bytes_human(m.size_bytes),
                                m.connected_peers,
                                format_bytes_human(m.upload_bps)
                            );
                        }
                    }
                    if !snapshot.active_downloads.is_empty() {
                        println!("\nTransfers:");
                        for d in &snapshot.active_downloads {
                            println!("  [{}] {} — {}", d.status, d.repo_id, d.message);
                        }
                    }
                } else {
                    println!("Uncentral daemon is not running.");
                    println!("Start it with: uncentral-ctl daemon start");
                }
                println!("\nPress Ctrl+C to exit (refreshing every {}s)", tick.as_secs());
                let _ = std::io::stdout().flush();
            }
        }
    }
    Ok(())
}

fn find_uncentral_tui_binary() -> Option<PathBuf> {
    let bin_name = if cfg!(windows) {
        "uncentral-tui.exe"
    } else {
        "uncentral-tui"
    };
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(bin_name);
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn truncate_label(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

pub fn format_duration_human(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3600;
    let mins = (secs % 3600) / 60;
    let rem = secs % 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m {rem}s")
    } else if mins > 0 {
        format!("{mins}m {rem}s")
    } else {
        format!("{rem}s")
    }
}

#[allow(dead_code)]
pub fn path_display(p: &Path) -> String {
    p.display().to_string()
}
