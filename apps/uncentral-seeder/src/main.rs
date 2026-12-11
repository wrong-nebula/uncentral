//! `uncentral-seeder`: least-privilege sandboxed BitTorrent & BEP-19 web-seed worker process.
//!
//! Security boundary:
//! - Verifies its own binary integrity on startup (fail-closed in release builds).
//! - Applies OS process hardening (`PR_SET_NO_NEW_PRIVS` on Linux; Seatbelt profile when launched
//!   via `sandbox-exec` on macOS).
//! - Reads the 256-bit IPC session token strictly from an inherited environment variable (never CLI
//!   args) and removes it from process env immediately.
//! - Has zero access to OS Keychain, Ed25519 identity private keys, or the encrypted proof database.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use tracing::{error, info};
use uncentral_ipc::{IPC_TOKEN_ENV, SeederCommand, SeederEvent, read_frame, write_frame};
use uncentral_platform::{apply_seeder_process_hardening, verify_self_integrity};
use uncentral_seeder::ipfs_node::{EmbeddedIpfsNode, is_ipfs_p2p_compiled};
use uncentral_seeder::native_swarm::NativeSwarmEngine;
use uncentral_torrent_api::{DownloadSpec, EngineBudget, SeedSpec, TorrentEngine};

#[derive(Debug, Parser)]
#[command(
    name = "uncentral-seeder",
    about = "Uncentral isolated P2P seeder worker"
)]
struct Args {
    /// Authenticated local IPC Unix socket path (Unix) or localhost addr (Windows).
    #[arg(long)]
    socket: PathBuf,
    /// BitTorrent TCP listen port (0 = OS-assigned ephemeral port).
    #[arg(long, default_value_t = 0)]
    port: u16,
    /// Boot directly into fail-closed Stealth mode (no UDP/LSD socket bind, loopback-only listener).
    #[arg(long, default_value_t = false)]
    stealth: bool,
    /// Enable embedded pure-Rust IPFS libp2p Bitswap + Amino Kademlia DHT node (requires `--features ipfs-p2p`).
    #[arg(long, default_value_t = false)]
    ipfs_p2p: bool,
    /// IPFS libp2p TCP/QUIC listen port (`0` = OS-assigned ephemeral port).
    #[arg(long, default_value_t = 0)]
    ipfs_port: u16,
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    // 1. Fail-closed runtime self-integrity check before any network or IPC I/O
    verify_self_integrity().context("seeder binary self-integrity check failed")?;
    apply_seeder_process_hardening();

    let args = Args::parse();

    // 2. Read ephemeral session token from inherited env and clear immediately
    let token_hex = std::env::var(IPC_TOKEN_ENV)
        .context("missing IPC session token; uncentral-seeder must be spawned by uncentral")?;
    // SAFETY: Removing our own private env var on single-threaded startup before spawning tasks.
    unsafe {
        std::env::remove_var(IPC_TOKEN_ENV);
    }

    let engine = Arc::new(NativeSwarmEngine::start(args.port, args.stealth).await?);
    let ipfs_node = if args.ipfs_p2p {
        if !is_ipfs_p2p_compiled() {
            info!(
                "IPFS P2P requested, but uncentral-seeder was built without `--features ipfs-p2p` (HTTP Trustless Gateway remains active in daemon)"
            );
        }
        Some(Arc::new(EmbeddedIpfsNode::start(
            args.ipfs_port,
            args.stealth,
        )?))
    } else {
        None
    };
    info!(
        port = engine.listen_port(),
        stealth = args.stealth,
        libtorrent_compiled = uncentral_libtorrent_sys::is_libtorrent_compiled(),
        ipfs_p2p_compiled = is_ipfs_p2p_compiled(),
        ipfs_p2p_active = ipfs_node.as_ref().is_some_and(|n| n.metrics().active),
        "seeder engine initialized"
    );

    #[cfg(unix)]
    {
        let mut stream = tokio::net::UnixStream::connect(&args.socket)
            .await
            .with_context(|| format!("connecting to control IPC {}", args.socket.display()))?;
        uncentral_ipc::unix_transport::verify_peer_same_uid(&stream)
            .context("refusing IPC connection to mismatched UID")?;

        // Authenticate with parent control plane
        write_frame(&mut stream, &SeederCommand::Authenticate { token_hex }).await?;
        run_command_loop(&mut stream, engine, ipfs_node).await?;
    }

    #[cfg(not(unix))]
    {
        let addr = args.socket.to_string_lossy().into_owned();
        let mut stream = tokio::net::TcpStream::connect(&addr).await?;
        write_frame(&mut stream, &SeederCommand::Authenticate { token_hex }).await?;
        run_command_loop(&mut stream, engine, ipfs_node).await?;
    }

    Ok(())
}

async fn run_command_loop<S>(
    stream: &mut S,
    engine: Arc<NativeSwarmEngine>,
    ipfs_node: Option<Arc<EmbeddedIpfsNode>>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    write_frame(
        stream,
        &SeederEvent::Authenticated {
            pid: std::process::id(),
            engine_name: engine.engine_name().to_owned(),
        },
    )
    .await?;

    loop {
        let cmd: SeederCommand = match read_frame(stream).await {
            Ok(c) => c,
            Err(uncentral_ipc::IpcError::Closed) => {
                info!("control IPC closed; exiting seeder cleanly");
                break;
            }
            Err(err) => {
                error!(error = %err, "IPC read failure");
                break;
            }
        };

        match cmd {
            SeederCommand::Authenticate { .. } => {
                write_frame(
                    stream,
                    &SeederEvent::Ack {
                        detail: String::from("already authenticated"),
                    },
                )
                .await?;
            }
            SeederCommand::SetNetworkMode { mode } => {
                if let Some(ref ipfs) = ipfs_node {
                    ipfs.set_network_mode(&mode);
                }
                let resp = match engine.set_network_mode(mode) {
                    Ok(()) => SeederEvent::Ack {
                        detail: String::from("network mode updated"),
                    },
                    Err(e) => SeederEvent::Error {
                        message: e.to_string(),
                    },
                };
                write_frame(stream, &resp).await?;
            }
            SeederCommand::ApplyBudget {
                paused,
                max_upload_bps,
                max_connections,
                super_seed_rare,
            } => {
                if let Some(ref ipfs) = ipfs_node {
                    ipfs.apply_budget(paused, max_upload_bps);
                }
                let resp = match engine.apply_budget(EngineBudget {
                    paused,
                    max_upload_bps,
                    max_connections,
                    super_seed_rare,
                }) {
                    Ok(()) => SeederEvent::Ack {
                        detail: String::from("budget applied"),
                    },
                    Err(e) => SeederEvent::Error {
                        message: e.to_string(),
                    },
                };
                write_frame(stream, &resp).await?;
            }
            SeederCommand::AddSeed {
                model_id,
                infohash,
                torrent_bytes,
                file_paths,
                web_seed_url,
                super_seeding,
            } => {
                let resp = match engine.add_seed(SeedSpec {
                    model_id,
                    infohash,
                    torrent_bytes,
                    file_paths,
                    web_seed_url,
                    super_seeding,
                }) {
                    Ok(()) => SeederEvent::Ack {
                        detail: String::from("seed added"),
                    },
                    Err(e) => SeederEvent::Error {
                        message: e.to_string(),
                    },
                };
                write_frame(stream, &resp).await?;
            }
            SeederCommand::RemoveSeed { model_id } => {
                let resp = match engine.remove_seed(&model_id) {
                    Ok(()) => SeederEvent::Ack {
                        detail: String::from("seed removed"),
                    },
                    Err(e) => SeederEvent::Error {
                        message: e.to_string(),
                    },
                };
                write_frame(stream, &resp).await?;
            }
            SeederCommand::AddIpfsSeed {
                model_id,
                root_cid,
                index_path,
                file_paths,
            } => {
                let resp = if let Some(ref ipfs) = ipfs_node {
                    match ipfs.add_seed(model_id, &root_cid, &index_path, file_paths) {
                        Ok(()) => SeederEvent::Ack {
                            detail: String::from("ipfs seed added"),
                        },
                        Err(e) => SeederEvent::Error {
                            message: e.to_string(),
                        },
                    }
                } else {
                    SeederEvent::Ack {
                        detail: String::from("ipfs-p2p inactive"),
                    }
                };
                write_frame(stream, &resp).await?;
            }
            SeederCommand::RemoveIpfsSeed { model_id } => {
                if let Some(ref ipfs) = ipfs_node {
                    ipfs.remove_seed(&model_id);
                }
                write_frame(
                    stream,
                    &SeederEvent::Ack {
                        detail: String::from("ipfs seed removed"),
                    },
                )
                .await?;
            }
            SeederCommand::StartDownload {
                request_id,
                infohash,
                torrent_bytes,
                web_seed_url,
                file_specs,
                staging_dir,
            } => {
                let spec = DownloadSpec {
                    request_id: request_id.clone(),
                    infohash,
                    torrent_bytes,
                    web_seed_url,
                    file_specs,
                    staging_dir,
                };
                let mut final_bytes = 0u64;
                let mut total_bytes = 0u64;
                let res = engine
                    .download_via_web_seed(&spec, |dl, tot| {
                        final_bytes = dl;
                        total_bytes = tot;
                    })
                    .await;
                let event = match res {
                    Ok(_) => SeederEvent::DownloadProgress {
                        request_id,
                        bytes_downloaded: final_bytes,
                        total_bytes,
                        completed: true,
                        error: None,
                    },
                    Err(err) => SeederEvent::DownloadProgress {
                        request_id,
                        bytes_downloaded: final_bytes,
                        total_bytes,
                        completed: false,
                        error: Some(err.to_string()),
                    },
                };
                write_frame(stream, &event).await?;
            }
            SeederCommand::QueryMetrics => {
                let m = engine.metrics();
                let im = ipfs_node.as_ref().map(|n| n.metrics()).unwrap_or_default();
                write_frame(
                    stream,
                    &SeederEvent::MetricsSnapshot {
                        total_uploaded_bytes: m.total_uploaded_bytes,
                        current_upload_bps: m.current_upload_bps,
                        active_torrents: m.active_torrents,
                        stealth_active: m.stealth_active,
                        udp_disabled: m.udp_disabled,
                        ipfs_p2p_active: im.active,
                        ipfs_peer_id: im.peer_id,
                        ipfs_listen_addrs: im.listen_addrs,
                        ipfs_uploaded_bytes: im.uploaded_bytes,
                        ipfs_connected_peers: im.connected_peers,
                        ipfs_hosted_cids: im.hosted_cids,
                    },
                )
                .await?;
            }
            SeederCommand::Shutdown => {
                write_frame(
                    stream,
                    &SeederEvent::Ack {
                        detail: String::from("shutting down"),
                    },
                )
                .await?;
                break;
            }
        }
    }

    Ok(())
}
