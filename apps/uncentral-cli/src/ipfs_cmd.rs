//! Self-contained IPFS CLI subcommands (`uncentral-ctl ipfs ...`):
//! - `cid`: compute deterministic UnixFS CIDv1 zero-copy (`auto`: 1 MiB >10 GiB / 256 KiB otherwise)
//! - `serve`: spin up a standalone zero-copy Trustless HTTP IPFS Gateway (`/ipfs/<cid>?format=raw|car`)
//! - `download`: verified zero-HF install of any CIDv1/CIDv0 into native Hugging Face cache
//! - `status`: inspect live daemon IPFS gateway, libp2p PeerID/multiaddrs, hosted CIDs, & providers
//! - `gateway`: manage external/self-hosted trustless IPFS gateways
//! - `provider`: manage & pin/unpin models on external Pinning Service API (PSA v1) providers

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Subcommand, ValueEnum};
use uncentral_agent::planner::download_ipfs_to_hf_cache;
use uncentral_agent::redact_home_path;
use uncentral_core::{IpfsChunkProfile, IpfsProviderConfig, format_bytes_human};
use uncentral_daemon::client::send_daemon_request_with_timeout;
use uncentral_ipc::{DaemonRequest, DaemonResponse};
use uncentral_ipfs::psa::{PsaPinRequest, psa_delete_pin, psa_list_pins, psa_pin_cid};
use uncentral_ipfs::{
    HostedIpfsModel, IpfsGatewayServer, IpfsGatewayState, build_unixfs_index,
    index_or_load_model_ipfs, ipfs_indices_dir,
};
use uncentral_platform::AppPaths;
use uncentral_scanner::{ScanRoots, scan_all_async};
use uncentral_storage::EncryptedStore;
use walkdir::WalkDir;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliIpfsProfile {
    Auto,
    Compat,
    Fast,
}

impl From<CliIpfsProfile> for IpfsChunkProfile {
    fn from(value: CliIpfsProfile) -> Self {
        match value {
            CliIpfsProfile::Auto => Self::Auto,
            CliIpfsProfile::Compat => Self::Compat,
            CliIpfsProfile::Fast => Self::Fast,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum IpfsAction {
    /// Compute deterministic UnixFS CIDv1 for a local file or directory (zero disk duplication).
    Cid {
        /// Local model/dataset file or directory.
        path: PathBuf,
        /// UnixFS chunking profile (`auto`: 1 MiB >10 GiB / 256 KiB otherwise, `compat`, or `fast`).
        #[arg(long, value_enum, default_value_t = CliIpfsProfile::Auto)]
        profile: CliIpfsProfile,
    },
    /// Spin up a standalone self-contained zero-copy HTTP Trustless IPFS Gateway (`/ipfs/<cid>?format=raw|car`).
    Serve {
        /// Address to bind (`127.0.0.1:8089` for local or `0.0.0.0:8089` for LAN/public server).
        #[arg(long, default_value = "127.0.0.1:8089")]
        bind: String,
        /// Additional directories to scan and host alongside persisted config (repeatable).
        #[arg(long)]
        extra_dir: Vec<PathBuf>,
        /// UnixFS chunking profile (`auto`, `compat`, `fast`).
        #[arg(long, value_enum, default_value_t = CliIpfsProfile::Auto)]
        profile: CliIpfsProfile,
    },
    /// Download and SHA-256-verify a model or pure-data dataset by IPFS CID directly into native HF cache.
    Download {
        /// Root IPFS CIDv1 or CIDv0 (`bafy...`, `Qm...`, or `ipfs://...`).
        cid: String,
        /// Target Hugging Face `org/repo` cache slot.
        #[arg(long)]
        repo_id: String,
        /// Target revision inside HF cache snapshots.
        #[arg(long, default_value = "main")]
        rev: String,
        /// Treat CID as a pure-data dataset (enforces pre-download 5-layer anti-malware guard).
        #[arg(long)]
        dataset: bool,
        /// Explicit trustless gateway base URL (repeatable; tried before configured defaults).
        #[arg(long)]
        gateway: Vec<String>,
    },
    /// Show live self-contained IPFS gateway, libp2p PeerID/multiaddrs, hosted CIDs, and providers.
    Status,
    /// Manage trustless IPFS gateways (`IPIP-402`) used for verified block/CAR fetching.
    Gateway {
        #[command(subcommand)]
        action: GatewayAction,
    },
    /// Manage and pin/unpin models on external IPFS Pinning Service API (PSA v1) providers.
    Provider {
        #[command(subcommand)]
        action: ProviderAction,
    },
}

#[derive(Debug, Subcommand)]
pub enum GatewayAction {
    /// Add a trustless IPFS gateway URL (e.g. `https://my-gateway.example` or `http://127.0.0.1:8089`).
    Add { url: String },
    /// List configured trustless IPFS gateways.
    List,
    /// Remove a configured trustless IPFS gateway URL.
    Remove { url: String },
}

#[derive(Debug, Subcommand)]
pub enum ProviderAction {
    /// Register an external PSA v1 pinning provider (Pinata, Filebase, 4EVERLAND, or self-hosted PSA).
    Add {
        /// Short provider name (e.g. `pinata`, `filebase`, `self`).
        name: String,
        /// PSA v1 base endpoint URL (e.g. `https://api.pinata.cloud/psa`).
        #[arg(long)]
        endpoint: String,
        /// Bearer token (stored AEAD-encrypted in local SQLite vault; never logged).
        #[arg(long)]
        token: String,
        /// Optional matching trustless gateway URL for fast verified fetches.
        #[arg(long)]
        gateway: Option<String>,
    },
    /// List configured external PSA v1 providers (tokens are never displayed).
    List,
    /// Remove a configured PSA v1 provider and delete its encrypted bearer token.
    Remove { name: String },
    /// Pin a local hosted model (by name/ID) or explicit CID on a configured PSA v1 provider.
    Pin {
        /// Model ID/name (resolved from running daemon) or explicit IPFS CID (`bafy...` / `Qm...`).
        target: String,
        /// Configured provider name.
        #[arg(long)]
        provider: String,
        /// Optional human label attached to the pin request.
        #[arg(long)]
        name: Option<String>,
    },
    /// List pin statuses from a configured PSA v1 provider.
    Pins {
        /// Configured provider name.
        #[arg(long)]
        provider: String,
        /// Optional CID filter.
        #[arg(long)]
        cid: Option<String>,
    },
    /// Unpin a request ID from a configured PSA v1 provider.
    Unpin {
        /// PSA `requestid` to remove.
        request_id: String,
        /// Configured provider name.
        #[arg(long)]
        provider: String,
    },
}

pub async fn handle_ipfs_command(
    action: IpfsAction,
    paths: &AppPaths,
    store: &EncryptedStore,
    as_json: bool,
) -> Result<()> {
    match action {
        IpfsAction::Cid { path, profile } => handle_cid(&path, profile.into(), as_json),
        IpfsAction::Serve {
            bind,
            extra_dir,
            profile,
        } => handle_serve(&bind, extra_dir, profile.into(), paths, store, as_json).await,
        IpfsAction::Download {
            cid,
            repo_id,
            rev,
            dataset,
            gateway,
        } => {
            let config = store.load_config()?;
            let snap =
                download_ipfs_to_hf_cache(&cid, &repo_id, &rev, dataset, &gateway, paths, &config)
                    .await?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "cid": cid,
                        "repo_id": repo_id,
                        "rev": rev,
                        "dataset": dataset,
                        "source": "ipfs_trustless_gateway",
                        "snapshot_path": redact_home_path(&snap),
                    }))?
                );
            } else {
                println!(
                    "Downloaded & SHA-256 verified IPFS {cid} -> {repo_id}@{rev} into native HF cache: {}",
                    redact_home_path(&snap)
                );
            }
            Ok(())
        }
        IpfsAction::Status => handle_ipfs_status(paths, store, as_json).await,
        IpfsAction::Gateway { action } => handle_gateway_action(action, store, as_json),
        IpfsAction::Provider { action } => {
            handle_provider_action(action, paths, store, as_json).await
        }
    }
}

fn handle_cid(path: &Path, profile: IpfsChunkProfile, as_json: bool) -> Result<()> {
    let files = collect_local_files(path)?;
    if files.is_empty() {
        bail!("no files found at {}", path.display());
    }
    let total_bytes: u64 = files
        .iter()
        .filter_map(|(_, p)| std::fs::metadata(p).ok().map(|m| m.len()))
        .sum();
    let chunk_size = profile.chunk_size_for_bytes(total_bytes);
    let idx = build_unixfs_index(&files, chunk_size)?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "cid": idx.root_cid.to_string_v1(),
                "profile": profile.to_string(),
                "chunk_size": idx.chunk_size,
                "total_bytes": idx.total_bytes,
                "total_human": format_bytes_human(idx.total_bytes),
                "blocks": idx.block_count(),
                "files": idx.files,
            }))?
        );
    } else {
        println!("IPFS CIDv1:  {}", idx.root_cid);
        println!(
            "  Profile:   {} ({} chunks)",
            profile,
            format_bytes_human(u64::from(idx.chunk_size))
        );
        println!(
            "  Size:      {} ({} files, {} blocks)",
            format_bytes_human(idx.total_bytes),
            idx.files.len(),
            idx.block_count()
        );
    }
    Ok(())
}

async fn handle_serve(
    bind: &str,
    extra_dirs: Vec<PathBuf>,
    profile: IpfsChunkProfile,
    paths: &AppPaths,
    store: &EncryptedStore,
    as_json: bool,
) -> Result<()> {
    let config = store.load_config()?;
    let mut dirs = config.extra_scan_dirs.clone();
    for d in extra_dirs {
        if !dirs.contains(&d) {
            dirs.push(d);
        }
    }
    let roots = ScanRoots::discover_default(&dirs);
    let mut models = scan_all_async(roots).await;
    models.sort_by_key(|m| m.total_bytes);

    let gw_state = IpfsGatewayState::new();
    let indices_dir = ipfs_indices_dir(&paths.cache_dir);
    let mut hosted_summary = Vec::new();
    for m in &models {
        if let Ok(Some(false)) = store.get_model_seeding_override(&m.id) {
            continue;
        }
        if let Ok((idx, _)) = index_or_load_model_ipfs(m, profile, &indices_dir, Some(store)) {
            let cid = idx.root_cid.to_string_v1();
            let file_paths: Vec<(String, PathBuf)> = m
                .files
                .iter()
                .map(|f| (f.relative_path.clone(), f.disk_path.clone()))
                .collect();
            gw_state.register_model(HostedIpfsModel {
                model_id: m.id.clone(),
                index: idx,
                file_paths: Arc::new(file_paths),
            });
            hosted_summary.push((m.display_name.clone(), cid, m.total_bytes));
        }
    }

    let server = IpfsGatewayServer::bind(bind, Arc::clone(&gw_state)).await?;
    let addr = server.local_addr();
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "gateway": format!("http://{addr}"),
                "hosted_count": hosted_summary.len(),
                "models": hosted_summary.iter().map(|(name, cid, sz)| serde_json::json!({
                    "name": name,
                    "cid": cid,
                    "size_bytes": sz,
                    "raw_url": format!("http://{addr}/ipfs/{cid}?format=raw"),
                    "car_url": format!("http://{addr}/ipfs/{cid}?format=car"),
                })).collect::<Vec<_>>(),
            }))?
        );
    } else {
        println!("Uncentral self-contained IPFS Trustless Gateway listening on http://{addr}");
        println!(
            "Hosted {} local model(s) zero-copy:\n",
            hosted_summary.len()
        );
        for (name, cid, sz) in &hosted_summary {
            println!("  • {name} ({}) -> ipfs://{cid}", format_bytes_human(*sz));
            println!("    http://{addr}/ipfs/{cid}?format=car");
        }
        println!("\nPress Ctrl+C to stop.");
    }

    tokio::select! {
        res = server.serve() => res?,
        _ = tokio::signal::ctrl_c() => {}
    }
    Ok(())
}

async fn handle_ipfs_status(paths: &AppPaths, store: &EncryptedStore, as_json: bool) -> Result<()> {
    let config = store.load_config()?;
    let live_snap = match send_daemon_request_with_timeout(
        paths,
        &DaemonRequest::GetSnapshot,
        Duration::from_millis(1200),
    )
    .await
    {
        Ok(DaemonResponse::Snapshot { snapshot }) => Some(snapshot),
        _ => None,
    };

    if as_json {
        let hosted_cids: Vec<serde_json::Value> = live_snap
            .as_ref()
            .map(|s| {
                s.models
                    .iter()
                    .filter_map(|m| {
                        m.ipfs_cid.as_ref().map(|c| {
                            serde_json::json!({
                                "id": m.id,
                                "name": m.name,
                                "cid": c,
                                "size_bytes": m.size_bytes,
                            })
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "daemon_running": live_snap.is_some(),
                "ipfs_enabled": live_snap.as_ref().map_or(config.ipfs.enabled, |s| s.ipfs_enabled),
                "chunk_profile": config.ipfs.chunk_profile,
                "gateway_endpoint": live_snap.as_ref().and_then(|s| s.ipfs_gateway_endpoint.clone()),
                "public_gateway_url": config.ipfs.public_gateway_url,
                "p2p_active": live_snap.as_ref().is_some_and(|s| s.ipfs_p2p_active),
                "peer_id": live_snap.as_ref().and_then(|s| s.ipfs_peer_id.clone()),
                "listen_addrs": live_snap.as_ref().map(|s| s.ipfs_listen_addrs.clone()).unwrap_or_default(),
                "uploaded_bytes": live_snap.as_ref().map_or(0, |s| s.ipfs_uploaded_bytes),
                "connected_peers": live_snap.as_ref().map_or(0, |s| s.ipfs_connected_peers),
                "hosted_cids": hosted_cids,
                "trustless_gateways": config.ipfs.trustless_gateways,
                "providers": config.ipfs.providers,
            }))?
        );
        return Ok(());
    }

    println!("Uncentral Self-Contained IPFS Status");
    println!(
        "  Enabled:         {} (profile: {}, 1 MiB for >10 GiB)",
        if live_snap
            .as_ref()
            .map_or(config.ipfs.enabled, |s| s.ipfs_enabled)
        {
            "yes"
        } else {
            "no (start daemon with `--ipfs`)"
        },
        config.ipfs.chunk_profile
    );
    if let Some(ref snap) = live_snap {
        println!(
            "  HTTP Gateway:    {}",
            snap.ipfs_gateway_endpoint.as_deref().unwrap_or("disabled")
        );
        println!(
            "  libp2p P2P:      {}",
            if snap.ipfs_p2p_active {
                format!(
                    "active (peer {}, {} connected)",
                    snap.ipfs_peer_id.as_deref().unwrap_or("unknown"),
                    snap.ipfs_connected_peers
                )
            } else {
                String::from(
                    "inactive (build uncentral-seeder with `--features ipfs-p2p` and start daemon with `--ipfs`)",
                )
            }
        );
        for addr in &snap.ipfs_listen_addrs {
            println!("  Listen Multiaddr: {addr}");
        }
        println!(
            "  IPFS Uploaded:   {}",
            format_bytes_human(snap.ipfs_uploaded_bytes)
        );
        let hosted: Vec<_> = snap
            .models
            .iter()
            .filter(|m| m.ipfs_cid.is_some())
            .collect();
        println!("  Hosted CIDs:     {}", hosted.len());
        for m in hosted {
            if let Some(ref cid) = m.ipfs_cid {
                println!(
                    "    • {} ({}) -> ipfs://{cid}",
                    m.name,
                    format_bytes_human(m.size_bytes)
                );
            }
        }
    } else {
        println!("  Daemon:          stopped (run `uncentral-ctl daemon start --ipfs`)");
    }
    println!(
        "  Gateways ({}):    {}",
        config.ipfs.trustless_gateways.len(),
        config.ipfs.trustless_gateways.join(", ")
    );
    println!(
        "  Providers ({}):   {}",
        config.ipfs.providers.len(),
        if config.ipfs.providers.is_empty() {
            String::from("none configured")
        } else {
            config
                .ipfs
                .providers
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    Ok(())
}

fn handle_gateway_action(
    action: GatewayAction,
    store: &EncryptedStore,
    as_json: bool,
) -> Result<()> {
    let mut config = store.load_config()?;
    match action {
        GatewayAction::Add { url } => {
            let trimmed = url.trim().trim_end_matches('/').to_owned();
            if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
                bail!("gateway URL must start with http:// or https://");
            }
            if !config.ipfs.trustless_gateways.contains(&trimmed) {
                config.ipfs.trustless_gateways.insert(0, trimmed.clone());
                store.save_config(&config)?;
            }
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "gateways": config.ipfs.trustless_gateways,
                    }))?
                );
            } else {
                println!("Added trustless IPFS gateway: {trimmed}");
            }
        }
        GatewayAction::List => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "gateways": config.ipfs.trustless_gateways,
                    }))?
                );
            } else {
                for g in &config.ipfs.trustless_gateways {
                    println!("  • {g}");
                }
            }
        }
        GatewayAction::Remove { url } => {
            let trimmed = url.trim().trim_end_matches('/');
            config
                .ipfs
                .trustless_gateways
                .retain(|g| g.trim_end_matches('/') != trimmed);
            store.save_config(&config)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "gateways": config.ipfs.trustless_gateways,
                    }))?
                );
            } else {
                println!("Removed trustless IPFS gateway: {trimmed}");
            }
        }
    }
    Ok(())
}

async fn handle_provider_action(
    action: ProviderAction,
    paths: &AppPaths,
    store: &EncryptedStore,
    as_json: bool,
) -> Result<()> {
    let mut config = store.load_config()?;
    match action {
        ProviderAction::Add {
            name,
            endpoint,
            token,
            gateway,
        } => {
            let name = name.trim().to_owned();
            if name.is_empty() {
                bail!("provider name cannot be empty");
            }
            let endpoint = endpoint.trim().trim_end_matches('/').to_owned();
            if !endpoint.starts_with("http://") && !endpoint.starts_with("https://") {
                bail!("provider endpoint must start with http:// or https://");
            }
            config.ipfs.providers.retain(|p| p.name != name);
            config.ipfs.providers.push(IpfsProviderConfig {
                name: name.clone(),
                endpoint: endpoint.clone(),
                gateway_url: gateway.map(|g| g.trim().trim_end_matches('/').to_owned()),
            });
            store.save_config(&config)?;
            store.put_ipfs_provider_token(&name, token.trim())?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "provider": name,
                        "endpoint": endpoint,
                    }))?
                );
            } else {
                println!(
                    "Registered IPFS PSA provider '{name}' ({endpoint}); token encrypted at rest."
                );
            }
        }
        ProviderAction::List => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "providers": config.ipfs.providers,
                    }))?
                );
            } else if config.ipfs.providers.is_empty() {
                println!("No external IPFS pinning providers configured.");
            } else {
                for p in &config.ipfs.providers {
                    println!(
                        "  • {} -> {}{}",
                        p.name,
                        p.endpoint,
                        p.gateway_url
                            .as_deref()
                            .map_or(String::new(), |g| format!(" (gateway: {g})"))
                    );
                }
            }
        }
        ProviderAction::Remove { name } => {
            config.ipfs.providers.retain(|p| p.name != name);
            store.save_config(&config)?;
            store.delete_ipfs_provider_token(&name)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "removed": name,
                    }))?
                );
            } else {
                println!("Removed IPFS provider '{name}' and deleted its encrypted token.");
            }
        }
        ProviderAction::Pin {
            target,
            provider,
            name,
        } => {
            let prov = config
                .ipfs
                .providers
                .iter()
                .find(|p| p.name == provider)
                .cloned()
                .with_context(|| format!("unknown IPFS provider '{provider}'"))?;
            let token = store.get_ipfs_provider_token(&provider)?.with_context(|| {
                format!("missing encrypted bearer token for provider '{provider}'")
            })?;

            // Resolve CID from explicit CID or live daemon model snapshot, and grab node origins
            let live_snap = match send_daemon_request_with_timeout(
                paths,
                &DaemonRequest::GetSnapshot,
                Duration::from_millis(1200),
            )
            .await
            {
                Ok(DaemonResponse::Snapshot { snapshot }) => Some(snapshot),
                _ => None,
            };

            let (cid_str, pin_name) = if target.parse::<uncentral_ipfs::Cid>().is_ok() {
                (target.clone(), name)
            } else if let Some(ref snap) = live_snap {
                let lower = target.to_ascii_lowercase();
                let found = snap
                    .models
                    .iter()
                    .find(|m| {
                        m.id == target
                            || m.name.to_ascii_lowercase().contains(&lower)
                            || m.repo_id
                                .as_deref()
                                .is_some_and(|r| r.to_ascii_lowercase().contains(&lower))
                    })
                    .with_context(|| format!("no hosted model matching '{target}'"))?;
                let cid = found.ipfs_cid.clone().with_context(|| {
                    format!(
                        "model '{}' does not have an IPFS CID yet (wait for indexing with `--ipfs` enabled)",
                        found.name
                    )
                })?;
                (cid, name.or_else(|| Some(found.name.clone())))
            } else {
                bail!(
                    "'{target}' is not a valid CID and daemon is not running to resolve model names"
                );
            };

            let origins = live_snap.map(|s| s.ipfs_listen_addrs).unwrap_or_default();
            let status = psa_pin_cid(
                &prov.endpoint,
                &token,
                &PsaPinRequest {
                    cid: cid_str,
                    name: pin_name,
                    origins,
                },
                &config.network_mode,
            )
            .await?;

            if as_json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                println!(
                    "Submitted pin to '{}': requestid={} status={} cid={}",
                    prov.name, status.requestid, status.status, status.pin.cid
                );
            }
        }
        ProviderAction::Pins { provider, cid } => {
            let prov = config
                .ipfs
                .providers
                .iter()
                .find(|p| p.name == provider)
                .cloned()
                .with_context(|| format!("unknown IPFS provider '{provider}'"))?;
            let token = store.get_ipfs_provider_token(&provider)?.with_context(|| {
                format!("missing encrypted bearer token for provider '{provider}'")
            })?;
            let pins =
                psa_list_pins(&prov.endpoint, &token, cid.as_deref(), &config.network_mode).await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&pins)?);
            } else if pins.is_empty() {
                println!("No pins found on '{}'.", prov.name);
            } else {
                for p in &pins {
                    println!(
                        "  • [{}] {} ({}) requestid={}",
                        p.status,
                        p.pin.cid,
                        p.pin.name.as_deref().unwrap_or("unnamed"),
                        p.requestid
                    );
                }
            }
        }
        ProviderAction::Unpin {
            request_id,
            provider,
        } => {
            let prov = config
                .ipfs
                .providers
                .iter()
                .find(|p| p.name == provider)
                .cloned()
                .with_context(|| format!("unknown IPFS provider '{provider}'"))?;
            let token = store.get_ipfs_provider_token(&provider)?.with_context(|| {
                format!("missing encrypted bearer token for provider '{provider}'")
            })?;
            psa_delete_pin(&prov.endpoint, &token, &request_id, &config.network_mode).await?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "provider": prov.name,
                        "unpinned": request_id,
                    }))?
                );
            } else {
                println!("Unpinned request '{request_id}' from '{}'.", prov.name);
            }
        }
    }
    Ok(())
}

fn collect_local_files(path: &Path) -> Result<Vec<(String, PathBuf)>> {
    if path.is_file() {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file.bin")
            .to_owned();
        return Ok(vec![(name, path.to_path_buf())]);
    }
    if !path.is_dir() {
        bail!("path does not exist: {}", path.display());
    }
    let mut out = Vec::new();
    for entry in WalkDir::new(path).follow_links(false).into_iter().flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(path)
            .context("stripping root prefix")?
            .to_string_lossy()
            .replace('\\', "/");
        if rel
            .split('/')
            .any(|seg| seg.is_empty() || seg == ".DS_Store" || seg.starts_with(".git"))
        {
            continue;
        }
        out.push((rel, entry.path().to_path_buf()));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}
