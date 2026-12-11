//! `uncentral-ctl`: headless daemon, CLI, goal-planner JSON gateway, MCP stdio server, and agent
//! harness installer for Uncentral (Pi, OMP, Hermes, Claude Code, Cursor, Antigravity).

mod daemon_cmd;
mod ipfs_cmd;

use std::collections::HashSet;
use std::io::Read;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use daemon_cmd::{DaemonAction, DaemonRunArgs, QueueDownloadArgs};
use ipfs_cmd::IpfsAction;
use uncentral_agent::hf_mirror::{LocalHfMirror, MirrorConfig};
use uncentral_agent::install::{
    AgentHarness, InstallOptions, detect_installed_harnesses, install_for_harnesses,
};
use uncentral_agent::mcp::serve_stdio;
use uncentral_agent::planner::{
    AchieveRequest, AgentSession, CatalogQuerySpec, ConfigureSpec, GoalKind, ModelEnsureSpec,
    ProfileParam, ScanSpec, StrengthParam, download_magnet_to_hf_cache,
    download_to_real_hf_cache_for_kind,
};
use uncentral_agent::publish::{PublishOptions, publish_local_asset};
use uncentral_agent::{AGENT_ONBOARDING_PROMPT, CARDS_COMPACT, redact_home_path};
use uncentral_core::{SeedingStrength, format_bytes_human};
use uncentral_discovery::openface::{
    fetch_openface_endangered, lookup_openface_listing, select_rescue_candidates,
};
use uncentral_discovery::pirateface::lookup_pirateface_listing;
use uncentral_discovery::{
    GitHubDevicePollResult, build_leaderboard_nip78_event, fetch_github_login,
    fetch_verified_leaderboard_from_relay, poll_github_device_token, publish_to_relay,
    start_github_device_flow,
};
use uncentral_platform::{
    AppPaths, load_or_create_master_key_with_fallback, verify_self_integrity,
};
use uncentral_points::{
    LocalPointsState, aggregate_verified_leaderboard, build_signed_leaderboard_entry,
    export_retroactive_claim_bundle,
};
use uncentral_storage::EncryptedStore;
use uncentral_updater::{
    DEFAULT_UPDATE_MANIFEST_URL, SignedReleaseEnvelope, UpdateVerifier, check_for_update,
    current_platform_tag, download_and_verify_artifact,
};

#[derive(Debug, Parser)]
#[command(
    name = "uncentral-ctl",
    version,
    about = "Uncentral — decentralized P2P open-weight model CLI & MCP server for humans and AI agents"
)]
struct Cli {
    /// Emit machine-readable JSON on stdout (ideal for Pi, OMP, Codex, and shell agents).
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliProfile {
    Auto,
    Compat,
    Fast,
}

impl From<CliProfile> for ProfileParam {
    fn from(value: CliProfile) -> Self {
        match value {
            CliProfile::Auto => Self::Auto,
            CliProfile::Compat => Self::Compat,
            CliProfile::Fast => Self::Fast,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliStrength {
    Gentle,
    Balanced,
    Helpful,
}

impl From<CliStrength> for StrengthParam {
    fn from(value: CliStrength) -> Self {
        match value {
            CliStrength::Gentle => Self::Gentle,
            CliStrength::Balanced => Self::Balanced,
            CliStrength::Helpful => Self::Helpful,
        }
    }
}

impl From<CliStrength> for SeedingStrength {
    fn from(value: CliStrength) -> Self {
        match value {
            CliStrength::Gentle => Self::Gentle,
            CliStrength::Balanced => Self::Balanced,
            CliStrength::Helpful => Self::Helpful,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliToggle {
    On,
    Off,
}

impl CliToggle {
    const fn as_bool(self) -> bool {
        matches!(self, Self::On)
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliHarness {
    Universal,
    Pi,
    Omp,
    Hermes,
    Opencode,
    Openclaw,
    Grok,
    Codex,
    Claude,
    Cursor,
    Antigravity,
}

impl From<CliHarness> for AgentHarness {
    fn from(value: CliHarness) -> Self {
        match value {
            CliHarness::Universal => Self::Universal,
            CliHarness::Pi => Self::Pi,
            CliHarness::Omp => Self::Omp,
            CliHarness::Hermes => Self::Hermes,
            CliHarness::Opencode => Self::Opencode,
            CliHarness::Openclaw => Self::Openclaw,
            CliHarness::Grok => Self::Grok,
            CliHarness::Codex => Self::Codex,
            CliHarness::Claude => Self::Claude,
            CliHarness::Cursor => Self::Cursor,
            CliHarness::Antigravity => Self::Antigravity,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run or manage the headless Uncentral background seeder daemon (foreground by default for systemd/Docker).
    Daemon {
        #[command(subcommand)]
        action: Option<DaemonAction>,
        #[command(flatten)]
        args: DaemonRunArgs,
    },
    /// List detected local models with live seeding status, peers, upload rate, and magnet URIs.
    Models {
        /// Only show models currently enabled for seeding.
        #[arg(long)]
        seeding_only: bool,
    },
    /// Enable seeding for a specific local model (by ID, `org/repo`, or unique name substring).
    Seed {
        /// Model identifier, repo ID, or unique display-name substring.
        model: String,
    },
    /// Disable seeding for a specific local model (by ID, `org/repo`, or unique name substring).
    Unseed {
        /// Model identifier, repo ID, or unique display-name substring.
        model: String,
    },
    /// Pause all active P2P sharing (applies live if daemon is running).
    Pause,
    /// Resume P2P sharing (applies live if daemon is running).
    Resume,
    /// Trigger an immediate rescan of local model caches (live in running daemon, or one-shot offline).
    Rescan,
    /// Inspect active daemon downloads or queue a background model/dataset download (`--queue org/repo`).
    Transfers(QueueDownloadArgs),
    /// Live-refreshing terminal dashboard for the running daemon (auto-launches `uncentral-tui` if installed).
    Watch {
        /// Refresh interval in seconds (used by the built-in plain fallback view).
        #[arg(long, default_value_t = 2)]
        interval: u64,
        /// Force the built-in plain ANSI refresh loop even when `uncentral-tui` is available.
        #[arg(long)]
        plain: bool,
    },
    /// Self-contained IPFS hosting, CIDv1 computation, Trustless Gateway fetching, and PSA v1 provider pinning.
    Ipfs {
        #[command(subcommand)]
        action: IpfsAction,
    },
    /// Detect all local open-weight models across HF, Ollama, LM Studio, MLX, and ~/models.
    Scan {
        /// Also hash files incrementally, verify official SHA-256 digests, and compute hybrid v2/v1 infohashes.
        #[arg(long)]
        verify: bool,
        /// Query Hugging Face Hub API for official LFS SHA-256 hashes (no account needed).
        #[arg(long)]
        online: bool,
        /// Torrent layout profile: `auto` (PirateFace-compat for HF, fast for Ollama/MLX/loose), `compat`, or `fast`.
        #[arg(long, value_enum, default_value_t = CliProfile::Auto)]
        profile: CliProfile,
        /// Optional extra directories to scan.
        #[arg(long)]
        extra_dir: Vec<PathBuf>,
        /// Dry-run scan plan without touching files.
        #[arg(long)]
        plan_only: bool,
    },
    /// Show current adaptive status, anonymous local identity fingerprint, points, and badges.
    Status,
    /// Ensure a model or pure-data dataset exists locally (instant cache hit, BEP-19 HF, or P2P fallback).
    Ensure {
        /// Hugging Face repository ID (e.g. `Qwen/Qwen2.5-Coder-7B-Instruct` or dataset repo).
        repo_id: String,
        /// Git revision / branch / commit hash.
        #[arg(long, default_value = "main")]
        rev: String,
        /// Verify BLAKE3 / SHA-256 hashes on local cache hits.
        #[arg(long, default_value_t = true)]
        verify: bool,
        /// Check official HF LFS SHA-256 digests online when verifying local cache hits.
        #[arg(long)]
        online: bool,
        /// Torrent layout profile (`auto`, `compat`, or `fast`).
        #[arg(long, value_enum, default_value_t = CliProfile::Auto)]
        profile: CliProfile,
        /// Treat `repo_id` as a Hugging Face pure-data dataset (enforces Parquet/Arrow/JSONL/WebDataset anti-malware checks).
        #[arg(long)]
        dataset: bool,
        /// Optional magnet URI to fetch directly from BitTorrent swarm peers with zero HF contact.
        #[arg(long)]
        magnet: Option<String>,
        /// Optional IPFS CIDv1/CIDv0 to fetch directly via Trustless Gateways with zero HF contact.
        #[arg(long)]
        cid: Option<String>,
        /// Optional explicit IPFS trustless gateway URL (repeatable).
        #[arg(long)]
        ipfs_gateway: Vec<String>,
        /// Optional explicit swarm peer address (`ip:port`), repeatable.
        #[arg(long)]
        peer: Vec<String>,
        /// Dry-run without downloading or mutating caches.
        #[arg(long)]
        plan_only: bool,
    },
    /// Query Pirate Face (`pirateface.co`) for an existing compatible swarm & SHA-256 manifest.
    Pirateface {
        /// Hugging Face repository ID (e.g. `scarletdeath/VWSD-RNGoddess-0.2B`).
        repo_id: String,
    },
    /// Query OpenFace (`openface.co`, read-only, pinned Ed25519 witness verification) for models,
    /// datasets, or endangered Tier-0 swarms.
    Openface {
        /// Hugging Face repository ID (e.g. `Qwen/Qwen3-0.6B-FP8`). Omit with `--endangered`.
        repo_id: Option<String>,
        /// Query OpenFace's dataset namespace (`/api/v1/repos/dataset/...`).
        #[arg(long)]
        dataset: bool,
        /// Optional multi-TB dataset subset/partition label (e.g. `eng_Latn`).
        #[arg(long)]
        subset: Option<String>,
        /// List endangered Tier-0 verified repositories needing seeders.
        #[arg(long)]
        endangered: bool,
        /// Autonomously rescue verified, permissive-licensed endangered Tier-0 repos within `--max-gb`.
        #[arg(long)]
        rescue: bool,
        /// Maximum disk budget in GiB for `--rescue` (defaults to 50 GiB).
        #[arg(long, default_value_t = 50)]
        max_gb: u64,
        /// Preview the `--rescue` plan without downloading any files.
        #[arg(long)]
        dry_run: bool,
    },
    /// Download a verified model or pure-data dataset directly into the real Hugging Face cache.
    Download {
        /// Hugging Face repository ID (e.g. `Qwen/Qwen2.5-0.5B-Instruct`).
        repo_id: String,
        /// Git revision / branch / commit hash.
        #[arg(long, default_value = "main")]
        rev: String,
        /// Download as a verified pure-data dataset into `datasets--<org>--<repo>`.
        #[arg(long)]
        dataset: bool,
    },
    /// Download a model or pure-data dataset directly from a BitTorrent magnet URI (100% HF-independent).
    DownloadMagnet {
        /// Magnet URI (`magnet:?xt=urn:btih:...` and/or `xt=urn:btmh:1220...`).
        magnet: String,
        /// Target Hugging Face `org/repo` cache slot (e.g. `Qwen/Qwen2.5-7B-Instruct`).
        #[arg(long)]
        repo_id: String,
        /// Target revision directory inside snapshots (defaults to `main`).
        #[arg(long, default_value = "main")]
        rev: String,
        /// Treat torrent as a pure-data dataset (enforces pre-download & magic-byte anti-malware guard).
        #[arg(long)]
        dataset: bool,
        /// Optional explicit peer address (`ip:port`), repeatable (supplements DHT + LAN LSD).
        #[arg(long)]
        peer: Vec<String>,
    },
    /// Start a local loopback `HF_ENDPOINT` mirror (`http://127.0.0.1:7869`) so transformers, vLLM,
    /// MLX, and datasets pull from local caches & P2P swarms transparently with zero code changes.
    Mirror {
        /// Loopback TCP port to listen on (binds strictly to 127.0.0.1).
        #[arg(long, default_value_t = 7869)]
        port: u16,
        /// Strictly disable Hugging Face fallback (serve only local caches & BitTorrent/Nostr P2P).
        #[arg(long)]
        offline_p2p_only: bool,
    },
    /// Validate, hash, create a hybrid v1+v2 torrent, and optionally publish a local model or
    /// pure-data dataset to Nostr NIP-94 without needing Hugging Face at all.
    Publish {
        /// Local folder containing model weights or pure-data dataset shards.
        dir: PathBuf,
        /// Repository identifier in `org/name` format (e.g. `open/my-corpus`).
        #[arg(long)]
        repo_id: String,
        /// Publish as a verified pure-data dataset (enforces 5-layer anti-malware guard).
        #[arg(long)]
        dataset: bool,
        /// Explicit SPDX license identifier (e.g. `Apache-2.0`, `CC-BY-4.0`, `ODC-By-1.0`).
        #[arg(long)]
        license: Option<String>,
        /// Allow publishing non-permissive/manual-only licensed assets (confirms redistribution rights).
        #[arg(long)]
        allow_manual_license: bool,
        /// Optional path to save the synthesized hybrid `.torrent` file.
        #[arg(long)]
        out_torrent: Option<PathBuf>,
        /// Broadcast an anonymous signed Nostr NIP-94 (`kind: 1063`) event to configured relays.
        #[arg(long)]
        broadcast: bool,
        /// Torrent layout profile (`auto`, `compat`, or `fast`).
        #[arg(long, value_enum, default_value_t = CliProfile::Auto)]
        profile: CliProfile,
        /// Also compute deterministic IPFS UnixFS CIDv1 and advertise it in Nostr NIP-94.
        #[arg(long)]
        ipfs: bool,
    },
    /// Query decentralized Nostr relays for signed NIP-94 (kind 1063) open-weight model listings.
    Catalog {
        /// Optional substring filter against model name or SPDX license.
        #[arg(long)]
        query: Option<String>,
        /// Only include listings with a BitTorrent v2 SHA-256 infohash.
        #[arg(long)]
        verified_only: bool,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Update persistent node configuration (seeding strength, master switch, stealth SOCKS5).
    Config {
        #[arg(long, value_enum)]
        strength: Option<CliStrength>,
        #[arg(long, value_enum)]
        sharing: Option<CliToggle>,
        #[arg(long, value_enum)]
        stealth: Option<CliToggle>,
        #[arg(long)]
        socks5_proxy: Option<String>,
        /// Dry-run without persisting changes.
        #[arg(long)]
        plan_only: bool,
    },
    /// Execute a goal-planner JSON request directly from CLI (same schema as MCP `uncentral_achieve`).
    Achieve {
        /// Inline JSON request, or `-` to read JSON from stdin.
        request: String,
    },
    /// Run the zero-dependency JSON-RPC 2.0 MCP stdio server (`uncentral_achieve`).
    Mcp,
    /// Print the compact zero-spawn command card (<0.1 ms, zero daemon/DB overhead).
    Cards,
    /// Install skills & MCP configs for Pi, OMP, Hermes, Claude Code, Cursor, or print agent prompt.
    Agent {
        #[command(subcommand)]
        action: AgentAction,
    },
    /// Export locally stored Ed25519-signed contribution proofs bound to a fresh Base address (opt-in).
    ExportProofs {
        /// Fresh Base (EVM) target address (`0x...`).
        #[arg(long)]
        base_address: String,
        /// Output JSON file path.
        #[arg(long)]
        out: PathBuf,
    },
    /// One-click Panic cleanup: wipes transient caches and optionally rotates the local identity.
    Panic {
        #[arg(long)]
        rotate_identity: bool,
    },
    /// Verify a 2-of-3 Ed25519 signed release manifest JSON against trusted maintainer keys.
    VerifyUpdate {
        /// Path to signed release envelope JSON file.
        #[arg(long)]
        manifest: PathBuf,
        /// Trusted Ed25519 hex public keys (pass at least 2).
        #[arg(long)]
        pubkey: Vec<String>,
    },
    /// Check GitHub Releases (or an IPFS/IPNS mirror) for a 2-of-3 Ed25519 signed release update.
    CheckUpdate {
        /// Signed release envelope HTTPS URL (defaults to GitHub Releases latest).
        #[arg(long, default_value = DEFAULT_UPDATE_MANIFEST_URL)]
        url: String,
        /// Trusted Ed25519 maintainer hex public keys (pass at least 2).
        #[arg(long)]
        pubkey: Vec<String>,
        /// Optional path to download and SHA-256 verify the platform artifact if an update exists.
        #[arg(long)]
        download_to: Option<PathBuf>,
    },
    /// View or opt-in publish to the decentralized, Ed25519-verified Nostr leaderboard (with optional
    /// GitHub OAuth Device Flow handle linking; anonymous by default, zero tokens).
    Leaderboard {
        /// Publish your locally signed contribution summary to configured Nostr relays (`kind: 30078`).
        #[arg(long)]
        publish: bool,
        /// Optional GitHub username to attach when publishing (or use `--link-github` for Device Flow).
        #[arg(long)]
        github_login: Option<String>,
        /// Run optional GitHub OAuth Device Flow to verify your GitHub username before publishing.
        #[arg(long)]
        link_github: bool,
        /// GitHub OAuth App Client ID used when `--link-github` is passed (no client secret needed).
        #[arg(long)]
        client_id: Option<String>,
        /// Maximum ranked leaderboard entries to display.
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
}

#[derive(Debug, Subcommand)]
enum AgentAction {
    /// Auto-detect and wire Pi, OMP, Hermes, Claude Code, Cursor, and `~/.agents/skills/uncentral`.
    Install {
        /// Explicit targets to install (omit to auto-detect installed harnesses + universal skill).
        #[arg(long, value_enum)]
        target: Vec<CliHarness>,
        /// Explicit path to `uncentral-ctl` written into MCP configs (defaults to current executable).
        #[arg(long)]
        binary: Option<String>,
        /// Show planned file changes without writing to disk.
        #[arg(long)]
        dry_run: bool,
    },
    /// Print the ready-to-paste onboarding prompt to give to any AI coding agent.
    Prompt,
    /// List detected local agent harnesses and ready-to-use MCP config snippets.
    Status,
}

/// Runs the `uncentral-ctl` CLI & MCP gateway using the current process arguments.
pub fn run_from_env() -> Result<()> {
    run_from_args(std::env::args_os())
}

/// Runs the `uncentral-ctl` CLI & MCP gateway from an explicit argument iterator.
pub fn run_from_args<I, T>(args: I) -> Result<()>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let cli = Cli::parse_from(args);
    let is_foreground_daemon = matches!(
        cli.command,
        Commands::Daemon {
            action: None | Some(DaemonAction::Run(_)),
            ..
        }
    );

    // Always log to stderr so stdout remains clean for `--json` and `mcp` JSON-RPC streams.
    let default_filter = if is_foreground_daemon { "info" } else { "warn" };
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_filter)),
        )
        .with_target(false)
        .try_init();

    verify_self_integrity().context("binary self-integrity check failed")?;

    // Zero-spawn fast paths that need no Tokio runtime, keychain, or SQLite access.
    match &cli.command {
        Commands::Cards => {
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "cards": CARDS_COMPACT }))?
                );
            } else {
                println!("{CARDS_COMPACT}");
            }
            return Ok(());
        }
        Commands::Agent { action } => {
            return run_agent_command(action, cli.json);
        }
        _ => {}
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .thread_name("uncentral-ctl")
        .build()
        .context("building CLI Tokio runtime")?;
    let res = rt.block_on(run_async_command(cli));
    // Do not block process exit indefinitely if a read-only background hashing task is mid-file.
    rt.shutdown_timeout(std::time::Duration::from_secs(2));
    res
}

async fn run_async_command(cli: Cli) -> Result<()> {
    let paths = AppPaths::resolve();
    paths.ensure_dirs()?;

    // Commands that manage or talk purely over daemon IPC without opening the encrypted DB directly.
    match cli.command {
        Commands::Daemon { action, args } => {
            return daemon_cmd::handle_daemon_command(action, args, &paths, cli.json).await;
        }
        Commands::Transfers(args) => {
            return daemon_cmd::handle_transfers_command(&paths, args, cli.json).await;
        }
        Commands::Watch { interval, plain } => {
            return daemon_cmd::handle_watch_command(&paths, interval, plain).await;
        }
        _ => {}
    }

    let master_key = load_or_create_master_key_with_fallback(&paths)?;
    let store = EncryptedStore::open(
        &paths.db_path,
        master_key.derive_db_key()?,
        master_key.derive_identity_wrap_key()?,
    )?;
    let mut identity = store.load_or_create_identity()?;
    let mut session = AgentSession::new();

    match cli.command {
        Commands::Daemon { .. } | Commands::Transfers(_) | Commands::Watch { .. } => {
            unreachable!()
        }
        Commands::Models { seeding_only } => {
            daemon_cmd::handle_models_command(&paths, &store, seeding_only, cli.json).await?;
        }
        Commands::Seed { model } => {
            daemon_cmd::handle_set_model_seeding(&paths, &store, &model, true, cli.json).await?;
        }
        Commands::Unseed { model } => {
            daemon_cmd::handle_set_model_seeding(&paths, &store, &model, false, cli.json).await?;
        }
        Commands::Pause => {
            daemon_cmd::handle_set_sharing(&paths, &store, false, cli.json).await?;
        }
        Commands::Resume => {
            daemon_cmd::handle_set_sharing(&paths, &store, true, cli.json).await?;
        }
        Commands::Rescan => {
            if !daemon_cmd::try_live_rescan(&paths, cli.json).await? {
                let req = AchieveRequest {
                    goals: vec![GoalKind::Scan],
                    scan: Some(ScanSpec::default()),
                    ..Default::default()
                };
                let receipt = session.execute(&req, &paths, &store, &mut identity).await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&receipt)?);
                } else {
                    let count = receipt
                        .results
                        .get("scan")
                        .and_then(|s| s["models"].as_array())
                        .map_or(0, Vec::len);
                    println!(
                        "Daemon stopped; completed one-shot local scan ({count} model(s) found)."
                    );
                }
            }
        }
        Commands::Ipfs { action } => {
            ipfs_cmd::handle_ipfs_command(action, &paths, &store, cli.json).await?;
        }
        Commands::Mcp => {
            serve_stdio(&paths, &store, &mut identity).await?;
        }
        Commands::Achieve { request } => {
            let raw = if request == "-" {
                let mut buf = String::new();
                std::io::stdin().read_to_string(&mut buf)?;
                buf
            } else {
                request
            };
            let req: AchieveRequest =
                serde_json::from_str(&raw).context("parse achieve JSON request")?;
            let receipt = session.execute(&req, &paths, &store, &mut identity).await?;
            println!("{}", serde_json::to_string_pretty(&receipt)?);
        }
        Commands::Scan {
            verify,
            online,
            profile,
            extra_dir,
            plan_only,
        } => {
            let req = AchieveRequest {
                goals: vec![GoalKind::Scan],
                scan: Some(ScanSpec {
                    verify,
                    online,
                    profile: profile.into(),
                    extra_dirs: extra_dir,
                }),
                plan_only,
                ..Default::default()
            };
            let receipt = session.execute(&req, &paths, &store, &mut identity).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&receipt)?);
            } else if plan_only {
                println!("{}", serde_json::to_string_pretty(&receipt.results)?);
            } else if let Some(scan) = receipt.results.get("scan") {
                let models = scan["models"].as_array().cloned().unwrap_or_default();
                if models.is_empty() {
                    println!("No local open-weight models detected.");
                } else {
                    println!(
                        "Detected {} local model(s) (anonymous node {}):\n",
                        models.len(),
                        identity.anonymous_fingerprint()
                    );
                    for m in models {
                        let seed_flag = if m["seeding_enabled"].as_bool().unwrap_or(false) {
                            "AUTO-SEED"
                        } else {
                            "MANUAL-ONLY"
                        };
                        println!(
                            "  • {} [{}] — {} ({} files)\n    License: {} ({})\n    Verify:  {}",
                            m["name"].as_str().unwrap_or("unknown"),
                            m["ecosystem"].as_str().unwrap_or("unknown"),
                            m["size_human"].as_str().unwrap_or("0 B"),
                            m["files"].as_u64().unwrap_or(0),
                            m["license"].as_str().unwrap_or("unspecified"),
                            seed_flag,
                            m["verification"].as_str().unwrap_or("Unverified")
                        );
                        if let Some(ih) = m["infohash"].as_str() {
                            println!("    InfoHash: {ih}");
                        }
                        if let Some(mag) = m["magnet_uri"].as_str() {
                            println!("    Magnet:   {mag}");
                        }
                    }
                }
            }
        }
        Commands::Status => {
            if daemon_cmd::try_show_live_status(&paths, cli.json).await? {
                return Ok(());
            }
            let req = AchieveRequest {
                goals: vec![GoalKind::Status],
                ..Default::default()
            };
            let receipt = session.execute(&req, &paths, &store, &mut identity).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&receipt)?);
            } else if let Some(st) = receipt.results.get("status") {
                println!("Uncentral Status");
                println!("  Daemon:          stopped (run `uncentral-ctl daemon start`)");
                println!(
                    "  Anonymous ID:    {}",
                    st["anonymous_id"].as_str().unwrap_or("")
                );
                println!(
                    "  Strength:        {}",
                    st["strength"].as_str().unwrap_or("")
                );
                println!(
                    "  Stealth Mode:    {}",
                    if st["stealth"].as_bool().unwrap_or(false) {
                        "on (Tor / VPN SOCKS5)"
                    } else {
                        "off (Everyday P2P)"
                    }
                );
                println!(
                    "  Adaptive State:  {}",
                    st["adaptive_reason"].as_str().unwrap_or("")
                );
                println!(
                    "  Upload Cap:      {}",
                    st["max_upload_human"].as_str().unwrap_or("0 B/s")
                );
                println!(
                    "  Shared (Month):  {}",
                    st["month_human"].as_str().unwrap_or("0 B")
                );
                println!(
                    "  Points & Streak: {} pts · {}-day streak · {} badges",
                    st["points"].as_u64().unwrap_or(0),
                    st["streak_days"].as_u64().unwrap_or(0),
                    st["badges"].as_u64().unwrap_or(0)
                );
                println!(
                    "  Signed Proofs:   {} local epoch(s)",
                    st["signed_proofs"].as_u64().unwrap_or(0)
                );
            }
        }
        Commands::Ensure {
            repo_id,
            rev,
            verify,
            online,
            profile,
            dataset,
            magnet,
            cid,
            ipfs_gateway,
            peer,
            plan_only,
        } => {
            let req = AchieveRequest {
                goals: vec![GoalKind::EnsureModel],
                model: Some(ModelEnsureSpec {
                    repo_id,
                    rev,
                    verify,
                    online,
                    profile: profile.into(),
                    dataset,
                    magnet,
                    ipfs_cid: cid,
                    ipfs_gateways: ipfs_gateway,
                    peers: peer,
                    extra_dirs: Vec::new(),
                }),
                plan_only,
                ..Default::default()
            };
            let receipt = session.execute(&req, &paths, &store, &mut identity).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&receipt)?);
            } else if let Some(res) = receipt.results.get("ensure_model") {
                let hit = res["cache_hit"].as_bool().unwrap_or(false);
                println!(
                    "{}: {} ({})",
                    if hit { "Local cache hit" } else { "Installed" },
                    res["repo_id"].as_str().unwrap_or(""),
                    res["snapshot_path"].as_str().unwrap_or("")
                );
            }
        }
        Commands::Pirateface { repo_id } => {
            let config = store.load_config()?;
            let listing = lookup_pirateface_listing(&repo_id, &config.network_mode).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&listing)?);
            } else if let Some(pf) = listing {
                println!("Pirate Face listing: {}", pf.repo_id);
                if let Some(rev) = pf.revision.as_deref() {
                    println!("  Revision: {rev}");
                }
                println!(
                    "  Swarm:    {} seeders / {} leechers",
                    pf.seeders, pf.leechers
                );
                if let Some(ih) = pf.hybrid_infohash() {
                    println!("  InfoHash: {}", ih.canonical_id());
                }
                if let Some(mag) = pf.magnet.as_deref() {
                    println!("  Magnet:   {mag}");
                }
                println!("  Files:    {} verified SHA-256 entries", pf.files.len());
            } else {
                println!("Not listed on pirateface.co: {repo_id}");
            }
        }
        Commands::Openface {
            repo_id,
            dataset,
            subset,
            endangered,
            rescue,
            max_gb,
            dry_run,
        } => {
            let config = store.load_config()?;
            if rescue {
                let items = fetch_openface_endangered(&config.network_mode).await?;
                let roots = uncentral_scanner::ScanRoots::discover_default(&config.extra_scan_dirs);
                let local_models = uncentral_scanner::scan_all_async(roots).await;
                let installed: HashSet<String> = local_models
                    .iter()
                    .filter_map(|m| m.hf_repo_id.as_ref().map(|r| r.to_ascii_lowercase()))
                    .collect();
                let max_bytes = max_gb.saturating_mul(1024 * 1024 * 1024);
                let selected = select_rescue_candidates(&items, &installed, max_bytes);
                let planned_bytes: u64 = selected
                    .iter()
                    .map(|c| u64::try_from(c.manifest.total_size_bytes).unwrap_or(0))
                    .sum();

                if dry_run {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "dry_run": true,
                                "budget_gb": max_gb,
                                "planned_bytes": planned_bytes,
                                "selected_count": selected.len(),
                                "candidates": selected,
                            }))?
                        );
                    } else {
                        println!(
                            "OpenFace rescue plan (dry-run, budget {} GiB, planned {} across {} repo(s)):",
                            max_gb,
                            format_bytes_human(planned_bytes),
                            selected.len()
                        );
                        for item in &selected {
                            println!(
                                "  [rescue] {} [{}] — {} · {} seeders · {} pinned witness(es) · {}",
                                item.manifest.repo_id,
                                item.manifest.repo_type,
                                format_bytes_human(
                                    u64::try_from(item.manifest.total_size_bytes).unwrap_or(0)
                                ),
                                item.seeder_count,
                                item.manifest.verified_pinned_witness_count(),
                                item.manifest.license,
                            );
                        }
                        if selected.is_empty() {
                            println!(
                                "  (no eligible verified permissive endangered repos fit within {max_gb} GiB)"
                            );
                        }
                    }
                } else {
                    let mut rescued = Vec::new();
                    let mut errors = Vec::new();
                    for item in &selected {
                        let is_ds = item.manifest.repo_type.eq_ignore_ascii_case("dataset");
                        let rev = if item.manifest.revision.trim().is_empty() {
                            "main"
                        } else {
                            item.manifest.revision.trim()
                        };
                        if !cli.json {
                            println!(
                                "Rescuing {} [{}] ({}, {} seeders)...",
                                item.manifest.repo_id,
                                item.manifest.repo_type,
                                format_bytes_human(
                                    u64::try_from(item.manifest.total_size_bytes).unwrap_or(0)
                                ),
                                item.seeder_count
                            );
                        }
                        match download_magnet_to_hf_cache(
                            &item.manifest.magnet_uri,
                            &item.manifest.repo_id,
                            rev,
                            is_ds,
                            &[],
                            None,
                            &paths,
                            &config,
                        )
                        .await
                        {
                            Ok(snap) => {
                                rescued.push(serde_json::json!({
                                    "repo_id": item.manifest.repo_id,
                                    "repo_type": item.manifest.repo_type,
                                    "revision": rev,
                                    "size_bytes": item.manifest.total_size_bytes,
                                    "snapshot_path": redact_home_path(&snap),
                                }));
                            }
                            Err(err) => {
                                errors.push(serde_json::json!({
                                    "repo_id": item.manifest.repo_id,
                                    "error": err.to_string(),
                                }));
                            }
                        }
                    }
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "dry_run": false,
                                "budget_gb": max_gb,
                                "rescued": rescued,
                                "errors": errors,
                            }))?
                        );
                    } else {
                        println!(
                            "Rescue complete: {} installed into native HF cache, {} failed.",
                            rescued.len(),
                            errors.len()
                        );
                    }
                }
            } else if endangered {
                let items = fetch_openface_endangered(&config.network_mode).await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&items)?);
                } else {
                    println!("OpenFace endangered Tier-0 repos ({}):", items.len());
                    for item in items {
                        let pinned = item.manifest.verified_pinned_witness_count();
                        println!(
                            "  {} [{}] — {} · {} seeders · {} pinned witness(es)",
                            item.manifest.repo_id,
                            item.manifest.repo_type,
                            format_bytes_human(
                                u64::try_from(item.manifest.total_size_bytes).unwrap_or(0)
                            ),
                            item.seeder_count,
                            pinned
                        );
                    }
                }
            } else {
                let repo = repo_id
                    .as_deref()
                    .context("provide a <repo_id>, --endangered, or --rescue")?;
                let listing =
                    lookup_openface_listing(repo, dataset, subset.as_deref(), &config.network_mode)
                        .await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&listing)?);
                } else if let Some(of) = listing {
                    let pinned = of.manifest.verified_pinned_witness_count();
                    println!(
                        "OpenFace listing: {} ({})",
                        of.manifest.repo_id, of.manifest.repo_type
                    );
                    println!("  Revision:  {}", of.manifest.revision);
                    println!(
                        "  Witnesses: {pinned} pinned Ed25519 verified (reported {})",
                        of.verified_witnesses
                    );
                    println!(
                        "  Swarm:     {} seeders ({})",
                        of.seeder_count,
                        of.health.as_deref().unwrap_or("unknown")
                    );
                    if let Some(ih) = of.manifest.hybrid_infohash() {
                        println!("  InfoHash:  {}", ih.canonical_id());
                    }
                    println!("  Magnet:    {}", of.manifest.magnet_uri);
                    println!(
                        "  WebSeeds:  {} safe HTTPS endpoint(s)",
                        of.manifest.safe_web_seeds().len()
                    );
                    println!("  Files:     {} verified entries", of.manifest.files.len());
                } else {
                    println!("Not listed on openface.co: {repo}");
                }
            }
        }
        Commands::Download {
            repo_id,
            rev,
            dataset,
        } => {
            let config = store.load_config()?;
            let snap = download_to_real_hf_cache_for_kind(&repo_id, &rev, dataset, &paths, &config)
                .await?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "repo_id": repo_id,
                        "rev": rev,
                        "dataset": dataset,
                        "snapshot_path": redact_home_path(&snap)
                    }))?
                );
            } else {
                println!(
                    "Verified and installed {repo_id}@{rev} directly into native HF cache: {}",
                    redact_home_path(&snap)
                );
            }
        }
        Commands::DownloadMagnet {
            magnet,
            repo_id,
            rev,
            dataset,
            peer,
        } => {
            let config = store.load_config()?;
            let peers: Vec<std::net::SocketAddr> = peer
                .iter()
                .filter_map(|p| p.parse::<std::net::SocketAddr>().ok())
                .collect();
            let snap = download_magnet_to_hf_cache(
                &magnet, &repo_id, &rev, dataset, &peers, None, &paths, &config,
            )
            .await?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "repo_id": repo_id,
                        "rev": rev,
                        "dataset": dataset,
                        "source": "p2p_bittorrent_swarm",
                        "snapshot_path": redact_home_path(&snap)
                    }))?
                );
            } else {
                println!(
                    "Downloaded & verified {repo_id}@{rev} via pure P2P BitTorrent into native HF cache: {}",
                    redact_home_path(&snap)
                );
            }
        }
        Commands::Catalog {
            query,
            verified_only,
            limit,
        } => {
            let req = AchieveRequest {
                goals: vec![GoalKind::Catalog],
                catalog_query: Some(CatalogQuerySpec {
                    query,
                    verified_only,
                    limit,
                }),
                ..Default::default()
            };
            let receipt = session.execute(&req, &paths, &store, &mut identity).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&receipt)?);
            } else if let Some(cat) = receipt.results.get("catalog") {
                let items = cat["items"].as_array().cloned().unwrap_or_default();
                if items.is_empty() {
                    println!("No verified Uncentral catalog listings returned yet.");
                } else {
                    for item in items {
                        println!(
                            "  • {} ({}) — {} — {}",
                            item["name"].as_str().unwrap_or(""),
                            item["size_human"].as_str().unwrap_or(""),
                            item["license"].as_str().unwrap_or("unspecified"),
                            item["infohash"].as_str().unwrap_or("")
                        );
                    }
                }
            }
        }
        Commands::Config {
            strength,
            sharing,
            stealth,
            socks5_proxy,
            plan_only,
        } => {
            let live_strength = strength.map(Into::into);
            let live_sharing = sharing.map(CliToggle::as_bool);
            let live_stealth = stealth.map(CliToggle::as_bool);
            let live_proxy = socks5_proxy.clone();
            let req = AchieveRequest {
                goals: vec![GoalKind::Configure],
                configure: Some(ConfigureSpec {
                    strength: strength.map(Into::into),
                    sharing: live_sharing,
                    stealth: live_stealth,
                    socks5_proxy,
                    ..Default::default()
                }),
                plan_only,
                ..Default::default()
            };
            let receipt = session.execute(&req, &paths, &store, &mut identity).await?;
            let live_applied = if plan_only {
                false
            } else {
                daemon_cmd::propagate_config_to_daemon(
                    &paths,
                    live_strength,
                    live_sharing,
                    live_stealth,
                    live_proxy,
                )
                .await
            };
            if cli.json {
                let mut val = serde_json::to_value(&receipt)?;
                if let Some(obj) = val.as_object_mut() {
                    obj.insert(
                        String::from("daemon_live_applied"),
                        serde_json::json!(live_applied),
                    );
                }
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                println!("{}", serde_json::to_string_pretty(&receipt.results)?);
                if live_applied {
                    println!("Applied live to running Uncentral daemon.");
                }
            }
        }
        Commands::ExportProofs { base_address, out } => {
            let proofs = store.load_all_signed_proofs()?;
            let bundle = export_retroactive_claim_bundle(&identity, &base_address, proofs)?;
            let json_str = serde_json::to_string_pretty(&bundle)?;
            std::fs::write(&out, &json_str)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "proofs": bundle.proofs.len(),
                        "total_verified_bytes": bundle.total_verified_bytes,
                        "target_address": bundle.claim_attestation.target_address,
                        "out": redact_home_path(&out)
                    }))?
                );
            } else {
                println!(
                    "Exported {} signed proof(s) ({} verified bytes) bound to {} -> {}",
                    bundle.proofs.len(),
                    format_bytes_human(bundle.total_verified_bytes),
                    bundle.claim_attestation.target_address,
                    redact_home_path(&out)
                );
            }
        }
        Commands::Panic { rotate_identity } => {
            if daemon_cmd::try_live_panic(&paths, rotate_identity, cli.json).await? {
                return Ok(());
            }
            let req = AchieveRequest {
                goals: vec![GoalKind::Panic],
                confirm_panic: true,
                rotate_identity,
                ..Default::default()
            };
            let receipt = session.execute(&req, &paths, &store, &mut identity).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&receipt)?);
            } else if rotate_identity {
                println!(
                    "Panic cleanup complete; local identity rotated to {}",
                    identity.anonymous_fingerprint()
                );
            } else {
                println!("Panic cleanup complete; transient caches wiped.");
            }
        }
        Commands::VerifyUpdate { manifest, pubkey } => {
            let raw = std::fs::read_to_string(&manifest)?;
            let envelope: SignedReleaseEnvelope = serde_json::from_str(&raw)?;
            let mut trusted = Vec::with_capacity(pubkey.len());
            for pk in pubkey {
                let bytes = hex::decode(pk.trim())?;
                let arr: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("pubkey must be 32 hex bytes"))?;
                trusted.push(arr);
            }
            let checker = UpdateVerifier::new(trusted, 2, uncentral_core::MONOTONIC_BUILD_ID);
            let release = checker.verify_envelope(&envelope)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "version": release.version,
                        "monotonic_build_id": release.monotonic_build_id
                    }))?
                );
            } else {
                println!(
                    "Release v{} (build {}) verified with >=2 maintainer signatures.",
                    release.version, release.monotonic_build_id
                );
            }
        }
        Commands::Mirror {
            port,
            offline_p2p_only,
        } => {
            let mirror = LocalHfMirror::bind(
                MirrorConfig {
                    port,
                    offline_p2p_only,
                    extra_scan_dirs: Vec::new(),
                },
                paths.clone(),
                master_key.clone(),
            )
            .await?;
            let addr = mirror.local_addr();
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "hf_endpoint": format!("http://{addr}"),
                        "offline_p2p_only": offline_p2p_only,
                    }))?
                );
            } else {
                println!("Uncentral local HF_ENDPOINT mirror listening on http://{addr}");
                println!("Run any tool with: HF_ENDPOINT=http://{addr}");
                if offline_p2p_only {
                    println!("Mode: offline P2P only (zero huggingface.co contact)");
                }
            }
            mirror.serve().await?;
        }
        Commands::Publish {
            dir,
            repo_id,
            dataset,
            license,
            allow_manual_license,
            out_torrent,
            broadcast,
            profile,
            ipfs,
        } => {
            let config = store.load_config()?;
            let explicit_profile = match profile {
                CliProfile::Auto => None,
                CliProfile::Compat => Some(uncentral_hasher::TorrentProfile::PirateFaceCompat),
                CliProfile::Fast => Some(uncentral_hasher::TorrentProfile::UncentralFast),
            };
            let receipt = publish_local_asset(
                &PublishOptions {
                    dir,
                    repo_id,
                    is_dataset: dataset,
                    license_override: license,
                    allow_manual_license,
                    out_torrent,
                    broadcast_nostr: broadcast,
                    profile: explicit_profile,
                    include_ipfs: ipfs,
                    ipfs_chunk_profile: None,
                },
                &config,
            )
            .await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&receipt)?);
            } else {
                println!(
                    "Published {} '{}' ({}, {} files, {})",
                    receipt.kind,
                    receipt.repo_id,
                    receipt.total_human,
                    receipt.files,
                    receipt.license
                );
                println!("  Infohash: {}", receipt.infohash_canonical);
                println!("  Magnet:   {}", receipt.magnet_uri);
                if let Some(ref cid) = receipt.ipfs_cid {
                    println!("  IPFS CID: ipfs://{cid}");
                }
                if let Some(ref tp) = receipt.torrent_path {
                    println!("  Torrent:  {tp}");
                }
                println!("  NIP-94:   {}", receipt.nostr_event_id);
                if !receipt.relays_published.is_empty() {
                    println!("  Relays:   {}", receipt.relays_published.join(", "));
                }
            }
        }
        Commands::CheckUpdate {
            url,
            pubkey,
            download_to,
        } => {
            let config = store.load_config()?;
            let mut trusted = Vec::new();
            for hex_pk in pubkey {
                let bytes = hex::decode(hex_pk.trim()).context("invalid hex pubkey")?;
                let arr: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("pubkey must be 32 bytes"))?;
                trusted.push(arr);
            }
            if trusted.len() < 2 {
                anyhow::bail!(
                    "pass at least two --pubkey <64-hex> maintainer keys for 2-of-3 verification"
                );
            }
            let platform = current_platform_tag();
            let verifier = UpdateVerifier::new(trusted, 2, uncentral_core::MONOTONIC_BUILD_ID);
            let (manifest, artifact) =
                check_for_update(&url, &verifier, platform, &config.network_mode).await?;
            let downloaded = if let Some(ref dest) = download_to {
                download_and_verify_artifact(&manifest, platform, dest, &config.network_mode)
                    .await?;
                Some(redact_home_path(dest))
            } else {
                None
            };
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "version": manifest.version,
                        "monotonic_build_id": manifest.monotonic_build_id,
                        "platform": platform,
                        "artifact_url": artifact.url,
                        "sha256_hex": artifact.sha256_hex,
                        "size_bytes": artifact.size_bytes,
                        "downloaded_path": downloaded,
                    }))?
                );
            } else {
                println!(
                    "Verified signed update v{} (build {}) for {}",
                    manifest.version, manifest.monotonic_build_id, platform
                );
                println!("  URL:    {}", artifact.url);
                println!("  SHA256: {}", artifact.sha256_hex);
                if let Some(ref d) = downloaded {
                    println!("  Saved:  {d} (SHA-256 verified)");
                }
            }
        }
        Commands::Leaderboard {
            publish,
            github_login,
            link_github,
            client_id,
            limit,
        } => {
            let config = store.load_config()?;
            let mut resolved_login = github_login;

            if link_github {
                let cid = client_id
                    .or_else(|| std::env::var("UNCENTRAL_GITHUB_CLIENT_ID").ok())
                    .context(
                        "pass --client-id <github_oauth_app_client_id> or set UNCENTRAL_GITHUB_CLIENT_ID",
                    )?;
                let code = start_github_device_flow(&cid, &config.network_mode).await?;
                eprintln!(
                    "Open {} and enter code: {}",
                    code.verification_uri, code.user_code
                );
                let interval = std::time::Duration::from_secs(code.interval.max(5));
                let deadline = tokio::time::Instant::now()
                    + std::time::Duration::from_secs(code.expires_in.min(300));
                let mut token = None;
                while tokio::time::Instant::now() < deadline {
                    tokio::time::sleep(interval).await;
                    match poll_github_device_token(&cid, &code.device_code, &config.network_mode)
                        .await?
                    {
                        GitHubDevicePollResult::Pending => {}
                        GitHubDevicePollResult::SlowDown => {
                            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                        }
                        GitHubDevicePollResult::AccessToken(tok) => {
                            token = Some(tok);
                            break;
                        }
                        GitHubDevicePollResult::Failed(reason) => {
                            anyhow::bail!("GitHub Device Flow failed: {reason}");
                        }
                    }
                }
                let tok = token.context("GitHub Device Flow timed out before authorization")?;
                let login = fetch_github_login(&tok, &config.network_mode).await?;
                resolved_login = Some(login);
            }

            if publish {
                let points: LocalPointsState = store
                    .get_encrypted_json("local_points_state")?
                    .unwrap_or_default();
                let proofs = store.load_all_signed_proofs()?;
                let entry = build_signed_leaderboard_entry(
                    &identity,
                    &points,
                    &proofs,
                    resolved_login.clone(),
                    chrono::Utc::now().timestamp(),
                );
                let ev = build_leaderboard_nip78_event(&entry)?;
                let mut published_relays = Vec::new();
                for relay in &config.nostr_relays {
                    if let uncentral_core::NetworkMode::Stealth(ref cfg) = config.network_mode
                        && !cfg.is_relay_allowed(relay)
                    {
                        continue;
                    }
                    if publish_to_relay(relay, &ev, &config.network_mode)
                        .await
                        .is_ok()
                    {
                        published_relays.push(relay.clone());
                    }
                }
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": true,
                            "published_event_id": ev.id,
                            "relays": published_relays,
                            "entry": entry,
                        }))?
                    );
                } else {
                    println!(
                        "Published signed leaderboard entry ({} pts, github: {}) to {} relay(s).",
                        entry.total_points,
                        entry.github_login.as_deref().unwrap_or("anonymous"),
                        published_relays.len()
                    );
                }
            } else {
                let mut all_entries = Vec::new();
                for relay in &config.nostr_relays {
                    if let uncentral_core::NetworkMode::Stealth(ref cfg) = config.network_mode
                        && !cfg.is_relay_allowed(relay)
                    {
                        continue;
                    }
                    if let Ok(entries) =
                        fetch_verified_leaderboard_from_relay(relay, limit, &config.network_mode)
                            .await
                    {
                        all_entries.extend(entries);
                    }
                }
                let ranked: Vec<_> = aggregate_verified_leaderboard(&all_entries)
                    .into_iter()
                    .take(limit)
                    .collect();
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "count": ranked.len(),
                            "entries": ranked,
                        }))?
                    );
                } else if ranked.is_empty() {
                    println!("No verified leaderboard entries found on configured Nostr relays.");
                } else {
                    println!("Verified Uncentral Leaderboard (Ed25519 + Nostr NIP-78):\n");
                    for (idx, e) in ranked.iter().enumerate() {
                        let label = e.github_login.as_deref().map_or_else(
                            || format!("anon:{}", &e.node_pubkey_ed25519_hex[..12]),
                            |g| format!("@{g}"),
                        );
                        println!(
                            "  {:>2}. {:<20} {:>8} pts · {} total · {}-day streak",
                            idx + 1,
                            label,
                            e.total_points,
                            format_bytes_human(e.total_bytes_uploaded),
                            e.streak_days
                        );
                    }
                }
            }
        }
        Commands::Cards | Commands::Agent { .. } => unreachable!(),
    }

    Ok(())
}

fn run_agent_command(action: &AgentAction, as_json: bool) -> Result<()> {
    let home = directories::BaseDirs::new()
        .map(|b| b.home_dir().to_path_buf())
        .context("unable to resolve home directory")?;
    // Default to PATH-resolved binary name so generated MCP configs never embed OS user home paths.
    let default_bin = String::from("uncentral-ctl");

    match action {
        AgentAction::Install {
            target,
            binary,
            dry_run,
        } => {
            let report = install_for_harnesses(&InstallOptions {
                home_dir: home,
                binary_path: binary.clone().unwrap_or(default_bin),
                targets: target.iter().copied().map(Into::into).collect(),
                dry_run: *dry_run,
            })?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Uncentral agent integration ({}):",
                    if report.dry_run {
                        "dry-run"
                    } else {
                        "installed"
                    }
                );
                println!("  Binary:   {}", report.binary_path);
                println!("  Detected: {}", report.detected_harnesses.join(", "));
                for act in &report.actions {
                    println!(
                        "  [{}] {} ({}) -> {}",
                        act.status, act.harness, act.kind, act.path
                    );
                }
            }
        }
        AgentAction::Prompt => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "prompt": AGENT_ONBOARDING_PROMPT
                    }))?
                );
            } else {
                println!("{AGENT_ONBOARDING_PROMPT}");
            }
        }
        AgentAction::Status => {
            let detected = detect_installed_harnesses(&home);
            let names: Vec<&str> = detected.iter().map(|h| h.as_str()).collect();
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "binary": default_bin,
                        "detected_harnesses": names,
                        "mcp": { "command": default_bin, "args": ["mcp"] }
                    }))?
                );
            } else {
                println!("Detected agent harnesses: {}", names.join(", "));
                println!("MCP stdio command:        {default_bin} mcp");
                println!("Run `uncentral-ctl agent install` to wire all detected harnesses.");
            }
        }
    }
    Ok(())
}
