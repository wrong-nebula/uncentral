//! Goal-oriented planner (`uncentral_achieve`) with BLAKE3 early-cutoff state fingerprints,
//! monotonic session revisions, `"receipt": "changed"` delta compression, and `plan_only` dry runs.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use futures_util::StreamExt;
use futures_util::stream;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use uncentral_adaptive::evaluate_budget;
use uncentral_cache_writer::{
    StagedFile, commit_to_huggingface_cache, commit_to_huggingface_dataset_cache,
    default_hf_hub_cache_dir,
};
use uncentral_core::{AppConfig, NetworkMode, SeedingStrength, StealthConfig, format_bytes_human};
use uncentral_crypto::LocalIdentity;
use uncentral_discovery::openface::{
    OpenFaceListing, fetch_openface_torrent, lookup_openface_listing,
};
use uncentral_discovery::p2p::{PeerMetadata, download_from_peers};
use uncentral_discovery::pirateface::{fetch_pirateface_torrent, lookup_pirateface_listing};
use uncentral_discovery::{
    fetch_catalog_from_relay, parse_magnet_infohashes, parse_magnet_web_seeds,
};
use uncentral_hasher::{
    TorrentProfile, apply_official_sha256_map, fetch_hf_official_sha256_map_for_kind,
    hash_and_verify_model, synthesize_hybrid_torrent_with_options,
};
use uncentral_platform::{AppPaths, collect_system_snapshot, detect_hash_concurrency_for_path};
use uncentral_points::LocalPointsState;
use uncentral_scanner::dataset_guard::{
    validate_dataset_file_on_disk, validate_torrent_file_list_for_dataset,
};
use uncentral_scanner::{ScanRoots, scan_all_async};
use uncentral_storage::EncryptedStore;

use crate::{AGENT_ONBOARDING_PROMPT, CARDS_COMPACT, redact_home_path};

/// Zero-spawn catalog discovery mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogDiscovery {
    Cards,
    Examples,
    Prompt,
    All,
}

/// Receipt verbosity mode (`changed` suppresses unchanged goal payloads on follow-up turns).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptMode {
    #[default]
    All,
    Changed,
}

/// Named goal verbs accepted by `uncentral_achieve`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoalKind {
    Status,
    Scan,
    EnsureModel,
    Catalog,
    Configure,
    Panic,
}

impl GoalKind {
    /// Canonical lowercase key used in receipts and revision fingerprints.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Scan => "scan",
            Self::EnsureModel => "ensure_model",
            Self::Catalog => "catalog",
            Self::Configure => "configure",
            Self::Panic => "panic",
        }
    }
}

/// Torrent layout profile selection for `scan` and `ensure_model`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileParam {
    /// PirateFace-compatible for Hugging Face models; UncentralFast for Ollama/MLX/LM Studio/loose.
    #[default]
    Auto,
    /// Force exact byte-for-byte Pirate Face (`pirateface.co`) swarm compatibility.
    Compat,
    /// Force high-throughput coarse-piece UncentralFast profile (4–8× smaller metadata).
    Fast,
}

impl ProfileParam {
    fn resolve(self, model: &uncentral_core::DetectedModel) -> TorrentProfile {
        match self {
            Self::Auto => TorrentProfile::default_for_model(model),
            Self::Compat => TorrentProfile::PirateFaceCompat,
            Self::Fast => TorrentProfile::UncentralFast,
        }
    }
}

/// Parameters for `scan` goal.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanSpec {
    #[serde(default)]
    pub verify: bool,
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub profile: ProfileParam,
    #[serde(default)]
    pub extra_dirs: Vec<PathBuf>,
}

/// Parameters for `ensure_model` goal (cache-first local lookup -> BEP-19 HF or pure-P2P install).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelEnsureSpec {
    pub repo_id: String,
    #[serde(default = "default_rev")]
    pub rev: String,
    #[serde(default = "default_true")]
    pub verify: bool,
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub profile: ProfileParam,
    #[serde(default)]
    pub dataset: bool,
    #[serde(default)]
    pub magnet: Option<String>,
    #[serde(default)]
    pub ipfs_cid: Option<String>,
    #[serde(default)]
    pub ipfs_gateways: Vec<String>,
    #[serde(default)]
    pub peers: Vec<String>,
    #[serde(default)]
    pub extra_dirs: Vec<PathBuf>,
}

fn default_rev() -> String {
    String::from("main")
}

const fn default_true() -> bool {
    true
}

/// Parameters for `catalog` goal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogQuerySpec {
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub verified_only: bool,
    #[serde(default = "default_catalog_limit")]
    pub limit: usize,
}

impl Default for CatalogQuerySpec {
    fn default() -> Self {
        Self {
            query: None,
            verified_only: false,
            limit: default_catalog_limit(),
        }
    }
}

const fn default_catalog_limit() -> usize {
    20
}

/// Strength keyword accepted in JSON payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrengthParam {
    Gentle,
    Balanced,
    Helpful,
}

impl From<StrengthParam> for SeedingStrength {
    fn from(value: StrengthParam) -> Self {
        match value {
            StrengthParam::Gentle => Self::Gentle,
            StrengthParam::Balanced => Self::Balanced,
            StrengthParam::Helpful => Self::Helpful,
        }
    }
}

/// Atomic configuration mutations for `configure` goal.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConfigureSpec {
    #[serde(default)]
    pub strength: Option<StrengthParam>,
    #[serde(default)]
    pub sharing: Option<bool>,
    #[serde(default)]
    pub stealth: Option<bool>,
    #[serde(default)]
    pub socks5_proxy: Option<String>,
    #[serde(default)]
    pub model_seeding: BTreeMap<String, bool>,
}

/// Unified `uncentral_achieve` request mirroring `wrong-nebula/planner`'s single-surface protocol.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AchieveRequest {
    #[serde(default)]
    pub catalog: Option<CatalogDiscovery>,
    #[serde(default)]
    pub goals: Vec<GoalKind>,
    #[serde(default)]
    pub scan: Option<ScanSpec>,
    #[serde(default)]
    pub model: Option<ModelEnsureSpec>,
    #[serde(default)]
    pub catalog_query: Option<CatalogQuerySpec>,
    #[serde(default)]
    pub configure: Option<ConfigureSpec>,
    #[serde(default)]
    pub plan_only: bool,
    #[serde(default)]
    pub revision: Option<u64>,
    #[serde(default)]
    pub receipt: ReceiptMode,
    #[serde(default)]
    pub confirm_panic: bool,
    #[serde(default)]
    pub rotate_identity: bool,
}

/// Deterministic, token-lean execution receipt returned by both MCP and CLI `--json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AchieveReceipt {
    pub ok: bool,
    pub revision: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<u64>,
    pub plan_only: bool,
    pub receipt_mode: ReceiptMode,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub planned: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub ran: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub unchanged: Vec<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub results: BTreeMap<String, Value>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub state_hashes: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog: Option<Value>,
}

/// Persistent session state tracking revisions and BLAKE3 early-cutoff output fingerprints.
#[derive(Debug, Default)]
pub struct AgentSession {
    revision: u64,
    last_hashes: BTreeMap<String, String>,
}

impl AgentSession {
    /// Creates a fresh agent session starting at revision `0`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the current monotonic session revision.
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Executes an [`AchieveRequest`] against the local Uncentral store and caches.
    pub async fn execute(
        &mut self,
        req: &AchieveRequest,
        paths: &AppPaths,
        store: &EncryptedStore,
        identity: &mut LocalIdentity,
    ) -> Result<AchieveReceipt> {
        if let Some(kind) = req.catalog {
            return Ok(AchieveReceipt {
                ok: true,
                revision: self.revision,
                expected_revision: req.revision,
                plan_only: false,
                receipt_mode: req.receipt,
                planned: Vec::new(),
                ran: Vec::new(),
                unchanged: Vec::new(),
                results: BTreeMap::new(),
                state_hashes: BTreeMap::new(),
                catalog: Some(build_catalog_payload(kind)),
            });
        }

        if req.goals.is_empty() {
            bail!("provide at least one goal in `goals` or request `{{\"catalog\":\"cards\"}}`");
        }

        // Canonical dependency order: configure -> scan -> ensure_model -> catalog -> status -> panic.
        let ordered = order_goals(&req.goals);

        // Preflight safety & parameter validation BEFORE any mutating goal runs so failed
        // multi-goal calls (e.g. ["configure", "panic"] without confirm_panic) are atomic.
        if !req.plan_only {
            if ordered.contains(&GoalKind::Panic) && !req.confirm_panic {
                bail!(
                    "`panic` is safety-gated: pass `\"confirm_panic\": true` only after explicit user confirmation"
                );
            }
            if ordered.contains(&GoalKind::EnsureModel) && req.model.is_none() {
                bail!("`ensure_model` goal requires `model: {{\"repo_id\": \"...\"}}`");
            }
        }

        if req.plan_only {
            let mut planned = Vec::new();
            let mut preview = BTreeMap::new();
            for goal in &ordered {
                planned.push(goal.as_str().to_owned());
                preview.insert(
                    goal.as_str().to_owned(),
                    describe_plan(*goal, req, store).await?,
                );
            }
            return Ok(AchieveReceipt {
                ok: true,
                revision: self.revision,
                expected_revision: req.revision,
                plan_only: true,
                receipt_mode: req.receipt,
                planned,
                ran: Vec::new(),
                unchanged: Vec::new(),
                results: preview,
                state_hashes: BTreeMap::new(),
                catalog: None,
            });
        }

        // Only honor `receipt: "changed"` delta suppression if the caller's expected revision
        // matches our current revision (a stale caller revision must receive fresh payloads).
        let caller_in_sync = req.revision.is_none_or(|r| r == self.revision);

        let mut ran = Vec::new();
        let mut unchanged = Vec::new();
        let mut results = BTreeMap::new();
        let mut state_hashes = BTreeMap::new();
        let mut any_changed = false;

        for goal in ordered {
            let key = goal.as_str().to_owned();
            let value = match goal {
                GoalKind::Configure => {
                    let spec = req.configure.clone().unwrap_or_default();
                    run_configure(&spec, store)?
                }
                GoalKind::Scan => {
                    let spec = req.scan.clone().unwrap_or_default();
                    run_scan(&spec, store).await?
                }
                GoalKind::EnsureModel => {
                    let spec = req
                        .model
                        .as_ref()
                        .context("`ensure_model` goal requires `model: {\"repo_id\": \"...\"}`")?;
                    run_ensure_model(spec, paths, store).await?
                }
                GoalKind::Catalog => {
                    let spec = req.catalog_query.clone().unwrap_or_default();
                    run_catalog(&spec, store).await?
                }
                GoalKind::Status => run_status(store, identity).await?,
                GoalKind::Panic => {
                    if !req.confirm_panic {
                        bail!(
                            "`panic` is safety-gated: pass `\"confirm_panic\": true` only after explicit user confirmation"
                        );
                    }
                    run_panic(req.rotate_identity, paths, store, identity)?
                }
            };

            let digest = hash_json(&value);
            let prev = self.last_hashes.get(&key);
            let is_unchanged = prev.is_some_and(|h| h == &digest);
            if !is_unchanged {
                any_changed = true;
            }
            self.last_hashes.insert(key.clone(), digest.clone());
            state_hashes.insert(key.clone(), digest);
            ran.push(key.clone());

            if req.receipt == ReceiptMode::Changed && caller_in_sync && is_unchanged {
                unchanged.push(key);
            } else {
                results.insert(key, value);
            }
        }

        if any_changed || self.revision == 0 {
            self.revision += 1;
        }

        Ok(AchieveReceipt {
            ok: true,
            revision: self.revision,
            expected_revision: req.revision,
            plan_only: false,
            receipt_mode: req.receipt,
            planned: Vec::new(),
            ran,
            unchanged,
            results,
            state_hashes,
            catalog: None,
        })
    }
}

fn order_goals(goals: &[GoalKind]) -> Vec<GoalKind> {
    const ORDER: [GoalKind; 6] = [
        GoalKind::Configure,
        GoalKind::Scan,
        GoalKind::EnsureModel,
        GoalKind::Catalog,
        GoalKind::Status,
        GoalKind::Panic,
    ];
    let mut out = Vec::with_capacity(goals.len());
    for candidate in ORDER {
        if goals.contains(&candidate) {
            out.push(candidate);
        }
    }
    out
}

fn hash_json(value: &Value) -> String {
    let encoded = serde_json::to_vec(value).unwrap_or_default();
    let hash = blake3::hash(&encoded);
    hex::encode(&hash.as_bytes()[..12])
}

fn build_catalog_payload(kind: CatalogDiscovery) -> Value {
    let examples = json!([
        {
            "name": "ensure_local_or_download",
            "request": {
                "goals": ["ensure_model"],
                "model": { "repo_id": "Qwen/Qwen2.5-Coder-7B-Instruct", "rev": "main", "verify": true }
            }
        },
        {
            "name": "incremental_status_delta",
            "request": {
                "goals": ["status"],
                "revision": 1,
                "receipt": "changed"
            }
        },
        {
            "name": "configure_stealth_and_scan",
            "request": {
                "goals": ["configure", "scan"],
                "configure": { "strength": "gentle", "stealth": true },
                "scan": { "verify": true, "online": false }
            }
        }
    ]);

    match kind {
        CatalogDiscovery::Cards => json!({ "cards": CARDS_COMPACT }),
        CatalogDiscovery::Examples => json!({ "examples": examples }),
        CatalogDiscovery::Prompt => json!({ "prompt": AGENT_ONBOARDING_PROMPT }),
        CatalogDiscovery::All => json!({
            "cards": CARDS_COMPACT,
            "examples": examples,
            "prompt": AGENT_ONBOARDING_PROMPT,
        }),
    }
}

async fn describe_plan(
    goal: GoalKind,
    req: &AchieveRequest,
    store: &EncryptedStore,
) -> Result<Value> {
    let config = store.load_config()?;
    Ok(match goal {
        GoalKind::Status => json!({
            "action": "read_adaptive_status_and_points",
            "mutates_state": false,
        }),
        GoalKind::Scan => {
            let spec = req.scan.clone().unwrap_or_default();
            let mut extra = config.extra_scan_dirs;
            extra.extend(spec.extra_dirs);
            let roots = ScanRoots::discover_default(&extra);
            json!({
                "action": "scan_local_model_caches",
                "verify": spec.verify,
                "online": spec.online,
                "huggingface_hub_dirs": roots.huggingface_hub_dirs.iter().map(|p| redact_home_path(p)).collect::<Vec<_>>(),
                "ollama_models_dirs": roots.ollama_models_dirs.iter().map(|p| redact_home_path(p)).collect::<Vec<_>>(),
                "lmstudio_models_dirs": roots.lmstudio_models_dirs.iter().map(|p| redact_home_path(p)).collect::<Vec<_>>(),
                "mutates_state": false,
            })
        }
        GoalKind::EnsureModel => {
            let spec = req
                .model
                .as_ref()
                .context("`ensure_model` requires `model: {\"repo_id\": \"...\"}`")?;
            let mut extra = config.extra_scan_dirs;
            extra.extend(spec.extra_dirs.clone());
            let roots = ScanRoots::discover_default(&extra);
            let found = scan_all_async(roots).await;
            let hit = find_local_match(&found, &spec.repo_id, spec.dataset);
            let planned_action = if hit.is_some() {
                "local_cache_hit"
            } else if spec.magnet.is_some() {
                "download_via_p2p_bittorrent_swarm"
            } else {
                "download_via_bep19_hf_web_seed_with_p2p_fallback"
            };
            json!({
                "action": planned_action,
                "repo_id": spec.repo_id,
                "rev": spec.rev,
                "dataset": spec.dataset,
                "local_cache_hit": hit.is_some(),
                "local_path": hit.map(|m| redact_home_path(&m.root_path)),
                "target_hf_cache": redact_home_path(&default_hf_hub_cache_dir()),
                "mutates_state": hit.is_none(),
            })
        }
        GoalKind::Catalog => {
            let spec = req.catalog_query.clone().unwrap_or_default();
            json!({
                "action": "query_nostr_nip94_relays",
                "relays": config.nostr_relays,
                "query": spec.query,
                "verified_only": spec.verified_only,
                "limit": spec.limit,
                "mutates_state": false,
            })
        }
        GoalKind::Configure => json!({
            "action": "update_persisted_config",
            "changes": req.configure,
            "mutates_state": true,
        }),
        GoalKind::Panic => json!({
            "action": "emergency_stop_and_wipe_transient_state",
            "confirm_panic": req.confirm_panic,
            "rotate_identity": req.rotate_identity,
            "mutates_state": true,
        }),
    })
}

fn find_local_match<'a>(
    models: &'a [uncentral_core::DetectedModel],
    repo_id: &str,
    is_dataset: bool,
) -> Option<&'a uncentral_core::DetectedModel> {
    let needle = repo_id.trim().to_ascii_lowercase();
    models.iter().find(|m| {
        m.is_dataset() == is_dataset
            && (m
                .hf_repo_id
                .as_deref()
                .is_some_and(|r| r.eq_ignore_ascii_case(&needle))
                || m.display_name.eq_ignore_ascii_case(&needle)
                || m.id.eq_ignore_ascii_case(&needle))
    })
}

fn run_configure(spec: &ConfigureSpec, store: &EncryptedStore) -> Result<Value> {
    let mut cfg = store.load_config()?;
    if let Some(strength) = spec.strength {
        cfg.strength = strength.into();
    }
    if let Some(sharing) = spec.sharing {
        cfg.master_seeding_enabled = sharing;
    }
    if let Some(stealth) = spec.stealth {
        cfg.network_mode = if stealth {
            let mut s = StealthConfig::default();
            if let Some(proxy) = &spec.socks5_proxy {
                s.socks5_proxy = Some(proxy.clone());
            }
            NetworkMode::Stealth(s)
        } else {
            NetworkMode::Everyday
        };
    } else if let Some(proxy) = &spec.socks5_proxy
        && let NetworkMode::Stealth(ref mut s) = cfg.network_mode
    {
        s.socks5_proxy = Some(proxy.clone());
    }

    store.save_config(&cfg)?;

    for (model_id, enabled) in &spec.model_seeding {
        store.set_model_seeding_override(model_id, *enabled)?;
    }

    Ok(json!({
        "sharing_enabled": cfg.master_seeding_enabled,
        "strength": cfg.strength.to_string().to_ascii_lowercase(),
        "stealth": matches!(cfg.network_mode, NetworkMode::Stealth(_)),
        "model_overrides_updated": spec.model_seeding.len(),
    }))
}

async fn run_scan(spec: &ScanSpec, store: &EncryptedStore) -> Result<Value> {
    let config = store.load_config()?;
    let mut extra = config.extra_scan_dirs;
    extra.extend(spec.extra_dirs.clone());
    let roots = ScanRoots::discover_default(&extra);
    let mut models = scan_all_async(roots).await;

    let mut out = Vec::with_capacity(models.len());
    for m in &mut models {
        if let Some(override_enabled) = store.get_model_seeding_override(&m.id)? {
            m.seeding_enabled = override_enabled;
        }
        let mut magnet_uri = None;
        let mut infohash = None;
        let mut piece_length = None;
        let resolved_profile = spec.profile.resolve(m);
        if spec.verify {
            if spec.online
                && let (Some(repo), Some(rev)) = (m.hf_repo_id.as_deref(), m.hf_revision.as_deref())
            {
                let map = fetch_hf_official_sha256_map_for_kind(
                    repo,
                    rev,
                    m.is_dataset(),
                    &config.network_mode,
                )
                .await;
                apply_official_sha256_map(m, &map);
            }
            let conc = detect_hash_concurrency_for_path(&m.root_path);
            hash_and_verify_model(m, Some(store), conc)?;
            if let Ok(synth) =
                synthesize_hybrid_torrent_with_options(m, Some(store), resolved_profile, conc)
            {
                infohash = Some(synth.infohash.canonical_id());
                magnet_uri = Some(synth.magnet_uri);
                piece_length = Some(synth.piece_length);
                m.infohash = Some(synth.infohash);
            }
        }
        out.push(json!({
            "id": m.id,
            "name": m.display_name,
            "repo_id": m.hf_repo_id,
            "revision": m.hf_revision,
            "ecosystem": m.ecosystem.to_string(),
            "root_path": redact_home_path(&m.root_path),
            "size_bytes": m.total_bytes,
            "size_human": format_bytes_human(m.total_bytes),
            "files": m.files.len(),
            "license": m.license.display_badge(),
            "auto_seed_eligible": m.license.allows_auto_seed(),
            "seeding_enabled": m.seeding_enabled,
            "verification": format!("{:?}", m.verification),
            "torrent_profile": resolved_profile.as_str(),
            "piece_length": piece_length,
            "infohash": infohash,
            "magnet_uri": magnet_uri,
        }));
    }

    Ok(json!({
        "count": out.len(),
        "models": out,
    }))
}

async fn run_ensure_model(
    spec: &ModelEnsureSpec,
    paths: &AppPaths,
    store: &EncryptedStore,
) -> Result<Value> {
    let config = store.load_config()?;
    let mut extra = config.extra_scan_dirs.clone();
    extra.extend(spec.extra_dirs.clone());
    let roots = ScanRoots::discover_default(&extra);
    let mut models = scan_all_async(roots).await;

    if let Some(m) = find_local_match(&models, &spec.repo_id, spec.dataset).cloned() {
        let mut model = m;
        let mut infohash = None;
        let mut magnet_uri = None;
        let mut piece_length = None;
        let resolved_profile = spec.profile.resolve(&model);
        let mut pirateface_seeders = None;
        if spec.verify {
            if spec.online
                && let (Some(repo), Some(rev)) =
                    (model.hf_repo_id.as_deref(), model.hf_revision.as_deref())
            {
                let map = fetch_hf_official_sha256_map_for_kind(
                    repo,
                    rev,
                    model.is_dataset(),
                    &config.network_mode,
                )
                .await;
                if !model.is_dataset()
                    && let Ok(Some(pf)) =
                        lookup_pirateface_listing(repo, &config.network_mode).await
                {
                    pirateface_seeders = Some(pf.seeders);
                }
                apply_official_sha256_map(&mut model, &map);
            }
            let conc = detect_hash_concurrency_for_path(&model.root_path);
            hash_and_verify_model(&mut model, Some(store), conc)?;
            if let Ok(synth) =
                synthesize_hybrid_torrent_with_options(&model, Some(store), resolved_profile, conc)
            {
                infohash = Some(synth.infohash.canonical_id());
                magnet_uri = Some(synth.magnet_uri);
                piece_length = Some(synth.piece_length);
            }
        }
        return Ok(json!({
            "repo_id": spec.repo_id,
            "rev": model.hf_revision.unwrap_or_else(|| spec.rev.clone()),
            "cache_hit": true,
            "ecosystem": model.ecosystem.to_string(),
            "snapshot_path": redact_home_path(&model.root_path),
            "size_bytes": model.total_bytes,
            "size_human": format_bytes_human(model.total_bytes),
            "license": model.license.display_badge(),
            "seeding_enabled": model.seeding_enabled,
            "verification": format!("{:?}", model.verification),
            "torrent_profile": resolved_profile.as_str(),
            "piece_length": piece_length,
            "pirateface_seeders": pirateface_seeders,
            "infohash": infohash,
            "magnet_uri": magnet_uri,
        }));
    }

    // Check OpenFace (models + datasets, read-only, pinned Ed25519 witnesses) and Pirate Face
    // (models) fail-open for existing compatible swarms & verified SHA-256 manifests.
    let of_listing =
        lookup_openface_listing(&spec.repo_id, spec.dataset, None, &config.network_mode)
            .await
            .ok()
            .flatten();
    let pf_listing = if spec.dataset {
        None
    } else {
        lookup_pirateface_listing(&spec.repo_id, &config.network_mode)
            .await
            .ok()
            .flatten()
    };

    let explicit_peers: Vec<SocketAddr> = spec
        .peers
        .iter()
        .filter_map(|p| p.parse::<SocketAddr>().ok())
        .collect();

    models.clear();
    let ecosystem_label = if spec.dataset {
        "Hugging Face Dataset"
    } else {
        "Hugging Face"
    };

    // 1a. If caller explicitly passed an IPFS CID, install directly via Trustless IPFS Gateway (zero HF contact).
    if let Some(ref cid_str) = spec.ipfs_cid {
        let snap = download_ipfs_to_hf_cache(
            cid_str,
            &spec.repo_id,
            &spec.rev,
            spec.dataset,
            &spec.ipfs_gateways,
            paths,
            &config,
        )
        .await?;
        return Ok(json!({
            "repo_id": spec.repo_id,
            "rev": spec.rev,
            "cache_hit": false,
            "ecosystem": ecosystem_label,
            "snapshot_path": redact_home_path(&snap),
            "source": "ipfs_trustless_gateway",
            "ipfs_cid": cid_str,
        }));
    }

    // 1. If caller explicitly passed a magnet URI, install directly from P2P swarm (zero HF contact).
    if let Some(ref magnet) = spec.magnet {
        let snap = download_magnet_to_hf_cache(
            magnet,
            &spec.repo_id,
            &spec.rev,
            spec.dataset,
            &explicit_peers,
            None,
            paths,
            &config,
        )
        .await?;
        return Ok(json!({
            "repo_id": spec.repo_id,
            "rev": spec.rev,
            "cache_hit": false,
            "ecosystem": ecosystem_label,
            "snapshot_path": redact_home_path(&snap),
            "verified": true,
            "source": "p2p_bittorrent_swarm",
        }));
    }

    // 2. Try fast parallel BEP-19 HF web seeds first; if HF is down, deleted, or restricted
    // (401/403/404/5xx), automatically fall back to pure P2P BitTorrent via Pirate Face or Nostr!
    match download_to_real_hf_cache_for_kind(&spec.repo_id, &spec.rev, spec.dataset, paths, &config)
        .await
    {
        Ok(snap) => Ok(json!({
            "repo_id": spec.repo_id,
            "rev": spec.rev,
            "cache_hit": false,
            "ecosystem": ecosystem_label,
            "snapshot_path": redact_home_path(&snap),
            "verified": true,
            "source": "parallel_range_bep19_web_seed",
            "pirateface_match": pf_listing.as_ref().map(|pf| json!({
                "seeders": pf.seeders,
                "infohash": pf.hybrid_infohash().map(|h| h.canonical_id()),
                "magnet": pf.magnet,
            })),
            "openface_match": of_listing.as_ref().map(|of| json!({
                "seeder_count": of.seeder_count,
                "health": of.health,
                "verified_pinned_witnesses": of.manifest.verified_pinned_witness_count(),
                "infohash": of.manifest.hybrid_infohash().map(|h| h.canonical_id()),
                "magnet": of.manifest.magnet_uri,
            })),
        })),
        Err(hf_err) => {
            // Attempt automatic decentralized P2P fallback:
            // OpenFace (pinned witness verified, models + datasets) -> Pirate Face (models) -> Nostr NIP-94
            let mut fallback_magnet: Option<String> = None;
            let mut prebuilt_torrent: Option<Vec<u8>> = None;

            if let Some(ref of) = of_listing
                && of.manifest.verified_pinned_witness_count() > 0
            {
                fallback_magnet = Some(of.manifest.magnet_uri.clone());
                prebuilt_torrent = fetch_openface_torrent(of, &config.network_mode)
                    .await
                    .ok()
                    .flatten();
            }
            if fallback_magnet.is_none()
                && let Some(ref pf) = pf_listing
            {
                fallback_magnet.clone_from(&pf.magnet);
                prebuilt_torrent = fetch_pirateface_torrent(pf, &config.network_mode)
                    .await
                    .ok()
                    .flatten();
            }
            if fallback_magnet.is_none()
                && let Some(ref of) = of_listing
            {
                fallback_magnet = Some(of.manifest.magnet_uri.clone());
                prebuilt_torrent = fetch_openface_torrent(of, &config.network_mode)
                    .await
                    .ok()
                    .flatten();
            }
            if fallback_magnet.is_none() {
                for relay in &config.nostr_relays {
                    if let NetworkMode::Stealth(ref cfg) = config.network_mode
                        && !cfg.is_relay_allowed(relay)
                    {
                        continue;
                    }
                    if let Ok(listings) =
                        fetch_catalog_from_relay(relay, 50, &config.network_mode).await
                        && let Some(hit) = listings.into_iter().find(|l| {
                            l.hf_repo_id
                                .as_deref()
                                .is_some_and(|r| r.eq_ignore_ascii_case(&spec.repo_id))
                                || l.display_name.eq_ignore_ascii_case(&spec.repo_id)
                        })
                    {
                        fallback_magnet = Some(hit.magnet_uri);
                        break;
                    }
                }
            }

            if let Some(magnet) = fallback_magnet {
                let snap = download_magnet_to_hf_cache(
                    &magnet,
                    &spec.repo_id,
                    &spec.rev,
                    spec.dataset,
                    &explicit_peers,
                    prebuilt_torrent.as_deref(),
                    paths,
                    &config,
                )
                .await
                .with_context(|| {
                    format!("HF failed ({hf_err}) and P2P fallback download also failed")
                })?;
                return Ok(json!({
                    "repo_id": spec.repo_id,
                    "rev": spec.rev,
                    "cache_hit": false,
                    "ecosystem": ecosystem_label,
                    "snapshot_path": redact_home_path(&snap),
                    "verified": true,
                    "source": "p2p_bittorrent_fallback_hf_unavailable",
                }));
            }

            Err(hf_err)
        }
    }
}

async fn run_catalog(spec: &CatalogQuerySpec, store: &EncryptedStore) -> Result<Value> {
    let config = store.load_config()?;
    let query_lc = spec.query.as_deref().map(str::to_ascii_lowercase);
    let mut items = Vec::new();
    let mut relay_errors = Vec::new();

    for relay in &config.nostr_relays {
        if let NetworkMode::Stealth(ref cfg) = config.network_mode
            && !cfg.is_relay_allowed(relay)
        {
            continue;
        }
        match fetch_catalog_from_relay(relay, spec.limit, &config.network_mode).await {
            Ok(listings) => {
                for item in listings {
                    if let Some(ref q) = query_lc {
                        let matches_name = item.display_name.to_ascii_lowercase().contains(q);
                        let matches_lic = item
                            .license
                            .as_deref()
                            .is_some_and(|l| l.to_ascii_lowercase().contains(q));
                        if !matches_name && !matches_lic {
                            continue;
                        }
                    }
                    if spec.verified_only && item.infohash.v2.is_none() {
                        continue;
                    }
                    items.push(json!({
                        "name": item.display_name,
                        "size_bytes": item.total_bytes,
                        "size_human": format_bytes_human(item.total_bytes),
                        "license": item.license,
                        "infohash": item.infohash.canonical_id(),
                        "magnet_uri": item.magnet_uri,
                        "web_seed_url": item.web_seed_url,
                        "relay": relay,
                    }));
                }
            }
            Err(err) => {
                relay_errors.push(json!({ "relay": relay, "error": err.to_string() }));
            }
        }
    }

    Ok(json!({
        "count": items.len(),
        "items": items,
        "relay_errors": relay_errors,
    }))
}

async fn run_status(store: &EncryptedStore, identity: &LocalIdentity) -> Result<Value> {
    let config = store.load_config()?;
    let points: LocalPointsState = store
        .get_encrypted_json("local_points_state")?
        .unwrap_or_default();
    let proofs = store.load_all_signed_proofs()?;
    let snap = collect_system_snapshot(&config, false, 0, 0).await;
    let budget = evaluate_budget(&snap, &[]);

    Ok(json!({
        "anonymous_id": identity.anonymous_fingerprint(),
        "sharing_enabled": config.master_seeding_enabled,
        "strength": config.strength.to_string().to_ascii_lowercase(),
        "stealth": matches!(config.network_mode, NetworkMode::Stealth(_)),
        "adaptive_reason": budget.user_facing_reason,
        "max_upload_bps": budget.max_upload_bps,
        "max_upload_human": format!("{}/s", format_bytes_human(budget.max_upload_bps)),
        "month_bytes_uploaded": points.month_bytes_uploaded,
        "month_human": format_bytes_human(points.month_bytes_uploaded),
        "total_bytes_uploaded": points.total_bytes_uploaded,
        "points": points.total_points_milli / 1000,
        "streak_days": points.streak_days,
        "badges": points.badges.len(),
        "signed_proofs": proofs.len(),
    }))
}

fn run_panic(
    rotate_identity: bool,
    paths: &AppPaths,
    store: &EncryptedStore,
    identity: &mut LocalIdentity,
) -> Result<Value> {
    let _ = std::fs::remove_dir_all(&paths.staging_dir);
    store.wipe_transient_state()?;
    let mut cfg = store.load_config()?;
    cfg.master_seeding_enabled = false;
    store.save_config(&cfg)?;

    if rotate_identity {
        let fresh = LocalIdentity::generate();
        store.save_identity(&fresh)?;
        *identity = fresh;
    }

    Ok(json!({
        "panic_executed": true,
        "sharing_enabled": false,
        "identity_rotated": rotate_identity,
        "anonymous_id": identity.anonymous_fingerprint(),
    }))
}

#[derive(Debug, Deserialize)]
struct HfApiFile {
    #[serde(rename = "type")]
    entry_type: String,
    path: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    lfs: Option<HfApiLfs>,
}

#[derive(Debug, Deserialize)]
struct HfApiLfs {
    oid: String,
}

const MAX_CONCURRENT_FILES: usize = 4;
const RANGE_STREAM_THRESHOLD_BYTES: u64 = 32 * 1024 * 1024;
const PARALLEL_RANGE_STREAMS: usize = 4;

/// Streams a single file to `dest` without buffering multi-GB weights in RAM. For files `>= 32 MiB`
/// whose origin advertises `Accept-Ranges: bytes`, splits into 4 parallel HTTP Range streams.
async fn download_file_streaming(
    client: &reqwest::Client,
    url: &str,
    dest: &std::path::Path,
    hint_size: u64,
) -> Result<()> {
    if let Some(parent) = dest.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }

    if hint_size >= RANGE_STREAM_THRESHOLD_BYTES
        && let Ok(head) = client.head(url).send().await
        && head.status().is_success()
    {
        let accepts_ranges = head
            .headers()
            .get(reqwest::header::ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("bytes"));
        let total = head
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(hint_size);

        if accepts_ranges && total >= RANGE_STREAM_THRESHOLD_BYTES {
            let prealloc = tokio::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(dest)
                .await?;
            prealloc.set_len(total).await?;
            drop(prealloc);

            let chunk_size = total.div_ceil(PARALLEL_RANGE_STREAMS as u64);
            let mut ranges = Vec::with_capacity(PARALLEL_RANGE_STREAMS);
            for i in 0..PARALLEL_RANGE_STREAMS {
                let start = (i as u64) * chunk_size;
                if start >= total {
                    break;
                }
                let end = ((start + chunk_size).min(total)) - 1;
                ranges.push((start, end));
            }

            let results: Vec<Result<()>> = stream::iter(ranges)
                .map(|(start, end)| {
                    let client = client.clone();
                    let url = url.to_owned();
                    let dest = dest.to_path_buf();
                    async move {
                        let resp = client
                            .get(&url)
                            .header(reqwest::header::RANGE, format!("bytes={start}-{end}"))
                            .send()
                            .await?
                            .error_for_status()?;
                        let mut file = tokio::fs::OpenOptions::new()
                            .write(true)
                            .open(&dest)
                            .await?;
                        file.seek(std::io::SeekFrom::Start(start)).await?;
                        let mut body = resp.bytes_stream();
                        while let Some(chunk) = body.next().await {
                            let bytes = chunk?;
                            file.write_all(&bytes).await?;
                        }
                        file.flush().await?;
                        Ok(())
                    }
                })
                .buffer_unordered(PARALLEL_RANGE_STREAMS)
                .collect()
                .await;

            if results.iter().all(Result::is_ok) {
                return Ok(());
            }
        }
    }

    let resp = client.get(url).send().await?.error_for_status()?;
    let mut file = tokio::fs::File::create(dest).await?;
    let mut body = resp.bytes_stream();
    while let Some(chunk) = body.next().await {
        let bytes = chunk?;
        file.write_all(&bytes).await?;
    }
    file.flush().await?;
    Ok(())
}

/// Downloads a Hugging Face model repository via concurrent multi-stream BEP-19 web seeds and
/// commits it atomically into the real local Hugging Face Hub cache (`~/.cache/huggingface/hub`).
pub async fn download_to_real_hf_cache(
    repo_id: &str,
    rev: &str,
    paths: &AppPaths,
    config: &AppConfig,
) -> Result<PathBuf> {
    download_to_real_hf_cache_for_kind(repo_id, rev, false, paths, config).await
}

fn build_planner_http_client(network_mode: &NetworkMode) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(300))
        .referer(false)
        .user_agent(if network_mode.is_stealth() {
            "Mozilla/5.0"
        } else {
            "Uncentral/0.1"
        });
    if let Some(proxy_url) = network_mode
        .stealth_socks5h_proxy()
        .map_err(|e| anyhow::anyhow!("{e} (fail-closed: refusing direct download)"))?
    {
        builder = builder.no_proxy().proxy(reqwest::Proxy::all(&proxy_url)?);
    }
    Ok(builder.build()?)
}

/// Downloads either a Hugging Face model (`is_dataset = false`) or pure-data dataset
/// (`is_dataset = true`, enforced by `dataset_guard` pre- and post-download) into the native HF cache.
pub async fn download_to_real_hf_cache_for_kind(
    repo_id: &str,
    rev: &str,
    is_dataset: bool,
    paths: &AppPaths,
    config: &AppConfig,
) -> Result<PathBuf> {
    let client = build_planner_http_client(&config.network_mode)?;

    let repo_parts: Vec<&str> = repo_id.split('/').collect();
    if repo_parts.len() != 2
        || repo_parts
            .iter()
            .any(|p| p.is_empty() || *p == "." || *p == "..")
        || !repo_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
    {
        bail!("invalid Hugging Face repository id: {repo_id}");
    }
    if rev.is_empty()
        || rev == "."
        || rev == ".."
        || rev.contains("..")
        || !rev
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        bail!("invalid Hugging Face revision: {rev}");
    }

    let api_kind = if is_dataset { "datasets" } else { "models" };
    let resolve_prefix = if is_dataset {
        format!("https://huggingface.co/datasets/{repo_id}/resolve/{rev}")
    } else {
        format!("https://huggingface.co/{repo_id}/resolve/{rev}")
    };
    let tree_url =
        format!("https://huggingface.co/api/{api_kind}/{repo_id}/tree/{rev}?recursive=true");
    let files: Vec<HfApiFile> = client
        .get(&tree_url)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    let file_entries: Vec<HfApiFile> = files
        .into_iter()
        .filter(|f| f.entry_type == "file")
        .collect();

    // Pre-download pure-data dataset safety gate: blocks `.py` loaders, pickles, executables, etc.
    if is_dataset {
        let rel_paths: Vec<String> = file_entries.iter().map(|f| f.path.clone()).collect();
        validate_torrent_file_list_for_dataset(&rel_paths)
            .map_err(|e| anyhow::anyhow!("blocked unsafe dataset before download: {e}"))?;
    }

    let staging = paths.staging_dir.join(repo_id.replace('/', "--"));
    tokio::fs::create_dir_all(&staging).await?;

    let downloaded: Vec<Result<StagedFile>> = stream::iter(file_entries)
        .map(|entry| {
            let client = client.clone();
            let staging = staging.clone();
            let resolve_prefix = resolve_prefix.clone();
            async move {
                let clean_rel = validate_remote_rel_path(&entry.path)?;
                let url_path = clean_rel.to_string_lossy().replace('\\', "/");
                let dl_url = format!("{resolve_prefix}/{url_path}");
                let dest = staging.join(&clean_rel);
                download_file_streaming(&client, &dl_url, &dest, entry.size).await?;
                if is_dataset && let Err(reason) = validate_dataset_file_on_disk(&url_path, &dest) {
                    let _ = tokio::fs::remove_file(&dest).await;
                    bail!("blocked unsafe dataset file '{url_path}': {reason}");
                }
                let is_lfs = entry.lfs.is_some();
                let expected_sha256 = entry.lfs.map(|l| l.oid);
                Ok(StagedFile {
                    relative_path: url_path,
                    staged_path: dest,
                    expected_sha256,
                    is_lfs,
                })
            }
        })
        .buffer_unordered(MAX_CONCURRENT_FILES)
        .collect()
        .await;

    let mut staged = Vec::with_capacity(downloaded.len());
    for item in downloaded {
        staged.push(item?);
    }

    let hub_dir = default_hf_hub_cache_dir();
    let snap = if is_dataset {
        commit_to_huggingface_dataset_cache(&hub_dir, repo_id, rev, &staged)?
    } else {
        commit_to_huggingface_cache(&hub_dir, repo_id, rev, &staged)?
    };
    let _ = tokio::fs::remove_dir_all(&staging).await;
    Ok(snap)
}

/// Downloads a model or dataset directly from BitTorrent swarm peers (zero Hugging Face contact)
/// using BEP-5 DHT, BEP-14 LAN LSD, BEP-9 `ut_metadata`, and BEP-3 verified piece transfer, then
/// installs it atomically into the native Hugging Face cache (`models--*` or `datasets--*`).
#[allow(clippy::too_many_arguments)]
pub async fn download_magnet_to_hf_cache(
    magnet_uri: &str,
    repo_id: &str,
    rev: &str,
    is_dataset: bool,
    seed_peers: &[SocketAddr],
    prebuilt_torrent: Option<&[u8]>,
    paths: &AppPaths,
    config: &AppConfig,
) -> Result<PathBuf> {
    let infohash = parse_magnet_infohashes(magnet_uri);
    if infohash.v1.is_none() && infohash.v2.is_none() {
        bail!("magnet URI contains no valid btih or btmh infohash");
    }
    let staging = paths
        .staging_dir
        .join(format!("p2p-{}", repo_id.replace('/', "--")));
    let _ = tokio::fs::remove_dir_all(&staging).await;

    let staged: Vec<StagedFile> = match download_from_peers(
        infohash,
        seed_peers,
        prebuilt_torrent,
        &staging,
        is_dataset,
        &config.network_mode,
    )
    .await
    {
        Ok(swarm) => swarm
            .files
            .into_iter()
            .map(|f| StagedFile {
                relative_path: f.relative_path,
                staged_path: f.staged_path,
                expected_sha256: Some(f.sha256_hex),
                is_lfs: f.size_bytes >= 1024 * 1024,
            })
            .collect(),
        Err(p2p_err) => {
            // BEP-19 `ws=` web-seed fallback when 0 P2P peers are reachable (strictly sanitized
            // public HTTPS web seeds, Stealth `socks5h://` fail-closed, full dataset_guard).
            let ws_urls = parse_magnet_web_seeds(magnet_uri);
            if ws_urls.is_empty() {
                return Err(p2p_err.into());
            }
            download_magnet_via_web_seeds(
                infohash,
                &ws_urls,
                repo_id,
                is_dataset,
                prebuilt_torrent,
                &staging,
                config,
            )
            .await
            .with_context(|| {
                format!("P2P swarm failed ({p2p_err}) and BEP-19 ws= web-seed fallback also failed")
            })?
        }
    };

    let hub_dir = default_hf_hub_cache_dir();
    let snap = if is_dataset {
        commit_to_huggingface_dataset_cache(&hub_dir, repo_id, rev, &staged)?
    } else {
        commit_to_huggingface_cache(&hub_dir, repo_id, rev, &staged)?
    };
    let _ = tokio::fs::remove_dir_all(&staging).await;
    Ok(snap)
}

/// Fallback BEP-19 `ws=` web-seed downloader invoked by [`download_magnet_to_hf_cache`] when
/// zero BitTorrent peers respond. Resolves the file list from `prebuilt_torrent` or a matching
/// OpenFace manifest, enforces pre- and post-download `dataset_guard` for datasets, and verifies
/// SHA-256 digests when present.
async fn download_magnet_via_web_seeds(
    expected_infohash: uncentral_core::HybridInfoHash,
    magnet_web_seeds: &[String],
    repo_id: &str,
    is_dataset: bool,
    prebuilt_torrent: Option<&[u8]>,
    staging: &std::path::Path,
    config: &AppConfig,
) -> Result<Vec<StagedFile>> {
    // (relative_path, size_bytes, optional_expected_sha256)
    let mut file_plan: Vec<(String, u64, Option<String>)> = Vec::new();
    let mut all_seeds: Vec<String> = magnet_web_seeds.to_vec();

    // 1. Prefer verified prebuilt `.torrent` file list if available
    if let Some(torrent_bytes) = prebuilt_torrent
        && let Some(info_bytes) = uncentral_hasher::extract_raw_info_bytes(torrent_bytes)
        && let Ok(meta) = PeerMetadata::from_verified_info_bytes(info_bytes, expected_infohash)
    {
        meta.validate_pre_download(is_dataset)?;
        for f in meta.files.into_iter().filter(|f| !f.is_padding) {
            file_plan.push((f.relative_path, f.length, None));
        }
    }

    // 2. Supplement or populate file list + official SHA-256 digests from a matching OpenFace manifest
    if let Ok(Some(of)) =
        lookup_openface_listing(repo_id, is_dataset, None, &config.network_mode).await
        && openface_matches_infohash(&of, expected_infohash)
    {
        for ws in of.manifest.safe_web_seeds() {
            if !all_seeds.contains(&ws) {
                all_seeds.push(ws);
            }
        }
        if file_plan.is_empty() {
            for f in &of.manifest.files {
                let sz = u64::try_from(f.size_bytes).unwrap_or(0);
                let sha = (!f.sha256.is_empty()).then(|| f.sha256.clone());
                file_plan.push((f.path.clone(), sz, sha));
            }
        } else {
            for (rel, _, sha_slot) in &mut file_plan {
                if sha_slot.is_none()
                    && let Some(hit) = of.manifest.files.iter().find(|f| f.path == *rel)
                    && !hit.sha256.is_empty()
                {
                    *sha_slot = Some(hit.sha256.clone());
                }
            }
        }
    }

    if file_plan.is_empty() {
        bail!("no verified file manifest available for BEP-19 ws= web-seed fallback");
    }
    if is_dataset {
        let rels: Vec<String> = file_plan.iter().map(|(p, _, _)| p.clone()).collect();
        validate_torrent_file_list_for_dataset(&rels).map_err(|reason| {
            anyhow::anyhow!("dataset safety guard blocked ws= fallback: {reason}")
        })?;
    }

    let client = build_planner_http_client(&config.network_mode)?;
    tokio::fs::create_dir_all(staging).await?;
    let mut staged = Vec::with_capacity(file_plan.len());

    for (rel, size_bytes, expected_sha) in file_plan {
        let clean_rel = validate_remote_rel_path(&rel)?;
        let url_rel = clean_rel.to_string_lossy().replace('\\', "/");
        let dest = staging.join(&clean_rel);

        let mut last_err: Option<anyhow::Error> = None;
        let mut ok = false;
        for base in &all_seeds {
            let dl_url = format!("{}/{}", base.trim_end_matches('/'), url_rel);
            match download_file_streaming(&client, &dl_url, &dest, size_bytes).await {
                Ok(()) => {
                    ok = true;
                    break;
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }
        if !ok {
            return Err(last_err.unwrap_or_else(|| {
                anyhow::anyhow!("all BEP-19 ws= web seeds failed for '{url_rel}'")
            }));
        }
        if is_dataset && let Err(reason) = validate_dataset_file_on_disk(&url_rel, &dest) {
            let _ = tokio::fs::remove_file(&dest).await;
            bail!("blocked unsafe dataset file '{url_rel}' from ws= web seed: {reason}");
        }
        staged.push(StagedFile {
            relative_path: url_rel,
            staged_path: dest,
            expected_sha256: expected_sha,
            is_lfs: size_bytes >= 1024 * 1024,
        });
    }

    Ok(staged)
}

fn openface_matches_infohash(
    of: &OpenFaceListing,
    expected: uncentral_core::HybridInfoHash,
) -> bool {
    let Some(actual) = of.manifest.hybrid_infohash() else {
        return false;
    };
    let v1_ok = expected.v1.is_some() && expected.v1 == actual.v1;
    let v2_ok = expected.v2.is_some() && expected.v2 == actual.v2;
    v1_ok || v2_ok
}

/// Downloads a model or pure-data dataset directly from a verified IPFS CIDv1/CIDv0 using
/// IPIP-402 Trustless Gateways (local self-contained server, custom provider gateways, or public
/// gateways), verifying every block's SHA-256 CID and enforcing the 5-layer dataset anti-malware
/// guard before committing atomically into the native Hugging Face cache.
pub async fn download_ipfs_to_hf_cache(
    cid_str: &str,
    repo_id: &str,
    rev: &str,
    is_dataset: bool,
    extra_gateways: &[String],
    paths: &AppPaths,
    config: &AppConfig,
) -> Result<PathBuf> {
    let root_cid: uncentral_ipfs::Cid = cid_str
        .parse()
        .with_context(|| format!("invalid IPFS CID '{cid_str}'"))?;

    let mut gateways: Vec<String> = Vec::new();
    for g in extra_gateways {
        if !g.trim().is_empty() && !gateways.contains(g) {
            gateways.push(g.clone());
        }
    }
    if let Some(ref local_bind) = config.ipfs.gateway_bind {
        let local_url = if local_bind.starts_with("http://") || local_bind.starts_with("https://") {
            local_bind.clone()
        } else {
            format!("http://{local_bind}")
        };
        if !gateways.contains(&local_url) {
            gateways.push(local_url);
        }
    }
    for provider in &config.ipfs.providers {
        if let Some(ref gw) = provider.gateway_url
            && !gw.trim().is_empty()
            && !gateways.contains(gw)
        {
            gateways.push(gw.clone());
        }
    }
    for g in &config.ipfs.trustless_gateways {
        if !g.trim().is_empty() && !gateways.contains(g) {
            gateways.push(g.clone());
        }
    }

    let safe_slot = repo_id.replace('/', "--");
    let staging = paths.staging_dir.join(format!(
        "ipfs-{safe_slot}-{}",
        &root_cid.to_string_v1()[..12]
    ));
    let _ = tokio::fs::remove_dir_all(&staging).await;

    let downloaded = uncentral_ipfs::download_cid_to_staging(
        &root_cid,
        &gateways,
        &staging,
        is_dataset,
        None,
        &config.network_mode,
    )
    .await
    .with_context(|| format!("downloading verified IPFS CID {root_cid}"))?;

    let staged_files: Vec<StagedFile> = downloaded
        .into_iter()
        .map(|f| StagedFile {
            relative_path: f.relative_path,
            staged_path: f.staged_path,
            expected_sha256: Some(f.sha256_hex),
            is_lfs: f.size_bytes > 10 * 1024 * 1024,
        })
        .collect();

    let hub_dir = default_hf_hub_cache_dir();
    let snapshot_dir = if is_dataset {
        commit_to_huggingface_dataset_cache(&hub_dir, repo_id, rev, &staged_files)?
    } else {
        commit_to_huggingface_cache(&hub_dir, repo_id, rev, &staged_files)?
    };
    let _ = tokio::fs::remove_dir_all(&staging).await;
    Ok(snapshot_dir)
}

/// Resolves a repository on behalf of the local `HF_ENDPOINT` mirror server: checks local cache
/// first, then tries BEP-19 HF web seeds (unless `offline_p2p_only`) and automatic P2P fallback
/// (Pirate Face -> Nostr NIP-94 -> BitTorrent). `Send`-safe for multi-threaded async HTTP servers.
pub async fn ensure_model_for_mirror(
    spec: &ModelEnsureSpec,
    paths: &AppPaths,
    config: &AppConfig,
    offline_p2p_only: bool,
) -> Result<Value> {
    let mut extra = config.extra_scan_dirs.clone();
    extra.extend(spec.extra_dirs.clone());
    let roots = ScanRoots::discover_default(&extra);
    let models = scan_all_async(roots).await;
    if let Some(hit) = find_local_match(&models, &spec.repo_id, spec.dataset) {
        return Ok(json!({
            "repo_id": spec.repo_id,
            "cache_hit": true,
            "snapshot_path": redact_home_path(&hit.root_path),
        }));
    }

    if !offline_p2p_only
        && let Ok(snap) = download_to_real_hf_cache_for_kind(
            &spec.repo_id,
            &spec.rev,
            spec.dataset,
            paths,
            config,
        )
        .await
    {
        return Ok(json!({
            "repo_id": spec.repo_id,
            "cache_hit": false,
            "snapshot_path": redact_home_path(&snap),
            "source": "parallel_range_bep19_web_seed",
        }));
    }

    let of_listing =
        lookup_openface_listing(&spec.repo_id, spec.dataset, None, &config.network_mode)
            .await
            .ok()
            .flatten();
    let pf_listing = if spec.dataset {
        None
    } else {
        lookup_pirateface_listing(&spec.repo_id, &config.network_mode)
            .await
            .ok()
            .flatten()
    };
    let mut fallback_magnet = spec.magnet.clone();
    let mut prebuilt: Option<Vec<u8>> = None;
    if fallback_magnet.is_none()
        && let Some(ref of) = of_listing
        && of.manifest.verified_pinned_witness_count() > 0
    {
        fallback_magnet = Some(of.manifest.magnet_uri.clone());
        prebuilt = fetch_openface_torrent(of, &config.network_mode)
            .await
            .ok()
            .flatten();
    }
    if fallback_magnet.is_none()
        && let Some(ref pf) = pf_listing
    {
        fallback_magnet.clone_from(&pf.magnet);
        prebuilt = fetch_pirateface_torrent(pf, &config.network_mode)
            .await
            .ok()
            .flatten();
    }
    if fallback_magnet.is_none()
        && let Some(ref of) = of_listing
    {
        fallback_magnet = Some(of.manifest.magnet_uri.clone());
        prebuilt = fetch_openface_torrent(of, &config.network_mode)
            .await
            .ok()
            .flatten();
    }

    let mut fallback_ipfs_cid = spec.ipfs_cid.clone();
    let mut fallback_ipfs_gateways = spec.ipfs_gateways.clone();

    if fallback_magnet.is_none() || fallback_ipfs_cid.is_none() {
        for relay in &config.nostr_relays {
            if let NetworkMode::Stealth(ref cfg) = config.network_mode
                && !cfg.is_relay_allowed(relay)
            {
                continue;
            }
            if let Ok(listings) = fetch_catalog_from_relay(relay, 50, &config.network_mode).await
                && let Some(hit) = listings.into_iter().find(|l| {
                    l.hf_repo_id
                        .as_deref()
                        .is_some_and(|r| r.eq_ignore_ascii_case(&spec.repo_id))
                        || l.display_name.eq_ignore_ascii_case(&spec.repo_id)
                })
            {
                if fallback_magnet.is_none() {
                    fallback_magnet = Some(hit.magnet_uri);
                }
                if fallback_ipfs_cid.is_none() && hit.ipfs_cid.is_some() {
                    fallback_ipfs_cid = hit.ipfs_cid;
                    if let Some(gw) = hit.ipfs_gateway
                        && !fallback_ipfs_gateways.contains(&gw)
                    {
                        fallback_ipfs_gateways.push(gw);
                    }
                }
                break;
            }
        }
    }

    if let Some(magnet) = fallback_magnet {
        let explicit_peers: Vec<SocketAddr> = spec
            .peers
            .iter()
            .filter_map(|p| p.parse::<SocketAddr>().ok())
            .collect();
        match download_magnet_to_hf_cache(
            &magnet,
            &spec.repo_id,
            &spec.rev,
            spec.dataset,
            &explicit_peers,
            prebuilt.as_deref(),
            paths,
            config,
        )
        .await
        {
            Ok(snap) => {
                return Ok(json!({
                    "repo_id": spec.repo_id,
                    "cache_hit": false,
                    "snapshot_path": redact_home_path(&snap),
                    "source": "p2p_bittorrent_offline_mirror",
                }));
            }
            Err(bt_err) => {
                if let Some(ref cid_str) = fallback_ipfs_cid {
                    let snap = download_ipfs_to_hf_cache(
                        cid_str,
                        &spec.repo_id,
                        &spec.rev,
                        spec.dataset,
                        &fallback_ipfs_gateways,
                        paths,
                        config,
                    )
                    .await?;
                    return Ok(json!({
                        "repo_id": spec.repo_id,
                        "cache_hit": false,
                        "snapshot_path": redact_home_path(&snap),
                        "source": "ipfs_trustless_gateway_fallback",
                        "ipfs_cid": cid_str,
                    }));
                }
                return Err(bt_err);
            }
        }
    }

    if let Some(ref cid_str) = fallback_ipfs_cid {
        let snap = download_ipfs_to_hf_cache(
            cid_str,
            &spec.repo_id,
            &spec.rev,
            spec.dataset,
            &fallback_ipfs_gateways,
            paths,
            config,
        )
        .await?;
        return Ok(json!({
            "repo_id": spec.repo_id,
            "cache_hit": false,
            "snapshot_path": redact_home_path(&snap),
            "source": "ipfs_trustless_gateway",
            "ipfs_cid": cid_str,
        }));
    }

    bail!(
        "HF_ENDPOINT mirror could not locate a BitTorrent magnet or IPFS CID listing for '{}'",
        spec.repo_id
    )
}

fn validate_remote_rel_path(rel: &str) -> Result<PathBuf> {
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') || rel.contains(':') {
        bail!("unsafe remote file path rejected: {rel}");
    }
    let mut clean = PathBuf::new();
    for comp in std::path::Path::new(rel).components() {
        match comp {
            std::path::Component::Normal(seg) if !seg.is_empty() => clean.push(seg),
            _ => bail!("path traversal component rejected in remote file path: {rel}"),
        }
    }
    if clean.as_os_str().is_empty() {
        bail!("empty remote file path rejected");
    }
    Ok(clean)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uncentral_crypto::MasterKey;

    fn test_env() -> (tempfile::TempDir, AppPaths, EncryptedStore, LocalIdentity) {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths {
            data_dir: dir.path().join("data"),
            cache_dir: dir.path().join("cache"),
            runtime_dir: dir.path().join("run"),
            staging_dir: dir.path().join("staging"),
            db_path: dir.path().join("data/uncentral.db"),
        };
        paths.ensure_dirs().expect("dirs");
        let master = MasterKey::generate();
        let store = EncryptedStore::open_in_memory(
            master.derive_db_key().expect("dek"),
            master.derive_identity_wrap_key().expect("wrap"),
        )
        .expect("store");
        let id = store.load_or_create_identity().expect("id");
        (dir, paths, store, id)
    }

    #[tokio::test]
    async fn zero_spawn_cards_and_delta_receipt_discipline() {
        let (_dir, paths, store, mut id) = test_env();
        let mut session = AgentSession::new();

        let cards = session
            .execute(
                &AchieveRequest {
                    catalog: Some(CatalogDiscovery::Cards),
                    ..Default::default()
                },
                &paths,
                &store,
                &mut id,
            )
            .await
            .expect("cards");
        assert!(cards.ok);
        assert_eq!(cards.revision, 0);
        assert!(
            cards
                .catalog
                .as_ref()
                .and_then(|v| v.get("cards"))
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains("uncentral_achieve"))
        );

        // First status call populates revision 1
        let first = session
            .execute(
                &AchieveRequest {
                    goals: vec![GoalKind::Status],
                    ..Default::default()
                },
                &paths,
                &store,
                &mut id,
            )
            .await
            .expect("first status");
        assert_eq!(first.revision, 1);
        assert!(first.results.contains_key("status"));
        assert_eq!(first.unchanged, Vec::<String>::new());

        // Second call with receipt: "changed" suppresses identical payload!
        let second = session
            .execute(
                &AchieveRequest {
                    goals: vec![GoalKind::Status],
                    revision: Some(first.revision),
                    receipt: ReceiptMode::Changed,
                    ..Default::default()
                },
                &paths,
                &store,
                &mut id,
            )
            .await
            .expect("second status");
        assert_eq!(second.revision, 1);
        assert_eq!(second.unchanged, vec!["status"]);
        assert!(second.results.is_empty());

        // Mutating config bumps revision and emits changed delta!
        let third = session
            .execute(
                &AchieveRequest {
                    goals: vec![GoalKind::Configure, GoalKind::Status],
                    configure: Some(ConfigureSpec {
                        strength: Some(StrengthParam::Helpful),
                        stealth: Some(true),
                        ..Default::default()
                    }),
                    revision: Some(second.revision),
                    receipt: ReceiptMode::Changed,
                    ..Default::default()
                },
                &paths,
                &store,
                &mut id,
            )
            .await
            .expect("configure");
        assert_eq!(third.revision, 2);
        assert_eq!(third.results["status"]["strength"], "helpful");
        assert_eq!(third.results["status"]["stealth"], true);
    }

    #[tokio::test]
    async fn panic_is_safety_gated_and_plan_only_does_not_mutate() {
        let (_dir, paths, store, mut id) = test_env();
        let mut session = AgentSession::new();

        let err = session
            .execute(
                &AchieveRequest {
                    goals: vec![GoalKind::Panic],
                    confirm_panic: false,
                    ..Default::default()
                },
                &paths,
                &store,
                &mut id,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("confirm_panic"));

        let dry = session
            .execute(
                &AchieveRequest {
                    goals: vec![GoalKind::Configure],
                    configure: Some(ConfigureSpec {
                        sharing: Some(false),
                        ..Default::default()
                    }),
                    plan_only: true,
                    ..Default::default()
                },
                &paths,
                &store,
                &mut id,
            )
            .await
            .expect("plan_only");
        assert!(dry.plan_only);
        assert!(store.load_config().expect("cfg").master_seeding_enabled);
    }

    #[tokio::test]
    async fn stealth_fail_closed_and_remote_path_traversal_rejected() {
        assert!(validate_remote_rel_path("../../.ssh/authorized_keys").is_err());
        assert!(validate_remote_rel_path("/etc/passwd").is_err());
        assert!(validate_remote_rel_path("a\\b.bin").is_err());
        assert!(validate_remote_rel_path("weights/model.safetensors").is_ok());

        let (_dir, paths, _store, _id) = test_env();
        let stealth_no_proxy = AppConfig {
            network_mode: NetworkMode::Stealth(StealthConfig {
                socks5_proxy: None,
                vpn_interface: None,
                prefer_onion_relays: true,
            }),
            ..Default::default()
        };
        let err = download_to_real_hf_cache("Qwen/Qwen2.5-0.5B", "main", &paths, &stealth_no_proxy)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("fail-closed"),
            "unexpected error: {err}"
        );
    }
}
