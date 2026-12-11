//! One-command decentralized publishing (`uncentral-ctl publish`) for researchers and creators:
//! validates a local model or pure-data dataset, detects SPDX license, synthesizes a hybrid
//! BitTorrent v1+v2 `.torrent` + `magnet:` URI, and optionally broadcasts a signed anonymous
//! Nostr NIP-94 (`kind: 1063`) catalog event — zero Hugging Face account required.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use uncentral_core::{
    AppConfig, DetectedModel, IpfsChunkProfile, LicensePolicy, ModelEcosystem, ModelFile,
    VerificationStatus, format_bytes_human,
};
use uncentral_discovery::{build_anonymous_nip94_model_event_with_ipfs, publish_to_relay};
use uncentral_hasher::{
    TorrentProfile, hash_and_verify_model, synthesize_hybrid_torrent_with_options,
};
use uncentral_ipfs::build_unixfs_index;
use uncentral_license::{classify_license_str, detect_model_license};
use uncentral_platform::detect_hash_concurrency_for_path;
use uncentral_scanner::dataset_guard::{DatasetSafetyReport, validate_dataset_files};
use walkdir::WalkDir;

/// Options for publishing a local directory to decentralized P2P swarms + Nostr NIP-94.
#[derive(Debug, Clone)]
pub struct PublishOptions {
    pub dir: PathBuf,
    pub repo_id: String,
    pub is_dataset: bool,
    pub license_override: Option<String>,
    pub allow_manual_license: bool,
    pub out_torrent: Option<PathBuf>,
    pub broadcast_nostr: bool,
    pub profile: Option<TorrentProfile>,
    pub include_ipfs: bool,
    pub ipfs_chunk_profile: Option<IpfsChunkProfile>,
}

/// Receipt returned by [`publish_local_asset`].
#[derive(Debug, Clone, Serialize)]
pub struct PublishReceipt {
    pub repo_id: String,
    pub kind: &'static str,
    pub files: usize,
    pub total_bytes: u64,
    pub total_human: String,
    pub license: String,
    pub auto_seed_eligible: bool,
    pub infohash_canonical: String,
    pub infohash_v1: Option<String>,
    pub infohash_v2: Option<String>,
    pub piece_length: u64,
    pub magnet_uri: String,
    pub ipfs_cid: Option<String>,
    pub torrent_path: Option<String>,
    pub nostr_event_id: String,
    pub relays_published: Vec<String>,
    pub relay_errors: Vec<String>,
}

/// Validates, hashes, packages into a hybrid BitTorrent v1+v2 torrent, and optionally announces a
/// local model or pure-data dataset over Nostr NIP-94 (using an ephemeral unlinkable key).
pub async fn publish_local_asset(
    opts: &PublishOptions,
    config: &AppConfig,
) -> Result<PublishReceipt> {
    if !opts.dir.is_dir() {
        bail!("publish target is not a directory: {}", opts.dir.display());
    }
    let repo_id = opts.repo_id.trim();
    let parts: Vec<&str> = repo_id.split('/').collect();
    if parts.len() != 2
        || parts
            .iter()
            .any(|p| p.is_empty() || *p == "." || *p == "..")
        || !repo_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
    {
        bail!("repo_id must be in 'org/name' format (got '{repo_id}')");
    }

    let files = collect_publish_files(&opts.dir)?;
    if files.is_empty() {
        bail!("no publishable files found in {}", opts.dir.display());
    }

    // Fail-closed 5-layer pure-data anti-malware validation for datasets
    if opts.is_dataset {
        match validate_dataset_files(&files) {
            DatasetSafetyReport::Safe { .. } => {}
            DatasetSafetyReport::Rejected { file, reason } => {
                bail!("dataset safety guard blocked publish on '{file}': {reason}");
            }
        }
    }

    let license = resolve_publish_license(&opts.dir, opts.license_override.as_deref());
    if !license.allows_auto_seed() && !opts.allow_manual_license {
        bail!(
            "license '{}' is not in the permissive auto-seed allowlist; pass --license <SPDX> or --allow-manual-license to confirm redistribution rights",
            license.display_badge()
        );
    }

    let total_bytes: u64 = files.iter().map(|f| f.size_bytes).sum();
    let ecosystem = if opts.is_dataset {
        ModelEcosystem::HuggingFaceDataset
    } else {
        ModelEcosystem::HuggingFace
    };

    let mut model = DetectedModel {
        id: format!(
            "{}:{repo_id}@local",
            if opts.is_dataset { "hf-dataset" } else { "hf" }
        ),
        display_name: if opts.is_dataset {
            format!("dataset:{repo_id}")
        } else {
            repo_id.to_owned()
        },
        hf_repo_id: Some(repo_id.to_owned()),
        hf_revision: Some(String::from("main")),
        architecture: opts.is_dataset.then(|| String::from("dataset")),
        ecosystem,
        root_path: opts.dir.clone(),
        files,
        total_bytes,
        license: license.clone(),
        verification: VerificationStatus::Pending,
        infohash: None,
        web_seed_url: None,
        seeding_enabled: true,
    };

    let conc = detect_hash_concurrency_for_path(&model.root_path);
    hash_and_verify_model(&mut model, None, conc).context("hashing local files for publish")?;

    let profile = opts
        .profile
        .unwrap_or_else(|| TorrentProfile::default_for_model(&model));
    let synth = synthesize_hybrid_torrent_with_options(&model, None, profile, conc)
        .context("synthesizing hybrid BitTorrent v1+v2 torrent")?;
    model.infohash = Some(synth.infohash);

    let mut written_torrent = None;
    if let Some(ref out_path) = opts.out_torrent {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(out_path, &synth.torrent_bytes)?;
        written_torrent = Some(crate::redact_home_path(out_path));
    }

    // Optional deterministic IPFS UnixFS CIDv1 computation (zero-copy)
    let ipfs_cid = if opts.include_ipfs || config.ipfs.enabled {
        let chunk_profile = opts.ipfs_chunk_profile.unwrap_or(config.ipfs.chunk_profile);
        let chunk_size = chunk_profile.chunk_size_for_bytes(model.total_bytes);
        let file_paths: Vec<(String, PathBuf)> = model
            .files
            .iter()
            .map(|f| (f.relative_path.clone(), f.disk_path.clone()))
            .collect();
        let idx = build_unixfs_index(&file_paths, chunk_size)
            .context("computing UnixFS CIDv1 for publish")?;
        Some(idx.root_cid.to_string_v1())
    } else {
        None
    };

    // Build signed anonymous NIP-94 event (ephemeral keypair so publisher identity stays unlinkable)
    let nip94 = build_anonymous_nip94_model_event_with_ipfs(
        &model,
        &synth.magnet_uri,
        ipfs_cid.as_deref(),
        config.ipfs.public_gateway_url.as_deref(),
    )
    .context("signing anonymous Nostr NIP-94 event")?;

    let mut relays_published = Vec::new();
    let mut relay_errors = Vec::new();
    if opts.broadcast_nostr {
        for relay in &config.nostr_relays {
            if let uncentral_core::NetworkMode::Stealth(ref cfg) = config.network_mode
                && !cfg.is_relay_allowed(relay)
            {
                continue;
            }
            match publish_to_relay(relay, &nip94, &config.network_mode).await {
                Ok(()) => relays_published.push(relay.clone()),
                Err(err) => relay_errors.push(format!("{relay}: {err}")),
            }
        }
    }

    Ok(PublishReceipt {
        repo_id: repo_id.to_owned(),
        kind: if opts.is_dataset { "dataset" } else { "model" },
        files: model.files.len(),
        total_bytes,
        total_human: format_bytes_human(total_bytes),
        license: license.display_badge(),
        auto_seed_eligible: license.allows_auto_seed(),
        infohash_canonical: synth.infohash.canonical_id(),
        infohash_v1: synth.infohash.v1.map(|h| h.to_hex()),
        infohash_v2: synth.infohash.v2.map(|h| h.to_hex()),
        piece_length: synth.piece_length,
        magnet_uri: synth.magnet_uri,
        ipfs_cid,
        torrent_path: written_torrent,
        nostr_event_id: nip94.id,
        relays_published,
        relay_errors,
    })
}

fn collect_publish_files(root: &Path) -> Result<Vec<ModelFile>> {
    let mut out = Vec::new();
    for entry in WalkDir::new(root).follow_links(false).into_iter().flatten() {
        let path = entry.path();
        if path == root || entry.file_type().is_dir() {
            continue;
        }
        if entry.file_type().is_symlink() {
            bail!(
                "refusing to publish symlink inside source directory: {}",
                path.display()
            );
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .context("computing relative path")?
            .to_string_lossy()
            .replace('\\', "/");
        // Exclude dotfiles/VCS trees (`.git/...`, `.DS_Store`, `Thumbs.db`, `__pycache__`) at any depth.
        if rel.split('/').any(|seg| {
            seg.is_empty()
                || seg == ".DS_Store"
                || seg == "Thumbs.db"
                || seg == "__pycache__"
                || seg.starts_with(".git")
        }) {
            continue;
        }
        let meta = std::fs::metadata(path)?;
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos() as i64);
        out.push(ModelFile {
            relative_path: rel,
            disk_path: path.to_path_buf(),
            size_bytes: meta.len(),
            mtime_ns,
            official_sha256: None,
            blake3_hex: None,
            computed_sha256: None,
        });
    }
    out.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(out)
}

fn resolve_publish_license(root: &Path, override_spdx: Option<&str>) -> LicensePolicy {
    if let Some(spdx) = override_spdx {
        return classify_license_str(spdx);
    }
    detect_model_license(root, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn publishes_clean_dataset_and_rejects_malicious_script() {
        let dir = tempfile::tempdir().unwrap();
        let clean_dir = dir.path().join("clean");
        std::fs::create_dir_all(clean_dir.join("data")).unwrap();
        std::fs::write(
            clean_dir.join("README.md"),
            "---\nlicense: cc-by-4.0\n---\n# Open Eval Corpus\n",
        )
        .unwrap();
        std::fs::write(
            clean_dir.join("data/eval.parquet"),
            b"PAR1valid-parquet-bytesPAR1",
        )
        .unwrap();

        let out_torrent = dir.path().join("open-eval.torrent");
        let receipt = publish_local_asset(
            &PublishOptions {
                dir: clean_dir,
                repo_id: String::from("open/eval-corpus"),
                is_dataset: true,
                license_override: None,
                allow_manual_license: false,
                out_torrent: Some(out_torrent.clone()),
                broadcast_nostr: false,
                profile: None,
                include_ipfs: true,
                ipfs_chunk_profile: None,
            },
            &AppConfig::default(),
        )
        .await
        .expect("clean pure-data dataset should publish");

        assert_eq!(receipt.kind, "dataset");
        assert!(receipt.auto_seed_eligible);
        assert!(receipt.magnet_uri.starts_with("magnet:?"));
        assert!(
            receipt
                .ipfs_cid
                .as_deref()
                .is_some_and(|c| c.starts_with("bafy"))
        );
        assert!(out_torrent.exists());
        assert_eq!(receipt.nostr_event_id.len(), 64);

        // Dataset containing a Python script must be blocked fail-closed
        let evil_dir = dir.path().join("evil");
        std::fs::create_dir_all(&evil_dir).unwrap();
        std::fs::write(evil_dir.join("README.md"), "---\nlicense: mit\n---\n").unwrap();
        std::fs::write(evil_dir.join("loader.py"), b"import os; os.system('id')").unwrap();

        let err = publish_local_asset(
            &PublishOptions {
                dir: evil_dir,
                repo_id: String::from("evil/scripted"),
                is_dataset: true,
                license_override: None,
                allow_manual_license: false,
                out_torrent: None,
                broadcast_nostr: false,
                profile: None,
                include_ipfs: false,
                ipfs_chunk_profile: None,
            },
            &AppConfig::default(),
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("dataset safety guard blocked"),
            "unexpected error: {err}"
        );
    }
}
