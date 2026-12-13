//! Zero-configuration, cross-platform local AI model scanner and filesystem watcher.
//!
//! Automatically detects open-weight models in:
//! - Hugging Face Hub (`~/.cache/huggingface/hub`, `$HF_HOME`, `$HF_HUB_CACHE`)
//! - Ollama (`~/.ollama/models`, `/usr/share/ollama/.ollama/models`, `$OLLAMA_MODELS`)
//! - LM Studio (`~/.lmstudio/models`, `~/.cache/lm-studio/models`)
//! - MLX & loose `.gguf` / `.safetensors` directories (`~/models`, `~/.mlx`, user-added folders)

pub mod dataset_guard;

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use serde::Deserialize;
use thiserror::Error;
use tokio::sync::mpsc;
use tracing::{debug, warn};
use uncentral_core::{DetectedModel, ModelEcosystem, ModelFile, VerificationStatus};
use uncentral_license::{classify_license_str, detect_model_license};
use walkdir::WalkDir;

/// Scanner errors.
#[derive(Debug, Error)]
pub enum ScanError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("filesystem watcher error: {0}")]
    Watch(#[from] notify::Error),
}

/// Platform-appropriate scan roots discovered with zero user configuration.
#[derive(Debug, Clone, Default)]
pub struct ScanRoots {
    pub huggingface_hub_dirs: Vec<PathBuf>,
    pub ollama_models_dirs: Vec<PathBuf>,
    pub lmstudio_models_dirs: Vec<PathBuf>,
    pub loose_model_dirs: Vec<PathBuf>,
}

impl ScanRoots {
    /// Detects all standard model cache locations for the current platform (macOS, Linux, Windows).
    pub fn discover_default(extra_dirs: &[PathBuf]) -> Self {
        let mut roots = Self::default();
        let home = directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf());

        // 1. Hugging Face Hub cache (respecting HF_HUB_CACHE and HF_HOME first)
        if let Ok(hub) = std::env::var("HF_HUB_CACHE") {
            push_unique(&mut roots.huggingface_hub_dirs, PathBuf::from(hub));
        }
        if let Ok(hf_home) = std::env::var("HF_HOME") {
            push_unique(
                &mut roots.huggingface_hub_dirs,
                PathBuf::from(hf_home).join("hub"),
            );
        }
        if let Some(ref h) = home {
            push_unique(
                &mut roots.huggingface_hub_dirs,
                h.join(".cache").join("huggingface").join("hub"),
            );
        }

        // 2. Ollama models cache
        if let Ok(ollama) = std::env::var("OLLAMA_MODELS") {
            push_unique(&mut roots.ollama_models_dirs, PathBuf::from(ollama));
        }
        if let Some(ref h) = home {
            push_unique(
                &mut roots.ollama_models_dirs,
                h.join(".ollama").join("models"),
            );
        }
        #[cfg(target_os = "linux")]
        {
            push_unique(
                &mut roots.ollama_models_dirs,
                PathBuf::from("/usr/share/ollama/.ollama/models"),
            );
            push_unique(
                &mut roots.ollama_models_dirs,
                PathBuf::from("/var/lib/ollama/models"),
            );
        }

        // 3. LM Studio models cache
        if let Some(ref h) = home {
            push_unique(
                &mut roots.lmstudio_models_dirs,
                h.join(".lmstudio").join("models"),
            );
            push_unique(
                &mut roots.lmstudio_models_dirs,
                h.join(".cache").join("lm-studio").join("models"),
            );
        }

        // 4. MLX & loose weight folders
        if let Some(ref h) = home {
            push_unique(&mut roots.loose_model_dirs, h.join("models"));
            push_unique(&mut roots.loose_model_dirs, h.join(".mlx"));
        }
        for extra in extra_dirs {
            if looks_like_hf_hub_dir(extra) {
                push_unique(&mut roots.huggingface_hub_dirs, extra.clone());
            } else {
                push_unique(&mut roots.loose_model_dirs, extra.clone());
            }
        }

        roots
    }

    /// Returns all currently existing directories across all ecosystems.
    pub fn existing_watch_dirs(&self) -> Vec<PathBuf> {
        let mut set = BTreeSet::new();
        for dir in self
            .huggingface_hub_dirs
            .iter()
            .chain(&self.ollama_models_dirs)
            .chain(&self.lmstudio_models_dirs)
            .chain(&self.loose_model_dirs)
        {
            if dir.exists() {
                set.insert(dir.clone());
            }
        }
        set.into_iter().collect()
    }
}

fn push_unique(list: &mut Vec<PathBuf>, path: PathBuf) {
    if !list.contains(&path) {
        list.push(path);
    }
}

fn looks_like_hf_hub_dir(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|e| {
        e.file_name()
            .to_str()
            .is_some_and(|n| n.starts_with("models--") || n.starts_with("datasets--"))
    })
}

/// Scans all configured roots without blocking the caller's async runtime.
pub async fn scan_all_async(roots: ScanRoots) -> Vec<DetectedModel> {
    tokio::task::spawn_blocking(move || scan_all_blocking(&roots))
        .await
        .unwrap_or_default()
}

/// Synchronously scans all configured roots for open-weight models.
pub fn scan_all_blocking(roots: &ScanRoots) -> Vec<DetectedModel> {
    let mut models = Vec::new();
    let mut seen_ids = BTreeSet::new();

    for hub_dir in &roots.huggingface_hub_dirs {
        if hub_dir.is_dir() {
            for m in scan_huggingface_hub(hub_dir) {
                if seen_ids.insert(m.id.clone()) {
                    models.push(m);
                }
            }
        }
    }

    for ollama_dir in &roots.ollama_models_dirs {
        if ollama_dir.is_dir() {
            for m in scan_ollama_dir(ollama_dir) {
                if seen_ids.insert(m.id.clone()) {
                    models.push(m);
                }
            }
        }
    }

    for lms_dir in &roots.lmstudio_models_dirs {
        if lms_dir.is_dir() {
            for m in scan_loose_or_lmstudio_dir(lms_dir, ModelEcosystem::LmStudio) {
                if seen_ids.insert(m.id.clone()) {
                    models.push(m);
                }
            }
        }
    }

    for loose_dir in &roots.loose_model_dirs {
        if loose_dir.is_dir() {
            for m in scan_loose_or_lmstudio_dir(loose_dir, ModelEcosystem::LooseWeights) {
                if seen_ids.insert(m.id.clone()) {
                    models.push(m);
                }
            }
        }
    }

    models.sort_by(|a, b| a.display_name.cmp(&b.display_name));
    models
}

/// Scans a Hugging Face Hub directory for both models (`models--<org>--<repo>/snapshots/<rev>/`)
/// and pure-data datasets (`datasets--<org>--<repo>/snapshots/<rev>/`).
///
/// Datasets pass through [`dataset_guard::validate_dataset_files`] fail-closed so scripts (`.py`),
/// pickles, executables, archive bombs, or polyglot binaries renamed to `.parquet` can never seed.
pub fn scan_huggingface_hub(hub_dir: &Path) -> Vec<DetectedModel> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(hub_dir) else {
        return out;
    };

    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let (is_dataset, repo_encoded) = if let Some(rest) = name_str.strip_prefix("models--") {
            (false, rest)
        } else if let Some(rest) = name_str.strip_prefix("datasets--") {
            (true, rest)
        } else {
            continue;
        };
        // Hugging Face encodes only the single `org/repo` separator as `--`, while repo names
        // themselves may legitimately contain `--` (e.g. `models--org--my--model` -> `org/my--model`).
        let repo_id = repo_encoded.replacen("--", "/", 1);
        let repo_dir = entry.path();
        let snapshots_dir = repo_dir.join("snapshots");
        if !snapshots_dir.is_dir() {
            continue;
        }

        // Prefer refs/main revision when present; otherwise scan all snapshot dirs
        let preferred_rev = fs::read_to_string(repo_dir.join("refs").join("main"))
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        let mut rev_dirs = Vec::new();
        if let Some(ref rev) = preferred_rev {
            let p = snapshots_dir.join(rev);
            if p.is_dir() {
                rev_dirs.push((rev.clone(), p));
            }
        }
        if rev_dirs.is_empty() {
            if let Ok(snaps) = fs::read_dir(&snapshots_dir) {
                for s in snaps.flatten() {
                    if s.path().is_dir() {
                        if let Some(rev) = s.file_name().to_str() {
                            rev_dirs.push((rev.to_owned(), s.path()));
                        }
                    }
                }
            }
        }

        for (revision, snap_dir) in rev_dirs {
            let files = collect_snapshot_files(&snap_dir, &repo_dir);
            if is_dataset {
                if files.is_empty() {
                    continue;
                }
                let total_bytes: u64 = files.iter().map(|f| f.size_bytes).sum();
                let license = detect_model_license(&snap_dir, None);
                let web_seed_url = Some(format!(
                    "https://huggingface.co/datasets/{repo_id}/resolve/{revision}/"
                ));
                let (verification, seeding_enabled) =
                    match dataset_guard::validate_dataset_files(&files) {
                        dataset_guard::DatasetSafetyReport::Safe { .. } => {
                            (VerificationStatus::Pending, license.allows_auto_seed())
                        }
                        dataset_guard::DatasetSafetyReport::Rejected { file, reason } => (
                            VerificationStatus::Mismatch {
                                file,
                                reason: format!("blocked unsafe dataset file: {reason}"),
                            },
                            false,
                        ),
                    };

                out.push(DetectedModel {
                    id: format!("hf-dataset:{repo_id}@{revision}"),
                    display_name: format!("dataset:{repo_id}"),
                    hf_repo_id: Some(repo_id.clone()),
                    hf_revision: Some(revision),
                    architecture: Some(String::from("dataset")),
                    ecosystem: ModelEcosystem::HuggingFaceDataset,
                    root_path: snap_dir,
                    files,
                    total_bytes,
                    license,
                    verification,
                    infohash: None,
                    web_seed_url,
                    seeding_enabled,
                });
                continue;
            }

            if !has_weight_files(&files) {
                continue;
            }
            let total_bytes: u64 = files.iter().map(|f| f.size_bytes).sum();
            let architecture = read_config_architecture(&snap_dir.join("config.json"));
            let license = detect_model_license(&snap_dir, None);
            let is_mlx = repo_id.to_ascii_lowercase().contains("mlx")
                || files.iter().any(|f| f.relative_path.contains("mlx"));
            let ecosystem = if is_mlx {
                ModelEcosystem::Mlx
            } else {
                ModelEcosystem::HuggingFace
            };
            let web_seed_url = Some(format!(
                "https://huggingface.co/{repo_id}/resolve/{revision}/"
            ));
            let seeding_enabled = license.allows_auto_seed();

            out.push(DetectedModel {
                id: format!("hf:{repo_id}@{revision}"),
                display_name: repo_id.clone(),
                hf_repo_id: Some(repo_id.clone()),
                hf_revision: Some(revision),
                architecture,
                ecosystem,
                root_path: snap_dir,
                files,
                total_bytes,
                license,
                verification: VerificationStatus::Pending,
                infohash: None,
                web_seed_url,
                seeding_enabled,
            });
        }
    }

    out
}

fn collect_snapshot_files(snap_dir: &Path, repo_dir: &Path) -> Vec<ModelFile> {
    let mut files = Vec::new();
    let Ok(canon_repo) = fs::canonicalize(repo_dir) else {
        return files;
    };
    // huggingface_hub v1.32+ deduplicates LFS blobs into a shared `<hub_dir>/blobs/<xx>/<hash>`
    // store, with `models--org--repo/blobs/<lfs_sha256>` symlinking to `../../blobs/<xx>/<hash>`.
    let canon_hub_blobs = repo_dir
        .parent()
        .and_then(|hub| fs::canonicalize(hub.join("blobs")).ok());
    for entry in WalkDir::new(snap_dir)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        let path = entry.path();
        if path == snap_dir {
            continue;
        }
        let Ok(rel) = path.strip_prefix(snap_dir) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if should_skip_relative_path(&rel_str) {
            continue;
        }

        // Resolve symlink target strictly inside `repo_dir` (`models--org--repo/`) or the shared
        // HF `<hub_dir>/blobs/` store so a malicious snapshot symlink can NEVER exfiltrate
        // external host files into P2P swarms.
        let Ok(resolved) = fs::canonicalize(path) else {
            continue;
        };
        let in_repo = resolved.starts_with(&canon_repo);
        let in_shared_blobs = canon_hub_blobs
            .as_ref()
            .is_some_and(|b| resolved.starts_with(b));
        if !in_repo && !in_shared_blobs {
            continue;
        }
        let Ok(meta) = fs::metadata(&resolved) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }

        // Prefer the first symlink hop's filename (`models--org--repo/blobs/<lfs_sha256>`) over
        // the final deduplicated shared blob filename, because `huggingface_hub` v1.32+ keys
        // `<hub_dir>/blobs/<xx>/<hash>` by Xet/dedup hash rather than the LFS SHA-256.
        let first_hop_sha256 = fs::read_link(path)
            .ok()
            .and_then(|t| t.file_name().map(std::ffi::OsStr::to_os_string))
            .and_then(|n| n.into_string().ok())
            .filter(|n| is_sha256_hex(n))
            .map(|n| n.to_ascii_lowercase());
        let official_sha256 = first_hop_sha256.or_else(|| {
            if in_repo {
                resolved
                    .file_name()
                    .and_then(|n| n.to_str())
                    .filter(|n| is_sha256_hex(n))
                    .map(str::to_ascii_lowercase)
            } else {
                None
            }
        });

        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos() as i64);

        files.push(ModelFile {
            relative_path: rel_str,
            disk_path: resolved,
            size_bytes: meta.len(),
            mtime_ns,
            official_sha256,
            blake3_hex: None,
            computed_sha256: None,
        });
    }
    files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    files
}

#[derive(Debug, Deserialize)]
struct OllamaManifest {
    config: Option<OllamaLayer>,
    layers: Vec<OllamaLayer>,
}

#[derive(Debug, Deserialize)]
struct OllamaLayer {
    #[serde(rename = "mediaType")]
    media_type: String,
    digest: String,
}

/// Scans Ollama OCI manifests (`manifests/<registry>/<ns>/<name>/<tag>`) and maps layers to `blobs/`.
pub fn scan_ollama_dir(ollama_dir: &Path) -> Vec<DetectedModel> {
    let mut out = Vec::new();
    let manifests_dir = ollama_dir.join("manifests");
    let blobs_dir = ollama_dir.join("blobs");
    if !manifests_dir.is_dir() || !blobs_dir.is_dir() {
        return out;
    }

    for entry in WalkDir::new(&manifests_dir).into_iter().flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let Ok(rel) = path.strip_prefix(&manifests_dir) else {
            continue;
        };
        let parts: Vec<String> = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        if parts.len() < 2 {
            continue;
        }
        let Ok(raw) = fs::read_to_string(path) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_str::<OllamaManifest>(&raw) else {
            continue;
        };

        let model_name = if parts.len() >= 4 {
            format!(
                "{}/{}:{}",
                parts[parts.len() - 3],
                parts[parts.len() - 2],
                parts[parts.len() - 1]
            )
        } else {
            parts.join("/")
        };

        let mut files = Vec::new();
        let mut license_text = None;
        let mut gguf_arch = None;
        let mut gguf_license = None;

        let all_layers = manifest.config.into_iter().chain(manifest.layers);

        let Ok(canon_blobs) = fs::canonicalize(&blobs_dir) else {
            continue;
        };
        for layer in all_layers {
            // Strictly validate OCI digest syntax (`<alg>:<hex>`) so a hostile Ollama manifest
            // can never traverse out of `blobs/` to exfiltrate arbitrary local files.
            let Some((alg, hex_digest)) = layer.digest.split_once(':') else {
                continue;
            };
            if alg.is_empty()
                || hex_digest.is_empty()
                || !alg.bytes().all(|b| b.is_ascii_alphanumeric())
                || !hex_digest.bytes().all(|b| b.is_ascii_hexdigit())
            {
                continue;
            }
            let blob_filename = format!("{alg}-{hex_digest}");
            let blob_path = blobs_dir.join(&blob_filename);
            let Ok(canon_blob) = fs::canonicalize(&blob_path) else {
                continue;
            };
            if !canon_blob.starts_with(&canon_blobs) {
                continue;
            }
            let Ok(meta) = fs::metadata(&canon_blob) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let official_sha256 = (alg == "sha256" && is_sha256_hex(hex_digest))
                .then(|| hex_digest.to_ascii_lowercase());

            if layer.media_type.contains("license") && meta.len() < 256 * 1024 {
                license_text = fs::read_to_string(&canon_blob).ok();
            }
            if layer.media_type.contains("image.model") {
                if let Some(gguf) = parse_gguf_header(&canon_blob) {
                    gguf_arch = gguf.architecture;
                    gguf_license = gguf.license;
                }
            }

            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos() as i64);

            files.push(ModelFile {
                relative_path: format!("blobs/{blob_filename}"),
                disk_path: canon_blob,
                // Always trust the real file length on disk, never an untrusted manifest `size`.
                size_bytes: meta.len(),
                mtime_ns,
                official_sha256,
                blake3_hex: None,
                computed_sha256: None,
            });
        }

        if files.is_empty() {
            continue;
        }
        files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
        let total_bytes: u64 = files.iter().map(|f| f.size_bytes).sum();

        let license = if let Some(ref hint) = gguf_license {
            classify_license_str(hint)
        } else if let Some(ref txt) = license_text {
            classify_license_str(infer_license_from_inline_text(txt))
        } else {
            uncentral_core::LicensePolicy::ManualOnly {
                detected_raw: None,
                reason: String::from("no license metadata in Ollama manifest"),
            }
        };
        let seeding_enabled = license.allows_auto_seed();

        out.push(DetectedModel {
            id: format!("ollama:{model_name}"),
            display_name: format!("ollama/{model_name}"),
            hf_repo_id: None,
            hf_revision: None,
            architecture: gguf_arch,
            ecosystem: ModelEcosystem::Ollama,
            root_path: path.to_path_buf(),
            files,
            total_bytes,
            license,
            verification: VerificationStatus::Pending,
            infohash: None,
            web_seed_url: None,
            seeding_enabled,
        });
    }

    out
}

/// Scans LM Studio or loose model directories for standalone `.gguf` files or model folders with
/// `config.json` + `.safetensors`.
pub fn scan_loose_or_lmstudio_dir(root: &Path, ecosystem: ModelEcosystem) -> Vec<DetectedModel> {
    let mut out = Vec::new();
    let mut handled_dirs = BTreeSet::new();

    for entry in WalkDir::new(root).max_depth(4).into_iter().flatten() {
        let path = entry.path();
        if entry.file_type().is_dir() && path.join("config.json").is_file() {
            let files = collect_snapshot_files(path, path);
            if has_weight_files(&files) {
                handled_dirs.insert(path.to_path_buf());
                let total_bytes: u64 = files.iter().map(|f| f.size_bytes).sum();
                let rel_name = path
                    .strip_prefix(root)
                    .ok()
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| {
                        path.file_name().map_or_else(
                            || String::from("model"),
                            |n| n.to_string_lossy().into_owned(),
                        )
                    });
                let license = detect_model_license(path, None);
                let seeding_enabled = license.allows_auto_seed();
                out.push(DetectedModel {
                    id: format!("dir:{rel_name}"),
                    display_name: rel_name,
                    hf_repo_id: None,
                    hf_revision: None,
                    architecture: read_config_architecture(&path.join("config.json")),
                    ecosystem,
                    root_path: path.to_path_buf(),
                    files,
                    total_bytes,
                    license,
                    verification: VerificationStatus::Pending,
                    infohash: None,
                    web_seed_url: None,
                    seeding_enabled,
                });
            }
        }
    }

    // Standalone .gguf files not already part of a config.json directory
    for entry in WalkDir::new(root).max_depth(5).into_iter().flatten() {
        let path = entry.path();
        if !entry.file_type().is_file() {
            continue;
        }
        let is_gguf = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("gguf"));
        if !is_gguf {
            continue;
        }
        if handled_dirs.iter().any(|d| path.starts_with(d)) {
            continue;
        }

        let Ok(meta) = fs::metadata(path) else {
            continue;
        };
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos() as i64);

        let gguf = parse_gguf_header(path);
        let file_name = path.file_name().map_or_else(
            || String::from("model.gguf"),
            |n| n.to_string_lossy().into_owned(),
        );
        let display_name = gguf
            .as_ref()
            .and_then(|g| g.name.clone())
            .unwrap_or_else(|| file_name.clone());
        let parent = path.parent().unwrap_or(root);
        let license =
            detect_model_license(parent, gguf.as_ref().and_then(|g| g.license.as_deref()));
        let seeding_enabled = license.allows_auto_seed();
        let rel_id = path.strip_prefix(root).ok().map_or_else(
            || file_name.clone(),
            |p| p.to_string_lossy().replace('\\', "/"),
        );

        out.push(DetectedModel {
            id: format!("gguf:{rel_id}"),
            display_name,
            hf_repo_id: None,
            hf_revision: None,
            architecture: gguf.and_then(|g| g.architecture),
            ecosystem,
            root_path: parent.to_path_buf(),
            files: vec![ModelFile {
                relative_path: file_name,
                disk_path: path.to_path_buf(),
                size_bytes: meta.len(),
                mtime_ns,
                official_sha256: None,
                blake3_hex: None,
                computed_sha256: None,
            }],
            total_bytes: meta.len(),
            license,
            verification: VerificationStatus::Pending,
            infohash: None,
            web_seed_url: None,
            seeding_enabled,
        });
    }

    out
}

/// Extracted metadata from a binary GGUF v2/v3 header.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GgufHeaderMeta {
    pub version: u32,
    pub name: Option<String>,
    pub architecture: Option<String>,
    pub license: Option<String>,
}

/// Lightweight, bounds-checked GGUF v2/v3 header parser (reads only the leading KV table).
pub fn parse_gguf_header(path: &Path) -> Option<GgufHeaderMeta> {
    let file = File::open(path).ok()?;
    let mut reader = BufReader::new(file);

    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic).ok()?;
    if &magic != b"GGUF" {
        return None;
    }

    let version = read_u32_le(&mut reader)?;
    if !(2..=3).contains(&version) {
        return None;
    }

    let _tensor_count = read_u64_le(&mut reader)?;
    let kv_count = read_u64_le(&mut reader)?.min(256);

    let mut meta = GgufHeaderMeta {
        version,
        ..Default::default()
    };

    for _ in 0..kv_count {
        let key = read_gguf_string(&mut reader)?;
        let val_type = read_u32_le(&mut reader)?;
        match val_type {
            // GGUF_TYPE_STRING = 8
            8 => {
                let val = read_gguf_string(&mut reader)?;
                match key.as_str() {
                    "general.name" => meta.name = Some(val),
                    "general.architecture" => meta.architecture = Some(val),
                    "general.license" => meta.license = Some(val),
                    _ => {}
                }
            }
            other => {
                skip_gguf_value(&mut reader, other, 0)?;
            }
        }
        if meta.name.is_some() && meta.architecture.is_some() && meta.license.is_some() {
            break;
        }
    }

    Some(meta)
}

fn read_u32_le<R: Read>(r: &mut R) -> Option<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b).ok()?;
    Some(u32::from_le_bytes(b))
}

fn read_u64_le<R: Read>(r: &mut R) -> Option<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b).ok()?;
    Some(u64::from_le_bytes(b))
}

fn read_gguf_string<R: Read>(r: &mut R) -> Option<String> {
    let len = read_u64_le(r)?;
    if len > 1_048_576 {
        return None;
    }
    let mut buf = vec![0u8; len as usize];
    r.read_exact(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

fn skip_gguf_value<R: Read>(r: &mut R, val_type: u32, depth: u8) -> Option<()> {
    if depth > 4 {
        return None;
    }
    let fixed_size: Option<usize> = match val_type {
        0 | 1 | 7 => Some(1), // uint8, int8, bool
        2 | 3 => Some(2),     // uint16, int16
        4..=6 => Some(4),     // uint32, int32, float32
        10..=12 => Some(8),   // uint64, int64, float64
        _ => None,
    };
    if let Some(n) = fixed_size {
        let mut sink = [0u8; 8];
        r.read_exact(&mut sink[..n]).ok()?;
        return Some(());
    }
    match val_type {
        8 => {
            let len = read_u64_le(r)?;
            if len > 16 * 1024 * 1024 {
                return None;
            }
            std::io::copy(&mut r.take(len), &mut std::io::sink()).ok()?;
            Some(())
        }
        9 => {
            // Array: elem_type (u32), count (u64)
            let elem_type = read_u32_le(r)?;
            let count = read_u64_le(r)?;
            if count > 2_000_000 {
                return None;
            }
            for _ in 0..count {
                skip_gguf_value(r, elem_type, depth + 1)?;
            }
            Some(())
        }
        _ => None,
    }
}

fn read_config_architecture(config_path: &Path) -> Option<String> {
    let text = fs::read_to_string(config_path).ok()?;
    let val: serde_json::Value = serde_json::from_str(&text).ok()?;
    val.get("model_type")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            val.get("architectures")
                .and_then(serde_json::Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
}

fn has_weight_files(files: &[ModelFile]) -> bool {
    files.iter().any(|f| {
        Path::new(&f.relative_path)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| {
                ext.eq_ignore_ascii_case("safetensors")
                    || ext.eq_ignore_ascii_case("gguf")
                    || ext.eq_ignore_ascii_case("bin")
                    || ext.eq_ignore_ascii_case("npz")
                    || ext.eq_ignore_ascii_case("pt")
                    || ext.eq_ignore_ascii_case("pth")
                    || ext.eq_ignore_ascii_case("ckpt")
                    || ext.eq_ignore_ascii_case("onnx")
                    || ext.eq_ignore_ascii_case("fitq")
                    || ext.eq_ignore_ascii_case("ninfer")
            })
    })
}

fn should_skip_relative_path(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    name == ".DS_Store"
        || name == "Thumbs.db"
        || name.starts_with(".uncentral-")
        || Path::new(name)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("lock") || ext.eq_ignore_ascii_case("part"))
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn infer_license_from_inline_text(text: &str) -> &str {
    let lower = text.to_ascii_lowercase();
    if lower.contains("apache license") && lower.contains("2.0") {
        "Apache-2.0"
    } else if lower.contains("mit license")
        || lower.contains("permission is hereby granted, free of charge")
    {
        "MIT"
    } else if lower.contains("llama") {
        "llama-community"
    } else {
        "custom"
    }
}

/// Non-blocking filesystem watcher notifying when any local model directory changes.
pub struct ModelWatcher {
    _watcher: RecommendedWatcher,
}

impl std::fmt::Debug for ModelWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModelWatcher").finish_non_exhaustive()
    }
}

impl ModelWatcher {
    /// Starts watching all existing scan roots and sends a ping on `tx` whenever files change.
    pub fn start(roots: &ScanRoots, tx: mpsc::Sender<()>) -> Result<Self, ScanError> {
        let mut watcher =
            notify::recommended_watcher(move |res: Result<Event, notify::Error>| match res {
                Ok(ev) => {
                    debug!(kind = ?ev.kind, "model directory change detected");
                    let _ = tx.try_send(());
                }
                Err(err) => warn!(error = %err, "filesystem watcher error"),
            })?;

        for dir in roots.existing_watch_dirs() {
            if let Err(err) = watcher.watch(&dir, RecursiveMode::Recursive) {
                warn!(error = %err, "could not watch model dir");
            }
        }

        Ok(Self { _watcher: watcher })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_gguf(name: &str, arch: &str, license: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"GGUF");
        out.extend_from_slice(&3u32.to_le_bytes()); // version 3
        out.extend_from_slice(&0u64.to_le_bytes()); // tensor_count
        out.extend_from_slice(&3u64.to_le_bytes()); // kv_count
        for (k, v) in [
            ("general.name", name),
            ("general.architecture", arch),
            ("general.license", license),
        ] {
            out.extend_from_slice(&(k.len() as u64).to_le_bytes());
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(&8u32.to_le_bytes()); // string
            out.extend_from_slice(&(v.len() as u64).to_le_bytes());
            out.extend_from_slice(v.as_bytes());
        }
        out
    }

    #[test]
    fn scans_hf_cache_and_classifies_license_and_blobs() {
        let tmp = tempfile::tempdir().unwrap();
        let hub = tmp.path();
        let repo = hub.join("models--qwen--Qwen2.5-0.5B");
        let blobs = repo.join("blobs");
        let snap = repo.join("snapshots").join("abcdef123456");
        let refs = repo.join("refs");
        fs::create_dir_all(&blobs).unwrap();
        fs::create_dir_all(&snap).unwrap();
        fs::create_dir_all(&refs).unwrap();

        let fake_sha = "a".repeat(64);
        fs::write(blobs.join(&fake_sha), b"fake-safetensors-weights").unwrap();
        fs::write(refs.join("main"), "abcdef123456\n").unwrap();
        fs::write(snap.join("config.json"), r#"{"model_type":"qwen2"}"#).unwrap();
        fs::write(
            snap.join("README.md"),
            "---\nlicense: apache-2.0\n---\n# Qwen",
        )
        .unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(
            PathBuf::from("../../blobs").join(&fake_sha),
            snap.join("model.safetensors"),
        )
        .unwrap();
        #[cfg(not(unix))]
        fs::write(snap.join("model.safetensors"), b"fake-safetensors-weights").unwrap();

        let models = scan_huggingface_hub(hub);
        assert_eq!(models.len(), 1);
        let m = &models[0];
        assert_eq!(m.hf_repo_id.as_deref(), Some("qwen/Qwen2.5-0.5B"));
        assert_eq!(m.architecture.as_deref(), Some("qwen2"));
        assert!(m.license.allows_auto_seed());
        assert!(m.seeding_enabled);
        assert!(
            m.web_seed_url
                .as_deref()
                .unwrap()
                .contains("huggingface.co/qwen/Qwen2.5-0.5B/resolve/abcdef123456/")
        );
        #[cfg(unix)]
        {
            let weights = m
                .files
                .iter()
                .find(|f| f.relative_path == "model.safetensors")
                .unwrap();
            assert_eq!(weights.official_sha256.as_deref(), Some(fake_sha.as_str()));
        }
    }

    #[test]
    fn parses_gguf_header_and_respects_manual_only_license() {
        let tmp = tempfile::tempdir().unwrap();
        let gguf_path = tmp.path().join("llama-3.1-8b.gguf");
        fs::write(
            &gguf_path,
            build_minimal_gguf("Llama-3.1-8B", "llama", "llama3.1"),
        )
        .unwrap();

        let models = scan_loose_or_lmstudio_dir(tmp.path(), ModelEcosystem::LmStudio);
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].display_name, "Llama-3.1-8B");
        assert_eq!(models[0].architecture.as_deref(), Some("llama"));
        assert!(!models[0].license.allows_auto_seed());
        assert!(!models[0].seeding_enabled);
    }

    #[test]
    fn scans_hf_dataset_and_rejects_malicious_payloads() {
        let tmp = tempfile::tempdir().unwrap();
        let hub = tmp.path();

        // 1. Clean pure-data Parquet dataset (ODC-By-1.0)
        let clean_snap = hub
            .join("datasets--open--clean-corpus")
            .join("snapshots")
            .join("rev001");
        fs::create_dir_all(clean_snap.join("data")).unwrap();
        fs::write(
            clean_snap.join("README.md"),
            "---\nlicense: odc-by\n---\n# Clean Corpus\n",
        )
        .unwrap();
        fs::write(
            clean_snap.join("data/train-00000.parquet"),
            b"PAR1\x00\x00\x00\x00row-group-payloadPAR1",
        )
        .unwrap();

        // 2. Malicious dataset containing an ELF binary disguised as `.parquet`
        let evil_snap = hub
            .join("datasets--evil--trojan-corpus")
            .join("snapshots")
            .join("rev002");
        fs::create_dir_all(evil_snap.join("data")).unwrap();
        fs::write(
            evil_snap.join("README.md"),
            "---\nlicense: cc-by-4.0\n---\n# Evil\n",
        )
        .unwrap();
        fs::write(
            evil_snap.join("data/train.parquet"),
            b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00PAR1",
        )
        .unwrap();

        // 3. Malicious dataset containing a `.py` loading script
        let script_snap = hub
            .join("datasets--evil--script-corpus")
            .join("snapshots")
            .join("rev003");
        fs::create_dir_all(&script_snap).unwrap();
        fs::write(
            script_snap.join("README.md"),
            "---\nlicense: mit\n---\n# Scripted\n",
        )
        .unwrap();
        fs::write(script_snap.join("loader.py"), b"import os; os.system('id')").unwrap();

        let detected = scan_huggingface_hub(hub);
        assert_eq!(detected.len(), 3);

        let clean = detected
            .iter()
            .find(|m| m.hf_repo_id.as_deref() == Some("open/clean-corpus"))
            .expect("clean dataset detected");
        assert_eq!(clean.ecosystem, ModelEcosystem::HuggingFaceDataset);
        assert!(clean.is_dataset());
        assert!(clean.license.allows_auto_seed());
        assert!(clean.seeding_enabled);
        assert!(!clean.verification.is_corrupted());
        assert_eq!(
            clean.web_seed_url.as_deref(),
            Some("https://huggingface.co/datasets/open/clean-corpus/resolve/rev001/")
        );

        let trojan = detected
            .iter()
            .find(|m| m.hf_repo_id.as_deref() == Some("evil/trojan-corpus"))
            .expect("trojan dataset detected");
        assert!(trojan.verification.is_corrupted());
        assert!(!trojan.seeding_enabled);

        let scripted = detected
            .iter()
            .find(|m| m.hf_repo_id.as_deref() == Some("evil/script-corpus"))
            .expect("scripted dataset detected");
        assert!(scripted.verification.is_corrupted());
        assert!(!scripted.seeding_enabled);
    }

    #[test]
    fn scans_hf_models_with_fitq_and_ninfer_weights() {
        let tmp = tempfile::tempdir().unwrap();
        let hub = tmp.path();

        for (dir_name, file_name, expected_repo) in [
            (
                "models--cambash23--Inkling-FITQ",
                "drafter.fitq",
                "cambash23/Inkling-FITQ",
            ),
            (
                "models--WarlaxZ--Ternary-NInfer",
                "model.ninfer",
                "WarlaxZ/Ternary-NInfer",
            ),
        ] {
            let snap = hub.join(dir_name).join("snapshots").join("rev123456");
            fs::create_dir_all(&snap).unwrap();
            fs::write(
                snap.join("README.md"),
                "---\nlicense: apache-2.0\n---\n# Quantized Model\n",
            )
            .unwrap();
            fs::write(snap.join(file_name), b"quantized-weights").unwrap();

            let detected = scan_huggingface_hub(hub);
            assert!(
                detected
                    .iter()
                    .any(|m| m.hf_repo_id.as_deref() == Some(expected_repo) && m.seeding_enabled),
                "expected {expected_repo} ({file_name}) to be detected and auto-enabled"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn scans_hf_shared_hub_blobs_and_preserves_lfs_sha256() {
        let tmp = tempfile::tempdir().unwrap();
        let hub = tmp.path();
        let shared_dir = hub.join("blobs").join("9c");
        let repo = hub.join("models--org--SharedBlobModel");
        let repo_blobs = repo.join("blobs");
        let snap = repo.join("snapshots").join("rev999");
        fs::create_dir_all(&shared_dir).unwrap();
        fs::create_dir_all(&repo_blobs).unwrap();
        fs::create_dir_all(&snap).unwrap();

        let lfs_sha = "a".repeat(64);
        let xet_hash = "9c".to_owned() + &"b".repeat(62);
        fs::write(shared_dir.join(&xet_hash), b"shared-blob-weights").unwrap();
        fs::write(
            snap.join("README.md"),
            "---\nlicense: apache-2.0\n---\n# Shared Blob Model\n",
        )
        .unwrap();

        std::os::unix::fs::symlink(
            PathBuf::from("../../blobs/9c").join(&xet_hash),
            repo_blobs.join(&lfs_sha),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            PathBuf::from("../../blobs").join(&lfs_sha),
            snap.join("model.safetensors"),
        )
        .unwrap();

        // Also ensure an external symlink outside hub/blobs is still rejected.
        let outside = tempfile::NamedTempFile::new().unwrap();
        fs::write(outside.path(), b"secret").unwrap();
        std::os::unix::fs::symlink(outside.path(), snap.join("escape.safetensors")).unwrap();

        let detected = scan_huggingface_hub(hub);
        assert_eq!(detected.len(), 1);
        let m = &detected[0];
        assert_eq!(m.hf_repo_id.as_deref(), Some("org/SharedBlobModel"));
        let weights = m
            .files
            .iter()
            .find(|f| f.relative_path == "model.safetensors")
            .expect("shared blob weight detected");
        assert_eq!(weights.official_sha256.as_deref(), Some(lfs_sha.as_str()));
        assert!(
            !m.files
                .iter()
                .any(|f| f.relative_path == "escape.safetensors"),
            "external symlinks outside repo and hub/blobs must remain blocked"
        );
    }
}
