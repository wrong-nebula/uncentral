//! Adaptive BLAKE3 hashing, official Hugging Face SHA-256 verification, and deterministic
//! hybrid BitTorrent v2/v1 (BEP-52) torrent synthesis with BEP-19 web seeds.

pub mod bencode;

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use bencode::{BencodeError, BencodeValue};
use rayon::prelude::*;
use serde::Deserialize;
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use thiserror::Error;
use tracing::{debug, warn};
use uncentral_core::{
    DetectedModel, HybridInfoHash, InfoHashV1, InfoHashV2, ModelEcosystem, ModelFile, NetworkMode,
    VerificationStatus,
};
use uncentral_storage::{CachedFileHash, CachedTorrentRecord, EncryptedStore};

/// BEP-52 fixed Merkle leaf block size (16 KiB).
pub const BEP52_BLOCK_SIZE: usize = 16 * 1024;
const HDD_CHUNK_SIZE: usize = 4 * 1024 * 1024;

/// Storage hardware profile used to choose BLAKE3 parallelism safely.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashConcurrency {
    /// NVMe / SSD: parallel file hashing + SIMD BLAKE3.
    HighParallel,
    /// Rotational HDD: single-threaded sequential streaming to prevent seek thrashing.
    SequentialHdd,
}

/// Hashing and torrent-synthesis errors.
#[derive(Debug, Error)]
pub enum HasherError {
    #[error("io error on {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("bencode error: {0}")]
    Bencode(#[from] BencodeError),
    #[error("storage error: {0}")]
    Storage(#[from] uncentral_storage::StorageError),
    #[error("model has no files to build a torrent")]
    EmptyModel,
    #[error("network error querying Hugging Face hashes: {0}")]
    Http(#[from] reqwest::Error),
}

struct FileHashResult {
    blake3_hex: String,
    sha256_hex: Option<String>,
}

struct HybridFileHashes {
    v1_pieces: Vec<u8>,
    v2_root: Option<[u8; 32]>,
    v2_layer: Vec<u8>,
}

/// Torrent layout & piece-sizing profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TorrentProfile {
    /// Byte-for-byte compatible with Pirate Face (`pirateface.co` / `pirateface` v0.2.44):
    /// dynamic ~2000-piece ladder (`256 KiB`..`64 MiB`), BEP-47 `.pad/<n>-<len>` padding on
    /// every non-aligned file in multi-file swarms, component-wise bytewise path sort, and
    /// hidden/temp file exclusion.
    PirateFaceCompat,
    /// High-throughput Uncentral layout for non-PirateFace torrents (Ollama, MLX, LM Studio,
    /// loose weights, or explicit `--fast`): coarse `1–32 MiB` pieces for up to 8× smaller
    /// `.torrent` metadata, faster magnet `ut_metadata`, and deeper LAN/fiber pipeline fill.
    UncentralFast,
}

impl TorrentProfile {
    /// Selects the optimal default profile: `PirateFaceCompat` for Hugging Face repositories so
    /// Uncentral joins existing Pirate Face swarms automatically, and `UncentralFast` for local
    /// non-HF ecosystems (Ollama, MLX, LM Studio, loose GGUF/safetensors).
    pub const fn default_for_model(model: &DetectedModel) -> Self {
        if matches!(model.ecosystem, ModelEcosystem::HuggingFace)
            || (model.hf_repo_id.is_some()
                && !matches!(model.ecosystem, ModelEcosystem::HuggingFaceDataset))
        {
            Self::PirateFaceCompat
        } else {
            Self::UncentralFast
        }
    }

    /// Canonical identifier used in cache keys and CLI/MCP receipts.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PirateFaceCompat => "pirateface-compat",
            Self::UncentralFast => "uncentral-fast",
        }
    }
}

/// Output of deterministic hybrid BitTorrent v2/v1 torrent synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynthesizedTorrent {
    pub infohash: HybridInfoHash,
    pub piece_length: u64,
    pub profile: TorrentProfile,
    pub torrent_bytes: Vec<u8>,
    pub magnet_uri: String,
}

/// Pirate Face (`pirateface` v0.2.44 `hybrid.py`) exact piece-length ladder:
/// targets ~2,000 pieces from `256 KiB` up to `64 MiB` (expanding to `128–256 MiB` past 3.8 TB).
pub const fn pirateface_piece_length(total_bytes: u64) -> u64 {
    const MIN_EXP: u32 = 18; // 256 KiB
    const MAX_EXP: u32 = 26; // 64 MiB
    const TARGET_PIECES: u64 = 2_000;
    const MAX_PIECES: u64 = 57_000;

    let mut exp = MIN_EXP;
    while exp < MAX_EXP && total_bytes > TARGET_PIECES.saturating_mul(1u64 << exp) {
        exp += 1;
    }
    while total_bytes > MAX_PIECES.saturating_mul(1u64 << exp) && exp < MAX_EXP + 2 {
        exp += 1;
    }
    1u64 << exp
}

/// Coarse high-throughput piece-length ladder for non-PirateFace (`UncentralFast`) torrents.
/// Produces 4–8× fewer pieces on multi-GB models for smaller metadata and faster streaming.
pub const fn fast_piece_length(total_bytes: u64) -> u64 {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;

    if total_bytes < 256 * MIB {
        MIB
    } else if total_bytes < 4 * GIB {
        4 * MIB
    } else if total_bytes < 16 * GIB {
        8 * MIB
    } else if total_bytes < 64 * GIB {
        16 * MIB
    } else {
        32 * MIB
    }
}

/// Chooses the deterministic piece length for the requested [`TorrentProfile`].
pub const fn piece_length_for_profile(total_bytes: u64, profile: TorrentProfile) -> u64 {
    match profile {
        TorrentProfile::PirateFaceCompat => pirateface_piece_length(total_bytes),
        TorrentProfile::UncentralFast => fast_piece_length(total_bytes),
    }
}

/// Backwards-compatible default piece-length selector (uses Pirate Face compatible ladder).
pub const fn deterministic_piece_length(total_bytes: u64) -> u64 {
    pirateface_piece_length(total_bytes)
}

/// Returns true when a relative file path must be excluded from torrent synthesis
/// (matches Pirate Face `SKIP` + top-level `.pad` guard so rebuilds stay identical).
pub fn should_skip_torrent_path(relative_path: &str) -> bool {
    let mut parts = relative_path.split('/');
    let Some(first) = parts.next() else {
        return true;
    };
    if first == ".pad" {
        return true;
    }
    for part in std::iter::once(first).chain(parts) {
        if part.is_empty() || part.starts_with('.') || part == "__pycache__" || part == "id_rsa" {
            return true;
        }
    }
    Path::new(relative_path).extension().is_some_and(|ext| {
        ext.eq_ignore_ascii_case("pem")
            || ext.eq_ignore_ascii_case("key")
            || ext.eq_ignore_ascii_case("incomplete")
            || ext.eq_ignore_ascii_case("lock")
            || ext.eq_ignore_ascii_case("part")
    })
}

/// Hashes all changed files in `model` incrementally (updating `store` cache) and verifies
/// every file with an expected official SHA-256 digest.
pub fn hash_and_verify_model(
    model: &mut DetectedModel,
    store: Option<&EncryptedStore>,
    concurrency: HashConcurrency,
) -> Result<(), HasherError> {
    // Preserve fail-closed safety rejections (e.g., unsafe dataset script/malware detection).
    if model.verification.is_corrupted() {
        model.seeding_enabled = false;
        return Ok(());
    }

    // 1. Reuse cached hashes for unchanged (path, size, mtime_ns)
    let mut indices_to_hash = Vec::new();
    for (idx, file) in model.files.iter_mut().enumerate() {
        let key = file.disk_path.to_string_lossy();
        if let Some(st) = store {
            if let Ok(Some(cached)) = st.get_cached_file_hash(&key, file.size_bytes, file.mtime_ns)
            {
                let needs_sha256 = file.official_sha256.is_some() && cached.sha256_hex.is_none();
                if !needs_sha256 {
                    file.blake3_hex = Some(cached.blake3_hex);
                    file.computed_sha256 = cached.sha256_hex;
                    continue;
                }
            }
        }
        indices_to_hash.push(idx);
    }

    // 2. Hash remaining files adaptively (parallel on SSD/NVMe, sequential on HDD)
    let results: Vec<(usize, Result<FileHashResult, HasherError>)> = match concurrency {
        HashConcurrency::HighParallel => indices_to_hash
            .par_iter()
            .map(|&idx| {
                let file = &model.files[idx];
                let need_sha256 = file.official_sha256.is_some();
                (idx, hash_single_file(&file.disk_path, need_sha256, true))
            })
            .collect(),
        HashConcurrency::SequentialHdd => indices_to_hash
            .iter()
            .map(|&idx| {
                let file = &model.files[idx];
                let need_sha256 = file.official_sha256.is_some();
                (idx, hash_single_file(&file.disk_path, need_sha256, false))
            })
            .collect(),
    };

    for (idx, res) in results {
        let FileHashResult {
            blake3_hex: b3,
            sha256_hex: sha,
        } = res?;
        let file = &mut model.files[idx];
        file.blake3_hex = Some(b3.clone());
        file.computed_sha256.clone_from(&sha);

        if let Some(st) = store {
            let entry = CachedFileHash {
                path: file.disk_path.to_string_lossy().into_owned(),
                size_bytes: file.size_bytes,
                mtime_ns: file.mtime_ns,
                blake3_hex: b3,
                sha256_hex: sha,
            };
            st.upsert_file_hash(&entry)?;
        }
    }

    // 3. Evaluate verification status against official SHA-256 digests
    let mut official_verified = 0usize;
    for file in &model.files {
        if let Some(ref expected) = file.official_sha256 {
            let actual = file.computed_sha256.as_deref().unwrap_or_default();
            if !actual.eq_ignore_ascii_case(expected) {
                model.verification = VerificationStatus::Mismatch {
                    file: file.relative_path.clone(),
                    reason: format!("expected SHA-256 {expected}, got {actual}"),
                };
                model.seeding_enabled = false;
                return Ok(());
            }
            official_verified += 1;
        }
    }

    if official_verified > 0 {
        model.verification = VerificationStatus::VerifiedOfficial {
            verified_files: official_verified,
        };
    } else {
        model.verification = VerificationStatus::HashedLocalOnly {
            hashed_files: model.files.len(),
        };
    }
    Ok(())
}

fn hash_single_file(
    path: &Path,
    compute_sha256: bool,
    parallel_blake3: bool,
) -> Result<FileHashResult, HasherError> {
    let file = File::open(path).map_err(|source| HasherError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let mut reader = BufReader::with_capacity(HDD_CHUNK_SIZE, file);
    let mut buf = vec![0u8; HDD_CHUNK_SIZE];
    let mut b3 = blake3::Hasher::new();
    let mut sha = compute_sha256.then(Sha256::new);

    loop {
        let n = reader.read(&mut buf).map_err(|source| HasherError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if n == 0 {
            break;
        }
        if parallel_blake3 {
            b3.update_rayon(&buf[..n]);
        } else {
            b3.update(&buf[..n]);
        }
        if let Some(ref mut s) = sha {
            s.update(&buf[..n]);
        }
    }

    Ok(FileHashResult {
        blake3_hex: b3.finalize().to_hex().to_string(),
        sha256_hex: sha.map(|s| hex::encode(s.finalize())),
    })
}

#[derive(Debug, Deserialize)]
struct HfTreeEntry {
    path: String,
    #[serde(default)]
    lfs: Option<HfLfsPointer>,
}

#[derive(Debug, Deserialize)]
struct HfLfsPointer {
    oid: String,
}

/// Fetches official Hugging Face LFS SHA-256 digests for a model `repo_id@revision`.
/// Fails CLOSED in Stealth mode if no valid `socks5h://` proxy is configured (never leaks direct
/// clearnet HTTPS or local ISP DNS queries). Returns an empty map gracefully when offline.
pub async fn fetch_hf_official_sha256_map(
    repo_id: &str,
    revision: &str,
    network_mode: &NetworkMode,
) -> HashMap<String, String> {
    fetch_hf_official_sha256_map_for_kind(repo_id, revision, false, network_mode).await
}

/// Fetches official Hugging Face LFS SHA-256 digests for either a model (`is_dataset = false`)
/// or dataset (`is_dataset = true`). Fails CLOSED in Stealth mode.
pub async fn fetch_hf_official_sha256_map_for_kind(
    repo_id: &str,
    revision: &str,
    is_dataset: bool,
    network_mode: &NetworkMode,
) -> HashMap<String, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .referer(false)
        .user_agent(if network_mode.is_stealth() {
            "Mozilla/5.0"
        } else {
            "uncentral/0.1"
        });

    match network_mode.stealth_socks5h_proxy() {
        Ok(Some(proxy_url)) => {
            builder = builder.no_proxy();
            let Ok(proxy) = reqwest::Proxy::all(&proxy_url) else {
                warn!("Stealth mode: invalid SOCKS5 proxy URL; failing closed on HF hash lookup");
                return HashMap::new();
            };
            builder = builder.proxy(proxy);
        }
        Ok(None) => {}
        Err(reason) => {
            debug!(
                reason,
                "Stealth mode fail-closed: skipping direct HF hash lookup"
            );
            return HashMap::new();
        }
    }

    let Ok(client) = builder.build() else {
        return HashMap::new();
    };

    let kind_segment = if is_dataset { "datasets" } else { "models" };
    let url = format!(
        "https://huggingface.co/api/{kind_segment}/{repo_id}/tree/{revision}?recursive=true"
    );
    let resp = match client.get(&url).send().await {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            debug!(status = %r.status(), %url, "HF tree API returned non-200; skipping remote hash lookup");
            return HashMap::new();
        }
        Err(err) => {
            debug!(error = %err, "offline or unreachable HF API; skipping remote hash lookup");
            return HashMap::new();
        }
    };

    let entries: Vec<HfTreeEntry> = match resp.json().await {
        Ok(e) => e,
        Err(err) => {
            warn!(error = %err, "failed to parse HF tree response");
            return HashMap::new();
        }
    };

    let mut map = HashMap::new();
    for entry in entries {
        if let Some(lfs) = entry.lfs {
            if lfs.oid.len() == 64 {
                map.insert(entry.path, lfs.oid.to_ascii_lowercase());
            }
        }
    }
    map
}

/// Populates `official_sha256` on a model's files from a fetched HF map when not already set.
pub fn apply_official_sha256_map<S: std::hash::BuildHasher>(
    model: &mut DetectedModel,
    map: &HashMap<String, String, S>,
) {
    for file in &mut model.files {
        if file.official_sha256.is_none() {
            if let Some(oid) = map.get(&file.relative_path) {
                file.official_sha256 = Some(oid.clone());
            }
        }
    }
}

/// Computes a stable BLAKE3 content fingerprint for a model's file list (for torrent caching).
pub fn model_content_fingerprint(model: &DetectedModel) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(model.display_name.as_bytes());
    for f in &model.files {
        hasher.update(f.relative_path.as_bytes());
        hasher.update(&f.size_bytes.to_le_bytes());
        hasher.update(&f.mtime_ns.to_le_bytes());
        if let Some(ref b3) = f.blake3_hex {
            hasher.update(b3.as_bytes());
        }
    }
    hasher.finalize().to_hex().to_string()
}

/// Synthesizes (or retrieves from cache) a deterministic **BEP-52 Hybrid BitTorrent v2 + v1**
/// `.torrent` file using the recommended default profile (`PirateFaceCompat` for Hugging Face
/// models, `UncentralFast` for non-HF local caches) with multi-core parallel hashing.
pub fn synthesize_hybrid_torrent(
    model: &DetectedModel,
    store: Option<&EncryptedStore>,
) -> Result<SynthesizedTorrent, HasherError> {
    synthesize_hybrid_torrent_with_options(
        model,
        store,
        TorrentProfile::default_for_model(model),
        HashConcurrency::HighParallel,
    )
}

/// Synthesizes (or retrieves from cache) a deterministic **BEP-52 Hybrid BitTorrent v2 + v1**
/// `.torrent` file with explicit [`TorrentProfile`] and [`HashConcurrency`] control.
pub fn synthesize_hybrid_torrent_with_options(
    model: &DetectedModel,
    store: Option<&EncryptedStore>,
    profile: TorrentProfile,
    concurrency: HashConcurrency,
) -> Result<SynthesizedTorrent, HasherError> {
    let mut sorted_files: Vec<ModelFile> = model
        .files
        .iter()
        .filter(|f| !should_skip_torrent_path(&f.relative_path))
        .cloned()
        .collect();
    if sorted_files.is_empty() {
        return Err(HasherError::EmptyModel);
    }

    // Component-wise bytewise sort (matches BEP-52 / libtorrent / Pirate Face `torrent_order`).
    sorted_files.sort_by(|a, b| {
        a.relative_path
            .split('/')
            .map(str::as_bytes)
            .cmp(b.relative_path.split('/').map(str::as_bytes))
    });

    let total_bytes: u64 = sorted_files.iter().map(|f| f.size_bytes).sum();
    let piece_length = piece_length_for_profile(total_bytes, profile);
    let fingerprint = format!("{}:{}", profile.as_str(), model_content_fingerprint(model));
    let cache_id = format!("{}@{}", model.id, profile.as_str());

    if let Some(st) = store
        && let Ok(Some(cached)) = st.get_cached_torrent(&cache_id, &fingerprint)
        && let Ok(parsed) = parse_torrent_infohashes(&cached.torrent_bytes)
    {
        let magnet_uri =
            build_magnet_uri(parsed, &model.display_name, model.web_seed_url.as_deref());
        return Ok(SynthesizedTorrent {
            infohash: parsed,
            piece_length,
            profile,
            torrent_bytes: cached.torrent_bytes,
            magnet_uri,
        });
    }

    let padded = sorted_files.len() > 1;
    let blocks_per_piece = (piece_length as usize) / BEP52_BLOCK_SIZE;
    let piece_pad = bep52_zero_subtree_root(blocks_per_piece);

    // Parallel multi-file hashing on NVMe/SSD (`HighParallel`), sequential streaming on HDD.
    // Because BEP-47 padding aligns every file to a piece boundary, each file's v1 & v2 hashes
    // are 100% independent and can execute concurrently across CPU cores.
    let hashed_files: Vec<HybridFileHashes> = match concurrency {
        HashConcurrency::HighParallel => sorted_files
            .par_iter()
            .map(|file| hash_file_for_hybrid_torrent(file, piece_length, padded, piece_pad))
            .collect::<Result<Vec<_>, _>>()?,
        HashConcurrency::SequentialHdd => sorted_files
            .iter()
            .map(|file| hash_file_for_hybrid_torrent(file, piece_length, padded, piece_pad))
            .collect::<Result<Vec<_>, _>>()?,
    };

    let mut v1_files_list: Vec<BencodeValue> = Vec::with_capacity(sorted_files.len() * 2);
    let mut v1_pieces_concat: Vec<u8> = Vec::new();
    let mut v2_file_tree: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    let mut piece_layers: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    let mut pad_index: usize = 0;

    for (file, hashed) in sorted_files.iter().zip(hashed_files) {
        v1_pieces_concat.extend_from_slice(&hashed.v1_pieces);

        // v1 file entry
        let path_parts: Vec<BencodeValue> = file
            .relative_path
            .split('/')
            .map(BencodeValue::str)
            .collect();
        let mut fdict = BTreeMap::new();
        fdict.insert(
            b"length".to_vec(),
            BencodeValue::Int(file.size_bytes as i64),
        );
        fdict.insert(b"path".to_vec(), BencodeValue::List(path_parts));
        v1_files_list.push(BencodeValue::Dict(fdict));

        // BEP-47 / Pirate Face hybrid padding: pad every non-aligned file (including the final
        // file) in multi-file torrents using Transmission-safe unique names `.pad/<n>-<len>`.
        let rem = file.size_bytes % piece_length;
        if padded && rem != 0 {
            let pad_len = piece_length - rem;
            pad_index += 1;
            let mut pad_dict = BTreeMap::new();
            pad_dict.insert(b"attr".to_vec(), BencodeValue::str("p"));
            pad_dict.insert(b"length".to_vec(), BencodeValue::Int(pad_len as i64));
            pad_dict.insert(
                b"path".to_vec(),
                BencodeValue::List(vec![
                    BencodeValue::str(".pad"),
                    BencodeValue::str(format!("{pad_index}-{pad_len}")),
                ]),
            );
            v1_files_list.push(BencodeValue::Dict(pad_dict));
        }

        // v2 file tree insertion
        insert_v2_file_tree_entry(
            &mut v2_file_tree,
            &file.relative_path,
            file.size_bytes,
            hashed.v2_root,
        );

        // BEP-52: include piece layer only for files strictly larger than piece_length
        if file.size_bytes > piece_length
            && let Some(root) = hashed.v2_root
        {
            piece_layers.insert(root.to_vec(), BencodeValue::Bytes(hashed.v2_layer));
        }
    }

    let mut info = BTreeMap::new();
    info.insert(b"file tree".to_vec(), BencodeValue::Dict(v2_file_tree));
    info.insert(b"files".to_vec(), BencodeValue::List(v1_files_list));
    info.insert(b"meta version".to_vec(), BencodeValue::Int(2));
    info.insert(
        b"name".to_vec(),
        BencodeValue::str(canonical_torrent_name(model)),
    );
    info.insert(
        b"piece length".to_vec(),
        BencodeValue::Int(piece_length as i64),
    );
    info.insert(b"pieces".to_vec(), BencodeValue::Bytes(v1_pieces_concat));

    let info_val = BencodeValue::Dict(info);
    let info_encoded = info_val.encode();

    let v1_bytes: [u8; 20] = Sha1::digest(&info_encoded).into();
    let v2_bytes: [u8; 32] = Sha256::digest(&info_encoded).into();
    let infohash = HybridInfoHash::hybrid(
        InfoHashV1::from_bytes(v1_bytes),
        InfoHashV2::from_bytes(v2_bytes),
    );

    let mut root = BTreeMap::new();
    root.insert(b"info".to_vec(), info_val);
    root.insert(b"piece layers".to_vec(), BencodeValue::Dict(piece_layers));
    // BEP-19 Web Seed outside `info` so it never alters the infohash
    if let Some(ref ws) = model.web_seed_url {
        root.insert(
            b"url-list".to_vec(),
            BencodeValue::List(vec![BencodeValue::str(ws)]),
        );
    }

    let torrent_bytes = BencodeValue::Dict(root).encode();

    if let Some(st) = store {
        let rec = CachedTorrentRecord {
            model_id: cache_id,
            content_fingerprint: fingerprint,
            infohash_v1: infohash.v1.map(|h| h.to_hex()),
            infohash_v2: infohash.v2.map(|h| h.to_hex()),
            torrent_bytes: torrent_bytes.clone(),
        };
        st.upsert_cached_torrent(&rec)?;
    }

    let magnet_uri = build_magnet_uri(infohash, &model.display_name, model.web_seed_url.as_deref());
    Ok(SynthesizedTorrent {
        infohash,
        piece_length,
        profile,
        torrent_bytes,
        magnet_uri,
    })
}

/// Extracts the exact canonical bencoded `info` dictionary bytes from a `.torrent` file
/// for BEP-9 `ut_metadata` serving and cryptographic infohash verification.
pub fn extract_raw_info_bytes(torrent_bytes: &[u8]) -> Option<Vec<u8>> {
    let root = BencodeValue::decode(torrent_bytes).ok()?;
    let info = root.as_dict()?.get(b"info".as_slice())?;
    Some(info.encode())
}

/// Parses both v1 and v2 infohashes directly from raw `.torrent` bytes.
pub fn parse_torrent_infohashes(torrent_bytes: &[u8]) -> Result<HybridInfoHash, HasherError> {
    let root = BencodeValue::decode(torrent_bytes)?;
    let dict = root
        .as_dict()
        .ok_or(HasherError::Bencode(BencodeError::InvalidSyntax(0)))?;
    let info = dict
        .get(b"info".as_slice())
        .ok_or(HasherError::Bencode(BencodeError::InvalidSyntax(0)))?;
    let info_dict = info
        .as_dict()
        .ok_or(HasherError::Bencode(BencodeError::InvalidSyntax(0)))?;
    let encoded_info = info.encode();

    let has_v1 = info_dict.contains_key(b"pieces".as_slice());
    let has_v2 = info_dict
        .get(b"meta version".as_slice())
        .and_then(BencodeValue::as_int)
        == Some(2);

    let v1 = has_v1.then(|| InfoHashV1::from_bytes(Sha1::digest(&encoded_info).into()));
    let v2 = has_v2.then(|| InfoHashV2::from_bytes(Sha256::digest(&encoded_info).into()));
    Ok(HybridInfoHash { v1, v2 })
}

/// Pirate Face / existing-torrent interop helper: verifies whether a remote `.torrent` file's
/// piece length & file layout match our local model files so we can join the existing swarm
/// instead of creating a duplicate infohash.
pub fn matches_existing_torrent(model: &DetectedModel, remote_torrent_bytes: &[u8]) -> bool {
    let Ok(root) = BencodeValue::decode(remote_torrent_bytes) else {
        return false;
    };
    let Some(info) = root
        .as_dict()
        .and_then(|d| d.get(b"info".as_slice()))
        .and_then(BencodeValue::as_dict)
    else {
        return false;
    };
    let Some(piece_length) = info
        .get(b"piece length".as_slice())
        .and_then(BencodeValue::as_int)
    else {
        return false;
    };
    if piece_length <= 0 {
        return false;
    }

    // Check total byte count matches local files (ignoring BEP-52 `.pad` files)
    let remote_total: Option<u64> = if let Some(len) = info
        .get(b"length".as_slice())
        .and_then(BencodeValue::as_int)
    {
        Some(len as u64)
    } else if let Some(BencodeValue::List(files)) = info.get(b"files".as_slice()) {
        let mut sum = 0u64;
        for f in files {
            if let Some(fd) = f.as_dict() {
                let is_pad = fd
                    .get(b"attr".as_slice())
                    .and_then(BencodeValue::as_bytes)
                    .is_some_and(|a| a.contains(&b'p'));
                if !is_pad {
                    if let Some(l) = fd.get(b"length".as_slice()).and_then(BencodeValue::as_int) {
                        sum = sum.saturating_add(l as u64);
                    }
                }
            }
        }
        Some(sum)
    } else {
        None
    };

    remote_total == Some(model.total_bytes)
}

/// Extracts unique tracker URLs from a `.torrent` file's `announce` and `announce-list` fields,
/// preserving tier order.
pub fn extract_tracker_urls(torrent_bytes: &[u8]) -> Vec<String> {
    let Ok(root) = BencodeValue::decode(torrent_bytes) else {
        return Vec::new();
    };
    let Some(dict) = root.as_dict() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut push_unique = |raw: &[u8]| {
        if let Ok(s) = std::str::from_utf8(raw) {
            let trimmed = s.trim();
            if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
                out.push(trimmed.to_owned());
            }
        }
    };
    if let Some(announce) = dict
        .get(b"announce".as_slice())
        .and_then(BencodeValue::as_bytes)
    {
        push_unique(announce);
    }
    if let Some(tiers) = dict
        .get(b"announce-list".as_slice())
        .and_then(BencodeValue::as_list)
    {
        for tier in tiers {
            if let Some(urls) = tier.as_list() {
                for entry in urls {
                    if let Some(bytes) = entry.as_bytes() {
                        push_unique(bytes);
                    }
                }
            }
        }
    }
    out
}

/// Loads a previously adopted & verified external `.torrent` (such as an official Pirate Face
/// listing) from `store` if the model's content fingerprint is unchanged.
pub fn load_cached_adopted_torrent(
    model: &DetectedModel,
    store: &EncryptedStore,
) -> Option<SynthesizedTorrent> {
    let cache_id = format!("{}@pirateface-adopted", model.id);
    let fingerprint = format!("pirateface-adopted:{}", model_content_fingerprint(model));
    let cached = store.get_cached_torrent(&cache_id, &fingerprint).ok()??;
    let infohash = parse_torrent_infohashes(&cached.torrent_bytes).ok()?;
    let root = BencodeValue::decode(&cached.torrent_bytes).ok()?;
    let piece_length = root
        .as_dict()?
        .get(b"info".as_slice())?
        .as_dict()?
        .get(b"piece length".as_slice())?
        .as_int()
        .filter(|&n| n > 0)? as u64;
    let magnet_uri = build_magnet_uri(infohash, &model.display_name, model.web_seed_url.as_deref());
    Some(SynthesizedTorrent {
        infohash,
        piece_length,
        profile: TorrentProfile::PirateFaceCompat,
        torrent_bytes: cached.torrent_bytes,
        magnet_uri,
    })
}

/// Verifies and adopts an external `.torrent` (e.g. from Pirate Face) so Uncentral joins the
/// exact upstream swarm even when the publisher used different `info.name` or dotfile rules
/// (such as `org__repo`, repo basename, `.gitattributes`, or v1-only torrents).
///
/// Fails closed (`None`) unless:
/// 1. The `.torrent` decodes cleanly with a positive `piece length` and valid v1 and/or v2 hash.
/// 2. If `expected_infohash` is provided, every present hash component matches.
/// 3. Every non-pad file in the `.torrent` has a clean relative path (no `..`, no empty/absolute
///    segments), exists in `model.files` with exact matching `size_bytes`, and (when
///    `expected_file_sha256s` is non-empty) matches the locally computed & verified SHA-256.
/// 4. For v1 torrents, `info.pieces` length matches the exact piece count implied by the files.
pub fn adopt_verified_external_torrent<S: std::hash::BuildHasher>(
    model: &DetectedModel,
    remote_torrent_bytes: &[u8],
    expected_infohash: Option<HybridInfoHash>,
    expected_file_sha256s: &HashMap<String, String, S>,
    store: Option<&EncryptedStore>,
) -> Option<SynthesizedTorrent> {
    let root = BencodeValue::decode(remote_torrent_bytes).ok()?;
    let info = root.as_dict()?.get(b"info".as_slice())?.as_dict()?;
    let piece_length_i64 = info
        .get(b"piece length".as_slice())?
        .as_int()
        .filter(|&n| n > 0)?;
    let piece_length = piece_length_i64 as u64;
    let infohash = parse_torrent_infohashes(remote_torrent_bytes).ok()?;
    if infohash.v1.is_none() && infohash.v2.is_none() {
        return None;
    }

    if let Some(exp) = expected_infohash {
        if let Some(exp_v1) = exp.v1
            && infohash.v1 != Some(exp_v1)
        {
            return None;
        }
        if let Some(exp_v2) = exp.v2
            && infohash.v2 != Some(exp_v2)
        {
            return None;
        }
    }

    let by_rel: HashMap<&str, &ModelFile> = model
        .files
        .iter()
        .map(|f| (f.relative_path.as_str(), f))
        .collect();

    let mut torrent_files: Vec<(String, u64)> = Vec::new();
    let mut total_wire_len: u64 = 0;

    if let Some(files_list) = info
        .get(b"files".as_slice())
        .and_then(BencodeValue::as_list)
    {
        for item in files_list {
            let fdict = item.as_dict()?;
            let len = fdict
                .get(b"length".as_slice())?
                .as_int()
                .filter(|&n| n >= 0)? as u64;
            let path_elems = fdict.get(b"path".as_slice())?.as_list()?;
            if path_elems.is_empty() {
                return None;
            }
            let mut parts = Vec::with_capacity(path_elems.len());
            for elem in path_elems {
                let s = std::str::from_utf8(elem.as_bytes()?).ok()?;
                if s.is_empty() || s == "." || s == ".." || s.contains('/') || s.contains('\\') {
                    return None;
                }
                parts.push(s);
            }
            let rel = parts.join("/");
            let is_pad = fdict
                .get(b"attr".as_slice())
                .and_then(BencodeValue::as_bytes)
                .is_some_and(|a| a.contains(&b'p'))
                || rel.starts_with(".pad/");
            total_wire_len = total_wire_len.checked_add(len)?;
            if !is_pad {
                torrent_files.push((rel, len));
            }
        }
    } else {
        let len = info
            .get(b"length".as_slice())
            .and_then(BencodeValue::as_int)
            .filter(|&n| n >= 0)?;
        let name = std::str::from_utf8(info.get(b"name".as_slice())?.as_bytes()?).ok()?;
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
        {
            return None;
        }
        let len = len as u64;
        total_wire_len = len;
        torrent_files.push((name.to_owned(), len));
    }

    if torrent_files.is_empty() {
        return None;
    }

    if let Some(pieces) = info
        .get(b"pieces".as_slice())
        .and_then(BencodeValue::as_bytes)
    {
        let expected_pieces = total_wire_len.div_ceil(piece_length);
        if pieces.len() as u64 != expected_pieces.checked_mul(20)? {
            return None;
        }
    }

    for (rel, len) in &torrent_files {
        let local = by_rel.get(rel.as_str())?;
        if local.size_bytes != *len {
            return None;
        }
        if !expected_file_sha256s.is_empty() {
            let expected_sha = expected_file_sha256s.get(rel)?;
            let actual_sha = local.computed_sha256.as_deref()?;
            if !actual_sha.eq_ignore_ascii_case(expected_sha) {
                return None;
            }
        }
    }

    if let Some(st) = store {
        let cache_id = format!("{}@pirateface-adopted", model.id);
        let fingerprint = format!("pirateface-adopted:{}", model_content_fingerprint(model));
        let rec = CachedTorrentRecord {
            model_id: cache_id,
            content_fingerprint: fingerprint,
            infohash_v1: infohash.v1.map(|h| h.to_hex()),
            infohash_v2: infohash.v2.map(|h| h.to_hex()),
            torrent_bytes: remote_torrent_bytes.to_vec(),
        };
        let _ = st.upsert_cached_torrent(&rec);
    }

    let magnet_uri = build_magnet_uri(infohash, &model.display_name, model.web_seed_url.as_deref());
    Some(SynthesizedTorrent {
        infohash,
        piece_length,
        profile: TorrentProfile::PirateFaceCompat,
        torrent_bytes: remote_torrent_bytes.to_vec(),
        magnet_uri,
    })
}

/// Builds a standards-compliant hybrid magnet URI with optional BEP-19 `ws=` web seed.
pub fn build_magnet_uri(
    infohash: HybridInfoHash,
    display_name: &str,
    web_seed_url: Option<&str>,
) -> String {
    let mut parts = Vec::new();
    if let Some(v1) = infohash.v1 {
        parts.push(format!("xt=urn:btih:{v1}"));
    }
    if let Some(v2) = infohash.v2 {
        parts.push(format!("xt=urn:btmh:1220{v2}"));
    }
    let encoded_dn: String =
        url::form_urlencoded::byte_serialize(display_name.as_bytes()).collect();
    parts.push(format!("dn={encoded_dn}"));
    if let Some(ws) = web_seed_url {
        let encoded_ws: String = url::form_urlencoded::byte_serialize(ws.as_bytes()).collect();
        parts.push(format!("ws={encoded_ws}"));
    }
    format!("magnet:?{}", parts.join("&"))
}

fn canonical_torrent_name(model: &DetectedModel) -> String {
    if let Some(ref repo) = model.hf_repo_id {
        repo.replace('/', "--")
    } else {
        model.display_name.replace('/', "--")
    }
}

/// Computes v1 SHA-1 piece digests (zero-padded to piece_length when `padded` is true for BEP-47
/// multi-file alignment) and BEP-52 v2 Merkle root + piece layer in a single sequential read pass.
fn hash_file_for_hybrid_torrent(
    file: &ModelFile,
    piece_length: u64,
    padded: bool,
    piece_pad: [u8; 32],
) -> Result<HybridFileHashes, HasherError> {
    if file.size_bytes == 0 {
        return Ok(HybridFileHashes {
            v1_pieces: Vec::new(),
            v2_root: None,
            v2_layer: Vec::new(),
        });
    }

    let f = File::open(&file.disk_path).map_err(|source| HasherError::Io {
        path: file.disk_path.display().to_string(),
        source,
    })?;
    let mut reader = BufReader::with_capacity(HDD_CHUNK_SIZE, f);

    let piece_len_usize = piece_length as usize;
    let blocks_per_piece = piece_len_usize / BEP52_BLOCK_SIZE;
    let mut v1_pieces = Vec::new();
    let mut piece_layer_hashes: Vec<[u8; 32]> = Vec::new();
    let mut piece_buf = vec![0u8; piece_len_usize];

    loop {
        let n =
            read_full_or_eof(&mut reader, &mut piece_buf).map_err(|source| HasherError::Io {
                path: file.disk_path.display().to_string(),
                source,
            })?;
        if n == 0 {
            break;
        }

        // Compute v1 SHA-1 concurrently with multi-core BEP-52 16 KiB SHA-256 block hashes.
        let (v1_digest, block_hashes): ([u8; 20], Vec<[u8; 32]>) = rayon::join(
            || {
                let mut v1_hasher = Sha1::new();
                v1_hasher.update(&piece_buf[..n]);
                if padded && n < piece_len_usize {
                    let zeros = [0u8; 4096];
                    let mut left = piece_len_usize - n;
                    while left > 0 {
                        let take = left.min(zeros.len());
                        v1_hasher.update(&zeros[..take]);
                        left -= take;
                    }
                }
                v1_hasher.finalize().into()
            },
            || {
                piece_buf[..n]
                    .par_chunks(BEP52_BLOCK_SIZE)
                    .map(|chunk| Sha256::digest(chunk).into())
                    .collect()
            },
        );

        v1_pieces.extend_from_slice(&v1_digest);

        let target_leaves = if file.size_bytes <= piece_length {
            block_hashes.len().next_power_of_two()
        } else {
            blocks_per_piece
        };
        let piece_root = bep52_merkle_root_with_pad(&block_hashes, target_leaves, [0u8; 32]);
        piece_layer_hashes.push(piece_root);
    }

    let (file_root, layer_bytes) = if file.size_bytes > piece_length {
        let root = bep52_merkle_root_with_pad(
            &piece_layer_hashes,
            piece_layer_hashes.len().next_power_of_two(),
            piece_pad,
        );
        let mut bytes = Vec::with_capacity(piece_layer_hashes.len() * 32);
        for h in &piece_layer_hashes {
            bytes.extend_from_slice(h);
        }
        (root, bytes)
    } else {
        (piece_layer_hashes[0], Vec::new())
    };

    Ok(HybridFileHashes {
        v1_pieces,
        v2_root: Some(file_root),
        v2_layer: layer_bytes,
    })
}

fn read_full_or_eof<R: Read>(r: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        let n = r.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

/// Computes the BEP-52 Merkle root of an all-zero subtree of `width` 16 KiB blocks.
fn bep52_zero_subtree_root(width: usize) -> [u8; 32] {
    let mut cur = [0u8; 32];
    let mut n = width.next_power_of_two();
    while n > 1 {
        let mut h = Sha256::new();
        h.update(cur);
        h.update(cur);
        cur = h.finalize().into();
        n /= 2;
    }
    cur
}

/// BEP-52 SHA-256 binary Merkle tree root padded to `target_leaves` (a power of two) with `pad`.
fn bep52_merkle_root_with_pad(
    leaves: &[[u8; 32]],
    target_leaves: usize,
    pad: [u8; 32],
) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let width = target_leaves.max(leaves.len()).next_power_of_two();
    let mut level = Vec::with_capacity(width);
    level.extend_from_slice(leaves);
    level.resize(width, pad);

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            let mut h = Sha256::new();
            h.update(pair[0]);
            h.update(pair[1]);
            next.push(h.finalize().into());
        }
        level = next;
    }
    level[0]
}

fn insert_v2_file_tree_entry(
    tree: &mut BTreeMap<Vec<u8>, BencodeValue>,
    rel_path: &str,
    size_bytes: u64,
    pieces_root: Option<[u8; 32]>,
) {
    let parts: Vec<&str> = rel_path.split('/').collect();
    insert_v2_path_parts(tree, &parts, size_bytes, pieces_root);
}

fn insert_v2_path_parts(
    tree: &mut BTreeMap<Vec<u8>, BencodeValue>,
    parts: &[&str],
    size_bytes: u64,
    pieces_root: Option<[u8; 32]>,
) {
    match parts {
        [] => {}
        [filename] => {
            let mut leaf_meta = BTreeMap::new();
            leaf_meta.insert(b"length".to_vec(), BencodeValue::Int(size_bytes as i64));
            if let Some(root) = pieces_root {
                leaf_meta.insert(b"pieces root".to_vec(), BencodeValue::Bytes(root.to_vec()));
            }
            let mut file_entry = BTreeMap::new();
            file_entry.insert(Vec::new(), BencodeValue::Dict(leaf_meta));
            tree.insert(filename.as_bytes().to_vec(), BencodeValue::Dict(file_entry));
        }
        [dir, rest @ ..] => {
            let entry = tree
                .entry(dir.as_bytes().to_vec())
                .or_insert_with(|| BencodeValue::Dict(BTreeMap::new()));
            if let BencodeValue::Dict(sub) = entry {
                insert_v2_path_parts(sub, rest, size_bytes, pieces_root);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uncentral_core::{LicensePolicy, ModelEcosystem};
    use uncentral_crypto::MasterKey;

    #[test]
    fn deterministic_hybrid_torrent_matches_across_independent_runs() {
        let tmp = tempfile::tempdir().unwrap();
        let f1 = tmp.path().join("config.json");
        let f2 = tmp.path().join("model.safetensors");
        let w_bytes = vec![0x42u8; 40_000];
        let w_sha = hex::encode(Sha256::digest(&w_bytes));
        std::fs::write(&f1, b"{\"model_type\":\"qwen2\"}").unwrap();
        std::fs::write(&f2, &w_bytes).unwrap();

        let make_model = || DetectedModel {
            id: String::from("hf:org/tiny@abc"),
            display_name: String::from("org/tiny"),
            hf_repo_id: Some(String::from("org/tiny")),
            hf_revision: Some(String::from("abc")),
            architecture: Some(String::from("qwen2")),
            ecosystem: ModelEcosystem::HuggingFace,
            root_path: tmp.path().to_path_buf(),
            files: vec![
                ModelFile {
                    relative_path: String::from("config.json"),
                    disk_path: f1.clone(),
                    size_bytes: 23,
                    mtime_ns: 1,
                    official_sha256: None,
                    blake3_hex: None,
                    computed_sha256: None,
                },
                ModelFile {
                    relative_path: String::from("model.safetensors"),
                    disk_path: f2.clone(),
                    size_bytes: w_bytes.len() as u64,
                    mtime_ns: 1,
                    official_sha256: Some(w_sha.clone()),
                    blake3_hex: None,
                    computed_sha256: None,
                },
            ],
            total_bytes: 23 + w_bytes.len() as u64,
            license: LicensePolicy::AutoSeedPermissive {
                spdx_id: String::from("Apache-2.0"),
            },
            verification: VerificationStatus::Pending,
            infohash: None,
            web_seed_url: Some(String::from("https://huggingface.co/org/tiny/resolve/abc/")),
            seeding_enabled: true,
        };

        let mk = MasterKey::generate();
        let store = EncryptedStore::open_in_memory(
            mk.derive_db_key().unwrap(),
            mk.derive_identity_wrap_key().unwrap(),
        )
        .unwrap();

        let mut m1 = make_model();
        hash_and_verify_model(&mut m1, Some(&store), HashConcurrency::HighParallel).unwrap();
        assert!(m1.verification.is_official_verified());

        let mut m2 = make_model();
        hash_and_verify_model(&mut m2, None, HashConcurrency::SequentialHdd).unwrap();

        let t1 = synthesize_hybrid_torrent(&m1, Some(&store)).unwrap();
        let t2 = synthesize_hybrid_torrent(&m2, None).unwrap();

        assert_eq!(t1.infohash, t2.infohash);
        assert!(t1.infohash.v1.is_some());
        assert!(t1.infohash.v2.is_some());
        assert!(t1.magnet_uri.contains("xt=urn:btih:"));
        assert!(t1.magnet_uri.contains("xt=urn:btmh:1220"));
        assert!(t1.magnet_uri.contains("ws=https%3A%2F%2Fhuggingface.co"));
        assert!(matches_existing_torrent(&m1, &t2.torrent_bytes));
    }

    #[test]
    fn detects_official_sha256_corruption_and_disables_seeding() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("model.safetensors");
        std::fs::write(&f, b"tampered-weights").unwrap();

        let mut m = DetectedModel {
            id: String::from("hf:org/bad@1"),
            display_name: String::from("org/bad"),
            hf_repo_id: Some(String::from("org/bad")),
            hf_revision: Some(String::from("1")),
            architecture: None,
            ecosystem: ModelEcosystem::HuggingFace,
            root_path: tmp.path().to_path_buf(),
            files: vec![ModelFile {
                relative_path: String::from("model.safetensors"),
                disk_path: f,
                size_bytes: 16,
                mtime_ns: 1,
                official_sha256: Some("0".repeat(64)),
                blake3_hex: None,
                computed_sha256: None,
            }],
            total_bytes: 16,
            license: LicensePolicy::AutoSeedPermissive {
                spdx_id: String::from("MIT"),
            },
            verification: VerificationStatus::Pending,
            infohash: None,
            web_seed_url: None,
            seeding_enabled: true,
        };

        hash_and_verify_model(&mut m, None, HashConcurrency::SequentialHdd).unwrap();
        assert!(m.verification.is_corrupted());
        assert!(!m.seeding_enabled);
    }

    #[test]
    fn pirateface_v0_2_44_byte_for_byte_infohash_parity() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("a")).unwrap();

        let nested: Vec<u8> = (0..300_000usize).map(|i| ((i * 31) % 251) as u8).collect();
        let weights: Vec<u8> = (0..600_000usize)
            .map(|i| ((i * 17 + 7) % 251) as u8)
            .collect();
        let cfg = br#"{"model_type":"qwen2"}"#;

        let p_nested = tmp.path().join("a/nested.bin");
        let p_weights = tmp.path().join("b.safetensors");
        let p_cfg = tmp.path().join("config.json");
        let p_empty = tmp.path().join("empty.txt");
        let p_hidden = tmp.path().join(".DS_Store");
        std::fs::write(&p_nested, &nested).unwrap();
        std::fs::write(&p_weights, &weights).unwrap();
        std::fs::write(&p_cfg, cfg).unwrap();
        std::fs::write(&p_empty, b"").unwrap();
        std::fs::write(&p_hidden, b"ignored").unwrap();

        let multi = DetectedModel {
            id: String::from("hf:org/fixture@main"),
            display_name: String::from("org/fixture"),
            hf_repo_id: Some(String::from("org/fixture")),
            hf_revision: Some(String::from("main")),
            architecture: None,
            ecosystem: ModelEcosystem::HuggingFace,
            root_path: tmp.path().to_path_buf(),
            files: vec![
                ModelFile {
                    relative_path: String::from("config.json"),
                    disk_path: p_cfg,
                    size_bytes: cfg.len() as u64,
                    mtime_ns: 1,
                    official_sha256: None,
                    blake3_hex: None,
                    computed_sha256: None,
                },
                ModelFile {
                    relative_path: String::from("b.safetensors"),
                    disk_path: p_weights,
                    size_bytes: weights.len() as u64,
                    mtime_ns: 1,
                    official_sha256: None,
                    blake3_hex: None,
                    computed_sha256: None,
                },
                ModelFile {
                    relative_path: String::from("a/nested.bin"),
                    disk_path: p_nested,
                    size_bytes: nested.len() as u64,
                    mtime_ns: 1,
                    official_sha256: None,
                    blake3_hex: None,
                    computed_sha256: None,
                },
                ModelFile {
                    relative_path: String::from("empty.txt"),
                    disk_path: p_empty,
                    size_bytes: 0,
                    mtime_ns: 1,
                    official_sha256: None,
                    blake3_hex: None,
                    computed_sha256: None,
                },
                ModelFile {
                    relative_path: String::from(".DS_Store"),
                    disk_path: p_hidden,
                    size_bytes: 7,
                    mtime_ns: 1,
                    official_sha256: None,
                    blake3_hex: None,
                    computed_sha256: None,
                },
            ],
            total_bytes: (nested.len() + weights.len() + cfg.len()) as u64,
            license: LicensePolicy::AutoSeedPermissive {
                spdx_id: String::from("Apache-2.0"),
            },
            verification: VerificationStatus::Pending,
            infohash: None,
            web_seed_url: None,
            seeding_enabled: true,
        };

        let synthesized = synthesize_hybrid_torrent_with_options(
            &multi,
            None,
            TorrentProfile::PirateFaceCompat,
            HashConcurrency::HighParallel,
        )
        .unwrap();

        // Exact ground-truth v1 & v2 hashes computed by `pirateface-0.2.44` `hybrid.py`:
        assert_eq!(synthesized.piece_length, 262_144);
        assert_eq!(
            synthesized.infohash.v1.unwrap().to_hex(),
            "ca3b7db85b102938fbb1b2a58a6466a23b4a8bfe"
        );
        assert_eq!(
            synthesized.infohash.v2.unwrap().to_hex(),
            "7500849fdc94fed9afd68aba323aee84f829997b695e18074d3168fd81c66474"
        );

        // Single-file parity check (verifies no trailing pad when len == 1):
        let single_bytes: Vec<u8> = (0..100_000usize).map(|i| ((i * 13) % 251) as u8).collect();
        let p_single = tmp.path().join("weights.gguf");
        std::fs::write(&p_single, &single_bytes).unwrap();
        let single = DetectedModel {
            id: String::from("hf:org/single@main"),
            display_name: String::from("org/single"),
            hf_repo_id: Some(String::from("org/single")),
            hf_revision: Some(String::from("main")),
            architecture: None,
            ecosystem: ModelEcosystem::HuggingFace,
            root_path: tmp.path().to_path_buf(),
            files: vec![ModelFile {
                relative_path: String::from("weights.gguf"),
                disk_path: p_single,
                size_bytes: single_bytes.len() as u64,
                mtime_ns: 1,
                official_sha256: None,
                blake3_hex: None,
                computed_sha256: None,
            }],
            total_bytes: single_bytes.len() as u64,
            license: LicensePolicy::AutoSeedPermissive {
                spdx_id: String::from("MIT"),
            },
            verification: VerificationStatus::Pending,
            infohash: None,
            web_seed_url: None,
            seeding_enabled: true,
        };
        let s = synthesize_hybrid_torrent_with_options(
            &single,
            None,
            TorrentProfile::PirateFaceCompat,
            HashConcurrency::HighParallel,
        )
        .unwrap();
        assert_eq!(
            s.infohash.v1.unwrap().to_hex(),
            "8a7d51c8c5b46163309049697607317272658932"
        );
        assert_eq!(
            s.infohash.v2.unwrap().to_hex(),
            "dfe659dfe47937b3d9bb4257244b0cf30e7dd5c59a7d193b502716575f7c4dd5"
        );

        // Fast profile uses coarser pieces (1 MiB vs 256 KiB here) for lower metadata overhead.
        let fast = synthesize_hybrid_torrent_with_options(
            &multi,
            None,
            TorrentProfile::UncentralFast,
            HashConcurrency::HighParallel,
        )
        .unwrap();
        assert_eq!(fast.piece_length, 1024 * 1024);
        assert!(fast.torrent_bytes.len() < synthesized.torrent_bytes.len());
    }

    #[test]
    fn property_boundary_sizes_and_random_file_permutations_are_invariant() {
        let tmp = tempfile::tempdir().unwrap();
        // Exact BEP-52 block (16 KiB) and PirateFace piece (256 KiB) boundaries.
        let boundary_sizes: &[usize] = &[
            0, 1, 16_383, 16_384, 16_385, 32_768, 262_143, 262_144, 262_145, 524_289,
        ];

        for &sz in boundary_sizes {
            let file_path = tmp.path().join(format!("b_{sz}.bin"));
            let data: Vec<u8> = (0..sz)
                .map(|i| ((i.wrapping_mul(37) + 11) & 0xff) as u8)
                .collect();
            std::fs::write(&file_path, &data).unwrap();

            let model = DetectedModel {
                id: format!("loose:boundary-{sz}"),
                display_name: format!("boundary-{sz}"),
                hf_repo_id: None,
                hf_revision: None,
                architecture: None,
                ecosystem: ModelEcosystem::LooseWeights,
                root_path: tmp.path().to_path_buf(),
                files: vec![ModelFile {
                    relative_path: format!("b_{sz}.bin"),
                    disk_path: file_path,
                    size_bytes: sz as u64,
                    mtime_ns: 1,
                    official_sha256: None,
                    blake3_hex: None,
                    computed_sha256: None,
                }],
                total_bytes: sz as u64,
                license: LicensePolicy::AutoSeedPermissive {
                    spdx_id: String::from("MIT"),
                },
                verification: VerificationStatus::Pending,
                infohash: None,
                web_seed_url: None,
                seeding_enabled: true,
            };

            for profile in [
                TorrentProfile::PirateFaceCompat,
                TorrentProfile::UncentralFast,
            ] {
                let syn = synthesize_hybrid_torrent_with_options(
                    &model,
                    None,
                    profile,
                    HashConcurrency::HighParallel,
                )
                .unwrap();
                assert!(syn.piece_length.is_power_of_two());
                assert!(syn.piece_length >= 256 * 1024);
                let parsed = parse_torrent_infohashes(&syn.torrent_bytes).expect("parse torrent");
                assert_eq!(parsed, syn.infohash);
                assert!(matches_existing_torrent(&model, &syn.torrent_bytes));
            }
        }

        // Permutation invariance: 32 Fisher-Yates shuffles of multi-file input produce identical v1 & v2 hashes.
        let mut files = Vec::new();
        let specs = [
            ("subdir/z.bin", 20_000usize),
            ("subdir/a.bin", 270_000),
            ("config.json", 64),
            ("empty.txt", 0),
            ("weights.safetensors", 300_000),
        ];
        let mut total = 0u64;
        for (rel, sz) in specs {
            let p = tmp.path().join("perm").join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            let bytes: Vec<u8> = (0..sz)
                .map(|i| ((i * 19 + rel.len()) & 0xff) as u8)
                .collect();
            std::fs::write(&p, &bytes).unwrap();
            total += sz as u64;
            files.push(ModelFile {
                relative_path: rel.to_owned(),
                disk_path: p,
                size_bytes: sz as u64,
                mtime_ns: 1,
                official_sha256: None,
                blake3_hex: None,
                computed_sha256: None,
            });
        }

        let base_model = DetectedModel {
            id: String::from("hf:org/perm@main"),
            display_name: String::from("org/perm"),
            hf_repo_id: Some(String::from("org/perm")),
            hf_revision: Some(String::from("main")),
            architecture: None,
            ecosystem: ModelEcosystem::HuggingFace,
            root_path: tmp.path().join("perm"),
            files: files.clone(),
            total_bytes: total,
            license: LicensePolicy::AutoSeedPermissive {
                spdx_id: String::from("Apache-2.0"),
            },
            verification: VerificationStatus::Pending,
            infohash: None,
            web_seed_url: None,
            seeding_enabled: true,
        };
        let expected_compat = synthesize_hybrid_torrent_with_options(
            &base_model,
            None,
            TorrentProfile::PirateFaceCompat,
            HashConcurrency::HighParallel,
        )
        .unwrap()
        .infohash;
        let expected_fast = synthesize_hybrid_torrent_with_options(
            &base_model,
            None,
            TorrentProfile::UncentralFast,
            HashConcurrency::HighParallel,
        )
        .unwrap()
        .infohash;

        let mut x: u64 = 0xFEED_FACE_1234_9999;
        for _ in 0..32 {
            let mut shuffled = files.clone();
            for i in (1..shuffled.len()).rev() {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let j = (x as usize) % (i + 1);
                shuffled.swap(i, j);
            }
            let mut m = base_model.clone();
            m.files = shuffled;
            assert_eq!(
                synthesize_hybrid_torrent_with_options(
                    &m,
                    None,
                    TorrentProfile::PirateFaceCompat,
                    HashConcurrency::SequentialHdd
                )
                .unwrap()
                .infohash,
                expected_compat
            );
            assert_eq!(
                synthesize_hybrid_torrent_with_options(
                    &m,
                    None,
                    TorrentProfile::UncentralFast,
                    HashConcurrency::HighParallel
                )
                .unwrap()
                .infohash,
                expected_fast
            );
        }
    }

    #[test]
    fn adopts_verified_external_pirateface_torrent_and_extracts_trackers() {
        let tmp = tempfile::tempdir().unwrap();
        let gitattr = b"*.safetensors filter=lfs\n";
        let weights = b"verified-model-weights-payload";
        let extra = b"extra-untracked-local-note";

        let p_gitattr = tmp.path().join(".gitattributes");
        let p_weights = tmp.path().join("model.safetensors");
        let p_extra = tmp.path().join("notes.txt");
        std::fs::write(&p_gitattr, gitattr).unwrap();
        std::fs::write(&p_weights, weights).unwrap();
        std::fs::write(&p_extra, extra).unwrap();

        let sha_gitattr = hex::encode(Sha256::digest(gitattr));
        let sha_weights = hex::encode(Sha256::digest(weights));

        // Build an external Pirate Face-style torrent whose `info.name` is the repo basename
        // (not `org--repo`), includes `.gitattributes`, omits `notes.txt`, and embeds trackers.
        let piece_len: i64 = 262_144;
        let pad1 = piece_len - gitattr.len() as i64;
        let pad2 = piece_len - weights.len() as i64;
        let mut p1_buf = vec![0u8; piece_len as usize];
        p1_buf[..gitattr.len()].copy_from_slice(gitattr);
        let mut p2_buf = vec![0u8; piece_len as usize];
        p2_buf[..weights.len()].copy_from_slice(weights);
        let mut pieces = Vec::new();
        pieces.extend_from_slice(&Sha1::digest(&p1_buf));
        pieces.extend_from_slice(&Sha1::digest(&p2_buf));

        let mut f1 = BTreeMap::new();
        f1.insert(b"length".to_vec(), BencodeValue::Int(gitattr.len() as i64));
        f1.insert(
            b"path".to_vec(),
            BencodeValue::List(vec![BencodeValue::str(".gitattributes")]),
        );
        let mut pad_entry_a = BTreeMap::new();
        pad_entry_a.insert(b"attr".to_vec(), BencodeValue::str("p"));
        pad_entry_a.insert(b"length".to_vec(), BencodeValue::Int(pad1));
        pad_entry_a.insert(
            b"path".to_vec(),
            BencodeValue::List(vec![
                BencodeValue::str(".pad"),
                BencodeValue::str(format!("1-{pad1}")),
            ]),
        );
        let mut f2 = BTreeMap::new();
        f2.insert(b"length".to_vec(), BencodeValue::Int(weights.len() as i64));
        f2.insert(
            b"path".to_vec(),
            BencodeValue::List(vec![BencodeValue::str("model.safetensors")]),
        );
        let mut pad_entry_b = BTreeMap::new();
        pad_entry_b.insert(b"attr".to_vec(), BencodeValue::str("p"));
        pad_entry_b.insert(b"length".to_vec(), BencodeValue::Int(pad2));
        pad_entry_b.insert(
            b"path".to_vec(),
            BencodeValue::List(vec![
                BencodeValue::str(".pad"),
                BencodeValue::str(format!("2-{pad2}")),
            ]),
        );

        let mut info = BTreeMap::new();
        info.insert(
            b"files".to_vec(),
            BencodeValue::List(vec![
                BencodeValue::Dict(f1),
                BencodeValue::Dict(pad_entry_a),
                BencodeValue::Dict(f2),
                BencodeValue::Dict(pad_entry_b),
            ]),
        );
        info.insert(b"name".to_vec(), BencodeValue::str("DemoModel"));
        info.insert(b"piece length".to_vec(), BencodeValue::Int(piece_len));
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(pieces));

        let mut root = BTreeMap::new();
        root.insert(
            b"announce".to_vec(),
            BencodeValue::str("udp://tracker.pirateface.co:6969/announce"),
        );
        root.insert(
            b"announce-list".to_vec(),
            BencodeValue::List(vec![
                BencodeValue::List(vec![BencodeValue::str(
                    "udp://tracker.pirateface.co:6969/announce",
                )]),
                BencodeValue::List(vec![BencodeValue::str(
                    "http://tracker.pirateface.co:6969/announce",
                )]),
            ]),
        );
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        let torrent_bytes = BencodeValue::Dict(root).encode();
        let expected_ih = parse_torrent_infohashes(&torrent_bytes).unwrap();

        let trackers = extract_tracker_urls(&torrent_bytes);
        assert_eq!(
            trackers,
            vec![
                "udp://tracker.pirateface.co:6969/announce",
                "http://tracker.pirateface.co:6969/announce"
            ]
        );

        let model = DetectedModel {
            id: String::from("hf:org/DemoModel@rev1"),
            display_name: String::from("org/DemoModel"),
            hf_repo_id: Some(String::from("org/DemoModel")),
            hf_revision: Some(String::from("rev1")),
            architecture: None,
            ecosystem: ModelEcosystem::HuggingFace,
            root_path: tmp.path().to_path_buf(),
            files: vec![
                ModelFile {
                    relative_path: String::from(".gitattributes"),
                    disk_path: p_gitattr,
                    size_bytes: gitattr.len() as u64,
                    mtime_ns: 1,
                    official_sha256: Some(sha_gitattr.clone()),
                    blake3_hex: Some(String::from("b1")),
                    computed_sha256: Some(sha_gitattr.clone()),
                },
                ModelFile {
                    relative_path: String::from("model.safetensors"),
                    disk_path: p_weights,
                    size_bytes: weights.len() as u64,
                    mtime_ns: 1,
                    official_sha256: Some(sha_weights.clone()),
                    blake3_hex: Some(String::from("b2")),
                    computed_sha256: Some(sha_weights.clone()),
                },
                ModelFile {
                    relative_path: String::from("notes.txt"),
                    disk_path: p_extra,
                    size_bytes: extra.len() as u64,
                    mtime_ns: 1,
                    official_sha256: None,
                    blake3_hex: Some(String::from("b3")),
                    computed_sha256: None,
                },
            ],
            total_bytes: (gitattr.len() + weights.len() + extra.len()) as u64,
            license: LicensePolicy::AutoSeedPermissive {
                spdx_id: String::from("MIT"),
            },
            verification: VerificationStatus::VerifiedOfficial { verified_files: 2 },
            infohash: None,
            web_seed_url: None,
            seeding_enabled: true,
        };

        let mut pf_map = HashMap::new();
        pf_map.insert(String::from(".gitattributes"), sha_gitattr);
        pf_map.insert(String::from("model.safetensors"), sha_weights);

        let adopted = adopt_verified_external_torrent(
            &model,
            &torrent_bytes,
            Some(expected_ih),
            &pf_map,
            None,
        )
        .expect("verified external torrent should be adopted");
        assert_eq!(adopted.infohash, expected_ih);
        assert_eq!(adopted.torrent_bytes, torrent_bytes);

        // Must fail closed if a file SHA-256 disagrees
        let mut bad_map = pf_map.clone();
        bad_map.insert(String::from("model.safetensors"), "0".repeat(64));
        assert!(
            adopt_verified_external_torrent(
                &model,
                &torrent_bytes,
                Some(expected_ih),
                &bad_map,
                None,
            )
            .is_none()
        );
    }
}
