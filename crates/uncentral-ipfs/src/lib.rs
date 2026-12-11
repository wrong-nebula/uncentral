//! Self-contained pure-Rust IPFS engine for Uncentral.
//!
//! Provides:
//! - Deterministic UnixFS v1 / CIDv1 (`dag-pb` + `raw` leaves, `sha2-256`) indexing with zero disk
//!   duplication (auto-selects `1 MiB` chunks for >10 GiB weights and `256 KiB` otherwise)
//! - Compact binary `.uipfs` block-offset index files (zero plaintext host paths)
//! - CARv1 streaming encoder & SHA-256 verifying decoder
//! - IPIP-402 Trustless Gateway downloader with pre-download 5-layer dataset anti-malware guard
//!   and Stealth `socks5h://` enforcement
//! - Embedded zero-copy HTTP Trustless Gateway server (`/ipfs/<cid>?format=raw|car` + Range)
//! - Standard IPFS Pinning Service API (PSA v1) client for external providers

pub mod car;
pub mod cid;
pub mod gateway_client;
pub mod gateway_server;
pub mod index;
pub mod psa;
pub mod unixfs;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use thiserror::Error;
use uncentral_core::{DetectedModel, IpfsChunkProfile};
use uncentral_storage::{CachedIpfsDagRecord, EncryptedStore};

pub use cid::{CODEC_DAG_PB, CODEC_RAW, Cid};
pub use gateway_client::{
    DownloadedIpfsFile, download_cid_to_staging, fetch_verified_block, sanitize_gateway_url,
};
pub use gateway_server::{HostedIpfsModel, IpfsGatewayServer, IpfsGatewayState};
pub use index::{
    IndexedFileEntry, LeafLocation, UnixFsIndex, build_unixfs_index,
    compute_ipfs_content_fingerprint,
};

/// Errors produced by the self-contained IPFS engine.
#[derive(Debug, Error)]
pub enum IpfsError {
    #[error("invalid CID: {0}")]
    InvalidCid(String),
    #[error("invalid UnixFS/DAG-PB payload: {0}")]
    InvalidDag(String),
    #[error("invalid CARv1 stream: {0}")]
    InvalidCar(String),
    #[error("block SHA-256 CID mismatch (expected {expected}, got {actual})")]
    DigestMismatch { expected: String, actual: String },
    #[error("dataset rejected by pure-data anti-malware guard: {0}")]
    DatasetRejected(String),
    #[error("stealth mode blocked IPFS request: {0}")]
    StealthBlocked(String),
    #[error("IPFS gateway error: {0}")]
    Gateway(String),
    #[error("IPFS pinning provider error: {0}")]
    Provider(String),
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Directory under `<cache_dir>` holding compact `.uipfs` zero-copy indices.
pub fn ipfs_indices_dir(cache_dir: &Path) -> PathBuf {
    cache_dir.join("ipfs-indices")
}

/// Computes or loads a cached zero-copy [`UnixFsIndex`] for `model` using `profile`,
/// persisting the compact `.uipfs` index file under `indices_dir` and metadata in `store`.
pub fn index_or_load_model_ipfs(
    model: &DetectedModel,
    profile: IpfsChunkProfile,
    indices_dir: &Path,
    store: Option<&EncryptedStore>,
) -> Result<(Arc<UnixFsIndex>, PathBuf), IpfsError> {
    let chunk_size = profile.chunk_size_for_bytes(model.total_bytes);
    let fp_inputs: Vec<(String, u64, i64)> = model
        .files
        .iter()
        .map(|f| (f.relative_path.clone(), f.size_bytes, f.mtime_ns))
        .collect();
    let fingerprint = compute_ipfs_content_fingerprint(&fp_inputs, chunk_size);

    if let Some(st) = store
        && let Ok(Some(rec)) = st.get_cached_ipfs_dag(&model.id, &fingerprint, chunk_size as u32)
    {
        let idx_path = indices_dir.join(&rec.index_file_name);
        if idx_path.is_file()
            && let Ok(loaded) = UnixFsIndex::load_from_file(&idx_path)
            && loaded.root_cid.to_string_v1() == rec.root_cid
        {
            return Ok((Arc::new(loaded), idx_path));
        }
    }

    let file_paths: Vec<(String, PathBuf)> = model
        .files
        .iter()
        .map(|f| (f.relative_path.clone(), f.disk_path.clone()))
        .collect();
    let index = build_unixfs_index(&file_paths, chunk_size)?;
    let key_hash = blake3::hash(format!("ipfs-idx:{}:{chunk_size}", model.id).as_bytes())
        .to_hex()
        .to_string();
    let file_name = format!("{}.uipfs", &key_hash[..24]);
    let idx_path = indices_dir.join(&file_name);
    index.save_to_file(&idx_path)?;

    if let Some(st) = store {
        let _ = st.upsert_cached_ipfs_dag(&CachedIpfsDagRecord {
            model_id: model.id.clone(),
            content_fingerprint: fingerprint,
            chunk_size: chunk_size as u32,
            root_cid: index.root_cid.to_string_v1(),
            block_count: index.block_count(),
            index_file_name: file_name,
        });
    }

    Ok((Arc::new(index), idx_path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use uncentral_core::NetworkMode;

    #[tokio::test]
    async fn end_to_end_self_contained_gateway_serves_and_verifies_model_zero_copy() {
        let src = tempfile::tempdir().unwrap();
        let f_cfg = src.path().join("config.json");
        let f_weights = src.path().join("model.safetensors");
        std::fs::write(&f_cfg, b"{\"model_type\":\"qwen2\"}").unwrap();
        let weights_data: Vec<u8> = (0..700_000usize).map(|i| (i % 251) as u8).collect();
        std::fs::write(&f_weights, &weights_data).unwrap();

        let paths = vec![
            (String::from("config.json"), f_cfg),
            (String::from("model.safetensors"), f_weights),
        ];
        let index = Arc::new(build_unixfs_index(&paths, 262_144).unwrap());
        let root_cid = index.root_cid;

        let gw_state = IpfsGatewayState::new();
        gw_state.register_model(HostedIpfsModel {
            model_id: String::from("test:qwen"),
            index: Arc::clone(&index),
            file_paths: Arc::new(paths),
        });

        let server = IpfsGatewayServer::bind("127.0.0.1:0", Arc::clone(&gw_state))
            .await
            .unwrap();
        let addr = server.local_addr();
        let srv_handle = tokio::spawn(server.serve());

        let gw_url = format!("http://{addr}");
        let staging = tempfile::tempdir().unwrap();
        let downloaded = download_cid_to_staging(
            &root_cid,
            std::slice::from_ref(&gw_url),
            staging.path(),
            false,
            None,
            &NetworkMode::Everyday,
        )
        .await
        .unwrap();

        assert_eq!(downloaded.len(), 2);
        let st_weights = std::fs::read(staging.path().join("model.safetensors")).unwrap();
        assert_eq!(st_weights, weights_data);
        assert!(gw_state.uploaded_bytes() >= weights_data.len() as u64);

        // Also verify CARv1 endpoint decodes & passes SHA-256 verification
        let car_bytes = reqwest::get(format!("{gw_url}/ipfs/{root_cid}?format=car"))
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        let (roots, blocks) = car::decode_and_verify_car_v1(&car_bytes).unwrap();
        assert_eq!(roots, vec![root_cid]);
        assert!(blocks.len() >= 4);

        // Verify dataset anti-malware guard blocks unsafe .py files BEFORE payload download
        let bad_src = tempfile::tempdir().unwrap();
        let bad_py = bad_src.path().join("loader.py");
        std::fs::write(&bad_py, b"import os; os.system('id')").unwrap();
        let bad_paths = vec![(String::from("loader.py"), bad_py)];
        let bad_idx = Arc::new(build_unixfs_index(&bad_paths, 262_144).unwrap());
        let bad_cid = bad_idx.root_cid;
        gw_state.register_model(HostedIpfsModel {
            model_id: String::from("test:bad-dataset"),
            index: bad_idx,
            file_paths: Arc::new(bad_paths),
        });
        let bad_staging = tempfile::tempdir().unwrap();
        let err = download_cid_to_staging(
            &bad_cid,
            &[gw_url],
            bad_staging.path(),
            true,
            None,
            &NetworkMode::Everyday,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, IpfsError::DatasetRejected(_)));

        srv_handle.abort();
    }

    #[tokio::test]
    async fn gateway_and_psa_reject_ssrf_cleartext_and_malformed_index_bombs() {
        use uncentral_core::{NetworkMode, StealthConfig};

        // 1. Gateway URL sanitization blocks IMDS, RFC1918, cleartext remote, userinfo, .local
        assert!(sanitize_gateway_url("http://169.254.169.254").is_none());
        assert!(sanitize_gateway_url("http://10.0.0.1:8080").is_none());
        assert!(sanitize_gateway_url("http://evil.example").is_none());
        assert!(sanitize_gateway_url("https://192.168.1.10").is_none());
        assert!(sanitize_gateway_url("https://user:pass@dweb.link").is_none());
        assert!(sanitize_gateway_url("https://metadata.google.internal").is_none());
        assert!(sanitize_gateway_url("https://dweb.link/?q=1").is_none());
        assert_eq!(
            sanitize_gateway_url("https://trustless-gateway.link/").as_deref(),
            Some("https://trustless-gateway.link")
        );
        assert_eq!(
            sanitize_gateway_url("http://127.0.0.1:8089/").as_deref(),
            Some("http://127.0.0.1:8089")
        );

        // 2. PSA refuses cleartext remote endpoints & path-traversal request_id
        let pin_req = psa::PsaPinRequest {
            cid: Cid::new_raw(b"ok").to_string_v1(),
            name: None,
            origins: Vec::new(),
        };
        assert!(
            psa::psa_pin_cid(
                "http://api.pinata.cloud/psa",
                "secret-token",
                &pin_req,
                &NetworkMode::Everyday
            )
            .await
            .is_err()
        );
        assert!(
            psa::psa_delete_pin(
                "https://api.pinata.cloud/psa",
                "secret-token",
                "../admin",
                &NetworkMode::Everyday
            )
            .await
            .is_err()
        );

        // 3. Stealth without SOCKS5h proxy fails closed on HTTP client construction
        let stealth_no_proxy = NetworkMode::Stealth(StealthConfig {
            socks5_proxy: None,
            vpn_interface: None,
            prefer_onion_relays: true,
        });
        assert!(gateway_client::build_ipfs_http_client(&stealth_no_proxy).is_err());

        // 4. Corrupt .uipfs header with huge file_count fails cleanly without OOM
        let tmp = tempfile::tempdir().unwrap();
        let bad_idx = tmp.path().join("bomb.uipfs");
        let mut raw = Vec::new();
        raw.extend_from_slice(b"UIPFS01\0");
        raw.extend_from_slice(&CODEC_DAG_PB.to_le_bytes());
        raw.extend_from_slice(&[0u8; 32]);
        raw.extend_from_slice(&262_144u32.to_le_bytes());
        raw.extend_from_slice(&1024u64.to_le_bytes());
        raw.extend_from_slice(&u32::MAX.to_le_bytes()); // hostile file_count
        std::fs::write(&bad_idx, &raw).unwrap();
        assert!(matches!(
            UnixFsIndex::load_from_file(&bad_idx),
            Err(IpfsError::InvalidDag(_))
        ));
    }
}
