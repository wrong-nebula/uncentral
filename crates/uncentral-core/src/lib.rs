//! Core domain types, identifiers, configuration, and policy enums for Uncentral.

use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical application constants shared across all crates.
pub const APP_NAME: &str = "Uncentral";
/// CLI and binary base name.
pub const APP_SLUG: &str = "uncentral";
/// Reverse-DNS bundle identifier.
pub const BUNDLE_ID: &str = "org.uncentral.app";
/// Monotonic build identifier used for anti-rollback update verification.
pub const MONOTONIC_BUILD_ID: u64 = 7;

/// Parsing error for fixed-length hexadecimal hashes.
#[derive(Debug, Error, Clone, PartialEq)]
pub enum ParseHashError {
    #[error("invalid hex encoding: {0}")]
    InvalidHex(#[from] hex::FromHexError),
    #[error("invalid hash length: expected {expected} bytes, got {actual}")]
    InvalidLength { expected: usize, actual: usize },
}

/// 20-byte BitTorrent v1 SHA-1 infohash.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct InfoHashV1([u8; 20]);

impl InfoHashV1 {
    /// Creates an [`InfoHashV1`] from raw bytes.
    pub const fn from_bytes(bytes: [u8; 20]) -> Self {
        Self(bytes)
    }

    /// Returns the underlying 20-byte slice.
    pub const fn as_bytes(&self) -> &[u8; 20] {
        &self.0
    }

    /// Returns the lowercase 40-character hexadecimal representation.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Debug for InfoHashV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InfoHashV1({})", self.to_hex())
    }
}

impl fmt::Display for InfoHashV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for InfoHashV1 {
    type Err = ParseHashError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = hex::decode(s.trim())?;
        let arr: [u8; 20] =
            bytes
                .try_into()
                .map_err(|v: Vec<u8>| ParseHashError::InvalidLength {
                    expected: 20,
                    actual: v.len(),
                })?;
        Ok(Self(arr))
    }
}

/// 32-byte BitTorrent v2 (BEP-52) SHA-256 infohash.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct InfoHashV2([u8; 32]);

impl InfoHashV2 {
    /// Creates an [`InfoHashV2`] from raw bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the underlying 32-byte slice.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Returns the 20-byte truncated v2 infohash used for DHT/tracker compatibility.
    pub fn truncated_v1_compat(&self) -> InfoHashV1 {
        let mut out = [0u8; 20];
        out.copy_from_slice(&self.0[..20]);
        InfoHashV1(out)
    }

    /// Returns the lowercase 64-character hexadecimal representation.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Debug for InfoHashV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InfoHashV2({})", self.to_hex())
    }
}

impl fmt::Display for InfoHashV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for InfoHashV2 {
    type Err = ParseHashError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = hex::decode(s.trim())?;
        let arr: [u8; 32] =
            bytes
                .try_into()
                .map_err(|v: Vec<u8>| ParseHashError::InvalidLength {
                    expected: 32,
                    actual: v.len(),
                })?;
        Ok(Self(arr))
    }
}

/// Hybrid BitTorrent v2 + v1 infohash pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HybridInfoHash {
    pub v1: Option<InfoHashV1>,
    pub v2: Option<InfoHashV2>,
}

impl HybridInfoHash {
    /// Constructs a full hybrid (v1 + v2) infohash.
    pub const fn hybrid(v1: InfoHashV1, v2: InfoHashV2) -> Self {
        Self {
            v1: Some(v1),
            v2: Some(v2),
        }
    }

    /// Constructs a v1-only infohash (for interop with legacy / Pirate Face swarms).
    pub const fn v1_only(v1: InfoHashV1) -> Self {
        Self {
            v1: Some(v1),
            v2: None,
        }
    }

    /// Canonical string identifier (prefers full v2 hex, falls back to v1).
    pub fn canonical_id(&self) -> String {
        if let Some(v2) = self.v2 {
            format!("btmh:1220{v2}")
        } else if let Some(v1) = self.v1 {
            format!("btih:{v1}")
        } else {
            String::from("unknown")
        }
    }

    /// Primary 20-byte DHT infohash (v1 if present, else truncated v2).
    pub fn dht_hash(&self) -> Option<InfoHashV1> {
        self.v1
            .or_else(|| self.v2.map(|v2| v2.truncated_v1_compat()))
    }
}

/// Ecosystem or storage format where a local model was discovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ModelEcosystem {
    HuggingFace,
    HuggingFaceDataset,
    Ollama,
    LmStudio,
    Mlx,
    LooseWeights,
}

impl fmt::Display for ModelEcosystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HuggingFace => f.write_str("Hugging Face"),
            Self::HuggingFaceDataset => f.write_str("Hugging Face Dataset"),
            Self::Ollama => f.write_str("Ollama"),
            Self::LmStudio => f.write_str("LM Studio"),
            Self::Mlx => f.write_str("MLX"),
            Self::LooseWeights => f.write_str("Local Folder"),
        }
    }
}

/// Auto-seeding safety classification derived from detected license metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LicensePolicy {
    /// Clearly redistributable SPDX license; eligible for automatic seeding.
    AutoSeedPermissive { spdx_id: String },
    /// Restricted, gated, custom, or undetected license; detected and verified, manual-only.
    ManualOnly {
        detected_raw: Option<String>,
        reason: String,
    },
}

impl LicensePolicy {
    /// Returns true when the license permits default auto-seeding.
    pub const fn allows_auto_seed(&self) -> bool {
        matches!(self, Self::AutoSeedPermissive { .. })
    }

    /// Short human-readable label for tray UI.
    pub fn display_badge(&self) -> String {
        match self {
            Self::AutoSeedPermissive { spdx_id } => spdx_id.clone(),
            Self::ManualOnly {
                detected_raw: Some(raw),
                ..
            } => format!("{raw} (Manual-only)"),
            Self::ManualOnly {
                detected_raw: None, ..
            } => String::from("Unknown license (Manual-only)"),
        }
    }
}

/// Cryptographic verification status against official publisher digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerificationStatus {
    /// Not yet hashed or verified.
    Pending,
    /// Verified against official Hugging Face / OCI SHA-256 digests.
    VerifiedOfficial { verified_files: usize },
    /// Local integrity computed via BLAKE3/Merkle, official upstream hash unavailable.
    HashedLocalOnly { hashed_files: usize },
    /// Official hash mismatch detected — model will not be seeded.
    Mismatch { file: String, reason: String },
}

impl VerificationStatus {
    /// Returns true if verified against official upstream hashes.
    pub const fn is_official_verified(&self) -> bool {
        matches!(self, Self::VerifiedOfficial { .. })
    }

    /// Returns true if verification failed with a digest mismatch.
    pub const fn is_corrupted(&self) -> bool {
        matches!(self, Self::Mismatch { .. })
    }
}

/// Individual file belonging to a detected local model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelFile {
    /// Canonical relative path within the torrent / snapshot (UTF-8, forward slashes).
    pub relative_path: String,
    /// Actual readable on-disk path (may resolve into HF `blobs/` or Ollama `blobs/`).
    pub disk_path: PathBuf,
    /// File length in bytes.
    pub size_bytes: u64,
    /// Last modification timestamp in Unix nanoseconds for incremental cache checks.
    pub mtime_ns: i64,
    /// Expected official SHA-256 hex digest when known (e.g., HF LFS blob name or OCI digest).
    pub official_sha256: Option<String>,
    /// Computed BLAKE3 hex digest (populated by hasher).
    pub blake3_hex: Option<String>,
    /// Computed SHA-256 hex digest (populated during official verification).
    pub computed_sha256: Option<String>,
}

/// Metadata for a model discovered on the local machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedModel {
    /// Stable local identifier (e.g., `hf:mlx-community/parakeet-tdt-0.6b-v3@<rev>`).
    pub id: String,
    /// Human-friendly display name.
    pub display_name: String,
    /// Upstream Hugging Face `org/repo` identifier when known.
    pub hf_repo_id: Option<String>,
    /// Upstream Git commit revision when known.
    pub hf_revision: Option<String>,
    /// Model architecture from `config.json` or GGUF header (e.g., `llama`, `qwen2`).
    pub architecture: Option<String>,
    /// Ecosystem where this model was found.
    pub ecosystem: ModelEcosystem,
    /// Root directory of this model snapshot.
    pub root_path: PathBuf,
    /// Ordered files belonging to this model.
    pub files: Vec<ModelFile>,
    /// Total byte size across all files.
    pub total_bytes: u64,
    /// License classification determining auto-seed vs manual-only default.
    pub license: LicensePolicy,
    /// Cryptographic verification state.
    pub verification: VerificationStatus,
    /// Deterministic hybrid BitTorrent infohash once hashed.
    pub infohash: Option<HybridInfoHash>,
    /// BEP-19 Hugging Face web-seed base URL when available.
    pub web_seed_url: Option<String>,
    /// Whether the user has enabled seeding for this model.
    pub seeding_enabled: bool,
}

impl DetectedModel {
    /// Returns true if this detected asset is an open-data ML dataset rather than model weights.
    pub const fn is_dataset(&self) -> bool {
        matches!(self.ecosystem, ModelEcosystem::HuggingFaceDataset)
    }
}

/// Single user-facing strength slider controlling adaptive aggressiveness.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SeedingStrength {
    /// Lowest footprint; pauses on battery, yields aggressively.
    Gentle,
    /// Recommended everyday default.
    #[default]
    Balanced,
    /// Higher upload ceilings, stronger night and idle-away contribution.
    Helpful,
}

impl fmt::Display for SeedingStrength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Gentle => f.write_str("Gentle"),
            Self::Balanced => f.write_str("Balanced"),
            Self::Helpful => f.write_str("Helpful"),
        }
    }
}

/// Privacy / network transport mode.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum NetworkMode {
    /// Direct P2P with LAN LSD, Mainline DHT, PEX, and BEP-19 web seeds.
    #[default]
    Everyday,
    /// Fail-closed anonymized mode: disables UDP/DHT/LSD/uTP/UPnP and routes TCP over Tor or VPN.
    Stealth(StealthConfig),
}

/// Configuration for Stealth mode routing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StealthConfig {
    /// SOCKS5 proxy address (e.g., `127.0.0.1:9050` for system Tor or embedded Arti bridge).
    pub socks5_proxy: Option<String>,
    /// Optional explicit VPN interface name (e.g., `utun4`, `wg0`).
    pub vpn_interface: Option<String>,
    /// Whether to use `.onion` Nostr relays when available (and suppress clearnet auto-publishing).
    pub prefer_onion_relays: bool,
}

impl Default for StealthConfig {
    fn default() -> Self {
        Self {
            socks5_proxy: Some(String::from("127.0.0.1:9050")),
            vpn_interface: None,
            prefer_onion_relays: true,
        }
    }
}

impl StealthConfig {
    /// Normalizes the configured SOCKS5 proxy into a `socks5h://` URL so hostnames ALWAYS
    /// resolve remotely through the proxy (preventing local clearnet ISP DNS leaks).
    /// Fails closed if no SOCKS5 proxy is configured or a non-SOCKS scheme is supplied.
    pub fn normalized_socks5h_proxy(&self) -> Result<String, &'static str> {
        let raw = self
            .socks5_proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or("Stealth mode requires a SOCKS5 proxy (fail-closed)")?;

        if let Some(rest) = raw.strip_prefix("socks5h://") {
            if rest.is_empty() {
                return Err("empty SOCKS5 proxy host");
            }
            return Ok(format!("socks5h://{rest}"));
        }
        if let Some(rest) = raw.strip_prefix("socks5://") {
            if rest.is_empty() {
                return Err("empty SOCKS5 proxy host");
            }
            // Upgrade `socks5://` to `socks5h://` to enforce remote DNS resolution over Tor/SOCKS5.
            return Ok(format!("socks5h://{rest}"));
        }
        if raw.contains("://") {
            return Err("Stealth mode only permits socks5h:// or socks5:// proxy schemes");
        }
        Ok(format!("socks5h://{raw}"))
    }

    /// Returns the raw `host:port` authority of the configured SOCKS5 proxy for `tokio_socks`.
    pub fn socks5_host_port(&self) -> Result<String, &'static str> {
        let normalized = self.normalized_socks5h_proxy()?;
        let authority = normalized
            .strip_prefix("socks5h://")
            .unwrap_or(&normalized)
            .trim_end_matches('/');
        // Strip optional `user:pass@` prefix if present when extracting host:port
        let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
        if host_port.is_empty() {
            return Err("empty SOCKS5 proxy authority");
        }
        Ok(host_port.to_owned())
    }

    /// Returns whether a Nostr relay URL is permitted for querying in Stealth mode.
    /// Rejects unencrypted `ws://` clearnet relays (allows `wss://` or Tor `.onion` relays).
    pub fn is_relay_allowed(&self, relay_url: &str) -> bool {
        let trimmed = relay_url.trim();
        let is_onion = is_onion_url(trimmed);
        if trimmed.starts_with("wss://") {
            return true;
        }
        if trimmed.starts_with("ws://") && is_onion {
            return true;
        }
        false
    }

    /// Returns whether automatic local-model NIP-94 announcements may be sent to `relay_url`
    /// while Stealth mode is active. When `prefer_onion_relays` is true (default), suppresses
    /// automatic publishing to clearnet Nostr relays so local inventory is never broadcast there.
    pub fn should_auto_publish_relay(&self, relay_url: &str) -> bool {
        if !self.is_relay_allowed(relay_url) {
            return false;
        }
        if self.prefer_onion_relays {
            return is_onion_url(relay_url.trim());
        }
        true
    }
}

impl NetworkMode {
    /// Returns `Ok(None)` in Everyday mode, or `Ok(Some("socks5h://..."))` in Stealth mode.
    /// Always fails closed if Stealth mode is active without a valid SOCKS5 proxy.
    pub fn stealth_socks5h_proxy(&self) -> Result<Option<String>, &'static str> {
        match self {
            Self::Everyday => Ok(None),
            Self::Stealth(cfg) => cfg.normalized_socks5h_proxy().map(Some),
        }
    }

    /// Returns true when Stealth mode is active.
    pub const fn is_stealth(&self) -> bool {
        matches!(self, Self::Stealth(_))
    }
}

/// Returns true if `url` targets a Tor `.onion` hidden service host.
pub fn is_onion_url(url: &str) -> bool {
    let without_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = without_scheme.split('/').next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = host_port.split(':').next().unwrap_or("");
    host.to_ascii_lowercase().ends_with(".onion")
}

/// UnixFS chunk-size profile for deterministic IPFS CIDv1 indexing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpfsChunkProfile {
    /// `1 MiB` chunks for models >10 GiB (4× fewer DAG blocks), `256 KiB` otherwise.
    #[default]
    Auto,
    /// `256 KiB` chunks everywhere (matches default `ipfs add --cid-version=1 --raw-leaves`).
    Compat,
    /// `1 MiB` chunks everywhere (matches `ipfs add --chunker=size-1048576`).
    Fast,
}

impl IpfsChunkProfile {
    /// Threshold above which [`Self::Auto`] selects 1 MiB UnixFS chunks (10 GiB).
    pub const LARGE_MODEL_THRESHOLD_BYTES: u64 = 10 * 1024 * 1024 * 1024;
    /// Standard Kubo-compatible 256 KiB chunk size.
    pub const CHUNK_256_KIB: usize = 262_144;
    /// High-throughput 1 MiB chunk size for multi-gigabyte weights.
    pub const CHUNK_1_MIB: usize = 1_048_576;

    /// Resolves the exact UnixFS chunk size in bytes for an asset of `total_bytes`.
    pub const fn chunk_size_for_bytes(self, total_bytes: u64) -> usize {
        match self {
            Self::Compat => Self::CHUNK_256_KIB,
            Self::Fast => Self::CHUNK_1_MIB,
            Self::Auto => {
                if total_bytes > Self::LARGE_MODEL_THRESHOLD_BYTES {
                    Self::CHUNK_1_MIB
                } else {
                    Self::CHUNK_256_KIB
                }
            }
        }
    }
}

impl fmt::Display for IpfsChunkProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Compat => f.write_str("compat"),
            Self::Fast => f.write_str("fast"),
        }
    }
}

/// Configuration for an external IPFS Pinning Service API (PSA v1) provider.
///
/// Bearer tokens are stored separately AEAD-encrypted inside `EncryptedStore`, never here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpfsProviderConfig {
    /// Short user-chosen name (e.g. `pinata`, `filebase`, `my-psa`).
    pub name: String,
    /// PSA v1 base endpoint URL (e.g. `https://api.pinata.cloud/psa`).
    pub endpoint: String,
    /// Optional matching trustless gateway URL for this provider.
    #[serde(default)]
    pub gateway_url: Option<String>,
}

/// Self-contained IPFS hosting, gateway, and provider configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpfsConfig {
    /// Enable self-contained IPFS indexing & hosting inside the daemon.
    pub enabled: bool,
    /// UnixFS chunking profile (`auto`: 1 MiB >10 GiB / 256 KiB otherwise).
    pub chunk_profile: IpfsChunkProfile,
    /// Optional libp2p Bitswap/Kademlia listen port when compiled with `--features ipfs-p2p` (`0` = ephemeral).
    pub p2p_port: u16,
    /// Optional local bind address for the embedded zero-copy Trustless HTTP Gateway (e.g. `127.0.0.1:8089`).
    pub gateway_bind: Option<String>,
    /// Optional externally reachable gateway URL advertised alongside NIP-94 CIDs.
    pub public_gateway_url: Option<String>,
    /// Ordered trustless IPFS gateways (`IPIP-402`) used for verified block/CAR fetching.
    pub trustless_gateways: Vec<String>,
    /// Configured external Pinning Service API (PSA v1) providers.
    pub providers: Vec<IpfsProviderConfig>,
}

impl Default for IpfsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            chunk_profile: IpfsChunkProfile::Auto,
            p2p_port: 0,
            gateway_bind: None,
            public_gateway_url: None,
            trustless_gateways: vec![
                String::from("https://trustless-gateway.link"),
                String::from("https://dweb.link"),
                String::from("https://ipfs.io"),
            ],
            providers: Vec::new(),
        }
    }
}

/// Top-level user configuration persisted locally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    pub master_seeding_enabled: bool,
    pub strength: SeedingStrength,
    pub network_mode: NetworkMode,
    pub launch_at_login: bool,
    pub enable_lan_mdns_catalog: bool,
    pub enable_nostr_catalog: bool,
    pub enable_anonymized_health_counters: bool,
    pub quit_on_panic: bool,
    pub rotate_identity_on_panic: bool,
    pub extra_scan_dirs: Vec<PathBuf>,
    pub nostr_relays: Vec<String>,
    pub estimated_uplink_bps: u64,
    #[serde(default)]
    pub ipfs: IpfsConfig,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            master_seeding_enabled: true,
            strength: SeedingStrength::Balanced,
            network_mode: NetworkMode::Everyday,
            launch_at_login: true,
            enable_lan_mdns_catalog: false,
            enable_nostr_catalog: true,
            enable_anonymized_health_counters: false,
            quit_on_panic: false,
            rotate_identity_on_panic: false,
            extra_scan_dirs: Vec::new(),
            nostr_relays: vec![
                String::from("wss://relay.damus.io"),
                String::from("wss://nos.lol"),
                String::from("wss://relay.nostr.band"),
            ],
            // Default 50 Mbps uplink assumption until passive estimator refines it
            estimated_uplink_bps: 6_250_000,
            ipfs: IpfsConfig::default(),
        }
    }
}

/// Formats a byte count into friendly human-readable units (e.g., `38.4 GB`).
pub fn format_bytes_human(bytes: u64) -> String {
    const KB: f64 = 1_000.0;
    const MB: f64 = 1_000_000.0;
    const GB: f64 = 1_000_000_000.0;
    const TB: f64 = 1_000_000_000_000.0;

    let b = bytes as f64;
    if b >= TB {
        format!("{:.2} TB", b / TB)
    } else if b >= GB {
        format!("{:.1} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infohash_roundtrip_and_truncation() {
        let v2_hex = "a".repeat(64);
        let v2: InfoHashV2 = v2_hex.parse().expect("valid v2 hex");
        assert_eq!(v2.to_hex(), v2_hex);
        assert_eq!(v2.truncated_v1_compat().to_hex(), "a".repeat(40));

        let hybrid = HybridInfoHash::hybrid(v2.truncated_v1_compat(), v2);
        assert!(hybrid.canonical_id().starts_with("btmh:1220"));
    }

    #[test]
    fn rejects_invalid_infohash_length() {
        let err = "abcd".parse::<InfoHashV1>().unwrap_err();
        assert!(matches!(
            err,
            ParseHashError::InvalidLength {
                expected: 20,
                actual: 2
            }
        ));
    }

    #[test]
    fn formats_bytes_cleanly() {
        assert_eq!(format_bytes_human(38_400_000_000), "38.4 GB");
        assert_eq!(format_bytes_human(512), "512 B");
        assert_eq!(format_bytes_human(1_500_000_000_000), "1.50 TB");
    }

    #[test]
    fn stealth_proxy_upgrades_to_socks5h_and_fails_closed() {
        let mut cfg = StealthConfig::default();
        assert_eq!(
            cfg.normalized_socks5h_proxy().unwrap(),
            "socks5h://127.0.0.1:9050"
        );
        cfg.socks5_proxy = Some(String::from("socks5://127.0.0.1:9150"));
        assert_eq!(
            cfg.normalized_socks5h_proxy().unwrap(),
            "socks5h://127.0.0.1:9150"
        );
        cfg.socks5_proxy = Some(String::from("http://127.0.0.1:8080"));
        assert!(cfg.normalized_socks5h_proxy().is_err());
        cfg.socks5_proxy = None;
        assert!(cfg.normalized_socks5h_proxy().is_err());

        // Onion relay enforcement in Stealth mode
        let onion_cfg = StealthConfig::default();
        assert!(!onion_cfg.is_relay_allowed("ws://clearnet.example"));
        assert!(onion_cfg.is_relay_allowed("ws://abcdef123456.onion"));
        assert!(onion_cfg.is_relay_allowed("wss://relay.damus.io"));
        assert!(!onion_cfg.should_auto_publish_relay("wss://relay.damus.io"));
        assert!(onion_cfg.should_auto_publish_relay("ws://abcdef123456.onion"));
    }
}
